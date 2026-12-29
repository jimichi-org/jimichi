package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/perf"
	"github.com/jimichi-org/jimichi/link"
)

// the class threshold of block 6: a side whose CPUs are busy at least this
// share of the window is the one that ran out
const perfBoundThreshold = 0.9

var perfSuites = []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST}

type perfFlags struct {
	explicit   map[string]bool
	positional int

	parts, keymem, cores, circuits, ladder string
	inflight                               int
	warmup, duration, send                 time.Duration
	flows                                  int
	plateau, margin, maxForeign            float64
	maxStall, maxStallLatency, quiet       time.Duration
	setupGap                               time.Duration
	claims, repeats                        int
	seed                                   int64
	rev, out                               string
	net                                    netCtx
	kems                                   []link.KEM
}

type perfPlan struct {
	parts []string
	// the KEMs of the links on c25519, the control first; empty is the classical
	// link alone
	kems     []link.KEM
	levels   []string
	cores    []int
	circuits []int
	ladder   []int
	inflight int
	warmup   time.Duration
	duration time.Duration
	send     time.Duration
	flows    int
	plateau  float64
	margin   float64
	foreign  float64
	// a run whose heartbeat lost more, or whose probe timers fired later, is
	// stalled; the latency part has its own limit
	maxStall, maxStallLatency time.Duration
	// the length of each quiet window, before and after a run
	quiet time.Duration
	// between two circuits of the setup part
	setupGap time.Duration
	// how often the measured nodes sweep, as -sweep-every of a relay
	sweep    time.Duration
	m        int
	claims   int
	repeats  int
	seed     int64
	rev, out string
	topo     perf.Topo
	allowed  []int
	// the load CPUs of the parts that run in this process: the allowed mask without
	// the heartbeat's core; empty where nothing is left, and then they share
	spare []int
	flags map[string]string
	net   netCtx
}

// one configuration of the set; step is its place on the ladder of its part
type perfCell struct {
	part     string
	suite    jcrypto.Suite
	kem      link.KEM
	keymem   string
	hops     int
	flows    int
	cores    int
	circuits int
	step     int
}

var perfRefused = []string{"suite", "hops", "bins", "base", "train", "corridor", "mark-replay", "nodes", "rogue",
	"samples", "missing", "leftout", "withhold", "containers", "resamples", "bench-in", "bench-grace", "bench-rotate"}

func intList(s string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(s, ",") {
		v, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func increasing(v []int, low, high int) bool {
	for i, x := range v {
		if x < low || x > high || i > 0 && x <= v[i-1] {
			return false
		}
	}
	return len(v) > 0
}

// the m of 1 - 0.05/m: one mlock claim per part and per core count of the
// node and middle parts, on each suite
func perfClaims(parts []string, cores []int) int {
	m := 0
	for _, p := range parts {
		switch p {
		case "latency", "chain":
			m++
		case "node", "middle":
			m += len(cores)
		}
	}
	return 2 * m
}

// the claims a pair of links adds, on c25519 alone: that the KEM leaves the
// latency at three hops and the capacity of the node as they are. A setup is an
// estimate, since the added work is there by construction, and nothing is
// claimed for chain and middle
func kemClaims(parts []string, cores []int, kems []link.KEM) int {
	m := 0
	if len(kems) > 1 {
		for _, p := range parts {
			switch p {
			case "latency":
				m++
			case "node":
				m += len(cores)
			}
		}
	}
	return m
}

// the parts that run a relay in a child on pinned CPUs: the node as the exit
// of one hop, the middle inside a chain of three
func nodeLike(part string) bool { return part == "node" || part == "middle" }

var revision = regexp.MustCompile(`^[0-9a-f]{40}$`)

// every check of the flags and the platform runs before the first run; code 2
// is a refusal, 1 a probe that failed for another reason
func planPerf(f perfFlags, stderr io.Writer) (perfPlan, int) {
	fail := func(format string, a ...any) (perfPlan, int) {
		fmt.Fprintf(stderr, "perf: "+format+"\n", a...)
		return perfPlan{}, 2
	}
	for _, name := range perfRefused {
		if f.explicit[name] {
			return fail("perf runs both suites at hops 1, 2, 3; -%s does not apply", name)
		}
	}
	if f.positional != 0 {
		return fail("perf runs both suites at hops 1, 2, 3; positional arguments do not apply")
	}
	linux := runtime.GOOS == "linux"
	p := perfPlan{kems: f.kems, inflight: f.inflight, warmup: f.warmup, plateau: f.plateau, margin: f.margin, foreign: f.maxForeign,
		repeats: f.repeats, seed: f.seed, rev: f.rev, out: f.out, flags: map[string]string{}}

	parts := "latency,chain,node"
	if !linux {
		parts = "latency,chain"
	}
	if f.explicit["perf-parts"] {
		parts = f.parts
	} else if !linux {
		fmt.Fprintln(stderr, "perf: the node part needs linux (core affinity), running latency and chain")
	}
	for _, part := range strings.Split(parts, ",") {
		part = strings.TrimSpace(part)
		if !slices.Contains([]string{"setup", "latency", "chain", "node", "middle"}, part) || slices.Contains(p.parts, part) {
			return fail("-perf-parts %q: setup, latency, chain, node and middle, each at most once", parts)
		}
		if nodeLike(part) && !linux {
			return fail("node and middle parts need linux (core affinity)")
		}
		p.parts = append(p.parts, part)
	}
	// chain and node under a delay would measure the window over a round trip,
	// not the capacity, and the node child listens on 127.0.0.1
	if f.net.profile.Netem() != nil && !slices.Equal(p.parts, []string{"latency"}) {
		return fail("-net %s runs only with -perf-parts latency", f.net.profile.Name)
	}
	p.net = f.net

	switch {
	case !linux && f.explicit["perf-keymem"]:
		return fail("-perf-keymem needs linux, where the levels differ")
	case !linux:
		p.levels = []string{"heap"}
	case f.explicit["perf-keymem"]:
		for _, l := range strings.Split(f.keymem, ",") {
			l = strings.TrimSpace(l)
			if (l != "all" && l != "nolock") || slices.Contains(p.levels, l) {
				return fail("-perf-keymem %q: a subset of all and nolock", f.keymem)
			}
			p.levels = append(p.levels, l)
		}
	default:
		p.levels = []string{"all", "nolock"}
	}

	// two pairs at once would double the cells for a comparison nobody claims
	if len(p.kems) > 1 && len(p.levels) > 1 {
		return fail("-link-kem none,mlkem1024 runs at one key memory level: give -perf-keymem all or nolock")
	}

	var err error
	if p.cores, err = intList(f.cores); err != nil || !increasing(p.cores, 1, 1<<10) {
		return fail("-perf-cores %q: increasing, at least 1", f.cores)
	}
	if p.circuits, err = intList(f.circuits); err != nil || !increasing(p.circuits, 1, 64) || len(p.circuits) < 2 {
		return fail("-perf-circuits %q: increasing, at least 1, at least two steps", f.circuits)
	}
	if p.circuits[len(p.circuits)-1]*p.cores[len(p.cores)-1] > maxWindowFlows {
		return fail("-perf-circuits %q: %d circuits on %d cores exceed %d", f.circuits, p.circuits[len(p.circuits)-1], p.cores[len(p.cores)-1], maxWindowFlows)
	}
	if p.ladder, err = intList(f.ladder); err != nil || !increasing(p.ladder, 1, 64) || len(p.ladder) < 2 {
		return fail("-perf-flows %q: increasing, 1..64, at least two steps", f.ladder)
	}
	switch {
	case f.inflight < 1 || f.inflight > 64:
		return fail("-perf-inflight %d outside 1..64", f.inflight)
	case f.duration < time.Second:
		return fail("-duration %v below 1s", f.duration)
	case f.warmup < 0 || f.warmup >= f.duration/2:
		return fail("-perf-warmup %v: at least 0 and below half of -duration", f.warmup)
	case !(f.plateau > 0 && f.plateau < 1):
		return fail("-perf-plateau %v outside (0, 1)", f.plateau)
	case !(f.margin > 0 && f.margin < 1):
		return fail("-perf-margin %v outside (0, 1)", f.margin)
	case !(f.maxForeign >= 0):
		return fail("-perf-max-foreign %v below 0", f.maxForeign)
	case f.maxStall <= 0 || f.maxStall >= f.duration-f.warmup:
		return fail("-perf-max-stall %v: above 0 and below the window", f.maxStall)
	case f.maxStallLatency <= 0 || f.maxStallLatency >= f.duration:
		return fail("-perf-max-stall-latency %v: above 0 and below the window", f.maxStallLatency)
	case f.quiet <= 0 || f.quiet > f.duration:
		return fail("-perf-quiet %v: above 0 and at most -duration", f.quiet)
	case f.explicit["perf-setup-gap"] && !slices.Contains(p.parts, "setup"):
		return fail("-perf-setup-gap applies to the setup part")
	case f.setupGap < 0 || f.setupGap > time.Second:
		return fail("-perf-setup-gap %v outside 0..1s", f.setupGap)
	case f.flows < 1 || f.flows > 64:
		return fail("-flows %d outside 1..64", f.flows)
	case f.send <= 0:
		return fail("-send %v must be positive", f.send)
	case f.repeats < 1 || f.repeats > 1000:
		return fail("-repeats %d outside 1..1000", f.repeats)
	case !revision.MatchString(f.rev):
		return fail("-rev %q: the 40 hex digits of the revision", f.rev)
	}
	p.duration, p.send, p.flows = f.duration, f.send, f.flows
	p.maxStall, p.maxStallLatency, p.quiet, p.setupGap = f.maxStall, f.maxStallLatency, f.quiet, f.setupGap
	p.sweep = secmem.DefaultSweepEvery
	// a call without a claim, the setup part alone, still has a level
	p.m = max(1, perfClaims(p.parts, p.cores)+kemClaims(p.parts, p.cores, p.kems))
	p.claims = p.m
	if f.explicit["claims"] {
		if f.claims < p.m {
			return fail("-claims %d below the %d claims of this invocation", f.claims, p.m)
		}
		p.claims = f.claims
	}

	if slices.Contains(p.levels, "all") {
		if code := probeLocking(stderr); code != 0 {
			return perfPlan{}, code
		}
	}
	if slices.ContainsFunc(p.parts, nodeLike) {
		topo, err := perf.Topology(p.cores[len(p.cores)-1])
		if errors.Is(err, perf.ErrCoresUnavailable) {
			return fail("cores_unavailable: %d node CPUs, one per core of one L3 group, and as many for the load", p.cores[len(p.cores)-1])
		}
		if err != nil {
			fmt.Fprintf(stderr, "perf: topology: %v\n", err)
			return perfPlan{}, 1
		}
		p.topo = topo
	}
	p.allowed = perf.Allowed()
	if slices.ContainsFunc(p.parts, func(part string) bool { return !nodeLike(part) }) {
		p.spare = perf.Spare()
	}
	p.flags = map[string]string{
		"parts": strings.Join(p.parts, ","), "keymem": strings.Join(p.levels, ","), "cores": f.cores, "circuits": f.circuits,
		"flows_ladder": f.ladder, "inflight": strconv.Itoa(f.inflight), "warmup": f.warmup.String(), "duration": f.duration.String(),
		"flows": strconv.Itoa(f.flows), "send": f.send.String(), "repeats": strconv.Itoa(f.repeats), "seed": strconv.FormatInt(f.seed, 10),
		"claims": strconv.Itoa(p.claims), "max_stall": f.maxStall.String(), "max_stall_latency": f.maxStallLatency.String(),
		"quiet": f.quiet.String(),
	}
	if slices.Contains(p.parts, "setup") {
		p.flags["setup_gap"] = f.setupGap.String()
	}
	if len(p.kems) > 1 {
		p.flags["link_kem"] = kemList(p.kems)
	}
	return p, 0
}

const maxWindowFlows = 64

// a level that locks either locks every key or fails the run, so the check is
// made once before the first run
func probeLocking(stderr io.Writer) int {
	prev := secmem.CurrentPolicy()
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		fmt.Fprintf(stderr, "perf: probe: %v\n", err)
		return 1
	}
	defer func() { _ = secmem.SetPolicy(prev) }()
	buf, err := secmem.New(32)
	switch {
	case errors.Is(err, secmem.ErrNotLocked):
		fmt.Fprintln(stderr, "perf: keymem all needs mlock: RLIMIT_MEMLOCK")
		return 2
	case err != nil:
		fmt.Fprintf(stderr, "perf: probe: %v\n", err)
		return 1
	}
	locked := buf.Locked()
	buf.Release()
	budget, err := secmem.MemlockBudget()
	if !locked || err == nil && budget != ^uint64(0) && budget < 1<<20 {
		fmt.Fprintln(stderr, "perf: keymem all needs mlock: RLIMIT_MEMLOCK")
		return 2
	}
	return 0
}

// a suite over one link
type perfLink struct {
	suite jcrypto.Suite
	kem   link.KEM
}

// GOST has no KEM, so it runs over the classical link alone
func (p perfPlan) links() []perfLink {
	var out []perfLink
	for _, s := range perfSuites {
		out = append(out, perfLink{s, link.KEMNone})
		for _, k := range p.kems {
			if s == jcrypto.SuiteC25519 && k != link.KEMNone {
				out = append(out, perfLink{s, k})
			}
		}
	}
	return out
}

// the cells of one repeat in the order of the plan
func (p perfPlan) cells() []perfCell {
	var out []perfCell
	for _, part := range p.parts {
		for _, l := range p.links() {
			for _, level := range p.levels {
				switch part {
				case "setup", "latency":
					for h := 1; h <= 3; h++ {
						out = append(out, perfCell{part: part, suite: l.suite, kem: l.kem, keymem: level, hops: h, step: h - 1})
					}
				case "chain":
					for i, f := range p.ladder {
						out = append(out, perfCell{part: part, suite: l.suite, kem: l.kem, keymem: level, hops: 3, flows: f, step: i})
					}
				case "node", "middle":
					hops := 1
					if part == "middle" {
						hops = 3
					}
					for _, n := range p.cores {
						for i, k := range p.circuits {
							out = append(out, perfCell{part: part, suite: l.suite, kem: l.kem, keymem: level, hops: hops, cores: n, circuits: k, step: i})
						}
					}
				}
			}
		}
	}
	return out
}

// the latency part opens its window at once
func (p perfPlan) warmupOf(part string) time.Duration {
	if part == "latency" {
		return 0
	}
	return p.warmup
}

// the step of a cell as printPerf and an abort name it
func (c perfCell) stepLabel() string {
	switch c.part {
	case "setup", "latency":
		return fmt.Sprintf("hops=%d", c.hops)
	case "chain":
		return fmt.Sprintf("flows=%d", c.flows)
	}
	return fmt.Sprintf("n=%d k=%d", c.cores, c.circuits)
}

// a permutation of the cells of repeat r: drift of the host falls on every
// level alike on average
func perfOrder(seed int64, r, cells int) []int {
	order := make([]int, cells)
	for i := range order {
		order[i] = i
	}
	rng := rand.New(rand.NewSource(lab.Derive(seed, lab.StreamPerfOrder, uint64(r))))
	for i := cells - 1; i > 0; i-- {
		j := rng.Intn(i + 1)
		order[i], order[j] = order[j], order[i]
	}
	return order
}

func perfCommand(f perfFlags, stdout, stderr io.Writer) int {
	plan, code := planPerf(f, stderr)
	if code != 0 {
		return code
	}
	if code := netPreflight([]lab.Profile{plan.net.profile}, plan.net.explicit, stderr); code != 0 {
		return code
	}
	cells := plan.cells()
	runs := len(cells)*plan.repeats + 1
	estimate := time.Duration(runs) * (time.Second + plan.duration + time.Second + 2*plan.quiet)
	fmt.Fprintf(stdout, "perf: parts %s, keymem %s, %d cells x %d repeats + 1 warmup = %d runs, m %d, about %v\n",
		strings.Join(plan.parts, ","), strings.Join(plan.levels, ","), len(cells), plan.repeats, runs, plan.claims, estimate.Round(time.Minute))
	env := perfEnvironment(plan)
	cpu := -1
	if allowed := perf.Allowed(); runtime.GOOS == "linux" && len(allowed) > 0 {
		cpu = allowed[0]
	}
	hb, err := perf.StartHeartbeat(context.Background(), cpu)
	if err != nil {
		now := stamp(time.Now())
		fmt.Fprintf(stderr, "perf: abort before the warmup: heartbeat: %v\n", err)
		return finishPerf(plan, env, time.Now().UTC().Format("20060102-150405"), []perfRow{},
			&perfFailure{Stage: "heartbeat", OrderIndex: -1, StartedAt: now, FailedAt: now, Error: err.Error()}, stdout, stderr)
	}
	env.Heartbeat = &perfHeartbeat{Pinned: hb.Ready().Pinned, PeriodMs: float64(perf.StallPeriod) / float64(time.Millisecond)}
	if cpu >= 0 {
		env.Heartbeat.CPU = &cpu
	}
	code = runPerf(plan, env, hb, stdout, stderr, runPerfCell)
	if err := hb.Close(); err != nil {
		fmt.Fprintf(stderr, "perf: heartbeat: %v\n", err)
	}
	return code
}

// one run of a cell; hb may be nil
type cellRunner func(plan perfPlan, env perfEnv, c perfCell, r int, hb *perf.Heartbeat) (perfRow, error)

// the stage of a run a failure happened in
type stageError struct {
	Stage string
	Err   error
}

func (e stageError) Error() string { return e.Stage + ": " + e.Err.Error() }

func (e stageError) Unwrap() error { return e.Err }

// err in stage, unless it already names one
func atStage(stage string, err error) error {
	var se stageError
	if err == nil || errors.As(err, &se) {
		return err
	}
	return stageError{stage, err}
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// the warmup, then every repeat in the order of perfOrder; the first failure
// ends the invocation with the rows so far and the failure in the summary
func runPerf(plan perfPlan, env perfEnv, hb *perf.Heartbeat, stdout, stderr io.Writer, run cellRunner) int {
	name := time.Now().UTC().Format("20060102-150405")
	cells := plan.cells()
	rows := []perfRow{}
	runOne := func(c perfCell, r, index int, warmup bool) *perfFailure {
		started := time.Now()
		var lost0 *int64
		if hb != nil {
			b, err := hb.Mark()
			if err != nil {
				return abortRun(stderr, c, r, index, warmup, started, stageError{"heartbeat", err}, nil)
			}
			lost0 = &b.LostNs
		}
		row, err := run(plan, env, c, r, hb)
		if err != nil {
			var lost *float64
			if lost0 != nil {
				if b, merr := hb.Mark(); merr == nil {
					lost = opt(float64(b.LostNs-*lost0) / float64(time.Millisecond))
				}
			}
			return abortRun(stderr, c, r, index, warmup, started, atStage("run", err), lost)
		}
		ended := time.Now()
		row.Warmup, row.OrderIndex = warmup, index
		row.StartedAt, row.EndedAt, row.ElapsedS = stamp(started), stamp(ended), ended.Sub(started).Seconds()
		rows = append(rows, row)
		return nil
	}
	if fail := runOne(cells[0], 0, -1, true); fail != nil {
		return finishPerf(plan, env, name, rows, fail, stdout, stderr)
	}
	for r := 0; r < plan.repeats; r++ {
		for i, ci := range perfOrder(plan.seed, r, len(cells)) {
			if fail := runOne(cells[ci], r, i, false); fail != nil {
				return finishPerf(plan, env, name, rows, fail, stdout, stderr)
			}
		}
	}
	return finishPerf(plan, env, name, rows, nil, stdout, stderr)
}

func abortRun(stderr io.Writer, c perfCell, r, index int, warmup bool, started time.Time, err error, lost *float64) *perfFailure {
	var se stageError
	errors.As(err, &se)
	f := &perfFailure{Stage: se.Stage, Repeat: r, OrderIndex: index, Warmup: warmup, Part: c.part, Suite: c.suite.String(), LinkKEM: c.kem.String(), KeyMem: c.keymem,
		Step: c.stepLabel(), StartedAt: stamp(started), FailedAt: stamp(time.Now()), StallLostMs: lost, Error: se.Err.Error()}
	order := strconv.Itoa(index)
	if warmup {
		order += " (warmup)"
	}
	fmt.Fprintf(stderr, "perf: abort repeat %d order %s %s %s%s %s %s at %s: %v\n", r, order, c.part, c.suite, kemTag(f.LinkKEM), c.keymem, f.Step, f.StartedAt, err)
	return f
}

// writes the rows and the summary; complete when nothing failed
func finishPerf(plan perfPlan, env perfEnv, name string, rows []perfRow, fail *perfFailure, stdout, stderr io.Writer) int {
	if err := write(stdout, plan.out, "perf-"+name, rows); err != nil {
		fmt.Fprintf(stderr, "report: %v\n", err)
		return 1
	}
	sum := summarisePerf(rows, plan)
	sum.Environment, sum.Complete, sum.Failure = env, fail == nil, fail
	printPerf(stdout, sum)
	if err := write(stdout, plan.out, "summary-perf-"+name, sum); err != nil {
		fmt.Fprintf(stderr, "summary: %v\n", err)
		return 1
	}
	if fail != nil {
		return 1
	}
	return 0
}

func kernelRelease() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func governors() []string {
	out := []string{}
	paths, _ := filepath.Glob("/sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor")
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil {
			if g := strings.TrimSpace(string(b)); !slices.Contains(out, g) {
				out = append(out, g)
			}
		}
	}
	return out
}
