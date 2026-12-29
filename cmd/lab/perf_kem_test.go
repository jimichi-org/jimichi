package main

import (
	"bytes"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/lab/perf"
	"github.com/jimichi-org/jimichi/link"
)

func kemPlan(parts []string, claims int) perfPlan {
	p := testPlan(parts, []string{"heap"}, []int{1, 2}, []int{1}, []int{1, 2}, claims)
	p.kems = []link.KEM{link.KEMNone, link.KEMMLKEM1024}
	return p
}

// a row of c25519 over a link; b is the circuits per CPU of the node part
func kemRow(part, kem string, repeat, a, b int, value float64) perfRow {
	r := synthRow(rowSpec{part: part, suite: "c25519", keymem: "heap", repeat: repeat, a: a, b: b, value: value, bound: "node_cpu"})
	if part == "setup" {
		r.Hops, r.perfSetup = intp(a), &perfSetup{SetupReadyP50: fp(value), SetupReadyP95: fp(2 * value), SetupDialP50: fp(value / 2)}
	}
	r.LinkKEM = kem
	return r
}

func kemOfLevel(t *testing.T, s perfSummary, part, metric, level string) perfKEM {
	t.Helper()
	for _, k := range s.KEM {
		if k.Part == part && k.Metric == metric && k.Level == level {
			return k
		}
	}
	t.Fatalf("no %s %s at %s in %s", part, metric, level, encode(t, s.KEM))
	return perfKEM{}
}

// the invocation of the series: setup 3 x 3, latency 3 x 3 and node 3 x 5 over
// the three pairs of suite and link are 33 cells; 2 x (1 + 1) = 4 mlock claims
// and 1 + 1 of the KEM are m = 6. The default plan keeps m = 10
func TestPerfKEMPlan(t *testing.T) {
	p := perfPlan{parts: []string{"setup", "latency", "node"}, levels: []string{"all"}, cores: []int{1}, circuits: []int{1, 2, 4, 8, 16}, ladder: []int{4, 8},
		kems: []link.KEM{link.KEMNone, link.KEMMLKEM1024}}
	if n := len(p.cells()); n != 33 {
		t.Errorf("%d cells, want 33", n)
	}
	if a, b := perfClaims(p.parts, p.cores), kemClaims(p.parts, p.cores, p.kems); a != 4 || b != 2 {
		t.Errorf("%d mlock and %d KEM claims, want 4 and 2", a, b)
	}
	if n := kemClaims([]string{"latency", "chain", "node", "middle"}, []int{1, 2, 4}, []link.KEM{link.KEMNone}); n != 0 {
		t.Errorf("%d KEM claims over one link", n)
	}

	flags := func(parts string, claims int) perfFlags {
		f := perfFlags{explicit: map[string]bool{"perf-parts": true, "claims": claims > 0}, parts: parts, cores: "1", circuits: "1,2", ladder: "4,8", inflight: 8,
			warmup: 2 * time.Second, duration: 10 * time.Second, send: 20 * time.Millisecond, flows: 4, plateau: 0.05, margin: 0.05, maxForeign: 0.25,
			maxStall: 100 * time.Millisecond, maxStallLatency: 25 * time.Millisecond, quiet: time.Second, setupGap: 10 * time.Millisecond,
			claims: claims, repeats: 5, seed: 4, rev: testRev, net: netCtx{profile: netProfile(t, "lan")}, kems: p.kems}
		if runtime.GOOS == "linux" {
			f.explicit["perf-keymem"], f.keymem = true, "nolock"
		}
		return f
	}
	// without the node part, which needs linux: 2 + 1 = 3
	for _, c := range []struct {
		parts  string
		claims int
		code   int
		m      int
	}{{"setup,latency", 0, 0, 3}, {"setup,latency", 2, 2, 0}, {"setup,latency", 12, 0, 12}, {"setup", 0, 0, 1}} {
		var errOut bytes.Buffer
		got, code := planPerf(flags(c.parts, c.claims), &errOut)
		if code != c.code || got.claims != c.m {
			t.Errorf("%s with -claims %d: code %d, m %d, want %d and %d; %s", c.parts, c.claims, code, got.claims, c.code, c.m, errOut.String())
		}
		if code == 0 && got.sweep != secmem.DefaultSweepEvery {
			t.Errorf("%s: a sweep every %v, a relay sweeps every %v", c.parts, got.sweep, secmem.DefaultSweepEvery)
		}
		if code == 0 && (got.flags["link_kem"] != "none,mlkem1024" || got.flags["setup_gap"] != "10ms") {
			t.Errorf("%s: flags %v", c.parts, got.flags)
		}
	}
	one := flags("latency", 0)
	one.kems = []link.KEM{link.KEMNone}
	got, code := planPerf(one, &bytes.Buffer{})
	_, named := got.flags["link_kem"]
	_, gap := got.flags["setup_gap"]
	if code != 0 || named || gap || got.claims != 2 {
		t.Errorf("latency over one link: code %d, m %d, flags %v", code, got.claims, got.flags)
	}
	for _, edit := range []func(*perfFlags){
		func(f *perfFlags) { f.setupGap = -1 },
		func(f *perfFlags) { f.setupGap = 2 * time.Second },
		func(f *perfFlags) { f.parts, f.explicit["perf-setup-gap"] = "latency", true },
	} {
		f := flags("setup", 0)
		edit(&f)
		var errOut bytes.Buffer
		if _, code := planPerf(f, &errOut); code != 2 || !strings.Contains(errOut.String(), "-perf-setup-gap") {
			t.Errorf("code %d, stderr %q", code, errOut.String())
		}
	}
}

// ready over none 100 in every repeat, over mlkem1024 130, 110, 150, 120, 160,
// 140: ratio 1.35 in [x(1), x(6)] = [1.1, 1.6], difference 35 in [10, 60], as
// n = 6 at 0.95 takes the extremes (1/64 <= 0.025 < 7/64). An estimate has
// neither a margin nor a verdict
func TestPerfSetupEstimateKnownAnswer(t *testing.T) {
	var rows []perfRow
	for r, v := range []float64{130, 110, 150, 120, 160, 140} {
		rows = append(rows, kemRow("setup", "none", r, 3, 0, 100), kemRow("setup", "mlkem1024", r, 3, 0, v))
	}
	s := summarisePerf(rows, kemPlan([]string{"setup"}, 1))
	k := kemOfLevel(t, s, "setup", "setup_ready_p50_us", "hops=3")
	if k.Pairs != 6 || !near(*k.Ratio.Median, 1.35) || !near(*k.Ratio.Low, 1.1) || !near(*k.Ratio.High, 1.6) ||
		!near(*k.Difference.Median, 35) || !near(*k.Difference.Low, 10) || !near(*k.Difference.High, 60) ||
		k.Claim || k.Margin != nil || k.Verdict != "" || k.Reason != "" || k.RepeatsForPower != nil || k.CILevel != 0.95 {
		t.Errorf("%s", encode(t, k))
	}
	// the setup part has no ladder and no node, and its noise is held against
	// the time to ready
	if s.Unplanned != 0 || len(s.KEM) != 9 || len(s.Saturation)+len(s.Cost)+len(s.Scaling)+len(s.Increments)+len(s.KeyMem) != 0 ||
		len(s.NoiseOutcome) != 1 || s.NoiseOutcome[0].Metric != "setup_ready_p50_us" {
		t.Errorf("summary %s", encode(t, s))
	}
	var printed bytes.Buffer
	printPerf(&printed, s)
	if !strings.Contains(printed.String(), "kem setup c25519 kem=mlkem1024 hops=3 setup_ready_p50_us: 6 pairs, ratio 1.350 [1.100, 1.600], difference 35.0 [10.0, 60.0], estimate") {
		t.Errorf("printed:\n%s", printed.String())
	}
}

// m = 12: alpha/2 = 0.05/24 = 0.00208. At n = 9 P(B <= 0) = 1/512 = 0.00195 is
// below it and P(B <= 1) = 10/512 is not, so the interval is [x(1), x(9)] =
// [0.97, 1.04], inside 1 +- 0.05; with 1.06 for the last it is not. At n = 8
// P(B <= 0) = 1/256 = 0.0039 is above it and there is no interval
func TestPerfKEMEquivalenceKnownAnswer(t *testing.T) {
	values := []float64{0.97, 0.98, 0.99, 1, 1, 1.01, 1.02, 1.03, 1.04}
	wide := slices.Clone(values)
	wide[8] = 1.06
	for _, c := range []struct {
		name            string
		values          []float64
		verdict, reason string
	}{{"inside", values, "equivalent", ""}, {"outside", wide, "not shown", ""}, {"eight pairs", values[:8], "", "undefined_interval"}} {
		var rows []perfRow
		for r, v := range c.values {
			rows = append(rows, kemRow("latency", "none", r, 3, 0, 100), kemRow("latency", "mlkem1024", r, 3, 0, 100*v))
			// both nodes flat over their ladder
			for _, k := range []int{1, 2} {
				rows = append(rows, kemRow("node", "none", r, 1, k, 100), kemRow("node", "mlkem1024", r, 1, k, 100*v))
			}
		}
		s := summarisePerf(rows, kemPlan([]string{"latency", "node"}, 12))
		for _, k := range []perfKEM{kemOfLevel(t, s, "latency", "latency_p50_us", "hops=3"), kemOfLevel(t, s, "node", "node_cells_per_s", "cores=1")} {
			if k.Verdict != c.verdict || k.Reason != c.reason || !k.Claim || !near(k.CILevel, 1-0.05/12) || *k.Margin != 0.05 || k.Pairs != len(c.values) {
				t.Errorf("%s: %s", c.name, encode(t, k))
			}
			if c.name == "inside" && (!near(*k.Ratio.Low, 0.97) || !near(*k.Ratio.High, 1.04)) {
				t.Errorf("%s: %s", c.name, encode(t, k))
			}
		}
	}
}

// the control is flat over its ladder and the hybrid link still rises: no
// verdict on the capacity
func TestPerfKEMClaimNeedsBothSaturated(t *testing.T) {
	var rows []perfRow
	for r := range 9 {
		for _, k := range []int{1, 2} {
			rows = append(rows, kemRow("node", "none", r, 1, k, 100), kemRow("node", "mlkem1024", r, 1, k, 50*float64(k)))
		}
	}
	k := kemOfLevel(t, summarisePerf(rows, kemPlan([]string{"node"}, 12)), "node", "node_cells_per_s", "cores=1")
	if k.Verdict != "" || k.Reason != "unsaturated" {
		t.Errorf("%s", encode(t, k))
	}
}

// at m = 1 seven clean pairs {0.99, 1 x 5, 1.01} give [x(1), x(7)] inside the
// margin, 1/128 <= 0.025 < 8/128. Two noisy pairs of 1.2 make n = 9 and
// [x(2), x(8)] = [1, 1.2], 10/512 <= 0.025 < 46/512: the verdict turns while the
// median stays at 1, and the list names it with its link
func TestNoisyPairThatTurnsAKEMVerdictIsListed(t *testing.T) {
	var rows []perfRow
	for r, v := range []float64{0.99, 1, 1, 1, 1, 1, 1.01, 1.2, 1.2} {
		x := kemRow("latency", "mlkem1024", r, 3, 0, 100*v)
		x.Noisy = v == 1.2
		rows = append(rows, kemRow("latency", "none", r, 3, 0, 100), x)
	}
	s := summarisePerf(rows, kemPlan([]string{"latency"}, 1))
	if k := kemOfLevel(t, s, "latency", "latency_p50_us", "hops=3"); k.Verdict != "equivalent" || k.Pairs != 7 {
		t.Fatalf("%s", encode(t, k))
	}
	var fields []string
	for _, x := range s.NoiseSensitivity {
		if x.Section != "kem" {
			continue
		}
		fields = append(fields, x.Field)
		if x.Key != "latency c25519 kem=mlkem1024 heap hops=3 latency_p50_us" || x.Field == "verdict" && (x.Label != "equivalent" || x.LabelWithNoisy != "not shown") {
			t.Errorf("%s", encode(t, x))
		}
	}
	if !slices.Equal(fields, []string{"high", "verdict"}) {
		t.Errorf("listed %v, want the high bound and the verdict", fields)
	}
}

// over none 1000, over mlkem1024 1160 in seven clean runs and 1107 in eight
// noisy ones. The clean difference is 160 in [160, 160]; of all 15 the median is
// x(8) = 107 and the interval [x(4), x(12)] = [107, 160], as P(B <= 3) = 576 /
// 32768 = 0.0176 <= 0.025 < P(B <= 4) = 1941 / 32768. The ratio moves by 0.053,
// under 0.05 * 1.16 = 0.058, and only the difference is listed: 53 > 0.05 * 160.
// The latency part, whose difference may be near zero, lists none
func TestNoisyRunsThatMoveTheAddedSetupTimeAreListed(t *testing.T) {
	var rows []perfRow
	for r := range 15 {
		v := 1160.0
		if r >= 7 {
			v = 1107
		}
		for _, part := range []string{"setup", "latency"} {
			x := kemRow(part, "mlkem1024", r, 3, 0, v)
			x.Noisy = r >= 7
			rows = append(rows, kemRow(part, "none", r, 3, 0, 1000), x)
		}
	}
	s := summarisePerf(rows, kemPlan([]string{"setup", "latency"}, 1))
	if k := kemOfLevel(t, s, "setup", "setup_ready_p50_us", "hops=3"); k.Pairs != 7 || !near(*k.Difference.Median, 160) || !near(*k.Ratio.Median, 1.16) {
		t.Fatalf("%s", encode(t, k))
	}
	var fields []string
	for _, x := range s.NoiseSensitivity {
		switch {
		case x.Section != "kem":
		case strings.HasPrefix(x.Key, "latency "):
			t.Errorf("listed %s", encode(t, x))
		case x.Key == "setup c25519 kem=mlkem1024 heap hops=3 setup_ready_p50_us":
			fields = append(fields, x.Field)
			if !near(*x.Point, 160) || !near(*x.PointWithNoisy, 107) {
				t.Errorf("%s", encode(t, x))
			}
		}
	}
	if !slices.Equal(fields, []string{"difference_median", "difference_low"}) {
		t.Errorf("listed %v, want the median and the low bound of the difference", fields)
	}
}

// the claims of the KEM take the streams after those of mlock, 0 and 1 where
// there is none of mlock, and an estimate takes none
func TestKEMClaimSeedsFollowTheKeymemClaims(t *testing.T) {
	values := []float64{0.93, 0.98, 1, 1.02, 1.09}
	var rows []perfRow
	for r, v := range values {
		rows = append(rows, kemRow("setup", "none", r, 3, 0, 100), kemRow("setup", "mlkem1024", r, 3, 0, 100*v),
			kemRow("latency", "none", r, 3, 0, 100), kemRow("latency", "mlkem1024", r, 3, 0, 100*v))
		for _, k := range []int{1, 2} {
			rows = append(rows, kemRow("node", "none", r, 1, k, 100), kemRow("node", "mlkem1024", r, 1, k, 100*v))
		}
	}
	p := kemPlan([]string{"setup", "latency", "node"}, 12)
	s := summarisePerf(rows, p)
	for claim, k := range []perfKEM{kemOfLevel(t, s, "latency", "latency_p50_us", "hops=3"), kemOfLevel(t, s, "node", "node_cells_per_s", "cores=1")} {
		var lambda []float64
		for _, v := range values {
			lambda = append(lambda, 100*v/100)
		}
		n, ok := metrics.RepeatsForPower(lambda, 1-0.05/12, 0.05, 0.8, 10000, 1000, uint64(lab.Derive(p.seed, lab.StreamPerfPower, uint64(claim))))
		if !ok || k.RepeatsForPower == nil || *k.RepeatsForPower != max(30, n) {
			t.Errorf("claim %d: %v repeats, want %d from its own stream", claim, k.RepeatsForPower, max(30, n))
		}
	}
}

// circuits at 0, 2, 4 and 10 s of a run with a warmup of 2 s and 10 s: those at
// 2 and 4 count, and under 20 of them there is no median. Then 200 circuits a
// millisecond apart whose ready times are 1..200 us: the quantile q lies at
// 1 + 199q, so p50 = 100.5 and p95 = 190.05. Their dial times are 10 and 30 us
// in turn: x(100) = 10 and x(101) = 30, so p50 = 20
func TestSetupTimesKnownAnswer(t *testing.T) {
	sec := time.Second
	few := setupTimes(&lab.SetupRun{Circuits: []lab.SetupTime{{At: 0}, {At: 2 * sec}, {At: 4 * sec}, {At: 10 * sec}}, Failed: 1, FailedExtend: 2, FailedLocal: 3, LinkModes: "nk,kk"}, 10*time.Millisecond, 2*sec, 10*sec)
	if few.SetupCircuits != 2 || few.SetupReadyP50 != nil || few.SetupFailed != 1 || few.SetupFailedExtend != 2 || few.SetupFailedLocal != 3 || few.SetupLinkModes != "nk,kk" || few.SetupGap != "10ms" {
		t.Errorf("%s", encode(t, few))
	}
	run := &lab.SetupRun{}
	for i := range 200 {
		run.Circuits = append(run.Circuits, lab.SetupTime{At: time.Duration(i) * time.Millisecond,
			Dial: time.Duration(10+20*(i%2)) * time.Microsecond, Ready: time.Duration(i+1) * time.Microsecond})
	}
	many := setupTimes(run, 0, 0, sec)
	if !near(val(many.SetupReadyP50), 100.5) || !near(val(many.SetupReadyP95), 190.05) || !near(val(many.SetupDialP50), 20) {
		t.Errorf("%s, want ready 100.5 and 190.05, dial 20", encode(t, many))
	}
	run.Circuits = run.Circuits[:199]
	if v := setupTimes(run, 0, 0, sec); v.SetupReadyP95 != nil || v.SetupReadyP50 == nil {
		t.Errorf("199 circuits: %s, want no p95", encode(t, v))
	}
}

// every part runs over the link of its cell and at its key memory level, and a
// run that went over another link gives no row. Of the circuits of the setup at
// 0, 9, 10 and 40 ms those after the warmup of 10 ms count
func TestPerfCellRunsOverItsLink(t *testing.T) {
	exec, setup := execute, measureSetup
	t.Cleanup(func() { execute, measureSetup = exec, setup })
	nolock, err := perf.KeyMemPolicy("nolock")
	if err != nil {
		t.Fatal(err)
	}
	window := func(open func(bool), d time.Duration) {
		open(true)
		time.Sleep(d)
		open(false)
	}
	lost := false
	execute = func(cfg lab.Config) (*lab.Run, error) {
		if cfg.KeyMem == nil || *cfg.KeyMem != nolock {
			t.Errorf("a run under %v", cfg.KeyMem)
		}
		window(cfg.OnWindow, cfg.Duration)
		if lost {
			cfg.LinkKEM = link.KEMDefault
		}
		return &lab.Run{Config: cfg, Sent: 1, Latency: []time.Duration{time.Millisecond}}, nil
	}
	measureSetup = func(cfg lab.SetupConfig) (*lab.SetupRun, error) {
		if cfg.LinkKEM != link.KEMMLKEM1024 || cfg.KeyMem == nil || *cfg.KeyMem != nolock {
			t.Errorf("setups over %v under %v", cfg.LinkKEM, cfg.KeyMem)
		}
		window(cfg.OnWindow, cfg.Duration)
		run := &lab.SetupRun{}
		for _, at := range []time.Duration{0, 9, 10, 40} {
			run.Circuits = append(run.Circuits, lab.SetupTime{At: at * time.Millisecond})
		}
		return run, nil
	}
	p := kemPlan([]string{"setup", "latency", "chain"}, 1)
	p.duration, p.warmup, p.quiet, p.flows = 50*time.Millisecond, 10*time.Millisecond, time.Millisecond, 1
	for _, part := range p.parts {
		c := perfCell{part: part, suite: perfSuites[0], kem: link.KEMMLKEM1024, keymem: "nolock", hops: 3, flows: 1}
		lost = false
		row, err := runPerfCell(p, perfEnv{}, c, 0, nil)
		if err != nil || row.LinkKEM != "mlkem1024" {
			t.Fatalf("%s: %v, %s", part, err, encode(t, row))
		}
		if part == "setup" {
			if row.SetupCircuits != 2 {
				t.Errorf("%d circuits after the warmup, want 2", row.SetupCircuits)
			}
			continue
		}
		lost = true
		if _, err := runPerfCell(p, perfEnv{}, c, 0, nil); err == nil || !strings.Contains(err.Error(), "over none") {
			t.Errorf("%s over the classical link: %v", part, err)
		}
	}
}

// the process of the latency part sweeps by the period of the plan on a build
// that can erase, and a run that should have seen a sweep and did not gives no
// row
func TestSecretLatencyRunSweeps(t *testing.T) {
	exec := execute
	t.Cleanup(func() { execute = exec })
	execute = func(cfg lab.Config) (*lab.Run, error) {
		cfg.OnWindow(true)
		time.Sleep(cfg.Duration)
		cfg.OnWindow(false)
		return &lab.Run{Config: cfg, Sent: 1, Latency: []time.Duration{time.Millisecond}}, nil
	}
	p := kemPlan([]string{"latency"}, 1)
	p.duration, p.quiet, p.flows = 200*time.Millisecond, time.Millisecond, 1
	c := perfCell{part: "latency", suite: perfSuites[0], kem: link.KEMMLKEM1024, keymem: "nolock", hops: 1}
	for _, p.sweep = range []time.Duration{10 * time.Millisecond, 0} {
		before := perf.ForcedCollections()
		if _, err := runPerfCell(p, perfEnv{}, c, 0, nil); err != nil {
			t.Fatalf("sweep every %v: %v", p.sweep, err)
		}
		got, want := perf.ForcedCollections()-before, p.sweep > 0 && secmem.SecretAvailable()
		if (got > 1) != want {
			t.Errorf("sweep every %v: %d collections, want sweeps: %v", p.sweep, got, want)
		}
	}
	if !secmem.SecretAvailable() {
		return
	}

	// the process sweeps under the policy in force, so a baseline there stops it
	// while the cell asks for the measure
	was := secmem.CurrentPolicy()
	defer func() { _ = secmem.SetPolicy(was) }()
	if err := secmem.SetPolicy(secmem.Baseline); err != nil {
		t.Fatal(err)
	}
	p.sweep = 10 * time.Millisecond
	if _, err := runPerfCell(p, perfEnv{}, c, 0, nil); err == nil || !strings.Contains(err.Error(), "no sweep in") {
		t.Fatalf("a run without a sweep gave %v", err)
	}
}

// a circuit without an echo breaks its run, and the run stays in its line
func TestFailedSetupBreaksItsRun(t *testing.T) {
	prev := measureSetup
	t.Cleanup(func() { measureSetup = prev })
	measureSetup = func(cfg lab.SetupConfig) (*lab.SetupRun, error) {
		if cfg.LinkKEM != link.KEMMLKEM1024 || cfg.Hops != 2 || cfg.Gap != 7*time.Millisecond {
			return nil, errors.New("another configuration")
		}
		cfg.OnWindow(true)
		time.Sleep(cfg.Duration)
		cfg.OnWindow(false)
		return &lab.SetupRun{Failed: 1, LinkModes: "nk,kk", Relays: 2, KeysLocked: true}, nil
	}
	p := kemPlan([]string{"setup"}, 1)
	p.duration, p.warmup, p.quiet, p.setupGap = 50*time.Millisecond, 10*time.Millisecond, time.Millisecond, 7*time.Millisecond
	row, err := runPerfCell(p, perfEnv{}, p.cells()[4], 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !row.broken() || row.LinkKEM != "mlkem1024" || row.Messages != 1 || row.Unanswered != 1 {
		t.Errorf("%s", encode(t, row))
	}
	s := summarisePerf([]perfRow{row}, p)
	if l := s.Lines[4]; s.Unplanned != 0 || l.Runs != 1 || l.BrokenRuns != 1 || l.CleanRuns != 0 || l.LinkKEM != "mlkem1024" || *l.Hops != 2 {
		t.Errorf("%d unplanned, line %s", s.Unplanned, encode(t, l))
	}
}

// both links through the command line, setup and latency in one call: every
// cell has its clean row and the summary compares the links
func TestPerfOverBothLinksFromTheCommandLine(t *testing.T) {
	if testing.Short() {
		t.Skip("runs live chains for seconds")
	}
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	args := []string{"-set", "perf", "-perf-parts", "setup,latency", "-link-kem", "none,mlkem1024", "-perf-setup-gap", "2ms", "-flows", "2",
		"-duration", "3s", "-perf-warmup", "100ms", "-repeats", "1", "-perf-quiet", "50ms", "-perf-max-stall-latency", "500ms", "-rev", testRev, "-out", dir}
	if runtime.GOOS == "linux" {
		args = append(args, "-perf-keymem", "nolock")
	}
	if code := command(args, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	rows := readNetReport[[]map[string]any](t, dir, "perf-")
	if len(rows) != 19 {
		t.Fatalf("%d rows, want 3 pairs x (3 + 3) and a warmup", len(rows))
	}
	for _, r := range rows {
		for _, k := range []string{"relay_broken_circuits", "relay_refused", "relay_timed_out", "relay_expired", "broken_flows"} {
			if r[k] != 0.0 {
				t.Errorf("%v %v over %v: %s %v", r["part"], r["suite"], r["link_kem"], k, r[k])
			}
		}
		hops := int(r["hops"].(float64))
		if r["part"] == "setup" && (r["setup_circuits"].(float64) == 0 || r["setup_failed"] != 0.0 || r["local_relays"] != float64(hops) ||
			r["setup_link_modes"] != []string{"nk", "nk,kk", "nk,kk,kk"}[hops-1]) {
			t.Errorf("setup row %v", r)
		}
	}
	var sum struct {
		Unplanned int       `json:"unplanned_rows"`
		KEM       []perfKEM `json:"kem"`
		Plan      struct {
			Flags map[string]string `json:"flags"`
		} `json:"plan"`
	}
	readReport(t, dir, "summary-perf-", &sum)
	if sum.Unplanned != 0 || len(sum.KEM) != 10 || sum.Plan.Flags["setup_gap"] != "2ms" || sum.Plan.Flags["link_kem"] != "none,mlkem1024" {
		t.Errorf("%d unplanned, %d comparisons, flags %v", sum.Unplanned, len(sum.KEM), sum.Plan.Flags)
	}
}
