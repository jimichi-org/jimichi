package main

import (
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/link"
)

const (
	traceSet         = "trace"
	traceSchema      = "trace-v1"
	traceIndexSchema = "trace-index-v1"

	traceFlows    = 128
	traceDuration = 30 * time.Second
	traceMaxFlows = 256
	// runs in a row without a flow set up that end the set
	traceFailedSetups = 3

	reasonBroken      = "broken"
	reasonLimited     = "limited"
	reasonMismatch    = "net_mismatch"
	reasonSetupFailed = "setup_failed"
)

var (
	traceSets      = []string{"main", "rates", "paced"}
	traceSetFlags  = []string{"set", "levels", "flows", "hops", "duration", "send", "repeats", "first-repeat", "seed", "rev", "out", "trace-pilot", "host-load", "host-clock"}
	flowSetFlags   = []string{"set", "flow-phase", "flow-plan", "flow-traces", "flow-first", "flow-work", "rev", "out"}
	traceOnlyFlags = []string{"levels", "first-repeat", "trace-pilot"}
)

// the flags of the trace and flow sets are closed lists: a flag of another set
// would be dropped without a word, and a night of recording with it
func checkTraceFlags(set string, explicit map[string]bool, positional int) error {
	names := make([]string, 0, len(explicit))
	for name := range explicit {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		switch {
		case set == traceSet && !slices.Contains(traceSetFlags, name) && !strings.HasPrefix(name, "load-"),
			set == flowSet && !slices.Contains(flowSetFlags, name):
			return fmt.Errorf("-%s is not read by the %s set", name, set)
		case set != traceSet && slices.Contains(traceOnlyFlags, name):
			return fmt.Errorf("-%s requires -set trace", name)
		case set != flowSet && strings.HasPrefix(name, "flow-"):
			return fmt.Errorf("-%s requires -set flow", name)
		case name == "traces" && !slices.Contains(traceSets, set):
			return errors.New("-traces requires -set main, rates or paced")
		}
	}
	if (set == traceSet || set == flowSet) && positional > 0 {
		return fmt.Errorf("the %s set takes no arguments besides its flags", set)
	}
	return nil
}

// what a run is of, times in microseconds; a plan of the flow set fixes the
// same fields for a level, so runs of two configurations never add up
type traceConfig struct {
	Suite       string `json:"suite"`
	LinkKEM     string `json:"link_kem"`
	Flows       int    `json:"flows"`
	Hops        int    `json:"hops"`
	Duration    int64  `json:"duration_us"`
	Rate        int64  `json:"rate_us"`
	CoverEvery  int64  `json:"cover_us"`
	RelayPeriod int64  `json:"relay_period_us"`
	RelayDelay  int64  `json:"relay_delay_us"`
	Send        int64  `json:"send_us"`
	Arrivals    int64  `json:"arrivals_us"`
	NetProfile  string `json:"net_profile"`
}

type traceHead struct {
	Schema   string `json:"schema"`
	Pilot    bool   `json:"pilot"`
	Traffic  string `json:"traffic"`
	Repeat   int    `json:"repeat"`
	BaseSeed int64  `json:"base_seed"`
	Seed     int64  `json:"seed"`
	traceConfig
	Rev        string   `json:"rev"`
	OrderIndex int      `json:"order_index"`
	Clean      bool     `json:"clean"`
	Reasons    []string `json:"reasons"`
}

// one line of traces-*.jsonl.gz: per flow the moments of its frames in
// microseconds from the opening of the window, those before it negative. Entry
// and exit of a flow share an index, which is the truth, so a file with these
// lines never goes to whoever plays the attacker
type traceRow struct {
	traceHead
	StartedAt string    `json:"started_at"`
	EndedAt   string    `json:"ended_at"`
	Entry     [][]int64 `json:"entry"`
	Exit      [][]int64 `json:"exit"`
	EntryBack [][]int64 `json:"entry_back"`
	ExitBack  [][]int64 `json:"exit_back"`
}

type traceIndexRow struct {
	traceHead
	loadMark
}

// trace-*.json, written after the last run, when the load of the host is known
type traceIndex struct {
	Schema string          `json:"schema"`
	Traces string          `json:"traces_file"`
	SHA256 string          `json:"traces_sha256"`
	Load   *loadSetup      `json:"load"`
	Runs   []traceIndexRow `json:"runs"`
}

func traceConfigOf(cfg lab.Config, profile string) traceConfig {
	return traceConfig{Suite: cfg.Suite.String(), LinkKEM: cfg.KEM().String(), Flows: cfg.Flows, Hops: cfg.Hops,
		Duration: cfg.Duration.Microseconds(), Rate: cfg.Rate.Microseconds(), CoverEvery: cfg.CoverEvery.Microseconds(),
		RelayPeriod: cfg.RelayPeriod.Microseconds(), RelayDelay: cfg.RelayDelay.Microseconds(), Send: cfg.SendEvery.Microseconds(),
		Arrivals: cfg.Arrivals.Microseconds(), NetProfile: profile}
}

// rounds down, so a frame stays on its side of the opening and of the close
func floorMicros(d time.Duration) int64 {
	us := d.Microseconds()
	if d < 0 && d%time.Microsecond != 0 {
		us--
	}
	return us
}

// frames after readAt are the harness closing its clients one by one, in the
// order of their index
func traceMicros(traces []*lab.Trace, origin, readAt time.Duration) [][]int64 {
	out := make([][]int64, len(traces))
	for i, t := range traces {
		out[i] = []int64{}
		for _, e := range t.Events() {
			if readAt > 0 && e > readAt {
				break
			}
			out[i] = append(out[i], floorMicros(e-origin))
		}
	}
	return out
}

// why a run stays out of every figure, by the rule of the summaries
func traceReasons(run *lab.Run, nr netRun) []string {
	r := result{RelayBrokenCircuits: run.RelayBroken, BrokenFlows: run.BrokenFlows, RelayTimedOut: run.RelayTimedOut,
		RelayExpired: run.RelayExpired, RelayRefused: run.RelayRefused, netRun: nr}
	for _, c := range run.Closures {
		r.FlowClosed = append(r.FlowClosed, c.Closed)
	}
	out := []string{}
	if broken(r) {
		out = append(out, reasonBroken)
	}
	if limited(r) {
		out = append(out, reasonLimited)
	}
	if r.NetMismatch {
		out = append(out, reasonMismatch)
	}
	return out
}

// a nil run is one whose flows could not be set up
func traceRowOf(cfg lab.Config, run *lab.Run, nr netRun, profile string) traceRow {
	row := traceRow{traceHead: traceHead{Schema: traceSchema, Seed: cfg.Seed, traceConfig: traceConfigOf(cfg, profile), Reasons: []string{reasonSetupFailed}},
		Entry: [][]int64{}, Exit: [][]int64{}, EntryBack: [][]int64{}, ExitBack: [][]int64{}}
	if run == nil {
		return row
	}
	row.traceConfig = traceConfigOf(run.Config, profile)
	row.Reasons = traceReasons(run, nr)
	row.Clean = len(row.Reasons) == 0
	row.Entry, row.Exit = traceMicros(run.Entry, run.Origin, run.ReadAt), traceMicros(run.Exit, run.Origin, run.ReadAt)
	row.EntryBack, row.ExitBack = traceMicros(run.EntryBack, run.Origin, run.ReadAt), traceMicros(run.ExitBack, run.Origin, run.ReadAt)
	return row
}

type outFile interface {
	io.WriteCloser
	Sync() error
	Name() string
}

type traceSink interface {
	outFile
	io.Seeker
	Truncate(size int64) error
}

type tempFile interface {
	outFile
	Chmod(mode os.FileMode) error
}

// tests stand in for both with a disk that fills up. The traces hold the truth
// of every run and are as private as that of an export
var (
	openTraces = func(name string) (traceSink, error) {
		return os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}
	createTemp = func(dir string) (tempFile, error) { return os.CreateTemp(dir, ".tmp-*") }
)

// every run is a gzip member of its own, on the disk before the next run
// starts, so a crash costs the run it came in and none before it
type traceWriter struct {
	f    traceSink
	dir  string
	id   string
	rows []traceIndexRow
	runs []*loadRun
	// where each run begins in the file
	starts []int64
	given  int
}

func newTraceWriter(dir, id string) (*traceWriter, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := openTraces(filepath.Join(dir, "traces-"+id+".jsonl.gz"))
	if err != nil {
		return nil, err
	}
	return &traceWriter{f: f, dir: dir, id: id, rows: []traceIndexRow{}}, nil
}

func (w *traceWriter) add(row traceRow, lr *loadRun) error {
	row.StartedAt, row.EndedAt = lr.mark.StartedAt, lr.mark.EndedAt
	start, err := w.f.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(w.f)
	if err = json.NewEncoder(zw).Encode(row); err == nil {
		err = zw.Close()
	}
	if err != nil {
		// on a full disk the half of a run would hold the room of the reports
		return errors.Join(err, w.f.Truncate(start))
	}
	w.rows, w.runs = append(w.rows, traceIndexRow{traceHead: row.traceHead}), append(w.runs, lr)
	w.starts = append(w.starts, start)
	return w.f.Sync()
}

// windows has no ENOSPC of its own, ERROR_DISK_FULL is 112
func diskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) ||
		runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(112))
}

// cuts the last run off the file, for good; false when there is none to cut
func (w *traceWriter) giveRun() bool {
	if w == nil || len(w.starts) == 0 {
		return false
	}
	n := len(w.starts) - 1
	if err := w.f.Truncate(w.starts[n]); err != nil {
		return false
	}
	_ = w.f.Sync()
	w.rows, w.runs, w.starts = w.rows[:n], w.runs[:n], w.starts[:n]
	w.given++
	return true
}

// the reports of a series are in memory alone, so on a full disk its traces
// give way to them, the last run first. A nil writer has none to give
func (w *traceWriter) report(stdout io.Writer, dir, base string, v any) error {
	name := filepath.Join(dir, base+".json")
	err := writeWhole(name, v)
	for diskFull(err) && w.giveRun() {
		err = writeWhole(name, v)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\nreport: %s\n", name)
	return nil
}

func writeWhole(name string, v any) error {
	files := pending{}
	defer files.drop()
	if err := files.report(name, 0o644, v); err != nil {
		return err
	}
	return files.commit()
}

// after ld.finish, which marks the runs. The index appears whole or not at all:
// half of one would have its traces refused, and without one they are read. On
// a full disk runs give way to it too, except the last one left: an index of
// nothing is worth less than a run without its load mark
func (w *traceWriter) finish(stdout io.Writer, ld *loadCtx) error {
	for i, lr := range w.runs {
		w.rows[i].loadMark = lr.mark
	}
	index := filepath.Join(w.dir, "trace-"+w.id+".json")
	err := w.writeIndex(index, ld.setup())
	for diskFull(err) && len(w.runs) > 1 && w.giveRun() {
		err = w.writeIndex(index, ld.setup())
	}
	closed := w.f.Close()
	if closed == nil {
		fmt.Fprintf(stdout, "\ntraces: %s\n", w.f.Name())
	}
	if err = errors.Join(err, closed); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\nreport: %s\n", index)
	return nil
}

func (w *traceWriter) writeIndex(index string, load *loadSetup) error {
	sum, err := fileSHA256(w.f.Name())
	if err != nil {
		return err
	}
	return writeWhole(index, traceIndex{Schema: traceIndexSchema, Traces: filepath.Base(w.f.Name()),
		SHA256: sum, Load: load, Runs: w.rows})
}

// false when the recording lacks a run or its index, which is told
func (w *traceWriter) finished(stdout, stderr io.Writer, ld *loadCtx) bool {
	err := w.finish(stdout, ld)
	if w.given > 0 {
		fmt.Fprintf(stderr, "traces: the disk is full, the last %d of the recorded runs gave way to the reports\n", w.given)
	}
	if err != nil {
		fmt.Fprintf(stderr, "traces: %v\n", err)
	}
	return err == nil && w.given == 0
}

// the hash of the c25519 suite, SHA-256, by which a file is known outside too
func sha256Of(b []byte) (string, error) {
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(p.Hash(b)), nil
}

func fileSHA256(name string) (string, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	return sha256Of(b)
}

type traceFlags struct {
	levels         string
	flows, hops    int
	repeats, first int
	duration, send time.Duration
	seed           int64
	pilot          bool
	rev, out       string
	load           *loadCtx
}

// sweep.sh gives the second when the tree is not the commit it names
func namesNoCommit(rev string) bool {
	return rev == "" || rev == "unknown" || strings.HasSuffix(rev, "-dirty")
}

func traceLevels(list string) ([]variant, error) {
	all := variantSet("paced")
	var out []variant
	for _, name := range strings.Split(list, ",") {
		name = strings.TrimSpace(name)
		named := func(v variant) bool { return v.label == name }
		i := slices.IndexFunc(all, named)
		switch {
		case i < 0:
			return nil, fmt.Errorf("-levels: %q is no level of the paced set", name)
		case slices.ContainsFunc(out, named):
			return nil, fmt.Errorf("-levels: %s given twice", name)
		}
		out = append(out, all[i])
	}
	return out, nil
}

func (f traceFlags) config(v variant, repeat int) lab.Config {
	cfg := v.cfg
	cfg.Hops, cfg.Flows, cfg.Duration, cfg.SendEvery = f.hops, f.flows, f.duration, f.send
	cfg.Suite, cfg.LinkKEM = jcrypto.SuiteC25519, link.KEMNone
	cfg.Seed = lab.Derive(f.seed, uint64(repeat))
	return cfg
}

func (f traceFlags) check() ([]variant, error) {
	switch {
	case f.flows < 2 || f.flows > traceMaxFlows:
		return nil, fmt.Errorf("-flows %d outside 2..%d", f.flows, traceMaxFlows)
	case f.hops < 2:
		return nil, fmt.Errorf("-hops %d: the traces are of flows before and after a relay, at least 2", f.hops)
	case f.repeats < 1 || f.first < 0:
		return nil, fmt.Errorf("-repeats %d from -first-repeat %d: at least one, from 0 on", f.repeats, f.first)
	case f.duration < time.Millisecond || f.send <= 0:
		return nil, fmt.Errorf("-duration %v and -send %v: at least 1ms and above 0", f.duration, f.send)
	case namesNoCommit(f.rev) && !f.pilot:
		return nil, fmt.Errorf("-rev %q names no commit, and the flow set would refuse every run; -trace-pilot records them as a pilot", f.rev)
	}
	levels, err := traceLevels(f.levels)
	if err != nil {
		return nil, err
	}
	for _, v := range levels {
		if err := lab.Validate(f.config(v, 0)); err != nil {
			return nil, err
		}
	}
	return levels, nil
}

// records and scores nothing: a figure seen here could decide which runs are
// kept
func traceCommand(f traceFlags, stdout, stderr io.Writer) int {
	levels, err := f.check()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err := f.load.start(); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	tw, err := newTraceWriter(f.out, time.Now().UTC().Format("20060102-150405"))
	if err != nil {
		fmt.Fprintf(stderr, "traces: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "%-5s %-11s %6s %8s %8s  %s\n", "run", "traffic", "repeat", "entry", "exit", "state")
	code := f.record(tw, levels, stdout, stderr)
	f.load.finish()
	if !tw.finished(stdout, stderr, f.load) {
		return 1
	}
	return code
}

func (f traceFlags) record(tw *traceWriter, levels []variant, stdout, stderr io.Writer) int {
	failed := 0
	order := 0
	for r := f.first; r < f.first+f.repeats; r++ {
		for _, l := range levelOrder(f.seed, r, len(levels)) {
			v := levels[l]
			cfg := f.config(v, r)
			lr := f.load.before(v.label)
			run, err := execute(cfg)
			f.load.after(lr)
			switch {
			case errors.Is(err, lab.ErrFlowSetup):
				fmt.Fprintf(stderr, "%s, repeat %d: %v\n", v.label, r, err)
				run = nil
				failed++
			case err != nil:
				fmt.Fprintf(stderr, "run failed: %v\n", err)
				return 1
			default:
				failed = 0
			}
			row := traceRowOf(cfg, run, netRun{}, "lan")
			row.Pilot, row.Traffic, row.Repeat, row.BaseSeed, row.Rev, row.OrderIndex = f.pilot, v.label, r, f.seed, f.rev, order
			if err := tw.add(row, lr); err != nil {
				fmt.Fprintf(stderr, "traces: %v\n", err)
				return 1
			}
			state := "clean"
			if !row.Clean {
				state = strings.Join(row.Reasons, ", ")
			}
			fmt.Fprintf(stdout, "%-5d %-11s %6d %8d %8d  %s\n", order, v.label, r, framesOf(row.Entry), framesOf(row.Exit), state)
			if failed == traceFailedSetups {
				fmt.Fprintf(stderr, "%d runs in a row without their flows set up, the recording stops\n", failed)
				return 1
			}
			order++
		}
	}
	return 0
}

func framesOf(traces [][]int64) int {
	n := 0
	for _, t := range traces {
		n += len(t)
	}
	return n
}
