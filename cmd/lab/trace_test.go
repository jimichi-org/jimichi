package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab"
)

// a run of cfg out of its seed: per flow a setup frame before the window, about
// thirty entry frames a second of which two in five leave 5 ms later among as
// many frames of others, a frame after the window, and one after the run was
// read
func noisyRun(cfg lab.Config) *lab.Run {
	start, origin := time.Now(), 100*time.Millisecond
	rng := rand.New(rand.NewSource(cfg.Seed))
	run := &lab.Run{Config: cfg, Sent: 1, Origin: origin, ReadAt: origin + cfg.Duration + time.Second}
	moment := func() time.Duration { return time.Duration(rng.Int63n(int64(cfg.Duration))) }
	trace := func(flow int, frames []time.Duration) *lab.Trace {
		slices.Sort(frames)
		all := []time.Duration{time.Duration(flow) * time.Millisecond}
		for _, f := range frames {
			all = append(all, origin+f)
		}
		return traceAt(start, append(all, origin+cfg.Duration+500*time.Millisecond, run.ReadAt+time.Duration(1+flow)*time.Millisecond)...)
	}
	for i := range cfg.Flows {
		var entry, exit []time.Duration
		for range 30 * int(cfg.Duration/time.Second) {
			e := moment()
			entry = append(entry, e)
			if rng.Intn(5) < 2 {
				exit = append(exit, e+5*time.Millisecond)
			}
			if rng.Intn(5) < 2 {
				exit = append(exit, moment())
			}
		}
		run.Entry, run.Exit = append(run.Entry, trace(i, entry)), append(run.Exit, trace(i, exit))
		run.EntryBack, run.ExitBack = append(run.EntryBack, trace(i, nil)), append(run.ExitBack, trace(i, nil))
	}
	return run
}

// noisyRun in place of Execute; the runs of failing, counted from 0, fail to
// set their flows up
func recordNoise(t *testing.T, failing ...int) *[]lab.Config {
	t.Helper()
	(&standIn{}).install(t)
	calls := &[]lab.Config{}
	execute = func(cfg lab.Config) (*lab.Run, error) {
		*calls = append(*calls, cfg)
		if slices.Contains(failing, len(*calls)-1) {
			return nil, errors.Join(lab.ErrFlowSetup, errors.New("handshake"))
		}
		return noisyRun(cfg), nil
	}
	return calls
}

// the file holds the truth of every run, those of a test too
func TestTracesAreReadByTheirOwnerAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no file modes")
	}
	recordNoise(t)
	info, err := os.Stat(recordTraces(t, 1, 1, "none"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", info.Mode().Perm())
	}
}

func readRows(t *testing.T, path string) ([]traceRow, traceFile) {
	t.Helper()
	file, err := scanTraces(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.join(path); err != nil {
		t.Fatal(err)
	}
	var rows []traceRow
	for _, ref := range file.refs {
		row, err := ref.read()
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	return rows, file
}

func only(t *testing.T, pattern string) string {
	t.Helper()
	names, err := filepath.Glob(pattern)
	if err != nil || len(names) != 1 {
		t.Fatalf("%s: %v, %v", pattern, names, err)
	}
	return names[0]
}

// the window opens at 100 ms and the run is read at 1200 ms. A frame 400 ns
// before the opening is at -0.4 us and stays before it as -1; 1.9 us after it
// is 1; 400 ns before the close at 1 s is 999999.6 us and stays inside as
// 999999; the frame on the reading is kept and the one after it is not
func TestTraceMicrosKnownAnswer(t *testing.T) {
	origin := 100 * time.Millisecond
	tr := traceAt(time.Now(), 0, origin-400, origin, origin+1900, origin+time.Second-400, origin+time.Second, 1200*time.Millisecond, 1200*time.Millisecond+1)
	got := traceMicros([]*lab.Trace{tr, traceAt(time.Now())}, origin, 1200*time.Millisecond)
	if want := [][]int64{{-100000, -1, 0, 1, 999999, 1000000, 1100000}, {}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
}

// the row holds the configuration and moments and nothing that names a circuit,
// an address or a key; a field added to it is added here
func TestTraceFieldNames(t *testing.T) {
	head := `schema pilot traffic repeat base_seed seed suite link_kem flows hops duration_us rate_us cover_us relay_period_us
relay_delay_us send_us arrivals_us net_profile rev order_index clean reasons`
	for _, c := range []struct {
		v    any
		want string
	}{
		{traceRow{}, head + " started_at ended_at entry exit entry_back exit_back"},
		{traceIndexRow{}, head + " " + strings.Join(jsonKeys(loadMark{}), " ")},
		{flowBlindRow{}, "schema run level variant entry exit"},
		{flowFitRow{}, "schema run level variant entry exit truth"},
	} {
		if got := tagKeys(reflect.TypeOf(c.v), "", map[reflect.Type]bool{}); !slices.Equal(got, strings.Fields(c.want)) {
			t.Errorf("%T: %v, want %s", c.v, got, c.want)
		}
	}
}

func TestTraceSetRecordsEveryRun(t *testing.T) {
	calls := recordNoise(t)
	status, stdout, stderr, dir := runCommand(t, "-set", "trace", "-levels", "none,both-70ms,relay-70ms", "-flows", "4", "-duration", "1s", "-repeats", "2", "-first-repeat", "3", "-seed", "670")
	if status != 0 || stderr != "" {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	if n := len(reports(t, dir)); n != 2 {
		t.Fatalf("%d files, want the traces and their index", n)
	}
	if strings.Contains(strings.ToLower(stdout), "auc") {
		t.Errorf("the set prints a score:\n%s", stdout)
	}
	path := only(t, filepath.Join(dir, "traces-*.jsonl.gz"))
	rows, file := readRows(t, path)
	names := []string{"none", "both-70ms", "relay-70ms"}
	var want []string
	for r := 3; r < 5; r++ {
		for _, l := range levelOrder(670, r, 3) {
			want = append(want, names[l])
		}
	}
	if len(rows) != 6 || len(*calls) != 6 || file.tail != 0 {
		t.Fatalf("%d rows of %d runs, %d bytes left", len(rows), len(*calls), file.tail)
	}
	for i, row := range rows {
		cfg := (*calls)[i]
		if row.Traffic != want[i] || row.Repeat != 3+i/3 || row.BaseSeed != 670 || row.Seed != lab.Derive(670, uint64(3+i/3)) || cfg.Seed != row.Seed || row.OrderIndex != i || row.Pilot || !row.Clean || row.Rev != "abc" {
			t.Errorf("run %d: %s, want %s", i, encode(t, row.traceHead), want[i])
		}
		c := traceConfig{Suite: "c25519", LinkKEM: "none", Flows: 4, Hops: 3, Duration: 1e6, Send: 200000, NetProfile: "lan"}
		if row.Traffic != "none" {
			c.RelayPeriod = 66500
		}
		if row.Traffic == "both-70ms" {
			c.Rate = 70000
		}
		if row.traceConfig != c {
			t.Errorf("run %d: %+v, want %+v", i, row.traceConfig, c)
		}
		run := noisyRun(cfg)
		for _, d := range []struct {
			got  [][]int64
			from []*lab.Trace
		}{{row.Entry, run.Entry}, {row.Exit, run.Exit}, {row.EntryBack, run.EntryBack}, {row.ExitBack, run.ExitBack}} {
			if !reflect.DeepEqual(d.got, traceMicros(d.from, run.Origin, run.ReadAt)) {
				t.Errorf("run %d: the frames are not those of the run", i)
			}
		}
		if file.refs[i].load == nil || file.refs[i].load.LoadHostStatus == "" {
			t.Errorf("run %d has no load mark", i)
		}
	}
}

func TestTraceSetDefaults(t *testing.T) {
	calls := recordNoise(t, 0, 1, 2)
	status, _, _, _ := runCommand(t, "-set", "trace")
	if status != 1 || len(*calls) != 3 {
		t.Fatalf("status %d after %d runs", status, len(*calls))
	}
	if c := (*calls)[0]; c.Flows != 128 || c.Duration != 30*time.Second || c.Hops != 3 || c.SendEvery != 200*time.Millisecond {
		t.Errorf("%+v", c)
	}
}

// a flow that is not set up costs its run and not the night; three such runs
// in a row end the set, and what was recorded stays whole
func TestTraceSetGoesOnAfterAFailedSetup(t *testing.T) {
	args := []string{"-set", "trace", "-levels", "none,relay-70ms", "-flows", "2", "-duration", "1s", "-repeats", "3"}
	for _, c := range []struct {
		failing []int
		status  int
		rows    int
	}{{[]int{1, 2, 4}, 0, 6}, {[]int{1, 2, 3}, 1, 4}} {
		recordNoise(t, c.failing...)
		status, stdout, stderr, dir := runCommand(t, args...)
		if status != c.status {
			t.Fatalf("%v: status %d, stderr %q", c.failing, status, stderr)
		}
		rows, _ := readRows(t, only(t, filepath.Join(dir, "traces-*")))
		if len(rows) != c.rows || strings.Count(stdout, "setup_failed") != 3 {
			t.Fatalf("%v: %d rows, printed\n%s", c.failing, len(rows), stdout)
		}
		for i, row := range rows {
			failed := slices.Contains(c.failing, i)
			if row.Clean == failed || failed && (!slices.Equal(row.Reasons, []string{"setup_failed"}) || len(row.Entry) != 0) {
				t.Errorf("%v: run %d is %s", c.failing, i, encode(t, row.traceHead))
			}
		}
	}

	recordNoise(t)
	noise, n := execute, 0
	execute = func(cfg lab.Config) (*lab.Run, error) {
		if n++; n == 2 {
			return nil, errors.New("no memory")
		}
		return noise(cfg)
	}
	status, _, stderr, dir := runCommand(t, args...)
	if rows, _ := readRows(t, only(t, filepath.Join(dir, "traces-*"))); status != 1 || len(rows) != 1 || !strings.Contains(stderr, "run failed: no memory") {
		t.Fatalf("status %d, %d rows, stderr %q", status, len(rows), stderr)
	}
}

func TestTraceReasonsFollowTheSummaries(t *testing.T) {
	at := func(f func(*lab.Run)) *lab.Run {
		run := syntheticRun(0, 0)
		f(run)
		return run
	}
	for _, c := range []struct {
		run  *lab.Run
		nr   netRun
		want string
	}{
		{at(func(*lab.Run) {}), netRun{}, ""},
		{at(func(r *lab.Run) { r.RelayBroken = 1 }), netRun{}, "broken"},
		{at(func(r *lab.Run) { r.BrokenFlows = 1 }), netRun{}, "broken"},
		{at(func(r *lab.Run) { r.Closures = []lab.Closure{{}, {Closed: true}} }), netRun{}, "broken"},
		{at(func(r *lab.Run) { r.RelayRefused = 1 }), netRun{}, "limited"},
		{at(func(r *lab.Run) { r.RelayTimedOut, r.RelayBroken = 1, 1 }), netRun{NetMismatch: true}, "broken limited net_mismatch"},
	} {
		row := traceRowOf(c.run.Config, c.run, c.nr, "lan")
		res, _ := analyse(c.run, "x", 100*time.Millisecond)
		res.netRun = c.nr
		if got := strings.Join(row.Reasons, " "); got != c.want || row.Clean != clean(res) {
			t.Errorf("%q, clean %v; want %q, clean %v", got, row.Clean, c.want, clean(res))
		}
	}
}

func TestTraceFlagRefusals(t *testing.T) {
	calls := recordNoise(t)
	for _, c := range []struct {
		args string
		want string
	}{
		{"-set trace -rev unknown", "names no commit"},
		{"-set trace -rev 691b983-dirty", "names no commit"},
		{"-set trace -suite c25519", "-suite is not read by the trace set"},
		{"-set trace -link-kem none", "-link-kem is not read"},
		{"-set trace -net lan", "-net is not read"},
		{"-set trace -order shuffled", "-order is not read"},
		{"-set trace -bins 10ms", "-bins is not read"},
		{"-set trace -base 0.1", "-base is not read"},
		{"-set trace -train 1", "-train is not read"},
		{"-set trace -corridor 0.2", "-corridor is not read"},
		{"-set trace -claims 1", "-claims is not read"},
		{"-set trace -traces", "-traces is not read"},
		{"-set trace -arrivals 1s", "-arrivals is not read"},
		{"-set trace -levels none,none", "none given twice"},
		{"-set trace -levels add-1x", `"add-1x" is no level of the paced set`},
		{"-set trace -flows 1", "-flows 1 outside 2..256"},
		{"-set trace -flows 257", "-flows 257 outside 2..256"},
		{"-set trace -hops 1", "-hops 1"},
		{"-set trace -repeats 0", "-repeats 0"},
		{"-set trace -first-repeat -1", "-first-repeat -1"},
		{"-set trace -duration 0s", "-duration 0s"},
		{"-set trace extra", "takes no arguments"},
		{"-set main -levels none", "-levels requires -set trace"},
		{"-set paced -first-repeat 1", "-first-repeat requires -set trace"},
		{"-set paced -trace-pilot", "-trace-pilot requires -set trace"},
		{"-set cover -traces", "-traces requires -set main, rates or paced"},
		{"-set main -flow-work x", "-flow-work requires -set flow"},
		{"-set flow -seed 1", "-seed is not read by the flow set"},
		{"-set flow -host-load x", "-host-load is not read by the flow set"},
		{"-set flow -flow-phase train", `-flow-phase "train": fit, test or score`},
		{"-set flow -flow-phase score -flow-traces a", "not -flow-traces"},
		{"-set flow -flow-phase score -flow-work artifacts/x", "needs -rev"},
		{"-set flow -flow-phase score -flow-first a", "-flow-first is read by the fit phase alone"},
		{"-set flow -flow-phase test -out x", "-out is read by the score phase alone"},
		{"-set flow -flow-phase fit -flow-work elsewhere", "want a directory under artifacts"},
		{"-set flow -flow-phase fit -flow-work artifacts/../x", "want a directory under artifacts"},
		{"-set flow -flow-phase fit -flow-work artifacts", "want a directory under artifacts"},
		{"-set flow -flow-phase fit -flow-work artifacts/x", "needs -rev"},
		{"-set flow -flow-phase fit -flow-work artifacts/x -rev a", "want a comma list of files"},
		{"-set flow -flow-phase fit -flow-work artifacts/x -rev a -flow-traces a,./a", "given twice"},
		{"-set flow -flow-phase fit -flow-work artifacts/x -rev a -flow-traces a", "needs -flow-plan"},
		{"-set trace -flow-first x", "-flow-first is not read by the trace set"},
	} {
		dir := t.TempDir()
		args := strings.Fields(c.args)
		if !slices.Contains(args, "-rev") && args[1] == "trace" {
			args = slices.Insert(args, 2, "-rev", "abc")
		}
		var out, errOut bytes.Buffer
		if args[1] != "flow" {
			args = slices.Insert(args, 2, "-out", dir)
		}
		status := command(args, &out, &errOut)
		if status != 2 || !strings.Contains(errOut.String(), c.want) {
			t.Errorf("%s: status %d, stderr %q, want %q", c.args, status, errOut.String(), c.want)
		}
		if n := len(reports(t, dir)); n != 0 {
			t.Errorf("%s: %d files", c.args, n)
		}
	}
	if len(*calls) != 0 {
		t.Errorf("%d runs", len(*calls))
	}
	dir := t.TempDir()
	if status := command(strings.Fields("-set trace -trace-pilot -rev a-dirty -levels none -flows 2 -duration 1s -out "+dir), &bytes.Buffer{}, &bytes.Buffer{}); status != 0 {
		t.Fatalf("a pilot of a dirty tree: status %d", status)
	}
	if rows, _ := readRows(t, only(t, filepath.Join(dir, "traces-*"))); len(rows) != 1 || !rows[0].Pilot || rows[0].Rev != "a-dirty" {
		t.Errorf("rows %s", encode(t, rows))
	}
}

var momentLines = regexp.MustCompile(`(?m)^ *"(started_at|ended_at|loadavg_[a-z]+|load_[a-z_]+|guest_tail_cores|first_run_guest_cores)": [^\n]*\n`)

// the reports of a set with -traces are those without it, the moments and the
// load of the runs aside, and without the flag there is no file of traces
func TestTracesLeaveTheReportsAsTheyAre(t *testing.T) {
	kinds := []string{"correlation-", "detail-", "summary-"}
	record := func(args ...string) (map[string][]byte, string) {
		recordNoise(t)
		status, _, stderr, dir := runCommand(t, append([]string{"-set", "paced", "-flows", "3", "-duration", "1s", "-seed", "5", "-load-quiet", "0s"}, args...)...)
		if status != 0 {
			t.Fatalf("status %d, stderr %q", status, stderr)
		}
		out := map[string][]byte{}
		for _, k := range kinds {
			b, err := os.ReadFile(only(t, filepath.Join(dir, k+"*")))
			if err != nil {
				t.Fatal(err)
			}
			out[k] = momentLines.ReplaceAll(b, nil)
		}
		return out, dir
	}
	plain, dir := record()
	if n := len(reports(t, dir)); n != 3 {
		t.Errorf("%d files without -traces", n)
	}
	with, dir := record("-traces")
	for _, k := range kinds {
		if !bytes.Equal(plain[k], with[k]) {
			t.Errorf("%s differs under -traces", k)
		}
	}
	rows, _ := readRows(t, only(t, filepath.Join(dir, "traces-*")))
	results := readNetReport[[]result](t, dir, "correlation-")
	if len(rows) != 8 || len(results) != 8 {
		t.Fatalf("%d rows, %d results", len(rows), len(results))
	}
	for i, r := range results {
		if rows[i].Traffic != r.Traffic || rows[i].Seed != r.Seed || rows[i].OrderIndex != r.OrderIndex || rows[i].StartedAt != r.StartedAt || rows[i].EndedAt != r.EndedAt {
			t.Errorf("run %d: %s against %s", i, encode(t, rows[i].traceHead), r.Traffic)
		}
	}
}

// a disk that takes the first runs whole, half of the next one and no more
type fullDisk struct {
	*os.File
	runs int
}

func (d *fullDisk) Sync() error {
	d.runs--
	return d.File.Sync()
}

func (d *fullDisk) Write(b []byte) (int, error) {
	if d.runs > 0 {
		return d.File.Write(b)
	}
	n, _ := d.File.Write(b[:len(b)/2])
	return n, errors.New("no space left")
}

// the reports of a series are in memory until it ends: traces that cannot be
// written end with their last whole run and cost the series its exit code alone
func TestSeriesOutlivesItsTraces(t *testing.T) {
	open := openTraces
	t.Cleanup(func() { openTraces = open })
	openTraces = func(name string) (traceSink, error) {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		return &fullDisk{f, 1}, err
	}
	calls := recordNoise(t)
	status, _, stderr, dir := runCommand(t, "-set", "paced", "-flows", "3", "-duration", "1s", "-traces")
	if status != 1 || strings.Count(stderr, "no space left") != 1 || !strings.Contains(stderr, "the runs from 1 on go without them") {
		t.Errorf("status %d, stderr %q", status, stderr)
	}
	results := readNetReport[[]result](t, dir, "correlation-")
	if len(*calls) != 8 || len(results) != 8 || len(readNetReport[[]detail](t, dir, "detail-")) != 8 || len(readNetReport[[]summary](t, dir, "summary-")) != 8 {
		t.Errorf("%d runs, %d results", len(*calls), len(results))
	}
	rows, file := readRows(t, only(t, filepath.Join(dir, "traces-*")))
	if len(rows) != 1 || file.tail != 0 || file.refs[0].load == nil || rows[0].Seed != results[0].Seed {
		t.Errorf("%d rows, %d bytes left", len(rows), file.tail)
	}
}

// a disk of size bytes for every file of dir, those of the reports too
type smallDisk struct {
	dir  string
	size int64
}

type diskFile struct {
	*os.File
	disk smallDisk
}

func (d smallDisk) used() int64 {
	var n int64
	names, _ := filepath.Glob(filepath.Join(d.dir, "*"))
	for _, name := range names {
		if f, err := os.Open(name); err == nil {
			if st, err := f.Stat(); err == nil {
				n += st.Size()
			}
			f.Close()
		}
	}
	return n
}

func (f *diskFile) Write(b []byte) (int, error) {
	room := max(f.disk.size-f.disk.used(), 0)
	if int64(len(b)) <= room {
		return f.File.Write(b)
	}
	n, _ := f.File.Write(b[:room])
	return n, syscall.ENOSPC
}

func (d smallDisk) install(t *testing.T) {
	open, create := openTraces, createTemp
	t.Cleanup(func() { openTraces, createTemp = open, create })
	openTraces = func(name string) (traceSink, error) {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		return &diskFile{f, d}, err
	}
	createTemp = func(dir string) (tempFile, error) {
		f, err := os.CreateTemp(dir, ".tmp-*")
		return &diskFile{f, d}, err
	}
}

// n runs of noise recorded into dir, the index not written yet
func recordedRuns(t *testing.T, dir string, n int) *traceWriter {
	t.Helper()
	tw, err := newTraceWriter(dir, "x")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tw.f.Close() })
	at := stamp(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	for r := range n {
		cfg := lab.Config{Flows: 4, Hops: 3, Duration: time.Second, Seed: lab.Derive(5, uint64(r))}
		row := traceRowOf(cfg, noisyRun(cfg), netRun{}, "lan")
		row.Traffic, row.Repeat, row.BaseSeed, row.Rev, row.OrderIndex = "none", r, 5, "abc", r
		if err := tw.add(row, &loadRun{mark: loadMark{StartedAt: at, EndedAt: at, LoadHostStatus: "none"}}); err != nil {
			t.Fatal(err)
		}
	}
	return tw
}

func fileSize(t *testing.T, name string) int64 {
	t.Helper()
	st, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}

// eight runs, two reports and the index on one disk. Whatever it holds of the
// reports alone it holds with the traces, which lose their last runs and no
// more of them than it takes: k runs stay when they, their index and the
// reports fit and k + 1 do not. The index is that of the runs left, and join
// takes it; the last run stays without one rather than go
func TestTracesGiveWayToTheReports(t *testing.T) {
	const runs = 8
	whole := t.TempDir()
	tw := recordedRuns(t, whole, runs)
	starts := append(slices.Clone(tw.starts), fileSize(t, tw.f.Name()))
	if err := tw.finish(io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	all, _ := readRows(t, filepath.Join(whole, "traces-x.jsonl.gz"))
	jsonSize := func(v any) int64 {
		var b bytes.Buffer
		if err := encodeReport(&b, v); err != nil {
			t.Fatal(err)
		}
		return int64(b.Len())
	}
	index := func(k int) int64 {
		return jsonSize(traceIndex{Schema: traceIndexSchema, Traces: "traces-x.jsonl.gz", SHA256: strings.Repeat("0", 64), Runs: tw.rows[:k]})
	}
	if got := fileSize(t, filepath.Join(whole, "trace-x.json")); got != index(runs) {
		t.Fatalf("the index takes %d bytes, computed %d", got, index(runs))
	}
	detail, summary := strings.Repeat("d", int(starts[runs])), strings.Repeat("s", 1000)
	both := jsonSize(detail) + jsonSize(summary)

	for _, c := range []struct {
		name    string
		size    int64
		left    int
		detail  bool
		indexed bool
	}{
		{"room for everything", both + starts[runs] + index(runs), 8, true, true},
		{"a byte short of the index", both + starts[runs] + index(runs) - 1, 7, true, true},
		{"room for five runs and their index", both + starts[5] + index(5), 5, true, true},
		{"room for one run and not its index", both + starts[1] + index(1) - 1, 1, true, false},
		{"room for the reports and an empty index", both + index(0), 0, true, true},
		{"room for the reports alone", both, 0, true, false},
		{"no room for the larger report", jsonSize(detail) - 1, 0, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			// the runs are on the disk before the rest of it is taken
			tw := recordedRuns(t, dir, runs)
			smallDisk{dir, c.size}.install(t)
			if err := tw.report(io.Discard, dir, "detail", detail); (err == nil) != c.detail || err != nil && !diskFull(err) {
				t.Errorf("the larger report: %v", err)
			}
			if err := tw.report(io.Discard, dir, "summary", summary); err != nil {
				t.Errorf("the smaller report: %v", err)
			}
			var out bytes.Buffer
			done := tw.finished(io.Discard, &out, nil)
			stderr := out.String()
			gave, noIndex := strings.Contains(stderr, "gave way to the reports"), strings.Contains(stderr, syscall.ENOSPC.Error())
			if done != (c.left == runs) || gave != (c.left < runs) || noIndex == c.indexed {
				t.Errorf("finished %v, stderr %q", done, stderr)
			}
			want := []string{"summary.json", "traces-x.jsonl.gz"}
			if c.detail {
				want = append(want, "detail.json")
			}
			if c.indexed {
				want = append(want, "trace-x.json")
			}
			slices.Sort(want)
			if names := reports(t, dir); !slices.Equal(names, want) {
				t.Errorf("files %v, want %v", names, want)
			}
			rows, file := readRows(t, filepath.Join(dir, "traces-x.jsonl.gz"))
			if len(rows) != c.left || file.tail != 0 {
				t.Fatalf("%d runs left, want %d, %d bytes after them", len(rows), c.left, file.tail)
			}
			for i := range rows {
				if !reflect.DeepEqual(rows[i], all[i]) || (file.refs[i].load != nil) != c.indexed {
					t.Errorf("run %d is not the one recorded, or its mark is wrong", i)
				}
			}
		})
	}
}

// the same through the commands: the series keeps its reports and says what it
// lost, and the trace set, which has none, gives its last run for the index
func TestCommandsOnASmallDisk(t *testing.T) {
	record := func(size int64, args ...string) (int, string, string) {
		recordNoise(t)
		dir := t.TempDir()
		smallDisk{dir, size}.install(t)
		var out, errOut bytes.Buffer
		status := command(append(args, "-seed", "5", "-duration", "1s", "-rev", "abc", "-out", dir), &out, &errOut)
		return status, errOut.String(), dir
	}
	series := []string{"-set", "paced", "-flows", "3", "-load-quiet", "0s"}
	traced := append(slices.Clone(series), "-traces")
	status, stderr, full := record(1<<30, traced...)
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	var results int64
	for _, k := range []string{"detail-*", "correlation-*", "summary-*"} {
		results += fileSize(t, only(t, filepath.Join(full, k)))
	}
	size := results + fileSize(t, only(t, filepath.Join(full, "traces-*")))/2
	if status, stderr, _ := record(size, series...); status != 0 {
		t.Errorf("without -traces: status %d, stderr %q", status, stderr)
	}
	status, stderr, dir := record(size, traced...)
	if status != 1 || !strings.Contains(stderr, "gave way to the reports") {
		t.Errorf("status %d, stderr %q", status, stderr)
	}
	if len(readNetReport[[]result](t, dir, "correlation-")) != 8 || len(readNetReport[[]detail](t, dir, "detail-")) != 8 || len(readNetReport[[]summary](t, dir, "summary-")) != 8 {
		t.Error("a report lacks rows")
	}
	if rows, _ := readRows(t, only(t, filepath.Join(dir, "traces-*"))); len(rows) == 0 || len(rows) >= 8 {
		t.Errorf("%d runs left of 8", len(rows))
	}

	set := []string{"-set", "trace", "-flows", "64", "-levels", "none,relay-70ms", "-repeats", "2"}
	status, stderr, full = record(1<<30, set...)
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	status, stderr, dir = record(fileSize(t, only(t, filepath.Join(full, "traces-*")))+100, set...)
	if status != 1 || !strings.Contains(stderr, "the last 1 of the recorded runs gave way") {
		t.Errorf("the trace set: status %d, stderr %q", status, stderr)
	}
	if rows, file := readRows(t, only(t, filepath.Join(dir, "traces-*"))); len(rows) != 3 || file.refs[2].load == nil {
		t.Errorf("the trace set: %d runs left, want 3 with their marks", len(rows))
	}
}

type modeless struct{ *os.File }

func (modeless) Chmod(os.FileMode) error { return syscall.EPERM }

// a mount that refuses modes costs a series nothing, and the truth of a flow
// export, which no one else may read, is not written on it
func TestOnlyPrivateFilesNeedTheirMode(t *testing.T) {
	recordNoise(t)
	flowStand(t, flowTestPlan())
	fit, choose := recordTraces(t, 671, 2, fourLevels), recordTraces(t, 672, 2, fourLevels)
	create := createTemp
	t.Cleanup(func() { createTemp = create })
	createTemp = func(dir string) (tempFile, error) {
		f, err := os.CreateTemp(dir, ".tmp-*")
		return modeless{f}, err
	}
	status, _, stderr, dir := runCommand(t, "-set", "paced", "-flows", "3", "-duration", "1s", "-traces")
	if status != 0 || len(readNetReport[[]result](t, dir, "correlation-")) != 8 || len(reports(t, dir)) != 5 {
		t.Errorf("status %d, stderr %q, files %v", status, stderr, reports(t, dir))
	}
	if rows, file := readRows(t, only(t, filepath.Join(dir, "traces-*"))); len(rows) != 8 || file.refs[0].load == nil {
		t.Errorf("%d runs of 8", len(rows))
	}
	const work = "artifacts/w"
	if status, stderr := flowPhase("fit", work, []string{fit, choose}); status != 1 || !strings.Contains(stderr, syscall.EPERM.Error()) {
		t.Errorf("the export: status %d, stderr %q", status, stderr)
	}
	for _, part := range []string{"/shared/*", "/private/*", "/shared/.tmp-*", "/private/.tmp-*"} {
		if left, err := filepath.Glob(work + part); err != nil || len(left) != 0 {
			t.Errorf("the export left %v", left)
		}
	}
}

// a failure that no room would mend costs the recorded runs nothing
func TestOnlyAFullDiskTakesTheTraces(t *testing.T) {
	recordNoise(t)
	create := createTemp
	t.Cleanup(func() { createTemp = create })
	createTemp = func(string) (tempFile, error) { return nil, os.ErrPermission }
	status, _, stderr, dir := runCommand(t, "-set", "paced", "-flows", "3", "-duration", "1s", "-traces")
	if status != 1 || strings.Contains(stderr, "gave way") {
		t.Errorf("status %d, stderr %q", status, stderr)
	}
	if rows, _ := readRows(t, only(t, filepath.Join(dir, "traces-*"))); len(rows) != 8 {
		t.Errorf("%d runs left of 8", len(rows))
	}
}

// an index that fell while it was written is not there at all, and the traces
// read as those of a recording that was cut short. NaN has no JSON, so the
// report fails after its file is open, as on a full disk
func TestIndexIsWholeOrAbsent(t *testing.T) {
	recordNoise(t)
	dir := t.TempDir()
	tw, err := newTraceWriter(dir, "x")
	if err != nil {
		t.Fatal(err)
	}
	cfg := lab.Config{Flows: 2, Hops: 3, Duration: time.Second, Seed: lab.Derive(5, 0)}
	row := traceRowOf(cfg, noisyRun(cfg), netRun{}, "lan")
	row.Traffic, row.BaseSeed, row.Rev = "none", 5, "abc"
	nan := math.NaN()
	now := stamp(time.Now())
	if err := tw.add(row, &loadRun{mark: loadMark{StartedAt: now, EndedAt: now, LoadGuest: &nan}}); err != nil {
		t.Fatal(err)
	}
	if err := tw.finish(io.Discard, nil); err == nil || !strings.Contains(err.Error(), "NaN") {
		t.Fatalf("the index was written: %v", err)
	}
	if names, _ := os.ReadDir(dir); len(names) != 1 {
		t.Errorf("%d files, want the traces alone", len(names))
	}
	if rows, file := readRows(t, filepath.Join(dir, "traces-x.jsonl.gz")); len(rows) != 1 || file.refs[0].load != nil {
		t.Errorf("%d rows", len(rows))
	}
}

func TestTracesUnderAProfile(t *testing.T) {
	(&standIn{failRun: 2}).install(t)
	status, _, stderr, dir := runCommand(t, "-set", "paced", "-flows", "2", "-duration", "1s", "-net", "wan30", "-traces")
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	rows, _ := readRows(t, only(t, filepath.Join(dir, "traces-*")))
	if len(rows) != 8 || rows[0].NetProfile != "wan30" || !slices.Equal(rows[1].Reasons, []string{"setup_failed"}) || rows[1].Traffic != "fixed-70ms" || rows[1].Flows != 2 {
		t.Fatalf("rows %s", encode(t, rows))
	}
}

func noisyFile(t *testing.T) (string, []byte, traceFile) {
	t.Helper()
	recordNoise(t)
	status, _, stderr, dir := runCommand(t, "-set", "trace", "-levels", "none,relay-70ms", "-flows", "2", "-duration", "1s", "-repeats", "2")
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	path := only(t, filepath.Join(dir, "traces-*"))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, file := readRows(t, path)
	return path, b, file
}

func writeBeside(t *testing.T, path string, b []byte) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), filepath.Base(path))
	putFile(t, out, string(b))
	return out
}

// a recording that fell in its last run keeps the others, and bytes gone from
// the middle or a file its index does not know are refused
func TestCutTraces(t *testing.T) {
	path, whole, file := noisyFile(t)
	index := only(t, filepath.Join(filepath.Dir(path), "trace-*.json"))
	last, second := int(file.refs[3].offset), int(file.refs[1].offset)
	put := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, at := range []int{last + 1, last + 9, last + 10, last + 200, len(whole) - 1} {
		put(whole[:at])
		got, err := scanTraces(path)
		if err != nil || len(got.refs) != 3 || got.tail != int64(at-last) {
			t.Errorf("cut at %d: %d runs, %d bytes left, %v; want 3 and %d", at, len(got.refs), got.tail, err, at-last)
		}
		if err := got.join(path); err == nil || !strings.Contains(err.Error(), "its index has") {
			t.Errorf("cut at %d beside a whole index: %v", at, err)
		}
	}
	// as many runs, one frame of them moved by a microsecond
	moved := rewriteTraces(t, writeBeside(t, path, whole), func(i int, r *traceRow) {
		if i == 1 {
			r.Entry[0][0]--
		}
	})
	put(getFile(t, moved))
	if got, err := scanTraces(path); err != nil || len(got.refs) != 4 {
		t.Fatalf("a frame moved: %d runs, %v", len(got.refs), err)
	} else if err := got.join(path); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Errorf("a frame moved: %v", err)
	}
	if err := os.Remove(index); err != nil {
		t.Fatal(err)
	}
	put(whole[:last])
	if got, err := scanTraces(path); err != nil || len(got.refs) != 3 || got.tail != 0 || got.join(path) != nil || got.refs[0].load != nil {
		t.Errorf("cut between two runs: %d runs, %d bytes left, %v", len(got.refs), got.tail, err)
	}
	for _, gone := range []int{1, 100} {
		put(slices.Concat(whole[:second+50], whole[second+50+gone:]))
		if _, err := scanTraces(path); err == nil || !strings.Contains(err.Error(), "run 1 is damaged") {
			t.Errorf("%d bytes gone from the middle: %v", gone, err)
		}
	}
	// a whole run gone leaves its place in the order empty
	put(slices.Concat(whole[:second], whole[file.refs[2].offset:]))
	if _, err := scanTraces(path); err == nil || !strings.Contains(err.Error(), "order index") {
		t.Errorf("a run gone from the middle: %v", err)
	}
}

func TestTraceReaderIsStrict(t *testing.T) {
	path, _, file := noisyFile(t)
	good, err := file.refs[0].read()
	if err != nil {
		t.Fatal(err)
	}
	line := encode(t, good)
	change := func(f func(*traceRow)) string {
		var row traceRow
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatal(err)
		}
		f(&row)
		return encode(t, row)
	}
	for _, c := range []struct{ name, line, want string }{
		{"as written", line, ""},
		{"an unknown field", strings.Replace(line, `{"schema"`, `{"circuit":1,"schema"`, 1), "circuit"},
		{"two values", line + "{}", "data after"},
		{"another schema", change(func(r *traceRow) { r.Schema = "trace-v2" }), "schema"},
		{"back in time", change(func(r *traceRow) { r.Exit[1][2] = r.Exit[1][1] - 1 }), "exit of flow 1 goes back in time"},
		{"a flow missing", change(func(r *traceRow) { r.EntryBack = r.EntryBack[:1] }), "entry_back holds 1"},
		{"another seed", change(func(r *traceRow) { r.Seed++ }), "seed"},
		{"clean with a reason", change(func(r *traceRow) { r.Reasons = []string{"broken"} }), "clean true"},
		{"an unknown reason", change(func(r *traceRow) { r.Clean, r.Reasons = false, []string{"late"} }), "late"},
		{"frames without flows", change(func(r *traceRow) { r.Clean, r.Reasons = false, []string{"setup_failed"} }), "want 0"},
		{"ended before its start", change(func(r *traceRow) { r.EndedAt = "2020-01-01T00:00:00Z" }), "before its start"},
		{"NaN", strings.Replace(line, `"flows":2`, `"flows":NaN`, 1), "invalid"},
	} {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		_, _ = zw.Write([]byte(c.line))
		_ = zw.Close()
		if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := scanTraces(path)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}
