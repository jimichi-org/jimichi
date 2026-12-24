package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

const (
	testFlows = 4
	testBin   = 10 * time.Millisecond
)

func testPlanOf(levels ...string) flowPlan {
	p := flowPlan{Schema: flowPlanSchema, Levels: map[string]traceConfig{}, Parts: []flowPart{
		{"fit", 671, 0, 2, levels}, {"choose", 672, 0, 1, levels}, {"test", 673, 0, 2, levels},
	}}
	f := traceFlags{flows: testFlows, hops: 3, duration: time.Second, send: 200 * time.Millisecond}
	for _, v := range variantSet("paced") {
		if slices.Contains(levels, v.label) {
			p.Levels[v.label] = traceConfigOf(f.config(v, 0), "lan")
		}
	}
	return p
}

// a directory of its own as the working one, with the plan in plan.json
func flowStand(t *testing.T, plan flowPlan) {
	t.Helper()
	t.Chdir(t.TempDir())
	putFile(t, "plan.json", encode(t, plan))
}

func putFile(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func getFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// records runs of noise and gives the file of their traces
func recordTraces(t *testing.T, seed, repeats int, levels string, more ...string) string {
	t.Helper()
	dir := t.TempDir()
	args := append([]string{"-set", "trace", "-out", dir, "-rev", "abc", "-load-quiet", "0s", "-levels", levels, "-seed", strconv.Itoa(seed),
		"-repeats", strconv.Itoa(repeats), "-flows", strconv.Itoa(testFlows), "-duration", "1s"}, more...)
	var stderr bytes.Buffer
	if status := command(args, io.Discard, &stderr); status != 0 {
		t.Fatalf("%v: status %d, stderr %q", args, status, stderr.String())
	}
	return only(t, filepath.Join(dir, "traces-*"))
}

func flowPhase(phase, work string, traces []string, more ...string) (int, string) {
	var stderr bytes.Buffer
	status := command(append([]string{"-set", "flow", "-rev", "abc", "-flow-plan", "plan.json", "-flow-phase", phase, "-flow-work", work,
		"-flow-traces", strings.Join(traces, ",")}, more...), io.Discard, &stderr)
	return status, stderr.String()
}

func mustPhase(t *testing.T, phase, work string, traces ...string) {
	t.Helper()
	if status, stderr := flowPhase(phase, work, traces); status != 0 {
		t.Fatalf("%s: status %d, stderr %q", phase, status, stderr)
	}
}

func readLines[T any](t *testing.T, name string) []T {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(getFile(t, name)))
	if err != nil {
		t.Fatal(err)
	}
	var out []T
	sc := bufio.NewScanner(zr)
	sc.Buffer(nil, 1<<24)
	for sc.Scan() {
		var v T
		if err := decodeStrict(sc.Bytes(), &v); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// the training in place of the real one: weights that weigh nothing, and the
// record that they were chosen on this plan and these exports
func freezeAt(t *testing.T, shared string, at time.Time, levels ...string) flowFrozen {
	t.Helper()
	z := flowFrozen{Schema: flowFrozenSchema, Weights: map[string]string{}, Losses: map[string]*float64{}, Threads: 1, Frozen: stamp(at)}
	for _, l := range levels {
		name := l + "-real-counts-1.npz"
		putFile(t, filepath.Join(shared, "weights", name), "weights of "+l)
		z.Weights[name] = sha([]byte("weights of " + l))
		z.Losses[name] = fp(0.5)
		z.Chosen = append(z.Chosen, flowChosen{l, "real", name})
	}
	for name, sum := range map[string]*string{"plan.json": &z.Plan, "fit.jsonl.gz": &z.Fit, "choose.jsonl.gz": &z.Choose} {
		*sum = sha(getFile(t, filepath.Join(shared, name)))
	}
	putFile(t, filepath.Join(shared, "frozen.json"), encode(t, z))
	return z
}

type scoreRow struct {
	Run    string      `json:"run"`
	Scores [][]float64 `json:"scores"`
}

func binned(traces [][]int64) [][]float64 {
	out := make([][]float64, len(traces))
	for i, frames := range traces {
		events := make([]time.Duration, len(frames))
		for k, us := range frames {
			events[k] = time.Duration(us) * time.Microsecond
		}
		out[i] = metrics.Bin(events, time.Second, testBin)
	}
	return out
}

// the attacker in place of the network, given the shared directory and nothing
// else: the correlation of the counts, which is a network of unit filters with
// its weight on lag 0
func scoreBlind(t *testing.T, shared string) {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	enc := json.NewEncoder(zw)
	for _, run := range readLines[flowBlindRow](t, filepath.Join(shared, "test.jsonl.gz")) {
		m := make([][]float64, len(run.Entry))
		for i := range m {
			m[i] = make([]float64, len(run.Exit))
		}
		for _, s := range metrics.ScorePairs(binned(run.Entry), binned(run.Exit), nil) {
			m[s.Entry][s.Exit] = s.Value
		}
		if err := enc.Encode(scoreRow{run.Run, m}); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	putFile(t, filepath.Join(shared, "scores.jsonl.gz"), b.String())
}

// from the recording to the figure, the truth lying in private/ before the
// attacker scores: he gets a copy of shared/ alone, and his matrices with the
// truth give the AUC, to the bit, that ScorePairs gives on the runs as they
// were recorded. The runs are noise with two frames in five forwarded, so the
// AUC is neither 0.5 nor 1 throughout, and reading a matrix without the truth
// gives another one
func TestFlowPathWithTheTruthWritten(t *testing.T) {
	recordNoise(t)
	levels := []string{"none", "relay-70ms"}
	flowStand(t, testPlanOf(levels...))
	const work = "artifacts/flow/work"
	shared, private := filepath.Join(work, "shared"), filepath.Join(work, "private")
	mustPhase(t, "fit", work, recordTraces(t, 671, 2, "none,relay-70ms"), recordTraces(t, 672, 1, "none,relay-70ms"))
	freezeAt(t, shared, time.Now(), levels...)
	time.Sleep(20 * time.Millisecond)
	tests := recordTraces(t, 673, 2, "none,relay-70ms")
	mustPhase(t, "test", work, tests)
	if _, err := os.Stat(filepath.Join(private, "truth.json")); err != nil {
		t.Fatal(err)
	}

	box := t.TempDir()
	if err := os.CopyFS(box, os.DirFS(shared)); err != nil {
		t.Fatal(err)
	}
	scoreBlind(t, box)
	putFile(t, filepath.Join(shared, "scores.jsonl.gz"), string(getFile(t, filepath.Join(box, "scores.jsonl.gz"))))

	truth, err := flowWork{shared: shared, private: private}.readTruth(partTest)
	if err != nil {
		t.Fatal(err)
	}
	recorded := map[flowRunKey]traceRow{}
	rows, _ := readRows(t, tests)
	for _, r := range rows {
		recorded[flowRunKey{r.Traffic, r.BaseSeed, r.Repeat}] = r
	}
	named := map[string]flowTruthRow{}
	for _, r := range truth.Runs {
		named[r.Run] = r
	}
	scores := readLines[scoreRow](t, filepath.Join(shared, "scores.jsonl.gz"))
	if len(scores) != 4 || len(named) != 4 || len(recorded) != 4 {
		t.Fatalf("%d matrices of %d runs, %d recorded; want 4", len(scores), len(named), len(recorded))
	}
	moved, blindly := false, false
	for _, s := range scores {
		r := named[s.Run]
		of := func(partner func(int) int) float64 {
			var out []metrics.Score
			for i := range s.Scores {
				for j, v := range s.Scores[i] {
					out = append(out, metrics.Score{Entry: i, Exit: j, Value: v, True: partner(i) == j})
				}
			}
			return metrics.AUC(out)
		}
		row := recorded[flowRunKey{r.Level, r.BaseSeed, r.Repeat}]
		same := func(i int) int { return i }
		identity := map[int]int{0: 0, 1: 1, 2: 2, 3: 3}
		want := metrics.AUC(metrics.ScorePairs(binned(row.Entry), binned(row.Exit), identity))
		got := of(func(i int) int { return r.Truth[i] })
		if got != want {
			t.Errorf("%s, %s of repeat %d: AUC %v, the recorded run gives %v", s.Run, r.Level, r.Repeat, got, want)
		}
		moved = moved || !slices.Equal(r.Truth, []int{0, 1, 2, 3})
		blindly = blindly || of(same) != want
	}
	if !moved || !blindly {
		t.Errorf("exits moved %v, the truth needed %v", moved, blindly)
	}
}

// an export of the test that fell between its two renames left the truth
// alone; the next one comes to the same bytes and goes through, and one of
// other traces does not
func TestFlowTestAfterAFall(t *testing.T) {
	recordNoise(t)
	flowStand(t, testPlanOf("none"))
	const work = "artifacts/w"
	shared, truth := work+"/shared", work+"/private/truth.json"
	fit, choose := recordTraces(t, 671, 2, "none"), recordTraces(t, 672, 1, "none")
	mustPhase(t, "fit", work, fit, choose)
	freezeAt(t, shared, time.Now(), "none")
	time.Sleep(20 * time.Millisecond)
	one, two, other := recordTraces(t, 673, 1, "none"), recordTraces(t, 673, 1, "none", "-first-repeat", "1"), recordTraces(t, 673, 2, "none")
	mustPhase(t, "test", work, one, two)
	blind, secret := getFile(t, shared+"/test.jsonl.gz"), getFile(t, truth)
	if status, stderr := flowPhase("test", work, []string{one, two}); status != 1 || !strings.Contains(stderr, "is there already") {
		t.Fatalf("a second export: status %d, stderr %q", status, stderr)
	}
	if err := os.Remove(shared + "/test.jsonl.gz"); err != nil {
		t.Fatal(err)
	}
	if status, stderr := flowPhase("test", work, []string{other}); status != 1 || !strings.Contains(stderr, "left by an export of other traces") {
		t.Errorf("other traces: status %d, stderr %q", status, stderr)
	}
	// the order the files are named in changes nothing either
	mustPhase(t, "test", work, two, one)
	if !bytes.Equal(getFile(t, shared+"/test.jsonl.gz"), blind) || !bytes.Equal(getFile(t, truth), secret) {
		t.Error("the second export came to other bytes")
	}
	left, err := filepath.Glob(work + "/*/.tmp-*")
	if err != nil || len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if status, stderr := flowPhase("fit", work, []string{fit, choose}); status != 1 || !strings.Contains(stderr, "is there already") {
		t.Errorf("a second fit: status %d, stderr %q", status, stderr)
	}
}

// what the shared directory tells: the plan byte for byte, runs by names whose
// order is not that of the repeats, exits out of order, and in the test
// neither truth nor repeat, seed or moment
func TestFlowExportKeepsTheTruthApart(t *testing.T) {
	recordNoise(t)
	plan := testPlanOf("none", "fixed-70ms")
	plan.Parts[0].Repeats, plan.Parts[2].Repeats = 6, 6
	flowStand(t, plan)
	const work = "artifacts/w"
	levels := "none,fixed-70ms"
	mustPhase(t, "fit", work, recordTraces(t, 671, 6, levels), recordTraces(t, 672, 1, levels))
	if !bytes.Equal(getFile(t, work+"/shared/plan.json"), getFile(t, "plan.json")) {
		t.Error("the plan changed on the way")
	}
	freezeAt(t, work+"/shared", time.Now(), "none", "fixed-70ms")
	time.Sleep(20 * time.Millisecond)
	tests := recordTraces(t, 673, 6, levels)
	mustPhase(t, "test", work, tests)

	fits := readLines[flowFitRow](t, work+"/shared/fit.jsonl.gz")
	blind := readLines[flowBlindRow](t, work+"/shared/test.jsonl.gz")
	truth, err := flowWork{shared: work + "/shared", private: work + "/private"}.readTruth(partTest)
	if err != nil {
		t.Fatal(err)
	}
	if len(fits) != 12 || len(blind) != 12 || len(truth.Runs) != 12 || len(readLines[flowFitRow](t, work+"/shared/choose.jsonl.gz")) != 2 {
		t.Fatalf("%d runs to fit, %d to test, %d in the truth", len(fits), len(blind), len(truth.Runs))
	}
	var repeats []int
	rows, _ := readRows(t, tests)
	for i, b := range blind {
		r := truth.Runs[i]
		if b.Schema != "flow-blind-v1" || b.Run != r.Run || b.Level != r.Level || b.Variant != "real" {
			t.Errorf("line %d: %s %s, the truth has %s %s", i, b.Run, b.Level, r.Run, r.Level)
		}
		repeats = append(repeats, r.Repeat)
		row := rows[slices.IndexFunc(rows, func(x traceRow) bool { return x.Traffic == r.Level && x.Repeat == r.Repeat })]
		if r.Seed != row.Seed || r.StartedAt != row.StartedAt || r.Load == nil {
			t.Errorf("%s: %s", r.Run, encode(t, r))
		}
		for flow, place := range r.Truth {
			if !reflect.DeepEqual(b.Entry[flow], row.readable(row.Entry[flow])) || !reflect.DeepEqual(b.Exit[place], row.readable(row.Exit[flow])) {
				t.Errorf("%s: flow %d and the exit at %d are not one flow", r.Run, flow, place)
			}
		}
		for _, frames := range slices.Concat(b.Entry, b.Exit) {
			if len(frames) == 0 || frames[0] < 0 || frames[len(frames)-1] >= 1e6 {
				t.Errorf("%s holds frames outside the window: %v", r.Run, frames)
			}
		}
	}
	if slices.IsSorted(repeats) {
		t.Errorf("the names follow the repeats: %v", repeats)
	}
	for _, r := range fits {
		sorted := slices.Sorted(slices.Values(r.Truth))
		if r.Schema != "flow-fit-v1" || !slices.Equal(sorted, []int{0, 1, 2, 3}) {
			t.Errorf("%s: truth %v", r.Run, r.Truth)
		}
	}
	names, err := filepath.Glob(work + "/shared/*")
	if err != nil {
		t.Fatal(err)
	}
	for i := range names {
		names[i] = filepath.Base(names[i])
	}
	if !slices.Equal(names, []string{"choose.jsonl.gz", "fit.jsonl.gz", "frozen.json", "plan.json", "test.jsonl.gz", "weights"}) {
		t.Errorf("shared holds %v", names)
	}
}

// the levels of a repeat have one schedule, so the runs of a repeat are found by
// their entries; each has a permutation of its own all the same, and that of
// one run names no pairs of another. Two unrelated permutations of 32 exits
// agree at one place on average, and at 12 or more with a chance near 1/12!
func TestFlowLevelsShareNoPermutation(t *testing.T) {
	recordNoise(t)
	plan := testPlanOf("none", "relay-70ms", "both-70ms")
	for l, c := range plan.Levels {
		c.Flows = 32
		plan.Levels[l] = c
	}
	flowStand(t, plan)
	const work, levels = "artifacts/w", "none,relay-70ms,both-70ms"
	mustPhase(t, "fit", work, recordTraces(t, 671, 2, levels, "-flows", "32"), recordTraces(t, 672, 1, levels, "-flows", "32"))
	fits := readLines[flowFitRow](t, work+"/shared/fit.jsonl.gz")
	pairs := 0
	for i, a := range fits {
		for _, b := range fits[:i] {
			// readable cuts the levels with clocks later, the frames before are one
			if a.Entry[0][0] != b.Entry[0][0] {
				continue
			}
			pairs++
			same := 0
			for flow := range a.Truth {
				if a.Truth[flow] == b.Truth[flow] {
					same++
				}
			}
			if same >= 12 {
				t.Errorf("%s at %s and %s at %s: %d of 32 exits at one place", a.Run, a.Level, b.Run, b.Level, same)
			}
		}
	}
	if pairs != 6 {
		t.Errorf("%d pairs of runs with one schedule, want 3 in each of 2 repeats", pairs)
	}
}

// a level with no clean run leaves nothing to choose its model on, which stops
// the export; in the test the other level goes on and the count is printed
func TestFlowLevelWithoutACleanRun(t *testing.T) {
	recordNoise(t)
	levels := []string{"none", "relay-70ms"}
	flowStand(t, testPlanOf(levels...))
	spoil := func(path string) string {
		return rewriteTraces(t, path, func(_ int, r *traceRow) {
			if r.Traffic == "relay-70ms" {
				r.Clean, r.Reasons = false, []string{"broken"}
			}
		})
	}
	fit, choose := recordTraces(t, 671, 2, "none,relay-70ms"), recordTraces(t, 672, 1, "none,relay-70ms")
	if status, stderr := flowPhase("fit", "artifacts/a", []string{fit, spoil(choose)}); status != 1 || !strings.Contains(stderr, "no clean run of relay-70ms in the part choose") {
		t.Errorf("status %d, stderr %q", status, stderr)
	}
	const work = "artifacts/b"
	mustPhase(t, "fit", work, fit, choose)
	freezeAt(t, work+"/shared", time.Now(), levels...)
	time.Sleep(20 * time.Millisecond)
	tests := spoil(recordTraces(t, 673, 2, "none,relay-70ms"))
	var stdout, stderr bytes.Buffer
	if status := command([]string{"-set", "flow", "-rev", "abc", "-flow-phase", "test", "-flow-work", work, "-flow-traces", tests}, &stdout, &stderr); status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr.String())
	}
	for _, want := range []string{"none        2 clean of 2\n", "relay-70ms  0 clean of 2\n"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("no %q in\n%s", want, stdout.String())
		}
	}
	if n := len(readLines[flowBlindRow](t, work+"/shared/test.jsonl.gz")); n != 2 {
		t.Errorf("%d runs to test, want 2", n)
	}
}

// three nodes at 66.5 ms wait (3-1) * 66.5/2 = 66.5 ms on average, so with a
// window of 1 s the frames of [0, 1066500) us are read; without clocks those
// of [0, 1000000)
func TestReadableFramesKnownAnswer(t *testing.T) {
	frames := []int64{-5, -1, 0, 7, 999999, 1000000, 1066499, 1066500, 2000000}
	c := traceConfig{Hops: 3, Duration: 1e6, RelayPeriod: 66500}
	if got := c.readable(frames); !slices.Equal(got, []int64{0, 7, 999999, 1000000, 1066499}) {
		t.Errorf("with clocks %v", got)
	}
	c.RelayPeriod = 0
	if got := c.readable(frames); !slices.Equal(got, []int64{0, 7, 999999}) {
		t.Errorf("without clocks %v", got)
	}
}

// whoever has shared/ knows the seeds and the frames of the window, and neither
// may tell him the order of the exits or the names. So a change in what he does
// not get, the setups, the way back or the start, must give another order, with
// the same plan and the same frames in shared/
func TestFlowTruthHangsOnWhatStaysOutOfShared(t *testing.T) {
	recordNoise(t)
	plan := testPlanOf("none")
	c := plan.Levels["none"]
	c.Flows = 32
	plan.Levels["none"] = c
	plan.Parts[2].Repeats = 12
	flowStand(t, plan)
	fit, choose := recordTraces(t, 671, 2, "none", "-flows", "32"), recordTraces(t, 672, 1, "none", "-flows", "32")
	frozen := time.Now()
	time.Sleep(20 * time.Millisecond)
	recorded := recordTraces(t, 673, 12, "none", "-flows", "32")
	// by repeat, the places of the exits, the name and the frames in the order
	// of the flows
	type run struct {
		truth []int
		name  string
		entry [][]int64
		exit  [][]int64
	}
	export := func(work, traces string) []run {
		mustPhase(t, "fit", work, fit, choose)
		freezeAt(t, work+"/shared", frozen, "none")
		mustPhase(t, "test", work, traces)
		truth, err := flowWork{shared: work + "/shared", private: work + "/private"}.readTruth(partTest)
		if err != nil {
			t.Fatal(err)
		}
		out := make([]run, 12)
		for i, b := range readLines[flowBlindRow](t, work+"/shared/test.jsonl.gz") {
			r := truth.Runs[i]
			exit := make([][]int64, len(b.Exit))
			for flow, place := range r.Truth {
				exit[flow] = b.Exit[place]
			}
			out[r.Repeat] = run{r.Truth, r.Run, b.Entry, exit}
		}
		return out
	}
	names := func(runs []run) []string {
		var out []string
		for _, r := range runs {
			out = append(out, r.name)
		}
		return out
	}
	was := export("artifacts/was", recorded)
	for name, change := range map[string]func(*traceRow){
		"setup": func(r *traceRow) { r.Entry[0][0]-- },
		"back":  func(r *traceRow) { r.ExitBack[3][0]-- },
		"start": func(r *traceRow) {
			at, err := time.Parse(time.RFC3339Nano, r.StartedAt)
			if err != nil {
				t.Fatal(err)
			}
			r.StartedAt = stamp(at.Add(-time.Microsecond))
		},
	} {
		is := export("artifacts/"+name, rewriteTraces(t, recorded, func(_ int, r *traceRow) { change(r) }))
		for i := range is {
			if !reflect.DeepEqual(is[i].entry, was[i].entry) || !reflect.DeepEqual(is[i].exit, was[i].exit) {
				t.Errorf("%s: other frames of repeat %d in shared", name, i)
			}
			if slices.Equal(is[i].truth, was[i].truth) {
				t.Errorf("%s: the exits of repeat %d stand in the same order", name, i)
			}
		}
		if slices.Equal(names(is), names(was)) {
			t.Errorf("%s: the same names", name)
		}
	}
}

func rewriteTraces(t *testing.T, path string, change func(i int, r *traceRow)) string {
	t.Helper()
	rows, _ := readRows(t, path)
	var b bytes.Buffer
	for i := range rows {
		change(i, &rows[i])
		zw := gzip.NewWriter(&b)
		if err := json.NewEncoder(zw).Encode(rows[i]); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "traces-x.jsonl.gz")
	putFile(t, out, b.String())
	return out
}

func TestFlowFitRefusals(t *testing.T) {
	recordNoise(t)
	plan := testPlanOf("none")
	flowStand(t, plan)
	fit, choose := recordTraces(t, 671, 2, "none"), recordTraces(t, 672, 1, "none")
	edit := func(f func(*traceRow)) string {
		return rewriteTraces(t, choose, func(_ int, r *traceRow) { f(r) })
	}
	for i, c := range []struct {
		name   string
		traces []string
		want   string
	}{
		{"a run of the test part", []string{fit, choose, recordTraces(t, 673, 1, "none")}, "none of seed 673, repeat 0: not in the plan of fit and choose"},
		{"a level out of the plan", []string{fit, recordTraces(t, 672, 1, "none,relay-70ms")}, "not in the plan"},
		{"a missing part", []string{fit}, "the traces hold no none of seed 672, repeat 0"},
		{"other flows", []string{fit, recordTraces(t, 672, 1, "none", "-flows", "5")}, "flows is 5, the plan has 4"},
		{"other hops", []string{fit, recordTraces(t, 672, 1, "none", "-hops", "2")}, "hops is 2, the plan has 3"},
		{"another duration", []string{fit, recordTraces(t, 672, 1, "none", "-duration", "2s")}, "duration_us is 2000000"},
		{"another send", []string{fit, recordTraces(t, 672, 1, "none", "-send", "1s")}, "send_us is 1000000"},
		{"another suite", []string{fit, edit(func(r *traceRow) { r.Suite = "gost" })}, "suite is gost, the plan has c25519"},
		{"another link", []string{fit, edit(func(r *traceRow) { r.LinkKEM = "mlkem1024" })}, "link_kem is mlkem1024"},
		{"another profile", []string{fit, edit(func(r *traceRow) { r.NetProfile = "wan30" })}, "net_profile is wan30"},
		{"another revision", []string{fit, recordTraces(t, 672, 1, "none", "-rev", "def")}, "rev is def, -rev abc"},
		{"a pilot", []string{fit, recordTraces(t, 672, 1, "none", "-trace-pilot")}, "a run of a pilot"},
		{"one file under two names", []string{fit, choose, rewriteTraces(t, choose, func(int, *traceRow) {})}, "the same traces as another file"},
		{"no clean run", []string{fit, edit(func(r *traceRow) { r.Clean, r.Reasons = false, []string{"broken"} })}, "no clean run of the part choose"},
	} {
		work := "artifacts/" + strconv.Itoa(i)
		status, stderr := flowPhase("fit", work, c.traces)
		if status != 1 || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: status %d, stderr %q, want %q", c.name, status, stderr, c.want)
		}
		if files, _ := filepath.Glob(work + "/*/*"); len(files) != 0 {
			t.Errorf("%s: %v", c.name, files)
		}
	}
	putFile(t, "artifacts/s/shared/traces-x.jsonl.gz", string(getFile(t, choose)))
	if status, stderr := flowPhase("fit", "artifacts/s", []string{fit, choose}); status != 1 || !strings.Contains(stderr, "traces-x.jsonl.gz has no place") {
		t.Errorf("a recording in shared: status %d, stderr %q", status, stderr)
	}
	putFile(t, "artifacts/i/traces-x.jsonl.gz", string(getFile(t, choose)))
	if status, stderr := flowPhase("fit", "artifacts/i", []string{fit, "artifacts/i/traces-x.jsonl.gz"}); status != 1 || !strings.Contains(stderr, "lies in the work directory") {
		t.Errorf("traces in the work directory: status %d, stderr %q", status, stderr)
	}
	// windows gives links to few
	if err := os.Symlink(filepath.Join("i", "traces-x.jsonl.gz"), "artifacts/traces-x.jsonl.gz"); err == nil {
		if status, stderr := flowPhase("fit", "artifacts/i", []string{fit, "artifacts/traces-x.jsonl.gz"}); status != 1 || !strings.Contains(stderr, "lies in the work directory") {
			t.Errorf("a link to them: status %d, stderr %q", status, stderr)
		}
	}
	// beside it, under a name that begins the same, they may
	putFile(t, "artifacts/i-traces/traces-x.jsonl.gz", string(getFile(t, choose)))
	if err := os.RemoveAll("artifacts/i"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("artifacts/i", 0o755); err != nil {
		t.Fatal(err)
	}
	mustPhase(t, "fit", "artifacts/i", fit, "artifacts/i-traces/traces-x.jsonl.gz")
	dirty := recordTraces(t, 672, 1, "none", "-trace-pilot", "-rev", "abc-dirty")
	if status, stderr := flowPhase("fit", "artifacts/d", []string{dirty}, "-rev", "abc-dirty"); status != 1 || !strings.Contains(stderr, "names no commit") {
		t.Errorf("a dirty tree: status %d, stderr %q", status, stderr)
	}
	// a plan of a pilot takes both
	plan.Pilot = true
	putFile(t, "plan.json", encode(t, plan))
	pilot := recordTraces(t, 671, 2, "none", "-trace-pilot", "-rev", "abc-dirty")
	if status, stderr := flowPhase("fit", "artifacts/p", []string{pilot, dirty}, "-rev", "abc-dirty"); status != 0 {
		t.Errorf("a pilot: status %d, stderr %q", status, stderr)
	}
	// and one recorded without -rev, when the flow set is told so in words
	unknown := []string{recordTraces(t, 671, 2, "none", "-trace-pilot", "-rev", "unknown"), recordTraces(t, 672, 1, "none", "-trace-pilot", "-rev", "unknown")}
	if status, stderr := flowPhase("fit", "artifacts/u", unknown, "-rev", "unknown"); status != 0 {
		t.Errorf("a pilot of no revision: status %d, stderr %q", status, stderr)
	}
	plan.Pilot = false
	putFile(t, "plan.json", encode(t, plan))
	if status, stderr := flowPhase("fit", "artifacts/v", unknown, "-rev", "unknown"); status != 1 || !strings.Contains(stderr, "names no commit") {
		t.Errorf("no revision outside a pilot: status %d, stderr %q", status, stderr)
	}
}

// a run recorded twice is taken as it was first, clean or not, and one that is
// not clean goes to no file of the attacker but is counted
func TestFlowTakesTheFirstRecord(t *testing.T) {
	recordNoise(t)
	flowStand(t, testPlanOf("none"))
	first := recordTraces(t, 671, 2, "none")
	time.Sleep(20 * time.Millisecond)
	again := recordTraces(t, 671, 1, "none", "-first-repeat", "1")
	choose := recordTraces(t, 672, 1, "none")
	broken := rewriteTraces(t, first, func(i int, r *traceRow) {
		if i == 1 {
			r.Clean, r.Reasons = false, []string{"limited"}
		}
	})
	for _, c := range []struct {
		work    string
		traces  []string
		runs    int
		unclean []flowUnclean
		index   int
	}{
		{"artifacts/a", []string{again, first, choose}, 2, []flowUnclean{}, 3},
		{"artifacts/b", []string{again, broken, choose}, 1, []flowUnclean{{"none", 671, 1, []string{"limited"}}}, 2},
	} {
		mustPhase(t, "fit", c.work, c.traces...)
		truth, err := flowWork{shared: c.work + "/shared", private: c.work + "/private"}.readTruth(partFit)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(readLines[flowFitRow](t, c.work+"/shared/fit.jsonl.gz")); n != c.runs {
			t.Errorf("%s: %d runs to fit, want %d", c.work, n, c.runs)
		}
		indexed := 0
		for _, s := range truth.Traces {
			if s.Index {
				indexed++
			}
		}
		if !reflect.DeepEqual(truth.Repeated, []flowRepeated{{"none", 671, 1, 2}}) || !reflect.DeepEqual(truth.Unclean, c.unclean) || indexed != c.index {
			t.Errorf("%s: %s", c.work, encode(t, truth))
		}
		rows, _ := readRows(t, first)
		for _, r := range truth.Runs {
			if r.Part == "fit" && r.StartedAt != rows[r.Repeat].StartedAt {
				t.Errorf("%s: repeat %d is the record of %s", c.work, r.Repeat, r.StartedAt)
			}
		}
	}
}

func TestFlowTestRefusals(t *testing.T) {
	recordNoise(t)
	flowStand(t, testPlanOf("none"))
	early := recordTraces(t, 673, 2, "none")
	fit := []string{recordTraces(t, 671, 2, "none"), recordTraces(t, 672, 1, "none")}
	time.Sleep(20 * time.Millisecond)
	frozen := time.Now()
	time.Sleep(20 * time.Millisecond)
	late := recordTraces(t, 673, 2, "none")
	const weights = "none-real-counts-1.npz"
	for i, c := range []struct {
		name   string
		traces string
		spoil  func(shared string, z flowFrozen)
		want   string
		more   []string
	}{
		{"as it should be", late, func(string, flowFrozen) {}, "", nil},
		{"recorded before the model was frozen", early, func(string, flowFrozen) {}, "the model was frozen at", nil},
		{"no frozen model", late, func(s string, _ flowFrozen) { _ = os.Remove(s + "/frozen.json") }, "frozen.json", nil},
		{"weights changed", late, func(s string, _ flowFrozen) { putFile(t, s+"/weights/"+weights, "others") }, "the model was frozen on", nil},
		{"weights gone", late, func(s string, _ flowFrozen) { _ = os.Remove(s + "/weights/" + weights) }, weights, nil},
		{"an export changed", late, func(s string, _ flowFrozen) { putFile(t, s+"/choose.jsonl.gz", "") }, "the model was frozen on", nil},
		{"the plan changed", late, func(s string, _ flowFrozen) {
			for _, name := range []string{s + "/plan.json", "changed.json"} {
				putFile(t, name, string(getFile(t, "plan.json"))+"\n")
			}
		}, "plan.json: SHA-256", []string{"-flow-plan", "changed.json"}},
		{"a level without a model", late, func(s string, z flowFrozen) {
			z.Chosen = nil
			putFile(t, s+"/frozen.json", encode(t, z))
		}, "no model of none", nil},
		{"weights out of their directory", late, func(s string, z flowFrozen) {
			z.Weights["../x.npz"] = ""
			putFile(t, s+"/frozen.json", encode(t, z))
		}, `weights "../x.npz"`, nil},
		{"the truth in shared", late, func(s string, _ flowFrozen) { putFile(t, s+"/truth.json", "{}") }, "truth.json has no place", nil},
		{"a recording in shared", late, func(s string, _ flowFrozen) { putFile(t, s+"/traces-x.jsonl.gz", string(getFile(t, late))) }, "traces-x.jsonl.gz has no place", nil},
		{"a directory for a file", late, func(s string, _ flowFrozen) {
			_ = os.Remove(s + "/frozen.json")
			putFile(t, s+"/frozen.json/x", "")
		}, "frozen.json has no place", nil},
		{"a file among the weights", late, func(s string, _ flowFrozen) { putFile(t, s+"/weights/traces-x.jsonl.gz", "") }, "is not of the frozen weights", nil},
		{"traces in the work directory", "artifacts/13/private/traces-x.jsonl.gz", func(s string, _ flowFrozen) {
			putFile(t, filepath.Dir(s)+"/private/traces-x.jsonl.gz", string(getFile(t, late)))
		}, "lies in the work directory", nil},
		{"scored already", late, func(s string, _ flowFrozen) { putFile(t, s+"/scores.jsonl.gz", "") }, "scores.jsonl.gz is there already", nil},
		{"another plan given", late, func(string, flowFrozen) { putFile(t, "other.json", "{}") }, "is not the plan of this directory", []string{"-flow-plan", "other.json"}},
		{"another revision", late, func(string, flowFrozen) {}, "the fit and choose runs are of abc", []string{"-rev", "def"}},
	} {
		work := "artifacts/" + strconv.Itoa(i)
		mustPhase(t, "fit", work, fit...)
		c.spoil(work+"/shared", freezeAt(t, work+"/shared", frozen, "none"))
		status, stderr := flowPhase("test", work, []string{c.traces}, c.more...)
		if c.want == "" {
			if status != 0 {
				t.Errorf("%s: status %d, stderr %q", c.name, status, stderr)
			}
			continue
		}
		if status != 1 || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: status %d, stderr %q, want %q", c.name, status, stderr, c.want)
		}
		for _, f := range []string{"/shared/test.jsonl.gz", "/private/truth.json"} {
			if _, err := os.Stat(work + f); err == nil {
				t.Errorf("%s: %s was written", c.name, f)
			}
		}
	}
	if status, stderr := flowPhase("test", "artifacts/none", []string{late}); status != 1 || !strings.Contains(stderr, "plan.json") {
		t.Errorf("a test before a fit: status %d, stderr %q", status, stderr)
	}
}

func TestFlowPlanRefusals(t *testing.T) {
	good := encode(t, testPlanOf("none", "relay-70ms"))
	change := func(f func(*flowPlan)) string {
		p := testPlanOf("none", "relay-70ms")
		f(&p)
		return encode(t, p)
	}
	for _, c := range []struct{ name, plan, want string }{
		{"as it should be", good, ""},
		{"two entries of a part", change(func(p *flowPlan) {
			p.Parts[2].Levels = []string{"none"}
			p.Parts = append(p.Parts, flowPart{"test", 673, 0, 9, []string{"relay-70ms"}})
		}), ""},
		// the pilot of one seed, cut by repeats
		{"parts of one seed", change(func(p *flowPlan) {
			for i, first := range []int{0, 6, 8} {
				p.Parts[i].BaseSeed, p.Parts[i].First, p.Parts[i].Repeats = 670, first, 2
			}
		}), ""},
		{"an unknown field", strings.Replace(good, `"pilot"`, `"pilots"`, 1), "pilots"},
		{"another schema", change(func(p *flowPlan) { p.Schema = "x" }), "schema"},
		{"one repeat in fit and in test", change(func(p *flowPlan) { p.Parts[2].BaseSeed, p.Parts[2].First = 671, 1 }), "repeat 1 of seed 671 is in test and in fit"},
		{"a published schedule", change(func(p *flowPlan) { p.Parts[0].BaseSeed, p.Parts[0].First = 157, 99 }), "repeat 99 of seed 157 is in fit and in a published series"},
		{"a run asked for twice", change(func(p *flowPlan) { p.Parts = append(p.Parts, flowPart{"test", 673, 1, 1, []string{"none"}}) }), "twice"},
		{"no choose part", change(func(p *flowPlan) { p.Parts = slices.Delete(p.Parts, 1, 2) }), "no runs of the part choose"},
		{"an unknown part", change(func(p *flowPlan) { p.Parts = append(p.Parts, flowPart{"extra", 9, 0, 1, []string{"none"}}) }), `part "extra"`},
		{"a level without a configuration", change(func(p *flowPlan) { delete(p.Levels, "none") }), "has no configuration"},
		{"a level in no part", change(func(p *flowPlan) { p.Levels["x"] = p.Levels["none"] }), "level x is in no part"},
		{"a network with a delay", change(func(p *flowPlan) {
			c := p.Levels["none"]
			c.NetProfile = "wan30"
			p.Levels["none"] = c
		}), `level none: net_profile "wan30", only lan`},
		{"no profile", strings.Replace(good, `"net_profile":"lan"`, `"net_profile":""`, 1), `net_profile "", only lan`},
		{"no repeats", change(func(p *flowPlan) { p.Parts[0].Repeats = 0 }), "0 repeats"},
	} {
		_, err := parseFlowPlan([]byte(c.plan))
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// a recording of the real chain, each run whole and clean, and its way into
// the files of the attacker
func TestTraceSetOverALiveChain(t *testing.T) {
	if testing.Short() {
		t.Skip("records eight runs of 2 s over a live chain")
	}
	levels := []string{"none", "fixed-70ms", "relay-70ms", "both-70ms"}
	plan := testPlanOf(levels...)
	plan.Parts[0].Repeats = 1
	for l, c := range plan.Levels {
		c.Duration = 2e6
		plan.Levels[l] = c
	}
	flowStand(t, plan)
	var files []string
	for _, seed := range []string{"671", "672"} {
		dir := t.TempDir()
		var out, errOut bytes.Buffer
		if status := command([]string{"-set", "trace", "-flows", "4", "-duration", "2s", "-repeats", "1", "-seed", seed, "-rev", "abc", "-out", dir}, &out, &errOut); status != 0 {
			t.Fatalf("status %d, stderr %q", status, errOut.String())
		}
		path := only(t, filepath.Join(dir, "traces-*"))
		rows, _ := readRows(t, path)
		if len(rows) != 4 {
			t.Fatalf("%d runs, want 4", len(rows))
		}
		for _, r := range rows {
			if !r.Clean {
				t.Errorf("%s: %v", r.Traffic, r.Reasons)
			}
			for _, d := range [][][]int64{r.Entry, r.Exit, r.EntryBack, r.ExitBack} {
				for flow, frames := range d {
					if len(r.readable(frames)) == 0 {
						t.Errorf("%s: flow %d has a link without a frame in the window", r.Traffic, flow)
					}
				}
			}
			// the setup of a flow crosses both forward links before the window opens
			for flow := range r.Entry {
				if r.Entry[flow][0] >= 0 || r.Exit[flow][0] >= 0 {
					t.Errorf("%s: flow %d was set up inside the window", r.Traffic, flow)
				}
			}
		}
		files = append(files, path)
	}
	mustPhase(t, "fit", "artifacts/w", files...)
	for _, part := range []string{"fit", "choose"} {
		if n := len(readLines[flowFitRow](t, "artifacts/w/shared/"+part+".jsonl.gz")); n != 4 {
			t.Errorf("%s: %d runs, want 4", part, n)
		}
	}
}
