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
)

const (
	testFlows = 4
	testBin   = 10 * time.Millisecond

	fourLevels = "none,fixed-70ms,relay-70ms,both-70ms"
)

// the plan of a series with two runs in every part of a level
func flowTestPlan() flowPlan { return planOf(testFlows, time.Second, 2, 2, 2, 2) }

func planOf(flows int, duration time.Duration, fit, choose, control, claim int) flowPlan {
	p := flowPlan{Schema: flowPlanSchema, Attempt: 1, Levels: map[string]traceConfig{}, Parts: []flowPart{
		{"fit", 671, 0, fit, strings.Split(fourLevels, ",")}, {"choose", 672, 0, choose, strings.Split(fourLevels, ",")},
		{"test", 673, 0, control, []string{"none", "fixed-70ms"}}, {"test", 673, 0, claim, []string{"relay-70ms", "both-70ms"}},
	}, flowRules: registeredRules()}
	f := traceFlags{flows: flows, hops: 3, duration: duration, send: 200 * time.Millisecond}
	for _, v := range variantSet("paced") {
		if slices.Contains(p.Parts[0].Levels, v.label) {
			p.Levels[v.label] = traceConfigOf(f.config(v, 0), "lan")
		}
	}
	return p
}

// the runs as they were recorded, without the controls made out of them
func realRows(rows []flowBlindRow) []flowBlindRow {
	return slices.DeleteFunc(slices.Clone(rows), func(r flowBlindRow) bool { return r.Variant != "real" })
}

func realFits(rows []flowFitRow) []flowFitRow {
	return slices.DeleteFunc(slices.Clone(rows), func(r flowFitRow) bool { return r.Variant != "real" })
}

// a directory of its own as the working one, with the plan in plan.json and
// held to be that of the series
func flowStand(t *testing.T, plan flowPlan) {
	t.Helper()
	holdTo(t, plan)
	t.Chdir(t.TempDir())
	putFile(t, "plan.json", encode(t, plan))
}

func holdTo(t *testing.T, plan flowPlan) {
	t.Helper()
	was := flowDesign
	t.Cleanup(func() { flowDesign = was })
	flowDesign = flowSeries{parts: plan.partsWithoutSeeds(), levels: plan.Levels}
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

// the training in place of the real one: weights that weigh nothing, one loss
// for all, by which the first model of each is taken, and the record that they
// were chosen on this plan and these exports
func freezeAt(t *testing.T, shared string, at time.Time, plan flowPlan) flowFrozen {
	t.Helper()
	z := flowFrozen{Schema: flowFrozenSchema, Weights: map[string]string{}, Losses: map[string]*float64{}, Code: map[string]string{"model.py": sha([]byte("the network"))}, Threads: 1, Frozen: stamp(at)}
	for _, l := range plan.levelNames() {
		for _, v := range plan.variantsAt(l) {
			for i, name := range plan.models(l, v) {
				putFile(t, filepath.Join(shared, "weights", name), "weights of "+name)
				z.Weights[name] = sha([]byte("weights of " + name))
				z.Losses[name] = fp(0.5)
				if i == 0 {
					z.Chosen = append(z.Chosen, flowChosen{l, v, name})
				}
			}
		}
	}
	for name, sum := range map[string]*string{"plan.json": &z.Plan, "fit.jsonl.gz": &z.Fit, "choose.jsonl.gz": &z.Choose} {
		*sum = sha(getFile(t, filepath.Join(shared, name)))
	}
	putFile(t, filepath.Join(shared, "frozen.json"), encode(t, z))
	return z
}

// an export of the test that fell between its two renames left the truth
// alone; the next one comes to the same bytes and goes through, and one of
// other traces does not
func TestFlowTestAfterAFall(t *testing.T) {
	recordNoise(t)
	plan := flowTestPlan()
	flowStand(t, plan)
	const work = "artifacts/w"
	shared, truth := work+"/shared", work+"/private/truth.json"
	fit, choose := recordTraces(t, 671, 2, fourLevels), recordTraces(t, 672, 2, fourLevels)
	mustPhase(t, "fit", work, fit, choose)
	freezeAt(t, shared, time.Now(), plan)
	time.Sleep(20 * time.Millisecond)
	one, two, other := recordTraces(t, 673, 1, fourLevels), recordTraces(t, 673, 1, fourLevels, "-first-repeat", "1"), recordTraces(t, 673, 2, fourLevels)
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
	plan := planOf(testFlows, time.Second, 6, 2, 6, 6)
	flowStand(t, plan)
	const work = "artifacts/w"
	mustPhase(t, "fit", work, recordTraces(t, 671, 6, fourLevels), recordTraces(t, 672, 2, fourLevels))
	if !bytes.Equal(getFile(t, work+"/shared/plan.json"), getFile(t, "plan.json")) {
		t.Error("the plan changed on the way")
	}
	freezeAt(t, work+"/shared", time.Now(), plan)
	time.Sleep(20 * time.Millisecond)
	tests := recordTraces(t, 673, 6, fourLevels)
	mustPhase(t, "test", work, tests)

	fits := readLines[flowFitRow](t, work+"/shared/fit.jsonl.gz")
	blind := readLines[flowBlindRow](t, work+"/shared/test.jsonl.gz")
	truth, err := flowWork{shared: work + "/shared", private: work + "/private"}.readTruth(partTest)
	if err != nil {
		t.Fatal(err)
	}
	// 4 levels as recorded, 3 with broken pairs and 2 with 9 plants, 6 runs of each
	if len(fits) != 6*(4+3+18) || len(blind) != len(fits) || len(truth.Runs) != len(fits) || len(readLines[flowFitRow](t, work+"/shared/choose.jsonl.gz")) != 2*25 {
		t.Fatalf("%d rows to fit, %d to test, %d in the truth", len(fits), len(blind), len(truth.Runs))
	}
	var repeats []int
	rows, _ := readRows(t, tests)
	for i, b := range blind {
		r := truth.Runs[i]
		if b.Schema != "flow-blind-v1" || b.Run != r.Run || b.Level != r.Level || b.Variant != r.Variant {
			t.Errorf("line %d: %s %s, the truth has %s %s", i, b.Run, b.Level, r.Run, r.Level)
		}
		if b.Variant != "real" {
			continue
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
			if len(frames) == 0 || frames[0] < 0 || frames[len(frames)-1] >= 1e6+66500 {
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
	flowStand(t, planOf(32, time.Second, 2, 2, 2, 2))
	const work = "artifacts/w"
	mustPhase(t, "fit", work, recordTraces(t, 671, 2, fourLevels, "-flows", "32"), recordTraces(t, 672, 2, fourLevels, "-flows", "32"))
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
	// a repeat has 4 rows as recorded, 3 broken and 18 planted, all of one entry
	if pairs != 2*25*24/2 {
		t.Errorf("%d pairs of rows with one schedule, want 300 in each of 2 repeats", pairs)
	}
}

// a level with no clean run leaves nothing to choose its model on, which stops
// the export; in the test the other level goes on and the count is printed
func TestFlowLevelWithoutACleanRun(t *testing.T) {
	recordNoise(t)
	plan := flowTestPlan()
	flowStand(t, plan)
	spoil := func(path string) string {
		return rewriteTraces(t, path, func(_ int, r *traceRow) {
			if r.Traffic == "relay-70ms" {
				r.Clean, r.Reasons = false, []string{"broken"}
			}
		})
	}
	fit, choose := recordTraces(t, 671, 2, fourLevels), recordTraces(t, 672, 2, fourLevels)
	if status, stderr := flowPhase("fit", "artifacts/a", []string{fit, spoil(choose)}); status != 1 || !strings.Contains(stderr, "0 clean runs of relay-70ms in the part choose, at least 2") {
		t.Errorf("status %d, stderr %q", status, stderr)
	}
	const work = "artifacts/b"
	mustPhase(t, "fit", work, fit, choose)
	freezeAt(t, work+"/shared", time.Now(), plan)
	time.Sleep(20 * time.Millisecond)
	tests := spoil(recordTraces(t, 673, 2, fourLevels))
	var stdout, stderr bytes.Buffer
	if status := command([]string{"-set", "flow", "-rev", "abc", "-flow-phase", "test", "-flow-work", work, "-flow-traces", tests}, &stdout, &stderr); status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr.String())
	}
	for _, want := range []string{"none        2 clean of 2\n", "relay-70ms  0 clean of 2\n"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("no %q in\n%s", want, stdout.String())
		}
	}
	if n := len(realRows(readLines[flowBlindRow](t, work+"/shared/test.jsonl.gz"))); n != 6 {
		t.Errorf("%d runs to test, want 6", n)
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
	plan := planOf(32, time.Second, 2, 2, 12, 2)
	flowStand(t, plan)
	fit, choose := recordTraces(t, 671, 2, fourLevels, "-flows", "32"), recordTraces(t, 672, 2, fourLevels, "-flows", "32")
	frozen := time.Now()
	time.Sleep(20 * time.Millisecond)
	recorded := recordTraces(t, 673, 12, "none", "-flows", "32")
	others := []string{recordTraces(t, 673, 12, "fixed-70ms", "-flows", "32"), recordTraces(t, 673, 2, "relay-70ms,both-70ms", "-flows", "32")}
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
		freezeAt(t, work+"/shared", frozen, plan)
		mustPhase(t, "test", work, append([]string{traces}, others...)...)
		truth, err := flowWork{shared: work + "/shared", private: work + "/private"}.readTruth(partTest)
		if err != nil {
			t.Fatal(err)
		}
		out := make([]run, 12)
		for i, b := range readLines[flowBlindRow](t, work+"/shared/test.jsonl.gz") {
			r := truth.Runs[i]
			if r.Level != "none" {
				continue
			}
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

// one seed cut by repeats into the three parts
func pilotOf(p flowPlan) flowPlan {
	p.Pilot, p.Parts = true, []flowPart{{"fit", 670, 0, 2, p.levelNames()}, {"choose", 670, 2, 2, p.levelNames()}, {"test", 670, 4, 2, p.levelNames()}}
	return p
}

func TestFlowFitRefusals(t *testing.T) {
	recordNoise(t)
	plan := flowTestPlan()
	flowStand(t, plan)
	fit, choose := recordTraces(t, 671, 2, fourLevels), recordTraces(t, 672, 2, fourLevels)
	edit := func(f func(*traceRow)) string {
		return rewriteTraces(t, choose, func(_ int, r *traceRow) { f(r) })
	}
	for i, c := range []struct {
		name   string
		traces []string
		want   string
	}{
		{"a run of the test part", []string{fit, choose, recordTraces(t, 673, 1, "none")}, "none of seed 673, repeat 0: not in the plan of fit and choose"},
		{"a level out of the plan", []string{fit, recordTraces(t, 672, 2, fourLevels+",relay-35ms")}, "not in the plan"},
		{"a missing part", []string{fit}, "the traces hold no both-70ms of seed 672, repeat 0"},
		{"other flows", []string{fit, recordTraces(t, 672, 2, fourLevels, "-flows", "5")}, "flows is 5, the plan has 4"},
		{"other hops", []string{fit, recordTraces(t, 672, 2, fourLevels, "-hops", "2")}, "hops is 2, the plan has 3"},
		{"another duration", []string{fit, recordTraces(t, 672, 2, fourLevels, "-duration", "2s")}, "duration_us is 2000000"},
		{"another send", []string{fit, recordTraces(t, 672, 2, fourLevels, "-send", "1s")}, "send_us is 1000000"},
		{"another suite", []string{fit, edit(func(r *traceRow) { r.Suite = "gost" })}, "suite is gost, the plan has c25519"},
		{"another link", []string{fit, edit(func(r *traceRow) { r.LinkKEM = "mlkem1024" })}, "link_kem is mlkem1024"},
		{"another profile", []string{fit, edit(func(r *traceRow) { r.NetProfile = "wan30" })}, "net_profile is wan30"},
		{"another revision", []string{fit, recordTraces(t, 672, 2, fourLevels, "-rev", "def")}, "rev is def, -rev abc"},
		{"a pilot", []string{fit, recordTraces(t, 672, 2, fourLevels, "-trace-pilot")}, "a run of a pilot"},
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
	dirty := recordTraces(t, 672, 2, fourLevels, "-trace-pilot", "-rev", "abc-dirty")
	if status, stderr := flowPhase("fit", "artifacts/d", []string{dirty}, "-rev", "abc-dirty"); status != 1 || !strings.Contains(stderr, "names no commit") {
		t.Errorf("a dirty tree: status %d, stderr %q", status, stderr)
	}
	// a plan of a pilot takes both
	putFile(t, "plan.json", encode(t, pilotOf(plan)))
	pilot := recordTraces(t, 670, 4, fourLevels, "-trace-pilot", "-rev", "abc-dirty")
	if status, stderr := flowPhase("fit", "artifacts/p", []string{pilot}, "-rev", "abc-dirty"); status != 0 {
		t.Errorf("a pilot: status %d, stderr %q", status, stderr)
	}
	// and one recorded without -rev, when the flow set is told so in words
	unknown := []string{recordTraces(t, 670, 4, fourLevels, "-trace-pilot", "-rev", "unknown")}
	if status, stderr := flowPhase("fit", "artifacts/u", unknown, "-rev", "unknown"); status != 0 {
		t.Errorf("a pilot of no revision: status %d, stderr %q", status, stderr)
	}
	putFile(t, "plan.json", encode(t, plan))
	unknown = []string{recordTraces(t, 671, 2, fourLevels, "-trace-pilot", "-rev", "unknown"), recordTraces(t, 672, 2, fourLevels, "-trace-pilot", "-rev", "unknown")}
	if status, stderr := flowPhase("fit", "artifacts/v", unknown, "-rev", "unknown"); status != 1 || !strings.Contains(stderr, "names no commit") {
		t.Errorf("no revision outside a pilot: status %d, stderr %q", status, stderr)
	}
}

// a run recorded twice is taken as it was first, clean or not, and one that is
// not clean goes to no file of the attacker but is counted
func TestFlowTakesTheFirstRecord(t *testing.T) {
	recordNoise(t)
	flowStand(t, planOf(testFlows, time.Second, 3, 2, 2, 2))
	first := recordTraces(t, 671, 3, fourLevels)
	time.Sleep(20 * time.Millisecond)
	again := recordTraces(t, 671, 1, "none", "-first-repeat", "1")
	choose := recordTraces(t, 672, 2, fourLevels)
	broken := rewriteTraces(t, first, func(_ int, r *traceRow) {
		if r.Traffic == "none" && r.Repeat == 1 {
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
		{"artifacts/a", []string{again, first, choose}, 12, []flowUnclean{}, 3},
		{"artifacts/b", []string{again, broken, choose}, 11, []flowUnclean{{"none", 671, 1, []string{"limited"}}}, 2},
	} {
		mustPhase(t, "fit", c.work, c.traces...)
		truth, err := flowWork{shared: c.work + "/shared", private: c.work + "/private"}.readTruth(partFit)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(realFits(readLines[flowFitRow](t, c.work+"/shared/fit.jsonl.gz"))); n != c.runs {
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
			if r.Part != "fit" {
				continue
			}
			row := rows[slices.IndexFunc(rows, func(x traceRow) bool { return x.Traffic == r.Level && x.Repeat == r.Repeat })]
			if r.StartedAt != row.StartedAt {
				t.Errorf("%s: repeat %d is the record of %s", c.work, r.Repeat, r.StartedAt)
			}
		}
	}
}

func TestFlowTestRefusals(t *testing.T) {
	recordNoise(t)
	plan := flowTestPlan()
	flowStand(t, plan)
	early := recordTraces(t, 673, 2, fourLevels)
	fit := []string{recordTraces(t, 671, 2, fourLevels), recordTraces(t, 672, 2, fourLevels)}
	time.Sleep(20 * time.Millisecond)
	frozen := time.Now()
	time.Sleep(20 * time.Millisecond)
	late := recordTraces(t, 673, 2, fourLevels)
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
		{"code that is not named", late, func(s string, z flowFrozen) {
			z.Code = nil
			putFile(t, s+"/frozen.json", encode(t, z))
		}, "no code_sha256", nil},
		{"nothing chosen", late, func(s string, z flowFrozen) {
			z.Chosen = nil
			putFile(t, s+"/frozen.json", encode(t, z))
		}, "no model of both-70ms, real", nil},
		{"a control without a model", late, func(s string, z flowFrozen) {
			z.Chosen = slices.DeleteFunc(z.Chosen, func(c flowChosen) bool { return c.Level == "relay-70ms" && c.Variant == "broken" })
			putFile(t, s+"/frozen.json", encode(t, z))
		}, "no model of relay-70ms, broken", nil},
		{"a model chosen against its loss", late, func(s string, z flowFrozen) {
			z.Losses["none-real-late-3.npz"] = fp(0.4)
			putFile(t, s+"/frozen.json", encode(t, z))
		}, `chosen "none-real-counts-1.npz", the least loss is of "none-real-late-3.npz"`, nil},
		{"a model that was not trained", late, func(s string, z flowFrozen) {
			delete(z.Losses, "none-real-late-3.npz")
			putFile(t, s+"/frozen.json", encode(t, z))
		}, "no weights or no loss of none-real-late-3.npz", nil},
		{"a model out of the plan", late, func(s string, z flowFrozen) {
			putFile(t, s+"/weights/none-real-counts-4.npz", "x")
			z.Weights["none-real-counts-4.npz"] = sha([]byte("x"))
			putFile(t, s+"/frozen.json", encode(t, z))
		}, "none-real-counts-4.npz", nil},
		{"frozen on other exports", late, func(s string, z flowFrozen) {
			putFile(t, s+"/fit.jsonl.gz", "x")
			z.Fit = sha([]byte("x"))
			putFile(t, s+"/frozen.json", encode(t, z))
		}, "the export wrote", nil},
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
		{"traces in the work directory", "artifacts/traced/private/traces-x.jsonl.gz", func(s string, _ flowFrozen) {
			putFile(t, filepath.Dir(s)+"/private/traces-x.jsonl.gz", string(getFile(t, late)))
		}, "lies in the work directory", nil},
		{"scored already", late, func(s string, _ flowFrozen) { putFile(t, s+"/scores.jsonl.gz", "") }, "scores.jsonl.gz is there already", nil},
		{"another plan given", late, func(string, flowFrozen) { putFile(t, "other.json", "{}") }, "is not the plan of this directory", []string{"-flow-plan", "other.json"}},
		{"another revision", late, func(string, flowFrozen) {}, "the fit and choose runs are of abc", []string{"-rev", "def"}},
	} {
		work := "artifacts/" + strconv.Itoa(i)
		if strings.HasPrefix(c.traces, "artifacts/traced/") {
			work = "artifacts/traced"
		}
		mustPhase(t, "fit", work, fit...)
		c.spoil(work+"/shared", freezeAt(t, work+"/shared", frozen, plan))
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
	holdTo(t, flowTestPlan())
	good := encode(t, flowTestPlan())
	change := func(f func(*flowPlan)) string {
		p := flowTestPlan()
		f(&p)
		return encode(t, p)
	}
	for _, c := range []struct{ name, plan, want string }{
		{"as it should be", good, ""},
		{"a part gone on with", change(func(p *flowPlan) {
			p.Parts = append(p.Parts, flowPart{"test", 673, 2, 9, []string{"relay-70ms"}})
		}), "parts are not those of the series"},
		{"a part gone on with in a pilot", change(func(p *flowPlan) {
			*p = pilotOf(*p)
			p.Parts = append(p.Parts, flowPart{"test", 670, 6, 9, []string{"relay-70ms"}})
		}), ""},
		// the pilot of one seed, cut by repeats
		{"parts of one seed", change(func(p *flowPlan) {
			*p = pilotOf(*p)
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
		{"no profile", strings.ReplaceAll(good, `"net_profile":"lan"`, `"net_profile":""`), `net_profile "", only lan`},
		{"no repeats", change(func(p *flowPlan) { p.Parts[0].Repeats = 0 }), "0 repeats"},
		{"a softer corridor", change(func(p *flowPlan) { p.Thresholds.Corridor = [2]float64{0.43, 0.57} }), "thresholds are not those the code is written for"},
		{"an attack left out", change(func(p *flowPlan) { p.Attacks = p.Attacks[:5] }), "attacks are not those"},
		{"a control at another strength", change(func(p *flowPlan) { p.Controls.Planted["both-70ms"] = flowPlantedAt{30, 100} }), "controls are not those"},
		{"a strength left out", change(func(p *flowPlan) { p.Strengths.Late = p.Strengths.Late[1:] }), "strengths are not those"},
		{"longer training", change(func(p *flowPlan) { p.Training.Epochs = 40 }), "training are not those"},
		{"one claim", change(func(p *flowPlan) { p.Claims = p.Claims[:1] }), "claims are not those"},
		{"one run of a level", change(func(p *flowPlan) { p.Parts[1].Repeats = 1 }), "part choose: 1 runs of both-70ms, at least 2"},
		{"a claim in no test", change(func(p *flowPlan) { p.Parts[3].Levels = []string{"relay-70ms"} }), "part test: 0 runs of both-70ms"},
		{"a level without its clocks", change(func(p *flowPlan) {
			c := p.Levels["relay-70ms"]
			c.RelayPeriod = 0
			p.Levels["relay-70ms"] = c
		}), "level relay-70ms: relay_period_us 0"},
		{"seeds of the second attempt", change(func(p *flowPlan) { p.Attempt = 2 }), "part fit of attempt 2 has the seed 681, not 671"},
		{"a third attempt", change(func(p *flowPlan) { p.Attempt = 3 }), "attempt 3"},
		{"a pilot on the seeds of the series", change(func(p *flowPlan) { p.Pilot = true }), "seed 671 is kept for the part fit of attempt 1"},
	} {
		_, err := parseFlowPlan([]byte(c.plan))
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// the plan of flownet/ changed in one place, against what the code itself holds
// as the series: the runs and the levels move only with it, on both attempts. A
// pilot may have them otherwise
func TestFlowDesignOfTheSeries(t *testing.T) {
	const parts = "parts are not those of the series"
	level := func(names []string, f func(*traceConfig)) func(*flowPlan) {
		return func(p *flowPlan) {
			for _, l := range names {
				c := p.Levels[l]
				f(&c)
				p.Levels[l] = c
			}
		}
	}
	clocks := []string{"relay-70ms", "both-70ms"}
	for _, c := range []struct {
		name   string
		change func(*flowPlan)
		want   string
	}{
		{"as it should be", func(*flowPlan) {}, ""},
		{"more runs of the claims", func(p *flowPlan) { p.Parts[3].Repeats = 300 }, parts},
		{"fewer runs of the claims", func(p *flowPlan) { p.Parts[3].Repeats = 110 }, parts},
		{"more runs to fit", func(p *flowPlan) { p.Parts[0].Repeats = 200 }, parts},
		{"runs from another repeat on", func(p *flowPlan) { p.Parts[3].First = 50 }, parts},
		{"a control in more runs", func(p *flowPlan) {
			p.Parts[3].Levels, p.Parts[2].Levels = []string{"relay-70ms", "both-70ms", "none"}, []string{"fixed-70ms"}
		}, parts},
		{"fewer flows", level(strings.Split(fourLevels, ","), func(c *traceConfig) { c.Flows = 10 }), "level both-70ms is not configured as in the series"},
		{"shorter runs of one level", level([]string{"none"}, func(c *traceConfig) { c.Duration = 5_000_000 }), "level none is not configured"},
		{"slower clocks", level(clocks, func(c *traceConfig) { c.RelayPeriod *= 2 }), "level both-70ms is not configured"},
		{"more nodes", level(clocks[:1], func(c *traceConfig) { c.Hops = 5 }), "level relay-70ms is not configured"},
		{"another rate", level([]string{"fixed-70ms"}, func(c *traceConfig) { c.Rate = 35_000 }), "level fixed-70ms is not configured"},
	} {
		for attempt, seeds := range flowBaseSeeds {
			plan, err := parseFlowPlan(getFile(t, filepath.Join("..", "..", "flownet", "plan.json")))
			if err != nil {
				t.Fatal(err)
			}
			plan.Attempt = attempt
			for i := range plan.Parts {
				plan.Parts[i].BaseSeed = seeds[plan.Parts[i].Part]
			}
			c.change(&plan)
			if _, err := parseFlowPlan([]byte(encode(t, plan))); c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("%s, attempt %d: %v, want %q", c.name, attempt, err, c.want)
			}
			plan.Pilot, plan.Attempt = true, 1
			for i := range plan.Parts {
				plan.Parts[i].BaseSeed = 667 + int64(i)
			}
			if _, err := parseFlowPlan([]byte(encode(t, plan))); err != nil {
				t.Errorf("%s in a pilot: %v", c.name, err)
			}
		}
	}
}

// a recording of the real chain, each run whole and clean, and its way into
// the files of the attacker
func TestTraceSetOverALiveChain(t *testing.T) {
	if testing.Short() {
		t.Skip("records sixteen runs of 2 s over a live chain")
	}
	flowStand(t, planOf(testFlows, 2*time.Second, 2, 2, 2, 2))
	var files []string
	for _, seed := range []string{"671", "672"} {
		dir := t.TempDir()
		var out, errOut bytes.Buffer
		if status := command([]string{"-set", "trace", "-flows", "4", "-duration", "2s", "-repeats", "2", "-seed", seed, "-rev", "abc", "-out", dir}, &out, &errOut); status != 0 {
			t.Fatalf("status %d, stderr %q", status, errOut.String())
		}
		path := only(t, filepath.Join(dir, "traces-*"))
		rows, _ := readRows(t, path)
		if len(rows) != 8 {
			t.Fatalf("%d runs, want 8", len(rows))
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
		if n := len(realFits(readLines[flowFitRow](t, "artifacts/w/shared/"+part+".jsonl.gz"))); n != 8 {
			t.Errorf("%s: %d runs, want 8", part, n)
		}
	}
}
