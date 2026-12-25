package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
)

type matrixRow struct {
	Schema string      `json:"schema"`
	Run    string      `json:"run"`
	Model  string      `json:"model"`
	Scores [][]float64 `json:"scores"`
}

func binned(traces [][]int64, window time.Duration) [][]float64 {
	out := make([][]float64, len(traces))
	for i, frames := range durations(traces) {
		out[i] = metrics.Bin(frames, window, testBin)
	}
	return out
}

// the network in place of the trained one, given the shared directory and
// nothing else: the correlation of the counts, which is a network of unit
// filters with its weight on lag 0
func linearScores(t *testing.T, shared string) []matrixRow {
	t.Helper()
	plan, err := parseFlowPlan(getFile(t, filepath.Join(shared, "plan.json")))
	if err != nil {
		t.Fatal(err)
	}
	var z flowFrozen
	if err := decodeStrict(getFile(t, filepath.Join(shared, "frozen.json")), &z); err != nil {
		t.Fatal(err)
	}
	var out []matrixRow
	for _, run := range readLines[flowBlindRow](t, filepath.Join(shared, "test.jsonl.gz")) {
		m := make([][]float64, len(run.Entry))
		for i := range m {
			m[i] = make([]float64, len(run.Exit))
		}
		window := micros(plan.Levels[run.Level].Duration)
		for _, s := range metrics.ScorePairs(binned(run.Entry, window), binned(run.Exit, window), nil) {
			m[s.Entry][s.Exit] = s.Value
		}
		i := slices.IndexFunc(z.Chosen, func(c flowChosen) bool { return c.Level == run.Level && c.Variant == run.Variant })
		out = append(out, matrixRow{"flow-scores-v1", run.Run, z.Chosen[i].Weights, m})
	}
	return out
}

func putLines[T any](t *testing.T, name string, rows []T) {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	enc := json.NewEncoder(zw)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	putFile(t, name, b.String())
}

// the attacker gets a copy of shared/ alone
func scoreBlind(t *testing.T, shared string) {
	t.Helper()
	box := t.TempDir()
	if err := os.CopyFS(box, os.DirFS(shared)); err != nil {
		t.Fatal(err)
	}
	putLines(t, filepath.Join(shared, "scores.jsonl.gz"), linearScores(t, box))
}

func judgeFlows(t *testing.T, work string, more ...string) (int, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	status := command(append([]string{"-set", "flow", "-rev", "abc", "-flow-phase", "score", "-flow-work", work, "-out", dir}, more...), &stdout, &stderr)
	return status, stdout.String(), stderr.String(), dir
}

func readFlowReport(t *testing.T, name string) flowReport {
	t.Helper()
	var r flowReport
	if err := decodeStrict(getFile(t, name), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func identity(n int) map[int]int {
	out := map[int]int{}
	for i := range n {
		out[i] = i
	}
	return out
}

// from the recording to the verdict, the truth lying in private/ before the
// attacker scores. The runs are noise with two frames in five forwarded, so the
// AUCs lie on both sides of 0.5, and each one in the report is that of the runs
// as they were recorded, to the bit: the permutations and the names of the
// export change nothing. The broken pairs are the entries of a run with the
// exits of the other repeat
func TestFlowPathWithTheTruthWritten(t *testing.T) {
	recordNoise(t)
	plan := flowTestPlan()
	flowStand(t, plan)
	const work = "artifacts/flow/work"
	shared, private := filepath.Join(work, "shared"), filepath.Join(work, "private")
	mustPhase(t, "fit", work, recordTraces(t, 671, 2, fourLevels), recordTraces(t, 672, 2, fourLevels))
	freezeAt(t, shared, time.Now(), plan)
	time.Sleep(20 * time.Millisecond)
	tests := recordTraces(t, 673, 2, fourLevels)
	mustPhase(t, "test", work, tests)
	if _, err := os.Stat(filepath.Join(private, "truth.json")); err != nil {
		t.Fatal(err)
	}
	scoreBlind(t, shared)
	// a judgement that fell while it wrote leaves nothing, and the next one goes
	// through
	create := createTemp
	t.Cleanup(func() { createTemp = create })
	createTemp = func(dir string) (tempFile, error) {
		if filepath.Base(dir) == "private" {
			return nil, os.ErrPermission
		}
		return create(dir)
	}
	if status, _, stderr, dir := judgeFlows(t, work); status != 1 || !strings.Contains(stderr, os.ErrPermission.Error()) || len(reports(t, dir)) != 0 {
		t.Errorf("status %d, stderr %q, left %v", status, stderr, reports(t, dir))
	}
	createTemp = create
	status, stdout, stderr, dir := judgeFlows(t, work, "-rev", "def")
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	name := only(t, filepath.Join(dir, "flow-*.json"))
	r := readFlowReport(t, name)
	if !bytes.Equal(getFile(t, name), getFile(t, filepath.Join(private, "report.json"))) || !bytes.Equal(reportBytes(t, r), getFile(t, name)) {
		t.Error("the report, its copy and what is read back of it differ")
	}
	if r.Rev != "def" || r.TracesRev != "abc" || !strings.Contains(stdout, "scored by the code of def, recorded by that of abc") {
		t.Errorf("revisions %q and %q in\n%s", r.Rev, r.TracesRev, stdout)
	}
	if !reflect.DeepEqual(r.Code, map[string]string{"model.py": sha([]byte("the network"))}) {
		t.Errorf("code %v", r.Code)
	}
	if len(r.Files) != 8 || r.Files["scores.jsonl.gz"] != sha(getFile(t, shared+"/scores.jsonl.gz")) || r.Files["truth.json"] != sha(getFile(t, private+"/truth.json")) {
		t.Errorf("files %v", r.Files)
	}
	for _, v := range r.All.Verdicts {
		if v.Outcome != "few_runs" || v.Runs != 2 {
			t.Errorf("%s: %s over %d runs", v.Level, v.Outcome, v.Runs)
		}
	}

	recorded := map[flowRunKey]traceRow{}
	rows, _ := readRows(t, tests)
	for _, row := range rows {
		recorded[flowRunKey{row.Traffic, row.BaseSeed, row.Repeat}] = row
	}
	seen, off := map[string]int{}, 0
	for _, row := range r.Rows {
		if row.Variant != "real" && row.Variant != "broken" {
			continue
		}
		if row.Variant == "broken" && row.ExitRepeat != 1-row.Repeat || row.Variant == "real" && row.ExitRepeat != row.Repeat {
			t.Errorf("%s %s: repeat %d with exits of %d", row.Level, row.Variant, row.Repeat, row.ExitRepeat)
		}
		entry := recorded[flowRunKey{row.Level, 673, row.Repeat}].Entry
		exit := recorded[flowRunKey{row.Level, 673, row.ExitRepeat}].Exit
		c := plan.Levels[row.Level]
		var want []metrics.Score
		switch row.Attack {
		case "network":
			want = metrics.ScorePairs(binned(entry, time.Second), binned(exit, time.Second), identity(testFlows))
			for i := range want {
				want[i].Value = math.Round(want[i].Value*1e6) / 1e6
			}
		case "pearson-10ms":
			// three nodes at 66.5 ms: the exit windows open 66.5 ms later
			later := make([][]int64, len(exit))
			for i, frames := range exit {
				for _, x := range frames {
					later[i] = append(later[i], x-c.RelayPeriod)
				}
			}
			want = metrics.ScorePairs(binned(entry, time.Second), binned(later, time.Second), identity(testFlows))
		case "lag":
			want = metrics.LagScores(durations(entry), durations(exit), time.Second, identity(testFlows))
		case "tick":
			want = metrics.TickScores(durations(entry), durations(exit), time.Second, identity(testFlows), 3)
		case "tick-lag":
			want = metrics.TickLagScores(durations(entry), durations(exit), time.Second, identity(testFlows))
		default:
			continue
		}
		seen[row.Attack+" "+row.Variant]++
		if row.AUC == nil || *row.AUC != metrics.AUC(want) || *row.TopOne != metrics.TopOneAccuracy(want, testFlows) {
			t.Errorf("%s, %s %s of repeat %d: %s, the recorded run gives %v", row.Attack, row.Level, row.Variant, row.Repeat, encode(t, row), metrics.AUC(want))
		}
		if *row.AUC != 0.5 && *row.AUC != 1 {
			off++
		}
	}
	if want := map[string]int{"network real": 8, "network broken": 6, "pearson-10ms real": 8, "pearson-10ms broken": 6, "lag real": 8, "lag broken": 6,
		"tick real": 4, "tick broken": 4, "tick-lag real": 4, "tick-lag broken": 4}; !reflect.DeepEqual(seen, want) || off < 30 {
		t.Errorf("rows %v, %d of them between", seen, off)
	}

	// a test is judged once
	was := getFile(t, filepath.Join(private, "report.json"))
	status, _, stderr, dir = judgeFlows(t, work)
	if status != 1 || !strings.Contains(stderr, "report.json is there already") || len(reports(t, dir)) != 0 || !bytes.Equal(was, getFile(t, filepath.Join(private, "report.json"))) {
		t.Errorf("a second judgement: status %d, stderr %q, files %v", status, stderr, reports(t, dir))
	}
}

// runs of a series in every number the rules ask for, made and not recorded. At
// none and fixed-70ms an exit is its entry 5 ms later, a constant lag. At the
// claimed levels all exits of a run are one row of ticks with a jitter of 10 us,
// so nothing in them names a flow and every attack ties all pairs of an entry
func seriesTraces(t *testing.T, plan flowPlan, part, started string, spoil func(*traceRow)) string {
	t.Helper()
	runs, err := plan.runs(part)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]flowRunKey, 0, len(runs))
	for k := range runs {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compareRuns)
	var b bytes.Buffer
	for i, k := range keys {
		c := plan.Levels[k.level]
		row := traceRow{traceHead: traceHead{Schema: traceSchema, Traffic: k.level, Repeat: k.repeat, BaseSeed: k.baseSeed, Seed: lab.Derive(k.baseSeed, uint64(k.repeat)),
			traceConfig: c, Rev: "abc", OrderIndex: i, Clean: true, Reasons: []string{}}, StartedAt: started, EndedAt: started}
		rng := rand.New(rand.NewSource(row.Seed))
		var ticks []int64
		if c.RelayPeriod > 0 {
			for x := rng.Int63n(c.RelayPeriod); x < c.Duration+c.RelayPeriod; x += c.RelayPeriod {
				ticks = append(ticks, x+rng.Int63n(20))
			}
		}
		for flow := range c.Flows {
			setup := -int64(1000 * (c.Flows - flow))
			entry, exit := []int64{setup}, []int64{setup + 200}
			for x := rng.Int63n(400_000); x < c.Duration; x += 1000 + rng.Int63n(400_000) {
				entry = append(entry, x)
				if c.RelayPeriod == 0 {
					exit = append(exit, x+5000)
				}
			}
			row.Entry, row.Exit = append(row.Entry, entry), append(row.Exit, append(exit, ticks...))
			row.EntryBack, row.ExitBack = append(row.EntryBack, []int64{}), append(row.ExitBack, []int64{})
		}
		if spoil != nil {
			spoil(&row)
		}
		zw := gzip.NewWriter(&b)
		if err := json.NewEncoder(zw).Encode(row); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	name := filepath.Join(t.TempDir(), "traces-"+part+".jsonl.gz")
	putFile(t, name, b.String())
	return name
}

const (
	beforeFreeze = "2026-01-01T00:00:00Z"
	afterFreeze  = "2026-01-03T00:00:00Z"
)

var frozenOn = time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)

// a whole series through every phase up to the scores of the linear stand-in
func seriesScored(t *testing.T, plan flowPlan, spoil func(*traceRow)) string {
	t.Helper()
	flowStand(t, plan)
	const work = "artifacts/series"
	mustPhase(t, "fit", work, seriesTraces(t, plan, "fit", beforeFreeze, nil), seriesTraces(t, plan, "choose", beforeFreeze, nil))
	freezeAt(t, work+"/shared", frozenOn, plan)
	mustPhase(t, "test", work, seriesTraces(t, plan, "test", afterFreeze, spoil))
	scoreBlind(t, work+"/shared")
	return work
}

func outcomesOf(verdicts []flowVerdict) map[string]string {
	out := map[string]string{}
	for _, v := range verdicts {
		out[v.Level] = v.Outcome
	}
	return out
}

// 24 runs to fit, 8 to choose, 30 and 120 to test, every rule of the plan at
// work: all AUCs of the claimed levels are 0.5, the leak planted in the same
// traces is seen, and the outcome is the corridor with code 0. On the levels
// that leak the lag is constant, so the lag attack has AUC 1 and top-1 1
func TestFlowSeriesComesToTheCorridor(t *testing.T) {
	plan := planOf(8, 10*time.Second, 24, 8, 30, 120)
	work := seriesScored(t, plan, nil)
	status, stdout, stderr, dir := judgeFlows(t, work)
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	r := readFlowReport(t, only(t, filepath.Join(dir, "flow-*.json")))
	want := map[string]string{"relay-70ms": "corridor", "both-70ms": "corridor"}
	if got := outcomesOf(r.All.Verdicts); !reflect.DeepEqual(got, want) || !reflect.DeepEqual(r.Final, []flowFinal{{"relay-70ms", "corridor", 1}, {"both-70ms", "corridor", 1}}) {
		t.Errorf("%v, final %v:\n%s", got, r.Final, stdout)
	}
	// 300 runs, 270 broken pairs, 40 runs of 2 levels with 9 plants; 4 attacks
	// at the 60 runs and 30 broken pairs without clocks, 6 elsewhere
	if n := 4*(60+30) + 6*(240+240+720); len(r.Rows) != n {
		t.Errorf("%d rows, want %d", len(r.Rows), n)
	}
	for _, row := range r.Rows {
		if row.Variant != "real" {
			continue
		}
		if claimed := row.Level == "relay-70ms" || row.Level == "both-70ms"; claimed && *row.AUC != 0.5 || !claimed && row.Attack == "lag" && (*row.AUC != 1 || *row.TopOne != 1) {
			t.Fatalf("%s", encode(t, row))
		}
	}
	for _, l := range r.All.Levels {
		// AUC 0.5 out of ties: at any threshold the rates are equal, so the TPR at
		// FPR 0.01 is 0.01 and the precision the base rate
		if l.Level == "relay-70ms" && l.Attack == "lag" && (l.Runs != 120 || *l.AUC != 0.5 || !nearTo(l.PrecisionFlows, 1.0/8) || !nearTo(l.PrecisionBase, 0.001)) {
			t.Errorf("%s", encode(t, l))
		}
	}
	for _, v := range r.All.Verdicts {
		if !strings.Contains(v.Statement, "the network trained on 24 runs of 8 flows, stay in the corridor [0.45, 0.55] at "+v.Level) || !strings.Contains(v.Statement, "is seen, shift: ") {
			t.Errorf("%s", v.Statement)
		}
	}

	// the same scores with another truth in private/
	again := func(name string, change func(*flowTruthRow)) (flowReport, string) {
		copied := "artifacts/" + name
		if err := os.CopyFS(copied, os.DirFS(work)); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(copied + "/private/report.json"); err != nil {
			t.Fatal(err)
		}
		truth, err := flowWork{private: copied + "/private"}.readTruth(partTest)
		if err != nil {
			t.Fatal(err)
		}
		for i := range truth.Runs {
			change(&truth.Runs[i])
		}
		putFile(t, copied+"/private/truth.json", string(reportBytes(t, truth)))
		status, stdout, stderr, dir := judgeFlows(t, copied)
		if status != 0 {
			t.Fatalf("status %d, stderr %q", status, stderr)
		}
		return readFlowReport(t, only(t, filepath.Join(dir, "flow-*.json"))), stdout
	}

	// the truth of none exchanged between two flows of eight: the network no
	// longer finds that level, so nothing it says elsewhere counts
	r, stdout = again("mixed", func(run *flowTruthRow) {
		if run.Level == "none" {
			run.Truth[0], run.Truth[1] = run.Truth[1], run.Truth[0]
		}
	})
	want = map[string]string{"relay-70ms": "instrument_failed", "both-70ms": "instrument_failed"}
	if got := outcomesOf(r.All.Verdicts); !reflect.DeepEqual(got, want) || !strings.Contains(r.All.Verdicts[0].Statement, "network failed K1") {
		t.Errorf("%v:\n%s", got, stdout)
	}

	// 20 runs of relay-70ms under load: the verdict stands on all 120, and beside
	// it that of the other 100 is named. The broken pair of repeat 119 has the
	// exits of a loaded run, so 21 pairs stay out
	r, stdout = again("loaded", func(run *flowTruthRow) {
		if run.Level == "relay-70ms" {
			run.Load, run.ExitLoad = &loadMark{LoadFlagged: run.Repeat < 20, LoadChecked: true}, &loadMark{LoadFlagged: run.ExitRepeat < 20, LoadChecked: true}
		}
	})
	want = map[string]string{"relay-70ms": "corridor", "both-70ms": "corridor"}
	if got := outcomesOf(r.All.Verdicts); !reflect.DeepEqual(got, want) || r.Flagged != 20 || r.Unchecked != 180 {
		t.Errorf("%v, %d under load, %d not measured", got, r.Flagged, r.Unchecked)
	}
	want["relay-70ms"] = "few_runs"
	if got := outcomesOf(r.Unflagged.Verdicts); !reflect.DeepEqual(got, want) || !slices.Equal(r.Differ, []string{"relay-70ms"}) || !strings.Contains(stdout, "without the 20 runs under load: few_runs") {
		t.Errorf("%v, differ %v:\n%s", got, r.Differ, stdout)
	}
	for _, c := range r.Unflagged.Checks {
		if c.Control == "K3" && c.Level == "relay-70ms" && c.Runs != 99 {
			t.Errorf("%s", encode(t, c))
		}
	}
}

func nearTo(got *float64, want float64) bool { return got != nil && math.Abs(*got-want) < 1e-9 }

func TestFlowScoreRefusals(t *testing.T) {
	recordNoise(t)
	plan := flowTestPlan()
	flowStand(t, plan)
	const base = "artifacts/base"
	mustPhase(t, "fit", base, recordTraces(t, 671, 2, fourLevels), recordTraces(t, 672, 2, fourLevels))
	freezeAt(t, base+"/shared", time.Now(), plan)
	time.Sleep(20 * time.Millisecond)
	mustPhase(t, "test", base, recordTraces(t, 673, 2, fourLevels))
	good := linearScores(t, base+"/shared")
	edit := func(f func([]matrixRow) []matrixRow) func(string) {
		return func(work string) {
			rows := make([]matrixRow, len(good))
			for i, r := range good {
				rows[i] = r
				rows[i].Scores = make([][]float64, len(r.Scores))
				for k, line := range r.Scores {
					rows[i].Scores[k] = slices.Clone(line)
				}
			}
			putLines(t, work+"/shared/scores.jsonl.gz", f(rows))
		}
	}
	text := func(old, new string) func(string) {
		return func(work string) {
			var b bytes.Buffer
			zw := gzip.NewWriter(&b)
			for i, r := range good {
				line := encode(t, r)
				if i == 3 {
					if !strings.Contains(line, old) {
						t.Fatalf("no %q in a line", old)
					}
					line = strings.Replace(line, old, new, 1)
				}
				fmt.Fprintln(zw, line)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			putFile(t, work+"/shared/scores.jsonl.gz", b.String())
		}
	}
	keep := edit(func(r []matrixRow) []matrixRow { return r })
	first := fmt.Sprintf(`"scores":[[%v,`, good[3].Scores[0][0])
	for i, c := range []struct {
		name  string
		spoil func(work string)
		want  string
		more  []string
	}{
		{"as it should be", keep, "", nil},
		{"no scores", func(string) {}, "scores.jsonl.gz", nil},
		{"a run missing at the end", edit(func(r []matrixRow) []matrixRow { return r[:len(r)-1] }), "has no run " + good[len(good)-1].Run, nil},
		{"a run missing", edit(func(r []matrixRow) []matrixRow { return slices.Delete(r, 2, 3) }), "where the export has " + good[2].Run, nil},
		{"a run more", edit(func(r []matrixRow) []matrixRow { return append(r, r[0]) }), "holds a run more", nil},
		{"two runs exchanged", edit(func(r []matrixRow) []matrixRow { r[0], r[1] = r[1], r[0]; return r }), "where the export has " + good[0].Run, nil},
		{"a flow missing", edit(func(r []matrixRow) []matrixRow { r[1].Scores = r[1].Scores[:3]; return r }), "3 rows of scores for 4 flows", nil},
		{"an exit more", edit(func(r []matrixRow) []matrixRow { r[1].Scores[2] = append(r[1].Scores[2], 0); return r }), "5 scores of entry 2 for 4 flows", nil},
		{"another model", edit(func(r []matrixRow) []matrixRow { r[0].Model = "x.npz"; return r }), `is scored by "x.npz"`, nil},
		{"another schema", edit(func(r []matrixRow) []matrixRow { r[0].Schema = "x"; return r }), `schema "x", want flow-scores-v1`, nil},
		{"NaN", text(first, `"scores":[[NaN,`), "invalid character", nil},
		{"no score", text(first, `"scores":[[null,`), "no score of entry 0 and exit 0", nil},
		{"out of range", text(first, `"scores":[[1e999,`), "cannot unmarshal number", nil},
		{"an unknown field", text(`"model"`, `"loss":1,"model"`), "unknown field", nil},
		{"the test changed", func(work string) {
			keep(work)
			rows := readLines[flowBlindRow](t, work+"/shared/test.jsonl.gz")
			rows[0].Exit[0] = append(rows[0].Exit[0], 1_000_000)
			putLines(t, work+"/shared/test.jsonl.gz", rows)
		}, "the export wrote", nil},
		{"weights changed", func(work string) {
			keep(work)
			putFile(t, work+"/shared/weights/none-real-counts-1.npz", "x")
		}, "the model was frozen on", nil},
		{"a file left behind", func(work string) {
			keep(work)
			putFile(t, work+"/shared/.tmp-1", "")
		}, ".tmp-1 has no place", nil},
		{"a truth that is no permutation", func(work string) {
			keep(work)
			truth, err := flowWork{private: work + "/private"}.readTruth(partTest)
			if err != nil {
				t.Fatal(err)
			}
			truth.Runs[0].Truth[0] = truth.Runs[0].Truth[1]
			putFile(t, work+"/private/truth.json", string(reportBytes(t, truth)))
		}, "a truth of 4 for 4 flows", nil},
		{"no truth", func(work string) {
			keep(work)
			_ = os.Remove(work + "/private/truth.json")
		}, "truth.json", nil},
		{"another plan given", func(work string) {
			keep(work)
			putFile(t, "other.json", "{}")
		}, "is not the plan of this directory", []string{"-flow-plan", "other.json"}},
		{"code of no commit", keep, "-rev abc-dirty names no commit", []string{"-rev", "abc-dirty"}},
	} {
		work := fmt.Sprintf("artifacts/%d", i)
		if err := os.CopyFS(work, os.DirFS(base)); err != nil {
			t.Fatal(err)
		}
		c.spoil(work)
		status, _, stderr, dir := judgeFlows(t, work, c.more...)
		if c.want == "" {
			if status != 0 {
				t.Errorf("%s: status %d, stderr %q", c.name, status, stderr)
			}
			continue
		}
		if status != 1 || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: status %d, stderr %q, want %q", c.name, status, stderr, c.want)
		}
		if _, err := os.Stat(work + "/private/report.json"); err == nil || len(reports(t, dir)) != 0 {
			t.Errorf("%s: a report was written", c.name)
		}
	}
	if status, _, stderr, _ := judgeFlows(t, "artifacts/none"); status != 1 || !strings.Contains(stderr, "plan.json") {
		t.Errorf("a score before a fit: status %d, stderr %q", status, stderr)
	}
}

// an attack reads one pair at a time: flows added to a run leave the scores of
// the others as they are, and exits in another order carry their scores along
func TestFlowScoresArePairwise(t *testing.T) {
	plan := planOf(8, 4*time.Second, 2, 2, 2, 2)
	c := plan.Levels["relay-70ms"]
	run := noisyRun(lab.Config{Flows: 8, Hops: 3, Duration: 4 * time.Second, Seed: 3})
	row := flowBlindRow{Level: "relay-70ms", Variant: "real"}
	for _, e := range traceMicros(run.Entry, run.Origin, run.ReadAt) {
		row.Entry = append(row.Entry, c.readable(e))
	}
	for _, x := range traceMicros(run.Exit, run.Origin, run.ReadAt) {
		row.Exit = append(row.Exit, c.readable(x))
	}
	all := plan.simpleAttacks(row, []int{0, 1, 2, 3, 4, 5, 6, 7})
	few := row
	few.Entry, few.Exit = row.Entry[:3], row.Exit[:3]
	order := []int{5, 2, 7, 0, 1, 6, 3, 4}
	moved, truth := row, make([]int, 8)
	moved.Exit = make([][]int64, 8)
	for flow, at := range order {
		moved.Exit[at], truth[flow] = row.Exit[flow], at
	}
	for a, scores := range plan.simpleAttacks(few, []int{0, 1, 2}) {
		for _, s := range scores {
			if want := all[a][8*s.Entry+s.Exit].Value; s.Value != want {
				t.Errorf("%s, pair %d %d: %v among 3 flows, %v among 8", a, s.Entry, s.Exit, s.Value, want)
			}
		}
	}
	for a, scores := range plan.simpleAttacks(moved, truth) {
		if got, want := metrics.AUC(scores), metrics.AUC(all[a]); got != want || want == 0.5 {
			t.Errorf("%s: AUC %v with the exits moved, %v before", a, got, want)
		}
	}
	// frames before the window and past the last one an attack reads: 4 s, and
	// 66.5 ms more for the windows shifted by the wait of the nodes
	wide := row
	wide.Entry, wide.Exit = nil, nil
	for i := range row.Entry {
		wide.Entry = append(wide.Entry, slices.Concat([]int64{-9000, -5}, row.Entry[i], []int64{4_066_500, 4_100_000}))
		wide.Exit = append(wide.Exit, slices.Concat([]int64{-7000, -1}, row.Exit[i], []int64{4_066_500, 4_070_000}))
	}
	if got := plan.simpleAttacks(wide, []int{0, 1, 2, 3, 4, 5, 6, 7}); !reflect.DeepEqual(got, all) {
		t.Error("frames outside the window change a score")
	}
	if len(all) != 5 {
		t.Errorf("%d attacks without training, want 5", len(all))
	}
}

// an attack with nothing to read has no AUC, not a chance: a single exit frame
// shows no clock, so all pairs of the two tick attacks are undefined, 4 of 4
func TestFlowResultWithoutAScore(t *testing.T) {
	plan := planOf(2, time.Second, 2, 2, 2, 2)
	row := flowBlindRow{Level: "relay-70ms", Variant: "real", Entry: [][]int64{{1000}, {2000}}, Exit: [][]int64{{500_000}, {600_000}}}
	s := plan.score(flowJob{row: row, truth: flowTruthRow{Level: "relay-70ms", Variant: "real", Truth: []int{0, 1}}})
	for _, r := range s.results {
		tick := r.Attack == "tick" || r.Attack == "tick-lag"
		if tick != (r.AUC == nil) || tick && r.Undefined != 4 || !tick && r.Undefined != 0 {
			t.Errorf("%s", encode(t, r))
		}
	}
	auc, unscored := gather([]flowScored{s})
	if cell := (flowCell{"relay-70ms", "real", "tick"}); unscored[cell] != 1 || !slices.Equal(auc[cell], []float64{0.5}) {
		t.Errorf("%v %v", auc, unscored)
	}
}

// the truth put in each of its 6 orders: over all of them every pair is the true
// one twice, so the AUCs of any matrix average to 0.5
func TestAUCOverEveryTruthIsAHalf(t *testing.T) {
	for _, m := range [][9]float64{{1, 2, 3, 4, 5, 6, 7, 8, 9}, {9, 1, 1, 0, 7, 1, 2, 2, 5}, {}} {
		sum := 0.0
		for _, truth := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
			var scores []metrics.Score
			for k, v := range m {
				scores = append(scores, metrics.Score{Entry: k / 3, Exit: k % 3, Value: v, True: truth[k/3] == k%3})
			}
			sum += metrics.AUC(scores)
		}
		if math.Abs(sum/6-0.5) > 1e-12 {
			t.Errorf("%v: %v", m, sum/6)
		}
	}
}

// the plan of the series in flownet/ asks for the runs the documents name: 24,
// 8, 30 and 120 repeats, 428 runs, 66 models, 16 judgements of broken pairs, and
// records what the trace set does by default
func TestFlowPlanOfTheSeries(t *testing.T) {
	raw := getFile(t, filepath.Join("..", "..", "flownet", "plan.json"))
	plan, err := parseFlowPlan(raw)
	if err != nil {
		t.Fatal(err)
	}
	if want := planOf(128, 30*time.Second, 24, 8, 30, 120); !reflect.DeepEqual(plan, want) {
		t.Errorf("the plan is not that of the series:\n%s", reportBytes(t, want))
	}
	runs, models := 0, 0
	for _, part := range flowParts {
		of, err := plan.runs(part)
		if err != nil {
			t.Fatal(err)
		}
		runs += len(of)
	}
	for _, l := range plan.levelNames() {
		for _, v := range plan.variantsAt(l) {
			models += len(plan.models(l, v))
		}
	}
	if runs != 428 || models != 66 || plan.brokenChecks() != 16 {
		t.Errorf("%d runs, %d models, %d judgements of broken pairs", runs, models, plan.brokenChecks())
	}
}

// scores 4e-7 apart are one after rounding to 1e-6, as sums added in another
// order must be: 0.1234564 and 0.1234561 are both 0.123456, 0.1234566 is
// 0.123457
func TestFlowScoresAreRounded(t *testing.T) {
	s := flowScoreRow{Scores: [][]*float64{{fp(0.1234564), fp(0.1234561)}, {fp(0.1234566), fp(-2)}}}
	got, err := s.scores(2, []int{1, 0})
	want := []metrics.Score{{Entry: 0, Exit: 0, Value: 0.123456}, {Entry: 0, Exit: 1, Value: 0.123456, True: true}, {Entry: 1, Exit: 0, Value: 0.123457, True: true}, {Entry: 1, Exit: 1, Value: -2}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%v, %v", got, err)
	}
	if _, err := (flowScoreRow{Scores: [][]*float64{{fp(1e308)}}}).scores(1, []int{0}); err == nil {
		t.Error("a score that rounds to infinity is taken")
	}
}
