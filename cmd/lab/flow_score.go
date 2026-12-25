package main

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
)

// what the attacker gives back: for a run, entries down and exits across as in
// the export. A null among the scores would decode as 0, so it has a pointer
type flowScoreRow struct {
	Schema string       `json:"schema"`
	Run    string       `json:"run"`
	Model  string       `json:"model"`
	Scores [][]*float64 `json:"scores"`
}

// what the first attempt of a series came to, fixed before the second one is
// trained
type flowFirst struct {
	// a recording that stopped for good left no report
	Stopped  bool              `json:"stopped"`
	Report   string            `json:"report_sha256"`
	Outcomes map[string]string `json:"outcomes"`
}

const firstStopped = "stopped"

// whether the series may be tried again, and what of it already stands
func (p flowPlan) firstAttempt(name string) (*flowFirst, error) {
	switch {
	case p.Attempt == 1 && name == "":
		return nil, nil
	case p.Attempt == 1:
		return nil, errors.New("-flow-first is of the second attempt, the plan is of the first")
	case name == "":
		return nil, fmt.Errorf("a second attempt needs -flow-first, the report of the first one or the word %s", firstStopped)
	case name == firstStopped:
		return &flowFirst{Stopped: true, Outcomes: map[string]string{}}, nil
	}
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var r flowReport
	if err := decodeStrict(b, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	switch {
	case r.Schema != flowReportSchema || r.Plan.Pilot || r.Plan.Attempt != 1:
		return nil, fmt.Errorf("%s is no report of a first attempt", name)
	case !reflect.DeepEqual(r.Plan.Levels, p.Levels) || !reflect.DeepEqual(r.Plan.flowRules, p.flowRules) ||
		!reflect.DeepEqual(r.Plan.partsWithoutSeeds(), p.partsWithoutSeeds()):
		return nil, fmt.Errorf("%s is of a plan with other parts, levels or rules", name)
	}
	first := &flowFirst{Outcomes: map[string]string{}}
	open := false
	for _, f := range r.Final {
		first.Outcomes[f.Level] = f.Outcome
		open = open || !settled(f.Outcome)
	}
	if !open {
		return nil, fmt.Errorf("%s: every level has its outcome, and a second attempt would only be another look", name)
	}
	first.Report, err = sha256Of(b)
	return first, err
}

type flowReport struct {
	Schema string `json:"schema"`
	// of the code that scored and of the traces
	Rev       string `json:"rev"`
	TracesRev string `json:"traces_rev"`
	ScoredAt  string `json:"scored_at"`
	// SHA-256 of the files the report rests on
	Files map[string]string `json:"files_sha256"`
	// and of the code of the network, as it was frozen
	Code     map[string]string `json:"code_sha256"`
	Plan     flowPlan          `json:"plan"`
	Frozen   string            `json:"frozen_at"`
	Models   []flowChosen      `json:"models"`
	First    *flowFirst        `json:"first_attempt"`
	Traces   []flowSource      `json:"traces"`
	Repeated []flowRepeated    `json:"repeated"`
	Unclean  []flowUnclean     `json:"unclean"`
	// clean runs of the test whose load was over the limit, and those without a
	// full measure of it
	Flagged   int         `json:"load_flagged_runs"`
	Unchecked int         `json:"load_unchecked_runs"`
	Final     []flowFinal `json:"final"`
	All       flowView    `json:"all"`
	// the same over the runs that were not flagged
	Unflagged flowView `json:"unflagged"`
	// levels whose outcome differs between the two
	Differ []string    `json:"outcomes_differ"`
	Pilot  *flowPilot  `json:"pilot"`
	Rows   []flowRowOf `json:"rows"`
}

type flowView struct {
	Levels []flowLevelRow `json:"levels"`
	flowJudgement
}

type flowPilot struct {
	Gates []flowGate `json:"gates"`
	// the largest spread of the AUC on broken pairs, attacks without training
	// over every part, and the power of the series at it
	SpreadLevel  string   `json:"spread_level"`
	SpreadAttack string   `json:"spread_attack"`
	Spread       *float64 `json:"spread"`
	SpreadModel  *float64 `json:"spread_of_the_model"`
	Power        *float64 `json:"power_at_spread"`
}

// one attack on one row of the test
type flowRowOf struct {
	Run          string `json:"run"`
	Level        string `json:"level"`
	Variant      string `json:"variant"`
	BaseSeed     int64  `json:"base_seed"`
	Repeat       int    `json:"repeat"`
	ExitBaseSeed int64  `json:"exit_base_seed"`
	ExitRepeat   int    `json:"exit_repeat"`
	Flagged      bool   `json:"load_flagged"`
	Checked      bool   `json:"load_checked"`
	flowResult
}

// null throughout when no pair has a score
type flowResult struct {
	Attack    string   `json:"attack"`
	AUC       *float64 `json:"auc"`
	TopOne    *float64 `json:"top1"`
	TrueRank  *float64 `json:"true_rank"`
	TPR       *float64 `json:"tpr_at_fpr_0.01"`
	Undefined int      `json:"undefined_pairs"`
	// of the runs as recorded, for the rates over all of them together
	values []float64
}

// descriptive, over the clean runs of a level as they were recorded
type flowLevelRow struct {
	Level    string `json:"level"`
	Attack   string `json:"attack"`
	Runs     int    `json:"clean_runs"`
	Unscored int    `json:"unscored_runs"`
	// a run without a score counts as 0.5 here and in the rates
	AUC      *float64         `json:"auc_median"`
	AUCMin   *float64         `json:"auc_min"`
	AUCMax   *float64         `json:"auc_max"`
	TopOne   *float64         `json:"top1_median"`
	TrueRank *float64         `json:"true_rank_median"`
	Pooled   []flowPooledRate `json:"pooled"`
	TPR      *float64         `json:"tpr_at_fpr_0.01_median"`
	TPRMin   *float64         `json:"tpr_at_fpr_0.01_min"`
	TPRMax   *float64         `json:"tpr_at_fpr_0.01_max"`
	// at the pooled rate of the first false positive rate
	PrecisionFlows *float64 `json:"precision_at_1_over_f"`
	BaseRate       float64  `json:"base_rate"`
	PrecisionBase  *float64 `json:"precision_at_base_rate"`
}

type flowPooledRate struct {
	FPR float64  `json:"fpr"`
	TPR *float64 `json:"tpr"`
}

// a gzip file of one value a line, read one by one
type lineReader struct {
	name string
	f    *os.File
	d    *json.Decoder
}

func openLines(name string) (*lineReader, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("%s: %w", filepath.Base(name), err), f.Close())
	}
	d := json.NewDecoder(zr)
	d.DisallowUnknownFields()
	return &lineReader{name: filepath.Base(name), f: f, d: d}, nil
}

// io.EOF bare at the end of a whole file
func (r *lineReader) next(v any) error {
	err := r.d.Decode(v)
	if err != nil && err != io.EOF {
		err = fmt.Errorf("%s: %w", r.name, err)
	}
	return err
}

// io.EOF bare as well when there is nothing more in any of them
func ended(files ...*lineReader) error {
	for _, r := range files {
		var extra json.RawMessage
		if err := r.next(&extra); err == nil {
			return fmt.Errorf("%s holds a run more than the export", r.name)
		} else if err != io.EOF {
			return err
		}
	}
	return io.EOF
}

func (r *lineReader) close() { _ = r.f.Close() }

// the matrix of the network as scores. Rounding keeps a tie one when the
// machine adds up in another order
func (s flowScoreRow) scores(flows int, truth []int) ([]metrics.Score, error) {
	if len(s.Scores) != flows {
		return nil, fmt.Errorf("%d rows of scores for %d flows", len(s.Scores), flows)
	}
	out := make([]metrics.Score, 0, flows*flows)
	for i, line := range s.Scores {
		if len(line) != flows {
			return nil, fmt.Errorf("%d scores of entry %d for %d flows", len(line), i, flows)
		}
		for j, v := range line {
			if v == nil {
				return nil, fmt.Errorf("no score of entry %d and exit %d", i, j)
			}
			value := math.Round(*v*1e6) / 1e6
			if math.IsNaN(value) || math.IsInf(value, 0) {
				return nil, fmt.Errorf("score %v of entry %d and exit %d", *v, i, j)
			}
			out = append(out, metrics.Score{Entry: i, Exit: j, Value: value, True: truth[i] == j})
		}
	}
	return out, nil
}

func durations(frames [][]int64) [][]time.Duration {
	out := make([][]time.Duration, len(frames))
	for i, us := range frames {
		out[i] = make([]time.Duration, len(us))
		for k, v := range us {
			out[i][k] = micros(v)
		}
	}
	return out
}

func (c traceConfig) nodeOffset() time.Duration {
	return lab.NodeOffset(lab.Config{Hops: c.Hops, RelayPeriod: micros(c.RelayPeriod), RelayDelay: micros(c.RelayDelay)})
}

// the attacks without training on a row of an export
func (p flowPlan) simpleAttacks(row flowBlindRow, truth []int) map[string][]metrics.Score {
	c := p.Levels[row.Level]
	entry, exit := durations(row.Entry), durations(row.Exit)
	pairs := make(map[int]int, len(truth))
	for i, j := range truth {
		pairs[i] = j
	}
	window, offset := micros(c.Duration), c.nodeOffset()
	pearson := func(bin time.Duration) []metrics.Score {
		in, out := make([][]float64, len(entry)), make([][]float64, len(exit))
		for i, frames := range entry {
			in[i] = metrics.Bin(frames, window, bin)
		}
		for i, frames := range exit {
			shifted := make([]time.Duration, len(frames))
			for k, x := range frames {
				shifted[k] = x - offset
			}
			out[i] = metrics.Bin(shifted, window, bin)
		}
		return metrics.ScorePairs(in, out, pairs)
	}
	out := map[string][]metrics.Score{}
	for _, a := range p.attacksAt(row.Level) {
		switch a {
		case attackPearson10:
			out[a] = pearson(10 * time.Millisecond)
		case attackPearson100:
			out[a] = pearson(100 * time.Millisecond)
		case attackLag:
			out[a] = metrics.LagScores(entry, exit, window, pairs)
		case attackTick:
			out[a] = metrics.TickScores(entry, exit, window, pairs, c.Hops)
		case attackTickLag:
			out[a] = metrics.TickLagScores(entry, exit, window, pairs)
		}
	}
	return out
}

func resultOf(attack string, scores []metrics.Score, flows int, keep bool) flowResult {
	r := flowResult{Attack: attack}
	// the network has no such score, its values are its own
	if attack != attackNetwork {
		r.Undefined = metrics.UndefinedPairs(scores)
	}
	if r.Undefined < len(scores) {
		r.AUC, r.TopOne = opt(metrics.AUC(scores)), opt(metrics.TopOneAccuracy(scores, flows))
		r.TrueRank, r.TPR = opt(metrics.TrueRank(scores)), opt(metrics.TPRAtFPR(scores, 0.01))
	}
	if keep {
		r.values = make([]float64, len(scores))
		for i, s := range scores {
			r.values[i] = s.Value
		}
	}
	return r
}

type flowScored struct {
	truth   flowTruthRow
	results []flowResult
}

func (s flowScored) flagged() bool {
	return s.truth.Load != nil && s.truth.Load.LoadFlagged || s.truth.ExitLoad != nil && s.truth.ExitLoad.LoadFlagged
}

func (s flowScored) checked() bool {
	return s.truth.Load != nil && s.truth.Load.LoadChecked && s.truth.ExitLoad != nil && s.truth.ExitLoad.LoadChecked
}

func permutation(truth []int, flows int) bool {
	sorted := slices.Sorted(slices.Values(truth))
	for i, v := range sorted {
		if v != i {
			return false
		}
	}
	return len(truth) == flows
}

// one line of an export, its scores by the network beside it when there are any
type flowJob struct {
	row     flowBlindRow
	truth   flowTruthRow
	network []metrics.Score
}

func (p flowPlan) score(job flowJob) flowScored {
	flows := p.Levels[job.row.Level].Flows
	keep := job.row.Variant == variantReal && job.network != nil
	out := flowScored{truth: job.truth}
	simple := p.simpleAttacks(job.row, job.truth.Truth)
	for _, a := range p.attacksAt(job.row.Level) {
		scores := simple[a]
		if a == attackNetwork {
			scores = job.network
		}
		if scores != nil {
			out.results = append(out.results, resultOf(a, scores, flows, keep))
		}
	}
	return out
}

// every line of the exports, several at a time; next gives them in order and
// io.EOF after the last, and the results keep that order
func (p flowPlan) scoreAll(next func() (flowJob, error)) ([]flowScored, error) {
	var (
		wg   sync.WaitGroup
		out  []*flowScored
		room = make(chan struct{}, runtime.GOMAXPROCS(0))
	)
	defer wg.Wait()
	for {
		job, err := next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		slot := new(flowScored)
		out = append(out, slot)
		room <- struct{}{}
		wg.Go(func() {
			*slot = p.score(job)
			<-room
		})
	}
	wg.Wait()
	rows := make([]flowScored, len(out))
	for i, s := range out {
		rows[i] = *s
	}
	return rows, nil
}

func (p flowPlan) checkRow(row flowBlindRow, schema string, truth flowTruthRow) error {
	flows := p.Levels[row.Level].Flows
	switch {
	case row.Schema != schema:
		return fmt.Errorf("schema %q, want %s", row.Schema, schema)
	case row.Run != truth.Run || row.Level != truth.Level || row.Variant != truth.Variant:
		return fmt.Errorf("run %s, %s %s, where the truth has %s, %s %s", row.Run, row.Level, row.Variant, truth.Run, truth.Level, truth.Variant)
	case len(row.Entry) != flows || len(row.Exit) != flows || !permutation(truth.Truth, flows):
		return fmt.Errorf("run %s: %d entries, %d exits and a truth of %d for %d flows", row.Run, len(row.Entry), len(row.Exit), len(truth.Truth), flows)
	}
	return nil
}

// the test with the matrices of the network, both in the order of the export
func (w flowWork) scoredTest(p flowPlan, z flowFrozen, truth flowTruth) ([]flowScored, error) {
	rows, err := openLines(w.part(partTest))
	if err != nil {
		return nil, err
	}
	defer rows.close()
	scores, err := openLines(w.scores())
	if err != nil {
		return nil, err
	}
	defer scores.close()
	models := map[[2]string]string{}
	for _, c := range z.Chosen {
		models[[2]string{c.Level, c.Variant}] = c.Weights
	}
	i := 0
	return p.scoreAll(func() (flowJob, error) {
		if i == len(truth.Runs) {
			return flowJob{}, ended(rows, scores)
		}
		job := flowJob{truth: truth.Runs[i]}
		i++
		if err := rows.next(&job.row); err == io.EOF {
			return job, fmt.Errorf("%s ends before the run %s", rows.name, job.truth.Run)
		} else if err != nil {
			return job, err
		}
		if err := p.checkRow(job.row, flowBlindSchema, job.truth); err != nil {
			return job, fmt.Errorf("%s: %w", rows.name, err)
		}
		var s flowScoreRow
		err := scores.next(&s)
		model := models[[2]string{job.row.Level, job.row.Variant}]
		switch {
		case err == io.EOF:
			return job, fmt.Errorf("%s has no run %s", scores.name, job.row.Run)
		case err != nil:
			return job, err
		case s.Schema != flowScoresSchema:
			return job, fmt.Errorf("%s: schema %q, want %s", scores.name, s.Schema, flowScoresSchema)
		case s.Run != job.row.Run:
			return job, fmt.Errorf("%s has the run %q where the export has %s", scores.name, s.Run, job.row.Run)
		case s.Model != model:
			return job, fmt.Errorf("%s: %s is scored by %q, the model frozen for it is %s", scores.name, s.Run, s.Model, model)
		}
		if job.network, err = s.scores(p.Levels[job.row.Level].Flows, job.truth.Truth); err != nil {
			return job, fmt.Errorf("%s, run %s: %w", scores.name, s.Run, err)
		}
		return job, nil
	})
}

// the control rows of the parts the network was trained on, by the attacks that
// were not: a pilot reads its simple attacks off every part
func (w flowWork) scoredControls(p flowPlan, part string, truth flowTruth) ([]flowScored, error) {
	rows, err := openLines(w.part(part))
	if err != nil {
		return nil, err
	}
	defer rows.close()
	of := slices.DeleteFunc(slices.Clone(truth.Runs), func(r flowTruthRow) bool { return r.Part != part })
	i := 0
	return p.scoreAll(func() (flowJob, error) {
		for {
			if i == len(of) {
				return flowJob{}, ended(rows)
			}
			var row flowFitRow
			job := flowJob{truth: of[i]}
			i++
			if err := rows.next(&row); err == io.EOF {
				return job, fmt.Errorf("%s ends before the run %s", rows.name, job.truth.Run)
			} else if err != nil {
				return job, err
			}
			if err := p.checkRow(row.flowBlindRow, flowFitSchema, job.truth); err != nil {
				return job, fmt.Errorf("%s: %w", rows.name, err)
			}
			if job.row = row.flowBlindRow; job.row.Variant != variantReal {
				return job, nil
			}
		}
	})
}

func gather(rows []flowScored) (auc map[flowCell][]float64, unscored map[flowCell]int) {
	auc, unscored = map[flowCell][]float64{}, map[flowCell]int{}
	for _, r := range rows {
		for _, a := range r.results {
			cell := flowCell{r.truth.Level, r.truth.Variant, a.Attack}
			if a.AUC == nil {
				unscored[cell]++
				auc[cell] = append(auc[cell], 0.5)
			} else {
				auc[cell] = append(auc[cell], *a.AUC)
			}
		}
	}
	return auc, unscored
}

func cleanRuns(t flowTruth, part string) map[string]int {
	out := map[string]int{}
	for _, r := range t.Runs {
		if r.Part == part && r.Variant == variantReal {
			out[r.Level]++
		}
	}
	return out
}

// the rows in the order of the seeds and repeats, so that nothing of the hidden
// names decides which run is paired with which
func (p flowPlan) view(rows []flowScored, fitted flowTruth) flowView {
	auc, unscored := gather(rows)
	s := flowSample{auc: auc, unscored: unscored, tpr: map[flowCell]float64{}, fit: cleanRuns(fitted, partFit), choose: cleanRuns(fitted, partChoose)}
	v := flowView{Levels: []flowLevelRow{}}
	for _, l := range p.levelNames() {
		for _, a := range p.attacksAt(l) {
			row := p.levelRow(l, a, rows)
			row.Unscored = unscored[flowCell{l, variantReal, a}]
			if tpr := row.Pooled[0].TPR; tpr != nil {
				s.tpr[flowCell{l, variantReal, a}] = *tpr
			}
			v.Levels = append(v.Levels, row)
		}
	}
	if !p.Pilot {
		v.flowJudgement = p.judge(s)
	}
	return v
}

func (p flowPlan) levelRow(level, attack string, rows []flowScored) flowLevelRow {
	out := flowLevelRow{Level: level, Attack: attack, BaseRate: p.Thresholds.BaseRate}
	flows := p.Levels[level].Flows
	var auc, top, rank, tpr []float64
	var pooled []metrics.Score
	for _, r := range rows {
		i := slices.IndexFunc(r.results, func(a flowResult) bool { return a.Attack == attack })
		if r.truth.Level != level || r.truth.Variant != variantReal || i < 0 {
			continue
		}
		a := r.results[i]
		out.Runs++
		if a.AUC == nil {
			auc = append(auc, 0.5)
		} else {
			auc, top, rank, tpr = append(auc, *a.AUC), append(top, *a.TopOne), append(rank, *a.TrueRank), append(tpr, *a.TPR)
		}
		for k, v := range a.values {
			pooled = append(pooled, metrics.Score{Entry: k / flows, Exit: k % flows, Value: v, True: r.truth.Truth[k/flows] == k%flows})
		}
	}
	out.AUC, out.TopOne, out.TrueRank, out.TPR = opt(metrics.Median(auc)), opt(metrics.Median(top)), opt(metrics.Median(rank)), opt(metrics.Median(tpr))
	if len(auc) > 0 {
		out.AUCMin, out.AUCMax = opt(slices.Min(auc)), opt(slices.Max(auc))
	}
	if len(tpr) > 0 {
		out.TPRMin, out.TPRMax = opt(slices.Min(tpr)), opt(slices.Max(tpr))
	}
	for i, fpr := range p.Thresholds.FPR {
		v := metrics.TPRAtFPR(pooled, fpr)
		out.Pooled = append(out.Pooled, flowPooledRate{fpr, opt(v)})
		if i == 0 {
			out.PrecisionFlows = opt(metrics.PrecisionAtBaseRate(v, fpr, 1/float64(flows)))
			out.PrecisionBase = opt(metrics.PrecisionAtBaseRate(v, fpr, out.BaseRate))
		}
	}
	return out
}

func (p flowPlan) pilotOf(test, others []flowScored, clean, asked int) *flowPilot {
	of, _ := gather(test)
	simple, _ := gather(slices.Concat(test, others))
	out := &flowPilot{Gates: p.gates(of, simple, clean, asked)}
	for _, l := range p.Controls.Broken {
		for _, a := range p.attacksAt(l) {
			if a == attackNetwork {
				continue
			}
			if sd := metrics.SampleDeviation(simple[flowCell{l, variantBroken, a}]); !math.IsNaN(sd) && (out.Spread == nil || sd > *out.Spread) {
				out.SpreadLevel, out.SpreadAttack, out.Spread = l, a, &sd
				out.SpreadModel = opt(metrics.NullAUCSpread(p.Levels[l].Flows))
				out.Power = opt(p.corridorPower(p.Thresholds.PowerRuns, sd))
			}
		}
	}
	return out
}

func scoreFlows(f flowFlags, w flowWork, stdout io.Writer) error {
	began := time.Now()
	if err := errors.Join(absent(w.report()), w.sharedHolds(w.plan(), w.part(partFit), w.part(partChoose), w.frozen(), w.weights(), w.part(partTest), w.scores())); err != nil {
		return err
	}
	plan, raw, err := w.readPlan(f.plan)
	if err != nil {
		return err
	}
	if namesNoCommit(f.rev) && !plan.Pilot {
		return fmt.Errorf("-rev %s names no commit", f.rev)
	}
	fitted, err := w.readTruth(partFit)
	if err != nil {
		return err
	}
	z, _, err := w.checkFrozen(plan, raw, fitted)
	if err != nil {
		return err
	}
	truth, err := w.readTruth(partTest)
	if err != nil {
		return err
	}
	if fitted.Plan != z.Plan || truth.Plan != z.Plan || fitted.Rev != truth.Rev {
		return errors.New("the exports are of two plans or two revisions")
	}
	r := flowReport{Schema: flowReportSchema, Rev: f.rev, TracesRev: truth.Rev, ScoredAt: stamp(began), Files: map[string]string{}, Code: z.Code, Plan: plan, Frozen: z.Frozen,
		Models: z.Chosen, First: truth.First, Traces: slices.Concat(fitted.Traces, truth.Traces), Repeated: slices.Concat(fitted.Repeated, truth.Repeated),
		Unclean: slices.Concat(fitted.Unclean, truth.Unclean), Differ: []string{}, Final: []flowFinal{}}
	for _, name := range []string{w.plan(), w.part(partFit), w.part(partChoose), w.frozen(), w.part(partTest), w.scores(), w.truth(partFit), w.truth(partTest)} {
		if r.Files[filepath.Base(name)], err = fileSHA256(name); err != nil {
			return err
		}
	}
	test := filepath.Base(w.part(partTest))
	if r.Files[test] != truth.Exports[test] {
		return fmt.Errorf("%s: SHA-256 %s, the export wrote %s", test, r.Files[test], truth.Exports[test])
	}
	rows, err := w.scoredTest(plan, z, truth)
	if err != nil {
		return err
	}
	byRun := func(a, b flowScored) int {
		key := func(r flowTruthRow) flowRunKey { return flowRunKey{r.Level, r.BaseSeed, r.Repeat} }
		return compareRuns(key(a.truth), key(b.truth))
	}
	slices.SortStableFunc(rows, func(a, b flowScored) int {
		if c := strings.Compare(a.truth.Variant, b.truth.Variant); c != 0 {
			return c
		}
		return byRun(a, b)
	})
	var quiet []flowScored
	for _, s := range rows {
		if !s.flagged() {
			quiet = append(quiet, s)
		}
		if s.truth.Variant == variantReal {
			if s.flagged() {
				r.Flagged++
			}
			if !s.checked() {
				r.Unchecked++
			}
		}
		for _, a := range s.results {
			t := s.truth
			r.Rows = append(r.Rows, flowRowOf{t.Run, t.Level, t.Variant, t.BaseSeed, t.Repeat, t.ExitBaseSeed, t.ExitRepeat, s.flagged(), s.checked(), a})
		}
	}
	r.All = plan.view(rows, fitted)
	r.Unflagged = r.All
	if len(quiet) < len(rows) {
		r.Unflagged = plan.view(quiet, fitted)
	}
	if plan.Pilot {
		var others []flowScored
		for _, part := range []string{partFit, partChoose} {
			more, err := w.scoredControls(plan, part, fitted)
			if err != nil {
				return err
			}
			others = append(others, more...)
		}
		clean := 0
		for _, n := range slices.Concat(slices.Collect(maps.Values(cleanRuns(fitted, partFit))), slices.Collect(maps.Values(cleanRuns(fitted, partChoose))), slices.Collect(maps.Values(cleanRuns(truth, partTest)))) {
			clean += n
		}
		r.Pilot = plan.pilotOf(rows, others, clean, clean+len(r.Unclean))
	} else {
		r.Final = finalOutcomes(r.All.Verdicts, plan.Attempt, truth.First)
		for i, v := range r.All.Verdicts {
			if r.Unflagged.Verdicts[i].Outcome != v.Outcome {
				r.Differ = append(r.Differ, v.Level)
			}
		}
	}
	out := filepath.Join(f.out, "flow-"+began.UTC().Format("20060102-150405")+".json")
	files := pending{}
	defer files.drop()
	// the copy in private closes the directory: a test is scored once
	if err := errors.Join(files.report(out, 0o644, r), files.report(w.report(), 0o600, r)); err != nil {
		return err
	}
	if err := files.commit(); err != nil {
		return err
	}
	r.print(stdout)
	fmt.Fprintf(stdout, "\nscored in %s\nreport: %s\n", time.Since(began).Round(time.Second), out)
	return nil
}

func (r flowReport) print(w io.Writer) {
	if r.Rev != r.TracesRev {
		fmt.Fprintf(w, "scored by the code of %s, recorded by that of %s\n", r.Rev, r.TracesRev)
	}
	number := func(v *float64) string {
		if v == nil {
			return "    -"
		}
		return fmt.Sprintf("%.3f", *v)
	}
	fmt.Fprintf(w, "%-11s %-13s %5s %7s %7s %7s %7s %7s\n", "level", "attack", "runs", "auc", "min", "max", "top1", "tpr1%")
	for _, l := range r.All.Levels {
		fmt.Fprintf(w, "%-11s %-13s %5d %7s %7s %7s %7s %7s\n", l.Level, l.Attack, l.Runs, number(l.AUC), number(l.AUCMin), number(l.AUCMax), number(l.TopOne), number(l.Pooled[0].TPR))
	}
	for _, c := range r.All.Checks {
		if !c.Pass && c.Control != controlPlanted {
			fmt.Fprintf(w, "%s failed at %s by %s: %s %s, want %s\n", c.Control, c.Level, c.Attack, c.What, number(c.Value), c.Want)
		}
	}
	for i, v := range r.All.Verdicts {
		fmt.Fprintf(w, "\n%s: %s over %d clean runs\n  %s\n", v.Level, v.Outcome, v.Runs, v.Statement)
		if f := r.Final[i]; f.Attempt != r.Plan.Attempt {
			fmt.Fprintf(w, "  the outcome of the level stays that of attempt %d, %s\n", f.Attempt, f.Outcome)
		}
		if slices.Contains(r.Differ, v.Level) {
			u := r.Unflagged.Verdicts[i]
			fmt.Fprintf(w, "  without the %d runs under load: %s\n  %s\n", r.Flagged, u.Outcome, u.Statement)
		}
	}
	for _, a := range r.All.Advantage {
		if a.Shown {
			fmt.Fprintf(w, "%s: the network links better than each simple attack, p %s\n", a.Level, number(a.Adjusted))
		} else {
			fmt.Fprintf(w, "%s: the network showed no advantage over the simple attacks\n", a.Level)
		}
	}
	if r.Pilot != nil {
		for _, g := range r.Pilot.Gates {
			state := "passed"
			if !g.Pass {
				state = "not passed"
				if !g.Required {
					state += ", not required"
				}
			}
			fmt.Fprintf(w, "gate %s %s %s: %s, %s, %s\n", g.Gate, g.Level, g.Attack, number(g.Value), g.Want, state)
		}
	}
	fmt.Fprintf(w, "\n%d runs under load, %d not measured in full, %d not clean, %d recorded more than once\n", r.Flagged, r.Unchecked, len(r.Unclean), len(r.Repeated))
}
