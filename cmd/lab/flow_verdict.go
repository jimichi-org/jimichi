package main

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

const (
	outcomeLeak       = "leak"
	outcomeFewRuns    = "few_runs"
	outcomeInstrument = "instrument_failed"
	outcomeCorridor   = "corridor"
	outcomeNotShown   = "not_shown"

	// the controls by the names of docs/en/EXPERIMENT.md
	controlUnprotected = "K1"
	controlKnownLeak   = "K2"
	controlBroken      = "K3"
	controlPlanted     = "K5"
	controlRuns        = "runs"
	controlScores      = "scores"
)

type flowCell struct{ level, variant, attack string }

// what the clean runs of a test gave. The values of a cell stand in the order
// of the runs, so two attacks on one level and variant are pairs
type flowSample struct {
	auc map[flowCell][]float64
	// runs in which no pair had a score; their AUC stands as 0.5
	unscored map[flowCell]int
	// of all runs together at the first false positive rate of the plan
	tpr         map[flowCell]float64
	fit, choose map[string]int
}

func (s flowSample) real(level, attack string) []float64 {
	return s.auc[flowCell{level, variantReal, attack}]
}

// one condition of a control. Low and High bound the median the condition is
// about, at Confidence
type flowCheck struct {
	Control    string   `json:"control"`
	Level      string   `json:"level"`
	Attack     string   `json:"attack"`
	Against    string   `json:"against"`
	Variant    string   `json:"variant"`
	What       string   `json:"what"`
	Runs       int      `json:"runs"`
	Value      *float64 `json:"value"`
	Low        *float64 `json:"low"`
	High       *float64 `json:"high"`
	Confidence *float64 `json:"confidence"`
	Want       string   `json:"want"`
	Pass       bool     `json:"pass"`
}

type flowVerdict struct {
	Level   string `json:"level"`
	Outcome string `json:"outcome"`
	Runs    int    `json:"clean_runs"`
	// attacks whose median leaves 0.5
	Leaks []string `json:"leaks"`
	// a leak every admitted attack of which stays inside the corridor
	Weak        bool             `json:"weak"`
	PlantedSeen bool             `json:"planted_seen"`
	Attacks     []flowVerdictRow `json:"attacks"`
	// the chance of the corridor at this number of runs when there is nothing to
	// find, six independent attacks, at the spread of the model and of the plan
	Power       *float64 `json:"power_at_model_spread"`
	PowerSpread *float64 `json:"power_at_plan_spread"`
	Statement   string   `json:"statement"`
}

type flowVerdictRow struct {
	Attack   string   `json:"attack"`
	Admitted bool     `json:"admitted"`
	Failed   []string `json:"failed_controls"`
	Median   *float64 `json:"auc_median"`
	Low      *float64 `json:"auc_median_low"`
	High     *float64 `json:"auc_median_high"`
	// the outer bounds of the two quantiles, which the corridor limits
	QuantileLow  *float64 `json:"lower_quantile_low"`
	QuantileHigh *float64 `json:"upper_quantile_high"`
	Corridor     bool     `json:"in_corridor"`
}

// how one attack answers a planted leak as it grows
type flowCurve struct {
	Level  string           `json:"level"`
	Attack string           `json:"attack"`
	Form   string           `json:"form"`
	Points []flowCurvePoint `json:"points"`
	// the least strength from which on it is seen at every larger one, null when
	// the attack does not see this form
	From *int `json:"seen_from"`
}

type flowCurvePoint struct {
	Strength int      `json:"strength"`
	Runs     int      `json:"runs"`
	Median   *float64 `json:"auc_median"`
	Low      *float64 `json:"auc_median_low"`
	High     *float64 `json:"auc_median_high"`
	Seen     bool     `json:"seen"`
}

// whether the network beats every simple attack at a level
type flowAdvantage struct {
	Level    string           `json:"level"`
	Against  []flowComparison `json:"against"`
	P        *float64         `json:"p"`
	Adjusted *float64         `json:"p_holm"`
	Shown    bool             `json:"shown"`
}

type flowComparison struct {
	Attack string `json:"attack"`
	// the median of the simple attack lies below 0.5, so it is read the other
	// way round, which can only help it
	Reversed bool     `json:"reversed"`
	P        *float64 `json:"p"`
	Effect   *float64 `json:"rank_biserial"`
}

type flowJudgement struct {
	Checks    []flowCheck     `json:"controls"`
	Curves    []flowCurve     `json:"curves"`
	Verdicts  []flowVerdict   `json:"verdicts"`
	Advantage []flowAdvantage `json:"advantage"`
}

type flowJudge struct {
	p flowPlan
	s flowSample
	// the controls an attack failed, by level and attack
	failed map[flowCell][]string
	out    flowJudgement
}

func (p flowPlan) judge(s flowSample) flowJudgement {
	j := &flowJudge{p: p, s: s, failed: map[flowCell][]string{}}
	j.against(controlUnprotected, p.Controls.Unprotected, p.Thresholds.Unprotected)
	j.against(controlKnownLeak, p.Controls.KnownLeak, p.Thresholds.KnownLeak)
	j.broken()
	j.counts()
	for _, l := range p.Claims {
		j.curves(l)
		j.out.Verdicts = append(j.out.Verdicts, j.verdict(l, j.planted(l)))
	}
	j.advantage()
	return j.out
}

// keeps a condition, and an attack that did not meet it out of the levels
func (j *flowJudge) add(c flowCheck, levels ...string) {
	j.out.Checks = append(j.out.Checks, c)
	if c.Pass {
		return
	}
	for _, l := range levels {
		cell := flowCell{level: l, attack: c.Attack}
		if !slices.Contains(j.failed[cell], c.Control) {
			j.failed[cell] = append(j.failed[cell], c.Control)
		}
	}
}

func medianAt(v []float64, level float64) metrics.Interval {
	return metrics.QuantileInterval(v, 0.5, level)
}

func holds(iv metrics.Interval, v float64) bool { return iv.Low <= v && v <= iv.High }

func within(iv metrics.Interval, limits [2]float64) bool {
	return iv.Low >= limits[0] && iv.High <= limits[1]
}

// false for an interval without bounds: what was not measured shows nothing
func beyond(iv metrics.Interval, limits [2]float64) bool {
	return !math.IsNaN(iv.Low) && !math.IsNaN(iv.High) && (iv.Low > limits[1] || iv.High < limits[0])
}

func (c flowCheck) at(iv metrics.Interval, level float64) flowCheck {
	c.Value, c.Low, c.High, c.Confidence = opt(iv.Point), opt(iv.Low), opt(iv.High), &level
	return c
}

// the network has to find what the window attack finds on a level that leaks
func (j *flowJudge) against(control, level string, t flowAgainst) {
	auc := j.s.real(level, attackNetwork)
	base := flowCheck{Control: control, Level: level, Attack: attackNetwork, Variant: variantReal, Runs: len(auc)}
	c, median := base, medianAt(auc, 0)
	c.What, c.Value, c.Want = "median AUC", opt(median.Point), fmt.Sprintf("at least %v", t.MedianAUC)
	c.Pass = median.Point >= t.MedianAUC
	j.add(c, j.p.Claims...)
	for _, a := range []string{attackPearson10, attackPearson100} {
		other := j.s.real(level, a)
		diff := make([]float64, min(len(auc), len(other)))
		for i := range diff {
			diff[i] = auc[i] - other[i]
		}
		confidence := 1 - j.p.Thresholds.Alpha
		iv := medianAt(diff, confidence)
		c = base.at(iv, confidence)
		c.Against, c.What, c.Want = a, "median difference of the AUC in a run", fmt.Sprintf("lower bound at least %v", -t.AUCMargin)
		c.Pass = iv.Low >= -t.AUCMargin
		j.add(c, j.p.Claims...)

		got, want := j.pooled(level, attackNetwork), j.pooled(level, a)
		c = base
		c.Against, c.What, c.Value = a, "difference of the TPR of all runs together", opt(got-want)
		c.Want, c.Pass = fmt.Sprintf("at least %v", -t.TPRMargin), got-want >= -t.TPRMargin
		j.add(c, j.p.Claims...)
	}
}

func (j *flowJudge) pooled(level, attack string) float64 {
	v, ok := j.s.tpr[flowCell{level, variantReal, attack}]
	if !ok {
		return math.NaN()
	}
	return v
}

// pairs of two runs have nothing in common, so an attack that links them reads
// something it should not
func (j *flowJudge) broken() {
	confidence := 1 - j.p.Thresholds.BrokenAlpha/float64(j.p.brokenChecks())
	for _, l := range j.p.Controls.Broken {
		claimed := slices.Contains(j.p.Claims, l)
		for _, a := range j.p.attacksAt(l) {
			cell := flowCell{l, variantBroken, a}
			iv := medianAt(j.s.auc[cell], confidence)
			c := flowCheck{Control: controlBroken, Level: l, Attack: a, Variant: variantBroken, What: "median AUC", Runs: len(j.s.auc[cell]), Want: "the interval holds 0.5"}.at(iv, confidence)
			c.Pass = holds(iv, 0.5) && j.s.unscored[cell] == 0
			if claimed {
				c.Want += fmt.Sprintf(" and lies in [%v, %v]", j.p.Thresholds.Corridor[0], j.p.Thresholds.Corridor[1])
				c.Pass = c.Pass && within(iv, j.p.Thresholds.Corridor)
			}
			levels := []string{l}
			if a == attackNetwork && l == j.p.Controls.KnownLeak {
				levels = j.p.Claims
			}
			j.add(c, levels...)
		}
	}
}

func (j *flowJudge) counts() {
	count := func(level, what string, got, least int) {
		v := float64(got)
		j.add(flowCheck{Control: controlRuns, Level: level, Attack: attackNetwork, Variant: variantReal, What: what, Runs: got, Value: &v,
			Want: fmt.Sprintf("at least %d", least), Pass: got >= least}, j.p.Claims...)
	}
	t := j.p.Thresholds
	for _, l := range j.p.levelNames() {
		count(l, "clean runs to fit", j.s.fit[l], t.FitRuns)
		count(l, "clean runs to choose", j.s.choose[l], t.ChooseRuns)
	}
	for _, l := range []string{j.p.Controls.Unprotected, j.p.Controls.KnownLeak} {
		count(l, "clean runs of the test", len(j.s.real(l, attackNetwork)), t.ControlRuns)
	}
}

// a leak of either form, at the strength of the plan for this very level, is
// seen by an attack that is admitted here
func (j *flowJudge) planted(level string) bool {
	seen := true
	confidence := 1 - j.p.Thresholds.Alpha/float64(len(j.p.Attacks))
	for _, form := range []string{formShift, formLate} {
		variant := j.p.controlStrength(level, form).variant()
		found := false
		for _, a := range j.p.attacksAt(level) {
			v := j.s.auc[flowCell{level, variant, a}]
			iv := medianAt(v, confidence)
			c := flowCheck{Control: controlPlanted, Level: level, Attack: a, Variant: variant, What: "median AUC", Runs: len(v),
				Want: fmt.Sprintf("the interval of one admitted attack outside [%v, %v]", j.p.Thresholds.PlantedOut[0], j.p.Thresholds.PlantedOut[1])}.at(iv, confidence)
			c.Pass = beyond(iv, j.p.Thresholds.PlantedOut) && j.admitted(level, a)
			found = found || c.Pass
			// no attack is judged by it, the corridor of the level is
			j.out.Checks = append(j.out.Checks, c)
		}
		seen = seen && found
	}
	return seen
}

func (j *flowJudge) admitted(level, attack string) bool {
	return len(j.failed[flowCell{level: level, attack: attack}]) == 0
}

func (j *flowJudge) curves(level string) {
	confidence := j.leakConfidence()
	for _, form := range []string{formShift, formLate} {
		for _, a := range j.p.attacksAt(level) {
			c := flowCurve{Level: level, Attack: a, Form: form}
			for _, plant := range j.p.plants(form) {
				v := j.s.auc[flowCell{level, plant.variant(), a}]
				iv := medianAt(v, confidence)
				c.Points = append(c.Points, flowCurvePoint{plant.strength, len(v), opt(iv.Point), opt(iv.Low), opt(iv.High), beyond(iv, [2]float64{0.5, 0.5})})
			}
			for i := len(c.Points) - 1; i >= 0 && c.Points[i].Seen; i-- {
				c.From = &c.Points[i].Strength
			}
			j.out.Curves = append(j.out.Curves, c)
		}
	}
}

// every attack at every claimed level
func (j *flowJudge) leakConfidence() float64 {
	return 1 - j.p.Thresholds.Alpha/float64(len(j.p.Claims)*len(j.p.Attacks))
}

func (p flowPlan) corridorRule() metrics.CorridorRule {
	t := p.Thresholds
	return metrics.CorridorRule{Margin: (t.Corridor[1] - t.Corridor[0]) / 2, Share: t.Quantiles[0],
		QuantileLevel: 1 - t.Alpha/float64(len(p.Claims)), MedianLevel: 1 - t.Alpha/float64(len(p.Claims)*len(p.Attacks))}
}

// the chance that every attack passes over runs of flows
func (p flowPlan) corridorPower(runs int, spread float64) float64 {
	return math.Pow(p.corridorRule().Power(runs, spread), float64(len(p.Attacks)))
}

// the table of EXPERIMENT, "Learned correlator": the first line that holds
func (j *flowJudge) verdict(level string, planted bool) flowVerdict {
	t, rule := j.p.Thresholds, j.p.corridorRule()
	v := flowVerdict{Level: level, Leaks: []string{}, PlantedSeen: planted}
	allIn, allAdmitted, inside := true, true, true
	for _, a := range j.p.Attacks {
		auc := j.s.real(level, a)
		v.Runs = max(v.Runs, len(auc))
		leak := medianAt(auc, rule.MedianLevel)
		low, high := metrics.QuantileInterval(auc, t.Quantiles[0], rule.QuantileLevel).Low, metrics.QuantileInterval(auc, t.Quantiles[1], rule.QuantileLevel).High
		row := flowVerdictRow{Attack: a, Admitted: j.admitted(level, a), Failed: slices.Clone(j.failed[flowCell{level: level, attack: a}]),
			Median: opt(leak.Point), Low: opt(leak.Low), High: opt(leak.High), QuantileLow: opt(low), QuantileHigh: opt(high),
			Corridor: low >= t.Corridor[0] && high <= t.Corridor[1]}
		if row.Admitted {
			if beyond(leak, [2]float64{0.5, 0.5}) {
				v.Leaks = append(v.Leaks, a)
			}
			inside = inside && row.Corridor
		}
		// 0.5 in place of a score may stand against a leak, not for a corridor
		if j.s.unscored[flowCell{level, variantReal, a}] > 0 {
			row.Failed = append(row.Failed, controlScores)
		}
		if row.Failed == nil {
			row.Failed = []string{}
		}
		allIn, allAdmitted = allIn && row.Corridor, allAdmitted && len(row.Failed) == 0
		v.Attacks = append(v.Attacks, row)
	}
	switch {
	case len(v.Leaks) > 0:
		v.Outcome, v.Weak = outcomeLeak, inside
	case v.Runs < t.ClaimRuns:
		v.Outcome = outcomeFewRuns
	case !allAdmitted:
		v.Outcome = outcomeInstrument
	case planted && allIn:
		v.Outcome = outcomeCorridor
	default:
		v.Outcome = outcomeNotShown
	}
	if v.Runs > 0 {
		model := metrics.NullAUCSpread(j.p.Levels[level].Flows)
		v.Power, v.PowerSpread = opt(j.p.corridorPower(v.Runs, model)), opt(j.p.corridorPower(v.Runs, t.Spread*model))
	}
	v.Statement = j.statement(v)
	return v
}

func (j *flowJudge) statement(v flowVerdict) string {
	figure := func(a string) string {
		r := v.Attacks[slices.IndexFunc(v.Attacks, func(r flowVerdictRow) bool { return r.Attack == a })]
		return fmt.Sprintf("%s (median AUC %.3f, [%.3f, %.3f])", a, *r.Median, *r.Low, *r.High)
	}
	switch v.Outcome {
	case outcomeLeak:
		var by []string
		for _, a := range v.Leaks {
			by = append(by, figure(a))
		}
		s := v.Level + " is linked by " + strings.Join(by, ", ")
		if v.Weak {
			s += "; weakly, inside the corridor"
		}
		return s
	case outcomeFewRuns:
		return fmt.Sprintf("%d clean runs of %s, no claim under %d", v.Runs, v.Level, j.p.Thresholds.ClaimRuns)
	case outcomeInstrument:
		var why []string
		for _, r := range v.Attacks {
			if len(r.Failed) > 0 {
				why = append(why, r.Attack+" failed "+strings.Join(r.Failed, ", "))
			}
		}
		return fmt.Sprintf("no claim about %s: %s", v.Level, strings.Join(why, "; "))
	case outcomeCorridor:
		return fmt.Sprintf("these six attacks, the network trained on %d runs of %d flows, stay in the corridor [%v, %v] at %s; %s",
			j.s.fit[v.Level], j.p.Levels[v.Level].Flows, j.p.Thresholds.Corridor[0], j.p.Thresholds.Corridor[1], v.Level, j.sensitivity(v.Level))
	}
	s := "neither linking nor the corridor is shown at " + v.Level
	if !v.PlantedSeen {
		s += "; the leak planted in this level is not seen, so a null would mean nothing"
	}
	return s
}

func (j *flowJudge) sensitivity(level string) string {
	var forms []string
	for _, form := range []string{formShift, formLate} {
		unit := "%"
		if form == formLate {
			unit = " us"
		}
		var seen []string
		for _, c := range j.out.Curves {
			if c.Level != level || c.Form != form {
				continue
			}
			if c.From == nil {
				seen = append(seen, c.Attack+" not at all")
			} else {
				seen = append(seen, fmt.Sprintf("%s from %d%s", c.Attack, *c.From, unit))
			}
		}
		forms = append(forms, form+": "+strings.Join(seen, ", "))
	}
	return "a leak planted in the same level is seen, " + strings.Join(forms, "; ")
}

func (j *flowJudge) advantage() {
	var p []float64
	for _, l := range j.p.Claims {
		network := j.s.real(l, attackNetwork)
		a := flowAdvantage{Level: l, Shown: j.admitted(l, attackNetwork)}
		worst := 0.0
		for _, simple := range j.p.Attacks {
			if simple == attackNetwork {
				continue
			}
			other := slices.Clone(j.s.real(l, simple))
			c := flowComparison{Attack: simple, Reversed: metrics.Median(other) < 0.5}
			if c.Reversed {
				for i := range other {
					other[i] = 1 - other[i]
				}
			}
			test, ok := metrics.WilcoxonExact(network, other, min(max(1, len(network)), 512))
			if !ok {
				test.P = math.NaN()
			}
			c.P, c.Effect = opt(test.P), opt(test.Effect)
			// NaN stays, as it does in Holm
			worst = math.Max(worst, test.P)
			a.Shown = a.Shown && test.Effect > 0
			a.Against = append(a.Against, c)
		}
		a.P = opt(worst)
		p = append(p, worst)
		j.out.Advantage = append(j.out.Advantage, a)
	}
	for i, adjusted := range metrics.Holm(p) {
		a := &j.out.Advantage[i]
		a.Adjusted = opt(adjusted)
		a.Shown = a.Shown && adjusted <= j.p.Thresholds.Alpha
	}
}

// what stands for a level once a series has had both of its attempts: a second
// one never replaces what the first came to
type flowFinal struct {
	Level   string `json:"level"`
	Outcome string `json:"outcome"`
	Attempt int    `json:"attempt"`
}

func settled(outcome string) bool {
	return outcome == outcomeLeak || outcome == outcomeCorridor || outcome == outcomeNotShown
}

func finalOutcomes(verdicts []flowVerdict, attempt int, first *flowFirst) []flowFinal {
	var out []flowFinal
	for _, v := range verdicts {
		f := flowFinal{v.Level, v.Outcome, attempt}
		if first != nil && settled(first.Outcomes[v.Level]) {
			f.Outcome, f.Attempt = first.Outcomes[v.Level], 1
		}
		out = append(out, f)
	}
	return out
}

// a pilot of six runs has no interval at the levels of the series, so its gates
// look at medians. It lets a series go on or not, and changes nothing in it
type flowGate struct {
	Gate   string `json:"gate"`
	Level  string `json:"level"`
	Attack string `json:"attack"`
	// what the median of this attack is over, or the share of the clean runs
	Runs  int      `json:"runs"`
	Value *float64 `json:"value"`
	Want  string   `json:"want"`
	Pass  bool     `json:"pass"`
	// a plan is frozen as it is without the others too, which is then written
	Required bool `json:"required"`
}

// simple holds the attacks without training over every part, test all of them
// over the test
func (p flowPlan) gates(test, simple map[flowCell][]float64, clean, asked int) []flowGate {
	var out []flowGate
	median := func(gate string, cell flowCell, from map[flowCell][]float64, want string, pass func(float64) bool) flowGate {
		m := metrics.Median(from[cell])
		return flowGate{Gate: gate, Level: cell.level, Attack: cell.attack, Runs: len(from[cell]), Value: opt(m), Want: want, Pass: pass(m), Required: true}
	}
	source := func(attack string) map[flowCell][]float64 {
		if attack == attackNetwork {
			return test
		}
		return simple
	}
	least := func(gate, level string, limit float64) {
		out = append(out, median(gate, flowCell{level, variantReal, attackNetwork}, test, fmt.Sprintf("at least %v", limit), func(m float64) bool { return m >= limit }))
	}
	least(controlUnprotected, p.Controls.Unprotected, p.Thresholds.Unprotected.MedianAUC)
	least(controlKnownLeak, p.Controls.KnownLeak, p.Thresholds.KnownLeak.MedianAUC)
	in, off := p.Thresholds.Corridor, p.Thresholds.PlantedOut
	for _, l := range p.Controls.Broken {
		for _, a := range p.attacksAt(l) {
			out = append(out, median(controlBroken, flowCell{l, variantBroken, a}, source(a), fmt.Sprintf("in [%v, %v]", in[0], in[1]), func(m float64) bool { return m >= in[0] && m <= in[1] }))
		}
	}
	for _, l := range p.Claims {
		for _, form := range []string{formShift, formLate} {
			variant := p.controlStrength(l, form).variant()
			best := flowGate{}
			for _, a := range p.attacksAt(l) {
				g := median(controlPlanted, flowCell{l, variant, a}, source(a), fmt.Sprintf("one attack outside [%v, %v] on %s", off[0], off[1], variant), func(m float64) bool { return m < off[0] || m > off[1] })
				if g.Value != nil && (best.Value == nil || math.Abs(*g.Value-0.5) > math.Abs(*best.Value-0.5)) {
					best = g
				}
			}
			best.Gate, best.Level, best.Required = controlPlanted, l, l != levelBoth
			out = append(out, best)
		}
	}
	share := math.NaN()
	if asked > 0 {
		share = float64(clean) / float64(asked)
	}
	return append(out, flowGate{Gate: "clean runs", Runs: asked, Value: opt(share), Want: fmt.Sprintf("at least %v", p.Thresholds.PilotClean), Pass: share >= p.Thresholds.PilotClean, Required: true})
}
