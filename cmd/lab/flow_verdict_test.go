package main

import (
	"math"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

// n values from low to high in even steps, their middle (low+high)/2
func evenly(n int, low, high float64) []float64 {
	out := make([]float64, n)
	for i := range out {
		out[i] = low + (high-low)*float64(i)/float64(n-1)
	}
	return out
}

// a series in which every control passes and nothing is linked: 30 runs of the
// levels that leak with AUC 1, 120 of the claimed ones spread evenly over
// [0.47, 0.53], broken pairs over the same, and plants seen by the network alone
func quietSample(p flowPlan) flowSample {
	s := flowSample{auc: map[flowCell][]float64{}, unscored: map[flowCell]int{}, tpr: map[flowCell]float64{}, fit: map[string]int{}, choose: map[string]int{}}
	for _, l := range p.levelNames() {
		s.fit[l], s.choose[l] = 24, 8
		n, claimed := 30, slices.Contains(p.Claims, l)
		if claimed {
			n = 120
		}
		for _, a := range p.attacksAt(l) {
			for _, v := range p.variantsAt(l) {
				cell := flowCell{l, v, a}
				switch {
				case v == variantReal && !claimed:
					s.auc[cell], s.tpr[cell] = evenly(n, 1, 1), 1
				case v == variantReal || v == variantBroken:
					s.auc[cell], s.tpr[cell] = evenly(n, 0.47, 0.53), 0.01
				case a == attackNetwork:
					s.auc[cell] = evenly(40, 0.8, 0.9)
				default:
					s.auc[cell] = evenly(40, 0.45, 0.55)
				}
			}
		}
	}
	return s
}

func TestFlowVerdictTable(t *testing.T) {
	const relay, both = "relay-70ms", "both-70ms"
	p := planOf(128, 30*time.Second, 24, 8, 30, 120)
	set := func(level, variant, attack string, v []float64) func(flowSample) {
		return func(s flowSample) { s.auc[flowCell{level, variant, attack}] = v }
	}
	every := func(level, variant string, v []float64) func(flowSample) {
		return func(s flowSample) {
			for _, a := range p.Attacks {
				s.auc[flowCell{level, variant, a}] = v
			}
		}
	}
	noNetwork := set("none", variantReal, attackNetwork, evenly(30, 0.9, 0.9))
	for _, c := range []struct {
		name        string
		spoil       []func(flowSample)
		relay, both string
		say         string
	}{
		{"nothing to find", nil, "corridor", "corridor", "stay in the corridor [0.45, 0.55] at relay-70ms"},
		{"every AUC at 0.5", []func(flowSample){every(relay, variantReal, evenly(120, 0.5, 0.5)), every(both, variantReal, evenly(120, 0.5, 0.5))}, "corridor", "corridor", "stay in"},

		// line 1, before all others
		{"a simple attack links", []func(flowSample){set(relay, variantReal, attackTick, evenly(120, 0.6, 0.7))}, "leak", "corridor", "relay-70ms is linked by tick (median AUC 0.650"},
		{"an AUC below 0.5 links as well", []func(flowSample){set(relay, variantReal, attackTickLag, evenly(120, 0.3, 0.4))}, "leak", "corridor", "is linked by tick-lag (median AUC 0.350"},
		{"the network links", []func(flowSample){set(both, variantReal, attackNetwork, evenly(120, 0.6, 0.7))}, "corridor", "leak", ""},
		{"a leak inside the corridor", []func(flowSample){set(relay, variantReal, attackLag, evenly(120, 0.505, 0.525))}, "leak", "corridor", "weakly, inside the corridor"},
		{"a simple attack links and the network is not admitted", []func(flowSample){noNetwork, set(relay, variantReal, attackLag, evenly(120, 0.6, 0.7))}, "leak", "instrument_failed", "linked by lag"},
		{"a leak over few runs", []func(flowSample){every(relay, variantReal, evenly(60, 0.6, 0.7))}, "leak", "corridor", ""},
		{"a leak with its plant unseen", []func(flowSample){set(relay, "late-100", attackNetwork, evenly(40, 0.45, 0.55)), set(relay, variantReal, attackLag, evenly(120, 0.6, 0.7))}, "leak", "corridor", ""},
		{"only an attack that is not admitted links", []func(flowSample){noNetwork, set(relay, variantReal, attackNetwork, evenly(120, 0.6, 0.7))}, "instrument_failed", "instrument_failed", "network failed K1"},

		// line 2, before the controls
		{"109 clean runs", []func(flowSample){every(relay, variantReal, evenly(109, 0.47, 0.53))}, "few_runs", "corridor", "109 clean runs of relay-70ms, no claim under 110"},
		{"110 clean runs", []func(flowSample){every(relay, variantReal, evenly(110, 0.47, 0.53))}, "corridor", "corridor", ""},
		{"few runs and no network", []func(flowSample){noNetwork, every(relay, variantReal, evenly(109, 0.47, 0.53))}, "few_runs", "instrument_failed", ""},
		{"no run at all", []func(flowSample){every(relay, variantReal, nil)}, "few_runs", "corridor", "0 clean runs"},

		// line 3
		{"K1, the median", []func(flowSample){noNetwork}, "instrument_failed", "instrument_failed", "no claim about relay-70ms: network failed K1"},
		{"K1, against the window attack in a run", []func(flowSample){set("none", variantReal, attackNetwork, evenly(30, 0.9985, 0.9995))}, "instrument_failed", "instrument_failed", "K1"},
		{"K1, the rate", []func(flowSample){func(s flowSample) { s.tpr[flowCell{"none", variantReal, attackNetwork}] = 0.99 }}, "instrument_failed", "instrument_failed", "K1"},
		{"K2, the median", []func(flowSample){set("fixed-70ms", variantReal, attackNetwork, evenly(30, 0.98, 0.98)), set("fixed-70ms", variantReal, attackPearson10, evenly(30, 0.9, 0.9)), set("fixed-70ms", variantReal, attackPearson100, evenly(30, 0.9, 0.9))}, "instrument_failed", "instrument_failed", "network failed K2"},
		{"K2 lets the network be weaker by 0.004", []func(flowSample){set("fixed-70ms", variantReal, attackNetwork, evenly(30, 0.996, 0.996))}, "corridor", "corridor", ""},
		{"K3 of the network on fixed counts for both levels", []func(flowSample){set("fixed-70ms", variantBroken, attackNetwork, evenly(30, 0.6, 0.7))}, "instrument_failed", "instrument_failed", "network failed K3"},
		{"K3 of a simple attack on fixed counts for neither", []func(flowSample){set("fixed-70ms", variantBroken, attackLag, evenly(30, 0.6, 0.7))}, "corridor", "corridor", ""},
		{"K3 of the network at one level", []func(flowSample){set(both, variantBroken, attackNetwork, evenly(120, 0.6, 0.7))}, "corridor", "instrument_failed", ""},
		{"K3 of a simple attack at one level", []func(flowSample){set(relay, variantBroken, attackTick, evenly(120, 0.52, 0.53))}, "instrument_failed", "corridor", "tick failed K3"},
		// holds 0.5 and is far too wide to say so
		{"K3 with an interval out of the corridor", []func(flowSample){set(relay, variantBroken, attackTick, evenly(120, 0.2, 0.8))}, "instrument_failed", "corridor", "tick failed K3"},
		{"broken pairs without a score", []func(flowSample){func(s flowSample) { s.unscored[flowCell{relay, variantBroken, attackTick}] = 1 }}, "instrument_failed", "corridor", "tick failed K3"},
		{"no broken pairs", []func(flowSample){set(relay, variantBroken, attackTick, nil)}, "instrument_failed", "corridor", "tick failed K3"},
		{"a run without a score", []func(flowSample){func(s flowSample) { s.unscored[flowCell{relay, variantReal, attackTick}] = 1 }}, "instrument_failed", "corridor", "tick failed scores"},
		{"few runs to fit", []func(flowSample){func(s flowSample) { s.fit["none"] = 19 }}, "instrument_failed", "instrument_failed", "network failed runs"},
		{"few runs to choose", []func(flowSample){func(s flowSample) { s.choose[both] = 5 }}, "instrument_failed", "instrument_failed", "network failed runs"},
		{"few runs of a control", []func(flowSample){func(s flowSample) {
			for _, a := range p.attacksAt("fixed-70ms") {
				s.auc[flowCell{"fixed-70ms", variantReal, a}] = evenly(24, 1, 1)
			}
		}}, "instrument_failed", "instrument_failed", "network failed runs"},

		// lines 4 and 5
		{"K5 not met at one level", []func(flowSample){set(both, "shift-30", attackNetwork, evenly(40, 0.45, 0.55))}, "corridor", "not_shown", ""},
		{"a plant seen by another attack below 0.4", []func(flowSample){set(relay, "late-100", attackNetwork, evenly(40, 0.45, 0.55)), set(relay, "late-100", attackTick, evenly(40, 0.3, 0.39))}, "corridor", "corridor", ""},
		{"a plant seen by an attack that is not admitted", []func(flowSample){set(relay, variantReal, attackTick, evenly(120, 0.6, 0.7)), set(relay, "late-100", attackNetwork, evenly(40, 0.45, 0.55)),
			set(relay, "late-100", attackTick, evenly(40, 0.3, 0.39)), set(relay, variantBroken, attackTick, evenly(120, 0.6, 0.7))}, "instrument_failed", "corridor", ""},
		{"a strong plant does not stand for the one of the plan", []func(flowSample){set(relay, "late-100", attackNetwork, evenly(40, 0.45, 0.55)), set(relay, "late-500", attackNetwork, evenly(40, 0.9, 1))}, "not_shown", "corridor", "is not seen"},
		{"one attack too wide", []func(flowSample){set(relay, variantReal, attackPearson100, evenly(120, 0.4, 0.6))}, "not_shown", "corridor", "neither linking nor the corridor is shown at relay-70ms"},
	} {
		s := quietSample(p)
		for _, f := range c.spoil {
			f(s)
		}
		v := p.judge(s).Verdicts
		if got := outcomesOf(v); got[relay] != c.relay || got[both] != c.both || !strings.Contains(v[0].Statement, c.say) {
			t.Errorf("%s: %v, want %s and %s; %s", c.name, got, c.relay, c.both, v[0].Statement)
		}
		if c.name == "a plant seen by an attack that is not admitted" && v[0].PlantedSeen {
			t.Errorf("%s: counted", c.name)
		}
		if weak := c.name == "a leak inside the corridor"; v[0].Weak != weak {
			t.Errorf("%s: weak %v", c.name, v[0].Weak)
		}
		// NaN has no JSON
		encode(t, p.judge(s))
	}
}

// the ranks behind the rules, over values equal to their rank/(n+1). At n = 120
// and q = 1/2, P(X <= 43) = 0.00122 and P(X <= 44) = 0.00223 stand around
// 0.05/12/2 = 0.00208: x_(44) and x_(77) for a leak. K3 at 0.01/16/2 = 0.0003125,
// between P(X <= 40) = 0.000165 and P(X <= 41) = 0.000333: x_(41) and x_(80).
// The quantiles at q = 0.2 and 0.05/2/2 = 0.0125, between P(X <= 14) = 0.0114 and
// P(X <= 15) = 0.0218: x_(15), and x_(106) from the other side. At n = 30 K1 and
// K2 at 0.025, between P(X <= 9) = 0.0214 and P(X <= 10) = 0.0494: x_(10) and
// x_(21); K3 between P(X <= 5) = 0.000162 and P(X <= 6) = 0.000715: x_(6) and
// x_(25). At n = 40 K5 at 0.05/6/2 = 0.00417, between P(X <= 11) = 0.00321 and
// P(X <= 12) = 0.00829: x_(12) and x_(29); the curve at 0.00208, between
// P(X <= 10) = 0.00111 and P(X <= 11): x_(11) and x_(30)
func TestFlowBoundsKnownAnswer(t *testing.T) {
	p := planOf(128, 30*time.Second, 24, 8, 30, 120)
	ranks := func(n int) []float64 {
		out := make([]float64, n)
		for i := range out {
			out[i] = float64(i+1) / float64(n+1)
		}
		return out
	}
	s := quietSample(p)
	for cell := range s.auc {
		switch {
		case cell.variant == variantReal && (cell.level == "none" || cell.level == "fixed-70ms"):
			// the difference of the network and the window attack is the rank
			if s.auc[cell] = ranks(30); cell.attack != attackNetwork {
				s.auc[cell] = evenly(30, 0, 0)
			}
		default:
			s.auc[cell] = ranks(len(s.auc[cell]))
		}
	}
	j := p.judge(s)
	is := func(what string, low, high *float64, n, lo, hi int) {
		t.Helper()
		if !nearTo(low, float64(lo)/float64(n+1)) || !nearTo(high, float64(hi)/float64(n+1)) {
			t.Errorf("%s: %s and %s, want x_(%d) and x_(%d) of %d", what, encode(t, low), encode(t, high), lo, hi, n)
		}
	}
	for _, v := range j.Verdicts {
		for _, r := range v.Attacks {
			is("leak", r.Low, r.High, 120, 44, 77)
			is("corridor", r.QuantileLow, r.QuantileHigh, 120, 15, 106)
		}
	}
	seen := map[string]int{}
	for _, c := range j.Checks {
		seen[c.Control]++
		switch {
		case (c.Control == "K1" || c.Control == "K2") && c.Low != nil:
			is(c.Control, c.Low, c.High, 30, 10, 21)
		case c.Control == "K3" && c.Level == "fixed-70ms":
			is("K3 of 30", c.Low, c.High, 30, 6, 25)
		case c.Control == "K3":
			is("K3 of 120", c.Low, c.High, 120, 41, 80)
		case c.Control == "K5":
			is("K5", c.Low, c.High, 40, 12, 29)
		}
	}
	for _, c := range j.Curves {
		for _, point := range c.Points {
			is("curve", point.Low, point.High, 40, 11, 30)
		}
	}
	// a median and two comparisons of two kinds for K1 and K2, 16 broken pairs,
	// 2 forms at 2 levels by 6 attacks, counts of 3 kinds
	if want := map[string]int{"K1": 5, "K2": 5, "K3": 16, "K5": 24, "runs": 10}; !reflect.DeepEqual(seen, want) {
		t.Errorf("controls %v, want %v", seen, want)
	}
}

// seen at 1, not at 3, seen at 10 and 30: only from 10 on every larger strength
// is, so 10 it is; an attack that sees the largest alone has 30, and one that
// misses the largest sees nothing
func TestFlowCurveKnownAnswer(t *testing.T) {
	p := planOf(128, 30*time.Second, 24, 8, 30, 120)
	s := quietSample(p)
	off, on := evenly(40, 0.45, 0.55), evenly(40, 0.7, 0.8)
	for attack, seen := range map[string][4]bool{attackNetwork: {true, false, true, true}, attackLag: {false, false, false, true}, attackTick: {true, true, true, false}} {
		for i, strength := range []string{"shift-1", "shift-3", "shift-10", "shift-30"} {
			s.auc[flowCell{"relay-70ms", strength, attack}] = off
			if seen[i] {
				s.auc[flowCell{"relay-70ms", strength, attack}] = on
			}
		}
	}
	want := map[string]int{attackNetwork: 10, attackLag: 30, attackTick: 0}
	for _, c := range p.judge(s).Curves {
		at, ok := want[c.Attack]
		if !ok || c.Level != "relay-70ms" || c.Form != "shift" {
			continue
		}
		if (c.From == nil) != (at == 0) || at != 0 && *c.From != at {
			t.Errorf("%s: seen from %s, want %d", c.Attack, encode(t, c.From), at)
		}
		delete(want, c.Attack)
	}
	if len(want) != 0 {
		t.Errorf("no curve of %v", want)
	}
}

// eight runs in which the network is above each simple attack, by a different
// margin each: W is 36 of 36, the two-sided exact p 2/2^8 = 0.0078125 for each
// of the five and so for the level, twice that by Holm for the smaller of two
// levels. At the other level one attack ties the network in every run, p = 1. An
// attack below 0.5 is read the other way round, and at 1 - 0.1 = 0.9 it beats a
// network of 0.8
func TestFlowAdvantageKnownAnswer(t *testing.T) {
	p := planOf(128, 30*time.Second, 24, 8, 30, 120)
	s := quietSample(p)
	fill := func(level, attack string, v []float64) { s.auc[flowCell{level, variantReal, attack}] = v }
	for _, l := range p.Claims {
		for i, a := range p.Attacks {
			if i == 0 {
				fill(l, a, evenly(8, 0.8, 0.87))
			} else {
				fill(l, a, evenly(8, 0.5, 0.5))
			}
		}
	}
	fill("both-70ms", attackLag, evenly(8, 0.8, 0.87))
	a := p.judge(s).Advantage
	if !a[0].Shown || !nearTo(a[0].P, 0.0078125) || !nearTo(a[0].Adjusted, 0.015625) || !nearTo(a[0].Against[0].Effect, 1) {
		t.Errorf("%s", encode(t, a[0]))
	}
	if a[1].Shown || !nearTo(a[1].P, 1) {
		t.Errorf("%s", encode(t, a[1]))
	}
	fill("relay-70ms", attackTick, evenly(8, 0.02, 0.09))
	a = p.judge(s).Advantage
	if c := a[0].Against[3]; a[0].Shown || c.Attack != "tick" || !c.Reversed || !nearTo(c.Effect, -1) {
		t.Errorf("%s", encode(t, a[0]))
	}
	// a network that failed a control shows no advantage
	s = quietSample(p)
	fill("relay-70ms", attackNetwork, evenly(120, 0.8, 0.9))
	fill("none", attackNetwork, evenly(30, 0.5, 0.5))
	if a = p.judge(s).Advantage; a[0].Shown {
		t.Errorf("%s", encode(t, a[0]))
	}
}

// the chance of the corridor with nothing to find is the sixth power of that of
// one attack; over 110 runs of 128 flows at 1.2 of the spread 0.93, over 120
// 0.97 and 0.99
func TestFlowPowerInTheVerdict(t *testing.T) {
	p := planOf(128, 30*time.Second, 24, 8, 30, 120)
	model := metrics.NullAUCSpread(128)
	for _, c := range []struct {
		runs            int
		atModel, atPlan float64
	}{{110, 0.98, 0.93}, {120, 0.99, 0.97}} {
		s := quietSample(p)
		for _, a := range p.Attacks {
			s.auc[flowCell{"relay-70ms", variantReal, a}] = evenly(c.runs, 0.47, 0.53)
		}
		v := p.judge(s).Verdicts[0]
		if math.Abs(*v.Power-c.atModel) > 0.0051 || math.Abs(*v.PowerSpread-c.atPlan) > 0.0051 || *v.Power != math.Pow(p.corridorRule().Power(c.runs, model), 6) {
			t.Errorf("%d runs: %v and %v", c.runs, *v.Power, *v.PowerSpread)
		}
	}
}

func TestFlowSecondAttempt(t *testing.T) {
	verdicts := func(relay, both string) []flowVerdict {
		return []flowVerdict{{Level: "relay-70ms", Outcome: relay}, {Level: "both-70ms", Outcome: both}}
	}
	for _, c := range []struct {
		first, second [2]string
		want          []flowFinal
	}{
		{[2]string{"leak", "few_runs"}, [2]string{"corridor", "corridor"}, []flowFinal{{"relay-70ms", "leak", 1}, {"both-70ms", "corridor", 2}}},
		{[2]string{"instrument_failed", "not_shown"}, [2]string{"instrument_failed", "corridor"}, []flowFinal{{"relay-70ms", "instrument_failed", 2}, {"both-70ms", "not_shown", 1}}},
		{[2]string{"corridor", "instrument_failed"}, [2]string{"leak", "leak"}, []flowFinal{{"relay-70ms", "corridor", 1}, {"both-70ms", "leak", 2}}},
	} {
		first := &flowFirst{Outcomes: outcomesOf(verdicts(c.first[0], c.first[1]))}
		if got := finalOutcomes(verdicts(c.second[0], c.second[1]), 2, first); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v then %v: %v", c.first, c.second, got)
		}
	}

	t.Chdir(t.TempDir())
	one := planOf(128, 30*time.Second, 24, 8, 30, 120)
	two := one
	two.Attempt, two.Parts = 2, slices.Clone(one.Parts)
	for i, seed := range []int64{681, 682, 683, 683} {
		two.Parts[i].BaseSeed = seed
	}
	if err := two.check(); err != nil {
		t.Fatal(err)
	}
	put := func(name string, change func(*flowReport)) string {
		r := flowReport{Schema: flowReportSchema, Plan: one, Final: finalOutcomes(verdicts("leak", "few_runs"), 1, nil)}
		change(&r)
		putFile(t, name, string(reportBytes(t, r)))
		return name
	}
	open := put("open.json", func(*flowReport) {})
	got, err := two.firstAttempt(open)
	if err != nil || got.Stopped || got.Report != sha(getFile(t, open)) || !reflect.DeepEqual(got.Outcomes, map[string]string{"relay-70ms": "leak", "both-70ms": "few_runs"}) {
		t.Errorf("%v, %v", got, err)
	}
	if got, err := two.firstAttempt("stopped"); err != nil || !got.Stopped || len(got.Outcomes) != 0 {
		t.Errorf("after a stop: %v, %v", got, err)
	}
	if got, err := one.firstAttempt(""); err != nil || got != nil {
		t.Errorf("a first attempt: %v, %v", got, err)
	}
	for _, c := range []struct {
		name, given, want string
		plan              flowPlan
	}{
		{"nothing given", "", "needs -flow-first", two},
		{"given to a first attempt", open, "the plan is of the first", one},
		{"every level settled", put("settled.json", func(r *flowReport) { r.Final = finalOutcomes(verdicts("corridor", "not_shown"), 1, nil) }), "only be another look", two},
		{"a report of a pilot", put("pilot.json", func(r *flowReport) { r.Plan.Pilot = true }), "no report of a first attempt", two},
		{"a report of a second attempt", put("second.json", func(r *flowReport) { r.Plan.Attempt = 2 }), "no report of a first attempt", two},
		{"another number of flows", put("flows.json", func(r *flowReport) { r.Plan = planOf(64, 30*time.Second, 24, 8, 30, 120) }), "other parts, levels or rules", two},
		{"another number of runs", put("runs.json", func(r *flowReport) { r.Plan = planOf(128, 30*time.Second, 24, 8, 30, 60) }), "other parts, levels or rules", two},
		{"no file", "gone.json", "gone.json", two},
	} {
		if _, err := c.plan.firstAttempt(c.given); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// a pilot has no verdict. Its gates by hand: medians of the network over the
// test, of the others over every part, 0.45 and 0.55 still in, 0.4 and 0.6 not
// yet out, and 57 clean runs of 60 are the 0.95 asked for
func TestFlowPilotGates(t *testing.T) {
	p := pilotOf(planOf(128, 30*time.Second, 24, 8, 30, 120))
	test, all := map[flowCell][]float64{}, map[flowCell][]float64{}
	for _, l := range p.levelNames() {
		for _, a := range p.attacksAt(l) {
			for _, v := range p.variantsAt(l) {
				test[flowCell{l, v, a}], all[flowCell{l, v, a}] = evenly(6, 0.5, 0.5), evenly(14, 0.5, 0.5)
			}
		}
	}
	test[flowCell{"none", variantReal, attackNetwork}] = []float64{0.9, 0.999, 1}
	test[flowCell{"fixed-70ms", variantReal, attackNetwork}] = []float64{0.98, 0.989, 1}
	test[flowCell{"relay-70ms", variantBroken, attackNetwork}] = []float64{0.55}
	// the median of the test is 0.5, that over every part is not
	all[flowCell{"relay-70ms", variantBroken, attackLag}] = []float64{0.5, 0.56, 0.57}
	all[flowCell{"relay-70ms", "shift-10", attackTick}] = []float64{0.39}
	all[flowCell{"relay-70ms", "late-100", attackTick}] = []float64{0.4}
	test[flowCell{"relay-70ms", "late-100", attackNetwork}] = []float64{0.6}
	all[flowCell{"both-70ms", "shift-30", attackNetwork}] = []float64{0.9}
	state := map[string]bool{}
	gates := p.gates(test, all, 57, 60)
	for _, g := range gates {
		if g.Required == (g.Gate == "K5" && g.Level == "both-70ms") {
			t.Errorf("%s", encode(t, g))
		}
		key := g.Gate + " " + g.Level
		if g.Gate == "K3" {
			key += " " + g.Attack
		}
		if g.Gate == "K5" {
			key += " " + g.Want[strings.LastIndex(g.Want, " ")+1:]
		}
		state[key] = g.Pass
	}
	want := map[string]bool{"K1 none": true, "K2 fixed-70ms": false, "clean runs ": true,
		"K5 relay-70ms shift-10": true, "K5 relay-70ms late-100": false, "K5 both-70ms shift-30": false, "K5 both-70ms late-500": false}
	for _, l := range p.Controls.Broken {
		for _, a := range p.attacksAt(l) {
			want["K3 "+l+" "+a] = l != "relay-70ms" || a != attackLag
		}
	}
	if !reflect.DeepEqual(state, want) || len(gates) != 2+16+4+1 {
		t.Errorf("%v\nwant %v", state, want)
	}
	if g := p.gates(test, all, 56, 60); g[len(g)-1].Pass {
		t.Error("56 clean runs of 60 pass")
	}
}

// a pilot goes the way of a series, with its attacks without training read over
// all of its parts
func TestFlowPilotPath(t *testing.T) {
	recordNoise(t)
	plan := pilotOf(flowTestPlan())
	flowStand(t, plan)
	const work = "artifacts/p"
	mustPhase(t, "fit", work, recordTraces(t, 670, 4, fourLevels, "-trace-pilot"))
	freezeAt(t, work+"/shared", time.Now(), plan)
	time.Sleep(20 * time.Millisecond)
	mustPhase(t, "test", work, recordTraces(t, 670, 2, fourLevels, "-trace-pilot", "-first-repeat", "4"))
	scoreBlind(t, work+"/shared")
	status, stdout, stderr, dir := judgeFlows(t, work, "-rev", "abc-dirty")
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	r := readFlowReport(t, only(t, filepath.Join(dir, "flow-*.json")))
	if len(r.All.Verdicts) != 0 || len(r.Final) != 0 || r.Pilot == nil || r.Pilot.Spread == nil || r.Pilot.Power == nil || !strings.Contains(stdout, "gate K3 relay-70ms network") {
		t.Fatalf("%s\n%s", encode(t, r.Pilot), stdout)
	}
	for _, g := range r.Pilot.Gates {
		want := 6
		switch {
		case g.Gate == "clean runs":
			want = 24
		case g.Attack == attackNetwork:
			want = 2
		}
		if g.Runs != want {
			t.Errorf("%s: %d runs, want %d", encode(t, g), g.Runs, want)
		}
	}
}

// the second attempt goes through every phase with what the first one came to,
// and its own outcome stands only where that left a level open
func TestFlowSecondAttemptPath(t *testing.T) {
	recordNoise(t)
	plan := flowTestPlan()
	one := flowReport{Schema: flowReportSchema, Plan: plan, Final: []flowFinal{{"relay-70ms", "leak", 1}, {"both-70ms", "instrument_failed", 1}}}
	plan.Attempt, plan.Parts = 2, slices.Clone(plan.Parts)
	for i, seed := range []int64{681, 682, 683, 683} {
		plan.Parts[i].BaseSeed = seed
	}
	flowStand(t, plan)
	putFile(t, "one.json", string(reportBytes(t, one)))
	const work = "artifacts/two"
	fit := []string{recordTraces(t, 681, 2, fourLevels), recordTraces(t, 682, 2, fourLevels)}
	if status, stderr := flowPhase("fit", work, fit); status != 1 || !strings.Contains(stderr, "needs -flow-first") {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	if status, stderr := flowPhase("fit", work, fit, "-flow-first", "one.json"); status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	freezeAt(t, work+"/shared", time.Now(), plan)
	time.Sleep(20 * time.Millisecond)
	mustPhase(t, "test", work, recordTraces(t, 683, 2, fourLevels))
	scoreBlind(t, work+"/shared")
	status, stdout, stderr, dir := judgeFlows(t, work)
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	r := readFlowReport(t, only(t, filepath.Join(dir, "flow-*.json")))
	if r.First == nil || r.First.Report != sha(getFile(t, "one.json")) || !reflect.DeepEqual(r.Final, []flowFinal{{"relay-70ms", "leak", 1}, {"both-70ms", "few_runs", 2}}) ||
		!strings.Contains(stdout, "the outcome of the level stays that of attempt 1, leak") {
		t.Errorf("first %s, final %v:\n%s", encode(t, r.First), r.Final, stdout)
	}
}
