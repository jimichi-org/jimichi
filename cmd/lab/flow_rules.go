package main

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	levelNone  = "none"
	levelFixed = "fixed-70ms"
	levelRelay = "relay-70ms"
	levelBoth  = "both-70ms"

	attackNetwork    = "network"
	attackPearson10  = "pearson-10ms"
	attackPearson100 = "pearson-100ms"
	attackLag        = "lag"
	attackTick       = "tick"
	attackTickLag    = "tick-lag"

	variantBroken = "broken"
	formShift     = "shift"
	formLate      = "late"
)

// what decides a series, written before it. The plan carries it, so its hash
// covers it and whoever trains reads the same constants, and a plan that says
// anything else is refused: a threshold moves only with the code
type flowRules struct {
	Attacks    []string       `json:"attacks"`
	Claims     []string       `json:"claims"`
	Controls   flowControls   `json:"controls"`
	Strengths  flowStrengths  `json:"strengths"`
	Thresholds flowThresholds `json:"thresholds"`
	Training   flowTraining   `json:"training"`
}

type flowControls struct {
	Unprotected string   `json:"unprotected"`
	KnownLeak   string   `json:"known_leak"`
	Broken      []string `json:"broken"`
	// at which strength of each form a level has to show its planted leak
	Planted map[string]flowPlantedAt `json:"planted"`
	// the first clean runs of a level in the test that get one
	PlantedRuns int `json:"planted_test_runs"`
}

type flowPlantedAt struct {
	Shift int `json:"shift_percent"`
	Late  int `json:"late_us"`
}

type flowStrengths struct {
	Shift []int `json:"shift_percent"`
	Late  []int `json:"late_us"`
}

type flowAgainst struct {
	MedianAUC float64 `json:"median_auc"`
	AUCMargin float64 `json:"auc_margin"`
	TPRMargin float64 `json:"tpr_margin"`
}

type flowThresholds struct {
	Alpha       float64     `json:"alpha"`
	BrokenAlpha float64     `json:"broken_alpha"`
	Corridor    [2]float64  `json:"corridor"`
	Quantiles   [2]float64  `json:"quantiles"`
	PlantedOut  [2]float64  `json:"planted_outside"`
	Unprotected flowAgainst `json:"unprotected"`
	KnownLeak   flowAgainst `json:"known_leak"`
	ClaimRuns   int         `json:"claim_test_runs"`
	ControlRuns int         `json:"control_test_runs"`
	FitRuns     int         `json:"fit_runs"`
	ChooseRuns  int         `json:"choose_runs"`
	FPR         []float64   `json:"fpr"`
	BaseRate    float64     `json:"base_rate"`
	// the spread of the AUC of a run over that of the model, and the runs, at
	// which the size of the series was taken
	Spread     float64 `json:"power_spread"`
	PowerRuns  int     `json:"power_runs"`
	PilotClean float64 `json:"pilot_clean_share"`
}

type flowTraining struct {
	Views        []string `json:"views"`
	Seeds        []int    `json:"seeds"`
	ControlSeeds []int    `json:"control_seeds"`
	Bin          int64    `json:"bin_us"`
	Segment      int64    `json:"segment_us"`
	Block        int      `json:"block_flows"`
	Epochs       int      `json:"epochs"`
	LearningRate float64  `json:"learning_rate"`
	WeightDecay  float64  `json:"weight_decay"`
	Clip         float64  `json:"gradient_clip"`
	Channels     []int    `json:"tower_channels"`
	Kernel       int      `json:"tower_kernel"`
	Lags         [2]int   `json:"lags"`
	Scale        float64  `json:"correlation_scale"`
	HeadChannels int      `json:"head_channels"`
	HeadKernel   int      `json:"head_kernel"`
	Threads      int      `json:"threads"`
}

func registeredRules() flowRules {
	return flowRules{
		Attacks: []string{attackNetwork, attackPearson10, attackPearson100, attackLag, attackTick, attackTickLag},
		Claims:  []string{levelRelay, levelBoth},
		Controls: flowControls{Unprotected: levelNone, KnownLeak: levelFixed, Broken: []string{levelFixed, levelRelay, levelBoth},
			Planted: map[string]flowPlantedAt{levelRelay: {10, 100}, levelBoth: {30, 500}}, PlantedRuns: 40},
		Strengths: flowStrengths{Shift: []int{1, 3, 10, 30}, Late: []int{10, 20, 50, 100, 500}},
		Thresholds: flowThresholds{Alpha: 0.05, BrokenAlpha: 0.01, Corridor: [2]float64{0.45, 0.55}, Quantiles: [2]float64{0.2, 0.8},
			PlantedOut: [2]float64{0.4, 0.6}, Unprotected: flowAgainst{0.999, 0.001, 0.005}, KnownLeak: flowAgainst{0.99, 0.005, 0.005},
			ClaimRuns: 110, ControlRuns: 25, FitRuns: 20, ChooseRuns: 6, FPR: []float64{0.01, 0.001, 0.0001}, BaseRate: 0.001,
			Spread: 1.2, PowerRuns: 120, PilotClean: 0.95},
		Training: flowTraining{Views: []string{"counts", "late"}, Seeds: []int{1, 2, 3}, ControlSeeds: []int{1}, Bin: 10_000, Segment: 20_000_000,
			Block: 16, Epochs: 20, LearningRate: 0.002, WeightDecay: 0.001, Clip: 1, Channels: []int{32, 16}, Kernel: 21, Lags: [2]int{-5, 39},
			Scale: 10, HeadChannels: 8, HeadKernel: 5, Threads: 7},
	}
}

// the runs of the series and what each level of it is, fixed with the rules. The
// base seeds of the parts are those of the attempt, so none stands here
type flowSeries struct {
	parts  []flowPart
	levels map[string]traceConfig
}

func registeredSeries() flowSeries {
	level := func(rate, relayPeriod int64) traceConfig {
		return traceConfig{Suite: "c25519", LinkKEM: "none", Flows: 128, Hops: 3, Duration: 30_000_000, Rate: rate, RelayPeriod: relayPeriod, Send: 200_000, NetProfile: "lan"}
	}
	all := []string{levelNone, levelFixed, levelRelay, levelBoth}
	return flowSeries{
		parts: []flowPart{
			{Part: partFit, Repeats: 24, Levels: all}, {Part: partChoose, Repeats: 8, Levels: all},
			{Part: partTest, Repeats: 30, Levels: []string{levelNone, levelFixed}}, {Part: partTest, Repeats: 120, Levels: []string{levelRelay, levelBoth}},
		},
		levels: map[string]traceConfig{levelNone: level(0, 0), levelFixed: level(70_000, 0), levelRelay: level(0, 66_500), levelBoth: level(70_000, 66_500)},
	}
}

// what a plan that is no pilot is held to; only the tests, whose series are
// small, put another one here
var flowDesign = registeredSeries()

func (p flowPlan) checkDesign() error {
	if !reflect.DeepEqual(p.partsWithoutSeeds(), flowDesign.parts) {
		return errors.New("parts are not those of the series, only a pilot may have others")
	}
	for _, l := range p.levelNames() {
		if p.Levels[l] != flowDesign.levels[l] {
			return fmt.Errorf("level %s is not configured as in the series, only a pilot may have another", l)
		}
	}
	return nil
}

func (p flowPlan) partsWithoutSeeds() []flowPart {
	out := slices.Clone(p.Parts)
	for i := range out {
		out[i].BaseSeed = 0
	}
	return out
}

// base seeds of the parts by attempt; the second is the last one
var flowBaseSeeds = map[int]map[string]int64{
	1: {partFit: 671, partChoose: 672, partTest: 673},
	2: {partFit: 681, partChoose: 682, partTest: 683},
}

func (p flowPlan) checkRules() error {
	got, want := reflect.ValueOf(p.flowRules), reflect.ValueOf(registeredRules())
	for i := range got.NumField() {
		if !reflect.DeepEqual(got.Field(i).Interface(), want.Field(i).Interface()) {
			return fmt.Errorf("%s are not those the code is written for", got.Type().Field(i).Tag.Get("json"))
		}
	}
	levels := []string{levelBoth, levelFixed, levelNone, levelRelay}
	if !slices.Equal(p.levelNames(), levels) {
		return fmt.Errorf("levels %s, the claims and the controls need %s", strings.Join(p.levelNames(), ", "), strings.Join(levels, ", "))
	}
	for _, part := range flowParts {
		runs, err := p.runs(part)
		if err != nil {
			return err
		}
		for _, l := range levels {
			n := 0
			for k := range runs {
				if k.level == l {
					n++
				}
			}
			// a broken pair takes two runs
			if n < 2 {
				return fmt.Errorf("part %s: %d runs of %s, at least 2", part, n, l)
			}
		}
	}
	for _, l := range levels {
		if clock := l == levelRelay || l == levelBoth; clock != (p.Levels[l].RelayPeriod > 0) {
			return fmt.Errorf("level %s: relay_period_us %d", l, p.Levels[l].RelayPeriod)
		}
	}
	if err := p.checkSeeds(); err != nil || p.Pilot {
		return err
	}
	return p.checkDesign()
}

func (p flowPlan) checkSeeds() error {
	attempt, ok := flowBaseSeeds[p.Attempt]
	if !ok || p.Pilot && p.Attempt != 1 {
		return fmt.Errorf("attempt %d: 1, or 2 for the only other one of a series", p.Attempt)
	}
	for _, e := range p.Parts {
		if !p.Pilot && e.BaseSeed != attempt[e.Part] {
			return fmt.Errorf("part %s of attempt %d has the seed %d, not %d", e.Part, p.Attempt, attempt[e.Part], e.BaseSeed)
		}
		for n, seeds := range flowBaseSeeds {
			for part, seed := range seeds {
				if p.Pilot && e.BaseSeed == seed {
					return fmt.Errorf("seed %d is kept for the part %s of attempt %d, a pilot would show its schedule", seed, part, n)
				}
			}
		}
	}
	return nil
}

// the attacks that have something to read at a level: the two on the lateness
// of a tick need nodes with clocks
func (p flowPlan) attacksAt(level string) []string {
	return slices.DeleteFunc(slices.Clone(p.Attacks), func(a string) bool {
		return (a == attackTick || a == attackTickLag) && p.Levels[level].RelayPeriod == 0
	})
}

// how many attacks the broken pairs judge, over all their levels
func (p flowPlan) brokenChecks() int {
	n := 0
	for _, l := range p.Controls.Broken {
		n += len(p.attacksAt(l))
	}
	return n
}

// a leak put into recorded traces
type flowPlant struct {
	form     string
	strength int
}

func (p flowPlant) variant() string { return p.form + "-" + strconv.Itoa(p.strength) }

func (p flowPlan) plants(form string) []flowPlant {
	strengths := p.Strengths.Shift
	if form == formLate {
		strengths = p.Strengths.Late
	}
	out := make([]flowPlant, len(strengths))
	for i, s := range strengths {
		out[i] = flowPlant{form, s}
	}
	return out
}

func (p flowPlan) controlStrength(level, form string) flowPlant {
	at := p.Controls.Planted[level]
	if form == formLate {
		return flowPlant{form, at.Late}
	}
	return flowPlant{form, at.Shift}
}

// the plants of a level, none for one without a claim
func (p flowPlan) plantsAt(level string) []flowPlant {
	if !slices.Contains(p.Claims, level) {
		return nil
	}
	return slices.Concat(p.plants(formShift), p.plants(formLate))
}

func (p flowPlan) variantsAt(level string) []string {
	out := []string{variantReal}
	if slices.Contains(p.Controls.Broken, level) {
		out = append(out, variantBroken)
	}
	for _, plant := range p.plantsAt(level) {
		out = append(out, plant.variant())
	}
	return out
}

// the weights that may be chosen for a variant of a level, the first of equals
// first
func (p flowPlan) models(level, variant string) []string {
	seeds := p.Training.ControlSeeds
	if variant == variantReal {
		seeds = p.Training.Seeds
	}
	var out []string
	for _, view := range p.Training.Views {
		for _, seed := range seeds {
			out = append(out, fmt.Sprintf("%s-%s-%s-%d.npz", level, variant, view, seed))
		}
	}
	return out
}

// the choice is a rule and not a decision: every model of the plan was trained,
// and the one with the least loss on choose is taken
func (p flowPlan) checkChosen(z flowFrozen) error {
	want, chosen := map[string]bool{}, map[string]bool{}
	for _, c := range z.Chosen {
		if key := c.Level + " " + c.Variant; chosen[key] {
			return fmt.Errorf("two models of %s, %s", c.Level, c.Variant)
		} else {
			chosen[key] = true
		}
	}
	for _, l := range p.levelNames() {
		for _, v := range p.variantsAt(l) {
			best := ""
			for _, name := range p.models(l, v) {
				want[name] = true
				loss, ok := z.Losses[name]
				if _, listed := z.Weights[name]; !ok || !listed {
					return fmt.Errorf("no weights or no loss of %s", name)
				}
				if loss != nil && (best == "" || *loss < *z.Losses[best]) {
					best = name
				}
			}
			i := slices.IndexFunc(z.Chosen, func(c flowChosen) bool { return c.Level == l && c.Variant == v })
			switch {
			case i < 0:
				return fmt.Errorf("no model of %s, %s", l, v)
			case z.Chosen[i].Weights != best || best == "":
				return fmt.Errorf("%s, %s: chosen %q, the least loss is of %q", l, v, z.Chosen[i].Weights, best)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(z.Weights)) {
		if !want[name] {
			return fmt.Errorf("weights %q are of no model of the plan", name)
		}
	}
	if len(z.Losses) != len(want) || len(z.Chosen) != len(chosen) || len(chosen) != p.variantCount() {
		return errors.New("a loss or a choice of a model that is not in the plan")
	}
	return nil
}

func (p flowPlan) variantCount() int {
	n := 0
	for _, l := range p.levelNames() {
		n += len(p.variantsAt(l))
	}
	return n
}

func micros(us int64) time.Duration { return time.Duration(us) * time.Microsecond }
