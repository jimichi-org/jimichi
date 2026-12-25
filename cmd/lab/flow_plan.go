package main

import (
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"

	"github.com/jimichi-org/jimichi/lab"
)

const (
	flowPlanSchema = "flow-plan-v1"

	partFit    = "fit"
	partChoose = "choose"
	partTest   = "test"

	flowMaxRepeats = 10000
)

var flowParts = []string{partFit, partChoose, partTest}

// base seeds of the published series; their schedules were seen, and the first
// hundred repeats of each stay out of a plan
var (
	flowSeenSeeds   = []int64{1, 157, 158}
	flowSeenRepeats = 100
)

// what is fixed before the series. A part may stand in several entries, the
// levels of a test recorded in different numbers; no run seed is in two parts
type flowPlan struct {
	Schema  string                 `json:"schema"`
	Pilot   bool                   `json:"pilot"`
	Attempt int                    `json:"attempt"`
	Parts   []flowPart             `json:"parts"`
	Levels  map[string]traceConfig `json:"levels"`
	flowRules
}

type flowPart struct {
	Part     string   `json:"part"`
	BaseSeed int64    `json:"base_seed"`
	First    int      `json:"first_repeat"`
	Repeats  int      `json:"repeats"`
	Levels   []string `json:"levels"`
}

// one run a plan asks for
type flowRunKey struct {
	level    string
	baseSeed int64
	repeat   int
}

func parseFlowPlan(b []byte) (flowPlan, error) {
	var p flowPlan
	if err := decodeStrict(b, &p); err != nil {
		return p, fmt.Errorf("plan: %w", err)
	}
	if err := p.check(); err != nil {
		return p, fmt.Errorf("plan: %w", err)
	}
	return p, nil
}

func readFlowPlan(path string) (flowPlan, []byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return flowPlan{}, nil, err
	}
	p, err := parseFlowPlan(b)
	return p, b, err
}

func (p flowPlan) check() error {
	if p.Schema != flowPlanSchema {
		return fmt.Errorf("schema %q, want %s", p.Schema, flowPlanSchema)
	}
	seeds := map[int64]string{}
	for _, base := range flowSeenSeeds {
		for r := range flowSeenRepeats {
			seeds[lab.Derive(base, uint64(r))] = "a published series"
		}
	}
	used := map[string]bool{}
	for _, part := range flowParts {
		runs, err := p.runs(part)
		if err != nil {
			return err
		}
		if len(runs) == 0 {
			return fmt.Errorf("no runs of the part %s", part)
		}
		for k := range runs {
			used[k.level] = true
			seed := lab.Derive(k.baseSeed, uint64(k.repeat))
			if other, ok := seeds[seed]; ok && other != part {
				return fmt.Errorf("repeat %d of seed %d is in %s and in %s", k.repeat, k.baseSeed, part, other)
			}
			seeds[seed] = part
		}
	}
	for _, e := range p.Parts {
		if !slices.Contains(flowParts, e.Part) {
			return fmt.Errorf("part %q: fit, choose or test", e.Part)
		}
	}
	for name, c := range p.Levels {
		if !used[name] {
			return fmt.Errorf("level %s is in no part", name)
		}
		if c.Flows < 2 || c.Hops < 2 || c.Duration < 1 {
			return fmt.Errorf("level %s: %d flows over %d hops for %d us", name, c.Flows, c.Hops, c.Duration)
		}
		// readable cuts the frames without the delay of a network
		if c.NetProfile != "lan" {
			return fmt.Errorf("level %s: net_profile %q, only lan", name, c.NetProfile)
		}
	}
	return p.checkRules()
}

// the runs of a part, each asked for once
func (p flowPlan) runs(part string) (map[flowRunKey]bool, error) {
	out := map[flowRunKey]bool{}
	for _, e := range p.Parts {
		if e.Part != part {
			continue
		}
		if e.First < 0 || e.Repeats < 1 || e.Repeats > flowMaxRepeats || e.First > flowMaxRepeats || len(e.Levels) == 0 {
			return nil, fmt.Errorf("part %s: %d repeats from %d of %d levels", part, e.Repeats, e.First, len(e.Levels))
		}
		for _, l := range e.Levels {
			if _, ok := p.Levels[l]; !ok {
				return nil, fmt.Errorf("part %s: level %q has no configuration", part, l)
			}
			for r := e.First; r < e.First+e.Repeats; r++ {
				k := flowRunKey{l, e.BaseSeed, r}
				if out[k] {
					return nil, fmt.Errorf("part %s asks for %s of seed %d, repeat %d twice", part, l, e.BaseSeed, r)
				}
				out[k] = true
			}
		}
	}
	return out, nil
}

func (p flowPlan) levelNames() []string { return slices.Sorted(maps.Keys(p.Levels)) }

// the first field a run does not share with its level, "" when it shares all
func configDiffers(got, want traceConfig) string {
	g, w := reflect.ValueOf(got), reflect.ValueOf(want)
	for i := range g.NumField() {
		if a, b := g.Field(i).Interface(), w.Field(i).Interface(); a != b {
			return fmt.Sprintf("%s is %v, the plan has %v", g.Type().Field(i).Tag.Get("json"), a, b)
		}
	}
	return ""
}
