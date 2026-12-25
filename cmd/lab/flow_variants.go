package main

import (
	"cmp"
	"slices"
	"time"

	"github.com/jimichi-org/jimichi/lab"
)

const flowShift = 10 * time.Millisecond

// moves the frames of an exit that a leak of this form would move, in
// microseconds. Which frame follows an entry frame is read off the exit as it
// was recorded, and none moves twice; draw gives numbers of [0, 1), one for
// every entry frame
func (p flowPlant) apply(entry, exit []int64, period int64, draw func() float64) []int64 {
	out, moved := slices.Clone(exit), make([]bool, len(exit))
	for _, at := range entry {
		u, by := draw(), int64(p.strength)
		if p.form == formShift {
			if u >= float64(p.strength)/100 {
				continue
			}
			by = flowShift.Microseconds()
		} else {
			// the tick of the last node that would have carried the cell
			at += int64(u * float64(period))
		}
		if k, _ := slices.BinarySearch(exit, at); k < len(exit) && !moved[k] {
			moved[k] = true
			out[k] += by
		}
	}
	slices.Sort(out)
	return out
}

// the rows of a part out of its clean runs, which stand in the order of their
// seeds and repeats: every run as it is, the entries of each with the exits of
// the next one of its level, the last with the first, and copies with a leak
// put in. Nothing here looks at the frames, so none of it is a choice by them
func (p flowPlan) variants(part string, runs []flowRun) []flowRun {
	out := slices.Clone(runs)
	for _, l := range p.levelNames() {
		var of []flowRun
		for _, r := range runs {
			if r.ref.head.Traffic == l {
				of = append(of, r)
			}
		}
		if slices.Contains(p.Controls.Broken, l) && len(of) > 1 {
			for i, r := range of {
				r.variant, r.exits = variantBroken, of[(i+1)%len(of)].ref
				out = append(out, r)
			}
		}
		if part == partTest {
			of = of[:min(len(of), p.Controls.PlantedRuns)]
		}
		for _, plant := range p.plantsAt(l) {
			for _, r := range of {
				r.variant, r.plant = plant.variant(), plant
				out = append(out, r)
			}
		}
	}
	return out
}

func compareRuns(a, b flowRunKey) int {
	return cmp.Or(cmp.Compare(a.baseSeed, b.baseSeed), cmp.Compare(a.repeat, b.repeat), cmp.Compare(a.level, b.level))
}

// what no one with shared/ alone can draw again, see hiddenRand
func (r flowRun) secret() string { return r.variant + " " + r.ref.sum + " " + r.exits.sum }

// the frames of the run by flow, the pair of flow i at i on both sides
func (r flowRun) frames() (traceRow, error) {
	row, err := r.ref.read()
	if err != nil {
		return row, err
	}
	if r.exits.sum != r.ref.sum {
		other, err := r.exits.read()
		if err != nil {
			return row, err
		}
		row.Exit = other.Exit
	}
	if r.plant.form != "" {
		rng, err := hiddenRand(lab.StreamFlowPlant, r.secret())
		if err != nil {
			return row, err
		}
		for i := range row.Exit {
			row.Exit[i] = r.plant.apply(row.Entry[i], row.Exit[i], row.RelayPeriod, rng.Float64)
		}
	}
	return row, nil
}
