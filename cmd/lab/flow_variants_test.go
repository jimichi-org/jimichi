package main

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"
)

func draws(v ...float64) func() float64 {
	return func() float64 {
		out := v[0]
		v = v[1:]
		return out
	}
}

// times in microseconds. shift 100%: the entry at 10 ms moves the first exit
// frame after it, 15 ms, by 10 ms. late 50 us with a wait of 0.2 of a period of
// 100 ms: the frame at 20 ms leaves before the wait is over, the first one from
// 30 ms on is that at 40 ms, and it comes at 40.05
func TestFlowPlantKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		name        string
		plant       flowPlant
		entry, exit []int64
		draws       []float64
		want        []int64
	}{
		{"shift", flowPlant{formShift, 100}, []int64{10_000}, []int64{5_000, 15_000, 90_000}, []float64{0.999}, []int64{5_000, 25_000, 90_000}},
		{"late", flowPlant{formLate, 50}, []int64{10_000}, []int64{5_000, 20_000, 40_000, 90_000}, []float64{0.2}, []int64{5_000, 20_000, 40_050, 90_000}},
		// one draw for each of three entries: 0.09 is under 10%, 0.1 is not
		{"some of the frames", flowPlant{formShift, 10}, []int64{0, 100_000, 200_000}, []int64{1_000, 101_000, 201_000}, []float64{0.09, 0.1, 0.5}, []int64{11_000, 101_000, 201_000}},
		{"a frame moves once", flowPlant{formShift, 100}, []int64{1_000, 2_000}, []int64{3_000, 50_000}, []float64{0, 0}, []int64{13_000, 50_000}},
		{"an exit at the very moment of an entry", flowPlant{formShift, 100}, []int64{3_000}, []int64{3_000, 50_000}, []float64{0}, []int64{13_000, 50_000}},
		{"frames change places", flowPlant{formShift, 100}, []int64{1_000}, []int64{3_000, 5_000}, []float64{0}, []int64{5_000, 13_000}},
		// the second entry looks at the exit as recorded, where 13 ms follows 6 ms
		{"moved frames are not read again", flowPlant{formShift, 100}, []int64{1_000, 6_000}, []int64{3_000, 13_500}, []float64{0, 0}, []int64{13_000, 23_500}},
		{"no exit after the entry", flowPlant{formShift, 100}, []int64{60_000}, []int64{3_000}, []float64{0}, []int64{3_000}},
	} {
		was := slices.Clone(c.exit)
		if got := c.plant.apply(c.entry, c.exit, 100_000, draws(c.draws...)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		if !slices.Equal(c.exit, was) {
			t.Errorf("%s: the recorded frames were changed", c.name)
		}
	}
}

func runsOf(level string, repeats ...int) []flowRun {
	var out []flowRun
	for _, r := range repeats {
		ref := traceRef{sum: fmt.Sprint(level, r), head: traceHead{Traffic: level, BaseSeed: 673, Repeat: r}}
		out = append(out, flowRun{ref: ref, exits: ref, variant: variantReal, part: partTest})
	}
	return out
}

// three runs give the pairs (0,1), (1,2), (2,0); of the repeats 0 to 4 with
// repeat 2 not clean, which never comes here, (0,1), (1,3), (3,4), (4,0)
func TestFlowBrokenPairsKnownAnswer(t *testing.T) {
	p := planOf(4, time.Second, 2, 2, 2, 2)
	for _, c := range []struct {
		repeats []int
		want    [][2]int
	}{
		{[]int{0, 1, 2}, [][2]int{{0, 1}, {1, 2}, {2, 0}}},
		{[]int{0, 1, 3, 4}, [][2]int{{0, 1}, {1, 3}, {3, 4}, {4, 0}}},
		// a run is never broken with itself
		{[]int{7}, nil},
	} {
		var got [][2]int
		for _, r := range p.variants(partTest, runsOf("fixed-70ms", c.repeats...)) {
			if r.variant == variantBroken {
				got = append(got, [2]int{r.ref.head.Repeat, r.exits.head.Repeat})
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v: %v, want %v", c.repeats, got, c.want)
		}
	}
}

// none has no controls, fixed-70ms broken pairs, a claimed level 9 plants too.
// The test gets a plant in its first 40 runs, the parts to train on in all
func TestFlowVariantsOfAPart(t *testing.T) {
	p := planOf(4, time.Second, 2, 2, 2, 2)
	repeats := make([]int, 50)
	for i := range repeats {
		repeats[i] = i
	}
	runs := slices.Concat(runsOf("none", repeats...), runsOf("fixed-70ms", repeats...), runsOf("relay-70ms", repeats...))
	for part, planted := range map[string]int{partTest: 40, partFit: 50} {
		got := map[string]int{}
		for _, r := range p.variants(part, runs) {
			got[r.ref.head.Traffic+" "+r.variant]++
			if r.plant.form != "" && r.ref.head.Repeat >= planted {
				t.Errorf("%s: a plant in the repeat %d", part, r.ref.head.Repeat)
			}
		}
		want := map[string]int{"none real": 50, "fixed-70ms real": 50, "fixed-70ms broken": 50, "relay-70ms real": 50, "relay-70ms broken": 50}
		for _, v := range []string{"shift-1", "shift-3", "shift-10", "shift-30", "late-10", "late-20", "late-50", "late-100", "late-500"} {
			want["relay-70ms "+v] = planted
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v", part, got)
		}
	}
}
