package metrics

import (
	"math"
	"slices"
	"testing"
	"time"
)

func msTrace(v ...int) []time.Duration {
	out := make([]time.Duration, len(v))
	for i, x := range v {
		out[i] = time.Duration(x) * time.Millisecond
	}
	return out
}

func nearlyAll(a, b []float64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if math.Abs(a[i]-b[i]) > 1e-12 {
			return false
		}
	}
	return true
}

// the traces of the section 4 run of cmd/lab in the window [15, 60) ms, a flow
// without frames and a flow with its setup alone. Flow 0 has data frames 10,
// 20, 35, 40 and 60: 20, 35 and 40 lie in the window, with gaps 10, 15 and 5,
// the first to the frame at 10 before the window; flow 1 has 16, 30, 50 and
// 70: 16 is its first data frame and has no gap, 30 and 50 give 14 and 20
func TestFlowGapsKnownAnswer(t *testing.T) {
	got := FlowGaps([][]time.Duration{msTrace(0, 10, 20, 35, 40, 60), msTrace(5, 16, 30, 50, 70), nil, msTrace(3)},
		15*time.Millisecond, 60*time.Millisecond)
	want := [][]float64{{0.010, 0.015, 0.005}, {0.014, 0.020}, {}, {}}
	if len(got) != len(want) {
		t.Fatalf("%d flows, want %d", len(got), len(want))
	}
	for f := range want {
		if !nearlyAll(got[f], want[f]) {
			t.Errorf("flow %d: %v, want %v", f, got[f], want[f])
		}
	}
}

// (1) A {1, 2, 3, 4} against B {3, 4, 5, 6}: after 2 the ECDFs are 2/4 and 0,
// D 1/2. TV: N 8, 8 bins, the pooled places 1 -> 0, 2 -> 1, the tie 3 -> 2,
// the tie 4 -> 4, 5 -> 6, 6 -> 7; |4 ca - 4 cb| is 4 + 4 + 0 + 0 + 4 + 4 =
// 16, over 2 * 4 * 4 that is 1/2. (2) the gaps of TestFlowGapsKnownAnswer with
// flow 0 in A: A {.010, .015, .005}, B {.014, .020}; after .010 the ECDFs are
// 2/3 and 0, D 2/3; TV over 5 bins of one value each, |2 ca - 3 cb| = 2 + 2 +
// 3 + 2 + 3 = 12 over 2 * 3 * 2, that is 1. (3) an empty group or a partition
// of another length leaves both undefined
func TestGroupGapsDistance(t *testing.T) {
	a, b := GroupGaps([][]float64{{1, 2}, {3, 4}, {3, 4}, {5, 6}}, []bool{true, true, false, false})
	if !slices.Equal(a, []float64{1, 2, 3, 4}) || !slices.Equal(b, []float64{3, 4, 5, 6}) {
		t.Fatalf("groups %v and %v", a, b)
	}
	if d, tv := KSDistance(a, b), TotalVariation(a, b, 16); d != 0.5 || tv != 0.5 {
		t.Errorf("(1): D %v, TV %v; want 1/2 and 1/2", d, tv)
	}
	gaps := [][]float64{{0.010, 0.015, 0.005}, {0.014, 0.020}, {}, {}}
	a, b = GroupGaps(gaps, []bool{true, false, false, false})
	if d, tv := KSDistance(a, b), TotalVariation(a, b, 16); math.Abs(d-2.0/3) > 1e-12 || tv != 1 {
		t.Errorf("(2): D %v, TV %v; want 2/3 and 1", d, tv)
	}
	a, b = GroupGaps(gaps, []bool{false, false, false, false})
	if !math.IsNaN(KSDistance(a, b)) || !math.IsNaN(TotalVariation(a, b, 16)) {
		t.Errorf("(3): an empty group has a distance")
	}
	if a, b := GroupGaps(gaps, []bool{true, false, false}); a != nil || b != nil {
		t.Errorf("(3): a partition of 3 flows split 4: %v and %v", a, b)
	}
}

// four flows of gaps {10, 10, 10}, {5, 15, 12}, {6, 14}, {4, 16, 11} ms, one in
// A. D of each flow against the rest: {0} 15/24 (A all at 10, B 3 of 8 below),
// {1} 10/24 (after 11: 1/3 against 6/8), {2} 5/18 (after 6: 1/2 against 2/9),
// {3} 8/24 (after 4 and after 15: 1/3 against 0 and 2/3 against 8/8). The
// observed {0} is reached by itself alone, 1 of 4; {3} by {0}, {1} and {3}, 3
// of 4; {2} by all 4. Every value but the three 10s of flow 0 is apart, so
// every bin holds one group only and TV is 1 for each, 4 of 4
func TestPartitionTailKnownAnswer(t *testing.T) {
	ms := func(v ...float64) []float64 {
		for i := range v {
			v[i] /= 1000
		}
		return v
	}
	gaps := [][]float64{ms(10, 10, 10), ms(5, 15, 12), ms(6, 14), ms(4, 16, 11)}
	want := []float64{15.0 / 24, 10.0 / 24, 5.0 / 18, 8.0 / 24}
	for f, w := range want {
		inA := make([]bool, 4)
		inA[f] = true
		if d := KSDistance(GroupGaps(gaps, inA)); math.Abs(d-w) > 1e-12 {
			t.Errorf("D of {%d}: %v, want %v", f, d, w)
		}
	}
	for _, c := range []struct{ flow, hits int }{{0, 1}, {3, 3}, {2, 4}} {
		hits, total := PartitionTail(gaps, 1, want[c.flow], KSDistance)
		if hits != c.hits || total != 4 {
			t.Errorf("observed {%d}: %d of %d, want %d of 4", c.flow, hits, total, c.hits)
		}
	}
	tv := func(a, b []float64) float64 { return TotalVariation(a, b, 16) }
	if hits, total := PartitionTail(gaps, 1, 1, tv); hits != 4 || total != 4 {
		t.Errorf("TV: %d of %d, want 4 of 4", hits, total)
	}
	if hits, total := PartitionTail(gaps, 1, math.NaN(), KSDistance); hits != 0 || total != 4 {
		t.Errorf("an undefined observation: %d of %d, want 0 of 4", hits, total)
	}
	if got := Subsets(4, 2); !slices.EqualFunc(got, [][]int{{0, 1}, {0, 2}, {0, 3}, {1, 2}, {1, 3}, {2, 3}}, slices.Equal[[]int]) {
		t.Errorf("Subsets(4, 2) = %v", got)
	}
	if n := len(Subsets(10, 2)); n != 45 {
		t.Errorf("C(10, 2) = %d, want 45", n)
	}
}
