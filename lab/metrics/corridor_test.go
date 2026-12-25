package metrics

import (
	"math"
	"testing"
)

// two flows have 2 true and 2 false pairs: sqrt((2+2+1)/(12*2*2)) =
// sqrt(5/48) = 0.322749; 128 flows 128 and 16256:
// sqrt(16385/(12*128*16256)) = sqrt(16385/24969216) = 0.025617
func TestNullAUCSpreadKnownAnswer(t *testing.T) {
	for flows, want := range map[int]float64{2: 0.322749, 128: 0.025617} {
		if got := NullAUCSpread(flows); math.Abs(got-want) > 1e-6 {
			t.Errorf("%d flows: %v, want %v", flows, got, want)
		}
	}
	if !math.IsNaN(NullAUCSpread(1)) {
		t.Error("one flow has no false pair")
	}
}

// the mean of 1, 2, 4, 5 is 3, the squares 4 + 1 + 1 + 4 = 10, over 3
func TestSampleDeviationKnownAnswer(t *testing.T) {
	if got, want := SampleDeviation([]float64{1, 2, 4, 5}), math.Sqrt(10.0/3); math.Abs(got-want) > 1e-12 {
		t.Errorf("%v, want %v", got, want)
	}
	if !math.IsNaN(SampleDeviation([]float64{1})) {
		t.Error("one value has a deviation")
	}
}

// seven runs, quantile 0.2 and both levels 0.5, so tails of 0.25. The bound of
// the quantile: 0.8^7 = 0.2097 is under 0.25 and 0.8^7 + 7*0.2*0.8^6 = 0.5767
// is not, so x_(1), and not one run may leave the corridor. The median:
// (1+7+21)/128 = 0.2266 is under 0.25 and 64/128 is not, so x_(3) and x_(5): 3
// or 4 runs below 0.5, a chance of (35+35)/128. The spread puts half of the
// runs outside, 0.05/0.67449 being the 0.75 point of the normal law, so all
// seven stay in with 1/128, and together 70/128^2 = 0.00427246
func TestCorridorPowerKnownAnswer(t *testing.T) {
	rule := CorridorRule{Margin: 0.05, Share: 0.2, QuantileLevel: 0.5, MedianLevel: 0.5}
	if got := rule.Power(7, 0.05/0.6744897501960817); math.Abs(got-70.0/16384) > 1e-12 {
		t.Errorf("%v, want %v", got, 70.0/16384)
	}
	// 11 runs: 0.8^11 = 0.0859, with 11*0.2*0.8^10 = 0.2362 it is 0.3221, so
	// x_(1) again; the median (1+11+55+165)/2048 = 0.1133, with 330 more 0.2744,
	// so x_(4): 4 to 7 below, (330+462+462+330)/2048 = 1584/2048; all in 1/2048
	if got, want := rule.Power(11, 0.05/0.6744897501960817), 1584.0/2048/2048; math.Abs(got-want) > 1e-12 {
		t.Errorf("%v, want %v", got, want)
	}
	// at 0.8^3 = 0.512 no order statistic bounds the quantile, and nothing passes
	if got := rule.Power(3, 0.01); got != 0 {
		t.Errorf("three runs: %v", got)
	}
}

// the sizes the learned correlator rests on: the corridor of one attack alone,
// and the whole rule for six attacks at one level and at two. 60 runs of 128
// flows would do at the spread of the model and not at 1.2 of it, 120 do at both
func TestCorridorPowerOfTheSeries(t *testing.T) {
	rule := CorridorRule{Margin: 0.05, Share: 0.2, QuantileLevel: 1 - 0.05/2, MedianLevel: 1 - 0.05/12}
	corridor := rule
	corridor.MedianLevel = 1
	for _, c := range []struct {
		flows, runs      int
		factor           float64
		one, level, both float64
	}{
		{10, 120, 1, 0, 0, 0},
		{64, 120, 1, 0.84, 0.35, 0.12},
		{128, 60, 1, 0.99, 0.94, 0.88},
		{128, 60, 1.2, 0.83, 0.31, 0.10},
		{128, 110, 1.2, 0.99, 0.93, 0.86},
		{128, 120, 1, 1.00, 0.99, 0.97},
		{128, 120, 1.2, 1.00, 0.97, 0.94},
		{128, 120, 1.3, 0.97, 0.83, 0.70},
	} {
		spread := c.factor * NullAUCSpread(c.flows)
		p := rule.Power(c.runs, spread)
		for _, v := range [][2]float64{{corridor.Power(c.runs, spread), c.one}, {math.Pow(p, 6), c.level}, {math.Pow(p, 12), c.both}} {
			if math.Abs(v[0]-v[1]) > 0.0051 {
				t.Errorf("%d flows, %d runs, %v of the model: %.4f, want %.2f", c.flows, c.runs, c.factor, v[0], v[1])
			}
		}
	}
}
