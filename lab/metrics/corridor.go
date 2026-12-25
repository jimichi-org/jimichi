package metrics

import "math"

// NullAUCSpread is NullAUCSD of a run: flows true pairs against flows*(flows-1)
// false ones
func NullAUCSpread(flows int) float64 { return NullAUCSD(flows, flows*(flows-1)) }

// SampleDeviation divides by n - 1; NaN under two values
func SampleDeviation(values []float64) float64 {
	n := float64(len(values))
	if n < 2 {
		return math.NaN()
	}
	mean, squares := 0.0, 0.0
	for _, v := range values {
		mean += v / n
	}
	for _, v := range values {
		squares += (v - mean) * (v - mean)
	}
	return math.Sqrt(squares / (n - 1))
}

// CorridorRule is a claim over the AUCs of runs: the bounds of the quantiles
// Share and 1-Share at QuantileLevel lie within Margin of 0.5, and the interval
// of the median at MedianLevel holds 0.5
type CorridorRule struct {
	Margin, Share, QuantileLevel, MedianLevel float64
}

// Power is the exact probability that one attack with nothing to find passes
// the rule over n runs, when the AUC of a run is normal around 0.5. Given that b
// runs fall below 0.5, those out of the corridor on the two sides are two
// independent binomials
func (r CorridorRule) Power(n int, spread float64) float64 {
	if n < 1 || !(spread > 0) || !(r.Margin > 0) {
		return math.NaN()
	}
	ranks := make([]float64, n)
	for i := range ranks {
		ranks[i] = float64(i + 1)
	}
	least := QuantileInterval(ranks, r.Share, r.QuantileLevel).Low
	if math.IsNaN(least) {
		return 0
	}
	// without a bound no interval leaves 0.5 out
	middle := QuantileInterval(ranks, 0.5, r.MedianLevel).Low
	if math.IsNaN(middle) {
		middle = 0
	}
	outside := 2 * normCDF(-r.Margin/spread)
	total := 0.0
	for b, p := range binomialPMF(n, 0.5) {
		if float64(min(b, n-b)) >= middle {
			total += p * fewer(b, outside, int(least)) * fewer(n-b, outside, int(least))
		}
	}
	return total
}

// the probability of fewer than k successes in n
func fewer(n int, p float64, k int) float64 {
	if k > n {
		return 1
	}
	sum := 0.0
	for _, v := range binomialPMF(n, p)[:k] {
		sum += v
	}
	return math.Min(1, sum)
}
