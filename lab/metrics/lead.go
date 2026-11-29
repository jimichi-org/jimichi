package metrics

import (
	"math"
	"time"
)

// x minus the mean of its phase class t mod period, which removes a schedule
// repeating every period bins; period < 1 returns a copy
func Deseason(x []float64, period int) []float64 {
	out := make([]float64, len(x))
	copy(out, x)
	if period < 1 {
		return out
	}
	sums := make([]float64, period)
	counts := make([]float64, period)
	for t, v := range x {
		sums[t%period] += v
		counts[t%period]++
	}
	for t := range out {
		out[t] -= sums[t%period] / counts[t%period]
	}
	return out
}

// S[t] = b[t] + ... + b[t+span] for t in 0..n-1-span; empty when span >= n
func Lead(b []float64, span int) []float64 {
	span = max(span, 0)
	if span >= len(b) {
		return []float64{}
	}
	out := make([]float64, len(b)-span)
	for t := range out {
		for l := 0; l <= span; l++ {
			out[t] += b[t+l]
		}
	}
	return out
}

// a pair scores Pearson(Deseason(a, pa)[0:n-span], Lead(Deseason(b, pb), span));
// undefined (-2) when span >= n, fewer than two points or a flat series,
// rounded to 1e-9 as ScorePairs; span < 0 is 0; span 0 with pa, pb < 1 is ScorePairs
func ScoreLead(entry, exit [][]float64, truth map[int]int, span, pa, pb int) []Score {
	span = max(span, 0)
	if span == 0 && pa < 1 && pb < 1 {
		return ScorePairs(entry, exit, truth)
	}
	as := make([][]float64, len(entry))
	for i, a := range entry {
		as[i] = Deseason(a, pa)
	}
	type lead struct {
		sum  []float64
		flat bool
	}
	bs := make([][]float64, len(exit))
	leads := make([]map[int]lead, len(exit))
	for j, b := range exit {
		bs[j] = Deseason(b, pb)
		leads[j] = map[int]lead{}
	}
	scores := make([]Score, 0, len(entry)*len(exit))
	for i, a := range as {
		for j, b := range bs {
			v := math.NaN()
			if n := min(len(a), len(b)); span < n {
				l, ok := leads[j][n]
				if !ok {
					sum := Lead(b[:n], span)
					l = lead{sum, flat(sum)}
					leads[j][n] = l
				}
				if x := a[:n-span]; !l.flat && !flat(x) {
					v = Pearson(x, l.sum)
				}
			}
			if math.IsNaN(v) {
				v = undefined
			}
			v = math.Round(v*1e9) / 1e9
			scores = append(scores, Score{Entry: i, Exit: j, Value: v, True: partner(truth, i, j)})
		}
	}
	return scores
}

// a class mean such as 1/5 is not exact in floating point, so a series that
// Deseason leaves constant carries deviations near 1e-17 that Pearson would score
func flat(x []float64) bool {
	if len(x) < 2 {
		return true
	}
	lo, hi, scale := x[0], x[0], 0.0
	for _, v := range x {
		lo, hi, scale = min(lo, v), max(hi, v), max(scale, math.Abs(v))
	}
	return hi-lo <= 1e-9*(1+scale)
}

// sd of the AUC of pos true and neg false pairs with independent continuous
// scores and no link (Hanley and McNeil): sqrt((pos+neg+1)/(12 pos neg)); NaN
// when pos or neg is zero. a guide only: ties and shared traces change it
func NullAUCSD(pos, neg int) float64 {
	if pos <= 0 || neg <= 0 {
		return math.NaN()
	}
	p, q := float64(pos), float64(neg)
	return math.Sqrt((p + q + 1) / (12 * p * q))
}

// |g - period*round(g/period)| for each gap of consecutive events; nil when
// period < 1
func GapDeviation(events []time.Duration, period time.Duration) []time.Duration {
	if period < 1 {
		return nil
	}
	out := []time.Duration{}
	for i := 1; i < len(events); i++ {
		g := events[i] - events[i-1]
		if g < 0 {
			g = -g
		}
		r := g % period
		out = append(out, min(r, period-r))
	}
	return out
}
