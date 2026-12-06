package metrics

import "time"

// the forward gaps of every flow in seconds, frame 0 being the setup: a frame
// in [lo, hi) after the first data frame gives its gap to the frame before,
// which may lie before lo, as g_prev does
func FlowGaps(entry [][]time.Duration, lo, hi time.Duration) [][]float64 {
	out := make([][]float64, len(entry))
	for f, frames := range entry {
		out[f] = []float64{}
		if len(frames) < 2 {
			continue
		}
		x := frames[1:]
		for k := 1; k < len(x); k++ {
			if x[k] >= lo && x[k] < hi {
				out[f] = append(out[f], (x[k] - x[k-1]).Seconds())
			}
		}
	}
	return out
}

// the gaps of the flows in group A and of the others; nil for both when the
// partition does not cover the flows
func GroupGaps(gaps [][]float64, inA []bool) (a, b []float64) {
	if len(inA) != len(gaps) {
		return nil, nil
	}
	for f, g := range gaps {
		if inA[f] {
			a = append(a, g...)
		} else {
			b = append(b, g...)
		}
	}
	return a, b
}

// the k-subsets of 0..n-1 in lexicographic order
func Subsets(n, k int) [][]int {
	var out [][]int
	if k < 0 || k > n {
		return out
	}
	cur := make([]int, k)
	var walk func(at, from int)
	walk = func(at, from int) {
		if at == k {
			out = append(out, append([]int(nil), cur...))
			return
		}
		for v := from; v <= n-(k-at); v++ {
			cur[at] = v
			walk(at+1, v+1)
		}
	}
	walk(0, 0)
	return out
}

// how many of the C(F, k) groups of k flows reach the observed distance or
// tie it, and C(F, k); the flow is the unit, so the dependence of the gaps
// within a flow does not bias the count. A group whose distance is undefined
// does not reach it
func PartitionTail(gaps [][]float64, k int, observed float64, stat func(a, b []float64) float64) (hits, total int) {
	for _, s := range Subsets(len(gaps), k) {
		inA := make([]bool, len(gaps))
		for _, f := range s {
			inA[f] = true
		}
		total++
		if d := stat(GroupGaps(gaps, inA)); d >= observed || same(d, observed) {
			hits++
		}
	}
	return hits, total
}
