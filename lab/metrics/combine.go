package metrics

import (
	"slices"
	"sort"
)

// the two scores of one run read together: a pair scores the mean of its two
// midranks over the number of pairs, so neither score weighs more for its
// scale. Both lists hold the same pairs in the same order, or the result is
// nil. Doubled midranks are integers, so equal means are bit-equal
func CombineRanks(a, b []Score) []Score {
	if len(a) != len(b) {
		return nil
	}
	ra, rb := pairRanks(a), pairRanks(b)
	out := make([]Score, len(a))
	for i, s := range a {
		if s.Entry != b[i].Entry || s.Exit != b[i].Exit || s.True != b[i].True {
			return nil
		}
		s.Value = float64(ra[i]+rb[i]) / float64(4*len(a))
		out[i] = s
	}
	return out
}

// twice the midrank of each pair, lowest value first; ties are exact, as in AUC
func pairRanks(scores []Score) []int {
	sorted := make([]float64, len(scores))
	for i, s := range scores {
		sorted[i] = s.Value
	}
	slices.Sort(sorted)
	out := make([]int, len(scores))
	for i, s := range scores {
		below := sort.Search(len(sorted), func(k int) bool { return sorted[k] >= s.Value })
		upTo := sort.Search(len(sorted), func(k int) bool { return sorted[k] > s.Value })
		out[i] = below + upTo + 1
	}
	return out
}
