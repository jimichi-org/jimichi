package metrics_test

import (
	"math"
	"testing"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

func twoFlows(v00, v01, v10, v11 float64) []metrics.Score {
	return []metrics.Score{{0, 0, v00, true}, {0, 1, v01, false}, {1, 0, v10, false}, {1, 1, v11, true}}
}

func TestCombineRanksKnownAnswer(t *testing.T) {
	setups := metrics.SetupLagScores(ms(0, 100), ms(2, 103), map[int]int{0: 0, 1: 1})
	for _, c := range []struct {
		name                string
		a, b                []metrics.Score
		want                [4]float64
		aucA, aucB, aucBoth float64
	}{
		// cells 0.9, 0.2, 0.4, 0.3 rank 4, 1, 3, 2: of the four comparisons of
		// a true pair with a false one only 0.3 against 0.4 is lost, 3/4. The
		// links opened at 0 and 100 ms, and at 2 and 103 ms: 1/1.002, 1/1.103,
		// ruled out, 1/1.003 rank 4, 2, 1, 3: 4/4. Together (4+4)/8 = 1,
		// (1+2)/8 = 3/8, (3+1)/8 = 1/2, (2+3)/8 = 5/8: 1 and 5/8 are above 3/8
		// and 1/2, 4/4
		{"links repair cells", twoFlows(0.9, 0.2, 0.4, 0.3), setups, [4]float64{1, 3.0 / 8, 0.5, 5.0 / 8}, 0.75, 1, 1},
		// two undefined correlations tie on ranks 1 and 2, 1.5 each, and 0.5 and
		// 0.7 rank 3 and 4: 4/4. The links tie all four, 2.5 each: 1/2. Together
		// 5.5/8, 4/8, 4/8, 6.5/8: 4/4
		{"links say nothing", twoFlows(0.5, -2, -2, 0.7), twoFlows(-2, -2, -2, -2), [4]float64{5.5 / 8, 0.5, 0.5, 6.5 / 8}, 1, 0.5, 1},
		// ranks 1, 4, 3, 2 against 4, 2, 1, 3: cells lose all four, 0/4. Sums
		// 5, 6, 4, 5: each true 5 loses to 6 and beats 4, 2/4: the mean of the
		// two is below the links alone
		{"cells mislead", twoFlows(0.1, 0.4, 0.3, 0.2), setups, [4]float64{5.0 / 8, 6.0 / 8, 4.0 / 8, 5.0 / 8}, 0, 1, 0.5},
	} {
		both := metrics.CombineRanks(c.a, c.b)
		if len(both) != 4 {
			t.Fatalf("%s: %d scores", c.name, len(both))
		}
		for i, s := range both {
			if s.Value != c.want[i] || s.Entry != c.a[i].Entry || s.Exit != c.a[i].Exit || s.True != c.a[i].True {
				t.Errorf("%s: pair %d is %+v, want the value %v", c.name, i, s, c.want[i])
			}
		}
		if a, b, ab := metrics.AUC(c.a), metrics.AUC(c.b), metrics.AUC(both); a != c.aucA || b != c.aucB || ab != c.aucBoth {
			t.Errorf("%s: AUC %v, %v and %v together, want %v, %v and %v", c.name, a, b, ab, c.aucA, c.aucB, c.aucBoth)
		}
	}
}

// scores of different pairs have no common ranking: a missing pair, another
// order, another truth
func TestCombineRanksRefusesOtherPairs(t *testing.T) {
	a := twoFlows(0.9, 0.2, 0.4, 0.3)
	swapped := twoFlows(0.9, 0.2, 0.4, 0.3)
	swapped[1], swapped[2] = swapped[2], swapped[1]
	truth := twoFlows(0.9, 0.2, 0.4, 0.3)
	truth[0].True = false
	for name, b := range map[string][]metrics.Score{"shorter": a[:3], "order": swapped, "truth": truth} {
		if got := metrics.CombineRanks(a, b); got != nil {
			t.Errorf("%s: %v, want nothing", name, got)
		}
	}
	if got := metrics.AUC(metrics.CombineRanks(nil, nil)); !math.IsNaN(got) {
		t.Errorf("no pairs: AUC %v, want NaN", got)
	}
}
