package metrics_test

import (
	"math"
	"testing"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

func answers(both, onlyX, onlyY, neither int) (x, y []bool) {
	for _, c := range []struct {
		n    int
		x, y bool
	}{{both, true, true}, {onlyX, true, false}, {onlyY, false, true}, {neither, false, false}} {
		for range c.n {
			x, y = append(x, c.x), append(y, c.y)
		}
	}
	return x, y
}

// under the null a discordant pair falls on either side like a fair coin, so
// the smaller of 8 and 1 has the tail (C(9,0) + C(9,1))/2^9 = 10/512 and p =
// 20/512 = 0.0390625; the concordant pairs only enter the effect, (8 - 1)/20 =
// 0.35. 5 and 0: 2/32 = 0.0625, above 0.05 though every pair agrees on the
// side. 3 and 3: twice (1 + 6 + 15 + 20)/64 is above 1. 40 and 0: 2/2^40
func TestMcNemarKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		both, onlyX, onlyY, neither int
		p, effect                   float64
	}{
		{4, 8, 1, 7, 0.0390625, 0.35},
		{0, 1, 8, 0, 0.0390625, -7.0 / 9},
		{0, 5, 0, 0, 0.0625, 1},
		{0, 3, 3, 4, 1, 0},
		{0, 40, 0, 0, math.Ldexp(1, -39), 1},
		{6, 0, 0, 4, 1, 0},
	} {
		x, y := answers(c.both, c.onlyX, c.onlyY, c.neither)
		got := metrics.McNemar(x, y)
		if got.P != c.p || got.Effect != c.effect || got.Statistic != float64(c.onlyX) || got.Method != "exact" {
			t.Errorf("%+v: %+v", c, got)
		}
	}
}

func TestMcNemarRefusesWhatItCannotPair(t *testing.T) {
	long, none := answers(0, 1001, 0, 0)
	for name, c := range map[string][2][]bool{"empty": {}, "unpaired": {{true}, {true, false}}, "too long": {long, none}} {
		if got := metrics.McNemar(c[0], c[1]); !math.IsNaN(got.P) {
			t.Errorf("%s: %+v, want an undefined test", name, got)
		}
	}
}

// 8 against 1 and no discordant pair: a family of two all the same, so Holm
// doubles the first, 0.078125, and leaves 1
func TestMcNemarKeepsTheFamilySize(t *testing.T) {
	a := metrics.McNemar(answers(4, 8, 1, 7))
	b := metrics.McNemar(answers(20, 0, 0, 0))
	if got := metrics.HolmTests([]metrics.Test{a, b}); got[0] != 0.078125 || got[1] != 1 {
		t.Errorf("holm %v, want 0.078125 and 1", got)
	}
}
