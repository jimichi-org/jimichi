package metrics_test

import (
	"math"
	"math/rand"
	"slices"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

func identity(k int) map[int]int {
	truth := make(map[int]int, k)
	for i := range k {
		truth[i] = i
	}
	return truth
}

func pairValue(t *testing.T, scores []metrics.Score, entry, exit int) float64 {
	t.Helper()
	for _, s := range scores {
		if s.Entry == entry && s.Exit == exit {
			return s.Value
		}
	}
	t.Fatalf("no score for the pair (%d, %d)", entry, exit)
	return 0
}

// x = [1,0,3,0,1,0] at period 2: class 0 holds 1, 3, 1 with mean 5/3, class 1
// holds zeros, so x' = [1-5/3, 0, 3-5/3, 0, 1-5/3, 0] = [-2/3, 0, 4/3, 0, -2/3, 0].
// period 0 copies; period 6 puts one point in each class, its own mean
func TestDeseason(t *testing.T) {
	x := []float64{1, 0, 3, 0, 1, 0}
	if got := metrics.Deseason(x, 2); !nearAll(got, []float64{-2.0 / 3, 0, 4.0 / 3, 0, -2.0 / 3, 0}) {
		t.Errorf("period 2: %v", got)
	}
	got := metrics.Deseason(x, 0)
	if !slices.Equal(got, x) {
		t.Errorf("period 0: %v, want a copy of %v", got, x)
	}
	got[0] = 9
	if x[0] != 1 {
		t.Error("period 0 returned the input itself, not a copy")
	}
	if got := metrics.Deseason(x, 6); !slices.Equal(got, make([]float64, 6)) {
		t.Errorf("period 6: %v, want zeros", got)
	}
}

// span 1 over [0,1,1,0,0,0]: 0+1, 1+1, 1+0, 0+0, 0+0 = [1,2,1,0,0]
func TestLead(t *testing.T) {
	b := []float64{0, 1, 1, 0, 0, 0}
	if got := metrics.Lead(b, 1); !slices.Equal(got, []float64{1, 2, 1, 0, 0}) {
		t.Errorf("span 1: %v", got)
	}
	if got := metrics.Lead(b, 0); !slices.Equal(got, b) {
		t.Errorf("span 0: %v", got)
	}
	for _, span := range []int{6, 9} {
		if got := metrics.Lead(b, span); len(got) != 0 {
			t.Errorf("span %d over 6 points: %v, want empty", span, got)
		}
	}
}

// n = 6, a = [1,1,0,0,0,0], c = [0,0,0,1,0,1], b = [0,1,1,0,0,0],
// d = [1,0,0,0,1,0], truth a->b, c->d, no deseasoning (pa = pb = 0).
//
// span 0 is Pearson on 6 points; every series has mean 1/3 and a sum of
// squared deviations 2(2/3)^2 + 4(1/3)^2 = 4/3:
//
//	(a,b): deviations of a 2/3,2/3,-1/3,-1/3,-1/3,-1/3 and of b -1/3,2/3,2/3,-1/3,-1/3,-1/3,
//	       products -2/9+4/9-2/9+1/9+1/9+1/9 = 1/3, r = (1/3)/(4/3) = 1/4
//	(a,d): d deviations 2/3,-1/3,-1/3,-1/3,2/3,-1/3, products 4/9-2/9+1/9+1/9-2/9+1/9 = 1/3, r = 1/4
//	(c,b): c deviations -1/3,-1/3,-1/3,2/3,-1/3,2/3, products 1/9-2/9-2/9-2/9+1/9-2/9 = -2/3, r = -1/2
//	(c,d): products -2/9+1/9+1/9-2/9-2/9-2/9 = -2/3, r = -1/2
//
// true {1/4, -1/2} against false {1/4, -1/2}: a tie (1/2), a win (1), a loss
// (0) and a tie (1/2) over four pairs, AUC 2/4 = 0.5: ties, not unlinkability.
//
// span 1 takes a[0:5] and Lead(b, 1): a' = [1,1,0,0,0], c' = [0,0,0,1,0],
// Lead(b) = [1,2,1,0,0], Lead(d) = [1,0,0,1,1]:
//
//	(a,b): means 2/5, 4/5; Sxy 1.4, Sxx 1.2, Syy 2.8; r = 1.4/sqrt(3.36) = sqrt(21)/6
//	(a,d): means 2/5, 3/5; Sxy -0.2, Sxx 1.2, Syy 1.2; r = -0.2/1.2 = -1/6
//	(c,b): means 1/5, 4/5; Sxy -0.8, Sxx 0.8, Syy 2.8; r = -0.8/sqrt(2.24) = -sqrt(2/7)
//	(c,d): means 1/5, 3/5; Sxy 0.4, Sxx 0.8, Syy 1.2; r = 0.4/sqrt(0.96) = 1/sqrt(6)
//
// both true pairs score above both false ones: AUC 1, top-1 1; for exit b the
// true a is first, for exit d the true c is first: RankCounts [2, 0], TrueRank 1
func TestScoreLeadKnownAnswer(t *testing.T) {
	entry := [][]float64{{1, 1, 0, 0, 0, 0}, {0, 0, 0, 1, 0, 1}}
	exit := [][]float64{{0, 1, 1, 0, 0, 0}, {1, 0, 0, 0, 1, 0}}
	truth := identity(2)

	zero := metrics.ScoreLead(entry, exit, truth, 0, 0, 0)
	for _, c := range []struct {
		entry, exit int
		want        float64
	}{{0, 0, 0.25}, {0, 1, 0.25}, {1, 0, -0.5}, {1, 1, -0.5}} {
		if got := pairValue(t, zero, c.entry, c.exit); !near(got, c.want) {
			t.Errorf("span 0, pair (%d,%d): %v, want %v", c.entry, c.exit, got, c.want)
		}
	}
	if got := metrics.AUC(zero); !near(got, 0.5) {
		t.Errorf("span 0: AUC %v, want 0.5", got)
	}

	one := metrics.ScoreLead(entry, exit, truth, 1, 0, 0)
	for _, c := range []struct {
		entry, exit int
		want        float64
	}{{0, 0, math.Sqrt(21) / 6}, {0, 1, -1.0 / 6}, {1, 0, -math.Sqrt(2.0 / 7)}, {1, 1, 1 / math.Sqrt(6)}} {
		if got := pairValue(t, one, c.entry, c.exit); math.Abs(got-c.want) > 1e-8 {
			t.Errorf("span 1, pair (%d,%d): %v, want %v", c.entry, c.exit, got, c.want)
		}
	}
	if got := metrics.AUC(one); got != 1 {
		t.Errorf("span 1: AUC %v, want 1", got)
	}
	if got := metrics.TopOneAccuracy(one, 2); got != 1 {
		t.Errorf("span 1: top-1 %v, want 1", got)
	}
	if got := metrics.RankCounts(one); !slices.Equal(got, []float64{2, 0}) {
		t.Errorf("span 1: rank counts %v, want [2 0]", got)
	}
	if got := metrics.TrueRank(one); got != 1 {
		t.Errorf("span 1: true rank %v, want 1", got)
	}
}

// n = 6, span 1, pa = pb = 2: a = [1,0,2,0,1,0] is a tick on even bins and one
// leak on bin 2, c = [1,0,1,0,1,0] the tick alone; b = [0,1,0,2,0,1] a tick on
// odd bins and the leak one bin later on bin 3, d = [0,1,0,1,0,1]; truth a->b, c->d.
//
// class means: a 4/3 and 0, so a' = [-1/3, 0, 2/3, 0, -1/3, 0]; b 0 and 4/3, so
// b' = [0, -1/3, 0, 2/3, 0, -1/3]; c and d are their tick, c' = d' = 0.
// Lead(b', 1) = [-1/3, -1/3, 2/3, 2/3, -1/3] against a'[0:5] = [-1/3, 0, 2/3, 0, -1/3]:
// mean x 0, mean y (1/3)/5 = 1/15; Sxy = 1/9 + 4/9 + 1/9 = 2/3; Sxx = 2/3;
// Syy = 11/9 - 5/225 = 6/5; r = (2/3)/sqrt(4/5) = sqrt(5)/3, about 0.745356.
// the other three pairs hold a constant series: -2, three undefined pairs.
// true {sqrt(5)/3, -2} against false {-2, -2}: two wins and two ties of four,
// AUC (2 + 1)/4 = 3/4
func TestScoreLeadDeseasoned(t *testing.T) {
	entry := [][]float64{{1, 0, 2, 0, 1, 0}, {1, 0, 1, 0, 1, 0}}
	exit := [][]float64{{0, 1, 0, 2, 0, 1}, {0, 1, 0, 1, 0, 1}}
	scores := metrics.ScoreLead(entry, exit, identity(2), 1, 2, 2)
	if got := pairValue(t, scores, 0, 0); math.Abs(got-math.Sqrt(5)/3) > 1e-8 {
		t.Errorf("(a,b): %v, want sqrt(5)/3", got)
	}
	for _, p := range [][2]int{{0, 1}, {1, 0}, {1, 1}} {
		if got := pairValue(t, scores, p[0], p[1]); got != -2 {
			t.Errorf("pair %v: %v, want -2", p, got)
		}
	}
	if got := metrics.UndefinedPairs(scores); got != 3 {
		t.Errorf("%d undefined pairs, want 3", got)
	}
	if got := metrics.AUC(scores); !near(got, 0.75) {
		t.Errorf("AUC %v, want 3/4", got)
	}
}

func TestScoreLeadSpanZeroIsScorePairs(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	series := func() [][]float64 {
		out := make([][]float64, 4)
		for i := range out {
			out[i] = make([]float64, 4)
			for j := range out[i] {
				out[i][j] = float64(rng.Intn(4))
			}
		}
		return out
	}
	entry, exit := series(), series()
	got := metrics.ScoreLead(entry, exit, identity(4), 0, 0, 0)
	if want := metrics.ScorePairs(entry, exit, identity(4)); !slices.Equal(got, want) {
		t.Errorf("span 0 without deseasoning:\n%v\nwant ScorePairs\n%v", got, want)
	}
}

// period 1 goes through Deseason, Lead and flat: Deseason removes only the
// mean of the whole series and Lead at span 0 is the series itself, so every
// value is the Pearson of ScorePairs. Entry 0 and exit 1 are constant: 3 + 3 - 1
// = 5 undefined pairs. c = [0,1,0,2] against b = [1,0,2,1]: deviations
// -0.75, 0.25, -0.75, 1.25 and 0, -1, 1, 0, sum of products -1, sums of
// squares 2.75 and 2, r = -1/sqrt(5.5)
func TestScoreLeadPeriodOneIsScorePairs(t *testing.T) {
	entry := [][]float64{{1, 1, 1, 1}, {0, 1, 0, 2}, {3, 0, 1, 2}}
	exit := [][]float64{{1, 0, 2, 1}, {2, 2, 2, 2}, {0, 3, 1, 1}}
	got := metrics.ScoreLead(entry, exit, identity(3), 0, 1, 1)
	want := metrics.ScorePairs(entry, exit, identity(3))
	if len(got) != len(want) {
		t.Fatalf("%d scores, want %d", len(got), len(want))
	}
	for i := range got {
		if got[i].Entry != want[i].Entry || got[i].Exit != want[i].Exit || got[i].True != want[i].True || math.Abs(got[i].Value-want[i].Value) > 2e-9 {
			t.Errorf("score %d: %+v, want %+v", i, got[i], want[i])
		}
		if undefined := got[i].Value == -2; undefined != (got[i].Entry == 0 || got[i].Exit == 1) {
			t.Errorf("pair (%d,%d): %v", got[i].Entry, got[i].Exit, got[i].Value)
		}
	}
	if n := metrics.UndefinedPairs(got); n != 5 {
		t.Errorf("%d undefined pairs, want 5", n)
	}
	if v := pairValue(t, got, 1, 0); math.Abs(v+1/math.Sqrt(5.5)) > 1e-8 {
		t.Errorf("(c,b): %v, want -1/sqrt(5.5)", v)
	}
}

// span 0 and no deseasoning is Pearson: a = [1,1,1,1] is constant, so (a,b)
// and (a,d) are undefined; c = [0,1,0,2] varies, and so do b and d, so the
// row of c is defined: two undefined pairs
func TestScoreLeadConstant(t *testing.T) {
	entry := [][]float64{{1, 1, 1, 1}, {0, 1, 0, 2}}
	exit := [][]float64{{1, 0, 2, 1}, {0, 0, 1, 1}}
	scores := metrics.ScoreLead(entry, exit, identity(2), 0, 0, 0)
	for _, s := range scores {
		if undefined := s.Value == -2; undefined != (s.Entry == 0) {
			t.Errorf("pair (%d,%d): %v", s.Entry, s.Exit, s.Value)
		}
	}
	if got := metrics.UndefinedPairs(scores); got != 2 {
		t.Errorf("%d undefined pairs, want 2", got)
	}
}

// a tick of period 2 has one value per class, so its residual is zero
func TestScoreLeadTickOnly(t *testing.T) {
	entry := [][]float64{{1, 0, 1, 0, 1, 0, 1, 0}, {0, 1, 0, 1, 0, 1, 0, 1}}
	exit := [][]float64{{2, 0, 2, 0, 2, 0, 2, 0}, {0, 1, 0, 1, 0, 1, 0, 1}}
	scores := metrics.ScoreLead(entry, exit, identity(2), 1, 2, 2)
	if got := metrics.UndefinedPairs(scores); got != len(scores) {
		t.Errorf("%d undefined of %d pairs: %v", got, len(scores), scores)
	}
}

func TestScoreLeadFloatConstant(t *testing.T) {
	// a = [0 x20, 1 x5], pa = 5: every class t mod 5 holds five points and only
	// t = 20 + k is 1, so each class mean is 1/5, a' is -1/5 on t < 20 and 4/5
	// on the tail. span 5, n = 25: the scored window a'[0:20] is -1/5 twenty
	// times, constant, so (a,b) and (a,d) are -2. 1/5 is not exact in floating
	// point: the mean of the window is not exactly -1/5, and raw Pearson of it
	// is defined (checked below), which the flat test must catch
	// c = 1 on even t: the class of k holds k, k+5, ..., k+20 with parities
	// alternating, means 3/5 on even k and 2/5 on odd k, c' is not constant
	// b = 1 on t mod 7 = 0, d = 1 on t mod 3 = 0: their Lead sums vary, row c defined
	n := 25
	a, c, b, d := make([]float64, n), make([]float64, n), make([]float64, n), make([]float64, n)
	for i := range n {
		if i >= 20 {
			a[i] = 1
		}
		if i%2 == 0 {
			c[i] = 1
		}
		if i%7 == 0 {
			b[i] = 1
		}
		if i%3 == 0 {
			d[i] = 1
		}
	}
	head := metrics.Deseason(a, 5)[:20]
	if math.IsNaN(metrics.Pearson(head, metrics.Lead(metrics.Deseason(b, 5), 5))) {
		t.Fatal("the head is exactly constant in floating point, the case is not exercised")
	}
	scores := metrics.ScoreLead([][]float64{a, c}, [][]float64{b, d}, identity(2), 5, 5, 5)
	for _, exit := range []int{0, 1} {
		if v := pairValue(t, scores, 0, exit); v != -2 {
			t.Errorf("pair (a, %d) = %v, want -2", exit, v)
		}
		if v := pairValue(t, scores, 1, exit); v == -2 {
			t.Errorf("pair (c, %d) undefined", exit)
		}
	}
	if got := metrics.UndefinedPairs(scores); got != 2 {
		t.Errorf("%d undefined pairs, want 2", got)
	}
}

func TestScoreLeadEmptyTrace(t *testing.T) {
	empty := metrics.Bin(nil, time.Second, 100*time.Millisecond)
	busy := []float64{0, 1, 0, 2, 0, 1, 1, 0, 3, 0}
	scores := metrics.ScoreLead([][]float64{empty, busy}, [][]float64{busy, empty}, identity(2), 2, 0, 0)
	for _, s := range scores {
		if s.Entry == 0 || s.Exit == 1 {
			if s.Value != -2 {
				t.Errorf("pair (%d,%d) with an empty trace: %v", s.Entry, s.Exit, s.Value)
			}
		}
	}
}

// n = 4, span 3 leaves a[0:1] against one sum: a single point has no variance
func TestScoreLeadOverlap(t *testing.T) {
	a := [][]float64{{1, 0, 2, 0}, {0, 3, 0, 1}}
	scores := metrics.ScoreLead(a, a, identity(2), 3, 0, 0)
	if got := metrics.UndefinedPairs(scores); got != len(scores) {
		t.Errorf("%d undefined of %d pairs", got, len(scores))
	}
}

func TestScoreLeadSpanBeyond(t *testing.T) {
	a := [][]float64{{1, 0, 2, 0}, {0, 3, 0, 1}}
	for _, span := range []int{4, 7} {
		scores := metrics.ScoreLead(a, a, identity(2), span, 0, 0)
		if got := metrics.UndefinedPairs(scores); got != len(scores) {
			t.Errorf("span %d: %d undefined of %d pairs", span, got, len(scores))
		}
	}
}

func TestScoreLeadNegativeSpan(t *testing.T) {
	entry := [][]float64{{1, 1, 0, 0, 0, 0}, {0, 0, 0, 1, 0, 1}}
	exit := [][]float64{{0, 1, 1, 0, 0, 0}, {1, 0, 0, 0, 1, 0}}
	for _, p := range []int{0, 2} {
		got := metrics.ScoreLead(entry, exit, identity(2), -1, p, p)
		if want := metrics.ScoreLead(entry, exit, identity(2), 0, p, p); !slices.Equal(got, want) {
			t.Errorf("periods %d: span -1 gives %v, span 0 %v", p, got, want)
		}
	}
}

// the rule is one function of each pair, so a relabelling of the exits that
// moves the truth with them changes no figure of the run
func TestScoreLeadIndexFree(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	const k, n = 5, 40
	entry, exit := make([][]float64, k), make([][]float64, k)
	for i := range k {
		entry[i], exit[i] = make([]float64, n), make([]float64, n)
		for t := range n {
			entry[i][t] = float64(rng.Intn(3))
			if t > 0 {
				exit[i][t] = entry[i][t-1] + float64(rng.Intn(2))
			}
		}
	}
	perm := rng.Perm(k)
	moved := make([][]float64, k)
	truth := map[int]int{}
	for i, j := range perm {
		moved[j] = exit[i]
		truth[i] = j
	}
	before := metrics.ScoreLead(entry, exit, identity(k), 2, 2, 2)
	after := metrics.ScoreLead(entry, moved, truth, 2, 2, 2)
	if a, b := metrics.AUC(before), metrics.AUC(after); a != b {
		t.Errorf("AUC %v, after the relabelling %v", a, b)
	}
	if a, b := metrics.TopOneAccuracy(before, k), metrics.TopOneAccuracy(after, k); a != b {
		t.Errorf("top-1 %v, after the relabelling %v", a, b)
	}
	if a, b := metrics.TrueRank(before), metrics.TrueRank(after); a != b {
		t.Errorf("true rank %v, after the relabelling %v", a, b)
	}
}

// (1,1): the AUC is 0 or 1 with chance 1/2 each, variance 1/4, sd 1/2; the
// formula gives (1+1+1)/12 = 3/12. (2,1): the true pair ranks below, between
// or above the two false ones, AUC 0, 1/2 or 1 with chance 1/3 each, mean 1/2,
// variance (1/4 + 0 + 1/4)/3 = 1/6, sd about 0.408248; the formula gives
// (2+1+1)/(12*2) = 4/24. (6,30): 37/2160, sd about 0.130880. (32,992):
// 1025/380928, sd about 0.051873. no negatives: NaN
func TestNullAUCSDKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		pos, neg int
		want     float64
	}{
		{1, 1, 0.5},
		{2, 1, math.Sqrt(1.0 / 6)},
		{6, 30, math.Sqrt(37.0 / 2160)},
		{32, 992, math.Sqrt(1025.0 / 380928)},
	} {
		if got := metrics.NullAUCSD(c.pos, c.neg); !near(got, c.want) {
			t.Errorf("(%d,%d): %v, want %v", c.pos, c.neg, got, c.want)
		}
	}
	if got := metrics.NullAUCSD(6, 30); math.Abs(got-0.130880) > 1e-6 {
		t.Errorf("(6,30): %v, want about 0.130880", got)
	}
	if got := metrics.NullAUCSD(32, 992); math.Abs(got-0.051873) > 1e-6 {
		t.Errorf("(32,992): %v, want about 0.051873", got)
	}
	if got := metrics.NullAUCSD(0, 5); !math.IsNaN(got) {
		t.Errorf("(0,5): %v, want NaN", got)
	}
}

// {5,105,207,304,405} ms at R = 100 ms: gaps 100, 102, 97, 101 give 0, 2, 3, 1 ms;
// the 0.99 percentile of {0,1,2,3} sits at 0.99*3 = 2.97, 2 + 0.97*(3-2) = 2.97 ms.
// a missed tick {0,200,301}: gaps 200 and 101 give 0 and 1 ms. half a period
// {0,150}: round(1.5) = 2, |150 - 200| = 50 ms. one event has no gap
func TestGapDeviationKnownAnswer(t *testing.T) {
	ms := func(v ...int) []time.Duration {
		out := make([]time.Duration, len(v))
		for i, x := range v {
			out[i] = time.Duration(x) * time.Millisecond
		}
		return out
	}
	const r = 100 * time.Millisecond
	got := metrics.GapDeviation(ms(5, 105, 207, 304, 405), r)
	if !slices.Equal(got, ms(0, 2, 3, 1)) {
		t.Errorf("regular: %v", got)
	}
	if p, ok := metrics.Percentile(got, 0.99); !ok || p != 2970*time.Microsecond {
		t.Errorf("0.99 percentile %v, want 2.97ms", p)
	}
	if got := metrics.GapDeviation(ms(0, 200, 301), r); !slices.Equal(got, ms(0, 1)) {
		t.Errorf("missed tick: %v", got)
	}
	if got := metrics.GapDeviation(ms(0, 150), r); !slices.Equal(got, ms(50)) {
		t.Errorf("half a period: %v", got)
	}
	if got := metrics.GapDeviation(ms(7), r); len(got) != 0 {
		t.Errorf("one event: %v", got)
	}
}
