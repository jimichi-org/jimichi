package metrics

import (
	"math"
	"slices"
	"testing"
	"time"
)

func at(ms ...float64) []time.Duration {
	out := make([]time.Duration, len(ms))
	for i, v := range ms {
		out[i] = time.Duration(math.Round(v * float64(time.Millisecond)))
	}
	return out
}

// n ticks of a 100 ms clock from 0, the given ones moved by that many us
func ticking(n int, moved map[int]float64) []time.Duration {
	ms := make([]float64, n)
	for k := range ms {
		ms[k] = float64(100*k) + moved[k]/1000
	}
	return at(ms...)
}

func valueOf(t *testing.T, scores []Score, entry, exit int) float64 {
	t.Helper()
	for _, s := range scores {
		if s.Entry == entry && s.Exit == exit {
			return s.Value
		}
	}
	t.Fatalf("no score of entry %d against exit %d", entry, exit)
	return 0
}

func approx(a, b float64) bool { return math.Abs(a-b) <= 1e-9 }

// entry at 0, 100 and 200 ms. Exit A at 5, 105 and 205: lags 5, 5, 5, median
// 5 ms, 1/1.005. Exit B at 30, 110 and 260: lags 30, 10, 60, median 30 ms,
// 1/1.03. An entry frame at 300 with the only exit at 5 has no lag, so 0 ms
// alone gives 5. In a window of 250 ms the frames 260 and 270 with their exits
// 261 and 271 are not read: lags 30, 30, where the whole trace would give
// 30, 30, 1, 1 and the median 15.5
func TestLagScoresKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		name        string
		entry, exit []time.Duration
		window      time.Duration
		want        float64
	}{
		{"constant lag", at(0, 100, 200), at(5, 105, 205), time.Second, 1 / 1.005},
		{"median of three", at(0, 100, 200), at(30, 110, 260), time.Second, 1 / 1.03},
		{"an exit on the entry frame", at(100, 200), at(100, 200), time.Second, 1},
		{"no exit after the last frame", at(0, 300), at(5), time.Second, 1 / 1.005},
		{"after the window", at(0, 100, 260, 270), at(30, 130, 261, 271), 250 * time.Millisecond, 1 / 1.03},
		{"before the window", at(-50, -40, 0, 100), at(-49, -39, 30, 130), time.Second, 1 / 1.03},
		// 990 is inside and its exit at 1000 is where the window has closed
		{"the end is open", at(0, 990), at(5, 1000), time.Second, 1 / 1.005},
	} {
		if got := valueOf(t, LagScores([][]time.Duration{c.entry}, [][]time.Duration{c.exit}, c.window, nil), 0, 0); !approx(got, c.want) {
			t.Errorf("%s: %.9f, want %.9f", c.name, got, c.want)
		}
	}
}

// two flows forwarded 5 ms after their entry. True pairs: every lag 5 ms.
// Entry 0 (50, 60, 250) against exit 1 (155, 355, 365): 105, 95, 105. Entry 1
// (150, 350, 360) against exit 0 (55, 65, 255): 105 and twice nothing. Both
// medians 105 ms, below both true pairs: AUC 1, top-1 1
func TestLagScoresNameTheConstantLag(t *testing.T) {
	entry := [][]time.Duration{at(50, 60, 250), at(150, 350, 360)}
	exit := [][]time.Duration{at(55, 65, 255), at(155, 355, 365)}
	scores := LagScores(entry, exit, 400*time.Millisecond, map[int]int{0: 0, 1: 1})
	for _, c := range []struct {
		entry, exit int
		want        float64
	}{{0, 0, 1 / 1.005}, {1, 1, 1 / 1.005}, {0, 1, 1 / 1.105}, {1, 0, 1 / 1.105}} {
		if got := valueOf(t, scores, c.entry, c.exit); !approx(got, c.want) {
			t.Errorf("entry %d against exit %d: %.9f, want %.9f", c.entry, c.exit, got, c.want)
		}
	}
	if auc, top := AUC(scores), TopOneAccuracy(scores, 2); auc != 1 || top != 1 {
		t.Errorf("AUC %v, top-1 %v, want 1 and 1", auc, top)
	}
}

// five ticks of 100 ms, tick 2 late by 50 us, one entry frame at 150 ms, three
// nodes. Gaps 100, 100.05, 99.95, 100 ms: P = 100. Against the grid the ticks
// lie at (0, 0, 50, 0, 0) us, median 0, in units of 100 us l = (0, 0, 0.5, 0, 0).
// The frame waits at most 2P: [100.05-100, 200.05) and [100, 300) hold it, so
// c = (0, 0, 1, 1, 0). Cross sum 0.5 - 5*0.4*0.1 = 0.3, squares 2 - 5*0.16 =
// 1.2 and 0.25 - 5*0.01 = 0.2: r = 0.3/sqrt(0.24) = sqrt(0.375).
// Without the number of nodes: r = (0, 0, 50, -50, 0) us, squares 5000, sum 0.
// One period back [x-P, x) holds the frame at tick 2, squares 1 - 0.2 = 0.8:
// 50/sqrt(4000) = sqrt(0.625). Two back at tick 3: minus that. Three back at
// tick 4: 0. Further back nowhere, so undefined. The largest is sqrt(0.625)
func TestTickScoresKnownAnswer(t *testing.T) {
	entry, exit := [][]time.Duration{at(150)}, [][]time.Duration{ticking(5, map[int]float64{2: 50})}
	c := clockOf(exit[0])
	if c.period != 1e8 || !slices.Equal(c.late, []float64{0, 0, 0.5, 0, 0}) || !slices.Equal(c.steps, []float64{0, 0, 5e4, -5e4, 0}) {
		t.Fatalf("clock %+v", c)
	}
	for _, w := range []struct {
		from, to int
		want     []float64
	}{{2, 0, []float64{0, 0, 1, 1, 0}}, {1, 0, []float64{0, 0, 1, 0, 0}}, {2, 1, []float64{0, 0, 0, 1, 0}}, {3, 2, []float64{0, 0, 0, 0, 1}}, {4, 3, make([]float64, 5)}} {
		if got := c.arrived(entry[0], w.from, w.to); !slices.Equal(got, w.want) {
			t.Errorf("arrived %d to %d periods before: %v, want %v", w.from, w.to, got, w.want)
		}
	}
	// sqrt(0.375) and sqrt(0.625), rounded to 1e-9 so that ties stay ties
	if got := tickScores(entry, exit, time.Second, nil, 3, 5)[0].Value; got != 0.612372436 {
		t.Errorf("tick score %v, want 0.612372436", got)
	}
	if got := tickLagScores(entry, exit, time.Second, nil, 5)[0].Value; got != 0.790569415 {
		t.Errorf("tick lag score %v, want 0.790569415", got)
	}
}

// a tick on x does not carry the frame that came at x, and a frame exactly
// 2P before it is the longest wait there is
func TestArrivedIsHalfOpen(t *testing.T) {
	c := clockOf(ticking(5, nil))
	if got := c.arrived(at(200), 2, 0); !slices.Equal(got, []float64{0, 0, 0, 1, 1}) {
		t.Errorf("%v, want the frame of 200 ms at ticks 3 and 4", got)
	}
}

// ticks at 0, 100, 203, 300, 400 and 499.9 ms: gaps 100, 103, 97, 100, 99.9,
// median 100. Off the grid by (0, 0, 3, 0, 0, -0.1) ms, median 0: lateness 30
// and -1 units, the first cut to 5. The steps are 3 and -3 ms, cut to 2, and
// -0.1
func TestClockCutsLargeDeviations(t *testing.T) {
	c := clockOf(at(0, 100, 203, 300, 400, 499.9))
	if c.period != 1e8 || !slices.Equal(c.late, []float64{0, 0, 5, 0, 0, -1}) || !slices.Equal(c.steps, []float64{0, 0, 2e6, -2e6, 0, -1e5}) {
		t.Fatalf("clock %+v", c)
	}
}

// 40 ticks without the one at 2000 ms: every later one lies a whole period off
// a grid laid over the trace. The grid of 7 neighbours a side moves with them:
// tick 19 sees 8 of its 15 before the gap, tick 20 sees 8 behind it, so no
// tick is late, and the step at the gap is cut to 2 ms
func TestMissedTickMovesTheGrid(t *testing.T) {
	frames := slices.Delete(ticking(41, nil), 20, 21)
	c := clockOf(frames)
	steps := make([]float64, 40)
	steps[20] = 2e6
	if c.period != 1e8 || !slices.Equal(c.late, make([]float64, 40)) || !slices.Equal(c.steps, steps) {
		t.Fatalf("clock %+v", c)
	}
}

// seven ticks in a row late by 50 us are less than half of the 15 each of them
// is compared with, so all seven are late; eight are the grid, and none is
func TestGridIsTheMajorityOfFifteenTicks(t *testing.T) {
	for late, want := range map[int]float64{7: 0.5, 8: 0} {
		moved, lateness := map[int]float64{}, make([]float64, 40)
		for k := 15; k < 15+late; k++ {
			moved[k], lateness[k] = 50, want
		}
		if c := clockOf(ticking(40, moved)); !slices.Equal(c.late, lateness) {
			t.Errorf("%d late ticks: %v", late, c.late)
		}
	}
}

// 20 ticks, tick 10 late by 50 us, one frame at 850 ms, three nodes: ticks 9
// and 10 could carry it, l is 0.5 at tick 10. Cross sum 0.5 - 20*0.1*0.025 =
// 0.45, squares 2 - 20*0.01 = 1.8 and 0.25 - 20*0.025^2 = 0.2375: r =
// 0.45/sqrt(0.4275). With two nodes tick 9 alone could: -20*0.05*0.025 =
// -0.025 over sqrt(0.95*0.2375). Two periods back tick 10 holds the frame
// where the step is +50 us: 50/sqrt(0.95*5000) = 1/sqrt(1.9)
func tickRun() (entry, exit []time.Duration) {
	return at(850), ticking(20, map[int]float64{10: 50})
}

func TestTickScoresOverALongTrace(t *testing.T) {
	entry, exit := tickRun()
	in, out := [][]time.Duration{entry}, [][]time.Duration{exit}
	for _, c := range []struct {
		name string
		got  []Score
		want float64
	}{
		{"three nodes", TickScores(in, out, 2*time.Second, nil, 3), 0.45 / math.Sqrt(0.4275)},
		{"two nodes", TickScores(in, out, 2*time.Second, nil, 2), -0.025 / math.Sqrt(0.95*0.2375)},
		{"eight lags", TickLagScores(in, out, 2*time.Second, nil), 1 / math.Sqrt(1.9)},
	} {
		if got := c.got[0].Value; !approx(got, c.want) {
			t.Errorf("%s: %.9f, want %.9f", c.name, got, c.want)
		}
	}
}

// an entry frame k periods before the late tick is found up to eight periods
// back, and at nine the late tick is out of reach: the frame at 50 ms is held
// by ticks 1 to 8 and tick 9 is late, so every lag sees a step of 0
func TestTickLagReachesEightPeriods(t *testing.T) {
	entry := [][]time.Duration{at(50)}
	for late, want := range map[int]float64{8: 1 / math.Sqrt(1.9), 9: 0} {
		exit := [][]time.Duration{ticking(20, map[int]float64{late: 50})}
		if got := TickLagScores(entry, exit, 2*time.Second, nil)[0].Value; !approx(got, want) {
			t.Errorf("tick %d late: %.9f, want %.9f", late, got, want)
		}
	}
}

type attack struct {
	name  string
	score func(entry, exit [][]time.Duration, window time.Duration) []Score
}

func timingAttacks() []attack {
	return []attack{
		{"lag", func(a, b [][]time.Duration, w time.Duration) []Score { return LagScores(a, b, w, nil) }},
		{"tick", func(a, b [][]time.Duration, w time.Duration) []Score { return TickScores(a, b, w, nil, 3) }},
		{"tick lag", func(a, b [][]time.Duration, w time.Duration) []Score { return TickLagScores(a, b, w, nil) }},
	}
}

func TestTimingAttacksReadOneWindowAndOnePair(t *testing.T) {
	entry, exit := tickRun()
	window := 2 * time.Second
	longer := func(v []time.Duration) []time.Duration {
		return slices.Concat(at(-130, -30), v, at(2000, 2003, 2101))
	}
	for _, a := range timingAttacks() {
		want := a.score([][]time.Duration{entry}, [][]time.Duration{exit}, window)[0].Value
		if want == undefined {
			t.Fatalf("%s: the pair has no score", a.name)
		}
		if got := a.score([][]time.Duration{longer(entry)}, [][]time.Duration{longer(exit)}, window)[0].Value; got != want {
			t.Errorf("%s: %v with frames outside the window, %v without", a.name, got, want)
		}
		others := a.score([][]time.Duration{at(10, 20), entry, at(700)}, [][]time.Duration{at(1), ticking(17, nil), exit}, window)
		if got := valueOf(t, others, 1, 2); got != want {
			t.Errorf("%s: %v among other flows, %v alone", a.name, got, want)
		}
	}
}

func TestTimingScoresUndefined(t *testing.T) {
	entry, exit := tickRun()
	const lag, tick, tickLag = 1, 2, 4
	for _, c := range []struct {
		name        string
		entry, exit []time.Duration
		undefined   int
	}{
		{"both sides seen", entry, exit, 0},
		{"no entry frame", nil, exit, lag | tick | tickLag},
		{"no exit frame", entry, nil, lag | tick | tickLag},
		{"every exit before the entry", at(850), at(100, 200), lag | tick | tickLag},
		{"15 ticks", entry, exit[:15], tick | tickLag},
		{"16 ticks", entry, exit[:16], 0},
		{"a clock that is never late", entry, ticking(20, nil), tick | tickLag},
		// the period is 0, so no span before a tick holds a frame
		{"16 frames at one moment", entry, slices.Repeat(at(900), 16), tick | tickLag},
	} {
		for i, a := range timingAttacks() {
			got := a.score([][]time.Duration{c.entry}, [][]time.Duration{c.exit}, 2*time.Second)
			if want := c.undefined&(1<<i) != 0; len(got) != 1 || math.IsNaN(got[0].Value) || (got[0].Value == undefined) != want {
				t.Errorf("%s, %s: %v, undefined %v", c.name, a.name, got, want)
			}
		}
	}
}

func TestTimingScoresCarryTheTruth(t *testing.T) {
	entry, exit := tickRun()
	in, out := [][]time.Duration{entry, entry}, [][]time.Duration{exit, exit, exit}
	truth := map[int]int{0: 2}
	for name, scores := range map[string][]Score{
		"lag": LagScores(in, out, 2*time.Second, truth), "tick": TickScores(in, out, 2*time.Second, truth, 3), "tick lag": TickLagScores(in, out, 2*time.Second, truth),
	} {
		if len(scores) != 6 {
			t.Fatalf("%s: %d scores, want 6", name, len(scores))
		}
		for _, s := range scores {
			if s.True != (s.Entry == 0 && s.Exit == 2) {
				t.Errorf("%s: %+v", name, s)
			}
		}
	}
}
