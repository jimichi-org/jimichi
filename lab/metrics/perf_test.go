package metrics_test

import (
	"math"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

// {0.5, 1, 1.5, 2, 2.5} s in [1 s, 2 s): 1 and 1.5 are inside, 2 is on the
// open end; 2 events over 1 s is 2 per second
func TestRateWithinKnownAnswer(t *testing.T) {
	s := time.Second
	times := []time.Duration{s / 2, s, 3 * s / 2, 2 * s, 5 * s / 2}
	if got := metrics.RateWithin(times, s, 2*s); !near(got, 2) {
		t.Fatalf("RateWithin = %v, want 2", got)
	}
	if got := metrics.RateWithin(times, 2*s, 2*s); !math.IsNaN(got) {
		t.Fatalf("RateWithin of an empty window = %v, want NaN", got)
	}
}

// 1000 to 31000 over 2 s is 30000/2 = 15000 per second; a counter that went
// down or no time between the readings is undefined
func TestCounterRateKnownAnswer(t *testing.T) {
	if got := metrics.CounterRate(1000, 31000, 2*time.Second); !near(got, 15000) {
		t.Fatalf("CounterRate = %v, want 15000", got)
	}
	if got := metrics.CounterRate(31000, 1000, 2*time.Second); !math.IsNaN(got) {
		t.Fatalf("CounterRate backwards = %v, want NaN", got)
	}
	if got := metrics.CounterRate(1000, 31000, 0); !math.IsNaN(got) {
		t.Fatalf("CounterRate at no wall = %v, want NaN", got)
	}
}

// times {1, 1.5, 2.5} s of flows {0, 1, 0} in [1 s, 2 s): flow 0 keeps 1 s,
// flow 1 keeps 1.5 s, 2.5 s is outside: {1, 1}
func TestCountsWithinKnownAnswer(t *testing.T) {
	s := time.Second
	got := metrics.CountsWithin([]time.Duration{s, 3 * s / 2, 5 * s / 2}, []int{0, 1, 0}, 2, s, 2*s)
	if !slices.Equal(got, []int{1, 1}) {
		t.Fatalf("CountsWithin = %v, want [1 1]", got)
	}
	if got := metrics.CountsWithin([]time.Duration{s}, nil, 1, 0, 2*s); got != nil {
		t.Fatalf("CountsWithin of unpaired slices = %v, want nil", got)
	}
}

// starts at 0, 1.9, 2, 5, 9.99 and 10 s in [2, 10): 2, 5 and 9.99, three
// circuits, the last one although it ends after the window
func TestValuesWithinKnownAnswer(t *testing.T) {
	starts := []time.Duration{0, 1900 * time.Millisecond, 2 * time.Second, 5 * time.Second, 9990 * time.Millisecond, 10 * time.Second}
	took := []time.Duration{1, 2, 3, 4, 50 * time.Millisecond, 6}
	if got := metrics.ValuesWithin(starts, took, 2*time.Second, 10*time.Second); !slices.Equal(got, []time.Duration{3, 4, 50 * time.Millisecond}) {
		t.Errorf("%v, want the values of the starts at 2, 5 and 9.99 s", got)
	}
	if got := metrics.ValuesWithin(starts, took[1:], 0, time.Second); got != nil {
		t.Errorf("%v from lists of two lengths, want nil", got)
	}
	if got := metrics.ValuesWithin(starts, took, 3*time.Second, 3*time.Second); got == nil || len(got) != 0 {
		t.Errorf("%v from an empty window, want none", got)
	}
}

// counts {100, 150, 200} of 444 bytes over 2 s: 22200, 33300 and 44400 B/s per
// flow; mean 450*444/(2*3) = 33300, min 22200
func TestGoodputKnownAnswer(t *testing.T) {
	mean, low := metrics.Goodput([]int{100, 150, 200}, 444, 2*time.Second)
	if !near(mean, 33300) || !near(low, 22200) {
		t.Fatalf("Goodput = %v, %v, want 33300, 22200", mean, low)
	}
	if mean, low := metrics.Goodput(nil, 444, 2*time.Second); !math.IsNaN(mean) || !math.IsNaN(low) {
		t.Fatalf("Goodput of no flow = %v, %v, want NaN", mean, low)
	}
	if mean, _ := metrics.Goodput([]int{1}, 444, 0); !math.IsNaN(mean) {
		t.Fatalf("Goodput of no window = %v, want NaN", mean)
	}
}

// 3.6 s of processor over 1 s on 4 cores is 3.6/4 = 0.9
func TestUtilisationKnownAnswer(t *testing.T) {
	if got := metrics.Utilisation(3600*time.Millisecond, time.Second, 4); !near(got, 0.9) {
		t.Fatalf("Utilisation = %v, want 0.9", got)
	}
	if got := metrics.Utilisation(time.Second, time.Second, 0); !math.IsNaN(got) {
		t.Fatalf("Utilisation on no core = %v, want NaN", got)
	}
	if got := metrics.Utilisation(time.Second, 0, 1); !math.IsNaN(got) {
		t.Fatalf("Utilisation over no wall = %v, want NaN", got)
	}
}

// 1.5 s over 300000 cells is 1.5e9/3e5 = 5000 ns per cell
func TestCostPerCellKnownAnswer(t *testing.T) {
	if got := metrics.CostPerCell(1500*time.Millisecond, 300000); !near(got, 5000) {
		t.Fatalf("CostPerCell = %v, want 5000", got)
	}
	if got := metrics.CostPerCell(time.Second, 0); !math.IsNaN(got) {
		t.Fatalf("CostPerCell of no cell = %v, want NaN", got)
	}
}

// threshold 0.9: the node at 0.95 and at exactly 0.9 is node_cpu, the edge is
// in; the node at 0.5 with the parent at 0.95 is generator; both at 0.5 is
// other; an undefined node is ""
func TestBoundKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		node, parent float64
		want         string
	}{
		{0.95, 0.5, "node_cpu"},
		{0.9, 0.2, "node_cpu"},
		{0.5, 0.95, "generator"},
		{0.5, 0.5, "other"},
		{math.NaN(), 0.5, ""},
	} {
		if got := metrics.Bound(c.node, c.parent, 0.9); got != c.want {
			t.Fatalf("Bound(%v, %v) = %q, want %q", c.node, c.parent, got, c.want)
		}
	}
}

// 36000 on 4 cores against 10000 on one: 36000/(4*10000) = 0.9
func TestScalingKnownAnswer(t *testing.T) {
	if got := metrics.Scaling(10000, 36000, 4); !near(got, 0.9) {
		t.Fatalf("Scaling = %v, want 0.9", got)
	}
	if got := metrics.Scaling(0, 36000, 4); !math.IsNaN(got) {
		t.Fatalf("Scaling from zero = %v, want NaN", got)
	}
}

// {2, 3, NaN, 4} over {1, 0, 1, 2}: 2/1 = 2, 3/0 dropped, NaN dropped,
// 4/2 = 2: {2, 2} and 2 dropped
func TestRatiosKnownAnswer(t *testing.T) {
	r, dropped := metrics.Ratios([]float64{2, 3, math.NaN(), 4}, []float64{1, 0, 1, 2})
	if !nearAll(r, []float64{2, 2}) || dropped != 2 {
		t.Fatalf("Ratios = %v, %d dropped, want [2 2], 2", r, dropped)
	}
}

// {150, 170, NaN} - {100, 110, 120}: {50, 60} and 1 dropped
func TestDifferencesKnownAnswer(t *testing.T) {
	d, dropped := metrics.Differences([]float64{150, 170, math.NaN()}, []float64{100, 110, 120})
	if !nearAll(d, []float64{50, 60}) || dropped != 1 {
		t.Fatalf("Differences = %v, %d dropped, want [50 60], 1", d, dropped)
	}
}

// tol 0.05: |204-200| = 4 <= 10 is a plateau; 200-180 = 20 > 9 is rising;
// |190-200| = 10 <= 10 is a plateau, the edge is in; 1200 < 0.95*1900 = 1805
// and 50 < 190 are declines; one step is short; NaN is undefined
func TestPlateauKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		medians []float64
		ok      bool
		reason  string
	}{
		{[]float64{100, 180, 200, 204}, true, ""},
		{[]float64{100, 180, 200}, false, "rising"},
		{[]float64{100, 200, 190}, true, ""},
		{[]float64{1000, 1900, 1200}, false, "declined"},
		{[]float64{100, 200, 50}, false, "declined"},
		{[]float64{100}, false, "short"},
		{[]float64{100, math.NaN()}, false, "undefined"},
	} {
		ok, reason := metrics.Plateau(c.medians, 0.05)
		if ok != c.ok || reason != c.reason {
			t.Fatalf("Plateau(%v) = %v, %q, want %v, %q", c.medians, ok, reason, c.ok, c.reason)
		}
	}
}

// the rule asks for ceil(10/(1-q)) samples: 1000 at q 0.99, 20 at q 0.5. At
// q 0.9 the quotient is 100.00000000000003 in float64, and with the 1e-9
// correction the bound is 100, not 101. 1..20 ms at q 0.5: position
// 19*0.5 = 9.5 counted from 0, half way between 10 and 11 ms, 10.5 ms
func TestTailPercentileKnownAnswer(t *testing.T) {
	ms := func(n int) []time.Duration {
		out := make([]time.Duration, n)
		for i := range out {
			out[i] = time.Duration(i+1) * time.Millisecond
		}
		return out
	}
	q := 0.9
	if v := 10 / (1 - q); v != 100.00000000000003 {
		t.Fatalf("10/(1-0.9) = %v in float64, the case this test pins", v)
	}
	for _, c := range []struct {
		q    float64
		n    int
		want bool
	}{
		{0.99, 999, false}, {0.99, 1000, true},
		{0.5, 19, false}, {0.5, 20, true},
		{0.9, 99, false}, {0.9, 100, true},
	} {
		if _, ok := metrics.TailPercentile(ms(c.n), c.q); ok != c.want {
			t.Fatalf("TailPercentile(n %d, q %v) defined = %v, want %v", c.n, c.q, ok, c.want)
		}
	}
	if got, ok := metrics.TailPercentile(ms(20), 0.5); !ok || got != 10500*time.Microsecond {
		t.Fatalf("TailPercentile(1..20 ms, 0.5) = %v, %v, want 10.5ms", got, ok)
	}
}

// busy 5.5 s, own 5.0 s over 2 s: 0.5/2 = 0.25 cores; busy 5.0 s under own
// 6.0 s gives -1.0/2 = -0.5, where the former clamp gave 0; no wall is
// undefined
func TestForeignCoresKnownAnswer(t *testing.T) {
	s := time.Second
	if got := metrics.ForeignCores(5500*time.Millisecond, 5*s, 2*s); !near(got, 0.25) {
		t.Fatalf("ForeignCores = %v, want 0.25", got)
	}
	if got := metrics.ForeignCores(5*s, 6*s, 2*s); !near(got, -0.5) {
		t.Fatalf("ForeignCores under own = %v, want -0.5", got)
	}
	if got := metrics.ForeignCores(s, 0, 0); !math.IsNaN(got) {
		t.Fatalf("ForeignCores over no wall = %v, want NaN", got)
	}
}

func TestBusyFromIdleKnownAnswer(t *testing.T) {
	ms := time.Millisecond
	// 4 CPUs over 2 s are 8 s, idle 1.5 s: 8 - 1.5 = 6.5 s; Utilisation 6.5/8 =
	// 0.8125
	busy, ok := metrics.BusyFromIdle(4, 2*time.Second, 1500*ms, 0)
	if !ok || busy != 6500*ms || !near(metrics.Utilisation(busy, 2*time.Second, 4), 0.8125) {
		t.Fatalf("BusyFromIdle = %v, %v, want 6.5s", busy, ok)
	}
	// irq time of 0.5 s excluded: 6.0 s; ForeignCores(6.0, 5.5, 2) = 0.5/2 = 0.25
	busy, ok = metrics.BusyFromIdle(4, 2*time.Second, 1500*ms, 500*ms)
	if !ok || busy != 6*time.Second || !near(metrics.ForeignCores(busy, 5500*ms, 2*time.Second), 0.25) {
		t.Fatalf("BusyFromIdle with irq time = %v, %v, want 6s", busy, ok)
	}
	// idle 8.02 s over 8 s of CPU: -0.02 s, the sign kept
	if busy, ok = metrics.BusyFromIdle(4, 2*time.Second, 8020*ms, 0); !ok || busy != -20*ms {
		t.Fatalf("BusyFromIdle over full idle = %v, %v, want -20ms", busy, ok)
	}
	// 2 CPUs over 8 s are 16 s, idle 1.6 s: 14.4 s; U = 14.4/16 = 0.9, the
	// threshold, and Bound takes it as node_cpu (>=)
	busy, ok = metrics.BusyFromIdle(2, 8*time.Second, 1600*ms, 0)
	u := metrics.Utilisation(busy, 8*time.Second, 2)
	if !ok || busy != 14400*ms || !near(u, 0.9) || metrics.Bound(0.9, 0, 0.9) != "node_cpu" {
		t.Fatalf("BusyFromIdle = %v, %v, U %v, want 14.4s and 0.9", busy, ok, u)
	}
	if _, ok := metrics.BusyFromIdle(0, time.Second, 0, 0); ok {
		t.Fatal("BusyFromIdle on no CPU is defined")
	}
	if _, ok := metrics.BusyFromIdle(1, 0, 0, 0); ok {
		t.Fatal("BusyFromIdle over no wall is defined")
	}
}

func TestNoiseBoundKnownAnswer(t *testing.T) {
	tick := 10 * time.Millisecond
	// 2 columns, 32 CPUs, 10 ms over 8 s: 2*32*0.01/8 = 0.08
	if got := metrics.NoiseBound(2, 32, tick, 0, 8*time.Second); !near(got, 0.08) {
		t.Fatalf("NoiseBound = %v, want 0.08", got)
	}
	// 4 columns with irq time: 0.16
	if got := metrics.NoiseBound(4, 32, tick, 0, 8*time.Second); !near(got, 0.16) {
		t.Fatalf("NoiseBound of 4 columns = %v, want 0.16", got)
	}
	// slack 3.2 ms: (0.64 + 0.0032)/8 = 0.0804
	if got := metrics.NoiseBound(2, 32, tick, 3200*time.Microsecond, 8*time.Second); !near(got, 0.0804) {
		t.Fatalf("NoiseBound with slack = %v, want 0.0804", got)
	}
	if got := metrics.NoiseBound(2, 32, tick, 0, 0); !math.IsNaN(got) {
		t.Fatalf("NoiseBound over no wall = %v, want NaN", got)
	}
	if got := metrics.NoiseBound(0, 32, tick, 0, time.Second); !math.IsNaN(got) {
		t.Fatalf("NoiseBound of no column = %v, want NaN", got)
	}
}

func TestReadSlackKnownAnswer(t *testing.T) {
	us, ms := time.Microsecond, time.Millisecond
	// 32 CPUs, spans 100 and 100 us, no child: 32*100 us = 3.2 ms
	if got := metrics.ReadSlack(32, 100*us, 100*us, 0, 0, 0); got != 3200*us {
		t.Fatalf("ReadSlack = %v, want 3.2ms", got)
	}
	// 14 CPUs, spans 80 and 120 us, a child on 4, offsets 2 and 54 ms:
	// 14*100 us + 4*54 ms = 1.4 + 216 = 217.4 ms
	if got := metrics.ReadSlack(14, 80*us, 120*us, 4, 2*ms, 54*ms); got != 217400*us {
		t.Fatalf("ReadSlack with a child = %v, want 217.4ms", got)
	}
	// offsets -1 and -2 ms: the child term is 0
	if got := metrics.ReadSlack(14, 80*us, 120*us, 4, -ms, -2*ms); got != 1400*us {
		t.Fatalf("ReadSlack of negative offsets = %v, want 1.4ms", got)
	}
}

func TestNoiseVerdictKnownAnswer(t *testing.T) {
	q := func(f float64) metrics.NoiseReading { return metrics.NoiseReading{Foreign: f, Bound: 0.64} }
	run := metrics.NoiseReading{Foreign: 0.01, Bound: 0.08}
	for _, c := range []struct {
		name           string
		quiet          []metrics.NoiseReading
		run            metrics.NoiseReading
		exact          bool
		checked, noisy bool
	}{
		// the run window at 3.0 is far above 0.25, yet it does not make the run
		// noisy
		{"run outside the rule", []metrics.NoiseReading{q(0.10), q(0.12)}, metrics.NoiseReading{Foreign: 3.0, Bound: 0.08}, true, true, false},
		{"limit is strict", []metrics.NoiseReading{q(0.25), q(0)}, run, true, true, false},
		{"above the limit", []metrics.NoiseReading{q(0.2500001), q(0)}, run, true, true, true},
		{"run on its bound", []metrics.NoiseReading{q(0), q(0)}, metrics.NoiseReading{Foreign: -0.08, Bound: 0.08}, true, true, false},
		{"run below its bound", []metrics.NoiseReading{q(0), q(0)}, metrics.NoiseReading{Foreign: -0.0800001, Bound: 0.08}, true, false, false},
		{"quiet below its bound", []metrics.NoiseReading{q(-0.65), q(0)}, run, true, false, false},
		{"NaN", []metrics.NoiseReading{q(math.NaN()), q(0)}, run, true, false, false},
		{"not exact", []metrics.NoiseReading{q(0.5), q(0)}, run, false, false, false},
		{"no quiet window", nil, run, true, false, false},
	} {
		checked, noisy := metrics.NoiseVerdict(c.quiet, c.run, 0.25, c.exact)
		if checked != c.checked || noisy != c.noisy {
			t.Fatalf("%s: checked %v, noisy %v, want %v, %v", c.name, checked, noisy, c.checked, c.noisy)
		}
	}
}

// f 5 ms: 4.9 and 5.0 ms (the edge) give 0, 5.1 ms gives 0.1 ms, -1 ms gives 0
func TestStallExcessKnownAnswer(t *testing.T) {
	us, f := time.Microsecond, 5*time.Millisecond
	for late, want := range map[time.Duration]time.Duration{4900 * us: 0, 5000 * us: 0, 5100 * us: 100 * us, -1000 * us: 0} {
		if got := metrics.StallExcess(late, f); got != want {
			t.Fatalf("StallExcess(%v) = %v, want %v", late, got, want)
		}
	}
}

func TestStallMeterKnownAnswer(t *testing.T) {
	us, ms := time.Microsecond, time.Millisecond
	t0 := time.Unix(0, 0)
	at := func(d time.Duration) time.Time { return t0.Add(d) }

	t.Run("two marks", func(t *testing.T) {
		// p 10, f 5 ms; wakeups 10.2, 20.4, 30.4, 290.4, 300.5 ms are late by
		// 0.2, 0.2, 0, 250, 0.1 with excesses 0, 0, 0, 245, 0. The mark at 150
		// counts the running wakeup 150 - 30.4 - 10 = 109.6, excess 104.6: L
		// 104.6, maxLate 109.6, 3 ticks. The mark at 300.5: running -10, excess
		// 0; L 245, maxLate since the last mark 250, 5 ticks. The window 245 -
		// 104.6 = 140.4 ms, stall_max max(109.6, 250) = 250
		m := metrics.NewStallMeter(t0, 10*ms, 5*ms)
		for _, w := range []time.Duration{10200 * us, 20400 * us, 30400 * us} {
			m.Tick(at(w))
		}
		lost, late, ticks := m.Mark(at(150 * ms))
		if lost != 104600*us || late != 109600*us || ticks != 3 {
			t.Fatalf("mark at 150: %v, %v, %d, want 104.6ms, 109.6ms, 3", lost, late, ticks)
		}
		m.Tick(at(290400 * us))
		m.Tick(at(300500 * us))
		lost2, late2, ticks2 := m.Mark(at(300500 * us))
		if lost2 != 245*ms || late2 != 250*ms || ticks2 != 5 {
			t.Fatalf("mark at 300.5: %v, %v, %d, want 245ms, 250ms, 5", lost2, late2, ticks2)
		}
		if lost2-lost != 140400*us || max(late, late2) != 250*ms {
			t.Fatalf("window %v, stall_max %v, want 140.4ms, 250ms", lost2-lost, max(late, late2))
		}
	})
	t.Run("a mark before its wakeup is counted", func(t *testing.T) {
		// the mark at 301 comes before the wakeup at 300 is counted: running
		// 301 - 0 - 10 = 291, excess 286. Tick(300) takes max(300, 301) = 301:
		// late 291, excess 286. The mark at 302: running 302 - 301 - 10 = -9,
		// excess 0, L 286, not below 286; without the max it would be 285
		m := metrics.NewStallMeter(t0, 10*ms, 5*ms)
		first, _, _ := m.Mark(at(301 * ms))
		m.Tick(at(300 * ms))
		second, _, _ := m.Mark(at(302 * ms))
		if first != 286*ms || second != 286*ms {
			t.Fatalf("marks %v, %v, want 286ms twice", first, second)
		}
	})
	t.Run("maxLate never below 0", func(t *testing.T) {
		// after a wakeup at 10, marks at 11 and 12 see running wakeups at -9 and
		// -8 ms: maxLate 0, not negative
		m := metrics.NewStallMeter(t0, 10*ms, 5*ms)
		m.Tick(at(10 * ms))
		_, _, _ = m.Mark(at(11 * ms))
		if _, late, _ := m.Mark(at(12 * ms)); late != 0 {
			t.Fatalf("maxLate = %v, want 0", late)
		}
	})
}

// due 2 s, fired 5.3645 s: 3.3645 s late; due 10 s, fired 9.999 s: 0
func TestTimerLateKnownAnswer(t *testing.T) {
	if got := metrics.TimerLate(2*time.Second, 5364500*time.Microsecond); got != 3364500*time.Microsecond {
		t.Fatalf("TimerLate = %v, want 3.3645s", got)
	}
	if got := metrics.TimerLate(10*time.Second, 9999*time.Millisecond); got != 0 {
		t.Fatalf("TimerLate of an early timer = %v, want 0", got)
	}
}

func TestStalledKnownAnswer(t *testing.T) {
	ms := time.Millisecond
	for _, c := range []struct {
		lost, late, limit time.Duration
		want              bool
	}{
		{140400 * time.Microsecond, 0, 100 * ms, true},
		{100 * ms, 0, 100 * ms, false},
		{0, 101 * ms, 100 * ms, true},
		{99 * ms, 99 * ms, 100 * ms, false},
		{26 * ms, 0, 25 * ms, true},
	} {
		if got := metrics.Stalled(c.lost, c.late, c.limit); got != c.want {
			t.Fatalf("Stalled(%v, %v, %v) = %v, want %v", c.lost, c.late, c.limit, got, c.want)
		}
	}
}

func TestPooledRankCorrelationKnownAnswer(t *testing.T) {
	// A: x {1, 2, 3} ranks {1, 2, 3}, y {10, 30, 20} ranks {1, 3, 2}; B: x {5,
	// 4, 6} ranks {2, 1, 3}, y {7, 8, 9} ranks {1, 2, 3}. Centred: A x {-1, 0,
	// 1}, y {-1, 1, 0}; B x {0, -1, 1}, y {-1, 0, 1}. Sxy = 1 + 1 = 2, Sxx = 4,
	// Syy = 4: rho = 2/sqrt(16) = 0.5 over 6 pairs
	rho, n := metrics.PooledRankCorrelation([]metrics.Paired{
		{X: []float64{1, 2, 3}, Y: []float64{10, 30, 20}},
		{X: []float64{5, 4, 6}, Y: []float64{7, 8, 9}},
	})
	if !near(rho, 0.5) || n != 6 {
		t.Fatalf("PooledRankCorrelation = %v over %d, want 0.5 over 6", rho, n)
	}
	// the same groups with a pair (NaN, 5) in A and (6, NaN) in B: both pairs
	// go before ranking, so A is again {1, 2, 3} against {10, 30, 20}, B is
	// again {5, 4, 6} against {7, 8, 9}, and rho 0.5 over 6 pairs. Ranked with
	// the pairs in, A would hold 4 ranks and the answer would differ
	rho, n = metrics.PooledRankCorrelation([]metrics.Paired{
		{X: []float64{1, math.NaN(), 2, 3}, Y: []float64{10, 5, 30, 20}},
		{X: []float64{5, 4, 6, 6}, Y: []float64{7, 8, math.NaN(), 9}},
	})
	if !near(rho, 0.5) || n != 6 {
		t.Fatalf("PooledRankCorrelation with NaN pairs = %v over %d, want 0.5 over 6", rho, n)
	}
	// a group of one pair is skipped; x {1, 1} ties at rank 1.5, centred 0, so
	// x has no spread: NaN
	rho, n = metrics.PooledRankCorrelation([]metrics.Paired{
		{X: []float64{1}, Y: []float64{2}},
		{X: []float64{1, 1}, Y: []float64{2, 3}},
	})
	if !math.IsNaN(rho) || n != 2 {
		t.Fatalf("PooledRankCorrelation without spread = %v over %d, want NaN over 2", rho, n)
	}
}

// 22 min of 60 is 22/60; a hold longer than the period, or none, is undefined
func TestDutyCycleKnownAnswer(t *testing.T) {
	if got := metrics.DutyCycle(22*time.Minute, time.Hour); !near(got, 22.0/60) {
		t.Fatalf("DutyCycle = %v, want 22/60", got)
	}
	if got := metrics.DutyCycle(2*time.Hour, time.Hour); !math.IsNaN(got) {
		t.Fatalf("DutyCycle over the period = %v, want NaN", got)
	}
	if got := metrics.DutyCycle(0, time.Hour); !math.IsNaN(got) {
		t.Fatalf("DutyCycle of no hold = %v, want NaN", got)
	}
}

// 100 and 200 at duty 22/60: 100 + (22/60)*100 = 136.67
func TestExpectedSetupKnownAnswer(t *testing.T) {
	if got := metrics.ExpectedSetup(100, 200, 22.0/60); math.Abs(got-136.6666666) > 1e-6 {
		t.Fatalf("ExpectedSetup = %v, want 136.67", got)
	}
}

// level 0.995 is alpha/2 = 0.0025. A pilot {2, 2, 2} centres on its median to
// {1, 1, 1}: at n 9, P(K <= 0) = 0.5^9 = 0.00195 <= 0.0025, the interval
// [x(1), x(9)] = [1, 1] is inside [0.95, 1.05] in every resample, power 1; at
// n 8, 0.5^8 = 0.0039 > 0.0025 and no interval exists, power 0
func TestEquivalencePowerKnownAnswer(t *testing.T) {
	flat := []float64{2, 2, 2}
	if got := metrics.EquivalencePower(flat, 9, 0.995, 0.05, 1000, 1); got != 1 {
		t.Fatalf("power at n 9 = %v, want 1", got)
	}
	if got := metrics.EquivalencePower(flat, 8, 0.995, 0.05, 1000, 1); got != 0 {
		t.Fatalf("power at n 8 = %v, want 0", got)
	}
	// {1, 1.02, 1.04} has median 1.02 and centres to {0.9804, 1, 1.0196}, all
	// inside [0.95, 1.05]: power 1
	if got := metrics.EquivalencePower([]float64{1, 1.02, 1.04}, 9, 0.995, 0.05, 1000, 1); got != 1 {
		t.Fatalf("power of a narrow pilot = %v, want 1", got)
	}
	for name, got := range map[string]float64{
		"empty pilot": metrics.EquivalencePower(nil, 9, 0.995, 0.05, 1000, 1),
		"n 0":         metrics.EquivalencePower(flat, 0, 0.995, 0.05, 1000, 1),
		"NaN":         metrics.EquivalencePower([]float64{1, math.NaN()}, 9, 0.995, 0.05, 1000, 1),
	} {
		if !math.IsNaN(got) {
			t.Fatalf("%s: power %v, want NaN", name, got)
		}
	}
}

// {0.9, 1, 1, 1.1} has median 1; 0.9 and 1.1 lie outside [0.95, 1.05], so at
// n 9 the interval [x(1), x(9)] is inside only if all nine draws are 1:
// 0.5^9 = 1/512 = 0.001953. 200000 draws give a standard error of
// sqrt(p(1-p)/200000) = 0.0000987; three of them is 0.000296
func TestEquivalencePowerByResampling(t *testing.T) {
	got := metrics.EquivalencePower([]float64{0.9, 1, 1, 1.1}, 9, 0.995, 0.05, 200000, 7)
	if math.Abs(got-1.0/512) > 0.000296 {
		t.Fatalf("power = %v, want 1/512 = 0.001953 within 0.000296", got)
	}
}

// EquivalencePower judges a resample by counting values outside the corridor
// against the positions of the order interval; on random samples that rule
// must agree with sorting, QuantileInterval and Equivalence
func TestEquivalencePowerCountsAsTheIntervalJudges(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for trial := 0; trial < 300; trial++ {
		n := 9 + r.IntN(40)
		sample := make([]float64, n)
		for i := range sample {
			sample[i] = 1 + (r.Float64()-0.5)*0.14
		}
		want := metrics.Equivalence(metrics.QuantileInterval(sample, 0.5, 0.995), 1, 0.05) == "equivalent"
		under, over := 0, 0
		for _, v := range sample {
			switch {
			case v < 0.95:
				under++
			case v > 1.05:
				over++
			}
		}
		ranks := make([]float64, n)
		for i := range ranks {
			ranks[i] = float64(i + 1)
		}
		iv := metrics.QuantileInterval(ranks, 0.5, 0.995)
		got := under < int(iv.Low) && over <= n-int(iv.High)
		if got != want {
			t.Fatalf("trial %d, n %d: counting says %v, the interval says %v", trial, n, got, want)
		}
	}
}

// {2, 2, 2}: power 0 for n 1..8 and 1 at n 9, so 9; the caller takes
// max(30, 9) = 30. {1, 1.2} centres to {0.909, 1.091}, both outside the
// corridor, so no n reaches any power
func TestRepeatsForPowerKnownAnswer(t *testing.T) {
	if n, ok := metrics.RepeatsForPower([]float64{2, 2, 2}, 0.995, 0.05, 0.8, 1000, 1000, 1); !ok || n != 9 {
		t.Fatalf("RepeatsForPower = %d, %v, want 9, true", n, ok)
	}
	if n, ok := metrics.RepeatsForPower([]float64{1, 1.2}, 0.995, 0.05, 0.8, 1000, 40, 1); ok {
		t.Fatalf("RepeatsForPower of a wide pilot = %d, true, want false", n)
	}
}
