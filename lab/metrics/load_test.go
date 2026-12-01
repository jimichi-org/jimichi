package metrics_test

import (
	"math"
	"slices"
	"strconv"
	"testing"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

// the record of T2: 32 cpus at hz 1, a sample every 2 s from 0 to 12 on both
// clocks; busy 100, 104, 112, 114, 116, 118, 120; vm 0..6 in steps of 1; self
// 0; total +64 every 2 s, 64/(1*2*32) = 1, every interval valid
func t2Samples() []metrics.HostSample {
	busy := []float64{100, 104, 112, 114, 116, 118, 120}
	var s []metrics.HostSample
	for i, b := range busy {
		t := float64(2 * i)
		s = append(s, metrics.HostSample{Wall: t, Mono: t, Busy: b, Total: 64 * float64(i), VM: float64(i), VMPids: "4120"})
	}
	return s
}

func hostT2(t *testing.T, s []metrics.HostSample, from, to, gap float64) metrics.HostLoad {
	t.Helper()
	return metrics.HostForeign(metrics.HostIntervals(s, 0.25), 32, 1, from, to, gap, false)
}

// T2: the VM window [1.0, 11.0] at an offset in [-0.2, 0.3] is the host window
// [1.0 - 0.3, 11.0 + 0.2] = [0.7, 11.2], which six intervals touch:
// h = (Δbusy - Δvm - Δself)/(hz Δt) = (4-1)/2 = 1.5, (8-1)/2 = 3.5, then
// (2-1)/2 = 0.5 four times; peak 3.5 is not over 4.0; the overlaps are 1.3,
// 2, 2, 2, 2, 1.2, so the mean is (1.5*1.3 + 3.5*2 + 0.5*2*3 + 0.5*1.2)/10.5 =
// 12.55/10.5 = 1.1952381; L = 2. The host busy over the window takes each
// Δbusy 4, 8, 2, 2, 2, 2 by its share inside the window, 1.3/2 = 0.65, 1, 1,
// 1, 1, 1.2/2 = 0.6: 2.6 + 8 + 2 + 2 + 2 + 1.2 = 17.8, over hz 1 and 10.5 s,
// Busy = 17.8/10.5 = 1.6952381
func TestHostForeignKnownAnswer(t *testing.T) {
	from, to := metrics.ClockWindow(1.0, 11.0, -0.2, 0.3)
	if !near(from, 0.7) || !near(to, 11.2) {
		t.Fatalf("ClockWindow = [%v, %v], want [0.7, 11.2]", from, to)
	}
	got := hostT2(t, t2Samples(), from, to, 3)
	if got.Status != "ok" || got.Intervals != 6 || !near(got.Peak, 3.5) || math.Abs(got.Mean-1.1952381) > 1e-7 || !near(got.MaxInterval, 2) ||
		math.Abs(got.Busy-1.6952381) > 1e-7 {
		t.Fatalf("HostForeign = %+v, want ok, 6 intervals, peak 3.5, mean 1.1952381, L 2, busy 1.6952381", got)
	}
	if flagged, by, checked := metrics.LoadVerdict(0, true, got.Peak, got.Status, 0.25, 4.0); flagged || len(by) != 0 || !checked {
		t.Fatalf("LoadVerdict = %v %v %v, want not flagged and checked", flagged, by, checked)
	}
}

// T3: busy from t = 4 on is 2 higher, so [2,4] has Δbusy 10 and h = (10-1)/2 =
// 4.5 > 4.0: flagged by the host
func TestHostForeignFlagsABurst(t *testing.T) {
	s := t2Samples()
	for i := range s {
		if s[i].Wall >= 4 {
			s[i].Busy += 2
		}
	}
	got := hostT2(t, s, 0.7, 11.2, 3)
	if !near(got.Peak, 4.5) {
		t.Fatalf("peak %v, want 4.5", got.Peak)
	}
	if flagged, by, _ := metrics.LoadVerdict(0, true, got.Peak, got.Status, 0.25, 4.0); !flagged || !slices.Equal(by, []string{"host"}) {
		t.Fatalf("flagged %v by %v, want [host]", flagged, by)
	}
}

// T4: the VM window [5.0, 9.0] is the host window [4.7, 9.2], which [4,6],
// [6,8] and [8,10] touch, all 0.5; [2,4] ends before 4.7 and [10,12] starts
// after 9.2
func TestHostForeignTakesOnlyTheWindow(t *testing.T) {
	from, to := metrics.ClockWindow(5.0, 9.0, -0.2, 0.3)
	got := hostT2(t, t2Samples(), from, to, 3)
	if got.Intervals != 3 || !near(got.Peak, 0.5) || got.Status != "ok" {
		t.Fatalf("HostForeign = %+v, want 3 intervals, peak 0.5", got)
	}
}

// T5: without the sample at 6, [4,8] is 4 s long. At g 3 it is a gap: flagged
// host_gap and still checked. At g 6 it is no gap: h = (116-112 - (4-2))/4 =
// 0.5, ok, L 4
func TestHostForeignGap(t *testing.T) {
	s := slices.Delete(t2Samples(), 3, 4)
	got := hostT2(t, s, 0.7, 11.2, 3)
	if got.Status != "gap" {
		t.Fatalf("status %q, want gap", got.Status)
	}
	flagged, by, checked := metrics.LoadVerdict(0, true, got.Peak, got.Status, 0.25, 4.0)
	if !flagged || !slices.Equal(by, []string{"host_gap"}) || !checked {
		t.Fatalf("LoadVerdict = %v %v %v, want [host_gap] and checked", flagged, by, checked)
	}
	got = hostT2(t, s, 0.7, 11.2, 6)
	if got.Status != "ok" || !near(got.MaxInterval, 4) || !near(got.Peak, 3.5) {
		t.Fatalf("g 6: %+v, want ok, L 4, peak 3.5 of [2,4]", got)
	}
	for _, iv := range metrics.HostIntervals(s, 0.25) {
		if iv.Start == 4 && !near(iv.Busy-iv.VM, 2) {
			t.Fatalf("[4,8]: busy %v vm %v, want h = (4 - 2)/4 = 0.5", iv.Busy, iv.VM)
		}
	}
}

// T5b: samples at 0, 6, 12, busy 0, 18, 36, vm 0, 3, 6, total +192 =
// 6*32; a burst of 8 cores over [4.5, 7.5] is already in busy. Both intervals
// give h = (18-3)/6 = 2.5: at g 6 neither is a gap and 2.5 is not over 4.0,
// the burst is not flagged, as the guarantee says: 8*min(3, 2L)/(2L) =
// 8*3/12 = 2.0 is under 4.0 + 0.3, with a floor of 0.5. At g 3 both are gaps
func TestHostForeignLongIntervalsHideABurst(t *testing.T) {
	var s []metrics.HostSample
	for i := range 3 {
		t := float64(6 * i)
		s = append(s, metrics.HostSample{Wall: t, Mono: t, Busy: 18 * float64(i), VM: 3 * float64(i), Total: 192 * float64(i), VMPids: "7"})
	}
	got := hostT2(t, s, 1, 11, 6)
	if got.Status != "ok" || !near(got.Peak, 2.5) || !near(got.MaxInterval, 6) {
		t.Fatalf("g 6: %+v, want ok, peak 2.5, L 6", got)
	}
	if flagged, _, _ := metrics.LoadVerdict(0, true, got.Peak, got.Status, 0.25, 4.0); flagged {
		t.Fatal("g 6 flagged the burst")
	}
	got = hostT2(t, s, 1, 11, 3)
	if flagged, by, _ := metrics.LoadVerdict(0, true, got.Peak, got.Status, 0.25, 4.0); got.Status != "gap" || !flagged || !slices.Equal(by, []string{"host_gap"}) {
		t.Fatalf("g 3: %+v, %v, want gap and [host_gap]", got, by)
	}
}

// T6: total of [4,6] grows by 40 instead of 64, 40/(2*32) = 0.625 outside
// [0.95, 1.05]: invalid. Then the vm pids change at t = 8, so [6,8] is
// invalid. Neither flags nor checks
func TestHostForeignInvalid(t *testing.T) {
	s := t2Samples()
	for i := range s {
		if s[i].Wall >= 6 {
			s[i].Total -= 24
		}
	}
	got := hostT2(t, s, 0.7, 11.2, 3)
	if got.Status != "invalid" {
		t.Fatalf("total off: status %q, want invalid", got.Status)
	}
	s = t2Samples()
	for i := range s {
		if s[i].Wall >= 8 {
			s[i].VMPids = "5000"
		}
	}
	ivs := metrics.HostIntervals(s, 0.25)
	if ivs[3].Valid || !ivs[2].Valid || !ivs[4].Valid {
		t.Fatalf("validity %v %v %v, want only [6,8] invalid", ivs[2].Valid, ivs[3].Valid, ivs[4].Valid)
	}
	got = metrics.HostForeign(ivs, 32, 1, 0.7, 11.2, 3, false)
	flagged, _, checked := metrics.LoadVerdict(0, true, got.Peak, got.Status, 0.25, 4.0)
	if got.Status != "invalid" || flagged || checked {
		t.Fatalf("pids changed: %+v, flagged %v checked %v", got, flagged, checked)
	}
}

// T22: mono 0, 2, 4, 6 and wall 0, 2, 9, 11: over [2,4] the wall moved 7 and
// the monotonic clock 2, |7 - 2| > 0.25, a step. A window after the step is
// clock; one before it keeps its status; Δt is 2 by mono, so no gap
func TestHostForeignWallStep(t *testing.T) {
	wall := []float64{0, 2, 9, 11}
	var s []metrics.HostSample
	for i, w := range wall {
		s = append(s, metrics.HostSample{Wall: w, Mono: float64(2 * i), Busy: float64(i), Total: 64 * float64(i), VMPids: "1"})
	}
	ivs := metrics.HostIntervals(s, 0.25)
	if !ivs[1].WallStep || ivs[0].WallStep || ivs[2].WallStep || !near(ivs[1].Dt, 2) {
		t.Fatalf("steps %v %v %v, Δt %v", ivs[0].WallStep, ivs[1].WallStep, ivs[2].WallStep, ivs[1].Dt)
	}
	if got := metrics.HostForeign(ivs, 32, 1, 9.5, 10.5, 3, false); got.Status != "clock" {
		t.Fatalf("after the step: %q, want clock", got.Status)
	}
	if got := metrics.HostForeign(ivs, 32, 1, 0.5, 1.5, 3, false); got.Status != "ok" {
		t.Fatalf("before the step: %q, want ok", got.Status)
	}
}

// a window with no sample by its start is uncovered, one with no sample by
// its end is stopped
func TestHostForeignCoverage(t *testing.T) {
	if got := hostT2(t, t2Samples(), -1, 5, 3); got.Status != "uncovered" {
		t.Fatalf("status %q, want uncovered", got.Status)
	}
	if got := hostT2(t, t2Samples(), 5, 13, 3); got.Status != "stopped" {
		t.Fatalf("status %q, want stopped", got.Status)
	}
	if got := hostT2(t, t2Samples(), 2, 12, 3); got.Status != "ok" {
		t.Fatalf("samples on both ends: %q, want ok", got.Status)
	}
}

// T7: equal to a limit does not flag; 0.2500001 > 0.25 flags by the guest;
// an inexact guest neither flags nor checks; an unavailable guest with no
// record and a native host are not checked
func TestLoadVerdict(t *testing.T) {
	for i, c := range []struct {
		g       float64
		gOK     bool
		h       float64
		status  string
		flagged bool
		by      []string
		checked bool
	}{
		{0.25, true, 4.0, "ok", false, []string{}, true},
		{0.2500001, true, 1.0, "ok", true, []string{"guest"}, true},
		{0.5, false, 1.0, "ok", false, []string{}, false},
		{math.NaN(), false, math.NaN(), "absent", false, []string{}, false},
		{0.1, true, math.NaN(), "native", false, []string{}, false},
	} {
		flagged, by, checked := metrics.LoadVerdict(c.g, c.gOK, c.h, c.status, 0.25, 4.0)
		if flagged != c.flagged || !slices.Equal(by, c.by) || by == nil || checked != c.checked {
			t.Errorf("case %d: %v %v %v, want %v %v %v", i, flagged, by, checked, c.flagged, c.by, c.checked)
		}
	}
}

// T8: lo -0.1, hi 0.3, m 0.25, P 2, L 2. t_v - t_h = 1.5: [1.5 - 4, 1.5] =
// [-2.5, 1.5] meets [-0.35, 0.55], fresh. 9: [5, 9] does not, clock
func TestClockFresh(t *testing.T) {
	if !metrics.ClockFresh(101.5, 100, -0.1, 0.3, 0.25, 2, 2) {
		t.Fatal("1.5 s: not fresh")
	}
	if metrics.ClockFresh(109, 100, -0.1, 0.3, 0.25, 2, 2) {
		t.Fatal("9 s: fresh")
	}
	if !metrics.WallStep(7, 2, 0.25) || metrics.WallStep(2.2, 2, 0.25) {
		t.Fatal("WallStep")
	}
}

// T11: (flagged, clean, unflagged): (1,5,4): 5*4 = 20 < 15 false; (2,5,3): 15
// < 15 false; (3,5,2): 10 < 15 withhold; (0,2,2) of 5 runs, 3 broken: nothing
// flagged, so the rule rests on clean runs and does not act; (2,4,2): 10 < 12
// withhold. Verdicts equivalent and not shown differ: footnote; equivalent
// and undefined: nothing
func TestLoadNote(t *testing.T) {
	for _, c := range []struct {
		flagged, clean, unflagged int
		all, unf, want            string
	}{
		{1, 5, 4, "", "", ""},
		{2, 5, 3, "", "", ""},
		{3, 5, 2, "", "", "withhold"},
		{0, 2, 2, "", "", ""},
		{2, 4, 2, "", "", "withhold"},
		{1, 5, 4, "equivalent", "not shown", "footnote"},
		{1, 5, 4, "equivalent", "", ""},
	} {
		if got := metrics.LoadNote(c.flagged, c.clean, c.unflagged, c.all, c.unf); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// T25: line 1 X 0, 0.1, 0.2 against Y 0.5, 0.6, 0.7, line 2 the same X
// against 0.7, 0.6, 0.5. Centred ranks are -1, 0, 1 on both sides: line 1
// gives sxy 2, line 2 gives -2, so pooled sxy 0 and rho 0, no footnote; line
// 1 alone gives 2/sqrt(2*2) = 1 > 0.3, a footnote
func TestLoadOutcome(t *testing.T) {
	x := []float64{0, 0.1, 0.2}
	one := metrics.Paired{X: x, Y: []float64{0.5, 0.6, 0.7}}
	two := metrics.Paired{X: x, Y: []float64{0.7, 0.6, 0.5}}
	rho, n := metrics.PooledRankCorrelation([]metrics.Paired{one, two})
	if !near(rho, 0) || n != 6 || metrics.LoadLinked(rho) {
		t.Fatalf("both lines: rho %v over %d, linked %v", rho, n, metrics.LoadLinked(rho))
	}
	rho, _ = metrics.PooledRankCorrelation([]metrics.Paired{one})
	if !near(rho, 1) || !metrics.LoadLinked(rho) {
		t.Fatalf("line 1: rho %v", rho)
	}
	if metrics.LoadLinked(0.3) || metrics.LoadLinked(math.NaN()) || !metrics.LoadLinked(-0.31) {
		t.Fatal("LoadLinked at 0.3, NaN or -0.31")
	}
}

// T26: none: (pre, post) (0.01, 0.03), (0.02, 0.05), (0.00, 0.04), post - pre
// 0.02, 0.03, 0.04, median 0.03; fixed-4x: (0.00, 0.10), (0.01, 0.16), (0.02,
// 0.22), 0.10, 0.15, 0.20, median 0.15; the tail is 0.15 > 0.1, so K1 moves G
// to the window before the run
func TestGuestTail(t *testing.T) {
	diff := func(pairs ...[2]float64) []float64 {
		var d []float64
		for _, p := range pairs {
			d = append(d, p[1]-p[0])
		}
		return d
	}
	none := diff([2]float64{0.01, 0.03}, [2]float64{0.02, 0.05}, [2]float64{0.00, 0.04})
	fixed := diff([2]float64{0.00, 0.10}, [2]float64{0.01, 0.16}, [2]float64{0.02, 0.22})
	if got := metrics.GuestTail([][]float64{none, fixed}); !near(got, 0.15) || !(got > 0.1) {
		t.Fatalf("GuestTail = %v, want 0.15", got)
	}
	if got := metrics.GuestTail([][]float64{none}); !near(got, 0.03) {
		t.Fatalf("GuestTail of none = %v, want 0.03", got)
	}
	if got := metrics.GuestTail(nil); !math.IsNaN(got) {
		t.Fatalf("GuestTail of nothing = %v", strconv.FormatFloat(got, 'g', -1, 64))
	}
}
