package metrics

import "math"

// a sample of the host record: Wall is the host's wall clock and Mono its
// monotonic clock, both in seconds; the counters are cumulative, in the
// record's hz
type HostSample struct {
	Wall, Mono                   float64
	Busy, Total, VM, VMAux, Self float64
	VMPids                       string
}

// the step between two samples: Start and End on the host's wall clock, Dt on
// its monotonic clock, the counters as differences
type HostInterval struct {
	Start, End, Dt, Busy, VM, VMAux, Self, Total float64
	Valid, WallStep                              bool
}

// an interval is valid when no counter went back, the monotonic clock moved
// and the same VM processes, at least one, stand at both ends
func HostIntervals(s []HostSample, m float64) []HostInterval {
	var out []HostInterval
	for i := 1; i < len(s); i++ {
		a, b := s[i-1], s[i]
		iv := HostInterval{Start: a.Wall, End: b.Wall, Dt: b.Mono - a.Mono, Busy: b.Busy - a.Busy, VM: b.VM - a.VM,
			VMAux: b.VMAux - a.VMAux, Self: b.Self - a.Self, Total: b.Total - a.Total}
		iv.Valid = iv.Dt > 0 && iv.Busy >= 0 && iv.VM >= 0 && iv.VMAux >= 0 && iv.Self >= 0 && iv.Total >= 0 &&
			a.VMPids != "" && a.VMPids == b.VMPids
		iv.WallStep = WallStep(b.Wall-a.Wall, iv.Dt, m)
		out = append(out, iv)
	}
	return out
}

// the foreign cores of the host over [from, to] on its wall clock: Peak is the
// rule, Mean is weighted by the overlap, Busy is the whole host busy over the
// window, MaxInterval is the longest interval that touches it
type HostLoad struct {
	Peak, Mean, MaxInterval, Busy float64
	Intervals                     int
	Status                        string
}

// the first matching status wins: a wall step up to the end of the window,
// no sample by its start, no sample by its end, an interval longer than
// maxStep, an interval that is not valid or whose total time is off the
// processors by more than 5%
func HostForeign(iv []HostInterval, cpus int, hz, from, to, maxStep float64, aux bool) HostLoad {
	nan := math.NaN()
	out := HostLoad{Peak: nan, Mean: nan, MaxInterval: nan, Busy: nan}
	first, last := math.Inf(1), math.Inf(-1)
	step := false
	var in []HostInterval
	for _, v := range iv {
		first, last = min(first, v.Start), max(last, v.End)
		if v.WallStep && v.Start < to {
			step = true
		}
		if v.Start < to && v.End > from {
			in = append(in, v)
		}
	}
	switch {
	case cpus < 1 || !(hz > 0) || !(to >= from):
		out.Status = "invalid"
		return out
	case step:
		out.Status = "clock"
	case len(iv) == 0 || first > from:
		out.Status = "uncovered"
	case last < to:
		out.Status = "stopped"
	}
	peak, longest, weighted, overlap, busy := math.Inf(-1), math.Inf(-1), 0.0, 0.0, 0.0
	gap, invalid := false, false
	for _, v := range in {
		out.Intervals++
		longest = max(longest, v.Dt)
		if v.Dt > maxStep {
			gap = true
		}
		ratio := v.Total / (hz * v.Dt * float64(cpus))
		if !v.Valid || !(ratio >= 0.95 && ratio <= 1.05) {
			invalid = true
		}
		if !(v.Dt > 0) {
			continue
		}
		foreign := v.Busy - v.VM - v.Self
		if aux {
			foreign -= v.VMAux
		}
		h := foreign / (hz * v.Dt)
		peak = max(peak, h)
		o := min(v.End, to) - max(v.Start, from)
		if span := v.End - v.Start; o > 0 && span > 0 {
			weighted += h * o
			overlap += o
			busy += v.Busy * o / span
		}
	}
	if !math.IsInf(peak, -1) {
		out.Peak = peak
	}
	if !math.IsInf(longest, -1) {
		out.MaxInterval = longest
	}
	if overlap > 0 {
		out.Mean = weighted / overlap
	}
	if to > from && overlap > 0 {
		out.Busy = busy / (hz * (to - from))
	}
	if out.Status != "" {
		return out
	}
	switch {
	case gap:
		out.Status = "gap"
	case invalid:
		out.Status = "invalid"
	default:
		out.Status = "ok"
	}
	return out
}

// the host's wall clock over the window [s, e] of the VM's, when the offset
// VM minus host lies in [lo, hi]
func ClockWindow(s, e, lo, hi float64) (from, to float64) { return s - hi, e - lo }

// the last full sample at host wall th is at most p + lmax old when the VM
// reads tv, so the offset lies in [tv - th - p - lmax, tv - th]; it must meet
// the probed [lo, hi] widened by m
func ClockFresh(tv, th, lo, hi, m, p, lmax float64) bool {
	a, b := tv-th-p-lmax, tv-th
	return a <= hi+m && lo-m <= b
}

func WallStep(dWall, dMono, m float64) bool { return math.Abs(dWall-dMono) > m }

// strict: a value equal to its limit does not flag; a measure that is not
// checked neither flags nor clears the other
func LoadVerdict(g float64, gOK bool, h float64, hStatus string, tg, th float64) (flagged bool, by []string, checked bool) {
	by = []string{}
	if gOK && g > tg {
		by = append(by, "guest")
	}
	if hStatus == "ok" && h > th {
		by = append(by, "host")
	}
	if hStatus == "gap" {
		by = append(by, "host_gap")
	}
	return len(by) > 0, by, gOK && (hStatus == "ok" || hStatus == "gap")
}

// withhold when flagged runs leave fewer than 3/5 of the clean ones, in whole
// numbers; footnote when both corridor verdicts are defined and differ
func LoadNote(flagged, clean, unflagged int, verdictAll, verdictUnflagged string) string {
	switch {
	case flagged > 0 && 5*unflagged < 3*clean:
		return "withhold"
	case verdictAll != "" && verdictUnflagged != "" && verdictAll != verdictUnflagged:
		return "footnote"
	}
	return ""
}

// the largest median over the levels of a guest tail, post minus pre of each
// run; NaN when no level has a value
func GuestTail(levels [][]float64) float64 {
	tail := math.NaN()
	for _, l := range levels {
		var v []float64
		for _, d := range l {
			if !math.IsNaN(d) {
				v = append(v, d)
			}
		}
		if len(v) == 0 {
			continue
		}
		if m := Median(v); math.IsNaN(tail) || m > tail {
			tail = m
		}
	}
	return tail
}

// a rank correlation of load and outcome above 0.3 in size asks for a
// footnote, as the noise rule of block 6 does; the tolerance keeps 0.3 itself
// out
func LoadLinked(rho float64) bool { return !math.IsNaN(rho) && math.Abs(rho) > 0.3+1e-9 }
