package lab

import (
	"errors"
	"testing"
	"time"
)

func millis(v ...float64) []time.Duration {
	out := make([]time.Duration, len(v))
	for i, x := range v {
		out[i] = time.Duration(x * float64(time.Millisecond))
	}
	return out
}

// quantiles by linear interpolation at pos = q(n-1)
func TestCheckProbeKnownAnswer(t *testing.T) {
	wan30, lan := profile(t, "wan30"), Network{}
	for _, c := range []struct {
		name    string
		n       Network
		planned int
		rtts    []time.Duration
		reason  string
	}{
		// 2d = 60, j = 5, n = 8: median pos 3.5 gives 60; q25 pos 1.75, 56 +
		// 0.75·2 = 57.5; q75 pos 5.25, 62 + 0.25·2 = 62.5; IQR 5 in [0.5, 2]·
		// 2(2-√2)·5 = [2.929, 11.716]; tolerance 4·5/√8 + 1 = 8.07; min 54 ≥
		// 2·25 - 0.5 = 49.5
		{"wan30 accepted", wan30, 8, millis(54, 56, 58, 60, 60, 62, 64, 66), ""},
		// q25 58 + 0.75 = 58.75, q75 61 + 0.25 = 61.25, IQR 2.5 < 2.929
		{"wan30 too narrow", wan30, 8, millis(56, 58, 59, 60, 60, 61, 62, 64), "jitter"},
		// min 49 < 49.5: a packet went round netem
		{"wan30 bypass", wan30, 8, millis(49, 56, 58, 60, 60, 62, 64, 66), "bypass"},
		// |70 - 60| = 10 > 8.07
		{"wan30 slow", wan30, 8, millis(64, 66, 68, 70, 70, 72, 74, 76), "delay"},
		// median pos 1.5: 0.06 + 0.5·0.01 = 0.065 ≤ 1
		{"lan accepted", lan, 4, millis(0.05, 0.06, 0.07, 2.0), ""},
		// median 60 > 1: lan runs inside a shaped class
		{"lan shaped", lan, 4, millis(59, 60, 60, 61), "lan_shaped"},
		// 7 < 0.9·10 = 9
		{"short", wan30, 10, millis(58, 59, 60, 60, 60, 61, 62), "short"},
	} {
		p := CheckProbe(c.n, c.planned, c.rtts)
		if p.Reason != c.reason || p.OK != (c.reason == "") || p.Samples != len(c.rtts) || p.Planned != c.planned {
			t.Errorf("%s: %+v, want reason %q", c.name, p, c.reason)
		}
	}
	p := CheckProbe(wan30, 8, millis(54, 56, 58, 60, 60, 62, 64, 66))
	if p.P50 != 60*time.Millisecond || p.IQR != 5*time.Millisecond || p.Min != 54*time.Millisecond || p.Max != 66*time.Millisecond || p.Want != 60*time.Millisecond {
		t.Errorf("quantiles %+v", p)
	}
	if tol := p.Tol - 8070*time.Microsecond; tol < -10*time.Microsecond || tol > 10*time.Microsecond {
		t.Errorf("tolerance %v, want 8.07ms", p.Tol)
	}
	f := ProbeFailed(wan30, 100, errors.New("refused"))
	if f.Samples != 0 || f.OK || f.Reason != "error" || f.Planned != 100 {
		t.Errorf("failed probe %+v", f)
	}
}

// max(20 ms, 4j + 2 ms): lan max(20, 2) = 20, wan30 max(20, 22) = 22, wan100
// max(20, 82) = 82; four connections of 25 requests each
func TestProbeScheduleKnownAnswer(t *testing.T) {
	for name, want := range map[string]time.Duration{"lan": 20 * time.Millisecond, "wan30": 22 * time.Millisecond, "wan100": 82 * time.Millisecond} {
		s, conns, per := ProbeSchedule(profile(t, name))
		if s != want || conns != 4 || per != 25 {
			t.Errorf("%s: %v, %d, %d; want %v, 4, 25", name, s, conns, per, want)
		}
	}
}

// on the bare loopback every request comes back, and well within a
// millisecond
func TestProbeRTTOnLoopback(t *testing.T) {
	if testing.Short() {
		t.Skip("half a second of probe")
	}
	rtts, err := ProbeRTT(Network{})
	if err != nil {
		t.Fatal(err)
	}
	if p := CheckProbe(Network{}, 100, rtts); !p.OK {
		t.Fatalf("lan probe on loopback: %+v", p)
	}
}
