package lab

import (
	"math"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

// runs only inside the netns holder of scripts/netem.sh, where netem shapes the
// hosts of the profiles
func TestNetemLive(t *testing.T) {
	if os.Getenv("JIMICHI_NETEM") == "" {
		t.Skip("JIMICHI_NETEM unset: runs inside the holder of scripts/netem.sh lab-up")
	}
	wan30, wan100 := profile(t, "wan30"), profile(t, "wan100")

	t.Run("probes", func(t *testing.T) {
		for name, n := range map[string]Network{"wan30": wan30, "wan100": wan100} {
			rtts, err := ProbeRTT(n)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			p := CheckProbe(n, 100, rtts)
			t.Logf("%s: %+v", name, p)
			if !p.OK {
				t.Errorf("%s: probe refused: %+v", name, p)
			}
		}
	})

	// netem takes the socket's charge off a packet it holds, so requests 22 ms
	// apart, closer than d - j = 25 ms, do not queue behind each other: the
	// median of requests 1-12 and of 13-25 over the four connections differ by
	// at most 4j/√n + 1 ms = 4·5/√48 + 1 = 3.89 ms, the rule of one median; the
	// difference of two medians has a standard error of j·√(1/48 + 1/52) = 1.0
	// ms, so the margin is about 3.9 of them, a false alarm of about 1e-4
	t.Run("independent of the request number", func(t *testing.T) {
		byConn, err := probeConns(wan30)
		if err != nil {
			t.Fatal(err)
		}
		var early, late []time.Duration
		for _, c := range byConn {
			for i, rtt := range c {
				switch {
				case rtt < 0:
				case i < 12:
					early = append(early, rtt)
				default:
					late = append(late, rtt)
				}
			}
		}
		a, _ := metrics.Percentile(early, 0.5)
		b, _ := metrics.Percentile(late, 0.5)
		tol := time.Duration(4*float64(wan30.Jitter)/math.Sqrt(48)) + time.Millisecond
		t.Logf("median of requests 1-12 %v (%d), of 13-25 %v (%d), tolerance %v", a, len(early), b, len(late), tol)
		if len(early) < 44 || (a-b).Abs() > tol {
			t.Errorf("medians %v and %v over %d and %d requests, want within %v", a, b, len(early), len(late), tol)
		}
	})

	// three hops, six traversals: each echo at least 6(d-j), the median within
	// [6(d-j), 6(d+j) + 50 ms]: wan30 [150, 260] ms, wan100 [480, 770] ms
	for _, c := range []struct {
		name            string
		n               Network
		floor, ceilingP time.Duration
	}{
		{"chain wan30", wan30, 150 * time.Millisecond, 260 * time.Millisecond},
		{"chain wan100", wan100, 480 * time.Millisecond, 770 * time.Millisecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			run, err := Execute(Config{Hops: 3, Flows: 2, Duration: 3 * time.Second, SendEvery: 100 * time.Millisecond, Seed: 21, Net: c.n})
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if len(run.Latency) == 0 {
				t.Fatal("no echo came back")
			}
			low := slices.Min(run.Latency)
			p50, _ := metrics.Percentile(run.Latency, 0.5)
			t.Logf("%d echoes, min %v, p50 %v", len(run.Latency), low, p50)
			if low < c.floor || p50 < c.floor || p50 > c.ceilingP {
				t.Errorf("min %v, p50 %v; want every echo at least %v and the median in [%v, %v]", low, p50, c.floor, c.floor, c.ceilingP)
			}
		})
	}
}
