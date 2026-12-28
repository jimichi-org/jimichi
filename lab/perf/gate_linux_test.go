//go:build linux

package perf

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/link"
)

const (
	gatePeriod = 190 * time.Millisecond
	gateFlows  = 64
)

// the most a sweep may add to the p99 of the frame lag
const sweepLagLimit = time.Millisecond

type sweepPlan struct {
	pairs         int
	window, every time.Duration
}

// at least three sweeps fall inside a run, so a period of 60 s makes it three
// minutes long; a try stays short and cuts the period instead
func planSweep(gate, every string) (sweepPlan, error) {
	p := sweepPlan{pairs: 10, window: time.Minute, every: secmem.DefaultSweepEvery}
	if every != "" {
		d, err := time.ParseDuration(every)
		if err != nil || d <= 0 {
			return p, fmt.Errorf("JIMICHI_GATE_SWEEP_EVERY %q: want a duration above zero, such as 60s", every)
		}
		p.every = d
	}
	if gate == "sweep-try" {
		p.pairs, p.window = 1, 3*time.Second
		p.every = min(p.every, p.window/2)
		return p, nil
	}
	p.window = max(p.window, 3*p.every)
	return p, nil
}

// the longest the gate takes over so many suites: a run also starts a child,
// sets up its circuits and drains, for which 15 s is ample
func (p sweepPlan) length(suites int) time.Duration {
	return time.Duration(2*p.pairs*suites) * (p.window + 15*time.Second)
}

func TestPlanSweep(t *testing.T) {
	for _, c := range []struct {
		gate, every string
		want        sweepPlan
	}{
		{"sweep", "", sweepPlan{10, time.Minute, secmem.DefaultSweepEvery}},
		{"sweep", "10s", sweepPlan{10, time.Minute, 10 * time.Second}},
		{"sweep", "60s", sweepPlan{10, 3 * time.Minute, time.Minute}},
		{"sweep-try", "", sweepPlan{1, 3 * time.Second, 1500 * time.Millisecond}},
		{"sweep-try", "60s", sweepPlan{1, 3 * time.Second, 1500 * time.Millisecond}},
	} {
		if got, err := planSweep(c.gate, c.every); err != nil || got != c.want {
			t.Errorf("%s %q: %+v, %v, want %+v", c.gate, c.every, got, err, c.want)
		}
	}
	for _, bad := range []string{"0", "0s", "-1s", "60", "minute"} {
		if _, err := planSweep("sweep", bad); err == nil {
			t.Errorf("a period of %q is accepted", bad)
		}
	}
	// 2 x 10 runs a suite, of 75 s and of 195 s
	for _, c := range []struct {
		window time.Duration
		suites int
		want   time.Duration
	}{{time.Minute, 1, 25 * time.Minute}, {time.Minute, 2, 50 * time.Minute}, {3 * time.Minute, 2, 130 * time.Minute}} {
		if got := (sweepPlan{pairs: 10, window: c.window}).length(c.suites); got != c.want {
			t.Errorf("%d suites with a window of %v take %v, want %v", c.suites, c.window, got, c.want)
		}
	}
}

// the lag of the frames of one run, in ms; the rule reads p99 alone
type frameLag struct {
	p99, p999, longest float64
	// percent of the gaps more than 1 and 2 ms off: the timers of a node are
	// late by up to 1 ms with no sweep at all
	over1, over2 float64
}

func lagOf(lags []time.Duration) frameLag {
	ms := func(q float64) float64 {
		v, _ := metrics.Percentile(lags, q)
		return float64(v) / float64(time.Millisecond)
	}
	over := func(limit time.Duration) float64 {
		n := 0
		for _, l := range lags {
			if l > limit {
				n++
			}
		}
		return 100 * float64(n) / float64(len(lags))
	}
	return frameLag{ms(0.99), ms(0.999), ms(1), over(time.Millisecond), over(2 * time.Millisecond)}
}

func TestLagOf(t *testing.T) {
	// 0, 0.01, ..., 10 ms: the q quantile of 1001 values is number 1000q, and
	// numbers 101 to 1000 are above 1 ms, 201 to 1000 above 2 ms
	lags := make([]time.Duration, 1001)
	for i := range lags {
		lags[i] = time.Duration(i) * 10 * time.Microsecond
	}
	if got, want := lagOf(lags), (frameLag{9.9, 9.99, 10, 100 * 900. / 1001, 100 * 800. / 1001}); got != want {
		t.Fatalf("%+v, want %+v", got, want)
	}
}

// what the sweep adds to the lag of the frames a paced node sends: pairs of
// runs that differ in the sweep alone, in random order, and the interval of the
// median of their differences by order statistics, which at 10 pairs is the 2nd
// and the 9th difference.
//
// A pass bounds the p99 of all frames and does not show that a sweep is
// invisible on the wire. The clocks of the circuits have random phases, so a
// stop of d ms delays about d/190 of them, two gaps each: at 10 s that is more
// than 1% of the gaps only from about 50 ms on, at 60 s never, so there the p99
// cannot see a sweep. The p99.9, the maximum and the share of gaps above 1 and
// 2 ms see shorter stops; they are logged beside the rule and decide nothing.
//
// It needs a quiet host and 20 minutes a suite, an hour at a period of 60 s, so
// it runs only under JIMICHI_GATE=sweep and wants -timeout 60m, 140m at 60 s,
// or 0; JIMICHI_GATE_SWEEP_EVERY, the default of a node without it, is the
// period. JIMICHI_GATE=sweep-try runs the same path in seconds and gives no
// verdict
func TestGateSweepLag(t *testing.T) {
	gate := os.Getenv("JIMICHI_GATE")
	if gate != "sweep" && gate != "sweep-try" {
		t.Skip("a gate for a quiet host: JIMICHI_GATE=sweep")
	}
	plan, err := planSweep(gate, os.Getenv("JIMICHI_GATE_SWEEP_EVERY"))
	if err != nil {
		t.Fatal(err)
	}
	if !secmem.SecretAvailable() {
		t.Fatal("the build cannot erase: GOEXPERIMENT=runtimesecret")
	}
	suites := []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST}
	need := plan.length(len(suites))
	if end, ok := t.Deadline(); ok && time.Until(end) < need {
		t.Fatalf("the gate may take %v and go test stops it in %v: -timeout %v, or 0", need, time.Until(end).Round(time.Second), need+10*time.Minute)
	}
	for _, s := range suites {
		t.Run(s.String(), func(t *testing.T) {
			t.Logf("a sweep every %v, %d pairs of runs of %v", plan.every, plan.pairs, plan.window)
			var diffs []float64
			for i := range plan.pairs {
				var lag [2]frameLag
				for _, on := range rand.Perm(2) {
					lag[on] = sweepRun(t, s, on == 1, plan)
				}
				off, on := lag[0], lag[1]
				diffs = append(diffs, on.p99-off.p99)
				t.Logf("pair %d: p99 of the lag %.3f ms without the sweep, %.3f ms with it", i+1, off.p99, on.p99)
				t.Logf("pair %d, no part of the verdict, without the sweep and with it: p99.9 %.3f and %.3f ms, maximum %.3f and %.3f ms, gaps above 1 ms %.3f%% and %.3f%%, above 2 ms %.3f%% and %.3f%%",
					i+1, off.p999, on.p999, off.longest, on.longest, off.over1, on.over1, off.over2, on.over2)
			}
			iv := metrics.QuantileInterval(diffs, 0.5, 0.95)
			t.Logf("median of the differences %.3f ms, interval [%.3f, %.3f]", iv.Point, iv.Low, iv.High)
			if plan.pairs < 10 {
				t.Skip("too few pairs for a verdict")
			}
			if limit := float64(sweepLagLimit) / float64(time.Millisecond); !(iv.High <= limit) {
				t.Fatalf("the upper bound %.3f ms is above %.3f ms", iv.High, limit)
			}
		})
	}
}

// how far the gaps between the frames the child sends to a client are from its
// tick, over every circuit of one run, as tick_lag_p99: a frame that is late
// alone counts twice, a shift that stays only once
func sweepRun(t *testing.T, s jcrypto.Suite, on bool, plan sweepPlan) frameLag {
	t.Helper()
	window := plan.window
	kem := link.KEMNone
	if s == jcrypto.SuiteC25519 {
		kem = link.KEMMLKEM1024
	}
	cfg := ChildConfig{Suite: s, KeyMem: "all", LinkKEM: kem.String(), Period: gatePeriod}
	want := uint64(0)
	if on {
		cfg.SweepEvery = plan.every
		want = uint64(window / cfg.SweepEvery)
	}
	child, err := Spawn(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer child.Kill()
	node := child.Node()
	run, err := lab.Execute(lab.Config{Hops: 1, Suite: s, LinkKEM: kem, Flows: gateFlows, SendEvery: time.Second, Duration: window, Exit: &node, Seed: 1})
	if err != nil {
		t.Fatalf("%v; %s", err, child.Stderr())
	}
	end, err := child.Close()
	if err != nil {
		t.Fatalf("%v; %s", err, child.Stderr())
	}
	if run.BrokenFlows != 0 || end.Counters.Broken+end.Counters.TimedOut+end.Counters.Dropped != 0 {
		t.Fatalf("%d broken flows, counters %+v", run.BrokenFlows, end.Counters)
	}
	// one sweep may fall outside the window at either end
	if on != (end.Forced > 0) || end.Forced+1 < want {
		t.Fatalf("%d sweeps with the sweep %v, want about %d", end.Forced, on, want)
	}
	var lags []time.Duration
	for _, trace := range run.EntryBack {
		var in []time.Duration
		for _, e := range trace.Events() {
			if e >= run.Origin && e < run.Origin+window {
				in = append(in, e)
			}
		}
		lags = append(lags, metrics.GapDeviation(in, gatePeriod)...)
	}
	// nine tenths of the 20 210 frames of a minute, far above the thousand the
	// tail rule asks of a p99
	if least := int(float64(gateFlows) * window.Seconds() / gatePeriod.Seconds() * 0.9); len(lags) < least {
		t.Fatalf("%d frames, want %d or more", len(lags), least)
	}
	t.Logf("sweep %v: %d frames, %d collections asked for, longest pause %v", on, len(lags), end.Forced, time.Duration(end.GCPauseMaxNs))
	return lagOf(lags)
}
