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
}

// what the sweep adds to the lag of the frames a paced node sends: pairs of
// runs that differ in the sweep alone, in random order, and the interval of the
// median of their differences by order statistics, which at 10 pairs is the 2nd
// and the 9th difference. It needs a quiet host and 20 minutes a suite, an hour
// at a period of 60 s, so it runs only under JIMICHI_GATE=sweep;
// JIMICHI_GATE_SWEEP_EVERY, the default of a node without it, is the period.
// JIMICHI_GATE=sweep-try runs the same path in seconds and gives no verdict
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
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			t.Logf("a sweep every %v, %d pairs of runs of %v", plan.every, plan.pairs, plan.window)
			var diffs []float64
			for i := range plan.pairs {
				var p99 [2]float64
				for _, on := range rand.Perm(2) {
					p99[on] = sweepRun(t, s, on == 1, plan)
				}
				diffs = append(diffs, p99[1]-p99[0])
				t.Logf("pair %d: p99 of the lag %.3f ms without the sweep, %.3f ms with it", i+1, p99[0], p99[1])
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

// the p99 in ms of how far the gaps between the frames the child sends to a
// client are from its tick, over every circuit of one run, as tick_lag_p99: a
// frame that is late alone counts twice, a shift that stays only once
func sweepRun(t *testing.T, s jcrypto.Suite, on bool, plan sweepPlan) float64 {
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
	p99, ok := metrics.Percentile(lags, 0.99)
	if !ok {
		t.Fatal("no p99")
	}
	t.Logf("sweep %v: %d frames, %d collections asked for, longest pause %v", on, len(lags), end.Forced, time.Duration(end.GCPauseMaxNs))
	return float64(p99) / float64(time.Millisecond)
}
