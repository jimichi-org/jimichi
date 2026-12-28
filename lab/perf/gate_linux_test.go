//go:build linux

package perf

import (
	"context"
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

// what the sweep adds to the lag of the frames a paced node sends: pairs of
// runs that differ in the sweep alone, in random order, and the interval of the
// median of their differences by order statistics, which at 10 pairs is the 2nd
// and the 9th difference. It needs a quiet host and 20 minutes a suite, so it
// runs only under JIMICHI_GATE=sweep; JIMICHI_GATE=sweep-try runs the same
// path in seconds and gives no verdict
func TestGateSweepLag(t *testing.T) {
	pairs, window := 10, time.Minute
	switch os.Getenv("JIMICHI_GATE") {
	case "sweep":
	case "sweep-try":
		pairs, window = 1, 3*time.Second
	default:
		t.Skip("a gate for a quiet host: JIMICHI_GATE=sweep")
	}
	if !secmem.SecretAvailable() {
		t.Fatal("the build cannot erase: GOEXPERIMENT=runtimesecret")
	}
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			var diffs []float64
			for i := range pairs {
				var p99 [2]float64
				for _, on := range rand.Perm(2) {
					p99[on] = sweepRun(t, s, on == 1, window)
				}
				diffs = append(diffs, p99[1]-p99[0])
				t.Logf("pair %d: p99 of the lag %.3f ms without the sweep, %.3f ms with it", i+1, p99[0], p99[1])
			}
			iv := metrics.QuantileInterval(diffs, 0.5, 0.95)
			t.Logf("median of the differences %.3f ms, interval [%.3f, %.3f]", iv.Point, iv.Low, iv.High)
			if pairs < 10 {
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
func sweepRun(t *testing.T, s jcrypto.Suite, on bool, window time.Duration) float64 {
	t.Helper()
	kem := link.KEMNone
	if s == jcrypto.SuiteC25519 {
		kem = link.KEMMLKEM1024
	}
	cfg := ChildConfig{Suite: s, KeyMem: "all", LinkKEM: kem.String(), Period: gatePeriod}
	want := uint64(0)
	if on {
		cfg.SweepEvery = min(secmem.DefaultSweepEvery, window/2)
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
