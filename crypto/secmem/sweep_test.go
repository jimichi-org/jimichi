package secmem_test

import (
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// Sweep forces one collection under secret and zero together on a build that
// can erase, and none anywhere else
func TestSweepOnlyWhereItErases(t *testing.T) {
	defer func() { _ = secmem.SetPolicy(secmem.Protected) }()
	erases := uint64(0)
	if secmem.SecretAvailable() {
		erases = 1
	}
	held := secmem.Protected
	held.Secret = false
	for _, tc := range []struct {
		policy secmem.Policy
		want   uint64
	}{
		{secmem.Protected, erases},
		{held, 0},
		{secmem.Policy{Secret: true}, 0},
		{secmem.Baseline, 0},
	} {
		if err := secmem.SetPolicy(tc.policy); err != nil {
			t.Fatal(err)
		}
		before := forcedCollections()
		secmem.Sweep()
		if got := forcedCollections() - before; got != tc.want {
			t.Errorf("Sweep under %v forced %d collections, want %d", tc.policy, got, tc.want)
		}
	}
}

// it follows the clock with no work at all beside it, ends with its channel,
// and at a period of zero is not there
func TestRunSweepFollowsTheClock(t *testing.T) {
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	run := func(every time.Duration) (end func()) {
		stop, done := make(chan struct{}), make(chan struct{})
		go func() { secmem.RunSweep(stop, every); close(done) }()
		return func() {
			close(stop)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("RunSweep goes on after its channel closed")
			}
		}
	}

	before := forcedCollections()
	end := run(time.Millisecond)
	if secmem.SecretAvailable() {
		for limit := time.Now().Add(10 * time.Second); forcedCollections() < before+3; time.Sleep(time.Millisecond) {
			if time.Now().After(limit) {
				t.Fatalf("%d sweeps in 10 s at a period of 1 ms", forcedCollections()-before)
			}
		}
	}
	end()

	before = forcedCollections()
	done := make(chan struct{})
	go func() { secmem.RunSweep(nil, 0); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunSweep at zero waits")
	}
	if got := forcedCollections() - before; got != 0 {
		t.Fatalf("RunSweep at zero forced %d collections", got)
	}
}
