//go:build linux

package lab

import (
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

func TestKeyMemReachesTheRelays(t *testing.T) {
	if budget, err := secmem.MemlockBudget(); err != nil || budget < 1<<20 {
		t.Skipf("memlock budget %d below 1 MiB (%v)", budget, err)
	}
	nolock := secmem.Policy{OffHeap: true, DontDump: true, Zero: true}
	for _, c := range []struct {
		policy secmem.Policy
		locked bool
	}{{secmem.Protected, true}, {nolock, false}} {
		run, err := Execute(Config{Hops: 2, Flows: 1, Duration: 100 * time.Millisecond, SendEvery: 20 * time.Millisecond, KeyMem: &c.policy, Seed: 12})
		if err != nil {
			t.Fatalf("%v: Execute: %v", c.policy, err)
		}
		if run.KeysLocked != c.locked || run.LocalRelays != 2 {
			t.Fatalf("%v: KeysLocked %v with %d relays, want %v with 2", c.policy, run.KeysLocked, run.LocalRelays, c.locked)
		}
		before := secmem.CurrentPolicy()
		setups, err := MeasureSetup(SetupConfig{Hops: 2, Suite: jcrypto.SuiteC25519, Duration: 50 * time.Millisecond, Gap: time.Millisecond, KeyMem: &c.policy})
		if err != nil {
			t.Fatalf("%v: MeasureSetup: %v", c.policy, err)
		}
		if setups.KeysLocked != c.locked || setups.Relays != 2 || len(setups.Circuits) == 0 {
			t.Fatalf("%v: setups with KeysLocked %v, %d relays, %d circuits, want %v and 2", c.policy, setups.KeysLocked, setups.Relays, len(setups.Circuits), c.locked)
		}
		if got := secmem.CurrentPolicy(); got != before {
			t.Fatalf("policy after the setups %v, want %v", got, before)
		}
	}
}
