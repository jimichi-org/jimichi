package perf

import (
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// the two levels of block 6 differ in Lock alone, secret included in both
func TestKeyMemLevelsDifferOnlyInLock(t *testing.T) {
	all, err := KeyMemPolicy("all")
	if err != nil {
		t.Fatal(err)
	}
	nolock, err := KeyMemPolicy("nolock")
	if err != nil {
		t.Fatal(err)
	}
	if all != secmem.Protected || !all.Lock || nolock.Lock {
		t.Fatalf("all %+v, nolock %+v", all, nolock)
	}
	nolock.Lock = true
	if nolock != all {
		t.Fatalf("nolock with Lock is %+v, not all", nolock)
	}
	if _, err := KeyMemPolicy("heap"); err == nil {
		t.Fatal("an unknown level accepted")
	}
}
