package providertest

import (
	"hash"
	"runtime/debug"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/internal/memscan"
)

// Hash leaves no part of its input in the memory of the process, whatever the
// policy: a tail shorter than a block, whole blocks, blocks with a tail, and
// parts that split a block
func testHashKeepsNoInput(t *testing.T, p jcrypto.CryptoProvider) {
	if !memscan.Available {
		t.Skip("the scan needs linux without the race detector")
	}
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	policy := secmem.CurrentPolicy()
	defer secmem.SetPolicy(policy)

	for _, pol := range []secmem.Policy{secmem.Protected, secmem.Baseline} {
		if err := secmem.SetPolicy(pol); err != nil {
			t.Fatal(err)
		}
		for _, sizes := range [][]int{{16}, {60}, {62}, {64}, {128}, {200}, {40, 40}, {1, 64, 63}, {70, 30, 100}} {
			s := memscan.NewSecret(32)
			parts := make([][]byte, len(sizes))
			for i, n := range sizes {
				parts[i] = make([]byte, n)
				s.Put(parts[i])
			}
			release := memscan.Spread(func() { p.Hash(parts...) })
			for _, part := range parts {
				clear(part)
			}
			n, err := s.Count()
			release()
			if err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Errorf("under %v an input of %v bytes left %d pieces of 8 bytes", pol, sizes, n)
			}
		}
	}
}

// the control of HashKeepsNoInput: the bare hash of the library leaves copies
// of the same input, and the scan finds them
func LibraryHashLeavesInput(t *testing.T, newHash func() hash.Hash) {
	if !memscan.Available {
		t.Skip("the scan needs linux without the race detector")
	}
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	s := memscan.NewSecret(32)
	data := make([]byte, 60)
	s.Put(data)
	release := memscan.Spread(func() {
		h := newHash()
		h.Write(data)
		h.Sum(nil)
	})
	clear(data)
	n, err := s.Count()
	release()
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no copy found after a hash that erases nothing")
	}
}
