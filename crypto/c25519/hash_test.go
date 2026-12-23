package c25519

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/providertest"
)

// the wiping after Sum changes no digest: every length over three blocks, in
// one part and in two, against the library itself
func TestHashIsSHA256(t *testing.T) {
	data := make([]byte, 200)
	for i := range data {
		data[i] = byte(i + 1)
	}
	p := New()
	for n := range len(data) + 1 {
		want := sha256.Sum256(data[:n])
		if got := p.Hash(data[:n]); !bytes.Equal(got, want[:]) {
			t.Fatalf("%d bytes: %x, want %x", n, got, want)
		}
		if got := p.Hash(data[:n/3], data[n/3:n]); !bytes.Equal(got, want[:]) {
			t.Fatalf("%d bytes in two parts: %x, want %x", n, got, want)
		}
	}
}

func TestLibraryHashLeavesInput(t *testing.T) {
	providertest.LibraryHashLeavesInput(t, sha256.New)
}
