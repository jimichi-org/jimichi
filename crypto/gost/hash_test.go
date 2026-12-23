package gost

import (
	"bytes"
	"testing"

	"github.com/pedroalbanese/gogost/gost34112012256"

	"github.com/jimichi-org/jimichi/crypto/providertest"
)

// the input goes in as the tail of a marshalled state rather than through
// Write, so every length over three blocks, in one part and in two, is checked
// against Write of the library; the input itself stays as it was
func TestHashIsStreebog256(t *testing.T) {
	data := make([]byte, 200)
	for i := range data {
		data[i] = byte(i + 1)
	}
	before := bytes.Clone(data)
	p := New()
	for n := range len(data) + 1 {
		h := gost34112012256.New()
		h.Write(data[:n])
		want := h.Sum(nil)
		if got := p.Hash(data[:n]); !bytes.Equal(got, want) {
			t.Fatalf("%d bytes: %x, want %x", n, got, want)
		}
		if got := p.Hash(data[:n/3], data[n/3:n]); !bytes.Equal(got, want) {
			t.Fatalf("%d bytes in two parts: %x, want %x", n, got, want)
		}
	}
	if !bytes.Equal(data, before) {
		t.Fatal("Hash changed its input")
	}
}

func TestLibraryHashLeavesInput(t *testing.T) {
	providertest.LibraryHashLeavesInput(t, gost34112012256.New)
}
