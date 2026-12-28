package memscan

import (
	"encoding/binary"
	"runtime/debug"
	"testing"
)

var kept []byte

func count(t *testing.T, s *Secret) int {
	t.Helper()
	n, err := s.Count()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// a secret with no zero byte and no byte twice: with one of either a piece can
// match a cleared place or a shifted copy too, and a count is not exact
func distinctSecret(size int) *Secret {
	for {
		s := NewSecret(size)
		seen, ok := [256]bool{0: true}, true
		for i := range s.masked {
			b := s.masked[i] ^ s.mask[i]
			ok = ok && !seen[b]
			seen[b] = true
		}
		if ok {
			return s
		}
	}
}

// a 16-byte secret has 9 pieces of 8 bytes at 9 offsets, so one whole copy
// counts 9; half of it, 1. With the words reversed the pieces that start at a
// word are found: offsets 0, 4 and 8. A secret nobody wrote counts 0
func TestCountOfKnownCopies(t *testing.T) {
	if !Available {
		t.Skip("the scan needs linux without the race detector")
	}
	s := distinctSecret(16)
	kept = make([]byte, 64)
	if n := count(t, s); n != 0 {
		t.Fatalf("%d pieces before the secret was written", n)
	}
	s.Put(kept[5:21])
	if n := count(t, s); n != 9 {
		t.Fatalf("a whole copy counts %d, want 9", n)
	}
	clear(kept[13:21])
	if n := count(t, s); n != 1 {
		t.Fatalf("half a copy counts %d, want 1", n)
	}
	s.Put(kept[5:21])
	for i := 5; i < 21; i += 4 {
		binary.LittleEndian.PutUint32(kept[i:], binary.BigEndian.Uint32(kept[i:]))
	}
	if n := count(t, s); n != 3 {
		t.Fatalf("a copy with its words reversed counts %d, want 3", n)
	}
	clear(kept)
	if n := count(t, s); n != 0 {
		t.Fatalf("%d pieces after the copy was cleared", n)
	}
	// a ninth byte that is zero: whole, still 9 pieces; with the second half
	// cleared, offset 0 (bytes 0-7) and offset 1 (bytes 1-8) are intact, so 2
	s = distinctSecret(16)
	s.masked[8] = s.mask[8]
	s.Put(kept[5:21])
	if n := count(t, s); n != 9 {
		t.Fatalf("a whole copy with a zero byte counts %d, want 9", n)
	}
	clear(kept[13:21])
	if n := count(t, s); n != 2 {
		t.Fatalf("half a copy with a zero byte counts %d, want 2", n)
	}
	clear(kept)
}

//go:noinline
func leave(s *Secret) {
	var frame [256]byte
	s.Put(frame[:16])
	use(&frame)
}

//go:noinline
func use(*[256]byte) {}

// the copies a returned call left on its stack are found on every goroutine
func TestSpreadKeepsDeadFrames(t *testing.T) {
	if !Available {
		t.Skip("the scan needs linux without the race detector")
	}
	// a collection shrinks the parked stacks, and what it frees is written over
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	s := NewSecret(16)
	release := Spread(func() { leave(s) })
	n := count(t, s)
	release()
	if n < 9*spreadDepths {
		t.Fatalf("%d pieces on %d stacks, want 9 on each", n, spreadDepths)
	}
}

// the masked text gives back the same secret, and text that is not one is refused
func TestMaskedText(t *testing.T) {
	want := []byte("sixteen bytes and a few more")
	s, err := Parse(Hide(want).String())
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	s.Put(got)
	if string(got) != string(want) {
		t.Fatalf("%q came back as %q", want, got)
	}
	for _, bad := range []string{"", "00:00", "zz:00", NewSecret(16).String() + "00", NewSecret(16).String()[:33]} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
