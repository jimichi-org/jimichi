package link

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
)

func keyOf(n uint64) []byte {
	return append(binary.LittleEndian.AppendUint64(nil, n), make([]byte, 24)...)
}

// kept = 4: 0 to 3 fill the first half, 4 to 7 the second, and 8 drops the
// first. So 4 to 8 are known at the end, the last four among them, and 0 is not
func TestReplaysKeepTheLastOnes(t *testing.T) {
	r := newReplays(4)
	for n := range uint64(9) {
		if !r.first(keyOf(n)) {
			t.Fatalf("key %d is not new", n)
		}
		if r.first(keyOf(n)) {
			t.Fatalf("key %d is new twice", n)
		}
		if held := len(r.now) + len(r.before); held > 8 {
			t.Fatalf("%d keys held after %d", held, n+1)
		}
	}
	for n := uint64(4); n < 9; n++ {
		if r.first(keyOf(n)) {
			t.Errorf("key %d is forgotten", n)
		}
	}
	if !r.first(keyOf(0)) {
		t.Error("key 0 is still held, the set has no bound")
	}
}

// the documents name this size. One half holds 131072, so key 0 is held with
// 131072 others after it, and the most that is held is two halves, 262144
func TestReplaysOfANodeKeepTheDocumentedNumber(t *testing.T) {
	r := NewReplays()
	add := func(from, to uint64) {
		for n := from; n < to; n++ {
			if !r.first(keyOf(n)) {
				t.Fatalf("key %d is not new", n)
			}
		}
	}
	add(0, 131073)
	if r.first(keyOf(0)) {
		t.Error("key 0 is forgotten after 131072 others")
	}
	add(131073, 262144)
	if held := len(r.now) + len(r.before); held != 262144 {
		t.Errorf("%d keys held after 262144", held)
	}
	add(262144, 262145)
	if held := len(r.now) + len(r.before); held != 131073 {
		t.Errorf("%d keys held after 262145", held)
	}
}

func TestReplaysTellKeysApartByTheSixteenthByte(t *testing.T) {
	r := NewReplays()
	a, b := make([]byte, 32), make([]byte, 32)
	b[15] = 1
	if !r.first(a) || !r.first(b) {
		t.Error("two keys that differ in byte 15 are taken for one")
	}
}

func TestOneOfManyCopiesIsFirst(t *testing.T) {
	r := NewReplays()
	var firsts atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if r.first(keyOf(1)) {
				firsts.Add(1)
			}
		})
	}
	wg.Wait()
	if n := firsts.Load(); n != 1 {
		t.Fatalf("%d of 32 copies are first", n)
	}
}
