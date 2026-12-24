package conversation

import (
	"bytes"
	"fmt"
	"testing"
	"unsafe"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
)

// every message the conversation holds, wherever it is
func (pr *testPeer) items() []*item {
	c := pr.c
	out := append([]*item(nil), c.outbox.queue...)
	for _, r := range c.pending {
		if r.put != nil {
			out = append(out, r.put.body)
		}
	}
	if c.sticky != nil {
		out = append(out, c.sticky.body)
	}
	for _, s := range c.repeats {
		out = append(out, s.body)
	}
	kept := out[:0]
	for _, it := range out {
		if it != nil {
			kept = append(kept, it)
		}
	}
	return kept
}

// checks that every body is a slot of its own of the buffer and that a slot no
// body holds is free and zero
func (pr *testPeer) checkSlots(t *testing.T, want int) {
	t.Helper()
	o := &pr.c.outbox
	mem := o.mem.Bytes()
	used := map[int]bool{}
	for _, it := range pr.items() {
		at := int(uintptr(unsafe.Pointer(unsafe.SliceData(it.body))) - uintptr(unsafe.Pointer(unsafe.SliceData(mem))))
		if at < 0 || at >= len(mem) || at%e2e.MaxBody != 0 || used[at/e2e.MaxBody] {
			t.Fatalf("a body at %d of a buffer of %d bytes, slots used %v", at, len(mem), used)
		}
		used[at/e2e.MaxBody] = true
	}
	if len(used) != want || len(o.free) != len(mem)/e2e.MaxBody-want {
		t.Fatalf("%d bodies held, want %d, and %d slots free", len(used), want, len(o.free))
	}
	for i := range len(mem) / e2e.MaxBody {
		if !used[i] && !allZero(mem[i*e2e.MaxBody:(i+1)*e2e.MaxBody]) {
			t.Fatalf("slot %d is free and not zero", i)
		}
	}
}

// a body lies in the locked buffer alone from Send until the mailbox stores its
// record: in the queue, in flight, as a record to put again and as the probe.
// Its slot is zero right after the 01 and goes to a later message, and at the
// end the buffer is released
func TestBodiesLieInLockedMemoryUntilStored(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		change := func(c *Config) { c.CoverPuts, c.Outbox = false, 8 }
		a := n.join("a", pi, 1, 1, change)
		b := n.join("b", pr, 1, 1, change)
		n.start(t, a, b)
		n.run(4)
		// off linux the buffer is a slice of the heap and reports itself unlocked
		if probe, err := secmem.New(1); err != nil {
			t.Fatal(err)
		} else if a.c.outbox.mem.Locked() != probe.Locked() {
			t.Fatal("the buffer of the outbox is not locked")
		} else {
			probe.Release()
		}

		body := func(k int) string { return string(bytes.Repeat([]byte{byte('a' + k)}, e2e.MaxBody)) }
		on := n.spoilPuts(a)
		*on = true
		for k := range 8 {
			a.send(t, body(k))
		}
		a.checkSlots(t, 8)
		n.step()
		if len(a.outbox()) != 7 {
			t.Fatalf("%d bodies queued", len(a.outbox()))
		}
		// a body in flight keeps its slot, so the outbox is still full
		a.send(t, "one too many")
		if got := a.c.Stats().OutboxDropped; got != 1 {
			t.Fatalf("%d messages dropped, want 1", got)
		}
		a.checkSlots(t, 8)
		n.run(3)
		if got := a.repeated(); len(got) != 2 {
			t.Fatalf("%d records to put again", len(got))
		}
		a.checkSlots(t, 8)

		*on = false
		for left := 7; left >= 0; left-- {
			n.until("a body stored", 20, func() bool { return len(a.items()) <= left })
			a.checkSlots(t, len(a.items()))
			left = len(a.items())
		}
		n.run(4)
		for k := range 8 {
			if b.count(body(k)) != 1 {
				t.Fatalf("body %d came %d times", k, b.count(body(k)))
			}
		}
		for round := range 3 {
			for k := range 8 {
				a.send(t, fmt.Sprintf("again %d %d", round, k))
			}
			a.checkSlots(t, 8)
			n.until("all stored", 40, func() bool { return len(a.items()) == 0 })
		}
		a.checkSlots(t, 0)
		if got := a.c.Stats().OutboxDropped; got != 1 {
			t.Fatalf("%d messages dropped, want 1", got)
		}

		a.send(t, "left")
		it := a.c.outbox.queue[0]
		mem := a.c.outbox.mem
		a.c.teardown()
		if mem.Bytes() != nil {
			t.Fatal("the buffer of the outbox outlived the conversation")
		}
		// a late outcome touches no memory that is gone
		a.c.forget(it)
		a.c.giveBack(it)
		if err := a.c.Send([]byte("late")); err != ErrClosed {
			t.Fatalf("Send after the end: %v", err)
		}
	})
}

// zeroing of a slot is the measure of the policy, as for every buffer of key
// memory: without it the bytes stay until the slot is used again
func TestASlotIsZeroedByThePolicy(t *testing.T) {
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	for _, pol := range []secmem.Policy{secmem.Protected, {OffHeap: true}, secmem.Baseline} {
		if err := secmem.SetPolicy(pol); err != nil {
			t.Fatal(err)
		}
		o, err := newOutbox(2)
		if err != nil {
			t.Fatal(err)
		}
		if !o.add([]byte("first")) || !o.add([]byte("second")) || o.add([]byte("third")) {
			t.Fatal("two slots do not take two bodies")
		}
		it := o.take()
		slot := it.body
		o.forget(it)
		if got := allZero(slot); got != pol.Zero {
			t.Fatalf("under %v the slot holds %q", pol, slot)
		}
		// a second release of the same message frees nothing twice
		o.forget(it)
		if len(o.free) != 1 {
			t.Fatalf("%d slots free", len(o.free))
		}
		if !o.add([]byte("x")) || string(o.queue[len(o.queue)-1].body) != "x" {
			t.Fatalf("a slot used again holds %q", o.queue[len(o.queue)-1].body)
		}
		o.release()
	}
}

// the buffer of the default outbox is 256 slots of 368 bytes, 23 pages of 4 KiB
// with nothing left over; the locked memory limit of the client counts them
func TestTheDefaultOutboxFillsItsPages(t *testing.T) {
	o, err := newOutbox(DefaultOutbox)
	if err != nil {
		t.Fatal(err)
	}
	defer o.release()
	if got := o.mem.Len(); got != 23*4096 {
		t.Fatalf("%d bytes, want %d", got, 23*4096)
	}
	for range DefaultOutbox {
		if !o.add(make([]byte, e2e.MaxBody)) {
			t.Fatal("full before 256 bodies")
		}
	}
	if o.add(nil) {
		t.Fatal("257 bodies taken")
	}
}
