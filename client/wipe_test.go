package client

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/wire"
)

// a request of 427 bytes with F = 0xAA x 16 at [3:19]
func fetchRequest() []byte {
	r := make([]byte, 427)
	r[0] = 0x01
	for i := 3; i < 19; i++ {
		r[i] = 0xAA
	}
	return r
}

func zeroed(b []byte) bool { return bytes.Equal(b, make([]byte, len(b))) }

// a client on the fixed schedule over an anonymous link whose far end reads
// and counts every cell
func scheduled(t *testing.T, rate time.Duration) (*Client, <-chan struct{}) {
	t.Helper()
	p := replyProvider(t, replySuites[0])
	c, _ := builtCircuit(t, p, 0)
	a, b := net.Pipe()
	accepted := make(chan *link.Conn, 1)
	go func() {
		r, err := link.AcceptWithConfig(b, p, link.AcceptConfig{AllowAnonymous: true})
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- r
	}()
	conn, err := link.Dial(a, p, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := <-accepted
	if r == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { _ = r.Close() })
	cells := make(chan struct{}, 1024)
	go func() {
		var cell wire.Cell
		for r.ReadCell(&cell) == nil {
			cells <- struct{}{}
		}
	}()
	c.conn = conn
	c.cfg = Config{Mode: ConstantRate, Rate: rate}
	c.queue = make(chan []byte, 256)
	c.zero = secmem.CurrentPolicy().Zero
	c.maxPayload = c.circuit.MaxPayload()
	return c, cells
}

// the copy at the head of the queue, put back
func peek(t *testing.T, c *Client) []byte {
	t.Helper()
	b := <-c.queue
	c.queue <- b
	return b
}

// the queued copy of a request is 427 zeroes once its tick sealed it, the
// copies Close finds left are 427 zeroes each with the queue empty, and the
// 257th copy, which a full queue of 256 drops, is 427 zeroes with Dropped 1
func TestScheduleClearsQueuedRequests(t *testing.T) {
	req := fetchRequest()

	c, cells := scheduled(t, time.Millisecond)
	if err := c.Send(req); err != nil {
		t.Fatal(err)
	}
	first := peek(t, c)
	c.startSchedule()
	select {
	case <-cells:
	case <-time.After(5 * time.Second):
		t.Fatal("no cell on the tick")
	}
	// Close waits for the schedule, so its clear is seen
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if len(first) != 427 || !zeroed(first) {
		t.Fatalf("the sent copy is %x", first)
	}

	c, _ = scheduled(t, time.Hour)
	c.startSchedule()
	var left [][]byte
	for range 3 {
		if err := c.Send(req); err != nil {
			t.Fatal(err)
		}
		b := <-c.queue
		left = append(left, b)
	}
	for _, b := range left {
		c.queue <- b
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if len(c.queue) != 0 {
		t.Fatalf("%d copies left in the queue", len(c.queue))
	}
	for i, b := range left {
		if !zeroed(b) {
			t.Fatalf("copy %d left at Close is %x", i, b)
		}
	}

	c, _ = scheduled(t, time.Hour)
	c.startSchedule()
	t.Cleanup(func() { _ = c.Close() })
	for range 256 {
		if err := c.Send(req); err != nil {
			t.Fatal(err)
		}
	}
	orig := queued
	t.Cleanup(func() { queued = orig })
	var dropped []byte
	queued = func(p []byte) []byte {
		dropped = orig(p)
		return dropped
	}
	if err := c.Send(req); err != nil {
		t.Fatal(err)
	}
	if c.Dropped() != 1 || len(dropped) != 427 || !zeroed(dropped) {
		t.Fatalf("Dropped %d, the dropped copy %x", c.Dropped(), dropped)
	}
	if !bytes.Equal(req, fetchRequest()) {
		t.Fatal("Send changed the caller's request")
	}
}

// the channel holds 64 replies, so the 65th of 65 unread is dropped; under
// zeroing its 4 bytes are zeroes
func TestDroppedReplyIsCleared(t *testing.T) {
	if !secmem.CurrentPolicy().Zero {
		t.Skip("zeroing is off")
	}
	orig := dropReply
	t.Cleanup(func() { dropReply = orig })
	got := make(chan []byte, 1)
	dropReply = func(payload []byte) {
		orig(payload)
		got <- payload
	}
	cl, s := dialScripted(t, replyProvider(t, replySuites[0]))
	write(t, cl, s, 65)
	cells := make([]*wire.Cell, 65)
	for i := range cells {
		cells[i] = s.reply(t, uint64(i), "full")
	}
	s.send(t, -1, cells...)
	select {
	case b := <-got:
		if len(b) != 4 || !zeroed(b) {
			t.Fatalf("the dropped reply is %x", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no reply was dropped")
	}
}
