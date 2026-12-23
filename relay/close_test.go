package relay

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/wire"
)

// one hop of a circuit and the client side that matches it
func oneHop(t *testing.T, p jcrypto.CryptoProvider, link uint64) (*wire.Hop, *wire.Circuit) {
	t.Helper()
	key, err := secmem.New(p.KeySize())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Release)
	for i := range key.Bytes() {
		key.Bytes()[i] = byte(i + 1)
	}
	off := wire.Offsets{12345, 67890}
	hop, err := wire.NewHop(p, key, off, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hop.Close)
	circuit, err := wire.NewCircuit(p, []*secmem.Buffer{key}, []wire.Offsets{off}, []uint64{link})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(circuit.Close)
	return hop, circuit
}

// both ends of a link over a pipe
func linkPair(t *testing.T, p jcrypto.CryptoProvider) (dialled, accepted *link.Conn) {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan *link.Conn, 1)
	go func() {
		c, err := link.AcceptWithConfig(b, p, link.AcceptConfig{Local: link.Local{StaticPriv: nil, StaticPub: nil, Identity: nil}, AllowAnonymous: true})
		if err != nil {
			done <- nil
			return
		}
		done <- c
	}()
	dialled, err := link.Dial(a, p, nil, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if accepted = <-done; accepted == nil {
		t.Fatal("Accept failed")
	}
	t.Cleanup(func() {
		_ = dialled.Close()
		_ = accepted.Close()
	})
	confirmLink(t, dialled, accepted)
	return dialled, accepted
}

func confirmLink(t *testing.T, initiator, responder *link.Conn) {
	t.Helper()
	cell, err := wire.NewCell(wire.Header{Kind: wire.KindData}, make([]byte, wire.BodySize))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- initiator.WriteCell(cell) }()
	var got wire.Cell
	if err := responder.ReadCell(&got); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// a reply too long for a cell goes back as cover under its own number and is
// counted as dropped
func TestOversizedReplyLeavesAsCover(t *testing.T) {
	p := c25519.New()
	hop, client := oneHop(t, p, 5)
	pc, _, _ := pacedPipe(t, time.Hour, 4)
	r := &Relay{}
	c := &circuit{hop: hop, inbound: 5, bwd: pc}
	if err := r.reply(c, make([]byte, wire.CellSize)); err != nil {
		t.Fatalf("reply: %v", err)
	}
	if d := r.stats.Snapshot().Dropped; d != 1 {
		t.Fatalf("%d replies counted as dropped, want 1", d)
	}
	q := <-pc.queue
	h, _ := q.cell.Header()
	if n := client.ReplyNumber(h.Counter); n != 0 {
		t.Fatalf("the cover went back as reply %d, want 0", n)
	}
	if _, cover, err := client.OpenExit(q.cell, wire.Backward); err != nil || !cover {
		t.Fatalf("the reply in its place: cover %v, err %v", cover, err)
	}
}

// any other sealing failure closes the circuit rather than send a second cell
// under the same number; with the counter used up the cover reply fails too,
// so the circuit closes as well
func TestReplySealFailureClosesTheCircuit(t *testing.T) {
	p := c25519.New()
	hop, _ := oneHop(t, p, 5)
	pc, _, _ := pacedPipe(t, time.Hour, 4)
	r := &Relay{}
	for _, payload := range [][]byte{[]byte("reply"), nil} {
		c := &circuit{hop: hop, inbound: 5, bwd: pc, replies: 1 << 60}
		if err := r.reply(c, payload); !errors.Is(err, errBroken) {
			t.Fatalf("reply %q at the exhausted counter: %v, want the circuit closed", payload, err)
		}
	}
	if len(pc.queue) != 0 || r.stats.Snapshot().Dropped != 0 {
		t.Fatal("a reply left or was counted as dropped after its seal failed")
	}
}

// how long a write waits in these tests for a neighbour that does not read
const stall = 20 * time.Millisecond

// a forward cell the relay cannot write on ends the circuit, and the relay
// counts it with the circuits it closed; a link it closed itself is part of a
// teardown already under way and is not counted again
func TestFailedForwardWriteBreaksTheCircuit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		closer func(next, peer *link.Conn)
		broken bool
	}{
		{"the next node stopped reading", func(next, _ *link.Conn) { next.SetWriteTimeout(stall) }, true},
		{"this node closed the link", func(next, _ *link.Conn) { _ = next.Close() }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := c25519.New()
			priv, pub, err := p.GenerateEphemeral()
			if err != nil {
				t.Fatal(err)
			}
			defer priv.Release()
			r, err := New(Config{Provider: p, StaticPriv: priv, StaticPub: pub})
			if err != nil {
				t.Fatal(err)
			}
			hop, client := oneHop(t, p, 7)
			_, from := linkPair(t, p)
			next, peer := linkPair(t, p)
			tc.closer(next, peer)
			c := &circuit{hop: hop, in: from, next: next, nextID: 9, inbound: 7, done: make(chan struct{})}
			r.circuits[7] = c
			r.owners[from] = 7

			cell, err := client.Seal(0, []byte("onwards"))
			if err != nil {
				t.Fatal(err)
			}
			err = r.route(cell, from, netip.Addr{})
			if got := errors.Is(err, errBroken); got != tc.broken || err == nil {
				t.Fatalf("route: %v; counted as broken %v, want %v", err, got, tc.broken)
			}
		})
	}
}

// both ends of a link over loopback TCP, where a link closed here and one
// closed by the peer fail a write with different errors
func tcpLinkPair(t *testing.T, p jcrypto.CryptoProvider) (dialled, accepted *link.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan *link.Conn, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			done <- nil
			return
		}
		c, err := link.AcceptWithConfig(raw, p, link.AcceptConfig{Local: link.Local{StaticPriv: nil, StaticPub: nil, Identity: nil}, AllowAnonymous: true})
		if err != nil {
			_ = raw.Close()
			done <- nil
			return
		}
		done <- c
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	dialled, err = link.Dial(raw, p, nil, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if accepted = <-done; accepted == nil {
		t.Fatal("Accept failed")
	}
	t.Cleanup(func() {
		_ = dialled.Close()
		_ = accepted.Close()
	})
	confirmLink(t, dialled, accepted)
	return dialled, accepted
}

func countBroken(s *Stats) func() { return func() { s.add(&s.Broken) } }

// a paced link whose neighbour stops reading counts as a circuit the node
// closed; the pacer of a link that either side closed counts nothing, though no
// read here meets the end before its write does
func TestFailedPacedWriteBreaksTheCircuit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pair   func(*testing.T, jcrypto.CryptoProvider) (*link.Conn, *link.Conn)
		closer func(out, peer *link.Conn)
		broken uint64
	}{
		{"the neighbour stopped reading", linkPair, func(out, _ *link.Conn) { out.SetWriteTimeout(stall) }, 1},
		{"the neighbour closed the link", tcpLinkPair, func(_, peer *link.Conn) { _ = peer.Close() }, 0},
		{"this node closed the link", tcpLinkPair, func(out, _ *link.Conn) { _ = out.Close() }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := c25519.New()
			out, peer := tc.pair(t, p)
			tc.closer(out, peer)
			stats := &Stats{}
			pc := newPacer(out, 5*time.Millisecond, 4, stats, countBroken(stats))
			defer pc.close()
			select {
			case <-pc.done:
			case <-time.After(3 * time.Second):
				t.Fatal("the pacer kept writing on a closed link")
			}
			if b := stats.Snapshot().Broken; b != tc.broken {
				t.Fatalf("the pacer counted %d broken circuits, want %d", b, tc.broken)
			}
		})
	}
}

// a backward cell the relay cannot write towards the client ends the circuit,
// counted as broken
func TestFailedBackwardWriteBreaksTheCircuit(t *testing.T) {
	p := c25519.New()
	r := &Relay{}
	hop, _ := oneHop(t, p, 7)
	next, nextPeer := linkPair(t, p)
	in, _ := linkPair(t, p)
	in.SetWriteTimeout(stall)
	c := &circuit{hop: hop, in: in, next: next, inbound: 7, done: make(chan struct{})}
	go r.backward(c)

	cell, err := wire.NewCell(wire.Header{Kind: wire.KindData, Counter: 40}, make([]byte, wire.BodySize))
	if err != nil {
		t.Fatal(err)
	}
	if err := nextPeer.WriteCell(cell); err != nil {
		t.Fatalf("backward cell: %v", err)
	}
	select {
	case <-c.done:
	case <-time.After(3 * time.Second):
		t.Fatal("the relay kept the circuit after a failed write back")
	}
	if b := r.stats.Snapshot().Broken; b != 1 {
		t.Fatalf("%d broken circuits counted, want 1", b)
	}
}

// the exit's reply that cannot be written back ends the circuit the same way
func TestFailedReplyWriteBreaksTheCircuit(t *testing.T) {
	p := c25519.New()
	r := &Relay{}
	hop, _ := oneHop(t, p, 7)
	in, _ := linkPair(t, p)
	in.SetWriteTimeout(stall)
	c := &circuit{hop: hop, in: in, inbound: 7}
	if err := r.reply(c, nil); !errors.Is(err, errBroken) {
		t.Fatalf("reply to a previous node that does not read: %v, want the circuit counted as broken", err)
	}
}

// a pacer stopped on a failed write takes every later cell as dropped and
// never refuses one: a queue of 4 used to take cells 0-3 and refuse 4 and 5,
// and the caller counted that refusal as a second break, so now all 6 go to
// Dropped at once and close finds nothing left. The circuit counts once when
// the neighbour stopped reading and not at all when either side closed the link
func TestStoppedPacerTakesCellsAsDropped(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pair   func(*testing.T, jcrypto.CryptoProvider) (*link.Conn, *link.Conn)
		closer func(out, peer *link.Conn)
		broken uint64
	}{
		{"the neighbour stopped reading", linkPair, func(out, _ *link.Conn) { out.SetWriteTimeout(stall) }, 1},
		{"the neighbour closed the link", tcpLinkPair, func(_, peer *link.Conn) { _ = peer.Close() }, 0},
		{"this node closed the link", tcpLinkPair, func(out, _ *link.Conn) { _ = out.Close() }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := c25519.New()
			out, peer := tc.pair(t, p)
			tc.closer(out, peer)
			stats := &Stats{}
			pc := newPacer(out, 5*time.Millisecond, 4, stats, countBroken(stats))
			select {
			case <-pc.done:
			case <-time.After(3 * time.Second):
				t.Fatal("the pacer kept writing on a closed link")
			}
			const after = 6
			for i := range after {
				if !pc.push(dataCell(t, uint64(i)), true) {
					t.Fatalf("cell %d refused after the pacer stopped", i)
				}
			}
			pc.close()
			if s := stats.Snapshot(); s.Broken != tc.broken || s.Dropped != after || s.Forwarded != 0 {
				t.Errorf("broken %d, dropped %d, forwarded %d; want %d, %d and 0", s.Broken, s.Dropped, s.Forwarded, tc.broken, after)
			}
		})
	}
}

// the backward pacer whose client stopped reading counts the circuit; the 5
// cells that come back after it are dropped. Before, cells 40 and 41 filled the
// queue of 2, cell 42 was refused and backward counted a second break, and
// close dropped the 2 queued: broken 2, dropped 2. Now broken 1, dropped 5
func TestBackwardIntoAStoppedPacerCountsTheCircuitOnce(t *testing.T) {
	p := c25519.New()
	r := &Relay{cfg: Config{Period: 5 * time.Millisecond, QueueCells: 2}}
	hop, _ := oneHop(t, p, 7)
	next, nextPeer := tcpLinkPair(t, p)
	in, _ := linkPair(t, p)
	in.SetWriteTimeout(stall)
	c := &circuit{hop: hop, in: in, next: next, inbound: 7, done: make(chan struct{})}
	c.bwd = r.newPacer(c, in)
	select {
	case <-c.bwd.done:
	case <-time.After(3 * time.Second):
		t.Fatal("the pacer kept writing to a client that does not read")
	}
	go r.backward(c)

	const cells = 5
	for i := range uint64(cells) {
		if err := nextPeer.WriteCell(dataCell(t, 40+i)); err != nil {
			t.Fatalf("backward cell %d: %v", 40+i, err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for r.stats.Snapshot().Dropped < cells && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	_ = nextPeer.Close()
	select {
	case <-c.done:
	case <-time.After(3 * time.Second):
		t.Fatal("backward kept running after the next hop went away")
	}
	c.bwd.close()
	if s := r.stats.Snapshot(); s.Broken != 1 || s.Dropped != cells {
		t.Errorf("broken %d, dropped %d; want 1 and %d", s.Broken, s.Dropped, cells)
	}
}

// the clock queue or the delay stage counts the circuit when its write fails; a
// control cell from the next hop then breaks it again in backward, which finds
// the circuit already counted: 1 + 0, where two counters of their own would
// give 2 and a stage that counts nothing would leave the flag down
func TestStoppedSenderAndBadBackwardCellCountOnce(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cfg   Config
		start func(t *testing.T, r *Relay, c *circuit) (stopped chan struct{})
	}{
		{"clock queue", Config{Period: 5 * time.Millisecond, QueueCells: 2}, func(_ *testing.T, r *Relay, c *circuit) chan struct{} {
			c.bwd = r.newPacer(c, c.in)
			return c.bwd.done
		}},
		{"delay stage", Config{Delay: time.Nanosecond, QueueCells: 2}, func(t *testing.T, r *Relay, c *circuit) chan struct{} {
			c.bwdDelay = r.newDelayer(c, c.in, nil, c.writeBack)
			if !c.bwdDelay.push(dataCell(t, 39), true) {
				t.Fatal("the stage refused its first cell")
			}
			return c.bwdDelay.done
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := c25519.New()
			r := &Relay{cfg: tc.cfg}
			hop, _ := oneHop(t, p, 7)
			next, nextPeer := linkPair(t, p)
			in, _ := linkPair(t, p)
			in.SetWriteTimeout(stall)
			c := &circuit{hop: hop, in: in, next: next, inbound: 7, done: make(chan struct{})}
			stopped := tc.start(t, r, c)
			defer c.bwd.close()
			defer c.bwdDelay.close()
			select {
			case <-stopped:
			case <-time.After(3 * time.Second):
				t.Fatal("the node kept writing to a client that does not read")
			}
			if b := r.stats.Snapshot().Broken; b != 1 || !c.broken.Load() {
				t.Fatalf("after the failed write: broken %d, circuit marked %v; want 1 and true", b, c.broken.Load())
			}
			go r.backward(c)

			cell, err := wire.NewCell(wire.Header{Kind: wire.KindControl, Counter: 40}, make([]byte, wire.BodySize))
			if err != nil {
				t.Fatal(err)
			}
			if err := nextPeer.WriteCell(cell); err != nil {
				t.Fatalf("backward cell: %v", err)
			}
			select {
			case <-c.done:
			case <-time.After(3 * time.Second):
				t.Fatal("backward kept a circuit with a control cell in it")
			}
			if b := r.stats.Snapshot().Broken; b != 1 {
				t.Errorf("%d broken circuits counted, want 1", b)
			}
		})
	}
}

// cell 5 arrives where cell 0 is due and handle closes the circuit: counted
// here if nothing counted it before, 0 + 1, and not again if another part of
// the node had, 1 + 0
func TestHandleCountsABrokenCircuitOnce(t *testing.T) {
	for _, tc := range []struct {
		name    string
		counted bool
	}{
		{"a circuit not counted yet", false},
		{"a circuit already counted", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := c25519.New()
			s := serveRelay(t, Config{})
			setup, err := wire.BuildSetup(p, []wire.SetupHop{{StaticPub: s.pub, Link: 81}})
			if err != nil {
				t.Fatalf("BuildSetup: %v", err)
			}
			defer func() {
				for _, k := range setup.CellKeys {
					k.Release()
				}
			}()
			onwards, err := wire.NewCircuit(p, setup.CellKeys, setup.Offsets, []uint64{81})
			if err != nil {
				t.Fatalf("NewCircuit: %v", err)
			}
			defer onwards.Close()

			raw, err := net.Dial("tcp", s.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			conn, err := link.Dial(raw, p, s.pub, nil)
			if err != nil {
				t.Fatalf("link: %v", err)
			}
			defer conn.Close()
			if err := conn.WriteCell(setup.Cell); err != nil {
				t.Fatalf("setup: %v", err)
			}
			waitUntil(t, "circuit set up", 3*time.Second, func() bool {
				c := s.r.onlyCircuit()
				return c != nil && c.watched()
			})
			if tc.counted {
				s.r.broke(s.r.onlyCircuit())
			}

			early, err := onwards.Seal(5, []byte("out of turn"))
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			if err := conn.WriteCell(early); err != nil {
				t.Fatalf("cell out of turn: %v", err)
			}
			waitUntil(t, "circuit torn down", 3*time.Second, func() bool { return s.r.onlyCircuit() == nil })
			if b := s.r.stats.Snapshot().Broken; b != 1 {
				t.Errorf("%d broken circuits counted, want 1", b)
			}
		})
	}
}

// handle finds the circuit by its link: a clean flag counts 1 and raises it, a
// raised flag counts 0, and a link without a circuit still counts 1 so the
// break is not lost
func TestBrokeOnCountsACircuitOnce(t *testing.T) {
	for _, tc := range []struct {
		name    string
		owned   bool
		flagged bool
		want    uint64
	}{
		{"a circuit not counted yet", true, false, 1},
		{"a circuit already counted", true, true, 0},
		{"a link without a circuit", false, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lc := new(link.Conn)
			c := &circuit{}
			c.broken.Store(tc.flagged)
			r := &Relay{circuits: map[uint64]*circuit{}, owners: map[*link.Conn]uint64{}}
			if tc.owned {
				r.circuits[7] = c
				r.owners[lc] = 7
			}
			r.brokeOn(lc)
			if b := r.stats.Snapshot().Broken; b != tc.want {
				t.Errorf("%d broken circuits counted, want %d", b, tc.want)
			}
			if tc.owned && !c.broken.Load() {
				t.Error("the circuit is not marked as counted")
			}
		})
	}
}

// 16 parts of the node finding each of two circuits broken at once count 2,
// one per circuit, where a counter without the flag would give 16 x 2 = 32
func TestBrokeCountsEachCircuitOnce(t *testing.T) {
	r := &Relay{}
	a, b := &circuit{}, &circuit{}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			r.broke(a)
			r.broke(b)
		})
	}
	wg.Wait()
	if n := r.stats.Snapshot().Broken; n != 2 {
		t.Errorf("%d broken circuits counted, want 2", n)
	}
}
