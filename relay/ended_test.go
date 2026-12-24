package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/wire"
)

// the reader of a link learns first that the neighbour closed it, as in a node
// that serves; whichever part writes there before the circuit is released finds
// a circuit that ended, not one this node closed: 0 broken
func TestCircuitEndedByANeighbourIsNotBroken(t *testing.T) {
	p := c25519.New()
	ended := func(t *testing.T) *link.Conn {
		t.Helper()
		here, neighbour := tcpLinkPair(t, p)
		_ = neighbour.Close()
		var cell wire.Cell
		if err := here.ReadCell(&cell); err == nil {
			t.Fatal("a cell from a link the neighbour closed")
		}
		return here
	}
	stopped := func(t *testing.T, done chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("the node kept writing on a link that ended")
		}
	}
	for _, tc := range []struct {
		name    string
		write   func(t *testing.T, r *Relay)
		dropped uint64
	}{
		{"clock", func(t *testing.T, r *Relay) {
			r.cfg.Period = time.Millisecond
			pc := r.newPacer(&circuit{}, ended(t))
			defer pc.close()
			stopped(t, pc.done)
		}, 0},
		{"delay stage", func(t *testing.T, r *Relay) {
			r.cfg.Delay = time.Nanosecond
			c := &circuit{in: ended(t)}
			d := r.newDelayer(c, c.in, nil, c.writeBack)
			defer d.close()
			if !d.push(dataCell(t, 0), true) {
				t.Fatal("the stage refused its first cell")
			}
			stopped(t, d.done)
		}, 1},
		{"forward", func(t *testing.T, r *Relay) {
			hop, cl := oneHop(t, p, 7)
			_, from := linkPair(t, p)
			c := &circuit{hop: hop, in: from, next: ended(t), nextID: 9, inbound: 7}
			r.circuits, r.owners = map[uint64]*circuit{7: c}, map[*link.Conn]uint64{from: 7}
			cell, err := cl.Seal(0, []byte("onwards"))
			if err != nil {
				t.Fatal(err)
			}
			if err := r.route(cell, from, netip.Addr{}); !errors.Is(err, errFatal) || errors.Is(err, errBroken) {
				t.Fatalf("route = %v, want the end of the link", err)
			}
		}, 0},
		{"reply", func(t *testing.T, r *Relay) {
			hop, _ := oneHop(t, p, 7)
			if err := r.reply(&circuit{hop: hop, in: ended(t), inbound: 7}, nil); !errors.Is(err, errFatal) || errors.Is(err, errBroken) {
				t.Fatalf("reply = %v, want the end of the link", err)
			}
		}, 0},
		{"backward", func(t *testing.T, r *Relay) {
			hop, _ := oneHop(t, p, 7)
			next, nextPeer := linkPair(t, p)
			c := &circuit{hop: hop, in: ended(t), next: next, inbound: 7, done: make(chan struct{})}
			go r.backward(c)
			if err := nextPeer.WriteCell(dataCell(t, 40)); err != nil {
				t.Fatal(err)
			}
			stopped(t, c.done)
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Relay{}
			tc.write(t, r)
			if s := r.stats.Snapshot(); s.Broken != 0 || s.TimedOut != 0 || s.Dropped != tc.dropped {
				t.Fatalf("broken %d, timed out %d, dropped %d; want 0, 0 and %d", s.Broken, s.TimedOut, s.Dropped, tc.dropped)
			}
		})
	}
}

// circuits that end the usual way, on nodes that write every 200 us and so often
// meet the end of a link in a write before a read: no node counts any as broken.
// The exit lets every idle circuit go, 30 expired, or the client closes each of
// 100 after an answer
func TestChainsEndedByAnEndAreNotBroken(t *testing.T) {
	for _, tc := range []struct {
		name     string
		circuits int
		nodes    int
		idle     time.Duration
	}{
		{"the exit expires them", 30, 2, 50 * time.Millisecond},
		{"the client closes them", 100, 3, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes, chain := make([]*served, tc.nodes), make([]client.Node, tc.nodes)
			for i := range nodes {
				cfg := Config{Period: 200 * time.Microsecond, SourceLinkRate: -1, SourceSetupRate: -1, MaxLinksPerSource: -1,
					Deliver: func(_ uint64, payload []byte) []byte { return payload }}
				if i == tc.nodes-1 {
					cfg.IdleTimeout = tc.idle
				}
				nodes[i] = serveRelay(t, cfg)
				chain[i] = client.Node{Addr: nodes[i].addr, StaticPub: nodes[i].pub}
			}
			for range tc.circuits {
				cl, err := client.Dial(client.Config{Provider: c25519.New(), Chain: chain})
				if err != nil {
					t.Fatal(err)
				}
				if tc.idle > 0 {
					waitClosed(t, cl, 5*time.Second)
				} else {
					roundTrip(t, cl)
				}
				_ = cl.Close()
			}
			for i, s := range nodes {
				waitUntil(t, "links released", 5*time.Second, func() bool { return s.r.inboundLinks() == 0 })
				st := s.r.Stats().Snapshot()
				expired := uint64(0)
				if tc.idle > 0 && i == tc.nodes-1 {
					expired = uint64(tc.circuits)
				}
				if st.Broken != 0 || st.TimedOut != 0 || st.Expired != expired || st.SlowedFrames != 0 || st.RefusedNoCircuit != 0 {
					t.Errorf("node %d: broken %d, timed out %d, expired %d, slowed %d, refused %d; want 0, 0, %d, 0 and 0", i+1, st.Broken, st.TimedOut, st.Expired, st.SlowedFrames, st.RefusedNoCircuit, expired)
				}
			}
		})
	}
}

// a link between two nodes on which the frames of one direction change once
// it is told to
type noisyLink struct {
	net.Conn
	onWrite, onRead *atomic.Bool
}

func (c noisyLink) Write(b []byte) (int, error) {
	if c.onWrite.Load() {
		b = append([]byte{b[0] ^ 1}, b[1:]...)
	}
	return c.Conn.Write(b)
}

func (c noisyLink) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.onRead.Load() {
		b[0] ^= 1
	}
	return n, err
}

// the node that gets a frame it cannot open closes the circuit and counts it;
// to its neighbours the link just ended
func TestFrameThatDoesNotOpenBreaksTheCircuit(t *testing.T) {
	for _, tc := range []struct {
		name        string
		forward     bool
		entry, exit uint64
	}{
		{"forward", true, 0, 1},
		{"backward", false, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var onWrite, onRead atomic.Bool
			echo := func(_ uint64, payload []byte) []byte { return payload }
			exit := serveRelay(t, Config{Deliver: echo})
			entry := serveRelay(t, Config{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return noisyLink{conn, &onWrite, &onRead}, nil
			}})
			cl, err := client.Dial(client.Config{Provider: c25519.New(), Chain: []client.Node{
				{Addr: entry.addr, StaticPub: entry.pub}, {Addr: exit.addr, StaticPub: exit.pub},
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()
			roundTrip(t, cl)
			onWrite.Store(tc.forward)
			onRead.Store(!tc.forward)
			if err := cl.Send([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			waitClosed(t, cl, 3*time.Second)
			for _, s := range []*served{entry, exit} {
				waitUntil(t, "link released", 3*time.Second, func() bool { return s.r.inboundLinks() == 0 })
			}
			if a, b := entry.r.Stats().Snapshot().Broken, exit.r.Stats().Snapshot().Broken; a != tc.entry || b != tc.exit {
				t.Fatalf("broken at the entry %d and at the exit %d, want %d and %d", a, b, tc.entry, tc.exit)
			}
		})
	}
}

// a link that carries no circuit has none to break
func TestFrameThatDoesNotOpenBeforeASetupBreaksNothing(t *testing.T) {
	s := serveRelay(t, Config{})
	raw, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn, err := link.Dial(raw, c25519.New(), s.pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Write(make([]byte, conn.FrameSize())); err != nil {
		t.Fatal(err)
	}
	var cell wire.Cell
	if err := conn.ReadCell(&cell); err == nil {
		t.Fatal("the node answered a frame that does not open")
	}
	waitUntil(t, "link released", 3*time.Second, func() bool { return s.r.inboundLinks() == 0 })
	if st := s.r.Stats().Snapshot(); st.Broken != 0 {
		t.Fatalf("%d broken circuits on a link without one", st.Broken)
	}
}

// accepted links whose peer stops reading once stuck is set. A write then
// waits for its deadline or the close, whatever the system would still buffer
type stuckListener struct {
	net.Listener
	stuck *atomic.Bool
}

func (l stuckListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &stuckConn{Conn: conn, stuck: l.stuck, closed: make(chan struct{})}, nil
}

type stuckConn struct {
	net.Conn
	stuck    *atomic.Bool
	deadline atomic.Int64
	once     sync.Once
	closed   chan struct{}
}

func (c *stuckConn) SetWriteDeadline(t time.Time) error {
	var at int64
	if !t.IsZero() {
		at = t.UnixNano()
	}
	c.deadline.Store(at)
	return c.Conn.SetWriteDeadline(t)
}

func (c *stuckConn) Write(b []byte) (int, error) {
	if !c.stuck.Load() {
		return c.Conn.Write(b)
	}
	var expired <-chan time.Time
	if at := c.deadline.Load(); at != 0 {
		expired = time.After(time.Until(time.Unix(0, at)))
	}
	select {
	case <-expired:
		return 0, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *stuckConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// a client that stops reading: the write back runs into its deadline once and
// the reader of the same link, released by it, adds nothing. 1 timed out and
// 1 broken, whichever part of the node was writing
func TestStalledClientCountsOneDeadline(t *testing.T) {
	const limit = 100 * time.Millisecond
	for _, tc := range []struct {
		name   string
		cfg    Config
		onward bool
		cells  bool
	}{
		{"clock", Config{Period: time.Millisecond}, false, false},
		{"delay stage", Config{Delay: time.Millisecond}, false, true},
		{"reply", Config{}, false, true},
		{"backward", Config{}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := c25519.New()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			tc.cfg.WriteTimeout = limit
			var stuck atomic.Bool
			s := serveOn(t, p, tc.cfg, stuckListener{ln, &stuck})
			hops := []wire.SetupHop{{StaticPub: s.pub, Link: 81}}
			if tc.onward {
				exit := serveRelay(t, Config{WriteTimeout: 20 * time.Second})
				hops[0].NextAddr, hops[0].NextCircuit = exit.addr, 82
				hops = append(hops, wire.SetupHop{StaticPub: exit.pub, Link: 82})
			}
			setup, err := wire.BuildSetup(p, hops)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				for _, k := range setup.CellKeys {
					k.Release()
				}
			}()
			links := make([]uint64, len(hops))
			for i, h := range hops {
				links[i] = h.Link
			}
			onwards, err := wire.NewCircuit(p, setup.CellKeys, setup.Offsets, links)
			if err != nil {
				t.Fatal(err)
			}
			defer onwards.Close()

			raw, err := net.Dial("tcp", s.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			conn, err := link.Dial(raw, p, s.pub, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.WriteCell(setup.Cell); err != nil {
				t.Fatal(err)
			}
			waitUntil(t, "circuit set up", 3*time.Second, func() bool {
				c := s.r.onlyCircuit()
				return c != nil && c.watched()
			})
			c := s.r.onlyCircuit()
			stuck.Store(true)
			if tc.cells {
				cell, err := onwards.SealCover(0)
				if err != nil {
					t.Fatal(err)
				}
				if err := conn.WriteCell(cell); err != nil {
					t.Fatal(err)
				}
			}
			waitUntil(t, "circuit released", 20*time.Second, func() bool { return s.r.inboundLinks() == 0 })
			if st := s.r.Stats().Snapshot(); st.TimedOut != 1 || st.Broken != 1 || !c.broken.Load() {
				t.Fatalf("one stalled write counted %d deadlines and %d closed circuits, want 1 and 1", st.TimedOut, st.Broken)
			}
		})
	}
}

// a node short of locked memory at one of the KEM steps of its links
type exhausted struct {
	jcrypto.CryptoProvider
	at string
}

func (p *exhausted) GenerateKEM() (*secmem.Buffer, []byte, error) {
	if p.at == "GenerateKEM" {
		return nil, nil, secmem.ErrNotLocked
	}
	return p.CryptoProvider.GenerateKEM()
}

func (p *exhausted) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	if p.at == "Encapsulate" {
		return nil, nil, secmem.ErrNotLocked
	}
	return p.CryptoProvider.Encapsulate(pub)
}

func (p *exhausted) Decapsulate(priv *secmem.Buffer, ct []byte) (*secmem.Buffer, error) {
	if p.at == "Decapsulate" {
		return nil, secmem.ErrNotLocked
	}
	return p.CryptoProvider.Decapsulate(priv, ct)
}

type sentCounter struct {
	net.Conn
	n *atomic.Int64
}

func (c sentCounter) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.n.Add(int64(n))
	return n, err
}

// a handshake this node could not carry through is its own failure and says
// nothing about the neighbour, before it wrote to it or after; on the inbound
// side the setup never arrives, so nothing is dropped
func TestAHandshakeThisNodeFailsIsNotTheNeighboursFailure(t *testing.T) {
	for _, tc := range []struct {
		at      string
		inbound bool
		asked   bool
	}{
		{"GenerateKEM", false, false},
		{"Decapsulate", false, true},
		{"Encapsulate", true, false},
	} {
		t.Run(tc.at, func(t *testing.T) {
			exit := serveRelay(t, Config{})
			var sent atomic.Int64
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			s := serveOn(t, &exhausted{CryptoProvider: c25519.New(), at: tc.at}, Config{
				Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					return sentCounter{conn, &sent}, nil
				},
			}, ln)
			cl, err := client.Dial(client.Config{Provider: c25519.New(), Chain: []client.Node{
				{Addr: s.addr, StaticPub: s.pub}, {Addr: exit.addr, StaticPub: exit.pub},
			}})
			if tc.inbound {
				if err == nil {
					_ = cl.Close()
					t.Fatal("the client got a link from a node that could not answer")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				defer cl.Close()
				waitClosed(t, cl, 3*time.Second)
			}
			waitUntil(t, "link released", 3*time.Second, func() bool { return s.r.inboundLinks() == 0 })
			dropped := uint64(1)
			if tc.inbound {
				dropped = 0
			}
			st := s.r.Stats().Snapshot()
			if st.FailedLocal != 1 || st.FailedExtend != 0 || st.Dropped != dropped || st.TimedOut != 0 || st.Broken != 0 {
				t.Fatalf("failed here %d, at the next node %d, dropped %d, timed out %d, broken %d; want 1, 0, %d, 0, 0",
					st.FailedLocal, st.FailedExtend, st.Dropped, st.TimedOut, st.Broken, dropped)
			}
			if (sent.Load() > 0) != tc.asked {
				t.Fatalf("%d bytes went to the next node, want some %v", sent.Load(), tc.asked)
			}
		})
	}
}

// a neighbour that is not a node: its answer is its own failure
func TestAForeignAnswerIsTheNeighboursFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if raw, err := ln.Accept(); err == nil {
			go func() { _, _ = io.Copy(io.Discard, raw) }()
			_, _ = raw.Write(make([]byte, 1<<13))
		}
	}()
	s := serveRelay(t, Config{})
	cl, err := client.Dial(client.Config{Provider: c25519.New(), Chain: []client.Node{
		{Addr: s.addr, StaticPub: s.pub}, {Addr: ln.Addr().String(), StaticPub: agreementKey(t)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	waitClosed(t, cl, 3*time.Second)
	if st := s.r.Stats().Snapshot(); st.FailedExtend != 1 || st.FailedLocal != 0 {
		t.Fatalf("failed at the next node %d and here %d, want 1 and 0", st.FailedExtend, st.FailedLocal)
	}
}

func agreementKey(t *testing.T) []byte {
	t.Helper()
	priv, pub, err := c25519.New().GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	priv.Release()
	return pub
}

func TestNegativePeriodIsRefused(t *testing.T) {
	priv, pub, err := c25519.New().GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Release()
	if _, err := New(Config{Provider: c25519.New(), StaticPriv: priv, StaticPub: pub, Period: -time.Millisecond}); err == nil {
		t.Fatal("New took a period below zero")
	}
}
