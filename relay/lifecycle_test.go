package relay

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/internal/leaktest"
	"github.com/jimichi-org/jimichi/link"
)

// how long a teardown may take on a loaded machine; the limits of a relay under
// test are off or far above it unless the case is about them
const (
	teardownLimit = 20 * time.Second
	// the same for a thousand circuits at once
	crowdLimit = 3 * time.Minute
)

func onSuites(t *testing.T, run func(t *testing.T, p jcrypto.CryptoProvider)) {
	t.Helper()
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			p, err := suite.New(s)
			if err != nil {
				t.Fatal(err)
			}
			run(t, p)
		})
	}
}

// first in a test, so that it looks after every other cleanup
func expectLockedBack(t *testing.T) {
	t.Helper()
	before := leaktest.Locked(t)
	t.Cleanup(func() {
		if got := leaktest.Locked(t); got != before {
			t.Errorf("%d KiB locked after the test, %d before", got, before)
		}
	})
}

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// no limit ends anything before the test does
func unlimited(cfg Config) Config {
	cfg.HandshakeTimeout, cfg.SetupTimeout, cfg.WriteTimeout = -1, -1, -1
	cfg.IdleTimeout, cfg.CircuitLifetime = -1, -1
	cfg.MaxHandshakes, cfg.MaxHandshakesPerSource = -1, -1
	cfg.MaxLinks, cfg.MaxLinksPerSource = -1, -1
	cfg.SourceLinkRate, cfg.SourceSetupRate = -1, -1
	return cfg
}

func patient(r *Relay) { r.onward = time.Hour }

func (s *served) node() client.Node { return client.Node{Addr: s.addr, StaticPub: s.pub} }

// circuits, links and handshakes the relay has on its books
func (r *Relay) books() [6]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return [6]int{len(r.circuits), len(r.owners), len(r.conns), r.inbound, r.arriving, r.handshaking}
}

func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	awaitOn(t, what, done)
}

func awaitOn(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(teardownLimit):
		t.Fatalf("%s: not within %v", what, teardownLimit)
	}
}

// once armed its writes go where nobody reads, under the same deadlines
type stallingConn struct {
	net.Conn
	hole, far net.Conn
	armed     atomic.Bool
	once      sync.Once
	stalled   chan struct{}
}

func newStalling(c net.Conn) *stallingConn {
	s := &stallingConn{Conn: c, stalled: make(chan struct{})}
	s.hole, s.far = net.Pipe()
	return s
}

func (s *stallingConn) Write(b []byte) (int, error) {
	if !s.armed.Load() {
		return s.Conn.Write(b)
	}
	s.once.Do(func() { close(s.stalled) })
	return s.hole.Write(b)
}

func (s *stallingConn) SetDeadline(d time.Time) error {
	_ = s.hole.SetDeadline(d)
	return s.Conn.SetDeadline(d)
}

func (s *stallingConn) SetWriteDeadline(d time.Time) error {
	_ = s.hole.SetWriteDeadline(d)
	return s.Conn.SetWriteDeadline(d)
}

func (s *stallingConn) Close() error {
	_, _ = s.hole.Close(), s.far.Close()
	return s.Conn.Close()
}

type stallingListener struct {
	net.Listener
	conns chan *stallingConn
}

func (l stallingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	s := newStalling(c)
	l.conns <- s
	return s, nil
}

// one phase of a relay's work: reach starts the relay on serve and brings it
// there, and what it returns is how the other side goes away
type phase struct {
	name  string
	reach func(t *testing.T, p jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) (leave func())
}

func dialOver(t *testing.T, p jcrypto.CryptoProvider, nodes ...client.Node) *client.Client {
	t.Helper()
	cl, err := client.Dial(client.Config{Provider: p, Chain: nodes})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	return cl
}

// every relay of a test but the one it looks at
func helper(t *testing.T, p jcrypto.CryptoProvider, cfg Config) *served {
	t.Helper()
	return serveOn(t, p, unlimited(cfg), listenLoopback(t), patient)
}

func hangUp(cl *client.Client) func() { return func() { _ = cl.Close() } }

// sends until the circuit ends
func keepSending(t *testing.T, cl *client.Client) {
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = cl.Close(); wg.Wait() })
	wg.Go(func() {
		for cl.Send([]byte("ping")) == nil {
			time.Sleep(time.Millisecond)
		}
	})
	wg.Go(func() {
		for range cl.Replies() {
		}
	})
}

var phases = []phase{
	{"no link", func(t *testing.T, _ jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) func() {
		s := serve(Config{}, listenLoopback(t))
		waitUntil(t, "serving", teardownLimit, s.r.Serving)
		return func() {}
	}},
	{"a connection that says nothing", func(t *testing.T, _ jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) func() {
		s := serve(Config{}, listenLoopback(t))
		raw := dialFrom(t, s, "127.0.0.1")
		waitUntil(t, "the connection taken", teardownLimit, func() bool { return s.r.inboundLinks() == 1 })
		return func() { _ = raw.Close() }
	}},
	{"half of the first message", func(t *testing.T, p jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) func() {
		s := serve(Config{}, listenLoopback(t))
		raw := dialFrom(t, s, "127.0.0.1")
		_, size := HelloFormat(p, link.KEMDefault)
		if _, err := raw.Write(s.pub[:1]); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Write(make([]byte, size/2-1)); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, "the connection taken", teardownLimit, func() bool { return s.r.inboundLinks() == 1 })
		return func() { _ = raw.Close() }
	}},
	{"a link without a circuit", func(t *testing.T, p jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) func() {
		s := serve(Config{}, listenLoopback(t))
		lc, err := link.Dial(dialFrom(t, s, "127.0.0.1"), p, s.pub, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = lc.Close() })
		waitUntil(t, "the handshake done", teardownLimit, func() bool { b := s.r.books(); return b[3] == 1 && b[4] == 0 })
		return func() { _ = lc.Close() }
	}},
	{"dialling the next hop", func(t *testing.T, p jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) func() {
		dialling := make(chan struct{})
		s := serve(Config{Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			close(dialling)
			<-ctx.Done()
			return nil, ctx.Err()
		}}, listenLoopback(t))
		exit := helper(t, p, Config{})
		cl := dialOver(t, p, s.node(), exit.node())
		awaitOn(t, "the dial", dialling)
		return hangUp(cl)
	}},
	{"a handshake with the next hop", func(t *testing.T, p jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) func() {
		s := serve(Config{}, listenLoopback(t))
		silent := listenLoopback(t)
		_, size := HelloFormat(p, link.KEMDefault)
		started, accepted := make(chan struct{}), make(chan net.Conn, 1)
		var wg sync.WaitGroup
		wg.Go(func() {
			defer close(accepted)
			raw, err := silent.Accept()
			if err != nil {
				return
			}
			defer raw.Close()
			accepted <- raw
			buf := make([]byte, size)
			for n := 0; n < size; {
				k, err := raw.Read(buf)
				if err != nil {
					return
				}
				n += k
			}
			close(started)
			for {
				if _, err := raw.Read(buf); err != nil {
					return
				}
			}
		})
		// closed from here as well: a relay that keeps this link must fail the test,
		// not hang it
		t.Cleanup(func() {
			_ = silent.Close()
			if raw, ok := <-accepted; ok {
				_ = raw.Close()
			}
			wg.Wait()
		})
		cl := dialOver(t, p, s.node(), client.Node{Addr: silent.Addr().String(), StaticPub: s.pub})
		awaitOn(t, "the first message at the next hop", started)
		return hangUp(cl)
	}},
	{"a circuit at the exit", func(t *testing.T, p jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) func() {
		s := serve(Config{Deliver: echo}, listenLoopback(t))
		entry := helper(t, p, Config{})
		cl := dialOver(t, p, entry.node(), s.node())
		roundTrip(t, cl)
		return hangUp(cl)
	}},
	{"a circuit in the middle", func(t *testing.T, p jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) func() {
		s := serve(Config{}, listenLoopback(t))
		entry, exit := helper(t, p, Config{}), helper(t, p, Config{Deliver: echo})
		cl := dialOver(t, p, entry.node(), s.node(), exit.node())
		roundTrip(t, cl)
		return hangUp(cl)
	}},
	{"cells under way through the delay and the clock", func(t *testing.T, p jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) func() {
		s := serve(Config{Period: 2 * time.Millisecond, Delay: 2 * time.Millisecond, QueueCells: MaxQueueCells}, listenLoopback(t))
		exit := helper(t, p, Config{Deliver: echo})
		cl := dialOver(t, p, s.node(), exit.node())
		keepSending(t, cl)
		waitUntil(t, "cells both ways", teardownLimit, func() bool { return s.r.stats.Snapshot().Delayed > 20 })
		return hangUp(cl)
	}},
	// a clock left running would write its first frame up to an hour later
	{"a cell waiting for the clock", func(t *testing.T, p jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) func() {
		s := serve(Config{Period: time.Hour}, listenLoopback(t))
		exit := helper(t, p, Config{Deliver: echo})
		cl := dialOver(t, p, s.node(), exit.node())
		if err := cl.Send([]byte("waits")); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, "the setup and the cell", teardownLimit, func() bool { return s.r.stats.Snapshot().Accepted == 2 })
		return hangUp(cl)
	}},
	{"a write to a next hop that stopped reading", func(t *testing.T, p jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) func() {
		out := make(chan *stallingConn, 1)
		s := serve(Config{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := new(net.Dialer).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			c := newStalling(raw)
			out <- c
			return c, nil
		}}, listenLoopback(t))
		exit := helper(t, p, Config{Deliver: echo})
		cl := dialOver(t, p, s.node(), exit.node())
		roundTrip(t, cl)
		c := <-out
		c.armed.Store(true)
		if err := cl.Send([]byte("stalls")); err != nil {
			t.Fatal(err)
		}
		awaitOn(t, "the stalled write", c.stalled)
		return hangUp(cl)
	}},
	{"a write to a client that stopped reading", func(t *testing.T, p jcrypto.CryptoProvider, serve func(Config, net.Listener) *served) func() {
		ln := stallingListener{listenLoopback(t), make(chan *stallingConn, 1)}
		s := serve(Config{}, ln)
		exit := helper(t, p, Config{Deliver: echo})
		cl := dialOver(t, p, s.node(), exit.node())
		roundTrip(t, cl)
		c := <-ln.conns
		c.armed.Store(true)
		if err := cl.Send([]byte("stalls")); err != nil {
			t.Fatal(err)
		}
		awaitOn(t, "the stalled write", c.stalled)
		return hangUp(cl)
	}},
}

// nothing but Close ends a phase here: every limit is off and the wait for the
// next hop is an hour. As each of three Close calls returns the relay holds no
// key but the static one, which is its owner's, and has nothing on its books
func TestCloseInEveryPhase(t *testing.T) {
	onSuites(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, ph := range phases {
			t.Run(ph.name, func(t *testing.T) {
				leaktest.Goroutines(t)
				expectLockedBack(t)
				keys := leaktest.Track(p)
				var s *served
				ph.reach(t, p, func(cfg Config, ln net.Listener) *served {
					s = serveOn(t, keys, unlimited(cfg), ln, patient)
					return s
				})
				var closers sync.WaitGroup
				for range 3 {
					closers.Go(func() {
						s.r.Close()
						keys.Expect(t, "as Close returned", leaktest.Count{Buffers: 1})
						if b := s.r.books(); b != [6]int{} {
							t.Errorf("circuits, owners, connections, links and handshakes left: %v", b)
						}
					})
				}
				within(t, "the three Close calls", closers.Wait)
			})
		}
	})
}

// the other side goes away instead, and the relay serves on: it gives back the
// same without Close, at once or when the limit on a silent neighbour runs out
func TestPeerLeavesInEveryPhase(t *testing.T) {
	onSuites(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, ph := range phases {
			t.Run(ph.name, func(t *testing.T) {
				leaktest.Goroutines(t)
				expectLockedBack(t)
				keys := leaktest.Track(p)
				var s *served
				leave := ph.reach(t, p, func(cfg Config, ln net.Listener) *served {
					cfg = unlimited(cfg)
					cfg.WriteTimeout = time.Second
					s = serveOn(t, keys, cfg, ln, func(r *Relay) { r.onward = time.Second })
					return s
				})
				within(t, "the other side leaving", leave)
				waitUntil(t, "an empty relay", teardownLimit, func() bool {
					return s.r.books() == [6]int{} && keys.Held() == leaktest.Count{Buffers: 1}
				})
				if !s.r.Serving() {
					t.Error("the relay stopped serving")
				}
			})
		}
	})
}

// a message handed to Deliver holds every Close until Deliver is back, and the
// keys of its circuit with it
func TestCloseWaitsForDeliver(t *testing.T) {
	onSuites(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		leaktest.Goroutines(t)
		expectLockedBack(t)
		keys := leaktest.Track(p)
		inside, finish := make(chan struct{}), make(chan struct{})
		s := serveOn(t, keys, unlimited(Config{Deliver: func(_ uint64, payload []byte) []byte {
			close(inside)
			<-finish
			return payload
		}}), listenLoopback(t), patient)
		let := sync.OnceFunc(func() { close(finish) })
		t.Cleanup(let)
		cl := dialOver(t, p, s.node())
		if err := cl.Send([]byte("held")); err != nil {
			t.Fatal(err)
		}
		awaitOn(t, "Deliver", inside)

		first, second := make(chan struct{}), make(chan struct{})
		go func() { s.r.Close(); close(first) }()
		waitUntil(t, "the relay closing", teardownLimit, s.r.isClosed)
		go func() { s.r.Close(); close(second) }()
		select {
		case <-first:
			t.Fatal("Close returned while Deliver ran")
		case <-second:
			t.Fatal("a second Close returned while Deliver ran")
		case <-time.After(50 * time.Millisecond):
		}
		// one key on the link in each direction and the hop key
		keys.Expect(t, "while Deliver runs", leaktest.Count{Buffers: 1, Ciphers: 3})
		let()
		awaitOn(t, "Close", first)
		awaitOn(t, "the second Close", second)
		keys.Expect(t, "as Close returned", leaktest.Count{Buffers: 1})
	})
}

// a node that stops and starts again under the same keys, on two listeners at
// once, with the clients gone before the stop in even rounds and cut off by it
// in odd ones
func TestStopAndStartUnderTheSameKeys(t *testing.T) {
	onSuites(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		leaktest.Goroutines(t)
		expectLockedBack(t)
		keys := leaktest.Track(p)
		priv, pub, err := keys.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(priv.Release)
		onion, onionPub, err := keys.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		ring, err := NewOnionRing(keys, onion, onionPub, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ring.Close)
		own := leaktest.Count{Buffers: 2}

		for round := range 10 {
			cfg := unlimited(Config{AllowAnonymous: true, Provider: keys, StaticPriv: priv, StaticPub: pub, Onion: ring, Deliver: echo})
			r, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			lns := []net.Listener{listenLoopback(t), listenLoopback(t)}
			served := make(chan error, len(lns))
			for _, ln := range lns {
				go func() { served <- r.Serve(ln) }()
			}
			var clients []*client.Client
			for _, ln := range lns {
				cl := dialOver(t, p, client.Node{Addr: ln.Addr().String(), StaticPub: onionPub, LinkPub: pub})
				roundTrip(t, cl)
				clients = append(clients, cl)
			}
			keys.Expect(t, "with two circuits", leaktest.Count{Buffers: 2, Ciphers: 2 * 3})
			if round%2 == 0 {
				for _, cl := range clients {
					_ = cl.Close()
				}
			}
			within(t, "Close", r.Close)
			within(t, "a second Close", r.Close)
			keys.Expect(t, fmt.Sprintf("after stop %d", round), own)
			for _, ln := range lns {
				_ = ln.Close()
				select {
				case err := <-served:
					if err != nil {
						t.Fatalf("Serve of a closed relay: %v", err)
					}
				case <-time.After(teardownLimit):
					t.Fatal("Serve did not return")
				}
			}
			if r.Serving() {
				t.Fatal("a stopped relay says it serves")
			}
		}
	})
}

func TestOpenCircuits(t *testing.T) {
	onSuites(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		entry, exit := helper(t, p, Config{}), helper(t, p, Config{Deliver: echo})
		var circuits []*client.Client
		for want := 1; want <= 3; want++ {
			cl := dialOver(t, p, entry.node(), exit.node())
			roundTrip(t, cl)
			circuits = append(circuits, cl)
			if a, b := entry.r.OpenCircuits(), exit.r.OpenCircuits(); a != want || b != want {
				t.Fatalf("%d circuits at the entry and %d at the exit, want %d", a, b, want)
			}
		}
		for left := 2; left >= 0; left-- {
			_ = circuits[left].Close()
			waitUntil(t, "a closed circuit gone from both nodes", teardownLimit, func() bool {
				return entry.r.OpenCircuits() == left && exit.r.OpenCircuits() == left
			})
		}
	})
}

// a closed relay that is served again turns the first connection away and
// returns, and makes no key for it
func TestServeAfterClose(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	keys := leaktest.Track(p)
	s := serveOn(t, keys, Config{}, listenLoopback(t))
	s.r.Close()
	made := keys.Made()
	ln := listenLoopback(t)
	served := make(chan error, 1)
	go func() { served <- s.r.Serve(ln) }()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(teardownLimit):
		t.Fatal("a closed relay kept serving")
	}
	_ = raw.SetReadDeadline(time.Now().Add(teardownLimit))
	if n, err := raw.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("the connection was answered: %d bytes, %v", n, err)
	}
	if got := keys.Made(); got != made {
		t.Fatalf("keys made after Close: %+v, %+v before", got, made)
	}
}

// the circuit that leaves this relay under the identifier next: its identifier
// on the way in and the link it leaves by
func (r *Relay) leavingAs(next uint64) (id uint64, out net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, c := range r.circuits {
		if !c.isExit && c.nextID == next {
			return id, c.nextRaw
		}
	}
	return 0, nil
}

// skips where the limit on locked memory has no room for the keys of n clients,
// three pages each; the rest is for handshakes under way. CI raises the limit
// and must not lose the test
func needLockedMemory(t *testing.T, n int) {
	t.Helper()
	const spare = 1024
	need := uint64((3*n + spare) * os.Getpagesize())
	budget, err := secmem.MemlockBudget()
	if err != nil || budget >= need {
		return
	}
	report := t.Skipf
	if os.Getenv("CI") != "" {
		report = t.Fatalf
	}
	report("%d circuits need RLIMIT_MEMLOCK of %d bytes, it is %d", n, need, budget)
}

func echoes(cl *client.Client, body string) error {
	if err := cl.Send([]byte(body)); err != nil {
		return err
	}
	select {
	case got, open := <-cl.Replies():
		if !open {
			return client.ErrCircuitClosed
		}
		if string(got) != body {
			return fmt.Errorf("reply %q to %q", got, body)
		}
		return nil
	case <-time.After(teardownLimit):
		return fmt.Errorf("no reply to %q", body)
	}
}

// many circuits live at once over three relays, then most of them end in a
// random order and in a random way: the client closes, once or from two sides,
// its socket goes, or a link between two relays goes. Which ones is settled
// before the first ends: the rest still answer, every relay counts exactly
// those, and three Close calls end them
func TestManyCircuitsTornDownAtRandom(t *testing.T) {
	onSuites(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := 1000
		if p.Suite() == jcrypto.SuiteGOST {
			n = 100
		}
		// three connections a circuit: ten runs in a row would use up the ports of
		// a desktop system, which keeps a closed one for minutes
		if testing.Short() || runtime.GOOS != "linux" {
			n /= 10
		}
		needLockedMemory(t, n)
		leaktest.Goroutines(t)
		expectLockedBack(t)
		seed := uint64(time.Now().UnixNano())
		rnd := rand.New(rand.NewPCG(seed, 53))
		t.Logf("%d circuits, seed %d", n, seed)

		// the identifier of each circuit at the exit, by the message it carried
		var exits sync.Map
		nodes := make([]*served, 3)
		keys := make([]*leaktest.Keys, 3)
		for i, cfg := range []Config{{}, {}, {Deliver: func(id uint64, payload []byte) []byte {
			exits.LoadOrStore(string(payload), id)
			return payload
		}}} {
			keys[i] = leaktest.Track(p)
			nodes[i] = serveOn(t, keys[i], unlimited(cfg), listenLoopback(t), patient)
		}
		mine := leaktest.Track(p)

		type held struct {
			cl  *client.Client
			raw net.Conn
			// from the entry to the middle and from the middle to the exit
			links [2]net.Conn
		}
		circuits := make([]held, n)
		each := func(workers int, f func(i int)) {
			var wg sync.WaitGroup
			var next atomic.Int64
			for range workers {
				wg.Go(func() {
					for i := int(next.Add(1)) - 1; i < n; i = int(next.Add(1)) - 1 {
						f(i)
					}
				})
			}
			wg.Wait()
		}
		t.Cleanup(func() {
			for _, c := range circuits {
				if c.cl != nil {
					_ = c.cl.Close()
				}
			}
		})
		each(16, func(i int) {
			cl, err := client.Dial(client.Config{
				Provider: mine, Chain: []client.Node{nodes[0].node(), nodes[1].node(), nodes[2].node()},
				Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					raw, err := new(net.Dialer).DialContext(ctx, network, addr)
					circuits[i].raw = raw
					return raw, err
				},
				DialTimeout: time.Minute, HandshakeTimeout: time.Minute,
			})
			if err != nil {
				t.Errorf("circuit %d: %v", i, err)
				return
			}
			circuits[i].cl = cl
			body := fmt.Sprintf("circuit %d", i)
			if err := echoes(cl, body); err != nil {
				t.Errorf("circuit %d: %v", i, err)
				return
			}
			exit, _ := exits.Load(body)
			middle, toExit := nodes[1].r.leavingAs(exit.(uint64))
			_, toMiddle := nodes[0].r.leavingAs(middle)
			if toExit == nil || toMiddle == nil {
				t.Errorf("circuit %d: no link of it at the entry or the middle", i)
				return
			}
			circuits[i].links = [2]net.Conn{toMiddle, toExit}
		})
		if t.Failed() {
			t.FailNow()
		}
		// a link is two ciphers at each end and a hop one: the entry and the
		// middle hold two links and a hop, 5, the exit a link and a hop, 3, the
		// client a link and three hops, 5, and the three cell keys
		for i, c := range []int{5, 5, 3} {
			keys[i].Expect(t, fmt.Sprintf("node %d with every circuit up", i+1), leaktest.Count{Buffers: 1, Ciphers: c * n})
		}
		mine.Expect(t, "the clients with every circuit up", leaktest.Count{Buffers: 3 * n, Ciphers: 5 * n})

		const cutFirst, cutSecond, spared = 3, 4, 6
		type blow struct{ at, way int }
		blows, ends := make([]blow, n), make([]bool, n)
		order := rnd.Perm(n)
		for k, i := range order {
			b := blow{at: i, way: rnd.IntN(spared + 2)}
			// a link may be cut under a circuit that is ending in another way too
			if b.way == cutFirst || b.way == cutSecond {
				b.at = rnd.IntN(n)
			}
			// whatever the draw, one circuit ends and one stays
			switch {
			case k == 1:
				b = blow{at: i}
			case b.at == order[0]:
				b.way = spared
			}
			if b.way < spared {
				ends[b.at] = true
			}
			blows[k] = b
		}
		live := 0
		for _, ended := range ends {
			if !ended {
				live++
			}
		}
		each(32, func(k int) {
			c := circuits[blows[k].at]
			switch blows[k].way {
			case 0:
				_ = c.cl.Close()
			case 1:
				var wg sync.WaitGroup
				wg.Go(func() { _ = c.cl.Close() })
				wg.Go(func() { _ = c.cl.Close() })
				wg.Wait()
			case 2:
				_ = c.raw.Close()
			case cutFirst:
				_ = c.links[0].Close()
			case cutSecond:
				_ = c.links[1].Close()
			case 5:
				go func() { _ = c.cl.SendCover() }()
				_ = c.cl.Close()
			default:
				_ = c.cl.SendCover()
			}
		})
		// nothing is sent while waiting: a cell that runs into a cut link would
		// end a circuit whose break the relays never passed back
		limit := time.After(crowdLimit)
		for i, c := range circuits {
			for open := ends[i]; open; {
				select {
				case _, open = <-c.cl.Replies():
				case <-limit:
					t.Fatalf("circuit %d ended and its client was not told within %v", i, crowdLimit)
				}
			}
			if ends[i] && c.cl.SendCover() == nil {
				t.Errorf("circuit %d ended and its client took a cell", i)
			}
		}
		for i, c := range []int{5, 5, 3} {
			want := leaktest.Count{Buffers: 1, Ciphers: c * live}
			waitUntil(t, fmt.Sprintf("node %d down to %d circuits and their keys", i+1, live), crowdLimit, func() bool {
				return nodes[i].r.books()[0] == live && keys[i].Held() == want
			})
		}
		each(16, func(i int) {
			if ends[i] {
				return
			}
			if err := echoes(circuits[i].cl, fmt.Sprintf("still circuit %d", i)); err != nil {
				t.Errorf("circuit %d after the others ended: %v", i, err)
			}
		})

		var wg sync.WaitGroup
		for _, i := range rnd.Perm(3) {
			wg.Go(func() {
				nodes[i].r.Close()
				keys[i].Expect(t, fmt.Sprintf("node %d as Close returned", i+1), leaktest.Count{Buffers: 1})
				if b := nodes[i].r.books(); b != [6]int{} {
					t.Errorf("node %d: circuits, owners, connections, links and handshakes left: %v", i+1, b)
				}
			})
		}
		within(t, "the three Close calls", wg.Wait)
		each(16, func(i int) { _ = circuits[i].cl.Close() })
		mine.Expect(t, "every client closed", leaktest.Count{})
	})
}
