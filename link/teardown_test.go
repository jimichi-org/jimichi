package link_test

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/internal/leaktest"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/wire"
)

// both ends of a link in one mode under fixed keys, each on a provider that
// counts for that end alone
type ends struct {
	size             int
	dialer, accepter *leaktest.Keys
	dial             link.DialConfig
	accept           link.AcceptConfig
}

func eachPattern(t *testing.T, run func(t *testing.T, e *ends)) {
	t.Helper()
	const addr = "relay-1:9000"
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		size, err := link.HandshakeSize(p, link.KEMDefault)
		if err != nil {
			t.Fatal(err)
		}
		for _, pattern := range []string{"nn", "nk", "kk"} {
			t.Run(pattern, func(t *testing.T) {
				leaktest.Goroutines(t)
				locked := leaktest.Locked(t)
				t.Cleanup(func() {
					if got := leaktest.Locked(t); got != locked {
						t.Errorf("%d KiB locked after the test, %d before", got, locked)
					}
				})
				e := &ends{size: size, dialer: leaktest.Track(p), accepter: leaktest.Track(p)}
				priv, pub := keyPair(t, p)
				e.accept = link.AcceptConfig{Local: link.Local{StaticPriv: priv, StaticPub: pub}, AllowAnonymous: true}
				switch pattern {
				case "nn":
					e.dial.Anonymous = true
				case "nk":
					e.dial.Peer.LinkPub = pub
				case "kk":
					ownPriv, ownPub := keyPair(t, p)
					e.dial.Local = &link.Local{StaticPriv: ownPriv, StaticPub: ownPub, Addr: addr}
					e.dial.Peer.LinkPub = pub
					e.accept.Peers = func(from string) (link.Peer, bool) { return link.Peer{LinkPub: ownPub}, from == addr }
				}
				run(t, e)
			})
		}
	})
}

func (e *ends) expect(t *testing.T, when string, want leaktest.Count) {
	t.Helper()
	e.dialer.Expect(t, when+", the initiator", want)
	e.accepter.Expect(t, when+", the responder", want)
}

type shaken struct {
	conn *link.Conn
	err  error
}

func (e *ends) start(a, b net.Conn) (dialled, accepted chan shaken) {
	dialled, accepted = make(chan shaken, 1), make(chan shaken, 1)
	go func() {
		c, err := link.DialWithConfig(a, e.dialer, e.dial)
		dialled <- shaken{c, err}
	}()
	go func() {
		c, err := link.AcceptWithConfig(b, e.accepter, e.accept)
		accepted <- shaken{c, err}
	}()
	return dialled, accepted
}

var errUnfinished = errors.New("the handshake did not end")

func await(ch <-chan shaken) shaken {
	select {
	case s := <-ch:
		return s
	case <-time.After(10 * time.Second):
		return shaken{err: errUnfinished}
	}
}

func finished(t *testing.T, what string, ch <-chan shaken) shaken {
	t.Helper()
	s := await(ch)
	if s.err == errUnfinished {
		t.Fatalf("%s: %v", what, s.err)
	}
	return s
}

// the handshake ends after n bytes of its two messages, wherever that falls:
// the far side goes away, this side closes its socket under the call, or the
// deadline runs out. Neither side keeps a key, and only the whole of both
// messages makes a link
func TestHandshakeCutAtEveryPhase(t *testing.T) {
	eachPattern(t, func(t *testing.T, e *ends) {
		ways := []struct {
			name string
			want error
			cut  func(a, b, farA, farB net.Conn)
		}{
			// a pipe names the end of the far side in one way for a read not begun,
			// in another for a read cut short and in a third for a write
			{"far side gone", nil, func(_, _, farA, farB net.Conn) { _, _ = farA.Close(), farB.Close() }},
			{"closed under the call", io.ErrClosedPipe, func(a, b, _, _ net.Conn) { _, _ = a.Close(), b.Close() }},
			{"deadline", os.ErrDeadlineExceeded, func(a, b, _, _ net.Conn) {
				_, _ = a.SetDeadline(time.Unix(1, 0)), b.SetDeadline(time.Unix(1, 0))
			}},
		}
		for _, way := range ways {
			for _, n := range []int{0, 2, 3, e.size / 2, e.size - 1, e.size, e.size + 1, 2*e.size - 1} {
				when := fmt.Sprintf("%s after %d of %d bytes", way.name, n, 2*e.size)
				a, farA := net.Pipe()
				farB, b := net.Pipe()
				dialled, accepted := e.start(a, b)
				first := min(n, e.size)
				if _, err := io.CopyN(farB, farA, int64(first)); err != nil {
					t.Fatalf("%s: first message: %v", when, err)
				}
				if _, err := io.CopyN(farA, farB, int64(n-first)); err != nil {
					t.Fatalf("%s: second message: %v", when, err)
				}
				way.cut(a, b, farA, farB)
				for side, ch := range map[string]chan shaken{"initiator": dialled, "responder": accepted} {
					s := finished(t, when+", the "+side, ch)
					if s.conn != nil || !errors.Is(s.err, link.ErrHandshake) {
						t.Fatalf("%s, the %s: link %v, error %v", when, side, s.conn != nil, s.err)
					}
					if way.want != nil && !errors.Is(s.err, way.want) {
						t.Fatalf("%s, the %s: %v, want %v", when, side, s.err, way.want)
					}
				}
				e.expect(t, when, leaktest.Count{})
				_, _ = farA.Close(), farB.Close()
			}
		}
		if d, a := e.dialer.Made(), e.accepter.Made(); d.Buffers == 0 || a.Buffers == 0 {
			t.Fatalf("no keys were made: %+v, %+v", d, a)
		}
	})
}

func (e *ends) connect(t *testing.T, ln net.Listener) (dialled, accepted *link.Conn) {
	t.Helper()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	d, r := e.start(a, b)
	i, s := finished(t, "initiator", d), finished(t, "responder", r)
	if i.err != nil || s.err != nil {
		t.Fatalf("handshake: %v, %v", i.err, s.err)
	}
	// the responder writes only after a frame of the initiator
	confirm := wire.NewPadding()
	cell, err := wire.NewCell(wire.Header{Kind: wire.KindData}, make([]byte, wire.BodySize))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*wire.Cell{confirm, cell} {
		if err := i.conn.WriteCell(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.conn.ReadCell(cell); err != nil {
		t.Fatal(err)
	}
	return i.conn, s.conn
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// writers, a reader and three Close calls meet on each end at once. Each call
// of Close, not only the first, returns with both ciphers of its end destroyed
func TestCloseUnderLoadDestroysTheCiphers(t *testing.T) {
	eachPattern(t, func(t *testing.T, e *ends) {
		rounds := 20
		// the race detector makes the ciphers of GOST tens of times slower
		if testing.Short() || e.dialer.Suite() == jcrypto.SuiteGOST {
			rounds = 5
		}
		ln := listen(t)
		for round := range rounds {
			i, r := e.connect(t, ln)
			e.expect(t, "a live link", leaktest.Count{Ciphers: 2})
			var wg sync.WaitGroup
			moving := make(chan struct{}, 2)
			for _, c := range []*link.Conn{i, r} {
				for range 4 {
					wg.Go(func() {
						cell, _ := wire.NewCell(wire.Header{Kind: wire.KindData}, make([]byte, wire.BodySize))
						for c.WriteCell(cell) == nil {
						}
					})
				}
				wg.Go(func() {
					var cell wire.Cell
					for n := 0; c.ReadCell(&cell) == nil; n++ {
						if n == round {
							moving <- struct{}{}
						}
					}
				})
			}
			for range 2 {
				select {
				case <-moving:
				case <-time.After(10 * time.Second):
					t.Fatal("no cells passed")
				}
			}
			for c, k := range map[*link.Conn]*leaktest.Keys{i: e.dialer, r: e.accepter} {
				for range 3 {
					wg.Go(func() {
						_ = c.Close()
						k.Expect(t, "as Close returned", leaktest.Count{})
					})
				}
			}
			wg.Wait()
		}
		if got, want := e.dialer.Made().Ciphers, 2*rounds; got < want {
			t.Fatalf("%d ciphers made in %d rounds, want at least %d", got, rounds, want)
		}
	})
}

// one static key serves links that come and go at the same time
func TestLinksComeAndGoOverOneKey(t *testing.T) {
	const at, each = 8, 3
	eachPattern(t, func(t *testing.T, e *ends) {
		var wg sync.WaitGroup
		for range at {
			wg.Go(func() {
				for range each {
					a, b := net.Pipe()
					d, r := e.start(a, b)
					i, s := await(d), await(r)
					if i.err != nil || s.err != nil {
						t.Errorf("handshake: %v, %v", i.err, s.err)
						_, _ = a.Close(), b.Close()
						return
					}
					_, _ = i.conn.Close(), s.conn.Close()
				}
			})
		}
		wg.Wait()
		e.expect(t, "after every link", leaktest.Count{})
	})
}
