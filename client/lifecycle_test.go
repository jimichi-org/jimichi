package client_test

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/internal/leaktest"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/relay"
)

const teardownLimit = 20 * time.Second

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
func expectNothingLeft(t *testing.T) {
	t.Helper()
	leaktest.Goroutines(t)
	before := leaktest.Locked(t)
	t.Cleanup(func() {
		if got := leaktest.Locked(t); got != before {
			t.Errorf("%d KiB locked after the test, %d before", got, before)
		}
	})
}

func startRelay(t *testing.T, p jcrypto.CryptoProvider, deliver relay.Deliver) client.Node {
	t.Helper()
	priv, pub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(priv.Release)
	r, err := relay.New(relay.Config{
		AllowAnonymous: true, Provider: p, StaticPriv: priv, StaticPub: pub, Deliver: deliver,
		HandshakeTimeout: -1, WriteTimeout: -1, MaxHandshakes: -1, MaxHandshakesPerSource: -1,
		MaxLinks: -1, MaxLinksPerSource: -1, SourceLinkRate: -1, SourceSetupRate: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = r.Serve(ln) }()
	t.Cleanup(func() {
		r.Close()
		_ = ln.Close()
	})
	return client.Node{Addr: ln.Addr().String(), StaticPub: pub}
}

func echoChain(t *testing.T, p jcrypto.CryptoProvider) []client.Node {
	t.Helper()
	return []client.Node{startRelay(t, p, nil), startRelay(t, p, nil), startRelay(t, p, func(_ uint64, b []byte) []byte { return b })}
}

var errScripted = errors.New("scripted failure")

// a connection that fails one chosen call and, once armed, holds every write
// until it is closed
type scriptedConn struct {
	net.Conn
	failWrite, failDeadline int32
	writes, deadlines       atomic.Int32
	armed                   atomic.Bool
	stall, end              sync.Once
	stalled, closed         chan struct{}
	// called once the deadline of the handshake is lifted, the last call of a dial
	lifted func()
}

func (c *scriptedConn) Write(b []byte) (int, error) {
	if c.writes.Add(1) == c.failWrite {
		return 0, errScripted
	}
	if c.armed.Load() {
		c.stall.Do(func() { close(c.stalled) })
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func (c *scriptedConn) SetDeadline(d time.Time) error {
	if c.deadlines.Add(1) == c.failDeadline {
		return errScripted
	}
	err := c.Conn.SetDeadline(d)
	if d.IsZero() && c.lifted != nil {
		c.lifted()
	}
	return err
}

func (c *scriptedConn) Close() error {
	c.end.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *scriptedConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// dials as usual and hands the connection over under the script
func scriptedDial(got **scriptedConn, failWrite, failDeadline int32) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := new(net.Dialer).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		*got = &scriptedConn{Conn: raw, failWrite: failWrite, failDeadline: failDeadline, stalled: make(chan struct{}), closed: make(chan struct{})}
		return *got, nil
	}
}

// an entry that takes one connection, reads n bytes, writes back and hangs up;
// with a negative n it holds the connection in silence
func scriptedEntry(t *testing.T, p jcrypto.CryptoProvider, n int, answer []byte) client.Node {
	t.Helper()
	priv, pub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	priv.Release()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		if n < 0 {
			_, _ = io.Copy(io.Discard, raw)
			return
		}
		_, _ = io.CopyN(io.Discard, raw, int64(n))
		_, _ = raw.Write(answer)
	})
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	return client.Node{Addr: ln.Addr().String(), StaticPub: pub}
}

// Dial gives up in each phase of building a circuit: it returns an error, its
// connection is closed and no key of the circuit is left
func TestDialCutAtEveryPhase(t *testing.T) {
	onSuites(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		size, err := link.HandshakeSize(p, link.KEMDefault)
		if err != nil {
			t.Fatal(err)
		}
		second := scriptedEntry(t, p, 0, nil)
		for _, tc := range []struct {
			name  string
			entry func(t *testing.T) client.Node
			// the call of the client's own connection that fails, counted from one
			failWrite, failDeadline int32
			hook                    func(context.Context, string, string) (net.Conn, error)
			handshake               time.Duration
			// the context ends behind the setup, before the dial returns
			cancelled bool
			want      error
		}{
			{name: "the dial fails", hook: func(context.Context, string, string) (net.Conn, error) { return nil, errScripted }, want: errScripted},
			{name: "the dial runs out of time", hook: func(ctx context.Context, _, _ string) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}, want: context.DeadlineExceeded},
			{name: "no deadline for the handshake", failDeadline: 1, want: errScripted},
			{name: "the first message is not written", failWrite: 1, want: errScripted},
			{name: "the entry hangs up at once", entry: func(t *testing.T) client.Node { return scriptedEntry(t, p, 0, nil) }, want: link.ErrHandshake},
			{name: "the entry hangs up within the first message", entry: func(t *testing.T) client.Node { return scriptedEntry(t, p, size/2, nil) }, want: link.ErrHandshake},
			{name: "the entry says nothing", handshake: 100 * time.Millisecond, entry: func(t *testing.T) client.Node { return scriptedEntry(t, p, -1, nil) }, want: link.ErrHandshake},
			{name: "half of an answer", entry: func(t *testing.T) client.Node { return scriptedEntry(t, p, size, make([]byte, size/2)) }, want: link.ErrHandshake},
			{name: "an answer that does not open", entry: func(t *testing.T) client.Node { return scriptedEntry(t, p, size, make([]byte, size)) }, want: link.ErrHandshake},
			{name: "the setup is not written", failWrite: 2, want: errScripted},
			{name: "the deadline is not lifted", failDeadline: 2, want: errScripted},
			{name: "the context ends behind the setup", cancelled: true, want: context.Canceled},
		} {
			t.Run(tc.name, func(t *testing.T) {
				expectNothingLeft(t)
				entry := func(t *testing.T) client.Node { return startRelay(t, p, nil) }
				if tc.entry != nil {
					entry = tc.entry
				}
				keys := leaktest.Track(p)
				var raw *scriptedConn
				cfg := client.Config{
					Provider: keys, Chain: []client.Node{entry(t), second},
					Dial:        scriptedDial(&raw, tc.failWrite, tc.failDeadline),
					DialTimeout: teardownLimit, HandshakeTimeout: teardownLimit,
				}
				if tc.hook != nil {
					cfg.Dial, cfg.DialTimeout = tc.hook, 50*time.Millisecond
				}
				if tc.handshake > 0 {
					cfg.HandshakeTimeout = tc.handshake
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.cancelled {
					dial := cfg.Dial
					cfg.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
						conn, err := dial(ctx, network, addr)
						if err == nil {
							raw.lifted = cancel
						}
						return conn, err
					}
				}
				cl, err := client.DialContext(ctx, cfg)
				if cl != nil || !errors.Is(err, tc.want) {
					t.Fatalf("Dial: client %v, %v, want %v", cl != nil, err, tc.want)
				}
				keys.Expect(t, "as Dial returned", leaktest.Count{})
				if keys.Made().Buffers == 0 {
					t.Error("no key was made")
				}
				if tc.hook == nil && !raw.isClosed() {
					t.Error("the connection was left open")
				}
			})
		}
	})
}

// three Close calls at once meet each way a client sends and each state its link
// can be in. As each of them returns, the keys of the circuit and of the link
// are gone; the goroutines of the client are gone by the end of the test
func TestCloseInEveryState(t *testing.T) {
	const tick = time.Millisecond
	onSuites(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, tc := range []struct {
			name    string
			cfg     client.Config
			senders int
			before  func(t *testing.T, cl *client.Client, raw *scriptedConn)
		}{
			{name: "idle"},
			{name: "sending at once", senders: 4},
			{name: "sending with a jitter", cfg: client.Config{Jitter: 20 * time.Millisecond}, senders: 4},
			{name: "sending under cover cells", cfg: client.Config{CoverRate: tick}, senders: 2},
			{name: "an hour before the next cover cell", cfg: client.Config{CoverRate: time.Hour}},
			{name: "on a schedule without messages", cfg: client.Config{Mode: client.ConstantRate, Rate: tick}},
			{name: "on a schedule that is behind", cfg: client.Config{Mode: client.ConstantRate, Rate: tick}, senders: 4},
			{name: "a write held by the entry", before: func(t *testing.T, cl *client.Client, raw *scriptedConn) {
				raw.armed.Store(true)
				var wg sync.WaitGroup
				for range 3 {
					wg.Go(func() { _ = cl.Send([]byte("held")) })
				}
				t.Cleanup(func() { _ = raw.Close(); _ = cl.Close(); wg.Wait() })
				awaitOn(t, "a held write", raw.stalled)
			}},
			{name: "a scheduled write held by the entry", cfg: client.Config{Mode: client.ConstantRate, Rate: tick}, before: func(t *testing.T, _ *client.Client, raw *scriptedConn) {
				raw.armed.Store(true)
				awaitOn(t, "a held write", raw.stalled)
			}},
			{name: "after the link broke", cfg: client.Config{CoverRate: tick}, before: func(t *testing.T, cl *client.Client, raw *scriptedConn) {
				_ = raw.Conn.Close()
				awaitEnd(t, cl)
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				expectNothingLeft(t)
				chain := echoChain(t, p)
				keys := leaktest.Track(p)
				var raw *scriptedConn
				cfg := tc.cfg
				cfg.Provider, cfg.Chain, cfg.Dial = keys, chain, scriptedDial(&raw, 0, 0)
				cl, err := client.Dial(cfg)
				if err != nil {
					t.Fatal(err)
				}
				// a Close that does not end the held writes must not hold the cleanup too
				t.Cleanup(func() { _ = raw.Close(); _ = cl.Close() })
				// three hop keys and the two of the link
				keys.Expect(t, "with the circuit up", leaktest.Count{Buffers: 3, Ciphers: 5})

				if err := cl.Send([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				select {
				case _, open := <-cl.Replies():
					if !open {
						t.Fatal("the circuit ended early")
					}
				case <-time.After(teardownLimit):
					t.Fatal("no reply")
				}
				// the replies to these are never read, so their channel fills up
				var senders sync.WaitGroup
				var sent atomic.Int64
				for range tc.senders {
					senders.Go(func() {
						for cl.Send([]byte("ping")) == nil {
							if sent.Add(1) > 200 {
								time.Sleep(tick)
							}
						}
					})
				}
				for deadline := time.Now().Add(teardownLimit); sent.Load() < int64(8*tc.senders); time.Sleep(tick) {
					if time.Now().After(deadline) {
						t.Fatalf("%d messages sent within %v, want %d", sent.Load(), teardownLimit, 8*tc.senders)
					}
				}
				if tc.before != nil {
					tc.before(t, cl, raw)
				}

				closed := make(chan struct{})
				var closers sync.WaitGroup
				for range 3 {
					closers.Go(func() {
						_ = cl.Close()
						keys.Expect(t, "as Close returned", leaktest.Count{})
					})
				}
				go func() { closers.Wait(); close(closed) }()
				awaitOn(t, "the three Close calls", closed)
				if !raw.isClosed() {
					t.Error("the connection was left open")
				}
				senders.Wait()
				awaitEnd(t, cl)
				_ = cl.Close()
				if cl.Send([]byte("late")) == nil || cl.SendCover() == nil {
					t.Error("a closed client took a message")
				}
				keys.Expect(t, "after calls on a closed client", leaktest.Count{})
			})
		}
	})
}

func awaitOn(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(teardownLimit):
		t.Fatalf("%s: not within %v", what, teardownLimit)
	}
}

// reads what is left of the replies up to their end
func awaitEnd(t *testing.T, cl *client.Client) {
	t.Helper()
	limit := time.After(teardownLimit)
	for {
		select {
		case _, open := <-cl.Replies():
			if !open {
				return
			}
		case <-limit:
			t.Fatal("the replies never ended")
		}
	}
}

// clients that come and go at the same time over one chain, each with a
// schedule or cover cells of its own
func TestClientsComeAndGo(t *testing.T) {
	const tick = 5 * time.Millisecond
	onSuites(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		at, each := 8, 10
		// the race detector makes the ciphers of GOST tens of times slower
		if p.Suite() == jcrypto.SuiteGOST {
			at = 4
		}
		if testing.Short() || p.Suite() == jcrypto.SuiteGOST {
			each = 3
		}
		expectNothingLeft(t)
		chain := echoChain(t, p)
		keys := leaktest.Track(p)
		var wg sync.WaitGroup
		for w := range at {
			cfg := client.Config{Provider: keys, Chain: chain, DialTimeout: time.Minute, HandshakeTimeout: time.Minute}
			if w%2 == 0 {
				cfg.Mode, cfg.Rate = client.ConstantRate, tick
			} else {
				cfg.CoverRate = tick
			}
			wg.Go(func() {
				for range each {
					cl, err := client.Dial(cfg)
					if err != nil {
						t.Errorf("Dial: %v", err)
						return
					}
					if err := cl.Send([]byte("ping")); err != nil {
						t.Errorf("Send: %v", err)
					}
					select {
					case got := <-cl.Replies():
						if string(got) != "ping" {
							t.Errorf("reply %q", got)
						}
					case <-time.After(teardownLimit):
						t.Error("no reply")
					}
					_ = cl.Close()
				}
			})
		}
		wg.Wait()
		keys.Expect(t, "after every client", leaktest.Count{})
		if made := keys.Made(); made.Ciphers < 5*at*each {
			t.Errorf("%d ciphers made, want at least %d", made.Ciphers, 5*at*each)
		}
	})
}
