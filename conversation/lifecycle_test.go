package conversation

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/internal/leaktest"
	"github.com/jimichi-org/jimichi/mailbox"
)

// the driver under its own loop and ticker, over circuits that answer from a
// mailbox in this process: what it gives back when it is closed, not what it
// carries

const (
	loopRate    = 50 * time.Millisecond
	loopTimeout = time.Minute
	// far above any pause of a loaded machine: a circuit that times out takes the
	// message in flight with it, and nothing resends it
	loopReplyTimeout = 10 * time.Second
)

// the circuits of one test, to count those nobody closed
type hub struct {
	store        *mailbox.Store
	next         atomic.Uint64
	made, closed atomic.Int64
	dialling     atomic.Int64
}

func newHub(t *testing.T, p jcrypto.CryptoProvider) *hub {
	t.Helper()
	store, err := mailbox.NewStore(p, mailbox.DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return &hub{store: store}
}

type hubCircuit struct {
	h       *hub
	id      uint64
	mu      sync.Mutex
	ended   bool
	once    sync.Once
	replies chan []byte
}

func (h *hub) circuit() *hubCircuit {
	h.made.Add(1)
	return &hubCircuit{h: h, id: h.next.Add(1), replies: make(chan []byte, replyBuffer)}
}

func (c *hubCircuit) Send(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return errors.New("hub circuit: ended")
	}
	c.replies <- c.h.store.Deliver(c.id, b)
	return nil
}

// the far side ends the circuit; Close, which the driver owes it still, counts
func (c *hubCircuit) end() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ended {
		c.ended = true
		close(c.replies)
	}
}

func (c *hubCircuit) Close() error {
	c.end()
	c.once.Do(func() { c.h.closed.Add(1) })
	return nil
}

func (c *hubCircuit) Replies() <-chan []byte { return c.replies }
func (c *hubCircuit) Refused() error         { return nil }
func (c *hubCircuit) MaxPayload() int        { return testPayload }

func (h *hub) join(t *testing.T, p jcrypto.CryptoProvider, pt party, first Circuit, dial func() (Circuit, error)) *Conversation {
	t.Helper()
	if dial == nil {
		dial = func() (Circuit, error) { return h.circuit(), nil }
	}
	c, err := newConversation(Config{
		Provider: p, Self: pt.id, Fetch: pt.f, First: first,
		Dial: func() (Circuit, error) {
			h.dialling.Add(1)
			defer h.dialling.Add(-1)
			return dial()
		},
		Rate: loopRate, CoverPuts: true, ReplyTimeout: loopReplyTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.firstPause = loopRate
	c.launch()
	t.Cleanup(c.Close)
	return c
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(loopTimeout); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %v", what, loopTimeout)
		}
	}
}

func hears(t *testing.T, c *Conversation, want string) {
	t.Helper()
	limit := time.After(loopTimeout)
	for {
		select {
		case b, ok := <-c.Messages():
			if !ok {
				t.Fatalf("the conversation ended with %v before %q", c.Err(), want)
			}
			if string(b) == want {
				return
			}
		case <-limit:
			t.Fatalf("no %q: %+v", want, c.Stats())
		}
	}
}

// a conversation closed in each phase of its life, by three callers at once
// while others send, pair and read the counters. Every Close returns with the
// session's keys released, every circuit closed and the messages at their end;
// the identity and F stay with the caller
func TestCloseInEveryPhase(t *testing.T) {
	type stand struct {
		h    *hub
		keys *leaktest.Keys
		// a is the initiator, the side with a handshake record to put
		a, b party
		// what a phase has to let go once Close has begun
		during func()
	}
	phases := []struct {
		name  string
		reach func(t *testing.T, s *stand) *Conversation
	}{
		{"without a contact", func(t *testing.T, s *stand) *Conversation {
			c := s.h.join(t, s.keys, s.a, s.h.circuit(), nil)
			eventually(t, "requests", func() bool { return c.Stats().Requests > 2 })
			return c
		}},
		{"waiting for the contact", func(t *testing.T, s *stand) *Conversation {
			c := s.h.join(t, s.keys, s.a, s.h.circuit(), nil)
			if err := c.Pair(s.b.id.Card()); err != nil {
				t.Fatal(err)
			}
			if err := c.Send([]byte("unsent")); err != nil {
				t.Fatal(err)
			}
			eventually(t, "a handshake record put", func() bool { return c.Stats().Puts > 0 })
			return c
		}},
		{"in the middle of a talk", func(t *testing.T, s *stand) *Conversation {
			c := s.h.join(t, s.keys, s.a, s.h.circuit(), nil)
			peer := s.h.join(t, s.keys, s.b, s.h.circuit(), nil)
			if err := errors.Join(c.Pair(s.b.id.Card()), peer.Pair(s.a.id.Card()), c.Send([]byte("hello")), peer.Send([]byte("hello"))); err != nil {
				t.Fatal(err)
			}
			hears(t, c, "hello")
			hears(t, peer, "hello")
			peer.Close()
			return c
		}},
		{"between dials that fail", func(t *testing.T, s *stand) *Conversation {
			var dials atomic.Int64
			first := s.h.circuit()
			c := s.h.join(t, s.keys, s.a, first, func() (Circuit, error) {
				dials.Add(1)
				return nil, errors.New("no entry")
			})
			if err := c.Pair(s.b.id.Card()); err != nil {
				t.Fatal(err)
			}
			first.end()
			eventually(t, "two dials", func() bool { return dials.Load() > 1 })
			return c
		}},
		{"during a dial that succeeds too late", func(t *testing.T, s *stand) *Conversation {
			dialling, release := make(chan struct{}), make(chan struct{})
			s.during = sync.OnceFunc(func() { close(release) })
			t.Cleanup(s.during)
			first := s.h.circuit()
			c := s.h.join(t, s.keys, s.a, first, func() (Circuit, error) {
				close(dialling)
				<-release
				return s.h.circuit(), nil
			})
			if err := c.Pair(s.b.id.Card()); err != nil {
				t.Fatal(err)
			}
			first.end()
			select {
			case <-dialling:
			case <-time.After(loopTimeout):
				t.Fatal("no dial")
			}
			return c
		}},
		{"after it ended by itself", func(t *testing.T, s *stand) *Conversation {
			c := s.h.join(t, s.keys, s.a, s.h.circuit(), nil)
			if err := c.Pair(s.b.id.Card()); err != nil {
				t.Fatal(err)
			}
			if err := c.Pair(s.a.id.Card()); err != ErrContactChanged {
				t.Fatalf("another card: %v", err)
			}
			return c
		}},
	}
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, ph := range phases {
			t.Run(ph.name, func(t *testing.T) {
				leaktest.Goroutines(t)
				s := &stand{keys: leaktest.Track(p)}
				s.h = newHub(t, s.keys)
				s.a, s.b = parties(t, s.keys)
				own := s.keys.Held()
				c := ph.reach(t, s)
				if s.keys.Made().Buffers <= own.Buffers && ph.name != "without a contact" {
					t.Fatal("the session made no key")
				}

				var callers, closers sync.WaitGroup
				stop := make(chan struct{})
				for _, call := range []func(){
					func() { _ = c.Send([]byte("more")) },
					func() { _ = c.Pair(s.b.id.Card()) },
					func() { _ = c.Stats() },
				} {
					callers.Go(func() {
						for {
							select {
							case <-stop:
								return
							default:
								call()
							}
						}
					})
				}
				for range 3 {
					closers.Go(func() {
						c.Close()
						s.keys.Expect(t, "as Close returned", own)
						if made, closed := s.h.made.Load(), s.h.closed.Load(); made != closed {
							t.Errorf("%d circuits made and %d closed as Close returned", made, closed)
						}
						if n := s.h.dialling.Load(); n != 0 {
							t.Errorf("%d dials still running as Close returned", n)
						}
					})
				}
				if s.during != nil {
					time.Sleep(2 * loopRate)
					s.during()
				}
				done := make(chan struct{})
				go func() { closers.Wait(); close(done) }()
				select {
				case <-done:
				case <-time.After(loopTimeout):
					t.Error("Close did not return")
				}
				close(stop)
				callers.Wait()
				if err := c.Send([]byte("late")); err != ErrClosed {
					t.Errorf("Send after Close: %v", err)
				}
				for range c.Messages() {
				}
			})
		}
	})
}

// two clients that stop and start again under the same identities, each time
// over a mailbox that forgot them
func TestConversationsStartAndStopUnderOneIdentity(t *testing.T) {
	rounds := 10
	if testing.Short() {
		rounds = 3
	}
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		leaktest.Goroutines(t)
		keys := leaktest.Track(p)
		a, b := newParty(t, keys), newParty(t, keys)
		own := keys.Held()
		for round := range rounds {
			h := newHub(t, keys)
			ca, cb := h.join(t, keys, a, h.circuit(), nil), h.join(t, keys, b, h.circuit(), nil)
			body := fmt.Sprintf("round %d", round)
			if err := errors.Join(ca.Pair(b.id.Card()), cb.Pair(a.id.Card()), ca.Send([]byte(body)), cb.Send([]byte(body))); err != nil {
				t.Fatal(err)
			}
			hears(t, ca, body)
			hears(t, cb, body)
			var wg sync.WaitGroup
			wg.Go(ca.Close)
			wg.Go(cb.Close)
			wg.Wait()
			keys.Expect(t, body, own)
			if made, closed := h.made.Load(), h.closed.Load(); made != closed {
				t.Fatalf("%s: %d circuits made and %d closed", body, made, closed)
			}
		}
	})
}
