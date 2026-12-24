package conversation

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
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
	// the kind of the handshake message that comes with its first two parts only,
	// zero for none; set before the first circuit
	cut byte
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
	reply := c.h.store.Deliver(c.id, b)
	if c.h.cut != 0 && partIn(reply, c.h.cut) >= 2 {
		reply = withoutRecord(reply)
	}
	c.replies <- reply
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
		Dial: func(context.Context) (Circuit, error) {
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

func (c *Conversation) sharedSession() *e2e.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.shared
}

// how many parts of the peer's handshake message the session has taken
func partsTaken(s *e2e.Session) int {
	v := reflect.ValueOf(s).Elem()
	mu := (*sync.Mutex)(v.FieldByName("mu").Addr().UnsafePointer())
	mu.Lock()
	defer mu.Unlock()
	hashes, n := v.FieldByName("parts").FieldByName("hashes"), 0
	for i := range hashes.Len() {
		if hashes.Index(i).Len() > 0 {
			n++
		}
	}
	return n
}

// watchTrees gives how many key trees a running conversation holds and the check,
// for after Close, that neither those nor any the loop made since are left
func watchTrees(t *testing.T, c *Conversation) (int, func(when string)) {
	t.Helper()
	var before []*secmem.Buffer
	if s := c.sharedSession(); s != nil {
		before = heldTrees(s)
	}
	return len(before), func(when string) {
		t.Helper()
		for i, b := range before {
			if b.Bytes() != nil {
				t.Errorf("%s: key tree %d of the session still held", when, i)
			}
		}
		if s := c.sharedSession(); s != nil {
			if left := heldTrees(s); len(left) != 0 {
				t.Errorf("%s: the session keeps %d key trees", when, len(left))
			}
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
		// the contact of the conversation a phase gives, b unless it says otherwise
		contact party
		// what a phase has to let go once Close has begun
		during func()
	}
	phases := []struct {
		name string
		// the key trees the session holds in this phase
		trees int
		// the phase is of the handshake in parts
		parts bool
		reach func(t *testing.T, s *stand) *Conversation
	}{
		{"without a contact", 0, false, func(t *testing.T, s *stand) *Conversation {
			c := s.h.join(t, s.keys, s.a, s.h.circuit(), nil)
			eventually(t, "requests", func() bool { return c.Stats().Requests > 2 })
			return c
		}},
		{"waiting for the contact", 0, false, func(t *testing.T, s *stand) *Conversation {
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
		{"in the middle of a talk", 2, false, func(t *testing.T, s *stand) *Conversation {
			c := s.h.join(t, s.keys, s.a, s.h.circuit(), nil)
			peer := s.h.join(t, s.keys, s.b, s.h.circuit(), nil)
			if err := errors.Join(c.Pair(s.b.id.Card()), peer.Pair(s.a.id.Card()), c.Send([]byte("hello")), peer.Send([]byte("hello"))); err != nil {
				t.Fatal(err)
			}
			hears(t, c, "hello")
			hears(t, peer, "hello")
			held, gone := watchTrees(t, peer)
			if held != 2 {
				t.Fatalf("the peer holds %d key trees, want 2", held)
			}
			peer.Close()
			gone("as the peer closed")
			return c
		}},
		{"between dials that fail", 0, false, func(t *testing.T, s *stand) *Conversation {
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
		{"during a dial that succeeds too late", 0, false, func(t *testing.T, s *stand) *Conversation {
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
		{"after it ended by itself", 0, false, func(t *testing.T, s *stand) *Conversation {
			c := s.h.join(t, s.keys, s.a, s.h.circuit(), nil)
			if err := c.Pair(s.b.id.Card()); err != nil {
				t.Fatal(err)
			}
			if err := c.Pair(s.a.id.Card()); err != ErrContactChanged {
				t.Fatalf("another card: %v", err)
			}
			return c
		}},
		{"between the parts of kk1", 0, true, func(t *testing.T, s *stand) *Conversation {
			s.h.cut, s.contact = 0x01, s.a
			peer := s.h.join(t, s.keys, s.a, s.h.circuit(), nil)
			c := s.h.join(t, s.keys, s.b, s.h.circuit(), nil)
			if err := errors.Join(peer.Pair(s.b.id.Card()), c.Pair(s.a.id.Card())); err != nil {
				t.Fatal(err)
			}
			eventually(t, "two parts of kk1", func() bool { return partsTaken(c.sharedSession()) == 2 })
			peer.Close()
			return c
		}},
		{"between the parts of kk2", 0, true, func(t *testing.T, s *stand) *Conversation {
			s.h.cut = 0x02
			c := s.h.join(t, s.keys, s.a, s.h.circuit(), nil)
			peer := s.h.join(t, s.keys, s.b, s.h.circuit(), nil)
			if err := errors.Join(c.Pair(s.b.id.Card()), peer.Pair(s.a.id.Card())); err != nil {
				t.Fatal(err)
			}
			eventually(t, "two parts of kk2", func() bool { return partsTaken(c.sharedSession()) == 2 })
			held, gone := watchTrees(t, peer)
			if held != 2 {
				t.Fatalf("the responder holds %d key trees, want 2", held)
			}
			peer.Close()
			gone("as the responder closed")
			return c
		}},
	}
	eachHandshakeInTurn(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, ph := range phases {
			if ph.parts && !p.KEMInfo().Valid() {
				continue
			}
			t.Run(ph.name, func(t *testing.T) {
				leaktest.Goroutines(t)
				s := &stand{keys: leaktest.Track(p)}
				s.h = newHub(t, s.keys)
				s.a, s.b = parties(t, s.keys)
				s.contact = s.b
				own, locked := s.keys.Held(), leaktest.Locked(t)
				c := ph.reach(t, s)
				held, gone := watchTrees(t, c)
				if held != ph.trees {
					t.Fatalf("the session holds %d key trees, want %d", held, ph.trees)
				}
				if s.keys.Made().Buffers <= own.Buffers && ph.name != "without a contact" {
					t.Fatal("the session made no key")
				}

				var callers, closers sync.WaitGroup
				stop := make(chan struct{})
				for _, call := range []func(){
					func() { _ = c.Send([]byte("more")) },
					func() { _ = c.Pair(s.contact.id.Card()) },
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
						gone("as Close returned")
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
				if got := leaktest.Locked(t); got != locked {
					t.Errorf("the kernel holds %d KiB locked, %d before the conversation", got, locked)
				}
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
	eachHandshakeInTurn(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		leaktest.Goroutines(t)
		keys := leaktest.Track(p)
		a, b := newParty(t, keys), newParty(t, keys)
		own, locked := keys.Held(), leaktest.Locked(t)
		for round := range rounds {
			h := newHub(t, keys)
			ca, cb := h.join(t, keys, a, h.circuit(), nil), h.join(t, keys, b, h.circuit(), nil)
			body := fmt.Sprintf("round %d", round)
			if err := errors.Join(ca.Pair(b.id.Card()), cb.Pair(a.id.Card()), ca.Send([]byte(body)), cb.Send([]byte(body))); err != nil {
				t.Fatal(err)
			}
			hears(t, ca, body)
			hears(t, cb, body)
			heldA, goneA := watchTrees(t, ca)
			heldB, goneB := watchTrees(t, cb)
			if heldA != 2 || heldB != 2 {
				t.Fatalf("%s: %d and %d key trees held, want 2 each", body, heldA, heldB)
			}
			var wg sync.WaitGroup
			wg.Go(ca.Close)
			wg.Go(cb.Close)
			wg.Wait()
			keys.Expect(t, body, own)
			goneA(body)
			goneB(body)
			if got := leaktest.Locked(t); got != locked {
				t.Fatalf("%s: the kernel holds %d KiB locked, %d before", body, got, locked)
			}
			if made, closed := h.made.Load(), h.closed.Load(); made != closed {
				t.Fatalf("%s: %d circuits made and %d closed", body, made, closed)
			}
		}
	})
}
