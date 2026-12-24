package conversation

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/mailbox"
	"github.com/jimichi-org/jimichi/wire"
)

// a circuit whose Send waits until the circuit is closed
type stuckCircuit struct {
	sending, closed chan struct{}
	first, once     sync.Once
}

func newStuckCircuit() *stuckCircuit {
	return &stuckCircuit{sending: make(chan struct{}), closed: make(chan struct{})}
}

func (s *stuckCircuit) Send([]byte) error {
	s.first.Do(func() { close(s.sending) })
	<-s.closed
	return net.ErrClosed
}

func (s *stuckCircuit) Replies() <-chan []byte { return nil }
func (s *stuckCircuit) Refused() error         { return nil }
func (s *stuckCircuit) MaxPayload() int        { return testPayload }

func (s *stuckCircuit) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func closesWithin(t *testing.T, c *Conversation, limit time.Duration) bool {
	t.Helper()
	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(limit):
		t.Errorf("Close has not returned in %v", limit)
		return false
	}
}

// the loop stands in a Send: Close ends it by closing the circuit, and an end the
// caller asked for is no event
func TestCloseEndsASendThatWaits(t *testing.T) {
	p := c25519(t)
	a := newParty(t, p)
	stuck := newStuckCircuit()
	events := make(chan Event, 4)
	c, err := Start(Config{
		Provider: p, Self: a.id, Fetch: a.f, First: stuck, Rate: 50 * time.Millisecond,
		CoverPuts: true, Dial: func(context.Context) (Circuit, error) { return nil, io.EOF }, Events: func(e Event) { events <- e },
	})
	if err != nil {
		t.Fatal(err)
	}
	<-stuck.sending
	if !closesWithin(t, c, 5*time.Second) {
		_ = stuck.Close()
	}
	<-c.Done()
	if len(events) != 0 {
		t.Errorf("an event on Close: %+v", <-events)
	}
}

// a rebuild is under way: Close ends the context of Dial and waits for no timeout of
// its own, and so does a conversation that ends by itself
func TestTheEndOfAConversationEndsItsDial(t *testing.T) {
	p := c25519(t)
	for name, finish := range map[string]func(*testing.T, *Conversation, party){
		"closed": func(*testing.T, *Conversation, party) {},
		"ended by itself": func(t *testing.T, c *Conversation, b party) {
			if err := c.Pair(b.id.Card()); err != nil {
				t.Error(err)
			}
			if err := c.Pair(newParty(t, p).id.Card()); err != ErrContactChanged {
				t.Errorf("another card: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHub(t, p)
			a, b := parties(t, p)
			dialling, first := make(chan struct{}), h.circuit()
			c, err := newConversation(Config{
				Provider: p, Self: a.id, Fetch: a.f, First: first, Rate: loopRate, CoverPuts: true, ReplyTimeout: loopReplyTimeout,
				Dial: func(ctx context.Context) (Circuit, error) {
					close(dialling)
					<-ctx.Done()
					return nil, ctx.Err()
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			c.firstPause = loopRate
			c.launch()
			first.end()
			select {
			case <-dialling:
			case <-time.After(loopTimeout):
				t.Fatal("no dial")
			}
			finish(t, c, b)
			if !closesWithin(t, c, 5*time.Second) {
				c.stopDial()
				<-c.Done()
			}
		})
	}
}

// the real client over an entry that takes the setup and stops reading: the write
// deadline ends the circuit, well before the reply timeout would, and the loop goes
// on to the rebuild
func TestAnEntryThatStopsReadingDoesNotHoldTheLoop(t *testing.T) {
	if client.DefaultWriteTimeout > DefaultReplyTimeout/2 {
		t.Fatalf("a write may wait %v of a reply timeout of %v", client.DefaultWriteTimeout, DefaultReplyTimeout)
	}
	p := hybrid(t)
	priv, pub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(priv.Release)
	node := client.Node{Addr: "relay:9000", StaticPub: pub}
	dial := func(ctx context.Context) (Circuit, error) {
		near, far := net.Pipe()
		t.Cleanup(func() { _ = far.Close() })
		go func() {
			c, err := link.AcceptWithConfig(far, p, link.AcceptConfig{Local: link.Local{StaticPriv: priv, StaticPub: pub}})
			if err != nil {
				return
			}
			var setup wire.Cell
			_ = c.ReadCell(&setup)
		}()
		return client.DialContext(ctx, client.Config{
			Provider: p, Chain: []client.Node{node, node, node}, WriteTimeout: 300 * time.Millisecond,
			Dial: func(context.Context, string, string) (net.Conn, error) { return near, nil },
		})
	}
	first, err := dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	a := newParty(t, p)
	events := make(chan Event, 16)
	c, err := Start(Config{
		Provider: p, Self: a.id, Fetch: a.f, First: first, Dial: dial, Rate: 50 * time.Millisecond,
		CoverPuts: true, Events: func(e Event) { events <- e },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []Event{{CircuitEnded, ErrSendFailed}, {CircuitRebuilt, nil}} {
		select {
		case e := <-events:
			if e != want {
				t.Errorf("%+v, want %+v", e, want)
			}
		case <-time.After(8 * time.Second):
			t.Errorf("no %+v in 8 s", want)
		}
	}
	if !closesWithin(t, c, 5*time.Second) {
		_ = first.Close()
		<-c.Done()
	}
}

// the process of b stands still past the reply timeout with replies on their way.
// The first tick after it comes before them, and the mailbox has none of what they
// bring any more
func TestRepliesOutliveAStop(t *testing.T) {
	p := c25519(t)
	for _, cover := range []bool{true, false} {
		t.Run(fmt.Sprintf("cover %v", cover), func(t *testing.T) {
			n := newNet(t, p, nil)
			pi, pr := parties(t, p)
			a := n.join("a", pi, 1, 1, coverPuts(cover))
			b := n.join("b", pr, 1, 3, coverPuts(cover))
			n.start(t, a, b)
			n.run(20)
			bodies := numbered("m", 5)
			a.send(t, bodies...)
			n.run(3)
			circuit, late := b.circ(), 0
			for _, f := range circuit.flights {
				if rep, err := mailbox.ParseReply(f.reply); f.reached && err == nil && rep.Status&mailbox.StatusRecord != 0 {
					late++
				}
			}
			if late == 0 {
				t.Fatal("no record on its way to b")
			}
			n.clock.Add(DefaultReplyTimeout + time.Second)
			b.c.onTick()
			// the ticker gives the next tick right after the one that waited
			n.clock.Add(testRate / 10)
			b.c.onTick()
			n.until("every message", 20, func() bool { return b.has(bodies) })
			if b.circ() != circuit {
				t.Errorf("the circuit was replaced: %+v", b.events)
			}
		})
	}
}

// by hand: at the shortest period 255 requests are in flight as the oldest turns
// 10 s old, and the tick that finds it late sends one more. That fills the reply
// buffer, so the next tick ends the circuit however soon it comes
func TestLateRequestsStayWithinTheReplyBuffer(t *testing.T) {
	p := c25519(t)
	n := newNet(t, p, nil)
	n.beat = shortestRate
	pi, _ := parties(t, p)
	a := n.join("a", pi, 1, 1<<20, func(c *Config) { c.Rate = shortestRate })
	n.until("the reply timeout", replyBuffer, func() bool { return len(a.c.pending) == replyBuffer-1 })
	n.step()
	if a.c.circ == nil {
		t.Fatal("closed on the first tick past the timeout")
	}
	n.clock.Add(shortestRate / 10)
	a.c.onTick()
	if got := len(a.events); got != 1 || a.events[0].Cause != ErrReplyTimeout {
		t.Fatalf("events %+v", a.events)
	}
	if st := a.c.Stats(); st.Unanswered != replyBuffer {
		t.Fatalf("%d requests in flight at the end, the buffer holds %d", st.Unanswered, replyBuffer)
	}
}

// by hand: with the first tick 1 ms late, the 255 periods that follow it are 1 ms
// short of the reply timeout, so the oldest turns late with 256 in flight already,
// and the first tick that finds it late sends no more
func TestAFullReplyBufferEndsTheCircuitOnTheFirstLateTick(t *testing.T) {
	p := c25519(t)
	n := newNet(t, p, nil)
	n.beat = shortestRate
	pi, _ := parties(t, p)
	a := n.join("a", pi, 1, 1<<20, func(c *Config) { c.Rate = shortestRate })
	n.clock.Add(time.Millisecond)
	n.step()
	n.clock.Add(-time.Millisecond)
	most := 0
	n.until("the reply timeout", replyBuffer+2, func() bool {
		most = max(most, len(a.c.pending))
		return len(a.events) > 0
	})
	if most != replyBuffer || a.events[0].Cause != ErrReplyTimeout {
		t.Fatalf("%d requests in flight at most, the buffer holds %d, events %+v", most, replyBuffer, a.events)
	}
	if st := a.c.Stats(); st.Unanswered != replyBuffer {
		t.Fatalf("%d requests in flight at the end, the buffer holds %d", st.Unanswered, replyBuffer)
	}
}

// the far side closes right after its last replies, and the driver learns of it from
// a failed send: the replies already read from the connection are taken first
func TestRepliesBeforeAFailedSendAreTaken(t *testing.T) {
	p := c25519(t)
	h := newHub(t, p)
	a, b := parties(t, p)
	ca := h.join(t, p, a, h.circuit(), nil)
	first := &closingCircuit{hubCircuit: h.circuit()}
	cb := h.join(t, p, b, first, nil)
	if err := errors.Join(ca.Pair(b.id.Card()), cb.Pair(a.id.Card())); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the session", func() bool { return cb.Stats().Session.Received+cb.Stats().Session.DummiesReceived > 3 })
	bodies := numbered("m", 8)
	first.hold(3 * len(bodies))
	for _, m := range bodies {
		if err := ca.Send([]byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for limit := time.After(10 * time.Second); len(got) < len(bodies); {
		select {
		case m := <-cb.Messages():
			got = append(got, string(m))
		case <-limit:
			t.Fatalf("only %q arrived", got)
		}
	}
	for _, m := range bodies {
		if !slices.Contains(got, m) {
			t.Errorf("no %q", m)
		}
	}
}

// keeps its replies back once told to, and lets them all go with the send that fails
type closingCircuit struct {
	*hubCircuit
	mu      sync.Mutex
	holding bool
	want    int
	kept    [][]byte
	gone    bool
}

func (c *closingCircuit) hold(replies int) {
	c.mu.Lock()
	c.holding, c.want = true, replies
	c.mu.Unlock()
}

func (c *closingCircuit) Send(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.gone:
		return net.ErrClosed
	case !c.holding:
		return c.hubCircuit.Send(b)
	case len(c.kept) < c.want:
		c.kept = append(c.kept, c.h.store.Deliver(c.id, b))
		return nil
	}
	c.gone = true
	for _, r := range c.kept {
		c.replies <- r
	}
	c.end()
	return net.ErrClosed
}
