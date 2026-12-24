package conversation

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
)

// keeps every secret the provider hands out from the moment it is armed
type keyTracker struct {
	jcrypto.CryptoProvider
	mu    sync.Mutex
	armed bool
	bufs  []*secmem.Buffer
}

func (p *keyTracker) keep(b *secmem.Buffer) *secmem.Buffer {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.armed && b != nil {
		p.bufs = append(p.bufs, b)
	}
	return b
}

func (p *keyTracker) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv, pub, err := p.CryptoProvider.GenerateEphemeral()
	return p.keep(priv), pub, err
}

func (p *keyTracker) Agree(priv *secmem.Buffer, pub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	b, err := p.CryptoProvider.Agree(priv, pub, ctx)
	return p.keep(b), err
}

func (p *keyTracker) MixKey(chain, secret *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, error) {
	b, err := p.CryptoProvider.MixKey(chain, secret, ctx)
	return p.keep(b), err
}

func (p *keyTracker) DeriveKey(secret *secmem.Buffer, purpose string, ctx jcrypto.Context, size int) (*secmem.Buffer, error) {
	b, err := p.CryptoProvider.DeriveKey(secret, purpose, ctx, size)
	return p.keep(b), err
}

func (p *keyTracker) held() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, b := range p.bufs {
		if b.Bytes() != nil {
			n++
		}
	}
	return n
}

// the key trees a session holds, which the provider never sees: e2e allocates
// them itself and keeps them to itself. Under the lock of the session, since a
// running loop replaces them
func heldTrees(s *e2e.Session) []*secmem.Buffer {
	v := reflect.ValueOf(s).Elem()
	mu := (*sync.Mutex)(v.FieldByName("mu").Addr().UnsafePointer())
	mu.Lock()
	defer mu.Unlock()
	var out []*secmem.Buffer
	for _, dir := range []string{"send", "recv"} {
		if b := (*secmem.Buffer)(v.FieldByName(dir).FieldByName("slots").UnsafePointer()); b != nil {
			out = append(out, b)
		}
	}
	return out
}

// the two trees of an established session
func trees(t *testing.T, s *e2e.Session) []*secmem.Buffer {
	t.Helper()
	out := heldTrees(s)
	if len(out) != 2 || out[0].Bytes() == nil || out[1].Bytes() == nil {
		t.Fatalf("the session holds %d key trees, want 2", len(out))
	}
	return out
}

func TestPairWithTheSameCardAgainIsNil(t *testing.T) {
	p := c25519(t)
	n := newNet(t, p, nil)
	pi, pr := parties(t, p)
	a := n.join("a", pi, 1, 1, nil)
	b := n.join("b", pr, 1, 1, nil)
	n.start(t, a, b)
	session := a.c.session
	if err := a.c.onPair(b.party.id.Card()); err != nil || a.c.session != session || a.c.finished {
		t.Fatalf("the same card again: %v", err)
	}
}

// another card after pinning is the hard stop: the conversation ends with
// ErrContactChanged, the circuit is closed and every session key is released
func TestAnotherCardEndsTheConversation(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		track := &keyTracker{CryptoProvider: p}
		n := newNet(t, track, nil)
		pi, pr := parties(t, track)
		stranger := newParty(t, track)
		a := n.join("a", pi, 1, 1, nil)
		b := n.join("b", pr, 1, 1, nil)
		track.mu.Lock()
		track.armed = true
		track.mu.Unlock()
		n.start(t, a, b)
		n.run(5)
		held := append(trees(t, a.c.session), trees(t, b.c.session)...)

		first := a.circ()
		if err := a.c.onPair(stranger.id.Card()); err != ErrContactChanged {
			t.Fatalf("another card: %v", err)
		}
		a.settle()
		if a.c.Err() != ErrContactChanged || !first.closed || a.c.circ != nil {
			t.Fatalf("err %v, circuit closed %v", a.c.Err(), first.closed)
		}
		select {
		case <-a.c.Done():
		default:
			t.Fatal("Done is open")
		}
		if _, ok := <-a.c.Messages(); ok {
			t.Fatal("Messages is open")
		}
		if err := a.c.Send([]byte("late")); err != ErrClosed {
			t.Fatalf("Send after the end: %v", err)
		}
		if err := a.c.onPair(b.party.id.Card()); err != ErrClosed {
			t.Fatalf("Pair after the end: %v", err)
		}
		// b still holds its own session; a holds nothing
		b.c.teardown()
		if left := track.held(); left != 0 {
			t.Fatalf("%d keys still held", left)
		}
		for i, b := range held {
			if b.Bytes() != nil {
				t.Fatalf("tree %d still held", i)
			}
		}
	})
}

func TestPairRefusesACardItCannotUse(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 1, 1, nil)
		b := n.join("b", pr, 1, 1, nil)

		elsewhere := b.party.id.Card()
		elsewhere.Mailbox = "relay-4.jimichi.svc.cluster.local:9000"
		other := jcrypto.SuiteGOST
		if p.Suite() == other {
			other = jcrypto.SuiteC25519
		}
		foreign := newParty(t, withoutKEM{mustSuite(t, other)}).id.Card()
		for _, c := range []struct {
			name string
			card e2e.Card
			want error
		}{
			{"another mailbox", elsewhere, e2e.ErrCard},
			{"another suite", foreign, e2e.ErrCard},
			{"its own card", a.party.id.Card(), e2e.ErrSelf},
		} {
			if err := a.c.onPair(c.card); !errors.Is(err, c.want) {
				t.Fatalf("%s: %v, want %v", c.name, err, c.want)
			}
			if a.c.session != nil || a.c.finished {
				t.Fatalf("%s left a session or ended the conversation", c.name)
			}
		}
		n.start(t, a, b)
	})
}

// records that arrive before pinning are held, the oldest pushed out, and go
// to the session in order once the contact is pinned
func TestRecordsBeforePinningAreTakenAfter(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		ini := n.join("initiator", pi, 1, 1, nil)
		resp := n.join("responder", pr, 1, 1, func(c *Config) { c.Hold = 2 })
		for range 3 {
			n.putFrom(1<<40, resp, garbage(t, 0x03))
		}
		if err := ini.c.onPair(resp.party.id.Card()); err != nil {
			t.Fatal(err)
		}
		n.until("kk1 held", 20, func() bool {
			return len(resp.c.held) == 2 && resp.c.held[1][0] == 0x01
		})
		if st := resp.c.Stats(); st.HeldDropped == 0 || st.Paired {
			t.Fatalf("%+v", st)
		}
		held := slices.Clone(resp.c.held)
		if err := resp.c.onPair(ini.party.id.Card()); err != nil {
			t.Fatal(err)
		}
		if resp.state() != e2e.StateEstablished || resp.c.held != nil {
			t.Fatalf("the responder in %v after pinning", resp.state())
		}
		if !zeroed(held) {
			t.Fatal("a held record is left after the session took it")
		}
		n.until("the session", 20, func() bool { return confirmed(ini, resp) })
	})
}

func TestSendRefusesALongBodyAndDropsWhenFull(t *testing.T) {
	p := c25519(t)
	n := newNet(t, p, nil)
	pi, _ := parties(t, p)
	a := n.join("a", pi, 1, 1, func(c *Config) { c.Outbox = 2 })
	if err := a.c.Send(make([]byte, e2e.MaxBody+1)); err != e2e.ErrTooLong {
		t.Fatalf("a body of %d bytes: %v", e2e.MaxBody+1, err)
	}
	a.send(t, "1", "2", "3")
	if got := a.outbox(); len(got) != 2 || a.c.Stats().OutboxDropped != 1 {
		t.Fatalf("outbox %q, %+v", got, a.c.Stats())
	}
	if err := a.c.Send(make([]byte, e2e.MaxBody)); err != nil {
		t.Fatal(err)
	}
}

// a message that finds the inbox full is dropped and counted
func TestAFullInboxDropsAndCounts(t *testing.T) {
	p := c25519(t)
	n := newNet(t, p, nil)
	pi, pr := parties(t, p)
	a := n.join("a", pi, 1, 1, nil)
	b := n.join("b", pr, 1, 1, func(c *Config) { c.Inbox = 1 })
	n.start(t, a, b)
	for _, body := range []string{"x1", "x2"} {
		rec, err := a.c.session.Seal([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if !b.c.take(rec, n.clock.Now()) {
			t.Fatalf("%s did not open", body)
		}
	}
	if got := b.c.Stats().InboxDropped; got != 1 {
		t.Fatalf("%d messages dropped, want 1", got)
	}
	if got := string(<-b.c.Messages()); got != "x1" {
		t.Fatalf("the inbox holds %q", got)
	}
}

// Close zeroes a body still waiting in the outbox
func TestCloseZeroesTheOutbox(t *testing.T) {
	onTheHeap(t)
	p := c25519(t)
	n := newNet(t, p, nil)
	pi, _ := parties(t, p)
	conv, err := Start(Config{
		Provider: p, Self: pi.id, Fetch: pi.f, First: n.circuit(1, 1),
		Dial: func(context.Context) (Circuit, error) { return nil, errors.New("no") },
		Rate: MaxRate(DefaultStaleAfter),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := conv.Send([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	conv.mu.Lock()
	body := conv.outbox.queue[0].body
	conv.mu.Unlock()
	conv.Close()
	if !allZero(body) {
		t.Fatalf("%q left in the outbox after Close", body)
	}
}

// a body is zeroed once the mailbox stored its record, and at the end of the
// conversation every body and held record it still has
func TestBodiesAreZeroed(t *testing.T) {
	onTheHeap(t)
	p := c25519(t)
	t.Run("stored", func(t *testing.T) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 1, 1, coverPuts(false))
		b := n.join("b", pr, 1, 1, coverPuts(false))
		n.start(t, a, b)
		a.send(t, "s1", "s2")
		bodies := a.queued()
		n.until("both at b", 10, func() bool { return b.count("s1") == 1 && b.count("s2") == 1 })
		if !zeroed(bodies) {
			t.Fatalf("%q after the mailbox stored them", bodies)
		}
	})
	t.Run("in flight and queued at the end", func(t *testing.T) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 3, 3, coverPuts(false))
		b := n.join("b", pr, 3, 3, coverPuts(false))
		n.start(t, a, b)
		n.run(10)
		a.send(t, "f1", "f2", "f3", "f4")
		bodies := a.queued()
		n.run(3)
		if got := len(a.outbox()); got != 1 {
			t.Fatalf("%d bodies left in the outbox, want one with three in flight", got)
		}
		a.c.teardown()
		if !zeroed(bodies) {
			t.Fatalf("%q after the end", bodies)
		}
	})
	for _, end := range []bool{false, true} {
		name := map[bool]string{false: "the probe stored", true: "the probe at the end"}[end]
		t.Run(name, func(t *testing.T) {
			n := newNet(t, p, func(l *mailbox.Limits) { l.Depth = 2 })
			pi, pr := parties(t, p)
			a := n.join("a", pi, 1, 1, coverPuts(false))
			b := n.join("b", pr, 1, 1, coverPuts(false))
			n.start(t, a, b)
			n.run(3)
			b.paused = true
			a.send(t, "m1", "m2", "m3", "m4", "m5")
			bodies := a.queued()
			n.until("a real probe", 10, func() bool { return a.c.stall && a.c.sticky != nil && a.c.sticky.body != nil })
			if end {
				a.c.teardown()
			} else {
				b.paused = false
				n.until("every message at b", 60, func() bool { return len(b.got) == 5 && !a.c.stall })
			}
			if !zeroed(bodies) {
				t.Fatalf("%q", bodies)
			}
		})
	}
	t.Run("records to put again at the end", func(t *testing.T) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 3, 3, coverPuts(false))
		b := n.join("b", pr, 3, 3, coverPuts(false))
		n.start(t, a, b)
		n.run(10)
		a.send(t, "f1", "f2", "f3")
		bodies := a.queued()
		n.run(3)
		a.c.onEnd()
		if got := a.repeated(); len(got) != 3 {
			t.Fatalf("%q to put again", got)
		}
		a.c.teardown()
		if !zeroed(bodies) {
			t.Fatalf("%q after the end", bodies)
		}
	})
	t.Run("held records", func(t *testing.T) {
		n := newNet(t, p, nil)
		_, pr := parties(t, p)
		resp := n.join("responder", pr, 1, 1, func(c *Config) { c.Hold = 1 })
		n.putFrom(1<<40, resp, garbage(t, 0x03))
		n.until("a record held", 5, func() bool { return len(resp.c.held) == 1 })
		first := resp.c.held[0]
		n.putFrom(1<<40, resp, garbage(t, 0x03))
		n.until("the first pushed out", 5, func() bool { return resp.c.Stats().HeldDropped == 1 })
		second := resp.c.held[0]
		resp.c.teardown()
		if !zeroed([][]byte{first, second}) {
			t.Fatal("a held record is left")
		}
	})
}

// a body given back takes its place by the order of Send
func TestGiveBackKeepsTheOrderOfSend(t *testing.T) {
	p := c25519(t)
	n := newNet(t, p, nil)
	pi, _ := parties(t, p)
	a := n.join("a", pi, 1, 1, nil)
	a.send(t, "1", "2", "3", "4")
	one, two := a.c.takeBody(), a.c.takeBody()
	three := a.c.takeBody()
	a.c.giveBack(two)
	a.c.giveBack(three)
	a.c.giveBack(one)
	if got := a.outbox(); strings.Join(got, "") != "1234" {
		t.Fatalf("outbox %q", got)
	}
}

func TestDefaults(t *testing.T) {
	if DefaultWindow != 16 || DefaultKeepalive != 30*time.Second || DefaultStaleAfter != 90*time.Second ||
		DefaultReplyTimeout != 10*time.Second || DefaultRebuildFor != 10*time.Minute || DefaultMaxRefusals != 3 ||
		DefaultOutbox != 256 || DefaultHold != 16 || DefaultInbox != 256 ||
		firstPause != time.Second || maxPause != time.Minute || replyBuffer != 256 ||
		catchUpReplies != 2*mailbox.DefaultLimits().Depth {
		t.Fatal("the documented values changed")
	}
	p := c25519(t)
	n := newNet(t, p, nil)
	pi, _ := parties(t, p)
	a := n.join("a", pi, 1, 1, nil)
	cfg := a.c.cfg
	if cfg.Window != 16 || cfg.Keepalive != DefaultKeepalive || cfg.StaleAfter != DefaultStaleAfter ||
		cfg.ReplyTimeout != DefaultReplyTimeout || cfg.RebuildFor != DefaultRebuildFor || cfg.MaxRefusals != 3 ||
		cfg.Outbox != 256 || cfg.Hold != 16 || cfg.Inbox != 256 || cap(a.c.messages) != 256 {
		t.Fatalf("%+v", cfg)
	}
	// 90 s of fetches every 200 ms
	if a.c.opts.StaleFetches != 450 || a.c.opts.Now == nil {
		t.Fatalf("session options %+v", a.c.opts)
	}
}

func TestStartRefusesABadConfig(t *testing.T) {
	p := c25519(t)
	n := newNet(t, p, nil)
	pi, other := parties(t, p)
	zero, err := secmem.New(mailbox.CapSize)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(zero.Release)
	short, err := secmem.New(mailbox.CapSize - 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(short.Release)
	small := n.circuit(1, 1)
	small.payload = mailbox.RequestSize - 1
	gostSelf := newParty(t, mustSuite(t, jcrypto.SuiteGOST))

	good := func() Config {
		return Config{Provider: p, Self: pi.id, Fetch: pi.f, First: n.circuit(1, 1), Dial: func(context.Context) (Circuit, error) { return nil, errors.New("no") }, Rate: testRate}
	}
	for _, c := range []struct {
		name   string
		change func(*Config)
	}{
		{"no provider", func(c *Config) { c.Provider = nil }},
		{"no identity", func(c *Config) { c.Self = nil }},
		{"no capability", func(c *Config) { c.Fetch = nil }},
		{"no circuit", func(c *Config) { c.First = nil }},
		{"no Dial", func(c *Config) { c.Dial = nil }},
		{"no rate", func(c *Config) { c.Rate = 0 }},
		{"a circuit too small for a request", func(c *Config) { c.First = small }},
		{"another capability than the card's", func(c *Config) { c.Fetch = other.f }},
		{"a zero capability", func(c *Config) { c.Fetch = zero }},
		{"a short capability", func(c *Config) { c.Fetch = short }},
		{"an identity of another suite", func(c *Config) { c.Self = gostSelf.id }},
		{"a keepalive as long as the stale bound", func(c *Config) { c.Keepalive, c.StaleAfter = time.Minute, time.Minute }},
		{"a period that lets the contact go stale", func(c *Config) { c.Rate = 3*time.Second + 1 }},
		{"a period past a shorter stale bound", func(c *Config) { c.Keepalive, c.StaleAfter = time.Second, 30*testRate-1 }},
		{"a reply timeout past the reply buffer", func(c *Config) { c.ReplyTimeout = 255 * testRate }},
		{"a window of 1 without cover puts", func(c *Config) { c.CoverPuts, c.Window = false, 1 }},
		{"a drain slot every request", func(c *Config) { c.CoverPuts, c.DrainEvery = true, 1 }},
		{"a drain slot every 2 requests", func(c *Config) { c.CoverPuts, c.DrainEvery = true, 2 }},
		{"a drain slot every 3 requests", func(c *Config) { c.CoverPuts, c.DrainEvery = true, 3 }},
		{"a drain slot every 6 requests", func(c *Config) { c.CoverPuts, c.DrainEvery = true, 6 }},
		{"a drain slot every 32 requests", func(c *Config) { c.CoverPuts, c.DrainEvery = true, 32 }},
		{"drain slots without cover puts", func(c *Config) { c.CoverPuts, c.DrainEvery = false, 4 }},
		{"a negative drain period", func(c *Config) { c.CoverPuts, c.DrainEvery = true, -1 }},
	} {
		cfg := good()
		c.change(&cfg)
		if conv, err := Start(cfg); err == nil {
			conv.Close()
			t.Fatalf("%s: started", c.name)
		}
	}
	cfg := good()
	cfg.ReplyTimeout = 254 * testRate
	conv, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	conv.Close()
	if conv.Err() != nil {
		t.Fatalf("Err after Close: %v", conv.Err())
	}

	for _, d := range []int{0, 4, 8, 16} {
		cfg := good()
		cfg.CoverPuts, cfg.DrainEvery = true, d
		conv, err := Start(cfg)
		if err != nil {
			t.Fatalf("a drain slot every %d requests: %v", d, err)
		}
		conv.Close()
	}

	if got := MaxRate(DefaultStaleAfter); got != 3*time.Second {
		t.Fatalf("MaxRate(%v) = %v", DefaultStaleAfter, got)
	}
	cfg = good()
	cfg.Rate = 3 * time.Second
	if conv, err = Start(cfg); err != nil {
		t.Fatalf("a period of 3 s: %v", err)
	}
	conv.Close()

	// 10 s over 255 is 39 215 686.3 ns, so the shortest period is one more
	// than its whole part
	if got := MinRate(DefaultReplyTimeout); got != 39215687 {
		t.Fatalf("MinRate(%v) = %d ns", DefaultReplyTimeout, got)
	}
	for _, rate := range []time.Duration{MinRate(DefaultReplyTimeout) - 1, MinRate(DefaultReplyTimeout)} {
		cfg := good()
		cfg.Rate = rate
		conv, err := Start(cfg)
		if ok := rate >= MinRate(DefaultReplyTimeout); (err == nil) != ok {
			t.Fatalf("rate %d ns: %v", rate, err)
		}
		if err == nil {
			conv.Close()
		}
	}
}
