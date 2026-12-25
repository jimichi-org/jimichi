package lab

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"time"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/conversation"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/mailbox"
	"github.com/jimichi-org/jimichi/relay"
)

// Cut is what the adversary of an events run does to the target's circuit
type Cut int

const (
	// the same moment with nothing done at it
	CutNone Cut = iota
	// the link from the target's client to the entry
	CutClient
	// the link into the exit that carries the target, taken from the truth: the
	// worst case, as an adversary would have to guess it
	CutExit
)

// EventsConfig is a chain of authenticated relays on their own clocks and the
// clients of Clients/2 conversations, one circuit each over links of its own
type EventsConfig struct {
	Hops, Clients int
	Suite         jcrypto.Suite
	Cut           Cut
	Seed          int64
	// the clock of the relays and the request period of the clients
	Period, Rate    time.Duration
	CircuitLifetime time.Duration
	// clients dial at uniform moments of Arrivals; the event comes Settle and
	// Before later plus a uniform part of Spread, and the run ends After it.
	// Every circuit must be up by Before ahead of the earliest event
	Arrivals, Settle, Before, Spread, After time.Duration
}

// WithDefaults is the configuration ExecuteEvents runs for c
func (c EventsConfig) WithDefaults() EventsConfig {
	if c.Hops == 0 {
		c.Hops = 3
	}
	if c.Clients == 0 {
		c.Clients = 6
	}
	if c.Suite == 0 {
		c.Suite = jcrypto.SuiteC25519
	}
	for _, d := range []struct {
		v    *time.Duration
		zero time.Duration
	}{
		{&c.Period, 190 * time.Millisecond}, {&c.Rate, 200 * time.Millisecond}, {&c.CircuitLifetime, time.Hour},
		{&c.Arrivals, 10 * time.Second}, {&c.Settle, 3 * time.Second}, {&c.Before, 5 * time.Second},
		{&c.Spread, 10 * time.Second}, {&c.After, 15 * time.Second},
	} {
		if *d.v == 0 {
			*d.v = d.zero
		}
	}
	return c
}

func (c EventsConfig) check() error {
	maxHops := 4
	if c.Suite == jcrypto.SuiteGOST {
		maxHops = 3
	}
	switch {
	case c.Hops < 2 || c.Hops > maxHops:
		return fmt.Errorf("lab: %d hops of an events run outside 2..%d", c.Hops, maxHops)
	case c.Clients < 2 || c.Clients%2 != 0 || c.Clients > relay.DefaultMaxLinks:
		return fmt.Errorf("lab: %d clients of an events run: an even number, at least 2 and at most %d", c.Clients, relay.DefaultMaxLinks)
	case c.Cut < CutNone || c.Cut > CutExit:
		return fmt.Errorf("lab: cut %d", c.Cut)
	case c.Rate < conversation.MinRate(conversation.DefaultReplyTimeout):
		return fmt.Errorf("lab: request period %v", c.Rate)
	}
	for _, d := range []time.Duration{c.Period, c.CircuitLifetime, c.Arrivals, c.Settle, c.Before, c.Spread, c.After} {
		if d < 0 {
			return fmt.Errorf("lab: a negative span %v of an events run", d)
		}
	}
	return nil
}

// ValidateEvents is the check ExecuteEvents makes before it starts anything
func ValidateEvents(cfg EventsConfig) error { return cfg.WithDefaults().check() }

// EventLink is one connection as an observer of it sees it, and the client
// whose circuit it carries, which he does not. Closed is -1 for a link that did
// not close before the run was read; Frames are those towards the exit
type EventLink struct {
	Flow           int
	Opened, Closed time.Duration
	Frames         []time.Duration
}

type EventsRun struct {
	Config EventsConfig
	Target int
	// when the cut was made, or would have been, on the clock of the links; -1
	// for a run that was not ready
	At, ReadAt time.Duration
	// every circuit was up in time and one link per client and hop was open at
	// the event; a run that was not ready ends there
	Ready bool
	// per hop, the link into it, in the order the links opened: rebuilt circuits
	// add links of the same client
	Links [][]EventLink
	// summed over the relays at the event, before the cut
	Broken, TimedOut, Expired, Refused uint64
	Rebuilds                           uint64
	KeysLocked                         bool
}

type liveLink struct {
	flow   int
	raw    net.Conn
	events *LinkEvents
	frames *Trace
}

// every connection of a run by hop. The flow of a link after the first is told
// by the address dialled, as in arrivalLinks, and there may be several to a
// flow, since a client rebuilds
type eventLog struct {
	start time.Time
	tap   func(conn net.Conn, out, in *Trace) net.Conn

	mu   sync.Mutex
	hops [][]*liveLink
}

func (l *eventLog) add(flow, hop int, conn net.Conn) net.Conn {
	k := &liveLink{flow: flow, raw: conn, events: NewLinkEvents(l.start), frames: NewTrace(l.start)}
	k.events.Open(time.Now())
	l.mu.Lock()
	l.hops[hop] = append(l.hops[hop], k)
	l.mu.Unlock()
	return l.tap(&watchedConn{Conn: conn, events: k.events}, k.frames, NewTrace(l.start))
}

func (l *eventLog) dial(hop int, flowOf func(addr string) (int, bool)) linkDialer {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		flow, ok := flowOf(addr)
		if !ok {
			return nil, fmt.Errorf("lab: no client of hop %d at %s", hop, addr)
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return l.add(flow, hop, conn), nil
	}
}

func (l *eventLog) links(hop int) []*liveLink {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]*liveLink(nil), l.hops[hop]...)
}

// one link per client on every hop, none of them closed, a frame on each
func (l *eventLog) settled(clients int) bool {
	for hop := range l.hops {
		links := l.links(hop)
		if len(links) != clients {
			return false
		}
		seen := make([]bool, clients)
		for _, k := range links {
			if seen[k.flow] || k.events.Closed() >= 0 || k.frames.Len() == 0 {
				return false
			}
			seen[k.flow] = true
		}
	}
	return true
}

// a reset, as an adversary on the path would inject one: neither end says
// goodbye. The moment is taken first, so nothing it causes comes before it
func (l *eventLog) cut(hop, flow int) (time.Duration, error) {
	for _, k := range l.links(hop) {
		if k.flow != flow || k.events.Closed() >= 0 {
			continue
		}
		at := time.Now()
		if tcp, ok := k.raw.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
		k.events.Close(at)
		_ = k.raw.Close()
		return at.Sub(l.start), nil
	}
	return 0, errors.New("lab: no open link to cut")
}

func (l *eventLog) snapshot(readAt time.Duration) [][]EventLink {
	out := make([][]EventLink, len(l.hops))
	for hop := range out {
		out[hop] = []EventLink{}
		for _, k := range l.links(hop) {
			e := EventLink{Flow: k.flow, Opened: k.events.Opened(), Closed: k.events.Closed(), Frames: []time.Duration{}}
			if e.Opened > readAt {
				continue
			}
			if e.Closed > readAt {
				e.Closed = -1
			}
			for _, f := range k.frames.Events() {
				if f <= readAt {
					e.Frames = append(e.Frames, f)
				}
			}
			out[hop] = append(out[hop], e)
		}
	}
	return out
}

// what a run draws from its seed; the cut is not among it, so the runs of one
// seed differ in the cut alone
type eventsPlan struct {
	arrivals []time.Duration
	target   int
	event    time.Duration
}

func planEvents(cfg EventsConfig) eventsPlan {
	draws := rand.New(rand.NewSource(Derive(cfg.Seed, StreamEvents)))
	within := func(span time.Duration) time.Duration {
		return time.Duration(draws.Float64() * float64(span))
	}
	p := eventsPlan{arrivals: make([]time.Duration, cfg.Clients)}
	for i := range p.arrivals {
		p.arrivals[i] = within(cfg.Arrivals)
	}
	p.target = draws.Intn(cfg.Clients)
	p.event = cfg.Arrivals + cfg.Settle + cfg.Before + within(cfg.Spread)
	return p
}

// waitFor asks once more when its time is spent, and a slow dial can bring the
// first question past the deadline, so the clock is read after the answer
func upInTime(settled func() bool, by time.Time) bool {
	err := waitFor(settled, max(time.Until(by), 0))
	return err == nil && !time.Now().After(by)
}

// ExecuteEvents runs one chain, makes its cut and records when every link
// opened and closed and when its frames passed
func ExecuteEvents(cfg EventsConfig) (*EventsRun, error) {
	cfg = cfg.WithDefaults()
	if err := cfg.check(); err != nil {
		return nil, err
	}
	p, err := suite.New(cfg.Suite)
	if err != nil {
		return nil, err
	}
	tap, err := newTapper(p, link.KEMNone)
	if err != nil {
		return nil, err
	}
	store, err := mailbox.NewStore(p, mailbox.DefaultLimits(), nil)
	if err != nil {
		return nil, err
	}
	defer store.Close()

	plan := planEvents(cfg)
	start := time.Now()
	log := &eventLog{start: start, tap: tap, hops: make([][]*liveLink, cfg.Hops)}
	nodes, chain, addrs, err := startRosterWith(p, cfg.Hops, rosterOptions{
		period: cfg.Period, lifetime: cfg.CircuitLifetime, deliver: store.Deliver, addrs: cfg.Clients,
		dial: func(hop int, addrs []string) linkDialer {
			flowAt := make(map[string]int, len(addrs))
			for f, addr := range addrs {
				flowAt[addr] = f
			}
			return log.dial(hop, func(addr string) (int, bool) { f, ok := flowAt[addr]; return f, ok })
		},
	})
	defer func() {
		for _, n := range nodes {
			stopNode(n)
		}
	}()
	if err != nil {
		return nil, err
	}

	peers := make([]*eventPeer, cfg.Clients)
	defer func() {
		for _, e := range peers {
			if e != nil {
				e.close()
			}
		}
	}()
	for i := range peers {
		path := append([]client.Node(nil), chain...)
		for h := 1; h < cfg.Hops; h++ {
			path[h].Addr = addrs[h][i]
		}
		if peers[i], err = newEventPeer(p, chain[cfg.Hops-1].Addr, client.Config{
			Provider: p, Chain: path, LinkKEM: link.KEMNone,
			Dial: log.dial(0, func(string) (int, bool) { return i, true }),
		}); err != nil {
			return nil, err
		}
	}

	run := &EventsRun{Config: cfg, Target: plan.target, At: -1, KeysLocked: true}
	var arriving sync.WaitGroup
	for i, e := range peers {
		arriving.Add(1)
		go func() {
			defer arriving.Done()
			time.Sleep(time.Until(start.Add(plan.arrivals[i])))
			// a client that fails to come leaves the run not ready
			_ = e.start(cfg.Rate, peers[i^1].id.Card())
		}()
	}
	arriving.Wait()
	if upInTime(func() bool { return log.settled(cfg.Clients) }, start.Add(cfg.Arrivals+cfg.Settle)) {
		time.Sleep(time.Until(start.Add(plan.event)))
		for _, n := range nodes {
			c := n.relay.Stats().Snapshot()
			run.Broken += c.Broken
			run.TimedOut += c.TimedOut
			run.Expired += c.Expired
			run.Refused += Refused(c)
		}
		run.Ready = log.settled(cfg.Clients)
	}
	if run.Ready {
		switch cfg.Cut {
		case CutNone:
			run.At = time.Since(start)
		case CutClient:
			run.At, err = log.cut(0, plan.target)
		case CutExit:
			run.At, err = log.cut(cfg.Hops-1, plan.target)
		}
		if err != nil {
			run.Ready, run.At = false, -1
		} else {
			time.Sleep(time.Until(start.Add(run.At + cfg.After)))
		}
	}
	run.ReadAt = time.Since(start)
	run.Links = log.snapshot(run.ReadAt)
	for _, n := range nodes {
		run.KeysLocked = run.KeysLocked && n.priv.Locked()
	}
	for _, e := range peers {
		if e.conv != nil {
			run.Rebuilds += e.conv.Stats().Rebuilds
		}
	}
	return run, nil
}

// one client -peer: a request every period with a put in each, and a rebuild
// of its circuit when that ends. It is given no message: on the wire a request
// is a cell whatever it holds
type eventPeer struct {
	p     jcrypto.CryptoProvider
	fetch *secmem.Buffer
	id    *e2e.Identity
	dial  func(context.Context) (conversation.Circuit, error)
	conv  *conversation.Conversation
}

func newEventPeer(p jcrypto.CryptoProvider, mailboxAddr string, cfg client.Config) (*eventPeer, error) {
	e := &eventPeer{p: p, dial: func(ctx context.Context) (conversation.Circuit, error) {
		c, err := client.DialContext(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return c, nil
	}}
	var err error
	if e.fetch, err = newFetch(); err != nil {
		return nil, err
	}
	queue, err := mailbox.QueueID(p, e.fetch.Bytes())
	if err == nil {
		e.id, err = e2e.NewIdentity(p, E2EKEM, mailboxAddr, queue)
	}
	if err != nil {
		e.close()
		return nil, err
	}
	return e, nil
}

func (e *eventPeer) start(rate time.Duration, contact e2e.Card) error {
	first, err := e.dial(context.Background())
	if err != nil {
		return err
	}
	if e.conv, err = conversation.Start(conversation.Config{
		Provider: e.p, Self: e.id, Fetch: e.fetch, First: first, Dial: e.dial, Rate: rate, CoverPuts: true,
		Session: e2e.Options{RenewEvery: E2ERenew},
	}); err != nil {
		_ = first.Close()
		return err
	}
	return e.conv.Pair(contact)
}

func (e *eventPeer) close() {
	if e.conv != nil {
		e.conv.Close()
	}
	if e.id != nil {
		e.id.Close()
	}
	e.fetch.Release()
}
