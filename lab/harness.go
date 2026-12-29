package lab

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/relay"
)

type Config struct {
	Hops       int
	Flows      int
	Duration   time.Duration
	SendEvery  time.Duration
	CoverEvery time.Duration
	Mode       client.Mode
	Rate       time.Duration
	Jitter     time.Duration
	// every relay sends on its own clock with this period; zero forwards at once
	RelayPeriod time.Duration
	// every relay this process starts holds each data cell for an exponential
	// time of this mean before its clock or link; zero forwards as before
	RelayDelay time.Duration
	// timing does not depend on the suite, but its cost does; zero is c25519
	Suite jcrypto.Suite
	// the KEM of every link of the run, for its nodes, clients and taps alike;
	// zero is the classical link of the recorded series and not the KEM of the
	// suite, which is what zero means to a node or a client
	LinkKEM link.KEM
	Payload int
	Seed    int64
	// wraps each client's provider in the labelling oracle and fills
	// Run.Labels; relays always get the bare provider
	LabelCells bool
	Mark       *MarkConfig
	// with a positive window each flow keeps at most Window messages without an echo and
	// sends the next on an echo; SendEvery is ignored. At most 64: the client buffers 64 replies
	Window int
	// every message fills its cell, the client's MaxPayload
	FullPayload bool
	// set before any key of the run and restored on return; nil keeps the
	// policy; it is process wide, so runs with KeyMem never overlap, and nothing
	// else in the process should make keys meanwhile
	KeyMem *secmem.Policy
	// the last node of the chain runs elsewhere; Execute starts Hops-1 relays
	Exit *client.Node
	// node 1 of a chain of three runs elsewhere; Execute starts the entry and
	// the exit, and taps the last link where the exit accepts it
	Middle *client.Node
	// called once when the window opens and once after the flows stop; must not block,
	// the window deadline is already fixed when it runs
	OnWindow func(open bool)
	// non-nil runs the conversation topology; Flows is the number of conversations
	Conversation *ConversationConfig
	// the zero value is the bare loopback
	Net Network
	// flows that stay open the whole window and send by their mode, cover or
	// slots, while the harness hands them no message; drawn from StreamSilent
	Silent int
	// with a positive span every client arrives at a uniform moment of it,
	// drawn from StreamArrivals, instead of after the setup of the one before,
	// and Run.Links holds the opening and closing of every link
	Arrivals time.Duration
}

// far below the idle limit of a relay, which a flow without cover meets while
// the others arrive
const MaxArrivals = time.Minute

var keyMemRun sync.Mutex

// sets the policy for a run and gives back what restores it; nil keeps the one
// in force
func holdKeyMem(p *secmem.Policy) (release func(), err error) {
	if p == nil {
		return func() {}, nil
	}
	keyMemRun.Lock()
	prev := secmem.CurrentPolicy()
	if err := secmem.SetPolicy(*p); err != nil {
		keyMemRun.Unlock()
		return nil, err
	}
	return func() {
		_ = secmem.SetPolicy(prev)
		keyMemRun.Unlock()
	}, nil
}

// KEM of the links of a run
func (c Config) KEM() link.KEM { return linkKEM(c.LinkKEM) }

func linkKEM(k link.KEM) link.KEM {
	if k == link.KEMDefault {
		return link.KEMNone
	}
	return k
}

// Validate is the check Execute makes before it starts anything
func Validate(cfg Config) error { return cfg.withDefaults().check() }

// the client drops a reply when 64 wait unread, and an echo dropped there
// would never return its credit
const maxWindow = 64

func (c Config) check() error {
	if err := c.checkNet(); err != nil {
		return err
	}
	if err := c.checkKEM(); err != nil {
		return err
	}
	switch {
	case c.RelayDelay < 0 || c.RelayDelay > relay.MaxDelay:
		return fmt.Errorf("lab: relay delay %v outside 0..%v", c.RelayDelay, relay.MaxDelay)
	// the marked and conversation runs build their relays without the delay,
	// and an external exit does not take it, so the measure would be left out
	// of a row that names it
	case c.RelayDelay > 0 && (c.Mark != nil || c.Conversation != nil || c.Exit != nil):
		return fmt.Errorf("lab: a relay delay does not combine with marks, an external exit or the conversation topology")
	}
	switch {
	case c.Silent < 0 || c.Silent > 0 && c.Silent >= c.Flows:
		return fmt.Errorf("lab: %d silent flows of %d", c.Silent, c.Flows)
	case c.Silent > 0 && (c.Window > 0 || c.Mark != nil || c.Conversation != nil || c.Exit != nil || c.Middle != nil):
		return fmt.Errorf("lab: silent flows do not combine with a window, marks, an external node or the conversation topology")
	}
	switch {
	case c.Arrivals < 0 || c.Arrivals > MaxArrivals:
		return fmt.Errorf("lab: arrivals over %v outside 0..%v", c.Arrivals, MaxArrivals)
	case c.Arrivals > 0 && (c.Mark != nil || c.Conversation != nil || c.Exit != nil || c.Middle != nil):
		return fmt.Errorf("lab: random arrivals do not combine with marks, an external node or the conversation topology")
	case c.Arrivals > 0 && c.Hops < 2:
		return fmt.Errorf("lab: random arrivals need at least 2 hops, or there is no second link to match")
	}
	// a node elsewhere has no period or delay of the run, and the moment on
	// the exit's side of the last link is when the exit reads, not when the
	// middle writes, so no mark is scored there
	if c.Middle != nil && (c.Hops != 3 || c.Exit != nil || c.Mark != nil || c.Conversation != nil || c.RelayDelay != 0 || c.RelayPeriod != 0) {
		return fmt.Errorf("lab: an external middle needs 3 hops and no external exit, marks, conversation topology, relay delay or relay period")
	}
	if c.Conversation != nil {
		return c.checkConversation()
	}
	switch {
	case c.Window < 0 || c.Window > maxWindow:
		return fmt.Errorf("lab: window %d outside 0..%d", c.Window, maxWindow)
	// cover and a fixed schedule drop messages silently, and a dropped message
	// would hold its credit for good
	case c.Window > 0 && (c.Mark != nil || c.LabelCells || c.Mode == client.ConstantRate || c.CoverEvery > 0):
		return fmt.Errorf("lab: a window does not combine with marks, labels, a constant rate or cover")
	case c.Exit != nil && c.Mark != nil:
		return fmt.Errorf("lab: an external exit does not combine with marks")
	case c.FullPayload && c.LabelCells:
		return fmt.Errorf("lab: full payload does not combine with labels")
	case c.Hops < 1:
		return fmt.Errorf("lab: %d hops", c.Hops)
	}
	return nil
}

func (c Config) checkKEM() error {
	kem := c.KEM()
	if kem == link.KEMNone {
		return nil
	}
	// the marked series and its plan are registered over the classical link
	if c.Mark != nil {
		return fmt.Errorf("lab: a link KEM does not combine with marks")
	}
	p, err := suite.New(c.Suite)
	if err != nil {
		return err
	}
	if _, err := kem.Resolve(p); err != nil {
		return fmt.Errorf("lab: link KEM %v on %v: %w", kem, c.Suite, err)
	}
	return nil
}

// a profile without its own host would cross the class netem leaves alone, and
// a relay this process does not start listens where the profile cannot reach
func (c Config) checkNet() error {
	n := c.Net
	if err := n.checkHost(); err != nil {
		return err
	}
	if n.Host != "" {
		if c.Mark != nil || c.Exit != nil || c.Middle != nil || c.Conversation != nil {
			return fmt.Errorf("lab: a network host does not combine with marks, an external node or the conversation topology")
		}
	}
	switch {
	case n.Delay < 0 || n.Jitter < 0 || n.Jitter > n.Delay:
		return fmt.Errorf("lab: network delay %v and jitter %v", n.Delay, n.Jitter)
	case !(n.Loss >= 0 && n.Loss < 1):
		return fmt.Errorf("lab: network loss %v outside [0, 1)", n.Loss)
	case n.Host == "" && n.shaped():
		return fmt.Errorf("lab: a delay or loss needs a network host of its own")
	}
	return nil
}

func (c Config) withDefaults() Config {
	if c.Hops == 0 {
		c.Hops = 3
	}
	if c.Flows == 0 {
		c.Flows = 5
	}
	if c.Duration == 0 {
		c.Duration = 20 * time.Second
	}
	if c.Conversation != nil {
		cv := *c.Conversation
		if cv.ARate == 0 {
			cv.ARate = 200 * time.Millisecond
		}
		if cv.BRate == 0 {
			cv.BRate = cv.ARate
		}
		if c.SendEvery == 0 {
			c.SendEvery = 4 * max(cv.ARate, cv.BRate)
		}
		if cv.ReadyWithin == 0 {
			cv.ReadyWithin = defaultReadyWithin(cv, c.Hops, c.RelayPeriod)
		}
		c.Conversation = &cv
	}
	if c.SendEvery == 0 {
		c.SendEvery = 200 * time.Millisecond
	}
	if c.Suite == 0 {
		c.Suite = jcrypto.SuiteC25519
	}
	if c.Payload == 0 {
		c.Payload = 128
	}
	return c
}

// entry and exit traces of the same flow share an index, which is the ground
// truth the attack is scored against and which the attack itself never sees
type Run struct {
	Config Config
	// Entry and Exit carry the forward direction the attack scores; the Back
	// traces are the same links towards the client, counted for the cost
	Entry     []*Trace
	Exit      []*Trace
	EntryBack []*Trace
	ExitBack  []*Trace
	Sent      int
	Cells     int
	Dropped   uint64
	// cells the relays themselves dropped, from their aggregated counters
	RelayDropped uint64
	RelayPadding uint64
	// cells the delay stages of the relays passed on, and those of them held
	// back by the cell ahead
	RelayDelayed   uint64
	RelayDelayHeld uint64
	// circuits the relays closed, for any cause in relay.Counters.Broken; such a
	// flow stops before the run ends
	RelayBroken uint64
	// clients that refused a reply or a link frame from the entry
	// (Client.Refused non-nil); a circuit ended by a relay or by the far side
	// shows only in Closures
	BrokenFlows int
	// per flow, as its client saw it, whatever closed the circuit; the relay
	// counters above sum what each relay noticed and may count one circuit
	// more than once
	Closures []Closure
	// deadlines that ran out, circuits closed for idleness or age, and
	// connections or setups the relays refused; a run where any is non-zero
	// lost circuits or flows to a node limit, not to the configuration
	RelayTimedOut uint64
	RelayExpired  uint64
	RelayRefused  uint64
	// where the observation window starts on the trace clock: flows begin to
	// send only once every circuit is up, so setup falls before it
	Origin time.Duration
	// delivery latency of every message that came back, in order
	Latency []time.Duration
	// messages whose echo had not come back when the run was read
	Unanswered int
	// with Config.LabelCells, per flow; read after Execute returns, when every
	// client is closed and no cell can follow
	Labels []*Labels
	Mark   *MarkResult
	// nil for the echo topology, whose Entry, Exit and Back traces it leaves nil
	Conversation *ConversationRun
	// with Config.Window, when each echo came back on the trace clock and its
	// flow, at the index of its latency; nil without a window
	Completed []time.Duration
	EchoFlow  []int
	// with Config.Silent, per flow whether it was silent; nil without
	Silent []bool
	// with Config.Arrivals, per flow its links from the client on, the last one
	// into the exit; read after Execute returns, when every link is closed. A
	// close after ReadAt is the harness ending the run
	Links  [][]*LinkEvents
	ReadAt time.Duration
	// bytes handed to the client per message
	Payload int
	// relays this process ran, and whether the static key of every one of them
	// was locked; false when there is none
	LocalRelays int
	KeysLocked  bool
}

type node struct {
	addr  string
	pub   []byte
	relay *relay.Relay
	ln    net.Listener
	priv  *secmem.Buffer
	kem   link.KEM
	done  chan struct{}
	also  []served
}

type served struct {
	ln   net.Listener
	done chan struct{}
}

// Execute runs one configuration end to end and returns what the adversary saw
func Execute(cfg Config) (*Run, error) {
	cfg = cfg.withDefaults()
	if err := cfg.check(); err != nil {
		return nil, err
	}
	release, err := holdKeyMem(cfg.KeyMem)
	if err != nil {
		return nil, err
	}
	defer release()
	if cfg.Conversation != nil {
		return executeConversation(cfg)
	}
	if cfg.Mark != nil {
		return executeMarked(cfg, defaultMarkPlan())
	}
	provider, err := suite.New(cfg.Suite)
	if err != nil {
		return nil, err
	}
	start := time.Now()

	tap, err := newTapper(provider, cfg.KEM())
	if err != nil {
		return nil, err
	}

	exitTraces := make([]*Trace, 0, cfg.Flows)
	exitBack := make([]*Trace, 0, cfg.Flows)
	var exitMu sync.Mutex
	newExitTraces := func() (*Trace, *Trace) {
		t, back := NewTrace(start), NewTrace(start)
		exitMu.Lock()
		exitTraces = append(exitTraces, t)
		exitBack = append(exitBack, back)
		exitMu.Unlock()
		return t, back
	}
	tapExit := func(conn net.Conn, t, back *Trace) net.Conn {
		if exitFirstWriteDelay > 0 {
			conn = &slowFirstWrite{Conn: conn, delay: exitFirstWriteDelay}
		}
		return tap(conn, t, back)
	}
	// the last link carries the cells of one circuit only, so a new connection
	// on it marks a new flow for the observer
	lastHopDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		t, back := newExitTraces()
		return tapExit(conn, t, back), nil
	}
	var arriving *arrivalLinks
	if cfg.Arrivals > 0 {
		arriving = newArrivalLinks(start, cfg.Flows, cfg.Hops)
		for range cfg.Flows {
			newExitTraces()
		}
	}
	// a middle elsewhere dials a new link to the exit for every circuit, so
	// the exit's side of it tells the flows apart as the middle's side would
	var exitListener func(net.Listener) net.Listener
	if cfg.Middle != nil {
		accepted, err := newAcceptTapper(provider, cfg.KEM())
		if err != nil {
			return nil, err
		}
		exitListener = func(ln net.Listener) net.Listener {
			return &tapListener{Listener: ln, tap: func(conn net.Conn) net.Conn {
				t, back := newExitTraces()
				return accepted(conn, t, back)
			}}
		}
	}

	nodes := make([]*node, cfg.Hops)
	defer func() {
		for _, n := range nodes {
			if n != nil {
				stopNode(n)
			}
		}
	}()
	for i := cfg.Hops - 1; i >= 0; i-- {
		if i == cfg.Hops-1 && cfg.Exit != nil || i == 1 && cfg.Middle != nil {
			continue
		}
		observed, dial := i == cfg.Hops-2 && cfg.Middle == nil, linkDialer(lastHopDial)
		if arriving != nil && i < cfg.Hops-1 {
			var tapFlow func(int, net.Conn) net.Conn
			if observed {
				tapFlow = func(flow int, conn net.Conn) net.Conn { return tapExit(conn, exitTraces[flow], exitBack[flow]) }
			}
			observed, dial = true, arriving.dial(i+1, tapFlow)
		}
		var wrap func(net.Listener) net.Listener
		if i == cfg.Hops-1 {
			wrap = exitListener
		}
		n, err := startRelayWith(cfg.Net.ListenHost(), provider, nodeTiming{period: cfg.RelayPeriod, delay: cfg.RelayDelay, kem: cfg.KEM()}, echo, observed, dial, wrap)
		if err != nil {
			return nil, err
		}
		nodes[i] = n
		if arriving != nil && i > 0 {
			if err := arriving.serve(i, n, cfg.Net.ListenHost()); err != nil {
				return nil, err
			}
		}
	}

	chain := make([]client.Node, cfg.Hops)
	for i, n := range nodes {
		switch {
		case n == nil && i == 1 && cfg.Middle != nil:
			chain[i] = *cfg.Middle
			continue
		case n == nil:
			chain[i] = *cfg.Exit
			continue
		}
		chain[i] = client.Node{Addr: n.addr, StaticPub: n.pub}
	}

	entry := make([]*Trace, cfg.Flows)
	entryBack := make([]*Trace, cfg.Flows)
	var labels []*Labels
	if cfg.LabelCells {
		labels = make([]*Labels, cfg.Flows)
	}
	clients := make([]*client.Client, cfg.Flows)
	defer func() {
		for _, c := range clients {
			if c != nil {
				_ = c.Close()
			}
		}
	}()
	exitSeen := func() int {
		exitMu.Lock()
		defer exitMu.Unlock()
		return len(exitTraces)
	}
	exitSetUp := func() bool {
		exitMu.Lock()
		defer exitMu.Unlock()
		for _, t := range exitTraces {
			if t.Len() == 0 {
				return false
			}
		}
		return true
	}
	// the first frame of a forward trace is the setup of its flow
	lastSetup := func() time.Duration {
		exitMu.Lock()
		traces := append(append([]*Trace(nil), entry...), exitTraces...)
		exitMu.Unlock()
		var last time.Duration
		for _, t := range traces {
			if e := t.Events(); len(e) > 0 {
				last = max(last, e[0])
			}
		}
		return last
	}
	// real clients start at unrelated moments, so each schedule gets a random
	// phase; dialling back to back instead would put every client in phase and
	// hand the attack ties that no real network produces
	phases := rand.New(rand.NewSource(Derive(cfg.Seed, streamPhases)))
	schedule := max(cfg.Rate, cfg.CoverEvery)
	dialFlow := func(i int) error {
		var p jcrypto.CryptoProvider = provider
		if labels != nil {
			labels[i] = &Labels{}
			p = &oracle{CryptoProvider: provider, labels: labels[i]}
		}
		path := chain
		if arriving != nil {
			path = append([]client.Node(nil), chain...)
			for h := 1; h < cfg.Hops; h++ {
				path[h].Addr = arriving.addrs[h][i]
			}
		}
		c, err := client.Dial(client.Config{
			Provider:  p,
			Chain:     path,
			Mode:      cfg.Mode,
			Rate:      cfg.Rate,
			CoverRate: cfg.CoverEvery,
			Jitter:    cfg.Jitter,
			LinkKEM:   cfg.KEM(),
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				conn, err := d.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				if arriving != nil {
					conn = arriving.watch(i, 0, conn)
				}
				if entryFirstWriteDelay > 0 {
					conn = &slowFirstWrite{Conn: conn, delay: entryFirstWriteDelay}
				}
				return tap(conn, entry[i], entryBack[i]), nil
			},
		})
		if err != nil {
			return fmt.Errorf("flow %d: %w: %w", i, ErrFlowSetup, err)
		}
		clients[i] = c
		return nil
	}
	for i := range entry {
		entry[i], entryBack[i] = NewTrace(start), NewTrace(start)
	}
	if arriving != nil {
		if err := arrive(cfg, dialFlow); err != nil {
			return nil, err
		}
		if err := waitFor(func() bool { return arriving.allOpen(cfg.Hops - 1) }, 5*time.Second+cfg.Net.setupExtra(cfg.Hops)); err != nil {
			return nil, fmt.Errorf("%w: exit link: %w", ErrFlowSetup, err)
		}
	}
	for i := 0; i < cfg.Flows && arriving == nil; i++ {
		if schedule > 0 {
			time.Sleep(time.Duration(phases.Int63n(int64(schedule))))
		}
		if err := dialFlow(i); err != nil {
			return nil, err
		}
		// exit traces are labelled by the order their links open; letting the
		// next flow dial before this one's link exists would let two setups race
		// and score the attack against a wrong pairing
		if cfg.Hops >= 2 {
			if err := waitFor(func() bool { return exitSeen() == i+1 }, 5*time.Second+cfg.Net.setupExtra(cfg.Hops)); err != nil {
				return nil, fmt.Errorf("flow %d: %w: exit link: %w", i, ErrFlowSetup, err)
			}
		}
	}
	// a relay opens the last link, completes its handshake there and only then
	// writes the setup, so an origin taken once the link exists can still let
	// the setup of the last flow into the window. A setup that never comes
	// leaves its circuit closed or a relay limit counted, which marks the run
	// broken or limited instead of losing the series
	if cfg.Hops >= 2 {
		_ = waitFor(exitSetUp, 5*time.Second+cfg.Net.setupExtra(cfg.Hops))
	}

	if cfg.FullPayload {
		cfg.Payload = clients[0].MaxPayload()
	}
	var (
		latency  *latencyCollector
		windowed *windowCollector
	)
	if cfg.Window > 0 {
		windowed = newWindowCollector(clients, start, cfg.Window)
	} else {
		latency = newLatency(clients, start)
	}
	// the last client started its schedule a moment ago, so a window opening
	// now would sit in phase with it and not with the others
	if schedule > 0 {
		time.Sleep(time.Duration(phases.Int63n(int64(schedule))))
	}
	origin := openWindow(func() time.Duration { return time.Since(start) }, lastSetup())
	if cfg.OnWindow != nil {
		cfg.OnWindow(true)
	}
	var silent []bool
	if cfg.Silent > 0 {
		silent = make([]bool, cfg.Flows)
		for _, f := range PickFlows(cfg.Seed, StreamSilent, cfg.Flows, cfg.Silent) {
			silent[f] = true
		}
	}
	var sent int
	if windowed != nil {
		sent = runWindowFlows(cfg, clients, windowed, start.Add(origin+cfg.Duration))
	} else {
		sent = runFlows(cfg, clients, latency, silent, start.Add(origin+cfg.Duration))
	}
	if cfg.OnWindow != nil {
		cfg.OnWindow(false)
	}
	pending := func() int {
		if windowed != nil {
			return windowed.pending()
		}
		return latency.pending()
	}

	_ = waitFor(func() bool { return pending() == 0 }, drainLimit(cfg))
	// without echoes to wait for the drain ends at once, and the traces shifted
	// by the network or by the node measures would stop short of their windows
	time.Sleep(time.Until(start.Add(origin + cfg.Duration + cfg.Net.tail(cfg.Hops) + NodeOffset(cfg))))

	run := &Run{Config: cfg, Entry: entry, EntryBack: entryBack, Sent: sent, Origin: origin, Labels: labels, Silent: silent, Payload: max(cfg.Payload, flowField+seqField)}
	run.ReadAt = time.Since(start)
	if arriving != nil {
		run.Links = arriving.flows
	}
	if windowed != nil {
		run.Latency, run.Completed, run.EchoFlow = windowed.samples()
		run.Unanswered, run.Closures = windowed.pending(), windowed.closures()
	} else {
		run.Latency, run.Unanswered, run.Closures = latency.samples(), latency.pending(), latency.closures()
	}
	for _, c := range clients {
		run.Dropped += c.Dropped()
		if c.Broken() {
			run.BrokenFlows++
		}
	}
	run.KeysLocked = true
	for _, n := range nodes {
		if n == nil {
			continue
		}
		run.LocalRelays++
		run.KeysLocked = run.KeysLocked && n.priv.Locked()
		run.addRelay(n.relay.Stats().Snapshot())
	}
	run.KeysLocked = run.KeysLocked && run.LocalRelays > 0
	exitMu.Lock()
	run.Exit = exitTraces
	run.ExitBack = exitBack
	exitMu.Unlock()
	for _, t := range run.Entry {
		run.Cells += t.Len()
	}
	return run, nil
}

// every client at its own moment of the span, whatever the others are doing;
// returns when the last has dialled
func arrive(cfg Config, dial func(flow int) error) error {
	draws := rand.New(rand.NewSource(Derive(cfg.Seed, StreamArrivals)))
	errs := make([]error, cfg.Flows)
	var wg sync.WaitGroup
	for i := range errs {
		at := time.Duration(draws.Int63n(int64(cfg.Arrivals)))
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(at)
			errs[i] = dial(i)
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (r *Run) addRelay(c relay.Counters) {
	r.RelayDropped += c.Dropped
	r.RelayPadding += c.Padding
	r.RelayDelayed += c.Delayed
	r.RelayDelayHeld += c.DelayHeld
	r.RelayBroken += c.Broken
	r.RelayTimedOut += c.TimedOut
	r.RelayExpired += c.Expired
	r.RelayRefused += Refused(c)
}

// Refused counts what the limits of a relay turned away or held back
func Refused(c relay.Counters) uint64 {
	return c.RefusedLinks + c.RefusedBusy + c.RefusedSource + c.RefusedRate + c.RefusedSetups + c.RefusedNoCircuit + c.SlowedFrames
}

// a fixed drain would cut the latency tail of a slow schedule; a message lost
// on the way never answers, so the wait is bounded by the configuration. The
// delay takes 8 means a hop: an echo crosses 2h - 1 stages, and with 5 stages
// of a 33.25 ms mean the bound of 300 ms + 24 means leaves P(Gamma(5) > 33.02)
// = 2.6e-10 of the echoes behind
func drainLimit(cfg Config) time.Duration {
	return 300*time.Millisecond + time.Duration(4*cfg.Hops)*(cfg.Rate+cfg.RelayPeriod+cfg.Jitter) +
		time.Duration(8*cfg.Hops)*cfg.RelayDelay + cfg.Net.drainExtra(cfg.Hops)
}

// the mean wait the node measures add before the last link: h - 1 hops on the
// way there, each half a period of its clock and the mean of its delay
func NodeOffset(cfg Config) time.Duration {
	return time.Duration(cfg.Hops-1) * (cfg.RelayPeriod/2 + cfg.RelayDelay)
}

// a frame on the origin counts inside the window, and a coarse clock can give
// the last setup frame and the origin the same reading
func openWindow(now func() time.Duration, lastSetup time.Duration) time.Duration {
	origin := now()
	for origin <= lastSetup {
		time.Sleep(time.Millisecond)
		origin = now()
	}
	return origin
}

// set only by tests: holds back the first write on every exit link, the
// handshake its relay starts, so the setup behind it is late on purpose
var exitFirstWriteDelay time.Duration

// set only by tests: holds back the first write on every entry link, the
// client's handshake, past the handshake deadline of the entry
var entryFirstWriteDelay time.Duration

type slowFirstWrite struct {
	net.Conn
	delay time.Duration
	once  sync.Once
}

func (c *slowFirstWrite) Write(b []byte) (int, error) {
	c.once.Do(func() { time.Sleep(c.delay) })
	return c.Conn.Write(b)
}

func waitFor(cond func() bool, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %v", limit)
		}
		time.Sleep(time.Millisecond)
	}
	return nil
}

// whether a flow's circuit closed before the run was read, and when on the
// trace clock
type Closure struct {
	Closed bool
	At     time.Duration
}

// pairs a reply with the message that caused it by the sequence number the
// exit echoes back, so a lost message cannot shift every later pairing; the
// end of a client's replies is the end of its circuit
type latencyCollector struct {
	mu     sync.Mutex
	start  time.Time
	sent   []map[uint64]time.Time
	out    []time.Duration
	closed []Closure
}

const (
	flowField = 2
	seqField  = 8
)

func newLatency(clients []*client.Client, start time.Time) *latencyCollector {
	l := &latencyCollector{start: start, sent: make([]map[uint64]time.Time, len(clients)), closed: make([]Closure, len(clients))}
	for i, c := range clients {
		l.sent[i] = make(map[uint64]time.Time)
		go func(flow int, c *client.Client) {
			for reply := range c.Replies() {
				if len(reply) < flowField+seqField {
					continue
				}
				seq := binary.BigEndian.Uint64(reply[flowField : flowField+seqField])
				l.mu.Lock()
				if at, ok := l.sent[flow][seq]; ok {
					l.out = append(l.out, time.Since(at))
					delete(l.sent[flow], seq)
				}
				l.mu.Unlock()
			}
			l.mu.Lock()
			l.closed[flow] = Closure{Closed: true, At: time.Since(l.start)}
			l.mu.Unlock()
		}(i, c)
	}
	return l
}

func (l *latencyCollector) closures() []Closure {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Closure(nil), l.closed...)
}

func (l *latencyCollector) mark(flow int, seq uint64) {
	l.mu.Lock()
	l.sent[flow][seq] = time.Now()
	l.mu.Unlock()
}

func (l *latencyCollector) unmark(flow int, seq uint64) {
	l.mu.Lock()
	delete(l.sent[flow], seq)
	l.mu.Unlock()
}

func (l *latencyCollector) pending() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, m := range l.sent {
		n += len(m)
	}
	return n
}

func (l *latencyCollector) samples() []time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]time.Duration, len(l.out))
	copy(out, l.out)
	return out
}

// sending stops where the window closes, so a message is counted only if it
// was handed over inside the window; a silent flow sends none, and the gaps of
// the others keep the streams of their flow numbers
func runFlows(cfg Config, clients []*client.Client, latency *latencyCollector, silent []bool, deadline time.Time) int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	sent := 0

	for i, c := range clients {
		if silent != nil && silent[i] {
			continue
		}
		wg.Add(1)
		go func(flow int, c *client.Client) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(Derive(cfg.Seed, streamGaps, uint64(flow))))
			payload := make([]byte, max(cfg.Payload, flowField+seqField))
			binary.BigEndian.PutUint16(payload[:flowField], uint16(flow))
			local := 0
			defer func() {
				mu.Lock()
				sent += local
				mu.Unlock()
			}()
			for time.Now().Before(deadline) {
				// exponential gaps: a real conversation is bursty, and a
				// regular pattern would make the attack unrealistically easy
				gap := time.Duration(rng.ExpFloat64() * float64(cfg.SendEvery))
				time.Sleep(gap)
				if !time.Now().Before(deadline) {
					break
				}
				seq := uint64(local)
				binary.BigEndian.PutUint64(payload[flowField:flowField+seqField], seq)
				latency.mark(flow, seq)
				if err := c.Send(payload); err != nil {
					latency.unmark(flow, seq)
					return
				}
				local++
			}
		}(i, c)
	}
	wg.Wait()
	return sent
}

// the closed loop of a window: each flow has its own lock and state, so no
// flow waits on another's echoes, and a matched echo hands its flow one credit
// back
type windowCollector struct {
	start  time.Time
	flows  []*windowFlow
	credit []chan struct{}
}

type windowFlow struct {
	mu        sync.Mutex
	sent      map[uint64]time.Time
	latency   []time.Duration
	completed []time.Duration
	closed    Closure
}

func newWindowCollector(clients []*client.Client, start time.Time, window int) *windowCollector {
	w := &windowCollector{start: start, flows: make([]*windowFlow, len(clients)), credit: make([]chan struct{}, len(clients))}
	for i, c := range clients {
		f := &windowFlow{sent: make(map[uint64]time.Time)}
		w.flows[i] = f
		w.credit[i] = make(chan struct{}, window)
		for range window {
			w.credit[i] <- struct{}{}
		}
		go func(f *windowFlow, credit chan struct{}, c *client.Client) {
			for reply := range c.Replies() {
				if len(reply) < flowField+seqField {
					continue
				}
				seq := binary.BigEndian.Uint64(reply[flowField : flowField+seqField])
				f.mu.Lock()
				at, ok := f.sent[seq]
				if ok {
					f.latency = append(f.latency, time.Since(at))
					f.completed = append(f.completed, time.Since(start))
					delete(f.sent, seq)
				}
				f.mu.Unlock()
				if ok {
					select {
					case credit <- struct{}{}:
					default:
					}
				}
			}
			f.mu.Lock()
			f.closed = Closure{Closed: true, At: time.Since(start)}
			f.mu.Unlock()
		}(f, w.credit[i], c)
	}
	return w
}

func (w *windowCollector) mark(flow int, seq uint64) {
	f := w.flows[flow]
	f.mu.Lock()
	f.sent[seq] = time.Now()
	f.mu.Unlock()
}

func (w *windowCollector) unmark(flow int, seq uint64) {
	f := w.flows[flow]
	f.mu.Lock()
	delete(f.sent, seq)
	f.mu.Unlock()
	select {
	case w.credit[flow] <- struct{}{}:
	default:
	}
}

func (w *windowCollector) pending() int {
	n := 0
	for _, f := range w.flows {
		f.mu.Lock()
		n += len(f.sent)
		f.mu.Unlock()
	}
	return n
}

// flow by flow in the order of their numbers
func (w *windowCollector) samples() (latency, completed []time.Duration, flows []int) {
	latency, completed, flows = []time.Duration{}, []time.Duration{}, []int{}
	for i, f := range w.flows {
		f.mu.Lock()
		latency = append(latency, f.latency...)
		completed = append(completed, f.completed...)
		for range f.latency {
			flows = append(flows, i)
		}
		f.mu.Unlock()
	}
	return latency, completed, flows
}

func (w *windowCollector) closures() []Closure {
	out := make([]Closure, len(w.flows))
	for i, f := range w.flows {
		f.mu.Lock()
		out[i] = f.closed
		f.mu.Unlock()
	}
	return out
}

// a message leaves as soon as its flow holds a credit, so the chain is kept
// as busy as the window lets it; sending stops where the window closes
func runWindowFlows(cfg Config, clients []*client.Client, w *windowCollector, deadline time.Time) int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	sent := 0
	for i, c := range clients {
		wg.Add(1)
		go func(flow int, c *client.Client) {
			defer wg.Done()
			timer := time.NewTimer(time.Until(deadline))
			defer timer.Stop()
			payload := make([]byte, max(cfg.Payload, flowField+seqField))
			binary.BigEndian.PutUint16(payload[:flowField], uint16(flow))
			local := 0
			defer func() {
				mu.Lock()
				sent += local
				mu.Unlock()
			}()
			for {
				select {
				case <-w.credit[flow]:
				case <-timer.C:
					return
				}
				if !time.Now().Before(deadline) {
					return
				}
				seq := uint64(local)
				binary.BigEndian.PutUint64(payload[flowField:flowField+seqField], seq)
				w.mark(flow, seq)
				if err := c.Send(payload); err != nil {
					w.unmark(flow, seq)
					return
				}
				local++
			}
		}(i, c)
	}
	wg.Wait()
	return sent
}

// the exit echoes, which is what lets a run measure delivery latency
func echo(_ uint64, payload []byte) []byte { return payload }

func startNode(provider jcrypto.CryptoProvider, period time.Duration, observed bool, dial func(context.Context, string, string) (net.Conn, error)) (*node, error) {
	return startNodeAt("127.0.0.1", provider, period, observed, dial)
}

func startNodeAt(host string, provider jcrypto.CryptoProvider, period time.Duration, observed bool, dial func(context.Context, string, string) (net.Conn, error)) (*node, error) {
	return startRelayAt(host, provider, period, echo, observed, dial)
}

func startRelay(provider jcrypto.CryptoProvider, period time.Duration, deliver relay.Deliver, observed bool, dial func(context.Context, string, string) (net.Conn, error)) (*node, error) {
	return startRelayAt("127.0.0.1", provider, period, deliver, observed, dial)
}

func startRelayAt(host string, provider jcrypto.CryptoProvider, period time.Duration, deliver relay.Deliver, observed bool, dial func(context.Context, string, string) (net.Conn, error)) (*node, error) {
	return startRelayWith(host, provider, nodeTiming{period: period}, deliver, observed, dial, nil)
}

// E2EKEM of every contact card of the harness: the recorded series ran without
// one, and rows stay comparable with them only on the same handshake
const E2EKEM = e2e.KEMNone

// E2ERenew of the clients of the conversation and events runs, for the same
// reason: none renews its keys
const E2ERenew time.Duration = 0

// of every node of the harness on either suite, not the default of the suite, so
// that flows arriving together meet the limit they met in the recorded series
const maxHandshakes = relay.DefaultMaxHandshakes

// the relay's own clock, delay and link KEM; a zero kem is the classical link
type nodeTiming struct {
	period, delay time.Duration
	kem           link.KEM
}

func startRelayWith(host string, provider jcrypto.CryptoProvider, timing nodeTiming, deliver relay.Deliver, observed bool, dial func(context.Context, string, string) (net.Conn, error), wrap func(net.Listener) net.Listener) (*node, error) {
	priv, pub, err := provider.GenerateEphemeral()
	if err != nil {
		return nil, err
	}
	cfg := relay.Config{
		AllowAnonymous: true,
		LinkKEM:        linkKEM(timing.kem),
		Provider:       provider,
		StaticPriv:     priv,
		StaticPub:      pub,
		Deliver:        deliver,
		Period:         timing.period,
		Delay:          timing.delay,
		MaxHandshakes:  maxHandshakes,
	}
	withoutSourceLimits(&cfg)
	if observed {
		cfg.Dial = dial
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		priv.Release()
		return nil, err
	}
	if wrap != nil {
		ln = wrap(ln)
	}
	n, err := serveRelay(cfg, ln)
	if err != nil {
		_ = ln.Close()
		priv.Release()
		return nil, err
	}
	return n, nil
}

// every circuit of a run reaches the relays from the loopback address, so a
// per-source limit would count the whole run as one peer
func withoutSourceLimits(cfg *relay.Config) {
	cfg.MaxHandshakesPerSource, cfg.MaxLinksPerSource = -1, -1
	cfg.SourceLinkRate, cfg.SourceSetupRate = -1, -1
}

// the node owns the listener and the key from here on, unless it fails
func serveRelay(cfg relay.Config, ln net.Listener) (*node, error) {
	r, err := relay.New(cfg)
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Serve(ln) }()
	return &node{addr: ln.Addr().String(), pub: cfg.StaticPub, relay: r, ln: ln, priv: cfg.StaticPriv, kem: cfg.LinkKEM, done: done}, nil
}

// one more address of the same node
func (n *node) serveAlso(host string) (string, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return "", err
	}
	n.serveOn(ln)
	return ln.Addr().String(), nil
}

func (n *node) serveOn(ln net.Listener) {
	s := served{ln: ln, done: make(chan struct{})}
	n.also = append(n.also, s)
	go func() { defer close(s.done); _ = n.relay.Serve(ln) }()
}

func stopNode(n *node) {
	n.relay.Close()
	for _, s := range append(n.also, served{n.ln, n.done}) {
		_ = s.ln.Close()
		<-s.done
	}
	n.priv.Release()
}
