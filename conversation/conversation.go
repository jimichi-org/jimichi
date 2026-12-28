// Package conversation drives a client's conversation with one contact over a
// circuit that ends on a mailbox: one request per tick, a window of puts in
// flight, a sticky record after a refused put, and a new circuit through the
// same entry when one ends.
package conversation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
)

const (
	DefaultWindow       = 16
	DefaultKeepalive    = 30 * time.Second
	DefaultStaleAfter   = 90 * time.Second
	DefaultReplyTimeout = 10 * time.Second
	DefaultRebuildFor   = 10 * time.Minute
	DefaultMaxRefusals  = 3
	DefaultOutbox       = 256
	DefaultHold         = 16
	DefaultInbox        = 256

	firstPause = time.Second
	maxPause   = time.Minute
	// replies wait here for the loop. A circuit that dropped one when its own
	// buffer filled would shift every match after it, so the reply timeout must
	// end a circuit before this many requests are in flight
	replyBuffer = 256
)

var (
	ErrContactChanged = errors.New("conversation: another contact card after pinning")
	ErrRefused        = errors.New("conversation: too many replies refused")
	ErrRebuild        = errors.New("conversation: no new circuit in time")
	ErrClosed         = errors.New("conversation: closed")

	// the classes of a circuit end besides the circuit's own refusal: none of
	// them carries what the cause said, which could name a node
	ErrReplyTimeout = errors.New("conversation: no reply in time")
	ErrSendFailed   = errors.New("conversation: send failed")

	errSmallCircuit = errors.New("conversation: the circuit cannot carry a request")
)

// what the conversation needs of a circuit; client.Client has it. The driver
// zeroes the payload once Send returns, so Send may keep only a copy, and a
// copy holds F: client.Client queues one at a fixed rate and, under zeroing,
// clears it once sealed and at Close. Replies is closed when the circuit ends.
// Close may come twice, and from another goroutine while a Send waits: it makes
// that Send return
type Circuit interface {
	Send([]byte) error
	Replies() <-chan []byte
	Refused() error
	MaxPayload() int
	Close() error
}

type Config struct {
	Provider jcrypto.CryptoProvider
	Self     *e2e.Identity
	// F, whose queue is the one in the card of Self
	Fetch *secmem.Buffer
	First Circuit
	// builds the next circuit through the same entry to the same mailbox. The
	// context ends with the conversation, whose Close waits for Dial to return
	Dial      func(context.Context) (Circuit, error)
	Rate      time.Duration
	CoverPuts bool
	// with CoverPuts a request whose tag is DrainEvery-1 modulo DrainEvery
	// carries no put, so a backlog in the peer's queue drains; 0 turns it
	// off, else 4, 8 or 16, and only with CoverPuts
	DrainEvery int
	// zero picks the default for each of these; a Window of 1 needs CoverPuts
	Window       int
	Keepalive    time.Duration
	StaleAfter   time.Duration
	ReplyTimeout time.Duration
	RebuildFor   time.Duration
	MaxRefusals  int
	// a zero StaleFetches becomes StaleAfter / Rate, a zero HandshakeLife what
	// handshakeLife gives and a nil Now the one below
	Session             e2e.Options
	Outbox, Hold, Inbox int
	Now                 func() time.Time
	// told of every circuit end and rebuild, from the loop; it must not block
	Events func(Event)
}

type EventKind uint8

const (
	CircuitEnded EventKind = iota + 1
	CircuitRebuilt
)

// Cause of an end is the circuit's refusal class, ErrReplyTimeout,
// ErrSendFailed, or nil when the far side closed it
type Event struct {
	Kind  EventKind
	Cause error
}

// the counters of the conversation; none names a node, a queue or a message
type Stats struct {
	Paired bool
	State  e2e.State
	Epoch  uint64
	// requests sent, those with a put, puts refused (10 or 11), ticks the
	// window kept a put back, replies with a record
	Requests, Puts, PutRefused, WindowFull, Hits uint64
	BadReplies                                   uint64
	// requests the drain schedule sent without a put, asks of an unconfirmed
	// responder the mailbox stored, records the initiator sealed to an ask
	DrainSlots, Asks, Answers uint64
	// requests whose circuit ended before their reply
	Unanswered uint64
	// circuits rebuilt, and circuits that ended in a refused reply
	Rebuilds, Refusals                       uint64
	OutboxDropped, HeldDropped, InboxDropped uint64
	// the last record of the contact that opened; zero before the first
	LastOpened time.Time
	Session    e2e.Stats
}

type counters struct {
	requests, puts, putRefused, windowFull, hits atomic.Uint64
	badReplies, unanswered, rebuilds, refusals   atomic.Uint64
	outboxDropped, heldDropped, inboxDropped     atomic.Uint64
	drainSlots, asks, answers                    atomic.Uint64
}

type put struct {
	rec   []byte
	epoch uint64
	// a record the session offers; it alone knows when the offer ends
	handshake bool
	// how many records of data had been sealed with this one; zero for a
	// handshake
	order uint64
	// the message a real record carries; nil for a dummy, a handshake and a
	// copy of the sticky record, which keeps its own
	body   *item
	sticky *sticky
}

// the one data record put as copies until the mailbox stores one: the confirming
// record, an ask, an answer, the probe in stall mode, or one whose outcome is
// unknown. endCircuit says when it outlives its circuit
type sticky struct {
	rec   []byte
	order uint64
	ask   bool
	body  *item
}

type request struct {
	tag    uint16
	put    *put
	sentAt time.Time
	// the first tick that found it past the reply timeout
	lateAt time.Time
}

type circuitEvent struct {
	gen   uint64
	reply []byte
	ended bool
}

type dialResult struct {
	circ Circuit
	err  error
}

type pairRequest struct {
	card e2e.Card
	err  chan error
}

type Conversation struct {
	cfg  Config
	opts e2e.Options
	// the loop runs in its own goroutine; tests drive the handlers directly
	async      bool
	firstPause time.Duration

	// owned by the loop
	session  *e2e.Session
	peer     e2e.Card
	epoch    uint64
	circ     Circuit
	gen      uint64
	quit     chan struct{}
	tag      uint16
	pending  []*request
	inflight int
	sticky   *sticky
	// the records of an unknown outcome waiting to become the sticky one, by
	// the order of sealing
	repeats []*sticky
	stall   bool
	// data records were taken off: the next one sealed is sticky, and owed counts
	// the seals still due in their place, a dummy for want of a message
	again  bool
	owed   int
	sealed uint64
	// the last record sealed fresh took its place for a part of a renewal
	partLast bool
	// the responder's ask after a lost fetch and when the mailbox stored the
	// last one, the initiator's last answer, and how many of each this epoch
	ask            bool
	askedAt        time.Time
	answeredAt     time.Time
	asksInEpoch    int
	answersInEpoch int
	lastSealed     time.Time
	// when the last put of this epoch whose outcome came back was sent, a refused one
	// too, or the start of the epoch before the first; and how many more replies a
	// responder cut off for long takes before it seals a message (isCutOff)
	reachedAt    time.Time
	catchUp      int
	held         [][]byte
	refusedAt    []time.Time
	rebuildSince time.Time
	pause        time.Duration
	nextDial     time.Time
	dialing      bool
	finished     bool
	tornDown     bool

	events   chan circuitEvent
	dialed   chan dialResult
	pairs    chan pairRequest
	stop     chan struct{}
	stopOnce sync.Once
	// ends with the conversation, for the dial under way
	dialCtx  context.Context
	stopDial context.CancelFunc
	wg       sync.WaitGroup
	done     chan struct{}
	messages chan []byte

	n counters

	mu sync.Mutex
	// circ, for Close
	sending    Circuit
	outbox     outbox
	ended      bool
	err        error
	shared     *e2e.Session
	lastOpened time.Time
}

// Start takes the first circuit and ticks every Rate until Close or the end
// of the conversation
func Start(cfg Config) (*Conversation, error) {
	c, err := newConversation(cfg)
	if err != nil {
		return nil, err
	}
	c.launch()
	return c, nil
}

func newConversation(cfg Config) (*Conversation, error) {
	if cfg.Provider == nil || cfg.Self == nil || cfg.Fetch == nil || cfg.First == nil || cfg.Dial == nil {
		return nil, errors.New("conversation: a provider, an identity, a fetch capability, a circuit and Dial are required")
	}
	if cfg.Rate <= 0 {
		return nil, errors.New("conversation: no request period")
	}
	if got := cfg.First.MaxPayload(); got < mailbox.RequestSize {
		return nil, fmt.Errorf("%w: %d bytes for a %d-byte request", errSmallCircuit, got, mailbox.RequestSize)
	}
	own := cfg.Self.Card()
	if own.Suite != cfg.Provider.Suite() {
		return nil, e2e.ErrCard
	}
	f := cfg.Fetch.Bytes()
	if len(f) != mailbox.CapSize || allZero(f) {
		return nil, mailbox.ErrCap
	}
	queue, err := mailbox.QueueIDSecret(cfg.Provider, f)
	if err != nil {
		return nil, err
	}
	if queue != own.Queue {
		return nil, errors.New("conversation: the card names a queue the capability does not fetch")
	}

	cfg.Window = pick(cfg.Window, DefaultWindow)
	cfg.Keepalive = pick(cfg.Keepalive, DefaultKeepalive)
	cfg.StaleAfter = pick(cfg.StaleAfter, DefaultStaleAfter)
	cfg.ReplyTimeout = pick(cfg.ReplyTimeout, DefaultReplyTimeout)
	cfg.RebuildFor = pick(cfg.RebuildFor, DefaultRebuildFor)
	cfg.MaxRefusals = pick(cfg.MaxRefusals, DefaultMaxRefusals)
	cfg.Outbox = pick(cfg.Outbox, DefaultOutbox)
	cfg.Hold = pick(cfg.Hold, DefaultHold)
	cfg.Inbox = pick(cfg.Inbox, DefaultInbox)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	// an idle honest session must hear from its peer before it goes stale
	if cfg.Keepalive >= cfg.StaleAfter {
		return nil, fmt.Errorf("conversation: keepalive %v not below the stale bound %v", cfg.Keepalive, cfg.StaleAfter)
	}
	if d := cfg.DrainEvery; d != 0 && d != 4 && d != 8 && d != 16 {
		return nil, fmt.Errorf("conversation: a drain slot every %d requests, want 0, 4, 8 or 16", d)
	}
	// without cover puts the queue drains between messages, and a slot would
	// hold a message back
	if cfg.DrainEvery != 0 && !cfg.CoverPuts {
		return nil, errors.New("conversation: drain slots need cover puts")
	}
	// copies leave one put of the window free
	if cfg.Window < 2 && !cfg.CoverPuts {
		return nil, errors.New("conversation: a window of 1 needs cover puts")
	}
	if cfg.Rate < MinRate(cfg.ReplyTimeout) {
		return nil, fmt.Errorf("conversation: a reply timeout of %v holds more than %d requests in flight", cfg.ReplyTimeout, replyBuffer-1)
	}
	if most := MaxRate(cfg.StaleAfter); cfg.Rate > most {
		return nil, fmt.Errorf("conversation: a request period of %v, want at most %v for a stale bound of %v", cfg.Rate, most, cfg.StaleAfter)
	}

	timeout := pick(cfg.Session.HandshakeTimeout, e2e.DefaultHandshakeTimeout)
	if least := MinHandshakeTimeout(own.KEM, cfg.Rate); timeout < least {
		return nil, fmt.Errorf("conversation: a handshake timeout of %v, want at least %v for a request period of %v with a KEM", timeout, least, cfg.Rate)
	}

	if every := cfg.Session.RenewEvery; every != 0 && every < MinRenewEvery(own.KEM, cfg.Rate) {
		return nil, fmt.Errorf("conversation: keys renewed every %v, want 0 or at least %v for a request period of %v", every, MinRenewEvery(own.KEM, cfg.Rate), cfg.Rate)
	}

	opts := cfg.Session
	if opts.StaleFetches <= 0 {
		opts.StaleFetches = max(1, int(cfg.StaleAfter/cfg.Rate))
	}
	if opts.HandshakeLife <= 0 {
		opts.HandshakeLife = handshakeLife(opts.HandshakeTimeout)
	}
	if opts.Now == nil {
		opts.Now = cfg.Now
	}
	waiting, err := newOutbox(cfg.Outbox)
	if err != nil {
		return nil, fmt.Errorf("conversation: outbox: %w", err)
	}
	dialCtx, stopDial := context.WithCancel(context.Background())
	return &Conversation{
		outbox:     waiting,
		cfg:        cfg,
		opts:       opts,
		firstPause: firstPause,
		events:     make(chan circuitEvent, replyBuffer),
		dialed:     make(chan dialResult),
		pairs:      make(chan pairRequest),
		stop:       make(chan struct{}),
		dialCtx:    dialCtx,
		stopDial:   stopDial,
		done:       make(chan struct{}),
		messages:   make(chan []byte, cfg.Inbox),
	}, nil
}

// MinRate is the shortest request period a reply timeout allows: the requests
// sent while the oldest waits for its reply must fit the buffer of replies
func MinRate(replyTimeout time.Duration) time.Duration {
	return replyTimeout/(replyBuffer-1) + 1
}

// MaxRate is the longest request period with which a silent circuit is
// replaced before the contact goes stale. By the parameter rule of ARCHITECTURE
// the keepalive, the reply timeout, the pause and 7 periods leave 28 s of the
// default 90 s to build the next circuit. This holds for the default keepalive
// and reply timeout only: a caller that sets its own checks the rule itself
func MaxRate(staleAfter time.Duration) time.Duration { return staleAfter / 30 }

// MinHandshakeTimeout is the shortest wait for kk2 a request period allows: 15
// records ahead, a round trip of 16 periods and the five parts take 36, drain
// slots up to two more, and with a shorter wait every handshake could start over
// before its kk2 comes. The peer is taken to be no slower: its period is not known
// here, and a slower one needs 40 of its own. A classical handshake has no bound
func MinHandshakeTimeout(kem e2e.KEM, rate time.Duration) time.Duration {
	if kem == e2e.KEMMLKEM1024 {
		return 40 * rate
	}
	return 0
}

// MinRenewEvery keeps the pause between two renewals no shorter than a renewal on
// a circuit of few periods, whose parts take turns with messages: with a KEM five
// records each way, without one a record each way
func MinRenewEvery(kem e2e.KEM, rate time.Duration) time.Duration {
	if kem == e2e.KEMMLKEM1024 {
		return 40 * rate
	}
	return 20 * rate
}

// a kk1 behind records the mailbox had when it was written is stored within the
// TTL and a sweep, and the wait for kk2 still fits. The exit may run a longer TTL,
// which the client does not learn
func handshakeLife(timeout time.Duration) time.Duration {
	return mailbox.DefaultLimits().TTL + mailbox.SweepEvery + 2*pick(timeout, e2e.DefaultHandshakeTimeout)
}

func pick[T int | time.Duration](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

func (c *Conversation) launch() {
	c.async = true
	c.attach(c.cfg.First)
	t := time.NewTicker(c.cfg.Rate)
	go c.run(t.C, t.Stop)
}

func (c *Conversation) run(ticks <-chan time.Time, stopTicks func()) {
	defer c.teardown()
	defer stopTicks()
	for !c.finished && !c.stopped() {
		select {
		case <-c.stop:
			return
		case <-ticks:
			c.onTick()
		case ev := <-c.events:
			if ev.gen != c.gen || c.circ == nil {
				continue
			}
			if ev.ended {
				c.onEnd()
			} else {
				c.onReply(ev.reply)
			}
		case res := <-c.dialed:
			c.onDial(res.circ, res.err)
		case req := <-c.pairs:
			req.err <- c.onPair(req.card)
		}
	}
}

// Pair pins the contact and starts the session; the same card again is nil,
// another one ends the conversation with ErrContactChanged
func (c *Conversation) Pair(peer e2e.Card) error {
	req := pairRequest{card: peer, err: make(chan error, 1)}
	select {
	case c.pairs <- req:
		return <-req.err
	case <-c.done:
		return ErrClosed
	}
}

// Send copies a message into the outbox, which holds it until the mailbox has
// stored its record; when the outbox is full the message is dropped and counted
func (c *Conversation) Send(body []byte) error {
	if len(body) > e2e.MaxBody {
		return e2e.ErrTooLong
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return ErrClosed
	}
	if !c.outbox.add(body) {
		c.n.outboxDropped.Add(1)
	}
	return nil
}

// the messages of the contact, closed when the conversation ends; the reader
// owns each body and clears it once read
func (c *Conversation) Messages() <-chan []byte { return c.messages }

func (c *Conversation) Done() <-chan struct{} { return c.done }

// why the conversation ended: ErrContactChanged, ErrRefused, ErrRebuild, or
// nil while it runs and after Close
func (c *Conversation) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// closes the circuit and the session; the identity and F stay with the caller.
// The loop may stand in a Send to an entry that does not read, so the circuit is
// closed from here. A circuit attached after this one carries no Send: the loop
// looks at stop first
func (c *Conversation) Close() {
	c.stopOnce.Do(func() {
		close(c.stop)
		c.mu.Lock()
		circ := c.sending
		c.mu.Unlock()
		if circ != nil {
			_ = circ.Close()
		}
	})
	<-c.done
}

func (c *Conversation) stopped() bool {
	select {
	case <-c.stop:
		return true
	default:
		return false
	}
}

func (c *Conversation) Stats() Stats {
	c.mu.Lock()
	s, last := c.shared, c.lastOpened
	c.mu.Unlock()
	st := Stats{
		Requests:      c.n.requests.Load(),
		Puts:          c.n.puts.Load(),
		PutRefused:    c.n.putRefused.Load(),
		WindowFull:    c.n.windowFull.Load(),
		Hits:          c.n.hits.Load(),
		BadReplies:    c.n.badReplies.Load(),
		Unanswered:    c.n.unanswered.Load(),
		Rebuilds:      c.n.rebuilds.Load(),
		Refusals:      c.n.refusals.Load(),
		OutboxDropped: c.n.outboxDropped.Load(),
		HeldDropped:   c.n.heldDropped.Load(),
		InboxDropped:  c.n.inboxDropped.Load(),
		DrainSlots:    c.n.drainSlots.Load(),
		Asks:          c.n.asks.Load(),
		Answers:       c.n.answers.Load(),
		LastOpened:    last,
	}
	if s != nil {
		st.Paired, st.State, st.Epoch, st.Session = true, s.State(), s.Epoch(), s.Stats()
	}
	return st
}

func (c *Conversation) now() time.Time { return c.cfg.Now() }

func (c *Conversation) finish(err error) {
	c.finished = true
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.mu.Unlock()
}

func (c *Conversation) teardown() {
	if c.tornDown {
		return
	}
	c.tornDown, c.finished = true, true
	c.detach()
	if c.session != nil {
		c.session.Close()
	}
	c.stopDial()
	c.wg.Wait()
	c.pending, c.sticky, c.repeats = nil, nil, nil
	for _, rec := range c.held {
		clear(rec)
	}
	c.held = nil
	c.mu.Lock()
	c.ended = true
	c.outbox.release()
	c.mu.Unlock()
	close(c.messages)
	close(c.done)
}

func (c *Conversation) notify(ev Event) {
	if c.cfg.Events != nil {
		c.cfg.Events(ev)
	}
}

func (c *Conversation) attach(circ Circuit) {
	c.circ, c.tag = circ, 0
	c.gen++
	c.mu.Lock()
	c.sending = circ
	c.mu.Unlock()
	if !c.async {
		return
	}
	c.quit = make(chan struct{})
	c.wg.Add(1)
	go c.read(c.gen, circ, c.quit)
}

func (c *Conversation) detach() {
	if c.circ == nil {
		return
	}
	c.mu.Lock()
	c.sending = nil
	c.mu.Unlock()
	_ = c.circ.Close()
	if c.quit != nil {
		close(c.quit)
		c.quit = nil
	}
	c.circ = nil
}

func (c *Conversation) read(gen uint64, circ Circuit, quit <-chan struct{}) {
	defer c.wg.Done()
	replies := circ.Replies()
	for {
		var ev circuitEvent
		select {
		case b, ok := <-replies:
			ev = circuitEvent{gen: gen, reply: b, ended: !ok}
		case <-quit:
			return
		}
		select {
		case c.events <- ev:
		case <-quit:
			return
		}
		if ev.ended {
			return
		}
	}
}

func (c *Conversation) onPair(peer e2e.Card) error {
	if c.finished {
		return ErrClosed
	}
	if c.session != nil {
		if bytes.Equal(peer.Bytes(), c.peer.Bytes()) {
			return nil
		}
		c.finish(ErrContactChanged)
		return ErrContactChanged
	}
	// the conversation puts into the peer's queue on its own mailbox
	if peer.Mailbox != c.cfg.Self.Card().Mailbox {
		return e2e.ErrCard
	}
	s, err := e2e.NewSession(c.cfg.Provider, c.cfg.Self, peer, c.opts)
	if err != nil {
		return err
	}
	now := c.now()
	c.mu.Lock()
	c.shared = s
	c.mu.Unlock()
	peer.Static = bytes.Clone(peer.Static)
	c.session, c.peer, c.epoch, c.lastSealed, c.reachedAt = s, peer, s.Epoch(), now, now
	held := c.held
	c.held = nil
	for _, rec := range held {
		c.take(rec, now)
		clear(rec)
	}
	return nil
}

func (c *Conversation) onEnd() {
	if c.finished || c.circ == nil {
		return
	}
	c.endCircuit(c.now(), nil)
}

func (c *Conversation) endCircuit(now time.Time, cause error) {
	refused := c.circ.Refused()
	if refused != nil {
		cause = refused
	}
	c.detach()
	if len(c.pending) > 0 {
		c.lostFetch(now)
	}
	for _, r := range c.pending {
		c.unknown(r.put)
	}
	// the mailbox may have stored a record and handed it out while the 01 was
	// lost with its reply. The peer would refuse further copies by their number,
	// open nothing and go stale. Without cover puts a seal shows at the entry, so
	// a node that closes circuits must not call for one before the keepalive
	if c.cfg.CoverPuts || cause == ErrReplyTimeout {
		c.takeOff()
	}
	c.nextRepeat()
	c.n.unanswered.Add(uint64(len(c.pending)))
	clear(c.pending)
	c.pending, c.inflight = c.pending[:0], 0
	c.notify(Event{Kind: CircuitEnded, Cause: cause})
	if refused != nil {
		c.n.refusals.Add(1)
		c.refusedAt = append(slices.DeleteFunc(c.refusedAt, func(t time.Time) bool {
			return now.Sub(t) >= c.cfg.RebuildFor
		}), now)
		if len(c.refusedAt) >= c.cfg.MaxRefusals {
			c.finish(ErrRefused)
			return
		}
	}
	c.rebuildSince, c.pause = now, c.firstPause
	c.nextDial = now.Add(c.pause)
}

func (c *Conversation) redial(now time.Time) {
	if c.dialing {
		return
	}
	if now.Sub(c.rebuildSince) >= c.cfg.RebuildFor {
		c.finish(ErrRebuild)
		return
	}
	if now.Before(c.nextDial) {
		return
	}
	c.dialing = true
	if !c.async {
		circ, err := c.cfg.Dial(c.dialCtx)
		c.onDial(circ, err)
		return
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		circ, err := c.cfg.Dial(c.dialCtx)
		select {
		case c.dialed <- dialResult{circ, err}:
		case <-c.dialCtx.Done():
			if circ != nil {
				_ = circ.Close()
			}
		}
	}()
}

func (c *Conversation) onDial(circ Circuit, err error) {
	c.dialing = false
	if err == nil && (circ == nil || circ.MaxPayload() < mailbox.RequestSize) {
		err = errSmallCircuit
	}
	if err != nil || c.finished {
		if circ != nil {
			_ = circ.Close()
		}
		if c.finished {
			return
		}
		c.pause = min(2*c.pause, maxPause)
		c.nextDial = c.now().Add(c.pause)
		return
	}
	c.attach(circ)
	c.rebuildSince = time.Time{}
	c.n.rebuilds.Add(1)
	c.notify(Event{Kind: CircuitRebuilt})
}

func (c *Conversation) takeBody() *item {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.outbox.take()
}

// a nil item is a dummy's
func (c *Conversation) giveBack(it *item) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if it != nil && !c.ended {
		c.outbox.giveBack(it)
	}
}

func (c *Conversation) forget(it *item) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if it != nil && !c.ended {
		c.outbox.forget(it)
	}
}

func allZero(b []byte) bool {
	var acc byte
	for _, x := range b {
		acc |= x
	}
	return acc == 0
}
