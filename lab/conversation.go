package lab

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand"
	"net"
	"sync"
	"time"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/conversation"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
	"github.com/jimichi-org/jimichi/relay"
)

type ConversationConfig struct {
	// request periods of side A and side B; BRate is the fetch schedule of the
	// recipient, zero takes ARate
	ARate, BRate time.Duration
	CoverPuts    bool
	// a cover cell on A's circuit at each Send and on B's at each delivery: a
	// send-at-once schedule the system does not have, the positive control
	Leak bool
	// below the e2e handshake timeout
	ReadyWithin time.Duration
}

type ConversationRun struct {
	// index c is conversation c: the truth
	A, ABack, B, BBack []*Trace
	// 0..K-1 sides A, K..2K-1 sides B
	DialOrder []int
	// conversations in the order Pair was called
	PairOrder []int
	ReadyAt   time.Duration
	Unready   int
	// handed to Send inside the window, and when on the trace clock, per conversation
	SentA, SentB                 int
	SendA, SendB                 [][]time.Duration
	DeliveryAB, DeliveryBA       []time.Duration
	UndeliveredAB, UndeliveredBA int
	// a body of another conversation; any is an error of the run
	Misdelivered int
	// trace-clock moments of each SendCover that returned nil
	LeakA, LeakB []time.Duration
	LeakFailed   int
	// 2K, A0..AK-1 then B0..BK-1
	Closures []Closure
	// per client, A0..AK-1 then B0..BK-1
	RebuiltAt                                                           [][]time.Duration
	Rebuilds, Refusals, BadReplies, PutRefused, WindowFull              uint64
	OutboxDropped, HeldDropped, InboxDropped, Stale, ConversationErrors uint64
	// asks of unconfirmed responders the mailbox stored, the initiators'
	// answers, and the asks that opened at the initiators
	Asks, Answers, AsksReceived uint64
	Mailbox                     mailbox.Counters
	// store.Stats().Records after the conversations close, before store.Close
	RecordsLeft int
	FetchLocked bool
}

func (cr *ConversationRun) addClient(st conversation.Stats) {
	cr.Rebuilds += st.Rebuilds
	cr.Refusals += st.Refusals
	cr.BadReplies += st.BadReplies
	cr.PutRefused += st.PutRefused
	cr.WindowFull += st.WindowFull
	cr.OutboxDropped += st.OutboxDropped
	cr.HeldDropped += st.HeldDropped
	cr.InboxDropped += st.InboxDropped
	cr.Stale += st.Session.Stale
	cr.Asks += st.Asks
	cr.Answers += st.Answers
	cr.AsksReceived += st.Session.AsksReceived
}

const (
	maxConversationDuration = 4 * time.Minute
	// below the default e2e handshake timeout of 60 s
	maxReadyWithin = 50 * time.Second
	// conversation number, message number, direction
	conversationHeader = flowField + seqField + 1
)

// set only by tests: called once after OnWindow(true); current returns the
// client of side 0 (A) or 1 (B) of conversation c at the moment of the call,
// ready tells whether conversation c is ready at that moment
var afterWindow func(current func(side, c int) *client.Client, ready func(c int) bool)

// set only by tests: called on every path once the F and identities built so
// far are released and closed and the conversations started so far are closed
var afterRelease func(fetch []*secmem.Buffer, ids []*e2e.Identity, convs []*conversation.Conversation)

// set only by tests: an error ends the run after side i is built (stage
// "side"), in place of the first dial of the client at position i of the dial
// order ("dial"), after the conversation at that position started
// ("conversation") or after the conversation at position i of the pair order
// is paired ("pair")
var failAfter func(stage string, i int) error

func defaultReadyWithin(cv ConversationConfig, hops int, period time.Duration) time.Duration {
	return min(maxReadyWithin, max(5*time.Second, 10*(cv.ARate+cv.BRate+time.Duration(3*hops)*period)))
}

func (c Config) checkConversation() error {
	cv := *c.Conversation
	slow, fast := max(cv.ARate, cv.BRate), min(cv.ARate, cv.BRate)
	maxHops := 4
	if c.Suite == jcrypto.SuiteGOST {
		maxHops = 3
	}
	minRate, maxRate := conversation.MinRate(conversation.DefaultReplyTimeout), conversation.MaxRate(conversation.DefaultStaleAfter)
	switch {
	case c.Mark != nil || c.LabelCells || c.Window > 0 || c.FullPayload || c.Exit != nil:
		return errors.New("lab: the conversation topology does not combine with marks, labels, a window, full payload or an external exit")
	case c.Mode != client.Immediate || c.Rate > 0 || c.CoverEvery > 0:
		return errors.New("lab: a conversation client sends one request per tick: immediate, without a constant rate or cover")
	case c.Hops < 2:
		return fmt.Errorf("lab: %d hops, a conversation needs at least 2 or the mailbox would be the entry", c.Hops)
	case c.Hops > maxHops:
		return fmt.Errorf("lab: %d hops, a request of the %v suite fits at most %d", c.Hops, c.Suite, maxHops)
	case c.Flows < 2:
		return fmt.Errorf("lab: %d conversations, the attack needs false pairs", c.Flows)
	// every client links to the same entry relay, which caps its inbound links
	case 2*c.Flows > relay.DefaultMaxLinks:
		return fmt.Errorf("lab: %d conversations, the entry relay admits at most %d client links", c.Flows, relay.DefaultMaxLinks)
	case c.Duration < 0:
		return fmt.Errorf("lab: duration %v below 0", c.Duration)
	case c.SendEvery < 0:
		return fmt.Errorf("lab: send gap %v below 0", c.SendEvery)
	case cv.ReadyWithin < 0:
		return fmt.Errorf("lab: ready within %v below 0", cv.ReadyWithin)
	case fast < minRate:
		return fmt.Errorf("lab: request periods %v and %v, want at least %v", cv.ARate, cv.BRate, minRate)
	case slow > maxRate:
		return fmt.Errorf("lab: request periods %v and %v, want at most %v", cv.ARate, cv.BRate, maxRate)
	case cv.CoverPuts && cv.ARate != cv.BRate:
		return errors.New("lab: with cover puts each side puts on its own tick and fetches one record a tick, so the periods must be equal")
	case !cv.CoverPuts && c.SendEvery < 2*slow:
		return fmt.Errorf("lab: send gap %v below twice the slower period %v", c.SendEvery, slow)
	case cv.Leak && c.RelayPeriod > 0:
		return errors.New("lab: a leak cell on top of the tick loads a paced relay above one cell a period")
	case c.RelayPeriod > 0 && 16*fast <= time.Duration(2*c.Hops-1)*c.RelayPeriod:
		return fmt.Errorf("lab: relay period %v too long for a request period of %v over %d hops", c.RelayPeriod, fast, c.Hops)
	case c.Jitter < 0 || c.Jitter >= fast:
		return fmt.Errorf("lab: jitter %v, want at least 0 and below %v", c.Jitter, fast)
	case c.Payload < conversationHeader || c.Payload > e2e.MaxBody:
		return fmt.Errorf("lab: payload %d outside %d..%d", c.Payload, conversationHeader, e2e.MaxBody)
	case c.Duration > maxConversationDuration:
		return fmt.Errorf("lab: duration %v above %v, a record of the mailbox lives 5 minutes", c.Duration, maxConversationDuration)
	case cv.ReadyWithin > maxReadyWithin:
		return fmt.Errorf("lab: ready within %v above %v, the e2e handshake times out at 60 s", cv.ReadyWithin, maxReadyWithin)
	}
	return nil
}

// one client -peer of the run and what the harness keeps of it
type peerSide struct {
	trace, back *Trace
	rate        time.Duration
	f           *secmem.Buffer
	id          *e2e.Identity
	conv        *conversation.Conversation

	mu      sync.Mutex
	current *client.Client
	all     []*client.Client
	closed  Closure
	rebuilt []time.Duration
}

func (s *peerSide) client() *client.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}

func (s *peerSide) clients() []*client.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*client.Client(nil), s.all...)
}

func newFetch() (*secmem.Buffer, error) {
	f, err := secmem.New(mailbox.CapSize)
	if err != nil {
		return nil, err
	}
	for {
		if _, err := rand.Read(f.Bytes()); err != nil {
			f.Release()
			return nil, err
		}
		for _, b := range f.Bytes() {
			if b != 0 {
				return f, nil
			}
		}
	}
}

// what is in flight between the two sides of every conversation, keyed by the
// message number the body carries
type conversationLoad struct {
	mu                     sync.Mutex
	toB, toA               []map[uint64]time.Time
	deliveryAB, deliveryBA []time.Duration
	leakA, leakB           []time.Duration
	leakFailed             int
	misdelivered           int
	misdeliveredErr        error
	sentA, sentB           int
	sendA, sendB           [][]time.Duration
}

func (l *conversationLoad) pending() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for c := range l.toB {
		n += len(l.toB[c]) + len(l.toA[c])
	}
	return n
}

func conversationBody(buf []byte, c int, seq uint64, dir byte) {
	clear(buf)
	binary.BigEndian.PutUint16(buf[:flowField], uint16(c))
	binary.BigEndian.PutUint64(buf[flowField:flowField+seqField], seq)
	buf[flowField+seqField] = dir
}

func parseConversationBody(m []byte) (c int, seq uint64, dir byte, ok bool) {
	if len(m) < conversationHeader {
		return 0, 0, 0, false
	}
	return int(binary.BigEndian.Uint16(m[:flowField])), binary.BigEndian.Uint64(m[flowField : flowField+seqField]), m[flowField+seqField], true
}

// K conversations of two -peer clients each over one chain whose exit holds
// the mailbox; the observer taps the entry link of every client
func executeConversation(cfg Config) (*Run, error) {
	cv := *cfg.Conversation
	k := cfg.Flows
	provider, err := suite.New(cfg.Suite)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	since := func() time.Duration { return time.Since(start) }
	tap, err := newTapper(provider, cfg.KEM())
	if err != nil {
		return nil, err
	}

	store, err := mailbox.NewStore(provider, mailbox.DefaultLimits(), nil)
	if err != nil {
		return nil, err
	}
	storeOpen := true
	closeStore := func() {
		if storeOpen {
			store.Close()
			storeOpen = false
		}
	}
	nodes := make([]*node, cfg.Hops)
	defer func() {
		for i, n := range nodes {
			if n != nil {
				stopNode(n)
				nodes[i] = nil
			}
		}
	}()
	defer closeStore()
	for i := cfg.Hops - 1; i >= 0; i-- {
		var deliver relay.Deliver
		if i == cfg.Hops-1 {
			deliver = store.Deliver
		}
		n, err := startRelayWith("127.0.0.1", provider, nodeTiming{period: cfg.RelayPeriod, kem: cfg.KEM()}, deliver, false, nil, nil)
		if err != nil {
			return nil, err
		}
		nodes[i] = n
	}
	chain := make([]client.Node, cfg.Hops)
	for i, n := range nodes {
		chain[i] = client.Node{Addr: n.addr, StaticPub: n.pub}
	}
	mailboxAddr := nodes[cfg.Hops-1].addr

	sides := make([]*peerSide, 2*k)
	released := false
	releaseKeys := func() {
		if released {
			return
		}
		released = true
		for _, s := range sides {
			if s != nil && s.conv != nil {
				s.conv.Close()
			}
		}
		for _, s := range sides {
			if s == nil {
				continue
			}
			if s.id != nil {
				s.id.Close()
			}
			if s.f != nil {
				s.f.Release()
			}
		}
		if afterRelease != nil {
			var fetch []*secmem.Buffer
			var ids []*e2e.Identity
			var convs []*conversation.Conversation
			for _, s := range sides {
				if s != nil && s.f != nil {
					fetch = append(fetch, s.f)
				}
				if s != nil && s.id != nil {
					ids = append(ids, s.id)
				}
				if s != nil && s.conv != nil {
					convs = append(convs, s.conv)
				}
			}
			afterRelease(fetch, ids, convs)
		}
	}
	defer releaseKeys()
	for i := range sides {
		s := &peerSide{trace: NewTrace(start), back: NewTrace(start), rate: cv.ARate}
		if i >= k {
			s.rate = cv.BRate
		}
		sides[i] = s
		if s.f, err = newFetch(); err != nil {
			return nil, err
		}
		queue, err := mailbox.QueueID(provider, s.f.Bytes())
		if err != nil {
			return nil, err
		}
		if s.id, err = e2e.NewIdentity(provider, E2EKEM, mailboxAddr, queue); err != nil {
			return nil, err
		}
		if failAfter != nil {
			if err := failAfter("side", i); err != nil {
				return nil, err
			}
		}
	}

	run := &Run{Config: cfg, Payload: cfg.Payload}
	cr := &ConversationRun{Closures: make([]Closure, 2*k), RebuiltAt: make([][]time.Duration, 2*k)}
	run.Conversation = cr
	orders := mrand.New(mrand.NewSource(Derive(cfg.Seed, streamConvOrder, 0)))
	cr.DialOrder = orders.Perm(2 * k)
	cr.PairOrder = mrand.New(mrand.NewSource(Derive(cfg.Seed, streamConvOrder, 1))).Perm(k)
	phases := mrand.New(mrand.NewSource(Derive(cfg.Seed, streamConvPhases)))

	for pos, i := range cr.DialOrder {
		s := sides[i]
		time.Sleep(time.Duration(phases.Int63n(int64(s.rate))))
		dial := func(ctx context.Context) (conversation.Circuit, error) {
			cl, err := client.DialContext(ctx, client.Config{
				Provider: provider,
				Chain:    chain,
				Jitter:   cfg.Jitter,
				LinkKEM:  cfg.KEM(),
				Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					var d net.Dialer
					conn, err := d.DialContext(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					return tap(conn, s.trace, s.back), nil
				},
			})
			if err != nil {
				return nil, err
			}
			s.mu.Lock()
			s.current = cl
			s.all = append(s.all, cl)
			s.mu.Unlock()
			return cl, nil
		}
		if failAfter != nil {
			if err := failAfter("dial", pos); err != nil {
				return nil, fmt.Errorf("client %d: %w", i, err)
			}
		}
		first, err := dial(context.Background())
		if err != nil {
			return nil, fmt.Errorf("client %d: %w", i, err)
		}
		conv, err := conversation.Start(conversation.Config{
			Provider:  provider,
			Self:      s.id,
			Fetch:     s.f,
			First:     first,
			Dial:      dial,
			Rate:      s.rate,
			CoverPuts: cv.CoverPuts,
			Session:   e2e.Options{RenewEvery: E2ERenew},
			Events: func(ev conversation.Event) {
				at := since()
				s.mu.Lock()
				defer s.mu.Unlock()
				switch ev.Kind {
				case conversation.CircuitEnded:
					if !s.closed.Closed {
						s.closed = Closure{Closed: true, At: at}
					}
				case conversation.CircuitRebuilt:
					s.rebuilt = append(s.rebuilt, at)
				}
			},
		})
		if err != nil {
			_ = first.Close()
			return nil, fmt.Errorf("client %d: %w", i, err)
		}
		s.conv = conv
		if failAfter != nil {
			if err := failAfter("conversation", pos); err != nil {
				return nil, err
			}
		}
	}
	for pos, c := range cr.PairOrder {
		a, b := sides[c], sides[k+c]
		if err := a.conv.Pair(b.id.Card()); err != nil {
			return nil, fmt.Errorf("conversation %d, side A: %w", c, err)
		}
		if err := b.conv.Pair(a.id.Card()); err != nil {
			return nil, fmt.Errorf("conversation %d, side B: %w", c, err)
		}
		if failAfter != nil {
			if err := failAfter("pair", pos); err != nil {
				return nil, err
			}
		}
	}

	ready := func(c int) bool {
		a, b := sides[c].conv.Stats(), sides[k+c].conv.Stats()
		if !a.Paired || !b.Paired {
			return false
		}
		for _, st := range []e2e.State{a.State, b.State} {
			if st == e2e.StateHandshaking || st == e2e.StateStale {
				return false
			}
		}
		// only the responder is ever Confirmed
		return (a.State == e2e.StateConfirmed) != (b.State == e2e.StateConfirmed)
	}
	unready := func() int {
		n := 0
		for c := range k {
			if !ready(c) {
				n++
			}
		}
		return n
	}
	framed := func() bool {
		for _, s := range sides {
			if s.trace.Len() == 0 {
				return false
			}
		}
		return true
	}
	deadline := time.Now().Add(cv.ReadyWithin)
	readyAt := time.Duration(-1)
	for {
		if readyAt < 0 && unready() == 0 {
			readyAt = since()
		}
		if readyAt >= 0 && framed() || time.Now().After(deadline) {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if readyAt < 0 {
		cr.Unready = unready()
		readyAt = since()
	}
	cr.ReadyAt = readyAt
	var lastFirst time.Duration
	for _, s := range sides {
		if e := s.trace.Events(); len(e) > 0 {
			lastFirst = max(lastFirst, e[0])
		}
	}
	time.Sleep(time.Duration(phases.Int63n(int64(max(cv.ARate, cv.BRate)))))
	run.Origin = openWindow(since, max(lastFirst, readyAt))
	if cfg.OnWindow != nil {
		cfg.OnWindow(true)
	}
	if afterWindow != nil {
		afterWindow(func(side, c int) *client.Client { return sides[side*k+c].client() }, ready)
	}
	end := start.Add(run.Origin + cfg.Duration)

	load := &conversationLoad{toB: make([]map[uint64]time.Time, k), toA: make([]map[uint64]time.Time, k),
		sendA: make([][]time.Duration, k), sendB: make([][]time.Duration, k)}
	for c := range k {
		load.toB[c], load.toA[c] = map[uint64]time.Time{}, map[uint64]time.Time{}
	}
	leak := func(s *peerSide, moments *[]time.Duration) {
		cl := s.client()
		err := errors.New("no circuit")
		if cl != nil {
			err = cl.SendCover()
		}
		at := since()
		load.mu.Lock()
		if err == nil {
			*moments = append(*moments, at)
		} else {
			load.leakFailed++
		}
		load.mu.Unlock()
	}
	// a gap is cut short at the end of the window, otherwise the senders would
	// return about SendEvery x H_K after it
	windowEnd := make(chan struct{})
	endTimer := time.AfterFunc(time.Until(end), func() { close(windowEnd) })
	defer endTimer.Stop()
	var senders, readers sync.WaitGroup
	for c := range k {
		a, b := sides[c], sides[k+c]
		senders.Add(1)
		go func() {
			defer senders.Done()
			rng := mrand.New(mrand.NewSource(Derive(cfg.Seed, streamConvGaps, uint64(c))))
			body := make([]byte, cfg.Payload)
			for seq := uint64(0); time.Now().Before(end); seq++ {
				gap := time.NewTimer(time.Duration(rng.ExpFloat64() * float64(cfg.SendEvery)))
				select {
				case <-gap.C:
				case <-windowEnd:
					gap.Stop()
					return
				}
				if !time.Now().Before(end) {
					return
				}
				conversationBody(body, c, seq, 0)
				load.mu.Lock()
				load.toB[c][seq] = time.Now()
				load.mu.Unlock()
				at := since()
				if err := a.conv.Send(body); err != nil {
					load.mu.Lock()
					delete(load.toB[c], seq)
					load.mu.Unlock()
					return
				}
				load.mu.Lock()
				load.sentA++
				load.sendA[c] = append(load.sendA[c], at)
				load.mu.Unlock()
				if cv.Leak {
					leak(a, &load.leakA)
				}
			}
		}()
		readers.Add(2)
		go func() {
			defer readers.Done()
			reply := make([]byte, cfg.Payload)
			for m := range b.conv.Messages() {
				from, seq, dir, ok := parseConversationBody(m)
				clear(m)
				if !ok {
					continue
				}
				now := time.Now()
				load.mu.Lock()
				if from != c || dir != 0 {
					load.misdelivered++
					if load.misdeliveredErr == nil {
						load.misdeliveredErr = fmt.Errorf("lab: message of conversation %d reached B_%d", from, c)
					}
					load.mu.Unlock()
					continue
				}
				sentAt, matched := load.toB[c][seq]
				if matched {
					delete(load.toB[c], seq)
					load.deliveryAB = append(load.deliveryAB, now.Sub(sentAt))
				}
				load.mu.Unlock()
				if !matched {
					continue
				}
				if cv.Leak {
					leak(b, &load.leakB)
				}
				if !time.Now().Before(end) {
					continue
				}
				conversationBody(reply, c, seq, 1)
				load.mu.Lock()
				load.toA[c][seq] = time.Now()
				load.mu.Unlock()
				at := since()
				err := b.conv.Send(reply)
				load.mu.Lock()
				if err != nil {
					delete(load.toA[c], seq)
				} else {
					load.sentB++
					load.sendB[c] = append(load.sendB[c], at)
				}
				load.mu.Unlock()
			}
		}()
		go func() {
			defer readers.Done()
			for m := range a.conv.Messages() {
				from, seq, dir, ok := parseConversationBody(m)
				clear(m)
				if !ok {
					continue
				}
				now := time.Now()
				load.mu.Lock()
				if from != c || dir != 1 {
					load.misdelivered++
					if load.misdeliveredErr == nil {
						load.misdeliveredErr = fmt.Errorf("lab: message of conversation %d reached A_%d", from, c)
					}
				} else if sentAt, ok := load.toA[c][seq]; ok {
					delete(load.toA[c], seq)
					load.deliveryBA = append(load.deliveryBA, now.Sub(sentAt))
				}
				load.mu.Unlock()
			}
		}()
	}
	senders.Wait()
	drain := 2*(cv.ARate+cv.BRate) + time.Duration(4*cfg.Hops)*cfg.RelayPeriod + time.Second
	_ = waitFor(func() bool { return load.pending() == 0 }, drain)
	if cfg.OnWindow != nil {
		cfg.OnWindow(false)
	}

	for i, s := range sides {
		cr.addClient(s.conv.Stats())
		if s.conv.Err() != nil {
			cr.ConversationErrors++
		}
		for _, cl := range s.clients() {
			run.Dropped += cl.Dropped()
			if cl.Broken() {
				run.BrokenFlows++
			}
		}
		s.mu.Lock()
		cr.Closures[i] = s.closed
		cr.RebuiltAt[i] = append([]time.Duration{}, s.rebuilt...)
		s.mu.Unlock()
	}
	cr.Mailbox = store.Stats()
	run.KeysLocked = true
	for _, n := range nodes {
		run.LocalRelays++
		run.KeysLocked = run.KeysLocked && n.priv.Locked()
		run.addRelay(n.relay.Stats().Snapshot())
	}
	cr.FetchLocked = true
	for _, s := range sides {
		cr.FetchLocked = cr.FetchLocked && s.f.Locked()
	}

	for _, s := range sides {
		s.conv.Close()
	}
	readers.Wait()
	cr.RecordsLeft = int(store.Stats().Records)
	releaseKeys()
	closeStore()

	load.mu.Lock()
	defer load.mu.Unlock()
	if load.misdeliveredErr != nil {
		return nil, load.misdeliveredErr
	}
	cr.SentA, cr.SentB, cr.SendA, cr.SendB = load.sentA, load.sentB, load.sendA, load.sendB
	cr.DeliveryAB, cr.DeliveryBA = load.deliveryAB, load.deliveryBA
	for c := range k {
		cr.UndeliveredAB += len(load.toB[c])
		cr.UndeliveredBA += len(load.toA[c])
	}
	cr.Misdelivered = load.misdelivered
	cr.LeakA, cr.LeakB, cr.LeakFailed = load.leakA, load.leakB, load.leakFailed
	for c := range k {
		a, b := sides[c], sides[k+c]
		cr.A, cr.ABack = append(cr.A, a.trace), append(cr.ABack, a.back)
		cr.B, cr.BBack = append(cr.B, b.trace), append(cr.BBack, b.back)
	}
	run.Closures = cr.Closures
	run.Sent = cr.SentA + cr.SentB
	for _, s := range sides {
		for _, e := range s.trace.Events() {
			if e >= run.Origin && e < run.Origin+cfg.Duration {
				run.Cells++
			}
		}
	}
	return run, nil
}
