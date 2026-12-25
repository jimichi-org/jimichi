package conversation

import (
	"bytes"
	"cmp"
	"slices"
	"time"

	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
)

func (c *Conversation) onTick() {
	if c.finished {
		return
	}
	now := c.now()
	if c.session != nil {
		// first of all: no record of this tick goes under keys past their age
		c.session.Expire()
		c.syncEpoch(now)
	}
	c.request(now)
	if c.session == nil || c.finished {
		return
	}
	// a restart, a renewal and the next leaf would hold the request back by work
	// whose moment another side picks. Without a circuit there is nothing to hold back
	c.session.Tick()
	if c.circ != nil {
		c.session.Renew()
	}
	c.syncEpoch(now)
	c.session.Prepare()
}

func (c *Conversation) request(now time.Time) {
	if c.circ == nil {
		c.redial(now)
		return
	}
	if c.overdue(now) {
		c.endCircuit(now, ErrReplyTimeout)
		return
	}
	var p *put
	if c.session != nil {
		// a kk2 that failed after it opened changed the epoch since the last tick
		c.syncEpoch(now)
		if c.drainSlot() {
			c.n.drainSlots.Add(1)
			// the work of the record the tick would have sealed, so a slot
			// costs what the tick would have
			if c.decide() == sealNew {
				_ = c.session.Discard()
			}
		} else {
			if c.isCutOff(now) {
				c.catchUp = catchUpReplies
			}
			p = c.choosePut(now)
		}
	}
	c.send(p, now)
}

// a process that stood still finds its oldest request late while the reply waits
// in the socket, and the mailbox no longer has what that reply brings. So the
// request must be late on a second tick, which a ticker may give right after the
// first: half a period lets the replies in. A full buffer of replies has no room for
// one more request, so then the first late tick is enough
func (c *Conversation) overdue(now time.Time) bool {
	if len(c.pending) == 0 {
		return false
	}
	oldest := c.pending[0]
	switch {
	case now.Sub(oldest.sentAt) < c.cfg.ReplyTimeout:
		return false
	case len(c.pending) >= replyBuffer:
		return true
	case oldest.lateAt.IsZero():
		oldest.lateAt = now
		return false
	}
	return now.Sub(oldest.lateAt) >= c.cfg.Rate/2
}

const (
	maxAsks    = 2
	maxAnswers = 2
	// an ask that opens sooner after a seal of the initiator was most likely
	// sealed before that record reached the responder
	answerAfter = 2 * time.Second
)

type choice uint8

const (
	windowFull choice = iota + 1
	putHandshake
	copySticky
	sealNew
)

// the tag reaches the mailbox in clear, so a slot without a put tells it
// nothing the tag did not
func (c *Conversation) drainSlot() bool {
	d := c.cfg.DrainEvery
	return d > 0 && int(c.tag)%d == d-1
}

func (c *Conversation) decide() choice {
	if c.inflight >= c.cfg.Window {
		return windowFull
	}
	if c.session.Offers(nil) {
		return putHandshake
	}
	c.nextRepeat()
	if c.sticky != nil {
		return copySticky
	}
	return sealNew
}

func (c *Conversation) choosePut(now time.Time) *put {
	switch c.decide() {
	case windowFull:
		c.n.windowFull.Add(1)
		return nil
	case putHandshake:
		rec, ok := c.session.Handshake()
		if !ok {
			return nil
		}
		return &put{rec: rec, epoch: c.epoch, handshake: true}
	case copySticky:
		if !c.copiesEnd(now) {
			if !c.cfg.CoverPuts && (c.isCutOff(now) || c.session.Held()) {
				// the peer may have started over, and no key would open the copy. The body
				// goes back at the keepalive and not now, or a seal would show the moment
				// of the bound or of the kk1
				return nil
			}
			if c.lastSlot() {
				c.n.windowFull.Add(1)
				return nil
			}
			return &put{rec: c.sticky.rec, epoch: c.epoch, sticky: c.sticky}
		}
		c.takeOff()
	}
	need, ask, answer := c.wanted(now)
	need = need || c.again
	p := c.fresh(now, need || c.owed > 0)
	if p == nil || !c.stall && !need {
		return p
	}
	c.again = false
	if answer {
		c.answeredAt = now
		c.answersInEpoch++
		c.n.answers.Add(1)
	}
	c.sticky = &sticky{rec: p.rec, order: p.order, body: p.body, ask: ask}
	return &put{rec: c.sticky.rec, epoch: c.epoch, sticky: c.sticky}
}

func (c *Conversation) unconfirmed() bool {
	return c.session != nil && c.session.Role() == e2e.RoleResponder && c.session.State() == e2e.StateEstablished
}

// a reply lost with its circuit or unparsed may have held the confirming
// record, which the mailbox removed when it handed it out. Asks are few, so a
// mailbox that spoils replies buys few puts
func (c *Conversation) lostFetch(now time.Time) {
	if !c.cfg.CoverPuts && c.unconfirmed() && c.asksInEpoch < maxAsks && (c.askedAt.IsZero() || now.Sub(c.askedAt) >= c.cfg.ReplyTimeout) {
		c.ask = true
	}
}

// the record a tick must seal and put as copies until stored: the confirming
// record, the responder's ask, or the initiator's answer to one. With cover
// puts the next put brings a record anyway. An answer is a seal the mailbox
// can call for by handing out an ask, so it is rare
func (c *Conversation) wanted(now time.Time) (need, ask, answer bool) {
	if c.session.NeedsRecord() {
		return true, false, false
	}
	if c.cfg.CoverPuts {
		return false, false, false
	}
	if c.unconfirmed() {
		// an ask stored a reply timeout ago and still no record: the answer
		// or the ask was lost on fetch
		if !c.ask && !c.askedAt.IsZero() && now.Sub(c.askedAt) >= c.cfg.ReplyTimeout && c.asksInEpoch < maxAsks {
			c.ask = true
		}
		return c.ask, c.ask, false
	}
	if c.session.Asked() && now.Sub(c.lastSealed) >= answerAfter && c.answersInEpoch < maxAnswers && (c.answeredAt.IsZero() || now.Sub(c.answeredAt) >= c.cfg.ReplyTimeout) {
		return true, false, true
	}
	return false, false, false
}

// by the running time or the wall clock, whichever shows more: the running time
// stands still while the host sleeps, and the peer counts on meanwhile
func since(now, then time.Time) time.Duration {
	return max(now.Sub(then), now.Round(0).Sub(then.Round(0)))
}

// the initiator may have started over and hold the session no more: the mailbox would
// take a message and no key would open it. Its kk1 comes behind the records the
// queue held, and in a full queue it takes the first place freed, so the messages
// wait for two queues of replies. The exit may have a deeper queue, which the client
// does not learn. A kk1 refused or in parts meanwhile does not end the wait: the
// mailbox may have put an old one before those records
const catchUpReplies = 32

// none of the puts of a responder reached the mailbox for the stale bound, so the
// initiator has gone stale. In any state of the session: an old record of the
// initiator, handed out next, makes an unconfirmed or a stale one confirmed
func (c *Conversation) isCutOff(now time.Time) bool {
	return c.session.Role() == e2e.RoleResponder && since(now, c.reachedAt) >= c.cfg.StaleAfter
}

func (c *Conversation) fresh(now time.Time, need bool) *put {
	s := c.session
	seal, part := s.Due()
	need = need || seal
	// a part of a renewal and a message take turns
	part = part && !c.partLast
	c.partLast = part
	if !part && c.catchUp == 0 && s.CanSealReal() {
		if it := c.takeBody(); it != nil {
			rec, err := s.Seal(it.body)
			if err == nil {
				return c.sealedPut(rec, it, now)
			}
			c.giveBack(it)
		}
	}
	if !c.cfg.CoverPuts && !need && since(now, c.lastSealed) < c.cfg.Keepalive {
		return nil
	}
	rec, err := s.SealDummy()
	if err != nil {
		return nil
	}
	return c.sealedPut(rec, nil, now)
}

func (c *Conversation) sealedPut(rec []byte, body *item, now time.Time) *put {
	c.lastSealed = now
	c.sealed++
	c.owed = max(0, c.owed-1)
	return &put{rec: rec, epoch: c.epoch, order: c.sealed, body: body}
}

// F follows the version and the tag of a request; written straight into the
// payload it leaves no copy in a mailbox.Request, which Bytes copies by value
const fetchAt = 1 + 2

func (c *Conversation) send(p *put, now time.Time) {
	req := mailbox.Request{Tag: c.tag}
	if p != nil {
		req.Put = c.peer.Queue
		copy(req.Record[:], p.rec)
	}
	b := req.Bytes()
	copy(b[fetchAt:fetchAt+mailbox.CapSize], c.cfg.Fetch.Bytes())
	c.pending = append(c.pending, &request{tag: c.tag, put: p, sentAt: now})
	c.tag++
	if p != nil {
		c.inflight++
	}
	err := c.circ.Send(b)
	// zeroes this copy of F only; one the circuit keeps is its own (Circuit)
	clear(b)
	if err != nil {
		c.lastReplies()
		if !c.stopped() {
			c.endCircuit(now, ErrSendFailed)
		}
		return
	}
	c.n.requests.Add(1)
	if p != nil {
		c.n.puts.Add(1)
	}
}

// a send also fails once the far side has closed, maybe right after its last
// replies, and the mailbox no longer has what they bring: those already read from
// the connection, which the failure closed, are taken up to the end of the circuit,
// or for half a period from one that does not end
func (c *Conversation) lastReplies() {
	if !c.async {
		return
	}
	limit := time.NewTimer(c.cfg.Rate / 2)
	defer limit.Stop()
	for {
		select {
		case ev := <-c.events:
			switch {
			case ev.gen != c.gen:
			case ev.ended:
				return
			default:
				c.onReply(ev.reply)
			}
		case <-c.stop:
			return
		case <-limit.C:
			return
		}
	}
}

// the replies of a circuit come strictly in order, so a reply belongs to the
// oldest request still waiting and its tag only checks that
func (c *Conversation) onReply(b []byte) {
	if c.finished || c.circ == nil {
		return
	}
	now := c.now()
	if len(c.pending) == 0 {
		c.n.badReplies.Add(1)
		return
	}
	r := c.pending[0]
	c.pending[0] = nil
	c.pending = c.pending[1:]
	if r.put != nil {
		c.inflight--
	}
	rep, err := mailbox.ParseReply(b)
	if err != nil {
		c.lostFetch(now)
	} else {
		err = rep.Answers(r.asked(c.peer.Queue))
	}
	switch {
	case err != nil:
		// not closing the circuit: the mailbox can drop everything anyway, and
		// a close would give it one more cheap lever
		c.n.badReplies.Add(1)
		c.unknown(r.put)
	case r.put != nil:
		if r.put.epoch == c.epoch && r.sentAt.After(c.reachedAt) {
			c.reachedAt = r.sentAt
		}
		c.outcome(r.put, rep.Status&mailbox.PutMask)
	}
	if err == nil && c.catchUp > 0 {
		c.catchUp--
	}
	// a record in a reply that parsed has left the queue even when the reply
	// fails Answers, and the session authenticates it and drops a repeat
	opened := false
	if rep.Status&mailbox.StatusRecord != 0 {
		c.n.hits.Add(1)
		opened = c.take(rep.Record[:], now)
	}
	if err == nil && c.session != nil && !opened {
		c.session.Fetched()
	}
}

// what Reply.Answers needs: every request fetches, and the put identifier is
// non-zero exactly when there was a put
func (r *request) asked(queue [mailbox.IDSize]byte) *mailbox.Request {
	q := &mailbox.Request{Tag: r.tag}
	q.Fetch[0] = 1
	if r.put != nil {
		q.Put = queue
	}
	return q
}

func (c *Conversation) take(rec []byte, now time.Time) bool {
	if c.session == nil {
		if len(c.held) >= c.cfg.Hold {
			clear(c.held[0])
			c.held[0] = nil
			c.held = c.held[1:]
			c.n.heldDropped.Add(1)
		}
		c.held = append(c.held, bytes.Clone(rec))
		return false
	}
	ev, err := c.session.Receive(rec)
	// a part of a handshake does not show the peer alive: the reply counts as a
	// fetch without a record
	if err != nil || ev.Kind == e2e.EventPart {
		return false
	}
	c.mu.Lock()
	c.lastOpened = now
	c.mu.Unlock()
	if !c.unconfirmed() {
		c.ask, c.askedAt, c.asksInEpoch = false, time.Time{}, 0
	}
	if ev.Kind == e2e.EventMessage {
		c.deliver(ev.Body)
	}
	c.syncEpoch(now)
	c.session.Prepare()
	return true
}

// a body the full inbox cannot take is cleared, since no reader will
func (c *Conversation) deliver(body []byte) {
	select {
	case c.messages <- body:
	default:
		secmem.Zero(body)
		c.n.inboxDropped.Add(1)
	}
}

// a put of a past epoch, of a handshake record no longer offered, or of a sticky
// record already taken off changes nothing. One moved behind an earlier repeat
// is still live
func (c *Conversation) outcome(p *put, status byte) {
	refused := status == mailbox.PutFull || status == mailbox.PutRefused
	if refused {
		c.n.putRefused.Add(1)
	}
	if p.epoch != c.epoch {
		return
	}
	if p.handshake {
		switch {
		case !c.session.Offers(p.rec):
		case refused:
			c.stall = true
		default:
			c.session.Stored(p.rec)
		}
		return
	}
	behind := -1
	if p.sticky != nil && p.sticky != c.sticky {
		if behind = slices.Index(c.repeats, p.sticky); behind < 0 {
			return
		}
	}
	switch {
	case refused:
		c.stall = true
		c.giveBack(p.body)
	case p.sticky != nil:
		if behind < 0 {
			c.sticky = nil
		} else {
			c.repeats = slices.Delete(c.repeats, behind, behind+1)
		}
		if p.sticky.ask {
			c.ask, c.askedAt = false, c.now()
			c.asksInEpoch++
			c.n.asks.Add(1)
		}
		c.stall = false
		c.forget(p.sticky.body)
	default:
		c.forget(p.body)
	}
}

// a bad reply or the end of the circuit. Without cover puts the same record goes
// out again: a new seal would show at the entry at a moment the mailbox or a
// node picks. A dummy goes too, or a repeat would mark a message. With cover
// puts every tick seals, so a tick with a copy would be the one that shows
func (c *Conversation) unknown(p *put) {
	switch {
	case p == nil || p.epoch != c.epoch || p.sticky != nil || p.handshake:
	case c.cfg.CoverPuts:
		c.giveBack(p.body)
	default:
		c.repeat(&sticky{rec: p.rec, order: p.order, body: p.body})
	}
}

// the peer refuses a number below one it has taken, so the repeats keep the
// order of sealing, and a later data record already sticky waits behind s
func (c *Conversation) repeat(s *sticky) {
	if later := c.sticky; later != nil && later.order > s.order {
		c.sticky = nil
		c.repeat(later)
	}
	i, _ := slices.BinarySearchFunc(c.repeats, s.order, func(x *sticky, order uint64) int { return cmp.Compare(x.order, order) })
	c.repeats = slices.Insert(c.repeats, i, s)
}

func (c *Conversation) nextRepeat() {
	if c.sticky == nil && len(c.repeats) > 0 {
		c.sticky, c.repeats = c.repeats[0], c.repeats[1:]
	}
}

// the peer opens no copy of a number it has taken, so copies alone would make it
// stale. Without cover puts they end when a keepalive would be sealed anyway, and
// lastSlot keeps held replies from moving that moment. With cover puts they end
// only for a side cut off, whose message no key may open any more
func (c *Conversation) copiesEnd(now time.Time) bool {
	if since(now, c.lastSealed) < c.cfg.Keepalive {
		return false
	}
	if c.cfg.CoverPuts {
		return c.isCutOff(now)
	}
	st := c.session.State()
	return st == e2e.StateEstablished || st == e2e.StateConfirmed
}

// copies leave the last put of the window to the seal due at the keepalive: with
// a full window whoever holds the replies back would pick its moment
func (c *Conversation) lastSlot() bool {
	return !c.cfg.CoverPuts && c.inflight >= c.cfg.Window-1
}

// the data records put as copies give way to as many new ones: fewer would tell
// the mailbox how many of them were dummies
func (c *Conversation) takeOff() {
	if c.sticky != nil {
		c.repeat(c.sticky)
		c.sticky = nil
	}
	if len(c.repeats) == 0 {
		return
	}
	for _, s := range c.repeats {
		c.giveBack(s.body)
	}
	c.owed += len(c.repeats)
	c.repeats, c.again = nil, true
}

// a new handshake makes the records of the previous epoch worthless to the
// peer: their bodies go back at once and their outcomes no longer count
func (c *Conversation) syncEpoch(now time.Time) {
	epoch := c.session.Epoch()
	if epoch == c.epoch {
		return
	}
	c.epoch = epoch
	c.ask, c.askedAt, c.asksInEpoch = false, time.Time{}, 0
	c.answeredAt, c.answersInEpoch = time.Time{}, 0
	if c.sticky != nil {
		c.giveBack(c.sticky.body)
	}
	for _, s := range c.repeats {
		c.giveBack(s.body)
	}
	c.sticky, c.repeats, c.again, c.owed = nil, nil, false, 0
	for _, r := range c.pending {
		if r.put != nil {
			c.giveBack(r.put.body)
			r.put.body = nil
		}
	}
	c.lastSealed, c.reachedAt, c.catchUp = now, now, 0
}
