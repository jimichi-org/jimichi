package e2e

import (
	"bytes"
	"encoding/binary"
	"slices"
	"sync"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/noise"
)

type drawn struct {
	at        time.Time
	priv, pub []byte
}

// keeps what the provider draws, so a test can hand it to a copy of the memory
// taken before or after the draw
type drawing struct {
	jcrypto.CryptoProvider
	now                 func() time.Time
	mu                  sync.Mutex
	keys, seeds, shared []drawn
}

func (d *drawing) keep(to *[]drawn, priv *secmem.Buffer, pub []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	*to = append(*to, drawn{at: d.now(), priv: bytes.Clone(priv.Bytes()), pub: bytes.Clone(pub)})
}

func (d *drawing) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv, pub, err := d.CryptoProvider.GenerateEphemeral()
	if err == nil {
		d.keep(&d.keys, priv, pub)
	}
	return priv, pub, err
}

func (d *drawing) GenerateKEM() (*secmem.Buffer, []byte, error) {
	seed, pub, err := d.CryptoProvider.GenerateKEM()
	if err == nil {
		d.keep(&d.seeds, seed, pub)
	}
	return seed, pub, err
}

func (d *drawing) Encapsulate(peer []byte) (*secmem.Buffer, []byte, error) {
	secret, ct, err := d.CryptoProvider.Encapsulate(peer)
	if err == nil {
		d.keep(&d.shared, secret, ct)
	}
	return secret, ct, err
}

// hands out the draws of another provider made at the same moment, up to the time
// until, and its own after that
type replaying struct {
	jcrypto.CryptoProvider
	from  *drawing
	at    func() time.Time
	until time.Time
}

func (r *replaying) find(list *[]drawn) (*secmem.Buffer, []byte, bool) {
	at := r.at()
	r.from.mu.Lock()
	defer r.from.mu.Unlock()
	for _, d := range slices.Backward(*list) {
		if d.at.Equal(at) && !at.After(r.until) {
			priv, err := secmem.NewFrom(bytes.Clone(d.priv))
			return priv, bytes.Clone(d.pub), err == nil
		}
	}
	return nil, nil, false
}

func (r *replaying) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	if priv, pub, ok := r.find(&r.from.keys); ok {
		return priv, pub, nil
	}
	return r.CryptoProvider.GenerateEphemeral()
}

func (r *replaying) GenerateKEM() (*secmem.Buffer, []byte, error) {
	if seed, pub, ok := r.find(&r.from.seeds); ok {
		return seed, pub, nil
	}
	return r.CryptoProvider.GenerateKEM()
}

func (r *replaying) Encapsulate(peer []byte) (*secmem.Buffer, []byte, error) {
	if secret, ct, ok := r.find(&r.from.shared); ok {
		return secret, ct, nil
	}
	return r.CryptoProvider.Encapsulate(peer)
}

// a record on its way, and the tick it was sealed on
type sent struct {
	rec    []byte
	at     int
	sealed int
	// it carries a part of a renewal
	part bool
}

// two sessions driven as the conversation drives them, in turns of beat: replies,
// then one record of each side, then the work after the send. A record comes lag
// ticks after it was sealed, one a tick
type renewRig struct {
	t         testing.TB
	p         [2]jcrypto.CryptoProvider
	clock     *clock
	beat      time.Duration
	lag       int
	drain     int
	tick      int
	s         [2]*Session
	draws     [2]*drawing
	buffers   *bufferWatch
	queue     [2][]sent // by the side it goes to
	bodies    [2][]string
	got       [2][]string
	partTurn  [2]bool
	thieves   []*thief
	refused   [2][]error
	delivered [2]int
	// what a mailbox puts into the queue of side to instead of the record; nil
	// puts the record
	wire func(to int, it sent) []sent
	// no request goes out and nothing comes
	cut [2]bool
}

const (
	iniSide = iota
	respSide
)

func newRenewRig(t testing.TB, p jcrypto.CryptoProvider, every, beat time.Duration, change func(*Options)) *renewRig {
	t.Helper()
	return newRenewRigOf(t, [2]jcrypto.CryptoProvider{p, p}, every, beat, change)
}

func newRenewRigOf(t testing.TB, p [2]jcrypto.CryptoProvider, every, beat time.Duration, change func(*Options)) *renewRig {
	t.Helper()
	r := &renewRig{t: t, p: p, clock: newClock(), beat: beat, lag: 1, buffers: watchBuffers(t)}
	opt := Options{RenewEvery: every, StaleFetches: int(90 * time.Second / beat), Now: r.clock.Now}
	if change != nil {
		change(&opt)
	}
	for i := range r.draws {
		r.draws[i] = &drawing{CryptoProvider: p[i], now: r.clock.Now}
	}
	a, b := identities(t, r.draws[0], r.draws[1])
	r.s[iniSide] = newSession(t, r.draws[0], a, b.Card(), opt)
	r.s[respSide] = newSession(t, r.draws[1], b, a.Card(), opt)
	return r
}

func (r *renewRig) ini() *Session  { return r.s[iniSide] }
func (r *renewRig) resp() *Session { return r.s[respSide] }

func (r *renewRig) put(i int) (rec []byte, part bool) {
	s := r.s[i]
	switch {
	case s.Offers(nil):
		rec, _ := s.Handshake()
		s.Stored(rec)
		return rec, false
	case r.drain > 0 && r.tick%r.drain == r.drain-1:
		_ = s.Discard()
		return nil, false
	}
	_, turn := s.Due()
	turn = turn && !r.partTurn[i]
	r.partTurn[i] = turn
	if !turn && len(r.bodies[i]) > 0 && s.CanSealReal() {
		rec, err := s.Seal([]byte(r.bodies[i][0]))
		if err != nil {
			r.t.Fatal(err)
		}
		r.bodies[i] = r.bodies[i][1:]
		return rec, false
	}
	carries := s.renew.out.msg != nil
	rec, err := s.SealDummy()
	if err != nil {
		return nil, false
	}
	return rec, carries
}

func (r *renewRig) send(to int, it sent) {
	out := []sent{it}
	if r.wire != nil {
		out = r.wire(to, it)
	}
	r.queue[to] = append(r.queue[to], out...)
}

func (r *renewRig) take(i int) {
	s := r.s[i]
	if len(r.queue[i]) == 0 || r.queue[i][0].at > r.tick {
		s.Fetched()
		return
	}
	it := r.queue[i][0]
	r.queue[i] = r.queue[i][1:]
	for _, th := range r.thieves {
		if th.side == i {
			th.reads(it, false)
		}
	}
	ev, err := s.Receive(it.rec)
	if err != nil {
		r.refused[i] = append(r.refused[i], err)
	}
	if err != nil || ev.Kind == EventPart {
		s.Fetched()
		return
	}
	r.delivered[i]++
	if ev.Kind == EventMessage {
		r.got[i] = append(r.got[i], string(ev.Body))
	}
	s.Prepare()
}

func (r *renewRig) round() {
	r.replies()
	r.ticks()
}

func (r *renewRig) replies() {
	r.clock.Add(r.beat)
	r.tick++
	for i := range r.s {
		if !r.cut[i] {
			r.take(i)
		}
	}
}

func (r *renewRig) ticks() {
	for i, s := range r.s {
		s.Expire()
		if !r.cut[i] {
			if rec, part := r.put(i); rec != nil {
				it := sent{rec: rec, at: r.tick + r.lag, sealed: r.tick, part: part}
				for _, th := range r.thieves {
					if th.side == i {
						th.reads(it, true)
					}
				}
				r.send(1-i, it)
			}
		}
		s.Tick()
		if !r.cut[i] {
			s.Renew()
		}
		s.Prepare()
	}
	for _, th := range r.thieves {
		if !r.cut[th.side] {
			th.s.Renew()
		}
	}
}

func (r *renewRig) run(d time.Duration) {
	for range int(d / r.beat) {
		r.round()
	}
}

func (r *renewRig) until(what string, limit time.Duration, cond func() bool) {
	r.t.Helper()
	for end := r.clock.Now().Add(limit); !cond(); r.round() {
		if r.clock.Now().After(end) {
			r.t.Fatalf("%s: not within %v; %v %+v, %v %+v", what, limit, r.ini().State(), r.ini().Stats(), r.resp().State(), r.resp().Stats())
		}
	}
}

func (r *renewRig) start() {
	r.t.Helper()
	r.until("a confirmed session", 2*time.Minute, func() bool {
		return r.ini().State() == StateEstablished && r.resp().State() == StateConfirmed && r.ini().renew.heard
	})
}

func (r *renewRig) renewals() (ini, resp uint64) {
	return r.ini().stats.Renewals, r.resp().stats.Renewals
}

// both sides have finished n renewals and no part of another is under way
func (r *renewRig) renewed(n uint64) {
	r.t.Helper()
	r.until("a renewal", 30*time.Minute, func() bool {
		i, q := r.renewals()
		return i >= n && q >= n && r.ini().renew.idle() && r.resp().renew.idle()
	})
}

func (r *renewal) idle() bool {
	return r.hs == nil && r.send.slots == nil && r.recv.slots == nil && r.out.msg == nil
}

func (r *renewRig) say(i int, prefix string, count int) []string {
	out := make([]string, count)
	for k := range out {
		out[k] = prefix + string(rune('a'+k%26)) + string(rune('a'+k/26))
	}
	r.bodies[i] = append(r.bodies[i], out...)
	return out
}

func (r *renewRig) heard(i int, bodies []string) bool {
	return !slices.ContainsFunc(bodies, func(b string) bool { return !slices.Contains(r.got[i], b) })
}

// messages of both sides sent now arrive in time, each once
func (r *renewRig) wantTalk(prefix string, limit time.Duration) {
	r.t.Helper()
	a, b := r.say(iniSide, prefix+"i", 10), r.say(respSide, prefix+"r", 10)
	r.until("messages both ways", limit, func() bool { return r.heard(respSide, a) && r.heard(iniSide, b) })
}

// the SIDs of the keys the session holds
func (s *Session) sids() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]bool{}
	for _, c := range []*chain{&s.send, &s.recv, &s.renew.send, &s.renew.recv} {
		if c.slots != nil {
			out[string(c.sid)] = true
		}
	}
	return out
}

// a copy of the whole memory of one side, which goes on doing what the side does
// with the records it sees and changes none of them. Draws of the side made up to
// until are its own too
type thief struct {
	rig  *renewRig
	side int
	s    *Session
	from int
	// the tick the last record it read was sealed on, and how many it read
	last, read int
	missed     int
	// counted with the renewals under way, or between two of them
	middle bool
}

func (c *chain) copy(t testing.TB) chain {
	out := *c
	if c.slots != nil {
		var err error
		if out.slots, err = c.slots.Clone(); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func (r *renewRig) copyOf(side int, until time.Time) *Session {
	r.t.Helper()
	s := r.s[side]
	p := &replaying{CryptoProvider: r.p[side], from: r.draws[side], at: r.clock.Now, until: until}
	c := &Session{
		p: p, self: s.self, peer: s.peer, opt: s.opt, role: s.role, pubSize: s.pubSize, nonce: s.nonce,
		prologue: s.prologue, dh: s.dh, hybridPrologue: s.hybridPrologue, seen: newRing(64),
		established: s.established, confirmed: s.confirmed, bornAt: s.bornAt, fetches: s.fetches,
		send: s.send.copy(r.t), recv: s.recv.copy(r.t), renew: s.renew,
	}
	c.renew.send, c.renew.recv = s.renew.send.copy(r.t), s.renew.recv.copy(r.t)
	c.renew.in.msg = bytes.Clone(s.renew.in.msg)
	if s.renew.hs != nil {
		// the same draws give the same handshake
		c.p = &replaying{CryptoProvider: r.p[side], from: r.draws[side], at: func() time.Time { return s.renew.madeAt }, until: s.renew.madeAt}
		hs, err := c.newRenewal(s.renew.attempt)
		if err != nil {
			r.t.Fatal(err)
		}
		msg, err := hs.WriteMessage(nil)
		if err != nil || s.renew.out.msg != nil && !bytes.Equal(msg, s.renew.out.msg) {
			r.t.Fatalf("the copy of a handshake wrote another message: %v", err)
		}
		c.p, c.renew.hs = p, hs
	}
	r.t.Cleanup(c.Close)
	return c
}

func (r *renewRig) steal(side int, until time.Time) *thief {
	r.t.Helper()
	th := &thief{rig: r, side: side, s: r.copyOf(side, until), from: r.tick, last: -1}
	th.middle = !r.ini().renew.idle() || !r.resp().renew.idle()
	r.thieves = append(r.thieves, th)
	return th
}

// a record on the wire: one the side sealed, or one it is about to take
func (th *thief) reads(it sent, own bool) {
	// far behind the last one it read, most records say nothing new
	if th.missed > 40 && th.missed%10 != 0 {
		th.missed++
		return
	}
	ok := false
	if own {
		ok = th.s.readOwn(it.rec)
	} else if it.rec[0] == kindData {
		_, err := th.s.Receive(it.rec)
		ok = err == nil
	}
	if !ok {
		th.missed++
		return
	}
	th.read++
	th.missed = 0
	th.last = max(th.last, it.sealed)
}

// opens a record under the tree the session itself seals with
func (s *Session) readOwn(rec []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec[0] != kindData || !s.established {
		return false
	}
	c, n := &s.send, uint64(binary.BigEndian.Uint32(rec[1:]))
	if n < c.n {
		return false
	}
	if c.ready && n == c.n {
		mk, err := s.sealKey(c.dir, n)
		if err != nil {
			return false
		}
		if _, err := s.open(mk, rec); err != nil {
			return false
		}
		c.n, c.ready = n+1, false
		return true
	}
	_, next, err := s.openData(c, n, rec)
	if err != nil {
		return false
	}
	c.slots.Release()
	c.slots, c.from, c.n, c.ready = next, n+1, n+1, false
	return true
}

// how long after the copy the last record it read was sealed
func (th *thief) span() time.Duration { return time.Duration(th.last-th.from) * th.rig.beat }

func (th *thief) leave() {
	th.rig.thieves = slices.DeleteFunc(th.rig.thieves, func(x *thief) bool { return x == th })
	th.s.Close()
}

// the identity of somebody else in the place of the one of s
func (s *Session) under(t testing.TB, id *Identity) *Session {
	t.Helper()
	s.self = id
	if s.dh != nil {
		s.dh = id.Static().(noise.DHStatic)
	}
	return s
}

// the next record of a copy takes number n, which is not behind it
func (s *Session) takeNumber(t testing.TB, n uint64) {
	t.Helper()
	switch c := &s.send; {
	case n == c.n:
	case c.ready && n == c.n+1:
		c.n, c.ready = n, false
	default:
		s.skipTo(t, n)
	}
}

// the record of side on the next round is one of the layout inner instead, sealed
// from a copy of its trees under the same number
func (r *renewRig) swap(side int, inner []byte) {
	r.t.Helper()
	twin, wire := r.copyOf(side, time.Time{}), r.wire
	r.wire = func(to int, it sent) []sent {
		if to == 1-side {
			it.rec, it.part = sealRaw(r.t, twin, inner), false
		}
		return []sent{it}
	}
	r.round()
	r.wire = wire
	twin.Close()
}

func partInner(attempt uint32, i int, chunk []byte) []byte {
	body := append(append(u32be(uint64(attempt)), byte(i)), chunk...)
	return rawInner(flagDummy|flagPart, len(body), body, 0)
}

func partsOf(msg []byte) [][]byte { return slices.Collect(slices.Chunk(msg, stepChunk)) }
