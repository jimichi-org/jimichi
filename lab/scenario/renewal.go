package scenario

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/jimichi-org/jimichi/conversation"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/wire"
)

// Phase says what a side holds beside the keys in use when its state is copied
type Phase uint8

const (
	// neither side has a renewal under way
	PhaseRest Phase = iota + 1
	// the initiator waits for the answer to its first message
	PhaseHandshake
	// keys the peer has not shown yet
	PhaseNext
)

func (p Phase) String() string {
	switch p {
	case PhaseRest:
		return "rest"
	case PhaseHandshake:
		return "handshake"
	case PhaseNext:
		return "next"
	default:
		return "unknown"
	}
}

var (
	ErrCopyConfig = errors.New("scenario: no such copy")
	// the run did not go as planned, so it says nothing of the renewal
	ErrCopyRun = errors.New("scenario: the run is not the planned one")
)

// CopyConfig is one copy of the session state of one client, on a clock of its
// own. Whoever holds the copy only reads: it changes no record and sends none
type CopyConfig struct {
	KEM   e2e.KEM
	Role  e2e.Role
	Phase Phase
	// the identity key is in the copy, as in any copy of the whole process
	Identity bool
	// zero is the control: no renewal, so the copy must open every record
	RenewEvery time.Duration
	// between two requests of a client; each brings one record to the peer
	Period time.Duration
	// ticks from the seal of a record to its receipt
	Delay int
	// a message of either side every so many ticks, none at zero
	MessageEvery int
	// how long after the copy records are tried
	Window time.Duration
	Seed   uint64
}

func (c CopyConfig) validate() error {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrCopyConfig}, a...)...)
	}
	switch {
	case c.Role != e2e.RoleInitiator && c.Role != e2e.RoleResponder:
		return fail("role %v", c.Role)
	case c.Phase < PhaseRest || c.Phase > PhaseNext:
		return fail("phase %v", c.Phase)
	case c.Phase == PhaseHandshake && c.Role == e2e.RoleResponder:
		return fail("a responder reads and answers in one piece, so it holds no handshake")
	case c.RenewEvery == 0 && c.Phase != PhaseRest:
		return fail("phase %v without renewals", c.Phase)
	case c.Period <= 0 || c.Delay < 1 || c.MessageEvery < 0:
		return fail("period %v, delay %d, a message every %d ticks", c.Period, c.Delay, c.MessageEvery)
	case c.RenewEvery != 0 && c.RenewEvery < conversation.MinRenewEvery(c.KEM, c.Period):
		return fail("renewals every %v, want at least %v for a period of %v", c.RenewEvery, conversation.MinRenewEvery(c.KEM, c.Period), c.Period)
	case c.Window < c.Period:
		return fail("window %v", c.Window)
	}
	return nil
}

// CopyReach is one direction of the records sealed in the window after the copy
type CopyReach struct {
	Records, Opened int
	// from the copy to the seal of the last record that opened and how many were
	// sealed up to it, both zero if none did
	Last        time.Duration
	LastRecords int
}

type CopyRun struct {
	// from the start of the conversation
	CopiedAt time.Duration
	// of the copied side and to it
	Sent, Received CopyReach
	// renewals the copied side finished in the window
	Renewals uint64
	// the longest renewal of the run on either side
	RenewalWorst time.Duration
	// the time the documents give a reader: the pause and one renewal, or two for a
	// copy taken within one. Zero without renewals
	Bound time.Duration
}

func (r CopyRun) Last() time.Duration { return max(r.Sent.Last, r.Received.Last) }

// WithinBound is about renewals, OpenedAll about the control
func (r CopyRun) WithinBound() bool { return r.Bound > 0 && r.Last() <= r.Bound }

func (r CopyRun) OpenedAll() bool {
	return r.Sent.Records > 0 && r.Received.Records > 0 && r.Sent.Opened == r.Sent.Records && r.Received.Opened == r.Received.Records
}

// CopyState talks over two production sessions and repeats every step of the
// copied side in a third one that is given the same draws. Up to the copy the
// third must make the same records byte for byte, so its state is that of the
// original. From then on it draws for itself, sees the records on the wire and does
// with them what a session does. No memory of a process is read
func CopyState(p jcrypto.CryptoProvider, c CopyConfig) (CopyRun, error) {
	if p == nil {
		return CopyRun{}, errors.New("scenario: no provider")
	}
	if err := c.validate(); err != nil {
		return CopyRun{}, err
	}
	r, err := newCopyRig(p, c)
	if err != nil {
		return CopyRun{}, err
	}
	defer r.close()
	return r.run()
}

type copySide struct {
	s     *e2e.Session
	draws *drawCount
	phase Phase
	// those the side finished, as far as phase has followed them
	renewals uint64
	// a part of a renewal and a message take turns
	partLast bool
	inbox    []flight
}

// a record on its way
type flight struct {
	rec    []byte
	arrive int
	sealed time.Duration
}

type copyRig struct {
	cfg   CopyConfig
	clock *stepClock
	start time.Time
	tick  int
	// the initiator first
	sides [2]*copySide
	// the index of the copied side
	at     int
	ids    []*e2e.Identity
	reader *copyReader
	copied time.Time
	sent   []reading
	got    []reading
}

type reading struct {
	at     time.Duration
	opened bool
}

func newCopyRig(p jcrypto.CryptoProvider, c CopyConfig) (r *copyRig, err error) {
	r = &copyRig{cfg: c, clock: newStepClock()}
	r.start = r.clock.now
	defer func() {
		if err != nil {
			r.close()
		}
	}()
	// the first session of a suite in a process draws a key for its size, and the
	// reader could not repeat that draw
	if _, err = wire.PublicKeySize(p); err != nil {
		return r, err
	}
	other, own, err := Identities(p, c.KEM, c.Role)
	if err != nil {
		return r, err
	}
	r.ids = []*e2e.Identity{own, other}
	if c.Role == e2e.RoleResponder {
		r.ids[0], r.ids[1], r.at = other, own, 1
	}
	opt := e2e.Options{RenewEvery: c.RenewEvery, Now: func() time.Time { return r.clock.now }}
	for i, id := range r.ids {
		side := &copySide{draws: &drawCount{recorder: &recorder{CryptoProvider: p}}, phase: PhaseRest}
		r.sides[i] = side
		if side.s, err = e2e.NewSession(side.draws, id, r.ids[1-i].Card(), opt); err != nil {
			return r, err
		}
	}
	r.reader, err = newCopyReader(p, own, other.Card(), r.sides[r.at].draws.recorder, c.Identity, opt)
	return r, err
}

func (r *copyRig) close() {
	if r.reader != nil {
		r.reader.close()
	}
	for _, side := range r.sides {
		if side == nil {
			continue
		}
		if side.s != nil {
			side.s.Close()
		}
		side.draws.release()
	}
	for _, id := range r.ids {
		id.Close()
	}
}

// the reader repeats a step of side i while it follows it, and past the copy
// only where the step is one a holder of the state would take
func (r *copyRig) follow(i int, after bool, step func(*e2e.Session)) {
	step(r.sides[i].s)
	if i == r.at && (after || !r.reader.cut) {
		step(r.reader.s)
	}
}

func (r *copyRig) round() error {
	r.clock.now = r.clock.now.Add(r.cfg.Period)
	r.tick++
	for i := range r.sides {
		if err := r.take(i); err != nil {
			return err
		}
	}
	for i := range r.sides {
		// the order of a tick of the conversation
		r.follow(i, false, (*e2e.Session).Expire)
		if err := r.put(i); err != nil {
			return err
		}
		r.follow(i, false, func(s *e2e.Session) { s.Tick() })
		r.renew(i)
		r.follow(i, true, (*e2e.Session).Prepare)
	}
	return nil
}

func (r *copyRig) take(i int) error {
	side := r.sides[i]
	if len(side.inbox) == 0 || side.inbox[0].arrive > r.tick {
		r.follow(i, false, (*e2e.Session).Fetched)
		return nil
	}
	f := side.inbox[0]
	side.inbox = side.inbox[1:]
	ev, err := side.s.Receive(f.rec)
	if err != nil {
		return fmt.Errorf("%w: a record to the %v: %v", ErrCopyRun, side.s.Role(), err)
	}
	if side.phase == PhaseNext && side.s.Stats().Renewals > side.renewals {
		side.renewals, side.phase = side.s.Stats().Renewals, PhaseRest
	}
	if i == r.at {
		same, opened := r.reader.receive(f.rec, ev)
		switch {
		case !r.reader.cut && !same:
			return fmt.Errorf("%w: the reader took a record otherwise before the copy", ErrCopyRun)
		// one sealed before the copy says nothing of what comes later
		case r.reader.cut && f.sealed > r.sinceStart(r.copied):
			r.got = append(r.got, reading{at: f.sealed - r.sinceStart(r.copied), opened: opened})
		}
	}
	if ev.Kind == e2e.EventPart {
		r.follow(i, false, (*e2e.Session).Fetched)
		return nil
	}
	r.follow(i, true, (*e2e.Session).Prepare)
	return nil
}

func (r *copyRig) put(i int) error {
	side := r.sides[i]
	seal := func(s *e2e.Session) ([]byte, error) { return nil, nil }
	if side.s.Offers(nil) {
		seal = func(s *e2e.Session) ([]byte, error) {
			rec, _ := s.Handshake()
			s.Stored(rec)
			return rec, nil
		}
	} else if side.s.State() != e2e.StateHandshaking {
		_, part := side.s.Due()
		if i == r.at && !r.reader.cut {
			r.reader.s.Due()
		}
		part = part && !side.partLast
		side.partLast = part
		seal = (*e2e.Session).SealDummy
		if every := r.cfg.MessageEvery; !part && every > 0 && r.tick%every == 0 && side.s.CanSealReal() {
			body := binary.BigEndian.AppendUint32(nil, uint32(r.tick))
			seal = func(s *e2e.Session) ([]byte, error) { return s.Seal(body) }
		}
	}
	rec, err := seal(side.s)
	if err != nil {
		return fmt.Errorf("%w: a record of the %v: %v", ErrCopyRun, side.s.Role(), err)
	}
	now := r.sinceStart(r.clock.now)
	if i == r.at {
		if !r.reader.cut {
			if twin, err := seal(r.reader.s); err != nil || !bytes.Equal(twin, rec) {
				return fmt.Errorf("%w: the reader made another record before the copy", ErrCopyRun)
			}
		} else if rec != nil {
			opened, err := r.reader.openOwn(rec)
			if err != nil {
				return err
			}
			r.sent = append(r.sent, reading{at: now - r.sinceStart(r.copied), opened: opened})
		}
	}
	if rec != nil {
		peer := r.sides[1-i]
		peer.inbox = append(peer.inbox, flight{rec: rec, arrive: r.tick + r.cfg.Delay, sealed: now})
	}
	return nil
}

// a piece that draws starts an attempt or answers one, and a piece that only
// agrees finishes one
func (r *copyRig) renew(i int) {
	side := r.sides[i]
	drawn, agreed := len(side.draws.drawn), side.draws.agreed
	r.follow(i, true, (*e2e.Session).Renew)
	switch {
	case len(side.draws.drawn) > drawn && i == 0:
		side.phase = PhaseHandshake
	case len(side.draws.drawn) > drawn, side.draws.agreed > agreed && side.phase == PhaseHandshake:
		side.phase = PhaseNext
	}
}

func (r *copyRig) sinceStart(t time.Time) time.Duration { return t.Sub(r.start) }

func (r *copyRig) talking() bool {
	for _, side := range r.sides {
		if st := side.s.Stats(); st.Received+st.DummiesReceived == 0 {
			return false
		}
	}
	return r.sides[1].s.State() == e2e.StateConfirmed
}

func (r *copyRig) in(phase Phase) bool {
	if phase == PhaseRest {
		return r.sides[0].phase == PhaseRest && r.sides[1].phase == PhaseRest
	}
	return r.sides[r.at].phase == phase
}

// the moment of the copy is uniform over the ticks of its phase. Their number
// is that of the same phase one renewal earlier; without renewals it is a minute
func (r *copyRig) approach() error {
	rng := rand.New(rand.NewPCG(r.cfg.Seed, 0))
	at, n := -1, 0
	if r.cfg.RenewEvery == 0 {
		at = rng.IntN(int(max(1, renewEvery/r.cfg.Period)))
	}
	limit := 4*int((r.cfg.RenewEvery+renewEvery)/r.cfg.Period) + 100*r.cfg.Delay
	for r.tick < limit {
		if err := r.round(); err != nil {
			return err
		}
		switch {
		// the pause before the first renewal starts elsewhere than the later ones
		case !r.talking(), r.cfg.Phase == PhaseRest && r.cfg.RenewEvery > 0 && r.sides[0].renewals == 0:
		case !r.in(r.cfg.Phase):
			// messages take turns with the parts, so a phase may be shorter than the last
			if n > 0 && (at < 0 || at >= n) {
				at = rng.IntN(n)
			}
			n = 0
		case n == at:
			return nil
		default:
			n++
		}
	}
	return fmt.Errorf("%w: no moment %v in %d ticks", ErrCopyRun, r.cfg.Phase, limit)
}

func (r *copyRig) run() (CopyRun, error) {
	if err := r.approach(); err != nil {
		return CopyRun{}, err
	}
	r.reader.take()
	r.copied = r.clock.now
	before := r.sides[r.at].renewals
	window := int(r.cfg.Window / r.cfg.Period)
	for range window + r.cfg.Delay {
		if err := r.round(); err != nil {
			return CopyRun{}, err
		}
	}
	out := CopyRun{CopiedAt: r.sinceStart(r.copied), Sent: reachOf(r.sent, window), Received: reachOf(r.got, window),
		Renewals: r.sides[r.at].renewals - before}
	for _, side := range r.sides {
		st := side.s.Stats()
		if st.Handshakes != 1 || st.StepFailures+st.Lost+st.Late+st.Copies+st.Window+st.Bad+st.Stale+st.Expired != 0 {
			return CopyRun{}, fmt.Errorf("%w: the %v: %+v", ErrCopyRun, side.s.Role(), st)
		}
		out.RenewalWorst = max(out.RenewalWorst, st.RenewalWorst)
	}
	if every := r.cfg.RenewEvery; every > 0 {
		out.Bound = every + out.RenewalWorst
		if r.cfg.Phase != PhaseRest {
			out.Bound += out.RenewalWorst
		}
		// a reader that reads on for one renewal more than it should would show
		if need := 2 * (every + out.RenewalWorst); r.cfg.Window < need {
			return CopyRun{}, fmt.Errorf("%w: a window of %v, want at least %v", ErrCopyRun, r.cfg.Window, need)
		}
	}
	return out, nil
}

// the first n records: each side seals one a tick
func reachOf(all []reading, n int) CopyReach {
	all = all[:min(n, len(all))]
	at, opened := make([]time.Duration, len(all)), make([]bool, len(all))
	for i, x := range all {
		at[i], opened[i] = x.at, x.opened
	}
	out := CopyReach{Records: len(all)}
	out.Last, out.LastRecords, out.Opened = metrics.LastOpened(at, opened)
	return out
}

// passes the draws on to the recorder and counts the agreements, which with the
// draws tell the pieces of a renewal apart
type drawCount struct {
	*recorder
	agreed int
}

func (d *drawCount) Agree(priv *secmem.Buffer, pub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	d.agreed++
	return d.recorder.Agree(priv, pub, ctx)
}

func (d *drawCount) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	d.agreed++
	return d.recorder.NoiseDH(priv, pub)
}

// the session that follows the copied side and, once cut off, stands for the copy
type copyReader struct {
	s        *e2e.Session
	id       *e2e.Identity
	p        *followed
	own      *copiedStatic
	identity bool
	cut      bool
	// set only by tests: the copy goes on knowing what the side draws
	told bool
}

func newCopyReader(p jcrypto.CryptoProvider, of *e2e.Identity, peer e2e.Card, draws *recorder, identity bool, opt e2e.Options) (*copyReader, error) {
	r := &copyReader{p: &followed{CryptoProvider: p, of: draws}, own: &copiedStatic{of: of.Static()}, identity: identity}
	var err error
	if r.id, err = e2e.NewIdentityFrom(p, r.own, of.Card()); err != nil {
		return nil, err
	}
	if r.s, err = e2e.NewSession(r.p, r.id, peer, opt); err != nil {
		r.id.Close()
		return nil, err
	}
	return r, nil
}

func (r *copyReader) close() {
	r.s.Close()
	r.id.Close()
	r.p.forget()
}

// the moment of the copy: what the side draws from now on is not in it
func (r *copyReader) take() { r.cut, r.p.cut, r.own.gone = true, !r.told, !r.identity }

func (r *copyReader) receive(rec []byte, want e2e.Event) (same, opened bool) {
	ev, err := r.s.Receive(rec)
	return err == nil && ev.Kind == want.Kind && bytes.Equal(ev.Body, want.Body), err == nil
}

// a session opens no record of its own side, but it seals under the same key: the
// key of its next record is tried on the record the side made
func (r *copyReader) openOwn(rec []byte) (bool, error) {
	r.p.keep = true
	_, err := r.s.SealDummy()
	r.p.keep = false
	defer r.p.forget()
	if err != nil {
		return false, err
	}
	a, err := r.p.CryptoProvider.NewAEAD(r.p.key)
	if err != nil {
		return false, err
	}
	defer a.Destroy()
	// the data header is the associated data and the nonce is zero, one key a record
	inner, err := a.Open(nil, make([]byte, a.NonceSize()), rec[dataHeader:], rec[:dataHeader])
	clear(inner)
	return err == nil, nil
}

// the kind and the number of a data record (e2e, the data header)
const dataHeader = 5

// hands out what the recorder saw, in its order, and draws anew after the cut
type followed struct {
	jcrypto.CryptoProvider
	of          *recorder
	drawn, kems int
	cut, keep   bool
	key         *secmem.Buffer
}

func (f *followed) next(list []drawnKey, i *int) (*secmem.Buffer, []byte, error) {
	if *i >= len(list) {
		return nil, nil, errNoKey
	}
	d := list[*i]
	*i++
	priv, err := d.priv.Clone()
	if err != nil {
		return nil, nil, err
	}
	return priv, bytes.Clone(d.pub), nil
}

func (f *followed) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	if f.cut {
		return f.CryptoProvider.GenerateEphemeral()
	}
	return f.next(f.of.drawn, &f.drawn)
}

func (f *followed) GenerateKEM() (*secmem.Buffer, []byte, error) {
	if f.cut {
		return f.CryptoProvider.GenerateKEM()
	}
	return f.next(f.of.kems, &f.kems)
}

func (f *followed) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	if f.cut {
		return f.CryptoProvider.Encapsulate(pub)
	}
	return f.next(f.of.kems, &f.kems)
}

func (f *followed) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	if f.keep {
		f.forget()
		var err error
		if f.key, err = key.Clone(); err != nil {
			return nil, err
		}
	}
	return f.CryptoProvider.NewAEAD(key)
}

func (f *followed) forget() {
	if f.key != nil {
		f.key.Release()
		f.key = nil
	}
}

// the identity key of the copied side as the copy holds it, or not
type copiedStatic struct {
	of   noise.Static
	gone bool
}

func (c *copiedStatic) Public() []byte { return c.of.Public() }

func (c *copiedStatic) Agree(remote []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	if c.gone {
		return nil, errNoKey
	}
	return c.of.Agree(remote, ctx)
}

func (c *copiedStatic) NoiseDH(remote []byte) (*secmem.Buffer, error) {
	raw, ok := c.of.(noise.DHStatic)
	if c.gone || !ok {
		return nil, errNoKey
	}
	return raw.NoiseDH(remote)
}
