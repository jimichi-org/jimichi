// Package e2e is the end-to-end layer between two clients: contact cards, the
// KK handshake over package noise, a tree of record keys per direction and the
// rules that let a session recover without an operator.
package e2e

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/wire"
)

const (
	RecordSize = 392
	InnerSize  = 371
	MaxBody    = 368
	QueueSize  = 16
)

const (
	kindKK1  byte = 0x01
	kindKK2  byte = 0x02
	kindData byte = 0x03

	dirI2R byte = 0x01
	dirR2I byte = 0x02
	// set in the direction of a key whose record is erased unsent: the step of
	// a record never takes it
	dirDiscard byte = 0x80

	flagDummy byte = 0x01
	// on every dummy of a responder not yet confirmed: its confirming record
	// may have been lost on fetch, and the initiator may answer with a record
	flagAsk     byte = 0x02
	dataHeader       = 5
	innerHeader      = 3
	// the receiver remembers which of the numbers below the next one opened
	bitmapSize = 64
	// the last number a sender seals is one below; no record takes it
	lastNumber = math.MaxUint32

	handshakeName = "e2e/kk"
	// 0x01 derived the record keys from a hash chain and 0x02 knew no renewal, so it
	// takes a part of one for a record that does not open: without a change here the
	// versions would shake hands and lose records of each other
	prologueVersion = 0x03
	exchangeCheck   = "e2e/check"
	exchangeStep    = "e2e/step"
	purposeStepKey  = "e2e/step/key"

	// the mailbox picks the end of a hold, and a seal may show at that moment, so an
	// epoch has few. An honest handshake takes one, two after a set that lost a part
	maxHolds = 3
	// two queues of the default depth: the other parts come as slowly as the
	// initiator puts them
	partFetches = 32
)

var (
	ErrSelf      = errors.New("e2e: the contact is this identity")
	ErrTooLong   = errors.New("e2e: body too long")
	ErrNotReady  = errors.New("e2e: no session to seal under")
	ErrStale     = errors.New("e2e: session stale")
	ErrExhausted = errors.New("e2e: record numbers exhausted")

	// Receive leaves the session as it was on any of these but one: a whole hybrid
	// kk2 that does not open is ErrBad, starts a new handshake and changes the
	// epoch. A refused kk1 that opened enters the ring of seen handshakes all the same,
	// and the responder seals no message until a record of the initiator opens, at
	// most maxHolds times in an epoch
	ErrCopy              = errors.New("e2e: copy of a record already taken")
	ErrLate              = errors.New("e2e: record behind one taken later")
	ErrWindow            = errors.New("e2e: record past the last number")
	ErrBad               = errors.New("e2e: record does not open")
	ErrRefusedHandshake  = errors.New("e2e: fresh handshake while a confirmed session is live")
	ErrReplayedHandshake = errors.New("e2e: handshake seen before")
)

type Role uint8

const (
	RoleInitiator Role = iota + 1
	RoleResponder
)

func (r Role) String() string {
	switch r {
	case RoleInitiator:
		return "initiator"
	case RoleResponder:
		return "responder"
	default:
		return "unknown"
	}
}

type State uint8

const (
	StateHandshaking State = iota + 1
	StateEstablished
	StateConfirmed
	StateStale
)

func (s State) String() string {
	switch s {
	case StateHandshaking:
		return "handshaking"
	case StateEstablished:
		return "established"
	case StateConfirmed:
		return "confirmed"
	case StateStale:
		return "stale"
	default:
		return "unknown"
	}
}

type EventKind uint8

const (
	EventNone EventKind = iota
	EventMessage
	EventDummy
	EventSession
	// a part of a handshake message: the session is as it was, and a confirmed
	// responder holds its messages for a while
	EventPart
)

type Event struct {
	Kind EventKind
	Body []byte
}

const DefaultHandshakeTimeout = 60 * time.Second

type Options struct {
	// how long the initiator waits for kk2 once the mailbox has stored kk1, and
	// how far apart the parts of a hybrid message may be stored
	HandshakeTimeout time.Duration
	// how long it keeps the private half of a kk1 at most, stored or not. Zero is
	// 7.5 timeouts: the 7.5 min a conversation adds up from the bounds of a mailbox
	HandshakeLife time.Duration
	// the pause between two renewals of the keys. Zero starts none and sets no
	// bound on the age of the keys; a responder still answers
	RenewEvery   time.Duration
	StaleFetches int
	Seen         int
	Now          func() time.Time
}

func (o Options) withDefaults() Options {
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if o.HandshakeLife <= 0 {
		o.HandshakeLife = 15 * o.HandshakeTimeout / 2
	}
	if o.StaleFetches <= 0 {
		o.StaleFetches = 450
	}
	if o.Seen <= 0 {
		o.Seen = 64
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o
}

type Stats struct {
	Sent, Received               uint64
	DummiesSent, DummiesReceived uint64
	Copies, Late, Lost           uint64
	Window, Bad                  uint64
	Handshakes                   uint64
	RefusedHandshakes            uint64
	ReplayedHandshakes           uint64
	Stale                        uint64
	// asks of the responder that opened at the initiator
	AsksReceived uint64
	// renewals this side finished, its attempts and answers that failed, and
	// sessions erased for their age
	Renewals, StepFailures, Expired uint64
	// from the own message of a renewal to the first record under its keys
	RenewalLast, RenewalWorst time.Duration
}

type chain struct {
	dir byte
	// of the handshake the tree came from: in every context of its keys
	sid []byte
	// the held nodes of the key tree, see tree.go
	slots *secmem.Buffer
	// the first number the slots cover: n or, once the leaf of n is prepared, n+1.
	// Behind n in a tree made before the numbers moved on
	from uint64
	// on the sending chain only: slot 32 holds the leaf of n
	ready bool
	// the next number to seal, or the next one expected
	n uint64
	// bit i: number n-1-i opened
	opened uint64
	// seals erased unsent, on the sending chain only
	discarded uint64
}

func (c *chain) release() {
	if c.slots != nil {
		c.slots.Release()
	}
	*c = chain{}
}

type Session struct {
	mu sync.Mutex

	p        jcrypto.CryptoProvider
	self     *Identity
	peer     Card
	opt      Options
	role     Role
	pubSize  int
	nonce    []byte
	prologue [][]byte
	// nil without a KEM
	dh             noise.DHStatic
	hybridPrologue []byte

	closed bool
	epoch  uint64

	// the initiator's handshake while it waits for kk2
	hs *noise.HandshakeState
	// the handshake records of this epoch
	offer offer
	// when the initiator wrote its kk1
	writtenAt time.Time
	// the handshake record the session came from, to tell its copies
	accepted []byte
	// in a hybrid handshake the E_I of the kk1 waiting for its kk2, the parts of
	// the peer's message so far, and the message the session came from
	eI           []byte
	parts, taken assembly

	established bool
	confirmed   bool
	stale       bool
	needsRecord bool
	asked       bool
	// a responder refused a fresh kk1 that opened, and no record of the initiator
	// has opened since: it may hold this session no more
	doubted bool
	// a part of a kk1 says the same until that many fetches
	heldUntil int
	// how many times this epoch either has begun
	holds      int
	send, recv chain
	// when the oldest material of the trees was made
	bornAt  time.Time
	renew   renewal
	fetches int

	seen ring

	stats Stats
}

func NewSession(p jcrypto.CryptoProvider, self *Identity, peer Card, opt Options) (*Session, error) {
	if p == nil || self == nil {
		return nil, errors.New("e2e: no provider or identity")
	}
	opt = opt.withDefaults()
	own := self.Card()
	if own.Suite != p.Suite() || peer.Suite != p.Suite() || !peer.valid() {
		return nil, ErrCard
	}
	if own.KEM != peer.KEM {
		return nil, ErrCardKEM
	}
	kem, err := own.KEM.Resolve(p)
	if err != nil {
		return nil, fmt.Errorf("e2e: %w", err)
	}
	pubSize, err := wire.PublicKeySize(p)
	if err != nil {
		return nil, err
	}
	if len(peer.Static) != pubSize || len(own.Static) != pubSize {
		return nil, ErrCard
	}
	order := bytes.Compare(own.Static, peer.Static)
	if order == 0 || own.Queue == peer.Queue {
		return nil, ErrSelf
	}
	nonce, err := recordNonce(p, pubSize)
	if err != nil {
		return nil, err
	}
	if err := checkPeerKey(p, peer.Static); err != nil {
		return nil, err
	}

	s := &Session{
		p:       p,
		self:    self,
		peer:    peer,
		opt:     opt,
		role:    RoleResponder,
		pubSize: pubSize,
		nonce:   nonce,
		seen:    newRing(opt.Seen),
	}
	cardI, cardR := peer, own
	if order < 0 {
		s.role = RoleInitiator
		cardI, cardR = own, peer
	}
	s.prologue = [][]byte{{prologueVersion}, cardI.Bytes(), cardR.Bytes()}
	s.peer.Static = bytes.Clone(peer.Static)
	if kem == KEMMLKEM1024 {
		var ok bool
		if s.dh, ok = self.Static().(noise.DHStatic); !ok {
			return nil, errors.New("e2e: the identity key answers no raw agreement")
		}
		if s.hybridPrologue, err = jcrypto.TranscriptBytes(p.Suite(), exchangeHybrid, s.prologue...); err != nil {
			return nil, err
		}
	}
	if s.role == RoleInitiator {
		if err := s.startHandshake(); err != nil {
			s.Close()
			return nil, err
		}
	}
	return s, nil
}

// both suites have a 16-byte tag; a suite with another one would not fit the
// record, and the zero nonce is the only nonce the layer uses
func recordNonce(p jcrypto.CryptoProvider, pubSize int) ([]byte, error) {
	probe, err := secmem.New(p.KeySize())
	if err != nil {
		return nil, err
	}
	defer probe.Release()
	a, err := p.NewAEAD(probe)
	if err != nil {
		return nil, err
	}
	defer a.Destroy()
	if dataHeader+InnerSize+a.Overhead() != RecordSize || 1+pubSize+a.Overhead() >= RecordSize {
		return nil, fmt.Errorf("e2e: suite %v does not fit a %d-byte record", p.Suite(), RecordSize)
	}
	return make([]byte, a.NonceSize()), nil
}

// a one-time pair, so the identity key takes no part; a key the agreement
// refuses would fail every handshake later
func checkPeerKey(p jcrypto.CryptoProvider, pub []byte) error {
	priv, tmp, err := p.GenerateEphemeral()
	if err != nil {
		return err
	}
	defer priv.Release()
	ctx, err := jcrypto.NewContext(p, exchangeCheck, tmp, pub)
	if err != nil {
		return err
	}
	out, err := p.Agree(priv, pub, ctx)
	if err != nil {
		if errors.Is(err, jcrypto.ErrBadPublicKey) {
			return fmt.Errorf("%w: %v", ErrCard, err)
		}
		return err
	}
	out.Release()
	return nil
}

func (s *Session) handshakePayload() int {
	return RecordSize - 1 - s.pubSize - (RecordSize - dataHeader - InnerSize)
}

func zeroPayload(size int) func([]byte) bool {
	return func(pt []byte) bool { return len(pt) == size && allZero(pt) }
}

func (s *Session) newHandshake() (*noise.HandshakeState, error) {
	return noise.New(noise.Config{
		Provider:      s.p,
		Pattern:       noise.KK,
		Name:          handshakeName,
		Initiator:     s.role == RoleInitiator,
		Prologue:      s.prologue,
		Local:         s.self.Static(),
		RemoteStatic:  s.peer.Static,
		AcceptPayload: zeroPayload(s.handshakePayload()),
	})
}

// the identity key, the handshake ck and their library copies live in the
// write, so it runs under Secret on every path: NewSession, Tick and restart
func (s *Session) startHandshake() (err error) {
	secmem.Secret(func() { err = s.writeKK1() })
	return err
}

func (s *Session) writeKK1() error {
	if s.dh != nil {
		return s.writeHybridKK1()
	}
	hs, err := s.newHandshake()
	if err != nil {
		return err
	}
	rec, err := s.writeHandshake(hs, kindKK1)
	if err != nil {
		hs.Close()
		return err
	}
	s.hs, s.offer, s.writtenAt = hs, newOffer(rec), s.opt.Now()
	return nil
}

func (s *Session) writeHandshake(hs *noise.HandshakeState, kind byte) ([]byte, error) {
	msg, err := hs.WriteMessageBound([]byte{kind}, make([]byte, s.handshakePayload()))
	if err != nil {
		return nil, err
	}
	rec := append([]byte{kind}, msg...)
	if len(rec) != RecordSize {
		return nil, fmt.Errorf("e2e: handshake record of %d bytes", len(rec))
	}
	return rec, nil
}

// drops the session and the pending handshake; the ring of seen handshakes
// outlives sessions
func (s *Session) drop() {
	if s.hs != nil {
		s.hs.Close()
		s.hs = nil
	}
	s.send.release()
	s.recv.release()
	s.renew.release()
	s.offer, s.accepted = offer{}, nil
	s.eI, s.parts, s.taken = nil, assembly{}, assembly{}
	s.established, s.confirmed, s.stale, s.needsRecord, s.asked, s.doubted = false, false, false, false, false, false
	s.fetches, s.heldUntil, s.holds = 0, 0, 0
}

func (s *Session) restart() {
	s.drop()
	s.epoch++
	// on a failure Tick tries again
	_ = s.startHandshake()
}

func (s *Session) Role() Role { return s.role }

func (s *Session) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case !s.established:
		return StateHandshaking
	case s.stale:
		return StateStale
	case s.role == RoleResponder && s.confirmed:
		return StateConfirmed
	default:
		return StateEstablished
	}
}

func (s *Session) Epoch() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch
}

// Handshake is the record to put now: each call moves the turn to the next one
// the mailbox has not stored
func (s *Session) Handshake() ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.offer.take()
}

// Offers tells if rec is still offered, and a nil rec asks about any
func (s *Session) Offers(rec []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.offer.find(rec) >= 0
}

// the kk2 wait starts with the last record stored: until the mailbox holds the
// whole kk1 the responder cannot have answered
func (s *Session) Stored(rec []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec != nil {
		s.offer.store(rec, s.opt.Now(), s.opt.HandshakeTimeout)
	}
}

func (s *Session) NeedsRecord() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && s.established && s.needsRecord
}

// the last record of the responder asked, and the initiator has not sealed since
func (s *Session) Asked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && s.established && s.asked
}

func (s *Session) CanSealReal() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.canSeal(true) == nil
}

func (s *Session) canSeal(real bool) error {
	switch {
	case s.closed || !s.established:
		return ErrNotReady
	case s.stale:
		return ErrStale
	case real && s.role == RoleResponder && (!s.confirmed || s.held()):
		return ErrNotReady
	case s.send.n >= lastNumber:
		return ErrExhausted
	}
	return nil
}

// Held tells if a refused kk1 or a part of one holds the messages of a responder,
// whether the session has gone stale since or not. A stale session takes the kk1
// once it is whole, so there the parts hold for as long as the rest takes
func (s *Session) Held() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.held() || s.role == RoleResponder && s.stale && s.parts.e != nil
}

func (s *Session) held() bool { return s.doubted || s.fetches < s.heldUntil }

// a responder with a live session refused a kk1
func (s *Session) doubt() {
	if !s.held() {
		if s.holds >= maxHolds {
			return
		}
		s.holds++
	}
	s.doubted = true
}

// a part of a kk1 that is not whole yet. Another kk1 costs a hold even during
// one, or parts of two that never become whole could take turns without end
func (s *Session) holdForParts() {
	if !s.confirmed || s.stale || s.doubted {
		return
	}
	if !s.parts.holding || !s.held() {
		if s.holds >= maxHolds {
			return
		}
		s.holds++
		s.parts.holding = true
	}
	// the reply with this part counts as a fetch too
	s.heldUntil = s.fetches + 1 + partFetches
}

func (s *Session) Seal(body []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(body) > MaxBody {
		return nil, ErrTooLong
	}
	if err := s.canSeal(true); err != nil {
		return nil, err
	}
	return s.sealInner(func(inner []byte) {
		binary.BigEndian.PutUint16(inner[1:innerHeader], uint16(len(body)))
		copy(inner[innerHeader:], body)
	}, false)
}

// the same work as Seal, so the cost of a record does not tell a dummy
func (s *Session) SealDummy() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.canSeal(false); err != nil {
		return nil, err
	}
	fill, part := s.dummyFill()
	rec, err := s.sealInner(fill, false)
	if err == nil && part {
		s.renew.out.advance()
	}
	return rec, err
}

// Discard does the work of SealDummy under a key no record takes and erases
// the output, so a drain slot costs what the tick would have. It takes no
// number: one missing would count as a lost record at the receiver. Whatever a
// seal settles stays open
func (s *Session) Discard() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.canSeal(false); err != nil {
		return err
	}
	fill, _ := s.dummyFill()
	_, err := s.sealInner(fill, true)
	return err
}

// a dummy carries the next part of a renewal while there is one
func (s *Session) dummyFill() (fill func(inner []byte), part bool) {
	switch {
	case s.role == RoleResponder && !s.confirmed:
		return func(inner []byte) { inner[0] = flagDummy | flagAsk }, false
	case s.renew.out.msg != nil:
		return func(inner []byte) { s.renew.out.fill(s.renew.attempt, inner) }, true
	}
	return func(inner []byte) { inner[0] = flagDummy }, false
}

// a variable so an internal test can see where the plaintext is allocated
var newInner = func() []byte { return make([]byte, InnerSize) }

// the record leaves the call, so it is allocated before Secret with room for
// the whole seal; the plaintext fill writes, the leaf and the cipher live
// inside it. The number is spent before the cipher runs, so no failure can
// bring it back
func (s *Session) sealInner(fill func(inner []byte), discard bool) ([]byte, error) {
	rec := make([]byte, dataHeader, RecordSize)
	var dummy bool
	var err error
	secmem.Secret(func() { rec, dummy, err = s.sealRecord(rec, fill, discard) })
	if err != nil {
		return nil, err
	}
	if discard {
		clear(rec)
		return nil, nil
	}
	s.needsRecord, s.asked, s.renew.owed = false, false, false
	if dummy {
		s.stats.DummiesSent++
	} else {
		s.stats.Sent++
	}
	return rec, nil
}

func (s *Session) sealRecord(rec []byte, fill func(inner []byte), discard bool) ([]byte, bool, error) {
	inner := newInner()
	defer secmem.Zero(inner)
	fill(inner)
	dummy := inner[0]&flagDummy != 0
	c := &s.send
	dir, n := c.dir, c.n
	if discard {
		dir, n = dir|dirDiscard, c.discarded
		c.discarded++
	}
	mk, err := s.sealKey(dir, n)
	if err != nil {
		return nil, dummy, err
	}
	defer mk.Release()
	if !discard {
		secmem.Zero(slot(c.slots, treeDepth, s.p.KeySize()))
		c.n, c.ready = n+1, false
	}
	a, err := s.p.NewAEAD(mk)
	if err != nil {
		return nil, dummy, err
	}
	defer a.Destroy()
	ad := dataAD(n)
	copy(rec, ad)
	return a.Seal(rec, s.nonce, inner, ad), dummy, nil
}

func dataAD(n uint64) []byte {
	ad := make([]byte, dataHeader)
	ad[0] = kindData
	binary.BigEndian.PutUint32(ad[1:], uint32(n))
	return ad
}

func (s *Session) Receive(rec []byte) (Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Event{}, ErrBad
	}
	// the handshake, the descent, the plaintext and its clone for the caller are
	// allocated under Secret: the clone is erased once the caller drops it
	var ev Event
	var err error
	secmem.Secret(func() { ev, err = s.receive(rec) })
	s.count(err)
	return ev, err
}

func (s *Session) receive(rec []byte) (Event, error) {
	if len(rec) != RecordSize {
		return Event{}, ErrBad
	}
	switch {
	case s.dh != nil && (rec[0] == kindKK1 || rec[0] == kindKK2):
		return s.receivePart(rec)
	case rec[0] == kindKK1 && s.role == RoleResponder:
		return s.receiveKK1(rec)
	case rec[0] == kindKK2 && s.role == RoleInitiator:
		return s.receiveKK2(rec)
	case rec[0] == kindData:
		return s.receiveData(rec)
	}
	return Event{}, ErrBad
}

func (s *Session) count(err error) {
	switch {
	case err == nil:
	case errors.Is(err, ErrCopy):
		s.stats.Copies++
	case errors.Is(err, ErrLate):
		s.stats.Late++
	case errors.Is(err, ErrWindow):
		s.stats.Window++
	case errors.Is(err, ErrBad):
		s.stats.Bad++
	case errors.Is(err, ErrRefusedHandshake):
		s.stats.RefusedHandshakes++
	case errors.Is(err, ErrReplayedHandshake):
		s.stats.ReplayedHandshakes++
	}
}

// a failure of the own provider or of key memory is not the record's fault and
// is not counted as one
func notOpened(err error) error {
	if errors.Is(err, noise.ErrMessage) || errors.Is(err, noise.ErrState) {
		return ErrBad
	}
	return err
}

// a fresh kk1 replaces a session only while that one is absent, unconfirmed,
// stale or halfway from its renewal to the end of its keys, whose initiator may
// have erased them first: a key-compromise impersonation or an old kk1 the ring
// forgot resets no other session, since without se nobody but the initiator confirms
func (s *Session) receiveKK1(rec []byte) (Event, error) {
	if s.accepted != nil && bytes.Equal(rec, s.accepted) {
		return Event{}, ErrCopy
	}
	tag := s.p.Hash(rec[1 : 1+s.pubSize])
	if s.seen.has(tag) {
		return Event{}, ErrReplayedHandshake
	}
	hs, err := s.newHandshake()
	if err != nil {
		return Event{}, err
	}
	defer hs.Close()
	if _, err := hs.ReadMessageBound([]byte{kindKK1}, rec[1:]); err != nil {
		return Event{}, notOpened(err)
	}
	err = s.answer(hs, tag, func() ([][]byte, error) {
		reply, err := s.writeHandshake(hs, kindKK2)
		return [][]byte{reply}, err
	})
	if err != nil {
		return Event{}, err
	}
	s.accepted = bytes.Clone(rec)
	return Event{Kind: EventSession}, nil
}

// after a kk1 opened: the previous session stands until kk2 and both trees are
// ready
func (s *Session) answer(hs *noise.HandshakeState, tag []byte, write func() ([][]byte, error)) error {
	now := s.opt.Now()
	s.seen.add(tag)
	if s.established && s.confirmed && !s.stale && !s.olderThan(RenewDeadline/2) {
		s.doubt()
		return ErrRefusedHandshake
	}
	// the initiator has dropped its side of them, and they would lock pages while
	// the new session is built
	s.renew.dropNext()
	reply, err := write()
	if err != nil {
		return err
	}
	i2r, r2i, sid, err := hs.Split()
	if err != nil {
		return err
	}
	hs.Close()
	if err := s.establish(sid, r2i, i2r, now); err != nil {
		return err
	}
	s.epoch++
	s.offer = newOffer(reply...)
	return nil
}

func (s *Session) receiveKK2(rec []byte) (Event, error) {
	if s.established {
		if bytes.Equal(rec, s.accepted) {
			return Event{}, ErrCopy
		}
		return Event{}, ErrBad
	}
	if s.hs == nil {
		return Event{}, ErrBad
	}
	if _, err := s.hs.ReadMessageBound([]byte{kindKK2}, rec[1:]); err != nil {
		return Event{}, notOpened(err)
	}
	if err := s.complete(); err != nil {
		return Event{}, err
	}
	s.accepted = bytes.Clone(rec)
	return Event{Kind: EventSession}, nil
}

// after kk2 opened
func (s *Session) complete() error {
	i2r, r2i, sid, err := s.hs.Split()
	if err == nil {
		s.hs.Close()
		err = s.establish(sid, i2r, r2i, s.writtenAt)
	}
	if err != nil {
		s.restart()
		return err
	}
	s.needsRecord = true
	return nil
}

// takes over the two roots. The previous session goes only once both trees
// stand, so a full key memory leaves it as it was. The keys are as old as the own
// message of the handshake
func (s *Session) establish(sid []byte, send, recv *secmem.Buffer, bornAt time.Time) error {
	sendDir, recvDir := dirI2R, dirR2I
	if s.role == RoleResponder {
		sendDir, recvDir = dirR2I, dirI2R
	}
	out, err := s.newChain(sendDir, sid, send, 0)
	if err != nil {
		recv.Release()
		return err
	}
	in, err := s.newChain(recvDir, sid, recv, 0)
	if err != nil {
		out.release()
		return err
	}
	s.drop()
	s.send, s.recv, s.bornAt = out, in, bornAt
	s.renew.since, s.renew.pause = s.opt.Now(), s.opt.RenewEvery
	s.established = true
	s.stats.Handshakes++
	return nil
}

// a copy and a late record are told apart by the bitmap only, before anything
// is opened; past the bitmap nothing tells them apart
func (s *Session) receiveData(rec []byte) (Event, error) {
	if !s.established {
		return Event{}, ErrBad
	}
	c := &s.recv
	n := uint64(binary.BigEndian.Uint32(rec[1:dataHeader]))
	if n < c.n {
		back := c.n - 1 - n
		if back < bitmapSize && c.opened&(1<<back) != 0 {
			return Event{}, ErrCopy
		}
		return Event{}, ErrLate
	}
	if n >= lastNumber {
		return Event{}, ErrWindow
	}
	inner, next, err := s.openData(c, n, rec)
	renewed := err == ErrBad && s.renew.recv.slots != nil
	if renewed {
		inner, next, err = s.openData(&s.renew.recv, n, rec)
	}
	if err != nil {
		return Event{}, err
	}
	defer secmem.Zero(inner)
	body, flags, ok := parseInner(inner)
	ask := flags&flagAsk != 0
	if !ok || ask && s.role != RoleInitiator {
		next.Release()
		return Event{}, ErrBad
	}

	if renewed {
		s.adoptNext()
	}
	c.slots.Release()
	c.slots, c.from = next, n+1
	s.stats.Lost += n - c.n
	if shift := n + 1 - c.n; shift >= bitmapSize {
		c.opened = 0
	} else {
		c.opened <<= shift
	}
	c.opened |= 1
	c.n = n + 1
	// an initiator that starts over puts its kk1 behind its last record, so from a
	// mailbox that keeps the order one that opens now shows the kk1 or its part to be
	// a replay
	s.fetches, s.heldUntil, s.stale, s.doubted = 0, 0, false, false
	if s.role == RoleResponder {
		s.confirmed = true
		// the initiator holds kk2 if it sealed under the session
		s.offer = offer{}
	}
	// a record without the ask shows that the responder is confirmed
	s.asked = ask
	s.renew.heard = s.renew.heard || !ask
	if ask {
		s.stats.AsksReceived++
	}
	if flags&flagPart != 0 {
		s.takeStep(body)
	}
	if flags&flagDummy != 0 {
		s.stats.DummiesReceived++
		return Event{Kind: EventDummy}, nil
	}
	s.stats.Received++
	return Event{Kind: EventMessage, Body: body}, nil
}

// ErrBad only when the record does not open under the tree of c
func (s *Session) openData(c *chain, n uint64, rec []byte) (inner []byte, next *secmem.Buffer, err error) {
	mk, next, err := s.openKey(c, n)
	if err != nil {
		return nil, nil, err
	}
	if inner, err = s.open(mk, rec); err != nil {
		next.Release()
		return nil, nil, err
	}
	return inner, next, nil
}

func (s *Session) open(mk *secmem.Buffer, rec []byte) ([]byte, error) {
	defer mk.Release()
	a, err := s.p.NewAEAD(mk)
	if err != nil {
		return nil, err
	}
	defer a.Destroy()
	inner, err := a.Open(nil, s.nonce, rec[dataHeader:], rec[:dataHeader])
	if err != nil {
		return nil, ErrBad
	}
	return inner, nil
}

// the flags, the length, the body and zeroes. A message has no flag, an ask and a
// part of a renewal are dummies, and only a part has a body
func parseInner(inner []byte) (body []byte, flags byte, ok bool) {
	if len(inner) != InnerSize {
		return nil, 0, false
	}
	n := int(binary.BigEndian.Uint16(inner[1:innerHeader]))
	if n > MaxBody || !allZero(inner[innerHeader+n:]) {
		return nil, 0, false
	}
	switch flags = inner[0]; flags {
	case 0:
		ok = true
	case flagDummy, flagDummy | flagAsk:
		ok = n == 0
	case flagDummy | flagPart:
		ok = n > stepHeader
	}
	if !ok {
		return nil, 0, false
	}
	return bytes.Clone(inner[innerHeader : innerHeader+n]), flags, true
}

func (s *Session) Fetched() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.established {
		return
	}
	s.fetches++
	if s.fetches >= s.opt.StaleFetches && !s.stale {
		s.stale = true
		s.stats.Stale++
	}
}

// the initiator starts over when kk2 does not come, when its kk1 grew too old,
// when the session went stale and when its numbers ran out; the responder waits
// for a fresh kk1
func (s *Session) Tick() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.role != RoleInitiator {
		return false
	}
	now := s.opt.Now()
	switch {
	case !s.established && s.hs == nil:
		_ = s.startHandshake()
	case !s.established && (s.offer.done && now.Sub(s.offer.storedAt) >= s.opt.HandshakeTimeout || s.kk1Expired(now)):
		s.restart()
		return true
	case s.established && (s.stale || s.send.n >= lastNumber):
		s.restart()
		return true
	}
	return false
}

func (s *Session) kk1Expired(now time.Time) bool {
	return elapsed(now, s.writtenAt) >= s.opt.HandshakeLife
}

func (s *Session) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// releases every key of the session; the identity stays with its owner
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.drop()
	s.closed = true
}

func allZero(b []byte) bool {
	var acc byte
	for _, x := range b {
		acc |= x
	}
	return acc == 0
}

// the hashes of the kk1 ephemeral keys seen lately, the oldest pushed out
type ring struct {
	keys []string
	next int
	set  map[string]struct{}
}

func newRing(size int) ring {
	return ring{keys: make([]string, 0, size), set: make(map[string]struct{}, size)}
}

func (r *ring) has(tag []byte) bool {
	_, ok := r.set[string(tag)]
	return ok
}

func (r *ring) add(tag []byte) {
	k := string(tag)
	if _, ok := r.set[k]; ok {
		return
	}
	if len(r.keys) < cap(r.keys) {
		r.keys = append(r.keys, k)
	} else {
		delete(r.set, r.keys[r.next])
		r.keys[r.next] = k
		r.next = (r.next + 1) % len(r.keys)
	}
	r.set[k] = struct{}{}
}
