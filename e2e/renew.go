package e2e

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/noise"
)

const (
	// how much longer than RenewEvery the material of the keys may live
	RenewDeadline = 15 * time.Minute
	// the least time between two passes over the parts, from a failed attempt to
	// the next one and between two messages a responder reads
	StepRetry = 10 * time.Second

	// on a dummy whose body is a part of a renewal:
	// u32be attempt | u8 number | chunk of the message
	flagPart   byte = 0x04
	stepHeader      = 5
	stepChunk       = MaxBody - stepHeader

	renewName           = "e2e/kk/renew"
	exchangeHybridRenew = "e2e/kkhfs/renew"
)

var errRenewKEM = errors.New("e2e: the renewal and the card differ in the KEM")

// a renewal of the keys: one more handshake between the same identities, bound to
// the SID of the keys it replaces, whose two messages go in parts inside dummies
type renewal struct {
	// the last attempt the initiator started, or the last one the responder is done
	// with; it never goes back while the session lasts
	attempt uint32
	// the initiator's handshake while it waits for the answer
	hs *noise.HandshakeState
	// the trees the peer has not shown yet: both of a responder that answered, the
	// receiving one of an initiator that already seals under the new keys
	send, recv chain
	// when the first message was made, at the responder the answer
	madeAt time.Time
	out    outgoing
	in     incoming
	readAt time.Time
	// one record is due after a switch, or the peer would learn of it only with the
	// next record that goes anyway
	owed bool
	// a record of the responder without the ask opened, so it is confirmed
	heard bool
	// the next attempt starts a pause after since
	since time.Time
	pause time.Duration
}

func (r *renewal) release() {
	if r.hs != nil {
		r.hs.Close()
	}
	r.dropNext()
	*r = renewal{}
}

// the trees go together with the message that leads the peer to them
func (r *renewal) dropNext() {
	r.send.release()
	r.recv.release()
	r.out = outgoing{}
}

// the parts of an own message, sent round until the peer shows it has them all
type outgoing struct {
	msg []byte
	pos int
	// the parts left of the pass, in which they go ahead of the messages
	left   int
	passAt time.Time
}

func newOutgoing(msg []byte, now time.Time) outgoing {
	o := outgoing{msg: msg}
	o.begin(now)
	return o
}

func (o *outgoing) begin(now time.Time) { o.left, o.passAt = stepCount(len(o.msg)), now }

func (o *outgoing) advance() {
	o.pos = (o.pos + 1) % stepCount(len(o.msg))
	o.left = max(0, o.left-1)
}

func (o *outgoing) fill(attempt uint32, inner []byte) {
	chunk := o.msg[o.pos*stepChunk:]
	chunk = chunk[:min(len(chunk), stepChunk)]
	body := inner[innerHeader:]
	inner[0] = flagDummy | flagPart
	binary.BigEndian.PutUint16(inner[1:innerHeader], uint16(stepHeader+len(chunk)))
	binary.BigEndian.PutUint32(body, attempt)
	body[stepHeader-1] = byte(o.pos)
	copy(body[stepHeader:], chunk)
}

// the parts of the peer's message so far
type incoming struct {
	attempt uint32
	msg     []byte
	got     uint
}

func (in *incoming) add(attempt uint32, i, size int, chunk []byte) {
	if in.msg == nil || in.attempt != attempt {
		*in = incoming{attempt: attempt, msg: make([]byte, size)}
	}
	if in.got&(1<<i) == 0 {
		copy(in.msg[i*stepChunk:], chunk)
		in.got |= 1 << i
	}
}

func (in *incoming) whole() bool { return in.msg != nil && in.got == 1<<stepCount(len(in.msg))-1 }

func (in *incoming) take() (attempt uint32, msg []byte) {
	attempt, msg = in.attempt, in.msg
	*in = incoming{}
	return attempt, msg
}

func stepCount(size int) int { return (size + stepChunk - 1) / stepChunk }

// both messages are of one length: a KEM key of ML-KEM-1024 is as long as a
// ciphertext
func (s *Session) renewalSize() int {
	const tag = RecordSize - dataHeader - InnerSize
	size := s.pubSize + tag
	if s.dh != nil {
		size += s.p.KEMInfo().PublicKeySize + tag
	}
	return size
}

// a card with a KEM renews with it: a classical renewal would leave the new keys
// to the curve alone
func (s *Session) newRenewal(attempt uint32) (*noise.HandshakeState, error) {
	if (s.peer.KEM == KEMMLKEM1024) != (s.dh != nil) {
		return nil, errRenewKEM
	}
	prologue := append(slices.Clone(s.prologue), s.recv.sid, u32be(uint64(attempt)))
	if s.dh == nil {
		return noise.New(noise.Config{
			Provider:      s.p,
			Pattern:       noise.KK,
			Name:          renewName,
			Initiator:     s.role == RoleInitiator,
			Prologue:      prologue,
			Local:         s.self.Static(),
			RemoteStatic:  s.peer.Static,
			AcceptPayload: zeroPayload(0),
		})
	}
	bound, err := jcrypto.TranscriptBytes(s.p.Suite(), exchangeHybridRenew, prologue...)
	if err != nil {
		return nil, err
	}
	return noise.NewNoise(noise.NoiseConfig{
		Provider:      s.p,
		Pattern:       noise.KKhfs,
		Initiator:     s.role == RoleInitiator,
		Prologue:      bound,
		Local:         s.dh,
		RemoteStatic:  s.peer.Static,
		AcceptPayload: zeroPayload(0),
	})
}

func (s *Session) writeRenewal(hs *noise.HandshakeState) ([]byte, error) {
	msg, err := hs.WriteMessage(nil)
	if err == nil && len(msg) != s.renewalSize() {
		err = fmt.Errorf("e2e: renewal message of %d bytes", len(msg))
	}
	return msg, err
}

// Renew does one piece of a renewal at most: the initiator starts or finishes
// one, the responder answers. A piece costs as much as a handshake, so it goes
// after the request of a tick, and without a circuit it must not run: the first
// message would age while nothing carries it
func (s *Session) Renew() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.canSeal(false) != nil {
		return
	}
	now := s.opt.Now()
	piece := s.renewalPiece(now)
	if piece == nil {
		return
	}
	var err error
	secmem.Secret(func() { err = piece(now) })
	if err != nil {
		s.stats.StepFailures++
		s.renew.since, s.renew.pause = now, StepRetry
	}
}

func (s *Session) renewalPiece(now time.Time) func(time.Time) error {
	r := &s.renew
	switch {
	case s.role == RoleResponder:
		if r.in.whole() && (r.readAt.IsZero() || elapsed(now, r.readAt) >= StepRetry) {
			return s.answerRenewal
		}
	case r.hs != nil:
		if r.in.whole() {
			return s.finishRenewal
		}
	case s.opt.RenewEvery > 0 && r.heard && r.recv.slots == nil && elapsed(now, r.since) >= r.pause:
		return s.startRenewal
	}
	return nil
}

func (s *Session) startRenewal(now time.Time) error {
	r := &s.renew
	hs, err := s.newRenewal(r.attempt + 1)
	if err != nil {
		return err
	}
	msg, err := s.writeRenewal(hs)
	if err != nil {
		hs.Close()
		return err
	}
	r.attempt++
	r.hs, r.madeAt, r.out = hs, now, newOutgoing(msg, now)
	return nil
}

// one reading for one ephemeral key, whatever comes of it
func (s *Session) finishRenewal(time.Time) error {
	r := &s.renew
	hs := r.hs
	r.hs = nil
	defer hs.Close()
	_, msg := r.in.take()
	if _, err := hs.ReadMessage(msg); err != nil {
		return err
	}
	send, recv, err := s.branch(hs)
	if err != nil {
		return err
	}
	s.send.release()
	s.send, r.recv, r.owed = send, recv, true
	return nil
}

func (s *Session) answerRenewal(now time.Time) error {
	r := &s.renew
	attempt, msg := r.in.take()
	r.readAt = now
	hs, err := s.newRenewal(attempt)
	if err != nil {
		return err
	}
	defer hs.Close()
	if _, err := hs.ReadMessage(msg); err != nil {
		return err
	}
	// the initiator has given up every attempt before this one and sealed nothing
	// under its keys
	r.dropNext()
	answer, err := s.writeRenewal(hs)
	if errors.Is(err, jcrypto.ErrBadPublicKey) {
		// a KEM key no second reading makes better
		r.attempt = attempt
	}
	if err != nil {
		return err
	}
	send, recv, err := s.branch(hs)
	if err != nil {
		return err
	}
	r.attempt, r.send, r.recv = attempt, send, recv
	r.madeAt, r.out = now, newOutgoing(answer, now)
	return nil
}

// the trees of a finished handshake for the numbers not spent yet
func (s *Session) branch(hs *noise.HandshakeState) (send, recv chain, err error) {
	i2r, r2i, sid, err := hs.Split()
	if err != nil {
		return chain{}, chain{}, err
	}
	hs.Close()
	out, in := i2r, r2i
	if s.role == RoleResponder {
		out, in = r2i, i2r
	}
	if send, err = s.newChain(s.send.dir, sid, out, s.send.n); err != nil {
		in.Release()
		return chain{}, chain{}, err
	}
	if recv, err = s.newChain(s.recv.dir, sid, in, s.recv.n); err != nil {
		send.release()
		return chain{}, chain{}, err
	}
	return send, recv, nil
}

// after a record opened under the next tree. The numbers went on under the old
// one meanwhile. The keys are as old as the message they came from, not as the
// switch, or whoever delays the switch would lengthen their life
func (s *Session) adoptNext() {
	r, now := &s.renew, s.opt.Now()
	r.recv.n, r.recv.opened = s.recv.n, s.recv.opened
	s.recv.release()
	s.recv, r.recv = r.recv, chain{}
	if s.role == RoleResponder {
		r.send.n = s.send.n
		s.send.release()
		s.send, r.send = r.send, chain{}
		r.owed = true
	}
	r.out, r.in = outgoing{}, incoming{}
	s.bornAt = r.madeAt
	r.since, r.pause = now, s.opt.RenewEvery
	s.stats.Renewals++
	s.stats.RenewalLast = now.Sub(r.madeAt)
	s.stats.RenewalWorst = max(s.stats.RenewalWorst, s.stats.RenewalLast)
}

// a part of another attempt, past the last number, of a wrong length or already
// here is dropped, and its record stays a dummy
func (s *Session) takeStep(body []byte) {
	r := &s.renew
	attempt, i, chunk := binary.BigEndian.Uint32(body), int(body[stepHeader-1]), body[stepHeader:]
	size := s.renewalSize()
	if i >= stepCount(size) || len(chunk) != min(stepChunk, size-i*stepChunk) {
		return
	}
	if s.role == RoleResponder {
		if attempt > r.attempt {
			r.in.add(attempt, i, size, chunk)
		}
		return
	}
	if r.hs != nil && attempt == r.attempt {
		// the responder answers only once it has the whole message
		r.out = outgoing{}
		r.in.add(attempt, i, size, chunk)
	}
}

// Due tells whether a record should be sealed now even without cover puts, and
// whether it should carry a part of a renewal ahead of a waiting message
func (s *Session) Due() (seal, part bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.canSeal(false) != nil {
		return false, false
	}
	o, now := &s.renew.out, s.opt.Now()
	if o.msg != nil && o.left == 0 && elapsed(now, o.passAt) >= StepRetry {
		o.begin(now)
	}
	return o.left > 0 || s.renew.owed, o.left > 0
}

// Expire erases keys whose material was made RenewEvery and RenewDeadline ago,
// though a renewal of them may be under way. The mailbox could otherwise keep
// copied keys in use for as long as it likes. It goes before anything is sealed on
// a tick and without a circuit as well
func (s *Session) Expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.established || !s.olderThan(RenewDeadline) {
		return
	}
	secmem.Secret(s.drop)
	s.epoch++
	s.stats.Expired++
}

// the age of the oldest material the session holds, past the pause between two
// renewals
func (s *Session) olderThan(d time.Duration) bool {
	return s.opt.RenewEvery > 0 && elapsed(s.opt.Now(), s.bornAt) >= s.opt.RenewEvery+d
}

// by the wall clock or the running time, whichever says more: Sub alone goes by
// the running time, which stands still while the host sleeps on Linux, and the
// wall clock alone could be set back
func elapsed(now, then time.Time) time.Duration {
	return max(now.Sub(then), now.Round(0).Sub(then.Round(0)))
}
