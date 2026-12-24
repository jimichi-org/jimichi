package e2e

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/noise"
)

// a message of the hybrid handshake goes as five records:
// u8 kind | E of the sender | u8 number | chunk of the message | tag
const (
	exchangeHybrid  = "e2e/kkhfs"
	exchangePart    = "e2e/part"
	exchangePartKey = "e2e/part/key"
	purposePartTag  = "e2e/part/tag"

	partCount     = 5
	partE         = 32
	partHeader    = 1 + partE + 1
	partTagSize   = 16
	partChunk     = RecordSize - partHeader - partTagSize
	messageSize   = partE + partCount*partChunk
	hybridPayload = 110
)

// the handshake records of an epoch, put in turn until the mailbox stored each.
// The set is stored once every 01 came within one timeout: a part stored earlier
// may outlive its TTL before the last one is queued, so it goes back into the turn
type offer struct {
	recs     []offered
	next     int
	done     bool
	storedAt time.Time
}

type offered struct {
	rec    []byte
	stored bool
	at     time.Time
}

func newOffer(recs ...[]byte) offer {
	o := offer{recs: make([]offered, len(recs))}
	for i, rec := range recs {
		o.recs[i].rec = rec
	}
	return o
}

// the index of rec among the records still offered, of any for a nil rec
func (o *offer) find(rec []byte) int {
	if o.done {
		return -1
	}
	for i, r := range o.recs {
		if !r.stored && (rec == nil || bytes.Equal(rec, r.rec)) {
			return i
		}
	}
	return -1
}

func (o *offer) take() ([]byte, bool) {
	if o.find(nil) < 0 {
		return nil, false
	}
	for o.recs[o.next].stored {
		o.next = (o.next + 1) % len(o.recs)
	}
	rec := o.recs[o.next].rec
	o.next = (o.next + 1) % len(o.recs)
	return bytes.Clone(rec), true
}

func (o *offer) store(rec []byte, now time.Time, within time.Duration) {
	i := o.find(rec)
	if i < 0 {
		return
	}
	o.recs[i].stored, o.recs[i].at = true, now
	for j := range o.recs {
		if r := &o.recs[j]; r.stored && now.Sub(r.at) >= within {
			r.stored = false
		}
	}
	if o.find(nil) < 0 {
		o.done, o.storedAt = true, now
	}
}

// the parts of one message of the peer, or what is kept of one that was taken
type assembly struct {
	e []byte
	// of the whole records, to tell a copy from another record
	hashes [partCount][]byte
	msg    []byte
	// its parts hold the messages back
	holding bool
}

func newAssembly(e []byte) assembly {
	a := assembly{e: bytes.Clone(e), msg: make([]byte, messageSize)}
	copy(a.msg, e)
	return a
}

func (a *assembly) add(i int, chunk, hash []byte) {
	copy(a.msg[partE+i*partChunk:], chunk)
	a.hashes[i] = bytes.Clone(hash)
}

func (a *assembly) whole() bool {
	for _, h := range a.hashes {
		if h == nil {
			return false
		}
	}
	return true
}

func (a *assembly) copyOrBad(i int, hash []byte) error {
	if bytes.Equal(a.hashes[i], hash) {
		return ErrCopy
	}
	return ErrBad
}

func (s *Session) newHybrid() (*noise.HandshakeState, error) {
	return noise.NewNoise(noise.NoiseConfig{
		Provider:      s.p,
		Pattern:       noise.KKhfs,
		Initiator:     s.role == RoleInitiator,
		Prologue:      s.hybridPrologue,
		Local:         s.dh,
		RemoteStatic:  s.peer.Static,
		AcceptPayload: zeroPayload(hybridPayload),
	})
}

func (s *Session) writeHybridKK1() error {
	hs, err := s.newHybrid()
	if err != nil {
		return err
	}
	msg, err := hs.WriteMessage(make([]byte, hybridPayload))
	if err != nil {
		hs.Close()
		return err
	}
	recs, err := s.cut(kindKK1, nil, msg)
	if err != nil {
		hs.Close()
		return err
	}
	s.hs, s.offer, s.writtenAt = hs, newOffer(recs...), s.opt.Now()
	s.eI = bytes.Clone(msg[:partE])
	return nil
}

// the one key of the pair that tags the parts. It comes from the identity key
// alone, so it is derived when needed and never kept
func (s *Session) partKey() (*secmem.Buffer, error) {
	ctx, err := jcrypto.NewContext(s.p, exchangePartKey, s.prologue...)
	if err != nil {
		return nil, err
	}
	return s.self.Static().Agree(s.peer.Static, ctx)
}

// kk2 is tagged together with the E_I it answers
func (s *Session) partTag(fk *secmem.Buffer, eI, body []byte) (*secmem.Buffer, error) {
	bound := [][]byte{body}
	if body[0] == kindKK2 {
		bound = [][]byte{eI, body}
	}
	ctx, err := jcrypto.NewContext(s.p, exchangePart, bound...)
	if err != nil {
		return nil, err
	}
	return s.p.DeriveKey(fk, purposePartTag, ctx, partTagSize)
}

func (s *Session) cut(kind byte, eI, msg []byte) ([][]byte, error) {
	if len(msg) != messageSize {
		return nil, fmt.Errorf("e2e: handshake message of %d bytes", len(msg))
	}
	fk, err := s.partKey()
	if err != nil {
		return nil, err
	}
	defer fk.Release()
	recs := make([][]byte, partCount)
	for i := range recs {
		rec := make([]byte, 0, RecordSize)
		rec = append(rec, kind)
		rec = append(rec, msg[:partE]...)
		rec = append(rec, byte(i))
		rec = append(rec, msg[partE+i*partChunk:][:partChunk]...)
		tag, err := s.partTag(fk, eI, rec)
		if err != nil {
			return nil, err
		}
		recs[i] = append(rec, tag.Bytes()...)
		tag.Release()
	}
	return recs, nil
}

func (s *Session) checkPart(rec []byte) error {
	fk, err := s.partKey()
	if err != nil {
		return err
	}
	want, err := s.partTag(fk, s.eI, rec[:RecordSize-partTagSize])
	fk.Release()
	if err != nil {
		return err
	}
	defer want.Release()
	got, err := newBuffer(partTagSize)
	if err != nil {
		return err
	}
	defer got.Release()
	// a copy: secmem.NewFrom would erase the tag in the record under zeroing
	copy(got.Bytes(), rec[RecordSize-partTagSize:])
	if !want.Equal(got) {
		return ErrBad
	}
	return nil
}

// only a message whose five parts all carry a tag of the pair reaches noise: a
// stranger with the card could otherwise spend the one attempt of the KEM seed
func (s *Session) receivePart(rec []byte) (Event, error) {
	kind, i := kindKK1, int(rec[partHeader-1])
	if s.role == RoleInitiator {
		kind = kindKK2
	}
	if rec[0] != kind || i >= partCount {
		return Event{}, ErrBad
	}
	e, hash := rec[1:1+partE], s.p.Hash(rec)
	if bytes.Equal(e, s.taken.e) {
		return Event{}, s.taken.copyOrBad(i, hash)
	}
	if s.role == RoleInitiator && s.hs == nil {
		return Event{}, ErrBad
	}
	if s.role == RoleResponder && s.seen.has(s.p.Hash(e)) {
		return Event{}, ErrReplayedHandshake
	}
	same := bytes.Equal(e, s.parts.e)
	if same && s.parts.hashes[i] != nil {
		return Event{}, s.parts.copyOrBad(i, hash)
	}
	if err := s.checkPart(rec); err != nil {
		return Event{}, err
	}
	if !same {
		s.parts = newAssembly(e)
	}
	s.parts.add(i, rec[partHeader:RecordSize-partTagSize], hash)
	if !s.parts.whole() {
		s.holdForParts()
		return Event{Kind: EventPart}, nil
	}
	whole := s.parts
	s.parts = assembly{}
	finish := s.finishKK1
	if s.role == RoleInitiator {
		finish = s.finishKK2
	}
	if err := finish(whole); err != nil {
		return Event{}, err
	}
	whole.msg = nil
	s.taken = whole
	return Event{Kind: EventSession}, nil
}

func (s *Session) finishKK1(kk1 assembly) error {
	hs, err := s.newHybrid()
	if err != nil {
		return err
	}
	defer hs.Close()
	if _, err := hs.ReadMessage(kk1.msg); err != nil {
		return notOpened(err)
	}
	return s.answer(hs, s.p.Hash(kk1.e), func() ([][]byte, error) {
		msg, err := hs.WriteMessage(make([]byte, hybridPayload))
		// the modulus of the peer's KEM key is checked here and not on reading
		if errors.Is(err, jcrypto.ErrBadPublicKey) {
			return nil, ErrBad
		}
		if err != nil {
			return nil, err
		}
		return s.cut(kindKK2, kk1.e, msg)
	})
}

// noise closes a state whose seed was tried, whatever failed, so nothing is left
// of this kk1 but a new one
func (s *Session) finishKK2(kk2 assembly) error {
	if _, err := s.hs.ReadMessage(kk2.msg); err != nil {
		s.restart()
		return notOpened(err)
	}
	return s.complete()
}
