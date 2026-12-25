package scenario

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/noise"
)

const (
	KindKK1  byte = 0x01
	KindKK2  byte = 0x02
	KindData byte = 0x03
)

// the mailbox of the testbed; the cards name it and the transcripts bind it
const Mailbox = "relay-5.jimichi.svc.cluster.local:9000"

var (
	ErrScript   = errors.New("scenario: the sessions cannot play the script")
	ErrMismatch = errors.New("scenario: the transcript does not verify")
	errNoKey    = errors.New("scenario: no key to answer this agreement with")
)

// a refusal of Verify: Record is the index of the record that does not verify,
// -1 when the transcript is refused as a whole
type Mismatch struct {
	Record int
	Reason string
}

func (m *Mismatch) Error() string {
	if m.Record < 0 {
		return fmt.Sprintf("%v: %s", ErrMismatch, m.Reason)
	}
	return fmt.Sprintf("%v: record %d: %s", ErrMismatch, m.Record, m.Reason)
}

func (m *Mismatch) Is(target error) bool { return target == ErrMismatch }

// the index of the record a Verify error refuses, -1 for any other error
func RefusedAt(err error) int {
	var m *Mismatch
	if errors.As(err, &m) {
		return m.Record
	}
	return -1
}

var (
	senderQueue    = [e2e.QueueSize]byte{0x01}
	recipientQueue = [e2e.QueueSize]byte{0x02}
)

// one data record of a conversation; a dummy carries no body. Renewal stands
// alone for a renewal of the keys, which is dummies of both sides
type Line struct {
	FromSender, Dummy bool
	Renewal           bool
	Body              []byte
}

type Record struct {
	FromSender, Dummy bool
	// a dummy with a part of a renewal, as the transcript claims
	Part  bool
	Kind  byte
	Bytes []byte
	// the plaintext the transcript claims for a data record
	Body []byte
}

type Transcript struct {
	Sender, Recipient e2e.Card
	Records           []Record
}

// the pause between renewals of every session here, on a clock that moves only
// when a renewal is due
const renewEvery = time.Minute

type stepClock struct{ now time.Time }

func newStepClock() *stepClock { return &stepClock{now: time.Unix(0, 0)} }

func (c *stepClock) options() e2e.Options {
	return e2e.Options{RenewEvery: renewEvery, Now: func() time.Time { return c.now }}
}

func (c *stepClock) due() { c.now = c.now.Add(renewEvery) }

// what the recipient drew for its handshake message; the provider derives no
// public half from a secret one, so both travel
type Evidence struct {
	Ephemeral *secmem.Buffer
	Public    []byte
	// the hybrid handshake only. The initiator drew the seed of a KEM key and has
	// its public key beside it, the responder a KEM secret and its ciphertext
	KEMSecret *secmem.Buffer
	KEMPublic []byte
	// the same for the renewal after it
	Next *Evidence
}

func (ev *Evidence) Release() {
	if ev == nil {
		return
	}
	for _, b := range []*secmem.Buffer{ev.Ephemeral, ev.KEMSecret} {
		if b != nil {
			b.Release()
		}
	}
	ev.Next.Release()
}

// a sender and a recipient on one mailbox, drawn again until the recipient
// takes role
func Identities(p jcrypto.CryptoProvider, kem e2e.KEM, role e2e.Role) (sender, recipient *e2e.Identity, err error) {
	if p == nil {
		return nil, nil, errors.New("scenario: no provider")
	}
	for range 64 {
		s, err := e2e.NewIdentity(p, kem, Mailbox, senderQueue)
		if err != nil {
			return nil, nil, err
		}
		r, err := e2e.NewIdentity(p, kem, Mailbox, recipientQueue)
		if err != nil {
			s.Close()
			return nil, nil, err
		}
		if initiates(r.Card(), s.Card()) == (role == e2e.RoleInitiator) {
			return s, r, nil
		}
		s.Close()
		r.Close()
	}
	return nil, nil, fmt.Errorf("scenario: no pair of keys gave the recipient the role %v", role)
}

// with the sender key at uniform position u, the recipient's key is below it
// with probability u and its side has that mass, so n draws all miss with
// probability 2/((n+1)(n+2)), about 1.9e-6 for 1024; 64 missed once in 2000
const FreshDraws = 1 << 10

func freshIdentity(p jcrypto.CryptoProvider, own, sender e2e.Card) (*e2e.Identity, error) {
	for range FreshDraws {
		id, err := e2e.NewIdentity(p, own.KEM, own.Mailbox, own.Queue)
		if err != nil {
			return nil, err
		}
		if initiates(id.Card(), sender) == initiates(own, sender) {
			return id, nil
		}
		id.Close()
	}
	return nil, errors.New("scenario: no fresh key took the recipient's role")
}

// the rule of e2e: the smaller identity key initiates
func initiates(own, peer e2e.Card) bool { return bytes.Compare(own.Static, peer.Static) < 0 }

func Genuine(p jcrypto.CryptoProvider, sender, recipient *e2e.Identity, script []Line) (*Transcript, *Evidence, error) {
	if p == nil || sender == nil || recipient == nil {
		return nil, nil, errors.New("scenario: no provider or identity")
	}
	rec := &recorder{CryptoProvider: p}
	defer rec.release()
	return converse(p, rec, sender, recipient, script)
}

// the sender's side runs on a stand-in for its identity key that holds the
// public half only: no argument carries the sender's private key
func Forge(p jcrypto.CryptoProvider, recipient *e2e.Identity, sender e2e.Card, script []Line) (*Transcript, *Evidence, error) {
	if p == nil || recipient == nil {
		return nil, nil, errors.New("scenario: no provider or identity")
	}
	rec := &recorder{CryptoProvider: p}
	defer rec.release()
	stand := &forgedStatic{pub: bytes.Clone(sender.Static), recipient: recipient.Static(), drawn: rec}
	id, err := e2e.NewIdentityFrom(p, stand, sender)
	if err != nil {
		return nil, nil, err
	}
	defer id.Close()
	return converse(p, rec, id, recipient, script)
}

// both sides are production sessions; the recipient's draws its ephemeral
// keys through rec, which keeps them for the stand-in and for the evidence
func converse(p jcrypto.CryptoProvider, rec *recorder, sender, recipient *e2e.Identity, script []Line) (*Transcript, *Evidence, error) {
	for _, l := range script {
		if (l.Dummy || l.Renewal) && len(l.Body) != 0 {
			return nil, nil, fmt.Errorf("%w: a dummy with a body", ErrScript)
		}
	}
	clock := newStepClock()
	t := &Transcript{Sender: sender.Card(), Recipient: recipient.Card()}
	ss, err := e2e.NewSession(p, sender, t.Recipient, clock.options())
	if err != nil {
		return nil, nil, err
	}
	defer ss.Close()
	rs, err := e2e.NewSession(rec, recipient, t.Sender, clock.options())
	if err != nil {
		return nil, nil, err
	}
	defer rs.Close()
	if t.Records, err = play(ss, rs, clock, script); err != nil {
		return nil, nil, err
	}
	ev, err := rec.evidence(handshakeKey(t, rs.Role()), t.hybrid())
	if err != nil {
		return nil, nil, err
	}
	return t, ev, nil
}

func (t *Transcript) hybrid() bool { return t.Recipient.KEM == e2e.KEMMLKEM1024 }

// the whole handshake message of from goes to the other side: one record, or the
// five parts of the hybrid handshake
func shake(from, to *e2e.Session, kind byte, fromSender bool) ([]Record, error) {
	var out []Record
	for {
		rec, ok := from.Handshake()
		if !ok {
			return nil, fmt.Errorf("scenario: no session after the %d handshake records of kind %d", len(out), kind)
		}
		from.Stored(rec)
		out = append(out, Record{FromSender: fromSender, Kind: kind, Bytes: rec})
		want := e2e.EventSession
		if from.Offers(nil) {
			want = e2e.EventPart
		}
		if err := expect(to, rec, want, nil); err != nil {
			return nil, err
		}
		if want == e2e.EventSession {
			return out, nil
		}
	}
}

// a renewal as the conversation runs it: each message in dummies of its side, and
// a dummy of either under the new keys
func renew(ini, resp *e2e.Session, clock *stepClock, byInitiator bool) ([]Record, error) {
	var out []Record
	dummy := func(from, to *e2e.Session, part bool) error {
		rec, err := from.SealDummy()
		if err != nil {
			return err
		}
		out = append(out, Record{FromSender: (from == ini) == byInitiator, Dummy: true, Part: part, Kind: KindData, Bytes: rec})
		return expect(to, rec, e2e.EventDummy, nil)
	}
	clock.due()
	for _, s := range [][2]*e2e.Session{{ini, resp}, {resp, ini}} {
		from, to := s[0], s[1]
		from.Renew()
		_, part := from.Due()
		if !part {
			return nil, fmt.Errorf("%w: the %v has no part of a renewal to send", ErrScript, from.Role())
		}
		for part {
			if err := dummy(from, to, true); err != nil {
				return nil, err
			}
			_, part = from.Due()
		}
	}
	ini.Renew()
	if err := dummy(ini, resp, false); err != nil {
		return nil, err
	}
	if err := dummy(resp, ini, false); err != nil {
		return nil, err
	}
	if ini.Stats().Renewals == 0 || resp.Stats().Renewals == 0 {
		return nil, errors.New("scenario: the renewal did not complete")
	}
	return out, nil
}

func play(sender, recipient *e2e.Session, clock *stepClock, script []Line) ([]Record, error) {
	byInitiator := sender.Role() == e2e.RoleInitiator
	ini, resp := sender, recipient
	if !byInitiator {
		ini, resp = recipient, sender
	}
	out, err := shake(ini, resp, KindKK1, byInitiator)
	if err != nil {
		return nil, err
	}
	kk2, err := shake(resp, ini, KindKK2, !byInitiator)
	if err != nil {
		return nil, err
	}
	out = append(out, kk2...)

	// the responder seals a message only after the first record of the
	// initiator; the conversation driver sends one at once, a dummy if nothing
	// else is waiting
	if len(script) == 0 || script[0].Renewal || script[0].FromSender != byInitiator {
		script = append([]Line{{FromSender: byInitiator, Dummy: true}}, script...)
	}
	for _, l := range script {
		if l.Renewal {
			recs, err := renew(ini, resp, clock, byInitiator)
			if err != nil {
				return nil, err
			}
			out = append(out, recs...)
			continue
		}
		from, to := sender, recipient
		if !l.FromSender {
			from, to = recipient, sender
		}
		rec, err := seal(from, l)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrScript, err)
		}
		if err := expect(to, rec, dataEvent(l.Dummy), l.Body); err != nil {
			return nil, err
		}
		out = append(out, Record{FromSender: l.FromSender, Dummy: l.Dummy, Kind: KindData, Bytes: rec, Body: bytes.Clone(l.Body)})
	}
	return out, nil
}

func seal(s *e2e.Session, l Line) ([]byte, error) {
	if l.Dummy {
		return s.SealDummy()
	}
	return s.Seal(l.Body)
}

func dataEvent(dummy bool) e2e.EventKind {
	if dummy {
		return e2e.EventDummy
	}
	return e2e.EventMessage
}

func expect(s *e2e.Session, rec []byte, want e2e.EventKind, body []byte) error {
	ev, err := s.Receive(rec)
	if err != nil {
		return err
	}
	if ev.Kind != want || !bytes.Equal(ev.Body, body) {
		return fmt.Errorf("scenario: a record of kind %d gave the event %d with %d bytes, want the event %d with %d", rec[0], ev.Kind, len(ev.Body), want, len(body))
	}
	return nil
}

// the ephemeral key in the recipient's handshake records: kk1 when it
// initiates, kk2 when it responds
func handshakeKey(t *Transcript, role e2e.Role) []byte {
	kind := KindKK2
	if role == e2e.RoleInitiator {
		kind = KindKK1
	}
	size := len(t.Recipient.Static)
	for _, r := range t.Records {
		if !r.FromSender && r.Kind == kind && len(r.Bytes) > size {
			return r.Bytes[1 : 1+size]
		}
	}
	return nil
}

// plays the transcript to a fresh session of the recipient that draws the
// evidence key: every record of the sender must open to the body it claims,
// every record of the recipient must come out again byte for byte. Returns
// the sender's messages
func Verify(p jcrypto.CryptoProvider, recipient *e2e.Identity, ev *Evidence, t *Transcript) ([][]byte, error) {
	if p == nil || recipient == nil || ev == nil || ev.Ephemeral == nil || t == nil {
		return nil, errors.New("scenario: nothing to verify")
	}
	if !bytes.Equal(t.Recipient.Bytes(), recipient.Card().Bytes()) {
		return nil, &Mismatch{Record: -1, Reason: "the transcript names another recipient"}
	}
	if at := t.strayPart(); at >= 0 {
		return nil, &Mismatch{Record: at, Reason: "not the parts of two messages"}
	}
	clock := newStepClock()
	s, err := e2e.NewSession(&injector{CryptoProvider: p, ev: ev}, recipient, t.Sender, clock.options())
	if err != nil {
		return nil, err
	}
	defer s.Close()
	var said [][]byte
	renewals := uint64(0)
	for i, r := range t.Records {
		if err := r.check(); err != nil {
			return nil, &Mismatch{Record: i, Reason: err.Error()}
		}
		if r.Part && !t.Records[i-1].Part {
			clock.due()
			renewals++
		}
		// the piece of a renewal the record before, or the clock, has made ready
		s.Renew()
		if r.FromSender {
			want := e2e.EventSession
			switch {
			case r.Kind == KindData:
				want = dataEvent(r.Dummy)
			case i+1 < len(t.Records) && t.Records[i+1].Kind == r.Kind:
				want = e2e.EventPart
			}
			if err := expect(s, r.Bytes, want, r.Body); err != nil {
				return nil, &Mismatch{Record: i, Reason: "the sender's record: " + err.Error()}
			}
			if want == e2e.EventMessage {
				said = append(said, bytes.Clone(r.Body))
			}
			continue
		}
		made, err := remake(s, r)
		if err != nil {
			return nil, &Mismatch{Record: i, Reason: "the recipient's record: " + err.Error()}
		}
		if !bytes.Equal(made, r.Bytes) {
			return nil, &Mismatch{Record: i, Reason: "the recipient's record comes out otherwise"}
		}
	}
	if _, pending := s.Handshake(); pending || s.State() == e2e.StateHandshaking {
		return nil, &Mismatch{Record: -1, Reason: "no whole handshake"}
	}
	if st := s.Stats(); st.Renewals != renewals || st.StepFailures != 0 {
		return nil, &Mismatch{Record: -1, Reason: "the renewals are not those of the session"}
	}
	return said, nil
}

// the first record that breaks a renewal off: its two messages have as many parts
// each as a handshake message has records, with nothing between them
func (t *Transcript) strayPart() int {
	records := 0
	for _, r := range t.Records {
		if r.Kind == KindKK1 {
			records++
		}
	}
	run := 0
	for i, r := range t.Records {
		switch {
		case r.Part:
			run++
		case run%(2*max(1, records)) != 0:
			return i
		default:
			run = 0
		}
	}
	if run%(2*max(1, records)) != 0 {
		return len(t.Records) - 1
	}
	return -1
}

func remake(s *e2e.Session, r Record) ([]byte, error) {
	if r.Kind == KindData {
		return seal(s, Line{Dummy: r.Dummy, Body: r.Body})
	}
	rec, ok := s.Handshake()
	if !ok {
		return nil, errors.New("no handshake record to make")
	}
	s.Stored(rec)
	return rec, nil
}

func (r Record) check() error {
	switch {
	case len(r.Bytes) != e2e.RecordSize:
		return fmt.Errorf("%d bytes", len(r.Bytes))
	case r.Kind < KindKK1 || r.Kind > KindData || r.Bytes[0] != r.Kind:
		return fmt.Errorf("kind %d, first byte %d", r.Kind, r.Bytes[0])
	case r.Dummy && r.Kind != KindData:
		return errors.New("a dummy handshake record")
	case r.Part && !r.Dummy:
		return errors.New("a part of a renewal outside a dummy")
	case (r.Dummy || r.Kind != KindData) && len(r.Body) != 0:
		return errors.New("a body on a record that carries none")
	}
	return nil
}

// a forgery made with a fresh key in place of the recipient's, of the
// recipient's mailbox and queue and in its role, so that the key is the one
// difference
type ControlRun struct {
	Stand *e2e.Identity
	// names the stand as the recipient and verifies under its key
	Transcript *Transcript
	Evidence   *Evidence
	// what Verify says of the same records named to the recipient, under the
	// recipient's key
	Refusal error
}

func (c *ControlRun) Close() {
	if c == nil {
		return
	}
	c.Evidence.Release()
	if c.Stand != nil {
		c.Stand.Close()
	}
}

// the record at which the recipient's key refuses the control, -1 when it does
// not or when it refuses the transcript as a whole, as for a name
func (c *ControlRun) RefusedAt() int { return RefusedAt(c.Refusal) }

func (c *ControlRun) Rejected() bool { return c.RefusedAt() >= 0 }

// the forgery must verify under the key it was made with, or the control
// shows nothing
func Control(p jcrypto.CryptoProvider, recipient *e2e.Identity, sender e2e.Card, script []Line) (*ControlRun, error) {
	if p == nil || recipient == nil {
		return nil, errors.New("scenario: no provider or identity")
	}
	own := recipient.Card()
	stand, err := freshIdentity(p, own, sender)
	if err != nil {
		return nil, err
	}
	run := &ControlRun{Stand: stand}
	if run.Transcript, run.Evidence, err = Forge(p, run.Stand, sender, script); err != nil {
		run.Close()
		return nil, err
	}
	if _, err := Verify(p, run.Stand, run.Evidence, run.Transcript); err != nil {
		run.Close()
		return nil, fmt.Errorf("scenario: the control does not verify under the key it was made with: %w", err)
	}
	named := *run.Transcript
	named.Recipient = own
	if _, run.Refusal = Verify(p, recipient, run.Evidence, &named); run.Refusal != nil && !errors.Is(run.Refusal, ErrMismatch) {
		err := run.Refusal
		run.Close()
		return nil, err
	}
	return run, nil
}

// where a part of the hybrid handshake carries its number, after the kind and
// the ephemeral key of c25519
const partNumberAt = 33

// the clear part of a record, the one part that is not pseudorandom: the kind,
// in a data record the ratchet number after it (e2e, the data header), and in a
// part of the hybrid handshake its number
func (t *Transcript) clearHeader(r Record) []byte {
	switch {
	case r.Kind == KindData:
		return r.Bytes[:min(5, len(r.Bytes))]
	case t.hybrid() && len(r.Bytes) > partNumberAt:
		return []byte{r.Bytes[0], r.Bytes[partNumberAt]}
	}
	return r.Bytes[:min(1, len(r.Bytes))]
}

// two transcripts of the same cards with the same records in the same order by
// author, kind, length and clear header, claiming the same bodies
func SameShape(a, b *Transcript) bool {
	if a == nil || b == nil || len(a.Records) != len(b.Records) ||
		!bytes.Equal(a.Sender.Bytes(), b.Sender.Bytes()) || !bytes.Equal(a.Recipient.Bytes(), b.Recipient.Bytes()) {
		return false
	}
	for i, x := range a.Records {
		y := b.Records[i]
		if x.FromSender != y.FromSender || x.Dummy != y.Dummy || x.Part != y.Part || x.Kind != y.Kind ||
			len(x.Bytes) != len(y.Bytes) || !bytes.Equal(a.clearHeader(x), b.clearHeader(y)) || !bytes.Equal(x.Body, y.Body) {
			return false
		}
	}
	return true
}

// passes every draw on and keeps a copy of its private half
type recorder struct {
	jcrypto.CryptoProvider
	mu    sync.Mutex
	drawn []drawnKey
	// the KEM keys and the KEM secrets, the latter with their ciphertext
	kems []drawnKey
}

type drawnKey struct {
	priv *secmem.Buffer
	pub  []byte
}

func (r *recorder) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv, pub, err := r.CryptoProvider.GenerateEphemeral()
	if err != nil {
		return nil, nil, err
	}
	if err := r.keep(&r.drawn, priv, pub); err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

func (r *recorder) GenerateKEM() (*secmem.Buffer, []byte, error) {
	seed, pub, err := r.CryptoProvider.GenerateKEM()
	if err != nil {
		return nil, nil, err
	}
	if err := r.keep(&r.kems, seed, pub); err != nil {
		return nil, nil, err
	}
	return seed, pub, nil
}

func (r *recorder) Encapsulate(peerPub []byte) (*secmem.Buffer, []byte, error) {
	secret, ct, err := r.CryptoProvider.Encapsulate(peerPub)
	if err != nil {
		return nil, nil, err
	}
	if err := r.keep(&r.kems, secret, ct); err != nil {
		return nil, nil, err
	}
	return secret, ct, nil
}

// on a failure the secret is released, as the caller gets none
func (r *recorder) keep(to *[]drawnKey, secret *secmem.Buffer, pub []byte) error {
	kept, err := secret.Clone()
	if err != nil {
		secret.Release()
		return err
	}
	r.mu.Lock()
	*to = append(*to, drawnKey{priv: kept, pub: bytes.Clone(pub)})
	r.mu.Unlock()
	return nil
}

// runs agreement with the drawn key whose public half is pub
func (r *recorder) with(pub []byte, agreement func(priv *secmem.Buffer) (*secmem.Buffer, error)) (*secmem.Buffer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.drawn {
		if bytes.Equal(d.pub, pub) {
			return agreement(d.priv)
		}
	}
	return nil, errNoKey
}

// the draws from pub on, one for the handshake and one for each renewal
func (r *recorder) evidence(pub []byte, hybrid bool) (*Evidence, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	from := slices.IndexFunc(r.drawn, func(d drawnKey) bool { return bytes.Equal(d.pub, pub) })
	if len(pub) == 0 || from < 0 {
		return nil, errors.New("scenario: the recipient drew no key for its handshake record")
	}
	mine := r.drawn[from:]
	if hybrid && len(r.kems) != len(mine) {
		return nil, fmt.Errorf("scenario: the recipient used the KEM %d times in %d handshakes", len(r.kems), len(mine))
	}
	var first *Evidence
	next := &first
	for i, d := range mine {
		priv, err := d.priv.Clone()
		if err != nil {
			first.Release()
			return nil, err
		}
		ev := &Evidence{Ephemeral: priv, Public: bytes.Clone(d.pub)}
		*next, next = ev, &ev.Next
		if !hybrid {
			continue
		}
		if ev.KEMSecret, err = r.kems[i].priv.Clone(); err != nil {
			first.Release()
			return nil, err
		}
		ev.KEMPublic = bytes.Clone(r.kems[i].pub)
	}
	return first, nil
}

func (r *recorder) release() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range append(r.drawn, r.kems...) {
		d.priv.Release()
	}
	r.drawn, r.kems = nil, nil
}

// stands in for the sender's identity key with its public half. Agree is
// symmetric under one context on both suites and NoiseDH has none, so the agreement of the
// sender's key with the recipient's identity key, or with an ephemeral key
// the recipient drew, is that key's own agreement with the sender's public key
type forgedStatic struct {
	pub       []byte
	recipient noise.Static
	drawn     *recorder
}

func (f *forgedStatic) Public() []byte { return bytes.Clone(f.pub) }

func (f *forgedStatic) Agree(remote []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	if bytes.Equal(remote, f.recipient.Public()) {
		return f.recipient.Agree(f.pub, ctx)
	}
	return f.drawn.with(remote, func(priv *secmem.Buffer) (*secmem.Buffer, error) {
		return f.drawn.CryptoProvider.Agree(priv, f.pub, ctx)
	})
}

func (f *forgedStatic) NoiseDH(remote []byte) (*secmem.Buffer, error) {
	if bytes.Equal(remote, f.recipient.Public()) {
		raw, ok := f.recipient.(noise.DHStatic)
		if !ok {
			return nil, errNoKey
		}
		return raw.NoiseDH(f.pub)
	}
	return f.drawn.with(remote, func(priv *secmem.Buffer) (*secmem.Buffer, error) {
		return f.drawn.CryptoProvider.NoiseDH(priv, f.pub)
	})
}

// hands the evidence keys to the draws of the recipient's session in their order;
// the draw for the card check gets the first one, and that agreement is released
// at once and enters no record
type injector struct {
	jcrypto.CryptoProvider
	ev          *Evidence
	drawn, kems int
}

func (i *injector) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	// the check of the card, the handshake, then the renewals
	i.drawn++
	ev := i.ev.after(i.drawn - 2)
	if ev == nil {
		return nil, nil, errNoKey
	}
	priv, err := ev.Ephemeral.Clone()
	if err != nil {
		return nil, nil, err
	}
	return priv, bytes.Clone(ev.Public), nil
}

func (i *injector) GenerateKEM() (*secmem.Buffer, []byte, error) { return i.kem() }

func (i *injector) Encapsulate([]byte) (*secmem.Buffer, []byte, error) { return i.kem() }

func (i *injector) kem() (*secmem.Buffer, []byte, error) {
	i.kems++
	return i.ev.after(i.kems - 1).kem()
}

// the evidence of the n-th renewal, of the handshake itself up to 0
func (ev *Evidence) after(n int) *Evidence {
	for ; n > 0 && ev != nil; n-- {
		ev = ev.Next
	}
	return ev
}

func (ev *Evidence) kem() (*secmem.Buffer, []byte, error) {
	if ev == nil || ev.KEMSecret == nil {
		return nil, nil, errNoKey
	}
	secret, err := ev.KEMSecret.Clone()
	if err != nil {
		return nil, nil, err
	}
	return secret, bytes.Clone(ev.KEMPublic), nil
}

// Spy passes every call on and keeps hashes, never keys: of each key pair it
// draws and of each private key that reaches an agreement, so a run can tell
// whether a key took part in it. Agree and NoiseDH are told apart: in the hybrid
// handshake the key of the part tags alone goes through Agree, so a spy with one
// ledger would not notice that it missed es, ss and se
type Spy struct {
	jcrypto.CryptoProvider
	mu     sync.Mutex
	drawn  map[string]string
	agreed map[string]bool
	raw    map[string]bool
}

func NewSpy(p jcrypto.CryptoProvider) *Spy {
	return &Spy{CryptoProvider: p, drawn: map[string]string{}, agreed: map[string]bool{}, raw: map[string]bool{}}
}

func (s *Spy) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv, pub, err := s.CryptoProvider.GenerateEphemeral()
	if err != nil {
		return nil, nil, err
	}
	pubHash, privHash := s.Hash(pub), s.Hash(priv.Bytes())
	s.mu.Lock()
	s.drawn[string(pubHash)] = string(privHash)
	s.mu.Unlock()
	return priv, pub, nil
}

func (s *Spy) Agree(priv *secmem.Buffer, pub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	s.note(priv, func(h string) { s.agreed[h] = true })
	return s.CryptoProvider.Agree(priv, pub, ctx)
}

func (s *Spy) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	s.note(priv, func(h string) { s.raw[h] = true })
	return s.CryptoProvider.NoiseDH(priv, pub)
}

func (s *Spy) note(priv *secmem.Buffer, enter func(hash string)) {
	if priv == nil {
		return
	}
	if b := priv.Bytes(); b != nil {
		h := s.Hash(b)
		s.mu.Lock()
		enter(string(h))
		s.mu.Unlock()
	}
}

// Took tells whether the private key drawn with pub reached Agree and whether it
// reached NoiseDH since the last Forget
func (s *Spy) Took(pub []byte) (agree, noiseDH bool) {
	h := s.Hash(pub)
	s.mu.Lock()
	defer s.mu.Unlock()
	priv, ok := s.drawn[string(h)]
	return ok && s.agreed[priv], ok && s.raw[priv]
}

// Used is the negative control: the key reached some agreement
func (s *Spy) Used(pub []byte) bool {
	agree, noiseDH := s.Took(pub)
	return agree || noiseDH
}

// Seen is the positive control: the key reached every operation a handshake with
// kem runs an identity key through, and no other
func (s *Spy) Seen(pub []byte, kem e2e.KEM) bool {
	agree, noiseDH := s.Took(pub)
	return agree && noiseDH == (kem == e2e.KEMMLKEM1024)
}

// whether the spy drew the key pair with the public half pub
func (s *Spy) Drew(pub []byte) bool {
	h := s.Hash(pub)
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.drawn[string(h)]
	return ok
}

func (s *Spy) Forget() {
	s.mu.Lock()
	s.agreed, s.raw = map[string]bool{}, map[string]bool{}
	s.mu.Unlock()
}
