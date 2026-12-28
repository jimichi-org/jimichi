package e2e

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/noise"
)

const testMailbox = "relay-5.jimichi.svc.cluster.local:9000"

// every test runs on a provider that fails it on a signing call, so no path
// of the layer, refused and forged inputs included, can sign or verify
func eachSuite(t *testing.T, run func(t *testing.T, p jcrypto.CryptoProvider)) {
	t.Helper()
	eachClassical(t, run)
	t.Run("c25519-mlkem1024", func(t *testing.T) { run(t, hybrid(t)) })
}

func eachClassical(t *testing.T, run func(t *testing.T, p jcrypto.CryptoProvider)) {
	t.Helper()
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) { run(t, noSigning{CryptoProvider: withoutKEM{mustSuite(t, s)}, t: t}) })
	}
}

func hybrid(t testing.TB) jcrypto.CryptoProvider {
	return noSigning{CryptoProvider: mustSuite(t, jcrypto.SuiteC25519), t: t}
}

func mustSuite(t testing.TB, s jcrypto.Suite) jcrypto.CryptoProvider {
	t.Helper()
	p, err := suite.New(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// newIdentity makes the card of the provider it is given, so a test under this
// one runs the classical handshake
type withoutKEM struct{ jcrypto.CryptoProvider }

func (withoutKEM) KEMInfo() jcrypto.KEMInfo { return jcrypto.KEMInfo{} }

func kemOf(p jcrypto.CryptoProvider) noise.KEM {
	if p.KEMInfo().Valid() {
		return noise.KEMMLKEM1024
	}
	return noise.KEMNone
}

type tracked struct {
	b    *secmem.Buffer
	what string
}

// keeps every secret the provider hands out with what made it, counts the
// calls and records the public outputs and the plaintexts, so a test can see
// what a session did
type trackingProvider struct {
	jcrypto.CryptoProvider
	mu     sync.Mutex
	bufs   []tracked
	calls  map[string]int
	hashes map[string]bool
	keys   map[string]bool
	plain  [][]byte
	// the most buffers held at once
	peak int
}

func track(p jcrypto.CryptoProvider) *trackingProvider {
	return &trackingProvider{CryptoProvider: p, calls: map[string]int{}, hashes: map[string]bool{}, keys: map[string]bool{}}
}

func (p *trackingProvider) keep(b *secmem.Buffer, what string) *secmem.Buffer {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls[what]++
	if b != nil {
		p.bufs = append(p.bufs, tracked{b, what})
		p.keys[hex.EncodeToString(b.Bytes())] = true
	}
	n := 0
	for _, t := range p.bufs {
		if t.b.Bytes() != nil {
			n++
		}
	}
	p.peak = max(p.peak, n)
	return b
}

func (p *trackingProvider) count(what string) {
	p.mu.Lock()
	p.calls[what]++
	p.mu.Unlock()
}

func (p *trackingProvider) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv, pub, err := p.CryptoProvider.GenerateEphemeral()
	return p.keep(priv, "ephemeral"), pub, err
}

func (p *trackingProvider) Agree(priv *secmem.Buffer, pub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	b, err := p.CryptoProvider.Agree(priv, pub, ctx)
	return p.keep(b, "agree"), err
}

func (p *trackingProvider) MixKey(chain, secret *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, error) {
	b, err := p.CryptoProvider.MixKey(chain, secret, ctx)
	return p.keep(b, "mix"), err
}

func (p *trackingProvider) DeriveKey(secret *secmem.Buffer, purpose string, ctx jcrypto.Context, size int) (*secmem.Buffer, error) {
	b, err := p.CryptoProvider.DeriveKey(secret, purpose, ctx, size)
	return p.keep(b, purpose), err
}

func (p *trackingProvider) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	b, err := p.CryptoProvider.NoiseDH(priv, pub)
	return p.keep(b, "dh"), err
}

func (p *trackingProvider) NoiseKDF2(chain, secret *secmem.Buffer) (*secmem.Buffer, *secmem.Buffer, error) {
	a, b, err := p.CryptoProvider.NoiseKDF2(chain, secret)
	p.count("kdf2")
	return p.keep(a, "chain"), p.keep(b, "key"), err
}

func (p *trackingProvider) GenerateKEM() (*secmem.Buffer, []byte, error) {
	seed, pub, err := p.CryptoProvider.GenerateKEM()
	return p.keep(seed, "seed"), pub, err
}

func (p *trackingProvider) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	k, ct, err := p.CryptoProvider.Encapsulate(pub)
	return p.keep(k, "encapsulate"), ct, err
}

func (p *trackingProvider) Decapsulate(priv *secmem.Buffer, ct []byte) (*secmem.Buffer, error) {
	k, err := p.CryptoProvider.Decapsulate(priv, ct)
	return p.keep(k, "decapsulate"), err
}

func (p *trackingProvider) Hash(data ...[]byte) []byte {
	out := p.CryptoProvider.Hash(data...)
	p.mu.Lock()
	p.calls["hash"]++
	p.hashes[hex.EncodeToString(out)] = true
	p.mu.Unlock()
	return out
}

func (p *trackingProvider) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	a, err := p.CryptoProvider.NewAEAD(key)
	p.count("aead")
	if err != nil {
		return nil, err
	}
	return &countingAEAD{AEAD: a, p: p}, nil
}

type countingAEAD struct {
	jcrypto.AEAD
	p *trackingProvider
}

func (a *countingAEAD) Seal(dst, nonce, pt, ad []byte) []byte {
	a.p.count("seal")
	a.p.keepPlain(pt)
	return a.AEAD.Seal(dst, nonce, pt, ad)
}

func (a *countingAEAD) Open(dst, nonce, ct, ad []byte) ([]byte, error) {
	a.p.count("open")
	pt, err := a.AEAD.Open(dst, nonce, ct, ad)
	if err == nil {
		a.p.keepPlain(pt)
	}
	return pt, err
}

func (p *trackingProvider) keepPlain(b []byte) {
	p.mu.Lock()
	p.plain = append(p.plain, b)
	p.mu.Unlock()
}

// the plaintext buffers the layer handed to Seal or got from Open that still
// hold a non-zero byte
func (p *trackingProvider) unwiped() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, b := range p.plain {
		if !allZero(b) {
			n++
		}
	}
	return n
}

func (a *countingAEAD) Destroy() {
	a.p.count("destroy")
	a.AEAD.Destroy()
}

// the secrets still held, by what made them
func (p *trackingProvider) held() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]int{}
	for _, t := range p.bufs {
		if t.b.Bytes() != nil {
			out[t.what]++
		}
	}
	return out
}

func (p *trackingProvider) live(what string) []*secmem.Buffer {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []*secmem.Buffer
	for _, t := range p.bufs {
		if t.what == what && t.b.Bytes() != nil {
			out = append(out, t.b)
		}
	}
	return out
}

func (p *trackingProvider) heldCount() int {
	n := 0
	for _, c := range p.held() {
		n += c
	}
	return n
}

// the buffers the layer allocates itself, the trees of both sessions of a pair,
// which no provider sees
type bufferWatch struct {
	mu   sync.Mutex
	bufs []*secmem.Buffer
	// the allocation to refuse, counted from the next one; 0 refuses none
	refused int
}

func watchBuffers(t testing.TB) *bufferWatch {
	w, orig := &bufferWatch{}, newBuffer
	newBuffer = func(size int) (*secmem.Buffer, error) {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.refused > 0 {
			if w.refused--; w.refused == 0 {
				return nil, errInjected
			}
		}
		b, err := orig(size)
		if err == nil {
			w.bufs = append(w.bufs, b)
		}
		return b, err
	}
	t.Cleanup(func() { newBuffer = orig })
	return w
}

func (w *bufferWatch) refuse(nth int) {
	w.mu.Lock()
	w.refused = nth
	w.mu.Unlock()
}

func (w *bufferWatch) live() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.bufs = slices.DeleteFunc(w.bufs, func(b *secmem.Buffer) bool { return b.Bytes() == nil })
	return len(w.bufs)
}

// two trees for each session that has a handshake behind it
func (pr *pair) wantTrees(t testing.TB, what string, sessions int) {
	t.Helper()
	if n := pr.buffers.live(); n != 2*sessions {
		t.Fatalf("%s: %d tree buffers, want two for each of %d sessions", what, n, sessions)
	}
}

// the keys that came from the provider; the trees are counted by wantTrees
func wantHeld(t testing.TB, what string, p *trackingProvider, want int) {
	t.Helper()
	if held := p.held(); p.heldCount() != want {
		t.Fatalf("%s holds %v, want %d buffers", what, held, want)
	}
}

func (p *trackingProvider) snapshot() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]int, len(p.calls))
	for k, v := range p.calls {
		out[k] = v
	}
	return out
}

// client identities are agreement keys only: any signing call fails the test
type noSigning struct {
	jcrypto.CryptoProvider
	t testing.TB
}

func (p noSigning) GenerateSigning() (*secmem.Buffer, []byte, error) {
	p.t.Error("GenerateSigning called")
	return p.CryptoProvider.GenerateSigning()
}

func (p noSigning) Sign(priv *secmem.Buffer, msg []byte) ([]byte, error) {
	p.t.Error("Sign called")
	return p.CryptoProvider.Sign(priv, msg)
}

func (p noSigning) Verify(pub, msg, sig []byte) bool {
	p.t.Error("Verify called")
	return p.CryptoProvider.Verify(pub, msg, sig)
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// what time.Now returns once the wall clock has moved by d against the running
// time: after the host slept, or after the clock was set. The time package builds
// no such reading, so the wall field is moved in place: with a monotonic reading
// it holds a flag bit, 33 bits of seconds and 30 bits of nanoseconds. The checks
// at the end fail if that ever changes
func shiftWall(t *testing.T, at time.Time, d time.Duration) time.Time {
	t.Helper()
	if d%time.Second != 0 {
		t.Fatalf("shiftWall by %v: whole seconds only", d)
	}
	out := at
	wall := (*uint64)(unsafe.Pointer(&out))
	*wall += uint64(int64(d/time.Second)) << 30
	if got := out.Sub(at); got != 0 {
		t.Fatalf("the shifted reading is %v of running time away", got)
	}
	if got := out.Round(0).Sub(at.Round(0)); got != d {
		t.Fatalf("the wall clock moved by %v, want %v", got, d)
	}
	return out
}

func randomQueue(t testing.TB) [QueueSize]byte {
	var q [QueueSize]byte
	if _, err := rand.Read(q[:]); err != nil {
		t.Fatal(err)
	}
	q[0] |= 1
	return q
}

func newIdentity(t testing.TB, p jcrypto.CryptoProvider) *Identity {
	t.Helper()
	id, err := NewIdentity(p, kemOf(p), testMailbox, randomQueue(t))
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	t.Cleanup(id.Close)
	return id
}

// two identities, the initiator's key the smaller one
func identities(t testing.TB, pi, pr jcrypto.CryptoProvider) (*Identity, *Identity) {
	t.Helper()
	for {
		a, b := newIdentity(t, pi), newIdentity(t, pr)
		if bytes.Compare(a.Card().Static, b.Card().Static) < 0 {
			return a, b
		}
		a.Close()
		b.Close()
	}
}

func newSession(t testing.TB, p jcrypto.CryptoProvider, self *Identity, peer Card, opt Options) *Session {
	t.Helper()
	s, err := NewSession(p, self, peer, opt)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

type pair struct {
	ini, resp      *Session
	idI, idR       *Identity
	clock          *clock
	trackI, trackR *trackingProvider
	buffers        *bufferWatch
}

func newPair(t testing.TB, p jcrypto.CryptoProvider, opt Options) *pair {
	t.Helper()
	c := newClock()
	if opt.Now == nil {
		opt.Now = c.Now
	}
	ti, tr := track(p), track(p)
	idI, idR := identities(t, ti, tr)
	pr := &pair{idI: idI, idR: idR, clock: c, trackI: ti, trackR: tr, buffers: watchBuffers(t)}
	pr.ini = newSession(t, ti, idI, idR.Card(), opt)
	pr.resp = newSession(t, tr, idR, idI.Card(), opt)
	return pr
}

func mustHandshake(t testing.TB, s *Session) []byte {
	t.Helper()
	rec, ok := s.Handshake()
	if !ok {
		t.Fatal("no handshake record offered")
	}
	return rec
}

func mustReceive(t testing.TB, s *Session, rec []byte, want EventKind) Event {
	t.Helper()
	ev, err := s.Receive(rec)
	if err != nil {
		t.Fatalf("Receive(kind %d): %v", rec[0], err)
	}
	if ev.Kind != want {
		t.Fatalf("Receive(kind %d) gave event %d, want %d", rec[0], ev.Kind, want)
	}
	return ev
}

func wantErr(t testing.TB, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: %v, want %v", what, err, want)
	}
}

// kk1 stored and taken, kk2 stored and taken: both sides hold the session
func (pr *pair) handshake(t testing.TB) {
	t.Helper()
	deliver(t, pr.resp, storeAll(t, pr.ini))
	deliver(t, pr.ini, storeAll(t, pr.resp))
}

// the records of the whole handshake message s offers, each stored at once
func storeAll(t testing.TB, s *Session) [][]byte {
	t.Helper()
	var recs [][]byte
	for {
		rec, ok := s.Handshake()
		if !ok {
			break
		}
		s.Stored(rec)
		recs = append(recs, rec)
	}
	if want := s.handshakeRecords(); len(recs) != want {
		t.Fatalf("a handshake message in %d records, want %d", len(recs), want)
	}
	return recs
}

func (s *Session) handshakeRecords() int {
	if s.dh != nil {
		return partCount
	}
	return 1
}

// the records of one handshake message, the last of which gives the session
func deliver(t testing.TB, s *Session, recs [][]byte) {
	t.Helper()
	for i, rec := range recs {
		want := EventPart
		if i == len(recs)-1 {
			want = EventSession
		}
		mustReceive(t, s, rec, want)
	}
}

// the whole handshake message s offers, none of its records stored
func message(t testing.TB, s *Session) [][]byte {
	t.Helper()
	recs := make([][]byte, s.handshakeRecords())
	for i := range recs {
		recs[i] = mustHandshake(t, s)
	}
	return recs
}

// the records of a handshake message up to the first refused one
func feed(t testing.TB, s *Session, recs [][]byte) error {
	t.Helper()
	for i, rec := range recs {
		ev, err := s.Receive(rec)
		if err != nil {
			return err
		}
		if last := i == len(recs)-1; last != (ev.Kind == EventSession) {
			t.Fatalf("record %d of %d gave event %d", i, len(recs), ev.Kind)
		}
	}
	return nil
}

// the buffers of an initiator that waits for kk2, the identity key included
func (s *Session) waitingBuffers() int {
	if s.dh != nil {
		return 5
	}
	return 3
}

// the initiator's first record confirms the session at the responder
func (pr *pair) confirm(t testing.TB) {
	t.Helper()
	rec, err := pr.ini.SealDummy()
	if err != nil {
		t.Fatalf("SealDummy: %v", err)
	}
	mustReceive(t, pr.resp, rec, EventDummy)
	if st := pr.resp.State(); st != StateConfirmed {
		t.Fatalf("responder in %v after the first record", st)
	}
}

var errInjected = errors.New("injected failure")

// fails Agree or NewAEAD while a test asks it to, as a full key memory or a
// broken provider would
type faultyProvider struct {
	jcrypto.CryptoProvider
	agree, aead atomic.Bool
}

func (p *faultyProvider) Agree(priv *secmem.Buffer, pub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	if p.agree.Load() {
		return nil, errInjected
	}
	return p.CryptoProvider.Agree(priv, pub, ctx)
}

func (p *faultyProvider) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	if p.aead.Load() {
		return nil, errInjected
	}
	return p.CryptoProvider.NewAEAD(key)
}

// everything a refused input must leave as it was, the counters apart
type view struct {
	State                          State
	Epoch                          uint64
	Established, Confirmed, Stale  bool
	NeedsRecord, HSStored, Pending bool
	Asked                          bool
	StoredAt                       time.Time
	Fetches, HeldUntil, Holds      int
	Accepted, SendSID, RecvSID     []byte
	Offer                          offer
	EI                             []byte
	Parts, Taken                   assembly
	SendSlots, RecvSlots           []byte
	SendReady, Doubted             bool
	SendN, RecvN, RecvOpened       uint64
	SendFrom, RecvFrom             uint64
	Seen                           []string
	SeenNext                       int
	Born                           time.Time
	Renew                          renewalView
}

type renewalView struct {
	Attempt              uint32
	Waiting, Owed, Heard bool
	Send, Recv           []byte
	MadeAt, ReadAt       time.Time
	Since                time.Time
	Pause                time.Duration
	Out                  outgoing
	In                   incoming
}

func (r *renewal) view() renewalView {
	v := renewalView{Attempt: r.attempt, Waiting: r.hs != nil, Owed: r.owed, Heard: r.heard,
		MadeAt: r.madeAt, ReadAt: r.readAt, Since: r.since, Pause: r.pause, Out: r.out, In: r.in}
	v.In.msg = bytes.Clone(r.in.msg)
	if r.send.slots != nil {
		v.Send = bytes.Clone(r.send.slots.Bytes())
	}
	if r.recv.slots != nil {
		v.Recv = bytes.Clone(r.recv.slots.Bytes())
	}
	return v
}

func (s *Session) view() view {
	v := view{State: s.State(), Epoch: s.Epoch()}
	s.mu.Lock()
	defer s.mu.Unlock()
	v.Established, v.Confirmed, v.Stale = s.established, s.confirmed, s.stale
	v.NeedsRecord, v.HSStored, v.Pending = s.needsRecord, s.offer.done, s.hs != nil
	v.Offer, v.EI = s.offer, bytes.Clone(s.eI)
	v.Offer.recs = slices.Clone(s.offer.recs)
	v.Parts, v.Taken = s.parts, s.taken
	v.Parts.msg = bytes.Clone(s.parts.msg)
	v.Asked, v.Doubted = s.asked, s.doubted
	v.StoredAt, v.Fetches = s.offer.storedAt, s.fetches
	v.HeldUntil, v.Holds = s.heldUntil, s.holds
	v.Accepted, v.SendSID, v.RecvSID = bytes.Clone(s.accepted), bytes.Clone(s.send.sid), bytes.Clone(s.recv.sid)
	if s.send.slots != nil {
		v.SendSlots = bytes.Clone(s.send.slots.Bytes())
	}
	if s.recv.slots != nil {
		v.RecvSlots = bytes.Clone(s.recv.slots.Bytes())
	}
	v.SendReady = s.send.ready
	v.SendN, v.RecvN, v.RecvOpened = s.send.n, s.recv.n, s.recv.opened
	v.SendFrom, v.RecvFrom = s.send.from, s.recv.from
	v.Seen, v.SeenNext = slices.Clone(s.seen.keys), s.seen.next
	v.Born, v.Renew = s.bornAt, s.renew.view()
	return v
}

func viewsEqual(a, b view) bool { return reflect.DeepEqual(a, b) }

// feeds rec to s and requires the refusal want, one more on its counter and
// nothing else changed
func wantRefusedAsIs(t testing.TB, what string, s *Session, rec []byte, want error) {
	t.Helper()
	before, stats := s.view(), s.Stats()
	_, err := s.Receive(rec)
	wantErr(t, what, err, want)
	if after := s.view(); !viewsEqual(after, before) {
		t.Fatalf("%s changed session state", what)
	}
	switch want {
	case ErrBad:
		stats.Bad++
	case ErrCopy:
		stats.Copies++
	case ErrLate:
		stats.Late++
	case ErrWindow:
		stats.Window++
	case ErrReplayedHandshake:
		stats.ReplayedHandshakes++
	}
	if got := s.Stats(); got != stats {
		t.Fatalf("%s: stats %+v, want %+v", what, got, stats)
	}
}

func mustSeal(t testing.TB, s *Session, body string) []byte {
	t.Helper()
	rec, err := s.Seal([]byte(body))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if len(rec) != RecordSize {
		t.Fatalf("record of %d bytes", len(rec))
	}
	return rec
}
