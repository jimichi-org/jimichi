package e2e

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/noise"
)

func permutations(n int) [][]int {
	if n == 0 {
		return [][]int{{}}
	}
	var out [][]int
	for _, p := range permutations(n - 1) {
		for at := 0; at <= len(p); at++ {
			out = append(out, slices.Insert(slices.Clone(p), at, n-1))
		}
	}
	return out
}

func inOrder(recs [][]byte, order []int) [][]byte {
	out := make([][]byte, len(recs))
	for i, k := range order {
		out[i] = recs[k]
	}
	return out
}

// the session depends on neither the order nor the copies of the parts
func TestPartsInAnyOrder(t *testing.T) {
	orders := permutations(partCount)
	if len(orders) != 120 {
		t.Fatalf("%d orders", len(orders))
	}
	p := hybrid(t)
	pr := newPair(t, p, Options{})
	for _, order := range orders {
		ini, resp := newSession(t, p, pr.idI, pr.idR.Card(), Options{}), newSession(t, p, pr.idR, pr.idI.Card(), Options{})
		for _, side := range []struct{ from, to *Session }{{ini, resp}, {resp, ini}} {
			recs := inOrder(message(t, side.from), order)
			for i, rec := range recs {
				want := EventPart
				if i == partCount-1 {
					want = EventSession
				}
				mustReceive(t, side.to, rec, want)
				for _, taken := range recs[:i+1] {
					wantRefusedAsIs(t, "a copy of a part", side.to, taken, ErrCopy)
				}
			}
		}
		mustReceive(t, resp, sealDummy(t, ini), EventDummy)
		if !bytes.Equal(ini.send.sid, resp.recv.sid) {
			t.Fatalf("order %v: two transcripts", order)
		}
		ini.Close()
		resp.Close()
	}
}

// a changed byte anywhere in a part is refused by its tag, whatever is in the
// assembly, and the right part is taken after it
func TestChangedPartsChangeNothing(t *testing.T) {
	pr := newPair(t, hybrid(t), Options{})
	for _, side := range []struct {
		from, to *Session
		track    *trackingProvider
	}{{pr.ini, pr.resp, pr.trackR}, {pr.resp, pr.ini, pr.trackI}} {
		recs := message(t, side.from)
		for i, rec := range recs {
			held := side.track.heldCount()
			for at := range rec {
				bad := bytes.Clone(rec)
				bad[at] ^= 0x01
				wantRefusedAsIs(t, "a changed part", side.to, bad, ErrBad)
			}
			if got := side.track.heldCount(); got != held {
				t.Fatalf("%d buffers after the refusals, %d before", got, held)
			}
			want := EventPart
			if i == partCount-1 {
				want = EventSession
			}
			mustReceive(t, side.to, rec, want)
			if i < partCount-1 {
				other := bytes.Clone(rec)
				other[RecordSize-1] ^= 0x01
				wantRefusedAsIs(t, "another record in the place of a part", side.to, other, ErrBad)
			}
		}
	}
	pr.confirm(t)
}

func TestATagBindsThePairTheKindAndTheKK1(t *testing.T) {
	p := hybrid(t)
	pr := newPair(t, p, Options{})
	deliver(t, pr.resp, storeAll(t, pr.ini))
	old := message(t, pr.resp)
	pr.clock.Add(time.Minute)
	if !pr.ini.Tick() {
		t.Fatal("no new kk1")
	}
	for _, rec := range old {
		wantRefusedAsIs(t, "kk2 to another E_I", pr.ini, rec, ErrBad)
	}

	fresh := message(t, pr.ini)
	for _, rec := range fresh {
		turned := bytes.Clone(rec)
		turned[0] = kindKK2
		wantRefusedAsIs(t, "kk1 as kk2", pr.ini, turned, ErrBad)
		wantRefusedAsIs(t, "kk1 at the initiator", pr.ini, rec, ErrBad)
		wantRefusedAsIs(t, "kk2 at the responder", pr.resp, turned, ErrBad)
		sixth := bytes.Clone(rec)
		sixth[partHeader-1] = partCount
		wantRefusedAsIs(t, "a sixth part", pr.resp, sixth, ErrBad)
	}
	a, b := identities(t, p, p)
	for _, rec := range message(t, newSession(t, p, a, b.Card(), Options{})) {
		wantRefusedAsIs(t, "a part of another pair", pr.resp, rec, ErrBad)
	}
	deliver(t, pr.resp, fresh)
	deliver(t, pr.ini, message(t, pr.resp))
	pr.confirm(t)
}

// whoever holds a card can put records into the queue: they cost one agreement
// and one derivation each and touch neither the assembly nor the KEM
func TestStrangersPartsBetweenTheOwn(t *testing.T) {
	pr := newPair(t, hybrid(t), Options{})
	for _, side := range []struct {
		from, to *Session
		track    *trackingProvider
		kind     byte
	}{{pr.ini, pr.resp, pr.trackR, kindKK1}, {pr.resp, pr.ini, pr.trackI, kindKK2}} {
		recs := message(t, side.from)
		for i, rec := range recs {
			if i == partCount-1 {
				break
			}
			mustReceive(t, side.to, rec, EventPart)
			for n := range 125 {
				foreign := make([]byte, RecordSize)
				if _, err := rand.Read(foreign); err != nil {
					t.Fatal(err)
				}
				foreign[0], foreign[partHeader-1] = side.kind, byte(n%partCount)
				if n%2 == 0 {
					copy(foreign[1:], rec[1:1+partE])
					foreign[partHeader-1] = partCount - 1
				}
				before := side.track.snapshot()
				_, err := side.to.Receive(foreign)
				wantErr(t, "a stranger's part", err, ErrBad)
				after := side.track.snapshot()
				if after["agree"] != before["agree"]+1 || after[purposePartTag] != before[purposePartTag]+1 ||
					after["encapsulate"] != 0 || after["decapsulate"] != 0 || after["dh"] != before["dh"] {
					t.Fatalf("the work for a stranger's part: %v, before %v", after, before)
				}
			}
		}
		mustReceive(t, side.to, recs[partCount-1], EventSession)
	}
	if n := pr.resp.Stats().Bad + pr.ini.Stats().Bad; n != 1000 {
		t.Fatalf("%d records refused, want 1000", n)
	}
	if i, r := pr.trackI.snapshot(), pr.trackR.snapshot(); i["decapsulate"] != 1 || r["encapsulate"] != 1 || i["seed"] != 1 {
		t.Fatalf("KEM calls %v and %v", i, r)
	}
	pr.confirm(t)
}

// the handshake message of s written again with another payload, or with a
// change to its bytes, under tags that hold
func (s *Session) forge(t testing.TB, kind byte, eI, payload []byte, hs *noise.HandshakeState, change func(msg []byte)) [][]byte {
	t.Helper()
	msg, err := hs.WriteMessage(payload)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(msg)
	}
	recs, err := s.cut(kind, eI, msg)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func mustHybrid(t testing.TB, s *Session) *noise.HandshakeState {
	t.Helper()
	hs, err := s.newHybrid()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	return hs
}

// tags of the pair over a kk1 that does not open: the responder keeps what it
// has, and E_I is not spent in the ring
func TestAWholeKK1ThatDoesNotOpen(t *testing.T) {
	spoilt := make([]byte, hybridPayload)
	spoilt[hybridPayload-1] = 1
	for name, tc := range map[string]struct {
		payload []byte
		change  func([]byte)
	}{
		"a payload that is not zero": {spoilt, nil},
		"a changed key box":          {make([]byte, hybridPayload), func(m []byte) { m[partE+7] ^= 1 }},
		"a changed payload box":      {make([]byte, hybridPayload), func(m []byte) { m[messageSize-1] ^= 1 }},
	} {
		pr := newPair(t, hybrid(t), Options{StaleFetches: 1})
		pr.handshake(t)
		pr.confirm(t)
		pr.resp.Fetched()
		before := pr.resp.view()
		err := feed(t, pr.resp, pr.ini.forge(t, kindKK1, nil, tc.payload, mustHybrid(t, pr.ini), tc.change))
		wantErr(t, name, err, ErrBad)
		if after := pr.resp.view(); !viewsEqual(before, after) {
			t.Fatalf("%s changed the session of the responder", name)
		}
		if n := pr.trackR.snapshot()["encapsulate"]; n != 1 {
			t.Fatalf("%s: %d encapsulations", name, n)
		}
		mustReceive(t, pr.resp, mustSeal(t, pr.ini, "still"), EventMessage)
	}
}

type spoiltKEMKey struct{ jcrypto.CryptoProvider }

// the first coefficient of the key becomes 3329, the modulus itself
func (p spoiltKEMKey) GenerateKEM() (*secmem.Buffer, []byte, error) {
	seed, pub, err := p.CryptoProvider.GenerateKEM()
	if err == nil {
		pub[0], pub[1] = 0x01, pub[1]&0xf0|0x0d
	}
	return seed, pub, err
}

func TestAKEMKeyPastTheModulusIsABadRecord(t *testing.T) {
	p := hybrid(t)
	pr := newPair(t, p, Options{})
	bad := newSession(t, spoiltKEMKey{p}, pr.idI, pr.idR.Card(), Options{})
	before := pr.resp.view()
	wantErr(t, "a KEM key past the modulus", feed(t, pr.resp, message(t, bad)), ErrBad)
	after := pr.resp.view()
	if len(after.Seen) != 1 {
		t.Fatal("the ring did not take the E_I of a kk1 that opened")
	}
	before.Seen, before.SeenNext = after.Seen, after.SeenNext
	if !viewsEqual(before, after) {
		t.Fatal("a bad KEM key changed the session")
	}
	wantHeld(t, "responder after a bad KEM key", pr.trackR, 1)
	pr.handshake(t)
	pr.confirm(t)
}

// the seed serves one attempt: a whole kk2 that does not open costs the
// initiator its handshake, and a new one stands at once
func TestAWholeKK2ThatDoesNotOpenStartsOver(t *testing.T) {
	spoilt := make([]byte, hybridPayload)
	spoilt[0] = 1
	for name, tc := range map[string]struct {
		payload []byte
		change  func([]byte)
	}{
		"a payload that is not zero": {spoilt, nil},
		"a changed ciphertext box":   {make([]byte, hybridPayload), func(m []byte) { m[partE] ^= 1 }},
		"a changed payload box":      {make([]byte, hybridPayload), func(m []byte) { m[messageSize-1] ^= 1 }},
	} {
		pr := newPair(t, hybrid(t), Options{})
		kk1 := storeAll(t, pr.ini)
		var msg []byte
		msg = append(msg, kk1[0][1:1+partE]...)
		for _, rec := range kk1 {
			msg = append(msg, rec[partHeader:RecordSize-partTagSize]...)
		}
		hs := mustHybrid(t, pr.resp)
		if _, err := hs.ReadMessage(msg); err != nil {
			t.Fatal(err)
		}
		old := append(pr.trackI.live("seed"), pr.trackI.live("ephemeral")[1])
		wantErr(t, name, feed(t, pr.ini, pr.resp.forge(t, kindKK2, msg[:partE], tc.payload, hs, tc.change)), ErrBad)
		if pr.ini.Epoch() != 1 || pr.ini.State() != StateHandshaking || !pr.ini.Offers(nil) || pr.ini.Offers(kk1[0]) {
			t.Fatalf("%s: no fresh kk1", name)
		}
		for _, b := range old {
			if b.Bytes() != nil {
				t.Fatalf("%s: a key of the old kk1 is still held", name)
			}
		}
		wantHeld(t, "initiator started over", pr.trackI, pr.ini.waitingBuffers())
		if pr.ini.parts.e != nil {
			t.Fatalf("%s: the assembly outlived its message", name)
		}
		pr.handshake(t)
		pr.confirm(t)
	}
}

// fails the nth call from now of the operations a handshake makes
type failingNth struct {
	jcrypto.CryptoProvider
	left int
}

func (p *failingNth) fail() bool {
	if p.left == 0 {
		return false
	}
	p.left--
	return p.left == 0
}

func (p *failingNth) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	if p.fail() {
		return nil, nil, errInjected
	}
	return p.CryptoProvider.GenerateEphemeral()
}

func (p *failingNth) Agree(priv *secmem.Buffer, pub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	if p.fail() {
		return nil, errInjected
	}
	return p.CryptoProvider.Agree(priv, pub, ctx)
}

func (p *failingNth) MixKey(chain, secret *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, error) {
	if p.fail() {
		return nil, errInjected
	}
	return p.CryptoProvider.MixKey(chain, secret, ctx)
}

func (p *failingNth) DeriveKey(k *secmem.Buffer, purpose string, ctx jcrypto.Context, size int) (*secmem.Buffer, error) {
	if p.fail() {
		return nil, errInjected
	}
	return p.CryptoProvider.DeriveKey(k, purpose, ctx, size)
}

func (p *failingNth) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	if p.fail() {
		return nil, errInjected
	}
	return p.CryptoProvider.NoiseDH(priv, pub)
}

func (p *failingNth) NoiseKDF2(chain, secret *secmem.Buffer) (*secmem.Buffer, *secmem.Buffer, error) {
	if p.fail() {
		return nil, nil, errInjected
	}
	return p.CryptoProvider.NoiseKDF2(chain, secret)
}

func (p *failingNth) NewAEAD(k *secmem.Buffer) (jcrypto.AEAD, error) {
	if p.fail() {
		return nil, errInjected
	}
	return p.CryptoProvider.NewAEAD(k)
}

func (p *failingNth) GenerateKEM() (*secmem.Buffer, []byte, error) {
	if p.fail() {
		return nil, nil, errInjected
	}
	return p.CryptoProvider.GenerateKEM()
}

func (p *failingNth) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	if p.fail() {
		return nil, nil, errInjected
	}
	return p.CryptoProvider.Encapsulate(pub)
}

func (p *failingNth) Decapsulate(priv *secmem.Buffer, ct []byte) (*secmem.Buffer, error) {
	if p.fail() {
		return nil, errInjected
	}
	return p.CryptoProvider.Decapsulate(priv, ct)
}

// the last part of a message with every call to the provider failed in turn: an
// own failure is never a bad record. The first two calls check the tag and leave
// the assembly; after them the assembly is gone, the responder keeps the session
// it had, and the initiator stands with a fresh kk1
func TestEveryOwnFailureAtTheLastPart(t *testing.T) {
	const tagCalls = 2
	for _, role := range []Role{RoleResponder, RoleInitiator} {
		failed := 0
		for nth := 1; ; nth++ {
			fp := &failingNth{CryptoProvider: hybrid(t)}
			pr := newPair(t, fp, Options{StaleFetches: 1})
			pr.handshake(t)
			pr.confirm(t)
			pr.resp.Fetched()
			pr.ini.Fetched()
			if !pr.ini.Tick() {
				t.Fatal("no restart of a stale initiator")
			}
			to, tp, recs := pr.resp, pr.trackR, storeAll(t, pr.ini)
			if role == RoleInitiator {
				deliver(t, pr.resp, recs)
				to, tp, recs = pr.ini, pr.trackI, message(t, pr.resp)
			}
			for _, rec := range recs[:partCount-1] {
				mustReceive(t, to, rec, EventPart)
			}
			before, epoch, held := to.view(), to.Epoch(), tp.heldCount()
			fp.left = nth
			_, err := to.Receive(recs[partCount-1])
			spent := fp.left == 0
			fp.left = 0
			if !spent {
				if err != nil {
					t.Fatalf("%v: no call failed, yet %v", role, err)
				}
				break
			}
			failed++
			if !errors.Is(err, errInjected) || errors.Is(err, ErrBad) || to.Stats().Bad != 0 {
				t.Fatalf("%v, call %d: %v, %d bad records", role, nth, err, to.Stats().Bad)
			}
			if tp.heldCount() != held {
				t.Fatalf("%v, call %d: %d buffers, %d before", role, nth, tp.heldCount(), held)
			}
			after := to.view()
			switch {
			case nth <= tagCalls:
				if !viewsEqual(before, after) {
					t.Fatalf("%v, call %d: a failure at the tag changed the session", role, nth)
				}
				mustReceive(t, to, recs[partCount-1], EventSession)
				continue
			case after.Parts.e != nil:
				t.Fatalf("%v, call %d: the assembly is still there", role, nth)
			case role == RoleResponder:
				before.Parts, before.Seen, before.SeenNext = after.Parts, after.Seen, after.SeenNext
				if !viewsEqual(before, after) {
					t.Fatalf("call %d changed the session of the responder", nth)
				}
				mustReceive(t, to, sealOverRecv(t, to), EventMessage)
			default:
				if to.Epoch() != epoch+1 || to.State() != StateHandshaking || !to.Offers(nil) || to.Offers(recs[0]) {
					t.Fatalf("call %d: the initiator has no fresh kk1", nth)
				}
			}
		}
		// kk2 at the initiator: the tag, ee and se with a KDF each, two boxes, the
		// decapsulation with its KDF and Split. kk1 at the responder: the tag, four
		// agreements with a KDF each, four boxes, an ephemeral key, the
		// encapsulation with its KDF, six calls for the tags of kk2 and Split
		if want := map[Role]int{RoleInitiator: 11, RoleResponder: 24}[role]; failed != want {
			t.Fatalf("%v: %d calls failed, want %d", role, failed, want)
		}
	}
}

// a record the session of s still opens, sealed from its own receiving tree: the
// peer in these tests has dropped its half
func sealOverRecv(t testing.TB, s *Session) []byte {
	t.Helper()
	slots, err := s.recv.slots.Clone()
	if err != nil {
		t.Fatal(err)
	}
	twin := &Session{p: s.p, role: RoleInitiator, established: true, nonce: s.nonce, send: chain{dir: s.recv.dir, sid: s.recv.sid, slots: slots, from: s.recv.from, n: s.recv.n}}
	defer twin.send.release()
	return mustSeal(t, twin, "the session it had")
}

// a full key memory at the check of a tag is no fault of the part: it is taken
// when it comes again
func TestNoMemoryForATag(t *testing.T) {
	pr := newPair(t, hybrid(t), Options{})
	for _, rec := range message(t, pr.ini)[:partCount-1] {
		before, held := pr.resp.view(), pr.trackR.heldCount()
		pr.buffers.refuse(1)
		_, err := pr.resp.Receive(rec)
		wantErr(t, "a part without memory", err, errInjected)
		if !viewsEqual(before, pr.resp.view()) || pr.trackR.heldCount() != held || pr.resp.Stats().Bad != 0 {
			t.Fatal("a part without memory changed the session")
		}
		mustReceive(t, pr.resp, rec, EventPart)
	}
}

// a start that fails leaves nothing behind, and Tick tries again
func TestAFailedRestartIsTriedAgain(t *testing.T) {
	for nth := 1; ; nth++ {
		fp := &failingNth{CryptoProvider: hybrid(t)}
		pr := newPair(t, fp, Options{})
		storeAll(t, pr.ini)
		pr.clock.Add(time.Minute)
		fp.left = nth
		if !pr.ini.Tick() {
			t.Fatal("no restart")
		}
		if fp.left != 0 {
			if nth < 12 {
				t.Fatalf("a kk1 in %d calls", nth-1)
			}
			break
		}
		if pr.ini.Offers(nil) {
			t.Fatalf("call %d failed, yet a kk1 is offered", nth)
		}
		wantHeld(t, "initiator without a kk1", pr.trackI, 1)
		pr.ini.Tick()
		pr.handshake(t)
		pr.confirm(t)
	}
}

func (p *trackingProvider) kemCalls() int {
	c := p.snapshot()
	return c["seed"] + c["encapsulate"] + c["decapsulate"]
}

// a whole old kk1: a copy while its session stands, a session never confirmed
// after the responder restarted, a refusal under a live session. Only the second
// one runs the KEM
func TestAKK1PlayedAgain(t *testing.T) {
	p := hybrid(t)
	pr := newPair(t, p, Options{})
	first := storeAll(t, pr.ini)
	deliver(t, pr.resp, first)
	before := pr.trackR.snapshot()
	for _, rec := range first {
		wantRefusedAsIs(t, "a copy of the taken kk1", pr.resp, rec, ErrCopy)
	}
	if after := pr.trackR.snapshot(); after["agree"] != before["agree"] || after["encapsulate"] != before["encapsulate"] {
		t.Fatal("a copy cost an agreement or the KEM")
	}
	deliver(t, pr.ini, message(t, pr.resp))
	pr.confirm(t)

	restarted := newSession(t, p, pr.idR, pr.idI.Card(), Options{})
	deliver(t, restarted, first)
	for range 3 {
		sealDummy(t, restarted)
	}
	if restarted.State() != StateEstablished || restarted.CanSealReal() {
		t.Fatal("an old kk1 gave a session that seals messages")
	}

	kems := pr.trackR.kemCalls()
	fresh := message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{}))
	wantErr(t, "a fresh kk1 to a live session", feed(t, pr.resp, fresh), ErrRefusedHandshake)
	if pr.trackR.kemCalls() != kems {
		t.Fatal("a refused kk1 ran the KEM")
	}
	mustReceive(t, pr.resp, mustSeal(t, pr.ini, "live"), EventMessage)
}

// a kk1 that a newer one pushed out of the session but not out of the ring is
// refused at its first part, before any work with a key
func TestAKK1InTheRingIsRefusedAtItsFirstPart(t *testing.T) {
	p := hybrid(t)
	pr := newPair(t, p, Options{})
	old := message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{}))
	deliver(t, pr.resp, old)
	deliver(t, pr.resp, message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{})))
	before := pr.trackR.snapshot()
	for _, rec := range old {
		wantRefusedAsIs(t, "a part of a kk1 in the ring", pr.resp, rec, ErrReplayedHandshake)
	}
	after := pr.trackR.snapshot()
	delete(before, "hash")
	delete(after, "hash")
	if !maps.Equal(before, after) || pr.resp.parts.e != nil {
		t.Fatalf("a replay cost %v, before %v", after, before)
	}
}

// under the E of the taken message only its five records are copies
func TestOnlyTheTakenRecordsAreCopies(t *testing.T) {
	pr := newPair(t, hybrid(t), Options{})
	kk1 := storeAll(t, pr.ini)
	deliver(t, pr.resp, kk1)
	kk2 := storeAll(t, pr.resp)
	deliver(t, pr.ini, kk2)
	for _, side := range []struct {
		s     *Session
		track *trackingProvider
		recs  [][]byte
	}{{pr.resp, pr.trackR, kk1}, {pr.ini, pr.trackI, kk2}} {
		agreed := side.track.snapshot()["agree"]
		for i, rec := range side.recs {
			for _, at := range []int{partHeader, RecordSize - 1} {
				bad := bytes.Clone(rec)
				bad[at] ^= 1
				wantRefusedAsIs(t, "a changed record under the taken E", side.s, bad, ErrBad)
			}
			moved := bytes.Clone(rec)
			moved[partHeader-1] = byte((i + 1) % partCount)
			wantRefusedAsIs(t, "a taken record in another place", side.s, moved, ErrBad)
			wantRefusedAsIs(t, "a copy", side.s, rec, ErrCopy)
		}
		if got := side.track.snapshot()["agree"]; got != agreed {
			t.Fatalf("%v: %d agreements for records under the taken E", side.s.Role(), got-agreed)
		}
	}
}

// the check of a tag leaves the record as it was, with zeroing and without: the
// record is compared again when a copy comes
func TestTheTagCheckLeavesTheRecord(t *testing.T) {
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	for _, zero := range []bool{true, false} {
		policy := before
		policy.Zero = zero
		if err := secmem.SetPolicy(policy); err != nil {
			t.Fatal(err)
		}
		pr := newPair(t, hybrid(t), Options{})
		rec := message(t, pr.ini)[0]
		bad := bytes.Clone(rec)
		bad[RecordSize-1] ^= 1
		for _, tc := range []struct {
			rec  []byte
			want error
		}{{bad, ErrBad}, {rec, nil}, {rec, ErrCopy}} {
			kept := bytes.Clone(tc.rec)
			if _, err := pr.resp.Receive(tc.rec); !errors.Is(err, tc.want) {
				t.Fatalf("zeroing %v: %v, want %v", zero, err, tc.want)
			}
			if !bytes.Equal(kept, tc.rec) {
				t.Fatalf("zeroing %v: the check changed the record", zero)
			}
		}
	}
}

// parts of an earlier kk1 give way to a new one, and never the other way round
// within one message
func TestAnotherEStartsTheAssemblyOver(t *testing.T) {
	p := hybrid(t)
	pr := newPair(t, p, Options{})
	old := message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{}))
	for _, rec := range old[:partCount-1] {
		mustReceive(t, pr.resp, rec, EventPart)
	}
	fresh := message(t, pr.ini)
	mustReceive(t, pr.resp, fresh[0], EventPart)
	mustReceive(t, pr.resp, old[partCount-1], EventPart)
	if pr.resp.State() != StateHandshaking {
		t.Fatal("a session from parts of two messages")
	}
	deliver(t, pr.resp, fresh)
	deliver(t, pr.ini, message(t, pr.resp))
	pr.confirm(t)
}

// a restart keeps nothing of the kk2 that was coming in or had been taken: its
// parts are bad records and no copies, whether the new kk1 was written or not
func TestARestartForgetsTheAssembly(t *testing.T) {
	for _, taken := range []bool{false, true} {
		fp := &failingNth{CryptoProvider: hybrid(t)}
		pr := newPair(t, fp, Options{StaleFetches: 1})
		deliver(t, pr.resp, storeAll(t, pr.ini))
		kk2 := message(t, pr.resp)
		if taken {
			deliver(t, pr.ini, kk2)
			pr.ini.Fetched()
		} else {
			for _, rec := range kk2[:3] {
				mustReceive(t, pr.ini, rec, EventPart)
			}
			pr.clock.Add(DefaultHandshakeTimeout)
		}
		wantRefusedAsIs(t, "a part that came before", pr.ini, kk2[0], ErrCopy)
		forgotten := func(what string) {
			t.Helper()
			if pr.ini.parts.e != nil || pr.ini.parts.msg != nil || pr.ini.taken.e != nil {
				t.Fatalf("taken %v, %s: the parts of the old kk2 are still held", taken, what)
			}
			wantRefusedAsIs(t, what, pr.ini, kk2[0], ErrBad)
		}
		fp.left = 1
		if !pr.ini.Tick() || pr.ini.Offers(nil) || pr.ini.eI != nil {
			t.Fatalf("taken %v: the old E_I outlived a restart without a kk1", taken)
		}
		forgotten("after a failed restart")
		pr.ini.Tick()
		if !pr.ini.Offers(nil) {
			t.Fatalf("taken %v: no fresh kk1", taken)
		}
		forgotten("under the fresh kk1")
		pr.handshake(t)
		pr.confirm(t)
	}
}

// a part does not show the peer alive and a set without its last one changes no
// session, however often it comes
func TestPartsDoNotFreshenASession(t *testing.T) {
	p := hybrid(t)
	pr := newPair(t, p, Options{StaleFetches: 3})
	pr.handshake(t)
	pr.confirm(t)
	for range 2 {
		pr.resp.Fetched()
	}
	recs := message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{}))
	for _, rec := range recs[:partCount-1] {
		mustReceive(t, pr.resp, rec, EventPart)
	}
	if pr.resp.State() != StateConfirmed {
		t.Fatalf("responder %v", pr.resp.State())
	}
	pr.resp.Fetched()
	if pr.resp.State() != StateStale {
		t.Fatal("parts put the staleness off")
	}
	// the set was collected under a live session and completes under a stale one
	mustReceive(t, pr.resp, recs[partCount-1], EventSession)
}

// neither the KEM key nor the ciphertext shows in a record: an ek in the clear
// would be told from random bytes
func TestNoKEMValueInTheClear(t *testing.T) {
	kem := loadKEM(t)
	ini, resp := hybridSession(t, kem, true), hybridSession(t, kem, false)
	kk1 := storeAll(t, ini.s)
	deliver(t, resp.s, kk1)
	kk2 := storeAll(t, resp.s)
	windows := map[string]bool{}
	for _, v := range []string{kem.EK, kem.CT} {
		b := unhexT(t, v)
		for i := range len(b) - 31 {
			windows[string(b[i:i+32])] = true
		}
	}
	for _, rec := range slices.Concat(kk1, kk2) {
		if len(rec) != RecordSize {
			t.Fatalf("a record of %d bytes", len(rec))
		}
		for i := range len(rec) - 31 {
			if windows[string(rec[i:i+32])] {
				t.Fatal("a KEM value in the clear")
			}
		}
	}
	if len(kk1) != 5 || len(kk2) != 5 {
		t.Fatalf("%d and %d records", len(kk1), len(kk2))
	}
}

// buffers of one side at the peak of a handshake, and the calls it costs; the
// limit on locked memory of a client counts with the peak
func TestTheCostOfAHybridHandshake(t *testing.T) {
	pr := newPair(t, hybrid(t), Options{})
	// the identity key is in every count and in none of the peaks below
	if got := pr.trackI.heldCount() - 1; got != 4 {
		t.Fatalf("%d buffers while kk2 is awaited, want 4", got)
	}
	base := map[*trackingProvider]map[string]int{}
	for _, tp := range []*trackingProvider{pr.trackI, pr.trackR} {
		tp.peak, base[tp] = 0, tp.snapshot()
	}
	pr.clock.Add(DefaultHandshakeTimeout)
	storeAll(t, pr.ini)
	pr.clock.Add(DefaultHandshakeTimeout)
	pr.ini.Tick()
	pr.handshake(t)
	if i, r := pr.trackI.peak-1, pr.trackR.peak-1; i != 9 || r != 8 {
		t.Fatalf("peaks of %d and %d buffers, want 9 and 8", i, r)
	}
	pr.confirm(t)
	pr.wantTrees(t, "two live sessions", 2)
	wantHeld(t, "a live initiator", pr.trackI, 1)
	wantHeld(t, "a live responder", pr.trackR, 1)

	for _, side := range []struct {
		tp  *trackingProvider
		kem map[string]int
	}{
		{pr.trackI, map[string]int{"seed": 1, "decapsulate": 1, "encapsulate": 0}},
		{pr.trackR, map[string]int{"seed": 0, "decapsulate": 0, "encapsulate": 1}},
	} {
		calls := side.tp.snapshot()
		want := map[string]int{"ephemeral": 1, "dh": 4, "kdf2": 6, "agree": 6, purposePartTag: 10}
		maps.Copy(want, side.kem)
		for what, n := range want {
			if got := calls[what] - base[side.tp][what]; got != n {
				t.Errorf("%s: %d calls, want %d", what, got, n)
			}
		}
	}
}

// nothing is negotiated: a pair whose cards differ in the KEM never gets as far
// as a record, and a KEM is asked for only where the suite has one
func TestNoWayBackToTheClassicalHandshake(t *testing.T) {
	p := hybrid(t)
	with := newIdentity(t, p)
	without, err := NewIdentity(p, noise.KEMNone, testMailbox, randomQueue(t))
	if err != nil {
		t.Fatal(err)
	}
	defer without.Close()
	for _, pair := range [][2]*Identity{{with, without}, {without, with}} {
		s, err := NewSession(p, pair[0], pair[1].Card(), Options{})
		if s != nil || !errors.Is(err, ErrCardKEM) || !errors.Is(err, ErrCard) {
			t.Fatalf("cards of two KEMs: %v", err)
		}
	}

	gost, err := suite.New(jcrypto.SuiteGOST)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewIdentity(gost, noise.KEMMLKEM1024, testMailbox, randomQueue(t)); !errors.Is(err, jcrypto.ErrNoKEM) {
		t.Fatalf("a KEM on GOST: %v", err)
	}
	for _, q := range []jcrypto.CryptoProvider{p, gost} {
		if _, err := NewIdentity(q, noise.KEMDefault, testMailbox, randomQueue(t)); !errors.Is(err, ErrCard) {
			t.Fatalf("an unresolved KEM: %v", err)
		}
	}
	// a provider that lost its KEM does not fall back in either role: a responder
	// would find out no sooner than at the first kk1
	idI, idR := identities(t, p, p)
	for _, pair := range [][2]*Identity{{idI, idR}, {idR, idI}} {
		if _, err := NewSession(withoutKEM{p}, pair[0], pair[1].Card(), Options{}); !errors.Is(err, jcrypto.ErrNoKEM) {
			t.Fatalf("a session without the KEM of its card: %v", err)
		}
	}
	onlyAgree, err := NewIdentityFrom(p, struct{ noise.Static }{with.Static()}, with.Card())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSession(p, onlyAgree, newIdentity(t, p).Card(), Options{}); err == nil {
		t.Fatal("a hybrid session over a key without the raw agreement")
	}
}

func TestCardWithAKEM(t *testing.T) {
	c := newIdentity(t, hybrid(t)).Card()
	raw := c.Bytes()
	if len(raw) != 90 || !bytes.Equal(raw[:4], []byte{2, 2, 1, 38}) || len(c.String()) != 127 {
		t.Fatalf("card %x of %d characters", raw, len(c.String()))
	}
	edit := func(f func(b []byte)) []byte { b := bytes.Clone(raw); f(b); return b }
	for name, b := range map[string][]byte{
		"a trailing byte":           append(bytes.Clone(raw), 0),
		"one byte short":            raw[:len(raw)-1],
		"only the header":           raw[:4],
		"three bytes":               raw[:3],
		"version 0":                 edit(func(b []byte) { b[0] = 0 }),
		"version 1":                 edit(func(b []byte) { b[0] = 1 }),
		"version 3":                 edit(func(b []byte) { b[0] = 3 }),
		"GOST":                      edit(func(b []byte) { b[1] = byte(jcrypto.SuiteGOST) }),
		"KEM 0":                     edit(func(b []byte) { b[2] = 0 }),
		"KEM 2":                     edit(func(b []byte) { b[2] = 2 }),
		"address length off by one": edit(func(b []byte) { b[3]++ }),
	} {
		if _, err := DecodeCard(b); !errors.Is(err, ErrCard) {
			t.Errorf("DecodeCard(%s): %v, want ErrCard", name, err)
		}
	}
	gost, err := suite.New(jcrypto.SuiteGOST)
	if err != nil {
		t.Fatal(err)
	}
	whole := newIdentity(t, gost).Card()
	whole.KEM = KEMMLKEM1024
	if _, err := DecodeCard(whole.Bytes()); !errors.Is(err, ErrCard) || whole.valid() {
		t.Errorf("a GOST card of the right length with a KEM: %v", err)
	}
	undecided := c
	undecided.KEM = noise.KEMDefault
	if _, err := DecodeCard(undecided.Bytes()); !errors.Is(err, ErrCard) || undecided.valid() {
		t.Error("a card without a choice of the KEM decodes")
	}
}

// one round of five in turn; an 01 takes a record out, and the set is stored
// when the five 01 lie within one timeout
func TestTheTurnOfTheOffer(t *testing.T) {
	var recs [][]byte
	for i := range byte(partCount) {
		recs = append(recs, []byte{i})
	}
	now := newClock().Now()
	const within = time.Minute
	next := func(o *offer) int {
		rec, ok := o.take()
		if !ok {
			return -1
		}
		return int(rec[0])
	}
	take := func(o *offer, n int) (got []int) {
		for range n {
			got = append(got, next(o))
		}
		return got
	}

	o := newOffer(recs...)
	if got := take(&o, 7); !slices.Equal(got, []int{0, 1, 2, 3, 4, 0, 1}) {
		t.Fatalf("turn %v", got)
	}
	o.store(recs[2], now, within)
	o.store(recs[4], now, within)
	o.store([]byte{9}, now, within)
	if got := take(&o, 5); !slices.Equal(got, []int{3, 0, 1, 3, 0}) {
		t.Fatalf("turn %v with 2 and 4 stored", got)
	}
	if o.find(recs[2]) >= 0 || o.find(recs[3]) < 0 || o.find(nil) < 0 {
		t.Fatal("the offer does not know what it offers")
	}
	// 2 and 4 were stored a timeout before 0, so they go out again
	o.store(recs[0], now.Add(within), within)
	if got := take(&o, 5); !slices.Equal(got, []int{1, 2, 3, 4, 1}) {
		t.Fatalf("turn %v after the timeout", got)
	}
	for _, i := range []int{1, 2, 3} {
		o.store(recs[i], now.Add(within+time.Second), within)
	}
	if o.done || next(&o) != 4 {
		t.Fatal("the set is stored without its last record")
	}
	last := now.Add(2*within - time.Nanosecond)
	o.store(recs[4], last, within)
	if !o.done || !o.storedAt.Equal(last) || next(&o) != -1 || o.find(nil) >= 0 || o.find(recs[4]) >= 0 {
		t.Fatalf("done %v at %v", o.done, o.storedAt)
	}

	one := newOffer(recs[0])
	one.store(recs[0], now, within)
	if !one.done || next(&one) != -1 {
		t.Fatal("a single record is stored by its 01")
	}
}

// the wait for kk2 starts with the last 01 and not with the first
func TestTheWaitForKK2StartsWithTheWholeSet(t *testing.T) {
	pr := newPair(t, hybrid(t), Options{})
	recs := message(t, pr.ini)
	for i, rec := range recs {
		pr.clock.Add(10 * time.Second)
		pr.ini.Stored(rec)
		if pr.ini.Offers(rec) || pr.ini.Offers(nil) != (i < partCount-1) {
			t.Fatalf("part %d: offers are wrong", i)
		}
	}
	pr.clock.Add(DefaultHandshakeTimeout - time.Second)
	if pr.ini.Tick() {
		t.Fatal("the wait started before the set was stored")
	}
	pr.clock.Add(time.Second)
	if !pr.ini.Tick() {
		t.Fatal("no restart at the timeout")
	}
}

// a confirmed responder with an initiator that answers it, and the first four parts
// of kk1s that never come whole
func withheld(t *testing.T, count int) (pr *pair, sets [][][]byte) {
	t.Helper()
	p := hybrid(t)
	pr = newPair(t, p, Options{})
	pr.handshake(t)
	pr.confirm(t)
	for range count {
		sets = append(sets, message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{}))[:partCount-1])
	}
	return pr, sets
}

// hands the part out as a mailbox does: the reply with it is a fetch
func (pr *pair) part(t *testing.T, rec []byte) {
	t.Helper()
	mustReceive(t, pr.resp, rec, EventPart)
	pr.resp.Fetched()
}

// the fetches until a message may go
func (pr *pair) heldFor() int {
	for n := 0; ; n++ {
		if pr.resp.CanSealReal() {
			return n
		}
		pr.resp.Fetched()
	}
}

// the parts of an honest kk1 come as slowly as the initiator puts them: each one
// starts the 32 fetches again
func TestEveryPartHoldsTheMessages(t *testing.T) {
	pr, sets := withheld(t, 1)
	for i, rec := range sets[0] {
		pr.part(t, rec)
		if i == partCount-2 {
			break
		}
		for range partFetches - 1 {
			pr.resp.Fetched()
		}
		if pr.resp.CanSealReal() {
			t.Fatalf("part %d: a message before 32 fetches", i)
		}
	}
	if got := pr.heldFor(); got != 32 {
		t.Fatalf("%d fetches after the last part, want 32", got)
	}
}

// the initiator puts nothing under the old session behind its kk1, so its record
// shows a part to be a replay
func TestARecordEndsTheHoldOfAPart(t *testing.T) {
	pr, sets := withheld(t, 4)
	for i, set := range sets {
		pr.part(t, set[0])
		if got, want := !pr.resp.CanSealReal(), i < 3; got != want {
			t.Fatalf("kk1 %d: held %v, want %v", i+1, got, want)
		}
		mustReceive(t, pr.resp, sealDummy(t, pr.ini), EventDummy)
		if !pr.resp.CanSealReal() {
			t.Fatalf("kk1 %d: held after a record of the initiator", i+1)
		}
	}
}

// parts of two kk1s in turn replace each other and are never copies. By hand: the
// three holds of the epoch go to the first three parts, one every 20 fetches, so the
// last ends 32 fetches after the part of fetch 40
func TestPartsInTurnDoNotHoldForever(t *testing.T) {
	pr, sets := withheld(t, 2)
	free := 0
	for n := range 400 {
		if n%20 == 0 {
			pr.part(t, sets[n/20%2][n/40%2])
		} else {
			pr.resp.Fetched()
		}
		if pr.resp.CanSealReal() {
			free = n
			break
		}
	}
	if free != 72 {
		t.Fatalf("a message may go after fetch %d, want 72", free)
	}
}

// the fetches of a hold belong to the session it began in: the next one counts its own
// from zero and starts free
func TestTheHoldOfAPartEndsWithItsSession(t *testing.T) {
	p := hybrid(t)
	pr := newPair(t, p, Options{StaleFetches: 5})
	pr.handshake(t)
	pr.confirm(t)
	pr.part(t, message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{}))[0])
	for range 4 {
		pr.resp.Fetched()
	}
	if pr.resp.State() != StateStale || !pr.resp.Held() {
		t.Fatalf("a session gone %v holds the messages: %v", pr.resp.State(), pr.resp.Held())
	}
	deliver(t, pr.resp, message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{})))
	if pr.resp.State() != StateEstablished || pr.resp.Held() {
		t.Fatalf("the next session, %v, holds the messages: %v", pr.resp.State(), pr.resp.Held())
	}
}

// a session gone stale takes the next whole kk1, so a part of one holds its copies for
// as long as the rest takes, whether the part came before or after and whether the
// session was confirmed or not
func TestAPartHoldsAStaleSession(t *testing.T) {
	p := hybrid(t)
	for _, confirmed := range []bool{true, false} {
		for _, before := range []bool{true, false} {
			t.Run(fmt.Sprintf("confirmed %v/before %v", confirmed, before), func(t *testing.T) {
				pr := newPair(t, p, Options{StaleFetches: 50})
				pr.handshake(t)
				if confirmed {
					pr.confirm(t)
				}
				kk1 := message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{}))
				if before {
					pr.part(t, kk1[0])
				}
				for pr.resp.State() != StateStale {
					pr.resp.Fetched()
				}
				if pr.resp.Held() != before {
					t.Fatalf("gone stale: held %v, want %v", !before, before)
				}
				if !before {
					pr.part(t, kk1[0])
				}
				for range 2 * partFetches {
					pr.resp.Fetched()
				}
				if !pr.resp.Held() {
					t.Fatal("free before the kk1 is whole")
				}
				mustReceive(t, pr.resp, sealDummy(t, pr.ini), EventDummy)
				if pr.resp.Held() {
					t.Fatal("held after a record of the initiator")
				}
				for pr.resp.State() != StateStale {
					pr.resp.Fetched()
				}
				deliver(t, pr.resp, kk1[1:])
				if pr.resp.State() != StateEstablished || pr.resp.Held() {
					t.Fatalf("the next session, %v, holds the messages: %v", pr.resp.State(), pr.resp.Held())
				}
			})
		}
	}
}

// a kk1 whose parts hold the messages is one hold when it comes whole
func TestAWholeKK1IsOneHold(t *testing.T) {
	p := hybrid(t)
	pr, _ := withheld(t, 0)
	for i := range 3 {
		kk1 := message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{}))
		wantErr(t, "a fresh kk1", feed(t, pr.resp, kk1), ErrRefusedHandshake)
		if got := pr.resp.view(); got.Holds != i+1 || !got.Doubted {
			t.Fatalf("kk1 %d: %d holds, doubted %v", i+1, got.Holds, got.Doubted)
		}
		mustReceive(t, pr.resp, sealDummy(t, pr.ini), EventDummy)
	}
}
