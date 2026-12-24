package e2e

import (
	"bytes"
	"errors"
	"maps"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/noise"
)

func TestRolesFollowTheKeyOrder(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		if pr.ini.Role() != RoleInitiator || pr.resp.Role() != RoleResponder {
			t.Fatalf("roles %v and %v", pr.ini.Role(), pr.resp.Role())
		}
		if _, ok := pr.resp.Handshake(); ok {
			t.Fatal("the responder offers a record before kk1")
		}
		if pr.ini.State() != StateHandshaking || pr.resp.State() != StateHandshaking {
			t.Fatal("a session before the handshake")
		}
		pr.handshake(t)
		if pr.ini.State() != StateEstablished || pr.resp.State() != StateEstablished {
			t.Fatalf("states %v and %v after the handshake", pr.ini.State(), pr.resp.State())
		}
		if pr.ini.Epoch() != 0 || pr.resp.Epoch() != 1 {
			t.Fatalf("epochs %d and %d", pr.ini.Epoch(), pr.resp.Epoch())
		}
	})
}

func TestNewSessionRefusals(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		id, peer := newIdentity(t, p), newIdentity(t, p)
		if _, err := NewSession(p, id, id.Card(), Options{}); !errors.Is(err, ErrSelf) {
			t.Fatalf("own card as the contact: %v, want ErrSelf", err)
		}
		sameQueue := peer.Card()
		sameQueue.Queue = id.Card().Queue
		if _, err := NewSession(p, id, sameQueue, Options{}); !errors.Is(err, ErrSelf) {
			t.Fatalf("contact on the own queue: %v, want ErrSelf", err)
		}
		zeroKey := peer.Card()
		zeroKey.Static = make([]byte, len(zeroKey.Static))
		if _, err := NewSession(p, id, zeroKey, Options{}); !errors.Is(err, ErrCard) {
			t.Fatalf("a key the agreement refuses: %v, want ErrCard", err)
		}
		badCard := peer.Card()
		badCard.Mailbox = "relay-5"
		if _, err := NewSession(p, id, badCard, Options{}); !errors.Is(err, ErrCard) {
			t.Fatalf("an invalid card: %v, want ErrCard", err)
		}
		foreign := peer.Card()
		foreign.Suite = otherSuiteOf(p)
		if _, err := NewSession(p, id, foreign, Options{}); !errors.Is(err, ErrCard) {
			t.Fatalf("a card of another suite: %v, want ErrCard", err)
		}
	})
}

func TestHandshakeRecordUntilStored(t *testing.T) {
	eachClassical(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		kk1 := mustHandshake(t, pr.ini)
		if len(kk1) != RecordSize || kk1[0] != kindKK1 {
			t.Fatalf("kk1 of %d bytes, kind %d", len(kk1), kk1[0])
		}
		if again := mustHandshake(t, pr.ini); !bytes.Equal(again, kk1) {
			t.Fatal("the stuck kk1 changed between two ticks")
		}
		other := bytes.Clone(kk1)
		other[100] ^= 1
		pr.ini.Stored(other)
		if _, ok := pr.ini.Handshake(); !ok || !pr.ini.Offers(nil) || !pr.ini.Offers(kk1) {
			t.Fatal("Stored of another record took kk1 off")
		}
		if pr.ini.Offers(other) || pr.resp.Offers(nil) {
			t.Fatal("a record nobody offers counts as offered")
		}
		pr.ini.Stored(kk1)
		if _, ok := pr.ini.Handshake(); ok || pr.ini.Offers(nil) || pr.ini.Offers(kk1) {
			t.Fatal("kk1 offered after it was stored")
		}
		mustReceive(t, pr.resp, kk1, EventSession)
		kk2 := mustHandshake(t, pr.resp)
		if len(kk2) != RecordSize || kk2[0] != kindKK2 {
			t.Fatalf("kk2 of %d bytes, kind %d", len(kk2), kk2[0])
		}
		mustReceive(t, pr.ini, kk2, EventSession)
		// the responder learns that kk2 arrived from the first record under it
		pr.confirm(t)
		if _, ok := pr.resp.Handshake(); ok || pr.resp.Offers(nil) || pr.resp.Offers(kk2) {
			t.Fatal("kk2 offered after the session was confirmed")
		}
	})
}

func TestCopiesOfHandshakes(t *testing.T) {
	eachClassical(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		kk1 := mustHandshake(t, pr.ini)
		pr.handshake(t)
		_, err := pr.resp.Receive(kk1)
		wantErr(t, "a copy of the taken kk1", err, ErrCopy)
		_, err = pr.ini.Receive(pr.ini.accepted)
		wantErr(t, "a copy of the taken kk2", err, ErrCopy)
		if st := pr.resp.Stats(); st.Copies != 1 || st.Handshakes != 1 {
			t.Fatalf("responder stats %+v", st)
		}
		if pr.ini.Epoch() != 0 || pr.resp.Epoch() != 1 {
			t.Fatal("a copy changed the epoch")
		}
		_, err = pr.resp.Receive(append([]byte{kindKK2}, kk1[1:]...))
		wantErr(t, "kk2 at the responder", err, ErrBad)
		_, err = pr.ini.Receive(kk1)
		wantErr(t, "kk1 at the initiator", err, ErrBad)
	})
}

// a forged kk2 opens nowhere and leaves the initiator waiting for the real one
func TestGarbageKK2LeavesTheInitiator(t *testing.T) {
	eachClassical(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		kk1 := mustHandshake(t, pr.ini)
		pr.ini.Stored(kk1)
		mustReceive(t, pr.resp, kk1, EventSession)
		kk2 := mustHandshake(t, pr.resp)
		for i := 1; i < RecordSize; i += 37 {
			bad := bytes.Clone(kk2)
			bad[i] ^= 0x80
			_, err := pr.ini.Receive(bad)
			wantErr(t, "a flipped kk2", err, ErrBad)
		}
		_, err := pr.ini.Receive(kk2[:RecordSize-1])
		wantErr(t, "a short kk2", err, ErrBad)
		mustReceive(t, pr.ini, kk2, EventSession)
		pr.confirm(t)
	})
}

// a handshake whose payload is not all zeroes opens but is refused on both
// sides, and the refusal changes nothing
func TestHandshakePayloadMustBeZero(t *testing.T) {
	eachClassical(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		payload := make([]byte, pr.ini.handshakePayload())
		payload[len(payload)-1] = 1

		forged, err := pr.ini.newHandshake()
		if err != nil {
			t.Fatal(err)
		}
		defer forged.Close()
		msg, err := forged.WriteMessageBound([]byte{kindKK1}, payload)
		if err != nil {
			t.Fatal(err)
		}
		_, err = pr.resp.Receive(append([]byte{kindKK1}, msg...))
		wantErr(t, "kk1 with a payload", err, ErrBad)

		kk1 := mustHandshake(t, pr.ini)
		pr.ini.Stored(kk1)
		reader, err := pr.resp.newHandshake()
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		if _, err := reader.ReadMessageBound([]byte{kindKK1}, kk1[1:]); err != nil {
			t.Fatal(err)
		}
		bad, err := reader.WriteMessageBound([]byte{kindKK2}, payload)
		if err != nil {
			t.Fatal(err)
		}
		_, err = pr.ini.Receive(append([]byte{kindKK2}, bad...))
		wantErr(t, "kk2 with a payload", err, ErrBad)

		mustReceive(t, pr.resp, kk1, EventSession)
		mustReceive(t, pr.ini, mustHandshake(t, pr.resp), EventSession)
		pr.confirm(t)
	})
}

func TestResponderReplacesOnlyADeadSession(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{StaleFetches: 5})
		deliver(t, pr.resp, storeAll(t, pr.ini))

		// unconfirmed: a fresh kk1 replaces the session
		pr.clock.Add(time.Minute)
		if !pr.ini.Tick() {
			t.Fatal("no restart after the kk2 timeout")
		}
		deliver(t, pr.resp, storeAll(t, pr.ini))
		if pr.resp.Epoch() != 2 {
			t.Fatalf("responder epoch %d after a replacement", pr.resp.Epoch())
		}
		deliver(t, pr.ini, message(t, pr.resp))
		pr.confirm(t)

		// confirmed and live: refused, the session goes on
		stranger := newSession(t, p, pr.idI, pr.idR.Card(), Options{})
		wantErr(t, "a fresh kk1 to a confirmed session", feed(t, pr.resp, message(t, stranger)), ErrRefusedHandshake)
		mustReceive(t, pr.resp, mustSeal(t, pr.ini, "still here"), EventMessage)

		// stale: accepted again
		for i := 0; i < 5; i++ {
			pr.resp.Fetched()
		}
		if pr.resp.State() != StateStale {
			t.Fatalf("responder %v after the stale count", pr.resp.State())
		}
		again := newSession(t, p, pr.idI, pr.idR.Card(), Options{})
		deliver(t, pr.resp, message(t, again))
		if st := pr.resp.Stats(); st.RefusedHandshakes != 1 || st.Handshakes != 3 {
			t.Fatalf("responder stats %+v", st)
		}
	})
}

// a fresh kk1 to a live session may mean that the initiator holds it no more: the
// responder keeps the session and seals dummies only, until a record of the
// initiator opens or the next kk1 brings a new session. A replay the ring knows and
// a record that does not open change nothing either way
func TestARefusedKK1HoldsRealRecords(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{StaleFetches: 5})
		pr.handshake(t)
		pr.confirm(t)
		held := func(when string, want bool) {
			t.Helper()
			_, err := pr.resp.Seal([]byte("m"))
			if pr.resp.CanSealReal() == want || errors.Is(err, ErrNotReady) != want {
				t.Fatalf("%s: a message held %v, want %v: %v", when, !pr.resp.CanSealReal(), want, err)
			}
			mustReceive(t, pr.ini, sealDummy(t, pr.resp), EventDummy)
		}
		held("a confirmed session", false)

		stranger := message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{}))
		wantErr(t, "a fresh kk1", feed(t, pr.resp, stranger), ErrRefusedHandshake)
		if pr.resp.State() != StateConfirmed {
			t.Fatalf("the session went %v", pr.resp.State())
		}
		held("after the refusal", true)
		_, err := pr.resp.Receive(append([]byte{kindData}, make([]byte, RecordSize-1)...))
		if err == nil {
			t.Fatal("a forged record opened")
		}
		held("after a forged record", true)

		mustReceive(t, pr.resp, sealDummy(t, pr.ini), EventDummy)
		held("after a record of the initiator", false)
		wantErr(t, "the same kk1", feed(t, pr.resp, stranger), ErrReplayedHandshake)
		held("after a replay", false)

		again := newSession(t, p, pr.idI, pr.idR.Card(), Options{})
		wantErr(t, "another kk1", feed(t, pr.resp, message(t, again)), ErrRefusedHandshake)
		for range 5 {
			pr.resp.Fetched()
		}
		if pr.resp.State() != StateStale || !pr.resp.Held() {
			t.Fatalf("a session gone %v holds the messages: %v", pr.resp.State(), pr.resp.Held())
		}
		last := newSession(t, p, pr.idI, pr.idR.Card(), Options{})
		deliver(t, pr.resp, message(t, last))
		if pr.resp.State() != StateEstablished || pr.resp.Held() {
			t.Fatalf("the next session, %v, holds the messages: %v", pr.resp.State(), pr.resp.Held())
		}
		deliver(t, last, message(t, pr.resp))
		mustReceive(t, pr.resp, sealDummy(t, last), EventDummy)
		if !pr.resp.CanSealReal() || pr.resp.Held() {
			t.Fatal("the hold outlived its session")
		}
	})
}

// each refused kk1 lets whoever forges or withholds them pick the moment the next
// record of the initiator frees the messages, so an epoch has three such holds. The
// fourth kk1 is refused all the same
func TestRefusedKK1sHoldThreeTimesAnEpoch(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		pr.handshake(t)
		pr.confirm(t)
		for i := range 5 {
			kk1 := message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{}))
			wantErr(t, "a fresh kk1", feed(t, pr.resp, kk1), ErrRefusedHandshake)
			if got, want := !pr.resp.CanSealReal(), i < 3; got != want {
				t.Fatalf("kk1 %d: held %v, want %v", i+1, got, want)
			}
			mustReceive(t, pr.resp, sealDummy(t, pr.ini), EventDummy)
			if !pr.resp.CanSealReal() {
				t.Fatalf("kk1 %d: held after a record of the initiator", i+1)
			}
		}
	})
}

// the three holds are counted within an epoch: a session that comes after they are
// spent has its own three
func TestANewSessionHasItsOwnHolds(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{StaleFetches: 5})
		pr.handshake(t)
		pr.confirm(t)
		for epoch := range 2 {
			for i := range 4 {
				kk1 := message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{}))
				wantErr(t, "a fresh kk1", feed(t, pr.resp, kk1), ErrRefusedHandshake)
				if got, want := pr.resp.Held(), i < 3; got != want {
					t.Fatalf("session %d, kk1 %d: held %v, want %v", epoch+1, i+1, got, want)
				}
				mustReceive(t, pr.resp, sealDummy(t, pr.ini), EventDummy)
			}
			for range 5 {
				pr.resp.Fetched()
			}
			pr.ini = newSession(t, p, pr.idI, pr.idR.Card(), Options{})
			pr.handshake(t)
			pr.confirm(t)
		}
	})
}

// the ring holds the last Seen ephemeral keys: a replay inside it is refused,
// the oldest falls out, and a full ring does not stop new handshakes
func TestSeenRing(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		const seen = 4
		pr := newPair(t, p, Options{Seen: seen})
		var kk1s [][][]byte
		for i := 0; i < seen+1; i++ {
			s := newSession(t, p, pr.idI, pr.idR.Card(), Options{})
			kk1 := message(t, s)
			kk1s = append(kk1s, kk1)
			deliver(t, pr.resp, kk1)
		}
		err := feed(t, pr.resp, kk1s[1])
		wantErr(t, "a kk1 in the ring", err, ErrReplayedHandshake)
		err = feed(t, pr.resp, kk1s[seen])
		wantErr(t, "the kk1 of the session", err, ErrCopy)
		// the first one was pushed out: an old kk1 outside the ring resets an
		// unconfirmed session only, the case the rules allow; taking it pushes
		// out the second, the oldest left, and the newer ones stay
		deliver(t, pr.resp, kk1s[0])
		for _, i := range []int{2, 3, 4} {
			err = feed(t, pr.resp, kk1s[i])
			wantErr(t, "a kk1 still in the ring", err, ErrReplayedHandshake)
		}
		deliver(t, pr.resp, kk1s[1])
		for _, i := range []int{0, 3, 4} {
			err = feed(t, pr.resp, kk1s[i])
			wantErr(t, "a kk1 still in the ring", err, ErrReplayedHandshake)
		}
		deliver(t, pr.resp, kk1s[2])
		if st := pr.resp.Stats(); st.ReplayedHandshakes != 7 || st.Handshakes != seen+4 {
			t.Fatalf("stats %+v", st)
		}
	})
}

// with the default ring of 64: after 65 different kk1 the first one is gone
func TestSeenRingDefault(t *testing.T) {
	if testing.Short() {
		t.Skip("65 handshakes per suite")
	}
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		var kk1s [][][]byte
		for i := 0; i < 65; i++ {
			s := newSession(t, p, pr.idI, pr.idR.Card(), Options{})
			kk1s = append(kk1s, message(t, s))
			deliver(t, pr.resp, kk1s[i])
			s.Close()
		}
		wantErr(t, "the second kk1", feed(t, pr.resp, kk1s[1]), ErrReplayedHandshake)
		deliver(t, pr.resp, kk1s[0])
	})
}

func TestRestartAfterTheKK2Timeout(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		pr.clock.Add(2 * time.Minute)
		if pr.ini.Tick() {
			t.Fatal("the kk2 wait started before kk1 was stored")
		}
		kk1 := storeAll(t, pr.ini)
		pr.clock.Add(59 * time.Second)
		if pr.ini.Tick() {
			t.Fatal("restart before the timeout")
		}
		deliver(t, pr.resp, kk1)
		old := message(t, pr.resp)
		pr.clock.Add(time.Second)
		if !pr.ini.Tick() || pr.ini.Epoch() != 1 {
			t.Fatal("no restart at the timeout")
		}
		next := storeAll(t, pr.ini)
		if bytes.Equal(next[0][:1+len(pr.idI.Card().Static)], kk1[0][:1+len(pr.idI.Card().Static)]) {
			t.Fatal("the restart kept the ephemeral key")
		}
		wantErr(t, "kk2 of the dropped handshake", feed(t, pr.ini, old), ErrBad)
		deliver(t, pr.resp, next)
		deliver(t, pr.ini, message(t, pr.resp))
		pr.confirm(t)
	})
}

// a kk1 lives for HandshakeLife at most, stored or not: at that moment the
// private half of its key is released and a fresh one takes its place, with a
// life of its own. A session that stands has no such limit
func TestAnOldKK1IsWrittenAnew(t *testing.T) {
	const life = 7*time.Minute + 30*time.Second
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, stored := range []bool{false, true} {
			pr := newPair(t, p, Options{HandshakeLife: life})
			first := mustHandshake(t, pr.ini)
			held := pr.trackI.held()
			if stored {
				pr.clock.Add(life - 10*time.Second)
				pr.ini.Stored(first)
				pr.clock.Add(9 * time.Second)
			} else {
				pr.clock.Add(life - time.Second)
			}
			if pr.ini.Tick() {
				t.Fatalf("stored %v: restart before the limit", stored)
			}
			// the identity key and the one of kk1
			keys := pr.trackI.live("ephemeral")
			if len(keys) != 2 {
				t.Fatalf("stored %v: %d private keys", stored, len(keys))
			}
			pr.clock.Add(time.Second)
			if !pr.ini.Tick() || pr.ini.Epoch() != 1 || pr.ini.Offers(first) || !pr.ini.Offers(nil) {
				t.Fatalf("stored %v: no new kk1 at the limit", stored)
			}
			if keys[0].Bytes() == nil || keys[1].Bytes() != nil {
				t.Fatalf("stored %v: the private key of the old kk1 is still held", stored)
			}
			if now := pr.trackI.held(); !maps.Equal(now, held) {
				t.Fatalf("stored %v: holds %v after the restart, %v before", stored, now, held)
			}
			pr.clock.Add(life - time.Second)
			if pr.ini.Tick() {
				t.Fatalf("stored %v: the second kk1 inherited the age of the first", stored)
			}
			pr.handshake(t)
			pr.confirm(t)
			pr.clock.Add(2 * life)
			if pr.ini.Tick() || pr.resp.Tick() {
				t.Fatalf("stored %v: the limit reached a session", stored)
			}
		}
	})
}

// the host sleeps or its clock is set: the limit on a kk1 comes by whichever
// clock reaches it first, the wait for kk2 by the running time alone
func TestTheLifeOfAKK1IsCountedOnTwoClocks(t *testing.T) {
	const life = 7*time.Minute + 30*time.Second
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, c := range []struct {
			name    string
			stored  bool
			wall    time.Duration
			run     time.Duration
			restart bool
		}{
			{"slept up to the limit", false, life, 0, true},
			{"slept up to the limit, stored", true, life, 0, true},
			{"slept for less", false, life - time.Second, 0, false},
			{"slept past the wait for kk2", true, 2 * DefaultHandshakeTimeout, 0, false},
			{"sleep and running time add up", false, life - time.Minute, time.Minute, true},
			{"set back, at the limit", false, -time.Hour, life, true},
			{"set back, before it", false, -time.Hour, life - time.Second, false},
		} {
			at := time.Now()
			pr := newPair(t, p, Options{HandshakeLife: life, Now: func() time.Time { return at }})
			first := mustHandshake(t, pr.ini)
			if c.stored {
				pr.ini.Stored(first)
			}
			keys := pr.trackI.live("ephemeral")
			if len(keys) != 2 {
				t.Fatalf("%s: %d private keys", c.name, len(keys))
			}
			at = shiftWall(t, at, c.wall).Add(c.run)
			if got := pr.ini.Tick(); got != c.restart {
				t.Fatalf("%s: restart %v, want %v", c.name, got, c.restart)
			}
			if released := keys[1].Bytes() == nil; released != c.restart {
				t.Fatalf("%s: private key of the kk1 released %v, want %v", c.name, released, c.restart)
			}
			if pr.ini.Tick() {
				t.Fatalf("%s: a second restart", c.name)
			}
		}
	})
}

func TestStaleInitiatorStartsOver(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{StaleFetches: 3})
		pr.handshake(t)
		pr.confirm(t)
		pr.ini.Fetched()
		pr.ini.Fetched()
		mustReceive(t, pr.ini, sealDummy(t, pr.resp), EventDummy)
		pr.ini.Fetched()
		pr.ini.Fetched()
		if pr.ini.Tick() || pr.ini.State() != StateEstablished {
			t.Fatal("an opened record did not reset the count")
		}
		pr.ini.Fetched()
		if pr.ini.State() != StateStale {
			t.Fatalf("initiator %v after the stale count", pr.ini.State())
		}
		_, err := pr.ini.SealDummy()
		wantErr(t, "SealDummy while stale", err, ErrStale)
		if !pr.ini.Tick() || pr.ini.State() != StateHandshaking || pr.ini.Epoch() != 1 {
			t.Fatal("the stale initiator did not start over")
		}
		if st := pr.ini.Stats(); st.Stale != 1 {
			t.Fatalf("stale count %d", st.Stale)
		}
		_, err = pr.ini.SealDummy()
		wantErr(t, "SealDummy after the restart", err, ErrNotReady)
		mustHandshake(t, pr.ini)
	})
}

func TestStaleResponderSealsNothing(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{StaleFetches: 2})
		pr.handshake(t)
		pr.confirm(t)
		pr.resp.Fetched()
		pr.resp.Fetched()
		if pr.resp.State() != StateStale || pr.resp.CanSealReal() {
			t.Fatalf("responder %v after the stale count", pr.resp.State())
		}
		_, err := pr.resp.Seal([]byte("x"))
		wantErr(t, "Seal while stale", err, ErrStale)
		_, err = pr.resp.SealDummy()
		wantErr(t, "SealDummy while stale", err, ErrStale)
		if pr.resp.Tick() {
			t.Fatal("the responder changed its epoch on its own")
		}
		mustReceive(t, pr.resp, mustSeal(t, pr.ini, "back"), EventMessage)
		if pr.resp.State() != StateConfirmed {
			t.Fatalf("responder %v after an opened record", pr.resp.State())
		}
		mustSeal(t, pr.resp, "answer")
	})
}

func TestConfirmationRecord(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		if pr.ini.NeedsRecord() {
			t.Fatal("a record needed before the session")
		}
		_, err := pr.ini.Seal([]byte("early"))
		wantErr(t, "Seal before the session", err, ErrNotReady)
		pr.handshake(t)
		if !pr.ini.NeedsRecord() || pr.resp.NeedsRecord() {
			t.Fatal("the initiator does not ask for the confirming record")
		}
		if pr.resp.CanSealReal() {
			t.Fatal("the responder may seal before the confirmation")
		}
		_, err = pr.resp.Seal([]byte("early"))
		wantErr(t, "responder Seal before the confirmation", err, ErrNotReady)
		dummy := sealDummy(t, pr.resp)
		mustReceive(t, pr.ini, dummy, EventDummy)
		if !pr.ini.NeedsRecord() {
			t.Fatal("a received record took the need away")
		}
		rec := mustSeal(t, pr.ini, "first")
		if pr.ini.NeedsRecord() {
			t.Fatal("still needs a record after sealing one")
		}
		if ev := mustReceive(t, pr.resp, rec, EventMessage); string(ev.Body) != "first" {
			t.Fatalf("body %q", ev.Body)
		}
		if !pr.resp.CanSealReal() || pr.resp.State() != StateConfirmed {
			t.Fatal("the responder is not confirmed by the first record")
		}
		if ev := mustReceive(t, pr.ini, mustSeal(t, pr.resp, "reply"), EventMessage); string(ev.Body) != "reply" {
			t.Fatalf("body %q", ev.Body)
		}
	})
}

// the key-compromise impersonation of kk1: whoever holds s_R makes a kk1 that
// opens as the initiator's, yet without s_I no data record follows, so a
// confirmed session survives it and an unconfirmed one is all it can reset
func TestKCIResetsNoLiveSession(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		holder := kciInitiator(t, p, pr)
		deliver(t, pr.resp, message(t, holder))
		kk2 := message(t, pr.resp)
		// se needs s_I: the impersonator's own key fails it, which is no fault
		// of the record
		if err := feed(t, holder, kk2); err == nil || errors.Is(err, ErrBad) || holder.State() != StateHandshaking {
			t.Fatalf("kk2 at the impersonator: %v, state %v", err, holder.State())
		}
		if pr.resp.State() != StateEstablished {
			t.Fatal("the impersonated session got further than unconfirmed")
		}
		for i := 0; i < 8; i++ {
			forged := make([]byte, RecordSize)
			forged[0] = kindData
			forged[4] = byte(i)
			forged[10+i] = 1
			_, err := pr.resp.Receive(forged)
			wantErr(t, "a forged data record", err, ErrBad)
		}
		if pr.resp.State() == StateConfirmed {
			t.Fatal("confirmed without the initiator")
		}

		// the real initiator replaces it, and once confirmed the impersonator
		// cannot reset the session any more
		pr.handshake(t)
		pr.confirm(t)
		again := kciInitiator(t, p, pr)
		wantErr(t, "an impersonated kk1 to a confirmed session", feed(t, pr.resp, message(t, again)), ErrRefusedHandshake)
		mustReceive(t, pr.resp, mustSeal(t, pr.ini, "live"), EventMessage)
	})
}

// knows S_I and s_R only: ss comes from s_R, the rest it cannot compute
type kciStatic struct {
	p      jcrypto.CryptoProvider
	pub    []byte
	holder noise.Static
	victim []byte
}

func (k kciStatic) Public() []byte { return bytes.Clone(k.pub) }

func (k kciStatic) Agree(remote []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	if bytes.Equal(remote, k.victim) {
		return k.holder.Agree(k.pub, ctx)
	}
	return nil, errors.New("no key for this agreement")
}

func (k kciStatic) NoiseDH(remote []byte) (*secmem.Buffer, error) {
	if raw, ok := k.holder.(noise.DHStatic); ok && bytes.Equal(remote, k.victim) {
		return raw.NoiseDH(k.pub)
	}
	return nil, errors.New("no key for this agreement")
}

func kciInitiator(t *testing.T, p jcrypto.CryptoProvider, pr *pair) *Session {
	t.Helper()
	cardI := pr.idI.Card()
	static := kciStatic{p: p, pub: cardI.Static, holder: pr.idR.Static(), victim: pr.idR.Card().Static}
	id, err := NewIdentityFrom(p, static, cardI)
	if err != nil {
		t.Fatal(err)
	}
	return newSession(t, p, id, pr.idR.Card(), Options{})
}

func sealDummy(t testing.TB, s *Session) []byte {
	t.Helper()
	rec, err := s.SealDummy()
	if err != nil {
		t.Fatalf("SealDummy: %v", err)
	}
	return rec
}

func TestCloseReleasesEverything(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		pr.handshake(t)
		pr.confirm(t)
		mustReceive(t, pr.ini, mustSeal(t, pr.resp, "x"), EventMessage)
		pr.ini.Close()
		pr.resp.Close()
		pr.idI.Close()
		pr.idR.Close()
		for name, tp := range map[string]*trackingProvider{"initiator": pr.trackI, "responder": pr.trackR} {
			if held := tp.held(); len(held) != 0 {
				t.Fatalf("%s holds %v after Close", name, held)
			}
		}
		pr.wantTrees(t, "after Close", 0)
		if _, err := pr.ini.SealDummy(); !errors.Is(err, ErrNotReady) {
			t.Fatalf("SealDummy after Close: %v", err)
		}
		if _, err := pr.resp.Receive(make([]byte, RecordSize)); !errors.Is(err, ErrBad) {
			t.Fatalf("Receive after Close: %v", err)
		}
		pr.ini.Close()
	})
}

// what a live session holds: the identity, one tree per direction, and at the
// initiator nothing of the handshake
func TestLiveSessionHoldsTwoTrees(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		want := map[string]int{"ephemeral": 2, "mix": 1}
		if pr.ini.dh != nil {
			want = map[string]int{"ephemeral": 2, "chain": 1, "key": 1, "seed": 1}
		}
		if held := pr.trackI.held(); !maps.Equal(held, want) {
			t.Fatalf("initiator waiting for kk2 holds %v, want %v", held, want)
		}
		pr.handshake(t)
		pr.confirm(t)
		for i := 0; i < 3; i++ {
			mustReceive(t, pr.resp, mustSeal(t, pr.ini, "a"), EventMessage)
			mustReceive(t, pr.ini, mustSeal(t, pr.resp, "b"), EventMessage)
		}
		for name, tp := range map[string]*trackingProvider{"initiator": pr.trackI, "responder": pr.trackR} {
			held := tp.held()
			if held["ephemeral"] != 1 || len(held) != 1 {
				t.Fatalf("%s holds %v", name, held)
			}
		}
		pr.wantTrees(t, "two live sessions", 2)
	})
}

// a client whose sessions derive the record keys another way says so in the
// prologue, so its kk1 is refused at once, whichever side is the old one
func TestAnotherSessionVersionIsRefused(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, old := range []string{"initiator", "responder"} {
			pr := newPair(t, p, Options{})
			s := pr.ini
			if old == "responder" {
				s = pr.resp
			}
			s.mu.Lock()
			s.prologue[0] = []byte{0x01}
			if s.dh != nil {
				var err error
				if s.hybridPrologue, err = jcrypto.TranscriptBytes(p.Suite(), exchangeHybrid, s.prologue...); err != nil {
					t.Fatal(err)
				}
			}
			s.mu.Unlock()
			if old == "initiator" {
				storeAll(t, pr.ini)
				pr.clock.Add(time.Minute)
				if !pr.ini.Tick() {
					t.Fatal("no new kk1 under the old prologue")
				}
			}
			wantRefusedAsIs(t, "kk1 with an old "+old, pr.resp, mustHandshake(t, pr.ini), ErrBad)
			if pr.resp.State() != StateHandshaking || pr.resp.Stats().Handshakes != 0 {
				t.Fatalf("an old %s got a session", old)
			}
		}
	})
}

// the previous session goes only once both trees of the new one stand: a full
// key memory at any buffer leaves it, stale but able to come back. The same at
// kk2 starts the initiator over
func TestNoMemoryForTheNewSession(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		// the check of a tag takes a buffer before the trees
		tag := 0
		if kemOf(p) != noise.KEMNone {
			tag = 1
		}
		pr := newPair(t, p, Options{StaleFetches: 1})
		pr.handshake(t)
		pr.confirm(t)
		pr.resp.Fetched()
		for nth := 1; nth <= 2; nth++ {
			kk1 := message(t, newSession(t, p, pr.idI, pr.idR.Card(), Options{}))
			before := pr.resp.view()
			last := len(kk1) - 1
			for _, rec := range kk1[:last] {
				mustReceive(t, pr.resp, rec, EventPart)
			}
			pr.buffers.refuse(tag + nth)
			_, err := pr.resp.Receive(kk1[last])
			wantErr(t, "kk1 without memory", err, errInjected)
			after := pr.resp.view()
			// the ring took E_I when kk1 opened
			before.Seen, before.SeenNext = after.Seen, after.SeenNext
			if !viewsEqual(before, after) {
				t.Fatalf("no memory for buffer %d changed the session", nth)
			}
			wantHeld(t, "responder without memory", pr.trackR, 1)
			pr.wantTrees(t, "without memory at kk1", 2)
		}
		mustReceive(t, pr.resp, mustSeal(t, pr.ini, "back"), EventMessage)

		for nth := 1; nth <= 2; nth++ {
			fresh := newPair(t, p, Options{})
			deliver(t, fresh.resp, storeAll(t, fresh.ini))
			kk2 := message(t, fresh.resp)
			last := len(kk2) - 1
			for _, rec := range kk2[:last] {
				mustReceive(t, fresh.ini, rec, EventPart)
			}
			fresh.buffers.refuse(tag + nth)
			_, err := fresh.ini.Receive(kk2[last])
			wantErr(t, "kk2 without memory", err, errInjected)
			if fresh.ini.State() != StateHandshaking || fresh.ini.Epoch() != 1 {
				t.Fatalf("initiator %v in epoch %d", fresh.ini.State(), fresh.ini.Epoch())
			}
			wantHeld(t, "initiator started over", fresh.trackI, fresh.ini.waitingBuffers())
			fresh.wantTrees(t, "without memory at kk2", 1)
			fresh.handshake(t)
			fresh.confirm(t)
		}
	})
}
