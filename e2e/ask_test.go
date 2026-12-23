package e2e

import (
	"reflect"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

func TestParseInnerFlags(t *testing.T) {
	for _, c := range []struct {
		flags          byte
		ok, dummy, ask bool
	}{
		{0x00, true, false, false},
		{0x01, true, true, false},
		{0x02, false, false, false},
		{0x03, true, true, true},
		{0x04, false, false, false},
		{0x05, false, false, false},
		{0x80, false, false, false},
	} {
		inner := make([]byte, InnerSize)
		inner[0] = c.flags
		_, dummy, ask, ok := parseInner(inner)
		if ok != c.ok || dummy != c.dummy || ask != c.ask {
			t.Fatalf("flags %02x: ok %v dummy %v ask %v, want %v %v %v", c.flags, ok, dummy, ask, c.ok, c.dummy, c.ask)
		}
	}
}

// an unconfirmed responder asks with every dummy, the initiator takes the ask
// until it seals, and a confirmed responder no longer asks
func TestTheUnconfirmedResponderAsks(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		pr.handshake(t)
		if pr.ini.Asked() {
			t.Fatal("asked before any record")
		}
		rec, err := pr.resp.SealDummy()
		if err != nil {
			t.Fatal(err)
		}
		mustReceive(t, pr.ini, rec, EventDummy)
		if !pr.ini.Asked() || pr.ini.Stats().AsksReceived != 1 {
			t.Fatalf("asked %v, %+v", pr.ini.Asked(), pr.ini.Stats())
		}
		pr.confirm(t)
		if pr.ini.Asked() {
			t.Fatal("still asked after a seal")
		}
		rec, err = pr.resp.SealDummy()
		if err != nil {
			t.Fatal(err)
		}
		mustReceive(t, pr.ini, rec, EventDummy)
		if pr.ini.Asked() || pr.ini.Stats().AsksReceived != 1 {
			t.Fatalf("a confirmed responder asked: %+v", pr.ini.Stats())
		}
	})
}

// an ask still on its way when the initiator sealed the confirming record
// stands only until a record of the confirmed responder opens
func TestARecordWithoutTheAskWithdrawsIt(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		pr.handshake(t)
		ask, err := pr.resp.SealDummy()
		if err != nil {
			t.Fatal(err)
		}
		pr.confirm(t)
		mustReceive(t, pr.ini, ask, EventDummy)
		if !pr.ini.Asked() {
			t.Fatal("the late ask does not stand")
		}
		rec, err := pr.resp.SealDummy()
		if err != nil {
			t.Fatal(err)
		}
		mustReceive(t, pr.ini, rec, EventDummy)
		if pr.ini.Asked() || pr.ini.Stats().AsksReceived != 1 {
			t.Fatalf("asked %v after a record of a confirmed responder, %+v", pr.ini.Asked(), pr.ini.Stats())
		}
	})
}

// an ask in a record of the initiator opens but is refused as bad, and the
// responder stays as it was
func TestAnAskFromTheInitiatorIsBad(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		pr.handshake(t)
		rec := sealRaw(t, pr.ini, append([]byte{flagDummy | flagAsk}, make([]byte, InnerSize-1)...))
		wantRefusedAsIs(t, "an ask of the initiator", pr.resp, rec, ErrBad)
	})
}

// a discarded seal costs the provider calls of a dummy, under keys never seen
// before, and leaves everything else as it was: the number and the chain, the
// confirming record still due and the ask that stands. The next record opens
// with nothing lost
func TestDiscardLeavesTheSessionAsItWas(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		pr.handshake(t)
		rec, err := pr.resp.SealDummy()
		if err != nil {
			t.Fatal(err)
		}
		mustReceive(t, pr.ini, rec, EventDummy)
		if !pr.ini.NeedsRecord() || !pr.ini.Asked() {
			t.Fatal("no confirming record due or no ask before Discard")
		}
		calls := func(work func()) map[string]int {
			before := pr.trackI.snapshot()
			work()
			out := map[string]int{}
			for k, v := range pr.trackI.snapshot() {
				if v != before[k] {
					out[k] = v - before[k]
				}
			}
			return out
		}
		was, stats, keys := pr.ini.view(), pr.ini.Stats(), len(pr.trackI.keys)
		var discard map[string]int
		for i := range 3 {
			got := calls(func() {
				if err := pr.ini.Discard(); err != nil {
					t.Fatal(err)
				}
			})
			if i == 0 {
				discard = got
			}
			if !reflect.DeepEqual(got, discard) {
				t.Fatalf("calls %v, the first time %v", got, discard)
			}
			// the record key and the next chain key
			if keys += 2; len(pr.trackI.keys) != keys {
				t.Fatalf("%d keys, want %d", len(pr.trackI.keys), keys)
			}
			if now := pr.ini.view(); !reflect.DeepEqual(now, was) || pr.ini.Stats() != stats {
				t.Fatalf("the session changed: %+v, was %+v", now, was)
			}
		}
		if seal := calls(func() { rec, err = pr.ini.SealDummy() }); err != nil || !reflect.DeepEqual(seal, discard) {
			t.Fatalf("%v: a dummy calls %v, a discarded one %v", err, seal, discard)
		}
		if keys += 2; len(pr.trackI.keys) != keys {
			t.Fatalf("%d keys, want %d: a record shares a key with a discarded seal", len(pr.trackI.keys), keys)
		}
		mustReceive(t, pr.resp, rec, EventDummy)
		if st := pr.resp.Stats(); st.Lost != 0 {
			t.Fatalf("responder %+v, want nothing lost", st)
		}
		if pr.ini.NeedsRecord() || pr.ini.Asked() {
			t.Fatal("a seal left the flags set")
		}
		wantHeld(t, "the initiator", pr.trackI, 3)
	})
}

// Discard refuses where SealDummy would
func TestDiscardRefusesWithoutASession(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		wantErr(t, "Discard before the handshake", pr.ini.Discard(), ErrNotReady)
	})
}
