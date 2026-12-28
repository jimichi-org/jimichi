package e2e

import (
	"reflect"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

// every byte of flags with the lengths around the bounds of each kind of record
func TestParseInnerFlags(t *testing.T) {
	takes := map[byte]func(n int) bool{
		0x00: func(n int) bool { return n <= MaxBody },
		0x01: func(n int) bool { return n == 0 },
		0x03: func(n int) bool { return n == 0 },
		0x05: func(n int) bool { return n >= 6 && n <= MaxBody },
	}
	for flags := range 256 {
		for _, n := range []int{0, 1, 5, 6, 185, 367, 368, 369, 65535} {
			inner := rawInner(byte(flags), n, nil, 0)
			body, got, ok := parseInner(inner)
			rule := takes[byte(flags)]
			if want := rule != nil && rule(n); ok != want {
				t.Fatalf("flags %02x with length %d: taken %v, want %v", flags, n, ok, want)
			}
			if ok && (got != byte(flags) || len(body) != n) {
				t.Fatalf("flags %02x with length %d came out as %02x and %d bytes", flags, n, got, len(body))
			}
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
// before, and leaves everything else as it was: the number and its leaf, the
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
		pr.ini.Prepare()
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
			// the record key
			if keys++; len(pr.trackI.keys) != keys {
				t.Fatalf("%d keys, want %d", len(pr.trackI.keys), keys)
			}
			if now := pr.ini.view(); !reflect.DeepEqual(now, was) || pr.ini.Stats() != stats {
				t.Fatalf("the session changed: %+v, was %+v", now, was)
			}
		}
		if seal := calls(func() { rec, err = pr.ini.SealDummy() }); err != nil || !reflect.DeepEqual(seal, discard) {
			t.Fatalf("%v: a dummy calls %v, a discarded one %v", err, seal, discard)
		}
		if keys++; len(pr.trackI.keys) != keys {
			t.Fatalf("%d keys, want %d: a record shares a key with a discarded seal", len(pr.trackI.keys), keys)
		}
		mustReceive(t, pr.resp, rec, EventDummy)
		if st := pr.resp.Stats(); st.Lost != 0 {
			t.Fatalf("responder %+v, want nothing lost", st)
		}
		if pr.ini.NeedsRecord() || pr.ini.Asked() {
			t.Fatal("a seal left the flags set")
		}
		wantHeld(t, "the initiator", pr.trackI, 1)
	})
}

// Discard refuses where SealDummy would
func TestDiscardRefusesWithoutASession(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		wantErr(t, "Discard before the handshake", pr.ini.Discard(), ErrNotReady)
	})
}
