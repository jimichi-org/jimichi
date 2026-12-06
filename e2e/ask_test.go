package e2e

import (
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

// a spent number moves the chain on and leaves what a seal settles open: the
// confirming record is still due, the ask still stands, and the next record
// opens one number further on
func TestSpendKeepsTheFlags(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		pr.handshake(t)
		rec, err := pr.resp.SealDummy()
		if err != nil {
			t.Fatal(err)
		}
		mustReceive(t, pr.ini, rec, EventDummy)
		if !pr.ini.NeedsRecord() || !pr.ini.Asked() {
			t.Fatal("no confirming record due or no ask before Spend")
		}
		before := pr.ini.Stats()
		pr.ini.mu.Lock()
		n := pr.ini.send.n
		pr.ini.mu.Unlock()
		if err := pr.ini.Spend(); err != nil {
			t.Fatal(err)
		}
		pr.ini.mu.Lock()
		spentTo := pr.ini.send.n
		pr.ini.mu.Unlock()
		after := pr.ini.Stats()
		if spentTo != n+1 || !pr.ini.NeedsRecord() || !pr.ini.Asked() || after.Spent != 1 || after.DummiesSent != before.DummiesSent || after.Sent != before.Sent {
			t.Fatalf("number %d to %d, needs %v, asked %v, before %+v, after %+v", n, spentTo, pr.ini.NeedsRecord(), pr.ini.Asked(), before, after)
		}
		pr.confirm(t)
		if st := pr.resp.Stats(); st.Lost != 1 {
			t.Fatalf("responder %+v, want the spent number lost", st)
		}
		if pr.ini.NeedsRecord() || pr.ini.Asked() {
			t.Fatal("a seal left the flags set")
		}
	})
}

// Spend refuses where SealDummy would and spends nothing
func TestSpendRefusesWithoutASession(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{})
		wantErr(t, "Spend before the handshake", pr.ini.Spend(), ErrNotReady)
		if st := pr.ini.Stats(); st.Spent != 0 {
			t.Fatalf("%+v", st)
		}
	})
}
