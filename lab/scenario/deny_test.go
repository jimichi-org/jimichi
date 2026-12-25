package scenario

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/noise"
)

// opens with the sender, so with the sender as responder the recipient's
// confirming dummy comes first
var script = []Line{
	{FromSender: true, Body: []byte("the meeting moves to thursday")},
	{Body: []byte("noted")},
	{FromSender: true, Dummy: true},
	{Dummy: true},
	{Renewal: true},
	{FromSender: true, Body: []byte("bring the signed copy")},
	{Body: []byte{}},
}

var roles = []e2e.Role{e2e.RoleInitiator, e2e.RoleResponder}

// every test runs on both suites, on c25519 with the hybrid handshake as well,
// each side in both roles, on a provider that fails the test on any signing call
func eachCase(t *testing.T, run func(t *testing.T, p jcrypto.CryptoProvider, role e2e.Role)) {
	t.Helper()
	for _, c := range []struct {
		name  string
		suite jcrypto.Suite
		kem   bool
	}{{"c25519", jcrypto.SuiteC25519, false}, {"c25519-mlkem1024", jcrypto.SuiteC25519, true}, {"gost", jcrypto.SuiteGOST, false}} {
		base, err := suite.New(c.suite)
		if err != nil {
			t.Fatal(err)
		}
		if !c.kem {
			base = withoutKEM{base}
		}
		for _, role := range roles {
			t.Run(c.name+"/recipient-"+role.String(), func(t *testing.T) {
				run(t, noSigning{CryptoProvider: base, t: t}, role)
			})
		}
	}
}

// pair makes the cards of the provider it is given
type withoutKEM struct{ jcrypto.CryptoProvider }

func (withoutKEM) KEMInfo() jcrypto.KEMInfo { return jcrypto.KEMInfo{} }

func kemOf(p jcrypto.CryptoProvider) e2e.KEM {
	if p.KEMInfo().Valid() {
		return e2e.KEMMLKEM1024
	}
	return e2e.KEMNone
}

// the records of one handshake message
func perMessage(p jcrypto.CryptoProvider) int {
	if kemOf(p) == e2e.KEMMLKEM1024 {
		return 5
	}
	return 1
}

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

func pair(t *testing.T, p jcrypto.CryptoProvider, role e2e.Role) (sender, recipient *e2e.Identity) {
	t.Helper()
	s, r, err := Identities(p, kemOf(p), role)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	t.Cleanup(r.Close)
	return s, r
}

func genuine(t *testing.T, p jcrypto.CryptoProvider, sender, recipient *e2e.Identity, lines []Line) (*Transcript, *Evidence) {
	t.Helper()
	tr, ev, err := Genuine(p, sender, recipient, lines)
	if err != nil {
		t.Fatalf("Genuine: %v", err)
	}
	t.Cleanup(ev.Release)
	return tr, ev
}

func forge(t *testing.T, p jcrypto.CryptoProvider, recipient *e2e.Identity, sender e2e.Card, lines []Line) (*Transcript, *Evidence) {
	t.Helper()
	tr, ev, err := Forge(p, recipient, sender, lines)
	if err != nil {
		t.Fatalf("Forge: %v", err)
	}
	t.Cleanup(ev.Release)
	return tr, ev
}

func messages(lines []Line, fromSender bool) [][]byte {
	var out [][]byte
	for _, l := range lines {
		if l.FromSender == fromSender && !l.Dummy && !l.Renewal {
			out = append(out, l.Body)
		}
	}
	return out
}

func sameBodies(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// the records the session must produce for the script: kk1 by the initiator,
// kk2 by the responder, in the hybrid five parts each, the initiator's confirming
// dummy when the script opens with the responder, then the script line by line. A
// renewal is as many dummies of each side as the handshake has records, the
// initiator's first, and one more of each
func wantShape(handshake int, role e2e.Role, lines []Line) []Record {
	senderInitiates := role == e2e.RoleResponder
	var out []Record
	for range handshake {
		out = append(out, Record{FromSender: senderInitiates, Kind: KindKK1})
	}
	for range handshake {
		out = append(out, Record{FromSender: !senderInitiates, Kind: KindKK2})
	}
	if len(lines) == 0 || lines[0].Renewal || lines[0].FromSender != senderInitiates {
		out = append(out, Record{FromSender: senderInitiates, Dummy: true, Kind: KindData})
	}
	for _, l := range lines {
		if l.Renewal {
			for _, from := range []bool{senderInitiates, !senderInitiates} {
				for range handshake {
					out = append(out, Record{FromSender: from, Dummy: true, Part: true, Kind: KindData})
				}
			}
			out = append(out, Record{FromSender: senderInitiates, Dummy: true, Kind: KindData}, Record{FromSender: !senderInitiates, Dummy: true, Kind: KindData})
			continue
		}
		out = append(out, Record{FromSender: l.FromSender, Dummy: l.Dummy, Kind: KindData, Body: l.Body})
	}
	return out
}

func checkShape(t *testing.T, what string, tr *Transcript, role e2e.Role, lines []Line) {
	t.Helper()
	handshake := 1
	if tr.hybrid() {
		handshake = 5
	}
	want := wantShape(handshake, role, lines)
	if len(tr.Records) != len(want) {
		t.Fatalf("%s: %d records, want %d", what, len(tr.Records), len(want))
	}
	// every direction numbers its data records from 0, in the clear after the kind
	next := map[bool]uint32{}
	for i, r := range tr.Records {
		w := want[i]
		if r.FromSender != w.FromSender || r.Dummy != w.Dummy || r.Part != w.Part || r.Kind != w.Kind || !bytes.Equal(r.Body, w.Body) ||
			len(r.Bytes) != e2e.RecordSize || r.Bytes[0] != r.Kind {
			t.Fatalf("%s: record %d is %+v (%d bytes, first %d), want %+v", what, i, r, len(r.Bytes), r.Bytes[0], w)
		}
		if r.Kind != KindData {
			if tr.hybrid() && int(r.Bytes[partNumberAt]) != i%handshake {
				t.Fatalf("%s: record %d is part %d", what, i, r.Bytes[partNumberAt])
			}
			continue
		}
		if n := binary.BigEndian.Uint32(r.Bytes[1:5]); n != next[r.FromSender] {
			t.Fatalf("%s: record %d has the number %d, want %d", what, i, n, next[r.FromSender])
		}
		next[r.FromSender]++
	}
}

// the claim of the scenario: a transcript the recipient forged alone has the
// shape of a real one and passes the same check, and both read as the sender
// saying the script's lines
func TestForgedTranscriptVerifiesAsTheGenuineOne(t *testing.T) {
	eachCase(t, func(t *testing.T, p jcrypto.CryptoProvider, role e2e.Role) {
		sender, recipient := pair(t, p, role)
		gen, genEv := genuine(t, p, sender, recipient, script)
		fake, fakeEv := forge(t, p, recipient, sender.Card(), script)

		checkShape(t, "genuine", gen, role, script)
		checkShape(t, "forged", fake, role, script)
		if !SameShape(gen, fake) {
			t.Fatal("the forged transcript is shaped otherwise")
		}
		// fresh ephemeral keys on both: the forgery is not a copy
		for i := range gen.Records {
			if bytes.Equal(gen.Records[i].Bytes, fake.Records[i].Bytes) {
				t.Fatalf("record %d is the same in both transcripts", i)
			}
		}
		if !bytes.Equal(fake.Sender.Bytes(), sender.Card().Bytes()) || !bytes.Equal(fake.Recipient.Bytes(), recipient.Card().Bytes()) {
			t.Fatal("the forged transcript names other cards")
		}

		want := messages(script, true)
		for _, c := range []struct {
			name string
			tr   *Transcript
			ev   *Evidence
		}{{"genuine", gen, genEv}, {"forged", fake, fakeEv}} {
			said, err := Verify(p, recipient, c.ev, c.tr)
			if err != nil {
				t.Fatalf("Verify(%s): %v", c.name, err)
			}
			if !sameBodies(said, want) {
				t.Fatalf("Verify(%s) read %q, want %q", c.name, said, want)
			}
		}
	})
}

// the role of the recipient decides which handshake record carries its
// ephemeral key, and the evidence is that key
func TestEvidenceIsTheKeyOfTheRecipientsHandshakeRecord(t *testing.T) {
	eachCase(t, func(t *testing.T, p jcrypto.CryptoProvider, role e2e.Role) {
		sender, recipient := pair(t, p, role)
		for _, c := range []struct {
			name string
			make func() (*Transcript, *Evidence)
		}{
			{"genuine", func() (*Transcript, *Evidence) { return genuine(t, p, sender, recipient, script) }},
			{"forged", func() (*Transcript, *Evidence) { return forge(t, p, recipient, sender.Card(), script) }},
		} {
			tr, ev := c.make()
			at := perMessage(p)
			if role == e2e.RoleInitiator {
				at = 0
			}
			r := tr.Records[at]
			size := len(recipient.Card().Static)
			if r.FromSender || !bytes.Equal(r.Bytes[1:1+size], ev.Public) || ev.Ephemeral.Len() == 0 {
				t.Fatalf("%s: the evidence is not the key in record %d", c.name, at)
			}
			if ev.Next == nil || ev.Next.Next != nil || bytes.Equal(ev.Next.Public, ev.Public) || ev.Next.Ephemeral.Equal(ev.Ephemeral) {
				t.Fatalf("%s: no evidence of its own for the one renewal", c.name)
			}
			for _, e := range []*Evidence{ev, ev.Next} {
				if (e.KEMSecret != nil) != tr.hybrid() || (len(e.KEMPublic) != 0) != tr.hybrid() {
					t.Fatalf("%s: hybrid %v, KEM evidence of %d public bytes", c.name, tr.hybrid(), len(e.KEMPublic))
				}
			}
		}
	})
}

// without the recipient's key there is no forgery that passes: one made with
// a fresh key in its place verifies under that key, and the recipient's key
// refuses its first record, which is cryptography and not a check of names
func TestControlWithAFreshKeyIsRejected(t *testing.T) {
	eachCase(t, func(t *testing.T, p jcrypto.CryptoProvider, role e2e.Role) {
		spy := NewSpy(p)
		sender, recipient := pair(t, spy, role)
		run, err := Control(spy, recipient, sender.Card(), script)
		if err != nil {
			t.Fatalf("Control: %v", err)
		}
		t.Cleanup(run.Close)

		own, fresh := recipient.Card(), run.Stand.Card()
		if bytes.Equal(fresh.Static, own.Static) || !spy.Drew(fresh.Static) {
			t.Fatal("the control did not draw a fresh key")
		}
		if fresh.Mailbox != own.Mailbox || fresh.Queue != own.Queue || fresh.Suite != own.Suite || fresh.KEM != own.KEM {
			t.Fatalf("the fresh card %v differs from the recipient's %v in more than the key", fresh, own)
		}
		if !bytes.Equal(run.Transcript.Recipient.Bytes(), fresh.Bytes()) || !bytes.Equal(run.Transcript.Sender.Bytes(), sender.Card().Bytes()) {
			t.Fatal("the control names other cards")
		}
		checkShape(t, "control", run.Transcript, role, script)
		said, err := Verify(p, run.Stand, run.Evidence, run.Transcript)
		if err != nil {
			t.Fatalf("the control does not verify under its own key: %v", err)
		}
		if !sameBodies(said, messages(script, true)) {
			t.Fatalf("the control reads %q", said)
		}

		named := *run.Transcript
		named.Recipient = own
		_, err = Verify(p, recipient, run.Evidence, &named)
		if RefusedAt(err) != 0 || RefusedAt(run.Refusal) != 0 || !run.Rejected() || run.RefusedAt() != 0 {
			t.Fatalf("the recipient's key refuses the control with %v, the run says %v, want a refusal of record 0", err, run.Refusal)
		}
		if _, err := Verify(p, recipient, run.Evidence, run.Transcript); RefusedAt(err) != -1 || !errors.Is(err, ErrMismatch) {
			t.Fatalf("the control under its own name: %v, want a refusal of the name", err)
		}
	})
}

// a refusal at a record counts, a refusal of the name or a run that verified
// does not
func TestControlRunRejectedOnlyAtARecord(t *testing.T) {
	for _, c := range []struct {
		err  error
		at   int
		want bool
	}{
		{nil, -1, false},
		{&Mismatch{Record: -1, Reason: "the transcript names another recipient"}, -1, false},
		{fmt.Errorf("wrapped: %w", &Mismatch{Record: 3}), 3, true},
		{&Mismatch{Record: 0}, 0, true},
		{errors.New("no session"), -1, false},
	} {
		run := &ControlRun{Refusal: c.err}
		if run.RefusedAt() != c.at || run.Rejected() != c.want {
			t.Fatalf("%v: at %d rejected %v, want %d and %v", c.err, run.RefusedAt(), run.Rejected(), c.at, c.want)
		}
	}
}

// a Static that shows the recipient's public key and agrees with a fresh one
type impostor struct {
	pub []byte
	kp  *noise.KeyPair
}

func (i impostor) Public() []byte { return bytes.Clone(i.pub) }

func (i impostor) Agree(remote []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	return i.kp.Agree(remote, ctx)
}

func (i impostor) NoiseDH(remote []byte) (*secmem.Buffer, error) { return i.kp.NoiseDH(remote) }

// Verify rests on the recipient's key, the evidence, the claimed bodies and
// every byte of every record: a change to any of them is refused
func TestVerifyRefusesWhatTheRecipientCannotMakeAgain(t *testing.T) {
	eachCase(t, func(t *testing.T, p jcrypto.CryptoProvider, role e2e.Role) {
		// some thousands of Verify calls a case
		t.Parallel()
		sender, recipient := pair(t, p, role)
		tr, ev := genuine(t, p, sender, recipient, script)
		_, otherEv := forge(t, p, recipient, sender.Card(), script)

		refused := func(what string, rcp *e2e.Identity, e *Evidence, x *Transcript) {
			t.Helper()
			if _, err := Verify(p, rcp, e, x); !errors.Is(err, ErrMismatch) {
				t.Fatalf("%s: %v, want ErrMismatch", what, err)
			}
		}
		clone := func() *Transcript {
			c := *tr
			c.Records = make([]Record, len(tr.Records))
			for i, r := range tr.Records {
				r.Bytes, r.Body = bytes.Clone(r.Bytes), bytes.Clone(r.Body)
				c.Records[i] = r
			}
			return &c
		}

		refusedAt := func(what string, x *Transcript, want int) {
			t.Helper()
			if _, err := Verify(p, recipient, ev, x); RefusedAt(err) != want {
				t.Fatalf("%s: %v, want a refusal of record %d", what, err, want)
			}
		}
		rng := rand.New(rand.NewPCG(uint64(role), 19))
		for i, r := range tr.Records {
			for _, at := range flipped(p, rng) {
				x := clone()
				x.Records[i].Bytes[at] ^= 0x01
				refusedAt(fmt.Sprintf("record %d, by the sender %v, with byte %d flipped", i, r.FromSender, at), x, i)
			}
			x := clone()
			x.Records[i].Body = append(x.Records[i].Body, []byte("I agree to the deal")...)
			refusedAt(fmt.Sprintf("record %d (kind %d, dummy %v, by the sender %v) claiming another body", i, r.Kind, r.Dummy, r.FromSender), x, i)
		}
		x := clone()
		x.Records = x.Records[:1]
		refused("kk1 alone", recipient, ev, x)
		// two data records of one author out of turn: the sender's comes too
		// late to open, the recipient's is sealed with the other's body
		for _, fromSender := range []bool{true, false} {
			x := clone()
			var at []int
			for i, r := range x.Records {
				if r.Kind == KindData && r.FromSender == fromSender {
					at = append(at, i)
				}
			}
			x.Records[at[0]], x.Records[at[1]] = x.Records[at[1]], x.Records[at[0]]
			refused(fmt.Sprintf("records %d and %d swapped", at[0], at[1]), recipient, ev, x)
		}
		refused("the evidence of another session", recipient, otherEv, tr)

		x = clone()
		x.Recipient = sender.Card()
		refused("another recipient named", recipient, ev, x)

		priv, pub, err := p.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		fresh := &Evidence{Ephemeral: priv, Public: ev.Public, KEMSecret: ev.KEMSecret, KEMPublic: ev.KEMPublic, Next: ev.Next}
		t.Cleanup(fresh.Release)
		refused("another private key behind the same public one", recipient, fresh, tr)
		freshPub := &Evidence{Ephemeral: priv, Public: pub, KEMSecret: ev.KEMSecret, KEMPublic: ev.KEMPublic, Next: ev.Next}
		refused("a fresh ephemeral key", recipient, freshPub, tr)
		only := *ev
		only.Next = nil
		refused("no evidence for the renewal", recipient, &only, tr)
		only.Next = otherEv.Next
		refused("the renewal of another session", recipient, &only, tr)
		for i, r := range tr.Records {
			if r.Kind == KindData && r.Dummy {
				x := clone()
				x.Records[i].Part = !r.Part
				refused(fmt.Sprintf("record %d said to carry a part: %v", i, !r.Part), recipient, ev, x)
			}
		}
		if tr.hybrid() {
			refused("the KEM values of another session", recipient,
				&Evidence{Ephemeral: ev.Ephemeral, Public: ev.Public, KEMSecret: otherEv.KEMSecret, KEMPublic: otherEv.KEMPublic, Next: ev.Next}, tr)
		}

		kpPriv, kpPub, err := p.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		kp := noise.NewKeyPair(p, kpPriv, kpPub)
		t.Cleanup(kp.Close)
		fake, err := e2e.NewIdentityFrom(p, impostor{pub: recipient.Card().Static, kp: kp}, recipient.Card())
		if err != nil {
			t.Fatal(err)
		}
		refused("a fresh key behind the recipient's card", fake, ev, tr)
	})
}

// every byte of a record on classical c25519. A GOST Verify costs twenty times
// more, a hybrid one has eight records more, and Verify is the same code for all
// of them, so those take the clear header, the edges and a seeded sample; package
// e2e flips every byte of every part
func flipped(p jcrypto.CryptoProvider, rng *rand.Rand) []int {
	var out []int
	if p.Suite() == jcrypto.SuiteC25519 && kemOf(p) == e2e.KEMNone {
		for at := range e2e.RecordSize {
			out = append(out, at)
		}
		return out
	}
	out = []int{0, 1, 2, 3, 4, 5, partNumberAt, 40, 200, e2e.RecordSize - 17, e2e.RecordSize - 1}
	for range 16 {
		out = append(out, rng.IntN(e2e.RecordSize))
	}
	return out
}

// the forger never holds the sender's private key, and the spy, which sees
// every agreement, sees it in the genuine run and not in the forgery, nor
// when either transcript is checked. In the hybrid handshake the key must show
// both in Agree, for the tags, and in NoiseDH, for es, ss and se; in the
// classical one NoiseDH has no part
func TestForgeryNeverUsesTheSendersKey(t *testing.T) {
	eachCase(t, func(t *testing.T, p jcrypto.CryptoProvider, role e2e.Role) {
		spy := NewSpy(p)
		sender, recipient := pair(t, spy, role)
		if !spy.Drew(sender.Card().Static) || !spy.Drew(recipient.Card().Static) {
			t.Fatal("the spy did not draw the identity keys")
		}

		spy.Forget()
		gen, genEv := genuine(t, spy, sender, recipient, script)
		kem := kemOf(p)
		for _, id := range []*e2e.Identity{sender, recipient} {
			agree, noiseDH := spy.Took(id.Card().Static)
			if !agree || noiseDH != (kem == e2e.KEMMLKEM1024) || !spy.Seen(id.Card().Static, kem) {
				t.Fatalf("a genuine conversation took an identity key through Agree %v, NoiseDH %v", agree, noiseDH)
			}
		}

		spy.Forget()
		fake, fakeEv := forge(t, spy, recipient, sender.Card(), script)
		for _, c := range []struct {
			tr *Transcript
			ev *Evidence
		}{{gen, genEv}, {fake, fakeEv}} {
			if _, err := Verify(spy, recipient, c.ev, c.tr); err != nil {
				t.Fatal(err)
			}
		}
		run, err := Control(spy, recipient, sender.Card(), script)
		if err != nil {
			t.Fatal(err)
		}
		run.Close()
		if agree, noiseDH := spy.Took(sender.Card().Static); agree || noiseDH || spy.Used(sender.Card().Static) {
			t.Fatal("the sender's private key reached an agreement while forging or checking")
		}
		if !spy.Seen(recipient.Card().Static, kem) {
			t.Fatal("the forgery did without the recipient's key, so the spy missed agreements")
		}
	})
}

// the positive control wants both ledgers with the KEM and Agree alone without
// it: a spy that misses either operation must not call the key seen
func TestTheSpyTellsTheOperationsApart(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := jcrypto.NewContext(p, "test", []byte("spy"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		agree, noiseDH, hybrid, classical bool
	}{
		{false, false, false, false},
		{true, false, false, true},
		{false, true, false, false},
		{true, true, true, false},
	} {
		spy := NewSpy(p)
		priv, pub, err := spy.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		defer priv.Release()
		if c.agree {
			k, err := spy.Agree(priv, pub, ctx)
			if err != nil {
				t.Fatal(err)
			}
			k.Release()
		}
		if c.noiseDH {
			k, err := spy.NoiseDH(priv, pub)
			if err != nil {
				t.Fatal(err)
			}
			k.Release()
		}
		if got := spy.Seen(pub, e2e.KEMMLKEM1024); got != c.hybrid {
			t.Errorf("Agree %v, NoiseDH %v: seen with the KEM %v", c.agree, c.noiseDH, got)
		}
		if got := spy.Seen(pub, e2e.KEMNone); got != c.classical {
			t.Errorf("Agree %v, NoiseDH %v: seen without it %v", c.agree, c.noiseDH, got)
		}
		if got := spy.Used(pub); got != (c.agree || c.noiseDH) {
			t.Errorf("Agree %v, NoiseDH %v: used %v", c.agree, c.noiseDH, got)
		}
	}
}

func TestScriptRules(t *testing.T) {
	eachCase(t, func(t *testing.T, p jcrypto.CryptoProvider, role e2e.Role) {
		sender, recipient := pair(t, p, role)
		for _, bad := range [][]Line{
			{{FromSender: true, Dummy: true, Body: []byte("x")}},
			{{FromSender: true, Body: make([]byte, e2e.MaxBody+1)}},
			{{Body: make([]byte, e2e.MaxBody+1)}},
			{{Renewal: true, Body: []byte("x")}},
			// before the responder is known to be confirmed
			{{Renewal: true}},
		} {
			if _, _, err := Genuine(p, sender, recipient, bad); !errors.Is(err, ErrScript) {
				t.Fatalf("Genuine: %v, want ErrScript", err)
			}
			if _, _, err := Forge(p, recipient, sender.Card(), bad); !errors.Is(err, ErrScript) {
				t.Fatalf("Forge: %v, want ErrScript", err)
			}
		}

		// an empty script is the handshake and the initiator's confirmation; a
		// full body fits
		for _, lines := range [][]Line{nil, {{Body: bytes.Repeat([]byte{'a'}, e2e.MaxBody)}}} {
			tr, ev := forge(t, p, recipient, sender.Card(), lines)
			checkShape(t, "forged", tr, role, lines)
			if _, err := Verify(p, recipient, ev, tr); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// a recipient that is the sender, and a forgery for oneself, are refused by
// the session
func TestNoForgeryWithOneself(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	_, recipient := pair(t, p, e2e.RoleInitiator)
	if _, _, err := Forge(p, recipient, recipient.Card(), script); !errors.Is(err, e2e.ErrSelf) {
		t.Fatalf("Forge for oneself: %v, want ErrSelf", err)
	}
}

// the recorder keeps a copy of every draw, answers for it and hands out a copy
// as evidence; release leaves only the evidence
func TestRecorderReleasesItsCopies(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	r := &recorder{CryptoProvider: p}
	var pubs [][]byte
	for range 3 {
		priv, pub, err := r.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		priv.Release()
		pubs = append(pubs, pub)
	}
	kept := make([]*secmem.Buffer, len(r.drawn))
	for i, d := range r.drawn {
		kept[i] = d.priv
		if d.priv.Bytes() == nil {
			t.Fatalf("copy %d released with the key it copies", i)
		}
	}
	if _, err := r.evidence(pubs[1], true); err == nil {
		t.Fatal("hybrid evidence without a KEM draw")
	}
	seed, ek, err := r.GenerateKEM()
	if err != nil {
		t.Fatal(err)
	}
	kept = append(kept, r.kems[0].priv)
	hybrid, err := r.evidence(pubs[2], true)
	if err != nil {
		t.Fatal(err)
	}
	if !hybrid.KEMSecret.Equal(seed) || !bytes.Equal(hybrid.KEMPublic, ek) {
		t.Fatal("the KEM evidence is not the draw")
	}
	seed.Release()
	hybrid.Release()
	if hybrid.KEMSecret.Bytes() != nil || hybrid.Ephemeral.Bytes() != nil {
		t.Fatal("released evidence still holds a key")
	}
	ev, err := r.evidence(pubs[1], false)
	if err != nil {
		t.Fatal(err)
	}
	defer ev.Release()
	if !ev.Ephemeral.Equal(kept[1]) || !bytes.Equal(ev.Public, pubs[1]) {
		t.Fatal("the evidence is not the second draw")
	}
	if ev.Next == nil || !ev.Next.Ephemeral.Equal(kept[2]) || !bytes.Equal(ev.Next.Public, pubs[2]) || ev.Next.Next != nil {
		t.Fatal("the evidence of the renewal is not the third draw")
	}
	if _, err := r.evidence([]byte("no such key"), false); err == nil {
		t.Fatal("evidence for a key never drawn")
	}
	never := func(*secmem.Buffer) (*secmem.Buffer, error) { panic("an agreement with a key never drawn") }
	if _, err := r.with([]byte("no such key"), never); !errors.Is(err, errNoKey) {
		t.Fatalf("agreement for a key never drawn: %v", err)
	}
	r.release()
	for i, b := range kept {
		if b.Bytes() != nil {
			t.Fatalf("copy %d still held", i)
		}
	}
	if ev.Ephemeral.Bytes() == nil || ev.Next.Ephemeral.Bytes() == nil {
		t.Fatal("the evidence went with the copies")
	}
}

// SameShape tells apart two transcripts that differ in anything but the
// pseudorandom bytes of their records
func TestSameShapeSeesEveryDifferenceOutsideTheCiphertext(t *testing.T) {
	eachCase(t, func(t *testing.T, p jcrypto.CryptoProvider, role e2e.Role) {
		sender, recipient := pair(t, p, role)
		gen, _ := genuine(t, p, sender, recipient, script)
		fake, _ := forge(t, p, recipient, sender.Card(), script)
		if !SameShape(gen, fake) || !SameShape(fake, gen) {
			t.Fatal("the genuine and the forged transcript are shaped otherwise")
		}
		clone := func() *Transcript {
			c := *fake
			c.Records = make([]Record, len(fake.Records))
			for i, r := range fake.Records {
				r.Bytes, r.Body = bytes.Clone(r.Bytes), bytes.Clone(r.Body)
				c.Records[i] = r
			}
			return &c
		}
		data := func(x *Transcript, fromSender, dummy bool) int {
			for i, r := range x.Records {
				if r.Kind == KindData && r.FromSender == fromSender && r.Dummy == dummy {
					return i
				}
			}
			t.Fatal("no such record")
			return 0
		}
		for _, c := range []struct {
			name   string
			change func(x *Transcript)
		}{
			{"a record fewer", func(x *Transcript) { x.Records = x.Records[:len(x.Records)-1] }},
			{"a record more", func(x *Transcript) { x.Records = append(x.Records, x.Records[len(x.Records)-1]) }},
			{"another author", func(x *Transcript) { x.Records[3].FromSender = !x.Records[3].FromSender }},
			{"a dummy that is not", func(x *Transcript) { x.Records[data(x, true, true)].Dummy = false }},
			{"a part that is none", func(x *Transcript) {
				i := slices.IndexFunc(x.Records, func(r Record) bool { return r.Part })
				x.Records[i].Part = false
			}},
			{"another kind", func(x *Transcript) { x.Records[0].Kind = KindKK2 }},
			{"another body", func(x *Transcript) { x.Records[data(x, true, false)].Body = []byte("the meeting is off") }},
			{"a shorter record", func(x *Transcript) { x.Records[4].Bytes = x.Records[4].Bytes[:e2e.RecordSize-1] }},
			{"another first byte of kk1", func(x *Transcript) { x.Records[0].Bytes[0] ^= 0x80 }},
			{"another first byte of kk2", func(x *Transcript) { x.Records[1].Bytes[0] ^= 0x80 }},
			{"another ratchet number of the sender", func(x *Transcript) { x.Records[data(x, true, false)].Bytes[4]++ }},
			{"another ratchet number of the recipient", func(x *Transcript) { x.Records[data(x, false, false)].Bytes[1] ^= 0x01 }},
			{"another sender", func(x *Transcript) { x.Sender = recipient.Card() }},
			{"another recipient", func(x *Transcript) { x.Recipient = sender.Card() }},
		} {
			x := clone()
			c.change(x)
			if SameShape(gen, x) || SameShape(x, gen) {
				t.Errorf("%s: same shape", c.name)
			}
		}
		if gen.hybrid() {
			x := clone()
			x.Records[2].Bytes[partNumberAt] ^= 0x01
			if SameShape(gen, x) || SameShape(x, gen) {
				t.Error("another number of a part: same shape")
			}
		}
		// the ciphertext after the clear header is not compared
		x := clone()
		x.Records[data(x, true, false)].Bytes[5] ^= 0x01
		x.Records[0].Bytes[1] ^= 0x01
		if !SameShape(gen, x) {
			t.Fatal("a change in the ciphertext changed the shape")
		}
		if SameShape(nil, gen) || SameShape(gen, nil) {
			t.Fatal("a missing transcript has a shape")
		}
	})
}

// every forgery draws fresh ephemeral keys on both sides: two forgeries of one
// script share neither a key nor a record, as two genuine conversations would
func TestTwoForgeriesShareNoEphemeralKey(t *testing.T) {
	eachCase(t, func(t *testing.T, p jcrypto.CryptoProvider, role e2e.Role) {
		sender, recipient := pair(t, p, role)
		one, oneEv := forge(t, p, recipient, sender.Card(), script)
		two, twoEv := forge(t, p, recipient, sender.Card(), script)
		if !SameShape(one, two) {
			t.Fatal("two forgeries of one script are shaped otherwise")
		}
		size := len(sender.Card().Static)
		var keys [2][]byte
		for k, tr := range []*Transcript{one, two} {
			for _, r := range tr.Records {
				if r.FromSender && r.Kind != KindData {
					keys[k] = r.Bytes[1 : 1+size]
				}
			}
		}
		if keys[0] == nil || bytes.Equal(keys[0], keys[1]) {
			t.Fatal("the forged sender used one ephemeral key twice")
		}
		if bytes.Equal(oneEv.Public, twoEv.Public) || oneEv.Ephemeral.Equal(twoEv.Ephemeral) {
			t.Fatal("the recipient used one ephemeral key twice")
		}
		for i := range one.Records {
			if bytes.Equal(one.Records[i].Bytes, two.Records[i].Bytes) {
				t.Fatalf("record %d is the same in both forgeries", i)
			}
		}
	})
}
