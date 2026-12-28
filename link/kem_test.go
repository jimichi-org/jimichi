package link

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/noise"
)

// counts and tracks what the KEM does, and stands in for a provider or a peer
// that gets it wrong
type kemSpy struct {
	jcrypto.CryptoProvider
	info *jcrypto.KEMInfo
	// a public key or a ciphertext other than the genuine one
	publicKey, ciphertext func([]byte) []byte
	fail                  string

	mu                                    sync.Mutex
	generated, encapsulated, decapsulated int
	bufs                                  []*secmem.Buffer
}

var mlkem1024 = jcrypto.KEMInfo{Name: "MLKEM1024", PrivateKeySize: 64, PublicKeySize: 1568, CiphertextSize: 1568, SecretSize: 32}

var errSpy = errors.New("injected KEM failure")

func (p *kemSpy) KEMInfo() jcrypto.KEMInfo {
	if p.info != nil {
		return *p.info
	}
	return p.CryptoProvider.KEMInfo()
}

func (p *kemSpy) count(n *int, b *secmem.Buffer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	*n++
	if b != nil {
		p.bufs = append(p.bufs, b)
	}
}

func (p *kemSpy) GenerateKEM() (*secmem.Buffer, []byte, error) {
	if p.fail == "generate" {
		return nil, nil, errSpy
	}
	priv, pub, err := p.CryptoProvider.GenerateKEM()
	p.count(&p.generated, priv)
	if err == nil && p.publicKey != nil {
		pub = p.publicKey(pub)
	}
	return priv, pub, err
}

func (p *kemSpy) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	if p.fail == "encapsulate" {
		return nil, nil, errSpy
	}
	k, ct, err := p.CryptoProvider.Encapsulate(pub)
	p.count(&p.encapsulated, k)
	if err == nil && p.ciphertext != nil {
		ct = p.ciphertext(ct)
	}
	return k, ct, err
}

func (p *kemSpy) Decapsulate(priv *secmem.Buffer, ct []byte) (*secmem.Buffer, error) {
	if p.fail == "decapsulate" {
		return nil, errSpy
	}
	k, err := p.CryptoProvider.Decapsulate(priv, ct)
	p.count(&p.decapsulated, k)
	return k, err
}

func (p *kemSpy) calls() [3]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return [3]int{p.generated, p.encapsulated, p.decapsulated}
}

func (p *kemSpy) live() (n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, b := range p.bufs {
		if b.Bytes() != nil {
			n++
		}
	}
	return n
}

func providerOf(t *testing.T, s jcrypto.Suite) jcrypto.CryptoProvider {
	t.Helper()
	p, err := suite.New(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// a provider whose KEM is gone or is another one opens no link of any mode, and
// not a byte leaves for the socket: nothing falls back to the classical link
func TestABrokenKEMReachesNoSocket(t *testing.T) {
	absent, foreign := jcrypto.KEMInfo{}, mlkem1024
	foreign.Name = "MLKEM768"
	_, errForeign := KEMDefault.Resolve(&kemSpy{CryptoProvider: providerOf(t, jcrypto.SuiteC25519), info: &foreign})
	f := flights(t, jcrypto.SuiteC25519, modePeer)
	for _, tc := range []struct {
		name  string
		info  *jcrypto.KEMInfo
		kem   KEM
		suite jcrypto.Suite
		want  error
	}{
		{"no KEM", &absent, KEMDefault, jcrypto.SuiteC25519, jcrypto.ErrNoKEM},
		{"another KEM", &foreign, KEMDefault, jcrypto.SuiteC25519, errForeign},
		{"ML-KEM asked of GOST", nil, KEMMLKEM1024, jcrypto.SuiteGOST, jcrypto.ErrNoKEM},
	} {
		p := &kemSpy{CryptoProvider: providerOf(t, tc.suite), info: tc.info}
		for mode, dial := range []DialConfig{
			{Anonymous: true, KEM: tc.kem},
			{Peer: Peer{LinkPub: f.peer.StaticPub}, KEM: tc.kem},
			{Local: &f.local, Peer: Peer{LinkPub: f.peer.StaticPub}, KEM: tc.kem},
		} {
			s := &scriptedSocket{}
			c, err := DialWithConfig(s, p, dial)
			if c != nil || !errors.Is(err, ErrHandshake) || !errors.Is(err, tc.want) || s.writes != 0 || !s.closed {
				t.Errorf("%s, mode %d: Dial = %v with %d writes; want %v and none", tc.name, mode, err, s.writes, tc.want)
			}
		}
		s := &scriptedSocket{input: bytes.Clone(f.first)}
		c, err := AcceptWithConfig(s, p, AcceptConfig{Local: f.peer, AllowAnonymous: true, KEM: tc.kem})
		if c != nil || !errors.Is(err, ErrHandshake) || !errors.Is(err, tc.want) || s.writes != 0 || len(s.input) != len(f.first) || !s.closed {
			t.Errorf("%s: Accept = %v with %d writes; want %v before the socket is used", tc.name, err, s.writes, tc.want)
		}
	}
}

func TestDialConfigNamesItsMode(t *testing.T) {
	f := flights(t, jcrypto.SuiteC25519, modePeer)
	key := f.peer.StaticPub
	for _, tc := range []struct {
		name string
		cfg  DialConfig
		want error
	}{
		{"nothing set", DialConfig{}, errNoLinkKey},
		{"an empty key", DialConfig{Peer: Peer{LinkPub: []byte{}}}, errNoLinkKey},
		{"a local key and no peer key", DialConfig{Local: &f.local}, errNoLinkKey},
		{"an identity without a key", DialConfig{Peer: Peer{Identity: key}}, errIdentityWithoutKey},
		{"an anonymous identity", DialConfig{Peer: Peer{Identity: key}, Anonymous: true}, errIdentityWithoutKey},
		{"an anonymous peer key", DialConfig{Peer: Peer{LinkPub: key}, Anonymous: true}, errAnonymousWithKeys},
		{"an anonymous local key", DialConfig{Local: &f.local, Anonymous: true}, errAnonymousWithKeys},
	} {
		s := &scriptedSocket{}
		if c, err := DialWithConfig(s, f.p, tc.cfg); c != nil || !errors.Is(err, ErrHandshake) || !errors.Is(err, tc.want) || s.writes != 0 || !s.closed {
			t.Errorf("%s: %v with %d writes; want %v and none", tc.name, err, s.writes, tc.want)
		}
	}
}

// both sides of one connection with a KEM choice each, and what each wrote
type meeting struct {
	dial, accept    *Conn
	dialErr, accErr error
	sent, answered  [][]byte
}

func meet(t *testing.T, mode byte, i, r Local, pi, pr jcrypto.CryptoProvider, ki, kr KEM, change func(msg []byte, turn int) []byte) meeting {
	t.Helper()
	a, b := net.Pipe()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	wa, wb := &written{Conn: a}, &written{Conn: b}
	var ca, cb net.Conn = wa, wb
	if change != nil {
		ca, cb = &changing{Conn: wa, change: change, turn: 0}, &changing{Conn: wb, change: change, turn: 1}
	}
	var m meeting
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.accept, m.accErr = AcceptWithConfig(cb, pr, AcceptConfig{Local: r, AllowAnonymous: mode == modeAnonymous, KEM: kr,
			Peers: func(addr string) (Peer, bool) { return Peer{LinkPub: i.StaticPub}, addr == i.Addr }})
	}()
	cfg := DialConfig{Anonymous: true, KEM: ki}
	if mode != modeAnonymous {
		cfg = DialConfig{Peer: Peer{LinkPub: r.StaticPub}, KEM: ki}
	}
	if mode == modePeer {
		cfg.Local = &i
	}
	m.dial, m.dialErr = DialWithConfig(ca, pi, cfg)
	if m.dial == nil {
		_ = a.Close()
	}
	<-done
	t.Cleanup(func() {
		for _, c := range []*Conn{m.dial, m.accept} {
			if c != nil {
				_ = c.Close()
			}
		}
	})
	m.sent, m.answered = wa.out, wb.out
	return m
}

// what arrives in place of the first message in its direction
type changing struct {
	net.Conn
	change func(msg []byte, turn int) []byte
	turn   int
	once   sync.Once
}

func (c *changing) Write(b []byte) (int, error) {
	out := b
	c.once.Do(func() { out = c.change(bytes.Clone(b), c.turn) })
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	if len(out) < len(b) {
		_ = c.Conn.Close()
	}
	return len(b), nil
}

func eachLinkMode(t *testing.T, run func(t *testing.T, mode byte)) {
	t.Helper()
	for mode, name := range []string{"nn", "nk", "kk"} {
		t.Run(name, func(t *testing.T) { run(t, byte(mode)) })
	}
}

// a hybrid and a classical side never meet, and the size of what either sends
// does not say which it is: the listener opens the envelope, finds another
// version and closes without an answer. Sides set alike do meet, whichever way
// they were set
func TestKEMMustMatch(t *testing.T) {
	eachLinkMode(t, func(t *testing.T, mode byte) {
		f := flights(t, jcrypto.SuiteC25519, mode)
		for _, tc := range []struct {
			dial, accept KEM
			exchanges    int
			ok           bool
		}{
			{KEMDefault, KEMDefault, 1, true}, {KEMDefault, KEMMLKEM1024, 1, true}, {KEMNone, KEMNone, 0, true},
			{KEMNone, KEMDefault, 0, false}, {KEMNone, KEMMLKEM1024, 0, false}, {KEMDefault, KEMNone, 0, false},
		} {
			pi, pr := &kemSpy{CryptoProvider: f.p}, &kemSpy{CryptoProvider: f.p}
			m := meet(t, mode, f.local, f.peer, pi, pr, tc.dial, tc.accept, nil)
			if ok := m.dialErr == nil && m.accErr == nil; ok != tc.ok {
				t.Fatalf("%s to %s: %v / %v", tc.dial, tc.accept, m.dialErr, m.accErr)
			}
			if len(m.sent) != 1 || len(m.sent[0]) != 2112 {
				t.Fatalf("%s to %s: the dialler wrote %d times", tc.dial, tc.accept, len(m.sent))
			}
			if tc.ok {
				if len(m.answered) != 1 || len(m.answered[0]) != 2112 {
					t.Fatalf("%s to %s: an answer of another size", tc.dial, tc.accept)
				}
				if pi.calls() != [3]int{tc.exchanges, 0, tc.exchanges} || pr.calls() != [3]int{0, tc.exchanges, 0} {
					t.Fatalf("%s to %s: KEM calls %v and %v", tc.dial, tc.accept, pi.calls(), pr.calls())
				}
				continue
			}
			if !errors.Is(m.dialErr, ErrHandshake) || !errors.Is(m.accErr, ErrHandshake) || len(m.answered) != 0 || pr.calls() != [3]int{} {
				t.Fatalf("%s to %s: %v / %v, %d answers", tc.dial, tc.accept, m.dialErr, m.accErr, len(m.answered))
			}
		}
	})

	// only the anonymous hello shows its version. Rewritten on the way it can get
	// an answer, as any hello of NN can, but not one the initiator takes: the
	// header is in the prologue
	f := flights(t, jcrypto.SuiteC25519, modeAnonymous)
	for _, ki := range []KEM{KEMNone, KEMDefault} {
		kr, version := KEMDefault, byte(7)
		if ki == KEMDefault {
			kr, version = KEMNone, 6
		}
		m := meet(t, modeAnonymous, f.local, f.peer, f.p, f.p, ki, kr, func(msg []byte, turn int) []byte {
			if turn == 0 {
				msg[32] = version
			}
			return msg
		})
		if m.dial != nil || !errors.Is(m.dialErr, ErrHandshake) {
			t.Fatal("a rewritten version byte joined a hybrid and a classical side")
		}
	}
}

type span struct {
	name     string
	from, to int
}

// the fields of both hybrid messages on the wire
func hybridSpans(mode byte) (first, second []span) {
	at := 0
	add := func(to *[]span, name string, n int) {
		*to = append(*to, span{name, at, at + n})
		at += n
	}
	for _, f := range []struct {
		name string
		n    int
	}{{"key of the envelope", 32}, {"version", 1}, {"mode", 1}, {"address length", 1}, {"address", 64}, {"e", 32}, {"ek", 1568}} {
		add(&first, f.name, f.n)
	}
	if mode == modeAnonymous {
		add(&first, "payload", 397)
	} else {
		add(&first, "ek tag", 16)
		add(&first, "payload", 365)
		add(&first, "payload tag", 16)
	}
	add(&first, "tag of the envelope", 16)
	at = 0
	add(&second, "e", 32)
	add(&second, "ct", 1568)
	add(&second, "ct tag", 16)
	add(&second, "payload", 480)
	add(&second, "payload tag", 16)
	return first, second
}

func TestHybridLinkRefusesAChangedByte(t *testing.T) {
	eachLinkMode(t, func(t *testing.T, mode byte) {
		f := flights(t, jcrypto.SuiteC25519, mode)
		first, second := hybridSpans(mode)
		if first[len(first)-1].to != 2112 || second[len(second)-1].to != 2112 {
			t.Fatal("the fields do not add up to a message")
		}
		for at, spans := range [][]span{first, second} {
			for _, s := range spans {
				for _, pos := range []int{s.from, s.to - 1} {
					pi, pr := &kemSpy{CryptoProvider: f.p}, &kemSpy{CryptoProvider: f.p}
					m := meet(t, mode, f.local, f.peer, pi, pr, KEMDefault, KEMDefault, func(msg []byte, turn int) []byte {
						if turn == at {
							msg[pos] ^= 1
						}
						return msg
					})
					if m.dial != nil || !errors.Is(m.dialErr, ErrHandshake) {
						t.Fatalf("message %d, %s, byte %d: the initiator got a link", at+1, s.name, pos)
					}
					if pi.live() != 0 || pr.live() != 0 {
						t.Fatalf("message %d, %s: a KEM secret outlived the refusal", at+1, s.name)
					}
					// only the anonymous hello has nothing that opens before the answer
					if at == 0 && mode != modeAnonymous && (len(m.answered) != 0 || pr.calls() != [3]int{}) {
						t.Fatalf("message 1, %s: %d answers and KEM calls %v", s.name, len(m.answered), pr.calls())
					}
				}
			}
		}
	})
}

func TestHybridLinkRefusesTruncationAndReordering(t *testing.T) {
	eachLinkMode(t, func(t *testing.T, mode byte) {
		f := flights(t, jcrypto.SuiteC25519, mode)
		first, second := hybridSpans(mode)
		refused := func(what string, turn int, change func([]byte) []byte) {
			t.Helper()
			pi, pr := &kemSpy{CryptoProvider: f.p}, &kemSpy{CryptoProvider: f.p}
			m := meet(t, mode, f.local, f.peer, pi, pr, KEMDefault, KEMDefault, func(msg []byte, at int) []byte {
				if at == turn {
					return change(msg)
				}
				return msg
			})
			if m.dial != nil || !errors.Is(m.dialErr, ErrHandshake) || pi.live() != 0 || pr.live() != 0 {
				t.Fatalf("message %d, %s: %v, %d and %d KEM secrets live", turn+1, what, m.dialErr, pi.live(), pr.live())
			}
		}
		for turn, spans := range [][]span{first, second} {
			cuts := []int{1, 527, 528, 1056, 1584, 2111}
			for _, s := range spans {
				cuts = append(cuts, s.from)
			}
			for _, n := range cuts {
				refused("a cut", turn, func(msg []byte) []byte { return msg[:n] })
			}
			for i := range 4 {
				for j := range i {
					refused("two blocks exchanged", turn, func(msg []byte) []byte {
						x, y := bytes.Clone(msg[i*528:(i+1)*528]), bytes.Clone(msg[j*528:(j+1)*528])
						if bytes.Equal(x, y) {
							t.Fatal("the blocks to exchange are equal")
						}
						copy(msg[i*528:], y)
						copy(msg[j*528:], x)
						return msg
					})
				}
			}
		}
	})
}

// 3329 in the first coefficient of the key, FIPS 203, 7.2
func outOfRange(ek []byte) []byte {
	ek[0], ek[1] = 0x01, ek[1]&0xf0|0x0d
	return ek
}

func TestHybridLinkRefusesABadKEMValueUnderAGenuineTag(t *testing.T) {
	eachLinkMode(t, func(t *testing.T, mode byte) {
		f := flights(t, jcrypto.SuiteC25519, mode)
		pi, pr := &kemSpy{CryptoProvider: f.p, publicKey: outOfRange}, &kemSpy{CryptoProvider: f.p}
		m := meet(t, mode, f.local, f.peer, pi, pr, KEMDefault, KEMDefault, nil)
		if m.accept != nil || !errors.Is(m.accErr, jcrypto.ErrBadPublicKey) || !errors.Is(m.accErr, ErrHandshake) || len(m.answered) != 0 {
			t.Fatalf("a key out of range: %v, %d answers", m.accErr, len(m.answered))
		}
		if m.dial != nil || pi.live() != 0 || pr.live() != 0 {
			t.Fatal("a key out of range left a link or a secret")
		}

		_, foreign, err := f.p.Encapsulate(mustKEMKey(t, f.p))
		if err != nil {
			t.Fatal(err)
		}
		pi, pr = &kemSpy{CryptoProvider: f.p}, &kemSpy{CryptoProvider: f.p, ciphertext: func([]byte) []byte { return foreign }}
		m = meet(t, mode, f.local, f.peer, pi, pr, KEMDefault, KEMDefault, nil)
		if m.dial != nil || !errors.Is(m.dialErr, noise.ErrMessage) || pi.calls()[2] != 1 || pi.live() != 0 {
			t.Fatalf("a foreign ciphertext: %v, KEM calls %v, %d secrets live", m.dialErr, pi.calls(), pi.live())
		}
	})
}

func mustKEMKey(t *testing.T, p jcrypto.CryptoProvider) []byte {
	t.Helper()
	priv, pub, err := p.GenerateKEM()
	if err != nil {
		t.Fatal(err)
	}
	priv.Release()
	return pub
}

// what a responder spends on a hello it did not ask for
func accept(t *testing.T, p *kemSpy, f flightFixture, hello []byte) (answered int, err error) {
	t.Helper()
	s := &scriptedSocket{input: hello}
	c, err := AcceptWithConfig(s, p, AcceptConfig{Local: f.peer, AllowAnonymous: f.mode == modeAnonymous,
		Peers: func(string) (Peer, bool) { return Peer{LinkPub: f.local.StaticPub}, true }})
	if c != nil {
		_ = c.Close()
	}
	return s.writes, err
}

// in NK and KK a tag fails before the KEM, garbage and a KK hello from someone
// without the initiator's static key included; only a genuine hello costs an
// encapsulation. NN has no tag in its hello: the modulus check of the key and
// the zero payload are all that stand before the encapsulation
func TestGarbageDoesNotReachTheKEM(t *testing.T) {
	for _, mode := range []byte{modeClient, modePeer} {
		f := flights(t, jcrypto.SuiteC25519, mode)
		seal := func(message []byte) []byte {
			flight, err := sealFlight(f.p, f.f, mode, f.peer.StaticPub, f.header, message)
			if err != nil {
				t.Fatal(err)
			}
			return flight
		}
		garbage := bytes.Repeat([]byte{0xA7}, 2112)
		// a genuine ephemeral key and garbage after it
		behind := func(genuine []byte) []byte {
			return append(bytes.Clone(genuine[:32]), garbage[:len(genuine)-32]...)
		}
		hellos := map[string][]byte{"garbage": garbage, "garbage behind the key of the envelope": behind(f.first),
			"a good envelope over garbage": seal(garbage[:len(f.message)]), "a good envelope over garbage behind a genuine e": seal(behind(f.message))}
		if mode == modePeer {
			stranger := flights(t, jcrypto.SuiteC25519, modePeer).local
			stranger.StaticPub = f.local.StaticPub
			g, err := formatOf(f.p, KEMDefault)
			if err != nil {
				t.Fatal(err)
			}
			hs, err := newHandshake(f.p, g, modePeer, true, stranger, Peer{LinkPub: f.peer.StaticPub}, f.header)
			if err != nil {
				t.Fatal(err)
			}
			defer hs.Close()
			msg, err := hs.WriteMessage(make([]byte, g.firstPayload(modePeer)))
			if err != nil {
				t.Fatal(err)
			}
			hellos["a KK hello without the static key of its initiator"] = seal(msg)
		}
		for name, hello := range hellos {
			p := &kemSpy{CryptoProvider: f.p}
			if n, err := accept(t, p, f, hello); n != 0 || !errors.Is(err, noise.ErrMessage) || p.calls() != [3]int{} {
				t.Errorf("mode %d, %s: %d answers, %v, KEM calls %v", mode, name, n, err, p.calls())
			}
		}
		p := &kemSpy{CryptoProvider: f.p}
		if n, err := accept(t, p, f, bytes.Clone(f.first)); n != 1 || err != nil || p.calls() != [3]int{0, 1, 0} {
			t.Errorf("mode %d, the genuine hello: %d answers, %v, KEM calls %v", mode, n, err, p.calls())
		}
	}

	f := flights(t, jcrypto.SuiteC25519, modeAnonymous)
	_, eph, err := f.p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	hello := func(ek []byte) []byte {
		out := append(append(appendHeader(make([]byte, 32), 7, 0, ""), eph...), ek...)
		return append(out, make([]byte, 2112-len(out))...)
	}
	p := &kemSpy{CryptoProvider: f.p}
	if n, err := accept(t, p, f, hello(outOfRange(mustKEMKey(t, f.p)))); n != 0 || !errors.Is(err, jcrypto.ErrBadPublicKey) {
		t.Errorf("an NN key out of range: %d answers, %v", n, err)
	}
	p = &kemSpy{CryptoProvider: f.p}
	if n, err := accept(t, p, f, hello(mustKEMKey(t, f.p))); n != 1 || err != nil || p.calls() != [3]int{0, 1, 0} {
		t.Errorf("a made-up NN hello: %d answers, %v, KEM calls %v; want one encapsulation", n, err, p.calls())
	}
	p = &kemSpy{CryptoProvider: f.p}
	bad := hello(mustKEMKey(t, f.p))
	bad[2095] = 1
	if n, err := accept(t, p, f, bad); n != 0 || !errors.Is(err, noise.ErrMessage) || p.calls() != [3]int{} {
		t.Errorf("an NN hello with a payload: %d answers, %v, KEM calls %v", n, err, p.calls())
	}
}

func TestKEMFailureEndsTheHandshake(t *testing.T) {
	eachLinkMode(t, func(t *testing.T, mode byte) {
		f := flights(t, jcrypto.SuiteC25519, mode)
		for _, op := range []string{"generate", "encapsulate", "decapsulate"} {
			pi, pr := &kemSpy{CryptoProvider: f.p, fail: op}, &kemSpy{CryptoProvider: f.p, fail: op}
			if op == "encapsulate" {
				pi.fail = ""
			} else {
				pr.fail = ""
			}
			m := meet(t, mode, f.local, f.peer, pi, pr, KEMDefault, KEMDefault, nil)
			err := m.dialErr
			if op == "encapsulate" {
				err = m.accErr
			}
			if m.dial != nil || !errors.Is(m.dialErr, ErrHandshake) || !errors.Is(err, errSpy) || pi.live() != 0 {
				t.Fatalf("a failing %s: %v / %v, %d secrets live", op, m.dialErr, m.accErr, pi.live())
			}
			other := m.accErr
			if op == "encapsulate" {
				other = m.dialErr
			}
			if !errors.Is(err, ErrLocal) || errors.Is(other, ErrLocal) {
				t.Fatalf("a failing %s: the side it fails at says %v and the other %v, want ErrLocal of the first alone", op, err, other)
			}
		}
	})
}

// the shortest and the longest address leave every message at its one size
func TestHybridMessagesHaveOneSize(t *testing.T) {
	for _, tc := range []struct {
		mode          byte
		selector      int
		first, second int
	}{{modeAnonymous, 0, 397, 480}, {modeClient, 0, 365, 480}, {modePeer, 1, 365, 480}, {modePeer, 64, 365, 480}} {
		fx := flights(t, jcrypto.SuiteC25519, tc.mode)
		f, err := formatOf(fx.p, KEMDefault)
		if err != nil {
			t.Fatal(err)
		}
		header := appendHeader(nil, f.version, tc.mode, strings.Repeat("a", tc.selector))
		if a, b := f.firstPayload(tc.mode), f.secondPayload(); a != tc.first || b != tc.second {
			t.Fatalf("mode %d with %d bytes of address: payloads of %d and %d, want %d and %d", tc.mode, tc.selector, a, b, tc.first, tc.second)
		}
		ini, err := newHandshake(fx.p, f, tc.mode, true, fx.local, Peer{LinkPub: fx.peer.StaticPub}, header)
		if err != nil {
			t.Fatal(err)
		}
		defer ini.Close()
		resp, err := newHandshake(fx.p, f, tc.mode, false, fx.peer, Peer{LinkPub: fx.local.StaticPub}, header)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Close()
		first, err := ini.WriteMessage(make([]byte, tc.first))
		if err != nil || len(first) != 1997 {
			t.Fatalf("mode %d: a first message of %d bytes: %v", tc.mode, len(first), err)
		}
		if flight, err := sealFlight(fx.p, f, tc.mode, fx.peer.StaticPub, header, first); err != nil || len(flight) != 2112 {
			t.Fatalf("mode %d: a first flight of %d bytes: %v", tc.mode, len(flight), err)
		}
		if _, err := resp.ReadMessage(first); err != nil {
			t.Fatal(err)
		}
		second, err := resp.WriteMessage(make([]byte, tc.second))
		if err != nil || len(second) != 2112 {
			t.Fatalf("mode %d: a second message of %d bytes: %v", tc.mode, len(second), err)
		}
		if _, err := ini.ReadMessage(second); err != nil {
			t.Fatal(err)
		}
	}
}

// the fixed KEM values of noise/testdata/hybrid.json
type hybridFixture struct {
	jcrypto.CryptoProvider
	t               *testing.T
	seed, ek, k, ct string
}

func (p *hybridFixture) GenerateKEM() (*secmem.Buffer, []byte, error) {
	return fixedSecret(p.t, p.seed), unhex(p.t, p.ek), nil
}

func (p *hybridFixture) Encapsulate([]byte) (*secmem.Buffer, []byte, error) {
	return fixedSecret(p.t, p.k), unhex(p.t, p.ct), nil
}

func basePoint(t *testing.T, p jcrypto.CryptoProvider, priv *secmem.Buffer) []byte {
	t.Helper()
	base := make([]byte, 32)
	base[0] = 9
	pub, err := p.NoiseDH(priv, base)
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Release()
	return bytes.Clone(pub.Bytes())
}

// the hybrid handshakes under the real prologue, wire.Version 2 and the address
// relay-1:9000, computed by the Python implementation behind
// link/testdata/link.json: SHA-256 of each message of the handshake, the first
// without its envelope, the transcript hash and the Split keys. idI is 32 bytes 11 and idR 32 bytes 22
func TestHybridLinkVectors(t *testing.T) {
	raw, err := os.ReadFile("../noise/testdata/hybrid.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ SI, SR, EI, ER, Seed, EK, CT, K string }
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	idI, idR := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	for _, tc := range []struct {
		name          string
		mode          byte
		idI, idR      []byte
		first, second string
		sid, i2r, r2i string
	}{
		{"NN", modeAnonymous, nil, nil, "f4dfb8e256539a2ba0a757c89c000b7efbc475cc51d45bd437ff702a12e25c95", "d03223ce9b17b2357cfd994bd14262473271745594239dfb7676d12ba85c0b22",
			"f64e2a53c656df86e1e814330329efc640b6f00f6a4d33c75845d518d5a5fa0a", "b20cb950add1b6802b0d89c99511f03a3fd4ef7fc4992deddb2e8d6acb70eba3", "1a3762ee919ae8846299536d706c74d14a6e24a128a8be4944fa4b3edde94970"},
		{"NK", modeClient, nil, nil, "2be0ce00aae1a9e8dc1c94b5dd7acf357b66007fbbb3268837f92090d54652cb", "3fa3f30bc15cd7efa9f7a89b3e7dafd78a130e9470cf215ba990989b27791dab",
			"1af01152c2e6aa8d2c8e9b131b62fd6631c765d2af7dde67ffc29da99c01f338", "621c89a2568c2bb634845cfcf75d3c70dd99fa44286d5c9b2291191dd670d1df", "4df41f8f13b9f79387cedbbfd6c1b8f044cedb0957b2dfc86c2ad14ccc6aa39e"},
		{"NK, idR", modeClient, nil, idR, "8b7fe63e39374f71002d1fcd12b5dbd893fbd982fc1c16a7c54d9adebc8804b7", "f046427f1ef0f8c337c8283abdfa87e11aeadb00326b218b1b0ca3a29923274a",
			"795dd16f2ecc17260c7774288f6a237bddb0165caf9541b5564c8e564b493ee9", "621c89a2568c2bb634845cfcf75d3c70dd99fa44286d5c9b2291191dd670d1df", "4df41f8f13b9f79387cedbbfd6c1b8f044cedb0957b2dfc86c2ad14ccc6aa39e"},
		{"KK", modePeer, nil, nil, "bed241faca0277fd4263509d5923bdb1f9f0a177fbbeae0a3aacd5eb78de4f75", "c54d673ad1ea3e37fa39dcf89068aaf7d9301318bd131f98c95c39301be7325c",
			"116aa4f2672aa1c04663180fb0c66e15050d6ff266455bab602e0476d62c56c6", "9c2603e7e41c2ac13c3835973ac240d4d00a306b0f7f13ffa4be644c1941cfea", "ee77821b0806759444448ceedb12e4773ad53eef2d0fcbd73372b73c937de978"},
		{"KK, idI and idR", modePeer, idI, idR, "596944feb0f384e6cb3a44959ec4ea6ca3495cedcd830f9397e7c62d2dc89191", "548abe08abf81c3f4a3754c59a09aa725352e3045bd5d4fb8195d9ed9bdd7b81",
			"82f7cf11b18fd461bc90584da6058ee89ec2cc4d43f87dc93440713e6100fc37", "9c2603e7e41c2ac13c3835973ac240d4d00a306b0f7f13ffa4be644c1941cfea", "ee77821b0806759444448ceedb12e4773ad53eef2d0fcbd73372b73c937de978"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := providerOf(t, jcrypto.SuiteC25519)
			static := func(s, addr string, id []byte) Local {
				priv := fixedSecret(t, s)
				t.Cleanup(priv.Release)
				return Local{StaticPriv: priv, StaticPub: basePoint(t, p, priv), Identity: id, Addr: addr}
			}
			i, r := static(v.SI, "relay-1:9000", tc.idI), static(v.SR, "", tc.idR)
			fixture := func(eph string) *hybridFixture {
				priv := fixedSecret(t, eph)
				defer priv.Release()
				keys := [][2]string{{eph, hex.EncodeToString(basePoint(t, p, priv))}}
				return &hybridFixture{&fixedProvider{CryptoProvider: p, t: t, keys: keys}, t, v.Seed, v.EK, v.K, v.CT}
			}
			pi, pr := fixture(v.EI), fixture(v.ER)
			f, err := formatOf(p, KEMDefault)
			if err != nil {
				t.Fatal(err)
			}
			selector := ""
			if tc.mode == modePeer {
				selector = i.Addr
			}
			header := appendHeader(nil, 7, tc.mode, selector)
			ini, err := newHandshake(pi, f, tc.mode, true, i, Peer{LinkPub: r.StaticPub, Identity: tc.idR}, header)
			if err != nil {
				t.Fatal(err)
			}
			defer ini.Close()
			resp, err := newHandshake(pr, f, tc.mode, false, r, Peer{LinkPub: i.StaticPub, Identity: tc.idI}, header)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Close()
			first, err := ini.WriteMessage(make([]byte, f.firstPayload(tc.mode)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := resp.ReadMessage(first); err != nil {
				t.Fatal(err)
			}
			second, err := resp.WriteMessage(make([]byte, f.secondPayload()))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ini.ReadMessage(second); err != nil {
				t.Fatal(err)
			}
			if a, b := hex.EncodeToString(p.Hash(first)), hex.EncodeToString(p.Hash(second)); a != tc.first || b != tc.second {
				t.Fatalf("the messages hash to %s and %s", a, b)
			}
			for name, hs := range map[string]*noise.HandshakeState{"initiator": ini, "responder": resp} {
				i2r, r2i, sid, err := hs.Split()
				if err != nil {
					t.Fatal(err)
				}
				if hex.EncodeToString(sid) != tc.sid || hex.EncodeToString(i2r.Bytes()) != tc.i2r || hex.EncodeToString(r2i.Bytes()) != tc.r2i {
					t.Errorf("%s: h or the Split keys differ from the known answer", name)
				}
				i2r.Release()
				r2i.Release()
			}

			// the public calls put the same bytes on the wire
			a, b := net.Pipe()
			_ = a.SetDeadline(time.Now().Add(5 * time.Second))
			_ = b.SetDeadline(time.Now().Add(5 * time.Second))
			wa, wb := &written{Conn: a}, &written{Conn: b}
			accepted := make(chan *Conn, 1)
			go func() {
				c, err := AcceptWithConfig(wb, pr, AcceptConfig{Local: r, AllowAnonymous: true,
					Peers: func(string) (Peer, bool) { return Peer{LinkPub: i.StaticPub, Identity: tc.idI}, true }})
				if err != nil {
					t.Error(err)
					_ = b.Close()
				}
				accepted <- c
			}()
			cfg := DialConfig{Anonymous: true}
			if tc.mode != modeAnonymous {
				cfg = DialConfig{Peer: Peer{LinkPub: r.StaticPub, Identity: tc.idR}}
			}
			if tc.mode == modePeer {
				cfg.Local = &i
			}
			c, err := DialWithConfig(wa, pi, cfg)
			if err != nil {
				t.Fatal(err)
			}
			s := <-accepted
			if s == nil {
				t.FailNow()
			}
			_ = c.Close()
			_ = s.Close()
			_, sentHeader, sent, err := openFlight(p, f, AcceptConfig{Local: r, AllowAnonymous: true}, wa.out[0])
			if err != nil || !bytes.Equal(sentHeader, header) || !bytes.Equal(sent, first) || !bytes.Equal(wb.out[0], second) {
				t.Fatal("a link writes other messages than the known answer")
			}
		})
	}
}
