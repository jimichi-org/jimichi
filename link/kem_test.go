package link

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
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
	suite *jcrypto.Suite
	info  *jcrypto.KEMInfo
	// a public key or a ciphertext other than the genuine one
	publicKey, ciphertext func([]byte) []byte
	fail                  string
	// a secret of either side in place of the genuine one
	secret func(*secmem.Buffer) *secmem.Buffer

	mu                                    sync.Mutex
	generated, encapsulated, decapsulated int
	bufs                                  []*secmem.Buffer
}

var errSpy = errors.New("injected KEM failure")

func (p *kemSpy) Suite() jcrypto.Suite {
	if p.suite != nil {
		return *p.suite
	}
	return p.CryptoProvider.Suite()
}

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
	if err == nil && p.secret != nil {
		k = p.secret(k)
		p.count(new(int), k)
	}
	return k, ct, err
}

func (p *kemSpy) Decapsulate(priv *secmem.Buffer, ct []byte) (*secmem.Buffer, error) {
	if p.fail == "decapsulate" {
		return nil, errSpy
	}
	k, err := p.CryptoProvider.Decapsulate(priv, ct)
	p.count(&p.decapsulated, k)
	if err == nil && p.secret != nil {
		k = p.secret(k)
		p.count(new(int), k)
	}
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

func TestParseKEM(t *testing.T) {
	for s, want := range map[string]KEM{"suite": KEMDefault, "none": KEMNone, "mlkem1024": KEMMLKEM1024} {
		if k, err := ParseKEM(s); err != nil || k != want || k.String() != s {
			t.Errorf("ParseKEM(%q) = %v, %v", s, k, err)
		}
	}
	for _, s := range []string{"", "MLKEM1024", "mlkem768", "None", " none", "KEM(3)"} {
		if _, err := ParseKEM(s); err == nil {
			t.Errorf("ParseKEM(%q) took it", s)
		}
	}
	var zero KEM
	if zero != KEMDefault {
		t.Error("the zero value is not the KEM of the suite")
	}
}

func TestResolveKEM(t *testing.T) {
	absent, known, foreign, broken, other := &jcrypto.KEMInfo{}, mlkem1024, mlkem1024, mlkem1024, jcrypto.Suite(9)
	foreign.Name, foreign.PublicKeySize, foreign.CiphertextSize = "MLKEM768", 1184, 1088
	resized := mlkem1024
	resized.PublicKeySize--
	broken.SecretSize = 0
	c, g := jcrypto.SuiteC25519, jcrypto.SuiteGOST
	for _, tc := range []struct {
		choice KEM
		suite  jcrypto.Suite
		info   *jcrypto.KEMInfo
		want   KEM
		err    error
	}{
		{KEMDefault, c, &known, KEMMLKEM1024, nil},
		{KEMDefault, c, absent, 0, jcrypto.ErrNoKEM},
		{KEMDefault, g, absent, KEMNone, nil},
		{KEMNone, c, absent, KEMNone, nil},
		{KEMNone, c, &known, KEMNone, nil},
		{KEMNone, c, &foreign, KEMNone, nil},
		{KEMNone, g, absent, KEMNone, nil},
		{KEMNone, g, &known, KEMNone, nil},
		{KEMMLKEM1024, c, &known, KEMMLKEM1024, nil},
		{KEMMLKEM1024, c, absent, 0, jcrypto.ErrNoKEM},
		{KEMMLKEM1024, g, absent, 0, jcrypto.ErrNoKEM},
		{KEMDefault, c, &foreign, 0, errKEMInfo},
		{KEMDefault, c, &resized, 0, errKEMInfo},
		{KEMDefault, g, &foreign, 0, errKEMInfo},
		{KEMDefault, g, &known, 0, errKEMInfo},
		{KEMMLKEM1024, c, &foreign, 0, errKEMInfo},
		{KEMMLKEM1024, g, &foreign, 0, errKEMInfo},
		{KEMMLKEM1024, g, &known, 0, errKEMInfo},
		{KEMDefault, c, &broken, 0, errKEMInfo},
		{KEMDefault, g, &broken, 0, errKEMInfo},
		{KEMNone, c, &broken, 0, errKEMInfo},
		{KEMNone, g, &broken, 0, errKEMInfo},
		{KEMMLKEM1024, c, &broken, 0, errKEMInfo},
		{KEMDefault, other, absent, 0, errKEMSuite},
		{KEMNone, other, absent, 0, errKEMSuite},
		{KEMNone, other, &known, 0, errKEMSuite},
		{KEMMLKEM1024, other, &known, 0, errKEMSuite},
		{KEMMLKEM1024 + 1, c, &known, 0, errKEMChoice},
	} {
		p := &kemSpy{CryptoProvider: providerOf(t, c), suite: &tc.suite, info: tc.info}
		if got, err := tc.choice.Resolve(p); got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s on suite %d with %q: %s, %v; want %s, %v", tc.choice, tc.suite, tc.info.Name, got, err, tc.want, tc.err)
		}
	}
	for s, want := range map[jcrypto.Suite]KEM{c: KEMMLKEM1024, g: KEMNone} {
		if got, err := KEMDefault.Resolve(providerOf(t, s)); got != want || err != nil {
			t.Errorf("%s: the default is %s, %v; want %s", s, got, err, want)
		}
	}
	if _, err := KEMNone.Resolve(nil); err == nil {
		t.Error("a missing provider resolved")
	}
}

// a provider whose KEM is gone or is another one opens no link of any mode, and
// not a byte leaves for the socket: nothing falls back to the classical link
func TestABrokenKEMReachesNoSocket(t *testing.T) {
	absent, foreign := jcrypto.KEMInfo{}, mlkem1024
	foreign.Name = "MLKEM768"
	f := flights(t, jcrypto.SuiteC25519, modePeer)
	for _, tc := range []struct {
		name  string
		info  *jcrypto.KEMInfo
		kem   KEM
		suite jcrypto.Suite
		want  error
	}{
		{"no KEM", &absent, KEMDefault, jcrypto.SuiteC25519, jcrypto.ErrNoKEM},
		{"another KEM", &foreign, KEMDefault, jcrypto.SuiteC25519, errKEMInfo},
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

func TestCheckKEM(t *testing.T) {
	c := providerOf(t, jcrypto.SuiteC25519)
	for _, k := range []KEM{KEMDefault, KEMMLKEM1024} {
		p := &kemSpy{CryptoProvider: c}
		if err := CheckKEM(p, k); err != nil || p.calls() != [3]int{1, 1, 1} || p.live() != 0 {
			t.Errorf("%s: %v, calls %v, %d secrets live", k, err, p.calls(), p.live())
		}
	}
	if p := (&kemSpy{CryptoProvider: c}); CheckKEM(p, KEMNone) != nil || p.calls() != [3]int{} {
		t.Error("a link without the KEM checked it")
	}
	gost := providerOf(t, jcrypto.SuiteGOST)
	if err := CheckKEM(gost, KEMDefault); err != nil {
		t.Errorf("GOST: %v", err)
	}
	if err := CheckKEM(gost, KEMMLKEM1024); !errors.Is(err, jcrypto.ErrNoKEM) {
		t.Errorf("GOST with ML-KEM: %v, want %v", err, jcrypto.ErrNoKEM)
	}
	for _, op := range []string{"generate", "encapsulate", "decapsulate"} {
		p := &kemSpy{CryptoProvider: c, fail: op}
		if err := CheckKEM(p, KEMDefault); !errors.Is(err, errSpy) || p.live() != 0 {
			t.Errorf("a failing %s: %v, %d secrets live", op, err, p.live())
		}
	}
	// implicit rejection: a KEM that damages its ciphertext reports no error
	p := &kemSpy{CryptoProvider: c, ciphertext: func(ct []byte) []byte { ct[9] ^= 1; return ct }}
	if err := CheckKEM(p, KEMDefault); !errors.Is(err, errKEMRound) || p.live() != 0 {
		t.Errorf("a KEM that disagrees with itself: %v, %d secrets live", err, p.live())
	}
	for _, n := range []int{0, 1, 31, 33} {
		p := &kemSpy{CryptoProvider: c, secret: func(k *secmem.Buffer) *secmem.Buffer {
			k.Release()
			if n == 0 {
				return nil
			}
			b, err := secmem.New(n)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}}
		if err := CheckKEM(p, KEMDefault); !errors.Is(err, errKEMRound) || p.live() != 0 {
			t.Errorf("both sides agree on %d bytes: %v, %d secrets live", n, err, p.live())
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
	wait := 5 * time.Second
	if change != nil && ki != kr {
		// a classical hello that claims to be hybrid leaves the listener waiting
		// for bytes that never come, and a refusal is all this case expects
		wait = 200 * time.Millisecond
	}
	_ = a.SetDeadline(time.Now().Add(wait))
	_ = b.SetDeadline(time.Now().Add(wait))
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

// a hybrid and a classical side never meet: the listener closes after three
// bytes without an answer, and the dialler writes its one message and gives up.
// Sides set alike do meet, whichever way they were set
func TestKEMMustMatch(t *testing.T) {
	eachLinkMode(t, func(t *testing.T, mode byte) {
		f := flights(t, jcrypto.SuiteC25519, mode)
		for _, tc := range []struct {
			dial, accept KEM
			size         int
			ok           bool
		}{
			{KEMDefault, KEMDefault, 2112, true}, {KEMDefault, KEMMLKEM1024, 2112, true}, {KEMNone, KEMNone, 528, true},
			{KEMNone, KEMDefault, 528, false}, {KEMNone, KEMMLKEM1024, 528, false}, {KEMDefault, KEMNone, 2112, false},
		} {
			pi, pr := &kemSpy{CryptoProvider: f.p}, &kemSpy{CryptoProvider: f.p}
			m := meet(t, mode, f.local, f.peer, pi, pr, tc.dial, tc.accept, nil)
			if ok := m.dialErr == nil && m.accErr == nil; ok != tc.ok {
				t.Fatalf("%s to %s: %v / %v", tc.dial, tc.accept, m.dialErr, m.accErr)
			}
			if len(m.sent) != 1 || len(m.sent[0]) != tc.size {
				t.Fatalf("%s to %s: the dialler wrote %d times", tc.dial, tc.accept, len(m.sent))
			}
			if tc.ok {
				if len(m.answered) != 1 || len(m.answered[0]) != tc.size {
					t.Fatalf("%s to %s: an answer of another size", tc.dial, tc.accept)
				}
				hybrid := 0
				if tc.size > 528 {
					hybrid = 1
				}
				if pi.calls() != [3]int{hybrid, 0, hybrid} || pr.calls() != [3]int{0, hybrid, 0} {
					t.Fatalf("%s to %s: KEM calls %v and %v", tc.dial, tc.accept, pi.calls(), pr.calls())
				}
				continue
			}
			if !errors.Is(m.dialErr, ErrHandshake) || !errors.Is(m.accErr, ErrHandshake) || len(m.answered) != 0 || pr.calls() != [3]int{} {
				t.Fatalf("%s to %s: %v / %v, %d answers", tc.dial, tc.accept, m.dialErr, m.accErr, len(m.answered))
			}
		}

		// the version byte rewritten on the way: the header is in the prologue
		for _, ki := range []KEM{KEMNone, KEMDefault} {
			kr, version := KEMDefault, byte(5)
			if ki == KEMDefault {
				kr, version = KEMNone, 4
			}
			m := meet(t, mode, f.local, f.peer, f.p, f.p, ki, kr, func(msg []byte, turn int) []byte {
				if turn == 0 {
					msg[0] = version
				}
				return msg
			})
			if m.dial != nil || m.accept != nil {
				t.Fatal("a rewritten version byte joined a hybrid and a classical side")
			}
		}
	})
}

type span struct {
	name     string
	from, to int
}

// the fields of both hybrid messages on the wire
func hybridSpans(mode byte, header int) (first, second []span) {
	at := header
	add := func(to *[]span, name string, n int) {
		*to = append(*to, span{name, at, at + n})
		at += n
	}
	first = []span{{"version", 0, 1}, {"mode", 1, 2}, {"address length", 2, 3}}
	if header > 3 {
		first = append(first, span{"address", 3, header})
	}
	add(&first, "e", 32)
	add(&first, "ek", 1568)
	if mode == modeAnonymous {
		add(&first, "payload", 2112-at)
	} else {
		add(&first, "ek tag", 16)
		add(&first, "payload", 2112-at-16)
		add(&first, "payload tag", 16)
	}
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
		header := 3
		if mode == modePeer {
			header += len(f.local.Addr)
		}
		first, second := hybridSpans(mode, header)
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
		header := 3
		if mode == modePeer {
			header += len(f.local.Addr)
		}
		first, second := hybridSpans(mode, header)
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
		header := 3
		if mode == modePeer {
			header += len(f.local.Addr)
		}
		garbage := bytes.Repeat([]byte{0xA7}, 2112)
		copy(garbage, f.first[:header])
		// a genuine ephemeral key and garbage after it
		behind := bytes.Clone(garbage)
		copy(behind, f.first[:header+32])
		hellos := map[string][]byte{"garbage": garbage, "garbage behind a genuine e": behind}
		if mode == modePeer {
			stranger := flights(t, jcrypto.SuiteC25519, modePeer).local
			stranger.StaticPub = f.local.StaticPub
			g, err := formatOf(f.p, KEMDefault)
			if err != nil {
				t.Fatal(err)
			}
			hs, err := newHandshake(f.p, g, modePeer, true, stranger, Peer{LinkPub: f.peer.StaticPub}, f.first[:header])
			if err != nil {
				t.Fatal(err)
			}
			defer hs.Close()
			msg, err := hs.WriteMessage(make([]byte, g.firstPayload(modePeer, header)))
			if err != nil {
				t.Fatal(err)
			}
			hellos["a KK hello without the static key of its initiator"] = append(bytes.Clone(f.first[:header]), msg...)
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
		out := append(append([]byte{5, 0, 0}, eph...), ek...)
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
	bad[2111] = 1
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

// the shortest and the longest selector leave a message at its one size
func TestHybridMessagesHaveOneSize(t *testing.T) {
	for _, tc := range []struct {
		mode          byte
		selector      int
		first, second int
	}{{modeAnonymous, 0, 509, 480}, {modeClient, 0, 477, 480}, {modePeer, 1, 476, 480}, {modePeer, 64, 413, 480}} {
		fx := flights(t, jcrypto.SuiteC25519, tc.mode)
		f, err := formatOf(fx.p, KEMDefault)
		if err != nil {
			t.Fatal(err)
		}
		header := append([]byte{f.version, tc.mode, byte(tc.selector)}, strings.Repeat("a", tc.selector)...)
		if a, b := f.firstPayload(tc.mode, len(header)), f.secondPayload(); a != tc.first || b != tc.second {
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
		if err != nil || len(header)+len(first) != 2112 {
			t.Fatalf("mode %d: a first message of %d bytes: %v", tc.mode, len(header)+len(first), err)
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

// fixed ephemeral and KEM values of noise/testdata/hybrid.json
type hybridFixture struct {
	jcrypto.CryptoProvider
	t                *testing.T
	eph, seed, ek, k string
	ct               string
}

func (p *hybridFixture) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv := fixedSecret(p.t, p.eph)
	return priv, basePoint(p.t, p.CryptoProvider, priv), nil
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
// noise/testdata/hybrid.json: SHA-256 of each message without the header, the
// transcript hash and the Split keys. idI is 32 bytes 11 and idR 32 bytes 22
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
		{"NN", modeAnonymous, nil, nil, "1197855e1e7edb5ce9ee18fa4a0b4d04e3761d3a25b66eaeb7efed8a88dad970", "4ac9daac9d005730fd9bb36886113f9e6dc8a04df996de16b705d3d923f4cb5e",
			"7c4ce11d1714a14218b9e0c8da7bf9568037df65f46aef93a813dd5e774f5560", "b20cb950add1b6802b0d89c99511f03a3fd4ef7fc4992deddb2e8d6acb70eba3", "1a3762ee919ae8846299536d706c74d14a6e24a128a8be4944fa4b3edde94970"},
		{"NK", modeClient, nil, nil, "9d1893f8ae753d2fc1b64bf7d78c1987f8250d7f74f2492f6ff6a449e4750d93", "5bc74222701d2fbf4a95e9d65eee03e889665bac680461019e6faffc841150ea",
			"79d84649c9ff0a1efeccc6b8e516ba220d6978f065ff8442a5b5d85e235ee3b6", "621c89a2568c2bb634845cfcf75d3c70dd99fa44286d5c9b2291191dd670d1df", "4df41f8f13b9f79387cedbbfd6c1b8f044cedb0957b2dfc86c2ad14ccc6aa39e"},
		{"NK, idR", modeClient, nil, idR, "fec892d0bb36bc2a7a79420cba9de3004b854f9f042feb986c4a8b599391f522", "3143b4a8bd12c458d4afc4740a33033b27fd64500acc8df4a6ff01c20565e308",
			"0898e52a5683b52ecc8a2c38c4544123ed2b1ca536f0d71273bc56276d320067", "621c89a2568c2bb634845cfcf75d3c70dd99fa44286d5c9b2291191dd670d1df", "4df41f8f13b9f79387cedbbfd6c1b8f044cedb0957b2dfc86c2ad14ccc6aa39e"},
		{"KK", modePeer, nil, nil, "efc3887e7975d4d344acec60a03a617fe6cbb9526acd29a9f200df76d3353ba8", "646572ed579b8fdb943aa1662f7a41ded7db2ba84b5c8ffc09200df8ac6cc389",
			"87aba015d7ee9abc98f43a6cd3992d9fcc1bfa962cf105d7701a8fa6aeedb403", "9c2603e7e41c2ac13c3835973ac240d4d00a306b0f7f13ffa4be644c1941cfea", "ee77821b0806759444448ceedb12e4773ad53eef2d0fcbd73372b73c937de978"},
		{"KK, idI and idR", modePeer, idI, idR, "5def703dc8dcb47e20213ddc4ff716f7f3ccb36220770b4a9cb72a6856718cc4", "e87b22b671b4db4cebe8ec11b07bdc085b422ba5c6086d00e3a480f700af619e",
			"470885eeed8bffe18eeec5f470be5123526739ba67b047040e148b2e49f223d2", "9c2603e7e41c2ac13c3835973ac240d4d00a306b0f7f13ffa4be644c1941cfea", "ee77821b0806759444448ceedb12e4773ad53eef2d0fcbd73372b73c937de978"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := providerOf(t, jcrypto.SuiteC25519)
			static := func(s, addr string, id []byte) Local {
				priv := fixedSecret(t, s)
				t.Cleanup(priv.Release)
				return Local{StaticPriv: priv, StaticPub: basePoint(t, p, priv), Identity: id, Addr: addr}
			}
			i, r := static(v.SI, "relay-1:9000", tc.idI), static(v.SR, "", tc.idR)
			pi := &hybridFixture{p, t, v.EI, v.Seed, v.EK, v.K, v.CT}
			pr := &hybridFixture{p, t, v.ER, v.Seed, v.EK, v.K, v.CT}
			f, err := formatOf(p, KEMDefault)
			if err != nil {
				t.Fatal(err)
			}
			selector := ""
			if tc.mode == modePeer {
				selector = i.Addr
			}
			header := append([]byte{5, tc.mode, byte(len(selector))}, selector...)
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
			first, err := ini.WriteMessage(make([]byte, f.firstPayload(tc.mode, len(header))))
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
			if !bytes.Equal(wa.out[0], append(bytes.Clone(header), first...)) || !bytes.Equal(wb.out[0], second) {
				t.Fatal("a link writes other messages than the known answer")
			}
		})
	}
}

// a foreign or a silent connection holds three bytes and not a whole message
func TestFirstFlightWaitsForItsHeader(t *testing.T) {
	f, err := formatOf(providerOf(t, jcrypto.SuiteC25519), KEMDefault)
	if err != nil {
		t.Fatal(err)
	}
	r := &askedReader{r: bytes.NewReader([]byte{5, 1, 0})}
	if _, err := readFirstFlight(r, f); err == nil {
		t.Fatal("a header alone passed as a message")
	}
	if len(r.asked) < 2 || r.asked[0] != 3 || r.asked[1] != 2109 {
		t.Fatalf("read into buffers of %v bytes, want 3 and then the other 2109", r.asked)
	}
	r = &askedReader{r: bytes.NewReader(make([]byte, 2112))}
	if _, err := readFirstFlight(r, f); err == nil || len(r.asked) != 1 {
		t.Fatalf("a foreign header went on to a read of %v bytes", r.asked)
	}
}

type askedReader struct {
	r     io.Reader
	asked []int
}

func (a *askedReader) Read(b []byte) (int, error) {
	a.asked = append(a.asked, len(b))
	return a.r.Read(b)
}
