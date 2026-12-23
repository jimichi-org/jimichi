package noise

import (
	"bytes"
	"errors"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

var hybridPatterns = []Pattern{canonicalNNhfs, canonicalNKhfs, canonicalKKhfs}

func patternsOf(kind jcrypto.Suite) []Pattern {
	out := []Pattern{canonicalNN, canonicalNK, canonicalKK}
	if kind == jcrypto.SuiteC25519 {
		out = append(out, hybridPatterns...)
	}
	return out
}

func isHybrid(p Pattern) bool {
	for _, h := range hybridPatterns {
		if samePattern(p, h) {
			return true
		}
	}
	return false
}

func eachHybrid(t *testing.T, run func(t *testing.T, name string, pattern Pattern)) {
	t.Helper()
	for _, pattern := range hybridPatterns {
		_, name, err := canonicalPattern(pattern)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) { run(t, name, pattern) })
	}
}

func write(t *testing.T, hs *HandshakeState, payload []byte) []byte {
	t.Helper()
	msg, err := hs.WriteMessage(payload)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func read(t *testing.T, hs *HandshakeState, msg []byte) {
	t.Helper()
	if _, err := hs.ReadMessage(msg); err != nil {
		t.Fatal(err)
	}
}

// counts what the KEM does and lets one side misbehave under a genuine tag
type kemProvider struct {
	jcrypto.CryptoProvider
	generated, encapsulated, decapsulated int

	info        *jcrypto.KEMInfo
	publicKey   func([]byte) []byte
	sealed      func(*secmem.Buffer, []byte) (*secmem.Buffer, []byte)
	opened      func(*secmem.Buffer) *secmem.Buffer
	agreed      func(*secmem.Buffer)
	decapsulate error
}

func (p *kemProvider) KEMInfo() jcrypto.KEMInfo {
	if p.info != nil {
		return *p.info
	}
	return p.CryptoProvider.KEMInfo()
}

func (p *kemProvider) GenerateKEM() (*secmem.Buffer, []byte, error) {
	p.generated++
	priv, pub, err := p.CryptoProvider.GenerateKEM()
	if err == nil && p.publicKey != nil {
		pub = p.publicKey(pub)
	}
	return priv, pub, err
}

func (p *kemProvider) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	p.encapsulated++
	k, ct, err := p.CryptoProvider.Encapsulate(pub)
	if err == nil && p.sealed != nil {
		k, ct = p.sealed(k, ct)
	}
	return k, ct, err
}

func (p *kemProvider) Decapsulate(priv *secmem.Buffer, ct []byte) (*secmem.Buffer, error) {
	p.decapsulated++
	if p.decapsulate != nil {
		return nil, p.decapsulate
	}
	k, err := p.CryptoProvider.Decapsulate(priv, ct)
	if err == nil && p.opened != nil {
		k = p.opened(k)
	}
	return k, err
}

func (p *kemProvider) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	out, err := p.CryptoProvider.NoiseDH(priv, pub)
	if err == nil && p.agreed != nil {
		p.agreed(out)
	}
	return out, err
}

func (p *kemProvider) calls() [3]int {
	return [3]int{p.generated, p.encapsulated, p.decapsulated}
}

// both sides over tracking providers under counting ones
type hybridPair struct {
	ini, resp    *HandshakeState
	pi, pr       *kemProvider
	heldI, heldR *faultProvider
	staticI      *KeyPair
	staticR      *KeyPair
	pattern      Pattern
}

func newHybridPair(t *testing.T, pattern Pattern) *hybridPair {
	t.Helper()
	base, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	h := &hybridPair{heldI: &faultProvider{CryptoProvider: base}, heldR: &faultProvider{CryptoProvider: base}, pattern: pattern}
	h.pi, h.pr = &kemProvider{CryptoProvider: h.heldI}, &kemProvider{CryptoProvider: h.heldR}
	static := func() *KeyPair {
		b, pub, err := base.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		k := NewKeyPair(base, b, pub)
		t.Cleanup(k.Close)
		return k
	}
	h.staticI, h.staticR = static(), static()
	h.ini = h.side(t, h.pi, true)
	h.resp = h.side(t, h.pr, false)
	return h
}

func (h *hybridPair) side(t *testing.T, p jcrypto.CryptoProvider, initiator bool) *HandshakeState {
	t.Helper()
	cfg := NoiseConfig{Provider: p, Pattern: h.pattern, Initiator: initiator, Prologue: []byte("hybrid fixture"),
		AcceptPayload: func(payload []byte) bool { return bytes.Equal(payload, make([]byte, len(payload))) }}
	if !isNN(h.pattern) {
		if initiator {
			cfg.RemoteStatic = h.staticR.Public()
		} else {
			cfg.Local = h.staticR
		}
	}
	if len(h.pattern.PreInitiator) > 0 {
		if initiator {
			cfg.Local = h.staticI
		} else {
			cfg.RemoteStatic = h.staticI.Public()
		}
	}
	hs, err := NewNoise(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	return hs
}

func splitKeys(t *testing.T, hs *HandshakeState) (i2r, r2i, sid []byte) {
	t.Helper()
	a, b, h, err := hs.Split()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Release()
	defer b.Release()
	return bytes.Clone(a.Bytes()), bytes.Clone(b.Bytes()), h
}

// one KEM exchange a handshake and none in a classical one, which also shows
// that the counting and tracking providers see the operations
func TestHybridHandshakeRunsOneKEMExchange(t *testing.T) {
	eachHybrid(t, func(t *testing.T, name string, pattern Pattern) {
		h := newHybridPair(t, pattern)
		read(t, h.resp, write(t, h.ini, make([]byte, 9)))
		if h.ini.e1 == nil {
			t.Fatal("the initiator does not hold its seed while it waits")
		}
		read(t, h.ini, write(t, h.resp, make([]byte, 9)))
		if h.ini.e1 != nil || h.ini.e != nil {
			t.Fatal("a finished handshake holds an ephemeral secret")
		}
		if i, r := h.pi.calls(), h.pr.calls(); i != [3]int{1, 0, 1} || r != [3]int{0, 1, 0} {
			t.Fatalf("generate, encapsulate, decapsulate: initiator %v, responder %v", i, r)
		}
		a1, b1, s1 := splitKeys(t, h.ini)
		a2, b2, s2 := splitKeys(t, h.resp)
		if !bytes.Equal(a1, a2) || !bytes.Equal(b1, b2) || !bytes.Equal(s1, s2) || bytes.Equal(a1, b1) {
			t.Fatal("the two sides do not share their keys")
		}
		if h.heldI.live() != 0 || h.heldR.live() != 0 {
			t.Fatal("Split kept a secret")
		}
	})
	for _, pattern := range []Pattern{canonicalNN, canonicalNK, canonicalKK} {
		h := newHybridPair(t, pattern)
		read(t, h.resp, write(t, h.ini, nil))
		read(t, h.ini, write(t, h.resp, nil))
		if h.pi.calls() != [3]int{} || h.pr.calls() != [3]int{} {
			t.Fatal("a classical handshake called the KEM")
		}
	}
}

func TestHybridNeedsAKEMAndTheLinkProfile(t *testing.T) {
	gost, err := suite.New(jcrypto.SuiteGOST)
	if err != nil {
		t.Fatal(err)
	}
	base, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	broken := base.KEMInfo()
	broken.SecretSize = 0
	eachHybrid(t, func(t *testing.T, name string, pattern Pattern) {
		for what, p := range map[string]jcrypto.CryptoProvider{
			"GOST": gost, "no KEM": &kemProvider{CryptoProvider: base, info: &jcrypto.KEMInfo{}},
			"an invalid KEM": &kemProvider{CryptoProvider: base, info: &broken},
		} {
			if hs, err := NewNoise(NoiseConfig{Provider: p, Pattern: pattern, Initiator: true}); hs != nil || !errors.Is(err, jcrypto.ErrNoKEM) {
				t.Errorf("%s: NewNoise = %v, want %v", what, err, jcrypto.ErrNoKEM)
			}
		}
		k := newHybridPair(t, pattern).staticI
		if hs, err := New(Config{Provider: base, Pattern: pattern, Name: "test", Local: k, RemoteStatic: k.Public()}); hs != nil || !errors.Is(err, ErrPattern) {
			t.Errorf("New = %v, want %v", err, ErrPattern)
		}
		if hs, err := NewNoise(NoiseConfig{Provider: base, Pattern: pattern, Initiator: true}); (err == nil) != isNN(pattern) {
			t.Errorf("NewNoise without statics = %v", err)
		} else if hs != nil {
			hs.Close()
		}
	})
}

type region struct {
	name     string
	from, to int
}

// every field of both messages, each tag apart from what it covers
func hybridFields(pattern Pattern, first, second []byte) (one, two []region) {
	one = []region{{"e", 0, 32}, {"ek", 32, 1600}}
	at := 1600
	if !isNN(pattern) {
		one = append(one, region{"ek tag", 1600, 1616})
		at = 1616
	}
	if isNN(pattern) {
		one = append(one, region{"payload", at, len(first)})
	} else {
		one = append(one, region{"payload", at, len(first) - 16}, region{"payload tag", len(first) - 16, len(first)})
	}
	two = []region{{"e", 0, 32}, {"ct", 32, 1600}, {"ct tag", 1600, 1616},
		{"payload", 1616, len(second) - 16}, {"payload tag", len(second) - 16, len(second)}}
	return one, two
}

// a bit of any field changed on the way ends the handshake at the initiator at
// the latest, and no side keeps a secret
func TestHybridRefusesAChangedField(t *testing.T) {
	eachHybrid(t, func(t *testing.T, name string, pattern Pattern) {
		probe := newHybridPair(t, pattern)
		first := write(t, probe.ini, make([]byte, 40))
		read(t, probe.resp, first)
		one, two := hybridFields(pattern, first, write(t, probe.resp, make([]byte, 40)))
		for message, fields := range [][]region{one, two} {
			for _, f := range fields {
				for _, at := range []int{f.from, f.to - 1} {
					h := newHybridPair(t, pattern)
					change := func(msg []byte, turn int) []byte {
						if turn == message {
							msg[at] ^= 1
						}
						return msg
					}
					_, err := h.resp.ReadMessage(change(write(t, h.ini, make([]byte, 40)), 0))
					if err == nil {
						var answer []byte
						if answer, err = h.resp.WriteMessage(make([]byte, 40)); err == nil {
							_, err = h.ini.ReadMessage(change(answer, 1))
						}
					}
					if err == nil {
						t.Fatalf("message %d, %s, byte %d: the handshake went through", message+1, f.name, at)
					}
					h.ini.Close()
					h.resp.Close()
					if h.heldI.live() != 0 || h.heldR.live() != 0 {
						t.Fatalf("message %d, %s: a refused handshake kept a secret", message+1, f.name)
					}
				}
			}
		}
	})
}

func TestHybridRefusesATruncatedMessage(t *testing.T) {
	eachHybrid(t, func(t *testing.T, name string, pattern Pattern) {
		for _, n := range []int{0, 1, 31, 32, 33, 1599, 1600, 1601, 1615, 1616} {
			h := newHybridPair(t, pattern)
			first := write(t, h.ini, make([]byte, 40))
			if _, err := h.resp.ReadMessage(first[:n]); err == nil && !(isNN(pattern) && n >= 1600) {
				t.Fatalf("the first message cut to %d bytes was taken", n)
			}

			h = newHybridPair(t, pattern)
			read(t, h.resp, write(t, h.ini, make([]byte, 40)))
			if _, err := h.ini.ReadMessage(write(t, h.resp, make([]byte, 40))[:n]); !errors.Is(err, ErrMessage) {
				t.Fatalf("the second message cut to %d bytes = %v, want %v", n, err, ErrMessage)
			}
		}
	})
}

// the tag is genuine and the KEM value under it is not
func TestHybridRefusesABadKEMValueUnderAGenuineTag(t *testing.T) {
	eachHybrid(t, func(t *testing.T, name string, pattern Pattern) {
		t.Run("a coefficient of 3329", func(t *testing.T) {
			h := newHybridPair(t, pattern)
			h.pi.publicKey = func(ek []byte) []byte {
				ek[0], ek[1] = 0x01, ek[1]&0xf0|0x0d
				return ek
			}
			read(t, h.resp, write(t, h.ini, nil))
			before, held := image(h.resp), h.heldR.live()
			if answer, err := h.resp.WriteMessage(nil); answer != nil || !errors.Is(err, jcrypto.ErrBadPublicKey) {
				t.Fatalf("WriteMessage = %v, want %v and no answer", err, jcrypto.ErrBadPublicKey)
			}
			assertImage(t, h.resp, before)
			if h.heldR.live() != held {
				t.Fatal("a refused key left a secret")
			}
		})
		t.Run("a foreign ciphertext", func(t *testing.T) {
			h := newHybridPair(t, pattern)
			h.pr.sealed = func(k *secmem.Buffer, _ []byte) (*secmem.Buffer, []byte) {
				seed, ek, err := h.pr.CryptoProvider.GenerateKEM()
				if err != nil {
					t.Fatal(err)
				}
				seed.Release()
				other, ct, err := h.pr.CryptoProvider.Encapsulate(ek)
				if err != nil {
					t.Fatal(err)
				}
				other.Release()
				return k, ct
			}
			read(t, h.resp, write(t, h.ini, nil))
			if _, err := h.ini.ReadMessage(write(t, h.resp, nil)); !errors.Is(err, ErrMessage) {
				t.Fatalf("ReadMessage = %v, want %v", err, ErrMessage)
			}
			if h.pi.decapsulated != 1 {
				t.Fatal("the ciphertext did not reach the KEM: its tag was not genuine")
			}
			if h.heldI.live() != 0 {
				t.Fatal("the refusal kept a secret")
			}
		})
	})
}

// a KEM that hands out less than it declares must not pass for a hybrid
func TestHybridRefusesASecretOfAnotherSize(t *testing.T) {
	eachHybrid(t, func(t *testing.T, name string, pattern Pattern) {
		for _, n := range []int{0, 1, 31, 33} {
			var wrong *secmem.Buffer
			swap := func(k *secmem.Buffer) *secmem.Buffer {
				k.Release()
				if n == 0 {
					return nil
				}
				b, err := secmem.New(n)
				if err != nil {
					t.Fatal(err)
				}
				wrong = b
				return b
			}
			kept := func() bool { return wrong != nil && wrong.Bytes() != nil }

			h := newHybridPair(t, pattern)
			read(t, h.resp, write(t, h.ini, nil))
			before, held := image(h.resp), h.heldR.live()
			h.pr.sealed = func(k *secmem.Buffer, ct []byte) (*secmem.Buffer, []byte) { return swap(k), ct }
			if answer, err := h.resp.WriteMessage(nil); answer != nil || !errors.Is(err, ErrConfig) {
				t.Fatalf("%d bytes from Encapsulate: WriteMessage = %v, want %v and no answer", n, err, ErrConfig)
			}
			assertImage(t, h.resp, before)
			if h.heldR.live() != held || kept() {
				t.Fatalf("%d bytes from Encapsulate: the refusal left a secret", n)
			}

			h.pr.sealed = nil
			h.pi.opened = swap
			if _, err := h.ini.ReadMessage(write(t, h.resp, nil)); !errors.Is(err, ErrConfig) {
				t.Fatalf("%d bytes from Decapsulate: ReadMessage = %v, want %v", n, err, ErrConfig)
			}
			if h.heldI.live() != 0 || kept() {
				t.Fatalf("%d bytes from Decapsulate: the refusal left a secret", n)
			}
		}
	})
}

// the KEM key of an initiator serves one attempt: whatever ends the read of the
// second message, the genuine one opens nothing after it
func TestHybridInitiatorHasOneAttempt(t *testing.T) {
	refuse := map[string]struct {
		message  func([]byte) []byte
		provider func(*kemProvider, *faultProvider)
		want     error
		// how often the refused read reaches the KEM
		decapsulated int
	}{
		"a damaged ciphertext":      {message: func(m []byte) []byte { m[700] ^= 1; return m }, want: ErrMessage},
		"a damaged payload tag":     {message: func(m []byte) []byte { m[len(m)-1] ^= 1; return m }, want: ErrMessage, decapsulated: 1},
		"a refused payload":         {message: nil, want: ErrMessage, decapsulated: 1},
		"a truncated message":       {message: func(m []byte) []byte { return m[:len(m)-1] }, want: ErrMessage, decapsulated: 1},
		"an empty message":          {message: func([]byte) []byte { return nil }, want: ErrMessage},
		"an oversize message":       {message: func([]byte) []byte { return make([]byte, 65536) }, want: ErrMessageTooLarge},
		"a failure of the KEM":      {provider: func(p *kemProvider, _ *faultProvider) { p.decapsulate = faultError }, want: faultError, decapsulated: 1},
		"a failure of the first DH": {provider: func(_ *kemProvider, p *faultProvider) { p.op = "dh" }, want: faultError},
	}
	eachHybrid(t, func(t *testing.T, name string, pattern Pattern) {
		for what, tc := range refuse {
			t.Run(what, func(t *testing.T) {
				h := newHybridPair(t, pattern)
				read(t, h.resp, write(t, h.ini, nil))
				payload := make([]byte, 20)
				if what == "a refused payload" {
					payload[3] = 1
				}
				genuine := write(t, h.resp, payload)
				sent := bytes.Clone(genuine)
				if tc.message != nil {
					sent = tc.message(sent)
				}
				if tc.provider != nil {
					tc.provider(h.pi, h.heldI)
				}
				if _, err := h.ini.ReadMessage(sent); !errors.Is(err, tc.want) {
					t.Fatalf("ReadMessage = %v, want %v", err, tc.want)
				}
				if h.heldI.live() != 0 {
					t.Fatalf("%d secrets live after the refusal", h.heldI.live())
				}
				h.pi.decapsulate = nil
				if _, err := h.ini.ReadMessage(genuine); !errors.Is(err, ErrState) {
					t.Fatalf("the genuine message after it = %v, want %v", err, ErrState)
				}
				if h.pi.decapsulated != tc.decapsulated {
					t.Fatalf("%d decapsulations, want %d", h.pi.decapsulated, tc.decapsulated)
				}
				if _, _, _, err := h.ini.Split(); !errors.Is(err, ErrState) {
					t.Fatal("a closed handshake split")
				}
			})
		}
	})
}

// a responder holds no seed, so the exception does not reach it: a forged first
// message still leaves it waiting for the genuine one
func TestHybridResponderStillWaitsForTheGenuineMessage(t *testing.T) {
	eachHybrid(t, func(t *testing.T, name string, pattern Pattern) {
		h := newHybridPair(t, pattern)
		first := write(t, h.ini, make([]byte, 8))
		before := image(h.resp)
		bad := bytes.Clone(first)
		bad[len(bad)-1] ^= 1
		if _, err := h.resp.ReadMessage(bad); !errors.Is(err, ErrMessage) {
			t.Fatalf("a forged first message = %v, want %v", err, ErrMessage)
		}
		assertImage(t, h.resp, before)
		if h.pr.calls() != [3]int{} {
			t.Fatal("a forged first message reached the KEM")
		}
		read(t, h.resp, first)
		read(t, h.ini, write(t, h.resp, nil))
	})
}

// each operation fails once in each message. A failure leaves the state as it
// was and a retry goes through, but for the second read of the initiator, which
// closes it
func TestHybridFaultRollback(t *testing.T) {
	ops := map[string][]string{
		"write1": {"generate", "generateKEM", "dh", "kdf", "aead", "hash"},
		"read1":  {"dh", "kdf", "aead", "hash", "hashAfterOpen"},
		"write2": {"generate", "encapsulate", "dh", "kdf", "aead", "hash"},
		"read2":  {"decapsulate", "dh", "kdf", "aead", "hash", "hashAfterOpen"},
	}
	eachHybrid(t, func(t *testing.T, name string, pattern Pattern) {
		for _, stage := range []string{"write1", "read1", "write2", "read2"} {
			for _, op := range ops[stage] {
				for skip := 0; ; skip++ {
					ini, resp, pi, pr, _, _ := faultPair(t, jcrypto.SuiteC25519, true, pattern)
					target, p, writing := ini, pi, true
					var message []byte
					if stage != "write1" {
						message = write(t, ini, nil)
						target, p, writing = resp, pr, false
					}
					if stage == "write2" || stage == "read2" {
						read(t, resp, message)
						writing = true
					}
					if stage == "read2" {
						message = write(t, resp, nil)
						target, p, writing = ini, pi, false
					}
					do := func() error {
						var err error
						if writing {
							_, err = target.WriteMessage(nil)
						} else {
							_, err = target.ReadMessage(message)
						}
						return err
					}
					before, baseline := image(target), p.live()
					p.op, p.skip, p.opened = op, skip, false
					err := do()
					if p.op != "" {
						// the message runs the operation no more than skip times
						if err != nil {
							t.Fatalf("%s/%s after %d: %v without the fault", stage, op, skip, err)
						}
						if skip == 0 && !(isNN(pattern) && (stage == "write1" || stage == "read1")) {
							t.Fatalf("%s never runs %s", stage, op)
						}
						break
					}
					if err == nil {
						t.Fatalf("%s/%s after %d: no error", stage, op, skip)
					}
					p.checkAEAD(t)
					p.op, p.opened = "", false
					if stage == "read2" {
						if p.live() != 0 {
							t.Fatalf("%s/%s after %d: %d secrets live", stage, op, skip, p.live())
						}
						if err := do(); !errors.Is(err, ErrState) {
							t.Fatalf("%s/%s after %d: retry = %v, want %v", stage, op, skip, err, ErrState)
						}
						continue
					}
					assertImage(t, target, before)
					if p.live() != baseline {
						t.Fatalf("%s/%s after %d: a staged secret escaped", stage, op, skip)
					}
					if err := do(); err != nil {
						t.Fatalf("%s/%s after %d: retry: %v", stage, op, skip, err)
					}
				}
			}
		}
	})
}

// each half of the exchange enters the keys of both directions. This says
// nothing about the strength of either
func TestHybridKeysDependOnBothSecrets(t *testing.T) {
	flip := func(b *secmem.Buffer) { b.Bytes()[5] ^= 1 }
	eachHybrid(t, func(t *testing.T, name string, pattern Pattern) {
		var i2r, r2i [][]byte
		for _, change := range []string{"nothing", "K", "ee"} {
			h := newHybridPair(t, pattern)
			fix := func(p *kemProvider, eph byte) *fixedHybrid { return &fixedHybrid{kemProvider: p, t: t, eph: eph} }
			h.staticI, h.staticR = fixedPair(t, h.pi, 1), fixedPair(t, h.pr, 33)
			fi, fr := fix(h.pi, 65), fix(h.pr, 97)
			ini, resp := h.side(t, fi, true), h.side(t, fr, false)
			// the DH of the second message come after ee, so both sides change the
			// first one they make in it
			agreed := func(p *kemProvider) {
				if change != "ee" {
					return
				}
				p.agreed = func(b *secmem.Buffer) { flip(b); p.agreed = nil }
			}
			if change == "K" {
				fi.after, fr.after = flip, flip
			}
			read(t, resp, write(t, ini, nil))
			agreed(h.pr)
			second := write(t, resp, nil)
			agreed(h.pi)
			read(t, ini, second)
			a, b, _ := splitKeys(t, ini)
			ra, rb, _ := splitKeys(t, resp)
			if !bytes.Equal(a, ra) || !bytes.Equal(b, rb) {
				t.Fatalf("%s changed: the sides differ", change)
			}
			i2r, r2i = append(i2r, a), append(r2i, b)
		}
		for i := 1; i < 3; i++ {
			if bytes.Equal(i2r[0], i2r[i]) || bytes.Equal(r2i[0], r2i[i]) {
				t.Fatal("a changed secret left a key as it was")
			}
		}
		again := newHybridPair(t, pattern)
		again.staticI, again.staticR = fixedPair(t, again.pi, 1), fixedPair(t, again.pr, 33)
		ini, resp := again.side(t, &fixedHybrid{kemProvider: again.pi, t: t, eph: 65}, true), again.side(t, &fixedHybrid{kemProvider: again.pr, t: t, eph: 97}, false)
		read(t, resp, write(t, ini, nil))
		read(t, ini, write(t, resp, nil))
		if a, b, _ := splitKeys(t, ini); !bytes.Equal(a, i2r[0]) || !bytes.Equal(b, r2i[0]) {
			t.Fatal("the fixture is not fixed: other keys without a change")
		}
	})
}

// fixed ephemerals and one KEM secret, so two runs differ only where a test
// says so
type fixedHybrid struct {
	*kemProvider
	t     *testing.T
	eph   byte
	after func(*secmem.Buffer)
}

func fixedScalar(t *testing.T, first byte) *secmem.Buffer {
	t.Helper()
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = first + byte(i)
	}
	b, err := secmem.NewFrom(raw)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixedPair(t *testing.T, p *kemProvider, first byte) *KeyPair {
	t.Helper()
	priv := fixedScalar(t, first)
	k := NewKeyPair(p.CryptoProvider, priv, basePoint(t, p.CryptoProvider, priv))
	t.Cleanup(k.Close)
	return k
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

func (p *fixedHybrid) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv := fixedScalar(p.t, p.eph)
	return priv, basePoint(p.t, p.kemProvider.CryptoProvider, priv), nil
}

func (p *fixedHybrid) secret() *secmem.Buffer {
	k := fixedScalar(p.t, 200)
	if p.after != nil {
		p.after(k)
	}
	return k
}

func (p *fixedHybrid) GenerateKEM() (*secmem.Buffer, []byte, error) {
	seed, err := secmem.New(64)
	return seed, make([]byte, 1568), err
}

func (p *fixedHybrid) Encapsulate([]byte) (*secmem.Buffer, []byte, error) {
	return p.secret(), make([]byte, 1568), nil
}

func (p *fixedHybrid) Decapsulate(*secmem.Buffer, []byte) (*secmem.Buffer, error) {
	return p.secret(), nil
}
