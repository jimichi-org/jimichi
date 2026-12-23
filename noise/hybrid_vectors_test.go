package noise_test

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/noise"
)

type hybridStep struct{ Token, H, CK string }

type hybridVectors struct {
	SI, SR, EI, ER, Seed, EK, CT, K string
	Handshakes                      []struct {
		Pattern, Prologue, Header, First, Second string
		FirstTokens, SecondTokens                []hybridStep
		H, I2R, R2I                              string
	}
	TableOrderKK struct{ H, I2R, R2I string }
}

func loadHybrid(t *testing.T) hybridVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/hybrid.json")
	if err != nil {
		t.Fatal(err)
	}
	var v hybridVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Handshakes) != 4 {
		t.Fatalf("%d hybrid handshakes, want 4", len(v.Handshakes))
	}
	return v
}

// one fixed ephemeral and KEM pair, and every value that enters h or ck in the
// order the engine makes them
type hybridRecorder struct {
	jcrypto.CryptoProvider
	t      *testing.T
	v      hybridVectors
	eph    string
	events []string
}

func (p *hybridRecorder) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv := secretFrom(p.t, p.eph)
	return priv, publicOf(p.t, p.CryptoProvider, priv), nil
}

func (p *hybridRecorder) GenerateKEM() (*secmem.Buffer, []byte, error) {
	return secretFrom(p.t, p.v.Seed), unhex(p.t, p.v.EK), nil
}

func (p *hybridRecorder) Encapsulate(ek []byte) (*secmem.Buffer, []byte, error) {
	if !bytes.Equal(ek, unhex(p.t, p.v.EK)) {
		p.t.Error("the responder encapsulates to another key")
	}
	return secretFrom(p.t, p.v.K), unhex(p.t, p.v.CT), nil
}

func (p *hybridRecorder) Hash(parts ...[]byte) []byte {
	h := p.CryptoProvider.Hash(parts...)
	p.events = append(p.events, "h "+hexOf(h))
	return h
}

func (p *hybridRecorder) NoiseKDF2(ck, in *secmem.Buffer) (*secmem.Buffer, *secmem.Buffer, error) {
	a, b, err := p.CryptoProvider.NoiseKDF2(ck, in)
	if err == nil {
		p.events = append(p.events, "ck "+hexOf(a.Bytes()))
	}
	return a, b, err
}

// the public half through a DH with the base point
func publicOf(t *testing.T, p jcrypto.CryptoProvider, priv *secmem.Buffer) []byte {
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

// the values each token of a message must leave: a token that changes h hashes,
// one that changes ck runs the KDF, and ekem1 does both in that order
func hybridEvents(steps []hybridStep, h, ck string) (events []string, lastH, lastCK string) {
	for _, s := range steps {
		if s.H != h {
			events = append(events, "h "+s.H)
		}
		if s.CK != ck {
			events = append(events, "ck "+s.CK)
		}
		h, ck = s.H, s.CK
	}
	return events, h, ck
}

// testdata/hybrid.json comes from a separate Python implementation: ML-KEM-1024
// written from FIPS 203, X25519 and ChaCha20-Poly1305 of the package
// cryptography. Per token, with H = SHA-256 and Enc(n, x) under k with AD = h:
//
//	e      h = H(h, e)
//	es ss ee se   ck, k = HKDF2(ck, DH), n = 0
//	e1     c = Enc(0, ek), h = H(h, c); in NN ek itself
//	ekem1  c = Enc(0, ct), h = H(h, c), then ck, k = HKDF2(ck, K), n = 0
//
// and the zero payload is encrypted and hashed last
func TestHybridVectors(t *testing.T) {
	v := loadHybrid(t)
	patterns := map[string]noise.Pattern{"NNhfs": noise.NNhfs, "NKhfs": noise.NKhfs, "KKhfs": noise.KKhfs}
	for _, w := range v.Handshakes {
		t.Run(w.Pattern, func(t *testing.T) {
			p := provider(t, jcrypto.SuiteC25519)
			static := func(s string) *noise.KeyPair {
				priv := secretFrom(t, s)
				k := noise.NewKeyPair(p, priv, publicOf(t, p, priv))
				t.Cleanup(k.Close)
				return k
			}
			si, sr := static(v.SI), static(v.SR)
			var localI, localR noise.DHStatic
			var remoteI, remoteR []byte
			if w.Pattern != "NNhfs" {
				localR, remoteI = sr, sr.Public()
			}
			if w.Pattern == "KKhfs" {
				localI, remoteR = si, si.Public()
			}
			pi := &hybridRecorder{CryptoProvider: p, t: t, v: v, eph: v.EI}
			pr := &hybridRecorder{CryptoProvider: p, t: t, v: v, eph: v.ER}
			side := func(rec *hybridRecorder, initiator bool, local noise.DHStatic, remote []byte) *noise.HandshakeState {
				hs, err := noise.NewNoise(noise.NoiseConfig{Provider: rec, Pattern: patterns[w.Pattern], Initiator: initiator,
					Prologue: unhex(t, w.Prologue), Local: local, RemoteStatic: remote})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(hs.Close)
				return hs
			}
			ini, resp := side(pi, true, localI, remoteI), side(pr, false, localR, remoteR)
			pi.events, pr.events = nil, nil

			first := mustWrite(t, ini, make([]byte, zeroPayload(t, w.Pattern, len(unhex(t, w.Header)), 1)))
			if !bytes.Equal(first, unhex(t, w.First)) {
				t.Fatal("the first message differs from the known answer")
			}
			mustRead(t, resp, first)
			second := mustWrite(t, resp, make([]byte, zeroPayload(t, w.Pattern, 0, 2)))
			if !bytes.Equal(second, unhex(t, w.Second)) {
				t.Fatal("the second message differs from the known answer")
			}
			mustRead(t, ini, second)

			firstEvents, h, ck := hybridEvents(w.FirstTokens, "", w.FirstTokens[0].CK)
			secondEvents, _, _ := hybridEvents(w.SecondTokens, h, ck)
			for name, got := range map[string][]string{"initiator": pi.events, "responder": pr.events} {
				// the first payload leaves one hash the file does not name
				if len(got) != len(firstEvents)+1+len(secondEvents)+1 {
					t.Fatalf("%s: %d steps of h and ck, want %d", name, len(got), len(firstEvents)+len(secondEvents)+2)
				}
				n := len(firstEvents)
				if !slices.Equal(got[:n], firstEvents) || !slices.Equal(got[n+1:len(got)-1], secondEvents) {
					t.Fatalf("%s: h or ck after a token differs from the known answer:\n%q", name, got)
				}
				if got[len(got)-1] != "h "+w.H {
					t.Fatalf("%s: the last h is %s, want %s", name, got[len(got)-1], w.H)
				}
			}
			for name, s := range map[string]split{"initiator": mustSplit(t, ini), "responder": mustSplit(t, resp)} {
				if hexOf(s.sid) != w.H || hexOf(s.i2r) != w.I2R || hexOf(s.r2i) != w.R2I {
					t.Fatalf("%s: h or the Split keys differ from the known answer", name)
				}
			}
		})
	}
}

// zero bytes that fill a message of 2112 with its header
func zeroPayload(t *testing.T, pattern string, header, message int) int {
	t.Helper()
	switch {
	case message == 2:
		return 2112 - 32 - 1584 - 16
	case pattern == "NNhfs":
		return 2112 - header - 32 - 1568
	}
	return 2112 - header - 32 - 1584 - 16
}

// the KKhfs row of the HFS table puts e1 before es and leaves the Split keys as
// they are: only h and the messages tell the orders apart, and the engine takes
// one of them
func TestHybridTableOrderChangesOnlyTheTranscript(t *testing.T) {
	v := loadHybrid(t)
	kk := v.Handshakes[2]
	if kk.Pattern != "KKhfs" || v.TableOrderKK.I2R != kk.I2R || v.TableOrderKK.R2I != kk.R2I || v.TableOrderKK.H == kk.H {
		t.Fatal("the two orders must share the keys and differ in h")
	}
	table := noise.Pattern{PreInitiator: []noise.Token{noise.TokenS}, PreResponder: []noise.Token{noise.TokenS},
		Messages: [][]noise.Token{{noise.TokenE, noise.TokenE1, noise.TokenES, noise.TokenSS},
			{noise.TokenE, noise.TokenEE, noise.TokenEKEM1, noise.TokenSE}}}
	p := provider(t, jcrypto.SuiteC25519)
	k := staticKey(t, p)
	if hs, err := noise.NewNoise(noise.NoiseConfig{Provider: p, Pattern: table, Initiator: true, Local: k, RemoteStatic: k.Public()}); hs != nil || err != noise.ErrPattern {
		t.Fatalf("NewNoise with the order of the table = %v, want %v", err, noise.ErrPattern)
	}
}
