package noise

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

type oneWayVector struct {
	Suite, Name, SR, StaticR, E, Ephemeral string
	Prologue, Payload, HAfterES, KAfterES  string
	Message, H                             string
}

func unhexed(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// one fixed ephemeral key, and h and k after the last agreement
type oneWayFixture struct {
	jcrypto.CryptoProvider
	t    *testing.T
	v    oneWayVector
	h, k []byte
	kept []byte
}

func (p *oneWayFixture) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	b, err := secmem.NewFrom(unhexed(p.t, p.v.E))
	return b, unhexed(p.t, p.v.Ephemeral), err
}

func (p *oneWayFixture) Hash(parts ...[]byte) []byte {
	p.kept = p.CryptoProvider.Hash(parts...)
	return p.kept
}

func (p *oneWayFixture) NoiseKDF2(ck, in *secmem.Buffer) (*secmem.Buffer, *secmem.Buffer, error) {
	a, b, err := p.CryptoProvider.NoiseKDF2(ck, in)
	if err == nil {
		p.h, p.k = bytes.Clone(p.kept), bytes.Clone(b.Bytes())
	}
	return a, b, err
}

// testdata/oneway.json comes from a separate Python implementation written from
// docs/en/PROTOCOL.md: h = H(H(H(H(name) | prologue) | S_R) | E),
// ck, k = HKDF2(H(name), DH(e, S_R)), message = E | AEAD(k, 0, payload, h)
func TestOneWayVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/oneway.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Vectors []oneWayVector }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) != 6 {
		t.Fatalf("%d vectors, want 6", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		t.Run(v.Suite, func(t *testing.T) {
			kind, err := suite.Parse(v.Suite)
			if err != nil {
				t.Fatal(err)
			}
			priv, err := secmem.NewFrom(unhexed(t, v.SR))
			if err != nil {
				t.Fatal(err)
			}
			base := providerOf(t, kind)
			static := NewKeyPair(base, priv, unhexed(t, v.StaticR))
			defer static.Close()
			pi, pr := &oneWayFixture{CryptoProvider: base, t: t, v: v}, &oneWayFixture{CryptoProvider: base, t: t, v: v}
			ini, err := NewNoise(NoiseConfig{Provider: pi, Pattern: N, Initiator: true, Prologue: unhexed(t, v.Prologue), RemoteStatic: static.Public()})
			if err != nil {
				t.Fatal(err)
			}
			defer ini.Close()
			resp, err := NewNoise(NoiseConfig{Provider: pr, Pattern: N, Prologue: unhexed(t, v.Prologue), Local: static})
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Close()
			msg, err := ini.WriteMessage(unhexed(t, v.Payload))
			if err != nil || hex.EncodeToString(msg) != v.Message {
				t.Fatalf("another message than the known answer, %v", err)
			}
			pt, err := resp.ReadMessage(msg)
			if err != nil || hex.EncodeToString(pt) != v.Payload {
				t.Fatalf("another payload than the known answer, %v", err)
			}
			for side, p := range map[string]*oneWayFixture{"initiator": pi, "responder": pr} {
				if hex.EncodeToString(p.h) != v.HAfterES || hex.EncodeToString(p.k) != v.KAfterES {
					t.Errorf("%s: h or k after the agreement differs from the known answer", side)
				}
			}
			if hex.EncodeToString(ini.h) != v.H || hex.EncodeToString(resp.h) != v.H {
				t.Error("the last h differs from the known answer")
			}
		})
	}
}

func oneWayPair(t *testing.T, kind jcrypto.Suite) (ini, resp *HandshakeState, pi, pr *faultProvider) {
	t.Helper()
	base := providerOf(t, kind)
	pi, pr = &faultProvider{CryptoProvider: base}, &faultProvider{CryptoProvider: base}
	priv, pub, err := base.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	static := NewKeyPair(pr, priv, pub)
	t.Cleanup(static.Close)
	ini, err = newNoise(NoiseConfig{Provider: pi, Pattern: N, Initiator: true, Prologue: []byte("one way"), RemoteStatic: pub}, pi.allocate)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ini.Close)
	resp, err = newNoise(NoiseConfig{Provider: pr, Pattern: N, Prologue: []byte("one way"), Local: static}, pr.allocate)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resp.Close)
	return ini, resp, pi, pr
}

// any change or cut of the message is refused before a payload comes out, and
// the ephemeral private key is gone as soon as the message is made. The peak
// matters to the initiator of a link, which holds the state of its handshake
// meanwhile
func TestOneWayRefusesAChangedMessage(t *testing.T) {
	for _, kind := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(kind.String(), func(t *testing.T) {
			ini, resp, pi, pr := oneWayPair(t, kind)
			payload := []byte("a header and a message")
			msg, err := ini.WriteMessage(payload)
			if err != nil {
				t.Fatal(err)
			}
			if ini.e != nil || pi.live() != 2 {
				t.Fatalf("the ephemeral key outlives its message: %d buffers", pi.live())
			}
			if pi.peakPages != 5 {
				t.Errorf("the initiator holds %d pages at its peak, want 5", pi.peakPages)
			}
			before := image(resp)
			for at := range msg {
				bad := bytes.Clone(msg)
				bad[at] ^= 1
				if pt, err := resp.ReadMessage(bad); pt != nil || !errors.Is(err, ErrMessage) {
					t.Fatalf("byte %d changed: %v", at, err)
				}
			}
			for n := range msg {
				if pt, err := resp.ReadMessage(msg[:n]); pt != nil || !errors.Is(err, ErrMessage) {
					t.Fatalf("cut to %d bytes: %v", n, err)
				}
			}
			assertImage(t, resp, before)
			if pt, err := resp.ReadMessage(msg); err != nil || !bytes.Equal(pt, payload) {
				t.Fatalf("the genuine message after the refusals: %v", err)
			}
			for _, hs := range []*HandshakeState{ini, resp} {
				if _, _, _, err := hs.Split(); !errors.Is(err, ErrState) {
					t.Fatalf("Split of a one-way handshake: %v", err)
				}
				if _, _, _, err := hs.SplitTransport(); !errors.Is(err, ErrState) {
					t.Fatalf("SplitTransport of a one-way handshake: %v", err)
				}
				if _, err := hs.WriteMessage(nil); !errors.Is(err, ErrState) {
					t.Fatalf("a second message of a one-way handshake: %v", err)
				}
				hs.Close()
			}
			if pi.live() != 0 || pr.live() != 0 {
				t.Fatalf("%d and %d buffers held after Close", pi.live(), pr.live())
			}
		})
	}
}

func TestOneWayFaultsLeaveNothing(t *testing.T) {
	for _, kind := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		for _, op := range []string{"generate", "dh", "kdf", "aead", "hash"} {
			t.Run(kind.String()+"/"+op, func(t *testing.T) {
				ini, resp, pi, pr := oneWayPair(t, kind)
				pi.op = op
				held := pi.live()
				if out, err := ini.WriteMessage(nil); out != nil || err == nil || pi.live() != held {
					t.Fatalf("a failing write: %v, %d buffers, %d before", err, pi.live(), held)
				}
				pi.op = ""
				msg, err := ini.WriteMessage(nil)
				if err != nil {
					t.Fatal(err)
				}
				if op == "generate" {
					return
				}
				pr.op, held = op, pr.live()
				if _, err := resp.ReadMessage(msg); err == nil || errors.Is(err, ErrMessage) || pr.live() != held {
					t.Fatalf("a failing read: %v, %d buffers, %d before", err, pr.live(), held)
				}
			})
		}
	}
}

func TestOneWayNeedsTheStaticKeyAndTheLinkProfile(t *testing.T) {
	for _, kind := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p := providerOf(t, kind)
		for _, initiator := range []bool{false, true} {
			if hs, err := NewNoise(NoiseConfig{Provider: p, Pattern: N, Initiator: initiator}); hs != nil || !errors.Is(err, ErrConfig) {
				t.Errorf("%v, initiator %v: %v, want %v", kind, initiator, err, ErrConfig)
			}
		}
		priv, pub, err := p.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		k := NewKeyPair(p, priv, pub)
		defer k.Close()
		if hs, err := New(Config{Provider: p, Pattern: N, Name: "test", Initiator: true, Local: k, RemoteStatic: pub}); hs != nil || !errors.Is(err, ErrPattern) {
			t.Errorf("%v: the end-to-end profile takes the pattern: %v", kind, err)
		}
	}
}
