package providertest

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	mrand "math/rand/v2"
	"os"
	"sync"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

var randomMu sync.Mutex

// FixedRandom runs build on a fixed stream in place of the system's random
// source: a fuzz target runs in several processes, and a corpus of sealed
// messages opens in all of them only under the same keys
func FixedRandom(seed byte, build func()) {
	randomMu.Lock()
	defer randomMu.Unlock()
	system := rand.Reader
	defer func() { rand.Reader = system }()
	rand.Reader = mrand.NewChaCha8([32]byte{seed})
	build()
}

// Constant gives one ephemeral pair and one KEM exchange every time, so a side
// of a handshake writes the same bytes in every process and each recorded
// message has one genuine answer
type Constant struct {
	jcrypto.CryptoProvider
	priv, pub                  []byte
	seed, ek, ciphertext, ssec []byte
}

// NewConstant reads the values of the exchange from kem, the hybrid vectors of
// package noise, or leaves the exchange to p when kem is empty
func NewConstant(p jcrypto.CryptoProvider, seed byte, kem string) (*Constant, error) {
	c := &Constant{CryptoProvider: p}
	var err error
	FixedRandom(seed, func() {
		var priv *secmem.Buffer
		if priv, c.pub, err = p.GenerateEphemeral(); err == nil {
			c.priv = bytes.Clone(priv.Bytes())
			priv.Release()
		}
	})
	if err != nil || kem == "" {
		return c, err
	}
	raw, err := os.ReadFile(kem)
	if err != nil {
		return nil, err
	}
	var v struct{ Seed, EK, CT, K string }
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		to   *[]byte
		from string
	}{{&c.seed, v.Seed}, {&c.ek, v.EK}, {&c.ciphertext, v.CT}, {&c.ssec, v.K}} {
		if *f.to, err = hex.DecodeString(f.from); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *Constant) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	b, err := secmem.NewFrom(bytes.Clone(c.priv))
	return b, bytes.Clone(c.pub), err
}

func (c *Constant) GenerateKEM() (*secmem.Buffer, []byte, error) {
	if c.seed == nil {
		return c.CryptoProvider.GenerateKEM()
	}
	b, err := secmem.NewFrom(bytes.Clone(c.seed))
	return b, bytes.Clone(c.ek), err
}

func (c *Constant) Encapsulate(peerPub []byte) (*secmem.Buffer, []byte, error) {
	if c.seed == nil || !bytes.Equal(peerPub, c.ek) {
		return c.CryptoProvider.Encapsulate(peerPub)
	}
	b, err := secmem.NewFrom(bytes.Clone(c.ssec))
	return b, bytes.Clone(c.ciphertext), err
}

// Tracker keeps every secret the provider hands out, so a target can tell that
// refused input leaves none of them behind
type Tracker struct {
	jcrypto.CryptoProvider
	mu      sync.Mutex
	bufs    []*secmem.Buffer
	ciphers int
}

func Track(p jcrypto.CryptoProvider) *Tracker { return &Tracker{CryptoProvider: p} }

func (t *Tracker) Live() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, b := range t.bufs {
		if b.Bytes() != nil {
			n++
		}
	}
	return n
}

// Ciphers counts the AEADs nobody has destroyed; each holds a copy of its key
// that Live does not see
func (t *Tracker) Ciphers() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ciphers
}

type trackedAEAD struct {
	jcrypto.AEAD
	t    *Tracker
	once sync.Once
}

func (a *trackedAEAD) Destroy() {
	a.AEAD.Destroy()
	a.once.Do(func() {
		a.t.mu.Lock()
		a.t.ciphers--
		a.t.mu.Unlock()
	})
}

func (t *Tracker) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	a, err := t.CryptoProvider.NewAEAD(key)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.ciphers++
	t.mu.Unlock()
	return &trackedAEAD{AEAD: a, t: t}, nil
}

func (t *Tracker) keep(b *secmem.Buffer) *secmem.Buffer {
	if b != nil {
		t.mu.Lock()
		t.bufs = append(t.bufs, b)
		t.mu.Unlock()
	}
	return b
}

func (t *Tracker) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv, pub, err := t.CryptoProvider.GenerateEphemeral()
	return t.keep(priv), pub, err
}

func (t *Tracker) GenerateKEM() (*secmem.Buffer, []byte, error) {
	priv, pub, err := t.CryptoProvider.GenerateKEM()
	return t.keep(priv), pub, err
}

func (t *Tracker) Encapsulate(peerPub []byte) (*secmem.Buffer, []byte, error) {
	b, ct, err := t.CryptoProvider.Encapsulate(peerPub)
	return t.keep(b), ct, err
}

func (t *Tracker) Decapsulate(priv *secmem.Buffer, ciphertext []byte) (*secmem.Buffer, error) {
	b, err := t.CryptoProvider.Decapsulate(priv, ciphertext)
	return t.keep(b), err
}

func (t *Tracker) NoiseDH(priv *secmem.Buffer, peerPub []byte) (*secmem.Buffer, error) {
	b, err := t.CryptoProvider.NoiseDH(priv, peerPub)
	return t.keep(b), err
}

func (t *Tracker) NoiseKDF2(ck, input *secmem.Buffer) (*secmem.Buffer, *secmem.Buffer, error) {
	a, b, err := t.CryptoProvider.NoiseKDF2(ck, input)
	return t.keep(a), t.keep(b), err
}

func (t *Tracker) Agree(priv *secmem.Buffer, peerPub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	b, err := t.CryptoProvider.Agree(priv, peerPub, ctx)
	return t.keep(b), err
}

func (t *Tracker) MixKey(chain, secret *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, error) {
	b, err := t.CryptoProvider.MixKey(chain, secret, ctx)
	return t.keep(b), err
}

func (t *Tracker) DeriveKey(secret *secmem.Buffer, purpose string, ctx jcrypto.Context, size int) (*secmem.Buffer, error) {
	b, err := t.CryptoProvider.DeriveKey(secret, purpose, ctx, size)
	return t.keep(b), err
}

// FuzzVerify holds that nothing but the signature of msg under pub verifies.
// The inputs are written over the genuine values, so an empty one leaves its
// part genuine
func FuzzVerify(f *testing.F, p jcrypto.CryptoProvider, pub, msg, sig []byte) {
	f.Add([]byte{}, msg, []byte{}, uint8(0))
	f.Add(make([]byte, len(pub)), msg, make([]byte, len(sig)), uint8(0))
	f.Add([]byte{1}, msg, []byte{}, uint8(0))
	f.Add([]byte{}, msg, []byte{1}, uint8(1))
	f.Fuzz(func(t *testing.T, pubPatch, m, sigPatch []byte, cut uint8) {
		k, s := bytes.Clone(pub), bytes.Clone(sig)
		copy(k, pubPatch)
		copy(s, sigPatch)
		s = s[:max(0, len(s)-int(cut))]
		genuine := bytes.Equal(k, pub) && bytes.Equal(m, msg) && bytes.Equal(s, sig)
		if got := p.Verify(k, m, s); got != genuine {
			t.Fatalf("a genuine signature is %v, Verify says %v", genuine, got)
		}
	})
}
