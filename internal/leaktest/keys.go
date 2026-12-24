package leaktest

import (
	"sync"
	"sync/atomic"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// Keys is a provider that remembers every buffer and cipher it hands out
type Keys struct {
	jcrypto.CryptoProvider

	mu   sync.Mutex
	bufs []*secmem.Buffer
	made int

	ciphers, opened atomic.Int64
}

func Track(p jcrypto.CryptoProvider) *Keys { return &Keys{CryptoProvider: p} }

type Count struct {
	Buffers, Ciphers int
}

// Held is what has not been released yet
func (k *Keys) Held() Count {
	k.mu.Lock()
	defer k.mu.Unlock()
	live := k.bufs[:0]
	for _, b := range k.bufs {
		if b.Bytes() != nil {
			live = append(live, b)
		}
	}
	clear(k.bufs[len(live):])
	k.bufs = live
	return Count{Buffers: len(live), Ciphers: int(k.ciphers.Load())}
}

// Made is everything handed out so far, which shows that a zero in Held is not
// the zero of a test that made no key
func (k *Keys) Made() Count {
	k.mu.Lock()
	defer k.mu.Unlock()
	return Count{Buffers: k.made, Ciphers: int(k.opened.Load())}
}

func (k *Keys) Expect(t testing.TB, when string, want Count) {
	t.Helper()
	if got := k.Held(); got != want {
		t.Errorf("%s: %d key buffers and %d ciphers held, want %d and %d", when, got.Buffers, got.Ciphers, want.Buffers, want.Ciphers)
	}
}

func (k *Keys) keep(b *secmem.Buffer) *secmem.Buffer {
	if b != nil {
		k.mu.Lock()
		k.bufs = append(k.bufs, b)
		k.made++
		k.mu.Unlock()
	}
	return b
}

func (k *Keys) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	b, err := k.CryptoProvider.NoiseDH(priv, pub)
	return k.keep(b), err
}

func (k *Keys) NoiseKDF2(ck, input *secmem.Buffer) (*secmem.Buffer, *secmem.Buffer, error) {
	a, b, err := k.CryptoProvider.NoiseKDF2(ck, input)
	return k.keep(a), k.keep(b), err
}

func (k *Keys) GenerateKEM() (*secmem.Buffer, []byte, error) {
	b, pub, err := k.CryptoProvider.GenerateKEM()
	return k.keep(b), pub, err
}

func (k *Keys) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	b, ct, err := k.CryptoProvider.Encapsulate(pub)
	return k.keep(b), ct, err
}

func (k *Keys) Decapsulate(priv *secmem.Buffer, ct []byte) (*secmem.Buffer, error) {
	b, err := k.CryptoProvider.Decapsulate(priv, ct)
	return k.keep(b), err
}

func (k *Keys) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	b, pub, err := k.CryptoProvider.GenerateEphemeral()
	return k.keep(b), pub, err
}

func (k *Keys) Agree(priv *secmem.Buffer, pub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	b, err := k.CryptoProvider.Agree(priv, pub, ctx)
	return k.keep(b), err
}

func (k *Keys) MixKey(chain, secret *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, error) {
	b, err := k.CryptoProvider.MixKey(chain, secret, ctx)
	return k.keep(b), err
}

func (k *Keys) DeriveKey(secret *secmem.Buffer, purpose string, ctx jcrypto.Context, size int) (*secmem.Buffer, error) {
	b, err := k.CryptoProvider.DeriveKey(secret, purpose, ctx, size)
	return k.keep(b), err
}

func (k *Keys) DerivePair(secret *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, []byte, error) {
	b, pub, err := k.CryptoProvider.DerivePair(secret, ctx)
	return k.keep(b), pub, err
}

func (k *Keys) PasswordKey(password *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, error) {
	b, err := k.CryptoProvider.PasswordKey(password, ctx)
	return k.keep(b), err
}

func (k *Keys) GenerateSigning() (*secmem.Buffer, []byte, error) {
	b, pub, err := k.CryptoProvider.GenerateSigning()
	return k.keep(b), pub, err
}

func (k *Keys) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	a, err := k.CryptoProvider.NewAEAD(key)
	if err != nil {
		return nil, err
	}
	k.ciphers.Add(1)
	k.opened.Add(1)
	return &cipher{AEAD: a, k: k}, nil
}

// Seal and Open pass straight through: a counter there would order them with
// Destroy and hide a race between the two from the detector
type cipher struct {
	jcrypto.AEAD
	k    *Keys
	once sync.Once
}

func (c *cipher) Destroy() {
	c.AEAD.Destroy()
	c.once.Do(func() { c.k.ciphers.Add(-1) })
}
