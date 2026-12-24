package noise

import (
	"encoding/binary"
	"fmt"
	"math"
	"sync"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

var (
	// the key of a direction has done all the messages its suite allows
	ErrLimit = fmt.Errorf("noise: %w", jcrypto.ErrLimit)
	ErrNonce = fmt.Errorf("%w: nonce exhausted", ErrLimit)
)

type CipherState struct {
	mu    sync.Mutex
	a     jcrypto.AEAD
	nonce uint64
	// messages this key has sealed or tried to open, and how many it may
	used, limit uint64
}

func newCipherState(p jcrypto.CryptoProvider, key *secmem.Buffer, nonce uint64, i jcrypto.HandshakeInfo) (*CipherState, error) {
	a, err := p.NewAEAD(key)
	if err != nil {
		return nil, err
	}
	if a.NonceSize() != i.NonceSize || a.Overhead() != i.TagSize {
		a.Destroy()
		return nil, ErrConfig
	}
	return &CipherState{a: a, nonce: nonce, limit: jcrypto.MessageLimit(p.Suite())}, nil
}

func (c *CipherState) Encrypt(ad, plaintext []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.a == nil {
		return nil, ErrClosed
	}
	if len(plaintext) > 65535-c.a.Overhead() {
		return nil, ErrMessageTooLarge
	}
	if err := c.take(); err != nil {
		return nil, err
	}
	out := c.a.Seal(nil, cipherNonce(c.a.NonceSize(), c.nonce), plaintext, ad)
	c.nonce++
	return out, nil
}

func (c *CipherState) Decrypt(ad, ciphertext []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.a == nil {
		return nil, ErrClosed
	}
	if len(ciphertext) > 65535 {
		return nil, ErrMessageTooLarge
	}
	if err := c.take(); err != nil {
		return nil, err
	}
	out, err := c.a.Open(nil, cipherNonce(c.a.NonceSize(), c.nonce), ciphertext, ad)
	if err != nil {
		return nil, err
	}
	c.nonce++
	return out, nil
}

// called with mu held
func (c *CipherState) take() error {
	if c.nonce == math.MaxUint64 {
		return ErrNonce
	}
	if c.used >= c.limit {
		return ErrLimit
	}
	c.used++
	return nil
}

func cipherNonce(size int, n uint64) []byte {
	out := make([]byte, size)
	binary.LittleEndian.PutUint64(out[size-8:], n)
	return out
}

func (c *CipherState) Destroy() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.a != nil {
		c.a.Destroy()
		c.a = nil
	}
}
