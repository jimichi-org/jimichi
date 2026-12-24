package crypto

import (
	"errors"
	"fmt"
	"strconv"
	"sync"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

const (
	DefaultRekeyEvery = 50
	MaxRekeyEvery     = 8192
	// not zero: a zero is a field nobody set, and that must not turn the change off
	RekeyOff = -1
)

// the change of a key failed on this side; the other side is not at fault
var ErrRekey = errors.New("crypto: key change failed")

// ResolveRekey turns the value of a configuration into the number of messages a
// key lives for, or RekeyOff. A value resolved once more stays the same
func ResolveRekey(every int) (int, error) {
	switch {
	case every == 0:
		return DefaultRekeyEvery, nil
	case every < 0:
		return RekeyOff, nil
	case every > MaxRekeyEvery:
		return 0, fmt.Errorf("crypto: a key change every %d messages, want at most %d", every, MaxRekeyEvery)
	}
	return every, nil
}

// ParseRekey reads a flag: "off" or 1 to 8192. Zero is refused: who types it to
// turn the change off would get the default
func ParseRekey(s string) (int, error) {
	if s == "off" {
		return RekeyOff, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > MaxRekeyEvery || strconv.Itoa(n) != s {
		return 0, fmt.Errorf("crypto: key change %q, want off or 1 to %d messages", s, MaxRekeyEvery)
	}
	return n, nil
}

// Rekeyer replaces the keys of a process one at a time. Its two buffers are
// made once, so a process out of lockable pages still changes its keys
type Rekeyer struct {
	mu           sync.Mutex
	p            CryptoProvider
	policy       secmem.Policy
	sealed, next *secmem.Buffer
}

func NewRekeyer(p CryptoProvider) (*Rekeyer, error) { return newRekeyer(p, secmem.New) }

func newRekeyer(p CryptoProvider, alloc func(int) (*secmem.Buffer, error)) (*Rekeyer, error) {
	info := p.HandshakeInfo()
	if !info.Valid() || info.KeySize != len(zeroKey) || info.KeySize != p.KeySize() {
		return nil, ErrBadKeySize
	}
	sealed, err := alloc(info.KeySize + info.TagSize)
	if err != nil {
		return nil, err
	}
	next, err := alloc(info.KeySize)
	if err != nil {
		sealed.Release()
		return nil, err
	}
	return &Rekeyer{p: p, policy: secmem.CurrentPolicy(), sealed: sealed, next: next}, nil
}

var (
	zeroKey   [32]byte
	errClosed = errors.New("rekeyer closed")
	errShape  = errors.New("the cipher does not fit the suite")
)

// Step returns the AEAD of the next key, the first 32 bytes of 32 zeroes sealed
// under old. The nonce is one no message under old can have. old is destroyed
// whatever the outcome, so there is no way back to its key
func (r *Rekeyer) Step(old AEAD, nonce []byte) (AEAD, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer old.Destroy()
	sealed, next := r.sealed.Bytes(), r.next.Bytes()
	if sealed == nil || next == nil {
		return nil, fmt.Errorf("%w: %w", ErrRekey, errClosed)
	}
	if len(nonce) != old.NonceSize() || len(next)+old.Overhead() != len(sealed) {
		return nil, fmt.Errorf("%w: %w", ErrRekey, errShape)
	}
	if r.policy.Zero {
		defer func() {
			clear(sealed)
			clear(next)
		}()
	}
	var fresh AEAD
	var err error
	secmem.SecretUnder(r.policy, func() {
		out := old.Seal(sealed[:0], nonce, zeroKey[:], nil)
		// sealed elsewhere, the key would be the zeroes of the buffer
		if len(out) != len(sealed) || &out[0] != &sealed[0] {
			if r.policy.Zero {
				clear(out)
			}
			err = errShape
			return
		}
		copy(next, out)
		fresh, err = r.p.NewAEAD(r.next)
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRekey, err)
	}
	return fresh, nil
}

// Close releases the buffers; a Step after it fails with ErrRekey
func (r *Rekeyer) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sealed.Release()
	r.next.Release()
}
