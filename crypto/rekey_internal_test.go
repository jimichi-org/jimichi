package crypto

import (
	"errors"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

type sizesOnly struct{ CryptoProvider }

func (sizesOnly) KeySize() int { return 32 }

func (sizesOnly) HandshakeInfo() HandshakeInfo {
	return HandshakeInfo{DHName: "a", CipherName: "b", HashName: "c", PublicKeySize: 32, DHSize: 32, HashSize: 32, KeySize: 32, NonceSize: 24, TagSize: 16}
}

// 48 bytes for the sealed zeroes, 32 for the key; without either page there is
// no Rekeyer and the page already taken goes back
func TestNewRekeyerWithoutAPage(t *testing.T) {
	broken := errors.New("no page")
	for missing := range 3 {
		var sizes []int
		var taken []*secmem.Buffer
		r, err := newRekeyer(sizesOnly{}, func(n int) (*secmem.Buffer, error) {
			sizes = append(sizes, n)
			if len(sizes) == missing {
				return nil, broken
			}
			b, err := secmem.New(n)
			taken = append(taken, b)
			return b, err
		})
		if missing == 0 {
			if err != nil || len(sizes) != 2 || sizes[0] != 48 || sizes[1] != 32 {
				t.Fatalf("buffers of %v, %v", sizes, err)
			}
			r.Close()
		} else if r != nil || !errors.Is(err, broken) || len(sizes) != missing {
			t.Fatalf("without page %d: %v, %v after %d buffers", missing, r, err, len(sizes))
		}
		for i, b := range taken {
			if b.Bytes() != nil {
				t.Errorf("without page %d: buffer %d is not released", missing, i+1)
			}
		}
	}
}
