package wire

import (
	"encoding/binary"
	"fmt"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// a link carries at most this many cells each way, a quarter of the modulus
// its values wrap at: a Sequence, seeded wherever the first cell puts it, never
// comes round to a value it has carried, so Wrap never seals twice under one
// backward nonce, and the client and the exit never reuse a base counter
const cellLimit = uint64(1) << 60

// the key of a hop has done all the cells one direction may have, or the
// numbers of the direction ran out
var ErrLimit = fmt.Errorf("wire: %w", jcrypto.ErrLimit)

// cells a hop key has sealed or tried to open, indexed by Direction; each
// direction belongs to one goroutine
type usage struct {
	used  [2]uint64
	limit uint64
}

// one key serves both directions, so each gets half of what the suite allows
func newUsage(p jcrypto.CryptoProvider) usage {
	return usage{limit: min(cellLimit, jcrypto.MessageLimit(p.Suite())/2)}
}

func (u *usage) take(dir Direction) error {
	if dir > Backward {
		return errDirection(dir)
	}
	if u.used[dir] >= u.limit {
		return ErrLimit
	}
	u.used[dir]++
	return nil
}

// Offsets are one hop's counter offsets, indexed by Direction. Every hop adds
// its own to each cell it passes on, so no two links of a circuit carry the
// same counter value
type Offsets [2]uint64

func deriveOffsets(p jcrypto.CryptoProvider, secret *secmem.Buffer, ctx jcrypto.Context) (Offsets, error) {
	var out Offsets
	for dir, purpose := range [...]string{Forward: purposeCounterForward, Backward: purposeCounterBackward} {
		b, err := p.DeriveKey(secret, purpose, ctx, 8)
		if err != nil {
			return Offsets{}, err
		}
		out[dir] = binary.BigEndian.Uint64(b.Bytes()) & (counterLimit - 1)
		b.Release()
	}
	return out, nil
}

// link values wrap at the nonce limit: the offset stays uniform over the whole
// range, so the value on one link says nothing about the value on another
func shift(value, offset uint64) uint64 { return (value + offset) & (counterLimit - 1) }

func unshift(value, offset uint64) uint64 { return (value - offset) & (counterLimit - 1) }
