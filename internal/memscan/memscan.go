// Package memscan counts the copies of a secret in the memory of its own
// process, for the tests that no call leaves one behind.
package memscan

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
)

// a secret is searched for in 8-byte pieces, so a part of it counts too
const piece = 8

// a secret kept masked, so the scan does not find the one it looks for
type Secret struct {
	masked, mask []byte
}

// size is at least 16
func NewSecret(size int) *Secret {
	s := &Secret{masked: make([]byte, size), mask: make([]byte, size)}
	rand.Read(s.masked)
	rand.Read(s.mask)
	return s
}

// Hide masks a secret made elsewhere, of at least 8 bytes. It makes no copy of
// the bytes and leaves them where the caller has them
func Hide(b []byte) *Secret {
	s := NewSecret(len(b))
	for i := range b {
		s.masked[i] = b[i] ^ s.mask[i]
	}
	return s
}

// Pieces is what Count gives for one whole copy of the secret as it is
func (s *Secret) Pieces() int { return len(s.masked) - piece + 1 }

// String is the masked form, by which a secret passes between the process that
// is searched and the one that computes what to look for; Parse reads it
func (s *Secret) String() string {
	return hex.EncodeToString(s.masked) + ":" + hex.EncodeToString(s.mask)
}

func Parse(text string) (*Secret, error) {
	a, b, _ := strings.Cut(text, ":")
	masked, err := hex.DecodeString(a)
	if err != nil {
		return nil, err
	}
	mask, err := hex.DecodeString(b)
	if err != nil {
		return nil, err
	}
	if len(masked) < 2*piece || len(masked) != len(mask) {
		return nil, errors.New("memscan: not a masked secret")
	}
	return &Secret{masked: masked, mask: mask}, nil
}

func (s *Secret) Put(dst []byte) {
	for i := range dst {
		dst[i] = s.masked[i%len(s.masked)] ^ s.mask[i%len(s.mask)]
	}
}

// of is the index of the secret among those searched for
type needle struct {
	masked, mask uint64
	of           int
}

// the pieces of the secret as they are and with the bytes of every 32-bit word
// reversed, as the message schedule of SHA-256 holds them at any alignment
func (s *Secret) needles(of int) []needle {
	var out []needle
	for i := 0; i+piece <= len(s.masked); i++ {
		a, m := s.masked[i:i+piece], s.mask[i:i+piece]
		out = append(out,
			needle{binary.LittleEndian.Uint64(a), binary.LittleEndian.Uint64(m), of},
			needle{swapped(a), swapped(m), of})
	}
	return out
}

func swapped(b []byte) uint64 {
	return uint64(binary.BigEndian.Uint32(b)) | uint64(binary.BigEndian.Uint32(b[4:]))<<32
}

// Count returns how many pieces of the secret the writable memory of the
// process holds, live, freed and dead stack alike
func (s *Secret) Count() (int, error) {
	found, _, err := s.Scan()
	return found, err
}

// Scan is Count that also returns how many pages it stepped over as guard
// regions, which hold no data
func (s *Secret) Scan() (found, guards int, err error) {
	n, guards, err := scan([]*Secret{s}, false)
	if err != nil {
		return 0, 0, err
	}
	return n[0], guards, nil
}

// CountDumped is Count for each of the secrets in one pass, over the memory a
// core dump would hold: the pages of secmem, where a key belongs, stay out
func CountDumped(secrets []*Secret) ([]int, error) {
	n, _, err := scan(secrets, true)
	return n, err
}

// f on goroutines of their own, one for every depth of the stack from a new
// one to 16 KiB in steps of a small frame: the stack grows at another call of f
// on each. The goroutines stay until release, so nothing reuses their stacks
func Spread(f func()) (release func()) { return park(0, Depths, f) }

// At runs f on a goroutine of its own at one of the depths of Spread, 0 to
// Depths-1, and returns once f has; the goroutine stays until release
func At(depth int, f func()) (release func()) { return park(depth, depth+1, f) }

func park(from, to int, f func()) (release func()) {
	var ran, gone sync.WaitGroup
	hold := make(chan struct{})
	for depth := from; depth < to; depth++ {
		ran.Add(1)
		gone.Go(func() {
			descend(depth+spreadMargin, f)
			ran.Done()
			<-hold
		})
	}
	ran.Wait()
	return func() { close(hold); gone.Wait() }
}

const (
	Depths = 160
	// frames the parked goroutine may write over
	spreadMargin = 8
)

//go:noinline
func descend(n int, f func()) byte {
	var pad [64]byte
	pad[n%len(pad)] = byte(n)
	if n == 0 {
		f()
	} else {
		pad[0] += descend(n-1, f)
	}
	return pad[0] ^ pad[n%len(pad)]
}
