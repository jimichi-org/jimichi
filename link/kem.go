package link

import (
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/wire"
)

// the KEM a link adds to its handshake
type KEM = noise.KEM

const (
	KEMDefault   = noise.KEMDefault
	KEMNone      = noise.KEMNone
	KEMMLKEM1024 = noise.KEMMLKEM1024
)

func ParseKEM(s string) (KEM, error) { return noise.ParseKEM(s) }

func CheckKEM(p jcrypto.CryptoProvider, k KEM) error { return noise.CheckKEM(p, k) }

// flightSize is the size of both handshake messages of every link, so that the
// length tells neither the suite nor the KEM nor the role
const flightSize = 4 * 528

// headerSize is the header with its address field in full
const headerSize = 3 + wire.AddrSize

// HandshakeSize is the size of the one handshake message each side sends. It
// is the same for every suite and KEM and an error for a KEM the suite lacks
func HandshakeSize(p jcrypto.CryptoProvider, k KEM) (int, error) {
	if _, err := formatOf(p, k); err != nil {
		return 0, err
	}
	return flightSize, nil
}

// what the suite and the KEM choice fix inside the messages
type format struct {
	version  byte
	patterns [3]noise.Pattern
	pub, tag int
	// zero in a classical link
	kem jcrypto.KEMInfo
}

func formatOf(p jcrypto.CryptoProvider, k KEM) (format, error) {
	info, err := handshakeInfo(p)
	if err != nil {
		return format{}, err
	}
	if k, err = k.Resolve(p); err != nil {
		return format{}, err
	}
	f := format{version: 6, patterns: [3]noise.Pattern{noise.NN, noise.NK, noise.KK}}
	if k == KEMMLKEM1024 {
		// the byte stands for hfs with ML-KEM-1024 at this size; another KEM or
		// another size takes a new one, and 0, 1, 3, 4 and 5 are used up
		f = format{version: 7, patterns: [3]noise.Pattern{noise.NNhfs, noise.NKhfs, noise.KKhfs}, kem: p.KEMInfo()}
	}
	f.pub, f.tag = info.PublicKeySize, info.TagSize
	if f.firstPayload(modePeer) <= 0 || f.secondPayload() <= 0 {
		return format{}, ErrHandshake
	}
	return f, nil
}

// the first message of the inner handshake: what the envelope leaves of a
// flight behind its key, its tag and the header
func (f format) innerSize() int { return flightSize - f.pub - f.tag - headerSize }

// the zero bytes that fill a message; the first one of NN has no tag at all
func (f format) firstPayload(mode byte) int {
	tag := f.tag
	if mode == modeAnonymous {
		tag = 0
	}
	return f.innerSize() - f.pub - f.sealed(f.kem.PublicKeySize, tag) - tag
}

func (f format) secondPayload() int {
	return flightSize - f.pub - f.sealed(f.kem.CiphertextSize, f.tag) - f.tag
}

func (f format) sealed(n, tag int) int {
	if n == 0 {
		return 0
	}
	return n + tag
}
