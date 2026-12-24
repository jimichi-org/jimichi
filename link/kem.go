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

// HandshakeSize is the size of the one handshake message each side sends
func HandshakeSize(p jcrypto.CryptoProvider, k KEM) (int, error) {
	f, err := formatOf(p, k)
	return f.size, err
}

// what the KEM choice fixes on the wire
type format struct {
	version  byte
	size     int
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
	f := format{version: 4, size: 528, patterns: [3]noise.Pattern{noise.NN, noise.NK, noise.KK}}
	if k == KEMMLKEM1024 {
		// the byte stands for hfs with ML-KEM-1024 at this size; another KEM or
		// another size takes a new one
		f = format{version: 5, size: 4 * 528, patterns: [3]noise.Pattern{noise.NNhfs, noise.NKhfs, noise.KKhfs}, kem: p.KEMInfo()}
	}
	f.pub, f.tag = info.PublicKeySize, info.TagSize
	if f.firstPayload(modePeer, 3+wire.AddrSize) <= 0 || f.secondPayload() <= 0 {
		return format{}, ErrHandshake
	}
	return f, nil
}

// the zero bytes that fill a message; the first one of NN has no tag at all
func (f format) firstPayload(mode byte, header int) int {
	tag := f.tag
	if mode == modeAnonymous {
		tag = 0
	}
	return f.size - header - f.pub - f.sealed(f.kem.PublicKeySize, tag) - tag
}

func (f format) secondPayload() int {
	return f.size - f.pub - f.sealed(f.kem.CiphertextSize, f.tag) - f.tag
}

func (f format) sealed(n, tag int) int {
	if n == 0 {
		return 0
	}
	return n + tag
}
