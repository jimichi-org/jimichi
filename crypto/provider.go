package crypto

import (
	"errors"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// both suites implement the same contract, so a run switches between them
// without touching wire or relay
type Suite uint8

const (
	SuiteGOST Suite = iota + 1
	SuiteC25519
)

func (s Suite) String() string {
	switch s {
	case SuiteGOST:
		return "gost"
	case SuiteC25519:
		return "c25519"
	default:
		return "unknown"
	}
}

var (
	ErrBadKeySize   = errors.New("crypto: bad key size")
	ErrOpen         = errors.New("crypto: message authentication failed")
	ErrBadPublicKey = errors.New("crypto: bad public key")
	// only the GOST sampling of DerivePair: every candidate was out of range,
	// which happens with probability below 2^-128; memory errors stay apart
	ErrNoScalar      = errors.New("crypto: no scalar in range")
	ErrNoKEM         = errors.New("crypto: the suite has no KEM")
	ErrBadCiphertext = errors.New("crypto: bad KEM ciphertext size")
)

// secrets cross this boundary as secmem buffers, never as plain slices, so a
// caller cannot leave key material on the Go heap by accident
type CryptoProvider interface {
	Suite() Suite
	HandshakeInfo() HandshakeInfo
	NoiseDH(priv *secmem.Buffer, peerPub []byte) (*secmem.Buffer, error)
	NoiseKDF2(ck, input *secmem.Buffer) (first, second *secmem.Buffer, err error)

	// the zero value where the suite has no KEM; every operation then fails with
	// ErrNoKEM
	KEMInfo() KEMInfo
	GenerateKEM() (priv *secmem.Buffer, pub []byte, err error)

	// the secret is raw, as that of NoiseDH: an input of NoiseKDF2 or MixKey, not
	// a key. The caller binds it to the transcript
	Encapsulate(peerPub []byte) (secret *secmem.Buffer, ciphertext []byte, err error)

	// a foreign or damaged ciphertext of the right size is no error but another
	// secret, so only a tag under a key made from it tells
	Decapsulate(priv *secmem.Buffer, ciphertext []byte) (*secmem.Buffer, error)

	GenerateEphemeral() (priv *secmem.Buffer, pub []byte, err error)

	// ctx binds the secret to the transcript and must match on both sides
	Agree(priv *secmem.Buffer, peerPub []byte, ctx Context) (*secmem.Buffer, error)

	// chains a second agreement onto the first; both are KeySize secrets
	MixKey(chain, secret *secmem.Buffer, ctx Context) (*secmem.Buffer, error)

	// purpose separates keys derived from one secret; the provider builds the
	// label from it, the suite and the scheme version
	DeriveKey(secret *secmem.Buffer, purpose string, ctx Context, size int) (*secmem.Buffer, error)

	KeySize() int

	// an agreement pair that is a function of secret and ctx, laid out as
	// GenerateEphemeral lays it out; never a signing key, though in GOST Sign
	// would take it, so keeping it from Sign is the caller's
	DerivePair(secret *secmem.Buffer, ctx Context) (priv *secmem.Buffer, pub []byte, err error)

	// the cost is fixed by the suite under the purpose password/1, so a caller
	// has no way to ask for a cheaper one. The salt is the transcript hash of
	// ctx, whose parts the provider cannot see: the caller puts a fresh random
	// part of at least 16 bytes per container into it, one for all its volumes
	// since one stretch tries them all. Password strength and the rate of
	// attempts are the caller's too. The stretch runs inside secmem.Secret
	PasswordKey(password *secmem.Buffer, ctx Context) (*secmem.Buffer, error)

	NewAEAD(key *secmem.Buffer) (AEAD, error)

	GenerateSigning() (priv *secmem.Buffer, pub []byte, err error)
	Sign(priv *secmem.Buffer, msg []byte) ([]byte, error)
	Verify(pub, msg, sig []byte) bool

	// leaves no copy of data on the heap or on its stack, whatever the policy: a
	// transcript can hold a secret, and NewContext cannot tell
	Hash(data ...[]byte) []byte
}

type HandshakeInfo struct {
	DHName, CipherName, HashName string
	PublicKeySize, DHSize        int
	HashSize, KeySize            int
	NonceSize, TagSize           int
}

func (h HandshakeInfo) Valid() bool {
	for _, name := range []string{h.DHName, h.CipherName, h.HashName} {
		if !noiseName(name) {
			return false
		}
	}
	return (h.PublicKeySize == 32 || h.PublicKeySize == 64) && h.DHSize == 32 && h.HashSize == 32 && h.KeySize == 32 &&
		(h.NonceSize == 12 || h.NonceSize == 16 || h.NonceSize == 24) && h.TagSize == 16
}

// what goes into a Noise protocol name
func noiseName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

type KEMInfo struct {
	Name                          string
	PrivateKeySize, PublicKeySize int
	CiphertextSize, SecretSize    int
}

func (k KEMInfo) Valid() bool {
	return noiseName(k.Name) && k.PrivateKeySize > 0 && k.PublicKeySize > 0 && k.CiphertextSize > 0 && k.SecretSize == 32
}

// nonce management belongs to the caller: wire assigns one per cell and never
// reuses it under the same key. An AEAD must be safe for concurrent use: a
// relay opens forward and seals backward cells under one hop key at once
type AEAD interface {
	NonceSize() int
	Overhead() int
	// Seal and Open append to dst and return its own memory when the capacity is
	// enough, so the caller knows where the output lies and can clear it
	Seal(dst, nonce, plaintext, ad []byte) []byte
	Open(dst, nonce, ciphertext, ad []byte) ([]byte, error)
	// clears the copies of the key the AEAD holds unless the policy at the
	// time of Destroy has zeroing off; never the caller's buffer
	Destroy()
}
