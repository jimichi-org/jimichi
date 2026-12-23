// Package c25519 implements CryptoProvider over X25519, XChaCha20-Poly1305 and
// Ed25519, as the comparison point for the GOST suite.
package c25519

import (
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"reflect"
	"runtime"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/internal/noisekdf"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

const (
	privSize = curve25519.ScalarSize
	pubSize  = curve25519.PointSize
	keySize  = chacha20poly1305.KeySize
)

type Provider struct {
	noiseAlloc func(int) (*secmem.Buffer, error)
}

func New() *Provider { return &Provider{} }

func (p *Provider) Suite() jcrypto.Suite { return jcrypto.SuiteC25519 }

func (p *Provider) KeySize() int { return keySize }

func (p *Provider) HandshakeInfo() jcrypto.HandshakeInfo {
	return jcrypto.HandshakeInfo{DHName: "25519", CipherName: "JimichiXChaChaPoly", HashName: "SHA256",
		PublicKeySize: pubSize, DHSize: 32, HashSize: 32, KeySize: keySize, NonceSize: 24, TagSize: 16}
}

func (p *Provider) noiseBuffer(size int) (*secmem.Buffer, error) {
	if p.noiseAlloc != nil {
		return p.noiseAlloc(size)
	}
	return secmem.New(size)
}

func (p *Provider) NoiseDH(priv *secmem.Buffer, peerPub []byte) (*secmem.Buffer, error) {
	if priv == nil || len(priv.Bytes()) != privSize {
		return nil, jcrypto.ErrBadKeySize
	}
	if len(peerPub) != pubSize {
		return nil, jcrypto.ErrBadPublicKey
	}
	shared, err := curve25519.X25519(priv.Bytes(), peerPub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", jcrypto.ErrBadPublicKey, err)
	}
	defer secmem.Zero(shared)
	out, err := p.noiseBuffer(keySize)
	if err != nil {
		return nil, err
	}
	copy(out.Bytes(), shared)
	return out, nil
}

func (p *Provider) NoiseKDF2(ck, input *secmem.Buffer) (*secmem.Buffer, *secmem.Buffer, error) {
	return noisekdf.Pair(sha256.New, ck, input, p.noiseBuffer)
}

func (p *Provider) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv, err := secmem.New(privSize)
	if err != nil {
		return nil, nil, err
	}
	if _, err := io.ReadFull(rand.Reader, priv.Bytes()); err != nil {
		priv.Release()
		return nil, nil, fmt.Errorf("c25519: read random: %w", err)
	}
	pub, err := curve25519.X25519(priv.Bytes(), curve25519.Basepoint)
	if err != nil {
		priv.Release()
		return nil, nil, fmt.Errorf("c25519: derive public key: %w", err)
	}
	return priv, pub, nil
}

// HKDF-SHA-256 (RFC 5869) with the transcript hash as the extract salt and
// again in the expand info, so the raw X25519 output never leaves this call
func (p *Provider) Agree(priv *secmem.Buffer, peerPub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	if priv == nil || priv.Len() != privSize {
		return nil, jcrypto.ErrBadKeySize
	}
	if !p.owns(ctx) {
		return nil, jcrypto.ErrBadContext
	}
	label, err := jcrypto.Label(p.Suite(), "agree")
	if err != nil {
		return nil, err
	}
	if len(peerPub) != pubSize {
		return nil, jcrypto.ErrBadPublicKey
	}

	// with both lengths right the only refusal left is a point of small order,
	// whose shared value is all zeroes
	shared, err := curve25519.X25519(priv.Bytes(), peerPub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", jcrypto.ErrBadPublicKey, err)
	}
	defer secmem.Zero(shared)

	th := ctx.Sum()
	return extractExpand(th, shared, info(label, th))
}

func (p *Provider) MixKey(chain, secret *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, error) {
	if chain == nil || chain.Len() != keySize || secret == nil || secret.Len() != keySize {
		return nil, jcrypto.ErrBadKeySize
	}
	if !p.owns(ctx) {
		return nil, jcrypto.ErrBadContext
	}
	label, err := jcrypto.Label(p.Suite(), "mix")
	if err != nil {
		return nil, err
	}
	return extractExpand(chain.Bytes(), secret.Bytes(), info(label, ctx.Sum()))
}

func (p *Provider) DeriveKey(secret *secmem.Buffer, purpose string, ctx jcrypto.Context, size int) (*secmem.Buffer, error) {
	if secret == nil || secret.Len() != keySize {
		return nil, jcrypto.ErrBadKeySize
	}
	if size <= 0 || size > keySize {
		return nil, jcrypto.ErrBadKeySize
	}
	if !p.owns(ctx) {
		return nil, jcrypto.ErrBadContext
	}
	label, err := jcrypto.DeriveLabel(p.Suite(), purpose)
	if err != nil {
		return nil, err
	}
	return expand(secret.Bytes(), info(label, ctx.Sum()), size)
}

// the DeriveKey formula under the label pair/1, clamped in place: X25519 clamps
// anyway, so the public key and every agreement are those of the raw output,
// and the stored private key has one encoding
func (p *Provider) DerivePair(secret *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, []byte, error) {
	var s []byte
	if secret != nil {
		s = secret.Bytes()
	}
	if len(s) != keySize {
		return nil, nil, jcrypto.ErrBadKeySize
	}
	if !p.owns(ctx) {
		return nil, nil, jcrypto.ErrBadContext
	}
	label, err := jcrypto.Label(p.Suite(), "pair/1")
	if err != nil {
		return nil, nil, err
	}
	priv, err := expand(s, info(label, ctx.Sum()), privSize)
	if err != nil {
		return nil, nil, err
	}
	clamp(priv.Bytes())
	pub, err := curve25519.X25519(priv.Bytes(), curve25519.Basepoint)
	if err != nil {
		priv.Release()
		return nil, nil, fmt.Errorf("c25519: derive public key: %w", err)
	}
	return priv, pub, nil
}

// RFC 7748, section 5 (decodeScalar25519)
func clamp(k []byte) {
	k[0] &= 0xf8
	k[31] &= 0x7f
	k[31] |= 0x40
}

func (p *Provider) owns(ctx jcrypto.Context) bool {
	return ctx.Valid() && ctx.Suite() == p.Suite()
}

// the label holds no zero byte and the hash has a fixed size, so the split
// between them is unambiguous
func info(label, th []byte) []byte {
	out := make([]byte, 0, len(label)+1+len(th))
	out = append(out, label...)
	out = append(out, 0x00)
	return append(out, th...)
}

func extractExpand(salt, ikm, info []byte) (*secmem.Buffer, error) {
	prk := hkdf.Extract(sha256.New, ikm, salt)
	defer secmem.Zero(prk)
	return expand(prk, info, keySize)
}

func expand(prk, info []byte, size int) (*secmem.Buffer, error) {
	out, err := secmem.New(size)
	if err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, info), out.Bytes()); err != nil {
		out.Release()
		return nil, fmt.Errorf("c25519: hkdf expand: %w", err)
	}
	return out, nil
}

func (p *Provider) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	if key == nil || key.Len() != keySize {
		return nil, jcrypto.ErrBadKeySize
	}
	inner, err := chacha20poly1305.NewX(key.Bytes())
	if err != nil {
		return nil, fmt.Errorf("c25519: new aead: %w", err)
	}
	copyOf, ok := keyCopy(inner, key.Bytes())
	if !ok {
		return nil, errLayout
	}
	return &aead{inner: inner, key: copyOf}, nil
}

var errLayout = errors.New("c25519: x/crypto aead layout changed")

// a variable so an internal test can see a changed layout refused
var aeadLayout = sync.OnceValue(func() bool {
	probe, err := chacha20poly1305.NewX(make([]byte, keySize))
	if err != nil {
		return false
	}
	return layoutOf(reflect.TypeOf(probe))
})

func layoutOf(t reflect.Type) bool {
	if t.Kind() != reflect.Pointer {
		return false
	}
	s := t.Elem()
	if s.Kind() != reflect.Struct || s.Name() != "xchacha20poly1305" || s.PkgPath() != "golang.org/x/crypto/chacha20poly1305" || s.NumField() != 1 {
		return false
	}
	f := s.Field(0)
	return f.Offset == 0 && f.Type.Kind() == reflect.Array && f.Type.Len() == keySize && f.Type.Elem().Kind() == reflect.Uint8
}

// x/crypto keeps the key in an unexported struct of one [32]byte field; another
// shape refuses the cipher rather than leave the key unwiped
func keyCopy(a cipher.AEAD, key []byte) (*[keySize]byte, bool) {
	if !aeadLayout() || !layoutOf(reflect.TypeOf(a)) {
		return nil, false
	}
	k := (*[keySize]byte)(reflect.ValueOf(a).UnsafePointer())
	if subtle.ConstantTimeCompare(k[:], key) != 1 {
		return nil, false
	}
	return k, true
}

func (p *Provider) GenerateSigning() (*secmem.Buffer, []byte, error) {
	priv, err := secmem.New(ed25519.PrivateKeySize)
	if err != nil {
		return nil, nil, err
	}
	key := priv.Bytes()
	if _, err := io.ReadFull(rand.Reader, key[:ed25519.SeedSize]); err != nil {
		priv.Release()
		return nil, nil, fmt.Errorf("c25519: read random: %w", err)
	}
	pub := publicKey(key[:ed25519.SeedSize])
	copy(key[ed25519.SeedSize:], pub)
	return priv, pub, nil
}

func (p *Provider) Sign(priv *secmem.Buffer, msg []byte) ([]byte, error) {
	if priv == nil || priv.Len() != ed25519.PrivateKeySize {
		return nil, jcrypto.ErrBadKeySize
	}
	return sign(priv.Bytes(), msg), nil
}

func (p *Provider) Verify(pub, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || !validPublicKey(pub) {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

func (p *Provider) Hash(data ...[]byte) []byte {
	h := sha256.New()
	secmem.EraseStack()
	for _, d := range data {
		h.Write(d)
	}
	sum := h.Sum(nil)
	// one byte and then a block: the block goes through the buffer of the digest,
	// so zeroes replace the input there and in the registers of the compression
	h.Reset()
	h.Write(zeroes[:1])
	h.Write(zeroes[:])
	secmem.EraseStack()
	return sum
}

var zeroes [sha256.BlockSize]byte

type aead struct {
	inner cipher.AEAD
	key   *[keySize]byte
}

func (a *aead) NonceSize() int { return a.inner.NonceSize() }
func (a *aead) Overhead() int  { return a.inner.Overhead() }

func (a *aead) Seal(dst, nonce, plaintext, ad []byte) []byte {
	return a.inner.Seal(dst, nonce, plaintext, ad)
}

func (a *aead) Open(dst, nonce, ciphertext, ad []byte) ([]byte, error) {
	out, err := a.inner.Open(dst, nonce, ciphertext, ad)
	if err != nil {
		return nil, jcrypto.ErrOpen
	}
	return out, nil
}

// the policy at the time of Destroy decides, as in the GOST suite; the copy
// lives on the Go heap until then, recorded in docs/LIMITATIONS.md
func (a *aead) Destroy() {
	if a.key != nil && secmem.CurrentPolicy().Zero {
		clear(a.key[:])
		runtime.KeepAlive(a.key)
	}
	a.inner, a.key = nil, nil
}
