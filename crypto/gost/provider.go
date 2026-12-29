package gost

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"

	"github.com/pedroalbanese/gogost/gost3410"
	"github.com/pedroalbanese/gogost/gost34112012256"
	"github.com/pedroalbanese/gogost/mgm"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/gost/internal/kuznyechik"
	"github.com/jimichi-org/jimichi/crypto/internal/noisekdf"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

const (
	keySize = 32
	tagSize = 16
	// MGM takes a nonce of one Kuznyechik block
	nonceSize = 16
	ukmSize   = 8
)

var (
	errUKMSize    = errors.New("gost: ukm must be 8 bytes")
	errZeroScalar = errors.New("gost: private key is a multiple of the group order")
)

// tc26 paramSetA: the 256-bit twisted Edwards curve TC26 recommends for new
// protocols; its cofactor of 4 is cleared inside VKO
var curve = sync.OnceValue(gost3410.CurveIdtc26gost341012256paramSetA)

type Provider struct {
	noiseAlloc func(int) (*secmem.Buffer, error)
}

func New() *Provider { return &Provider{} }

func (p *Provider) Suite() jcrypto.Suite { return jcrypto.SuiteGOST }

func (p *Provider) KeySize() int { return keySize }

func (p *Provider) HandshakeInfo() jcrypto.HandshakeInfo {
	return jcrypto.HandshakeInfo{DHName: "JimichiVKO1", CipherName: "JimichiKuznyechikMGM", HashName: "Streebog256",
		PublicKeySize: 64, DHSize: 32, HashSize: 32, KeySize: keySize, NonceSize: nonceSize, TagSize: tagSize}
}

func (p *Provider) noiseBuffer(size int) (*secmem.Buffer, error) {
	if p.noiseAlloc != nil {
		return p.noiseAlloc(size)
	}
	return secmem.New(size)
}

func (p *Provider) NoiseDH(priv *secmem.Buffer, peerPub []byte) (*secmem.Buffer, error) {
	c := curve()
	if priv == nil || priv.Len() != c.PointSize() {
		return nil, jcrypto.ErrBadKeySize
	}
	out, err := p.noiseBuffer(keySize)
	if err != nil {
		return nil, err
	}
	secmem.Secret(func() {
		kek, e := vko(c, priv.Bytes(), peerPub, []byte{1, 0, 0, 0, 0, 0, 0, 0})
		if e != nil {
			err = e
			return
		}
		copy(out.Bytes(), kek)
		secmem.Zero(kek[:cap(kek)])
	})
	return made(out, err)
}

// out once it is filled; after an error it is released
func made(out *secmem.Buffer, err error) (*secmem.Buffer, error) {
	if err != nil {
		out.Release()
		return nil, err
	}
	return out, nil
}

func (p *Provider) NoiseKDF2(ck, input *secmem.Buffer) (*secmem.Buffer, *secmem.Buffer, error) {
	return noisekdf.Pair(gost34112012256.New, ck, input, p.noiseBuffer)
}

func (p *Provider) KEMInfo() jcrypto.KEMInfo { return jcrypto.KEMInfo{} }

func (p *Provider) GenerateKEM() (*secmem.Buffer, []byte, error) { return nil, nil, jcrypto.ErrNoKEM }

func (p *Provider) Encapsulate([]byte) (*secmem.Buffer, []byte, error) {
	return nil, nil, jcrypto.ErrNoKEM
}

func (p *Provider) Decapsulate(*secmem.Buffer, []byte) (*secmem.Buffer, error) {
	return nil, jcrypto.ErrNoKEM
}

func (p *Provider) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	return generate(curve())
}

func (p *Provider) GenerateSigning() (*secmem.Buffer, []byte, error) {
	return generate(curve())
}

// rejection sampling keeps the scalar exactly uniform below q; with q just
// above 2^254 about one draw in four is kept
func generate(c *gost3410.Curve) (*secmem.Buffer, []byte, error) {
	priv, err := secmem.New(c.PointSize())
	if err != nil {
		return nil, nil, err
	}
	pub := make([]byte, 2*c.PointSize())
	secmem.Secret(func() {
		if err = drawScalar(c.Q, priv.Bytes()); err == nil {
			err = publicOf(c, priv.Bytes(), pub)
		}
	})
	if err != nil {
		priv.Release()
		return nil, nil, err
	}
	return priv, pub, nil
}

func drawScalar(q *big.Int, dst []byte) error {
	for {
		if _, err := io.ReadFull(rand.Reader, dst); err != nil {
			return fmt.Errorf("gost: read random: %w", err)
		}
		if scalarInRange(q, dst) {
			return nil
		}
	}
}

func publicOf(c *gost3410.Curve, priv, pub []byte) error {
	prv, err := gost3410.NewPrivateKey(c, priv)
	if err != nil {
		return fmt.Errorf("gost: private key: %w", err)
	}
	defer wipe(prv.Key)
	k, err := prv.PublicKey()
	if err != nil {
		return fmt.Errorf("gost: public key: %w", err)
	}
	copy(pub, k.Raw())
	return nil
}

// with about every second candidate taken, all of them refused has
// probability below 2^-128, the security level, and the number fits a byte
const pairDraws = 128

// candidate i is KDF(secret, label, th || u8(i)): one KDF state for the whole
// call, the number in the seed as TLSTREE and ESPTREE number their keys
func (p *Provider) DerivePair(secret *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, []byte, error) {
	if secret == nil || secret.Len() != keySize {
		return nil, nil, jcrypto.ErrBadKeySize
	}
	if !p.owns(ctx) {
		return nil, nil, jcrypto.ErrBadContext
	}
	label, err := jcrypto.Label(p.Suite(), "pair/1")
	if err != nil {
		return nil, nil, err
	}
	c := curve()
	priv, err := secmem.New(c.PointSize())
	if err != nil {
		return nil, nil, err
	}
	pub, seed := make([]byte, 2*c.PointSize()), append(ctx.Sum(), 0)
	secmem.Secret(func() {
		if err = pickScalar(c.Q, priv.Bytes(), drawFrom(pairKDF(secret.Bytes()), label, seed)); err == nil {
			err = publicOf(c, priv.Bytes(), pub)
		}
	})
	if err != nil {
		priv.Release()
		return nil, nil, err
	}
	return priv, pub, nil
}

type deriver interface {
	Derive(dst, label, seed []byte) []byte
}

// a variable so an internal test can keep the slices the KDF hands out
var pairKDF = func(key []byte) deriver { return gost34112012256.NewKDF(key) }

// the last byte of seed is the candidate number; the slice the library
// returns is cleared at once
func drawFrom(kdf deriver, label, seed []byte) func(i int, dst []byte) {
	return func(i int, dst []byte) {
		seed[len(seed)-1] = byte(i)
		out := kdf.Derive(nil, label, seed)
		copy(dst, out)
		secmem.Zero(out)
	}
}

// rejection sampling without reduction: bit 255 is cleared since q has 255
// bits, so a candidate is uniform below 2^255 and the one taken uniform on
// [1, q-1]; the tests drive draw with a stream of their own
func pickScalar(q *big.Int, dst []byte, draw func(i int, dst []byte)) error {
	for i := 0; i < pairDraws; i++ {
		draw(i, dst)
		dst[len(dst)-1] &= 0x7f
		if scalarInRange(q, dst) {
			return nil
		}
	}
	return jcrypto.ErrNoScalar
}

// raw is little endian, as gogost reads a private key
func scalarInRange(q *big.Int, raw []byte) bool {
	k := littleEndian(raw)
	ok := k.Sign() > 0 && k.Cmp(q) < 0
	wipe(k)
	return ok
}

// the transcript hash goes in twice: its first 8 bytes as the VKO factor, which
// is how the standard binds the secret to a session, and whole as the KDF seed
func (p *Provider) Agree(priv *secmem.Buffer, peerPub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	c := curve()
	if priv == nil || priv.Len() != c.PointSize() {
		return nil, jcrypto.ErrBadKeySize
	}
	if !p.owns(ctx) {
		return nil, jcrypto.ErrBadContext
	}
	label, err := jcrypto.Label(p.Suite(), "agree")
	if err != nil {
		return nil, err
	}
	out, err := secmem.New(keySize)
	if err != nil {
		return nil, err
	}
	th := ctx.Sum()
	secmem.Secret(func() {
		kek, e := vko(c, priv.Bytes(), peerPub, th[:ukmSize])
		if e != nil {
			err = e
			return
		}
		derive(out.Bytes(), kek, label, th)
		// the library hashes the shared point into the front of the same array,
		// so the tail still holds half of it
		secmem.Zero(kek[:cap(kek)])
	})
	return made(out, err)
}

// the same KDF with the second secret in the seed position, after the
// transcript hash: HMAC keyed with chain acts as a PRF over it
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
	seed, err := secmem.New(jcrypto.ContextSize + keySize)
	if err != nil {
		return nil, err
	}
	defer seed.Release()
	out, err := secmem.New(keySize)
	if err != nil {
		return nil, err
	}
	th := ctx.Sum()
	secmem.Secret(func() {
		copy(seed.Bytes(), th)
		copy(seed.Bytes()[jcrypto.ContextSize:], secret.Bytes())
		derive(out.Bytes(), chain.Bytes(), label, seed.Bytes())
	})
	return out, nil
}

func (p *Provider) owns(ctx jcrypto.Context) bool {
	return ctx.Valid() && ctx.Suite() == p.Suite()
}

// VKO GOST R 34.10-2012 with the 256-bit Streebog output (RFC 7836); the peer
// point is checked first, since the library computes on whatever it is given
func vko(c *gost3410.Curve, priv, peerPub, ukm []byte) ([]byte, error) {
	pub, err := publicKey(c, peerPub)
	if err != nil {
		return nil, err
	}
	prv, err := gost3410.NewPrivateKey(c, priv)
	if err != nil {
		return nil, fmt.Errorf("gost: private key: %w", err)
	}
	defer wipe(prv.Key)

	u, err := vkoFactor(ukm)
	if err != nil {
		return nil, err
	}
	scalar, err := randomScalar(c, prv.Key)
	if err != nil {
		return nil, err
	}
	defer wipe(scalar)
	kek, err := (&gost3410.PrivateKey{C: c, Key: scalar}).KEK2012256(pub, u)
	if err != nil {
		return nil, fmt.Errorf("gost: vko: %w", err)
	}
	return kek, nil
}

// k + r*q, another number for the same key at every call: q times a point is in
// the subgroup of order 4, which the cofactor of VKO clears. q is 2^254 plus a
// number of 124 bits, so a 64-bit r would leave the upper bits of k as they are;
// with r as wide as the field and q odd the low 256 bits of the sum are uniform.
// The fixed bit above r keeps the length of the sum the same
func randomScalar(c *gost3410.Curve, k *big.Int) (*big.Int, error) {
	// the sum would be a non-zero number for a key that is zero modulo q
	if k.Sign() == 0 {
		return nil, errZeroScalar
	}
	size := c.PointSize()
	raw, err := secmem.New(size + 1)
	if err != nil {
		return nil, err
	}
	defer raw.Release()
	if _, err := io.ReadFull(rand.Reader, raw.Bytes()[:size]); err != nil {
		return nil, fmt.Errorf("gost: read random: %w", err)
	}
	raw.Bytes()[size] = 1
	r := littleEndian(raw.Bytes())
	defer wipe(r)
	sum := new(big.Int).Mul(r, c.Q)
	return sum.Add(sum, k), nil
}

// a 64-bit factor: RFC 7836 allows up to half the public key size, and a wider
// one would lengthen the scalar multiplication. Zero becomes one, as in KEG
// (RFC 9189, 8.3.1), since VKO takes a non-zero UKM
func vkoFactor(ukm []byte) (*big.Int, error) {
	if len(ukm) != ukmSize {
		return nil, errUKMSize
	}
	u := gost3410.NewUKM(ukm)
	if u.Sign() == 0 {
		u.SetInt64(1)
	}
	return u, nil
}

// an off-curve point would let a peer run the static key through a weaker
// curve and learn it piece by piece; a point of order 2 or 4 would make the
// shared point degenerate, and the library computes on it without complaint
func publicKey(c *gost3410.Curve, raw []byte) (*gost3410.PublicKey, error) {
	if len(raw) != 2*c.PointSize() {
		return nil, jcrypto.ErrBadPublicKey
	}
	pub, err := gost3410.NewPublicKey(c, raw)
	if err != nil {
		return nil, jcrypto.ErrBadPublicKey
	}
	if pub.X.Cmp(c.P) >= 0 || pub.Y.Cmp(c.P) >= 0 || !c.Contains(pub.X, pub.Y) {
		return nil, jcrypto.ErrBadPublicKey
	}
	// in Weierstrass form a point of order 2 has y = 0, and one of order 4
	// doubles to such a point; together they are the whole 4-torsion
	if pub.Y.Sign() == 0 {
		return nil, jcrypto.ErrBadPublicKey
	}
	_, y2, err := c.Exp(big.NewInt(2), pub.X, pub.Y)
	if err != nil || y2.Sign() == 0 {
		return nil, jcrypto.ErrBadPublicKey
	}
	return pub, nil
}

// KDF_GOSTR3411_2012_256 (RFC 7836, 4.5) gives 32 bytes; a shorter size, such
// as the setup replay tag, is its prefix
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
	out, err := secmem.New(size)
	if err != nil {
		return nil, err
	}
	th := ctx.Sum()
	secmem.Secret(func() { derive(out.Bytes(), secret.Bytes(), label, th) })
	return out, nil
}

// a dst shorter than the output takes its prefix
func derive(dst, key, label, seed []byte) {
	kdf := gost34112012256.NewKDF(key)
	sum := kdf.Derive(nil, label, seed)
	copy(dst, sum)
	secmem.Zero(sum)
}

func (p *Provider) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	if key == nil || key.Len() != keySize {
		return nil, jcrypto.ErrBadKeySize
	}
	a := new(aead)
	var err error
	secmem.Secret(func() { err = a.init(key.Bytes()) })
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (a *aead) init(key []byte) error {
	block, err := kuznyechik.NewCipher(key)
	if err != nil {
		return jcrypto.ErrBadKeySize
	}
	inner, err := mgm.NewMGM(block, tagSize)
	if err != nil {
		if secmem.CurrentPolicy().Zero {
			block.Reset()
		}
		return fmt.Errorf("gost: new aead: %w", err)
	}
	a.inner, a.block = inner, block
	return nil
}

func (p *Provider) Sign(priv *secmem.Buffer, msg []byte) ([]byte, error) {
	c := curve()
	if priv == nil || priv.Len() != c.PointSize() {
		return nil, jcrypto.ErrBadKeySize
	}
	sig := make([]byte, 2*c.PointSize())
	var err error
	secmem.Secret(func() { err = sign(c, priv.Bytes(), msg, sig) })
	if err != nil {
		return nil, err
	}
	return sig, nil
}

func sign(c *gost3410.Curve, priv, msg, sig []byte) error {
	prv, err := gost3410.NewPrivateKey(c, priv)
	if err != nil {
		return fmt.Errorf("gost: private key: %w", err)
	}
	defer wipe(prv.Key)
	// the digest goes in in gogost's byte order; nothing outside this system
	// verifies these signatures, so interoperability is not claimed
	out, err := prv.SignDigest(streebog(msg), rand.Reader)
	if err != nil {
		return fmt.Errorf("gost: sign: %w", err)
	}
	copy(sig, out)
	return nil
}

func (p *Provider) Verify(pub, msg, sig []byte) bool {
	c := curve()
	key, err := publicKey(c, pub)
	if err != nil || len(sig) != 2*c.PointSize() {
		return false
	}
	ok, err := key.VerifyDigest(streebog(msg), sig)
	return err == nil && ok
}

// Write would append the input to a buffer of the library that nothing clears.
// UnmarshalBinary keeps a slice of the state it is given, so the input goes in
// as the unread tail of a fresh state, in memory that is cleared here
func (p *Provider) Hash(data ...[]byte) []byte {
	size := len(streebogStart())
	for _, d := range data {
		size += len(d)
	}
	state := append(make([]byte, 0, size), streebogStart()...)
	for _, d := range data {
		state = append(state, d...)
	}
	h := gost34112012256.New()
	if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
		panic(err)
	}
	secmem.EraseStack()
	h.Write(nil)
	sum := h.Sum(nil)
	clear(state)
	// a block of zeroes replaces the input in every working buffer of h
	h.Reset()
	h.Write(zeroes[:])
	secmem.EraseStack()
	return sum
}

var zeroes [gost34112012256.BlockSize]byte

// the marshalled state of a hash that has read nothing
var streebogStart = sync.OnceValue(func() []byte {
	b, err := gost34112012256.New().(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		panic(err)
	}
	return b
})

func streebog(msg []byte) []byte {
	h := gost34112012256.New()
	h.Write(msg)
	return h.Sum(nil)
}

// big.Int keeps its words after SetInt64, so they are cleared first; copies
// the library made during the computation are out of reach
func wipe(k *big.Int) {
	if secmem.CurrentPolicy().Zero {
		clear(k.Bits())
	}
	k.SetInt64(0)
}

func littleEndian(raw []byte) *big.Int {
	be := make([]byte, len(raw))
	for i := range raw {
		be[len(raw)-1-i] = raw[i]
	}
	k := new(big.Int).SetBytes(be)
	secmem.Zero(be)
	return k
}

// gogost's MGM keeps per-call state in the struct, while a relay seals and
// opens with one hop key from several goroutines; the lock makes it safe
type aead struct {
	mu    sync.Mutex
	inner cipher.AEAD
	// the round keys, the first two of them the key itself; kept so Destroy can
	// clear them, which MGM has no call for
	block *kuznyechik.Cipher
}

func (a *aead) NonceSize() int { return nonceSize }
func (a *aead) Overhead() int  { return tagSize }

func (a *aead) Seal(dst, nonce, plaintext, ad []byte) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.inner.Seal(dst, nonce, plaintext, ad)
}

// MGM panics on a nonce with the top bit set or a short input; wire never
// builds such a nonce, and an open must fail rather than take the node down
func (a *aead) Open(dst, nonce, ciphertext, ad []byte) ([]byte, error) {
	if !a.nonceOK(nonce) || len(ciphertext) < tagSize {
		return nil, jcrypto.ErrOpen
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out, err := a.inner.Open(dst, nonce, ciphertext, ad)
	if err != nil {
		return nil, jcrypto.ErrOpen
	}
	return out, nil
}

func (a *aead) nonceOK(nonce []byte) bool {
	return len(nonce) == nonceSize && nonce[0]&0x80 == 0
}

func (a *aead) Destroy() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.block != nil && secmem.CurrentPolicy().Zero {
		a.block.Reset()
	}
	a.block, a.inner = nil, nil
}
