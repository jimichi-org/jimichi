package c25519

import (
	"bytes"
	"crypto/mlkem"
	"encoding/hex"
	"errors"
	"math/big"
	"slices"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

func FuzzVerify(f *testing.F) {
	p := New()
	var pub, sig []byte
	msg := []byte("descriptor")
	providertest.FixedRandom(1, func() {
		var priv *secmem.Buffer
		var err error
		if priv, pub, err = p.GenerateSigning(); err != nil {
			f.Fatal(err)
		}
		defer priv.Release()
		if sig, err = p.Sign(priv, msg); err != nil {
			f.Fatal(err)
		}
	})
	providertest.FuzzVerify(f, p, pub, msg, sig)
}

// eight times a point of the curve or of its twist is the neutral element
// exactly when its order is small: x-only doublings of RFC 7748 in projective
// coordinates, computed here apart from the library
func ofSmallOrder(key []byte) bool {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	raw := bytes.Clone(key)
	raw[pubSize-1] &= 0x7f
	slices.Reverse(raw)
	x, z := new(big.Int).SetBytes(raw), big.NewInt(1)
	x.Mod(x, p)
	for range 3 {
		sum, diff := new(big.Int).Add(x, z), new(big.Int).Sub(x, z)
		sum.Mul(sum, sum)
		diff.Mul(diff, diff)
		e := new(big.Int).Sub(sum, diff)
		x.Mul(sum, diff).Mod(x, p)
		z.Mul(e, big.NewInt(121665)).Add(z, sum).Mul(z, e).Mod(z, p)
	}
	return z.Sign() == 0
}

// RFC 7748 reads a key without its top bit and modulo 2^255-19, so the only
// refusals are of a wrong length and of a point of small order, which gives
// zeroes
func FuzzNoiseDH(f *testing.F) {
	p := New()
	c, err := providertest.NewConstant(p, 2, "")
	if err != nil {
		f.Fatal(err)
	}
	priv, pub, err := c.GenerateEphemeral()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(priv.Release)
	f.Add(pub)
	f.Add(make([]byte, pubSize))
	f.Add([]byte{31: 1})
	f.Add(pub[:pubSize-1])
	// 1, both points of order 8, p-1, p and p+1
	for _, s := range []string{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		raw, err := hex.DecodeString(s)
		if err != nil || !ofSmallOrder(raw) {
			f.Fatalf("%s is no point of small order: %v", s, err)
		}
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		raw = bytes.Clone(raw)
		want := len(raw) == pubSize && !ofSmallOrder(raw)
		out, err := p.NoiseDH(priv, raw)
		if want != (err == nil) {
			t.Fatalf("%x is a valid key: %v, the agreement says %v", raw, want, err)
		}
		if err != nil {
			if out != nil || !errors.Is(err, jcrypto.ErrBadPublicKey) {
				t.Fatalf("%x is refused with %v", raw, err)
			}
			return
		}
		defer out.Release()
		if bytes.Equal(out.Bytes(), make([]byte, keySize)) {
			t.Fatalf("%x agrees on %x", raw, out.Bytes())
		}
		raw[pubSize-1] ^= 0x80
		again, err := p.NoiseDH(priv, raw)
		if err != nil {
			t.Fatal(err)
		}
		defer again.Release()
		if !again.Equal(out) {
			t.Fatal("the top bit of a key changes the agreement")
		}
	})
}

// FIPS 203, 7.2: a key is taken only if every 12-bit coefficient is below q
func FuzzEncapsulate(f *testing.F) {
	const q = 3329
	p := New()
	var genuine []byte
	providertest.FixedRandom(3, func() {
		priv, pub, err := p.GenerateKEM()
		if err != nil {
			f.Fatal(err)
		}
		priv.Release()
		genuine = pub
	})
	f.Add([]byte{}, uint16(0))
	f.Add([]byte{}, uint16(1))
	f.Add([]byte{0x01, 0x0d}, uint16(0))
	f.Add([]byte{0x00, 0x0d}, uint16(0))
	f.Fuzz(func(t *testing.T, raw []byte, cut uint16) {
		ek := bytes.Clone(genuine)
		copy(ek, raw)
		ek = ek[:max(0, len(ek)-int(cut))]
		valid := len(ek) == mlkem.EncapsulationKeySize1024
		for i := 0; valid && i < len(ek)-32; i += 3 {
			a, b := int(ek[i])|int(ek[i+1]&15)<<8, int(ek[i+1]>>4)|int(ek[i+2])<<4
			valid = a < q && b < q
		}
		secret, ct, err := p.Encapsulate(ek)
		if valid != (err == nil) {
			t.Fatalf("a valid key is %v, Encapsulate says %v", valid, err)
		}
		if err != nil {
			if secret != nil || ct != nil || !errors.Is(err, jcrypto.ErrBadPublicKey) {
				t.Fatalf("refused with %v and %d bytes", err, len(ct))
			}
			return
		}
		secret.Release()
		if len(ct) != mlkem.CiphertextSize1024 {
			t.Fatalf("a ciphertext of %d bytes", len(ct))
		}
	})
}

// a foreign ciphertext of the right size is no error but another secret, the
// same one every time
func FuzzDecapsulate(f *testing.F) {
	p := New()
	c, err := providertest.NewConstant(p, 4, "../../noise/testdata/hybrid.json")
	if err != nil {
		f.Fatal(err)
	}
	priv, pub, err := c.GenerateKEM()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(priv.Release)
	shared, genuine, err := c.Encapsulate(pub)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(shared.Release)
	f.Add([]byte{}, uint16(0))
	f.Add([]byte{1}, uint16(0))
	f.Add([]byte{}, uint16(1))
	f.Fuzz(func(t *testing.T, raw []byte, cut uint16) {
		ct := bytes.Clone(genuine)
		copy(ct, raw)
		ct = ct[:max(0, len(ct)-int(cut))]
		got, err := p.Decapsulate(priv, ct)
		if len(ct) != mlkem.CiphertextSize1024 {
			if got != nil || !errors.Is(err, jcrypto.ErrBadCiphertext) {
				t.Fatalf("a ciphertext of %d bytes: %v", len(ct), err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		defer got.Release()
		again, err := p.Decapsulate(priv, ct)
		if err != nil {
			t.Fatal(err)
		}
		defer again.Release()
		if got.Equal(shared) != bytes.Equal(ct, genuine) || !again.Equal(got) {
			t.Fatal("a changed ciphertext gives the secret of the genuine one")
		}
	})
}
