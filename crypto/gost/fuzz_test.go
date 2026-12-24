package gost

import (
	"bytes"
	"math/big"
	"slices"
	"testing"

	"github.com/pedroalbanese/gogost/gost3410"

	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// y^2 = x^3 + ax + b of the curve, computed apart from the library
func onCurve(x, y *big.Int) bool {
	c := curve()
	right := new(big.Int).Exp(x, big.NewInt(3), nil)
	right.Add(right, new(big.Int).Mul(c.A, x))
	right.Add(right, c.B)
	left := new(big.Int).Mul(y, y)
	return left.Sub(left, right).Mod(left, c.P).Sign() == 0
}

// a point whose order divides 4 has y = 0 or doubles to a point with y = 0; the
// tangent is computed here, apart from the library
func lowOrder(x, y *big.Int) bool {
	c := curve()
	if y.Sign() == 0 {
		return true
	}
	slope := new(big.Int).Mul(x, x)
	slope.Mul(slope, big.NewInt(3)).Add(slope, c.A)
	slope.Mul(slope, new(big.Int).ModInverse(new(big.Int).Lsh(y, 1), c.P))
	x2 := new(big.Int).Mul(slope, slope)
	x2.Sub(x2, new(big.Int).Lsh(x, 1))
	y2 := new(big.Int).Sub(x, x2)
	y2.Mul(y2, slope).Sub(y2, y)
	return y2.Mod(y2, c.P).Sign() == 0
}

// the points of order 2 and 4, as TestLowOrderPointsAreRefused builds them
func lowOrderKeys() [][]byte {
	c := curve()
	minusOne := new(big.Int).Sub(c.P, big.NewInt(1))
	var out [][]byte
	for _, uv := range [][2]*big.Int{{big.NewInt(0), minusOne}, {big.NewInt(1), big.NewInt(0)}, {minusOne, big.NewInt(0)}} {
		x, y := gost3410.UV2XY(c, uv[0], uv[1])
		out = append(out, (&gost3410.PublicKey{C: c, X: x, Y: y}).Raw())
	}
	return out
}

// a point whose x is small enough for x + p to fit 32 bytes as well, written
// with x + p
func secondSpelling(f *testing.F) []byte {
	f.Helper()
	c := curve()
	for x := big.NewInt(1); new(big.Int).Add(x, c.P).BitLen() <= 256; x.Add(x, big.NewInt(1)) {
		right := new(big.Int).Exp(x, big.NewInt(3), nil)
		right.Add(right, new(big.Int).Mul(c.A, x))
		right.Add(right, c.B).Mod(right, c.P)
		y := new(big.Int).ModSqrt(right, c.P)
		if y == nil {
			continue
		}
		raw := append(new(big.Int).Add(x, c.P).FillBytes(make([]byte, 32)), y.FillBytes(make([]byte, 32))...)
		slices.Reverse(raw[:32])
		slices.Reverse(raw[32:])
		return raw
	}
	f.Fatal("no such point")
	return nil
}

// against the curve equation and the doubling computed here: a key of a peer is
// taken exactly when it is a point of the curve in its one encoding and outside
// the subgroup of order 4
func FuzzPublicKey(f *testing.F) {
	p, c := New(), curve()
	own, err := providertest.NewConstant(p, 1, "")
	if err != nil {
		f.Fatal(err)
	}
	priv, pub, err := own.GenerateEphemeral()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(priv.Release)
	f.Add(pub)
	f.Add(make([]byte, 64))
	f.Add(pub[:63])
	f.Add(secondSpelling(f))
	for _, raw := range lowOrderKeys() {
		if x, y := littleEndian(raw[:32]), littleEndian(raw[32:]); !onCurve(x, y) || !lowOrder(x, y) {
			f.Fatalf("%x is no point of order 2 or 4", raw)
		}
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		key, err := publicKey(c, raw)
		if len(raw) != 64 {
			if err == nil {
				t.Fatalf("a key of %d bytes is taken", len(raw))
			}
			return
		}
		x, y := littleEndian(raw[:32]), littleEndian(raw[32:])
		want := x.Cmp(c.P) < 0 && y.Cmp(c.P) < 0 && onCurve(x, y) && !lowOrder(x, y)
		if want != (err == nil) || !want && key != nil {
			t.Fatalf("%x is a valid key: %v, the key check says %v", raw, want, err)
		}
		secret, dhErr := p.NoiseDH(priv, raw)
		if (err == nil) != (dhErr == nil) {
			t.Fatalf("%x: the key check says %v, the agreement %v", raw, err, dhErr)
		}
		if err != nil {
			return
		}
		defer secret.Release()
		if !bytes.Equal(key.Raw(), raw) || bytes.Equal(secret.Bytes(), make([]byte, 32)) {
			t.Fatalf("%x encodes again as %x", raw, key.Raw())
		}
	})
}

func FuzzVerify(f *testing.F) {
	p := New()
	var pub, sig []byte
	msg := []byte("descriptor")
	providertest.FixedRandom(2, func() {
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

// the library panics on a nonce of another length or with the top bit set, and
// an open has to refuse both
func FuzzOpen(f *testing.F) {
	key, err := secmem.NewFrom(bytes.Repeat([]byte{7}, keySize))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(key.Release)
	a, err := New().NewAEAD(key)
	if err != nil {
		f.Fatal(err)
	}
	nonce, ad, plain := bytes.Repeat([]byte{1}, nonceSize), []byte("header"), []byte("text")
	sealed := a.Seal(nil, nonce, plain, ad)
	f.Add(nonce, sealed, ad)
	f.Add(bytes.Repeat([]byte{0x80}, nonceSize), sealed, ad)
	f.Add(nonce[1:], sealed, ad)
	f.Add(nonce, sealed[:tagSize-1], ad)
	f.Add(nonce, sealed[:tagSize], []byte{})
	f.Fuzz(func(t *testing.T, n, ct, d []byte) {
		out, err := a.Open(nil, n, ct, d)
		genuine := bytes.Equal(n, nonce) && bytes.Equal(ct, sealed) && bytes.Equal(d, ad)
		if genuine != (err == nil) || genuine && !bytes.Equal(out, plain) || !genuine && out != nil {
			t.Fatalf("a genuine text is %v, Open gives %x and %v", genuine, out, err)
		}
	})
}
