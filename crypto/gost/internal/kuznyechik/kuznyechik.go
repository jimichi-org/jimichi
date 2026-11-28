// Package kuznyechik is the 128-bit block cipher of GOST R 34.12-2015 with the
// S and L layers merged into lookup tables.
package kuznyechik

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"runtime"
)

const (
	BlockSize = 16
	KeySize   = 32
	rounds    = 10
)

var ErrKeySize = errors.New("kuznyechik: key must be 32 bytes")

// pi of GOST R 34.12-2015, 4.1.1
var pi = [256]byte{
	0xfc, 0xee, 0xdd, 0x11, 0xcf, 0x6e, 0x31, 0x16, 0xfb, 0xc4, 0xfa, 0xda, 0x23, 0xc5, 0x04, 0x4d,
	0xe9, 0x77, 0xf0, 0xdb, 0x93, 0x2e, 0x99, 0xba, 0x17, 0x36, 0xf1, 0xbb, 0x14, 0xcd, 0x5f, 0xc1,
	0xf9, 0x18, 0x65, 0x5a, 0xe2, 0x5c, 0xef, 0x21, 0x81, 0x1c, 0x3c, 0x42, 0x8b, 0x01, 0x8e, 0x4f,
	0x05, 0x84, 0x02, 0xae, 0xe3, 0x6a, 0x8f, 0xa0, 0x06, 0x0b, 0xed, 0x98, 0x7f, 0xd4, 0xd3, 0x1f,
	0xeb, 0x34, 0x2c, 0x51, 0xea, 0xc8, 0x48, 0xab, 0xf2, 0x2a, 0x68, 0xa2, 0xfd, 0x3a, 0xce, 0xcc,
	0xb5, 0x70, 0x0e, 0x56, 0x08, 0x0c, 0x76, 0x12, 0xbf, 0x72, 0x13, 0x47, 0x9c, 0xb7, 0x5d, 0x87,
	0x15, 0xa1, 0x96, 0x29, 0x10, 0x7b, 0x9a, 0xc7, 0xf3, 0x91, 0x78, 0x6f, 0x9d, 0x9e, 0xb2, 0xb1,
	0x32, 0x75, 0x19, 0x3d, 0xff, 0x35, 0x8a, 0x7e, 0x6d, 0x54, 0xc6, 0x80, 0xc3, 0xbd, 0x0d, 0x57,
	0xdf, 0xf5, 0x24, 0xa9, 0x3e, 0xa8, 0x43, 0xc9, 0xd7, 0x79, 0xd6, 0xf6, 0x7c, 0x22, 0xb9, 0x03,
	0xe0, 0x0f, 0xec, 0xde, 0x7a, 0x94, 0xb0, 0xbc, 0xdc, 0xe8, 0x28, 0x50, 0x4e, 0x33, 0x0a, 0x4a,
	0xa7, 0x97, 0x60, 0x73, 0x1e, 0x00, 0x62, 0x44, 0x1a, 0xb8, 0x38, 0x82, 0x64, 0x9f, 0x26, 0x41,
	0xad, 0x45, 0x46, 0x92, 0x27, 0x5e, 0x55, 0x2f, 0x8c, 0xa3, 0xa5, 0x7d, 0x69, 0xd5, 0x95, 0x3b,
	0x07, 0x58, 0xb3, 0x40, 0x86, 0xac, 0x1d, 0xf7, 0x30, 0x37, 0x6b, 0xe4, 0x88, 0xd9, 0xe7, 0x89,
	0xe1, 0x1b, 0x83, 0x49, 0x4c, 0x3f, 0xf8, 0xfe, 0x8d, 0x53, 0xaa, 0x90, 0xca, 0xd8, 0x85, 0x61,
	0x20, 0x71, 0x67, 0xa4, 0x2d, 0x2b, 0x09, 0x5b, 0xcb, 0x9b, 0x25, 0xd0, 0xbe, 0xe5, 0x6c, 0x52,
	0x59, 0xa6, 0x74, 0xd2, 0xe6, 0xf4, 0xb4, 0xc0, 0xd1, 0x66, 0xaf, 0xc2, 0x39, 0x4b, 0x63, 0xb6,
}

// the coefficients of l, 4.1.2, from a_15 down to a_0; byte 0 of a block is
// a_15, so the standard's hex strings are the bytes in order
var lc = [BlockSize]byte{148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1}

// a block as two big-endian words, hi holding bytes 0 to 7
type block struct{ hi, lo uint64 }

// L is linear, so L(x) is the XOR over byte positions i of L applied to a
// block holding only x_i: lsTable[i][b] = L(S(...)) for byte b at i, and
// linvTable the same for L^-1 without S
var (
	lsTable   [BlockSize][256]block
	linvTable [BlockSize][256]block
	piInv     [256]byte
	consts    [32]block
)

func init() {
	for i := range pi {
		piInv[pi[i]] = byte(i)
	}
	for i := 0; i < BlockSize; i++ {
		var lin, inv [256]block
		for b := 1; b < 256; b++ {
			low := 1 << bits.TrailingZeros8(uint8(b))
			if b == low {
				var x [BlockSize]byte
				x[i] = byte(b)
				lin[b], inv[b] = load(slowL(x)), load(slowLInv(x))
				continue
			}
			lin[b] = xor(lin[b&^low], lin[low])
			inv[b] = xor(inv[b&^low], inv[low])
		}
		for b := range 256 {
			lsTable[i][b] = lin[pi[b]]
			linvTable[i][b] = inv[b]
		}
	}
	for i := range consts {
		var x [BlockSize]byte
		x[BlockSize-1] = byte(i + 1)
		consts[i] = load(slowL(x))
	}
}

// multiplication in GF(2^8) modulo x^8 + x^7 + x^6 + x + 1
func gfMul(a, b byte) byte {
	var p byte
	for b != 0 {
		if b&1 != 0 {
			p ^= a
		}
		carry := a & 0x80
		a <<= 1
		if carry != 0 {
			a ^= 0xc3
		}
		b >>= 1
	}
	return p
}

func ell(x [BlockSize]byte) byte {
	var s byte
	for i, c := range lc {
		s ^= gfMul(x[i], c)
	}
	return s
}

// L = R^16 with R(a) = l(a) || a_15..a_1, which in bytes shifts right by one
func slowL(x [BlockSize]byte) [BlockSize]byte {
	for range BlockSize {
		t := ell(x)
		copy(x[1:], x[:BlockSize-1])
		x[0] = t
	}
	return x
}

// R^-1(a) = a_14..a_0 || l(a_14, ..., a_0, a_15)
func slowLInv(x [BlockSize]byte) [BlockSize]byte {
	for range BlockSize {
		first := x[0]
		copy(x[:BlockSize-1], x[1:])
		x[BlockSize-1] = first
		x[BlockSize-1] = ell(x)
	}
	return x
}

func load(x [BlockSize]byte) block {
	return block{binary.BigEndian.Uint64(x[:8]), binary.BigEndian.Uint64(x[8:])}
}

func xor(a, b block) block { return block{a.hi ^ b.hi, a.lo ^ b.lo} }

func apply(t *[BlockSize][256]block, hi, lo uint64) (uint64, uint64) {
	e := &t[0][hi>>56]
	h, l := e.hi, e.lo
	e = &t[1][byte(hi>>48)]
	h, l = h^e.hi, l^e.lo
	e = &t[2][byte(hi>>40)]
	h, l = h^e.hi, l^e.lo
	e = &t[3][byte(hi>>32)]
	h, l = h^e.hi, l^e.lo
	e = &t[4][byte(hi>>24)]
	h, l = h^e.hi, l^e.lo
	e = &t[5][byte(hi>>16)]
	h, l = h^e.hi, l^e.lo
	e = &t[6][byte(hi>>8)]
	h, l = h^e.hi, l^e.lo
	e = &t[7][byte(hi)]
	h, l = h^e.hi, l^e.lo
	e = &t[8][lo>>56]
	h, l = h^e.hi, l^e.lo
	e = &t[9][byte(lo>>48)]
	h, l = h^e.hi, l^e.lo
	e = &t[10][byte(lo>>40)]
	h, l = h^e.hi, l^e.lo
	e = &t[11][byte(lo>>32)]
	h, l = h^e.hi, l^e.lo
	e = &t[12][byte(lo>>24)]
	h, l = h^e.hi, l^e.lo
	e = &t[13][byte(lo>>16)]
	h, l = h^e.hi, l^e.lo
	e = &t[14][byte(lo>>8)]
	h, l = h^e.hi, l^e.lo
	e = &t[15][byte(lo)]
	return h ^ e.hi, l ^ e.lo
}

func sInv(w uint64) uint64 {
	var out uint64
	for shift := 0; shift < 64; shift += 8 {
		out |= uint64(piInv[byte(w>>shift)]) << shift
	}
	return out
}

// the round keys are kept as the standard writes them, so K_1 || K_2 is the
// key byte for byte, as in the gogost cipher this replaces
type Cipher struct {
	ks [rounds][BlockSize]byte
}

func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	c := new(Cipher)
	copy(c.ks[0][:], key[:BlockSize])
	copy(c.ks[1][:], key[BlockSize:])
	a1h, a1l := binary.BigEndian.Uint64(key[0:]), binary.BigEndian.Uint64(key[8:])
	a0h, a0l := binary.BigEndian.Uint64(key[16:]), binary.BigEndian.Uint64(key[24:])
	// eight Feistel rounds F[C_j] per pair of round keys, 4.4
	for i := 0; i < 4; i++ {
		for j := 0; j < 8; j++ {
			k := consts[8*i+j]
			th, tl := apply(&lsTable, a1h^k.hi, a1l^k.lo)
			a1h, a1l, a0h, a0l = th^a0h, tl^a0l, a1h, a1l
		}
		put(&c.ks[2+2*i], a1h, a1l)
		put(&c.ks[3+2*i], a0h, a0l)
	}
	return c, nil
}

func put(k *[BlockSize]byte, hi, lo uint64) {
	binary.BigEndian.PutUint64(k[:8], hi)
	binary.BigEndian.PutUint64(k[8:], lo)
}

func (c *Cipher) BlockSize() int { return BlockSize }

func (c *Cipher) Encrypt(dst, src []byte) {
	if len(src) < BlockSize || len(dst) < BlockSize {
		panic("kuznyechik: input not full block")
	}
	hi, lo := binary.BigEndian.Uint64(src), binary.BigEndian.Uint64(src[8:])
	for i := 0; i < rounds-1; i++ {
		k := &c.ks[i]
		hi, lo = apply(&lsTable, hi^binary.BigEndian.Uint64(k[:8]), lo^binary.BigEndian.Uint64(k[8:]))
	}
	k := &c.ks[rounds-1]
	binary.BigEndian.PutUint64(dst, hi^binary.BigEndian.Uint64(k[:8]))
	binary.BigEndian.PutUint64(dst[8:], lo^binary.BigEndian.Uint64(k[8:]))
}

func (c *Cipher) Decrypt(dst, src []byte) {
	if len(src) < BlockSize || len(dst) < BlockSize {
		panic("kuznyechik: input not full block")
	}
	hi, lo := binary.BigEndian.Uint64(src), binary.BigEndian.Uint64(src[8:])
	for i := rounds - 1; i > 0; i-- {
		k := &c.ks[i]
		hi, lo = apply(&linvTable, hi^binary.BigEndian.Uint64(k[:8]), lo^binary.BigEndian.Uint64(k[8:]))
		hi, lo = sInv(hi), sInv(lo)
	}
	k := &c.ks[0]
	binary.BigEndian.PutUint64(dst, hi^binary.BigEndian.Uint64(k[:8]))
	binary.BigEndian.PutUint64(dst[8:], lo^binary.BigEndian.Uint64(k[8:]))
}

// Reset clears the round keys; the cipher is unusable afterwards
func (c *Cipher) Reset() {
	clear(c.ks[:])
	runtime.KeepAlive(c)
}
