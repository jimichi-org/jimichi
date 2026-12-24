package wire

import (
	"bytes"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/providertest"
)

// the worst case for the top bit: backward direction, the last counter and a
// circuit id of all ones; MGM rejects a nonce whose top bit is set
func TestSixteenByteNonceKeepsTopBitClear(t *testing.T) {
	for _, dir := range []Direction{Forward, Backward} {
		for _, circuit := range []uint64{0, 1 << 63, ^uint64(0)} {
			n, err := nonceFor(16, dir, circuit, counterLimit-1)
			if err != nil {
				t.Fatalf("nonceFor: %v", err)
			}
			if n[0]&0x80 != 0 {
				t.Fatalf("dir %d circuit %x: top bit set in %x", dir, circuit, n)
			}
		}
	}
}

// the same circuit and counter in two directions must never share a nonce,
// in either layout
func TestNonceSeparatesDirections(t *testing.T) {
	for _, size := range []int{16, 24} {
		f, _ := nonceFor(size, Forward, 7, 9)
		b, _ := nonceFor(size, Backward, 7, 9)
		if bytes.Equal(f, b) {
			t.Fatalf("size %d: forward and backward nonces are equal", size)
		}
	}
	if _, err := nonceFor(16, Forward, 1, counterLimit); err == nil {
		t.Fatal("a counter at the limit must be refused")
	}
}

// the direction takes one bit of the nonce; any other value would land on the
// nonce of a real direction or on the bit MGM needs clear
func TestNonceRefusesAnUnknownDirection(t *testing.T) {
	for _, size := range []int{16, 24} {
		if _, err := nonceFor(size, Backward+1, 7, 9); err == nil {
			t.Fatalf("size %d: direction %d accepted", size, Backward+1)
		}
	}
}

// the nonce a hop key of one direction is changed under is that of no cell of
// that direction. In 24 bytes the first one is the direction, 0 or 1, and ff
// there; in 16 the bit of the direction, 0x40 of the first byte, is the other
func TestRekeyNonceIsNoCellNonce(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		r := providertest.RekeyNoncesOf(s)
		for dir, nonce := range map[Direction][]byte{Forward: r.Forward, Backward: r.Backward} {
			mask := byte(0xff)
			if len(nonce) == 16 {
				mask = 0x40
			}
			for _, circuit := range []uint64{0, 1 << 62, ^uint64(0)} {
				for _, counter := range []uint64{0, 1, counterLimit - 1} {
					n, err := nonceFor(len(nonce), dir, circuit, counter)
					if err != nil {
						t.Fatal(err)
					}
					if n[0]&mask == nonce[0]&mask {
						t.Fatalf("%v, direction %d: %x can meet the cell nonce %x", s, dir, nonce, n)
					}
				}
			}
		}
	}
}
