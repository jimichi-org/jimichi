package crypto_test

import (
	"math"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

func TestMessageLimit(t *testing.T) {
	for s, want := range map[jcrypto.Suite]uint64{
		jcrypto.SuiteGOST:   1 << 28,
		jcrypto.SuiteC25519: math.MaxUint64,
		0:                   1 << 28,
		jcrypto.Suite(0xff): 1 << 28,
	} {
		if got := jcrypto.MessageLimit(s); got != want {
			t.Errorf("suite %d: %d messages under a key, want %d", s, got, want)
		}
	}
}

// RFC 9058: confidentiality 3(s + 4q)^2 / 2^128 for q messages of s blocks in
// all. A frame is 528 bytes, 33 blocks with its tag, of which 32 are sealed, so
// s + 4q = 36q. At q = 2^28: 36 * 2^28 = 2^33.17, its square 2^66.34, three
// times that 2^67.92, over 2^128 = 2^-60.08
func TestMessageLimitKeepsTheBoundOfMGM(t *testing.T) {
	q := float64(jcrypto.MessageLimit(jcrypto.SuiteGOST))
	got := math.Log2(3) + 2*math.Log2(36*q) - 128
	if math.Abs(got+60.08) > 0.01 {
		t.Fatalf("the bound is 2^%.2f, want 2^-60.08", got)
	}
}
