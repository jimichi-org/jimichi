package noisekdf

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/internal/srccheck"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// RFC 5869 appendix A.1, first 42 output bytes
func TestRFC5869(t *testing.T) {
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	got := make([]byte, 64)
	if err := derive(sha256.New, decode("000102030405060708090a0b0c"), bytes.Repeat([]byte{0x0b}, 22), decode("f0f1f2f3f4f5f6f7f8f9"), got[:32], got[32:]); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:42], decode("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")) {
		t.Fatal("RFC 5869 output mismatch")
	}
}

// the hash of the KDF runs under Secret where the build can erase and the
// policy asks for it, on the extract and on every block of the expand
func TestPairRunsUnderSecret(t *testing.T) {
	policy := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(policy) })
	for _, on := range []bool{true, false} {
		pol := secmem.Protected
		pol.Secret = on
		if err := secmem.SetPolicy(pol); err != nil {
			t.Fatal(err)
		}
		ck, err := secmem.New(32)
		if err != nil {
			t.Fatal(err)
		}
		var seen []bool
		h := func() hash.Hash {
			seen = append(seen, secmem.SecretActive())
			return sha256.New()
		}
		a, b, err := Pair(h, ck, nil, secmem.New)
		ck.Release()
		if err != nil {
			t.Fatal(err)
		}
		a.Release()
		b.Release()
		if len(seen) == 0 {
			t.Fatal("the hash was never made")
		}
		for _, active := range seen {
			if active != (on && secmem.SecretAvailable()) {
				t.Fatalf("with secret %v the hash was made under Secret: %v", on, seen)
			}
		}
	}
}

func TestPairReadsKeysUnderSecret(t *testing.T) {
	if why := srccheck.OutsideSecret(srccheck.Func(t, srccheck.Files(t, "."), "Pair"), "allocate"); why != "" {
		t.Error(why)
	}
}
