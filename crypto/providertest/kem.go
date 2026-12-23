package providertest

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

var kemInfos = map[jcrypto.Suite]jcrypto.KEMInfo{
	jcrypto.SuiteC25519: {Name: "MLKEM1024", PrivateKeySize: 64, PublicKeySize: 1568, CiphertextSize: 1568, SecretSize: 32},
	jcrypto.SuiteGOST:   {},
}

func testKEMInfo(t *testing.T, p jcrypto.CryptoProvider) {
	want, ok := kemInfos[p.Suite()]
	if !ok {
		t.Fatalf("no KEM sizes recorded for %s", p.Suite())
	}
	if got := p.KEMInfo(); got != want || got != p.KEMInfo() {
		t.Fatalf("KEMInfo = %+v, want %+v on every call", got, want)
	}
	if want != (jcrypto.KEMInfo{}) != p.KEMInfo().Valid() {
		t.Fatalf("%+v: Valid is %v", want, p.KEMInfo().Valid())
	}
}

func testKEM(t *testing.T, p jcrypto.CryptoProvider) {
	info := p.KEMInfo()
	if info == (jcrypto.KEMInfo{}) {
		testNoKEM(t, p)
		return
	}
	priv, pub := mustKEM(t, p)
	defer priv.Release()
	other, otherPub := mustKEM(t, p)
	defer other.Release()
	if priv.Len() != info.PrivateKeySize || len(pub) != info.PublicKeySize || allZero(priv.Bytes()) {
		t.Fatalf("a private key of %d bytes and a public key of %d, or all zeroes", priv.Len(), len(pub))
	}
	if priv.Equal(other) || bytes.Equal(pub, otherPub) {
		t.Fatal("two key pairs share a half")
	}
	beforePriv, beforePub := bytes.Clone(priv.Bytes()), bytes.Clone(pub)

	first, ct := mustEncapsulate(t, p, pub)
	defer first.Release()
	second, ct2 := mustEncapsulate(t, p, pub)
	defer second.Release()
	if first.Len() != info.SecretSize || len(ct) != info.CiphertextSize || allZero(first.Bytes()) {
		t.Fatalf("a secret of %d bytes and a ciphertext of %d, or all zeroes", first.Len(), len(ct))
	}
	if first.Equal(second) || bytes.Equal(ct, ct2) {
		t.Fatal("two encapsulations to one key share a secret or a ciphertext")
	}
	beforeCT := bytes.Clone(ct)
	for _, tc := range []struct {
		ct   []byte
		want *secmem.Buffer
	}{{ct, first}, {ct2, second}, {ct, first}} {
		got := mustDecapsulate(t, p, priv, tc.ct)
		if got.Len() != info.SecretSize || !got.Equal(tc.want) {
			t.Fatal("the recipient got another secret")
		}
		if &got.Bytes()[0] == &tc.want.Bytes()[0] || &got.Bytes()[0] == &priv.Bytes()[0] {
			t.Fatal("the secret shares memory with an input or another output")
		}
		got.Release()
	}
	if !bytes.Equal(priv.Bytes(), beforePriv) || !bytes.Equal(pub, beforePub) || !bytes.Equal(ct, beforeCT) {
		t.Fatal("a KEM operation changed its input")
	}
	// the outputs stand on their own: writing one leaves the others as they are
	keep := bytes.Clone(first.Bytes())
	clear(ct)
	clear(pub)
	if !bytes.Equal(first.Bytes(), keep) || !bytes.Equal(priv.Bytes(), beforePriv) {
		t.Fatal("a public output shares memory with a secret one")
	}
}

// FIPS 203, algorithm 18: a foreign or damaged ciphertext of the right length
// is no error but another secret, the same one on every call
func testKEMImplicitRejection(t *testing.T, p jcrypto.CryptoProvider) {
	info := p.KEMInfo()
	if info == (jcrypto.KEMInfo{}) {
		t.Skip("the suite has no KEM")
	}
	priv, pub := mustKEM(t, p)
	defer priv.Release()
	other, otherPub := mustKEM(t, p)
	defer other.Release()
	secret, ct := mustEncapsulate(t, p, pub)
	defer secret.Release()
	foreignSecret, foreign := mustEncapsulate(t, p, otherPub)
	defer foreignSecret.Release()

	damaged := func(at int) []byte {
		c := bytes.Clone(ct)
		c[at] ^= 1
		return c
	}
	seen := [][]byte{bytes.Clone(secret.Bytes()), bytes.Clone(foreignSecret.Bytes())}
	for name, c := range map[string][]byte{
		"the first byte":       damaged(0),
		"the last byte":        damaged(len(ct) - 1),
		"the middle":           damaged(len(ct) / 2),
		"all zeroes":           make([]byte, len(ct)),
		"for another key":      foreign,
		"random of its length": randomBytes(t, len(ct)),
	} {
		a, b := mustDecapsulate(t, p, priv, c), mustDecapsulate(t, p, priv, c)
		if !a.Equal(b) {
			t.Fatalf("%s: two decapsulations gave two secrets", name)
		}
		for _, s := range seen {
			if bytes.Equal(a.Bytes(), s) {
				t.Fatalf("%s: a secret seen before", name)
			}
		}
		seen = append(seen, bytes.Clone(a.Bytes()))
		a.Release()
		b.Release()
	}
}

func testKEMBadInput(t *testing.T, p jcrypto.CryptoProvider) {
	info := p.KEMInfo()
	if info == (jcrypto.KEMInfo{}) {
		t.Skip("the suite has no KEM")
	}
	priv, pub := mustKEM(t, p)
	defer priv.Release()
	secret, ct := mustEncapsulate(t, p, pub)
	defer secret.Release()

	released := fixedSecret(t, 1, info.PrivateKeySize)
	released.Release()
	short, long := fixedSecret(t, 1, info.PrivateKeySize-1), fixedSecret(t, 1, info.PrivateKeySize+1)
	defer short.Release()
	defer long.Release()
	for name, bad := range map[string]*secmem.Buffer{"nil": nil, "released": released, "short": short, "long": long} {
		// the private key is checked first
		for _, c := range [][]byte{ct, nil} {
			if out, err := p.Decapsulate(bad, c); out != nil || !errors.Is(err, jcrypto.ErrBadKeySize) {
				drop(out)
				t.Fatalf("%s private key: %v, want %v", name, err, jcrypto.ErrBadKeySize)
			}
		}
	}
	for name, bad := range map[string][]byte{"nil": nil, "short": ct[:len(ct)-1], "long": append(bytes.Clone(ct), 0)} {
		if out, err := p.Decapsulate(priv, bad); out != nil || !errors.Is(err, jcrypto.ErrBadCiphertext) {
			drop(out)
			t.Fatalf("%s ciphertext: %v, want %v", name, err, jcrypto.ErrBadCiphertext)
		}
	}

	// ByteEncode12 packs two coefficients into three bytes, the first one as
	// its low byte and the low half of the next: 3329 = 0xd01 is 01 xd, and
	// 3328 = 0xd00, the largest one allowed, is 00 xd (FIPS 203, 7.2)
	first := func(lo byte) []byte {
		k := bytes.Clone(pub)
		k[0], k[1] = lo, k[1]&0xf0|0x0d
		return k
	}
	allowed, out, err := p.Encapsulate(first(0x00))
	if err != nil || len(out) != info.CiphertextSize {
		t.Fatalf("a first coefficient of 3328 refused: %v", err)
	}
	allowed.Release()
	for name, bad := range map[string][]byte{
		"nil":                          nil,
		"short":                        pub[:len(pub)-1],
		"long":                         append(bytes.Clone(pub), 0),
		"with a coefficient of 3329":   first(0x01),
		"with every coefficient 0xfff": bytes.Repeat([]byte{0xff}, len(pub)),
	} {
		if s, c, err := p.Encapsulate(bad); s != nil || c != nil || !errors.Is(err, jcrypto.ErrBadPublicKey) {
			drop(s)
			t.Fatalf("a public key %s: %v, want %v", name, err, jcrypto.ErrBadPublicKey)
		}
	}
}

// the link chains the raw secret as MixKey(K) = NoiseKDF2(ck, K): both sides of
// an exchange get one pair of outputs, and each input alone changes it
func testKEMFeedsNoise(t *testing.T, p jcrypto.CryptoProvider) {
	if !p.KEMInfo().Valid() {
		t.Skip("the suite has no KEM")
	}
	mix := func(ck, in *secmem.Buffer) (next, key []byte) {
		t.Helper()
		a, b, err := p.NoiseKDF2(ck, in)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Release()
		defer b.Release()
		return bytes.Clone(a.Bytes()), bytes.Clone(b.Bytes())
	}
	priv, pub := mustKEM(t, p)
	defer priv.Release()
	sent, ct := mustEncapsulate(t, p, pub)
	defer sent.Release()
	got := mustDecapsulate(t, p, priv, ct)
	defer got.Release()
	other, _ := mustEncapsulate(t, p, pub)
	defer other.Release()
	ck, otherCK := fixedSecret(t, 1, 32), fixedSecret(t, 33, 32)
	defer ck.Release()
	defer otherCK.Release()

	next, key := mix(ck, sent)
	if n, k := mix(ck, got); !bytes.Equal(n, next) || !bytes.Equal(k, key) {
		t.Fatal("the two sides of a KEM chain to different keys")
	}
	for name, in := range map[string][2]*secmem.Buffer{"another secret": {ck, other}, "another chain key": {otherCK, sent}} {
		if n, k := mix(in[0], in[1]); bytes.Equal(n, next) || bytes.Equal(k, key) {
			t.Fatalf("%s left an output as it was", name)
		}
	}

	// the step ekem1 of the KK handshake with both identities in
	// noise/testdata/hybrid.json: ck after ee, K and ck after ekem1
	chain, secret := hexSecret(t, "b66163d2b4cf0b13c296efe3f776f879a1d3bda2d77edf794eac9575a6a0cec9"),
		hexSecret(t, "490d409cef6b825f9f09ea373335e88a690309e96bd50d611b0f821214c5aa63")
	defer chain.Release()
	defer secret.Release()
	if n, _ := mix(chain, secret); hex.EncodeToString(n) != "f1ad09a735b75663c043e95daac00c7909f4f2b5bf71958f1ae7ed438a3a60f9" {
		t.Fatalf("the chain key after ekem1 is %x", n)
	}
}

func hexSecret(t *testing.T, s string) *secmem.Buffer {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	out, err := secmem.NewFrom(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// refused before any argument is looked at, and without an allocation
func testNoKEM(t *testing.T, p jcrypto.CryptoProvider) {
	priv := fixedSecret(t, 1, 64)
	defer priv.Release()
	key, ct := make([]byte, 1568), make([]byte, 1568)
	check := func() {
		if priv, pub, err := p.GenerateKEM(); priv != nil || pub != nil || err != jcrypto.ErrNoKEM {
			t.Fatalf("GenerateKEM = %v, want %v and no output", err, jcrypto.ErrNoKEM)
		}
		for _, k := range [][]byte{nil, key} {
			if s, c, err := p.Encapsulate(k); s != nil || c != nil || err != jcrypto.ErrNoKEM {
				t.Fatalf("Encapsulate = %v, want %v and no output", err, jcrypto.ErrNoKEM)
			}
		}
		if s, err := p.Decapsulate(priv, ct); s != nil || err != jcrypto.ErrNoKEM {
			t.Fatalf("Decapsulate = %v, want %v and no output", err, jcrypto.ErrNoKEM)
		}
		if s, err := p.Decapsulate(nil, nil); s != nil || err != jcrypto.ErrNoKEM {
			t.Fatalf("Decapsulate = %v, want %v and no output", err, jcrypto.ErrNoKEM)
		}
	}
	if n := testing.AllocsPerRun(10, check); n != 0 {
		t.Fatalf("%v allocations in operations the suite does not have", n)
	}
}

func mustKEM(t *testing.T, p jcrypto.CryptoProvider) (*secmem.Buffer, []byte) {
	t.Helper()
	priv, pub, err := p.GenerateKEM()
	if err != nil {
		t.Fatalf("GenerateKEM: %v", err)
	}
	return priv, pub
}

func mustEncapsulate(t *testing.T, p jcrypto.CryptoProvider, pub []byte) (*secmem.Buffer, []byte) {
	t.Helper()
	secret, ct, err := p.Encapsulate(pub)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	return secret, ct
}

func mustDecapsulate(t *testing.T, p jcrypto.CryptoProvider, priv *secmem.Buffer, ct []byte) *secmem.Buffer {
	t.Helper()
	secret, err := p.Decapsulate(priv, ct)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	return secret
}
