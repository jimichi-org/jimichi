package c25519

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

//go:embed testdata/wycheproof/mlkem_1024.json
var wycheproofMLKEM []byte

type kemVector struct {
	ID      int    `json:"tcId"`
	Comment string `json:"comment"`
	Flags   []string
	Result  string
	Seed    string
	EK      string
	M       string
	C       string
	K       string
}

type kemVectors struct {
	Source string
	SHA256 string `json:"source_sha256"`
	Tests  []kemVector
}

func loadKEMVectors(t *testing.T) (v struct{ Keygen, Decaps, Encaps kemVectors }) {
	t.Helper()
	if err := json.Unmarshal(wycheproofMLKEM, &v); err != nil {
		t.Fatal(err)
	}
	for _, s := range []kemVectors{v.Keygen, v.Decaps, v.Encaps} {
		if len(s.Tests) == 0 || len(s.SHA256) != 64 || s.Source == "" {
			t.Fatalf("%q: %d vectors", s.Source, len(s.Tests))
		}
	}
	return v
}

func (v kemVector) name() string { return fmt.Sprintf("%d %s", v.ID, v.Comment) }

func fromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// GenerateKEM under a seed of the test's choice
func generateFrom(t *testing.T, p *Provider, seed []byte) (*secmem.Buffer, []byte) {
	t.Helper()
	orig := rand.Reader
	defer func() { rand.Reader = orig }()
	rand.Reader = bytes.NewReader(seed)
	priv, pub, err := p.GenerateKEM()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(priv.Release)
	if !bytes.Equal(priv.Bytes(), seed) {
		t.Fatal("the private key is not the seed")
	}
	return priv, pub
}

// Encapsulate under a randomness m of the test's choice
func encapsulateFrom(t *testing.T, p *Provider, ek, m []byte) (*secmem.Buffer, []byte, error) {
	t.Helper()
	orig := kemEncapsulate
	defer func() { kemEncapsulate = orig }()
	kemEncapsulate = func(k *mlkem.EncapsulationKey1024) ([]byte, []byte) {
		s, c, err := mlkemtest.Encapsulate1024(k, m)
		if err != nil {
			t.Fatal(err)
		}
		return s, c
	}
	return p.Encapsulate(ek)
}

func TestKEMKeygenVectors(t *testing.T) {
	for _, v := range loadKEMVectors(t).Keygen.Tests {
		if _, pub := generateFrom(t, New(), fromHex(t, v.Seed)); !bytes.Equal(pub, fromHex(t, v.EK)) {
			t.Errorf("%s: another encapsulation key", v.name())
		}
	}
}

// the 22 cases of implicit rejection are found by the formula of the standard,
// K = J(z || ct) = SHAKE256(z || ct, 32) (FIPS 203, algorithm 18), not by their
// comments: 10 random ciphertexts, 10 with a flipped bit, the strcmp case and
// the one with a zero secret and error
func TestKEMDecapsulateVectors(t *testing.T) {
	p := New()
	rejected, badKeys, badCiphertexts := 0, 0, 0
	for _, v := range loadKEMVectors(t).Decaps.Tests {
		seed, ct := fromHex(t, v.Seed), fromHex(t, v.C)
		priv, err := secmem.NewFrom(bytes.Clone(seed))
		if err != nil {
			t.Fatal(err)
		}
		got, err := p.Decapsulate(priv, ct)
		priv.Release()
		if v.Result == "invalid" {
			want := jcrypto.ErrBadCiphertext
			if len(seed) != 64 {
				want = jcrypto.ErrBadKeySize
				badKeys++
			} else {
				badCiphertexts++
			}
			if got != nil || !errors.Is(err, want) {
				t.Errorf("%s: %v, want %v", v.name(), err, want)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", v.name(), err)
			continue
		}
		k := fromHex(t, v.K)
		if !bytes.Equal(got.Bytes(), k) {
			t.Errorf("%s: another secret", v.name())
		}
		got.Release()
		if bytes.Equal(k, sha3.SumSHAKE256(append(bytes.Clone(seed[32:]), ct...), 32)) {
			rejected++
		}
	}
	if rejected != 22 || badKeys != 20 || badCiphertexts != 20 {
		t.Fatalf("%d implicit rejections, %d keys and %d ciphertexts of a wrong length; want 22, 20, 20", rejected, badKeys, badCiphertexts)
	}
}

func TestKEMEncapsulateVectors(t *testing.T) {
	p := New()
	overflow, valid := 0, 0
	for _, v := range loadKEMVectors(t).Encaps.Tests {
		got, ct, err := encapsulateFrom(t, p, fromHex(t, v.EK), fromHex(t, v.M))
		if v.Result == "invalid" {
			if got != nil || ct != nil || !errors.Is(err, jcrypto.ErrBadPublicKey) {
				t.Errorf("%s: %v, want %v", v.name(), err, jcrypto.ErrBadPublicKey)
			}
			if len(v.Flags) == 1 && v.Flags[0] == "ModulusOverflow" {
				overflow++
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", v.name(), err)
			continue
		}
		if !bytes.Equal(ct, fromHex(t, v.C)) || !bytes.Equal(got.Bytes(), fromHex(t, v.K)) {
			t.Errorf("%s: another ciphertext or secret", v.name())
		}
		got.Release()
		valid++
	}
	if overflow != 16 || valid == 0 {
		t.Fatalf("%d keys with a coefficient out of range, want 16; %d valid", overflow, valid)
	}
}

// seed = 81 .. c0 and m = c1 .. e0. SHA-256 of ek and of ct and the whole K were
// computed by a separate implementation of FIPS 203 in Python over hashlib,
// algorithms 4 to 17 written from the standard, which shares no code with
// crypto/mlkem: (rho, sigma) = SHA3-512(d || 4), t = A s + e, ek = t || rho,
// (K, r) = SHA3-512(m || SHA3-256(ek)), ct = K-PKE.Encrypt(ek, m, r)
func TestKEMKnownAnswer(t *testing.T) {
	p := New()
	priv, ek := generateFrom(t, p, seq(0x81, 64))
	if sum := sha256.Sum256(ek); hex.EncodeToString(sum[:]) != "2243c7115080f686f69610e6a065f0228687578441340f1899a8951d19ecf73f" {
		t.Fatalf("SHA-256(ek) = %x", sum)
	}
	sent, ct, err := encapsulateFrom(t, p, ek, seq(0xc1, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer sent.Release()
	if sum := sha256.Sum256(ct); hex.EncodeToString(sum[:]) != "44e271b8982cb01081ccb2ef1780ff3cb7e4201078e007a5306c56b8bffbc84c" {
		t.Fatalf("SHA-256(ct) = %x", sum)
	}
	got, err := p.Decapsulate(priv, ct)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Release()
	want := fromHex(t, "490d409cef6b825f9f09ea373335e88a690309e96bd50d611b0f821214c5aa63")
	if !bytes.Equal(sent.Bytes(), want) || !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("K = %x and %x, want %x", sent.Bytes(), got.Bytes(), want)
	}
}
