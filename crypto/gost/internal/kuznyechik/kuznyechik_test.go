package kuznyechik

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"unsafe"

	"github.com/pedroalbanese/gogost/gost3412128"
)

var _ cipher.Block = (*Cipher)(nil)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// GOST R 34.12-2015, appendix A.1 (the same example is RFC 7801, section 5):
// the key, K_1..K_10 of A.1.4, and the plaintext and ciphertext of A.1.5 and
// A.1.6. The values are those of gogost's TestRoundKeys and TestVectorEncrypt
func TestKnownAnswer(t *testing.T) {
	key := unhex(t, "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	pt := unhex(t, "1122334455667700ffeeddccbbaa9988")
	ct := unhex(t, "7f679d90bebc24305a468d42b9d4edcd")
	roundKeys := []string{
		"8899aabbccddeeff0011223344556677",
		"fedcba98765432100123456789abcdef",
		"db31485315694343228d6aef8cc78c44",
		"3d4553d8e9cfec6815ebadc40a9ffd04",
		"57646468c44a5e28d3e59246f429f1ac",
		"bd079435165c6432b532e82834da581b",
		"51e640757e8745de705727265a0098b1",
		"5a7925017b9fdd3ed72a91a22286f984",
		"bb44e25378c73123a5f32f73cdb6e517",
		"72e9dd7416bcf45b755dbaa88e4a4043",
	}
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range roundKeys {
		if got := hex.EncodeToString(c.ks[i][:]); got != want {
			t.Errorf("K_%d = %s, want %s", i+1, got, want)
		}
	}
	got := make([]byte, BlockSize)
	c.Encrypt(got, pt)
	if !bytes.Equal(got, ct) {
		t.Fatalf("Encrypt = %x, want %x", got, ct)
	}
	c.Decrypt(got, ct)
	if !bytes.Equal(got, pt) {
		t.Fatalf("Decrypt = %x, want %x", got, pt)
	}
	copy(got, pt)
	c.Encrypt(got, got)
	if !bytes.Equal(got, ct) {
		t.Fatalf("in place Encrypt = %x, want %x", got, ct)
	}
}

// GOST R 34.12-2015, A.1.1 to A.1.3: S, R and L applied repeatedly to the
// standard's inputs, against the tables the cipher is built from; the same
// chains are gogost's TestS, TestR and TestL
func TestLayersKnownAnswer(t *testing.T) {
	sChain := []string{"ffeeddccbbaa99881122334455667700", "b66cd8887d38e8d77765aeea0c9a7efc",
		"559d8dd7bd06cbfe7e7b262523280d39", "0c3322fed531e4630d80ef5c5a81c50b", "23ae65633f842d29c5df529c13f5acda"}
	for i := 0; i+1 < len(sChain); i++ {
		in, want := unhex(t, sChain[i]), unhex(t, sChain[i+1])
		for j := range in {
			if pi[in[j]] != want[j] || piInv[want[j]] != in[j] {
				t.Fatalf("S step %d byte %d", i+1, j)
			}
		}
	}
	lChain := []string{"64a59400000000000000000000000000", "d456584dd0e3e84cc3166e4b7fa2890d",
		"79d26221b87b584cd42fbc4ffea5de9a", "0e93691a0cfc60408b7b68f66b513c13", "e6a8094fee0aa204fd97bcb0b44b8580"}
	for i := 0; i+1 < len(lChain); i++ {
		in, want := unhex(t, lChain[i]), unhex(t, lChain[i+1])
		x := load([BlockSize]byte(in))
		if got := linear(x); got != load([BlockSize]byte(want)) {
			t.Fatalf("L step %d = %016x%016x, want %x", i+1, got.hi, got.lo, want)
		}
		hi, lo := apply(&linvTable, load([BlockSize]byte(want)).hi, load([BlockSize]byte(want)).lo)
		if (block{hi, lo}) != x {
			t.Fatalf("L^-1 step %d", i+1)
		}
	}
	rChain := []string{"00000000000000000000000000000100", "94000000000000000000000000000001",
		"a5940000000000000000000000000000", "64a59400000000000000000000000000", "0d64a594000000000000000000000000"}
	for i := 0; i+1 < len(rChain); i++ {
		x := [BlockSize]byte(unhex(t, rChain[i]))
		r := ell(x)
		copy(x[1:], x[:BlockSize-1])
		x[0] = r
		if !bytes.Equal(x[:], unhex(t, rChain[i+1])) {
			t.Fatalf("R step %d = %x", i+1, x)
		}
	}
}

// L through the S+L tables: S^-1 first undoes the S the table applies
func linear(x block) block {
	var b [BlockSize]byte
	put(&b, x.hi, x.lo)
	for i := range b {
		b[i] = piInv[b[i]]
	}
	s := load(b)
	hi, lo := apply(&lsTable, s.hi, s.lo)
	return block{hi, lo}
}

// gogost keeps its round keys in an unexported [10][16]byte, its only field
func gogostRoundKeys(c *gost3412128.Cipher) *[rounds][BlockSize]byte {
	if unsafe.Sizeof(*c) != rounds*BlockSize {
		panic("gogost Cipher layout changed, round keys cannot be read")
	}
	return (*[rounds][BlockSize]byte)(unsafe.Pointer(c))
}

// the gogost cipher this one replaces, on random keys and blocks: round keys,
// Encrypt and Decrypt agree
func TestMatchesGogost(t *testing.T) {
	key := make([]byte, KeySize)
	src := make([]byte, BlockSize)
	got, want := make([]byte, BlockSize), make([]byte, BlockSize)
	pairs := 100000
	if testing.Short() || raceEnabled {
		pairs = 5000
	}
	for range pairs {
		rand.Read(key)
		rand.Read(src)
		c, err := NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		ref := gost3412128.NewCipher(key)
		if c.ks != *gogostRoundKeys(ref) {
			t.Fatalf("key %x: round keys differ", key)
		}
		c.Encrypt(got, src)
		ref.Encrypt(want, src)
		if !bytes.Equal(got, want) {
			t.Fatalf("key %x block %x: Encrypt %x, gogost %x", key, src, got, want)
		}
		c.Decrypt(got, src)
		ref.Decrypt(want, src)
		if !bytes.Equal(got, want) {
			t.Fatalf("key %x block %x: Decrypt %x, gogost %x", key, src, got, want)
		}
	}
}

func TestResetClearsRoundKeys(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, KeySize)
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	if c.ks == ([rounds][BlockSize]byte{}) {
		t.Fatal("round keys are empty before Reset")
	}
	c.Reset()
	if c.ks != ([rounds][BlockSize]byte{}) {
		t.Fatalf("round keys survived Reset: %x", c.ks)
	}
}

func TestKeySize(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 64} {
		if _, err := NewCipher(make([]byte, n)); err != ErrKeySize {
			t.Fatalf("a %d-byte key gave %v", n, err)
		}
	}
}

func BenchmarkEncrypt(b *testing.B) {
	key := make([]byte, KeySize)
	rand.Read(key)
	blk := make([]byte, BlockSize)
	b.Run("tables", func(b *testing.B) {
		c, err := NewCipher(key)
		if err != nil {
			b.Fatal(err)
		}
		b.SetBytes(BlockSize)
		for b.Loop() {
			c.Encrypt(blk, blk)
		}
	})
	b.Run("gogost", func(b *testing.B) {
		c := gost3412128.NewCipher(key)
		b.SetBytes(BlockSize)
		for b.Loop() {
			c.Encrypt(blk, blk)
		}
	})
}

func BenchmarkNewCipher(b *testing.B) {
	key := make([]byte, KeySize)
	rand.Read(key)
	for b.Loop() {
		if _, err := NewCipher(key); err != nil {
			b.Fatal(err)
		}
	}
}
