package gost

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"math/big"
	"slices"
	"testing"
	"testing/iotest"
	"time"

	"github.com/pedroalbanese/gogost/gost3410"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/internal/srccheck"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// the agreement on the key as it is, with the same checks: what the randomised
// form must equal and what the benchmark compares it with
func plainVKO(c *gost3410.Curve, priv, peerPub, ukm []byte) ([]byte, error) {
	pub, err := publicKey(c, peerPub)
	if err != nil {
		return nil, err
	}
	prv, err := gost3410.NewPrivateKey(c, priv)
	if err != nil {
		return nil, err
	}
	defer wipe(prv.Key)
	u, err := vkoFactor(ukm)
	if err != nil {
		return nil, err
	}
	return prv.KEK2012256(pub, u)
}

// keeps the slices it fills and counts the bytes
type watchedReader struct {
	io.Reader
	filled [][]byte
	n      int
}

func (r *watchedReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	r.filled, r.n = append(r.filled, b), r.n+n
	return n, err
}

func withRandom(t *testing.T, r io.Reader) {
	t.Helper()
	orig := rand.Reader
	t.Cleanup(func() { rand.Reader = orig })
	rand.Reader = r
}

// a point of the curve plus the point (1, 0) of order 4, as in
// TestCofactorIsClearedForMixedPoints
func plusOrderFour(t *testing.T, raw []byte) []byte {
	t.Helper()
	c := curve()
	q, err := publicKey(c, raw)
	if err != nil {
		t.Fatal(err)
	}
	u, v := gost3410.XY2UV(c, q.X, q.Y)
	x, y := gost3410.UV2XY(c, v, new(big.Int).Sub(c.P, u))
	return (&gost3410.PublicKey{C: c, X: x, Y: y}).Raw()
}

func TestRandomisedVKOEqualsPlain(t *testing.T) {
	same := func(c *gost3410.Curve, priv, pub, ukm []byte) []byte {
		t.Helper()
		want, err := plainVKO(c, priv, pub, ukm)
		if err != nil {
			t.Fatal(err)
		}
		got, err := vko(c, priv, pub, ukm)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("priv %x pub %x ukm %x: randomised %x, plain %x", priv, pub, ukm, got, want)
		}
		return want
	}

	// RFC 7836, appendix B, example 7, the side of A
	kek := same(gost3410.CurveIdtc26gost341012512paramSetA(),
		unhex(t, "c990ecd972fce84ec4db022778f50fcac726f46708384b8d458304962d7147f8c2db41cef22c90b102f2968404f9b9be6d47c79692d81826b32b8daca43cb667"),
		unhex(t, "192fe183b9713a077253c72c8735de2ea42a3dbc66ea317838b65fa32523cd5efca974eda7c863f4954d1147f1f2b25c395fce1c129175e876d132e94ed5a65104883b414c9b592ec4dc84826f07d0b6d9006dda176ce48c391e3f97d102e03bb598bf132a228a45f7201aba08fc524a2d77e43a362ab022ad4028f75bde3b79"),
		unhex(t, "1d80603c8544c727"))
	if hex.EncodeToString(kek) != "c9a9a77320e2cc559ed72dce6f47e2192ccea95fa648670582c054c0ef36c221" {
		t.Fatalf("KEK %x is not the one of the standard", kek)
	}

	c := curve()
	// 1 and q-1, the ends of the range of a key
	last := new(big.Int).Sub(c.Q, big.NewInt(1)).FillBytes(make([]byte, 32))
	slices.Reverse(last)
	keys := [][]byte{append([]byte{1}, make([]byte, 31)...), last}
	n := 32
	if testing.Short() {
		n = 8
	}
	for range n {
		priv, _, err := New().GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, bytes.Clone(priv.Bytes()))
		priv.Release()
	}
	for _, priv := range keys {
		peer, pub, err := New().GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		peer.Release()
		ukm := make([]byte, ukmSize)
		if _, err := rand.Read(ukm); err != nil {
			t.Fatal(err)
		}
		if a, b := same(c, priv, pub, ukm), same(c, priv, plusOrderFour(t, pub), ukm); !bytes.Equal(a, b) {
			t.Fatalf("priv %x: the part of order 4 changed the KEK", priv)
		}
	}
}

// the numbers the reader can give at its ends, r = 0 and r = 2^256 - 1, and the
// formula on a known r: the scalar is k + (2^256 + r)*q
func TestRandomScalarFormula(t *testing.T) {
	c := curve()
	priv := unhex(t, "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	pub := unhex(t, "b6749ce1d202dd4550a1ad7a8797e16e47cfdb0a0b446465e447f56abb4dae1b"+
		"43cad001b96e51d4f10df16549327c9eea30e0a74adf0ce5a01c5934ec52edc6")
	want, err := plainVKO(c, priv, pub, seqBytes(1, ukmSize))
	if err != nil {
		t.Fatal(err)
	}
	k := littleEndian(priv)
	for name, raw := range map[string][]byte{
		"zeroes": make([]byte, 32),
		"known":  seqBytes(0x40, 32),
		"ones":   bytes.Repeat([]byte{0xff}, 32),
	} {
		withRandom(t, bytes.NewReader(bytes.Repeat(raw, 2)))
		got, err := randomScalar(c, k)
		if err != nil {
			t.Fatal(err)
		}
		r := littleEndian(append(bytes.Clone(raw), 1))
		if r.Mul(r, c.Q).Add(r, k).Cmp(got) != 0 {
			t.Fatalf("%s: scalar %x, want %x", name, got, r)
		}
		if k.Cmp(littleEndian(priv)) != 0 {
			t.Fatalf("%s: the key itself changed", name)
		}
		if kek, err := vko(c, priv, pub, seqBytes(1, ukmSize)); err != nil || !bytes.Equal(kek, want) {
			t.Fatalf("%s: KEK %x, %v, want %x", name, kek, err, want)
		}
	}
}

// 511 bits is the length of 2^256 * q; r changes it only within 2^-128 of its
// end
func TestScalarDiffersBetweenCalls(t *testing.T) {
	c := curve()
	k := littleEndian(seqBytes(1, 32))
	seen := map[string]bool{}
	low := new(big.Int).Lsh(big.NewInt(1), 256)
	for range 64 {
		s, err := randomScalar(c, k)
		if err != nil {
			t.Fatal(err)
		}
		if new(big.Int).Mod(s, c.Q).Cmp(k) != 0 || s.BitLen() != 511 {
			t.Fatalf("scalar %x of %d bits is not the key %x modulo q", s, s.BitLen(), k)
		}
		seen[s.Text(16)] = true
		seen["low "+new(big.Int).Mod(s, low).Text(16)] = true
	}
	if len(seen) != 128 {
		t.Fatalf("%d different scalars and low halves in 64 calls, want 128", len(seen))
	}
}

// both agreements of the interface take a fresh number at every call, from the
// source the keys come from
func TestEveryAgreementDrawsItsScalar(t *testing.T) {
	p := New()
	priv, pub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Release()
	ctx := testContext(t, []byte("session-1"))
	bad := bytes.Clone(pub)
	bad[0] ^= 1
	system := rand.Reader
	for name, agree := range map[string]func(pub []byte) (*secmem.Buffer, error){
		"Agree":   func(pub []byte) (*secmem.Buffer, error) { return p.Agree(priv, pub, ctx) },
		"NoiseDH": func(pub []byte) (*secmem.Buffer, error) { return p.NoiseDH(priv, pub) },
	} {
		w := &watchedReader{Reader: system}
		withRandom(t, w)
		for call := 1; call <= 2; call++ {
			out, err := agree(pub)
			if err != nil {
				t.Fatal(err)
			}
			out.Release()
			if w.n != 32*call {
				t.Fatalf("%s: %d bytes drawn after %d calls, want %d", name, w.n, call, 32*call)
			}
		}
		if _, err := agree(bad); !errors.Is(err, jcrypto.ErrBadPublicKey) || w.n != 64 {
			t.Fatalf("%s: a point off the curve gave %v after %d bytes drawn", name, err, w.n)
		}

		sentinel := errors.New("no randomness")
		for _, tc := range []struct {
			reader io.Reader
			want   error
		}{
			{iotest.ErrReader(sentinel), sentinel},
			{bytes.NewReader(seqBytes(1, 31)), io.ErrUnexpectedEOF},
			{bytes.NewReader(nil), io.EOF},
		} {
			withRandom(t, tc.reader)
			if out, err := agree(pub); out != nil || !errors.Is(err, tc.want) {
				t.Fatalf("%s: a failed source gave %v, want %v and no output", name, err, tc.want)
			}
		}
	}
}

// zero modulo q is no key: k + r*q would be a non-zero number for it
func TestZeroScalarIsRefused(t *testing.T) {
	c := curve()
	_, pub, err := New().GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	order := c.Q.FillBytes(make([]byte, 32))
	slices.Reverse(order)
	for name, priv := range map[string][]byte{"zero": make([]byte, 32), "q": order} {
		if _, err := plainVKO(c, priv, pub, seqBytes(1, ukmSize)); err == nil {
			t.Fatalf("%s: the plain form took it", name)
		}
		if kek, err := vko(c, priv, pub, seqBytes(1, ukmSize)); err == nil || kek != nil {
			t.Fatalf("%s: KEK %x, %v", name, kek, err)
		}
	}
}

// the source fills the memory of a secmem buffer, which is cleared when the
// agreement returns; the buffers sit on the heap here, so that the slice can be
// read after the release
func TestRandomPartIsClearedWithItsBuffer(t *testing.T) {
	p := New()
	priv, pub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Release()
	system := rand.Reader
	for _, pol := range []secmem.Policy{{Zero: true}, secmem.Baseline} {
		withPolicy(t, pol)
		w := &watchedReader{Reader: system}
		withRandom(t, w)
		out, err := p.NoiseDH(priv, pub)
		if err != nil {
			t.Fatal(err)
		}
		out.Release()
		if len(w.filled) != 1 || len(w.filled[0]) != 32 {
			t.Fatalf("under %v the source filled %d slices", pol, len(w.filled))
		}
		if cleared(w.filled[0]) != pol.Zero {
			t.Fatalf("under %v the random part is %x once NoiseDH returned", pol, w.filled[0])
		}
	}
}

// what the tests above cannot see, since every form gives one result: the
// multiplication gets the randomised number and never the key, and the numbers
// made on the way are wiped when their function returns
func TestScalarFlow(t *testing.T) {
	files := srccheck.Files(t, ".")
	agree, draw := srccheck.Func(t, files, "vko").Body, srccheck.Func(t, files, "randomScalar").Body
	for _, f := range []struct {
		where, name string
		got, want   []string
	}{
		{"vko", "prv", srccheck.Sinks(agree, "prv"), []string{"wipe", "randomScalar"}},
		{"vko", "scalar", srccheck.Sinks(agree, "scalar"), []string{"wipe", ""}},
		{"randomScalar", "r", srccheck.Sinks(draw, "r"), []string{"wipe", "?.Mul"}},
		{"randomScalar", "raw", srccheck.Sinks(draw, "raw"), []string{"raw.Release", "raw.Bytes", "raw.Bytes", "raw.Bytes"}},
	} {
		if !slices.Equal(f.got, f.want) {
			t.Errorf("%s: %s goes into %q, want %q", f.where, f.name, f.got, f.want)
		}
	}
	if n := len(srccheck.Calls(draw, "secmem.New")); n != 1 {
		t.Errorf("randomScalar: %d calls of secmem.New, want 1", n)
	}
}

// the standard deviation of a population, one value at a time
type spread struct{ n, mean, squares float64 }

func (s *spread) add(x float64) {
	s.n++
	d := x - s.mean
	s.mean += d / s.n
	s.squares += d * (x - s.mean)
}

func (s *spread) sd() float64 { return math.Sqrt(s.squares / s.n) }

// 2, 4, 4, 4, 5, 5, 7, 9: the mean is 5, the squares of the deviations are
// 9, 1, 1, 1, 0, 0, 4, 16, their mean 32/8 = 4, the root 2
func TestSpreadOfKnownValues(t *testing.T) {
	var s spread
	for _, x := range []float64{2, 4, 4, 4, 5, 5, 7, 9} {
		s.add(x)
	}
	if s.mean != 5 || math.Abs(s.sd()-2) > 1e-12 {
		t.Fatalf("mean %v, deviation %v, want 5 and 2", s.mean, s.sd())
	}
}

// keys of one length whose multiplication adds a different number of times: the
// library goes over the bits of k - 1, of which 1, 127 and 253 are set
var scalarKeys = []struct {
	name, big string
	ones      int
}{
	{"sparse", "2000000000000000000000000000000000000000000000000000000000000001", 1},
	{"middle", "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab", 127},
	{"dense", "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 253},
}

func scalarKey(t testing.TB, big string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(big)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(raw)
	return raw
}

func TestScalarKeysHaveTheirWeights(t *testing.T) {
	for _, key := range scalarKeys {
		raw := scalarKey(t, key.big)
		k := littleEndian(raw)
		if !scalarInRange(curve().Q, raw) || k.BitLen() != 254 {
			t.Fatalf("%s: a key of %d bits or out of range", key.name, k.BitLen())
		}
		k.Sub(k, big.NewInt(1))
		ones := 0
		for i := range k.BitLen() {
			ones += int(k.Bit(i))
		}
		if ones != key.ones {
			t.Fatalf("%s: %d bits set, want %d", key.name, ones, key.ones)
		}
	}
}

// block 6: the time of an agreement by key, plain and randomised, and its
// deviation from call to call. The plain form is only here, the provider has none
func BenchmarkVKO(b *testing.B) {
	c := curve()
	pub, err := hex.DecodeString("b6749ce1d202dd4550a1ad7a8797e16e47cfdb0a0b446465e447f56abb4dae1b" +
		"43cad001b96e51d4f10df16549327c9eea30e0a74adf0ce5a01c5934ec52edc6")
	if err != nil {
		b.Fatal(err)
	}
	ukm := []byte{1, 0, 0, 0, 0, 0, 0, 0}
	for _, form := range []struct {
		name string
		vko  func(c *gost3410.Curve, priv, peerPub, ukm []byte) ([]byte, error)
	}{{"plain", plainVKO}, {"randomised", vko}} {
		for _, key := range scalarKeys {
			b.Run("gost/scalar="+form.name+"/key="+key.name, func(b *testing.B) {
				priv := scalarKey(b, key.big)
				var calls spread
				for b.Loop() {
					start := time.Now()
					if _, err := form.vko(c, priv, pub, ukm); err != nil {
						b.Fatal(err)
					}
					calls.add(float64(time.Since(start)))
				}
				b.ReportMetric(calls.sd(), "sd-ns/op")
			})
		}
	}
}
