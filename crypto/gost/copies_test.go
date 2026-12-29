package gost

import (
	"crypto/rand"
	"io"
	"slices"
	"testing"
	"unsafe"

	"github.com/pedroalbanese/gogost/gost34112012256"

	"github.com/jimichi-org/jimichi/crypto/gost/internal/kuznyechik"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// keeps the last bytes read, in secmem
type keptReader struct {
	r    io.Reader
	last *secmem.Buffer
}

func (k *keptReader) Read(b []byte) (int, error) {
	n, err := k.r.Read(b)
	copy(k.last.Bytes(), b[:n])
	return n, err
}

// hands out what a buffer of secmem holds
type fixedReader struct{ b *secmem.Buffer }

func (f fixedReader) Read(b []byte) (int, error) { return copy(b, f.b.Bytes()), nil }

// what every operation with a private key or a shared secret leaves in memory,
// the key of VKO, the number it multiplies by and the random multiple behind
// it, the nonce of a signature and the round keys among it. The
// words math/big keeps in a pool of the process are not covered: the last
// divisions leave the modulus times a digit of the quotient there, neither
// Secret nor a sweep erases it, and it is no exact copy of any value here
func TestOperationsLeaveNoCopy(t *testing.T) {
	p := New()
	nonce := &keptReader{r: rand.Reader}
	t.Cleanup(func() { rand.Reader = nonce.r })

	cases := append(providertest.CopyCases(p, gost34112012256.New, map[string][]string{
		"GenerateEphemeral": {"private key"}, "GenerateSigning": {"private key"}, "NoiseDH": {"private key"}, "Sign": {"private key"},
		"DerivePair": {"private key"}, "DeriveKey": {"key"}, "MixKey": {"key"}, "NewAEAD": {"key"},
	}, nil),
		providertest.CopyCase{Name: "Agree", Cleared: []string{"private key", "key"}, Prepare: func(t testing.TB, v providertest.Values) func() {
			priv, _ := providertest.Made(p.GenerateEphemeral())
			peer, pub := providertest.Made(p.GenerateEphemeral())
			peer.Release()
			ctx := providertest.CopyContext(t, p)
			kek, err := vko(curve(), priv.Bytes(), pub, ctx.Sum()[:ukmSize])
			if err != nil {
				t.Fatal(err)
			}
			v["private key"] = priv
			v.Pads(t, "KEK", v.Clone(t, "KEK", kek[:32]).Bytes())
			return func() { v["key"] = providertest.Got(p.Agree(priv, pub, ctx)) }
		}},
		providertest.CopyCase{Name: "VKOScalar", Cleared: []string{"private key", "multiple", "scalar"}, Prepare: func(t testing.TB, v providertest.Values) func() {
			priv, _ := providertest.Made(p.GenerateEphemeral())
			peer, pub := providertest.Made(p.GenerateEphemeral())
			peer.Release()
			v["private key"] = priv
			drawn := fixedReader{v.Random(t, "multiple", 32)}
			under := func(f func()) {
				was := rand.Reader
				rand.Reader = drawn
				defer func() { rand.Reader = was }()
				f()
			}
			k := littleEndian(priv.Bytes())
			under(func() {
				scalar, err := randomScalar(curve(), k)
				if err != nil {
					t.Fatal(err)
				}
				v.Put(t, "scalar", 64, func(dst []byte) {
					scalar.FillBytes(dst)
					slices.Reverse(dst)
				})
			})
			return func() { under(func() { providertest.Got(p.NoiseDH(priv, pub)).Release() }) }
		}},
		providertest.CopyCase{Name: "SignNonce", Cleared: []string{"private key"}, Prepare: func(t testing.TB, v providertest.Values) func() {
			sign, last := providertest.Sign(t, p, v), v.Random(t, "nonce", 32)
			return func() {
				nonce.last, rand.Reader = last, nonce
				defer func() { rand.Reader = nonce.r }()
				sign()
			}
		}},
		providertest.CopyCase{Name: "RoundKeys", Cleared: []string{"key", "round keys"}, Prepare: func(t testing.TB, v providertest.Values) func() {
			key := v.Random(t, "key", keySize)
			c, err := kuznyechik.NewCipher(key.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			// the round keys are the whole of the struct, the key itself first
			all := unsafe.Slice((*byte)(unsafe.Pointer(c)), unsafe.Sizeof(*c))
			v.Clone(t, "round keys", all[keySize:])
			return providertest.OpenAndDestroy(p, key)
		}},
	)
	providertest.LeavesNoCopy(t, cases)
}
