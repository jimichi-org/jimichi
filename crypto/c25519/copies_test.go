package c25519

import (
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// what every operation with a private key or a shared secret leaves in memory,
// the PRK of HKDF (RFC 5869, 2.2), the half of SHA-512(seed) that keys the
// nonce of a signature (RFC 8032, 5.1.6) and the secret seeds of ML-KEM
// (FIPS 203, algorithms 13, 17 and 18) among it
func TestOperationsLeaveNoCopy(t *testing.T) {
	p := New()
	encapsulate := kemEncapsulate
	t.Cleanup(func() { kemEncapsulate = encapsulate })
	// K and the randomness r of the encryption, which the library puts behind it
	var tail *secmem.Buffer
	kemEncapsulate = func(ek *mlkem.EncapsulationKey1024) ([]byte, []byte) {
		shared, ct := encapsulate(ek)
		copy(tail.Bytes(), shared[len(shared):cap(shared)])
		return shared, ct
	}
	// sigma of G(d || k), k = 4 for ML-KEM-1024
	sigma := func(t testing.TB, v providertest.Values, seed []byte) {
		h := sha3.New512()
		h.Write(seed[:32])
		h.Write([]byte{4})
		v.Clone(t, "sigma", h.Sum(nil)[32:])
	}

	// the one hash of the seed in GenerateSigning works over its copy, so there
	// the reading of the source alone shows that it runs under Secret
	cases := append(providertest.CopyCases(p, sha256.New,
		map[string][]string{"NoiseKDF2": {"PRK"}, "NewAEAD": {"key"}}, map[string][]string{"GenerateSigning": {"private key"}}),
		providertest.CopyCase{Name: "Agree", Cleared: []string{"PRK"}, Prepare: func(t testing.TB, v providertest.Values) func() {
			priv, _ := providertest.Made(p.GenerateEphemeral())
			peer, pub := providertest.Made(p.GenerateEphemeral())
			peer.Release()
			ctx := providertest.CopyContext(t, p)
			shared := providertest.Got(p.NoiseDH(priv, pub))
			v["private key"], v["shared secret"] = priv, shared
			v.Pads(t, "PRK", v.MAC(t, "PRK", sha256.New, ctx.Sum(), shared.Bytes()).Bytes())
			return func() { v["key"] = providertest.Got(p.Agree(priv, pub, ctx)) }
		}},
		providertest.CopyCase{Name: "MixKeyPRK", Cleared: []string{"PRK"}, Unseen: []string{"chain"}, Prepare: func(t testing.TB, v providertest.Values) func() {
			chain, secret := v.Random(t, "chain", 32), v.Random(t, "secret", 32)
			ctx := providertest.CopyContext(t, p)
			v.Pads(t, "PRK", v.MAC(t, "PRK", sha256.New, chain.Bytes(), secret.Bytes()).Bytes())
			return func() { v["key"] = providertest.Got(p.MixKey(chain, secret, ctx)) }
		}},
		providertest.CopyCase{Name: "SignNonceKey", Prepare: func(t testing.TB, v providertest.Values) func() {
			sign := providertest.Sign(t, p, v)
			h := sha512.Sum512(v["private key"].Bytes())
			v.Clone(t, "prefix", h[32:])
			return sign
		}},
		providertest.CopyCase{Name: "GenerateKEM", Cleared: []string{"seed"}, Prepare: func(t testing.TB, v providertest.Values) func() {
			return func() { v["seed"], _ = providertest.Made(p.GenerateKEM()) }
		}},
		providertest.CopyCase{Name: "Encapsulate", Prepare: func(t testing.TB, v providertest.Values) func() {
			priv, pub := providertest.Made(p.GenerateKEM())
			priv.Release()
			tail = v.Random(t, "r", 32)
			return func() { v["shared secret"], _ = providertest.Made(p.Encapsulate(pub)) }
		}},
		providertest.CopyCase{Name: "Decapsulate", Cleared: []string{"seed"}, Prepare: func(t testing.TB, v providertest.Values) func() {
			priv, pub := providertest.Made(p.GenerateKEM())
			v["seed"] = priv
			sigma(t, v, priv.Bytes())
			tail = v.Random(t, "r", 32)
			shared, ct := providertest.Made(p.Encapsulate(pub))
			v["shared secret"] = shared
			return func() { providertest.Got(p.Decapsulate(priv, ct)).Release() }
		}},
	)
	providertest.LeavesNoCopy(t, cases)
}
