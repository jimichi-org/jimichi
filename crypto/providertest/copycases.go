package providertest

import (
	"crypto/hmac"
	"crypto/rand"
	"hash"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// Pads puts a value xored with the inner and the outer pad of HMAC, the form a
// key has in both of its states (RFC 2104, section 2)
func (v Values) Pads(t testing.TB, name string, key []byte) {
	t.Helper()
	for suffix, pad := range map[string]byte{" xor ipad": 0x36, " xor opad": 0x5c} {
		v.Put(t, name+suffix, len(key), func(dst []byte) {
			for i, b := range key {
				dst[i] = b ^ pad
			}
		})
	}
}

// Clone puts a copy of what b holds
func (v Values) Clone(t testing.TB, name string, b []byte) *secmem.Buffer {
	t.Helper()
	return v.Put(t, name, len(b), func(dst []byte) { copy(dst, b) })
}

// Random puts a fresh secret
func (v Values) Random(t testing.TB, name string, size int) *secmem.Buffer {
	t.Helper()
	return v.Put(t, name, size, func(dst []byte) { rand.Read(dst) })
}

// MAC puts HMAC(key, data) under h
func (v Values) MAC(t testing.TB, name string, h func() hash.Hash, key, data []byte) *secmem.Buffer {
	t.Helper()
	m := hmac.New(h, key)
	m.Write(data)
	return v.Put(t, name, m.Size(), func(dst []byte) { m.Sum(dst[:0]) })
}

func CopyContext(t testing.TB, p jcrypto.CryptoProvider) jcrypto.Context {
	t.Helper()
	public := make([]byte, 32)
	rand.Read(public)
	ctx, err := jcrypto.NewContext(p, "test/copies", public)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// the operations every suite has: h is the hash of its HMAC, cleared and unseen
// name for an operation the values its suite clears itself and those no search
// finds. A key of HMAC goes into the pads from the buffer it lies in, so no
// copy of the key as it is appears in any suite
func CopyCases(p jcrypto.CryptoProvider, h func() hash.Hash, cleared, unseen map[string][]string) []CopyCase {
	cases := []CopyCase{
		{Name: "GenerateEphemeral", Prepare: func(t testing.TB, v Values) func() {
			return func() { v["private key"], _ = Made(p.GenerateEphemeral()) }
		}},
		{Name: "GenerateSigning", Prepare: func(t testing.TB, v Values) func() {
			return func() {
				priv, _ := Made(p.GenerateSigning())
				v.SigningKey(t, priv)
				priv.Release()
			}
		}},
		{Name: "NoiseDH", Prepare: func(t testing.TB, v Values) func() {
			priv, _ := Made(p.GenerateEphemeral())
			peer, pub := Made(p.GenerateEphemeral())
			peer.Release()
			v["private key"], v["shared secret"] = priv, Got(p.NoiseDH(priv, pub))
			return func() { Got(p.NoiseDH(priv, pub)).Release() }
		}},
		{Name: "NoiseKDF2", Unseen: []string{"ck"}, Prepare: func(t testing.TB, v Values) func() {
			ck, input := v.Random(t, "ck", 32), v.Random(t, "input", 32)
			v.Pads(t, "ck", ck.Bytes())
			v.Pads(t, "PRK", v.MAC(t, "PRK", h, ck.Bytes(), input.Bytes()).Bytes())
			return func() {
				a, b, err := p.NoiseKDF2(ck, input)
				if err != nil {
					panic(err)
				}
				v["first output"], v["second output"] = a, b
			}
		}},
		{Name: "DeriveKey", Unseen: []string{"secret"}, Prepare: func(t testing.TB, v Values) func() {
			secret, ctx := v.Random(t, "secret", 32), CopyContext(t, p)
			v.Pads(t, "secret", secret.Bytes())
			return func() { v["key"] = Got(p.DeriveKey(secret, "test", ctx, 32)) }
		}},
		{Name: "DerivePair", Unseen: []string{"secret"}, Prepare: func(t testing.TB, v Values) func() {
			secret, ctx := v.Random(t, "secret", 32), CopyContext(t, p)
			v.Pads(t, "secret", secret.Bytes())
			return func() { v["private key"], _ = Made(p.DerivePair(secret, ctx)) }
		}},
		{Name: "MixKey", Unseen: []string{"chain"}, Prepare: func(t testing.TB, v Values) func() {
			chain, secret, ctx := v.Random(t, "chain", 32), v.Random(t, "secret", 32), CopyContext(t, p)
			v.Pads(t, "chain", chain.Bytes())
			return func() { v["key"] = Got(p.MixKey(chain, secret, ctx)) }
		}},
		{Name: "NewAEAD", Prepare: func(t testing.TB, v Values) func() {
			return OpenAndDestroy(p, v.Random(t, "key", p.KeySize()))
		}},
		// its subkey on c25519 is searched for on many stacks at once, in
		// RekeyKeepsNoOldKey: one call writes over it itself
		{Name: "Rekey", Cleared: []string{"key", "next key"}, Prepare: func(t testing.TB, v Values) func() {
			key, nonce := v.Random(t, "key", p.KeySize()), RekeyNoncesOf(p.Suite()).Link
			a, err := p.NewAEAD(key)
			if err != nil {
				t.Fatal(err)
			}
			v.Clone(t, "next key", a.Seal(nil, nonce, make([]byte, p.KeySize()), nil)[:p.KeySize()])
			a.Destroy()
			return func() { changeKey(p, key, nonce) }
		}},
		{Name: "Sign", Prepare: func(t testing.TB, v Values) func() {
			return Sign(t, p, v)
		}},
	}
	for i := range cases {
		cases[i].Cleared = append(cases[i].Cleared, cleared[cases[i].Name]...)
		cases[i].Unseen = append(cases[i].Unseen, unseen[cases[i].Name]...)
	}
	return cases
}

// SigningKey puts the secret part of a signing key, its first 32 bytes in
// both suites: behind them c25519 keeps the public key, which stays in memory
// as any public value does
func (v Values) SigningKey(t testing.TB, priv *secmem.Buffer) {
	t.Helper()
	v.Clone(t, "private key", priv.Bytes()[:32])
}

// Sign is a signature under a fresh key, which goes with the test
func Sign(t testing.TB, p jcrypto.CryptoProvider, v Values) func() {
	t.Helper()
	priv, _ := Made(p.GenerateSigning())
	t.Cleanup(priv.Release)
	v.SigningKey(t, priv)
	return func() {
		if _, err := p.Sign(priv, []byte("message")); err != nil {
			panic(err)
		}
	}
}

// a cipher that lives and goes
func OpenAndDestroy(p jcrypto.CryptoProvider, key *secmem.Buffer) func() {
	return func() {
		a, err := p.NewAEAD(key)
		if err != nil {
			panic(err)
		}
		a.Destroy()
	}
}

// one step from key to the next one, and the cipher under that goes too
func changeKey(p jcrypto.CryptoProvider, key *secmem.Buffer, nonce []byte) {
	r, err := jcrypto.NewRekeyer(p)
	if err != nil {
		panic(err)
	}
	defer r.Close()
	a, err := p.NewAEAD(key)
	if err != nil {
		panic(err)
	}
	if a, err = r.Step(a, nonce); err != nil {
		panic(err)
	}
	a.Destroy()
}

// the results of a call no input here can make fail
func Made(priv *secmem.Buffer, pub []byte, err error) (*secmem.Buffer, []byte) {
	if err != nil {
		panic(err)
	}
	return priv, pub
}

func Got(b *secmem.Buffer, err error) *secmem.Buffer {
	if err != nil {
		panic(err)
	}
	return b
}
