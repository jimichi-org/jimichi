package suite_test

import (
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

// the per-suite cost block 6 compares: what a circuit setup and a cell cost
func each(b *testing.B, run func(b *testing.B, p jcrypto.CryptoProvider)) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p, err := suite.New(s)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(s.String(), func(b *testing.B) { run(b, p) })
	}
}

func BenchmarkGenerateEphemeral(b *testing.B) {
	each(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		for b.Loop() {
			priv, _, err := p.GenerateEphemeral()
			if err != nil {
				b.Fatal(err)
			}
			priv.Release()
		}
	})
}

func BenchmarkAgree(b *testing.B) {
	each(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		priv, _, err := p.GenerateEphemeral()
		if err != nil {
			b.Fatal(err)
		}
		defer priv.Release()
		peer, pub, err := p.GenerateEphemeral()
		if err != nil {
			b.Fatal(err)
		}
		peer.Release()
		ctx := setupContext(b, p, pub)
		for b.Loop() {
			s, err := p.Agree(priv, pub, ctx)
			if err != nil {
				b.Fatal(err)
			}
			s.Release()
		}
	})
}

// the transcript of one hop of a circuit setup at an authenticated node, the
// default: version, hop index, link id, onion key, ephemeral key, identity key.
// pub stands for every key; an identity key has the size of an agreement key
// on both suites
func setupContext(b *testing.B, p jcrypto.CryptoProvider, pub []byte) jcrypto.Context {
	b.Helper()
	ctx, err := jcrypto.NewContext(p, "setup", []byte{2}, []byte{0}, make([]byte, 8), pub, pub, pub)
	if err != nil {
		b.Fatal(err)
	}
	return ctx
}

func BenchmarkNewContext(b *testing.B) {
	each(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		priv, pub, err := p.GenerateEphemeral()
		if err != nil {
			b.Fatal(err)
		}
		priv.Release()
		// written out: setupContext calls b.Helper, whose cost would be timed with
		// the hash and is not small next to SHA-256 over 154 bytes
		for b.Loop() {
			if _, err := jcrypto.NewContext(p, "setup", []byte{2}, []byte{0}, make([]byte, 8), pub, pub, pub); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// what a hop pays after the agreement: the setup key, the cell key, the replay
// tag and the two counter offsets
func BenchmarkDeriveHopKeys(b *testing.B) {
	each(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		priv, pub, err := p.GenerateEphemeral()
		if err != nil {
			b.Fatal(err)
		}
		defer priv.Release()
		ctx := setupContext(b, p, pub)
		secret, err := p.Agree(priv, pub, ctx)
		if err != nil {
			b.Fatal(err)
		}
		defer secret.Release()
		keys := []struct {
			purpose string
			size    int
		}{{"setup", p.KeySize()}, {"cell", p.KeySize()}, {"setup/replay", 16}, {"counter/fwd", 8}, {"counter/bwd", 8}}
		for b.Loop() {
			for _, k := range keys {
				key, err := p.DeriveKey(secret, k.purpose, ctx, k.size)
				if err != nil {
					b.Fatal(err)
				}
				key.Release()
			}
		}
	})
}

// the chaining step of an authenticated link handshake
func BenchmarkMixKey(b *testing.B) {
	each(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		priv, pub, err := p.GenerateEphemeral()
		if err != nil {
			b.Fatal(err)
		}
		defer priv.Release()
		ctx := setupContext(b, p, pub)
		secret, err := p.Agree(priv, pub, ctx)
		if err != nil {
			b.Fatal(err)
		}
		defer secret.Release()
		for b.Loop() {
			key, err := p.MixKey(secret, secret, ctx)
			if err != nil {
				b.Fatal(err)
			}
			key.Release()
		}
	})
}

// one onion layer of a 512-byte cell: what every relay pays per cell
func BenchmarkSealCell(b *testing.B) {
	each(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		priv, pub, err := p.GenerateEphemeral()
		if err != nil {
			b.Fatal(err)
		}
		defer priv.Release()
		ctx := setupContext(b, p, pub)
		secret, err := p.Agree(priv, pub, ctx)
		if err != nil {
			b.Fatal(err)
		}
		defer secret.Release()
		key, err := p.DeriveKey(secret, "cell", ctx, p.KeySize())
		if err != nil {
			b.Fatal(err)
		}
		defer key.Release()
		a, err := p.NewAEAD(key)
		if err != nil {
			b.Fatal(err)
		}
		defer a.Destroy()
		nonce := make([]byte, a.NonceSize())
		body := make([]byte, 494-a.Overhead())
		b.SetBytes(int64(len(body)))
		for b.Loop() {
			a.Seal(nil, nonce, body, []byte("ad"))
		}
	})
}

func BenchmarkSign(b *testing.B) {
	each(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		priv, _, err := p.GenerateSigning()
		if err != nil {
			b.Fatal(err)
		}
		defer priv.Release()
		msg := []byte("node descriptor")
		for b.Loop() {
			if _, err := p.Sign(priv, msg); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkVerify(b *testing.B) {
	each(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		priv, pub, err := p.GenerateSigning()
		if err != nil {
			b.Fatal(err)
		}
		defer priv.Release()
		msg := []byte("node descriptor")
		sig, err := p.Sign(priv, msg)
		if err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if !p.Verify(pub, msg, sig) {
				b.Fatal("signature did not verify")
			}
		}
	})
}

// next to the wall time, the processor time of the whole process per call,
// where the system reports it
func reportCPU(b *testing.B, start time.Duration, ok bool) {
	end, endOK := processCPU()
	if ok && endOK && b.N > 0 {
		b.ReportMetric(float64(end-start)/float64(b.N), "cpu-ns/op")
	}
}

// what opening a container costs: one password stretch. Argon2id runs four
// lanes at once and PBKDF2 one thread, so only the processor time compares the
// cost per guess
func BenchmarkPasswordKey(b *testing.B) {
	each(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		pw, err := secmem.NewFrom([]byte("jimichi vault password"))
		if err != nil {
			b.Fatal(err)
		}
		defer pw.Release()
		ctx, err := jcrypto.NewContext(p, "vault/password", make([]byte, 32))
		if err != nil {
			b.Fatal(err)
		}
		start, ok := processCPU()
		for b.Loop() {
			key, err := p.PasswordKey(pw, ctx)
			if err != nil {
				b.Fatal(err)
			}
			key.Release()
		}
		reportCPU(b, start, ok)
	})
}

// the identity of a container is derived at every opening; on GOST the number
// of candidates depends on the secret, so 64 secrets take turns and the result
// is their mean
func BenchmarkDerivePair(b *testing.B) {
	each(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		secrets := make([]*secmem.Buffer, 64)
		for i := range secrets {
			raw := make([]byte, p.KeySize())
			raw[0] = byte(i)
			s, err := secmem.NewFrom(raw)
			if err != nil {
				b.Fatal(err)
			}
			defer s.Release()
			secrets[i] = s
		}
		ctx, err := jcrypto.NewContext(p, "vault/identity", make([]byte, 32), []byte{0})
		if err != nil {
			b.Fatal(err)
		}
		start, ok := processCPU()
		i := 0
		for b.Loop() {
			priv, _, err := p.DerivePair(secrets[i%len(secrets)], ctx)
			if err != nil {
				b.Fatal(err)
			}
			priv.Release()
			i++
		}
		reportCPU(b, start, ok)
	})
}

// the three ML-KEM operations apart: in a hybrid handshake the initiator pays
// generate and decapsulate, the responder encapsulate; only a suite with a KEM
// has rows
func BenchmarkKEM(b *testing.B) {
	each(b, func(b *testing.B, p jcrypto.CryptoProvider) {
		if !p.KEMInfo().Valid() {
			b.Skip("the suite has no KEM")
		}
		priv, pub, err := p.GenerateKEM()
		if err != nil {
			b.Fatal(err)
		}
		defer priv.Release()
		secret, ct, err := p.Encapsulate(pub)
		if err != nil {
			b.Fatal(err)
		}
		secret.Release()
		for _, op := range []struct {
			name string
			run  func() (*secmem.Buffer, error)
		}{
			{"generate", func() (*secmem.Buffer, error) { k, _, err := p.GenerateKEM(); return k, err }},
			{"encapsulate", func() (*secmem.Buffer, error) { s, _, err := p.Encapsulate(pub); return s, err }},
			{"decapsulate", func() (*secmem.Buffer, error) { return p.Decapsulate(priv, ct) }},
		} {
			b.Run(op.name, func(b *testing.B) {
				for b.Loop() {
					out, err := op.run()
					if err != nil {
						b.Fatal(err)
					}
					out.Release()
				}
			})
		}
	})
}
