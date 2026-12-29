package link

import (
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

// puts every key a cipher is made of among the values of a case
type keyKeeper struct {
	jcrypto.CryptoProvider
	keep func(key []byte)
}

func (k *keyKeeper) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	k.keep(key.Bytes())
	return k.CryptoProvider.NewAEAD(key)
}

// the key of an envelope goes with the call that opened it. The address in the
// header is not looked for: the node reads the roster by it and binds it into
// the transcript of the link, outside Secret
func TestOpenedEnvelopeLeavesNoKey(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			p, err := suite.New(s)
			if err != nil {
				t.Fatal(err)
			}
			f, err := formatOf(p, KEMDefault)
			if err != nil {
				t.Fatal(err)
			}
			providertest.LeavesNoCopy(t, []providertest.CopyCase{{Name: "openFlight", Cleared: []string{"key"}, Prepare: func(t testing.TB, v providertest.Values) func() {
				priv, pub := providertest.Made(p.GenerateEphemeral())
				t.Cleanup(priv.Release)
				header := appendHeader(nil, f.version, modePeer, "sender.test:9000")
				keys := 0
				k := &keyKeeper{CryptoProvider: p, keep: func(key []byte) { keys++; v.Clone(t, "key", key) }}
				flight, err := sealFlight(k, f, modePeer, pub, header, make([]byte, flightSize-f.pub-headerSize-f.tag))
				if err != nil || keys != 1 {
					t.Fatalf("%d keys, %v", keys, err)
				}
				local := Local{StaticPriv: priv, StaticPub: pub}
				return func() {
					mode, h, m, err := openFlight(p, f, AcceptConfig{Local: local}, flight)
					if err != nil || mode != modePeer {
						panic("the envelope does not open")
					}
					secmem.Zero(h)
					secmem.Zero(m)
				}
			}}})
		})
	}
}

// whether each message was sealed or opened under Secret, in order
type secretWatch struct {
	jcrypto.CryptoProvider
	seen []bool
}

type secretWatchAEAD struct {
	jcrypto.AEAD
	w *secretWatch
}

func (w *secretWatch) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	a, err := w.CryptoProvider.NewAEAD(key)
	return &secretWatchAEAD{a, w}, err
}

func (a *secretWatchAEAD) Seal(dst, nonce, plaintext, ad []byte) []byte {
	a.w.seen = append(a.w.seen, secmem.SecretActive())
	return a.AEAD.Seal(dst, nonce, plaintext, ad)
}

func (a *secretWatchAEAD) Open(dst, nonce, ct, ad []byte) ([]byte, error) {
	a.w.seen = append(a.w.seen, secmem.SecretActive())
	return a.AEAD.Open(dst, nonce, ct, ad)
}

// both sides of an envelope work under Secret where the policy has it and the
// build can erase, and the anonymous baseline has no cipher at all
func TestEnvelopeRunsUnderSecret(t *testing.T) {
	was := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(was) })
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p, err := suite.New(s)
		if err != nil {
			t.Fatal(err)
		}
		f, err := formatOf(p, KEMDefault)
		if err != nil {
			t.Fatal(err)
		}
		for _, on := range []bool{true, false} {
			pol := secmem.Protected
			pol.Secret = on
			if err := secmem.SetPolicy(pol); err != nil {
				t.Fatal(err)
			}
			priv, pub := providertest.Made(p.GenerateEphemeral())
			for mode, ciphers := range map[byte]int{modeClient: 2, modeAnonymous: 0} {
				w := &secretWatch{CryptoProvider: p}
				flight, err := sealFlight(w, f, mode, pub, appendHeader(nil, f.version, mode, ""), make([]byte, flightSize-f.pub-headerSize-f.tag))
				if err != nil {
					t.Fatal(err)
				}
				got, _, _, err := openFlight(w, f, AcceptConfig{Local: Local{StaticPriv: priv, StaticPub: pub}, AllowAnonymous: true}, flight)
				if err != nil || got != mode || len(flight) != flightSize {
					t.Fatalf("%v: mode %d of %d bytes, %v", s, got, len(flight), err)
				}
				if len(w.seen) != ciphers {
					t.Fatalf("%v: mode %d took %d ciphers, want %d", s, mode, len(w.seen), ciphers)
				}
				for i, active := range w.seen {
					if active != (on && secmem.SecretAvailable()) {
						t.Errorf("%v: with secret %v call %d ran under Secret: %v", s, on, i, active)
					}
				}
			}
			priv.Release()
		}
	}
}
