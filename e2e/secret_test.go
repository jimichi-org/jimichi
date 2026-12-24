package e2e

import (
	"sync"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// records whether each DeriveKey and NewAEAD ran under Secret
type secretWatch struct {
	jcrypto.CryptoProvider
	mu     sync.Mutex
	derive []bool
	aead   []bool
}

func (w *secretWatch) DeriveKey(secret *secmem.Buffer, purpose string, ctx jcrypto.Context, size int) (*secmem.Buffer, error) {
	w.mu.Lock()
	w.derive = append(w.derive, secmem.SecretActive())
	w.mu.Unlock()
	return w.CryptoProvider.DeriveKey(secret, purpose, ctx, size)
}

// the KDF and the KEM of the hybrid handshake count as derivations
func (w *secretWatch) note() {
	w.mu.Lock()
	w.derive = append(w.derive, secmem.SecretActive())
	w.mu.Unlock()
}

func (w *secretWatch) NoiseKDF2(chain, secret *secmem.Buffer) (*secmem.Buffer, *secmem.Buffer, error) {
	w.note()
	return w.CryptoProvider.NoiseKDF2(chain, secret)
}

func (w *secretWatch) GenerateKEM() (*secmem.Buffer, []byte, error) {
	w.note()
	return w.CryptoProvider.GenerateKEM()
}

func (w *secretWatch) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	w.note()
	return w.CryptoProvider.Encapsulate(pub)
}

func (w *secretWatch) Decapsulate(priv *secmem.Buffer, ct []byte) (*secmem.Buffer, error) {
	w.note()
	return w.CryptoProvider.Decapsulate(priv, ct)
}

func (w *secretWatch) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	w.mu.Lock()
	w.aead = append(w.aead, secmem.SecretActive())
	w.mu.Unlock()
	return w.CryptoProvider.NewAEAD(key)
}

func (w *secretWatch) take() (derive, aead []bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	derive, aead = w.derive, w.aead
	w.derive, w.aead = nil, nil
	return derive, aead
}

func allEqual(got []bool, want bool) bool {
	for _, g := range got {
		if g != want {
			return false
		}
	}
	return true
}

// record 1 costs the sender one DeriveKey after Prepare and one NewAEAD, and
// the receiver the same, the leaf being held; Prepare for number 2 costs two.
// All of them and the plaintext of the sender run under Secret where the build
// can erase. Run under Protected, as every test of the package
func TestRecordUnderSecret(t *testing.T) {
	orig := newInner
	t.Cleanup(func() { newInner = orig })
	var inner []bool
	newInner = func() []byte {
		inner = append(inner, secmem.SecretActive())
		return orig()
	}
	want := secmem.CurrentPolicy().Secret && secmem.SecretAvailable()
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		w := &secretWatch{CryptoProvider: p}
		pr := livePair(t, w)
		pr.ini.Prepare()
		w.take()
		inner = nil

		rec := mustSeal(t, pr.ini, "under secret")
		derive, aead := w.take()
		if len(derive) != 1 || len(aead) != 1 || !allEqual(derive, want) || !allEqual(aead, want) {
			t.Fatalf("sender: DeriveKey %v, NewAEAD %v, want 1 and 1 under Secret %v", derive, aead, want)
		}
		if len(inner) != 1 || inner[0] != want {
			t.Fatalf("sender: the plaintext allocated under Secret %v, want one under %v", inner, want)
		}

		ev := mustReceive(t, pr.resp, rec, EventMessage)
		if string(ev.Body) != "under secret" {
			t.Fatalf("body %q", ev.Body)
		}
		derive, aead = w.take()
		if len(derive) != 1 || len(aead) != 1 || !allEqual(derive, want) || !allEqual(aead, want) {
			t.Fatalf("receiver: DeriveKey %v, NewAEAD %v, want 1 and 1 under Secret %v", derive, aead, want)
		}

		pr.ini.Prepare()
		derive, aead = w.take()
		if len(derive) != 2 || len(aead) != 0 || !allEqual(derive, want) {
			t.Fatalf("Prepare: DeriveKey %v, NewAEAD %v, want 2 and none under Secret %v", derive, aead, want)
		}

		inner = nil
		mustReceive(t, pr.resp, sealDummy(t, pr.ini), EventDummy)
		if len(inner) != 1 || inner[0] != want {
			t.Fatalf("dummy: the plaintext allocated under Secret %v, want one under %v", inner, want)
		}
	})
}

// kk1 mixes es and ss into ck, so the initiator's write costs DeriveKey calls,
// each under Secret where the build can erase: at NewSession and when Tick
// starts over
func TestHandshakeUnderSecret(t *testing.T) {
	want := secmem.CurrentPolicy().Secret && secmem.SecretAvailable()
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		w := &secretWatch{CryptoProvider: p}
		idI, idR := identities(t, w, w)
		w.take()

		ini := newSession(t, w, idI, idR.Card(), Options{})
		if ini.Role() != RoleInitiator {
			t.Fatal("the first identity is not the initiator")
		}
		derive, _ := w.take()
		if len(derive) == 0 || !allEqual(derive, want) {
			t.Fatalf("NewSession: DeriveKey %v, want some, all under Secret %v", derive, want)
		}

		ini.mu.Lock()
		ini.drop()
		ini.mu.Unlock()
		ini.Tick()
		derive, _ = w.take()
		if len(derive) == 0 || !allEqual(derive, want) {
			t.Fatalf("Tick: DeriveKey %v, want some, all under Secret %v", derive, want)
		}
		if _, ok := ini.Handshake(); !ok {
			t.Fatal("no handshake record after Tick")
		}

		resp := newSession(t, w, idR, idI.Card(), Options{})
		kk1 := message(t, ini)
		w.take()
		deliver(t, resp, kk1)
		kk2 := message(t, resp)
		if derive, _ = w.take(); len(derive) == 0 || !allEqual(derive, want) {
			t.Fatalf("kk1 at the responder: %v, want some, all under Secret %v", derive, want)
		}
		deliver(t, ini, kk2)
		if derive, _ = w.take(); len(derive) == 0 || !allEqual(derive, want) {
			t.Fatalf("kk2 at the initiator: %v, want some, all under Secret %v", derive, want)
		}
	})
}
