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

// a record costs the sender the step of two DeriveKey, mk and the next chain
// key, and one NewAEAD, and the receiver the same; all of them and the
// plaintext of the sender run under Secret where the build can erase. Run
// under Protected, as every test of the package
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
		w.take()
		inner = nil

		rec := mustSeal(t, pr.ini, "under secret")
		derive, aead := w.take()
		if len(derive) != 2 || len(aead) != 1 || !allEqual(derive, want) || !allEqual(aead, want) {
			t.Fatalf("sender: DeriveKey %v, NewAEAD %v, want 2 and 1 under Secret %v", derive, aead, want)
		}
		if len(inner) != 1 || inner[0] != want {
			t.Fatalf("sender: the plaintext allocated under Secret %v, want one under %v", inner, want)
		}

		ev := mustReceive(t, pr.resp, rec, EventMessage)
		if string(ev.Body) != "under secret" {
			t.Fatalf("body %q", ev.Body)
		}
		derive, aead = w.take()
		if len(derive) != 2 || len(aead) != 1 || !allEqual(derive, want) || !allEqual(aead, want) {
			t.Fatalf("receiver: DeriveKey %v, NewAEAD %v, want 2 and 1 under Secret %v", derive, aead, want)
		}

		inner = nil
		mustReceive(t, pr.resp, sealDummy(t, pr.ini), EventDummy)
		if len(inner) != 1 || inner[0] != want {
			t.Fatalf("dummy: the plaintext allocated under Secret %v, want one under %v", inner, want)
		}
	})
}
