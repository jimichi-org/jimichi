package profile

import (
	"runtime/metrics"
	"strings"
	"sync"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/vault"
)

// records, per call, whether it ran under Secret, over the production stretch
type secretSeen struct {
	jcrypto.CryptoProvider
	mu   sync.Mutex
	seen map[string][]bool
}

func (s *secretSeen) note(call string) {
	s.mu.Lock()
	s.seen[call] = append(s.seen[call], secmem.SecretActive())
	s.mu.Unlock()
}

func (s *secretSeen) PasswordKey(pw *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, error) {
	s.note("PasswordKey")
	return s.CryptoProvider.PasswordKey(pw, ctx)
}

func (s *secretSeen) DerivePair(secret *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, []byte, error) {
	s.note("DerivePair")
	return s.CryptoProvider.DerivePair(secret, ctx)
}

func (s *secretSeen) DeriveKey(secret *secmem.Buffer, purpose string, ctx jcrypto.Context, size int) (*secmem.Buffer, error) {
	s.note("DeriveKey " + purpose)
	return s.CryptoProvider.DeriveKey(secret, purpose, ctx, size)
}

func (s *secretSeen) Hash(data ...[]byte) []byte {
	if len(data) == 1 && strings.Contains(string(data[0]), "/transcript/mailbox/queue\x00") {
		s.note("QueueID")
	}
	return s.CryptoProvider.Hash(data...)
}

func forcedCollections() uint64 {
	m := []metrics.Sample{{Name: "/gc/cycles/forced:gc-cycles"}}
	metrics.Read(m)
	return m[0].Value.Uint64()
}

// under Protected the stretch, the volume keys, the identity and the hash of
// F run under Secret where the build can erase, and each of PasswordKey,
// Prepare, Write and Open ends with one forced collection: Open 1 + 1 = 2,
// Create of one volume 1 + 1 + 1 = 3, of two volumes 2 + 1 + 1 = 4. Not
// parallel, so no other test forces a collection meanwhile
func TestVaultUnderSecret(t *testing.T) {
	policy := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(policy) })
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	want := secmem.SecretAvailable()
	for _, s := range suites {
		t.Run(s.String(), func(t *testing.T) {
			p := &secretSeen{CryptoProvider: provider(t, s), seen: map[string][]bool{}}
			contact := peerCard(t, p.CryptoProvider, testMailbox)

			path := vaultPath(t)
			before := forcedCollections()
			if err := vault.Create(p, path, vault.Contents{Password: password(t, "pw"), Fill: New(p, kemOf(p), testMailbox, &contact)}); err != nil {
				t.Fatal(err)
			}
			if n := forcedCollections() - before; n != 3 {
				t.Fatalf("Create of one volume forced %d collections, want 3", n)
			}
			for _, call := range []string{"PasswordKey", "DeriveKey vault/block", "DerivePair", "QueueID"} {
				if len(p.seen[call]) == 0 {
					t.Fatalf("Create: no %s", call)
				}
				for i, active := range p.seen[call] {
					if active != want {
						t.Fatalf("Create: %s %d under Secret %v, want %v", call, i, active, want)
					}
				}
			}

			p.seen = map[string][]bool{}
			before = forcedCollections()
			v, err := vault.Open(p, path, password(t, "pw"))
			if err != nil {
				t.Fatal(err)
			}
			v.Close()
			if n := forcedCollections() - before; n != 2 {
				t.Fatalf("Open forced %d collections, want 2", n)
			}
			for _, call := range []string{"PasswordKey", "DerivePair"} {
				if len(p.seen[call]) == 0 || p.seen[call][0] != want {
					t.Fatalf("Open: %s under Secret %v, want %v", call, p.seen[call], want)
				}
			}

			before = forcedCollections()
			if err := vault.Create(p, vaultPath(t), vault.Contents{Password: password(t, "a"), Fill: raw(func(*vault.Identity) []byte { return []byte("x") })},
				vault.Contents{Password: password(t, "b"), Fill: raw(func(*vault.Identity) []byte { return []byte("y") })}); err != nil {
				t.Fatal(err)
			}
			if n := forcedCollections() - before; n != 4 {
				t.Fatalf("Create of two volumes forced %d collections, want 4", n)
			}
		})
	}
}
