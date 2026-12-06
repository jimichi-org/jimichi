package vault

import (
	"path/filepath"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// an open at the production cost: the stretch and the forced collections of
// PasswordKey and Open, under the policy in force
func BenchmarkVaultOpen(b *testing.B) {
	for _, s := range suites {
		p := provider(b, s)
		b.Run(s.String(), func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "client.vault")
			pw, err := secmem.NewFrom([]byte("jimichi vault password"))
			if err != nil {
				b.Fatal(err)
			}
			defer pw.Release()
			if err := Create(p, path, Contents{Password: pw, Fill: content([]byte("x"))}); err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				v, err := Open(p, path, pw)
				if err != nil {
					b.Fatal(err)
				}
				v.Close()
			}
		})
	}
}
