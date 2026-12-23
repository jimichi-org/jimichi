package crypto_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// why the import of pkg by file, a slash path from the root of the module, is
// refused, or "" where it is not
func refusedImport(file, pkg string) string {
	under := func(root string) bool { return pkg == root || strings.HasPrefix(pkg, root+"/") }
	test := strings.HasSuffix(file, "_test.go")
	if under("crypto/mlkem/mlkemtest") && !test {
		return "derandomised encapsulation outside a test"
	}
	if strings.HasPrefix(file, "crypto/") {
		return ""
	}
	first, _, _ := strings.Cut(pkg, "/")
	switch {
	case under("crypto") && pkg != "crypto/rand" && !(test && pkg == "crypto/sha256"):
		return "a primitive of the standard library outside crypto/"
	// a list of allowed modules: a crypto library cannot be told by its path
	case strings.Contains(first, ".") && !under("github.com/jimichi-org/jimichi") && !under("golang.org/x/sys"):
		return "a third-party module outside crypto/"
	}
	return ""
}

func TestCryptoLibrariesStayBehindTheProvider(t *testing.T) {
	for _, tc := range []struct {
		file, pkg string
		refused   bool
	}{
		{"link/handshake.go", "crypto/mlkem", true},
		{"link/link_test.go", "crypto/mlkem", true},
		{"noise/noise_test.go", "crypto/mlkem/mlkemtest", true},
		{"cmd/relay/main.go", "crypto/hpke", true},
		{"crypto/c25519/kem.go", "crypto/mlkem/mlkemtest", true},
		{"crypto/c25519/kem.go", "crypto/mlkem", false},
		{"crypto/c25519/kem_vector_test.go", "crypto/mlkem/mlkemtest", false},
		{"link/handshake.go", "crypto/rand", false},
		{"link/handshake.go", "crypto/sha256", true},
		{"scripts/introduce_test.go", "crypto/sha256", false},
		{"link/handshake.go", "filippo.io/mlkem768", true},
		{"noise/noise_test.go", "github.com/cloudflare/circl/kem", true},
		{"link/handshake.go", "golang.org/x/crypto/chacha20poly1305", true},
		{"crypto/c25519/provider.go", "golang.org/x/crypto/chacha20poly1305", false},
		{"cmd/relay/memlock_linux.go", "golang.org/x/sys/unix", false},
		{"link/handshake.go", "github.com/jimichi-org/jimichi/crypto", false},
		{"link/handshake.go", "github.com/jimichi-org/jimichi-kem", true},
	} {
		if got := refusedImport(tc.file, tc.pkg) != ""; got != tc.refused {
			t.Errorf("%s importing %s: refused is %v, want %v", tc.file, tc.pkg, got, tc.refused)
		}
	}

	root := ".."
	files, provider := 0, false
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			// the build ignores these directories too; artifacts is not in the module
			if path != root && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" || name == "artifacts") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		files++
		for _, imp := range f.Imports {
			pkg, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if why := refusedImport(rel, pkg); why != "" {
				t.Errorf("%s imports %s: %s", rel, pkg, why)
			}
			provider = provider || rel == "crypto/c25519/kem.go" && pkg == "crypto/mlkem"
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !provider {
		t.Fatalf("the walk over %d files did not meet the import of the provider itself", files)
	}
}
