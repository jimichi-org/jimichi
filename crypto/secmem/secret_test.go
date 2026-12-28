package secmem_test

import (
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// a test of activation, not of erasure: secret_linux_test.go shows the bytes
// go; the pair (build can erase, policy asks) gives true only when both hold
func TestSecretActivates(t *testing.T) {
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	built := secmem.SecretAvailable()
	onPlatform := runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	if built && !onPlatform {
		t.Fatal("SecretAvailable off linux/amd64 and linux/arm64")
	}
	for _, p := range []secmem.Policy{secmem.Protected, {OffHeap: true, Lock: true, DontDump: true, Zero: true}, {Secret: true}, secmem.Baseline} {
		if err := secmem.SetPolicy(p); err != nil {
			t.Fatal(err)
		}
		calls := 0
		var inside bool
		secmem.Secret(func() {
			calls++
			inside = secmem.SecretActive()
		})
		if calls != 1 {
			t.Fatalf("under %v f ran %d times", p, calls)
		}
		if want := built && p.Secret; inside != want {
			t.Fatalf("under %v SecretActive inside = %v, want %v", p, inside, want)
		}
		if secmem.SecretActive() {
			t.Fatalf("under %v SecretActive after Secret returned", p)
		}
		if secmem.Effective(p).Secret != (built && p.Secret) {
			t.Fatalf("Effective(%v).Secret = %v", p, secmem.Effective(p).Secret)
		}

		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("under %v the panic of f was lost", p)
				}
				if secmem.SecretActive() {
					t.Fatalf("under %v a panic left the goroutine under Secret", p)
				}
			}()
			secmem.Secret(func() { panic("f") })
		}()
	}
}

// SecretUnder goes by the policy it is given and not by the one in force, and
// inside another Secret it calls f all the same
func TestSecretUnderTakesThePolicyGiven(t *testing.T) {
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	built := secmem.SecretAvailable()
	for _, tc := range []struct{ force, given secmem.Policy }{
		{secmem.Baseline, secmem.Protected},
		{secmem.Protected, secmem.Baseline},
	} {
		if err := secmem.SetPolicy(tc.force); err != nil {
			t.Fatal(err)
		}
		calls := 0
		secmem.SecretUnder(tc.given, func() {
			calls++
			if got, want := secmem.SecretActive(), built && tc.given.Secret; got != want {
				t.Errorf("given %v under %v: SecretActive %v, want %v", tc.given, tc.force, got, want)
			}
			active := secmem.SecretActive()
			secmem.SecretUnder(secmem.Protected, func() { calls++ })
			if secmem.SecretActive() != active {
				t.Error("a nested call changed the mode of the outer one")
			}
		})
		if calls != 2 || secmem.SecretActive() {
			t.Fatalf("given %v: %d calls, active after it: %v", tc.given, calls, secmem.SecretActive())
		}
	}
}

// where the build cannot erase, the refusal names the policy without secret and
// with every other measure: lockall does not depend on the experiment
func TestRequireSecretKeepsTheOtherMeasures(t *testing.T) {
	for asked, instead := range map[string]string{
		"all,lockall": "offheap,lock,dontdump,zero,lockall",
		"all":         "offheap,lock,dontdump,zero",
		"zero,secret": "zero",
		"secret":      "none",
	} {
		p, err := secmem.ParsePolicy(asked)
		if err != nil {
			t.Fatal(err)
		}
		err = secmem.RequireSecret(p)
		if secmem.SecretAvailable() {
			if err != nil {
				t.Errorf("%s refused on a build that can erase: %v", asked, err)
			}
			continue
		}
		if !errors.Is(err, secmem.ErrNoSecret) || !strings.HasSuffix(err.Error(), " pass -keymem "+instead) {
			t.Errorf("%s: %v, want the list %s", asked, err, instead)
		}
		if p, err = secmem.ParsePolicy(instead); err != nil || secmem.RequireSecret(p) != nil {
			t.Errorf("the list %s is refused as well: %v", instead, err)
		}
	}
}

// runtime/secret is experimental: one package wraps it, so a change of the
// experiment touches one place
func TestOnlySecmemImportsRuntimeSecret(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no module root at %s", root)
	}
	own := filepath.Join(root, "crypto", "secmem")
	fset := token.NewFileSet()
	found := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "artifacts") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			name, _ := strconv.Unquote(imp.Path.Value)
			if name != "runtime/secret" {
				continue
			}
			if filepath.Dir(path) != own {
				t.Errorf("%s imports runtime/secret", path)
			}
			found++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found == 0 {
		t.Fatal("crypto/secmem does not import runtime/secret")
	}
}
