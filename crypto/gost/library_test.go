package gost

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	libraryDir     = "gogost"
	libraryModule  = "github.com/pedroalbanese/gogost"
	libraryRelease = "go.cypherpunks.ru/gogost/v5"
	// sha256 of the sha256sum listing of these files in the signed
	// gogost-5.14.1.tar.zst of the author, see docs/en/CRYPTO.md, "The source
	// of gogost"
	libraryHash = "71b9eddf945f8b1ece5c8b8cd8b7a17b5ad58a8bcf4d2f545d71eeecc0b0b6c1"
	// no requirement: only the library's own tests, left out here, need one
	libraryGoMod = "module " + libraryModule + "\n\ngo 1.20\n"
)

// the listing sha256sum prints for the release, taken from the copy: the
// import path is the one difference allowed between the two. Every file of the
// copy counts, whatever its build constraints, but its go.mod, licence and notice
func libraryListing(root string) (string, error) {
	var lines []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if name == "go.mod" || name == "COPYING" || name == "NOTICE" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// it would be hashed as if it were the path of the copy
		if bytes.Contains(data, []byte(libraryRelease)) {
			return fmt.Errorf("%s names %s", name, libraryRelease)
		}
		data = bytes.ReplaceAll(data, []byte(libraryModule), []byte(libraryRelease))
		lines = append(lines, fmt.Sprintf("%x  %s\n", sha256.Sum256(data), name))
		return nil
	})
	if err != nil {
		return "", err
	}
	slices.SortFunc(lines, func(a, b string) int {
		return strings.Compare(a[2*sha256.Size:], b[2*sha256.Size:])
	})
	return strings.Join(lines, ""), nil
}

func hashOf(listing string) string {
	sum := sha256.Sum256([]byte(listing))
	return hex.EncodeToString(sum[:])
}

func replaces(gomod string) []string {
	var found []string
	for line := range strings.Lines(gomod) {
		if strings.Contains(line, "=>") {
			found = append(found, strings.TrimSpace(line))
		}
	}
	return found
}

// go.mod alone does not say where the build takes gogost from: a vendor
// directory or a go.work wins over it
func builtFromCopy(root string) error {
	cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}\t{{.Dir}}", "./...")
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("go list: %w: %s", err, stderr.Bytes())
	}
	found := false
	for line := range strings.Lines(string(out)) {
		path, dir, _ := strings.Cut(strings.TrimSpace(line), "\t")
		name, ok := strings.CutPrefix(path, libraryModule+"/")
		if !ok {
			continue
		}
		found = true
		got, err := os.Stat(dir)
		if err != nil {
			return err
		}
		want, err := os.Stat(filepath.Join(root, "crypto", "gost", libraryDir, filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		if !os.SameFile(got, want) {
			return fmt.Errorf("%s is built from %s", path, dir)
		}
	}
	if !found {
		return fmt.Errorf("no package of %s is built", libraryModule)
	}
	return nil
}

// the module builds gogost from the copy beside this test, and every file of
// the copy is that of the author's signed release
func TestLibraryIsTheSignedRelease(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	// a second replace, of one version, would win over this one
	want := []string{"replace " + libraryModule + " => ./crypto/gost/" + libraryDir}
	if got := replaces(string(raw)); !slices.Equal(got, want) {
		t.Fatalf("go.mod has the replaces %q, want %q", got, want)
	}
	raw, err = os.ReadFile(filepath.Join(libraryDir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != libraryGoMod {
		t.Fatalf("the go.mod of the copy is %q, want %q", raw, libraryGoMod)
	}
	for _, name := range []string{"COPYING", "NOTICE"} {
		if _, err := os.Stat(filepath.Join(libraryDir, name)); err != nil {
			t.Fatalf("the copy has no %s: %v", name, err)
		}
	}
	if err := builtFromCopy(filepath.Join("..", "..")); err != nil {
		t.Fatal(err)
	}
	listing, err := libraryListing(libraryDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := hashOf(listing); got != libraryHash {
		t.Fatalf("the gogost files hash to %s, want %s; the files:\n%s", got, libraryHash, listing)
	}
}

func TestLibraryHashSeesEveryChange(t *testing.T) {
	mode, slice := filepath.Join("mgm", "mode.go"), filepath.Join("mgm", "slice.go")
	write := func(name string, data []byte) func(string) error {
		return func(root string) error {
			path := filepath.Join(root, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return err
			}
			return os.WriteFile(path, data, 0o600)
		}
	}
	was, err := os.ReadFile(filepath.Join(libraryDir, mode))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		change func(root string) error
		same   bool
	}{
		{"nothing", func(string) error { return nil }, true},
		{"a changed file", write(mode, append(bytes.Clone(was), '\n')), false},
		{"the import path of the release", write(mode, append(bytes.Clone(was), "// "+libraryRelease...)), false},
		{"a file of one system", write(filepath.Join("mgm", "zz_linux.s"), nil), false},
		{"a package under a tag", write(filepath.Join("gost341264", "cipher.go"), []byte("//go:build noisevectors\n\npackage gost341264\n")), false},
		{"a removed file", func(root string) error { return os.Remove(filepath.Join(root, slice)) }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), libraryDir)
			if err := os.CopyFS(root, os.DirFS(libraryDir)); err != nil {
				t.Fatal(err)
			}
			if err := c.change(root); err != nil {
				t.Fatal(err)
			}
			listing, err := libraryListing(root)
			if same := err == nil && hashOf(listing) == libraryHash; same != c.same {
				t.Fatalf("the hash of the release holds is %v, want %v (%v)", same, c.same, err)
			}
		})
	}
}

func TestLibraryBuiltFromElsewhereIsSeen(t *testing.T) {
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOWORK", "")
	for _, c := range []struct {
		name   string
		change func(root string) error
		same   bool
	}{
		{"nothing", func(string) error { return nil }, true},
		{"a vendor directory", func(root string) error {
			cmd := exec.Command("go", "mod", "vendor")
			cmd.Dir = root
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("%w: %s", err, out)
			}
			return nil
		}, false},
		{"a workspace with a replace", func(root string) error {
			if err := os.CopyFS(filepath.Join(root, "other"), os.DirFS(libraryDir)); err != nil {
				return err
			}
			work := "go 1.20\n\nuse .\n\nreplace " + libraryModule + " => ./other\n"
			return os.WriteFile(filepath.Join(root, "go.work"), []byte(work), 0o600)
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.CopyFS(filepath.Join(root, "crypto", "gost", libraryDir), os.DirFS(libraryDir)); err != nil {
				t.Fatal(err)
			}
			for name, text := range map[string]string{
				"go.mod": "module example.test\n\ngo 1.20\n\nrequire " + libraryModule + " v0.0.0\n\nreplace " +
					libraryModule + " => ./crypto/gost/" + libraryDir + "\n",
				"main.go": "package main\n\nimport _ \"" + libraryModule + "/mgm\"\n\nfunc main() {}\n",
			} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.change(root); err != nil {
				t.Fatal(err)
			}
			err := builtFromCopy(root)
			if c.same && err != nil {
				t.Fatal(err)
			}
			if !c.same && (err == nil || !strings.Contains(err.Error(), "is built from")) {
				t.Fatalf("the other source of gogost gives %v", err)
			}
		})
	}
}
