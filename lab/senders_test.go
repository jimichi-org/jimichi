package lab

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func isSend(name string) bool { return name == "Send" || name == "SendCover" }

// the places outside lab and cmd/lab that name a method which hands a payload
// on, whatever builds their file
func senders(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	outsideLab(t, root, parser.SkipObjectResolution, func(rel string, f *ast.File) {
		if strings.HasSuffix(rel, "_test.go") {
			return
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && isSend(sel.Sel.Name) {
				out = append(out, rel+" "+sel.Sel.Name)
			}
			return true
		})
	})
	return out
}

// the client of the system gives a circuit nothing but the requests of the
// conversation, which seals every message: its own code hands messages to the
// conversation alone, and an echo client lives in the lab. The names are
// counted over every file, since the image of the client is built with an
// experiment this test may run without, and the receivers are read from the
// types, since a circuit has a Send as well
func TestOnlyTheConversationSends(t *testing.T) {
	root := moduleRoot(t)
	want := []string{"client/client.go SendCover", "cmd/client/peer.go Send", "cmd/client/peer.go Send", "conversation/tick.go Send"}
	if got := slices.Sorted(slices.Values(senders(t, root))); !slices.Equal(got, want) {
		t.Errorf("senders %q, want %q", got, want)
	}

	receivers := map[string]string{
		"client/client.go SendCover": "*client.Client",
		"cmd/client/peer.go Send":    "*conversation.Conversation",
		"conversation/tick.go Send":  "conversation.Circuit",
	}
	got := sendReceivers(t, root)
	if !maps.Equal(got, receivers) {
		t.Errorf("senders and their receivers %q, want %q", got, receivers)
	}
}

// the type each call of Send is made on, over the packages of the three
// binaries as their linux images build them
func sendReceivers(t *testing.T, root string) map[string]string {
	t.Helper()
	cmd := exec.Command("go", "list", "-export", "-deps", "-json=ImportPath,Dir,GoFiles,Export", "./cmd/client", "./cmd/relay", "./cmd/jimichi")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, stderr.String())
	}
	type listed struct {
		ImportPath, Dir, Export string
		GoFiles                 []string
	}
	var own []listed
	exports := map[string]string{}
	for dec := json.NewDecoder(bytes.NewReader(raw)); ; {
		var p listed
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		exports[p.ImportPath] = p.Export
		if strings.HasPrefix(p.ImportPath, module+"/") {
			own = append(own, p)
		}
	}

	out := map[string]string{}
	fset := token.NewFileSet()
	conf := types.Config{
		Importer: importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) { return os.Open(exports[path]) }),
		Sizes:    types.SizesFor("gc", "amd64"),
	}
	for _, p := range own {
		files := make([]*ast.File, len(p.GoFiles))
		for i, name := range p.GoFiles {
			if files[i], err = parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, parser.SkipObjectResolution); err != nil {
				t.Fatal(err)
			}
		}
		info := types.Info{Selections: map[*ast.SelectorExpr]*types.Selection{}}
		if _, err := conf.Check(p.ImportPath, fset, files, &info); err != nil {
			t.Fatal(err)
		}
		for sel, s := range info.Selections {
			if !isSend(sel.Sel.Name) {
				continue
			}
			at, err := filepath.Rel(root, fset.Position(sel.Pos()).Filename)
			if err != nil {
				t.Fatal(err)
			}
			at = filepath.ToSlash(at) + " " + sel.Sel.Name
			recv := types.TypeString(s.Recv(), func(p *types.Package) string { return p.Name() })
			if before, ok := out[at]; ok && before != recv {
				recv = before + " and " + recv
			}
			out[at] = recv
		}
	}
	return out
}

// a file that no build of this test compiles counts, one of the lab or a test
// does not
func TestSendersReadsFilesOfEveryBuild(t *testing.T) {
	root := t.TempDir()
	const call = "func f(c interface{ Send([]byte) error }) { _ = c.Send(nil) }\n"
	for name, text := range map[string]string{
		"cmd/client/echo.go":      "//go:build goexperiment.runtimesecret\n\npackage main\n\n" + call,
		"cmd/client/value.go":     "package main\n\nfunc g(c interface{ SendCover() }) { h := c.SendCover; h() }\n",
		"cmd/client/main_test.go": "package main\n\n" + call,
		"cmd/lab/main.go":         "package main\n\n" + call,
		"lab/lab.go":              "package lab\n\n" + call,
	} {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := slices.Sorted(slices.Values(senders(t, root))); !slices.Equal(got, []string{"cmd/client/echo.go Send", "cmd/client/value.go SendCover"}) {
		t.Fatalf("senders %q", got)
	}
}
