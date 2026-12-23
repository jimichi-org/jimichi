package lab

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
)

const modulePath = "github.com/jimichi-org/jimichi/"

// what is wrong with the KEM choices of one file, and how many it makes
func kemChoices(f *ast.File) (choices int, bad []string) {
	imported := map[string]string{}
	for _, i := range f.Imports {
		full, _ := strconv.Unquote(i.Path.Value)
		if name, ok := strings.CutPrefix(full, modulePath); ok {
			local := path.Base(name)
			if i.Name != nil {
				local = i.Name.Name
			}
			imported[local] = name
		}
	}
	selected := func(e ast.Expr) string {
		s, ok := e.(*ast.SelectorExpr)
		if !ok {
			return ""
		}
		x, ok := s.X.(*ast.Ident)
		if !ok || imported[x.Name] == "" {
			return ""
		}
		return imported[x.Name] + "." + s.Sel.Name
	}
	field := map[string]string{"client.Config": "LinkKEM", "relay.Config": "LinkKEM", "link.AcceptConfig": "KEM", "link.DialConfig": "KEM"}
	classical := func(e ast.Expr) bool {
		if id, ok := e.(*ast.Ident); ok {
			return id.Name == "LinkKEM" || id.Name == "linkKEM"
		}
		return selected(e) == "link.KEMNone" || selected(e) == "lab.LinkKEM"
	}
	// the names classical takes on trust are held to their values here
	named := func(e ast.Expr, value ast.Expr) {
		id, ok := e.(*ast.Ident)
		if ok && (id.Name == "LinkKEM" || id.Name == "linkKEM") && !classical(value) {
			bad = append(bad, id.Name+" is not the classical link")
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			want, ok := field[selected(n.Type)]
			if !ok {
				return true
			}
			choices++
			set := false
			for _, e := range n.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == want {
						set = classical(kv.Value)
					}
				}
			}
			if !set {
				bad = append(bad, selected(n.Type)+" without the classical link")
			}
		case *ast.ValueSpec:
			if _, ok := field[selected(n.Type)]; ok && len(n.Values) == 0 {
				bad = append(bad, "a zero "+selected(n.Type))
			}
			for i, id := range n.Names {
				var value ast.Expr
				if i < len(n.Values) {
					value = n.Values[i]
				}
				named(id, value)
			}
		case *ast.AssignStmt:
			for i, e := range n.Lhs {
				if len(n.Lhs) == len(n.Rhs) {
					named(e, n.Rhs[i])
				}
			}
		case *ast.CallExpr:
			switch name := selected(n.Fun); name {
			case "link.Dial", "link.DialPeer", "link.Accept":
				bad = append(bad, name+", which takes the KEM of the suite")
			}
			if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "new" && len(n.Args) == 1 {
				if _, ok := field[selected(n.Args[0])]; ok {
					bad = append(bad, "a zero "+selected(n.Args[0]))
				}
			}
		}
		return true
	})
	return choices, bad
}

// rows of the harness are comparable with the recorded series only over the
// classical link, so nothing here, tests and the files of other systems
// included, may leave the KEM to its default
func TestHarnessNamesItsLinkKEM(t *testing.T) {
	total := 0
	for _, root := range []string{".", "../cmd/lab"} {
		err := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(name, ".go") {
				return err
			}
			f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			n, bad := kemChoices(f)
			total += n
			for _, b := range bad {
				t.Errorf("%s: %s", name, b)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if total < 12 {
		t.Fatalf("%d configurations found: the walk misses the harness", total)
	}
}

func TestKEMChoicesFindsAMissingChoice(t *testing.T) {
	const head = "package x\nimport (\"" + modulePath + "client\"; \"" + modulePath + "link\"; r \"" + modulePath + "relay\")\n"
	for src, want := range map[string]int{
		"var a = client.Config{LinkKEM: LinkKEM}":         0,
		"var a = r.Config{LinkKEM: link.KEMNone}":         0,
		"var a = link.AcceptConfig{KEM: linkKEM}":         0,
		"var a = client.Config{}":                         1,
		"var a = client.Config{LinkKEM: link.KEMDefault}": 1,
		"var a = &r.Config{Addr: \"\"}":                   1,
		"var a = link.DialConfig{Anonymous: true}":        1,
		"var a r.Config":                                  1,
		"var a = new(client.Config)":                      1,
		"var a, b = link.Dial(nil, nil, nil, nil)":        1,
		"var a = other.Config{}":                          0,
		"const linkKEM = link.KEMNone":                    0,
		"const linkKEM = link.KEMDefault":                 1,
		"const LinkKEM = link.KEMMLKEM1024":               1,
		"var linkKEM link.KEM":                            1,
		"func f() { linkKEM := link.KEMDefault }":         1,
	} {
		f, err := parser.ParseFile(token.NewFileSet(), "x.go", head+src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if _, bad := kemChoices(f); len(bad) != want {
			t.Errorf("%s: %q, want %d", src, bad, want)
		}
	}
}

// the taps skip a handshake by this size, so it goes with the KEM the nodes and
// clients of a run are given
func TestHarnessSkipsAClassicalHandshake(t *testing.T) {
	for _, name := range []string{"c25519", "gost"} {
		s, err := suite.Parse(name)
		if err != nil {
			t.Fatal(err)
		}
		p, err := suite.New(s)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := link.HandshakeSize(p, LinkKEM); err != nil || n != 528 {
			t.Errorf("%s: a handshake of %d bytes, %v; want the 528 of the recorded series", name, n, err)
		}
	}
}
