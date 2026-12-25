package lab

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
)

const modulePath = "github.com/jimichi-org/jimichi/"

const otherCard = "an identity without the classical end-to-end handshake"

// the denial of a transcript is no measurement and is shown for either handshake
var runsBothHandshakes = map[string]bool{"scenario/deny.go": true, "scenario/outside_test.go": true}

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
	// a KEM by its name, or the one of the run, where the zero value is the
	// classical link
	chosen := func(e ast.Expr) bool {
		switch e := e.(type) {
		case *ast.Ident:
			return e.Name == "linkKEM"
		case *ast.CallExpr:
			if id, ok := e.Fun.(*ast.Ident); ok {
				return id.Name == "linkKEM"
			}
			s, ok := e.Fun.(*ast.SelectorExpr)
			return ok && s.Sel.Name == "KEM" && len(e.Args) == 0
		}
		return selected(e) == "link.KEMNone" || selected(e) == "link.KEMMLKEM1024"
	}
	classicalCard := func(e ast.Expr) bool {
		if id, ok := e.(*ast.Ident); ok {
			return id.Name == "E2EKEM" || id.Name == "e2eKEM"
		}
		return selected(e) == "e2e.KEMNone" || selected(e) == "lab.E2EKEM"
	}
	// the names both take on trust are held to their values here
	named := func(e ast.Expr, value ast.Expr) {
		id, ok := e.(*ast.Ident)
		if ok && (id.Name == "E2EKEM" || id.Name == "e2eKEM") && !classicalCard(value) {
			bad = append(bad, id.Name+" is not the classical end-to-end handshake")
		}
		if ok && id.Name == "linkKEM" && !chosen(value) {
			bad = append(bad, id.Name+" may be the KEM of the suite")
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
						set = chosen(kv.Value)
					}
				}
			}
			if !set {
				bad = append(bad, selected(n.Type)+" without a KEM of its own")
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
			if selected(n.Fun) == "e2e.NewIdentity" && len(n.Args) > 1 && !classicalCard(n.Args[1]) {
				bad = append(bad, otherCard)
			}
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

// rows are comparable only over one link, so nothing here, tests and the files
// of other systems included, may leave the KEM to the default of link, which is
// the one of the suite: a run has it from Config.KEM, a node from its timing,
// and the rest name it. The end-to-end handshake of a contact is the classical
// one of the recorded series, whatever the link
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
				if b == otherCard && runsBothHandshakes[filepath.ToSlash(name)] {
					continue
				}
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
	const head = "package x\nimport (\"" + modulePath + "client\"; \"" + modulePath + "link\"; \"" + modulePath + "e2e\"; r \"" + modulePath + "relay\")\n"
	for src, want := range map[string]int{
		"var a = client.Config{LinkKEM: cfg.KEM()}":        0,
		"var a = client.Config{LinkKEM: linkKEM(x)}":       0,
		"var a = client.Config{LinkKEM: cfg.LinkKEM}":      1,
		"var a = client.Config{LinkKEM: LinkKEM}":          1,
		"var a = r.Config{LinkKEM: link.KEMNone}":          0,
		"var a = link.AcceptConfig{KEM: linkKEM}":          0,
		"var a = client.Config{}":                          1,
		"var a = client.Config{LinkKEM: link.KEMDefault}":  1,
		"var a = &r.Config{Addr: \"\"}":                    1,
		"var a = link.DialConfig{Anonymous: true}":         1,
		"var a r.Config":                                   1,
		"var a = new(client.Config)":                       1,
		"var a, b = link.Dial(nil, nil, nil, nil)":         1,
		"var a = other.Config{}":                           0,
		"const linkKEM = link.KEMNone":                     0,
		"const linkKEM = link.KEMDefault":                  1,
		"const linkKEM = link.KEMMLKEM1024":                0,
		"var a = client.Config{LinkKEM: kem}":              1,
		"var linkKEM link.KEM":                             1,
		"func f() { linkKEM := link.KEMDefault }":          1,
		"var a, b = e2e.NewIdentity(p, E2EKEM, m, q)":      0,
		"var a, b = e2e.NewIdentity(p, e2e.KEMNone, m, q)": 0,
		"var a, b = e2e.NewIdentity(p, kem, m, q)":         1,
		"const e2eKEM = e2e.KEMNone":                       0,
		"const E2EKEM = e2e.KEMMLKEM1024":                  1,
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

// the taps skip a handshake by this size, 4 * 528 bytes over any link. The runs
// without a choice stay on the classical link of the recorded series, whose
// handshake was one of 528; the frames behind it are the same
func TestHarnessSkipsTheHandshakeOfItsKEM(t *testing.T) {
	for _, c := range []struct {
		suite jcrypto.Suite
		cfg   Config
		kem   link.KEM
	}{
		{jcrypto.SuiteC25519, Config{}, link.KEMNone},
		{jcrypto.SuiteGOST, Config{}, link.KEMNone},
		{jcrypto.SuiteC25519, Config{LinkKEM: link.KEMNone}, link.KEMNone},
		{jcrypto.SuiteC25519, Config{LinkKEM: link.KEMMLKEM1024}, link.KEMMLKEM1024},
	} {
		p, err := suite.New(c.suite)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := link.HandshakeSize(p, c.cfg.KEM()); err != nil || n != 2112 || c.cfg.KEM() != c.kem {
			t.Errorf("%v over %v: a handshake of %d bytes, %v; want 2112 over %v", c.suite, c.cfg.KEM(), n, err, c.kem)
		}
	}
}

func TestConfigRefusesAKEMItCannotRun(t *testing.T) {
	for name, cfg := range map[string]Config{
		"gost":    {Suite: jcrypto.SuiteGOST, LinkKEM: link.KEMMLKEM1024},
		"unknown": {LinkKEM: link.KEM(9)},
		"mark":    {LinkKEM: link.KEMMLKEM1024, Mark: &MarkConfig{}},
	} {
		if err := Validate(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := Validate(Config{Suite: jcrypto.SuiteGOST, LinkKEM: link.KEMMLKEM1024}); !errors.Is(err, jcrypto.ErrNoKEM) {
		t.Errorf("gost: %v, want ErrNoKEM", err)
	}
	for _, cfg := range []Config{{}, {Suite: jcrypto.SuiteGOST}, {LinkKEM: link.KEMMLKEM1024}} {
		if err := Validate(cfg); err != nil {
			t.Errorf("%+v: %v", cfg, err)
		}
	}
}

// one flow sending at once without cover: a tap sees the setup and one frame a
// message forward, one frame an echo back, on the first link and on the last.
// Skipping 528 of the 2112 bytes of a handshake would add (2112 - 528) / 528 = 3
// frames to each trace
func TestTapsSkipTheHandshakeOfEitherKEM(t *testing.T) {
	for _, kem := range []link.KEM{link.KEMNone, link.KEMMLKEM1024} {
		run, err := Execute(Config{Hops: 2, Flows: 1, Duration: 200 * time.Millisecond, SendEvery: 10 * time.Millisecond, LinkKEM: kem, Seed: 5})
		if err != nil {
			t.Fatalf("%v: %v", kem, err)
		}
		n := run.Sent
		if n == 0 || run.Unanswered != 0 || run.RelayBroken != 0 {
			t.Fatalf("%v: %d sent, %d unanswered, %d broken", kem, n, run.Unanswered, run.RelayBroken)
		}
		if a, b, c, d := run.Entry[0].Len(), run.EntryBack[0].Len(), run.Exit[0].Len(), run.ExitBack[0].Len(); a != n+1 || b != n || c != n+1 || d != n {
			t.Errorf("%v: %d and %d frames on the entry link, %d and %d on the last, want %d and %d", kem, a, b, c, d, n+1, n)
		}
		if first := run.Exit[0].Events()[0]; first >= run.Origin {
			t.Errorf("%v: the window opened at %v, before the setup at %v", kem, run.Origin, first)
		}
	}
}

func TestNodeOverAnotherKEMServesNoCircuit(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ node, client link.KEM }{{link.KEMNone, link.KEMMLKEM1024}, {link.KEMMLKEM1024, link.KEMNone}} {
		n, err := StartNode(p, 0, c.node)
		if err != nil {
			t.Fatal(err)
		}
		exit := n.Client()
		if _, err := Execute(Config{Hops: 1, Flows: 1, Duration: 50 * time.Millisecond, Exit: &exit, LinkKEM: c.client}); !errors.Is(err, ErrFlowSetup) {
			t.Errorf("a node over %v and a client over %v: %v, want a failed setup", c.node, c.client, err)
		}
		if d := n.Counters().Delivered; d != 0 {
			t.Errorf("a node over %v delivered %d cells", c.node, d)
		}
		n.Stop()
	}
}
