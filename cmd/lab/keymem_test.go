package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

func TestKeymemCLIRejectsUnrelatedExplicitFlags(t *testing.T) {
	base := []string{"-set", "keymem", "-rev", strings.Repeat("a", 40)}
	for _, arg := range []string{"-flows=6", "-hops=3", "-duration=20s", "-send=200ms", "-bins=100ms", "-mark-replay=", "-nodes=5", "-rogue=2", "-samples=100000", "-missing=1", "-leftout=0", "-withhold=0", "-train=5", "-corridor=0.2", "-claims=1", "-base=0.001", "positional"} {
		t.Run(arg, func(t *testing.T) {
			var out, err bytes.Buffer
			args := append(append([]string{}, base...), arg)
			if code := command(args, &out, &err); code != 2 {
				t.Fatalf("exit %d", code)
			}
		})
	}
}

func TestKeymemCLIInvalidConfig(t *testing.T) {
	for _, args := range [][]string{{"-set", "keymem"}, {"-set", "keymem", "-rev", strings.Repeat("A", 40)}, {"-set", "keymem", "-rev", strings.Repeat("a", 40), "-repeats=0"}, {"-set", "keymem", "-rev", strings.Repeat("a", 40), "-repeats=101"}, {"-set", "keymem", "-rev", strings.Repeat("a", 40), "-suite=other"}, {"-set", "keymem", "-rev", strings.Repeat("a", 40), "-target=other"}, {"-set", "keymem", "-unknown"}} {
		var out, err bytes.Buffer
		if code := command(args, &out, &err); code != 2 {
			t.Fatalf("exit %d", code)
		}
	}
}

// this build has no runtime/secret or no Linux, so the series is refused as a
// whole, with every planned trial in the report and none evaluated
func TestKeymemE2ETargetIsDispatched(t *testing.T) {
	if secmem.SecretAvailable() {
		t.Skip("this build would run the series")
	}
	out, stdout, stderr := t.TempDir(), bytes.Buffer{}, bytes.Buffer{}
	if code := command([]string{"-set", "keymem", "-target", "e2e", "-repeats", "1", "-rev", strings.Repeat("a", 40), "-out", out}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d", code)
	}
	b, err := os.ReadFile(filepath.Join(strings.TrimSpace(stdout.String()), "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Schema             string
		Planned, Evaluated int
		LoadBefore         *string `json:"loadavg_before"`
		LoadAfter          *string `json:"loadavg_after"`
	}
	if err := json.Unmarshal(b, &m); err != nil || m.Schema != "keymem-e2e-v1" || m.Planned != 16 || m.Evaluated != 0 {
		t.Fatalf("%+v, %v", m, err)
	}
	if m.LoadBefore == nil || m.LoadAfter == nil || runtime.GOOS == "linux" && (*m.LoadBefore == "" || *m.LoadAfter == "") {
		t.Fatalf("load %v, %v", m.LoadBefore, m.LoadAfter)
	}
}

func TestKeymemHelpStatesFixedMatrix(t *testing.T) {
	var out, err bytes.Buffer
	if code := command([]string{"-set", "keymem", "-help"}, &out, &err); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(err.String(), "both policies and every endpoint fixed") {
		t.Fatal("missing fixed matrix")
	}
}
