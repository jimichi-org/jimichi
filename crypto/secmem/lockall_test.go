package secmem_test

import (
	"errors"
	"go/ast"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/internal/srccheck"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// a policy without lockall starts everywhere, as enroll does on Windows with
// -keymem zero; one with it is refused where no system call answers it
func TestLockProcessOutsideTheMeasure(t *testing.T) {
	for _, p := range []secmem.Policy{secmem.Baseline, secmem.Protected, {Zero: true}} {
		if err := secmem.LockProcess(p); err != nil {
			t.Fatalf("LockProcess(%s) = %v", p, err)
		}
	}
	if runtime.GOOS == "linux" {
		return
	}
	err := secmem.LockProcess(secmem.Policy{Zero: true, LockAll: true})
	if !errors.Is(err, secmem.ErrLockAll) || !strings.Contains(err.Error(), "requires linux") {
		t.Fatalf("LockProcess with lockall off linux = %v", err)
	}
}

// the one call of mlockall in the module takes the three flags and no others:
// without MCL_FUTURE the heap that grows later is not covered, without
// MCL_ONFAULT the reserved address space comes into memory
func TestMlockallTakesTheThreeFlags(t *testing.T) {
	var flags []string
	var flatten func(e ast.Expr)
	flatten = func(e ast.Expr) {
		if b, ok := e.(*ast.BinaryExpr); ok && b.Op == token.OR {
			flatten(b.X)
			flatten(b.Y)
			return
		}
		flags = append(flags, types.ExprString(e))
	}
	calls := 0
	for _, f := range srccheck.Files(t, ".") {
		for _, call := range srccheck.Calls(f, "unix.Mlockall") {
			calls++
			flatten(call.Args[0])
		}
	}
	slices.Sort(flags)
	if want := []string{"unix.MCL_CURRENT", "unix.MCL_FUTURE", "unix.MCL_ONFAULT"}; calls != 1 || !slices.Equal(flags, want) {
		t.Fatalf("%d calls of unix.Mlockall with %q, want one with %q", calls, flags, want)
	}

	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "node_modules" || n != "." && n != ".." && strings.HasPrefix(n, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
			return nil
		}
		text, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		low := strings.ToLower(string(text))
		if (strings.Contains(low, "mlockall(") || strings.Contains(low, "sys_mlockall")) && filepath.Base(file) != "mem_linux.go" {
			t.Errorf("%s calls mlockall past LockProcess", file)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// a key made before mlockall leaves its library copies on pages that can reach
// swap, and nothing of that shows in what a program prints. So the order is
// read from the source: every program sets its policy, locks the process, and
// only then calls what makes a key or takes a password. The packages of cmd
// cannot import srccheck, so the check is here
func TestLockProcessComesBeforeEveryKey(t *testing.T) {
	const lock = "secmem.LockProcess"
	cmd := func(name string) []*ast.File { return srccheck.Files(t, filepath.Join("..", "..", "cmd", name)) }
	relay, client, jimichi := cmd("relay"), cmd("client"), cmd("jimichi")
	locks := 0
	for _, c := range []struct {
		files       []*ast.File
		fn, locking string
		after       []string
	}{
		{relay, "main", lock, []string{"secmem.SwapNotice", "suite.New", "serveNode"}},
		{client, "main", lock, []string{"secmem.SwapNotice", "secmem.New", "suite.New", "chooseLinkKEM", "sel.chain", "client.Dial"}},
		{client, "prelude", lock, []string{"secmem.SwapNotice", "secmem.New", "newProvider", "chooseLinkKEM"}},
		{client, "runPeer", "prelude", []string{"runVaultPeer", "newPeerIdentity"}},
		{jimichi, "keyMemory", lock, []string{"secmem.New"}},
		{jimichi, "protectKeyMemory", "keyMemory", []string{"secmem.SwapNotice"}},
		{jimichi, "protectVaultMemory", "keyMemory", []string{"secmem.SwapNotice"}},
		{jimichi, "runEnroll", "protectKeyMemory", []string{"e.run"}},
		{jimichi, "runVaultInit", "protectVaultMemory", []string{"readPassword", "newPassword", "createVault"}},
		{jimichi, "runVaultShow", "protectVaultMemory", []string{"readPassword", "vault.Open"}},
	} {
		body := srccheck.Func(t, c.files, c.fn).Body
		if n := len(srccheck.Calls(body, c.locking)); n != 1 {
			t.Errorf("%s calls %s %d times, want once", c.fn, c.locking, n)
			continue
		}
		if c.locking == lock {
			locks++
			for _, first := range []string{"secmem.SetPolicy", "secmem.HardenProcess"} {
				if !srccheck.Before(body, first, lock) {
					t.Errorf("%s: %s does not come before %s", c.fn, first, lock)
				}
			}
		}
		for _, then := range c.after {
			if !srccheck.Before(body, c.locking, then) {
				t.Errorf("%s: %s does not come before %s", c.fn, c.locking, then)
			}
		}
	}
	all := 0
	for _, files := range [][]*ast.File{relay, client, jimichi} {
		for _, f := range files {
			all += len(srccheck.Calls(f, lock))
		}
	}
	if all != locks {
		t.Errorf("%d calls of %s in cmd, %d of them checked", all, lock, locks)
	}
}
