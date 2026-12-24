package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

const asBounded = "JIMICHI_TEST_LOCKALL_REFUSED"

// under -keymem all,lockall vault takes no password and enroll makes no CA key
// where the process cannot be locked: linux refuses by the limit, 8 MiB here,
// another system has no such call. The limit cannot be raised again, so linux
// runs the check in a process of its own
func TestLockallRefusedBeforeAnySecret(t *testing.T) {
	want := "lockall: requires linux; pass -keymem without it"
	if runtime.GOOS == "linux" {
		want = "lockall: RLIMIT_MEMLOCK is 8388608 bytes, need unlimited; "
		if os.Getenv(asBounded) == "" {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, "sh", "-c", `ulimit -l 8192 && exec "$0" -test.run='^TestLockallRefusedBeforeAnySecret$' -test.v`, os.Args[0])
			cmd.Env = append(os.Environ(), asBounded+"=1")
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "--- PASS: TestLockallRefusedBeforeAnySecret") {
				t.Fatalf("%v:\n%s", err, out)
			}
			return
		}
	}
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	stretches := useCheap(t)
	s := jcrypto.SuiteC25519
	contact := newContact(t, s, addrOf("relay-5"))
	path := vaultAt(t)
	out, _, err := vaultCmd("", []string{"init", "-suite", s.String(), "-mailbox", addrOf("relay-5"), "-contact", contact.card.String(), "-keymem", "all,lockall", "-harden=false", path})
	if err == nil || !strings.HasPrefix(err.Error(), want) || out != "" || stretches.Load() != 0 {
		t.Fatalf("vault init: %v, %q after %d stretches, want %q before any", err, out, stretches.Load(), want)
	}
	noVault(t, path)
	if err := protectKeyMemory("all,lockall", false, io.Discard); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("enroll: %v, want %q", err, want)
	}
}
