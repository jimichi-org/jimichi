package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// on a build without runtime/secret, both modes of the client refuse a policy
// with the measure before any identity or request, naming the experiment and
// the list to pass instead
func TestKeymemSecretWithoutTheExperiment(t *testing.T) {
	if secmem.SecretAvailable() {
		t.Skip("the build has runtime/secret")
	}
	want := func(out string) bool {
		return strings.Contains(out, "GOEXPERIMENT=runtimesecret") && strings.Contains(out, "-keymem offheap,lock,dontdump,zero")
	}

	bed := newPeerBed(t, jcrypto.SuiteC25519)
	pr := bed.start(t, "secret", nil, "-harden=false", "-keymem", "zero,secret")
	code := pr.exit(t, 30*time.Second)
	out := pr.out.String()
	if code != 1 || !want(out) {
		t.Fatalf("peer: exit code %d:\n%s", code, out)
	}
	if strings.Contains(out, "card_hash=") || bed.info.requests.Load() != 0 {
		t.Fatalf("peer: an identity or a request before the check:\n%s", out)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "-nodes", "127.0.0.1:1", "-harden=false", "-keymem", "zero,secret")
	cmd.Env = append(os.Environ(), asClient+"=1")
	raw, _ := cmd.CombinedOutput()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || !want(string(raw)) {
		t.Fatalf("client: %v:\n%s", cmd.ProcessState, raw)
	}
}
