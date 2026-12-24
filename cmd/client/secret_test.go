package main

import (
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// on a build without runtime/secret the client refuses a policy with the measure
// before any identity or request, naming the experiment and the list to pass
// instead
func TestKeymemSecretWithoutTheExperiment(t *testing.T) {
	if secmem.SecretAvailable() {
		t.Skip("the build has runtime/secret")
	}
	bed := newPeerBed(t, jcrypto.SuiteC25519)
	pr := bed.start(t, "secret", nil, "-harden=false", "-keymem", "zero,secret")
	code := pr.exit(t, 30*time.Second)
	out := pr.out.String()
	if code != 1 || !strings.Contains(out, "GOEXPERIMENT=runtimesecret") || !strings.Contains(out, "-keymem offheap,lock,dontdump,zero") {
		t.Fatalf("exit code %d:\n%s", code, out)
	}
	if strings.Contains(out, "card_hash=") || bed.info.requests.Load() != 0 {
		t.Fatalf("an identity or a request before the check:\n%s", out)
	}
}
