package main

import (
	"bytes"
	"strings"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// on a build without runtime/secret, vault refuses a policy with the measure
// before any stretch, naming the experiment and the list to pass instead;
// enroll, which stretches nothing, takes it and says the measure is n/a
func TestKeymemSecretWithoutTheExperiment(t *testing.T) {
	if secmem.SecretAvailable() {
		t.Skip("the build has runtime/secret")
	}
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	stretches := useCheap(t)
	s := jcrypto.SuiteC25519
	contact := newContact(t, s, addrOf("relay-5"))
	path := vaultAt(t)
	args := []string{"init", "-suite", s.String(), "-mailbox", addrOf("relay-5"), "-contact", contact.card.String(), "-keymem", "zero,secret", "-harden=false", path}
	out, _, err := vaultCmd("", args)
	if err == nil || !strings.Contains(err.Error(), "GOEXPERIMENT=runtimesecret") || !strings.Contains(err.Error(), "-keymem offheap,lock,dontdump,zero") || out != "" || stretches.Load() != 0 {
		t.Fatalf("init with secret: %v, %q after %d stretches", err, out, stretches.Load())
	}
	noVault(t, path)

	var log bytes.Buffer
	if err := protectKeyMemory("zero,secret", false, &log); err != nil {
		t.Fatalf("enroll refused secret: %v", err)
	}
	if !strings.Contains(log.String(), "keymem=zero,secret secret=n/a\n") {
		t.Fatalf("enroll says %q", log.String())
	}
}
