package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// on a build without runtime/secret, vault refuses a policy with the measure
// before any stretch and enroll before the CA key, naming the experiment and
// the list to pass instead; without the measure enroll says it is off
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
	if err == nil || !strings.Contains(err.Error(), "GOEXPERIMENT=runtimesecret") || !strings.HasSuffix(err.Error(), "pass -keymem zero") || out != "" || stretches.Load() != 0 {
		t.Fatalf("init with secret: %v, %q after %d stretches", err, out, stretches.Load())
	}
	noVault(t, path)

	var log bytes.Buffer
	if err := protectKeyMemory("zero,secret", false, &log); !errors.Is(err, secmem.ErrNoSecret) || log.Len() != 0 {
		t.Fatalf("enroll with secret: %v, %q", err, log.String())
	}
	if err := protectKeyMemory("zero", false, &log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "keymem=zero secret=off\n") {
		t.Fatalf("enroll says %q", log.String())
	}
}

// where the build can erase, enroll takes the measure and says it is on
func TestEnrollSaysSecretIsOn(t *testing.T) {
	if !secmem.SecretAvailable() {
		t.Skip("the build has no runtime/secret")
	}
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	var log bytes.Buffer
	if err := protectKeyMemory("zero,secret", false, &log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "keymem=zero,secret secret=on\n") {
		t.Fatalf("enroll says %q", log.String())
	}
}
