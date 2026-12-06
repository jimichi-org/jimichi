//go:build linux && amd64

package keymem

import (
	"bytes"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

func protectionOf(policy string, secret, runtime bool) Protection {
	p := Protection{RequestedPolicy: policy, EffectivePolicy: policy, MemlockSoft: 1 << 20, MemlockHard: 1 << 20}
	if policy == "all" {
		p.Offheap, p.Lock, p.Dontdump, p.Zero = true, true, true, true
		p.ProtectedAllocationsLocked = pointer(true)
	}
	p.Secret, p.RuntimeSecret = secret, runtime
	return p
}

// all is the five measures: a label all with secret off, or with secret on a
// build without runtime/secret, is refused; none takes no measure
func TestValidProtectionNamesTheMeasuresInForce(t *testing.T) {
	if !validProtection(protectionOf("all", true, true), "all", true) {
		t.Fatal("all with the five measures refused")
	}
	if validProtection(protectionOf("all", false, false), "all", true) || validProtection(protectionOf("all", true, false), "all", true) {
		t.Fatal("all without secret in force accepted")
	}
	if !validProtection(protectionOf("none", false, true), "none", true) || validProtection(protectionOf("none", true, true), "none", true) {
		t.Fatal("none misjudged")
	}
}

// the child of either target takes all only where the build has
// runtime/secret, and runs nothing under another meaning of it
func TestChildPolicyRefusesAllWithoutSecret(t *testing.T) {
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	_, class := childPolicy("all")
	if want := ""; !secmem.SecretAvailable() {
		if class != "protection_unavailable" {
			t.Fatalf("all without runtime/secret: %q", class)
		}
	} else if class != want {
		t.Fatalf("all with runtime/secret: %q", class)
	}
	if p, class := childPolicy("none"); class != "" || p != secmem.Baseline {
		t.Fatalf("none: %v, %q", p, class)
	}
	if _, class := childPolicy("everything"); class != "protocol_invalid" {
		t.Fatalf("an unknown policy: %q", class)
	}
}

// the status of a child built with runtime/secret names the runtime with the
// suffix, and the controller takes it
func TestStatusTakesTheSecretRuntime(t *testing.T) {
	c := ipcTestConfig()
	data := statusTestData(c)
	body := ipcJSON(t, statusEnvelope{Version: 1, Nonce: &c.Nonce, Seq: 1, Type: "configured", Data: ipcJSON(t, data[0])})
	raw := ipcRawFrame(bytes.Replace(body, []byte(`"runtime":"go1.27.4"`), []byte(`"runtime":"go1.27.4-X:runtimesecret"`), 1))
	if out := readTestStatuses(raw, c); out.Independent || out.Configured == nil {
		t.Fatalf("the suffixed runtime was refused: %+v", out)
	}
}
