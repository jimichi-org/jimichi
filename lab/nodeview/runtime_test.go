package nodeview

import (
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

func TestSupportedRuntime(t *testing.T) {
	for v, want := range map[string]bool{
		"go1.27.4": true, "go1.27.4-X:runtimesecret": true,
		"go1.27.3": false, "go1.27.4-X:other": false, "go1.27.4-X:runtimesecret,foo": false, "": false,
	} {
		if supportedRuntime(v) != want {
			t.Fatalf("supportedRuntime(%q) = %v", v, !want)
		}
	}
}

// the manifest names the measures in force: all only where the build erases
// under Secret, the four measures before it otherwise
func TestProtectionLabel(t *testing.T) {
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	want := "offheap,lock,dontdump,zero"
	if secmem.SecretAvailable() {
		want = "all"
	}
	if got := protectionLabel(); got != want {
		t.Fatalf("protection %q, want %q", got, want)
	}
}
