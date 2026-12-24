package leaktest

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// Locked is what the kernel holds locked for this process in KiB: a witness
// that asks neither the buffers nor the provider
func Locked(t testing.TB) int {
	t.Helper()
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(status)) {
		if rest, ok := strings.CutPrefix(line, "VmLck:"); ok {
			var kib int
			if _, err := fmt.Sscan(rest, &kib); err != nil {
				t.Fatalf("VmLck %q: %v", rest, err)
			}
			return kib
		}
	}
	t.Fatal("no VmLck in /proc/self/status")
	return 0
}
