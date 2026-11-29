package nodeview

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
)

func TestHostProbeFailedRecordsSite(t *testing.T) {
	before, _ := hostProbeSnapshot()
	if _, err := hostProbeFailed("mountinfo", fmt.Errorf("open: %w", syscall.ENOENT)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("error = %v, want ErrUnsupported", err)
	}
	if n, site := hostProbeSnapshot(); n != before+1 || site != fmt.Sprintf("mountinfo:errno=%d", int(syscall.ENOENT)) {
		t.Fatalf("snapshot = %d %q", n-before, site)
	}
	if _, err := hostProbeFailed("topology_changed", nil); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("error = %v, want ErrUnsupported", err)
	}
	if n, site := hostProbeSnapshot(); n != before+2 || site != "topology_changed" {
		t.Fatalf("snapshot = %d %q", n-before, site)
	}
}
