package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// unlink on a read-only filesystem answers EROFS even for a name that is not
// there; a container is opened from such a mount, so Clean must pass
func TestCleanOnAReadOnlyMount(t *testing.T) {
	mounts, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		t.Skip(err)
	}
	for line := range bytes.Lines(mounts) {
		fields := strings.Fields(string(line))
		if len(fields) < 2 {
			continue
		}
		path := filepath.Join(fields[1], "jimichi-no-such-container")
		if err := os.Remove(path + tmpSuffix); !errors.Is(err, syscall.EROFS) {
			continue
		}
		if err := Clean(path); err != nil {
			t.Fatalf("Clean under %s with no leftover: %v", fields[1], err)
		}
		return
	}
	t.Skip("no read-only mount to look at")
}
