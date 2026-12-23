//go:build linux && !race && !asan && !msan

package memscan

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// a mapping past the end of its file is listed as writable and cannot be read
func TestCountRefusesUnreadableMemory(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "empty"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := unix.Mmap(int(f.Fd()), 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(m)
	if n, err := NewSecret(16).Count(); err == nil {
		t.Fatalf("%d pieces and no error with a page that cannot be read", n)
	}
}
