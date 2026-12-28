//go:build linux && !race && !asan && !msan

package memscan

import (
	"errors"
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

// a guard region keeps its mapping listed as writable and cannot be read. The
// scan steps over its page, finds the copies on both sides of it and none of
// the one that was on the page itself, which the guard discarded
func TestCountSkipsGuardPages(t *testing.T) {
	page := os.Getpagesize()
	m, err := unix.Mmap(-1, 0, 3*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(m)
	s := distinctSecret(16)
	for i := range 3 {
		s.Put(m[i*page+100 : i*page+116])
	}
	_, before, err := s.Scan()
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Madvise(m[page:2*page], unix.MADV_GUARD_INSTALL); errors.Is(err, unix.EINVAL) {
		t.Skip("the kernel has no guard regions")
	} else if err != nil {
		t.Fatal(err)
	}
	n, after, err := s.Scan()
	if err != nil {
		t.Fatal(err)
	}
	if n != 2*9 {
		t.Errorf("%d pieces around a guard page, want 2 copies of 9", n)
	}
	if after != before+1 {
		t.Errorf("stepped over %d guard pages, %d before the guard was installed", after, before)
	}
}
