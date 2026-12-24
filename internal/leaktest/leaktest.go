// Package leaktest counts what the code under test must give back: goroutines,
// key buffers and ciphers.
package leaktest

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

const module = "github.com/jimichi-org/jimichi/"

// how long a goroutine that has already done its work gets to leave
const settle = 5 * time.Second

// every goroutine by its number, without the calling one
func running() map[string]string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	out := make(map[string]string)
	for i, g := range strings.Split(string(buf), "\n\n") {
		if i == 0 {
			continue
		}
		id, _, _ := strings.Cut(g, " [")
		out[id] = g
	}
	return out
}

// the goroutines with a frame of this module that are not in before. One that
// sync.WaitGroup.Go has made and nobody has run yet has no such frame, so before
// holds them all
func left(before map[string]string, wait time.Duration) []string {
	for deadline := time.Now().Add(wait); ; time.Sleep(5 * time.Millisecond) {
		var extra []string
		for id, g := range running() {
			if _, ok := before[id]; !ok && strings.Contains(g, module) {
				extra = append(extra, g)
			}
		}
		if len(extra) == 0 || time.Now().After(deadline) {
			return extra
		}
	}
}

// Goroutines fails the test if one started after this call outlives the
// cleanups registered after it, so it is called first
func Goroutines(t testing.TB) {
	t.Helper()
	before := running()
	t.Cleanup(func() {
		if extra := left(before, settle); len(extra) > 0 {
			t.Errorf("%d goroutines left behind:\n\n%s", len(extra), strings.Join(extra, "\n\n"))
		}
	})
}

// Main runs the tests of a package and fails it if any of them left a
// goroutine behind
func Main(m *testing.M) {
	code := m.Run()
	if code == 0 {
		if extra := left(nil, settle); len(extra) > 0 {
			fmt.Fprintf(os.Stderr, "%d goroutines left behind by the tests:\n\n%s\n", len(extra), strings.Join(extra, "\n\n"))
			code = 1
		}
	}
	os.Exit(code)
}
