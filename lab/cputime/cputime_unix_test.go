//go:build unix

package cputime

import (
	"syscall"
	"testing"
)

// user 1 s 500000 us, system 2 s 1 us: 1.5e9 + 2.000001e9 = 3500001000 ns
func TestTimevalSumKnownAnswer(t *testing.T) {
	user := syscall.Timeval{Sec: 1, Usec: 500000}
	system := syscall.Timeval{Sec: 2, Usec: 1}
	if got := timevalSum(user, system); got != 3500001000 {
		t.Fatalf("timevalSum = %d ns, want 3500001000", got)
	}
}
