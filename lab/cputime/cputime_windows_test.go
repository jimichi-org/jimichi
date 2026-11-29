package cputime

import (
	"syscall"
	"testing"
)

// kernel 1 tick, user 2^32 ticks: (1 + 4294967296) * 100 ns = 429496729700 ns
func TestFiletimeSumKnownAnswer(t *testing.T) {
	kernel := syscall.Filetime{LowDateTime: 1}
	user := syscall.Filetime{HighDateTime: 1}
	if got := filetimeSum(kernel, user); got != 429496729700 {
		t.Fatalf("filetimeSum = %d ns, want 429496729700", got)
	}
}
