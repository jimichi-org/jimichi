//go:build unix || windows

package cputime

import (
	"runtime"
	"testing"
	"time"
)

// the upper bound is physical: a process cannot spend more core time than wall
// time on every CPU, the margin covers the coarse windows tick
func TestProcessGrowsWithWork(t *testing.T) {
	start := time.Now()
	a, ok := Process()
	if !ok || a < 0 {
		t.Fatalf("Process = %v, %v", a, ok)
	}
	var b time.Duration
	for deadline := start.Add(5 * time.Second); ; {
		if b, ok = Process(); !ok {
			t.Fatal("Process unreadable")
		}
		if b < a {
			t.Fatalf("went back from %v to %v", a, b)
		}
		if b-a >= 20*time.Millisecond {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("grew by %v in 5 s of a busy loop", b-a)
		}
	}
	if limit := time.Since(start)*time.Duration(runtime.NumCPU()) + 100*time.Millisecond; b-a > limit {
		t.Fatalf("grew by %v, more than %v of wall time on %d CPUs", b-a, limit, runtime.NumCPU())
	}
}
