//go:build unix || windows

package cputime

import (
	"testing"
	"time"
)

func TestProcessGrowsWithWork(t *testing.T) {
	a, ok := Process()
	if !ok || a < 0 {
		t.Fatalf("Process = %v, %v", a, ok)
	}
	var b time.Duration
	for deadline := time.Now().Add(5 * time.Second); ; {
		if b, ok = Process(); !ok {
			t.Fatal("Process unreadable")
		}
		if b < a {
			t.Fatalf("went back from %v to %v", a, b)
		}
		if b-a >= 20*time.Millisecond {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("grew by %v in 5 s of a busy loop", b-a)
		}
	}
}
