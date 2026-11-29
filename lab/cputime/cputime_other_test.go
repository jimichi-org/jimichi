//go:build !unix && !windows

package cputime

import "testing"

func TestProcessUnreadable(t *testing.T) {
	if d, ok := Process(); ok || d != 0 {
		t.Fatalf("Process = %v, %v, want 0, false", d, ok)
	}
}
