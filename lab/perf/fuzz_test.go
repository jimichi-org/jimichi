package perf

import (
	"strings"
	"testing"
)

// what a child printed reaches a file only up to the first line of a stack
func FuzzStackless(f *testing.F) {
	f.Add("perf child: harden: denied\n")
	f.Add("fatal error: stack overflow\n\nruntime stack:\nruntime.throw({0x5b1e2a, 0xe})\n")
	f.Add("panic: boom\n\ngoroutine 7 [running]:\nmain.f(0xdeadbeef)\n")
	f.Add("goroutine 1")
	f.Fuzz(func(t *testing.T, s string) {
		var want strings.Builder
		for _, line := range strings.SplitAfter(s, "\n") {
			bare := strings.TrimSuffix(line, "\n")
			if strings.HasPrefix(bare, "goroutine ") || bare == "runtime stack:" {
				want.WriteString("[stack cut]\n")
				break
			}
			want.WriteString(line)
		}
		if got := stackless(s); got != want.String() {
			t.Fatalf("%q is cut to %q, want %q", s, got, want.String())
		}
	})
}
