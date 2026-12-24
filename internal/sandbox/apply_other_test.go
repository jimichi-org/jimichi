//go:build !linux || !amd64

package sandbox

import (
	"strings"
	"testing"
)

func TestOtherPlatformsRefuse(t *testing.T) {
	const want = "sandbox: needs linux/amd64, or pass -sandbox off"
	for _, l := range []Level{Strict, Landlock, Seccomp} {
		if err := Check(l); err == nil || err.Error() != want {
			t.Errorf("Check(%v) = %v", l, err)
		}
		if _, err := Apply(l, func(string) {}); err == nil || err.Error() != want {
			t.Errorf("Apply(%v) = %v", l, err)
		}
	}
	var lines []string
	s, err := Apply(Auto, func(line string) { lines = append(lines, line) })
	if err != nil || s != (State{}) || Check(Auto) != nil || strings.Join(lines, "\n") !=
		"WARNING: -sandbox auto, landlock is not applied: needs linux/amd64\nWARNING: -sandbox auto, seccomp is not applied: needs linux/amd64" {
		t.Errorf("Apply(Auto) = %v, %v, lines %q", s, err, lines)
	}
}
