package sandbox

import (
	"strings"
	"testing"
)

func TestLevels(t *testing.T) {
	for _, l := range []Level{Off, Strict, Auto, Landlock, Seccomp} {
		if got, err := ParseLevel(l.String()); err != nil || got != l {
			t.Errorf("ParseLevel(%q) = %v, %v", l, got, err)
		}
	}
	for _, s := range []string{"", "Strict", "on", "none", "strict,auto"} {
		if _, err := ParseLevel(s); err == nil {
			t.Errorf("ParseLevel(%q) passed", s)
		}
	}
	var zero Level
	if zero != Off {
		t.Error("the zero level is not off")
	}
	for s, want := range map[State]string{
		{}:                           "landlock=off, seccomp=off",
		{Landlock: 1, Seccomp: true}: "landlock=1, seccomp=on",
		{Landlock: 7}:                "landlock=7, seccomp=off",
	} {
		if s.String() != want {
			t.Errorf("%#v prints %q, want %q", s, s, want)
		}
	}
}

func TestOffWarnsAndAppliesNothing(t *testing.T) {
	var lines []string
	s, err := Apply(Off, func(line string) { lines = append(lines, line) })
	if err != nil || s != (State{}) || Check(Off) != nil {
		t.Fatalf("Apply(Off) = %v, %v", s, err)
	}
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "WARNING: -sandbox off, ") {
		t.Fatalf("lines %q", lines)
	}
}
