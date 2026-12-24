// Package sandbox gives up the rights a running relay or client has no use for:
// files through Landlock, system calls through a seccomp filter.
package sandbox

import (
	"errors"
	"fmt"
	"sync"
)

// Level says which layers a process asks for; the zero value is Off
type Level int

const (
	Off Level = iota
	Strict
	Auto
	Landlock
	Seccomp
)

var levels = [...]string{Off: "off", Strict: "strict", Auto: "auto", Landlock: "landlock", Seccomp: "seccomp"}

func (l Level) String() string {
	if l < 0 || int(l) >= len(levels) {
		return fmt.Sprintf("Level(%d)", int(l))
	}
	return levels[l]
}

func ParseLevel(s string) (Level, error) {
	for l, name := range levels {
		if s == name {
			return Level(l), nil
		}
	}
	return Off, fmt.Errorf("%q: want strict, auto, landlock, seccomp or off", s)
}

func (l Level) landlock() bool { return l == Strict || l == Auto || l == Landlock }
func (l Level) seccomp() bool  { return l == Strict || l == Auto || l == Seccomp }

// State is what was applied, whatever was asked for
type State struct {
	// the Landlock ABI of the kernel, 0 when the layer is off
	Landlock int
	Seccomp  bool
}

func (s State) String() string {
	landlock, seccomp := "off", "off"
	if s.Landlock > 0 {
		landlock = fmt.Sprint(s.Landlock)
	}
	if s.Seccomp {
		seccomp = "on"
	}
	return "landlock=" + landlock + ", seccomp=" + seccomp
}

// Files is what a process may still do with files of its own until Drop; the
// zero value is nothing
type Files struct {
	// a regular file it may read
	Read string
	// a directory where it may create files, and read and remove any there and in
	// all its subdirectories
	Create string
}

// Kept is a sandbox that leaves the process the files it asked for
type Kept struct {
	State
	once sync.Once
	// nil when there is nothing to give up
	drop func() error
	err  error
}

// Drop gives up the files as well. After an error the process still holds a
// right it has no use for and must end
func (k *Kept) Drop() error {
	k.once.Do(func() {
		if k.drop != nil {
			k.err = k.drop()
		}
	})
	return k.err
}

// what the resolver of Go reads again while the process runs
var readable = []string{"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"}

// a measure the kernel, the container, the build or the way the process was
// started withholds. Auto goes on without it, every other failure ends the
// start under auto as well
type unavailable struct {
	cause, remedy string
}

func (e *unavailable) Error() string { return "sandbox: " + e.cause + e.remedy }

// Check changes nothing: it names what Apply would fail on, before any key
// exists. Under Auto it returns nil, the warnings come from Apply
func Check(l Level) error {
	if l == Off || l == Auto {
		return nil
	}
	return check(l)
}

// Apply cannot be undone and holds for every thread the process has or will
// have. It comes after net.Listen: the runtime opens its poller at the first
// socket and does not outlive a refusal there. After an error the process may
// hold a part of the measure and must end
func Apply(l Level, warn func(string)) (State, error) {
	k, err := ApplyKeeping(l, Files{}, warn)
	if err != nil {
		return State{}, err
	}
	return k.State, nil
}

// ApplyKeeping is Apply for a process that still needs files of its own
func ApplyKeeping(l Level, files Files, warn func(string)) (*Kept, error) {
	if l == Off {
		warn("WARNING: -sandbox off, the kernel does not keep this process from writing files or starting programs")
		return &Kept{}, nil
	}
	return apply(l, files, warn)
}

// nil when auto goes on without the layers named, with a warning for each
func tolerate(l Level, err error, warn func(string), layers ...string) error {
	var missing *unavailable
	if l != Auto || !errors.As(err, &missing) {
		return err
	}
	if len(layers) == 0 {
		warn("WARNING: -sandbox auto, " + missing.cause)
	}
	for _, layer := range layers {
		warn("WARNING: -sandbox auto, " + layer + " is not applied: " + missing.cause)
	}
	return nil
}
