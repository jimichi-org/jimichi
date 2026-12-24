//go:build !linux || !amd64

package sandbox

var errPlatform = &unavailable{"needs linux/amd64", ", or pass -sandbox off"}

func check(Level) error { return errPlatform }

func apply(l Level, warn func(string)) (State, error) {
	return State{}, tolerate(l, errPlatform, warn, "landlock", "seccomp")
}

// TrapUnlisted has nothing to change without a filter
func TrapUnlisted() {}
