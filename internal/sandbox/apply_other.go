//go:build !linux || !amd64

package sandbox

var errPlatform = &unavailable{"needs linux/amd64", ", or pass -sandbox off"}

func check(Level) error { return errPlatform }

func apply(l Level, _ Files, warn func(string)) (*Kept, error) {
	if err := tolerate(l, errPlatform, warn, "landlock", "seccomp"); err != nil {
		return nil, err
	}
	return &Kept{}, nil
}

// TrapUnlisted has nothing to change without a filter
func TrapUnlisted() {}
