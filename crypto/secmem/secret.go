package secmem

import (
	"errors"
	"fmt"
	"runtime"
)

var ErrNoSecret = errors.New("secmem: secret needs GOEXPERIMENT=runtimesecret on linux/amd64 or arm64")

// for a binary that runs work under Secret: a policy that asks for the
// measure on a build that cannot erase is refused rather than run without it.
// The list the error names keeps every other measure of p
func RequireSecret(p Policy) error {
	if p.Secret && !SecretAvailable() {
		return fmt.Errorf("%w; where the build has no such measure pass -keymem %v", ErrNoSecret, Effective(p))
	}
	return nil
}

// f under runtime/secret when the policy has Secret and the build can erase,
// else f as it is: registers and stack f used are erased before Secret
// returns, the heap f allocated when the collector frees it. A result f must
// hand out goes into memory the caller allocated before the call. Inside
// another Secret f is called as it is: the outer one erases for both
func Secret(f func()) {
	if !SecretActive() && CurrentPolicy().Secret && secretBuilt && secretPlatform() {
		secretDo(f)
		return
	}
	f()
}

// whether the build can erase: GOEXPERIMENT=runtimesecret on linux/amd64 or
// linux/arm64, the only platforms where runtime/secret does more than call f
func SecretAvailable() bool { return secretBuilt && secretPlatform() }

// whether the calling goroutine runs under runtime/secret now
func SecretActive() bool { return secretEnabled() }

// p as the build applies it: without runtime/secret the measure secret is off
// whatever was asked
func Effective(p Policy) Policy {
	if !SecretAvailable() {
		p.Secret = false
	}
	return p
}

func secretPlatform() bool {
	return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
}

// Secret under a policy the caller took earlier, so work done for a cell takes
// no lock of the policy. Inside another Secret f is called as it is: the outer
// one erases for both
func SecretUnder(p Policy, f func()) {
	if !SecretActive() && p.Secret && SecretAvailable() {
		secretDo(f)
		return
	}
	f()
}
