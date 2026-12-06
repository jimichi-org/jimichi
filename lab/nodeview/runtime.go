package nodeview

import "github.com/jimichi-org/jimichi/crypto/secmem"

// the toolchain the published series ran on, alone or with runtime/secret,
// which the build of the client and of keymem takes
func supportedRuntime(v string) bool {
	return v == "go1.27.4" || v == "go1.27.4-X:runtimesecret"
}

// the policy in force as the build applies it: without runtime/secret all is
// the four measures before secret and is named so, so the label alone says
// whether the runtime erased under Secret; a field of its own would change
// the byte-exact accounting of the report
func protectionLabel() string {
	return secmem.Effective(secmem.CurrentPolicy()).String()
}
