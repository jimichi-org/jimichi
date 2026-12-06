package keymem

// the toolchain the published series ran on, alone or with runtime/secret,
// which the build of the client and of keymem takes
func supportedRuntime(v string) bool {
	return v == "go1.27.4" || v == "go1.27.4-X:runtimesecret"
}
