package keymem

// the toolchain whose layouts and dump format were checked, alone or with runtime/secret,
// which the build of the client and of keymem takes
func supportedRuntime(v string) bool {
	return v == "go1.27.5" || v == "go1.27.5-X:runtimesecret"
}
