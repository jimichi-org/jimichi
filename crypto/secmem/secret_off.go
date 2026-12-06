//go:build !goexperiment.runtimesecret

package secmem

const secretBuilt = false

func secretDo(f func()) { f() }

func secretEnabled() bool { return false }
