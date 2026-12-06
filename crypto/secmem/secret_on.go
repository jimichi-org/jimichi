//go:build goexperiment.runtimesecret

package secmem

import "runtime/secret"

const secretBuilt = true

func secretDo(f func()) { secret.Do(f) }

func secretEnabled() bool { return secret.Enabled() }
