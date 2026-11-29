//go:build !unix && !windows

package cputime

import "time"

func Process() (time.Duration, bool) { return 0, false }
