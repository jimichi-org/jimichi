//go:build unix

package cputime

import (
	"syscall"
	"time"
)

// user and system time of the whole process: the core-seconds a stretch costs
// whatever number of goroutines it runs in
func Process() (time.Duration, bool) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, false
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), true
}
