//go:build !linux

package leaktest

import "testing"

// Locked is zero where buffers are not locked
func Locked(testing.TB) int { return 0 }
