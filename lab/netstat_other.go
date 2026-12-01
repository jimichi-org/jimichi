//go:build !linux

package lab

func TCPCounters() (out, retrans uint64, ok bool) { return 0, 0, false }
