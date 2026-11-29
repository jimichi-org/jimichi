//go:build !linux

package perf

import "time"

func HostTimes([]int) (CPUTimes, bool) { return CPUTimes{}, false }

func HostTimesSets(...[]int) ([]CPUTimes, bool) { return nil, false }

func HostTask([]int) (time.Duration, bool) { return 0, false }

func FindKsoftirqd([]int) []int { return nil }

func TaskCPU([]int) (time.Duration, bool) { return 0, false }

func KernelAccounting() (Accounting, bool) { return Accounting{}, false }

func Virtualized() (bool, bool) { return false, false }
