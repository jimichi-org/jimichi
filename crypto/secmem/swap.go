package secmem

import (
	"os"
	"runtime"
	"strings"
)

// whether a page of this process can be written to swap
type Swap uint8

const (
	SwapUnknown Swap = iota
	SwapNone
	SwapPossible
)

func (s Swap) String() string {
	switch s {
	case SwapNone:
		return "none"
	case SwapPossible:
		return "possible"
	}
	return "unknown"
}

// SwapState reads what linux says of swap now: a device added later is not in
// it, and neither is a hypervisor that pages out the memory of its guest
func SwapState() Swap {
	if runtime.GOOS != "linux" {
		return SwapUnknown
	}
	return swapState("/proc/swaps", "/sys/fs/cgroup/memory.swap.max")
}

// inside a container the list of devices is that of the host, so the limit of
// the cgroup decides first
func swapState(devices, limit string) Swap {
	if max, err := os.ReadFile(limit); err == nil && strings.TrimSpace(string(max)) == "0" {
		return SwapNone
	}
	list, err := os.ReadFile(devices)
	if err != nil {
		return SwapUnknown
	}
	lines := strings.Split(strings.TrimSpace(string(list)), "\n")
	switch {
	case len(lines) > 1:
		return SwapPossible
	case lines[0] == "":
		// the kernel heads the list even with no device in it
		return SwapUnknown
	}
	return SwapNone
}

// SwapNotice is the line a program logs about swap at its start, or "" when
// there is nothing to say. Off linux nothing here locks a page and no state is
// read, so it always warns
func SwapNotice(p Policy) string {
	if runtime.GOOS != "linux" {
		return pagingNotice(runtime.GOOS)
	}
	return swapNotice(p, SwapState())
}

func pagingNotice(goos string) string {
	if goos == "windows" {
		return "WARNING: on Windows the keys of this process, a password and its stretch included, can be paged out to pagefile.sys and written to hiberfil.sys; the locked path is WSL2"
	}
	return "WARNING: on " + goos + " the keys of this process, a password and its stretch included, can be paged out to disk; the locked path is linux"
}

func swapNotice(p Policy, s Swap) string {
	switch {
	case s == SwapNone, p.LockAll && s == SwapUnknown:
		return ""
	case p.LockAll:
		return "swap is on, lockall keeps every page of this process out of it"
	case s == SwapUnknown:
		return "WARNING: whether swap is on could not be read, and without lockall key material outside the locked buffers can be written to it"
	}
	return "WARNING: swap is on, and without lockall key material outside the locked buffers can be written to it"
}
