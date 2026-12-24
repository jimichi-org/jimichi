package secmem

import "errors"

// what every failure of LockProcess wraps
var ErrLockAll = errors.New("lockall")

// LockProcess keeps every page of the process out of swap, those it maps later
// included; without LockAll it returns nil on every system. A process calls it
// once, after SetPolicy and before its first secret. A limit that is not
// unlimited is refused even where the call would pass: the kernel holds the
// limit against the whole address space, so a heap that grew into it would
// end the process
func LockProcess(p Policy) error {
	if !p.LockAll {
		return nil
	}
	return lockProcess()
}
