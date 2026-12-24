package secmem

import (
	"fmt"
	"strings"
	"sync"
)

// each measure can be switched off on its own, so an experiment can build a
// node without it and measure what it was worth
type Policy struct {
	// OffHeap maps each buffer on pages of its own, outside the Go heap
	OffHeap bool
	// Lock keeps those pages out of swap
	Lock bool
	// DontDump keeps them out of core dumps
	DontDump bool
	// Zero clears key material on release and the heap copies handed to NewFrom
	// and Zero
	Zero bool
	// Secret runs the work handed to Secret under runtime/secret
	Secret bool
	// LockAll keeps every page of the process out of swap, through LockProcess.
	// all leaves it out: it needs an unlimited RLIMIT_MEMLOCK
	LockAll bool
}

var (
	Protected = Policy{OffHeap: true, Lock: true, DontDump: true, Zero: true, Secret: true}
	Baseline  = Policy{}
)

var (
	policyMu sync.RWMutex
	current  = Protected
)

// SetPolicy applies to buffers allocated after the call, so a process sets it
// once, before it creates any key. It takes Secret where the build cannot
// erase too: Effective says what applies, and a binary that runs work under
// Secret refuses to start on such a build
func SetPolicy(p Policy) error {
	if (p.Lock || p.DontDump) && !p.OffHeap {
		return fmt.Errorf("secmem: lock and dontdump work on pages of their own and need offheap")
	}
	policyMu.Lock()
	current = p
	policyMu.Unlock()
	return nil
}

func CurrentPolicy() Policy {
	policyMu.RLock()
	defer policyMu.RUnlock()
	return current
}

// ParsePolicy reads "all", "all,lockall", "none" or a comma list of offheap,
// lock, dontdump, zero, secret and lockall naming the measures that stay on
func ParsePolicy(s string) (Policy, error) {
	names := strings.Split(s, ",")
	for i := range names {
		names[i] = strings.TrimSpace(names[i])
	}
	switch strings.Join(names, ",") {
	case "all":
		return Protected, nil
	case "all,lockall":
		p := Protected
		p.LockAll = true
		return p, nil
	case "none":
		return Baseline, nil
	}
	var p Policy
	for _, f := range names {
		switch f {
		case "offheap":
			p.OffHeap = true
		case "lock":
			p.Lock = true
		case "dontdump":
			p.DontDump = true
		case "zero":
			p.Zero = true
		case "secret":
			p.Secret = true
		case "lockall":
			p.LockAll = true
		default:
			return Policy{}, fmt.Errorf("secmem: unknown measure %q", f)
		}
	}
	if (p.Lock || p.DontDump) && !p.OffHeap {
		return Policy{}, fmt.Errorf("secmem: lock and dontdump need offheap")
	}
	return p, nil
}

func (p Policy) String() string {
	switch p {
	case Protected:
		return "all"
	case Baseline:
		return "none"
	}
	if p.LockAll {
		rest := p
		rest.LockAll = false
		if rest == Protected {
			return "all,lockall"
		}
	}
	var on []string
	for _, m := range []struct {
		name string
		set  bool
	}{{"offheap", p.OffHeap}, {"lock", p.Lock}, {"dontdump", p.DontDump}, {"zero", p.Zero}, {"secret", p.Secret}, {"lockall", p.LockAll}} {
		if m.set {
			on = append(on, m.name)
		}
	}
	return strings.Join(on, ",")
}
