package secmem

import (
	"runtime"
	"time"
)

// Sweep collects garbage, which erases what Secret allocated and nothing
// references any more; it does nothing without the measures secret and zero or
// on a build that cannot erase. Unlike ReturnFreed it leaves the freed pages to
// the process, so the path of a cell does not pay for taking them back
func Sweep() {
	if Sweeps(CurrentPolicy()) {
		runtime.GC()
	}
}

// whether Sweep collects under p on this build
func Sweeps(p Policy) bool { return Effective(p).Secret && p.Zero }

// RunSweep calls Sweep every period until stop closes; at zero it returns at
// once. The period is a clock of its own: a collection that followed the
// traffic would show in the send times of the node
func RunSweep(stop <-chan struct{}, every time.Duration) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			Sweep()
		case <-stop:
			return
		}
	}
}

// how often a node sweeps: an idle one would collect by itself every two
// minutes
const DefaultSweepEvery = 10 * time.Second
