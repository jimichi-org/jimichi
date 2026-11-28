package nodeview

import (
	"errors"
	"strconv"
	"sync"
	"syscall"
)

var hostProbe struct {
	mu       sync.Mutex
	failures uint64
	last     string
}

func hostProbeFailed(site string, err error) (uint64, error) {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		site += ":errno=" + strconv.Itoa(int(errno))
	}
	hostProbe.mu.Lock()
	hostProbe.failures++
	hostProbe.last = site
	hostProbe.mu.Unlock()
	return 0, ErrUnsupported
}

func hostProbeSnapshot() (uint64, string) {
	hostProbe.mu.Lock()
	defer hostProbe.mu.Unlock()
	return hostProbe.failures, hostProbe.last
}
