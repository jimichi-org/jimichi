package perf

import (
	"io"
	"os"
	"strconv"
	"testing"
)

const (
	// reads stdin to its end and never answers
	silentArg = "--perf-test-silent-v1"
	// bursts of 0.2 ms with pauses of 1.8 ms for 3 s on the CPU given next,
	// after printing its processor time in ns at the moment it was pinned
	burstArg = "--perf-test-burst-v1"
)

// the child and the heartbeat of these tests are the test binary itself
func TestMain(m *testing.M) {
	if handled, code := MaybeRunChild(os.Args[1:]); handled {
		os.Exit(code)
	}
	if len(os.Args) > 1 && os.Args[1] == silentArg {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	if len(os.Args) > 2 && os.Args[1] == burstArg {
		cpu, err := strconv.Atoi(os.Args[2])
		if err != nil {
			os.Exit(2)
		}
		os.Exit(burst(cpu))
	}
	os.Exit(m.Run())
}
