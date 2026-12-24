package main

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

const asRelay = "JIMICHI_TEST_AS_RELAY"

// with the variable set the test binary is the relay itself, so a test reads
// the exit code and the lines of the real process
func TestMain(m *testing.M) {
	if os.Getenv(asRelay) != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// the relay of its default flags but one, every port on loopback and free: a
// test binary built with cgo does not start under the sandbox
func relayArgs(more ...string) []string {
	return append([]string{"-auth=false", "-sandbox=off", "-listen", "127.0.0.1:0", "-info", "127.0.0.1:0", "-stats", "127.0.0.1:0"}, more...)
}

// lockall is a default of the relay, and where the system has no such call the
// relay refuses to start before it makes a key or opens a port
func TestRelayRefusesLockallOffLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("linux locks the process")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], relayArgs("-harden=false")...)
	cmd.Env = append(os.Environ(), asRelay+"=1")
	out, _ := cmd.CombinedOutput()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || strings.Count(string(out), "\n") != 1 || !strings.Contains(string(out), " lockall: requires linux; ") {
		t.Fatalf("%v, want code 1 and the one line of lockall:\n%s", cmd.ProcessState, out)
	}
}
