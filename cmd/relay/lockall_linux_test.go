//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// the relay under a memlock limit set before it starts, hard and soft, as a
// container gets it; the shell takes the limit in KiB. A process may lower the
// limit it has and not raise it, so a higher one is skipped
func boundRelay(ctx context.Context, t *testing.T, limit uint64, args ...string) *exec.Cmd {
	t.Helper()
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	if lim.Max < limit {
		t.Skipf("RLIMIT_MEMLOCK hard limit %d is below %d", lim.Max, limit)
	}
	kib := "unlimited"
	if limit != unix.RLIM_INFINITY {
		kib = strconv.FormatUint(limit>>10, 10)
	}
	cmd := exec.CommandContext(ctx, "sh", append([]string{"-c", `ulimit -l "$0" && exec "$@"`, kib, os.Args[0]}, args...)...)
	cmd.Env = append(os.Environ(), asRelay+"=1")
	return cmd
}

// under a limit that is not unlimited the relay of the default flags prints
// the limit and what to do, and nothing else. 4 GiB would hold the process of
// today. That no key exists yet is TestLockProcessComesBeforeEveryKey of secmem
func TestRelayRefusesLockallUnderALimit(t *testing.T) {
	for _, limit := range []uint64{8 << 20, 4 << 30} {
		t.Run(strconv.FormatUint(limit, 10), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := boundRelay(ctx, t, limit, relayArgs()...)
			out, _ := cmd.CombinedOutput()
			want := fmt.Sprintf(" lockall: RLIMIT_MEMLOCK is %d bytes, need unlimited; raise it (docker --ulimit memlock=-1, LimitMEMLOCK=infinity) or pass -keymem all\n", limit)
			if cmd.ProcessState.ExitCode() != 1 || strings.Count(string(out), "\n") != 1 || !strings.HasSuffix(string(out), want) {
				t.Fatalf("%v, want code 1 and the one line%s:\n%s", cmd.ProcessState, want, out)
			}
		})
	}
}

// without a limit the relay of the default flags starts with every page it
// holds in memory locked, and under -keymem all it starts at 8 MiB;
// a build that cannot erase gets the same lists without secret
func TestRelayStartsWithLockall(t *testing.T) {
	lockall, all, secret := "all,lockall", "all", "on"
	var byDefault []string
	if !secmem.SecretAvailable() {
		lockall, all, secret = "offheap,lock,dontdump,zero,lockall", "offheap,lock,dontdump,zero", "off"
		byDefault = []string{"-keymem", lockall}
	}
	for _, c := range []struct {
		name  string
		limit uint64
		args  []string
		line  string
	}{
		{"default", unix.RLIM_INFINITY, byDefault, "keymem=" + lockall + ", lockall=on, secret=" + secret + ", "},
		{"all", 8 << 20, []string{"-keymem", all}, "keymem=" + all + ", lockall=off, secret=" + secret + ", "},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := boundRelay(ctx, t, c.limit, relayArgs(c.args...)...)
			var out logBuffer
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = cmd.Process.Signal(unix.SIGTERM)
				if err := cmd.Wait(); err != nil {
					t.Errorf("the relay: %v\n%s", err, out.String())
				}
			}()
			waitUntil(t, "the relay did not start", 20*time.Second, func() bool { return listening.MatchString(out.String()) }, out.String)
			if !strings.Contains(out.String(), c.line) {
				t.Fatalf("no %q in the line of the start:\n%s", c.line, out.String())
			}
			lockAll := c.limit == unix.RLIM_INFINITY
			p := secmem.Protected
			p.LockAll = lockAll
			if line := secmem.SwapNotice(p); line != "" && !strings.Contains(out.String(), line+"\n") {
				t.Fatalf("no line %q:\n%s", line, out.String())
			}
			locked, resident := statusKiB(t, cmd.Process.Pid, "VmLck"), statusKiB(t, cmd.Process.Pid, "VmRSS")
			if (locked >= resident) != lockAll {
				t.Fatalf("VmLck %d KiB and VmRSS %d KiB with lockall %v", locked, resident, lockAll)
			}
		})
	}
}

func statusKiB(t *testing.T, pid int, field string) int {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		var kib int
		if n, _ := fmt.Sscanf(line, field+": %d kB", &kib); n == 1 {
			return kib
		}
	}
	t.Fatalf("no %s in /proc/%d/status", field, pid)
	return 0
}
