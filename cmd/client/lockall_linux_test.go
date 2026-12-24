//go:build linux

package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// two clients under lockall are introduced and talk, with every page they hold
// in memory locked
func TestPeersTalkUnderLockall(t *testing.T) {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	if lim.Max != unix.RLIM_INFINITY {
		t.Skipf("RLIMIT_MEMLOCK hard limit is %d bytes, not unlimited", lim.Max)
	}
	keymem := "all,lockall"
	if !secmem.SecretAvailable() {
		keymem = "offheap,lock,dontdump,zero,lockall"
	}
	bed := newPeerBed(t, jcrypto.SuiteC25519)
	interval := (messageTicks * bed.rate).String()
	// not hardened, so the test may read the status of the process
	args := []string{"-harden=false", "-keymem", keymem, "-interval", interval, "-count", "1", "-respond"}
	a, b := bed.start(t, "a", nil, args...), bed.start(t, "b", nil, args...)
	bed.introduce(t, a, b)
	bed.wait(t, "a round trip each", bed.legs(handshakeLegs+2)+messageTicks, func() bool {
		return roundTrips(a.out.String()) >= 1 && roundTrips(b.out.String()) >= 1
	})
	for _, pr := range []*peerProc{a, b} {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pr.cmd.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		var locked, resident int
		for _, line := range strings.Split(string(raw), "\n") {
			_, _ = fmt.Sscanf(line, "VmLck: %d kB", &locked)
			_, _ = fmt.Sscanf(line, "VmRSS: %d kB", &resident)
		}
		if resident == 0 || locked < resident {
			t.Errorf("%s: VmLck %d KiB, VmRSS %d KiB", pr.name, locked, resident)
		}
	}
}
