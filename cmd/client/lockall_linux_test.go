//go:build linux

package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// the memory limit of the pods of deploy/vault
const vaultPodKiB = 256 << 10

func lockallPolicy(t *testing.T) string {
	t.Helper()
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	if lim.Max != unix.RLIM_INFINITY {
		t.Skipf("RLIMIT_MEMLOCK hard limit is %d bytes, not unlimited", lim.Max)
	}
	if !secmem.SecretAvailable() {
		return "offheap,lock,dontdump,zero,lockall"
	}
	return "all,lockall"
}

// the client is not hardened, so the test may read the status of its process.
// The peak of the resident memory is that of the process so far
func (pr *peerProc) checkLocked(t *testing.T) (peakKiB int) {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pr.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	var locked, resident int
	for _, line := range strings.Split(string(raw), "\n") {
		_, _ = fmt.Sscanf(line, "VmLck: %d kB", &locked)
		_, _ = fmt.Sscanf(line, "VmRSS: %d kB", &resident)
		_, _ = fmt.Sscanf(line, "VmHWM: %d kB", &peakKiB)
	}
	if resident == 0 || locked < resident {
		t.Errorf("%s: VmLck %d KiB, VmRSS %d KiB", pr.name, locked, resident)
	}
	return peakKiB
}

// two clients under lockall are introduced and talk, with every page they hold
// in memory locked
func TestPeersTalkUnderLockall(t *testing.T) {
	keymem := lockallPolicy(t)
	bed := newPeerBed(t, jcrypto.SuiteC25519)
	interval := (messageTicks * bed.rate).String()
	args := []string{"-harden=false", "-keymem", keymem, "-interval", interval, "-count", "1", "-respond"}
	a, b := bed.start(t, "a", nil, args...), bed.start(t, "b", nil, args...)
	bed.introduce(t, a, b)
	bed.wait(t, "a round trip each", bed.legs(handshakeLegs+2)+messageTicks, func() bool {
		return roundTrips(a.out.String()) >= 1 && roundTrips(b.out.String()) >= 1
	})
	for _, pr := range []*peerProc{a, b} {
		pr.checkLocked(t)
	}
}

// the client of deploy/vault, with the production stretch of the password: an
// init of two volumes, the hybrid handshake and talk, then a restart and the
// unlock, every page locked and the peak within the limit of its pod
func TestVaultPeerTalksUnderLockall(t *testing.T) {
	keymem := lockallPolicy(t)
	bed := newPeerBed(t, jcrypto.SuiteC25519)
	args := []string{"-harden=false", "-keymem", keymem, "-interval", (messageTicks * bed.rate).String(), "-count", "0", "-respond"}
	vaultArgs := append([]string{"-vault", vaultPath(t)}, args...)
	within := func(pr *peerProc) {
		t.Helper()
		peak := pr.checkLocked(t)
		t.Logf("%s: at most %d KiB resident", pr.name, peak)
		if peak == 0 || peak >= vaultPodKiB {
			t.Errorf("%s: %d KiB resident at the peak, the pod has %d", pr.name, peak, vaultPodKiB)
		}
	}

	a, b := bed.start(t, "a", nil, vaultArgs...), bed.start(t, "b", nil, args...)
	admin := a.locked(t)
	decoy := newPeerID(t, bed.p, bed.addrs[2]).card
	mustCall(t, http.MethodPut, admin+"/vault/init", vaultPassword+"\n\nanother password\n"+decoy.String()+"\n", http.StatusNoContent)
	cardA := vaultCard(t, admin)
	cardB, _ := b.card(t, bed.p)
	mustCall(t, http.MethodPut, admin+"/contact", cardB, http.StatusNoContent)
	mustCall(t, http.MethodPut, "http://"+b.admin(t)+"/contact", cardA.String(), http.StatusNoContent)
	for limit := time.Now().Add(maxWait); vaultStatus(t, admin).RoundTrips < 1 || roundTrips(b.out.String()) < 1; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(limit) {
			t.Fatal("no round trip each")
		}
	}
	within(a)
	a.terminate(t)

	again := bed.start(t, "a again", nil, vaultArgs...)
	admin = again.locked(t)
	mustCall(t, http.MethodPut, admin+"/vault/unlock", vaultPassword+"\n", http.StatusNoContent)
	if got := vaultCard(t, admin); got.String() != cardA.String() {
		t.Fatalf("the card after the restart %s, before it %s", got, cardA)
	}
	within(again)
}
