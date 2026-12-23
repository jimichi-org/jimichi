//go:build linux

package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/link"
)

func lockedBytes() (uint64, error) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), "VmLck:"); ok {
			var kb uint64
			if _, err := fmt.Sscanf(strings.TrimSpace(rest), "%d kB", &kb); err != nil {
				return 0, err
			}
			return kb << 10, nil
		}
	}
	return 0, fmt.Errorf("no VmLck in /proc/self/status: %v", sc.Err())
}

// relayCircuitPages and peerMemlock are estimates; the bound they give the
// preflight is checked against the pages a live run locks while it holds every
// circuit of both sides, over either link
func TestConversationMemlockCoversTheRun(t *testing.T) {
	if testing.Short() {
		t.Skip("runs four conversations over a live chain")
	}
	if !secmem.CurrentPolicy().Lock {
		t.Skip("the policy does not lock")
	}
	for _, kem := range []link.KEM{link.KEMNone, link.KEMMLKEM1024} {
		t.Run(kem.String(), func(t *testing.T) { conversationWithinItsMemlock(t, kem) })
	}
}

func conversationWithinItsMemlock(t *testing.T, kem link.KEM) {
	t.Helper()
	const k, hops = 4, 3
	need := memlockNeed(k, hops)
	if budget, err := secmem.MemlockBudget(); err != nil || budget < 2*need {
		t.Skipf("RLIMIT_MEMLOCK %d below twice the need %d: %v", budget, need, err)
	}
	base, err := lockedBytes()
	if err != nil {
		t.Fatal(err)
	}
	var peak atomic.Uint64
	done, polled := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(polled)
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				if v, err := lockedBytes(); err == nil && v > peak.Load() {
					peak.Store(v)
				}
			}
		}
	}()
	run, err := lab.Execute(lab.Config{Hops: hops, Flows: k, Duration: 2 * time.Second, LinkKEM: kem, Conversation: &lab.ConversationConfig{}})
	close(done)
	<-polled
	if err != nil {
		t.Fatal(err)
	}
	if run.Conversation.Unready > 0 {
		t.Fatalf("%d conversations not ready", run.Conversation.Unready)
	}
	used := peak.Load() - min(base, peak.Load())
	t.Logf("locked at the peak %d bytes over %d before the run, the preflight needs %d", used, base, need)
	if used == 0 || used > need {
		t.Errorf("locked at the peak %d bytes, the preflight needs %d", used, need)
	}
}
