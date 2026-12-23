//go:build linux && amd64

package keymem

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

var lockedLine = regexp.MustCompile(`(?m)^VmLck:\s+(\d+ kB)$`)

func lockedMemory(t *testing.T) string {
	t.Helper()
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	m := lockedLine.FindSubmatch(status)
	if m == nil {
		t.Fatal("no VmLck in /proc/self/status")
	}
	return string(m[1])
}

// the container cannot be written once W is out of the stretch: the trial
// fails and leaves no locked page behind
func TestFailedFixtureReleasesTheStretch(t *testing.T) {
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	if err := secmem.SetPolicy(secmem.Policy{OffHeap: true, Lock: true, DontDump: true, Zero: true}); err != nil {
		t.Fatal(err)
	}
	probe, err := secmem.New(1)
	if err != nil || !probe.Locked() {
		t.Skipf("no locked memory: %v", err)
	}
	probe.Release()
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	locked := lockedMemory(t)
	for range 3 {
		tr := runStretchTrial(context.Background(), StretchTrial{Policy: "all", Point: stretchPoints[0]}, p, jcrypto.SuiteC25519, filepath.Join(t.TempDir(), "absent"), "")
		if tr.ErrorClass == nil || *tr.ErrorClass != "fixture_failed" {
			t.Fatalf("trial %+v, want fixture_failed", tr)
		}
	}
	if after := lockedMemory(t); after != locked {
		t.Fatalf("locked memory %s before and %s after three failed trials", locked, after)
	}
}
