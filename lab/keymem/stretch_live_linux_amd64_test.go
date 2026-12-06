//go:build linux && amd64

package keymem

import (
	"context"
	"strings"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// one repeat of the stretch target: every condition evaluated in both
// representations with its controls passed. A gate of the code path, not a
// measurement: no share of it is reported
func TestKeymemStretchLive(t *testing.T) {
	if testing.Short() {
		t.Skip("the stretch runs at production cost in 12 processes a suite")
	}
	if raceEnabled {
		t.Skip("race instrumentation changes the observed heap")
	}
	if !secmem.SecretAvailable() {
		t.Skip("the stretch target needs GOEXPERIMENT=runtimesecret")
	}
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		report, err := RunStretch(context.Background(), Config{Suite: s, Repeats: 1, Seed: 1, Revision: strings.Repeat("0", 40), Target: "stretch"})
		if len(report.Trials) != len(stretchPolicies)*len(stretchPoints) {
			t.Fatalf("%v: %d trials", s, len(report.Trials))
		}
		for _, row := range report.Trials {
			t.Run(s.String()+"/"+row.Policy+"/"+row.Point, func(t *testing.T) {
				if row.Status != "evaluated" || len(row.Views) != 2 {
					t.Fatalf("status %s, views %d", row.Status, len(row.Views))
				}
				for _, v := range row.Views {
					if v.Status != "evaluated" {
						t.Fatalf("%s: %s", v.View, v.Status)
					}
					if v.Counts["live_marker"] == 0 || v.Counts["negative"] != 0 {
						t.Fatalf("%s: controls %v", v.View, v.Counts)
					}
				}
				if row.Protection == nil || !validProtection(*row.Protection, row.Policy, true) {
					t.Fatal("protection not the one planned")
				}
			})
		}
		if err != nil {
			t.Errorf("%v: %v", s, err)
		}
	}
}
