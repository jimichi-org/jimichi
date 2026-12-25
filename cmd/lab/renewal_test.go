package main

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/lab/scenario"
)

// the set through the command line, on ticks of a second
func TestRenewalReport(t *testing.T) {
	status, out, errOut, dir := runCommand(t, "-set", "renewal", "-repeats", "2", "-renew-period", "1s", "-renew-window", "200s")
	if status != 0 || errOut != "" || !strings.Contains(out, "report: ") {
		t.Fatalf("status %d, stderr %q, stdout %q", status, errOut, out)
	}
	rep := readNetReport[renewalReport](t, dir, "renewal-c25519-")
	if rep.Set != "renewal" || rep.Suite != "c25519" || rep.Rev != "abc" || rep.Method != "session-replay-v1" || rep.Clock != "model" || rep.Generator ||
		rep.Copies != 2 || rep.E2ERenew != "1m0s" || rep.Deadline != "15m0s" || rep.Period != "1s" || rep.Window != "3m20s" || len(rep.Limitations) != 5 {
		t.Fatalf("report head %+v", rep)
	}
	// a handshake has two controls, and five holdings with and without the identity
	// key; c25519 has two handshakes and GOST one
	if len(rep.Cells) != 24 || len(rep.Rows) != 48 || len(renewalCells(jcrypto.SuiteGOST)) != 12 {
		t.Fatalf("%d cells and %d rows", len(rep.Cells), len(rep.Rows))
	}
	seeds := map[int64]bool{}
	for i, r := range rep.Rows {
		l := rep.Cells[r.Cell]
		if r.Cell != i/2 || r.Copy != i%2 || seeds[r.Seed] || r.E2EKEM != l.E2EKEM || r.Side != l.Side || r.Phase != l.Phase || r.IdentityKey != l.IdentityKey {
			t.Fatalf("row %d: %+v of the cell %+v", i, r, l)
		}
		seeds[r.Seed] = true
		control := r.Cell%12 < 2
		if control != (r.E2ERenew == "0s") || control != r.OpenedAll || control != (r.BoundMs == nil) || control != (r.WithinBound == nil) || r.holds() != nil {
			t.Errorf("row %d: %+v", i, r)
		}
		if r.Sent.Records != 200 || r.Received.Records != 200 || r.LastMs != max(r.Sent.LastMs, r.Received.LastMs) {
			t.Errorf("row %d: %+v", i, r)
		}
	}
}

// two copies by hand: 40 s and 50 s, whose medians are 45 s and 45 records and
// whose maxima are 50 s and 50 records; one of them is past its bound of 45 s
func TestRenewalLineKnownAnswer(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteGOST)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	run := func(_ jcrypto.CryptoProvider, c scenario.CopyConfig) (scenario.CopyRun, error) {
		calls++
		reach := func(sec, opened int) scenario.CopyReach {
			return scenario.CopyReach{Records: 60, Opened: opened, Last: time.Duration(sec) * time.Second, LastRecords: sec}
		}
		if c.RenewEvery == 0 {
			return scenario.CopyRun{Sent: reach(60, 60), Received: reach(60, 59+calls%2)}, nil
		}
		last := 40 + 10*((calls+1)%2)
		return scenario.CopyRun{Sent: reach(last, last), Received: reach(30, 30), Bound: 45 * time.Second}, nil
	}
	rep, err := runRenewal(run, p, renewalFlags{copies: 2, every: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	l := rep.Cells[2]
	if l.Copies != 2 || *l.WithinBound != 1 || l.OpenedAll != 0 || *l.LastMedianMs != 45000 || *l.LastMaxMs != 50000 || *l.RecordsMedian != 45 || *l.RecordsMax != 50 || *l.BoundMaxMs != 45000 {
		t.Errorf("cell %+v", l)
	}
	if c := rep.Cells[0]; c.OpenedAll != 1 || c.WithinBound != nil || c.BoundMaxMs != nil {
		t.Errorf("the control %+v", c)
	}
	for i, want := range []string{"", "missed records without a renewal", "", "missed records without a renewal", "", "past the bound"} {
		if err := rep.Rows[i].holds(); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("row %d: %v, want %q", i, err, want)
		}
	}
	var out bytes.Buffer
	printRenewal(&out, rep)
	if !slices.ContainsFunc(strings.Split(out.String(), "\n"), func(s string) bool {
		return slices.Equal(strings.Fields(s), []string{"none", "1m0s", "initiator", "rest", "yes", "45.0s", "50.0s", "45.0s", "1/2", "0/2"})
	}) {
		t.Errorf("printed %s", out.String())
	}
	broken := errors.New("broken")
	if _, err := runRenewal(func(jcrypto.CryptoProvider, scenario.CopyConfig) (scenario.CopyRun, error) {
		return scenario.CopyRun{}, broken
	}, p, renewalFlags{copies: 1}); !errors.Is(err, broken) {
		t.Errorf("a run that failed: %v", err)
	}
}

func TestRenewalRefusals(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-set", "main", "-renew-every", "1m"}, "-renew-every requires -set renewal"},
		{[]string{"-set", "renewal", "-flows", "4"}, "-flows is not read"},
		{[]string{"-set", "renewal", "-suite", "rsa"}, "rsa"},
		{[]string{"-set", "renewal", "-repeats", "0"}, "-repeats 0"},
		{[]string{"-set", "renewal", "-renew-every", "0s"}, "the control without renewals is in every run"},
		{[]string{"-set", "renewal", "-renew-every", "1s"}, "want at least"},
		{[]string{"-set", "renewal", "-renew-delay", "0"}, "delay 0"},
		{[]string{"-set", "renewal", "x"}, "no arguments"},
	} {
		status, _, stderr, dir := runCommand(t, c.args...)
		if status != 2 || !strings.Contains(stderr, c.want) {
			t.Errorf("%v: status %d, stderr %q, want 2 and %q", c.args, status, stderr, c.want)
		}
		empty(t, dir)
	}
	status, _, stderr, dir := runCommand(t, "-set", "renewal", "-renew-period", "1s", "-renew-window", "100s")
	if status != 1 || !strings.Contains(stderr, "a window of 1m40s, want at least") {
		t.Errorf("a short window: status %d, stderr %q", status, stderr)
	}
	empty(t, dir)
}
