package main

import (
	"bytes"
	"math"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

func silentRowOf(traffic string, repeat int, ks, ks0, tv, tv0, ksP, tvP float64) silentRow {
	return silentRow{Traffic: traffic, Repeat: repeat, KS: f(ks), KSNull: f(ks0), TV: f(tv), TVNull: f(tv0), KSPermP: f(ksP), TVPermP: f(tvP)}
}

// add-1x: eight clean runs, D 0.11..0.18 against D_0 0.10 and TV 0.21..0.28
// against TV_0 0.20, and a broken run left out; every difference is positive,
// W 36 of 36, exact two-sided p 2/2^8 = 0.0078125; the median of D is 0.145,
// and at n 8 P(K = 0) = 1/256 <= 0.025 < P(K <= 1) = 9/256, so its interval is
// [x_(1), x_(8)] = [0.11, 0.18]. fixed-2x: D 0.12, 0.09, 0.13, 0.06, 0.15,
// 0.04, 0.17, 0.02 against 0.10, differences +0.02 -0.01 +0.03 -0.04 +0.05
// -0.06 +0.07 -0.08 of ranks 2, 1, 3, 4, 5, 6, 7, 8: W = 2 + 3 + 5 + 7 = 17
// against the mean 18; 14 of the 256 subsets of {1..8} sum to 18, so p = 1 -
// 14/256 = 0.9453125; median (0.09 + 0.12)/2 = 0.105 in [0.02, 0.17]. TV =
// TV_0 = 0.20 everywhere: no nonzero difference, degenerate and out of Holm,
// which takes three: 3 * 0.0078125 = 0.0234375, max(0.0234375, 2 * 0.0078125)
// = 0.0234375, and 0.9453125. At 10 flows and 2 silent C = 45, alpha 2/45:
// add-1x has p 1/45 in four runs and 3/45 in four, 4 hits of 8, median 2/45,
// Wilson at 0.95 with z = 1.959964: centre (1/2 + z^2/16)/(1 + z^2/8) = 1/2,
// half z/(1 + z^2/8) sqrt(1/32 + z^2/256) = 1.324137 * 0.215071 = 0.284784
func TestSilentSummaryKnownAnswer(t *testing.T) {
	var rows []silentRow
	for r := 0; r < 8; r++ {
		p := 1.0 / 45
		if r >= 4 {
			p = 3.0 / 45
		}
		rows = append(rows, silentRowOf("add-1x", r, 0.11+0.01*float64(r), 0.10, 0.21+0.01*float64(r), 0.20, p, p))
	}
	broken := silentRowOf("add-1x", 8, 0.99, 0.10, 0.99, 0.20, 1.0/45, 1.0/45)
	broken.RelayBrokenCircuits = 1
	rows = append(rows, broken)
	for r, d := range []float64{0.12, 0.09, 0.13, 0.06, 0.15, 0.04, 0.17, 0.02} {
		rows = append(rows, silentRowOf("fixed-2x", r, d, 0.10, 0.20, 0.20, 1, 1))
	}
	sum := summariseSilent(rows, 10, 2)
	if len(sum.Levels) != 2 || len(sum.Tests) != 4 || sum.Partitions != 45 || !is(sum.PermAlpha, 2.0/45) {
		t.Fatalf("summary %s", encode(t, sum))
	}
	add, fixed := sum.Levels[0], sum.Levels[1]
	if add.Runs != 9 || add.BrokenRuns != 1 || add.CleanRuns != 8 || add.KSRuns != 8 ||
		!is(add.KS.Median, 0.145) || !is(add.KS.Low, 0.11) || !is(add.KS.High, 0.18) {
		t.Errorf("add-1x: %s", encode(t, add))
	}
	if add.KSPermHits == nil || *add.KSPermHits != 4 || !is(add.KSPermPMedian, 2.0/45) || add.KSPermWilson == nil ||
		!is(add.KSPermWilson.Share, 0.5) || math.Abs(*add.KSPermWilson.Low-0.215216) > 1e-6 || math.Abs(*add.KSPermWilson.High-0.784784) > 1e-6 {
		t.Errorf("add-1x perm: %s", encode(t, add))
	}
	if fixed.CleanRuns != 8 || !is(fixed.KS.Median, 0.105) || !is(fixed.KS.Low, 0.02) || !is(fixed.KS.High, 0.17) ||
		fixed.KSPermHits == nil || *fixed.KSPermHits != 0 {
		t.Errorf("fixed-2x: %s", encode(t, fixed))
	}
	for i, c := range []struct {
		name    string
		w, p    float64
		holm    float64
		method  string
		pairs   int
		dropped int
	}{
		{"add-1x ks_distance against ks_null", 36, 0.0078125, 0.0234375, "exact", 8, 0},
		{"add-1x tv against tv_null", 36, 0.0078125, 0.0234375, "exact", 8, 0},
		{"fixed-2x ks_distance against ks_null", 17, 0.9453125, 0.9453125, "exact", 8, 0},
		{"fixed-2x tv against tv_null", 0, 1, math.NaN(), "degenerate", 8, 0},
	} {
		got := sum.Tests[i]
		holmOK := math.IsNaN(c.holm) && got.Holm == nil || is(got.Holm, c.holm)
		if got.Family != "null" || got.Name != c.name || !is(got.Statistic, c.w) || !is(got.P, c.p) || !holmOK ||
			got.Method != c.method || got.Pairs != c.pairs || got.DroppedPairs != c.dropped {
			t.Errorf("test %d: %s, want %+v", i, encode(t, got), c)
		}
	}
	var out bytes.Buffer
	printSilentSummary(&out, sum)
	lines := map[string]string{}
	for _, l := range strings.Split(out.String(), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "level" {
			lines[f[1]] = l
		}
	}
	if strings.Contains(lines["add-1x"], "degenerate") || !strings.Contains(lines["fixed-2x"], "degenerate") {
		t.Errorf("degenerate marks:\n%s", out.String())
	}
	if s := out.String(); !strings.Contains(s, "; unflagged ks leaves the flagged runs out") || strings.Contains(s, "auc") {
		t.Errorf("the footer names a column the set does not print:\n%s", s)
	}

	one := summariseSilent([]silentRow{silentRowOf("add-1x", 0, 0.2, 0.1, 0.3, 0.2, 1, 1)}, 4, 1)
	if one.PermAlpha != nil || one.Levels[0].KSPermHits != nil || one.Levels[0].KSPermWilson != nil {
		t.Errorf("C = 4 leaves no alpha: %s", encode(t, one))
	}
	out.Reset()
	printSilentSummary(&out, one)
	if !strings.Contains(out.String(), "ks and tv of one run: its values, not medians") {
		t.Errorf("one run:\n%s", out.String())
	}
}

// a run scored by hand: flows 0 and 2 of four silent, flow 2 without a gap,
// gaps in ms of flow 0 {10, 10, 10}, of 1 {5, 15, 12} and of 3 {4, 16, 11}
func TestScoreSilentOfARun(t *testing.T) {
	ms := func(v ...float64) []float64 {
		for i := range v {
			v[i] /= 1000
		}
		return v
	}
	gaps := [][]float64{ms(10, 10, 10), ms(5, 15, 12), {}, ms(4, 16, 11)}
	row := silentRow{Silent: 2, NullFlows: []int{1, 2}}
	scoreSilent(&row, gaps, []bool{true, false, true, false})
	// A {10, 10, 10} against B {4, 5, 11, 12, 15, 16}: after 10, 1 against
	// 2/6, D 2/3
	if row.GapsSilent != 3 || row.GapsTalking != 6 || !is(row.KS, 2.0/3) || row.Degenerate != "" {
		t.Fatalf("row %s", encode(t, row))
	}
	// the six partitions, D as the largest gap of the ECDFs: {0,1} A {5, 10,
	// 10, 10, 12, 15} B {4, 11, 16}, 4/6 - 1/3 after 10, D 1/3; {0,2} 2/3;
	// {0,3} A {4, 10, 10, 10, 11, 16} B {5, 12, 15}, 5/6 - 1/3 after 11, D
	// 1/2; {1,2}, {1,3} and {2,3} are the complements of {0,3}, {0,2} and
	// {0,1}, D 1/2, 2/3 and 1/3. Two reach 2/3: p 2/6
	if !is(row.KSPermP, 2.0/6) {
		t.Errorf("ks_perm_p %s, want 1/3", dash(row.KSPermP))
	}
	// the null {1, 2} is the partition {1,2} above, D 1/2
	if !is(row.KSNull, 0.5) {
		t.Errorf("ks_null %s, want 1/2", dash(row.KSNull))
	}
	empty := silentRow{Silent: 1, NullFlows: []int{0}}
	scoreSilent(&empty, gaps, []bool{false, false, true, false})
	if empty.Degenerate != "empty_group" || empty.KS != nil || empty.KSPermP != nil || empty.TVPermP != nil {
		t.Errorf("an empty group: %s", encode(t, empty))
	}
}

// C(10, 2) = 45; C(23, 4) = 23*22*21*20/24 = 8855 and C(24, 4) =
// 24*23*22*21/24 = 10626 on the two sides of 10000, C(24, 20) the same by
// symmetry; C(10000, 1) = 10000 is the limit itself; the product for
// C(64, 32) passes the range of int64
func TestPartitionsWithin(t *testing.T) {
	for _, c := range []struct {
		n, k int
		want bool
	}{{10, 2, true}, {23, 4, true}, {23, 19, true}, {24, 4, false}, {24, 20, false}, {10000, 1, true}, {10001, 1, false}, {64, 32, false}} {
		if got := partitionsWithin(c.n, c.k, maxPartitions); got != c.want {
			t.Errorf("C(%d, %d) within %d: %v, want %v", c.n, c.k, maxPartitions, got, c.want)
		}
	}
}

func TestSilentRefusesFlagsAndACoarseClock(t *testing.T) {
	for _, c := range []struct {
		want string
		args []string
	}{
		{"-silent requires -set silent", []string{"-set", "main", "-silent", "2"}},
		{"-silent 0", []string{"-set", "silent", "-silent", "0"}},
		{"-silent 10", []string{"-set", "silent", "-silent", "10"}},
		{"-silent 4", []string{"-set", "silent", "-flows", "4", "-silent", "4"}},
		{"-silent 15 of -flows 30: more than 10000 partitions", []string{"-set", "silent", "-flows", "30", "-silent", "15"}},
		{"-silent 32 of -flows 64: more than 10000 partitions", []string{"-set", "silent", "-flows", "64", "-silent", "32"}},
		{"-train does not apply", []string{"-set", "silent", "-train", "3"}},
		{"-corridor does not apply", []string{"-set", "silent", "-corridor", "0.2"}},
		{"-claims does not apply", []string{"-set", "silent", "-claims", "2"}},
		{"-net requires", []string{"-set", "silent", "-net", "wan30"}},
	} {
		dir := t.TempDir()
		var out, errOut bytes.Buffer
		status := command(append(c.args, "-rev", "abc", "-out", dir), &out, &errOut)
		if status != 2 || !strings.Contains(errOut.String(), c.want) {
			t.Errorf("%v: status %d, stderr %q; want 2 with %q", c.args, status, errOut.String(), c.want)
		}
		empty(t, dir)
	}
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	status := silent(silentFlags{flows: 4, hops: 3, silent: 1, duration: time.Second, send: 200 * time.Millisecond, repeats: 1,
		seed: 1, suite: jcrypto.SuiteC25519, rev: "abc", out: dir, now: coarseClock()}, &out, &errOut)
	if status != 2 || !strings.Contains(errOut.String(), "500µs") {
		t.Errorf("a coarse clock: status %d, stderr %q", status, errOut.String())
	}
	empty(t, dir)
}
