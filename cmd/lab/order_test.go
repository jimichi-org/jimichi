package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/jimichi-org/jimichi/lab"
)

func TestRunOrderKnownAnswer(t *testing.T) {
	if got, want := runOrder(157, 2, 3, false), []slot{{0, 0}, {0, 1}, {0, 2}, {1, 0}, {1, 1}, {1, 2}}; !slices.Equal(got, want) {
		t.Fatalf("by variant: %v, want %v", got, want)
	}
	// math/rand keeps the values of a seeded source, so an order written down
	// before a series stays the order the series runs in
	for _, c := range []struct {
		seed int64
		want [][]int
	}{
		{157, [][]int{{3, 2, 1, 0, 4, 5, 6}, {0, 5, 6, 2, 1, 3, 4}, {1, 0, 4, 3, 5, 2, 6}}},
		{158, [][]int{{4, 0, 2, 3, 6, 1, 5}, {1, 0, 2, 3, 6, 5, 4}, {5, 0, 1, 6, 2, 3, 4}}},
	} {
		got := runOrder(c.seed, 7, 28, true)
		if len(got) != 196 {
			t.Fatalf("seed %d: %d runs, want 196", c.seed, len(got))
		}
		first := map[int]bool{}
		for r := range 28 {
			var block []int
			for _, s := range got[7*r : 7*r+7] {
				if s.repeat != r {
					t.Fatalf("seed %d: a run of repeat %d inside repeat %d", c.seed, s.repeat, r)
				}
				block = append(block, s.variant)
			}
			if r < len(c.want) && !slices.Equal(block, c.want[r]) {
				t.Errorf("seed %d, repeat %d: %v, want %v", c.seed, r, block, c.want[r])
			}
			first[block[0]] = true
			slices.Sort(block)
			if !slices.Equal(block, []int{0, 1, 2, 3, 4, 5, 6}) {
				t.Errorf("seed %d, repeat %d holds the variants %v", c.seed, r, block)
			}
		}
		if len(first) != 7 {
			t.Errorf("seed %d: only the variants %v ever run first", c.seed, first)
		}
	}
}

func TestShuffledOrderOnTheCommandLine(t *testing.T) {
	run := func(args ...string) ([]lab.Config, []result, []summary, string) {
		t.Helper()
		s := &standIn{}
		s.install(t)
		status, _, stderr, dir := runCommand(t, append([]string{"-flows", "2", "-duration", "1s", "-repeats", "3", "-seed", "157"}, args...)...)
		if status != 0 {
			t.Fatalf("status %d, stderr %q", status, stderr)
		}
		return s.calls, readNetReport[[]result](t, dir, "correlation-"), readNetReport[[]summary](t, dir, "summary-"), dir
	}
	variants := variantSet("main")
	check := func(name string, order []slot, args ...string) {
		t.Helper()
		calls, rows, sum, _ := run(args...)
		if len(calls) != 21 || len(rows) != 21 || len(sum) != 7 {
			t.Fatalf("%s: %d runs, %d rows, %d summary lines", name, len(calls), len(rows), len(sum))
		}
		for i, s := range order {
			v := variants[s.variant]
			c, r := calls[i], rows[i]
			if c.Seed != lab.Derive(157, uint64(s.repeat)) || c.Mode != v.cfg.Mode || c.Rate != v.cfg.Rate || c.CoverEvery != v.cfg.CoverEvery {
				t.Errorf("%s: run %d has seed %d, mode %v, rate %v and cover %v, want %s of repeat %d", name, i, c.Seed, c.Mode, c.Rate, c.CoverEvery, v.label, s.repeat)
			}
			if r.Traffic != v.label || r.Repeat != s.repeat || r.OrderIndex != i {
				t.Errorf("%s: row %d is %s, repeat %d, at %d, want %s, repeat %d", name, i, r.Traffic, r.Repeat, r.OrderIndex, v.label, s.repeat)
			}
		}
		for i, s := range sum {
			if s.Traffic != variants[i].label || s.Runs != 3 {
				t.Errorf("%s: summary line %d is %s over %d runs, want %s over 3", name, i, s.Traffic, s.Runs, variants[i].label)
			}
		}
	}
	plain := runOrder(157, 7, 3, false)
	check("no flag", plain)
	check("variants", plain, "-order", "variants")
	check("shuffled", runOrder(157, 7, 3, true), "-order", "shuffled")

	// the profiles of a repeat stay next to each other inside the variant
	calls, rows, sum, dir := run("-order", "shuffled", "-net", "lan,wan30")
	if len(calls) != 42 || len(sum) != 14 {
		t.Fatalf("two profiles: %d runs, %d summary lines", len(calls), len(sum))
	}
	for i, s := range runOrder(157, 7, 3, true) {
		a, b := rows[2*i], rows[2*i+1]
		if a.Traffic != variants[s.variant].label || b.Traffic != a.Traffic || a.Repeat != s.repeat || b.Repeat != s.repeat || a.NetProfile == b.NetProfile {
			t.Errorf("block %d: %s %d %s and %s %d %s", i, a.Traffic, a.Repeat, a.NetProfile, b.Traffic, b.Repeat, b.NetProfile)
		}
	}
	var compared, want []string
	for _, c := range readNetReport[[]comparison](t, dir, "compare-") {
		compared = append(compared, c.Traffic)
	}
	for _, v := range variants {
		want = append(want, v.label)
	}
	if !slices.Equal(compared, want) {
		t.Errorf("two profiles: the compare lines are %v, want %v", compared, want)
	}
}

func TestOrderFlagRefusals(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-order", "random"}, `-order "random": variants or shuffled`},
		{[]string{"-order", "shuffled", "-set", "paced"}, "-order requires -set main"},
		{[]string{"-order", "variants", "-set", "cover"}, "-order requires -set main"},
	} {
		status, _, stderr, _ := runCommand(t, c.args...)
		if status != 2 || !strings.Contains(stderr, c.want) {
			t.Errorf("%v: status %d, stderr %q, want %q", c.args, status, stderr, c.want)
		}
	}
}
