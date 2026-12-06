package main

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
)

// the run of TestLabelledCellsOfARun with relay clocks: the reply k frames
// back is no longer that of the cell, so r_idx is not built and a cell needs
// only g_prev and the next frame back. Flow 0 keeps its three cells, 20, 35
// and 40, without the fifth column; flow 1's 50, undefined by index for want
// of a third frame back, is now a cell: g_prev 50 - 30 = 20, g_next 70 - 50 =
// 20, dev |20 - 17| = 3 against the median 17 of its gaps 14 and 20 in the
// window, r_next 55 - 50 = 5 ms; 16 stays undefined for want of g_prev. Six
// frames in the window, 3 + 2 + 1. This holds the behaviour of cae1ad0 under
// clocks: it passes before the plan and proves nothing new
func TestLabelledCellsUnderRelayClocks(t *testing.T) {
	run := labelledRunOfSection4()
	run.Config.RelayPeriod = 95 * time.Millisecond
	cells, payload, ok := labelledCells(run)
	if !ok || payload != 4 {
		t.Fatalf("ok %v with %d payload labels, want true and 4", ok, payload)
	}
	want := [][]float64{
		{0.010, 0.015, 0, 0.002},
		{0.015, 0.005, 0.005, 0.006},
		{0.005, 0.020, 0.005, 0.001},
		{0.014, 0.020, 0.003, 0.025},
		{0.020, 0.020, 0.003, 0.005},
	}
	if len(cells.Rows) != len(want) || !slices.Equal(cells.Truth, []bool{true, false, true, false, true}) ||
		!slices.Equal(cells.Flow, []int{0, 0, 0, 1, 1}) || cells.Undefined != 1 {
		t.Fatalf("cells %+v", cells)
	}
	for i, r := range want {
		if len(cells.Rows[i]) != len(r) {
			t.Fatalf("row %d: %v, want %v", i, cells.Rows[i], r)
		}
		for j, v := range r {
			if !nearly(cells.Rows[i][j], v) {
				t.Errorf("row %d: %v, want %v", i, cells.Rows[i], r)
				break
			}
		}
	}
	if base := coverBase(run, "both-2x"); base.Cells != 6 || base.RelayPeriod != "95ms" {
		t.Errorf("%d cells in the window with relay period %s, want 6 = 3 + 2 + 1 and 95ms", base.Cells, base.RelayPeriod)
	}
}

// the case of TestScoreRunKnownAnswer without the fifth column, as a level
// with relay clocks gives it: the direction is still r_next alone, AUC 5/6 of
// the discriminant and of r_next, and r_idx has no AUC and is not listed as
// unused, since it is not a column at all
func TestScoreRunWithoutRIdx(t *testing.T) {
	d, claim := scoreRunCase()
	cut := func(rows [][]float64) [][]float64 {
		out := make([][]float64, len(rows))
		for i, r := range rows {
			out[i] = r[:4]
		}
		return out
	}
	d = trainDirection([]metrics.Cells{{Rows: cut(d.rows), Truth: d.truth, Flow: make([]int, len(d.truth))}})
	claim.Rows = cut(claim.Rows)
	if d.reason != "" || !slices.Equal(featureNames(d.unused), []string{"g_prev", "g_next", "dev"}) {
		t.Fatalf("direction %q leaving out %v", d.reason, featureNames(d.unused))
	}
	shifted, permuted := []bool{false, true, true, true, false}, []bool{false, false, true, true, true}
	s := scoreRun(d, claim, 2, shifted, permuted)
	if !nearly(s.auc, 5.0/6) || !nearly(s.features[metrics.RNext], 5.0/6) || !math.IsNaN(s.features[metrics.RIdx]) {
		t.Errorf("lda auc %v, r_next %v, r_idx %v; want 5/6, 5/6 and NaN", s.auc, s.features[metrics.RNext], s.features[metrics.RIdx])
	}
	row := coverRow{Seed: 1, Flows: 2}
	score(&row, d, claim)
	if row.FeatureAUC.RIdx != nil || !is(row.FeatureAUC.RNext, 5.0/6) || slices.Contains(row.Unused, "r_idx") {
		t.Errorf("row %s", encode(t, row))
	}
}

func clockPlan(t *testing.T) coverPlan {
	t.Helper()
	p, ok := coverPlanNamed("clock")
	if !ok {
		t.Fatal("no clock plan")
	}
	return p
}

// the clock plan claims at both-2x alone: its 17 values give [0.46, 0.54] at
// s 0.2 and m 1, 0.8^17 = 0.0225 <= 0.025, equivalent, while fixed-2x, a
// constant rate as well, makes no claim. Under modes the claim stays at
// fixed-2x, as in TestCorridorOnlyForTheClaimLevel
func TestCorridorOnlyForThePlanClaim(t *testing.T) {
	var rows []coverRow
	for _, traffic := range []string{"fixed-2x", "both-2x"} {
		for r, v := range seventeen {
			rows = append(rows, claimRow(traffic, "constant-rate", r, f(v), nil, nil, nil, nil))
		}
	}
	sum := summarisePlan(rows, clockPlan(t), 0.2, 1)
	fixed, both := sum.Levels[0], sum.Levels[1]
	if sum.Plan != "clock" || fixed.Traffic != "fixed-2x" || both.Traffic != "both-2x" {
		t.Fatalf("summary %s", encode(t, sum))
	}
	if !both.EquivalenceClaim || !is(both.CorridorLow, 0.46) || !is(both.CorridorHigh, 0.54) || deref(both.Corridor) != "equivalent" {
		t.Errorf("both-2x: %s", encode(t, both))
	}
	if fixed.EquivalenceClaim || fixed.CorridorLow != nil || fixed.CorridorHigh != nil || fixed.Corridor != nil {
		t.Errorf("fixed-2x: %s", encode(t, fixed))
	}
	modesRows := slices.Clone(rows[:17])
	for r, v := range seventeen {
		modesRows = append(modesRows, claimRow("add-1x", "immediate", r, f(v), nil, nil, nil, nil))
	}
	m := summariseCover(modesRows, 0.2, 1)
	for _, l := range m.Levels {
		if l.EquivalenceClaim != (l.Traffic == "fixed-2x") || (l.Corridor != nil) != l.EquivalenceClaim {
			t.Errorf("modes %s: %s", l.Traffic, encode(t, l))
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if m.Plan != "" || strings.Contains(string(raw), `"plan"`) {
		t.Errorf("the modes summary carries a plan: %s", raw)
	}
}

// eight repeats of both levels; fixed-2x lies above both-2x by 0.01 (r + 1)
// in lda_auc at r 0..5 and in r_next at r 0..6, lda_auc is equal at r 6, and
// r 7 is broken at both-2x. lda_auc: 7 pairs, one dropped, six nonzero
// differences all positive, W = 1 + ... + 6 = 21, exact two-sided p 2/2^6 =
// 0.03125. r_next: 7 pairs, seven positive, W 28, p 2/2^7 = 0.015625. Holm
// of two: 2 * 0.015625 = 0.03125, then max(0.03125, 0.03125) = 0.03125
func TestClockFamilyKnownAnswer(t *testing.T) {
	var rows []coverRow
	for r := 0; r < 8; r++ {
		up := 0.01 * float64(r+1)
		fixed := claimRow("fixed-2x", "constant-rate", r, f(0.5+up), nil, nil, nil, nil)
		fixed.FeatureAUC.RNext = f(0.5 + up)
		both := claimRow("both-2x", "constant-rate", r, f(0.5), nil, nil, nil, nil)
		both.FeatureAUC.RNext = f(0.5)
		if r == 6 {
			both.AUC = f(0.5 + up)
		}
		if r == 7 {
			both.RelayBrokenCircuits = 1
		}
		rows = append(rows, both, fixed)
	}
	sum := summarisePlan(rows, clockPlan(t), 0.2, 1)
	if len(sum.Levels) != 2 || sum.Levels[0].Traffic != "both-2x" || len(sum.Tests) != 6 {
		t.Fatalf("summary %s", encode(t, sum))
	}
	families := map[string]int{}
	for _, c := range sum.Tests {
		families[c.Family]++
	}
	if families["null"] != 4 || families["clock"] != 2 {
		t.Errorf("families %v, want null 4 and clock 2", families)
	}
	for i, c := range []struct {
		name          string
		pairs, drop   int
		w, p, holm    float64
		method, kind  string
		effectPresent bool
	}{
		{"lda_auc", 7, 1, 21, 0.03125, 0.03125, "exact", "clock", true},
		{"feature_auc_r_next", 7, 1, 28, 0.015625, 0.03125, "exact", "clock", true},
	} {
		got := sum.Tests[4+i]
		if got.Family != c.kind || got.Name != c.name || got.Pairs != c.pairs || got.DroppedPairs != c.drop ||
			!is(got.Statistic, c.w) || !is(got.P, c.p) || !is(got.Holm, c.holm) || got.Method != c.method {
			t.Errorf("test %s: %s", c.name, encode(t, got))
		}
	}
}

func TestCoverVariantsKeepTheirLevels(t *testing.T) {
	add := variant{"add-1x", lab.Config{CoverEvery: 200 * time.Millisecond, LabelCells: true}}
	fixed := variant{"fixed-2x", lab.Config{Mode: client.ConstantRate, Rate: 100 * time.Millisecond, LabelCells: true}}
	// 100 ms * 95/100 = 95 ms
	both := variant{"both-2x", lab.Config{Mode: client.ConstantRate, Rate: 100 * time.Millisecond, RelayPeriod: 95 * time.Millisecond, LabelCells: true}}
	if got := coverVariants(); !reflect.DeepEqual(got, []variant{add, fixed}) {
		t.Errorf("cover variants %+v", got)
	}
	want := []coverPlan{
		{name: "modes", levels: []variant{add, fixed}, claim: "fixed-2x", family: "modes", pairs: []string{"lda_auc", "ks_excess", "tv_excess"}},
		{name: "clock", levels: []variant{fixed, both}, claim: "both-2x", family: "clock", pairs: []string{"lda_auc", "feature_auc_r_next"}},
	}
	if got := coverPlans(); !reflect.DeepEqual(got, want) {
		t.Errorf("plans %+v", got)
	}
	for _, p := range want {
		for _, v := range p.pairs {
			if pairValues[v] == nil {
				t.Errorf("plan %s pairs %s, which has no value", p.name, v)
			}
		}
	}
}

func TestCoverPlanFlags(t *testing.T) {
	for _, c := range []struct {
		want string
		args []string
	}{
		{"-cover-plan requires -set cover", []string{"-set", "main", "-cover-plan", "clock"}},
		{"-cover-plan requires -set cover", []string{"-set", "silent", "-cover-plan", "modes"}},
		{`-cover-plan "phase": modes or clock`, []string{"-set", "cover", "-cover-plan", "phase"}},
		{"-cover-plan clock runs on lan only", []string{"-set", "cover", "-cover-plan", "clock", "-net", "wan30"}},
	} {
		dir := t.TempDir()
		var out, errOut bytes.Buffer
		status := command(append(c.args, "-rev", "abc", "-out", dir), &out, &errOut)
		if status != 2 || !strings.Contains(errOut.String(), c.want) {
			t.Errorf("%v: status %d, stderr %q; want 2 with %q", c.args, status, errOut.String(), c.want)
		}
		empty(t, dir)
	}
}

// the relays of both-2x send padding where their queue is empty at a tick,
// which only a relay on its own clock does: the period reached the nodes, not
// only the row. fixed-2x forwards at once and pads nothing
func TestBothLevelRunsRelayClocks(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a live chain")
	}
	for _, c := range []struct {
		v       variant
		padding bool
	}{{bothLevel(), true}, {coverVariants()[1], false}} {
		cfg := c.v.cfg
		cfg.Hops, cfg.Flows, cfg.Duration, cfg.SendEvery, cfg.Seed = 3, 2, time.Second, 200*time.Millisecond, 5
		run, err := lab.Execute(cfg)
		if err != nil {
			t.Fatalf("%s: %v", c.v.label, err)
		}
		if (run.RelayPadding > 0) != c.padding {
			t.Errorf("%s: %d padding cells from the relays", c.v.label, run.RelayPadding)
		}
	}
}
