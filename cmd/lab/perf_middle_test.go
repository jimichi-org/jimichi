package main

import (
	"bytes"
	"errors"
	"math"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/lab/perf"
)

// Forwarded of the middle goes from 1000 to 21000 over 2 s of its clock with
// 1 s of its CPU: 20000 crossings are 10000 cells, T = 10000/2 = 5000 cells/s
// and c = 1e9 ns / 10000 = 100000 ns a cell. An odd 20001 is still 10000, and
// a counter that went back gives none
func TestMiddleRateKnownAnswer(t *testing.T) {
	cells := middleCells(1000, 21000)
	if cells != 10000 {
		t.Fatalf("%d cells, want 10000", cells)
	}
	if r := metrics.CounterRate(0, cells, 2*time.Second); r != 5000 {
		t.Errorf("T %v, want 5000", r)
	}
	if c := metrics.CostPerCell(time.Second, cells); c != 100000 {
		t.Errorf("c %v ns, want 100000", c)
	}
	if n := middleCells(1000, 21001); n != 10000 {
		t.Errorf("odd difference: %d cells, want 10000", n)
	}
	if n := middleCells(5, 3); n != 0 || !math.IsNaN(metrics.CostPerCell(time.Second, n)) {
		t.Errorf("a counter that went back: %d cells", n)
	}
}

// the middle part runs only when asked: the plan of all four parts adds 2
// suites x 2 levels x 3 core counts x 5 circuit steps = 60 cells to the 92 of
// the default, 152, and m = 2 x (1 + 1 + 3 + 3) = 16; its cells have three
// hops and come after those of the node
func TestPerfPlanWithTheMiddle(t *testing.T) {
	p := perfPlan{parts: []string{"latency", "chain", "node", "middle"}, levels: []string{"all", "nolock"},
		cores: []int{1, 2, 4}, circuits: []int{1, 2, 4, 8, 16}, ladder: []int{4, 8, 16, 32, 64}}
	cells := p.cells()
	if len(cells) != 152 {
		t.Fatalf("%d cells, want 152", len(cells))
	}
	if m := perfClaims(p.parts, p.cores); m != 16 {
		t.Errorf("m %d, want 16", m)
	}
	middle := 0
	for i, c := range cells {
		if c.part != "middle" {
			continue
		}
		middle++
		if c.hops != 3 || i < 92 {
			t.Errorf("cell %d: middle with %d hops", i, c.hops)
		}
	}
	if middle != 60 {
		t.Errorf("%d middle cells, want 60", middle)
	}
	if !nodeLike("middle") || !nodeLike("node") || nodeLike("chain") || nodeLike("latency") {
		t.Error("nodeLike")
	}
}

// a plan of the middle alone needs the topology the node part builds: without
// it p.topo.Node is empty and the cell would slice past its end
func TestPerfMiddlePlan(t *testing.T) {
	lan, err := lab.ParseProfiles("lan")
	if err != nil {
		t.Fatal(err)
	}
	f := perfFlags{explicit: map[string]bool{"perf-parts": true, "perf-keymem": true},
		parts: "middle", keymem: "nolock", cores: "1", circuits: "1,2", ladder: "4,8", inflight: 2,
		warmup: 100 * time.Millisecond, duration: time.Second, flows: 4, send: 20 * time.Millisecond,
		plateau: 0.05, margin: 0.05, maxForeign: 0.25, maxStall: 100 * time.Millisecond,
		maxStallLatency: 25 * time.Millisecond, quiet: 100 * time.Millisecond,
		repeats: 1, seed: 1, rev: testRev, out: t.TempDir(), net: netCtx{profile: lan[0]}}
	var errOut bytes.Buffer
	if runtime.GOOS != "linux" {
		f.explicit["perf-keymem"] = false
		if _, code := planPerf(f, &errOut); code != 2 || !strings.Contains(errOut.String(), "node and middle parts need linux") {
			t.Fatalf("exit %d, stderr %q", code, errOut.String())
		}
		return
	}
	if _, err := perf.Topology(1); errors.Is(err, perf.ErrCoresUnavailable) {
		t.Skipf("cores_unavailable: %v", err)
	}
	plan, code := planPerf(f, &errOut)
	if code != 0 {
		t.Fatalf("planPerf exit %d: %s", code, errOut.String())
	}
	if len(plan.topo.Node) < 1 || plan.m != 2 {
		t.Fatalf("topology %+v, m %d", plan.topo, plan.m)
	}
	cfg := lab.Config{Hops: 3, Flows: 2, Window: plan.inflight, FullPayload: true, Middle: &client.Node{}, Net: plan.net.profile.Network}
	if err := lab.Validate(cfg); err != nil {
		t.Fatalf("the middle part under lan: %v", err)
	}
}

// the node and the middle of one core count saturate apart: three repeats of
// both suites at k 1 and 2, flat at 100 and 300, the node bound by its CPU in
// every run and the middle by the generator. The node's suite ratio is 300/100
// = 3; the middle has no saturation, so its ratio is null and unsaturated, as
// it would not be if the two parts shared one record of saturation
func TestPerfMiddleSaturatesApart(t *testing.T) {
	c, g := jcrypto.SuiteC25519.String(), jcrypto.SuiteGOST.String()
	var rows []perfRow
	for _, part := range []string{"node", "middle"} {
		bound := "node_cpu"
		if part == "middle" {
			bound = "generator"
		}
		for r := range 3 {
			for _, k := range []int{1, 2} {
				rows = append(rows,
					synthRow(rowSpec{part: part, suite: c, keymem: "heap", repeat: r, a: 1, b: k, value: 100, bound: bound}),
					synthRow(rowSpec{part: part, suite: g, keymem: "heap", repeat: r, a: 1, b: k, value: 300, bound: bound}))
			}
		}
	}
	s := summarisePerf(rows, testPlan([]string{"node", "middle"}, []string{"heap"}, nil, []int{1}, []int{1, 2}, 4))
	seen := map[string]bool{}
	for _, e := range s.Suites {
		if e.Metric != "node_cells_per_s" {
			continue
		}
		seen[e.Part] = true
		switch e.Part {
		case "node":
			if e.Ratio.Median == nil || !near(*e.Ratio.Median, 3) || e.Reason != "" {
				t.Errorf("node: %+v, want ratio 3", e)
			}
		case "middle":
			if e.Ratio.Median != nil || e.Reason != "unsaturated" {
				t.Errorf("middle: %+v, want null and unsaturated", e)
			}
		}
	}
	if !seen["node"] || !seen["middle"] {
		t.Fatalf("suite ratios of %v", seen)
	}
	for _, x := range s.Saturation {
		if x.Part == "middle" && (x.Sat != nil || x.Reason != "generator") {
			t.Errorf("middle saturation %+v, want none for the generator", x)
		}
	}
}
