package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/lab/perf"
)

// the node part starts the test binary as its child
func TestMain(m *testing.M) {
	if handled, code := perf.MaybeRunChild(os.Args[1:]); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

var testRev = strings.Repeat("0123456789", 4)

func TestPerfRefusals(t *testing.T) {
	perfArgs := func(extra ...string) []string {
		return append([]string{"-set", "perf", "-rev", testRev, "-perf-parts", "latency,chain"}, extra...)
	}
	type perfCase struct {
		name string
		args []string
		want string
	}
	cases := []perfCase{
		{"perf flag without the set", []string{"-perf-cores", "1"}, "requires -set perf"},
		{"bench flag without the set", []string{"-bench-in", "x"}, "requires -set bench"},
		{"suite", perfArgs("-suite", "gost"), "-suite does not apply"},
		{"hops", perfArgs("-hops", "2"), "-hops does not apply"},
		{"positional", perfArgs("extra"), "positional"},
		{"inflight 0", perfArgs("-perf-inflight", "0"), "-perf-inflight"},
		{"inflight 65", perfArgs("-perf-inflight", "65"), "-perf-inflight"},
		{"flows down", perfArgs("-perf-flows", "8,4"), "-perf-flows"},
		{"flows one step", perfArgs("-perf-flows", "8"), "-perf-flows"},
		{"circuits over 64", perfArgs("-perf-cores", "1,2", "-perf-circuits", "1,40"), "exceed 64"},
		{"circuits one step", perfArgs("-perf-circuits", "4"), "-perf-circuits"},
		{"cores down", perfArgs("-perf-cores", "2,1"), "-perf-cores"},
		{"rev", []string{"-set", "perf", "-rev", "abc", "-perf-parts", "latency"}, "-rev"},
		{"claims below m", perfArgs("-claims", "3"), "-claims 3 below the 4"},
		{"warmup half", perfArgs("-duration", "2s", "-perf-warmup", "1s"), "-perf-warmup"},
		{"plateau", perfArgs("-perf-plateau", "0"), "-perf-plateau"},
		{"margin", perfArgs("-perf-margin", "1"), "-perf-margin"},
		{"foreign", perfArgs("-perf-max-foreign", "-1"), "-perf-max-foreign"},
		{"stall 0", perfArgs("-perf-max-stall", "0"), "-perf-max-stall 0s: above 0 and below the window"},
		{"stall negative", perfArgs("-perf-max-stall", "-1ms"), "-perf-max-stall -1ms"},
		{"stall the window", perfArgs("-perf-max-stall", "8s"), "-perf-max-stall 8s"},
		{"latency stall 0", perfArgs("-perf-max-stall-latency", "0"), "-perf-max-stall-latency 0s"},
		{"latency stall the window", perfArgs("-perf-max-stall-latency", "10s"), "-perf-max-stall-latency 10s"},
		{"quiet 0", perfArgs("-perf-quiet", "0"), "-perf-quiet 0s: above 0 and at most -duration"},
		{"quiet over the run", perfArgs("-perf-quiet", "11s"), "-perf-quiet 11s"},
		{"repeats", perfArgs("-repeats", "0"), "-repeats"},
		{"repeats over", perfArgs("-repeats", "1001"), "-repeats"},
		{"flows", perfArgs("-flows", "65"), "-flows"},
		{"duration", perfArgs("-duration", "500ms"), "-duration"},
		{"parts twice", perfArgs("-perf-parts", "latency,latency"), "-perf-parts"},
		{"parts unknown", perfArgs("-perf-parts", "exit"), "-perf-parts"},
		{"bench with a run flag", []string{"-set", "bench", "-bench-in", ".", "-rev", testRev, "-duration", "1s"}, "-duration does not apply"},
		{"bench without input", []string{"-set", "bench", "-rev", testRev}, "-bench-in"},
		{"bench with perf flag", []string{"-set", "bench", "-perf-cores", "1"}, "requires -set perf"},
	}
	if runtime.GOOS != "linux" {
		cases = append(cases,
			perfCase{"node off linux", perfArgs("-perf-parts", "node"), "node and middle parts need linux"},
			perfCase{"middle off linux", perfArgs("-perf-parts", "middle", "-perf-cores", "1", "-perf-circuits", "1,2"), "node and middle parts need linux"},
			perfCase{"keymem off linux", perfArgs("-perf-keymem", "all"), "-perf-keymem needs linux"},
		)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := command(c.args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), c.want) {
				t.Fatalf("exit %d, stderr %q; want 2 and %q", code, errOut.String(), c.want)
			}
		})
	}
	t.Run("bench input files", func(t *testing.T) {
		for _, name := range []string{"notes.txt", "call-01.txt", "call-0.txt"} {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, name), []byte(realCPU1), 0o644); err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			if code := command([]string{"-set", "bench", "-bench-in", dir, "-rev", testRev}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "not a call-<k>.txt") {
				t.Fatalf("%s: exit %d, stderr %q", name, code, errOut.String())
			}
		}
	})
}

func TestPerfOrderIsSeeded(t *testing.T) {
	a, b, c := perfOrder(5, 0, 68), perfOrder(5, 0, 68), perfOrder(5, 1, 68)
	if !slices.Equal(a, b) {
		t.Fatal("one seed and repeat gave two orders")
	}
	if slices.Equal(a, c) {
		t.Fatal("two repeats gave one order")
	}
	sorted := slices.Clone(a)
	slices.Sort(sorted)
	for i, v := range sorted {
		if v != i {
			t.Fatalf("order %v is not a permutation", a)
		}
	}
}

func TestSeriesEligibleOnlyOnLinux(t *testing.T) {
	if seriesEligible("windows") || !seriesEligible("linux") {
		t.Fatal("only linux rows go into a series")
	}
}

// synthetic rows of the summary, each built clean unless told otherwise
type rowSpec struct {
	part, suite, keymem string
	repeat, a, b        int // latency: hops; chain: flows; node: cores and circuits per core
	value               float64
	bound               string
	foreign             *float64
	noisy, warmup       bool
	stalled, unchecked  bool
}

func synthRow(s rowSpec) perfRow {
	r := perfRow{Part: s.part, Suite: s.suite, KeyMemLevel: s.keymem, Repeat: s.repeat, ForeignCores: s.foreign, Noisy: s.noisy, Warmup: s.warmup, Stalled: s.stalled,
		NoiseChecked: !s.unchecked}
	v := opt(s.value)
	switch s.part {
	case "latency":
		r.Hops = intp(s.a)
		r.perfLatency = &perfLatency{P50: v}
	case "chain":
		r.Hops, r.Flows = intp(3), intp(s.a)
		r.perfChain = &perfChain{Throughput: v}
		r.perfGoodput = &perfGoodput{Mean: v}
	case "node", "middle":
		r.perfNode = &perfNode{Cores: s.a, PerCore: s.b, NodeRate: v, CorePerCell: v, Bound: s.bound, AffinityOK: true}
	}
	return r
}

func testPlan(parts []string, levels []string, ladder, cores, circuits []int, claims int) perfPlan {
	return perfPlan{parts: parts, levels: levels, ladder: ladder, cores: cores, circuits: circuits, claims: claims,
		margin: 0.05, plateau: 0.05, foreign: 0.25, seed: 1}
}

func fp(v float64) *float64 { return &v }

func TestPerfSummaryKnownAnswer(t *testing.T) {
	c := jcrypto.SuiteC25519.String()
	g := jcrypto.SuiteGOST.String()

	t.Run("increment per hop", func(t *testing.T) {
		// h1 {100, 110, 120}, h2 {150, 170, 160}: differences {50, 60, 40},
		// median 50, no interval at 3 pairs
		var rows []perfRow
		for r, v := range []float64{100, 110, 120} {
			rows = append(rows, synthRow(rowSpec{part: "latency", suite: c, keymem: "heap", repeat: r, a: 1, value: v}))
		}
		for r, v := range []float64{150, 170, 160} {
			rows = append(rows, synthRow(rowSpec{part: "latency", suite: c, keymem: "heap", repeat: r, a: 2, value: v}))
		}
		s := summarisePerf(rows, testPlan([]string{"latency"}, []string{"heap"}, nil, nil, nil, 2))
		for _, in := range s.Increments {
			if in.Suite == c && in.FromHops == 1 && in.Quantile == "p50" {
				if in.Pairs != 3 || *in.Delta.Median != 50 || in.Delta.Low != nil {
					t.Fatalf("increment %+v, want 3 pairs, median 50, no interval", in)
				}
				return
			}
		}
		t.Fatal("no increment 1 -> 2")
	})

	chainRows := func(lambda []float64, nolockFirst float64) []perfRow {
		var rows []perfRow
		for r, l := range lambda {
			rows = append(rows,
				synthRow(rowSpec{part: "chain", suite: c, keymem: "nolock", repeat: r, a: 1, value: nolockFirst}),
				synthRow(rowSpec{part: "chain", suite: c, keymem: "nolock", repeat: r, a: 2, value: 1000}),
				synthRow(rowSpec{part: "chain", suite: c, keymem: "all", repeat: r, a: 1, value: 1000}),
				synthRow(rowSpec{part: "chain", suite: c, keymem: "all", repeat: r, a: 2, value: 1000 * l}))
		}
		return rows
	}
	keymemClaim := func(s perfSummary) perfKeyMem {
		for _, k := range s.KeyMem {
			if k.Part == "chain" && k.Suite == c {
				return k
			}
		}
		t.Fatal("no chain claim on c25519")
		return perfKeyMem{}
	}
	lambda := []float64{0.99, 1.01, 1, 1.005, 0.995, 1.002, 0.998, 1.008, 0.992, 1}
	plan := testPlan([]string{"chain"}, []string{"all", "nolock"}, []int{1, 2}, nil, nil, 10)

	t.Run("mlock equivalent", func(t *testing.T) {
		// m 10: alpha/2 = 0.0025; P(K <= 0) = 1/1024 <= 0.0025 < P(K <= 1) =
		// 11/1024, so the interval of 10 values is [x(1), x(10)] = [0.99, 1.01],
		// inside [0.95, 1.05]
		k := keymemClaim(summarisePerf(chainRows(lambda, 1000), plan))
		if k.Verdict != "equivalent" || k.Pairs != 10 || !near(*k.Ratio.Low, 0.99) || !near(*k.Ratio.High, 1.01) || !near(k.CILevel, 0.995) {
			t.Fatalf("claim %+v", k)
		}
		// every value inside the corridor: power 1 from n 9, the series takes 30
		if k.RepeatsForPower == nil || *k.RepeatsForPower != 30 {
			t.Fatalf("repeats_for_power %v, want 30", k.RepeatsForPower)
		}
	})
	t.Run("mlock not shown", func(t *testing.T) {
		wide := slices.Clone(lambda)
		wide[3] = 1.06
		if k := keymemClaim(summarisePerf(chainRows(wide, 1000), plan)); k.Verdict != "not shown" {
			t.Fatalf("claim %+v, want not shown", k)
		}
	})
	t.Run("mlock unsaturated", func(t *testing.T) {
		// the nolock line rises from 500 to 1000: no plateau, no claim
		k := keymemClaim(summarisePerf(chainRows(lambda, 500), plan))
		if k.Verdict != "" || k.Reason != "unsaturated" {
			t.Fatalf("claim %+v, want no verdict, reason unsaturated", k)
		}
	})

	satOf := func(s perfSummary, part, suite string) perfSaturation {
		for _, x := range s.Saturation {
			if x.Part == part && x.Suite == suite && (x.KeyMem == "heap") {
				return x
			}
		}
		t.Fatalf("no saturation of %s %s", part, suite)
		return perfSaturation{}
	}
	t.Run("plateau at the last step", func(t *testing.T) {
		// {1000, 1900, 1850}: |1850-1900| = 50 <= 95, sat 1850 and not 1900;
		// {1000, 1900, 1200}: declined, no sat
		ladder := []int{1, 2, 3}
		var rows []perfRow
		for i, v := range []float64{1000, 1900, 1850} {
			rows = append(rows, synthRow(rowSpec{part: "chain", suite: c, keymem: "heap", a: ladder[i], value: v}))
		}
		for i, v := range []float64{1000, 1900, 1200} {
			rows = append(rows, synthRow(rowSpec{part: "chain", suite: g, keymem: "heap", a: ladder[i], value: v}))
		}
		s := summarisePerf(rows, testPlan([]string{"chain"}, []string{"heap"}, ladder, nil, nil, 2))
		if x := satOf(s, "chain", c); !x.Plateau || *x.Sat != 1850 {
			t.Fatalf("c25519 %+v, want a plateau at 1850", x)
		}
		if x := satOf(s, "chain", g); x.Plateau || x.PlateauReason != "declined" || x.Sat != nil {
			t.Fatalf("gost %+v, want declined and no sat", x)
		}
		// c25519 saturated and gost not: no suite ratio
		for _, e := range s.Suites {
			if e.Part == "chain" && (e.Ratio.Median != nil || e.Reason != "unsaturated") {
				t.Fatalf("suite ratio %+v, want null, reason unsaturated", e)
			}
		}
	})

	t.Run("node classes", func(t *testing.T) {
		for _, tc := range []struct {
			bounds []string
			sat    bool
			reason string
		}{
			{[]string{"node_cpu", "generator", "generator"}, false, "generator"},
			{[]string{"node_cpu", "other", "other"}, false, "unattributed"},
			{[]string{"node_cpu", "node_cpu", "other"}, true, ""},
		} {
			var rows []perfRow
			for r, b := range tc.bounds {
				rows = append(rows,
					synthRow(rowSpec{part: "node", suite: c, keymem: "heap", repeat: r, a: 1, b: 1, value: 100, bound: b}),
					synthRow(rowSpec{part: "node", suite: c, keymem: "heap", repeat: r, a: 1, b: 2, value: 100, bound: b}))
			}
			s := summarisePerf(rows, testPlan([]string{"node"}, []string{"heap"}, nil, []int{1}, []int{1, 2}, 2))
			x := satOf(s, "node", c)
			if (x.Sat != nil) != tc.sat || x.Reason != tc.reason {
				t.Fatalf("classes %v: %+v, want sat %v and reason %q", tc.bounds, x, tc.sat, tc.reason)
			}
		}
	})

	t.Run("cost only when saturated", func(t *testing.T) {
		// c25519 c 100 and gost c 300 in every run, both ladders flat at k 1, 2.
		// node_cpu majority at k 2 on both {node_cpu, node_cpu, other}: c ratio
		// over repeats 0 and 1 is 300/100 = 3, cost of c25519 median 100 over 2
		// runs; generator majority {node_cpu, generator, generator}: repeat 0
		// still pairs, yet the ratio and the cost are null, reason unsaturated
		for _, tc := range []struct {
			bounds []string
			ratio  *float64
			runs   int
			reason string
		}{
			{[]string{"node_cpu", "node_cpu", "other"}, fp(3), 2, ""},
			{[]string{"node_cpu", "generator", "generator"}, nil, 1, "unsaturated"},
		} {
			var rows []perfRow
			for r, b := range tc.bounds {
				for _, k := range []int{1, 2} {
					rows = append(rows,
						synthRow(rowSpec{part: "node", suite: c, keymem: "heap", repeat: r, a: 1, b: k, value: 100, bound: b}),
						synthRow(rowSpec{part: "node", suite: g, keymem: "heap", repeat: r, a: 1, b: k, value: 300, bound: b}))
				}
			}
			s := summarisePerf(rows, testPlan([]string{"node"}, []string{"heap"}, nil, []int{1}, []int{1, 2}, 2))
			found := false
			for _, e := range s.Suites {
				if e.Metric != "node_core_ns_per_cell" {
					continue
				}
				found = true
				if (e.Ratio.Median == nil) != (tc.ratio == nil) || tc.ratio != nil && !near(*e.Ratio.Median, *tc.ratio) || e.Pairs != tc.runs || e.Reason != tc.reason {
					t.Fatalf("classes %v: c ratio %+v, want median %v over %d pairs, reason %q", tc.bounds, e, tc.ratio, tc.runs, tc.reason)
				}
			}
			if !found {
				t.Fatalf("classes %v: no c ratio", tc.bounds)
			}
			for _, k := range s.Cost {
				if k.Suite != c {
					continue
				}
				if k.Runs != tc.runs || k.Reason != tc.reason || (k.Cost.Median == nil) != (tc.ratio == nil) || tc.ratio != nil && *k.Cost.Median != 100 {
					t.Fatalf("classes %v: cost %+v, want %d runs, reason %q", tc.bounds, k, tc.runs, tc.reason)
				}
			}
		}
	})

	t.Run("scaling", func(t *testing.T) {
		// T(1) {10000, 11000}, T(4) {36000, 33000}: E = 36000/40000 = 0.9 and
		// 33000/44000 = 0.75, median 0.825, no interval at 2 pairs
		var rows []perfRow
		for r, v := range []float64{10000, 11000} {
			for _, k := range []int{1, 2} {
				rows = append(rows, synthRow(rowSpec{part: "node", suite: c, keymem: "heap", repeat: r, a: 1, b: k, value: v, bound: "node_cpu"}))
			}
		}
		for r, v := range []float64{36000, 33000} {
			for _, k := range []int{1, 2} {
				rows = append(rows, synthRow(rowSpec{part: "node", suite: c, keymem: "heap", repeat: r, a: 4, b: k, value: v, bound: "node_cpu"}))
			}
		}
		s := summarisePerf(rows, testPlan([]string{"node"}, []string{"heap"}, nil, []int{1, 4}, []int{1, 2}, 4))
		for _, e := range s.Scaling {
			if e.Suite == c && e.Cores == 4 {
				if e.Pairs != 2 || e.DroppedPairs != 0 || !near(*e.Efficiency.Median, 0.825) || e.Efficiency.Low != nil || e.Reason != "" {
					t.Fatalf("scaling %+v, want 2 pairs, median 0.825", e)
				}
				return
			}
		}
		t.Fatal("no scaling at 4 cores")
	})

	t.Run("sensitivity", func(t *testing.T) {
		// all over nolock at flows 2 on four repeats, the last two noisy.
		// c25519: clean {1.0, 1.02}, median 1.01; with the noisy {1.0, 1.02,
		// 1.2, 1.3}, median 1.11; |1.11 - 1.01| = 0.10 > 0.05 * 1.01 = 0.0505,
		// listed. Its reason moves too: all at flows 2 has the median 1010
		// clean, within 0.05 * 1000 of flows 1, so the claim is saturated and
		// its 2 pairs give undefined_interval; with the noisy it is 1110, no
		// plateau, unsaturated. gost: with the noisy {1.0, 1.02, 1.03, 1.04},
		// median 1.025; 0.015 < 0.0505 and 1025 stays on the plateau, not
		// listed
		var rows []perfRow
		for su, lambda := range map[string][]float64{c: {1.0, 1.02, 1.2, 1.3}, g: {1.0, 1.02, 1.03, 1.04}} {
			for r, l := range lambda {
				rows = append(rows,
					synthRow(rowSpec{part: "chain", suite: su, keymem: "nolock", repeat: r, a: 1, value: 1000}),
					synthRow(rowSpec{part: "chain", suite: su, keymem: "nolock", repeat: r, a: 2, value: 1000}),
					synthRow(rowSpec{part: "chain", suite: su, keymem: "all", repeat: r, a: 1, value: 1000}),
					synthRow(rowSpec{part: "chain", suite: su, keymem: "all", repeat: r, a: 2, value: 1000 * l, noisy: r >= 2}))
			}
		}
		s := summarisePerf(rows, testPlan([]string{"chain"}, []string{"all", "nolock"}, []int{1, 2}, nil, nil, 2))
		var listed []string
		for _, x := range s.NoiseSensitivity {
			if x.Section != "keymem" {
				continue
			}
			listed = append(listed, x.Field)
			switch {
			case x.Key != "chain "+c+" flows=2":
				t.Fatalf("sensitivity %+v, want only chain %s flows=2", x, c)
			case x.Field == "median" && (!near(val(x.Point), 1.01) || !near(val(x.PointWithNoisy), 1.11)):
				t.Fatalf("sensitivity %+v, want the median from 1.01 to 1.11", x)
			case x.Field == "reason" && (x.Label != "undefined_interval" || x.LabelWithNoisy != "unsaturated"):
				t.Fatalf("sensitivity %+v, want the reason from undefined_interval to unsaturated", x)
			}
		}
		if !slices.Equal(listed, []string{"median", "reason"}) {
			t.Fatalf("keymem sensitivity %v, want the median and the reason", listed)
		}
		if len(s.NoiseOutcome) != 1 || s.NoiseOutcome[0].Metric != "throughput_msgs_per_s" || s.NoiseOutcome[0].Rows != 0 || s.NoiseOutcome[0].Rho != nil {
			t.Fatalf("noise outcome %+v, want one chain entry without foreign values", s.NoiseOutcome)
		}
	})

	t.Run("sensitivity of a verdict", func(t *testing.T) {
		// c25519 chain on eight repeats, nolock 1000 at both flows, all 1000
		// at flows 1 and 1000 * l at flows 2, the last two noisy. One claim,
		// level 0.95. Clean l {0.99, 1, 1, 1, 1, 1.01}: n 6, P(B <= 0) =
		// 1/64 = 0.016 <= 0.025 < P(B <= 1) = 7/64, so the bounds are the 1st
		// and the 6th: [0.99, 1.01] within [0.95, 1.05], equivalent. With the
		// noisy 1.2 and 1.3: n 8, P(B <= 0) = 1/256 <= 0.025 < 9/256, bounds
		// the 1st and the 8th: [0.99, 1.3], not shown. The median is 1 both
		// times, and all at flows 2 stays at 1000, on the plateau; only the
		// high bound and the verdict are listed
		var rows []perfRow
		for r, l := range []float64{0.99, 1, 1, 1, 1, 1.01, 1.2, 1.3} {
			rows = append(rows,
				synthRow(rowSpec{part: "chain", suite: c, keymem: "nolock", repeat: r, a: 1, value: 1000}),
				synthRow(rowSpec{part: "chain", suite: c, keymem: "nolock", repeat: r, a: 2, value: 1000}),
				synthRow(rowSpec{part: "chain", suite: c, keymem: "all", repeat: r, a: 1, value: 1000}),
				synthRow(rowSpec{part: "chain", suite: c, keymem: "all", repeat: r, a: 2, value: 1000 * l, noisy: r >= 6}))
		}
		s := summarisePerf(rows, testPlan([]string{"chain"}, []string{"all", "nolock"}, []int{1, 2}, nil, nil, 1))
		var listed []string
		for _, x := range s.NoiseSensitivity {
			listed = append(listed, x.Section+" "+x.Field)
			switch {
			case x.Key != "chain "+c+" flows=2":
				t.Fatalf("sensitivity %+v, want only chain %s flows=2", x, c)
			case x.Field == "high" && (!near(val(x.Point), 1.01) || !near(val(x.PointWithNoisy), 1.3)):
				t.Fatalf("sensitivity %+v, want the high bound from 1.01 to 1.3", x)
			case x.Field == "verdict" && (x.Label != "equivalent" || x.LabelWithNoisy != "not shown"):
				t.Fatalf("sensitivity %+v, want the verdict from equivalent to not shown", x)
			}
		}
		if !slices.Equal(listed, []string{"keymem high", "keymem verdict"}) {
			t.Fatalf("sensitivity %v, want the keymem high bound and verdict", listed)
		}
	})

	t.Run("stall shared and unpinned", func(t *testing.T) {
		// three runs of one line: the heartbeat in the load's CPUs, pinned;
		// outside them but unpinned; outside and pinned. Without a heartbeat
		// reading stall_lost_ms is null and the run counts in neither
		var rows []perfRow
		for r, edit := range []func(*perfRow){
			func(x *perfRow) { x.StallShared, x.StallPinned, x.StallLostMs = true, true, opt(0) },
			func(x *perfRow) { x.StallLostMs = opt(0) },
			func(x *perfRow) { x.StallPinned, x.StallLostMs = true, opt(0) },
			func(x *perfRow) {},
		} {
			row := synthRow(rowSpec{part: "chain", suite: c, keymem: "heap", repeat: r, a: 1, value: 1000})
			edit(&row)
			rows = append(rows, row)
		}
		s := summarisePerf(rows, testPlan([]string{"chain"}, []string{"heap"}, []int{1}, nil, nil, 1))
		for _, l := range s.Lines {
			if l.Suite == c {
				if l.Runs != 4 || l.StallSharedRuns != 1 || l.StallUnpinnedRuns != 1 {
					t.Fatalf("line %+v, want 4 runs, 1 shared, 1 unpinned", l)
				}
				return
			}
		}
		t.Fatal("no c25519 line")
	})

	t.Run("noise outcome", func(t *testing.T) {
		// chain, c25519, foreign_cores against throughput. flows 1, the judged
		// runs with the noisy one: x {0.1, 0.2, 0.3, 0.4}, y {100, 300, 200,
		// 400}, centred ranks x {-1.5, -0.5, 0.5, 1.5}, y {-1.5, 0.5, -0.5,
		// 1.5}: Sxy 2.25 - 0.25 - 0.25 + 2.25 = 4, Sxx = Syy = 5. flows 2: x
		// {0.3, 0.1, 0.2}, y {500, 700, 600}, centred x {1, -1, 0}, y {-1, 1,
		// 0}: Sxy -2, Sxx = Syy = 2. Pooled rho = 2/sqrt(7 * 7) = 2/7 over 7
		// pairs. The stalled, unchecked and warmup runs stay out; goodput is
		// the reverse of throughput, so the wrong metric gives -2/7
		var rows []perfRow
		add := func(flows, r int, fc, v float64, edit func(*rowSpec)) {
			s := rowSpec{part: "chain", suite: c, keymem: "heap", repeat: r, a: flows, value: v, foreign: fp(fc)}
			if edit != nil {
				edit(&s)
			}
			row := synthRow(s)
			row.perfGoodput = &perfGoodput{Mean: opt(-v)}
			rows = append(rows, row)
		}
		add(1, 0, 0.1, 100, nil)
		add(1, 1, 0.2, 300, nil)
		add(1, 2, 0.3, 200, nil)
		add(1, 3, 0.4, 400, func(s *rowSpec) { s.noisy = true })
		add(1, 4, 0.05, 1e6, func(s *rowSpec) { s.stalled = true })
		add(1, 5, 0.15, 50, func(s *rowSpec) { s.unchecked = true })
		add(1, 0, 0.01, 1e9, func(s *rowSpec) { s.warmup = true })
		add(2, 0, 0.3, 500, nil)
		add(2, 1, 0.1, 700, nil)
		add(2, 2, 0.2, 600, nil)
		s := summarisePerf(rows, testPlan([]string{"chain"}, []string{"heap"}, []int{1, 2}, nil, nil, 1))
		if len(s.NoiseOutcome) != 1 {
			t.Fatalf("noise outcome %+v, want one entry", s.NoiseOutcome)
		}
		o := s.NoiseOutcome[0]
		if o.Part != "chain" || o.Metric != "throughput_msgs_per_s" || o.Rows != 7 || o.Rho == nil || !near(*o.Rho, 2.0/7) {
			t.Fatalf("noise outcome %+v, rho %v, want chain throughput, 7 rows, rho 2/7", o, val(o.Rho))
		}
	})

	t.Run("sensitivity of the suite ratio", func(t *testing.T) {
		// flows 1 and 2 on four repeats: c25519 1000 everywhere; gost 1000 on
		// repeats 0 and 1, 1200 on the noisy 2 and 3. Both suites reach the
		// plateau with and without the noisy runs (gost medians 1000 and 1000,
		// then 1100 and 1100). gost over c25519 at flows 2: clean {1, 1},
		// median 1; with the noisy {1, 1, 1.2, 1.2}, median 1.1; |1.1 - 1| =
		// 0.1 > 0.05 * 1, listed
		var rows []perfRow
		for r := range 4 {
			for flows := 1; flows <= 2; flows++ {
				v := 1000.0
				if r >= 2 {
					v = 1200
				}
				rows = append(rows,
					synthRow(rowSpec{part: "chain", suite: c, keymem: "heap", repeat: r, a: flows, value: 1000}),
					synthRow(rowSpec{part: "chain", suite: g, keymem: "heap", repeat: r, a: flows, value: v, noisy: r >= 2}))
			}
		}
		s := summarisePerf(rows, testPlan([]string{"chain"}, []string{"heap"}, []int{1, 2}, nil, nil, 1))
		for _, x := range s.NoiseSensitivity {
			if x.Section == "suites" {
				if x.Key != "chain heap flows=2 throughput_msgs_per_s" || !near(*x.Point, 1) || !near(*x.PointWithNoisy, 1.1) {
					t.Fatalf("sensitivity %+v, want chain heap flows=2 from 1 to 1.1", x)
				}
				return
			}
		}
		t.Fatalf("no suites entry in %+v", s.NoiseSensitivity)
	})

	t.Run("stalled", func(t *testing.T) {
		// clean {100, 200}, noisy 1000, stalled 5000: 2 clean runs, median 150;
		// with the stalled run the clean median of 3 would be 200
		var rows []perfRow
		for r, v := range []float64{100, 200} {
			rows = append(rows, synthRow(rowSpec{part: "chain", suite: c, keymem: "heap", repeat: r, a: 1, value: v}))
		}
		rows = append(rows, synthRow(rowSpec{part: "chain", suite: c, keymem: "heap", repeat: 2, a: 1, value: 1000, noisy: true}),
			synthRow(rowSpec{part: "chain", suite: c, keymem: "heap", repeat: 3, a: 1, value: 5000, stalled: true}))
		s := summarisePerf(rows, testPlan([]string{"chain"}, []string{"heap"}, []int{1, 2}, nil, nil, 2))
		for _, l := range s.Lines {
			if l.Part == "chain" && l.Suite == c && *l.Flows == 1 {
				if l.Runs != 4 || l.StalledRuns != 1 || l.NoisyRuns != 1 || l.CleanRuns != 2 || !near(*l.Metrics["throughput_msgs_per_s"].Median, 150) {
					t.Fatalf("line %+v", l)
				}
				return
			}
		}
		t.Fatal("no line at flows 1")
	})

	t.Run("foreign trend and noise", func(t *testing.T) {
		// step 1 {0.05, 0.07, 0.06}, median 0.06; step K {0.30, 0.10, 0.12}
		// with the noisy 0.30, median 0.12: trend 0.12 - 0.06 = 0.06. A stalled
		// 2.0 would make it {0.10, 0.12, 0.30, 2.0}, median 0.21 and trend 0.15;
		// an unchecked -0.5 would make it {-0.5, 0.10, 0.12, 0.30}, median 0.11
		// and trend 0.05; both stay out
		var rows []perfRow
		for r, fc := range []float64{0.05, 0.07, 0.06} {
			rows = append(rows, synthRow(rowSpec{part: "chain", suite: c, keymem: "heap", repeat: r, a: 1, value: 1000, foreign: fp(fc)}))
		}
		for r, fc := range []float64{0.30, 0.10, 0.12} {
			rows = append(rows, synthRow(rowSpec{part: "chain", suite: c, keymem: "heap", repeat: r, a: 2, value: 1000 + 1000*fc, foreign: fp(fc), noisy: fc > 0.25}))
		}
		rows = append(rows, synthRow(rowSpec{part: "chain", suite: c, keymem: "heap", a: 2, value: 1e9, warmup: true}))
		// a linux run whose host load was never read is not clean either
		unread := synthRow(rowSpec{part: "chain", suite: c, keymem: "heap", repeat: 3, a: 2, value: 1e6})
		unread.SeriesEligible, unread.NoiseChecked = true, false
		rows = append(rows, unread,
			synthRow(rowSpec{part: "chain", suite: c, keymem: "heap", repeat: 4, a: 2, value: 1e6, foreign: fp(2.0), stalled: true}))
		blind := synthRow(rowSpec{part: "chain", suite: c, keymem: "heap", repeat: 5, a: 2, value: 1e6, foreign: fp(-0.5), unchecked: true})
		blind.SeriesEligible = true
		rows = append(rows, blind)
		s := summarisePerf(rows, testPlan([]string{"chain"}, []string{"heap"}, []int{1, 2}, nil, nil, 2))
		x := satOf(s, "chain", c)
		if x.ForeignTrend == nil || !near(*x.ForeignTrend, 0.06) {
			t.Fatalf("foreign trend %v, want 0.06", x.ForeignTrend)
		}
		if !slices.Equal(x.LadderClean, []int{3, 2}) {
			t.Fatalf("ladder_clean_runs %v, want [3 2]", x.LadderClean)
		}
		for _, l := range s.Lines {
			if l.Part == "chain" && l.Suite == c && *l.Flows == 2 {
				// clean values 1100 and 1120: median 1110
				if l.NoisyRuns != 1 || l.Unchecked != 2 || l.StalledRuns != 1 || l.Runs != 6 || l.WarmupRuns != 1 || l.CleanRuns != 2 || !near(*l.Metrics["throughput_msgs_per_s"].Median, 1110) {
					t.Fatalf("line %+v", l)
				}
				return
			}
		}
		t.Fatal("no line at flows 2")
	})
}

// a smoke of the set through the command line: every latency and chain cell
// on both suites, reports under one stamp
func TestPerfLatencyFromTheCommandLine(t *testing.T) {
	if testing.Short() {
		t.Skip("runs live chains for seconds")
	}
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	args := []string{"-set", "perf", "-perf-parts", "latency,chain", "-perf-flows", "1,2", "-perf-inflight", "2", "-flows", "2",
		"-duration", "1s", "-perf-warmup", "100ms", "-send", "20ms", "-repeats", "1", "-perf-quiet", "200ms", "-rev", testRev, "-out", dir}
	if runtime.GOOS == "linux" {
		args = append(args, "-perf-keymem", "nolock")
	}
	if code := command(args, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	stamps := map[string]bool{}
	named := regexp.MustCompile(`^(perf|summary-perf)-(\d{8}-\d{6})\.json$`)
	var rowsFile string
	for _, p := range files {
		m := named.FindStringSubmatch(filepath.Base(p))
		if m == nil {
			t.Fatalf("unexpected report %s", p)
		}
		stamps[m[2]] = true
		if m[1] == "perf" {
			rowsFile = p
		}
	}
	if len(files) != 2 || len(stamps) != 1 {
		t.Fatalf("reports %v, want two under one stamp", files)
	}
	b, err := os.ReadFile(rowsFile)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range rows {
		s, e, ws := parseStamp(t, r["started_at"]), parseStamp(t, r["ended_at"]), parseStamp(t, r["window_started_at"])
		if e.Before(s) || ws.Before(s) || ws.After(e) {
			t.Fatalf("row stamps %v, %v, window %v", s, e, ws)
		}
		// the values depend on the load of the machine, so only their presence
		// is checked; their spread on the stand is a condition of the pilot
		lost, okL := r["stall_lost_ms"].(float64)
		late, okP := r["probe_late_ms"].(float64)
		if !okL || !okP || lost < 0 || late < 0 {
			t.Fatalf("%v: stall_lost_ms %v, probe_late_ms %v, want both at 0 or above", r["part"], r["stall_lost_ms"], r["probe_late_ms"])
		}
		t.Logf("%v: stall_lost_ms %v, probe_late_ms %v, stall_shared %v", r["part"], lost, late, r["stall_shared"])
		if spare := perf.Spare(); len(spare) > 0 && (r["stall_shared"] != false || r["gomaxprocs"].(float64) != float64(len(spare))) {
			t.Fatalf("%v: stall_shared %v, gomaxprocs %v, want false and the %d spare cpus %v", r["part"], r["stall_shared"], r["gomaxprocs"], len(spare), spare)
		}
		if runtime.GOOS != "linux" && (r["foreign_cores"] != nil || r["stall_pinned"] != false) {
			t.Fatalf("off linux foreign_cores %v, stall_pinned %v: want null and false", r["foreign_cores"], r["stall_pinned"])
		}
		if r["warmup"] == true {
			continue
		}
		if r["messages"].(float64) <= 0 {
			t.Fatalf("row without messages: %v", r)
		}
		key := r["part"].(string) + "/" + r["suite"].(string)
		switch r["part"] {
		case "latency":
			key += "/h" + jsonNumber(r["hops"])
		case "chain":
			key += "/f" + jsonNumber(r["flows"])
			if r["payload_bytes"].(float64) != 444 {
				t.Fatalf("chain payload %v, want 444", r["payload_bytes"])
			}
		}
		seen[key] = true
	}
	for _, s := range []string{"c25519", "gost"} {
		for _, k := range []string{"latency/" + s + "/h1", "latency/" + s + "/h2", "latency/" + s + "/h3", "chain/" + s + "/f1", "chain/" + s + "/f2"} {
			if !seen[k] {
				t.Fatalf("no row %s in %v", k, seen)
			}
		}
	}
}

func jsonNumber(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// a latency run whose setup the profile failed stays in the line of its hops: 1
// run, broken by its setup, none clean
func TestPerfFailedSetupStaysInItsLine(t *testing.T) {
	s := &standIn{failRun: 1}
	s.install(t)
	plan := testPlan([]string{"latency"}, []string{"heap"}, nil, nil, nil, 1)
	plan.quiet, plan.duration, plan.net = time.Millisecond, time.Second, netCtx{profile: netProfile(t, "wan30"), explicit: true}
	cell := plan.cells()[1]
	row, err := runPerfCell(plan, perfEnv{}, cell, 0, nil)
	if err != nil || !row.NetSetupFailed {
		t.Fatalf("row %s, err %v", encode(t, row), err)
	}
	for i, l := range summarisePerf([]perfRow{row}, plan).Lines {
		want := 0
		if i == 1 {
			want = 1
		}
		if l.Runs != want || l.BrokenRuns != want || l.NetSetupFailedRuns != want || l.CleanRuns != 0 {
			t.Errorf("line %d: %s, want %d failed runs", i, encode(t, l), want)
		}
	}
}

// the third run, order 1 of repeat 0 after the warmup and order 0, fails in
// its last snapshot: the abort names that run, the report keeps the two rows
// before it and the summary carries the failure
func TestPerfAbortNamesTheRun(t *testing.T) {
	plan := testPlan([]string{"latency", "chain"}, []string{"heap"}, []int{1, 2}, nil, nil, 2)
	plan.out, plan.repeats = t.TempDir(), 2
	cells := plan.cells()
	want := cells[perfOrder(plan.seed, 0, len(cells))[1]]
	calls := 0
	fake := func(p perfPlan, env perfEnv, c perfCell, r int, hb *perf.Heartbeat) (perfRow, error) {
		calls++
		if calls == 3 {
			return perfRow{}, stageError{"snap last", errors.New("perf: no answer from the child in 10s")}
		}
		return synthRow(rowSpec{part: c.part, suite: c.suite.String(), keymem: c.keymem, repeat: r, a: c.hops + c.flows, value: 1}), nil
	}
	var out, errOut bytes.Buffer
	before := time.Now()
	code := runPerf(plan, perfEnv{}, nil, &out, &errOut, fake)
	after := time.Now()
	if code != 1 || calls != 3 {
		t.Fatalf("exit %d after %d runs, want 1 after 3", code, calls)
	}
	prefix := "perf: abort repeat 0 order 1 " + want.part + " " + want.suite.String() + " heap " + want.stepLabel() + " at "
	if !strings.Contains(errOut.String(), prefix) || !strings.Contains(errOut.String(), ": snap last: perf: no answer") {
		t.Fatalf("stderr %q, want %q and the stage", errOut.String(), prefix)
	}
	var rows []map[string]any
	readReport(t, plan.out, "perf-", &rows)
	if len(rows) != 2 {
		t.Fatalf("%d rows, want the warmup and order 0", len(rows))
	}
	for _, r := range rows {
		s, e := parseStamp(t, r["started_at"]), parseStamp(t, r["ended_at"])
		if e.Before(s) || s.Before(before.Add(-time.Second)) || r["elapsed_s"].(float64) < 0 {
			t.Fatalf("row stamps %v .. %v", s, e)
		}
	}
	var sum struct {
		Complete bool         `json:"complete"`
		Failure  *perfFailure `json:"failure"`
	}
	readReport(t, plan.out, "summary-perf-", &sum)
	f := sum.Failure
	if sum.Complete || f == nil || f.Stage != "snap last" || f.Repeat != 0 || f.OrderIndex != 1 || f.Warmup ||
		f.Part != want.part || f.Step != want.stepLabel() || f.StallLostMs != nil || !strings.HasPrefix(f.Error, "perf: no answer") {
		t.Fatalf("summary complete %v, failure %+v", sum.Complete, f)
	}
	// RFC 3339 drops the monotonic reading, so the bounds are taken in wall time
	if s := parseStamp(t, f.StartedAt); s.Before(before) || s.After(after) || parseStamp(t, f.FailedAt).Before(s) {
		t.Fatalf("failure started %v, failed %v, outside the call [%v, %v]", f.StartedAt, f.FailedAt, before, after)
	}
}

func TestPerfAbortCarriesTheHeartbeatLoss(t *testing.T) {
	hb, err := perf.StartHeartbeat(context.Background(), -1)
	if err != nil {
		t.Fatalf("StartHeartbeat: %v", err)
	}
	defer hb.Close()
	plan := testPlan([]string{"chain"}, []string{"heap"}, []int{1, 2}, nil, nil, 1)
	plan.out, plan.repeats = t.TempDir(), 1
	calls := 0
	fake := func(p perfPlan, env perfEnv, c perfCell, r int, hb *perf.Heartbeat) (perfRow, error) {
		calls++
		if calls == 2 {
			return perfRow{}, stageError{"snap last", errors.New("perf: no answer from the child in 10s")}
		}
		return synthRow(rowSpec{part: c.part, suite: c.suite.String(), keymem: c.keymem, repeat: r, a: c.flows, value: 1}), nil
	}
	var out, errOut bytes.Buffer
	if code := runPerf(plan, perfEnv{}, hb, &out, &errOut, fake); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), ": snap last: perf: no answer") {
		t.Fatalf("stderr %q, want the stage snap last", errOut.String())
	}
	var sum struct {
		Failure *perfFailure `json:"failure"`
	}
	readReport(t, plan.out, "summary-perf-", &sum)
	if f := sum.Failure; f == nil || f.Stage != "snap last" || f.StallLostMs == nil || *f.StallLostMs < 0 {
		t.Fatalf("failure %+v, want stage snap last and stall_lost_ms of at least 0", f)
	}
}

func TestPerfProbeWaitsForItsTimers(t *testing.T) {
	const warmup, until = 20 * time.Millisecond, 60 * time.Millisecond
	takes := 0
	take := func() (windowSnap, error) {
		takes++
		return windowSnap{at: time.Now()}, nil
	}
	p := startProbe(warmup, until, nil, take)
	p.onWindow(true)
	time.Sleep(30 * time.Millisecond)
	p.onWindow(false)
	res := p.wait()
	if res.err != nil || res.firedDeadline < until || res.firedWarmup < warmup || takes != 2 {
		t.Fatalf("closed before the deadline: err %v, deadline %v, warmup %v, %d takes; want nil, at least %v and %v, 2 takes",
			res.err, res.firedDeadline, res.firedWarmup, takes, until, warmup)
	}
	stage := func(err error) string {
		var se stageError
		if errors.As(err, &se) {
			return se.Stage
		}
		return ""
	}
	p = startProbe(warmup, until, nil, take)
	p.onWindow(true)
	time.Sleep(30 * time.Millisecond)
	if res := p.wait(); stage(res.err) != "window" {
		t.Fatalf("ended before the close: err %v, want stage window", res.err)
	}
	p = startProbe(warmup, until, nil, take)
	if res := p.wait(); stage(res.err) != "window" {
		t.Fatalf("never opened: err %v, want stage window", res.err)
	}
}

// the timers, the close and the end of the run become due together, and a
// normal run stays one whichever of them the probe sees first
func TestPerfProbeTakesARunThatEndsAtItsDeadline(t *testing.T) {
	const until = time.Millisecond
	take := func() (windowSnap, error) { return windowSnap{at: time.Now()}, nil }
	for _, warmup := range []time.Duration{0, until / 2, until} {
		for i := range 300 {
			p := startProbe(warmup, until, nil, take)
			p.onWindow(true)
			time.Sleep(until)
			p.onWindow(false)
			if res := p.wait(); res.err != nil || res.firedWarmup < warmup || res.firedDeadline < until {
				t.Fatalf("warmup %v, run %d: err %v, warmup at %v, deadline at %v", warmup, i, res.err, res.firedWarmup, res.firedDeadline)
			}
		}
	}
}

// a probe that slept from the first reading on finds everything pending
func TestPerfProbeThatWokeLateTakesItsRun(t *testing.T) {
	for i := range 100 {
		entered, release := make(chan struct{}, 2), make(chan struct{})
		p := startProbe(0, time.Microsecond, nil, func() (windowSnap, error) {
			entered <- struct{}{}
			<-release
			return windowSnap{at: time.Now()}, nil
		})
		p.onWindow(true)
		<-entered
		p.onWindow(false)
		close(p.quit)
		close(release)
		if res := <-p.done; res.err != nil {
			t.Fatalf("run %d: %v", i, res.err)
		}
	}
}

func readReport(t *testing.T, dir, prefix string, v any) {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, prefix+"*.json"))
	if len(files) != 1 {
		t.Fatalf("reports %s* %v, want one", prefix, files)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func parseStamp(t *testing.T, v any) time.Time {
	t.Helper()
	s, _ := v.(string)
	at, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("stamp %v: %v", v, err)
	}
	return at
}

func TestPerfStallKnownAnswer(t *testing.T) {
	msec := func(v float64) time.Duration { return time.Duration(v * float64(time.Millisecond)) }
	p := perfPlan{maxStall: msec(100), maxStallLatency: msec(25)}
	if p.stallLimit("chain") != msec(100) || p.stallLimit("node") != msec(100) || p.stallLimit("latency") != msec(25) || p.stallLimit("setup") != msec(25) {
		t.Fatalf("limits %v, %v, %v, %v, want 100, 100, 25 and 25 ms", p.stallLimit("chain"), p.stallLimit("node"), p.stallLimit("latency"), p.stallLimit("setup"))
	}
	beat := func(lost, late float64, ticks int64) perf.Beat {
		return perf.Beat{LostNs: int64(msec(lost)), MaxLateNs: int64(msec(late)), Ticks: ticks}
	}
	type want struct {
		lost, max, late *float64
		ticks           int64
		stalled         bool
	}
	h3 := beat(30, 30, 1000)
	cases := []struct {
		name string
		in   stallInput
		want want
	}{
		// lost from H0: 120 - 10 = 110 ms > 100, stalled; from H1 it would be
		// 120 - 70 = 50. max late max(3, 60) = 60 ms, ticks 900 - 100 = 800,
		// probe late max(2.002 - 2, 10.001 - 10) s = 2 ms
		{"chain from H0", stallInput{res: probeResult{h0: beat(10, 0, 100), first: windowSnap{beat: beat(70, 3, 300)}, last: windowSnap{beat: beat(120, 60, 900)},
			firedWarmup: 2*time.Second + msec(2), firedDeadline: 10*time.Second + msec(1)}, beat: true, pinned: true, warmup: 2 * time.Second, until: 10 * time.Second, limit: msec(100)},
			want{fp(110), fp(60), fp(2), 800, true}},
		// H_last is H3 after Execute: lost 30 - 0 = 30 ms > 25, stalled; up to
		// H2 it would be 20. max late max(2, 4, 30) = 30 ms, ticks 1000; no
		// warmup timer, probe late 10.001 - 10 s = 1 ms
		{"latency to H3", stallInput{res: probeResult{first: windowSnap{beat: beat(5, 2, 100)}, last: windowSnap{beat: beat(20, 4, 900)}, firedDeadline: 10*time.Second + msec(1)},
			h3: &h3, beat: true, until: 10 * time.Second, limit: msec(25)}, want{fp(30), fp(30), fp(1), 1000, true}},
		// the same beats under the chain limit: 30 ms < 100, not stalled
		{"latency beats, chain limit", stallInput{res: probeResult{first: windowSnap{beat: beat(5, 2, 100)}, last: windowSnap{beat: beat(20, 4, 900)}, firedDeadline: 10*time.Second + msec(1)},
			h3: &h3, beat: true, until: 10 * time.Second, limit: msec(100)}, want{fp(30), fp(30), fp(1), 1000, false}},
		// no lost time; the warmup timer 2.13 - 2 s = 130 ms late and the
		// deadline 10.12 - 10 s = 120 ms: probe late 130 ms > 100, stalled
		{"probe alone", stallInput{res: probeResult{firedWarmup: 2*time.Second + msec(130), firedDeadline: 10*time.Second + msec(120)},
			beat: true, warmup: 2 * time.Second, until: 10 * time.Second, limit: msec(100)}, want{fp(0), fp(0), fp(130), 0, true}},
		// no heartbeat: the stall fields stay null and only the probe counts,
		// 10.03 - 10 s = 30 ms > 25
		{"no heartbeat", stallInput{res: probeResult{last: windowSnap{beat: beat(500, 500, 9)}, firedDeadline: 10*time.Second + msec(30)},
			pinned: true, until: 10 * time.Second, limit: msec(25)}, want{nil, nil, fp(30), 0, true}},
	}
	same := func(a, b *float64) bool { return a == nil && b == nil || a != nil && b != nil && nearEps(*a, *b, 1e-6) }
	for _, tc := range cases {
		var row perfRow
		tc.in.apply(&row)
		ticks := int64(0)
		if row.StallTicks != nil {
			ticks = *row.StallTicks
		}
		if !same(row.StallLostMs, tc.want.lost) || !same(row.StallMaxMs, tc.want.max) || !same(row.ProbeLateMs, tc.want.late) ||
			ticks != tc.want.ticks || row.Stalled != tc.want.stalled || row.StallPinned != (tc.in.beat && tc.in.pinned) {
			t.Fatalf("%s: lost %v, max %v, late %v, ticks %d, stalled %v, pinned %v; want %v, %v, %v, %d, %v", tc.name,
				val(row.StallLostMs), val(row.StallMaxMs), val(row.ProbeLateMs), ticks, row.Stalled, row.StallPinned,
				val(tc.want.lost), val(tc.want.max), val(tc.want.late), tc.want.ticks, tc.want.stalled)
		}
	}
}

func TestPerfNoiseRuleKnownAnswer(t *testing.T) {
	sec := func(v float64) time.Duration { return time.Duration(v * float64(time.Second)) }
	at := func(t, idle, parent float64) windowSnap {
		return windowSnap{at: time.Unix(1000, 0).Add(sec(t)), parent: sec(parent), scope: perf.CPUTimes{Idle: sec(idle)}, hostOK: true}
	}
	// 4 CPUs. Before [0, 1] s: idle 3.9 of 4, busy 0.1, Q 0.1. Run [2, 12] s:
	// idle 8 of 40, busy 32, parent 10.5, Q (32 - 10.5)/10 = 2.15. After [13,
	// 14] s: idle 3.95, Q 0.05. The bound of 2 columns, 2 * 4 * 10 ms, over the
	// run's 10 s is 0.008
	base := func() (pre, post, run [2]windowSnap) {
		return [2]windowSnap{at(0, 0, 0), at(1, 3.9, 0)}, [2]windowSnap{at(13, 0, 11), at(14, 3.95, 11)}, [2]windowSnap{at(2, 10, 0), at(12, 18, 10.5)}
	}
	type want struct {
		pre, post, run, bound, cores, spanUs float64
		checked, noisy                       bool
	}
	cases := []struct {
		name  string
		rule  noiseRule
		edit  func(pre, post, run *[2]windowSnap)
		exact bool
		want  want
	}{
		// the run far above the limit does not make it noisy; foreign_cores is
		// max(0.1, 0.05) of the quiet windows
		{"run above the limit", noiseRule{}, nil, true, want{0.1, 0.05, 2.15, 0.008, 0.1, 0, true, false}},
		// latency judges its run too: foreign_cores max(0.1, 2.15, 0.05) =
		// 2.15 > 0.25, noisy
		{"run judged in latency", noiseRule{inRun: true}, nil, true, want{0.1, 0.05, 2.15, 0.008, 2.15, 0, true, true}},
		// after: idle 3.7, Q 0.3 > 0.25, noisy
		{"noisy after", noiseRule{}, func(_, post, _ *[2]windowSnap) { post[1].scope.Idle = sec(3.7) }, true,
			want{0.1, 0.3, 2.15, 0.008, 0.3, 0, true, true}},
		// run parent 32.2: Q (32 - 32.2)/10 = -0.02 below -0.008, unchecked
		{"run below its bound", noiseRule{}, func(_, _, run *[2]windowSnap) { run[1].parent = sec(32.2) }, true,
			want{0.1, 0.05, -0.02, 0.008, 0.1, 0, false, false}},
		// the same noisy after on a kernel whose idle is not exact
		{"idle not exact", noiseRule{}, func(_, post, _ *[2]windowSnap) { post[1].scope.Idle = sec(3.7) }, false,
			want{0.1, 0.3, 2.15, 0.008, 0.3, 0, false, false}},
		// the heartbeat's 0.05 s in S before the run: Q (0.1 - 0.05)/1 = 0.05
		{"heartbeat in S", noiseRule{heartbeat: true}, func(pre, _, _ *[2]windowSnap) {
			pre[0].beatOK, pre[1].beatOK, pre[1].beat.CPUNs = true, true, int64(sec(0.05))
		}, true, want{0.05, 0.05, 2.15, 0.008, 0.05, 0, true, false}},
		// the same beat with the heartbeat out of S is not subtracted
		{"heartbeat out of S", noiseRule{}, func(pre, _, _ *[2]windowSnap) {
			pre[0].beatOK, pre[1].beatOK, pre[1].beat.CPUNs = true, true, int64(sec(0.05))
		}, true, want{0.1, 0.05, 2.15, 0.008, 0.1, 0, true, false}},
		// the child on 2 cores in both run readings with 10 s of its own: Q
		// (32 - 10.5 - 10)/10 = 1.15; read brackets of 1 ms and the child read 5
		// ms late: slack 4 (1 + 1)/2 + 2 * 5 = 14 ms, bound (80 + 14) ms / 10 s
		// = 0.0094
		{"child", noiseRule{childCores: 2}, func(_, _, run *[2]windowSnap) {
			for i := range run {
				run[i].childOK, run[i].span, run[i].off = true, time.Millisecond, 5*time.Millisecond
			}
			run[1].child.CPUNs = int64(sec(10))
		}, true, want{0.1, 0.05, 1.15, 0.0094, 0.1, 1000, true, false}},
		// with only one reading of the child its time does not count
		{"child in one reading", noiseRule{childCores: 2}, func(_, _, run *[2]windowSnap) {
			run[1].childOK, run[1].child.CPUNs = true, int64(sec(10))
		}, true, want{0.1, 0.05, 2.15, 0.008, 0.1, 0, true, false}},
		// irq time on: irq 0.02 and softirq 0.01 before the run leave busy,
		// Q 0.1 - 0.03 = 0.07; 4 columns, bound over the run 4 * 4 * 10 ms /
		// 10 s = 0.016
		{"irq time", noiseRule{irqTime: true}, func(pre, _, _ *[2]windowSnap) {
			pre[1].scope.Irq, pre[1].scope.Softirq = sec(0.02), sec(0.01)
		}, true, want{0.07, 0.05, 2.15, 0.016, 0.07, 0, true, false}},
	}
	for _, tc := range cases {
		tc.rule.scope = []int{0, 1, 2, 3}
		pre, post, run := base()
		if tc.edit != nil {
			tc.edit(&pre, &post, &run)
		}
		var row perfRow
		tc.rule.apply(&row, pre, post, run, 0.25, tc.exact)
		got := []float64{val(row.ForeignPre), val(row.ForeignPost), val(row.ForeignRun), val(row.NoiseBoundRun), val(row.ForeignCores), val(row.ReadSpanUs)}
		w := []float64{tc.want.pre, tc.want.post, tc.want.run, tc.want.bound, tc.want.cores, tc.want.spanUs}
		for i := range got {
			if !nearEps(got[i], w[i], 1e-9) {
				t.Fatalf("%s: pre, post, run, bound, cores, span %v, want %v", tc.name, got, w)
			}
		}
		if row.NoiseChecked != tc.want.checked || row.Noisy != tc.want.noisy {
			t.Fatalf("%s: checked %v, noisy %v, want %v and %v", tc.name, row.NoiseChecked, row.Noisy, tc.want.checked, tc.want.noisy)
		}
	}
}
