package main

import (
	"bytes"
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
		{"parts unknown", perfArgs("-perf-parts", "middle"), "-perf-parts"},
		{"bench with a run flag", []string{"-set", "bench", "-bench-in", ".", "-rev", testRev, "-duration", "1s"}, "-duration does not apply"},
		{"bench without input", []string{"-set", "bench", "-rev", testRev}, "-bench-in"},
		{"bench with perf flag", []string{"-set", "bench", "-perf-cores", "1"}, "requires -set perf"},
	}
	if runtime.GOOS != "linux" {
		cases = append(cases,
			perfCase{"node off linux", perfArgs("-perf-parts", "node"), "node part needs linux"},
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
	case "node":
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
		// listed. gost: with the noisy {1.0, 1.02, 1.03, 1.04}, median 1.025;
		// 0.015 < 0.0505, not listed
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
			listed = append(listed, x.Key)
			if x.Key != "chain "+c+" flows=2" || !near(*x.Point, 1.01) || !near(*x.PointWithNoisy, 1.11) {
				t.Fatalf("sensitivity %+v, want chain %s flows=2 from 1.01 to 1.11", x, c)
			}
		}
		if len(listed) != 1 {
			t.Fatalf("keymem sensitivity %v, want only c25519", listed)
		}
		if len(s.NoiseOutcome) != 1 || s.NoiseOutcome[0].Metric != "throughput_msgs_per_s" || s.NoiseOutcome[0].Rows != 0 || s.NoiseOutcome[0].Rho != nil {
			t.Fatalf("noise outcome %+v, want one chain entry without foreign values", s.NoiseOutcome)
		}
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
		// half of the limit of the part: 25 ms for latency, 100 ms for chain
		half := 12.5
		if r["part"] == "chain" {
			half = 50
		}
		if r["stall_lost_ms"] == nil || r["probe_late_ms"] == nil || r["probe_late_ms"].(float64) >= half {
			t.Fatalf("%v: stall_lost_ms %v, probe_late_ms %v, want both and the probe under %v ms", r["part"], r["stall_lost_ms"], r["probe_late_ms"], half)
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
