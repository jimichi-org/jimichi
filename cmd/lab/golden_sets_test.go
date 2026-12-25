package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// a spread of a few parts in a thousand that depends on the arguments alone
func goldenSpread(a ...int) float64 {
	h := 17
	for _, x := range a {
		h = (h*31 + x) % 1009
	}
	return 1 + float64(h%13-6)/1000
}

// every cell of the four parts on ten repeats, with a warmup and runs of every
// class that stays out of a median
func goldenPerfRows(p perfPlan) []perfRow {
	var rows []perfRow
	cells := p.cells()
	for r := range 10 {
		for i, c := range cells {
			base := 100.0
			if c.suite.String() == "gost" {
				base = 300
			}
			s := rowSpec{part: c.part, suite: c.suite.String(), keymem: c.keymem, repeat: r, bound: "node_cpu", foreign: fp(0.01 * goldenSpread(i, r, 5))}
			switch c.part {
			case "latency":
				s.a, s.value = c.hops, base*float64(c.hops)*goldenSpread(i, r)
			case "chain":
				s.a, s.value = c.flows, base*1000*goldenSpread(i, r)
				if c.step == 0 {
					s.value /= 2
				}
			default:
				s.a, s.b, s.value = c.cores, c.circuits, base*float64(c.cores)*1000*goldenSpread(i, r)
				if c.cores == 4 {
					s.bound = "generator"
				}
			}
			s.noisy, s.stalled = (i+r)%41 == 0, (i+r)%67 == 0
			row := synthRow(s)
			if l := row.perfLatency; l != nil {
				l.P95, l.P99 = fp(2*s.value), fp(3*s.value)
			}
			if (i+r)%71 == 0 {
				row.RelayBrokenCircuits = 1
			}
			rows = append(rows, row)
		}
	}
	warmup := rows[0]
	warmup.Warmup = true
	return append([]perfRow{warmup}, rows...)
}

func goldenPerfPlan() perfPlan {
	p := testPlan([]string{"latency", "chain", "node", "middle"}, []string{"all", "nolock"}, []int{4, 8, 16}, []int{1, 2, 4}, []int{1, 2, 4}, 16)
	p.flags = map[string]string{"parts": "latency,chain,node,middle", "keymem": "all,nolock"}
	return p
}

func goldenMainRows() []result {
	var rows []result
	for i, traffic := range []string{"none", "fixed-2x"} {
		for r := range 5 {
			for j, profile := range []string{"lan", "wan30"} {
				x := loadRow(traffic, 0.6*goldenSpread(i, r, j), r == 3)
				x.Repeat, x.Flows, x.RankCounts, x.TrueRank, x.TopOne = r, 6, []float64{4, 2, 0, 0, 0, 0}, fp(1.3*goldenSpread(i, r)), 0.4*goldenSpread(j, r)
				x.NetProfile, x.Rate, x.CoverEvery = profile, "0s", "0s"
				if r == 4 {
					x.RelayBrokenCircuits = 1
				}
				rows = append(rows, x)
			}
		}
	}
	return rows
}

func goldenSilentRows() []silentRow {
	var rows []silentRow
	for i, traffic := range []string{"add-1x", "fixed-2x"} {
		for r := range 9 {
			x := silentRowOf(traffic, r, 0.2*goldenSpread(i, r), 0.1*goldenSpread(i, r, 1), 0.3*goldenSpread(i, r, 2), 0.2*goldenSpread(i, r, 3), float64(1+r%4)/45, float64(2+r%3)/45)
			x.LoadFlagged = r == 2
			if r == 8 {
				x.BrokenFlows = 1
			}
			rows = append(rows, x)
		}
	}
	return rows
}

func goldenConversationRows() []conversationRow {
	var rows []conversationRow
	for i, l := range conversationLevels() {
		for r := range 8 {
			auc := 0.5
			if l.leak {
				auc = 0.9
			}
			x := syntheticConversationRow(l.traffic, r, auc*goldenSpread(i, r))
			x.LoadFlagged = r == 5
			if r == 7 {
				x.RelayTimedOut = 1
			}
			rows = append(rows, x)
		}
	}
	return rows
}

func goldenBenchCalls(t *testing.T) map[int]benchCall {
	var texts []string
	for k := range 8 {
		var b strings.Builder
		for _, pkg := range []string{"relay", "wire"} {
			fmt.Fprintf(&b, "goos: linux\ngoarch: amd64\npkg: github.com/jimichi-org/jimichi/%s\ncpu: test\n", pkg)
			for i, s := range []string{"c25519", "gost"} {
				for j, level := range []string{"all", "nolock"} {
					ns := func(x int) float64 { return float64(1000*(1+20*i)*x) * goldenSpread(i, j, k, x) }
					if pkg == "wire" {
						fmt.Fprintf(&b, "BenchmarkSeal/%s/hops=1/keymem=%s \t 1 \t %v ns/op \t 5.5 MB/s \t 1 B/op \t 1 allocs/op\n", s, level, ns(1))
						continue
					}
					for x, leaf := range []string{"keys=1", "keys=2/layer=current", "keys=2/layer=previous"} {
						fmt.Fprintf(&b, "BenchmarkSetupAtNode/%s/%s/keymem=%s \t 1 \t %v ns/op \t 10 B/op \t 2 allocs/op\n", s, leaf, level, ns(min(x+1, 2)))
					}
				}
			}
			fmt.Fprintf(&b, "PASS\nok  \tgithub.com/jimichi-org/jimichi/%s\t0.1s\n", pkg)
		}
		texts = append(texts, b.String())
	}
	return parsedCalls(t, texts...)
}

var (
	e2eKEMLine   = regexp.MustCompile(`(?m)^ *"e2e_kem": "none",\n`)
	e2eRenewLine = regexp.MustCompile(`(?m)^ *"e2e_renew": "0s",\n`)
)

// the lines of the two fields the conversation reports got since, and nothing else
func withoutE2ERenew(b []byte) []byte { return e2eRenewLine.ReplaceAll(b, nil) }
func withoutE2EKEM(b []byte) []byte   { return e2eKEMLine.ReplaceAll(withoutE2ERenew(b), nil) }

// the summaries and what is printed of them as a function of their rows, for
// runs over the classical link: a level added to the lab leaves the bytes of
// every recorded kind of report as they were. On amd64 only, as above
func TestSetSummaryBytes(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the bytes are those of amd64")
	}
	printed := func(f func(w io.Writer)) []byte {
		var b bytes.Buffer
		f(&b)
		return b.Bytes()
	}
	plan := goldenPerfPlan()
	perf := summarisePerf(goldenPerfRows(plan), plan)
	mainRows := goldenMainRows()
	lines := summarise(mainRows, 0.001)
	silent := summariseSilent(goldenSilentRows(), 10, 2)
	talk := summariseConversation(goldenConversationRows(), 0.2, 3, 0.001)
	bench, err := summariseBench(goldenBenchCalls(t), nodePackages(t), 22*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		b    []byte
		hash string
		size int
	}{
		{"perf", reportBytes(t, perf), "b07ff9b3c8f00b0dfdfa484d5d7d6d7cad13ba2faf45ea5315ba8feee30e5920", 174212},
		{"perf print", printed(func(w io.Writer) { printPerf(w, perf) }), "4c032a7c5e9ca744e40cf784deb4c15ba56b69ab640eac5e164af13fc440c1dd", 12507},
		{"main", reportBytes(t, lines), "eee2afbb2aea666313a3b298d311fe649fe9c76ba8152aff39f114679234d358", 12540},
		// the bytes of the report before the fields
		{"main without the timing attacks", timingLines.ReplaceAll(reportBytes(t, lines), nil), "78eeb32a8c16885c3b781bafe5009068d5ab3b75aa268a6a7bf1c4862c3ba95a", 11172},
		{"main print", printed(func(w io.Writer) { printSummary(w, lines, true) }), "f465f40534b80c12957bdcbc67f9b5d6b9cc9b3119f7296802c576853e8c436d", 1363},
		{"compare", reportBytes(t, compare(mainRows)), "f79ff01362c7cc0d6af25561d042e2e974fcfb8974aaa75154ea4fe4c68c7f69", 1146},
		{"silent", reportBytes(t, silent), "89d982478c3bc7528a7c289559b25f73fa40e85bec812e2886f9c0deb7c0e5c7", 6695},
		{"silent print", printed(func(w io.Writer) { printSilentSummary(w, silent) }), "6c9df4acc40a1a6eb6cc8dcb6397c96ca8daf270a477a4a2339a7e8097cc5f90", 1451},
		{"conversation", reportBytes(t, talk), "884930fa1d4fbc8201c37cf012a2f74c96bfbee93266ad522994802350ae4a03", 21432},
		{"conversation before e2e_renew", withoutE2ERenew(reportBytes(t, talk)), "6eb85c4200d9a2cc10ca05ffc6e93f90325274e5380cf9f799db4ce619f3fcbf", 21099},
		{"conversation before e2e_kem", withoutE2EKEM(reportBytes(t, talk)), "e3b680b0ea59703b24ad0aa812fbd8dd39d5c9c72f2557c13b683d809870c4ea", 20766},
		{"conversation print", printed(func(w io.Writer) { printConversationSummary(w, talk) }), "c05789e72fc9aa49e2c0ce023542739aa3abe7a186367beeb0c01f279b128369", 1936},
		{"bench", reportBytes(t, bench), "0dc7022e8a5d1f2ba68c67ad4b6b56033f5e8715ad3fb22c326c09b545a3c0c1", 18266},
	} {
		if got := sha(c.b); got != c.hash || len(c.b) != c.size {
			t.Errorf("%s: %s of %d bytes, want %s of %d", c.name, got, len(c.b), c.hash, c.size)
		}
	}
}

// the keys a row of each part writes, in their order. perfRow embeds its groups
// on one level, where encoding/json drops both holders of a repeated name
// without an error
func TestPerfRowKeys(t *testing.T) {
	for _, c := range []struct {
		part, hash string
		n          int
		has        []string
	}{
		{"latency", "67833de80d8286f6adff21a803aa9a798281323cb9097dd52592d2f912a5f69d", 91, []string{"send_mean_gap", "duration", "latency_samples", "latency_p50_us", "latency_p95_us", "latency_p99_us"}},
		{"chain", "0bb7f79c4310c30f1b6051249c4acccad983ebe8182815ce1ed918bb6e80340a", 94, []string{"warmup_s", "window_s", "echoes_in_window", "throughput_msgs_per_s", "goodput_mean_bps", "goodput_min_bps"}},
		{"node", "e34b2d9686b2309387cba2ce5f7d8ad33d3f6a577dcd2f17eae627d3002e29c8", 109, []string{"cores", "circuits_per_core", "node_cells_per_s", "node_core_ns_per_cell", "bound"}},
	} {
		b, err := json.Marshal(synthRow(rowSpec{part: c.part, suite: "c25519", keymem: "all", a: 1, b: 1, value: 1}))
		if err != nil {
			t.Fatal(err)
		}
		keys := objectKeys(t, b)
		for _, k := range c.has {
			if !slices.Contains(keys, k) {
				t.Errorf("%s: no %s", c.part, k)
			}
		}
		if got := sha([]byte(strings.Join(keys, " "))); got != c.hash || len(keys) != c.n {
			t.Errorf("%s: %s of %d keys, want %s of %d:\n%s", c.part, got, len(keys), c.hash, c.n, strings.Join(keys, " "))
		}
	}
}

func objectKeys(t *testing.T, b []byte) []string {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	if _, err := d.Token(); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for d.More() {
		k, err := d.Token()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k.(string))
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}
