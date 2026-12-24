package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
)

func netProfile(t *testing.T, name string) lab.Profile {
	t.Helper()
	p, err := lab.ParseProfiles(name)
	if err != nil {
		t.Fatal(err)
	}
	return p[0]
}

func u64(v uint64) *uint64 { return &v }

func msDurations(v ...float64) []time.Duration {
	out := make([]time.Duration, len(v))
	for i, x := range v {
		out[i] = time.Duration(x * float64(time.Millisecond))
	}
	return out
}

func TestNetMismatchKnownAnswer(t *testing.T) {
	wan30, wan100, lan := netProfile(t, "wan30").Network, netProfile(t, "wan100").Network, lab.Network{}
	ok, bad := &lab.Probe{OK: true}, &lab.Probe{Reason: "delay"}
	for _, c := range []struct {
		name          string
		n             lab.Network
		explicit      bool
		before, after *lab.Probe
		out, retrans  *uint64
		latency       []time.Duration
		want          string
	}{
		{"no -net, every rule failed", wan100, false, bad, bad, u64(4000), u64(0), msDurations(1), ""},
		{"probe before", wan30, true, bad, bad, nil, nil, nil, "probe_before"},
		{"probe after", wan30, true, ok, bad, nil, nil, nil, "probe_after"},
		// a lossy profile that sent 4000 segments, at least half of them data,
		// lost none with probability 0.995^2000 ≈ 4.4e-5
		{"4000 segments, none sent again", wan100, true, ok, ok, u64(4000), u64(0), nil, "retrans"},
		{"3999 segments are only recorded", wan100, true, ok, ok, u64(3999), u64(0), nil, ""},
		{"4000 segments, one sent again", wan100, true, ok, ok, u64(4000), u64(1), nil, ""},
		{"no loss in the profile", wan30, true, ok, ok, u64(4000), u64(0), nil, ""},
		{"no counters", wan100, true, ok, ok, nil, nil, nil, ""},
		// the floor of an echo at h = 3: 6·(30 - 5) - 0.5 = 149.5 ms
		{"an echo below the floor", wan30, true, ok, ok, nil, nil, msDurations(149, 160, 170), "bypass_run"},
		{"echoes on the floor", wan30, true, ok, ok, nil, nil, msDurations(150, 160), ""},
		{"lan has no floor", lan, true, ok, ok, nil, nil, msDurations(0.1), ""},
	} {
		if got := mismatch(c.n, c.explicit, c.before, c.after, c.out, c.retrans, c.latency, 3); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestTCPDiffNullOnReset(t *testing.T) {
	out, re := tcpDiff(tcpSnap{1200, 7, true}, tcpSnap{1500, 9, true})
	if out == nil || re == nil || *out != 300 || *re != 2 {
		t.Fatalf("difference %v %v, want 300 and 2", out, re)
	}
	if out, re := tcpDiff(tcpSnap{1500, 9, true}, tcpSnap{1200, 9, true}); out != nil || re != nil {
		t.Error("a counter that went back gave a difference")
	}
	if out, _ := tcpDiff(tcpSnap{}, tcpSnap{1, 1, true}); out != nil {
		t.Error("a missing reading gave a difference")
	}
}

func traceAt(start time.Time, offsets ...time.Duration) *lab.Trace {
	t := lab.NewTrace(start)
	for _, o := range offsets {
		t.Mark(start.Add(o))
	}
	return t
}

// two flows, a window of 40 ms in bins of 10 ms, wan30 at h = 2, so the exit
// opens 30 ms after the entry, the exit back 3·30 = 90 ms and the entry back
// 4·30 = 120 ms after it. Entry events {0, 5, 20} and {15, 30, 35} ms: bins
// [2,0,1,0] and [0,1,0,2], the exit the same 30 ms later. Shifted, the true
// pairs correlate 1 and the false ones -2.25/2.75 = -0.818: AUC 1.
// Unshifted the exit holds {30, 35, 50} and {45, 60, 65}: bins [0,0,0,2] and
// [0,0,0,0]. True (0,0): covariance -1.5 over √(2.75·3) = 2.872, r = -0.522;
// true (1,1) and false (0,1) have no correlation, scored -2; false (1,0):
// 2.5/2.872 = 0.870. Positive against negative: (-0.522 > -2) 1, (-0.522 <
// 0.870) 0, (-2 = -2) 0.5, (-2 < 0.870) 0, 1.5/4 = 0.375. The back traces
// count 2 and 1 frames inside their shifted windows and move only the
// multipliers
func TestAnalyseShiftsTheWindowsByTheProfile(t *testing.T) {
	ms := time.Millisecond
	start, origin := time.Now(), 100*ms
	at := func(shift time.Duration, events ...time.Duration) *lab.Trace {
		out := make([]time.Duration, len(events))
		for i, e := range events {
			out[i] = origin + shift + e
		}
		return traceAt(start, out...)
	}
	wan30 := netProfile(t, "wan30").Network
	run := &lab.Run{
		Config:    lab.Config{Hops: 2, Flows: 2, Duration: 40 * ms, Suite: jcrypto.SuiteC25519, Payload: 128, Net: wan30},
		Entry:     []*lab.Trace{at(0, 0, 5*ms, 20*ms), at(0, 15*ms, 30*ms, 35*ms)},
		Exit:      []*lab.Trace{at(30*ms, 0, 5*ms, 20*ms), at(30*ms, 15*ms, 30*ms, 35*ms)},
		ExitBack:  []*lab.Trace{at(90*ms, 0, 5*ms), at(90 * ms)},
		EntryBack: []*lab.Trace{at(120*ms, 0), at(120 * ms)},
		Sent:      6,
		Origin:    origin,
	}
	res, d := analyse(run, "none", 10*ms)
	if !slices.Equal(d.Entry[0], []float64{2, 0, 1, 0}) || !slices.Equal(d.Exit[0], d.Entry[0]) || !slices.Equal(d.Exit[1], []float64{0, 1, 0, 2}) {
		t.Fatalf("bins entry %v exit %v", d.Entry, d.Exit)
	}
	if res.AUC != 1 || !nearly(d.Scores[0][0], 1) || math.Abs(d.Scores[0][1]-(-2.25/2.75)) > 1e-9 {
		t.Fatalf("AUC %v, scores %v", res.AUC, d.Scores)
	}
	if res.AUCZeroOffset == nil || !nearly(*res.AUCZeroOffset, 0.375) {
		t.Fatalf("auc_zero_offset %v, want 0.375", res.AUCZeroOffset)
	}
	if !nearly(res.RelayBackMultiplier, metrics.Multiplier(2, 6)) || !nearly(res.EntryBackMultiplier, metrics.Multiplier(1, 6)) || !nearly(res.RelayMultiplier, 1) {
		t.Fatalf("multipliers back %v, entry back %v, relay %v", res.RelayBackMultiplier, res.EntryBackMultiplier, res.RelayMultiplier)
	}
	run.Config.Net = lab.Network{}
	if lan, _ := analyse(run, "none", 10*ms); lan.AUCZeroOffset != nil {
		t.Fatalf("lan has an auc_zero_offset %v", *lan.AUCZeroOffset)
	}
}

func netRow(profile string, repeat int, auc float64) result {
	return result{Topology: echoTopology, Traffic: "none", Bin: "100ms", Repeat: repeat, Flows: 5, Rate: "0s", CoverEvery: "0s",
		AUC: auc, TopOne: auc, Multiplier: 1, P50: "1ms",
		netStatic: netStatic{NetProfile: profile, NetNetns: "shaped"}}
}

// two profiles make two lines; a run off its profile counts but stays out;
// retransmissions (1000, 5), (2000, 6) and (1000, 4) give 0.005, 0.003 and
// 0.004, median 0.004; two clean runs of five still give medians
func TestSummaryKeepsProfilesApart(t *testing.T) {
	var rows []result
	for r, v := range []struct {
		out, re  uint64
		mismatch bool
	}{{1000, 5, false}, {2000, 6, false}, {1000, 4, false}, {1000, 0, true}} {
		row := netRow("wan100", r, 0.6+0.1*float64(r))
		row.TCPOutSegs, row.TCPRetransSegs, row.NetMismatch = u64(v.out), u64(v.re), v.mismatch
		rows = append(rows, row)
	}
	lan := []result{netRow("lan", 0, 0.9), netRow("lan", 1, 0.8), netRow("lan", 2, 0.7), netRow("lan", 3, 0.6), netRow("lan", 4, 0.5)}
	lan[0].BrokenFlows, lan[1].RelayTimedOut, lan[2].NetMismatch = 1, 1, true
	lan[3].NetSetupFailed = true
	sum := summarise(append(rows, lan...), 0.001)
	if len(sum) != 2 || sum[0].NetProfile != "wan100" || sum[1].NetProfile != "lan" {
		t.Fatalf("lines %s", encode(t, sum))
	}
	w := sum[0]
	if w.Runs != 4 || w.CleanRuns != 3 || w.NetMismatchRuns != 1 || w.TCPRetransRatio == nil || !nearly(*w.TCPRetransRatio, 0.004) || !nearly(*w.AUC, 0.7) {
		t.Errorf("wan100 %s", encode(t, w))
	}
	l := sum[1]
	// clean: repeat 4 alone, and repeat 3 failed its setup, counted as broken
	if l.Runs != 5 || l.CleanRuns != 1 || l.BrokenRuns != 2 || l.LimitedRuns != 1 || l.NetMismatchRuns != 1 || l.NetSetupFailedRuns != 1 || !nearly(*l.AUC, 0.5) {
		t.Errorf("lan %s", encode(t, l))
	}
	two := []result{netRow("wan30", 0, 0.6), netRow("wan30", 1, 0.8), netRow("wan30", 2, 0.1), netRow("wan30", 3, 0.1), netRow("wan30", 4, 0.1)}
	for i := 2; i < 5; i++ {
		two[i].NetMismatch = true
	}
	if s := summarise(two, 0.001)[0]; s.CleanRuns != 2 || s.AUC == nil || !nearly(*s.AUC, 0.7) {
		t.Errorf("two clean of five: %s", encode(t, s))
	}
}

func TestCoverAndPerfLeaveRunsOffTheProfileOut(t *testing.T) {
	row := coverRow{Role: "training", Traffic: "add-1x", netRun: netRun{NetMismatch: true}}
	if row.clean() || usable(row) {
		t.Error("a cover run off its profile is clean or trains the direction")
	}
	failed := coverRow{Role: "claim", Traffic: "add-1x", netRun: netRun{NetSetupFailed: true}}
	if !failed.broken() || usable(failed) {
		t.Error("a cover run whose setup failed is not broken")
	}
	sum := summariseCover([]coverRow{row, failed, {Role: "claim", Traffic: "add-1x", netRun: netRun{NetMismatch: true}}}, 0.2, 1)
	l := sum.Levels[0]
	if l.TrainingRunsUsed != 0 || l.Runs != 2 || l.CleanRuns != 0 || l.BrokenRuns != 1 || l.NetMismatchRuns != 1 || l.NetSetupFailedRuns != 1 {
		t.Errorf("cover level %s", encode(t, l))
	}

	c := jcrypto.SuiteC25519.String()
	clean := synthRow(rowSpec{part: "latency", suite: c, keymem: "heap", repeat: 0, a: 1, value: 100})
	off := synthRow(rowSpec{part: "latency", suite: c, keymem: "heap", repeat: 1, a: 1, value: 900})
	off.NetMismatch = true
	s := summarisePerf([]perfRow{clean, off}, testPlan([]string{"latency"}, []string{"heap"}, nil, nil, nil, 2))
	for _, line := range s.Lines {
		if line.Suite != c || *line.Hops != 1 {
			continue
		}
		if line.Runs != 2 || line.CleanRuns != 1 || line.NetMismatchRuns != 1 || *line.Metrics["latency_p50_us"].Median != 100 {
			t.Fatalf("perf line %s", encode(t, line))
		}
		return
	}
	t.Fatal("no latency line at one hop")
}

// lan AUC [0.9, 0.8, 1.0, 0.7, 0.95], wan30 [0.6, 0.7, 0.9, 0.7, 0.5]:
// Δ = [-0.3, -0.1, -0.1, 0, -0.45], median -0.1, min -0.45, max 0, 5 pairs;
// with repeat 4 of wan30 broken, 4 pairs and 1 dropped. none has no schedule,
// so its clients send at the same moments under both; fixed-2x shares only the
// draws
func TestCompareKnownAnswer(t *testing.T) {
	lanAUC, wanAUC := []float64{0.9, 0.8, 1.0, 0.7, 0.95}, []float64{0.6, 0.7, 0.9, 0.7, 0.5}
	rows := func(traffic, rate string, brokenAt int) []result {
		var out []result
		for r := range 5 {
			a, b := netRow("lan", r, lanAUC[r]), netRow("wan30", r, wanAUC[r])
			a.Traffic, b.Traffic, a.Rate, b.Rate = traffic, traffic, rate, rate
			if r == brokenAt {
				b.RelayBrokenCircuits = 1
			}
			out = append(out, a, b)
		}
		return out
	}
	got := compare(append(rows("none", "0s", -1), rows("fixed-2x", "100ms", 4)...))
	if len(got) != 2 {
		t.Fatalf("comparisons %s", encode(t, got))
	}
	none, fixed := got[0], got[1]
	if none.Profile != "wan30" || none.Control != "lan" || none.Pairs != 5 || none.DroppedPairs != 0 || none.Pairing != "exact_client_timing" ||
		!nearly(*none.AUCDiffMedian, -0.1) || !nearly(*none.AUCDiffMin, -0.45) || !nearly(*none.AUCDiffMax, 0) || !nearly(*none.TopOneDiffMedian, -0.1) || *none.MultiplierDiffMedian != 0 {
		t.Errorf("none %s", encode(t, none))
	}
	if fixed.Pairs != 4 || fixed.DroppedPairs != 1 || fixed.Pairing != "shared_draws" {
		t.Errorf("fixed-2x %s", encode(t, fixed))
	}
}

// the order of the profiles in block (v, r): one profile alone, each of three
// once per block, the same in two invocations and not the same in every block
func TestNetOrderKnownAnswer(t *testing.T) {
	if got := netOrder(1, 0, 0, 1); !slices.Equal(got, []int{0}) {
		t.Fatalf("one profile: %v", got)
	}
	seen := map[string]bool{}
	for v := range 7 {
		for r := range 5 {
			o := netOrder(1, r, v, 3)
			s := slices.Clone(o)
			slices.Sort(s)
			if !slices.Equal(s, []int{0, 1, 2}) || !slices.Equal(o, netOrder(1, r, v, 3)) {
				t.Fatalf("block (%d, %d): %v", v, r, o)
			}
			seen[encode(t, o)] = true
		}
	}
	if len(seen) < 2 {
		t.Fatal("every block in the same order")
	}
}

// the triangle on 2d ± 2j at 100 evenly spread quantiles: what CheckProbe
// accepts for the profile
func triangle(n lab.Network) []time.Duration {
	var out []time.Duration
	for i := range 100 {
		u := (float64(i) + 0.5) / 100
		x := -2 + 2*math.Sqrt(2*u)
		if u > 0.5 {
			x = 2 - 2*math.Sqrt(2*(1-u))
		}
		out = append(out, 2*n.Delay+time.Duration(x*float64(n.Jitter)))
	}
	return out
}

// stand-ins for Execute and the probe; each run is the synthetic run with the
// configuration Execute was given
type standIn struct {
	mu        sync.Mutex
	calls     []lab.Config
	probes    int
	failRun   int
	failProbe int
}

func (s *standIn) install(t *testing.T) {
	t.Helper()
	exec, probe, sleep, tcp := execute, probeRTT, loadSleep, tcpNow
	t.Cleanup(func() { execute, probeRTT, loadSleep, tcpNow = exec, probe, sleep, tcp })
	// 100 segments sent and one of them again in every run
	var segs uint64
	tcpNow = func() tcpSnap {
		segs++
		return tcpSnap{out: 100 * segs, retrans: segs, ok: true}
	}
	// a run of the stand-in takes no time, nor do the quiet windows around it
	loadSleep = func(time.Duration) {}
	execute = func(cfg lab.Config) (*lab.Run, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.calls = append(s.calls, cfg)
		if len(s.calls) == s.failRun {
			return nil, errors.Join(lab.ErrFlowSetup, errors.New("handshake"))
		}
		run := syntheticRun(0, 0)
		run.Config.Net, run.Config.Seed = cfg.Net, cfg.Seed
		return run, nil
	}
	probeRTT = func(n lab.Network) ([]time.Duration, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.probes++
		if s.probes == s.failProbe {
			return nil, errors.New("refused")
		}
		return triangle(n), nil
	}
}

func runCommand(t *testing.T, args ...string) (status int, stdout, stderr, dir string) {
	t.Helper()
	dir = t.TempDir()
	var out, errOut bytes.Buffer
	status = command(append(args, "-rev", "abc", "-out", dir), &out, &errOut)
	return status, out.String(), errOut.String(), dir
}

func readNetReport[T any](t *testing.T, dir, prefix string) T {
	t.Helper()
	var v T
	names, _ := filepath.Glob(filepath.Join(dir, prefix+"*.json"))
	if len(names) != 1 {
		t.Fatalf("%s reports %v", prefix, names)
	}
	raw, err := os.ReadFile(names[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNetFlagRefusals(t *testing.T) {
	for _, args := range [][]string{
		{"-set", "mark", "-net", "lan"}, {"-set", "paths", "-net", "lan"}, {"-set", "deny", "-net", "lan"},
		{"-set", "bench", "-net", "lan"}, {"-set", "keymem", "-net", "lan"}, {"-set", "vault", "-net", "lan"},
		{"-set", "conversation", "-net", "lan"},
	} {
		status, _, stderr, _ := runCommand(t, args...)
		if status != 2 || !strings.Contains(stderr, "-net requires -set main, rates, paced, cover or perf") {
			t.Errorf("%v: status %d, stderr %q", args, status, stderr)
		}
	}
	// the allow-list of the nodeview sets refuses -net like every flag it does
	// not name
	for _, set := range []string{"compromise", "collude", "mailbox"} {
		status, _, stderr, _ := runCommand(t, "-set", set, "-net", "lan")
		if status != 2 || strings.TrimSpace(stderr) != "nodeview: invalid_config" {
			t.Errorf("%s: status %d, stderr %q", set, status, stderr)
		}
	}
	// off linux the node part stops before the rule of -net
	node := "runs only with -perf-parts latency"
	if runtime.GOOS != "linux" {
		node = "node and middle parts need linux"
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-set", "perf", "-net", "wan30", "-perf-parts", "latency,chain"}, "runs only with -perf-parts latency"},
		{[]string{"-set", "perf", "-net", "wan30", "-perf-parts", "node"}, node},
		{[]string{"-set", "cover", "-net", "lan,wan30"}, "runs under one profile"},
		{[]string{"-set", "main", "-net", "wan50"}, "unknown profile"},
		{[]string{"-set", "main", "-net", "lan,lan"}, "given twice"},
	} {
		status, _, stderr, _ := runCommand(t, c.args...)
		if status != 2 || !strings.Contains(stderr, c.want) {
			t.Errorf("%v: status %d, stderr %q, want %q", c.args, status, stderr, c.want)
		}
	}
}

// outside the holder 127.0.30.1 answers at once, so wan30 does not act and the
// invocation stops before any report
func TestPreflightRefusesAProfileThatDoesNotAct(t *testing.T) {
	status, _, stderr, dir := runCommand(t, "-set", "main", "-flows", "2", "-net", "wan30")
	if status != 2 || !strings.Contains(stderr, "net: profile wan30 does not act here") || !strings.Contains(stderr, "scripts/netem.sh lab-up") {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	if names, _ := filepath.Glob(filepath.Join(dir, "*")); len(names) != 0 {
		t.Fatalf("reports %v", names)
	}
	s := &standIn{failProbe: 1}
	s.install(t)
	status, _, stderr, _ = runCommand(t, "-set", "main", "-flows", "2", "-net", "lan")
	if status != 2 || !strings.Contains(stderr, "probe: refused") || len(s.calls) != 0 {
		t.Fatalf("a probe that failed: status %d, stderr %q, %d runs", status, stderr, len(s.calls))
	}
}

func TestProbeFailureMarksTheRun(t *testing.T) {
	// the preflight is probe 1, the first run probes 2 and 3, the second 4
	s := &standIn{failProbe: 4}
	s.install(t)
	status, _, stderr, dir := runCommand(t, "-set", "paced", "-flows", "2", "-duration", "1s", "-net", "lan")
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	rows := readNetReport[[]result](t, dir, "correlation-")
	var marked []int
	for _, r := range rows {
		if r.NetMismatch {
			marked = append(marked, r.OrderIndex)
			if r.NetMismatchReason != "probe_before" || r.NetProbeBefore == nil || r.NetProbeBefore.Reason != "error" {
				t.Errorf("row %s", encode(t, r))
			}
		}
		if !r.NetExplicit || r.NetProbeAfter == nil {
			t.Errorf("row without its probes: %s", encode(t, r))
		}
	}
	if !slices.Equal(marked, []int{1}) {
		t.Fatalf("runs off the profile %v, want the second", marked)
	}
}

func TestFailedSetupIsCountedUnderAProfileOnly(t *testing.T) {
	s := &standIn{failRun: 2}
	s.install(t)
	status, _, stderr, dir := runCommand(t, "-set", "paced", "-flows", "2", "-duration", "1s", "-bins", "100ms", "-net", "wan30")
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	rows := readNetReport[[]result](t, dir, "correlation-")
	if len(rows) != 8 || !rows[1].NetSetupFailed || rows[0].NetSetupFailed || rows[1].Traffic != "fixed-70ms" {
		t.Fatalf("rows %s", encode(t, rows))
	}
	sum := readNetReport[[]summary](t, dir, "summary-")
	if sum[1].BrokenRuns != 1 || sum[1].NetSetupFailedRuns != 1 || sum[1].CleanRuns != 0 || sum[1].NetProfile != "wan30" {
		t.Fatalf("summary %s", encode(t, sum[1]))
	}

	s2 := &standIn{failRun: 2}
	s2.install(t)
	status, _, stderr, _ = runCommand(t, "-set", "paced", "-flows", "2", "-duration", "1s", "-net", "lan")
	if status != 1 || !strings.Contains(stderr, "run failed") {
		t.Fatalf("under lan: status %d, stderr %q", status, stderr)
	}
}

// without -net nothing is probed, even a probe that would fail, and the rows
// carry lan with null probes
func TestWithoutNetNothingIsProbed(t *testing.T) {
	s := &standIn{failProbe: 1}
	s.install(t)
	status, _, stderr, dir := runCommand(t, "-set", "paced", "-flows", "2", "-duration", "1s")
	if status != 0 || s.probes != 0 {
		t.Fatalf("status %d, stderr %q, %d probes", status, stderr, s.probes)
	}
	for _, r := range readNetReport[[]result](t, dir, "correlation-") {
		if r.NetExplicit || r.NetMismatch || r.NetProbeBefore != nil || r.NetProbeAfter != nil || r.NetProfile != "lan" || r.NetHost != "127.0.0.1" || r.NetDelay != "0s" {
			t.Fatalf("row %s", encode(t, r))
		}
	}
	if names, _ := filepath.Glob(filepath.Join(dir, "compare-*")); len(names) != 0 {
		t.Fatalf("a comparison of one profile: %v", names)
	}
}

// one profile runs the blocks (v, r) in their order; three run each profile
// once per block, one after another, with the seed of the repeat, and two
// invocations run the same sequence
func TestProfilesRunInBlocks(t *testing.T) {
	sequence := func(net string) []lab.Config {
		s := &standIn{}
		s.install(t)
		args := []string{"-set", "paced", "-flows", "2", "-duration", "1s", "-repeats", "2"}
		if net != "" {
			args = append(args, "-net", net)
		}
		status, _, stderr, dir := runCommand(t, args...)
		if status != 0 {
			t.Fatalf("status %d, stderr %q", status, stderr)
		}
		if net == "lan,wan30,wan100" {
			if got := readNetReport[[]comparison](t, dir, "compare-"); len(got) != 2*8*1 {
				t.Errorf("%d comparisons, want two profiles against lan on 8 variants", len(got))
			}
		}
		return s.calls
	}
	one := sequence("")
	if len(one) != 16 {
		t.Fatalf("%d runs", len(one))
	}
	for i, cfg := range one {
		if cfg.Seed != lab.Derive(1, uint64(i%2)) || cfg.Net != (lab.Network{}) {
			t.Fatalf("run %d: seed %d, net %+v", i, cfg.Seed, cfg.Net)
		}
	}
	three := sequence("lan,wan30,wan100")
	if len(three) != 48 || !slices.EqualFunc(three, sequence("lan,wan30,wan100"), func(a, b lab.Config) bool { return a.Net == b.Net && a.Seed == b.Seed }) {
		t.Fatalf("%d runs, or two invocations differ", len(three))
	}
	for b := 0; b < len(three)/3; b++ {
		block := three[3*b : 3*b+3]
		var hosts []string
		for _, cfg := range block {
			hosts = append(hosts, cfg.Net.Host)
			if cfg.Seed != lab.Derive(1, uint64(b%2)) {
				t.Fatalf("block %d: seed %d", b, cfg.Seed)
			}
		}
		slices.Sort(hosts)
		if !slices.Equal(hosts, []string{"", "127.0.100.1", "127.0.30.1"}) {
			t.Fatalf("block %d: hosts %v", b, hosts)
		}
	}
}

// every json name of a type with its embedded groups flattened, as
// encoding/json sees them before it drops a name that appears twice
func flatKeys(ty reflect.Type) []string {
	if ty.Kind() == reflect.Pointer {
		ty = ty.Elem()
	}
	var keys []string
	for i := range ty.NumField() {
		f := ty.Field(i)
		tag, ok := f.Tag.Lookup("json")
		if f.Anonymous && !ok {
			keys = append(keys, flatKeys(f.Type)...)
			continue
		}
		if ok && f.IsExported() {
			keys = append(keys, strings.Split(tag, ",")[0])
		}
	}
	return keys
}

func TestReportsCarryTheNetworkFields(t *testing.T) {
	static := flatKeys(reflect.TypeFor[netStatic]())
	run := flatKeys(reflect.TypeFor[netRun]())
	count := func(keys []string, k string) int {
		n := 0
		for _, x := range keys {
			if x == k {
				n++
			}
		}
		return n
	}
	for _, c := range []struct {
		name    string
		ty      reflect.Type
		withRun bool
	}{
		{"result", reflect.TypeFor[result](), true}, {"detail", reflect.TypeFor[detail](), true},
		{"coverRow", reflect.TypeFor[coverRow](), true}, {"coverSummary", reflect.TypeFor[coverSummary](), false},
		{"perfRow", reflect.TypeFor[perfRow](), true}, {"perfEnv", reflect.TypeFor[perfEnv](), false},
	} {
		keys := flatKeys(c.ty)
		for _, k := range static {
			if count(keys, k) != 1 {
				t.Errorf("%s: %s %d times", c.name, k, count(keys, k))
			}
		}
		for _, k := range run {
			if want := map[bool]int{true: 1, false: 0}[c.withRun]; count(keys, k) != want {
				t.Errorf("%s: %s %d times, want %d", c.name, k, count(keys, k), want)
			}
		}
		for _, k := range keys {
			if count(keys, k) != 1 {
				t.Errorf("%s: %s appears %d times", c.name, k, count(keys, k))
			}
		}
	}
	for _, c := range []struct {
		name string
		ty   reflect.Type
	}{{"result", reflect.TypeFor[result]()}, {"coverRow", reflect.TypeFor[coverRow]()}, {"perfRow", reflect.TypeFor[perfRow]()}} {
		keys := flatKeys(c.ty)
		if count(keys, "order_index") != 1 || count(keys, "kernel") != 1 || count(keys, "jitter") > 1 {
			t.Errorf("%s: order_index %d, kernel %d, jitter %d", c.name, count(keys, "order_index"), count(keys, "kernel"), count(keys, "jitter"))
		}
	}
	for _, c := range []struct {
		name string
		ty   reflect.Type
		keys []string
	}{
		{"summary", reflect.TypeFor[summary](), []string{"net_profile", "net_netns", "net_mismatch_runs", "net_setup_failed_runs", "tcp_retrans_ratio_median", "auc_zero_offset_median"}},
		{"coverLevel", reflect.TypeFor[coverLevel](), []string{"net_mismatch_runs", "net_setup_failed_runs"}},
		{"perfLine", reflect.TypeFor[perfLine](), []string{"net_profile", "net_mismatch_runs", "net_setup_failed_runs"}},
	} {
		keys := flatKeys(c.ty)
		for _, k := range c.keys {
			if count(keys, k) != 1 {
				t.Errorf("%s: %s %d times", c.name, k, count(keys, k))
			}
		}
	}
	if count(flatKeys(reflect.TypeFor[coverRow]()), "auc_zero_offset") != 0 || count(flatKeys(reflect.TypeFor[perfRow]()), "auc_zero_offset") != 0 {
		t.Error("auc_zero_offset outside block 1")
	}
}

// lab reads the MTU of lo from sysfs; it must be the one the kernel gives the
// interface, 65536 on a fresh netns and 1500 in the holder
func TestLoMTUIsTheKernelsOwn(t *testing.T) {
	if runtime.GOOS != "linux" {
		if loMTU() != nil {
			t.Fatal("an MTU outside Linux")
		}
		t.Skip("sysfs is Linux only")
	}
	i, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if got := loMTU(); got == nil || *got != i.MTU {
		t.Fatalf("loMTU %v, the kernel %d", got, i.MTU)
	}
}
