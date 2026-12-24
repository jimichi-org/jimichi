package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/lab/perf"
)

var loadEpoch = time.Unix(1_800_000_000, 0).UTC()

// a reading of four CPUs at at seconds with idle seconds of idle and
// parent seconds of the lab process, read over 100 µs
func guestSnap(at, idle, parent float64) windowSnap {
	d := func(s float64) time.Duration { return time.Duration(math.Round(s * float64(time.Second))) }
	return windowSnap{at: loadEpoch.Add(d(at)), span: 100 * time.Microsecond, parent: d(parent), scope: perf.CPUTimes{Idle: d(idle)}, hostOK: true}
}

// T1: 4 CPUs. Before: Δt 1 s, Δ(idle + iowait) 3.5 s, own 0.2 s, Q = (4*1 -
// 3.5 - 0.2)/1 = 0.3. After: 1 s, 3.9 s, 0.05 s, Q = (4 - 3.9 - 0.05)/1 =
// 0.05. The run [p1, q0]: 20 s, 70 s, own 9 s, (80 - 70 - 9)/20 = 0.05. The
// bound of a quiet window: 2 columns * 4 CPUs * 10 ms + the slack 4 * (100 +
// 100)/2 µs = 0.08 + 0.0004 = 0.0804 over 1 s; of the run 0.0804/20 =
// 0.00402. G = max(0.3, 0.05) = 0.3 > 0.25: ok and flagged by the guest; B =
// (80 - 70)/20 = 0.5. With 71.2 s idle in the run: (80 - 71.2 - 9)/20 = -0.01
// < -0.00402, inconsistent, not flagged. Under the window pre G is Q before
// alone, 0.3, yet the window after still checks the accounting: with 4.1 s
// idle after, (4 - 4.1 - 0.05)/1 = -0.15 < -0.0804, inconsistent; with 3.9 s,
// ok
func TestGuestReadingReuse(t *testing.T) {
	rule := noiseRule{scope: []int{0, 1, 2, 3}}
	judge := func(runIdle float64) *loadRun {
		pre := [2]windowSnap{guestSnap(0, 0, 0), guestSnap(1, 3.5, 0.2)}
		post := [2]windowSnap{guestSnap(21, 3.5+runIdle, 9.2), guestSnap(22, 3.5+runIdle+3.9, 9.25)}
		r := &loadRun{mark: emptyLoadMark()}
		r.judgeGuest(rule, pre, post, 0.25, "both", true)
		return r
	}
	r := judge(70)
	m := r.mark
	for name, c := range map[string]struct {
		got  *float64
		want float64
	}{
		"pre": {m.LoadGuestPre, 0.3}, "post": {m.LoadGuestPost, 0.05}, "G": {m.LoadGuest, 0.3}, "run": {m.LoadGuestRun, 0.05},
		"bound": {m.LoadGuestBound, 0.0804}, "busy": {m.LoadGuestBusy, 0.5},
	} {
		if c.got == nil || math.Abs(*c.got-c.want) > 1e-9 {
			t.Errorf("%s = %v, want %v", name, dash(c.got), c.want)
		}
	}
	during := rule.reading(guestSnap(1, 3.5, 0.2), guestSnap(21, 73.5, 9.2))
	if math.Abs(during.Bound-0.00402) > 1e-12 {
		t.Errorf("bound of the run %v, want 0.00402", during.Bound)
	}
	flagged, by, _ := metrics.LoadVerdict(r.g, r.gOK, math.NaN(), "absent", 0.25, 4)
	if m.LoadGuestStatus != "ok" || !flagged || !slices.Equal(by, []string{"guest"}) {
		t.Errorf("status %s, flagged %v by %v; want ok, [guest]", m.LoadGuestStatus, flagged, by)
	}
	r = judge(71.2)
	if flagged, _, _ := metrics.LoadVerdict(r.g, r.gOK, math.NaN(), "absent", 0.25, 4); r.mark.LoadGuestStatus != "inconsistent" || flagged {
		t.Errorf("run of -0.01: status %s, flagged %v; want inconsistent, not flagged", r.mark.LoadGuestStatus, flagged)
	}
	r = &loadRun{mark: emptyLoadMark()}
	r.judgeGuest(rule, [2]windowSnap{guestSnap(0, 0, 0), guestSnap(1, 3.5, 0.2)}, [2]windowSnap{guestSnap(21, 73.5, 9.2), guestSnap(22, 77.4, 9.25)}, 0.25, "both", false)
	if r.mark.LoadGuestStatus != "inexact" || r.gOK {
		t.Errorf("inexact idle: %s", r.mark.LoadGuestStatus)
	}
	for _, c := range []struct {
		idleAfter float64
		want      string
	}{{4.1, "inconsistent"}, {3.9, "ok"}} {
		r = &loadRun{mark: emptyLoadMark()}
		r.judgeGuest(rule, [2]windowSnap{guestSnap(0, 0, 0), guestSnap(1, 3.5, 0.2)},
			[2]windowSnap{guestSnap(21, 73.5, 9.2), guestSnap(22, 73.5+c.idleAfter, 9.25)}, 0.25, "pre", true)
		if r.mark.LoadGuestStatus != c.want || !is(r.mark.LoadGuest, 0.3) {
			t.Errorf("pre, %.1f s idle after: status %s, G %s; want %s, 0.3", c.idleAfter, r.mark.LoadGuestStatus, dash(r.mark.LoadGuest), c.want)
		}
	}
}

func checkedMark(flagged bool) loadMark {
	m := emptyLoadMark()
	m.LoadGuestStatus, m.LoadHostStatus, m.LoadChecked = "ok", "ok", true
	if flagged {
		m.LoadFlagged, m.LoadFlaggedBy = true, []string{"host"}
	}
	return m
}

func loadRow(traffic string, auc float64, flagged bool) result {
	return result{Suite: "c25519", Traffic: traffic, Bin: "100ms", AUC: auc, TopOne: 0.2, Multiplier: 1, RelayMultiplier: 1, P50: "1ms", loadMark: checkedMark(flagged)}
}

func testSetup() *loadSetup {
	name, pending := "hostload-20261201-132319.log", "pending"
	cpus, yes := 32, true
	return &loadSetup{Limits: loadLimits{Guest: 0.25, Host: 4, GapS: 3, GuestWindow: "both", HostSubtract: "vm"},
		HostFile: &name, HostCPUs: &cpus, HostPeriodS: f(2), HostClockLowS: f(-0.135), HostClockHighS: f(0.265), ClockAfter: &pending,
		Virtualized: &yes, GuestCPUs: 32, GuestTailCores: f(0.03), FirstRunGuestCores: f(0.02),
		Outcome: []loadOutcome{{"guest", "auc", 5, f(0.12)}, {"guest", "latency_p50", 5, f(-0.05)}, {"host", "auc", 5, f(0.04)}, {"host", "latency_p50", 5, f(0.21)}}}
}

// T9, x: AUC 0.5, 0.6, 0.7, 0.8, 0.9 clean, 0.95 broken; 0.8, 0.9 and 0.95
// flagged. Over the clean runs the median is 0.7 in [0.5, 0.9]; without the
// flagged ones 0.5, 0.6, 0.7 remain, median 0.6 in [0.5, 0.7]; flg 2 counts
// the clean flagged runs; 5*3 < 3*5 is false, no note.
// T10, y: two clean runs, both flagged: unflagged has no clean run and the
// rule 5*0 < 3*2 withholds; z: one clean run, not flagged, its value twice
// before the note of one run; w: two broken runs keep the old line
func TestSummaryPrintsLoadMark(t *testing.T) {
	rows := []result{
		loadRow("x", 0.5, false), loadRow("x", 0.6, false), loadRow("x", 0.7, false), loadRow("x", 0.8, true), loadRow("x", 0.9, true),
		loadRow("x", 0.95, true),
		loadRow("y", 0.6, true), loadRow("y", 0.8, true),
		loadRow("z", 0.5, false),
		loadRow("w", 0.5, false), loadRow("w", 0.6, false),
	}
	rows[5].BrokenFlows = 1
	rows[9].BrokenFlows, rows[10].RelayBrokenCircuits = 1, 1
	sum := summarise(rows, 0.001)
	for i := range sum {
		sum[i].Load = testSetup()
	}
	var out bytes.Buffer
	printSummary(&out, sum, false)
	want := strings.Join([]string{
		"",
		"suite c25519",
		"load: guest limit 0.25, host limit 4.00 cores, gap 3.0 s, guest windows both, host minus vm; host record hostload-20261201-132319.log, 32 lps, clock [-0.135, 0.265] s, clock after pending",
		"traffic        bin runs  brk  lim clean auc median [min,max]   top1     mult  relay-x     p50 ms  deg  flg  unc auc unflagged [min,max]",
		"x            100ms    6    1    0     5  0.700 [0.500, 0.900]  0.200     1.00     1.00      1.000    0    2    0  0.600 [0.500, 0.700]",
		"y            100ms    2    0    0     2  0.700 [0.600, 0.800]  0.200     1.00     1.00      1.000    0    2    0      -  every clean run flagged  load: withhold",
		"z            100ms    1    0    0     1  0.500 [0.500, 0.500]  0.200     1.00     1.00      1.000    0    0    0  0.500 [0.500, 0.500]  one clean run: its values, not a median",
		"w            100ms    2    2    0     0  no clean run, nothing to summarise",
		"brk: runs where a circuit closed; lim: runs where a relay deadline, lifetime or admission limit acted",
		"both are left out of the medians, ranges and deg, which rest on the clean runs",
		"flg: clean runs with foreign work over a limit, guest in the quiet windows or host over any interval, or a host record gap",
		"unc: clean runs without a checked guest or host measure; auc unflagged leaves the flagged runs out, the other columns keep them",
		"load outcome rho: guest auc 0.120 p50 -0.050, host auc 0.040 p50 0.210; guest tail 0.030 cores; first run guest 0.020 cores",
		"",
	}, "\n")
	if got := out.String(); got != want {
		t.Fatalf("printed\n%s\nwant\n%s", got, want)
	}
	byTraffic := map[string]summary{}
	for _, s := range sum {
		byTraffic[s.Traffic] = s
	}
	if x := byTraffic["x"]; x.LoadFlaggedRuns != 2 || x.LoadNote != "" || x.Unflagged.CleanRuns != 3 || *x.Unflagged.AUC != 0.6 {
		t.Errorf("x: %s", encode(t, x))
	}
	y := fields(t, byTraffic["y"])
	if u := y["unflagged"].(map[string]any); u["clean_runs"] != 0.0 || u["auc_median"] != nil || y["load_note"] != "withhold" {
		t.Errorf("y: %v", y)
	}
}

// without a record the load line names why
func TestLoadLineWithoutARecord(t *testing.T) {
	no, yes := false, true
	s := &loadSetup{Limits: loadLimits{Guest: 0.25, Host: 4}, Virtualized: &yes}
	if got := loadLine(s); got != "load: guest limit 0.25, host limit 4.00 cores; no host record (absent)" {
		t.Errorf("virtual: %q", got)
	}
	s.Virtualized = &no
	if got := loadLine(s); !strings.HasSuffix(got, "(native)") {
		t.Errorf("native: %q", got)
	}
}

func coverLoadRow(traffic string, auc float64, flagged bool) coverRow {
	r := claimRow(traffic, "constant-rate", 0, f(auc), nil, nil, nil, nil)
	r.loadMark = checkedMark(flagged)
	return r
}

// T12: claim AUC 0.40, 0.50, 0.60 clean and 0.90 flagged, a flagged training
// run. Over all four the median is (0.5 + 0.6)/2 = 0.55; without the flagged
// one 0.50, whose 95% interval at n = 3 is undefined, since 0.5^3 = 0.125 >
// 0.025, and so is the corridor; training_runs_flagged 1
func TestCoverPrintsLoadMark(t *testing.T) {
	rows := []coverRow{coverLoadRow("fixed-2x", 0.4, false), coverLoadRow("fixed-2x", 0.5, false), coverLoadRow("fixed-2x", 0.6, false), coverLoadRow("fixed-2x", 0.9, true)}
	for i := range rows {
		rows[i].Repeat = i
	}
	training := coverRow{Role: "training", Traffic: "fixed-2x", Mode: "constant-rate", loadMark: checkedMark(true)}
	sum := summariseCover(append(rows, training), 0.2, 1)
	l := sum.Levels[0]
	if !is(l.AUC.Median, 0.55) || l.TrainingRunsFlagged != 1 || l.LoadFlaggedRuns != 1 || l.Unflagged == nil || !is(l.Unflagged.AUC.Median, 0.5) ||
		l.Unflagged.AUC.Low != nil || l.Unflagged.Corridor != nil || l.Unflagged.TrainingRuns != 1 {
		t.Fatalf("level %s", encode(t, l))
	}
	var out bytes.Buffer
	printCoverSummary(&out, sum)
	var line string
	for _, s := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(s, "level fixed-2x") {
			line = s
		}
	}
	if !strings.HasSuffix(line, " flg 1 unc 0 unflagged 0.500 [-, -] -") {
		t.Fatalf("level line %q", line)
	}
}

// T12b: 20 clean claim runs at 0.46, ..., 0.54 and 0.60 flagged, one claim, s
// 0.2. At n = 21, P(X = 0) = 0.8^21 = 0.0092 <= 0.025 and with X = 1 the tail
// is over 0.025, so the bounds of the s- and (1 - s)-quantiles are the min
// and the max: all [0.46, 0.60], not shown; without the flagged run, n = 20,
// 0.8^20 = 0.0115, [0.46, 0.54], equivalent. Both defined and different: a
// footnote, since 5*20 < 3*21 is false
func TestCoverLoadFootnote(t *testing.T) {
	var rows []coverRow
	for i := range 20 {
		r := coverLoadRow("fixed-2x", 0.46+0.08*float64(i)/19, false)
		r.Repeat = i
		rows = append(rows, r)
	}
	flagged := coverLoadRow("fixed-2x", 0.60, true)
	flagged.Repeat = 20
	l := summariseCover(append(rows, flagged), 0.2, 1).Levels[0]
	if !is(l.CorridorLow, 0.46) || !is(l.CorridorHigh, 0.60) || deref(l.Corridor) != "not shown" ||
		!is(l.Unflagged.CorridorLow, 0.46) || !is(l.Unflagged.CorridorHigh, 0.54) || deref(l.Unflagged.Corridor) != "equivalent" || l.LoadNote != "footnote" {
		t.Fatalf("level %s", encode(t, l))
	}
}

// T13: the claim as in T12 and a control that sees the leak. Without the
// flagged run the claim has three runs, the corridor is empty, so judge
// gives few_runs
func TestConversationPrintsLoadMark(t *testing.T) {
	var rows []conversationRow
	for i, auc := range []float64{0.4, 0.5, 0.6, 0.9} {
		r := syntheticConversationRow("cover", i, auc)
		r.loadMark = checkedMark(i == 3)
		c := syntheticConversationRow("leak-cover", i, 0.95)
		c.loadMark = checkedMark(false)
		rows = append(rows, r, c)
	}
	sum := summariseConversation(rows, 0.2, 1, 0.001)
	claim := lineOf(t, sum, "cover")
	if claim.LoadFlaggedRuns != 1 || claim.Unflagged == nil || claim.Unflagged.VerdictReason != "few_runs" || !is(claim.Unflagged.AUC.Median, 0.5) {
		t.Fatalf("claim %s", encode(t, claim))
	}
	var out bytes.Buffer
	printConversationSummary(&out, sum)
	var line string
	for _, s := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(s, "cover ") {
			line = s
		}
	}
	if !strings.Contains(line, " flg 1 unc 0 ") || !strings.HasSuffix(line, " unflagged 0.500 [-, -] few_runs") {
		t.Fatalf("claim line %q", line)
	}
}

// T14: a byte order mark, CRLF, hz 100 and qpf 1000, keys the parser does not
// know, one of them naming a host process, an error of PowerShell between two
// samples and a half written last line. Three samples and one bad line; 4 cpus at hz 100 fill
// 800 a 2 s interval, and the interval over the bad line is 4 s, a gap at g
// 3. A header of another version is an error
func TestParseHostLoad(t *testing.T) {
	text := "\ufeff# hostload-v1 os=windows cpus=4 hz=100 qpf=1000 period=2 vmproc=VmmemWSL:1 tool=hostload.ps1\r\n" +
		"2026-12-01T00:00:00Z mono=0 busy=0 total=0 vm=0 vmaux=0 vmother=0 self=0 vmpids=1 extra=7\r\n" +
		"2026-12-01T00:00:02Z mono=2000 busy=100 total=800 vm=50 vmaux=0 vmother=0 self=0 vmpids=1 top=Code:0.50\r\n" +
		"Add-Type : error\r\n" +
		"2026-12-01T00:00:06Z mono=6000 busy=300 total=2400 vm=150 vmaux=0 vmother=0 self=0 vmpids=1\r\n" +
		"2026-12-01T00:00:08Z mono=8000 busy="
	l, err := parseHostLoad(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.samples) != 3 || l.bad != 1 || l.cpus != 4 || l.hz != 100 || l.period != 2 {
		t.Fatalf("parsed %+v", l)
	}
	if kept := fmt.Sprintf("%+v", l); strings.Contains(kept, "Code") {
		t.Fatalf("the parsed record keeps a process name: %s", kept)
	}
	ivs := l.intervals()
	if len(ivs) != 2 || ivs[1].Dt != 4 || ivs[0].Dt != 2 {
		t.Fatalf("intervals %+v", ivs)
	}
	from := l.samples[0].Wall
	hl := metrics.HostForeign(ivs, l.cpus, l.hz, from+1, from+5, 3, false)
	if hl.Status != "gap" {
		t.Fatalf("over the bad line: %+v, want gap", hl)
	}
	if _, err := parseHostLoad(strings.NewReader("# hostload-v2 cpus=4 hz=100 qpf=1 period=2\n")); err == nil || !strings.Contains(err.Error(), "hostload-v2") {
		t.Fatalf("another version: %v", err)
	}
	if _, err := parseHostLoad(strings.NewReader("# hostload-v1 cpus=4")); !errors.Is(err, errNoHeader) {
		t.Fatalf("a header without its newline: %v", err)
	}
}

// T15: the load flags belong to the five sets, the clock to a record
func TestLoadFlagsRequireSets(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-host-load", "x", "-set", "mark"}, "-host-load and -load-* require -set main, rates, paced, cover, conversation, silent, events or trace"},
		{[]string{"-load-max-guest", "0.3", "-set", "perf"}, "-host-load and -load-* require -set main, rates, paced, cover, conversation, silent, events or trace"},
		{[]string{"-host-clock", "1,0"}, "lo is above hi"},
		{[]string{"-host-clock", "1"}, "want lo,hi"},
		{[]string{"-host-clock", "0,1"}, "-host-clock requires -host-load"},
		{[]string{"-load-guest-window", "x"}, "want both or pre"},
		{[]string{"-load-host-subtract", "all"}, "want vm or vm+aux"},
		{[]string{"-load-max-host", "-1"}, "must not be negative"},
	} {
		status, _, stderr, _ := runCommand(t, c.args...)
		if status != 2 || !strings.Contains(stderr, c.want) {
			t.Errorf("%v: status %d, stderr %q, want %q", c.args, status, stderr, c.want)
		}
	}
	dir := t.TempDir()
	record := filepath.Join(dir, "hostload.log")
	if err := os.WriteFile(record, []byte("# hostload-v1 os=windows cpus=4 hz=100 qpf=1000 period=2 vmproc= tool=t\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &standIn{}
	s.install(t)
	status, _, stderr, _ := runCommand(t, "-set", "main", "-flows", "2", "-host-load", record, "-load-gap", "2s")
	if status != 2 || !strings.Contains(stderr, "-load-gap 2s must be above the period of the record, 2s") || len(s.calls) != 0 {
		t.Errorf("gap at the period: status %d, stderr %q, %d runs", status, stderr, len(s.calls))
	}
	wait := loadHeaderWait
	loadHeaderWait = 0
	t.Cleanup(func() { loadHeaderWait = wait })
	status, _, stderr, _ = runCommand(t, "-set", "conversation", "-flows", "2", "-host-load", filepath.Join(dir, "none.log"))
	if status != 2 || !strings.Contains(stderr, "-host-load") || len(s.calls) != 0 {
		t.Errorf("no record: status %d, stderr %q", status, stderr)
	}
}

// a record of 4 cpus at hz 1 with a sample every 2 s on both clocks from 0 to
// last, the VM process taking half of the busy time
func testHostLog(last int) hostLog {
	l := hostLog{cpus: 4, hz: 1, qpf: 1, period: 2}
	for t := 0; t <= last; t += 2 {
		w := unixSeconds(loadEpoch) + float64(t)
		l.samples = append(l.samples, metrics.HostSample{Wall: w, Mono: float64(t), Busy: float64(t), Total: 4 * float64(t), VM: float64(t) / 2, VMPids: "1"})
	}
	return l
}

// a context with the clock offset [0, 0], whose labels read the given wall
// and monotonic seconds in turn
func labelledCtx(t *testing.T, log hostLog, labels ...[2]float64) *loadCtx {
	t.Helper()
	i := 0
	return &loadCtx{f: loadFlags{hostPath: "hostload.log", maxGuest: 0.25, maxHost: 4, gap: 3 * time.Second, window: "both", subtract: "vm"},
		clock: true, fresh: true, log: log, stdout: &bytes.Buffer{},
		now: func() (time.Time, time.Duration) {
			if i >= len(labels) {
				t.Fatalf("label %d of %d", i+1, len(labels))
			}
			l := labels[i]
			i++
			return loadEpoch.Add(time.Duration(l[0] * float64(time.Second))), time.Duration(l[1] * float64(time.Second))
		}}
}

func runWindows(c *loadCtx, n int) {
	c.label()
	for range n {
		c.after(c.before("none"))
	}
	c.join()
}

// T21: windows [10,40] and [45,75], then the wall clock of the VM steps 5 s
// ahead of its monotonic clock: [85,115] on the wall is [80,110] on mono,
// [120,150] is [115,145]. Between the close of run 2 and the opening of run 3
// the wall moved 10 s and mono 5 s, |10 - 5| > 0.25: runs 3 and 4 are clock,
// runs 1 and 2 keep the status of their record, ok. H_B of run 1: the 15
// intervals of [10,40] each lie inside it with Δbusy 2, so the host is busy
// 15*2/(1*30) = 1.0 cores; with the guest busy B = 0.25, H_B = 1.0 - 0.25 =
// 0.75. Run 2 has no B, so no H_B
func TestLoadWallStep(t *testing.T) {
	c := labelledCtx(t, testHostLog(160), [2]float64{0, 0}, [2]float64{10, 10}, [2]float64{40, 40}, [2]float64{45, 45}, [2]float64{75, 75},
		[2]float64{85, 80}, [2]float64{115, 110}, [2]float64{120, 115}, [2]float64{150, 145})
	c.label()
	for range 4 {
		c.after(c.before("none"))
	}
	c.runs[0].busy = 0.25
	c.join()
	var got []string
	for _, r := range c.runs {
		got = append(got, r.mark.LoadHostStatus)
	}
	if !slices.Equal(got, []string{"ok", "ok", "clock", "clock"}) {
		t.Fatalf("statuses %v", got)
	}
	// h = (2 - 1)/2 = 0.5 in every interval
	if m := c.runs[0].mark; !is(m.LoadHostPeak, 0.5) || m.LoadHostIntervals != 15 || m.LoadChecked || !is(m.LoadHostB, 0.75) {
		t.Fatalf("run 1: %s", encode(t, m))
	}
	if m := c.runs[1].mark; m.LoadHostB != nil {
		t.Fatalf("run 2 without B: %s", encode(t, m))
	}
}

// T23: samples to t = 80 and no stop line; windows [10,40], [45,75], [85,115],
// [120,150]: the first two have a sample at or after their end, ok; the last
// two have none, stopped; no run is clock
func TestLoadSamplerStopped(t *testing.T) {
	c := labelledCtx(t, testHostLog(80), [2]float64{0, 0}, [2]float64{10, 10}, [2]float64{40, 40}, [2]float64{45, 45}, [2]float64{75, 75},
		[2]float64{85, 85}, [2]float64{115, 115}, [2]float64{120, 120}, [2]float64{150, 150})
	runWindows(c, 4)
	var got []string
	for _, r := range c.runs {
		got = append(got, r.mark.LoadHostStatus)
	}
	if !slices.Equal(got, []string{"ok", "ok", "stopped", "stopped"}) {
		t.Fatalf("statuses %v", got)
	}
}

// the end of a set reads the record again until a sample lies past the last
// window, then prints the age of its last sample
func TestLoadFinishRereadsTheRecord(t *testing.T) {
	c := labelledCtx(t, testHostLog(20), [2]float64{0, 0}, [2]float64{10, 10}, [2]float64{30, 30}, [2]float64{31, 31}, [2]float64{33, 33})
	reads := 0
	c.read = func() (hostLog, error) {
		reads++
		if reads < 3 {
			return testHostLog(28), nil
		}
		return testHostLog(32), nil
	}
	c.wait = func(time.Duration) {}
	c.label()
	c.after(c.before("none"))
	c.finish()
	if reads != 3 || c.runs[0].mark.LoadHostStatus != "ok" || !strings.Contains(c.stdout.(*bytes.Buffer).String(), "host record: last sample 1.0 s old at the end") {
		t.Fatalf("%d reads, status %s, printed %q", reads, c.runs[0].mark.LoadHostStatus, c.stdout.(*bytes.Buffer).String())
	}
}

// without a record a host that is no VM is native, any other absent; neither
// checks the run
func TestLoadWithoutARecord(t *testing.T) {
	no := false
	for _, c := range []struct {
		virt *bool
		want string
	}{{&no, "native"}, {nil, "absent"}} {
		ctx := labelledCtx(t, hostLog{}, [2]float64{0, 0}, [2]float64{1, 1}, [2]float64{2, 2})
		ctx.f.hostPath, ctx.virt = "", c.virt
		runWindows(ctx, 1)
		if m := ctx.runs[0].mark; m.LoadHostStatus != c.want || m.LoadChecked || m.LoadFlagged {
			t.Errorf("%s: %s", c.want, encode(t, m))
		}
	}
}

// T24: the keys of the load mark in the order of the specification, and every
// measure of an empty mark null
func TestLoadMarkKeys(t *testing.T) {
	raw, err := json.Marshal(loadMark{})
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var keys []string
	values := map[string]any{}
	if _, err := dec.Token(); err != nil {
		t.Fatal(err)
	}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k.(string))
		values[k.(string)] = v
	}
	want := "started_at ended_at load_guest_status load_guest_pre_cores load_guest_post_cores load_guest_cores load_guest_run_cores load_guest_busy_cores load_guest_bound_cores " +
		"load_host_status load_host_peak_cores load_host_mean_cores load_host_b_cores load_host_max_interval_s load_host_intervals load_flagged load_flagged_by load_checked"
	if !slices.Equal(keys, strings.Fields(want)) {
		t.Fatalf("keys %v", keys)
	}
	for _, k := range []string{"load_guest_pre_cores", "load_guest_post_cores", "load_guest_cores", "load_guest_run_cores", "load_guest_busy_cores", "load_guest_bound_cores",
		"load_host_peak_cores", "load_host_mean_cores", "load_host_b_cores", "load_host_max_interval_s"} {
		if values[k] != nil {
			t.Errorf("%s = %v, want null", k, values[k])
		}
	}
	empty, _ := json.Marshal(emptyLoadMark())
	for _, part := range []string{`"load_guest_status":"unavailable"`, `"load_host_status":"absent"`, `"load_flagged_by":[]`} {
		if !strings.Contains(string(empty), part) {
			t.Errorf("an empty mark lacks %s: %s", part, empty)
		}
	}
	// the rows carry the group after their other keys
	row, _ := json.Marshal(result{loadMark: emptyLoadMark()})
	if i, j := bytes.Index(row, []byte(`"net_setup_failed"`)), bytes.Index(row, []byte(`"started_at"`)); i < 0 || j < i {
		t.Errorf("result keys: %s", row)
	}
}

// a set run through the command with a record that grows while it runs: every
// row carries the mark of its run in both windows, the host measure is that
// of the record, h = (2e7 - 1e7)/(1e7 * 2) = 0.5 in every interval, and the
// summary carries the load object with its four correlations. The stand-in
// runs take no time, so the guest's quiet windows would read nothing: they are
// off here. A record that names a host process other than the VM's, in a key
// or in its header, puts that name into no report and no output
func TestLoadHostRecordThroughTheCommand(t *testing.T) {
	s := &standIn{}
	s.install(t)
	dir := t.TempDir()
	record := filepath.Join(dir, "hostload-1.log")
	now := time.Now()
	line := func(k int) string {
		at := now.Add(time.Duration(2*k) * time.Second).UTC().Format(time.RFC3339Nano)
		n := int64(k + 2)
		return fmt.Sprintf("%s mono=%d busy=%d total=%d vm=%d vmaux=0 vmother=0 self=0 vmpids=1 top=Telegram:3.10\n", at, n*20000000, n*20000000, n*80000000, n*10000000)
	}
	text := "# hostload-v1 os=windows cpus=4 hz=10000000 qpf=10000000 period=2 vmproc=VmmemWSL:1,Telegram:7 tool=t\n" + line(-2) + line(-1) + line(0)
	if err := os.WriteFile(record, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		f, err := os.OpenFile(record, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return
		}
		defer f.Close()
		_, _ = f.WriteString(line(1) + line(2))
	}()
	status, stdout, stderr, out := runCommand(t, "-set", "paced", "-flows", "2", "-duration", "1s", "-bins", "50ms,100ms",
		"-host-load", record, "-host-clock", "-0.1,0.1", "-load-warm", "0", "-load-quiet", "0")
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	rows := readNetReport[[]result](t, out, "correlation-")
	if len(rows) != 16 {
		t.Fatalf("%d rows", len(rows))
	}
	for i, r := range rows {
		if r.StartedAt == "" || r.EndedAt == "" || r.LoadHostStatus != "ok" || !is(r.LoadHostPeak, 0.5) || r.LoadFlagged || r.LoadHostIntervals < 1 {
			t.Fatalf("row %d: %s", i, encode(t, r.loadMark))
		}
		if i%2 == 1 && r.StartedAt != rows[i-1].StartedAt {
			t.Fatalf("rows %d and %d of one run differ: %s, %s", i-1, i, rows[i-1].StartedAt, r.StartedAt)
		}
	}
	sum := readNetReport[[]summary](t, out, "summary-")
	if sum[0].Load == nil || len(sum[0].Load.Outcome) != 4 || sum[0].Load.HostFile == nil || *sum[0].Load.HostFile != "hostload-1.log" ||
		sum[0].Load.ClockAfter == nil || *sum[0].Load.ClockAfter != "pending" {
		t.Fatalf("summary %s", encode(t, sum[0]))
	}
	for _, want := range []string{"host record: last sample", "old at the start", "old at the end", "load: guest limit 0.25, host limit 4.00 cores, gap 3.0 s", "load outcome rho: guest auc"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	reports, err := os.ReadDir(out)
	if err != nil || len(reports) == 0 {
		t.Fatalf("reports: %v", err)
	}
	for _, e := range reports {
		b, err := os.ReadFile(filepath.Join(out, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "Telegram") {
			t.Errorf("%s names a host process", e.Name())
		}
	}
	if strings.Contains(stdout, "Telegram") || strings.Contains(stderr, "Telegram") {
		t.Errorf("the output names a host process")
	}
}
