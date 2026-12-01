package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/lab/perf"
)

const (
	// m, the step of a wall clock against its monotonic clock that counts as a
	// jump, and L_max, the visibility delay of the host record allowed for
	loadWallStep = 0.25
	loadLateMax  = 2.0
	// a top entry of the record covers the last five samples
	loadTopSamples = 5
)

var loadSets = []string{"main", "rates", "paced", "cover", conversationTopology}

// stand-ins for tests
var (
	loadHeaderWait = 10 * time.Second
	loadPoll       = 250 * time.Millisecond
	loadSleep      = time.Sleep
)

type loadFlags struct {
	hostPath, clock   string
	maxGuest, maxHost float64
	gap, quiet, warm  time.Duration
	window, subtract  string
}

// the checks that need no record
func (f loadFlags) check(set string, explicit map[string]bool) (lo, hi float64, clock bool, err error) {
	for name := range explicit {
		if (name == "host-load" || name == "host-clock" || strings.HasPrefix(name, "load-")) && !slices.Contains(loadSets, set) {
			return 0, 0, false, errors.New("-host-load and -load-* require -set main, rates, paced, cover or conversation")
		}
	}
	if f.clock != "" {
		a, b, ok := strings.Cut(f.clock, ",")
		var errA, errB error
		lo, errA = strconv.ParseFloat(strings.TrimSpace(a), 64)
		hi, errB = strconv.ParseFloat(strings.TrimSpace(b), 64)
		switch {
		case !ok || errA != nil || errB != nil || math.IsNaN(lo) || math.IsNaN(hi) || math.IsInf(lo, 0) || math.IsInf(hi, 0):
			return 0, 0, false, fmt.Errorf("-host-clock %q: want lo,hi in seconds", f.clock)
		case lo > hi:
			return 0, 0, false, fmt.Errorf("-host-clock %q: lo is above hi", f.clock)
		case f.hostPath == "":
			return 0, 0, false, errors.New("-host-clock requires -host-load")
		}
		clock = true
	}
	for _, c := range []struct {
		name string
		bad  bool
	}{
		{"-load-max-guest", !(f.maxGuest >= 0)}, {"-load-max-host", !(f.maxHost >= 0)},
		{"-load-quiet", f.quiet < 0}, {"-load-warm", f.warm < 0},
	} {
		if c.bad {
			return 0, 0, false, fmt.Errorf("%s must not be negative", c.name)
		}
	}
	if f.window != "both" && f.window != "pre" {
		return 0, 0, false, fmt.Errorf("-load-guest-window %q: want both or pre", f.window)
	}
	if f.subtract != "vm" && f.subtract != "vm+aux" {
		return 0, 0, false, fmt.Errorf("-load-host-subtract %q: want vm or vm+aux", f.subtract)
	}
	return lo, hi, clock, nil
}

// the load mark of a row; an undefined measure is null
type loadMark struct {
	StartedAt           string   `json:"started_at"`
	EndedAt             string   `json:"ended_at"`
	LoadGuestStatus     string   `json:"load_guest_status"`
	LoadGuestPre        *float64 `json:"load_guest_pre_cores"`
	LoadGuestPost       *float64 `json:"load_guest_post_cores"`
	LoadGuest           *float64 `json:"load_guest_cores"`
	LoadGuestRun        *float64 `json:"load_guest_run_cores"`
	LoadGuestBusy       *float64 `json:"load_guest_busy_cores"`
	LoadGuestBound      *float64 `json:"load_guest_bound_cores"`
	LoadHostStatus      string   `json:"load_host_status"`
	LoadHostPeak        *float64 `json:"load_host_peak_cores"`
	LoadHostMean        *float64 `json:"load_host_mean_cores"`
	LoadHostB           *float64 `json:"load_host_b_cores"`
	LoadHostMaxInterval *float64 `json:"load_host_max_interval_s"`
	LoadHostIntervals   int      `json:"load_host_intervals"`
	LoadHostTop         []string `json:"load_host_top"`
	LoadFlagged         bool     `json:"load_flagged"`
	LoadFlaggedBy       []string `json:"load_flagged_by"`
	LoadChecked         bool     `json:"load_checked"`
}

func emptyLoadMark() loadMark {
	return loadMark{LoadGuestStatus: "unavailable", LoadHostStatus: "absent", LoadHostTop: []string{}, LoadFlaggedBy: []string{}}
}

// one run of a set: its window on the VM's wall clock and what the guest
// readings gave; the rows of the run copy mark after join
type loadRun struct {
	mark    loadMark
	level   string
	s, e    time.Time
	stepped bool
	gOK     bool
	g       float64
	tail    float64
	busy    float64
	pre     [2]windowSnap
}

type loadCtx struct {
	f       loadFlags
	lo, hi  float64
	clock   bool
	scope   []int
	irqTime bool
	exact   bool
	virt    *bool
	log     hostLog
	fresh   bool
	stdout  io.Writer
	now     func() (time.Time, time.Duration)
	read    func() (hostLog, error)
	wait    func(time.Duration)

	lastWall time.Time
	lastMono time.Duration
	labelled bool
	stepped  bool
	runs     []*loadRun
}

func newLoadCtx(f loadFlags, lo, hi float64, clock bool, stdout io.Writer) *loadCtx {
	origin := time.Now()
	c := &loadCtx{f: f, lo: lo, hi: hi, clock: clock, scope: perf.Allowed(), stdout: stdout, wait: time.Sleep,
		now:  func() (time.Time, time.Duration) { t := time.Now(); return t.Round(0), t.Sub(origin) },
		read: func() (hostLog, error) { return readHostLoad(f.hostPath) }}
	if a, ok := perf.KernelAccounting(); ok {
		c.irqTime, c.exact = a.IrqTimeOn(), a.IdleExact()
	}
	if v, ok := perf.Virtualized(); ok {
		c.virt = &v
	}
	return c
}

// the wall clock of the VM, and whether it jumped against the monotonic one
// since the previous label
func (c *loadCtx) label() time.Time {
	wall, mono := c.now()
	if c.labelled && metrics.WallStep(wall.Sub(c.lastWall).Seconds(), (mono-c.lastMono).Seconds(), loadWallStep) {
		c.stepped = true
	}
	c.lastWall, c.lastMono, c.labelled = wall, mono, true
	return wall
}

// waits for the header of the record, checks the gap limit against its
// period and the freshness of its last sample, then lets the start of the
// container settle
func (c *loadCtx) start() error {
	if c == nil {
		return nil
	}
	c.label()
	if c.f.hostPath == "" {
		return nil
	}
	deadline := time.Now().Add(loadHeaderWait)
	for {
		l, err := c.read()
		if err == nil {
			c.log = l
			break
		}
		var final error
		if !errors.Is(err, errNoHeader) && !errors.Is(err, io.ErrUnexpectedEOF) && !isNotExist(err) {
			final = err
		}
		if final == nil && time.Now().Before(deadline) {
			c.wait(loadPoll)
			continue
		}
		if final == nil {
			final = err
		}
		return fmt.Errorf("-host-load %s: %v within %v", c.f.hostPath, final, loadHeaderWait)
	}
	if period := time.Duration(c.log.period * float64(time.Second)); c.f.gap <= period {
		return fmt.Errorf("-load-gap %v must be above the period of the record, %v", c.f.gap, period)
	}
	tv := c.label()
	th, ok := c.log.last()
	c.fresh = ok && c.clock && metrics.ClockFresh(unixSeconds(tv), th, c.lo, c.hi, loadWallStep, c.log.period, loadLateMax)
	c.printAge("start", tv)
	if c.f.warm > 0 {
		c.wait(c.f.warm)
	}
	return nil
}

func (c *loadCtx) printAge(when string, tv time.Time) {
	if th, ok := c.log.last(); ok {
		fmt.Fprintf(c.stdout, "host record: last sample %.1f s old at the %s\n", unixSeconds(tv)-th, when)
		return
	}
	fmt.Fprintf(c.stdout, "host record: no sample at the %s\n", when)
}

func (c *loadCtx) guestOn() bool { return c.f.quiet > 0 && len(c.scope) > 0 }

// as quiet of the perf set, without a child or a heartbeat, whose branches
// takeSnap then skips
func (c *loadCtx) quiet() [2]windowSnap {
	sets := snapSets{scope: c.scope}
	a, _ := takeSnap(nil, nil, sets)
	loadSleep(c.f.quiet)
	b, _ := takeSnap(nil, nil, sets)
	return [2]windowSnap{a, b}
}

// the quiet window before a run and the opening of its window
func (c *loadCtx) before(level string) *loadRun {
	r := &loadRun{mark: emptyLoadMark(), level: level, g: math.NaN(), tail: math.NaN(), busy: math.NaN()}
	if c == nil {
		r.s = time.Now().Round(0)
		r.mark.StartedAt = stamp(r.s)
		return r
	}
	if c.guestOn() {
		r.pre = c.quiet()
	}
	r.s = c.label()
	r.mark.StartedAt = stamp(r.s)
	return r
}

// the close of the window and the quiet window after it
func (c *loadCtx) after(r *loadRun) {
	if c == nil {
		r.e = time.Now().Round(0)
		r.mark.EndedAt = stamp(r.e)
		return
	}
	r.e = c.label()
	r.mark.EndedAt = stamp(r.e)
	r.stepped = c.stepped
	if c.guestOn() {
		post := c.quiet()
		r.judgeGuest(noiseRule{scope: c.scope, irqTime: c.irqTime}, r.pre, post, c.f.maxGuest, c.f.window, c.exact)
	}
	c.runs = append(c.runs, r)
}

// G from the quiet windows around the run, checked by NoiseVerdict with the
// run's own window [p1, q0] as a check of the accounting
func (r *loadRun) judgeGuest(rule noiseRule, pre, post [2]windowSnap, limit float64, window string, exact bool) {
	m := &r.mark
	before, after, during := rule.reading(pre[0], pre[1]), rule.reading(post[0], post[1]), rule.reading(pre[1], post[0])
	m.LoadGuestPre, m.LoadGuestPost, m.LoadGuestRun = opt(before.Foreign), opt(after.Foreign), opt(during.Foreign)
	judged := []metrics.NoiseReading{before, after}
	if window == "pre" {
		judged = judged[:1]
	}
	g, bound := math.Inf(-1), math.Inf(-1)
	for _, j := range judged {
		g, bound = max(g, j.Foreign), max(bound, j.Bound)
	}
	m.LoadGuest, m.LoadGuestBound = opt(g), opt(bound)
	r.g, r.tail = g, after.Foreign-before.Foreign
	if a, b := pre[1], post[0]; a.hostOK && b.hostOK {
		wall := b.at.Sub(a.at)
		d := b.scope.Sub(a.scope)
		if busy, ok := metrics.BusyFromIdle(len(rule.scope), wall, d.Idle+d.Iowait, 0); ok {
			r.busy = float64(busy) / float64(wall)
			m.LoadGuestBusy = opt(r.busy)
		}
	}
	switch {
	case len(rule.scope) == 0 || !pre[0].hostOK || !pre[1].hostOK || !post[0].hostOK || !post[1].hostOK:
		m.LoadGuestStatus = "unavailable"
	case !exact:
		m.LoadGuestStatus = "inexact"
	default:
		if checked, _ := metrics.NoiseVerdict(judged, during, limit, true); checked {
			m.LoadGuestStatus, r.gOK = "ok", true
		} else {
			m.LoadGuestStatus = "inconsistent"
		}
	}
}

// re-reads the record until a sample lies past the window of the last run,
// for at most 2P + L_max, then marks every run
func (c *loadCtx) finish() {
	if c == nil {
		return
	}
	end := c.label()
	if c.f.hostPath != "" {
		target := math.Inf(-1)
		if n := len(c.runs); n > 0 && c.clock {
			_, target = metrics.ClockWindow(0, unixSeconds(c.runs[n-1].e), c.lo, c.hi)
		}
		deadline := time.Now().Add(time.Duration((2*c.log.period + loadLateMax) * float64(time.Second)))
		for {
			if l, err := c.read(); err == nil {
				c.log = l
			}
			if th, ok := c.log.last(); ok && th >= target || !time.Now().Before(deadline) {
				break
			}
			c.wait(loadPoll)
		}
		end = c.label()
		c.printAge("end", end)
	}
	c.join()
}

// the host measure of every run and the verdict
func (c *loadCtx) join() {
	ivs := c.log.intervals()
	for _, r := range c.runs {
		m := &r.mark
		h := math.NaN()
		switch {
		case c.f.hostPath == "" && c.virt != nil && !*c.virt:
			m.LoadHostStatus = "native"
		case c.f.hostPath == "":
			m.LoadHostStatus = "absent"
		default:
			m.LoadHostStatus = "clock"
			if !c.clock {
				break
			}
			from, to := metrics.ClockWindow(unixSeconds(r.s), unixSeconds(r.e), c.lo, c.hi)
			hl := metrics.HostForeign(ivs, c.log.cpus, c.log.hz, from, to, c.f.gap.Seconds(), c.f.subtract == "vm+aux")
			m.LoadHostPeak, m.LoadHostMean, m.LoadHostMaxInterval = opt(hl.Peak), opt(hl.Mean), opt(hl.MaxInterval)
			m.LoadHostB, m.LoadHostIntervals = opt(hl.Busy-r.busy), hl.Intervals
			for _, t := range c.log.tops {
				if t.wall >= from && t.wall-loadTopSamples*c.log.period <= to {
					m.LoadHostTop = append(m.LoadHostTop, t.top)
				}
			}
			if c.fresh && !r.stepped {
				m.LoadHostStatus, h = hl.Status, hl.Peak
			}
		}
		m.LoadFlagged, m.LoadFlaggedBy, m.LoadChecked = metrics.LoadVerdict(r.g, r.gOK, h, m.LoadHostStatus, c.f.maxGuest, c.f.maxHost)
	}
}

type loadLimits struct {
	Guest        float64 `json:"guest"`
	Host         float64 `json:"host"`
	GapS         float64 `json:"gap_s"`
	GuestWindow  string  `json:"guest_window"`
	HostSubtract string  `json:"host_subtract"`
}

type loadOutcome struct {
	Measure string   `json:"measure"`
	Metric  string   `json:"metric"`
	Rows    int      `json:"rows"`
	Rho     *float64 `json:"rho"`
}

// the load object of a summary: the rule's limits, the record and how the
// load moves with the outcome
type loadSetup struct {
	Limits             loadLimits    `json:"limits"`
	HostFile           *string       `json:"host_file"`
	HostCPUs           *int          `json:"host_cpus"`
	HostPeriodS        *float64      `json:"host_period_s"`
	HostClockLowS      *float64      `json:"host_clock_low_s"`
	HostClockHighS     *float64      `json:"host_clock_high_s"`
	ClockAfter         *string       `json:"clock_after"`
	Virtualized        *bool         `json:"virtualized"`
	GuestCPUs          int           `json:"guest_cpus"`
	HostBadLines       int           `json:"host_bad_lines"`
	GuestTailCores     *float64      `json:"guest_tail_cores"`
	FirstRunGuestCores *float64      `json:"first_run_guest_cores"`
	Outcome            []loadOutcome `json:"outcome"`
}

func (c *loadCtx) setup() *loadSetup {
	if c == nil {
		return nil
	}
	s := &loadSetup{Limits: loadLimits{Guest: c.f.maxGuest, Host: c.f.maxHost, GapS: c.f.gap.Seconds(), GuestWindow: c.f.window, HostSubtract: c.f.subtract},
		Virtualized: c.virt, GuestCPUs: len(c.scope), HostBadLines: c.log.bad, Outcome: []loadOutcome{}}
	if c.f.hostPath != "" {
		name, pending := filepath.Base(c.f.hostPath), "pending"
		s.HostFile, s.ClockAfter = &name, &pending
		if c.log.cpus > 0 {
			cpus := c.log.cpus
			s.HostCPUs, s.HostPeriodS = &cpus, opt(c.log.period)
		}
		if c.clock {
			s.HostClockLowS, s.HostClockHighS = opt(c.lo), opt(c.hi)
		}
	}
	var order []string
	tails := map[string][]float64{}
	for _, r := range c.runs {
		if !slices.Contains(order, r.level) {
			order = append(order, r.level)
		}
		if r.gOK {
			tails[r.level] = append(tails[r.level], r.tail)
		}
	}
	var levels [][]float64
	for _, l := range order {
		levels = append(levels, tails[l])
	}
	s.GuestTailCores = opt(metrics.GuestTail(levels))
	if len(c.runs) > 0 {
		s.FirstRunGuestCores = c.runs[0].mark.LoadGuest
	}
	return s
}

// the pairs of one line: G of the rows with a checked guest, H_peak of those
// with a checked host
type loadPairs struct{ guest, host metrics.Paired }

func (p *loadPairs) add(m loadMark, y float64) {
	if m.LoadGuestStatus == "ok" && m.LoadGuest != nil {
		p.guest.X, p.guest.Y = append(p.guest.X, *m.LoadGuest), append(p.guest.Y, y)
	}
	if (m.LoadHostStatus == "ok" || m.LoadHostStatus == "gap") && m.LoadHostPeak != nil {
		p.host.X, p.host.Y = append(p.host.X, *m.LoadHostPeak), append(p.host.Y, y)
	}
}

// the rank correlation of each measure with one outcome, pooled over lines
func loadOutcomes(metric string, lines []loadPairs) []loadOutcome {
	var guest, host []metrics.Paired
	for _, l := range lines {
		guest, host = append(guest, l.guest), append(host, l.host)
	}
	var out []loadOutcome
	for _, c := range []struct {
		measure string
		groups  []metrics.Paired
	}{{"guest", guest}, {"host", host}} {
		rho, n := metrics.PooledRankCorrelation(c.groups)
		out = append(out, loadOutcome{Measure: c.measure, Metric: metric, Rows: n, Rho: opt(rho)})
	}
	return out
}

func loadLine(s *loadSetup) string {
	head := fmt.Sprintf("load: guest limit %.2f, host limit %.2f cores", s.Limits.Guest, s.Limits.Host)
	if s.HostFile == nil {
		status := "absent"
		if s.Virtualized != nil && !*s.Virtualized {
			status = "native"
		}
		return fmt.Sprintf("%s; no host record (%s)", head, status)
	}
	lps, clock, after := "-", "none", "-"
	if s.HostCPUs != nil {
		lps = strconv.Itoa(*s.HostCPUs)
	}
	if s.HostClockLowS != nil && s.HostClockHighS != nil {
		clock = fmt.Sprintf("[%.3f, %.3f] s", *s.HostClockLowS, *s.HostClockHighS)
	}
	if s.ClockAfter != nil {
		after = *s.ClockAfter
	}
	return fmt.Sprintf("%s, gap %.1f s, guest windows %s, host minus %s; host record %s, %s lps, clock %s, clock after %s",
		head, s.Limits.GapS, s.Limits.GuestWindow, s.Limits.HostSubtract, *s.HostFile, lps, clock, after)
}

func printLoadHeader(w io.Writer, s *loadSetup) {
	if s != nil {
		fmt.Fprintln(w, loadLine(s))
	}
}

var loadMetricNames = map[string]string{"auc": "auc", "latency_p50": "p50", "lda_auc": "auc"}

func printLoadFooter(w io.Writer, s *loadSetup) {
	fmt.Fprintln(w, "flg: clean runs with foreign work over a limit, guest in the quiet windows or host over any interval, or a host record gap")
	fmt.Fprintln(w, "unc: clean runs without a checked guest or host measure; auc unflagged leaves the flagged runs out, the other columns keep them")
	if s == nil {
		return
	}
	var parts []string
	linked := false
	for _, measure := range []string{"guest", "host"} {
		var each []string
		for _, o := range s.Outcome {
			if o.Measure != measure {
				continue
			}
			each = append(each, loadMetricNames[o.Metric]+" "+dash(o.Rho))
			if o.Rho != nil && metrics.LoadLinked(*o.Rho) {
				linked = true
			}
		}
		if len(each) > 0 {
			parts = append(parts, measure+" "+strings.Join(each, " "))
		}
	}
	line := "load outcome rho: " + strings.Join(parts, ", ")
	line += fmt.Sprintf("; guest tail %s cores; first run guest %s cores", dash(s.GuestTailCores), dash(s.FirstRunGuestCores))
	if linked {
		line += "; footnote: the load moves with the outcome"
	}
	fmt.Fprintln(w, line)
}

func loadNoteSuffix(note string) string {
	if note == "" {
		return ""
	}
	return "  load: " + note
}

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }
