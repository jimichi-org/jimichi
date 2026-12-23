package main

import (
	"fmt"
	"io"
	"math"
	"runtime"
	"slices"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/link"
)

type silentFlags struct {
	flows, hops, silent int
	duration, send      time.Duration
	repeats             int
	seed                int64
	suite               jcrypto.Suite
	kem                 link.KEM
	rev, out            string
	load                *loadCtx
	// the clock the step check reads; nil is the time since the set started
	now func() time.Duration
}

// add-1x is the positive control: a silent flow sends cover alone, so its gaps
// follow the cover clock and differ from those of a talking flow. No level
// has relay clocks, since the forward gaps on the client's link are the
// client's own, and none sends at once without cover, where a silent flow
// would send nothing to measure
func silentVariants() []variant {
	return []variant{
		{"add-1x", lab.Config{CoverEvery: 200 * time.Millisecond}},
		{"fixed-2x", lab.Config{Mode: client.ConstantRate, Rate: 100 * time.Millisecond}},
	}
}

type silentRow struct {
	Traffic     string `json:"traffic"`
	Repeat      int    `json:"repeat"`
	BaseSeed    int64  `json:"base_seed"`
	Seed        int64  `json:"seed"`
	Suite       string `json:"suite"`
	LinkKEM     string `json:"link_kem"`
	Mode        string `json:"mode"`
	Rate        string `json:"rate"`
	CoverEvery  string `json:"cover_every"`
	RelayPeriod string `json:"relay_period"`
	Send        string `json:"send_mean_gap"`
	Payload     int    `json:"payload_bytes"`
	Duration    string `json:"duration"`
	Flows       int    `json:"flows"`
	Hops        int    `json:"hops"`
	Silent      int    `json:"silent"`
	SilentFlows []int  `json:"silent_flows"`
	NullFlows   []int  `json:"null_flows"`
	Partitions  int    `json:"partitions"`
	Rev         string `json:"rev"`
	GOOS        string `json:"goos"`
	NumCPU      int    `json:"num_cpu"`
	GOMAXPROCS  int    `json:"gomaxprocs"`
	LoadBefore  string `json:"loadavg_before,omitempty"`
	LoadAfter   string `json:"loadavg_after,omitempty"`
	ClockStep   string `json:"clock_step"`
	OrderIndex  int    `json:"order_index"`
	Kernel      string `json:"kernel"`

	Messages    int    `json:"messages"`
	Dropped     uint64 `json:"dropped"`
	Cells       int    `json:"cells"`
	GapsSilent  int    `json:"gaps_silent"`
	GapsTalking int    `json:"gaps_talking"`

	KS         *float64 `json:"ks_distance"`
	KSNull     *float64 `json:"ks_null"`
	KSPermP    *float64 `json:"ks_perm_p"`
	TV         *float64 `json:"tv"`
	TVNull     *float64 `json:"tv_null"`
	TVPermP    *float64 `json:"tv_perm_p"`
	Degenerate string   `json:"degenerate"`

	RelayDroppedCells   uint64   `json:"relay_dropped_cells"`
	RelayBrokenCircuits uint64   `json:"relay_broken_circuits"`
	BrokenFlows         int      `json:"broken_flows"`
	FlowClosed          []bool   `json:"flow_closed"`
	FlowClosedAfter     []string `json:"flow_closed_after"`
	RelayTimedOut       uint64   `json:"relay_timed_out"`
	RelayExpired        uint64   `json:"relay_expired"`
	RelayRefused        uint64   `json:"relay_refused"`
	loadMark

	lrun *loadRun
}

func (r silentRow) broken() bool {
	return r.RelayBrokenCircuits > 0 || r.BrokenFlows > 0 || slices.Contains(r.FlowClosed, true)
}

func (r silentRow) limited() bool {
	return r.RelayTimedOut > 0 || r.RelayExpired > 0 || r.RelayRefused > 0
}

func (r silentRow) clean() bool { return !r.broken() && !r.limited() }

// the exact p lists every partition in memory and scores it twice per run
const maxPartitions = 10000

// the partial results C(n-k+i, i) never fall as i grows, so the loop stops
// before a product can overflow
func partitionsWithin(n, k, limit int) bool {
	k = min(k, n-k)
	c := 1
	for i := 1; i <= k; i++ {
		if c = c * (n - k + i) / i; c > limit {
			return false
		}
	}
	return true
}

func binomial(n, k int) int {
	if k < 0 || k > n {
		return 0
	}
	c := 1
	for i := 1; i <= k; i++ {
		c = c * (n - k + i) / i
	}
	return c
}

// the largest p of a run that counts as a hit at 0.05: floor(0.05 C)/C, NaN
// when no partition but the observed one would be that rare
func permAlpha(partitions int) float64 {
	a := partitions / 20
	if a == 0 {
		return math.NaN()
	}
	return float64(a) / float64(partitions)
}

func silent(cfg silentFlags, stdout, stderr io.Writer) int {
	switch {
	case cfg.silent < 1 || cfg.silent > cfg.flows-1:
		fmt.Fprintf(stderr, "-silent %d: between 1 and %d, one flow less than -flows\n", cfg.silent, cfg.flows-1)
		return 2
	case !partitionsWithin(cfg.flows, cfg.silent, maxPartitions):
		fmt.Fprintf(stderr, "-silent %d of -flows %d: more than %d partitions, and the exact p scores each of them\n", cfg.silent, cfg.flows, maxPartitions)
		return 2
	case cfg.repeats < 1:
		fmt.Fprintf(stderr, "-repeats %d: the silent set needs at least 1 run per level\n", cfg.repeats)
		return 2
	}
	now := cfg.now
	if now == nil {
		start := time.Now()
		now = func() time.Duration { return time.Since(start) }
	}
	step := clockStep(now, 20)
	if step > coverClockLimit {
		fmt.Fprintf(stderr, "silent: the monotonic clock moves in steps of %v, above %v: frames read apart would share a reading\n", step, coverClockLimit)
		return 2
	}
	fmt.Fprintf(stdout, "clock step %v\n", step)
	if err := cfg.load.start(); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	fmt.Fprintf(stdout, "%-9s %3s %-9s %5s %5s %6s %6s %6s %6s %6s %6s\n",
		"traffic", "rep", "silent", "gaps", "gaps0", "ks", "ks0", "ks p", "tv", "tv0", "tv p")
	var rows []silentRow
	order := 0
	for _, v := range silentVariants() {
		for r := 0; r < cfg.repeats; r++ {
			row, status := silentRun(cfg, v, r, order, step, stderr)
			if status != 0 {
				return status
			}
			order++
			rows = append(rows, row)
			printSilentRow(stdout, row)
		}
	}
	cfg.load.finish()
	for i := range rows {
		rows[i].loadMark = rows[i].lrun.mark
	}
	if err := write(stdout, cfg.out, "flows-silent-"+stamp, rows); err != nil {
		fmt.Fprintf(stderr, "report: %v\n", err)
		return 1
	}
	sum := summariseSilent(rows, cfg.flows, cfg.silent)
	sum.Suite, sum.Hops, sum.ClockStep = cfg.suite.String(), cfg.hops, step.String()
	if setup := cfg.load.setup(); setup != nil {
		setup.Outcome = silentOutcome(rows)
		sum.Load = setup
	}
	printSilentSummary(stdout, sum)
	if err := write(stdout, cfg.out, "summary-silent-"+stamp, sum); err != nil {
		fmt.Fprintf(stderr, "summary: %v\n", err)
		return 1
	}
	return 0
}

func silentRun(cfg silentFlags, v variant, repeat, order int, step time.Duration, stderr io.Writer) (silentRow, int) {
	c := v.cfg
	c.Hops, c.Flows, c.Duration, c.SendEvery, c.Suite, c.LinkKEM, c.Silent = cfg.hops, cfg.flows, cfg.duration, cfg.send, cfg.suite, cfg.kem, cfg.silent
	c.Seed = lab.Derive(cfg.seed, uint64(repeat))
	before := loadavg()
	lr := cfg.load.before(v.label)
	run, err := execute(c)
	if err != nil {
		fmt.Fprintf(stderr, "run failed: %v\n", err)
		return silentRow{}, 1
	}
	cfg.load.after(lr)
	if run.Sent == 0 {
		fmt.Fprintf(stderr, "%s: no message was sent, nothing to score\n", v.label)
		return silentRow{}, 1
	}
	row := silentBase(run, v.label)
	row.Repeat, row.BaseSeed, row.Rev, row.ClockStep = repeat, cfg.seed, cfg.rev, step.String()
	row.GOOS, row.NumCPU, row.GOMAXPROCS = runtime.GOOS, runtime.NumCPU(), runtime.GOMAXPROCS(0)
	row.LoadBefore, row.LoadAfter, row.OrderIndex, row.Kernel = before, loadavg(), order, kernelRelease()
	row.lrun = lr
	if row.broken() {
		fmt.Fprintf(stderr, "%s %d: relays closed %d circuits, clients %d, and a flow saw its circuit close during the run\n",
			v.label, repeat, run.RelayBroken, run.BrokenFlows)
	}
	return row, 0
}

// D and TV of the forward gaps, silent flows against talking ones, against
// the same distances for a partition drawn without the traffic, and the share
// of all C(F, k) partitions at least as far apart as the observed one
func silentBase(run *lab.Run, traffic string) silentRow {
	cfg := run.Config
	row := silentRow{
		Traffic: traffic, Seed: cfg.Seed, Suite: cfg.Suite.String(), LinkKEM: cfg.KEM().String(), Mode: modeName(cfg.Mode), Rate: cfg.Rate.String(),
		CoverEvery: cfg.CoverEvery.String(), RelayPeriod: cfg.RelayPeriod.String(), Send: cfg.SendEvery.String(),
		Payload: cfg.Payload, Duration: cfg.Duration.String(), Flows: cfg.Flows, Hops: cfg.Hops, Silent: cfg.Silent,
		SilentFlows: []int{}, NullFlows: lab.PickFlows(cfg.Seed, lab.StreamSilentNull, cfg.Flows, cfg.Silent),
		Partitions: binomial(cfg.Flows, cfg.Silent),

		Messages: run.Sent, Dropped: run.Dropped, Cells: metrics.CellsWithin(sinceOrigin(run.Entry, run.Origin), cfg.Duration),

		RelayDroppedCells: run.RelayDropped, RelayBrokenCircuits: run.RelayBroken, BrokenFlows: run.BrokenFlows,
		FlowClosed: make([]bool, len(run.Closures)), FlowClosedAfter: make([]string, len(run.Closures)),
		RelayTimedOut: run.RelayTimedOut, RelayExpired: run.RelayExpired, RelayRefused: run.RelayRefused,
	}
	for i, c := range run.Closures {
		if c.Closed {
			row.FlowClosed[i] = true
			row.FlowClosedAfter[i] = max(c.At-run.Origin, 0).Round(time.Millisecond).String()
		}
	}
	for f, s := range run.Silent {
		if s {
			row.SilentFlows = append(row.SilentFlows, f)
		}
	}
	gaps := metrics.FlowGaps(events(run.Entry), run.Origin, run.Origin+cfg.Duration)
	scoreSilent(&row, gaps, run.Silent)
	return row
}

func tv16(a, b []float64) float64 { return metrics.TotalVariation(a, b, 16) }

func scoreSilent(row *silentRow, gaps [][]float64, silentFlows []bool) {
	a, b := metrics.GroupGaps(gaps, silentFlows)
	row.GapsSilent, row.GapsTalking = len(a), len(b)
	null := make([]bool, len(gaps))
	for _, f := range row.NullFlows {
		if f < len(null) {
			null[f] = true
		}
	}
	ks, tv := metrics.KSDistance(a, b), tv16(a, b)
	row.KS, row.TV = opt(ks), opt(tv)
	row.KSNull, row.TVNull = opt(metrics.KSDistance(metrics.GroupGaps(gaps, null))), opt(tv16(metrics.GroupGaps(gaps, null)))
	if len(a) == 0 || len(b) == 0 {
		row.Degenerate = "empty_group"
		return
	}
	for _, c := range []struct {
		observed float64
		stat     func(a, b []float64) float64
		out      **float64
	}{{ks, metrics.KSDistance, &row.KSPermP}, {tv, tv16, &row.TVPermP}} {
		if math.IsNaN(c.observed) {
			continue
		}
		hits, total := metrics.PartitionTail(gaps, row.Silent, c.observed, c.stat)
		if total > 0 {
			*c.out = opt(float64(hits) / float64(total))
		}
	}
}

type wilson struct {
	Share *float64 `json:"share"`
	Low   *float64 `json:"low"`
	High  *float64 `json:"high"`
}

// over the clean runs of the level; perm hits are clean runs whose exact
// partition p is at most perm_alpha
type silentLevel struct {
	Traffic        string   `json:"traffic"`
	LinkKEM        string   `json:"link_kem"`
	Mode           string   `json:"mode"`
	Rate           string   `json:"rate"`
	CoverEvery     string   `json:"cover_every"`
	Runs           int      `json:"runs"`
	BrokenRuns     int      `json:"broken_runs"`
	LimitedRuns    int      `json:"limited_runs"`
	CleanRuns      int      `json:"clean_runs"`
	DegenerateRuns int      `json:"degenerate_runs"`
	KSRuns         int      `json:"ks_runs"`
	KS             interval `json:"ks_distance"`
	KSNull         interval `json:"ks_null"`
	TV             interval `json:"tv"`
	TVNull         interval `json:"tv_null"`
	KSPermPMedian  *float64 `json:"ks_perm_p_median"`
	KSPermHits     *int     `json:"ks_perm_hits"`
	KSPermWilson   *wilson  `json:"ks_perm_hits_wilson"`
	TVPermPMedian  *float64 `json:"tv_perm_p_median"`
	TVPermHits     *int     `json:"tv_perm_hits"`
	TVPermWilson   *wilson  `json:"tv_perm_hits_wilson"`

	LoadFlaggedRuns   int          `json:"load_flagged_runs"`
	LoadUncheckedRuns int          `json:"load_unchecked_runs"`
	LoadNativeRuns    int          `json:"load_native_runs"`
	Unflagged         *silentLevel `json:"unflagged,omitempty"`
	LoadNote          string       `json:"load_note"`
}

type silentSummary struct {
	Set        string        `json:"set"`
	Suite      string        `json:"suite"`
	LinkKEM    string        `json:"link_kem"`
	Hops       int           `json:"hops"`
	Flows      int           `json:"flows"`
	Silent     int           `json:"silent"`
	Partitions int           `json:"partitions"`
	PermAlpha  *float64      `json:"perm_alpha"`
	ClockStep  string        `json:"clock_step"`
	Levels     []silentLevel `json:"levels"`
	Tests      []coverTest   `json:"tests"`
	Load       *loadSetup    `json:"load"`
}

func (r silentRow) level() coverKey   { return coverKey{r.Traffic, kemOf(r.LinkKEM)} }
func (l silentLevel) level() coverKey { return coverKey{l.Traffic, l.LinkKEM} }

// every level twice: over all rows, and with the flagged runs left out; the
// tests and Holm stay those of all rows
func summariseSilent(rows []silentRow, flows, k int) silentSummary {
	sum := summariseSilentRows(rows, flows, k)
	var kept []silentRow
	for _, r := range rows {
		if !r.LoadFlagged {
			kept = append(kept, r)
		}
	}
	unflagged := summariseSilentRows(kept, flows, k)
	for i := range sum.Levels {
		l := &sum.Levels[i]
		for _, r := range rows {
			if r.level() != l.level() || !r.clean() {
				continue
			}
			if r.LoadFlagged {
				l.LoadFlaggedRuns++
			}
			if !r.LoadChecked {
				l.LoadUncheckedRuns++
			}
			if r.LoadHostStatus == "native" {
				l.LoadNativeRuns++
			}
		}
		u := silentLevel{Traffic: l.Traffic, LinkKEM: l.LinkKEM, Mode: l.Mode, Rate: l.Rate, CoverEvery: l.CoverEvery}
		for _, x := range unflagged.Levels {
			if x.level() == l.level() {
				u = x
			}
		}
		l.Unflagged = &u
		l.LoadNote = metrics.LoadNote(l.LoadFlaggedRuns, l.CleanRuns, u.CleanRuns, "", "")
	}
	return sum
}

// the null family: on each level D against D_0 and TV against TV_0 by
// Wilcoxon over the clean runs, Holm over the comparisons that can be tested.
// No equivalence is claimed, since no margin of D - D_0 is set
func summariseSilentRows(rows []silentRow, flows, k int) silentSummary {
	c := binomial(flows, k)
	alpha := permAlpha(c)
	sum := silentSummary{Set: "silent", Flows: flows, Silent: k, Partitions: c, PermAlpha: opt(alpha), Levels: []silentLevel{}, Tests: []coverTest{}}
	if len(rows) > 0 {
		sum.LinkKEM = kemOf(rows[0].LinkKEM)
	}
	var order []coverKey
	groups := map[coverKey][]silentRow{}
	for _, r := range rows {
		k := r.level()
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], r)
	}
	var names []coverTest
	var tests []metrics.Test
	for _, k := range order {
		g, traffic := groups[k], k.traffic
		l := silentLevel{Traffic: traffic, LinkKEM: k.kem, Mode: g[0].Mode, Rate: g[0].Rate, CoverEvery: g[0].CoverEvery}
		var ks, ksNull, tv, tvNull, ksP, tvP []float64
		var ksPairs, tvPairs [2][]float64
		for _, r := range g {
			l.Runs++
			if r.broken() {
				l.BrokenRuns++
			}
			if r.limited() {
				l.LimitedRuns++
			}
			if !r.clean() {
				continue
			}
			l.CleanRuns++
			if r.Degenerate != "" {
				l.DegenerateRuns++
			}
			for _, v := range []struct {
				p   *float64
				out *[]float64
			}{{r.KS, &ks}, {r.KSNull, &ksNull}, {r.TV, &tv}, {r.TVNull, &tvNull}, {r.KSPermP, &ksP}, {r.TVPermP, &tvP}} {
				if defined(v.p) {
					*v.out = append(*v.out, *v.p)
				}
			}
			if defined(r.KS) && defined(r.KSNull) {
				ksPairs[0], ksPairs[1] = append(ksPairs[0], *r.KS), append(ksPairs[1], *r.KSNull)
			}
			if defined(r.TV) && defined(r.TVNull) {
				tvPairs[0], tvPairs[1] = append(tvPairs[0], *r.TV), append(tvPairs[1], *r.TVNull)
			}
		}
		l.KSRuns = len(ks)
		l.KS = optInterval(metrics.QuantileInterval(ks, 0.5, 0.95))
		l.KSNull = optInterval(metrics.QuantileInterval(ksNull, 0.5, 0.95))
		l.TV = optInterval(metrics.QuantileInterval(tv, 0.5, 0.95))
		l.TVNull = optInterval(metrics.QuantileInterval(tvNull, 0.5, 0.95))
		l.KSPermPMedian, l.KSPermHits, l.KSPermWilson = permShare(ksP, alpha)
		l.TVPermPMedian, l.TVPermHits, l.TVPermWilson = permShare(tvP, alpha)
		sum.Levels = append(sum.Levels, l)
		for _, c := range []struct {
			name  string
			pairs [2][]float64
		}{{traffic + kemTag(k.kem) + " ks_distance against ks_null", ksPairs}, {traffic + kemTag(k.kem) + " tv against tv_null", tvPairs}} {
			tests = append(tests, metrics.Wilcoxon(c.pairs[0], c.pairs[1]))
			names = append(names, coverTest{Family: "null", Name: c.name, Pairs: len(c.pairs[0]), DroppedPairs: l.CleanRuns - len(c.pairs[0])})
		}
	}
	sum.Tests = append(sum.Tests, family(names, tests)...)
	return sum
}

// the median p of the runs, and how many of them reach alpha with its Wilson
// interval; the count is null where alpha is
func permShare(p []float64, alpha float64) (*float64, *int, *wilson) {
	median := opt(metrics.Median(p))
	if math.IsNaN(alpha) || len(p) == 0 {
		return median, nil, nil
	}
	hits := 0
	for _, v := range p {
		// h/C <= a/C exactly when h <= a: division by one C is monotone
		if v <= alpha {
			hits++
		}
	}
	w := metrics.WilsonInterval(hits, len(p), 0.95)
	return median, &hits, &wilson{Share: opt(w.Point), Low: opt(w.Low), High: opt(w.High)}
}

// G and H_peak against D of the clean runs, pooled over levels
func silentOutcome(rows []silentRow) []loadOutcome {
	var order []coverKey
	byLevel := map[coverKey]*loadPairs{}
	for _, r := range rows {
		if !r.clean() || r.KS == nil {
			continue
		}
		p, ok := byLevel[r.level()]
		if !ok {
			p = &loadPairs{}
			byLevel[r.level()] = p
			order = append(order, r.level())
		}
		p.add(r.loadMark, *r.KS)
	}
	var lines []loadPairs
	for _, k := range order {
		lines = append(lines, *byLevel[k])
	}
	return loadOutcomes("ks_distance", lines)
}

func printSilentRow(w io.Writer, r silentRow) {
	fmt.Fprintf(w, "%-9s %3d %-9s %5d %5d %6s %6s %6s %6s %6s %6s %s\n",
		r.Traffic, r.Repeat, fmt.Sprint(r.SilentFlows), r.GapsSilent, r.GapsTalking,
		dash(r.KS), dash(r.KSNull), dash(r.KSPermP), dash(r.TV), dash(r.TVNull), dash(r.TVPermP), r.Degenerate)
}

// an interval whose bounds meet rests on equal values, and its test has no
// nonzero difference to rank
func degenerateNote(iv interval) string {
	if iv.Low != nil && iv.High != nil && *iv.Low == *iv.High {
		return " degenerate"
	}
	return ""
}

func dashCount(n *int) string {
	if n == nil {
		return "-"
	}
	return fmt.Sprint(*n)
}

func printSilentSummary(w io.Writer, sum silentSummary) {
	fmt.Fprintf(w, "\nsuite %s%s, clock step %s, %d of %d flows silent, %d partitions, perm alpha %s\n",
		sum.Suite, kemTag(sum.LinkKEM), sum.ClockStep, sum.Silent, sum.Flows, sum.Partitions, dash(sum.PermAlpha))
	printLoadHeader(w, sum.Load)
	fmt.Fprintf(w, "%-5s %-9s %4s %5s %4s %26s %26s %6s %6s %8s %8s\n",
		"", "traffic", "runs", "clean", "deg", "ks median [95% ci]", "tv median [95% ci]", "ks0", "tv0", "ks hits", "tv hits")
	for _, l := range sum.Levels {
		note := kemTag(l.LinkKEM)
		if l.KSRuns == 1 {
			note += "  ks and tv of one run: its values, not medians"
		}
		u := silentLevel{}
		if l.Unflagged != nil {
			u = *l.Unflagged
		}
		fmt.Fprintf(w, "level %-9s %4d %5d %4d %8s [%6s, %6s]%s %8s [%6s, %6s]%s %6s %6s %8s %8s%s flg %d unc %d unflagged ks %s [%s, %s]%s\n",
			l.Traffic, l.Runs, l.CleanRuns, l.DegenerateRuns,
			dash(l.KS.Median), dash(l.KS.Low), dash(l.KS.High), degenerateNote(l.KS),
			dash(l.TV.Median), dash(l.TV.Low), dash(l.TV.High), degenerateNote(l.TV),
			dash(l.KSNull.Median), dash(l.TVNull.Median), dashCount(l.KSPermHits), dashCount(l.TVPermHits), note,
			l.LoadFlaggedRuns, l.LoadUncheckedRuns, dash(u.KS.Median), dash(u.KS.Low), dash(u.KS.High), loadNoteSuffix(l.LoadNote))
	}
	for _, t := range sum.Tests {
		fmt.Fprintf(w, "test %-5s %-40s pairs %3d dropped %3d W %8s p %8s effect %6s holm %8s\n",
			t.Family, t.Name, t.Pairs, t.DroppedPairs, dash(t.Statistic), dash(t.P), dash(t.Effect), dash(t.Holm))
	}
	fmt.Fprintln(w, "clean: runs where no circuit closed and no relay limit acted; the others stay out of every value")
	fmt.Fprintln(w, "hits: clean runs whose exact partition p is at most perm alpha; no equivalence is claimed")
	printLoadFooter(w, sum.Load, "unflagged ks")
}
