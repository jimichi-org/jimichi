package main

import (
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/lab/perf"
	"github.com/jimichi-org/jimichi/link"
)

// medians and intervals rest on clean runs only; the order interval of the
// median at 0.95 needs 6 values (0.5^6 = 0.0156 <= 0.025 < 0.5^5)
const perfLevel = 0.95

type perfCI struct {
	Median *float64 `json:"median"`
	Low    *float64 `json:"low"`
	High   *float64 `json:"high"`
}

func ciOf(v []float64, level float64) perfCI {
	if len(v) == 0 {
		return perfCI{}
	}
	iv := metrics.QuantileInterval(v, 0.5, level)
	return perfCI{Median: opt(iv.Point), Low: opt(iv.Low), High: opt(iv.High)}
}

type perfSummary struct {
	Environment perfEnv     `json:"environment"`
	Plan        perfPlanOut `json:"plan"`
	Complete    bool        `json:"complete"`
	// rows no cell of the plan holds, so no line counts them
	Unplanned  int              `json:"unplanned_rows,omitempty"`
	Lines      []perfLine       `json:"lines"`
	Saturation []perfSaturation `json:"saturation"`
	Suites     []perfSuiteCmp   `json:"suites"`
	Cost       []perfCost       `json:"cost"`
	Increments []perfIncrement  `json:"increments"`
	Scaling    []perfScaling    `json:"scaling"`
	KeyMem     []perfKeyMem     `json:"keymem"`
	// only when the plan runs both links
	KEM []perfKEM `json:"kem,omitempty"`
	// whether the noise measure moves with the outcome, and which points
	// would change if noisy runs stayed in
	NoiseOutcome     []perfNoiseOutcome     `json:"noise_outcome"`
	NoiseSensitivity []perfNoiseSensitivity `json:"noise_sensitivity"`
	Failure          *perfFailure           `json:"failure"`
}

type perfNoiseOutcome struct {
	Part   string   `json:"part"`
	Metric string   `json:"metric"`
	Rows   int      `json:"rows"`
	Rho    *float64 `json:"rho"`
}

// field median, low or high carries the points, verdict or reason the labels
type perfNoiseSensitivity struct {
	Section        string   `json:"section"`
	Key            string   `json:"key"`
	Field          string   `json:"field"`
	Point          *float64 `json:"point"`
	PointWithNoisy *float64 `json:"point_with_noisy"`
	Label          string   `json:"label"`
	LabelWithNoisy string   `json:"label_with_noisy"`
}

// where an invocation stopped; stall_lost_ms is the heartbeat's lost time from
// the start of the failed run to the failure
type perfFailure struct {
	Stage       string   `json:"stage"`
	Repeat      int      `json:"repeat"`
	OrderIndex  int      `json:"order_index"`
	Warmup      bool     `json:"warmup"`
	Part        string   `json:"part"`
	Suite       string   `json:"suite"`
	LinkKEM     string   `json:"link_kem"`
	KeyMem      string   `json:"keymem"`
	Step        string   `json:"step"`
	StartedAt   string   `json:"started_at"`
	FailedAt    string   `json:"failed_at"`
	StallLostMs *float64 `json:"stall_lost_ms"`
	Error       string   `json:"error"`
}

type perfPlanOut struct {
	Flags          map[string]string `json:"flags"`
	OrderStream    uint64            `json:"order_stream"`
	ClaimsM        int               `json:"claims_m"`
	Margin         float64           `json:"margin"`
	PlateauTol     float64           `json:"plateau_tol"`
	BoundThreshold float64           `json:"bound_threshold"`
	MaxForeign     float64           `json:"max_foreign"`
	MaxStallMs     float64           `json:"max_stall_ms"`
	MaxStallLatMs  float64           `json:"max_stall_latency_ms"`
	StallPeriodMs  float64           `json:"stall_period_ms"`
	StallFloorMs   float64           `json:"stall_floor_ms"`
	QuietMs        float64           `json:"quiet_ms"`
}

type perfLine struct {
	Part         string `json:"part"`
	NetProfile   string `json:"net_profile"`
	Suite        string `json:"suite"`
	LinkKEM      string `json:"link_kem"`
	KeyMem       string `json:"keymem"`
	Hops         *int   `json:"hops,omitempty"`
	Cores        *int   `json:"cores,omitempty"`
	Flows        *int   `json:"flows,omitempty"`
	PerCore      *int   `json:"circuits_per_core,omitempty"`
	Runs         int    `json:"runs"`
	BrokenRuns   int    `json:"broken_runs"`
	LimitedRuns  int    `json:"limited_runs"`
	NoisyRuns    int    `json:"noisy_runs"`
	Unchecked    int    `json:"noise_unchecked_runs"`
	UnpinnedRuns int    `json:"unpinned_runs"`
	StalledRuns  int    `json:"stalled_runs"`
	// the heartbeat shared the load's CPUs, or ran unpinned: series
	// acceptance wants both at 0
	StallSharedRuns   int `json:"stall_shared_runs"`
	StallUnpinnedRuns int `json:"stall_unpinned_runs"`
	WarmupRuns        int `json:"warmup_runs"`
	// off the profile, and setups it failed, which count as broken as well
	NetMismatchRuns    int               `json:"net_mismatch_runs"`
	NetSetupFailedRuns int               `json:"net_setup_failed_runs"`
	CleanRuns          int               `json:"clean_runs"`
	Metrics            map[string]perfCI `json:"metrics"`
}

type perfVotes struct {
	NodeCPU   int `json:"node_cpu"`
	Generator int `json:"generator"`
	Other     int `json:"other"`
}

type perfSaturation struct {
	Part          string     `json:"part"`
	Suite         string     `json:"suite"`
	LinkKEM       string     `json:"link_kem"`
	KeyMem        string     `json:"keymem"`
	Hops          *int       `json:"hops,omitempty"`
	Cores         *int       `json:"cores,omitempty"`
	LadderMedians []*float64 `json:"ladder_medians"`
	LadderClean   []int      `json:"ladder_clean_runs"`
	Plateau       bool       `json:"plateau"`
	PlateauReason string     `json:"plateau_reason"`
	Sat           *float64   `json:"sat"`
	SatGoodput    *float64   `json:"sat_goodput_mean"`
	Votes         *perfVotes `json:"bound_votes,omitempty"`
	Reason        string     `json:"reason"`
	ForeignTrend  *float64   `json:"foreign_trend"`
}

type perfSuiteCmp struct {
	Part         string `json:"part"`
	Metric       string `json:"metric"`
	Level        string `json:"level"`
	KeyMem       string `json:"keymem"`
	Pairs        int    `json:"pairs"`
	DroppedPairs int    `json:"dropped_pairs"`
	Ratio        perfCI `json:"ratio_gost_over_c25519"`
	Reason       string `json:"reason"`
}

type perfCost struct {
	Suite   string `json:"suite"`
	LinkKEM string `json:"link_kem"`
	KeyMem  string `json:"keymem"`
	Cores   int    `json:"cores"`
	Runs    int    `json:"runs"`
	Cost    perfCI `json:"core_ns_per_cell"`
	Reason  string `json:"reason"`
}

type perfIncrement struct {
	Suite        string `json:"suite"`
	LinkKEM      string `json:"link_kem"`
	KeyMem       string `json:"keymem"`
	FromHops     int    `json:"from_hops"`
	ToHops       int    `json:"to_hops"`
	Quantile     string `json:"quantile"`
	Pairs        int    `json:"pairs"`
	DroppedPairs int    `json:"dropped_pairs"`
	Delta        perfCI `json:"delta_us"`
}

type perfScaling struct {
	Suite        string `json:"suite"`
	LinkKEM      string `json:"link_kem"`
	KeyMem       string `json:"keymem"`
	Cores        int    `json:"cores"`
	Pairs        int    `json:"pairs"`
	DroppedPairs int    `json:"dropped_pairs"`
	Efficiency   perfCI `json:"efficiency"`
	Reason       string `json:"reason"`
}

type perfKeyMem struct {
	Part            string  `json:"part"`
	Metric          string  `json:"metric"`
	Level           string  `json:"level"`
	Suite           string  `json:"suite"`
	LinkKEM         string  `json:"link_kem"`
	Pairs           int     `json:"pairs"`
	DroppedPairs    int     `json:"dropped_pairs"`
	Ratio           perfCI  `json:"ratio_all_over_nolock"`
	CILevel         float64 `json:"ci_level"`
	Margin          float64 `json:"margin"`
	Verdict         string  `json:"verdict"`
	Reason          string  `json:"reason"`
	RepeatsForPower *int    `json:"repeats_for_power"`
}

// one link KEM against another at the same step; the interval of a claim is at
// 1 - 0.05/m, that of an estimate at 0.95 and without a verdict
type perfKEM struct {
	Part            string   `json:"part"`
	Metric          string   `json:"metric"`
	Level           string   `json:"level"`
	Suite           string   `json:"suite"`
	LinkKEM         string   `json:"link_kem"`
	Against         string   `json:"against"`
	KeyMem          string   `json:"keymem"`
	Pairs           int      `json:"pairs"`
	DroppedPairs    int      `json:"dropped_pairs"`
	Ratio           perfCI   `json:"ratio"`
	Difference      perfCI   `json:"difference"`
	CILevel         float64  `json:"ci_level"`
	Claim           bool     `json:"claim"`
	Margin          *float64 `json:"margin"`
	Verdict         string   `json:"verdict"`
	Reason          string   `json:"reason"`
	RepeatsForPower *int     `json:"repeats_for_power"`
}

func val(p *float64) float64 {
	if p == nil {
		return math.NaN()
	}
	return *p
}

// the value of a named metric in a row; NaN where the row has none
func perfMetric(r perfRow, name string) float64 {
	switch name {
	case "foreign_cores":
		return val(r.ForeignCores)
	}
	if l := r.perfLatency; l != nil {
		switch name {
		case "latency_p50_us":
			return val(l.P50)
		case "latency_p95_us":
			return val(l.P95)
		case "latency_p99_us":
			return val(l.P99)
		}
	}
	if c := r.perfChain; c != nil {
		switch name {
		case "throughput_msgs_per_s":
			return val(c.Throughput)
		case "process_utilisation":
			return val(c.ProcessUtil)
		}
	}
	if n := r.perfNode; n != nil {
		switch name {
		case "node_cells_per_s":
			return val(n.NodeRate)
		case "node_core_ns_per_cell":
			return val(n.CorePerCell)
		case "node_busy_utilisation":
			return val(n.NodeBusyUtil)
		case "node_utilisation":
			return val(n.NodeUtil)
		case "parent_utilisation":
			return val(n.ParentUtil)
		}
	}
	if u := r.perfSetup; u != nil {
		switch name {
		case "setup_ready_p50_us":
			return val(u.SetupReadyP50)
		case "setup_ready_p95_us":
			return val(u.SetupReadyP95)
		case "setup_dial_p50_us":
			return val(u.SetupDialP50)
		}
	}
	if g := r.perfGoodput; g != nil {
		switch name {
		case "goodput_mean_bps":
			return val(g.Mean)
		case "goodput_min_bps":
			return val(g.Min)
		}
	}
	return math.NaN()
}

var perfLineMetrics = map[string][]string{
	"setup":   {"setup_ready_p50_us", "setup_ready_p95_us", "setup_dial_p50_us"},
	"latency": {"latency_p50_us", "latency_p95_us", "latency_p99_us"},
	"chain":   {"throughput_msgs_per_s", "goodput_mean_bps", "goodput_min_bps", "process_utilisation"},
	"node":    {"node_cells_per_s", "node_core_ns_per_cell", "node_busy_utilisation", "node_utilisation", "parent_utilisation", "goodput_mean_bps", "goodput_min_bps"},
	"middle":  {"node_cells_per_s", "node_core_ns_per_cell", "node_busy_utilisation", "node_utilisation", "parent_utilisation", "goodput_mean_bps", "goodput_min_bps"},
}

func (c perfCell) holds(r perfRow) bool {
	if r.Part != c.part || r.Suite != c.suite.String() || kemOf(r.LinkKEM) != c.kem.String() || r.KeyMemLevel != c.keymem {
		return false
	}
	switch c.part {
	case "setup", "latency":
		return r.Hops != nil && *r.Hops == c.hops
	case "chain":
		return r.Flows != nil && *r.Flows == c.flows
	case "node", "middle":
		return r.perfNode != nil && r.Cores == c.cores && r.PerCore == c.circuits
	}
	return false
}

func (c perfCell) rows(all []perfRow) []perfRow {
	var out []perfRow
	for _, r := range all {
		if c.holds(r) {
			out = append(out, r)
		}
	}
	return out
}

// the clean runs of a cell by repeat
func (c perfCell) clean(all []perfRow) map[int]perfRow {
	out := map[int]perfRow{}
	for _, r := range c.rows(all) {
		if _, seen := out[r.Repeat]; r.clean() && !seen {
			out[r.Repeat] = r
		}
	}
	return out
}

func cleanValues(rows []perfRow, metric string) []float64 {
	var v []float64
	for _, r := range rows {
		if r.clean() {
			if x := perfMetric(r, metric); !math.IsNaN(x) {
				v = append(v, x)
			}
		}
	}
	return v
}

// the pairs of two cells by repeat, where both runs are clean and keep pairs
// them; a repeat with one side missing is a dropped pair
func pairUp(a, b map[int]perfRow, metric string, keep func(x, y perfRow) bool) (x, y []float64, missing int) {
	repeats := map[int]bool{}
	for r := range a {
		repeats[r] = true
	}
	for r := range b {
		repeats[r] = true
	}
	order := make([]int, 0, len(repeats))
	for r := range repeats {
		order = append(order, r)
	}
	slices.Sort(order)
	for _, r := range order {
		ra, okA := a[r]
		rb, okB := b[r]
		if !okA || !okB || keep != nil && !keep(ra, rb) {
			missing++
			continue
		}
		x = append(x, perfMetric(ra, metric))
		y = append(y, perfMetric(rb, metric))
	}
	return x, y, missing
}

func nodeCPUBound(x, y perfRow) bool {
	return x.perfNode != nil && y.perfNode != nil && x.Bound == "node_cpu" && y.Bound == "node_cpu"
}

func median(v []float64) float64 { return metrics.Median(v) }

func optMedian(v []float64) *float64 {
	if len(v) == 0 {
		return nil
	}
	return opt(median(v))
}

var perfOutcomeMetric = map[string]string{"setup": "setup_ready_p50_us", "latency": "latency_p50_us", "chain": "throughput_msgs_per_s", "node": "node_cells_per_s", "middle": "node_cells_per_s"}

// a run the noise rule judged: checked, not stalled, and clean but for noisy
func (r perfRow) judged() bool {
	return r.NoiseChecked && !r.Stalled && !r.Warmup && !r.broken() && !r.limited() && !r.unpinned()
}

func summarisePerf(rows []perfRow, p perfPlan) perfSummary {
	s := summariseCells(rows, p)
	cells := p.cells()
	for _, r := range rows {
		if !slices.ContainsFunc(cells, func(c perfCell) bool { return c.holds(r) }) {
			s.Unplanned++
		}
	}
	s.NoiseOutcome, s.NoiseSensitivity = []perfNoiseOutcome{}, []perfNoiseSensitivity{}
	for _, part := range p.parts {
		metric := perfOutcomeMetric[part]
		var groups []metrics.Paired
		for _, c := range p.cells() {
			if c.part != part {
				continue
			}
			var g metrics.Paired
			for _, r := range c.rows(rows) {
				if r.judged() {
					g.X, g.Y = append(g.X, val(r.ForeignCores)), append(g.Y, perfMetric(r, metric))
				}
			}
			groups = append(groups, g)
		}
		rho, n := metrics.PooledRankCorrelation(groups)
		s.NoiseOutcome = append(s.NoiseOutcome, perfNoiseOutcome{Part: part, Metric: metric, Rows: n, Rho: opt(rho)})
	}
	kept := slices.Clone(rows)
	for i := range kept {
		if kept[i].NoiseChecked {
			kept[i].Noisy = false
		}
	}
	w := summariseCells(kept, p)
	moved := func(a, b *float64) bool {
		if a == nil || b == nil {
			return (a == nil) != (b == nil)
		}
		return math.Abs(*b-*a) > p.plateau*math.Abs(*a)
	}
	// an equivalence verdict turns on the interval bounds, which noisy runs
	// may move while the median stays within tol
	bounds := func(section, key, of string, a, b perfCI) {
		for _, f := range []struct {
			name string
			a, b *float64
		}{{"median", a.Median, b.Median}, {"low", a.Low, b.Low}, {"high", a.High, b.High}} {
			if moved(f.a, f.b) {
				s.NoiseSensitivity = append(s.NoiseSensitivity, perfNoiseSensitivity{Section: section, Key: key, Field: of + f.name, Point: f.a, PointWithNoisy: f.b})
			}
		}
	}
	interval := func(section, key string, a, b perfCI) { bounds(section, key, "", a, b) }
	label := func(section, key, field, a, b string) {
		if a != b {
			s.NoiseSensitivity = append(s.NoiseSensitivity, perfNoiseSensitivity{Section: section, Key: key, Field: field, Label: a, LabelWithNoisy: b})
		}
	}
	for i, k := range s.KeyMem {
		key, x := k.Part+" "+k.Suite+kemTag(k.LinkKEM)+" "+k.Level, w.KeyMem[i]
		interval("keymem", key, k.Ratio, x.Ratio)
		label("keymem", key, "verdict", k.Verdict, x.Verdict)
		label("keymem", key, "reason", k.Reason, x.Reason)
	}
	for i, k := range s.KEM {
		key, x := k.Part+" "+k.Suite+kemTag(k.LinkKEM)+" "+k.KeyMem+" "+k.Level+" "+k.Metric, w.KEM[i]
		interval("kem", key, k.Ratio, x.Ratio)
		// the KEM adds time to a setup by construction, so a share of that time is
		// defined; the difference of the other parts may be near zero
		if k.Part == "setup" {
			bounds("kem", key, "difference_", k.Difference, x.Difference)
		}
		label("kem", key, "verdict", k.Verdict, x.Verdict)
		label("kem", key, "reason", k.Reason, x.Reason)
	}
	for i, x := range s.Suites {
		key := x.Part + " " + x.KeyMem + " " + x.Level + " " + x.Metric
		interval("suites", key, x.Ratio, w.Suites[i].Ratio)
		label("suites", key, "reason", x.Reason, w.Suites[i].Reason)
	}
	for i, x := range s.Cost {
		key := x.Suite + kemTag(x.LinkKEM) + " " + x.KeyMem + " cores=" + strconv.Itoa(x.Cores)
		interval("cost", key, x.Cost, w.Cost[i].Cost)
		label("cost", key, "reason", x.Reason, w.Cost[i].Reason)
	}
	for i, x := range s.Scaling {
		key := x.Suite + kemTag(x.LinkKEM) + " " + x.KeyMem + " cores=" + strconv.Itoa(x.Cores)
		interval("scaling", key, x.Efficiency, w.Scaling[i].Efficiency)
		label("scaling", key, "reason", x.Reason, w.Scaling[i].Reason)
	}
	for i, x := range s.Saturation {
		key := x.Part + " " + x.Suite + kemTag(x.LinkKEM) + " " + x.KeyMem
		if x.Cores != nil {
			key += " n=" + strconv.Itoa(*x.Cores)
		}
		last := func(m []*float64) *float64 { return m[len(m)-1] }
		if a, b := last(x.LadderMedians), last(w.Saturation[i].LadderMedians); moved(a, b) {
			s.NoiseSensitivity = append(s.NoiseSensitivity, perfNoiseSensitivity{Section: "saturation", Key: key, Field: "median", Point: a, PointWithNoisy: b})
		}
		label("saturation", key, "reason", x.Reason, w.Saturation[i].Reason)
	}
	return s
}

func summariseCells(rows []perfRow, p perfPlan) perfSummary {
	s := perfSummary{
		Plan: perfPlanOut{Flags: p.flags, OrderStream: lab.StreamPerfOrder, ClaimsM: p.claims, Margin: p.margin,
			PlateauTol: p.plateau, BoundThreshold: perfBoundThreshold, MaxForeign: p.foreign,
			MaxStallMs: msOf(p.maxStall), MaxStallLatMs: msOf(p.maxStallLatency), StallPeriodMs: msOf(perf.StallPeriod), StallFloorMs: msOf(perf.StallFloor), QuietMs: msOf(p.quiet)},
		Lines: []perfLine{}, Saturation: []perfSaturation{}, Suites: []perfSuiteCmp{}, Cost: []perfCost{},
		Increments: []perfIncrement{}, Scaling: []perfScaling{}, KeyMem: []perfKeyMem{},
	}
	cells := p.cells()
	for _, c := range cells {
		line := perfLine{Part: c.part, NetProfile: p.net.profile.Name, Suite: c.suite.String(), LinkKEM: c.kem.String(), KeyMem: c.keymem, Metrics: map[string]perfCI{}}
		switch c.part {
		case "setup", "latency":
			line.Hops = intp(c.hops)
		case "chain":
			line.Hops, line.Flows = intp(c.hops), intp(c.flows)
		case "node", "middle":
			line.Cores, line.PerCore = intp(c.cores), intp(c.circuits)
		}
		rs := c.rows(rows)
		for _, r := range rs {
			if r.Warmup {
				line.WarmupRuns++
				continue
			}
			line.Runs++
			if r.broken() {
				line.BrokenRuns++
			}
			if r.limited() {
				line.LimitedRuns++
			}
			if r.Noisy {
				line.NoisyRuns++
			}
			if r.unchecked() {
				line.Unchecked++
			}
			if r.unpinned() {
				line.UnpinnedRuns++
			}
			if r.Stalled {
				line.StalledRuns++
			}
			if r.NetMismatch {
				line.NetMismatchRuns++
			}
			if r.NetSetupFailed {
				line.NetSetupFailedRuns++
			}
			if r.StallShared {
				line.StallSharedRuns++
			}
			if r.StallLostMs != nil && !r.StallPinned {
				line.StallUnpinnedRuns++
			}
			if r.clean() {
				line.CleanRuns++
			}
		}
		for _, m := range perfLineMetrics[c.part] {
			line.Metrics[m] = ciOf(cleanValues(rs, m), perfLevel)
		}
		s.Lines = append(s.Lines, line)
	}

	type satKey struct {
		suite, kem, keymem string
		cores              int
	}
	// by part: a middle and a node of the same cores saturate apart
	sat := map[string]map[satKey]bool{"chain": {}, "node": {}, "middle": {}}
	chainSat, nodeSat := sat["chain"], sat["node"]
	ladderOf := func(part string, k satKey) []perfCell {
		var out []perfCell
		for _, c := range cells {
			if c.part == part && c.suite.String() == k.suite && c.kem.String() == k.kem && c.keymem == k.keymem && (!nodeLike(part) || c.cores == k.cores) {
				out = append(out, c)
			}
		}
		return out
	}
	trend := func(ladder []perfCell) *float64 {
		pick := func(c perfCell) []float64 {
			var v []float64
			for _, r := range c.rows(rows) {
				if r.NoiseChecked && !r.Warmup && !r.broken() && !r.limited() && !r.unpinned() && !r.Stalled {
					if x := val(r.ForeignCores); !math.IsNaN(x) {
						v = append(v, x)
					}
				}
			}
			return v
		}
		first, last := pick(ladder[0]), pick(ladder[len(ladder)-1])
		if len(first) == 0 || len(last) == 0 {
			return nil
		}
		return opt(median(last) - median(first))
	}
	for _, part := range p.parts {
		// neither has a ladder
		if part == "latency" || part == "setup" {
			continue
		}
		for _, su := range p.links() {
			for _, level := range p.levels {
				ns := []int{0}
				if nodeLike(part) {
					ns = p.cores
				}
				for _, n := range ns {
					k := satKey{su.suite.String(), su.kem.String(), level, n}
					ladder := ladderOf(part, k)
					metric := "throughput_msgs_per_s"
					if nodeLike(part) {
						metric = "node_cells_per_s"
					}
					medians := make([]float64, len(ladder))
					out := perfSaturation{Part: part, Suite: k.suite, LinkKEM: k.kem, KeyMem: level, LadderMedians: make([]*float64, len(ladder)), LadderClean: make([]int, len(ladder))}
					for i, c := range ladder {
						v := cleanValues(c.rows(rows), metric)
						medians[i] = median(v)
						out.LadderMedians[i], out.LadderClean[i] = opt(medians[i]), len(v)
					}
					out.Plateau, out.PlateauReason = metrics.Plateau(medians, p.plateau)
					last := ladder[len(ladder)-1]
					satGoodput := optMedian(cleanValues(last.rows(rows), "goodput_mean_bps"))
					out.ForeignTrend = trend(ladder)
					if part == "chain" {
						out.Hops = intp(3)
						if out.Plateau {
							out.Sat, out.SatGoodput = opt(medians[len(medians)-1]), satGoodput
							sat[part][k] = true
						} else {
							out.Reason = out.PlateauReason
						}
					} else {
						out.Cores = intp(n)
						votes := perfVotes{}
						clean := 0
						for _, r := range last.clean(rows) {
							clean++
							switch r.Bound {
							case "node_cpu":
								votes.NodeCPU++
							case "generator":
								votes.Generator++
							default:
								votes.Other++
							}
						}
						out.Votes = &votes
						switch {
						case clean == 0:
							out.Reason = out.PlateauReason
						case 2*votes.NodeCPU > clean:
							if out.Plateau {
								out.Sat, out.SatGoodput = opt(medians[len(medians)-1]), satGoodput
								sat[part][k] = true
							} else {
								out.Reason = out.PlateauReason
							}
						case 2*votes.Generator > clean:
							out.Reason = "generator"
						default:
							out.Reason = "unattributed"
						}
					}
					s.Saturation = append(s.Saturation, out)
				}
			}
		}
	}

	lastStep := func(part string, k satKey) perfCell {
		l := ladderOf(part, k)
		return l[len(l)-1]
	}
	hopCell := func(part, suite, kem, keymem string, h int) perfCell {
		for _, c := range cells {
			if c.part == part && c.suite.String() == suite && c.kem.String() == kem && c.keymem == keymem && c.hops == h {
				return c
			}
		}
		return perfCell{}
	}
	ratio := func(a, b map[int]perfRow, metric string, keep func(x, y perfRow) bool) (perfCI, int, int) {
		x, y, missing := pairUp(a, b, metric, keep)
		r, dropped := metrics.Ratios(x, y)
		return ciOf(r, perfLevel), len(r), missing + dropped
	}
	c25519, gost := perfSuites[0].String(), perfSuites[1].String()
	// the suites compare over the classical link, the one both have
	none := link.KEMNone.String()
	for _, part := range p.parts {
		for _, level := range p.levels {
			switch part {
			case "setup", "latency":
				metric := perfOutcomeMetric[part]
				for h := 1; h <= 3; h++ {
					ci, pairs, dropped := ratio(hopCell(part, gost, none, level, h).clean(rows), hopCell(part, c25519, none, level, h).clean(rows), metric, nil)
					s.Suites = append(s.Suites, perfSuiteCmp{Part: part, Metric: metric, Level: "hops=" + strconv.Itoa(h), KeyMem: level, Pairs: pairs, DroppedPairs: dropped, Ratio: ci})
				}
			case "chain":
				gk, ck := satKey{gost, none, level, 0}, satKey{c25519, none, level, 0}
				g, c := lastStep(part, gk), lastStep(part, ck)
				ci, pairs, dropped := ratio(g.clean(rows), c.clean(rows), "throughput_msgs_per_s", nil)
				e := perfSuiteCmp{Part: part, Metric: "throughput_msgs_per_s", Level: "flows=" + strconv.Itoa(g.flows), KeyMem: level, Pairs: pairs, DroppedPairs: dropped, Ratio: ci}
				if !chainSat[gk] || !chainSat[ck] {
					e.Ratio, e.Reason = perfCI{}, "unsaturated"
				}
				s.Suites = append(s.Suites, e)
			case "node", "middle":
				for _, n := range p.cores {
					gk, ck := satKey{gost, none, level, n}, satKey{c25519, none, level, n}
					g, c := lastStep(part, gk), lastStep(part, ck)
					ci, pairs, dropped := ratio(g.clean(rows), c.clean(rows), "node_cells_per_s", nil)
					e := perfSuiteCmp{Part: part, Metric: "node_cells_per_s", Level: "cores=" + strconv.Itoa(n), KeyMem: level, Pairs: pairs, DroppedPairs: dropped, Ratio: ci}
					saturated := sat[part][gk] && sat[part][ck]
					if !saturated {
						e.Ratio, e.Reason = perfCI{}, "unsaturated"
					}
					s.Suites = append(s.Suites, e)
					ci, pairs, dropped = ratio(g.clean(rows), c.clean(rows), "node_core_ns_per_cell", nodeCPUBound)
					e = perfSuiteCmp{Part: part, Metric: "node_core_ns_per_cell", Level: "cores=" + strconv.Itoa(n), KeyMem: level, Pairs: pairs, DroppedPairs: dropped, Ratio: ci}
					if !saturated {
						e.Ratio, e.Reason = perfCI{}, "unsaturated"
					}
					s.Suites = append(s.Suites, e)
				}
			}
		}
	}

	for _, l := range p.links() {
		su, kem := l.suite.String(), l.kem.String()
		for _, level := range p.levels {
			at := func(n int) satKey { return satKey{su, kem, level, n} }
			if slices.Contains(p.parts, "node") {
				for _, n := range p.cores {
					var v []float64
					for _, r := range lastStep("node", at(n)).clean(rows) {
						if r.Bound == "node_cpu" {
							if x := val(r.CorePerCell); !math.IsNaN(x) {
								v = append(v, x)
							}
						}
					}
					out := perfCost{Suite: su, LinkKEM: kem, KeyMem: level, Cores: n, Runs: len(v), Cost: ciOf(v, perfLevel)}
					if !nodeSat[at(n)] {
						out.Cost, out.Reason = perfCI{}, "unsaturated"
					}
					s.Cost = append(s.Cost, out)
				}
				if slices.Contains(p.cores, 1) {
					one := lastStep("node", at(1))
					for _, n := range p.cores {
						if n == 1 {
							continue
						}
						x, y, missing := pairUp(lastStep("node", at(n)).clean(rows), one.clean(rows), "node_cells_per_s", nodeCPUBound)
						var e []float64
						for i := range x {
							if v := metrics.Scaling(y[i], x[i], n); !math.IsNaN(v) {
								e = append(e, v)
							}
						}
						out := perfScaling{Suite: su, LinkKEM: kem, KeyMem: level, Cores: n, Pairs: len(e), DroppedPairs: missing + len(x) - len(e), Efficiency: ciOf(e, perfLevel)}
						if !nodeSat[at(n)] || !nodeSat[at(1)] {
							out.Efficiency, out.Reason = perfCI{}, "unsaturated"
						}
						s.Scaling = append(s.Scaling, out)
					}
				}
			}
			if slices.Contains(p.parts, "latency") {
				for h := 2; h <= 3; h++ {
					for _, q := range []string{"p50", "p95", "p99"} {
						metric := "latency_" + q + "_us"
						x, y, missing := pairUp(hopCell("latency", su, kem, level, h).clean(rows), hopCell("latency", su, kem, level, h-1).clean(rows), metric, nil)
						d, dropped := metrics.Differences(x, y)
						s.Increments = append(s.Increments, perfIncrement{Suite: su, LinkKEM: kem, KeyMem: level, FromHops: h - 1, ToHops: h, Quantile: q,
							Pairs: len(d), DroppedPairs: missing + dropped, Delta: ciOf(d, perfLevel)})
					}
				}
			}
		}
	}

	if slices.Contains(p.levels, "all") && slices.Contains(p.levels, "nolock") {
		level := 1 - 0.05/float64(p.claims)
		claim := func(part, metric, lvl, suite string, all, nolock perfCell, saturated bool) {
			x, y, missing := pairUp(all.clean(rows), nolock.clean(rows), metric, nil)
			lambda, dropped := metrics.Ratios(x, y)
			out := perfKeyMem{Part: part, Metric: metric, Level: lvl, Suite: suite, LinkKEM: none, Pairs: len(lambda), DroppedPairs: missing + dropped,
				Ratio: ciOf(lambda, level), CILevel: level, Margin: p.margin}
			switch {
			case !saturated:
				out.Reason = "unsaturated"
			default:
				iv := metrics.QuantileInterval(lambda, 0.5, level)
				out.Verdict = metrics.Equivalence(iv, 1, p.margin)
				if out.Verdict == "" {
					out.Reason = "undefined_interval"
				}
			}
			out.RepeatsForPower = p.repeatsForPower(lambda, level, len(s.KeyMem))
			s.KeyMem = append(s.KeyMem, out)
		}
		for _, part := range p.parts {
			for _, su := range perfSuites {
				name := su.String()
				switch part {
				case "latency":
					claim(part, "latency_p50_us", "hops=3", name, hopCell("latency", name, none, "all", 3), hopCell("latency", name, none, "nolock", 3), true)
				case "chain":
					ak, bk := satKey{name, none, "all", 0}, satKey{name, none, "nolock", 0}
					a, b := lastStep(part, ak), lastStep(part, bk)
					claim(part, "throughput_msgs_per_s", "flows="+strconv.Itoa(a.flows), name, a, b,
						chainSat[ak] && chainSat[bk])
				case "node", "middle":
					for _, n := range p.cores {
						ak, bk := satKey{name, none, "all", n}, satKey{name, none, "nolock", n}
						a, b := lastStep(part, ak), lastStep(part, bk)
						claim(part, "node_cells_per_s", "cores="+strconv.Itoa(n), name, a, b,
							sat[part][ak] && sat[part][bk])
					}
				}
			}
		}
	}
	// the KEM claims take the seeds after those of mlock
	claimed := len(s.KeyMem)
	against := func(kem, part, metric, lvl, level string, x, y perfCell, saturated, claim bool) {
		a, b, missing := pairUp(x.clean(rows), y.clean(rows), metric, nil)
		lambda, dropped := metrics.Ratios(a, b)
		delta, _ := metrics.Differences(a, b)
		out := perfKEM{Part: part, Metric: metric, Level: lvl, Suite: c25519, LinkKEM: kem, Against: none, KeyMem: level,
			Pairs: len(lambda), DroppedPairs: missing + dropped, CILevel: perfLevel, Claim: claim}
		if claim {
			out.CILevel, out.Margin = 1-0.05/float64(p.claims), opt(p.margin)
			out.RepeatsForPower = p.repeatsForPower(lambda, out.CILevel, claimed)
			claimed++
		}
		out.Ratio, out.Difference = ciOf(lambda, out.CILevel), ciOf(delta, out.CILevel)
		switch {
		case !saturated:
			out.Reason = "unsaturated"
		case claim:
			if out.Verdict = metrics.Equivalence(metrics.QuantileInterval(lambda, 0.5, out.CILevel), 1, p.margin); out.Verdict == "" {
				out.Reason = "undefined_interval"
			}
		}
		s.KEM = append(s.KEM, out)
	}
	for _, l := range p.links() {
		kem := l.kem.String()
		if kem == none {
			continue
		}
		for _, part := range p.parts {
			for _, level := range p.levels {
				switch part {
				case "setup":
					for h := 1; h <= 3; h++ {
						for _, metric := range perfLineMetrics[part] {
							against(kem, part, metric, "hops="+strconv.Itoa(h), level, hopCell(part, c25519, kem, level, h), hopCell(part, c25519, none, level, h), true, false)
						}
					}
				case "latency":
					against(kem, part, "latency_p50_us", "hops=3", level, hopCell(part, c25519, kem, level, 3), hopCell(part, c25519, none, level, 3), true, true)
				case "chain":
					x, y := satKey{c25519, kem, level, 0}, satKey{c25519, none, level, 0}
					last := lastStep(part, x)
					against(kem, part, perfOutcomeMetric[part], last.stepLabel(), level, last, lastStep(part, y), chainSat[x] && chainSat[y], false)
				case "node", "middle":
					for _, n := range p.cores {
						x, y := satKey{c25519, kem, level, n}, satKey{c25519, none, level, n}
						against(kem, part, perfOutcomeMetric[part], "cores="+strconv.Itoa(n), level, lastStep(part, x), lastStep(part, y), sat[part][x] && sat[part][y], part == "node")
					}
				}
			}
		}
	}
	return s
}

// the repeats a series of the pilot's spread needs for power 0.8, null under
// five pairs; the seed follows the place of the claim, those of mlock first
func (p perfPlan) repeatsForPower(lambda []float64, level float64, claim int) *int {
	if len(lambda) < 5 {
		return nil
	}
	seed := uint64(lab.Derive(p.seed, lab.StreamPerfPower, uint64(claim)))
	if n, ok := metrics.RepeatsForPower(lambda, level, p.margin, 0.8, 10000, 1000, seed); ok {
		return intp(max(30, n))
	}
	return nil
}

func msOf(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func show(p *float64, format string) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprintf(format, *p)
}

func printPerf(w io.Writer, s perfSummary) {
	fmt.Fprintf(w, "\nperf: %s on %s, %d logical cpus, complete %v\n", s.Environment.GOOS, s.Environment.CPUModel, s.Environment.NumCPU, s.Complete)
	var runs, clean, noisy, stalled, unchecked, shared, unpinned int
	for _, l := range s.Lines {
		runs, clean, noisy, stalled, unchecked = runs+l.Runs, clean+l.CleanRuns, noisy+l.NoisyRuns, stalled+l.StalledRuns, unchecked+l.Unchecked
		shared, unpinned = shared+l.StallSharedRuns, unpinned+l.StallUnpinnedRuns
	}
	fmt.Fprintf(w, "runs %d clean %d noisy %d stalled %d unchecked %d stall shared %d stall unpinned %d\n", runs, clean, noisy, stalled, unchecked, shared, unpinned)
	if s.Unplanned > 0 {
		fmt.Fprintf(w, "unplanned rows %d: no cell of the plan holds them, and a series is accepted only at 0\n", s.Unplanned)
	}
	fmt.Fprintf(w, "%-8s %-7s %-7s %-12s %4s %5s  %s\n", "part", "suite", "keymem", "step", "runs", "clean", "median of the first metric [0.95]")
	for _, l := range s.Lines {
		c := perfCell{part: l.Part}
		switch l.Part {
		case "setup", "latency":
			c.hops = *l.Hops
		case "chain":
			c.flows = *l.Flows
		default:
			c.cores, c.circuits = *l.Cores, *l.PerCore
		}
		step := c.stepLabel()
		m := perfLineMetrics[l.Part][0]
		ci := l.Metrics[m]
		fmt.Fprintf(w, "%-8s %-7s %-7s %-12s %4d %5d  %s %s [%s, %s]%s\n", l.Part, l.Suite, l.KeyMem, step, l.Runs, l.CleanRuns, m,
			show(ci.Median, "%.1f"), show(ci.Low, "%.1f"), show(ci.High, "%.1f"), kemTag(l.LinkKEM))
	}
	for _, sat := range s.Saturation {
		at := ""
		if sat.Cores != nil {
			at = fmt.Sprintf(" n=%d", *sat.Cores)
		} else if sat.Hops != nil {
			at = fmt.Sprintf(" hops=%d", *sat.Hops)
		}
		fmt.Fprintf(w, "saturation %s %s%s %s%s: plateau %v %s, sat %s, reason %q\n", sat.Part, sat.Suite, kemTag(sat.LinkKEM), sat.KeyMem, at, sat.Plateau, sat.PlateauReason, show(sat.Sat, "%.1f"), sat.Reason)
	}
	for _, k := range s.KeyMem {
		fmt.Fprintf(w, "keymem %s %s %s: %d pairs, verdict %q %s\n", k.Part, k.Suite, k.Level, k.Pairs, k.Verdict, k.Reason)
	}
	for _, k := range s.KEM {
		kind := "estimate"
		if k.Claim {
			kind = fmt.Sprintf("verdict %q", k.Verdict)
		}
		fmt.Fprintf(w, "kem %s %s%s %s %s: %d pairs, ratio %s [%s, %s], difference %s [%s, %s], %s %s\n", k.Part, k.Suite, kemTag(k.LinkKEM), k.Level, k.Metric, k.Pairs,
			show(k.Ratio.Median, "%.3f"), show(k.Ratio.Low, "%.3f"), show(k.Ratio.High, "%.3f"),
			show(k.Difference.Median, "%.1f"), show(k.Difference.Low, "%.1f"), show(k.Difference.High, "%.1f"), kind, k.Reason)
	}
}
