package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/cputime"
	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/lab/perf"
	"github.com/jimichi-org/jimichi/relay"
)

// one row per run of the perf set; the part decides which of the embedded
// groups it carries, and an undefined value is null, never zero
type perfRow struct {
	Part          string   `json:"part"`
	Warmup        bool     `json:"warmup"`
	Repeat        int      `json:"repeat"`
	OrderIndex    int      `json:"order_index"`
	StartedAt     string   `json:"started_at"`
	EndedAt       string   `json:"ended_at"`
	ElapsedS      float64  `json:"elapsed_s"`
	BaseSeed      int64    `json:"base_seed"`
	Seed          int64    `json:"seed"`
	Suite         string   `json:"suite"`
	LinkKEM       string   `json:"link_kem"`
	KeyMemLevel   string   `json:"keymem_level"`
	KeyMemPolicy  string   `json:"keymem_policy"`
	LocalRelays   int      `json:"local_relays"`
	KeysLocked    *bool    `json:"keys_locked"`
	MemlockBudget *uint64  `json:"memlock_budget"`
	Rev           string   `json:"rev"`
	GOOS          string   `json:"goos"`
	GOARCH        string   `json:"goarch"`
	GoVersion     string   `json:"go_version"`
	NumCPU        int      `json:"num_cpu"`
	GOMAXPROCS    int      `json:"gomaxprocs"`
	CPUModel      string   `json:"cpu_model"`
	Kernel        string   `json:"kernel"`
	Governors     []string `json:"governors"`
	Virtualized   *bool    `json:"virtualized"`
	NoiseScope    *string  `json:"noise_scope"`
	LoadBefore    string   `json:"loadavg_before"`
	LoadAfter     string   `json:"loadavg_after"`
	// the rule: the larger of the two quiet windows around the run
	ForeignCores *float64 `json:"foreign_cores"`
	ForeignPre   *float64 `json:"foreign_pre_cores"`
	ForeignPost  *float64 `json:"foreign_post_cores"`
	// diagnostics over the measured window [S1, S2]
	ForeignRun     *float64 `json:"foreign_run_cores"`
	ForeignTick    *float64 `json:"foreign_tick_cores"`
	ForeignSched   *float64 `json:"foreign_sched_cores"`
	NoiseBoundRun  *float64 `json:"noise_bound_run"`
	HostIdleS      *float64 `json:"host_idle_s"`
	HostIowaitS    *float64 `json:"host_iowait_s"`
	HostTaskS      *float64 `json:"host_task_s"`
	HostKsoftirqdS *float64 `json:"host_ksoftirqd_s"`
	ReadSpanUs     *float64 `json:"read_span_us"`
	HostUserS      *float64 `json:"host_user_s"`
	HostSystemS    *float64 `json:"host_system_s"`
	HostIrqS       *float64 `json:"host_irq_s"`
	HostSoftirqS   *float64 `json:"host_softirq_s"`
	HostStealS     *float64 `json:"host_steal_s"`
	NoiseChecked   bool     `json:"noise_checked"`
	Noisy          bool     `json:"noisy"`
	SeriesEligible bool     `json:"series_eligible"`

	WindowStartedAt string   `json:"window_started_at"`
	WindowEndedAt   string   `json:"window_ended_at"`
	StallLostMs     *float64 `json:"stall_lost_ms"`
	StallMaxMs      *float64 `json:"stall_max_ms"`
	StallTicks      *int64   `json:"stall_ticks"`
	StallPinned     bool     `json:"stall_pinned"`
	// the heartbeat's CPU was in the run's CPUs, or the parent left them
	StallShared bool     `json:"stall_shared"`
	ProbeLateMs *float64 `json:"probe_late_ms"`
	Stalled     bool     `json:"stalled"`

	Messages            int    `json:"messages"`
	Unanswered          int    `json:"unanswered"`
	RelayDroppedCells   uint64 `json:"relay_dropped_cells"`
	RelayBrokenCircuits uint64 `json:"relay_broken_circuits"`
	BrokenFlows         int    `json:"broken_flows"`
	FlowClosed          []bool `json:"flow_closed"`
	RelayTimedOut       uint64 `json:"relay_timed_out"`
	RelayExpired        uint64 `json:"relay_expired"`
	RelayRefused        uint64 `json:"relay_refused"`

	Hops         *int `json:"hops,omitempty"`
	Flows        *int `json:"flows,omitempty"`
	Inflight     *int `json:"inflight,omitempty"`
	PayloadBytes int  `json:"payload_bytes"`

	*perfLatency
	*perfChain
	*perfNode
	*perfGoodput
	*perfSetup
	netStatic
	netRun
}

type perfLatency struct {
	SendMeanGap    string   `json:"send_mean_gap"`
	Duration       string   `json:"duration"`
	LatencySamples int      `json:"latency_samples"`
	P50            *float64 `json:"latency_p50_us"`
	P95            *float64 `json:"latency_p95_us"`
	P99            *float64 `json:"latency_p99_us"`
}

type perfChain struct {
	WarmupS     float64  `json:"warmup_s"`
	WindowS     *float64 `json:"window_s"`
	Echoes      int      `json:"echoes_in_window"`
	Throughput  *float64 `json:"throughput_msgs_per_s"`
	ProcessCPUS *float64 `json:"process_cpu_s"`
	ProcessUtil *float64 `json:"process_utilisation"`
}

type perfNode struct {
	Cores          int      `json:"cores"`
	PerCore        int      `json:"circuits_per_core"`
	Circuits       int      `json:"circuits"`
	NodeCPUs       []int    `json:"node_cpus"`
	NodeSiblings   []int    `json:"node_siblings"`
	LoadCPUs       []int    `json:"load_cpus"`
	TopologyKnown  bool     `json:"topology_known"`
	L3Group        string   `json:"l3_group"`
	AffinityOK     bool     `json:"affinity_ok"`
	NodeLocked     bool     `json:"node_locked"`
	NodeDumpable   *int     `json:"node_dumpable"`
	NodeGOMAXPROCS int      `json:"node_gomaxprocs"`
	NodeWindowS    *float64 `json:"node_window_s"`
	SnapSkewUs     *float64 `json:"snap_skew_us"`
	NodeDelivered  uint64   `json:"node_delivered"`
	NodeForwarded  *uint64  `json:"node_forwarded,omitempty"`
	NodeRate       *float64 `json:"node_cells_per_s"`
	NodeCPUS       *float64 `json:"node_cpu_s"`
	NodeUtil       *float64 `json:"node_utilisation"`
	NodeBusyUtil   *float64 `json:"node_busy_utilisation"`
	NodeTaskUtil   *float64 `json:"node_task_utilisation"`
	NodeTickUtil   *float64 `json:"node_tick_utilisation"`
	ParentUtil     *float64 `json:"parent_utilisation"`
	CorePerCell    *float64 `json:"node_core_ns_per_cell"`
	Step           int      `json:"step"`
	Bound          string   `json:"bound"`
}

type perfGoodput struct {
	Mean *float64 `json:"goodput_mean_bps"`
	Min  *float64 `json:"goodput_min_bps"`
}

// every key starts with setup_: the groups of a row share one level, and
// encoding/json drops both holders of a repeated name without an error
type perfSetup struct {
	// that began inside the measured window; failures are those of the whole run
	SetupCircuits     int      `json:"setup_circuits"`
	SetupFailed       int      `json:"setup_failed"`
	SetupFailedExtend uint64   `json:"setup_failed_extend"`
	SetupFailedLocal  uint64   `json:"setup_failed_local"`
	SetupLinkModes    string   `json:"setup_link_modes"`
	SetupGap          string   `json:"setup_gap"`
	SetupDialP50      *float64 `json:"setup_dial_p50_us"`
	SetupReadyP50     *float64 `json:"setup_ready_p50_us"`
	SetupReadyP95     *float64 `json:"setup_ready_p95_us"`
}

func intp(v int) *int { return &v }

// a run whose circuit closed, or where a relay limit acted, lost something the
// configuration did not; a noisy run shared its CPUs, and a series run whose
// host load was never read may have; a warmup run is only a warmup; a node run
// off its CPUs measured another machine
func (r perfRow) broken() bool {
	return r.NetSetupFailed || r.perfSetup != nil && r.SetupFailed > 0 || r.RelayBrokenCircuits > 0 || r.BrokenFlows > 0 || slices.Contains(r.FlowClosed, true)
}

func (r perfRow) limited() bool {
	return r.RelayTimedOut > 0 || r.RelayExpired > 0 || r.RelayRefused > 0
}

func (r perfRow) unpinned() bool { return r.perfNode != nil && !r.AffinityOK }

func (r perfRow) unchecked() bool { return r.SeriesEligible && !r.NoiseChecked }

func (r perfRow) clean() bool {
	return !r.Warmup && !r.broken() && !r.limited() && !r.Noisy && !r.unchecked() && !r.unpinned() && !r.Stalled && !r.NetMismatch
}

// the losses of the node in the child process; around a middle the entry and
// exit of the generator lose circuits of the run too
func (r *perfRow) countNode(k relay.Counters, run *lab.Run) {
	r.RelayDroppedCells, r.RelayBrokenCircuits = k.Dropped, k.Broken
	r.RelayTimedOut, r.RelayExpired, r.RelayRefused = k.TimedOut, k.Expired, lab.Refused(k)
	if r.Part == "middle" {
		r.RelayDroppedCells += run.RelayDropped
		r.RelayBrokenCircuits += run.RelayBroken
		r.RelayTimedOut += run.RelayTimedOut
		r.RelayExpired += run.RelayExpired
		r.RelayRefused += run.RelayRefused
	}
}

type perfEnv struct {
	CPUModel       string         `json:"cpu_model"`
	Kernel         string         `json:"kernel"`
	NumCPU         int            `json:"num_cpu"`
	AllowedCPUs    []int          `json:"allowed_cpus"`
	NodeCPUs       []int          `json:"node_cpus"`
	NodeSiblings   []int          `json:"node_siblings"`
	LoadCPUs       []int          `json:"load_cpus"`
	SpareCPUs      []int          `json:"spare_cpus"`
	TopologyKnown  bool           `json:"topology_known"`
	Virtualized    *bool          `json:"virtualized"`
	NoiseScope     *string        `json:"noise_scope"`
	Governors      []string       `json:"governors"`
	GoVersion      string         `json:"go_version"`
	MemlockBudget  *uint64        `json:"memlock_budget"`
	GOOS           string         `json:"goos"`
	SeriesEligible bool           `json:"series_eligible"`
	Heartbeat      *perfHeartbeat `json:"heartbeat"`
	// null when the kernel config could not be read
	KernelAccounting *perf.Accounting `json:"kernel_accounting"`
	// "quiet-idle", "quiet-idle-irqtime" or null when idle is not exact
	NoiseMeasure     *string `json:"noise_measure"`
	IdleExact        bool    `json:"idle_exact"`
	KsoftirqdVisible bool    `json:"ksoftirqd_visible"`
	ksoftirqdAll     []int
	ksoftirqdNode    []int
	ksoftirqdSpare   []int
	// the path of the running binary: a series reads it from the container's
	// own file system, not from a mount of the host
	Executable string `json:"executable"`
	netStatic
}

type perfHeartbeat struct {
	CPU      *int    `json:"cpu"`
	Pinned   bool    `json:"pinned"`
	PeriodMs float64 `json:"period_ms"`
}

// a recorded series runs on linux alone: elsewhere there is neither mlock nor
// core affinity, and a run there is a smoke run
func seriesEligible(goos string) bool { return goos == "linux" }

func perfEnvironment(p perfPlan) perfEnv {
	e := perfEnv{CPUModel: cpuModel(), Kernel: kernelRelease(), NumCPU: runtime.NumCPU(), AllowedCPUs: perf.Allowed(),
		NodeCPUs: p.topo.Node, NodeSiblings: p.topo.Siblings, LoadCPUs: p.topo.Load, SpareCPUs: p.spare, TopologyKnown: p.topo.Known,
		Governors: governors(), GoVersion: runtime.Version(), GOOS: runtime.GOOS, SeriesEligible: seriesEligible(runtime.GOOS),
		netStatic: staticOf(p.net.profile, 0)}
	if v, ok := perf.Virtualized(); ok {
		e.Virtualized = &v
		scope := "host"
		if v {
			scope = "guest"
		}
		e.NoiseScope = &scope
	}
	if b, err := secmem.MemlockBudget(); err == nil {
		e.MemlockBudget = &b
	}
	e.Executable, _ = os.Executable()
	if a, ok := perf.KernelAccounting(); ok {
		e.KernelAccounting, e.IdleExact = &a, a.IdleExact()
		if e.IdleExact {
			measure := "quiet-idle"
			if a.IrqTimeOn() {
				measure = "quiet-idle-irqtime"
			}
			e.NoiseMeasure = &measure
		}
	}
	e.ksoftirqdAll = perf.FindKsoftirqd(e.AllowedCPUs)
	e.KsoftirqdVisible = e.ksoftirqdAll != nil
	if len(p.topo.Node) > 0 {
		e.ksoftirqdNode = perf.FindKsoftirqd(slices.Concat(p.topo.Node, p.topo.Siblings, p.topo.Load))
	}
	if len(p.spare) > 0 {
		e.ksoftirqdSpare = perf.FindKsoftirqd(p.spare)
	}
	return e
}

// foreign cores between two readings by idle time, signed, with the bound
// below which the measure itself is wrong. own is the parent, the child when
// both readings have it, and the heartbeat when its CPU is in the scope; irq
// and softirq are exact and outside getrusage only with irq time accounting,
// and then they are taken out of busy
// inRun lets the run's own window judge as well: in latency the stand's own
// traffic is light and fixed, so its residual does not follow the outcome
type noiseRule struct {
	scope      []int
	irqTime    bool
	heartbeat  bool
	childCores int
	inRun      bool
}

func (n noiseRule) reading(a, b windowSnap) metrics.NoiseReading {
	nan := metrics.NoiseReading{Foreign: math.NaN(), Bound: math.NaN()}
	if !a.hostOK || !b.hostOK {
		return nan
	}
	wall := b.at.Sub(a.at)
	d := b.scope.Sub(a.scope)
	var exclude time.Duration
	cols := 2
	if n.irqTime {
		exclude, cols = d.Irq+d.Softirq, 4
	}
	busy, ok := metrics.BusyFromIdle(len(n.scope), wall, d.Idle+d.Iowait, exclude)
	if !ok {
		return nan
	}
	child := 0
	if a.childOK && b.childOK {
		child = n.childCores
	}
	slack := metrics.ReadSlack(len(n.scope), a.span, b.span, child, a.off, b.off)
	return metrics.NoiseReading{Foreign: metrics.ForeignCores(busy, n.own(a, b), wall), Bound: metrics.NoiseBound(cols, len(n.scope), perf.StatTick, slack, wall)}
}

// the noise fields of a run: the verdict from the quiet windows before and
// after it, the measured window a check of the accounting unless inRun
func (n noiseRule) apply(row *perfRow, pre, post, run [2]windowSnap, limit float64, exact bool) {
	before, after, during := n.reading(pre[0], pre[1]), n.reading(post[0], post[1]), n.reading(run[0], run[1])
	row.ForeignPre, row.ForeignPost, row.ForeignRun, row.NoiseBoundRun = opt(before.Foreign), opt(after.Foreign), opt(during.Foreign), opt(during.Bound)
	judged := []metrics.NoiseReading{before, after}
	if n.inRun {
		judged = append(judged, during)
	}
	worst := math.Inf(-1)
	for _, r := range judged {
		worst = max(worst, r.Foreign)
	}
	row.ForeignCores = opt(worst)
	row.NoiseChecked, row.Noisy = metrics.NoiseVerdict(judged, during, limit, exact)
	span := time.Duration(0)
	for _, s := range []windowSnap{pre[0], pre[1], run[0], run[1], post[0], post[1]} {
		span = max(span, s.span)
	}
	row.ReadSpanUs = opt(float64(span) / float64(time.Microsecond))
}

func (n noiseRule) own(a, b windowSnap) time.Duration {
	own := b.parent - a.parent
	if a.childOK && b.childOK {
		own += time.Duration(b.child.CPUNs - a.child.CPUNs)
	}
	if n.heartbeat && a.beatOK && b.beatOK {
		own += time.Duration(b.beat.CPUNs - a.beat.CPUNs)
	}
	return own
}

// a reading, q of sleep and a reading, while the stand sends nothing
func quiet(child *perf.Child, hb *perf.Heartbeat, sets snapSets, q time.Duration) (a, b windowSnap, err error) {
	if a, err = takeSnap(child, hb, sets); err != nil {
		return a, b, err
	}
	time.Sleep(q)
	b, err = takeSnap(child, hb, sets)
	return a, b, err
}

// one reading: a beat of the heartbeat first, then the scheduler diagnostics,
// then the host bracket with the parent's processor time and one read of
// /proc/stat for both sets, and last the child's snapshot. at is the middle of
// the host bracket and stands for the moment of the host reading; off is how
// much later the child's processor time was read
type windowSnap struct {
	marked      time.Time
	beat        perf.Beat
	beatOK      bool
	scopeTask   time.Duration
	nodeTask    time.Duration
	taskOK      bool
	ksoftirqd   time.Duration
	ksoftirqdOK bool
	at          time.Time
	span        time.Duration
	parent      time.Duration
	node        perf.CPUTimes
	scope       perf.CPUTimes
	hostOK      bool
	child       perf.Snapshot
	childOK     bool
	skew        time.Duration
	off         time.Duration
}

type snapSets struct {
	node, scope, ksoftirqd []int
}

func takeSnap(child *perf.Child, hb *perf.Heartbeat, sets snapSets) (windowSnap, error) {
	var w windowSnap
	if hb != nil {
		b, err := hb.Mark()
		if err != nil {
			return w, stageError{"heartbeat", err}
		}
		w.beat, w.beatOK = b, true
	}
	w.marked = time.Now()
	var okS, okN bool
	w.scopeTask, okS = perf.HostTask(sets.scope)
	w.nodeTask, okN = perf.HostTask(sets.node)
	w.taskOK = okS && (len(sets.node) == 0 || okN)
	w.ksoftirqd, w.ksoftirqdOK = perf.TaskCPU(sets.ksoftirqd)
	t0 := time.Now()
	p0, _ := cputime.Process()
	host, ok := perf.HostTimesSets(sets.scope, sets.node)
	p1, _ := cputime.Process()
	t1 := time.Now()
	w.at, w.span, w.parent = t0.Add(t1.Sub(t0)/2), t1.Sub(t0), p0+(p1-p0)/2
	if ok {
		w.scope, w.node, w.hostOK = host[0], host[1], true
	}
	if child != nil {
		before := time.Now()
		s, err := child.Snap()
		if err != nil {
			return w, fmt.Errorf("%w; child stderr: %s", err, child.Stderr())
		}
		after := time.Now()
		w.child, w.childOK = s, true
		w.skew, w.off = after.Sub(before), after.Sub(w.at)
	}
	return w, nil
}

// the two readings of a run, taken by their own goroutine, and the beat H0 at
// the opening of the window. The probe's own timers, at the end of the warmup
// and at the end of the window, measure how late the parent ran: they do not
// depend on the send schedule or on the child
type probe struct {
	opened       chan time.Time
	closed, quit chan struct{}
	done         chan probeResult
}

type probeResult struct {
	open        time.Time
	h0          perf.Beat
	first, last windowSnap
	// since open: when the warmup and the deadline timers fired
	firedWarmup, firedDeadline time.Duration
	err                        error
}

// what became due while this goroutine did not run is pending at once, and
// select picks any of it. A warmup that is over by the clock goes before the
// close of the window and the close before the end of the run, so a host that
// stopped marks its run as stalled and does not end the series
func startProbe(warmup, until time.Duration, hb *perf.Heartbeat, take func() (windowSnap, error)) *probe {
	p := &probe{opened: make(chan time.Time, 1), closed: make(chan struct{}, 1), quit: make(chan struct{}), done: make(chan probeResult, 1)}
	go func() {
		var res probeResult
		defer func() { p.done <- res }()
		select {
		case res.open = <-p.opened:
		case <-p.quit:
			select {
			case res.open = <-p.opened:
			default:
				res.err = stageError{"window", errors.New("the window never opened")}
				return
			}
		}
		if hb != nil {
			b, err := hb.Mark()
			if err != nil {
				res.err = stageError{"heartbeat", err}
				return
			}
			res.h0 = b
		}
		fired, closed := false, false
		if warmup > 0 {
			t := time.NewTimer(time.Until(res.open.Add(warmup)))
			defer t.Stop()
			var early error
			select {
			case <-t.C:
			case <-p.closed:
				closed, early = true, errors.New("the window closed within the warmup")
			case <-p.quit:
				early = errors.New("the run ended within the warmup")
			}
			res.firedWarmup = time.Since(res.open)
			if early != nil && res.firedWarmup < warmup {
				res.err = stageError{"window", early}
				return
			}
		}
		if res.first, res.err = take(); res.err != nil {
			res.err = atStage("snap first", res.err)
			return
		}
		deadline := time.NewTimer(time.Until(res.open.Add(until)))
		defer deadline.Stop()
		quit := p.quit
		for !fired || !closed {
			select {
			case <-deadline.C:
				res.firedDeadline, fired = time.Since(res.open), true
			case <-p.closed:
				closed = true
			case <-quit:
				// the run may end between the close of its window and the
				// deadline timer, which is then due within moments
				if !closed {
					select {
					case <-p.closed:
						closed = true
					default:
						res.err = stageError{"window", errors.New("the run ended before its window closed")}
						return
					}
				}
				quit = nil
			}
		}
		res.last, res.err = take()
		res.err = atStage("snap last", res.err)
	}()
	return p
}

func (p *probe) onWindow(open bool) {
	if open {
		select {
		case p.opened <- time.Now():
		default:
		}
		return
	}
	select {
	case p.closed <- struct{}{}:
	default:
	}
}

func (p *probe) wait() probeResult {
	close(p.quit)
	return <-p.done
}

// how late the probe's own timers fired; the latency part has no warmup timer
func (r probeResult) late(warmup, until time.Duration) time.Duration {
	late := metrics.TimerLate(until, r.firedDeadline)
	if warmup > 0 {
		late = max(late, metrics.TimerLate(warmup, r.firedWarmup))
	}
	return late
}

// sweeps this process as a relay does, one sweep for the nodes, the client and
// the load of the latency part. end stops it and gives an error for a run
// longer than the period that saw no sweep under a policy that asks for them:
// its nodes would not be the ones that ship
func sweepHere(every time.Duration, pol secmem.Policy) (end func() error) {
	start, before, stop := time.Now(), perf.ForcedCollections(), make(chan struct{})
	go secmem.RunSweep(stop, every)
	return sync.OnceValue(func() error {
		close(stop)
		ran := time.Since(start)
		if every > 0 && ran > every+every/20 && secmem.Sweeps(pol) && perf.ForcedCollections() == before {
			return fmt.Errorf("no sweep in %v at a period of %v", ran, every)
		}
		return nil
	})
}

func millis(d time.Duration) *float64 { return opt(float64(d) / float64(time.Millisecond)) }

func seconds(d time.Duration) *float64 { return opt(d.Seconds()) }

func runPerfCell(p perfPlan, env perfEnv, c perfCell, r int, hb *perf.Heartbeat) (perfRow, error) {
	seed := lab.Derive(p.seed, uint64(r))
	row := perfRow{Part: c.part, Repeat: r, BaseSeed: p.seed, Seed: seed, Suite: c.suite.String(), LinkKEM: c.kem.String(), KeyMemLevel: c.keymem,
		Rev: p.rev, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, GoVersion: runtime.Version(), NumCPU: runtime.NumCPU(),
		GOMAXPROCS: runtime.GOMAXPROCS(0), CPUModel: env.CPUModel, Kernel: env.Kernel, Governors: env.Governors,
		Virtualized: env.Virtualized, NoiseScope: env.NoiseScope, MemlockBudget: env.MemlockBudget, SeriesEligible: env.SeriesEligible}
	var keymem *secmem.Policy
	row.KeyMemPolicy = secmem.Effective(secmem.CurrentPolicy()).String()
	if c.keymem != "heap" {
		pol, err := perf.KeyMemPolicy(c.keymem)
		if err != nil {
			return row, stageError{"keymem", err}
		}
		keymem, row.KeyMemPolicy = &pol, secmem.Effective(pol).String()
	}
	cfg := lab.Config{Hops: c.hops, Suite: c.suite, LinkKEM: c.kem, Seed: seed, Duration: p.duration, Net: p.net.profile.Network}
	row.netStatic = staticOf(p.net.profile, c.hops)
	// the probes stay outside the quiet windows, which measure foreign work
	netBefore := p.net.probe()
	scope := env.AllowedCPUs
	var nodeCPUs []int
	var child *perf.Child
	swept := func() error { return nil }
	warmup := p.warmup
	ksoftirqd := env.ksoftirqdAll
	// the load stays off the heartbeat's core, so a late beat is a stop of the
	// host and not the run's own contention
	if !nodeLike(c.part) && len(p.spare) > 0 {
		scope, ksoftirqd = p.spare, env.ksoftirqdSpare
		restore, err := pinParent(p.spare)
		if err != nil {
			return row, stageError{"pin", err}
		}
		defer restore(p.allowed)
		row.GOMAXPROCS = runtime.GOMAXPROCS(0)
	}
	// the step is in the row before the run, so a run that failed under its
	// profile is counted in the line of its own cell
	switch c.part {
	case "setup":
		row.Hops = intp(c.hops)
	case "latency":
		row.Hops, row.Flows = intp(c.hops), intp(p.flows)
		cfg.Flows, cfg.SendEvery, cfg.KeyMem = p.flows, p.send, keymem
		warmup = 0
		pol := secmem.CurrentPolicy()
		if keymem != nil {
			pol = *keymem
		}
		swept = sweepHere(p.sweep, pol)
		defer swept()
	case "chain":
		row.Hops, row.Flows, row.Inflight = intp(c.hops), intp(c.flows), intp(p.inflight)
		cfg.Flows, cfg.Window, cfg.FullPayload, cfg.KeyMem = c.flows, p.inflight, true, keymem
	case "node", "middle":
		nodeCPUs = p.topo.Node[:c.cores]
		scope, ksoftirqd = slices.Concat(p.topo.Node, p.topo.Siblings, p.topo.Load), env.ksoftirqdNode
		restore, err := pinParent(p.topo.Load)
		if err != nil {
			return row, stageError{"pin", err}
		}
		defer restore(p.allowed)
		row.GOMAXPROCS = runtime.GOMAXPROCS(0)
		ch, err := perf.Spawn(context.Background(), perf.ChildConfig{Suite: c.suite, KeyMem: c.keymem, LinkKEM: c.kem.String(), CPUs: nodeCPUs, SweepEvery: p.sweep})
		if err != nil {
			return row, stageError{"spawn", err}
		}
		child = ch
		defer child.Kill()
		if err := sameLink(child.Ready(), c); err != nil {
			return row, stageError{"spawn", err}
		}
		node := child.Node()
		if c.part == "middle" {
			cfg.Middle = &node
		} else {
			cfg.Exit = &node
		}
		// the generator never locks, nor do the entry and exit it runs around a
		// middle, so the levels of the node meet the same load and the load
		// does not depend on RLIMIT_MEMLOCK
		nolock, _ := perf.KeyMemPolicy("nolock")
		cfg.Flows, cfg.Window, cfg.FullPayload, cfg.KeyMem = c.circuits*c.cores, p.inflight, true, &nolock
	}
	sets := snapSets{node: nodeCPUs, scope: scope, ksoftirqd: ksoftirqd}
	pre0, pre1, err := quiet(child, hb, sets, p.quiet)
	if err != nil {
		return row, atStage("quiet before", err)
	}
	pr := startProbe(warmup, p.duration, hb, func() (windowSnap, error) { return takeSnap(child, hb, sets) })
	cfg.OnWindow = pr.onWindow

	row.LoadBefore = loadavg()
	tcp0 := tcpNow()
	var (
		run    *lab.Run
		setups *lab.SetupRun
	)
	if c.part == "setup" {
		run, setups, err = runSetups(lab.SetupConfig{Hops: c.hops, Suite: c.suite, LinkKEM: c.kem, Duration: p.duration, Gap: p.setupGap, KeyMem: keymem, OnWindow: pr.onWindow})
	} else {
		run, err = execute(cfg)
	}
	row.TCPOutSegs, row.TCPRetransSegs = tcpDiff(tcp0, tcpNow())
	res := pr.wait()
	row.LoadAfter = loadavg()
	if p.net.setupFailed(err) {
		row.NetSetupFailed = true
		p.net.record(&row.netRun, netBefore, p.net.probe(), nil, c.hops)
		return row, nil
	}
	if err != nil {
		return row, stageError{"execute", err}
	}
	if res.err != nil {
		return row, res.err
	}
	// the row names the link of its cell, and a run over another one would
	// compare that link with itself
	if setups == nil && run.Config.KEM() != c.kem {
		return row, stageError{"check", fmt.Errorf("the run went over %v, the cell over %v", run.Config.KEM(), c.kem)}
	}
	if setups == nil && len(run.Latency) == 0 {
		return row, stageError{"check", errors.New("no echo came back")}
	}
	if err := swept(); err != nil {
		return row, stageError{"sweep", err}
	}
	if err := stall(&row, p, c, hb, res); err != nil {
		return row, err
	}
	var final perf.Snapshot
	if child != nil {
		if final, err = child.Close(); err != nil {
			return row, stageError{"close", fmt.Errorf("%w; child stderr: %s", err, child.Stderr())}
		}
	}
	// the child has ended, so the window after the run reads without it
	post0, post1, err := quiet(nil, hb, sets, p.quiet)
	if err != nil {
		return row, atStage("quiet after", err)
	}
	p.net.record(&row.netRun, netBefore, p.net.probe(), run.Latency, c.hops)
	row.Messages, row.Unanswered, row.BrokenFlows = run.Sent, run.Unanswered, run.BrokenFlows
	row.RelayDroppedCells, row.RelayBrokenCircuits = run.RelayDropped, run.RelayBroken
	row.RelayTimedOut, row.RelayExpired, row.RelayRefused = run.RelayTimedOut, run.RelayExpired, run.RelayRefused
	row.FlowClosed = make([]bool, len(run.Closures))
	for i, cl := range run.Closures {
		row.FlowClosed[i] = cl.Closed
	}
	row.LocalRelays, row.PayloadBytes = run.LocalRelays, run.Payload
	// the entry and exit around a middle run under nolock, and their false
	// would read as a failed mlock of the middle, whose own is node_locked
	if run.LocalRelays > 0 && !nodeLike(c.part) {
		// a copy: a pointer into run would keep its samples and traces alive in every row
		locked := run.KeysLocked
		row.KeysLocked = &locked
	}

	first, last := res.first, res.last
	wall := last.at.Sub(first.at)
	own := last.parent - first.parent
	if child != nil {
		own += time.Duration(last.child.CPUNs - first.child.CPUNs)
	}
	rule := noiseRule{scope: scope, irqTime: env.KernelAccounting != nil && env.KernelAccounting.IrqTimeOn(), childCores: c.cores, inRun: c.part == "latency"}
	if hb != nil {
		rule.heartbeat = slices.Contains(scope, hb.Ready().CPU)
	}
	row.StallShared = rule.heartbeat || !nodeLike(c.part) && len(p.spare) > 0 && !parentPinned(p.spare)
	rule.apply(&row, [2]windowSnap{pre0, pre1}, [2]windowSnap{post0, post1}, [2]windowSnap{first, last}, p.foreign, env.IdleExact)
	if first.hostOK && last.hostOK {
		d := last.scope.Sub(first.scope)
		row.HostUserS, row.HostSystemS = seconds(d.User+d.Nice), seconds(d.System)
		row.HostIrqS, row.HostSoftirqS, row.HostStealS = seconds(d.Irq), seconds(d.Softirq), seconds(d.Steal)
		row.HostIdleS, row.HostIowaitS = seconds(d.Idle), seconds(d.Iowait)
		row.ForeignTick = opt(metrics.ForeignCores(d.Busy(), rule.own(first, last), wall))
	}
	if first.taskOK && last.taskOK {
		task := last.scopeTask - first.scopeTask
		row.HostTaskS, row.ForeignSched = seconds(task), opt(metrics.ForeignCores(task, rule.own(first, last), wall))
	}
	if first.ksoftirqdOK && last.ksoftirqdOK {
		row.HostKsoftirqdS = seconds(last.ksoftirqd - first.ksoftirqd)
	}

	from, to := run.Origin+warmup, run.Origin+p.duration
	window := to - from
	switch c.part {
	case "setup":
		row.perfSetup = setupTimes(setups, p.setupGap, warmup, p.duration)
	case "latency":
		l := &perfLatency{SendMeanGap: p.send.String(), Duration: p.duration.String(), LatencySamples: len(run.Latency)}
		for q, dst := range map[float64]**float64{0.5: &l.P50, 0.95: &l.P95, 0.99: &l.P99} {
			if v, ok := metrics.TailPercentile(run.Latency, q); ok {
				*dst = opt(float64(v) / float64(time.Microsecond))
			}
		}
		row.perfLatency = l
	case "chain":
		counts := metrics.CountsWithin(run.Completed, run.EchoFlow, c.flows, from, to)
		echoes := 0
		for _, n := range counts {
			echoes += n
		}
		ch := &perfChain{WarmupS: warmup.Seconds(), WindowS: seconds(window), Echoes: echoes,
			Throughput: opt(metrics.RateWithin(run.Completed, from, to))}
		if _, ok := cputime.Process(); ok {
			ch.ProcessCPUS = seconds(own)
			ch.ProcessUtil = opt(metrics.Utilisation(own, wall, runtime.GOMAXPROCS(0)))
		}
		row.perfChain = ch
		mean, low := metrics.Goodput(counts, run.Payload, window)
		row.perfGoodput = &perfGoodput{Mean: opt(mean), Min: opt(low)}
	case "node", "middle":
		row.Inflight = intp(p.inflight)
		row.countNode(final.Counters, run)
		t := time.Duration(last.child.MonoNs - first.child.MonoNs)
		childCPU := time.Duration(last.child.CPUNs - first.child.CPUNs)
		cells := last.child.Counters.Delivered - first.child.Counters.Delivered
		n := &perfNode{Cores: c.cores, PerCore: c.circuits, Circuits: c.circuits * c.cores,
			NodeCPUs: nodeCPUs, NodeSiblings: p.topo.Siblings, LoadCPUs: p.topo.Load, TopologyKnown: p.topo.Known, L3Group: p.topo.L3Group,
			NodeLocked: child.Ready().Locked, NodeDumpable: child.Ready().Dumpable, NodeGOMAXPROCS: last.child.GOMAXPROCS, NodeWindowS: seconds(t),
			SnapSkewUs: opt(float64(max(first.skew, last.skew)) / float64(time.Microsecond)), NodeDelivered: cells,
			Step: c.step}
		// the child must have run on its CPUs in every reading, and the parent on
		// the load CPUs to the end of the window
		n.AffinityOK = child.Ready().AffinityOK && first.child.AffinityOK && last.child.AffinityOK && final.AffinityOK && parentPinned(p.topo.Load)
		n.NodeRate = opt(metrics.CounterRate(first.child.Counters.Delivered, last.child.Counters.Delivered, t))
		if c.part == "middle" {
			fwd := last.child.Counters.Forwarded - first.child.Counters.Forwarded
			n.NodeForwarded = &fwd
			cells = middleCells(first.child.Counters.Forwarded, last.child.Counters.Forwarded)
			n.NodeRate = opt(metrics.CounterRate(0, cells, t))
		}
		n.NodeCPUS = seconds(childCPU)
		n.NodeUtil = opt(metrics.Utilisation(childCPU, t, c.cores))
		// the CPUs of the node are given to the child alone, so all that is not
		// idle there is the node's work or noise; Δt_h is the host's own bracket,
		// since the child's clock reads up to a snapshot skew apart
		busy := math.NaN()
		if first.hostOK && last.hostOK {
			dn := last.node.Sub(first.node)
			if b, ok := metrics.BusyFromIdle(c.cores, wall, dn.Idle+dn.Iowait, 0); ok && env.IdleExact {
				busy = metrics.Utilisation(b, wall, c.cores)
			}
			n.NodeTickUtil = opt(metrics.Utilisation(dn.Worked(), wall, c.cores))
		}
		if first.taskOK && last.taskOK {
			n.NodeTaskUtil = opt(metrics.Utilisation(last.nodeTask-first.nodeTask, wall, c.cores))
		}
		n.NodeBusyUtil = opt(busy)
		parent := metrics.Utilisation(last.parent-first.parent, t, len(p.topo.Load))
		n.ParentUtil = opt(parent)
		n.CorePerCell = opt(metrics.CostPerCell(childCPU, cells))
		n.Bound = metrics.Bound(busy, parent, perfBoundThreshold)
		row.perfNode = n
		counts := metrics.CountsWithin(run.Completed, run.EchoFlow, cfg.Flows, from, to)
		mean, low := metrics.Goodput(counts, run.Payload, window)
		row.perfGoodput = &perfGoodput{Mean: opt(mean), Min: opt(low)}
	}
	return row, nil
}

// a stand-in for tests
var measureSetup = lab.MeasureSetup

// the setups with what a row takes from any run: a circuit is a message, and
// one that failed is a message without an echo
func runSetups(cfg lab.SetupConfig) (*lab.Run, *lab.SetupRun, error) {
	s, err := measureSetup(cfg)
	if err != nil {
		return nil, nil, err
	}
	return &lab.Run{Sent: len(s.Circuits) + s.Failed, Unanswered: s.Failed, RelayDropped: s.Dropped, RelayBroken: s.Broken,
		RelayTimedOut: s.TimedOut, RelayExpired: s.Expired, RelayRefused: s.Refused, LocalRelays: s.Relays, KeysLocked: s.KeysLocked, Payload: s.Payload}, s, nil
}

// the circuits that began in [from, to) after the window opened
func setupTimes(s *lab.SetupRun, gap, from, to time.Duration) *perfSetup {
	var at, dial, ready []time.Duration
	for _, c := range s.Circuits {
		at, dial, ready = append(at, c.At), append(dial, c.Dial), append(ready, c.Ready)
	}
	dial, ready = metrics.ValuesWithin(at, dial, from, to), metrics.ValuesWithin(at, ready, from, to)
	us := func(v []time.Duration, q float64) *float64 {
		d, ok := metrics.TailPercentile(v, q)
		if !ok {
			return nil
		}
		return opt(float64(d) / float64(time.Microsecond))
	}
	return &perfSetup{SetupCircuits: len(ready), SetupFailed: s.Failed, SetupFailedExtend: s.FailedExtend, SetupFailedLocal: s.FailedLocal, SetupLinkModes: s.LinkModes, SetupGap: gap.String(),
		SetupDialP50: us(dial, 0.5), SetupReadyP50: us(ready, 0.5), SetupReadyP95: us(ready, 0.95)}
}

// a node over another link than its cell would only fail its setups
func sameLink(r perf.Ready, c perfCell) error {
	if r.LinkKEM != c.kem.String() {
		return fmt.Errorf("the child runs its links over %q, the cell over %q", r.LinkKEM, c.kem)
	}
	return nil
}

// the stop of the host over [H0, H_last]: H_last is the last snapshot, and in
// the latency part a beat after Execute, since the echoes of the drain enter
// p99
func stall(row *perfRow, p perfPlan, c perfCell, hb *perf.Heartbeat, res probeResult) error {
	in := stallInput{res: res, beat: hb != nil, warmup: p.warmupOf(c.part), until: p.duration, limit: p.stallLimit(c.part)}
	ended := res.last.marked
	if c.part == "latency" {
		if hb != nil {
			b, err := hb.Mark()
			if err != nil {
				return stageError{"heartbeat", err}
			}
			in.h3 = &b
		}
		ended = time.Now()
	}
	if hb != nil {
		in.pinned = hb.Ready().Pinned
	}
	row.WindowStartedAt, row.WindowEndedAt = stamp(res.open), stamp(ended)
	in.apply(row)
	return nil
}

// a stop of the host lands in one setup as it does in one round trip
func (p perfPlan) stallLimit(part string) time.Duration {
	if part == "latency" || part == "setup" {
		return p.maxStallLatency
	}
	return p.maxStall
}

// what the beats and the probe timers of a run say; h3 is the beat after
// Execute in the latency part, and beat is false when there was no heartbeat
type stallInput struct {
	res                  probeResult
	h3                   *perf.Beat
	beat, pinned         bool
	warmup, until, limit time.Duration
}

func (s stallInput) apply(row *perfRow) {
	last, worst := s.res.last.beat, max(s.res.first.beat.MaxLateNs, s.res.last.beat.MaxLateNs)
	if s.h3 != nil {
		last, worst = *s.h3, max(worst, s.h3.MaxLateNs)
	}
	late := s.res.late(s.warmup, s.until)
	row.ProbeLateMs = millis(late)
	var lost time.Duration
	if s.beat {
		lost = time.Duration(last.LostNs - s.res.h0.LostNs)
		ticks := last.Ticks - s.res.h0.Ticks
		row.StallLostMs, row.StallMaxMs, row.StallTicks = millis(lost), millis(time.Duration(worst)), &ticks
		row.StallPinned = s.pinned
	}
	row.Stalled = metrics.Stalled(lost, late, s.limit)
}

// the parent runs on the load CPUs while a cell runs, the topology's in the
// node part and the spare ones in chain and latency, with GOMAXPROCS set by
// hand so the runtime does not follow the mask on its own
func pinParent(load []int) (func([]int), error) {
	procs := runtime.GOMAXPROCS(0)
	if _, err := perf.Pin(load); err != nil {
		return nil, err
	}
	runtime.GOMAXPROCS(len(load))
	return func(allowed []int) {
		_, _ = perf.Pin(allowed)
		runtime.GOMAXPROCS(procs)
	}, nil
}

func parentPinned(load []int) bool { return perf.MasksOK(load) }

// a middle passes each cell of a round trip twice, forward and back, and
// counts both, so a cell of the node's capacity is half its forwarded count;
// the two directions in the window part by at most the cells in flight
func middleCells(before, after uint64) uint64 {
	if after < before {
		return 0
	}
	return (after - before) / 2
}
