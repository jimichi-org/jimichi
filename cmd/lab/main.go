package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/keymem"
	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/lab/nodeview"
	"github.com/jimichi-org/jimichi/lab/perf"
	"github.com/jimichi-org/jimichi/link"
)

// one row per run and observation window; the configuration travels with the
// numbers so any row can be reproduced from the report alone
type result struct {
	// the echo topology: the last relay returns each message
	Topology    string `json:"topology"`
	Traffic     string `json:"traffic"`
	Bin         string `json:"bin"`
	Repeat      int    `json:"repeat"`
	BaseSeed    int64  `json:"base_seed"`
	Seed        int64  `json:"seed"`
	Suite       string `json:"suite"`
	LinkKEM     string `json:"link_kem"`
	Mode        string `json:"mode"`
	Rate        string `json:"rate"`
	CoverEvery  string `json:"cover_every"`
	RelayPeriod string `json:"relay_period"`
	RelayDelay  string `json:"relay_delay"`
	Jitter      string `json:"jitter"`
	Send        string `json:"send_mean_gap"`
	Payload     int    `json:"payload_bytes"`
	Duration    string `json:"duration"`
	Flows       int    `json:"flows"`
	Hops        int    `json:"hops"`
	Rev         string `json:"rev"`
	GOOS        string `json:"goos"`
	// a busy host delays ticks and lowers the scores, so every row says how
	// loaded the machine was around its run
	NumCPU     int    `json:"num_cpu"`
	GOMAXPROCS int    `json:"gomaxprocs"`
	LoadBefore string `json:"loadavg_before,omitempty"`
	LoadAfter  string `json:"loadavg_after,omitempty"`

	Cells      int     `json:"cells"`
	Messages   int     `json:"messages"`
	Multiplier float64 `json:"bandwidth_multiplier"`
	// the same ratio in the other direction of the entry link and in both
	// directions of the observed link between relays, where pacing adds padding
	EntryBackMultiplier float64 `json:"entry_back_multiplier"`
	RelayMultiplier     float64 `json:"relay_link_multiplier"`
	RelayBackMultiplier float64 `json:"relay_link_back_multiplier"`

	AUC      float64 `json:"auc"`
	AUCLow   float64 `json:"auc_ci_low"`
	AUCHigh  float64 `json:"auc_ci_high"`
	CIMethod string  `json:"auc_ci_method"`
	TPR      float64 `json:"tpr_at_fpr_0.01"`
	TopOne   float64 `json:"top1_accuracy"`
	// how many pairs had no defined correlation, and whether the bootstrap
	// collapsed to a single value; together they tell a 0.5 that means
	// "nothing to rank" from one that means "ranked at chance"
	UndefinedPairs int  `json:"undefined_pairs"`
	CIDegenerate   bool `json:"ci_degenerate"`

	DropRate          float64 `json:"drop_rate"`
	RelayDroppedCells uint64  `json:"relay_dropped_cells"`
	// cells the delay stages passed on and those of them held by the cell
	// ahead; each echo makes 2h - 1 of them, read with the cells under way
	RelayDelayedCells   uint64 `json:"relay_delayed_cells"`
	RelayDelayHeldCells uint64 `json:"relay_delay_held_cells"`
	LatencySamples      int    `json:"latency_samples"`
	Unanswered          int    `json:"unanswered"`
	P50                 string `json:"latency_p50,omitempty"`
	P95                 string `json:"latency_p95,omitempty"`
	P99                 string `json:"latency_p99,omitempty"`

	// a closed circuit stops its flow early, so its traces are shorter; the
	// relay count sums what each relay noticed and can count one circuit twice
	RelayBrokenCircuits uint64 `json:"relay_broken_circuits"`
	BrokenFlows         int    `json:"broken_flows"`
	// per flow as its client saw it, whatever the cause: whether the circuit
	// closed before the run was read, and how long after the flows started;
	// "" for a flow whose circuit stayed open
	FlowClosed      []bool   `json:"flow_closed"`
	FlowClosedAfter []string `json:"flow_closed_after"`

	// a node limit cut a circuit or turned a connection away during the run
	RelayTimedOut uint64 `json:"relay_timed_out"`
	RelayExpired  uint64 `json:"relay_expired"`
	RelayRefused  uint64 `json:"relay_refused"`

	// rank of the true entry, mean over exits, and how often it took each
	// place; the degree of anonymity pools the places over runs
	TrueRank   *float64  `json:"true_rank"`
	RankCounts []float64 `json:"rank_counts"`

	// the place of the run in the invocation, shared by its windows
	OrderIndex int    `json:"order_index"`
	Kernel     string `json:"kernel"`
	// the AUC with the exit trace not shifted by the network, null without a delay
	AUCZeroOffset *float64 `json:"auc_zero_offset"`
	// the AUC with the exit trace shifted further by the mean wait of the node measures, null without them; claims on those measures rest on it
	AUCNodeOffset *float64 `json:"auc_node_offset"`
	timingRow
	arrivalRow
	netStatic
	netRun
	loadMark
	scores []metrics.Score
	lrun   *loadRun
}

const echoTopology = "echo"

type variant struct {
	label string
	cfg   lab.Config
}

// the raw material of the figures: what the observer counted on each link and
// how every entry flow scored against every exit flow
type detail struct {
	Topology string      `json:"topology"`
	Traffic  string      `json:"traffic"`
	Bin      string      `json:"bin"`
	Entry    [][]float64 `json:"entry"`
	Exit     [][]float64 `json:"exit"`
	Scores   [][]float64 `json:"scores"`
	netStatic
	netRun
}

func variantSet(name string) []variant {
	if name == "paced" {
		// 70 and 35 ms are the client rates that leaked their phase to the exit
		// when relays forwarded at once
		out := []variant{{"none", lab.Config{}}}
		for _, ms := range []int{70, 35} {
			d := time.Duration(ms) * time.Millisecond
			// nodes tick 5% faster than the client, so a missed tick is caught up
			node := d * 95 / 100
			out = append(out,
				variant{fmt.Sprintf("fixed-%dms", ms), lab.Config{Mode: client.ConstantRate, Rate: d}},
				variant{fmt.Sprintf("relay-%dms", ms), lab.Config{RelayPeriod: node}},
				variant{fmt.Sprintf("both-%dms", ms), lab.Config{Mode: client.ConstantRate, Rate: d, RelayPeriod: node}},
			)
		}
		// half the period of relay-70ms is the nominal mean wait of a paced hop, so both
		// levels shift the exit windows alike
		out = append(out, variant{"delay-70ms", lab.Config{RelayDelay: 70 * time.Millisecond * 95 / 100 / 2}})
		return out
	}
	if name == "rates" {
		out := []variant{{"none", lab.Config{}}}
		for _, ms := range []int{200, 140, 100, 70, 50, 35, 25} {
			out = append(out, variant{
				fmt.Sprintf("fixed-%dms", ms),
				lab.Config{Mode: client.ConstantRate, Rate: time.Duration(ms) * time.Millisecond},
			})
		}
		return out
	}
	return []variant{
		{"none", lab.Config{}},
		{"add-0.5x", lab.Config{CoverEvery: 400 * time.Millisecond}},
		{"add-1x", lab.Config{CoverEvery: 200 * time.Millisecond}},
		{"add-2x", lab.Config{CoverEvery: 100 * time.Millisecond}},
		{"fixed-1x", lab.Config{Mode: client.ConstantRate, Rate: 200 * time.Millisecond}},
		{"fixed-2x", lab.Config{Mode: client.ConstantRate, Rate: 100 * time.Millisecond}},
		{"fixed-4x", lab.Config{Mode: client.ConstantRate, Rate: 50 * time.Millisecond}},
	}
}

type slot struct{ variant, repeat int }

// shuffled spreads host drift over the variants instead of leaving it on
// those that run first
func runOrder(seed int64, variants, repeats int, shuffled bool) []slot {
	out := make([]slot, 0, variants*repeats)
	if shuffled {
		for r := range repeats {
			for _, v := range levelOrder(seed, r, variants) {
				out = append(out, slot{v, r})
			}
		}
		return out
	}
	for v := range variants {
		for r := range repeats {
			out = append(out, slot{v, r})
		}
	}
	return out
}

// the rows variant by variant whatever the order of the runs, so the tables
// keep one order of lines
func inSetOrder(rows []result, variants []variant) []result {
	place := map[string]int{}
	for i, v := range variants {
		place[v.label] = i
	}
	out := slices.Clone(rows)
	slices.SortStableFunc(out, func(a, b result) int { return place[a.Traffic] - place[b.Traffic] })
	return out
}

func main() {
	os.Exit(command(os.Args[1:], os.Stdout, os.Stderr))
}

func command(args []string, stdout, stderr io.Writer) int {
	if handled, code := nodeview.MaybeRunChild(args); handled {
		return code
	}
	if handled, code := keymem.MaybeRunChild(args); handled {
		return code
	}
	if handled, code := perf.MaybeRunChild(args); handled {
		return code
	}
	fs := flag.NewFlagSet("lab", flag.ContinueOnError)
	var parseOutput bytes.Buffer
	fs.SetOutput(&parseOutput)
	flows := fs.Int("flows", 6, "concurrent flows; the silent set takes 10 when the flag is not given")
	hops := fs.Int("hops", 3, "relays in the chain")
	duration := fs.Duration("duration", 20*time.Second, "length of one run")
	send := fs.Duration("send", 200*time.Millisecond, "mean gap between messages of one flow")
	binList := fs.String("bins", "100ms", "comma-separated observation windows, each scored on the same runs")
	repeats := fs.Int("repeats", 1, "runs per configuration")
	out := fs.String("out", "artifacts", "directory for the json report")
	set := fs.String("set", "main", "main: cover strategies, rates: constant rate at several speeds, paced: relays on their own clocks, and one level of exponential delay at the relays, mark: active timing marks with sham controls and survival, paths: the choice of a chain among -nodes with -rogue of them rogue, no traffic, deny: a recipient forges a conversation of the end-to-end layer, no traffic, renewal: how long a copy of the session state of one client opens records, on a model clock, no traffic, cover: payload against cover cells at the entry, immediate with cover against constant rate, with -cover-plan clock, relays on their own clocks, keymem: cooperative object exposure with both policies and every endpoint fixed, vault: block 5, the second area of a container against one-volume files with its controls, trace, integrity and cost, compromise: registered one/two-node views and trust cases, collude: registered residual linking, mailbox: registered request/record distinction, perf: block 6, circuit setup, latency per hop, chain capacity and a node on pinned CPUs on both suites, bench: block 6, reads go test -bench calls of -bench-packages, conversation: block 1, two entry links of one conversation through a mailbox, silent: the flow distinguisher, forward gaps of silent flows against talking ones at add-1x and fixed-2x, events: block 2, one cut link or none, and the other end of its circuit named by openings, closings and frames, -repeats counts its blocks of three runs, trace: records the frame times of runs of paced levels, shuffled in each repeat, and scores nothing, flow: exports recorded traces for a trained attack and judges its scores, no traffic")
	renewEvery := fs.Duration("renew-every", 60*time.Second, "renewal set: pause between two renewals of the keys, as -renew-every of the client")
	renewPeriod := fs.Duration("renew-period", 200*time.Millisecond, "renewal set: request period of both clients")
	renewDelay := fs.Int("renew-delay", 2, "renewal set: ticks from the seal of a record to its receipt")
	renewMessages := fs.Int("renew-messages", 5, "renewal set: a message of each side every so many ticks, 0 for none")
	renewWindow := fs.Duration("renew-window", 150*time.Second, "renewal set: model time after a copy in which records are tried, at least twice the pause and a renewal")
	peerRate := fs.Duration("peer-rate", 200*time.Millisecond, "conversation set: request period of side A; side B fetches at this or twice it")
	markReplay := fs.String("mark-replay", "", "mark set: replay a mark-v1 observation JSONL without truth")
	rev := fs.String("rev", "unknown", "code revision recorded in every row")
	seed := fs.Int64("seed", 1, "base seed; every repeat derives its own from it")
	suiteName := fs.String("suite", "c25519", "primitive suite for every node and client: gost or c25519")
	nodes := fs.Int("nodes", 5, "paths set: nodes a chain of -hops is drawn from")
	rogue := fs.Int("rogue", 2, "paths set: how many of -nodes the adversary holds")
	samples := fs.Int("samples", 100000, "paths set: attempts to draw a chain")
	missing := fs.Int("missing", 1, "paths set: listed nodes the client lets an entry leave out of its mirror, as -missing of the client")
	leftOut := fs.Int("leftout", 0, "paths set: honest nodes a rogue entry leaves out of its mirror")
	withhold := fs.Int("withhold", 0, "paths set: rogue nodes that keep their descriptors from the honest nodes")
	train := fs.Int("train", 5, "cover set: training runs per level, run before the claim runs; at least 1")
	corridorS := fs.Float64("corridor", 0.2, "cover set: s of the AUC corridor rule, set before the series from the pilot")
	silentFlows := fs.Int("silent", 2, "silent set: flows that get no message, 1..flows-1 and at most 10000 partitions of -flows, drawn per run")
	coverPlanName := fs.String("cover-plan", "modes", "cover set: modes, add-1x against fixed-2x with the claim at fixed-2x, or clock, fixed-2x against both-2x with relays on their own clocks and the claim at both-2x; clock runs on lan only")
	claims := fs.Int("claims", 1, "cover set: equivalence claims of block 7 over its whole series, one per invocation of the set, the m of 1 - 0.05/m")
	base := fs.Float64("base", 0.001, "correlation sets: base rate of the precision in the summary, fixed before the series, in (0, 1)")
	nodePhase := fs.String("node-phase", "structural", "node sets: structural, train, pilot or primary; coordinates come from the registered matrix")
	nodePlan := fs.String("node-plan", "", "node sets: frozen plan path, required for train, pilot and primary")
	peer := fs.Bool("peer", false, "compromise structural only: validate its peer subset")
	containers := fs.Int("containers", 300, "vault set: one-volume and as many two-volume containers")
	resamples := fs.Int("resamples", 10000, "vault set: bootstrap resamples of every interval")
	perfParts := fs.String("perf-parts", "latency,chain,node", "perf set: parts to run out of setup, latency, chain, node, middle; node and middle need linux")
	perfKeymem := fs.String("perf-keymem", "all,nolock", "perf set: key memory levels, linux only")
	keymemTarget := fs.String("target", "cell", "keymem set: cell, the keys of a circuit, stretch, the password stretch of the vault, or e2e, the plaintext of a record and the fetch capability of a -peer client; stretch and e2e take two representations and need a build with GOEXPERIMENT=runtimesecret")
	perfCores := fs.String("perf-cores", "1,2,4", "perf set: node CPUs of the node and middle parts")
	perfCircuits := fs.String("perf-circuits", "1,2,4,8,16", "perf set: circuits per node CPU, the ladder of the node and middle parts")
	perfFlows := fs.String("perf-flows", "4,8,16,32,64", "perf set: flows, the ladder of the chain part")
	perfInflight := fs.Int("perf-inflight", 8, "perf set: messages a flow keeps without an echo, 1..64")
	perfWarmup := fs.Duration("perf-warmup", 2*time.Second, "perf set: start of the measured window after it opens")
	perfPlateau := fs.Float64("perf-plateau", 0.05, "perf set: tolerance of the plateau of the last ladder step")
	perfMargin := fs.Float64("perf-margin", 0.05, "perf set: margin of the mlock equivalence around 1")
	perfMaxForeign := fs.Float64("perf-max-foreign", 0.25, "perf set: foreign cores on the run's CPUs that make it noisy")
	perfMaxStall := fs.Duration("perf-max-stall", 100*time.Millisecond, "perf set: lost heartbeat time or late probe timers that make a chain or node run stalled")
	perfMaxStallLatency := fs.Duration("perf-max-stall-latency", 25*time.Millisecond, "perf set: the same limit for a latency run")
	perfSetupGap := fs.Duration("perf-setup-gap", 10*time.Millisecond, "perf set: pause of the setup part between the close of a circuit and the next one, 0..1s")
	perfQuiet := fs.Duration("perf-quiet", time.Second, "perf set: each of the two quiet windows around a run, where foreign work is measured")
	benchIn := fs.String("bench-in", "", "bench set: directory of call-<k>.txt files, one go test call each")
	benchPkgs := fs.String("bench-packages", defaultBenchPackages, "bench set: packages every call must hold, out of relay, wire, link, crypto/suite, crypto/gost, e2e")
	benchGrace := fs.Duration("bench-grace", 22*time.Minute, "bench set: time a node holds two onion keys per rotation")
	benchRotate := fs.Duration("bench-rotate", time.Hour, "bench set: onion key rotation period")
	hostLoad := fs.String("host-load", "", "main, rates, paced, cover, conversation, silent, events and trace sets: the hostload-v1 record of scripts/hostload.ps1, read after the last run")
	hostClock := fs.String("host-clock", "", "with -host-load: lo,hi, the bounds in seconds of the VM clock minus the host clock, from the probe of scripts/sweep.sh")
	loadMaxGuest := fs.Float64("load-max-guest", 0.25, "foreign cores in the guest's quiet windows that flag a run")
	loadMaxHost := fs.Float64("load-max-host", 4.0, "foreign cores of the host in any interval of the record over the run that flag it")
	loadGap := fs.Duration("load-gap", 3*time.Second, "an interval of the host record longer than this flags the run, above the record's period")
	loadQuiet := fs.Duration("load-quiet", time.Second, "each of the two quiet windows around a run where foreign work in the guest is measured; 0 leaves the guest unmeasured")
	loadWarm := fs.Duration("load-warm", 5*time.Second, "with -host-load: a pause before the first run, measured by nothing")
	loadWindow := fs.String("load-guest-window", "both", "both: the guest measure is the larger of the windows before and after a run, pre: the window before it")
	loadSubtract := fs.String("load-host-subtract", "vm", "vm: the host measure leaves out the VM process, vm+aux: its worker and compute service as well")
	orderName := fs.String("order", "variants", "main set: variants, every repeat of a variant before the next one, or shuffled, every variant once in each repeat in an order drawn from -seed")
	netList := fs.String("net", "lan", "network profiles, a comma list of lan, wan30 and wan100 run in turn within each repeat; main, rates and paced take several, cover and perf one; profiles other than lan act only inside scripts/netem.sh lab-up")
	arrivals := fs.Duration("arrivals", 0, "main, rates and paced sets: with a positive span, at most 1m, every client arrives at a random moment of it instead of after the one before, the opening and closing of every link go into the rows, and the attack on the openings is scored next to the one on cells; the method takes 10s")
	kemFlag := fs.String("link-kem", "none", "main, rates, paced, cover, conversation, silent and perf sets: the KEM of every link, none, the classical link of the recorded series, or mlkem1024, c25519 only; perf also takes none,mlkem1024, both in each repeat")
	traces := fs.Bool("traces", false, "main, rates and paced sets: write the frame times of every run to traces-<stamp>.jsonl.gz and its index trace-<stamp>.json; the other reports stay as they are")
	levelNames := fs.String("levels", "none,fixed-70ms,relay-70ms,both-70ms", "trace set: levels of the paced set, a comma list")
	firstRepeat := fs.Int("first-repeat", 0, "trace set: number of the first of the -repeats repeats, to go on after a stop")
	tracePilot := fs.Bool("trace-pilot", false, "trace set: mark the runs as a pilot, which may come from a tree that is no commit and enters a pilot plan alone")
	flowPhase := fs.String("flow-phase", "", "flow set: fit, export the runs to train and to choose on, test, export the runs recorded after the model was frozen, without their truth, or score, judge the scores of the attacker by the rules of the plan")
	flowPlanPath := fs.String("flow-plan", "", "flow set: the plan of the series, required by the fit phase; the others read the copy that one left, and another plan given here is refused")
	flowTraces := fs.String("flow-traces", "", "flow set: a comma list of traces-<stamp>.jsonl.gz")
	flowFirst := fs.String("flow-first", "", "flow set, fit phase of a second attempt: the report flow-<stamp>.json of the first one, or stopped when its recording never ended")
	flowWork := fs.String("flow-work", "", "flow set: a directory under artifacts, shared/ for the attacker and private/ for the truth")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.Copy(stderr, &parseOutput)
			return 0
		}
		if isNodeviewSet(*set) || nodeviewRequested(args) {
			fmt.Fprintln(stderr, "nodeview: invalid_flag")
		} else {
			_, _ = io.Copy(stderr, &parseOutput)
		}
		return 2
	}
	explicit := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if err := checkTraceFlags(*set, explicit, fs.NArg()); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	for name := range explicit {
		if strings.HasPrefix(name, "perf-") && *set != "perf" {
			fmt.Fprintf(stderr, "-%s requires -set perf\n", name)
			return 2
		}
		if strings.HasPrefix(name, "bench-") && *set != "bench" {
			fmt.Fprintf(stderr, "-%s requires -set bench\n", name)
			return 2
		}
		if strings.HasPrefix(name, "renew-") && *set != "renewal" {
			fmt.Fprintf(stderr, "-%s requires -set renewal\n", name)
			return 2
		}
		if name == "peer-rate" && *set != conversationTopology {
			fmt.Fprintln(stderr, "-peer-rate requires -set conversation")
			return 2
		}
		if name == "cover-plan" && *set != "cover" {
			fmt.Fprintln(stderr, "-cover-plan requires -set cover")
			return 2
		}
		if name == "order" && *set != "main" {
			fmt.Fprintln(stderr, "-order requires -set main")
			return 2
		}
		if name == "silent" && *set != "silent" {
			fmt.Fprintln(stderr, "-silent requires -set silent")
			return 2
		}
		if *set == "silent" && slices.Contains([]string{"train", "corridor", "claims"}, name) {
			fmt.Fprintf(stderr, "-%s does not apply to the silent set: it trains nothing and claims no equivalence\n", name)
			return 2
		}
	}
	if isNodeviewSet(*set) {
		return nodeviewCommand(nodeviewFlags{set: *set, phase: *nodePhase, plan: *nodePlan, peer: *peer, suite: *suiteName, seed: *seed, revision: *rev, out: *out, explicit: explicit, positional: fs.NArg()}, stdout, stderr)
	}
	if explicit["node-phase"] || explicit["node-plan"] || explicit["peer"] {
		fmt.Fprintln(stderr, "nodeview: invalid_set")
		return 2
	}
	if explicit["net"] && !slices.Contains(netSets, *set) {
		fmt.Fprintln(stderr, "-net requires -set main, rates, paced, cover or perf")
		return 2
	}
	if explicit["link-kem"] && !slices.Contains(kemSets, *set) {
		fmt.Fprintln(stderr, "-link-kem requires -set main, rates, paced, cover, conversation, silent or perf")
		return 2
	}
	if explicit["arrivals"] && !slices.Contains(arrivalSets, *set) {
		fmt.Fprintln(stderr, "-arrivals requires -set main, rates or paced")
		return 2
	}
	if *arrivals < 0 || *arrivals > lab.MaxArrivals {
		fmt.Fprintf(stderr, "-arrivals %v outside 0..%v\n", *arrivals, lab.MaxArrivals)
		return 2
	}
	kems, err := linkKEMs(*set, *kemFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	lf := loadFlags{hostPath: *hostLoad, clock: *hostClock, maxGuest: *loadMaxGuest, maxHost: *loadMaxHost, gap: *loadGap,
		quiet: *loadQuiet, warm: *loadWarm, window: *loadWindow, subtract: *loadSubtract}
	lo, hi, clock, err := lf.check(*set, explicit)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	var ld *loadCtx
	if slices.Contains(loadSets, *set) {
		ld = newLoadCtx(lf, lo, hi, clock, stdout)
	}
	profiles, err := lab.ParseProfiles(*netList)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if len(profiles) > 1 && (*set == "cover" || *set == "perf") {
		fmt.Fprintf(stderr, "-net: the %s set runs under one profile\n", *set)
		return 2
	}
	nc := netCtx{profile: profiles[0], explicit: explicit["net"]}
	if *orderName != "variants" && *orderName != "shuffled" {
		fmt.Fprintf(stderr, "-order %q: variants or shuffled\n", *orderName)
		return 2
	}
	plan, ok := coverPlanNamed(*coverPlanName)
	if !ok {
		fmt.Fprintf(stderr, "-cover-plan %q: modes or clock\n", *coverPlanName)
		return 2
	}
	// under a profile a round longer than the slot leaves r_next no sign of
	// its own cell, and the claim of both-2x would say nothing
	if plan.name == "clock" && nc.profile.Name != "lan" {
		fmt.Fprintln(stderr, "-cover-plan clock runs on lan only")
		return 2
	}
	if *set == "keymem" {
		explicit := make(map[string]bool)
		fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
		return keymemCommand(keymemFlags{suite: *suiteName, repeats: *repeats, seed: *seed, revision: *rev, out: *out, target: *keymemTarget, explicit: explicit, positional: fs.NArg()}, stdout, stderr)
	}
	if *set == "mark" {
		explicit := make(map[string]bool)
		fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
		return markCommand(markFlags{flows: *flows, hops: *hops, duration: *duration, send: *send, repeats: *repeats, seed: *seed, suite: *suiteName, revision: *rev, out: *out, replay: *markReplay, explicit: explicit}, stdout, stderr)
	}
	if *set == "vault" {
		return vaultCommand(vaultFlags{suite: *suiteName, seed: *seed, containers: *containers, resamples: *resamples, revision: *rev, out: *out, explicit: explicit, positional: fs.NArg()}, stdout, stderr)
	}
	if *set == "perf" {
		f := perfFlags{explicit: explicit, positional: fs.NArg(), parts: *perfParts, keymem: *perfKeymem, cores: *perfCores,
			circuits: *perfCircuits, ladder: *perfFlows, inflight: *perfInflight, warmup: *perfWarmup, duration: *duration,
			flows: *flows, send: *send, plateau: *perfPlateau, margin: *perfMargin, maxForeign: *perfMaxForeign,
			maxStall: *perfMaxStall, maxStallLatency: *perfMaxStallLatency, quiet: *perfQuiet, setupGap: *perfSetupGap,
			claims: *claims, repeats: *repeats, seed: *seed, rev: *rev, out: *out, net: nc, kems: kems}
		// the perf set has defaults of its own for the flags it shares
		if !explicit["duration"] {
			f.duration = 10 * time.Second
		}
		if !explicit["flows"] {
			f.flows = 4
		}
		if !explicit["send"] {
			f.send = 20 * time.Millisecond
		}
		if code, err := probeKEM(jcrypto.SuiteC25519, kems); err != nil {
			fmt.Fprintf(stderr, "perf: %v\n", err)
			return code
		}
		return perfCommand(f, stdout, stderr)
	}
	if *set == "bench" {
		return benchCommand(benchFlags{explicit: explicit, positional: fs.NArg(), in: *benchIn, packages: *benchPkgs, grace: *benchGrace, rotate: *benchRotate, rev: *rev, out: *out}, stdout, stderr)
	}
	if *markReplay != "" {
		fmt.Fprintln(stderr, "-mark-replay requires -set mark")
		return 2
	}
	if explicit["containers"] || explicit["resamples"] {
		fmt.Fprintln(stderr, "-containers and -resamples require -set vault")
		return 2
	}

	if *set == "paths" {
		if *rev == "unknown" {
			fmt.Fprintln(stderr, "warning: no -rev given, rows cannot be traced to a revision")
		}
		res, err := samplePaths(pathsConfig{
			nodes: *nodes, hops: *hops, rogue: *rogue,
			missing: *missing, leftOut: *leftOut, withheld: *withhold,
			samples: *samples, seed: *seed,
		})
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		res.Rev = *rev
		printPaths(stdout, res)
		if err := write(stdout, *out, pathsReportName(res, time.Now()), []pathsResult{res}); err != nil {
			fmt.Fprintf(stderr, "report: %v\n", err)
			return 1
		}
		return 0
	}

	if *set == "deny" {
		return deny(scenarioSteps, *suiteName, *rev, *out, stdout, stderr)
	}

	if *set == flowSet {
		return flowCommand(flowFlags{phase: *flowPhase, plan: *flowPlanPath, traces: *flowTraces, first: *flowFirst, work: *flowWork, rev: *rev, out: *out, revGiven: explicit["rev"], outTo: explicit["out"]}, stdout, stderr)
	}
	if *set == traceSet {
		f := traceFlags{levels: *levelNames, flows: *flows, hops: *hops, repeats: *repeats, first: *firstRepeat,
			duration: *duration, send: *send, seed: *seed, pilot: *tracePilot, rev: *rev, out: *out, load: ld}
		if !explicit["flows"] {
			f.flows = traceFlows
		}
		if !explicit["duration"] {
			f.duration = traceDuration
		}
		return traceCommand(f, stdout, stderr)
	}

	if *set == "renewal" {
		return renewalCommand(renewalFlags{explicit: explicit, positional: fs.NArg(), suite: *suiteName, rev: *rev, out: *out, copies: *repeats, seed: *seed,
			every: *renewEvery, period: *renewPeriod, delay: *renewDelay, messageEvery: *renewMessages, window: *renewWindow}, stdout, stderr)
	}

	if *set == "silent" && !explicit["flows"] {
		*flows = 10
	}
	if *flows < 2 || *hops < 2 {
		fmt.Fprintln(stderr, "need at least 2 flows and 2 hops: the attack pairs flows seen before and after a relay")
		return 2
	}
	if *rev == "unknown" {
		fmt.Fprintln(stderr, "warning: no -rev given, rows cannot be traced to a revision")
	}

	chosen, err := suite.Parse(*suiteName)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if code, err := probeKEM(chosen, kems); err != nil {
		fmt.Fprintln(stderr, err)
		return code
	}
	if *set == "cover" {
		return cover(coverFlags{
			flows: *flows, hops: *hops, duration: *duration, send: *send,
			train: *train, repeats: *repeats, corridor: *corridorS, claims: *claims,
			seed: *seed, suite: chosen, kem: kems[0], rev: *rev, out: *out, net: nc, load: ld, plan: plan,
		}, stdout, stderr)
	}
	if *set == "silent" {
		return silent(silentFlags{
			flows: *flows, hops: *hops, silent: *silentFlows, duration: *duration, send: *send,
			repeats: *repeats, seed: *seed, suite: chosen, kem: kems[0], rev: *rev, out: *out, load: ld,
		}, stdout, stderr)
	}
	if *set == "events" {
		return eventsSet(eventsFlags{explicit: explicit, flows: *flows, hops: *hops, repeats: *repeats, seed: *seed, suite: chosen, rev: *rev, out: *out, load: ld}, stdout, stderr)
	}
	// outside it PrecisionAtBaseRate is NaN, and the field would be null
	// without a word
	if !(*base > 0 && *base < 1) {
		fmt.Fprintf(stderr, "-base %v must lie in (0, 1)\n", *base)
		return 2
	}
	// variantSet hands out main for a name it does not know
	if *set == conversationTopology {
		return runConversation(conversationFlags{
			explicit: explicit, flows: *flows, hops: *hops, repeats: *repeats, claims: *claims,
			duration: *duration, send: *send, peerRate: *peerRate, bins: *binList,
			corridor: *corridorS, base: *base, seed: *seed, suite: chosen, kem: kems[0], rev: *rev, out: *out, load: ld,
		}, stdout, stderr)
	}
	bins, err := parseBins(*binList)
	if err != nil {
		fmt.Fprintf(stderr, "bins: %v\n", err)
		return 2
	}

	if code := netPreflight(profiles, nc.explicit, stderr); code != 0 {
		return code
	}
	if err := ld.start(); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	stamp := time.Now().UTC().Format("20060102-150405")
	details := make([]detail, 0)
	variants := variantSet(*set)
	results := make([]result, 0, len(variants)*(*repeats)*len(bins)*len(profiles))
	fmt.Fprintf(stdout, "%-11s %6s %6s %11s %8s %24s %7s %6s %7s %9s %9s\n",
		"traffic", "bin", "cells", "multiplier", "relay-x", "auc [95% ci]", "tpr@1%", "top1", "drops", "p50", "p95")

	var tw *traceWriter
	var tracesFailed error
	if *traces {
		if tw, err = newTraceWriter(*out, stamp); err != nil {
			fmt.Fprintf(stderr, "traces: %v\n", err)
			return 1
		}
	}
	kernel := kernelRelease()
	order := 0
	for _, sl := range runOrder(*seed, len(variants), *repeats, *orderName == "shuffled") {
		v, r := variants[sl.variant], sl.repeat
		for _, pi := range netOrder(*seed, r, sl.variant, len(profiles)) {
			p := netCtx{profile: profiles[pi], explicit: nc.explicit}
			cfg := v.cfg
			cfg.Hops = *hops
			cfg.Flows = *flows
			cfg.Duration = *duration
			cfg.SendEvery = *send
			cfg.Seed = lab.Derive(*seed, uint64(r))
			cfg.Suite, cfg.LinkKEM = chosen, kems[0]
			cfg.Arrivals = *arrivals

			before := loadavg()
			lr := ld.before(v.label)
			run, nr, err := p.run(cfg)
			if err != nil {
				fmt.Fprintf(stderr, "run failed: %v\n", err)
				return 1
			}
			ld.after(lr)
			after := loadavg()
			// the series outlives its traces: its rows are in memory alone
			if tw != nil && tracesFailed == nil {
				row := traceRowOf(cfg, run, nr, p.profile.Name)
				row.Traffic, row.Repeat, row.BaseSeed, row.Rev, row.OrderIndex = v.label, r, *seed, *rev, order
				if tracesFailed = tw.add(row, lr); tracesFailed != nil {
					fmt.Fprintf(stderr, "traces: %v; the runs from %d on go without them\n", tracesFailed, order)
				}
			}
			static := staticOf(p.profile, cfg.Hops)
			if nr.NetSetupFailed {
				fmt.Fprintf(stderr, "%s: a flow could not be set up under %s, the run is counted as broken\n", v.label, p.profile.Name)
				for _, bin := range bins {
					res := setupFailedResult(cfg, v.label, bin)
					res.Repeat, res.BaseSeed, res.Rev = r, *seed, *rev
					res.GOOS, res.NumCPU, res.GOMAXPROCS = runtime.GOOS, runtime.NumCPU(), runtime.GOMAXPROCS(0)
					res.LoadBefore, res.LoadAfter, res.Kernel, res.OrderIndex = before, after, kernel, order
					res.netStatic, res.netRun, res.lrun = static, nr, lr
					results = append(results, res)
					fmt.Fprintf(stdout, "%-11s %6s  flow setup failed%s\n", res.Traffic, res.Bin, netNote(nc.explicit, p.profile.Name))
				}
				order++
				continue
			}
			if run.Sent == 0 {
				fmt.Fprintf(stderr, "%s: no message was sent, nothing to score\n", v.label)
				return 1
			}
			closed := 0
			for _, c := range run.Closures {
				if c.Closed {
					closed++
				}
			}
			if run.RelayBroken > 0 || run.BrokenFlows > 0 || closed > 0 {
				fmt.Fprintf(stderr, "%s: relays closed %d circuits, clients %d, and %d flows saw their circuit close during the run\n",
					v.label, run.RelayBroken, run.BrokenFlows, closed)
			}
			if nr.NetMismatch {
				fmt.Fprintf(stderr, "%s: the profile %s did not act on the run (%s), it is left out\n", v.label, p.profile.Name, nr.NetMismatchReason)
			}
			timing := timingOf(run)
			for _, bin := range bins {
				res, d := analyse(run, v.label, bin)
				res.timingRow = timing
				res.Repeat, res.BaseSeed, res.Rev = r, *seed, *rev
				res.GOOS, res.NumCPU, res.GOMAXPROCS = runtime.GOOS, runtime.NumCPU(), runtime.GOMAXPROCS(0)
				res.LoadBefore, res.LoadAfter, res.Kernel, res.OrderIndex = before, after, kernel, order
				res.netStatic, res.netRun, res.lrun = static, nr, lr
				d.netStatic, d.netRun = static, nr
				results = append(results, res)
				if r == 0 {
					details = append(details, d)
				}
				fmt.Fprintf(stdout, "%-11s %6s %6d %11.2f %8.2f     %.3f [%.3f, %.3f] %7.3f %6.3f %7.3f %9s %9s%s\n",
					res.Traffic, res.Bin, res.Cells, res.Multiplier, res.RelayMultiplier,
					res.AUC, res.AUCLow, res.AUCHigh, res.TPR, res.TopOne,
					res.DropRate, res.P50, res.P95, connectionsNote(res)+netNote(nc.explicit, p.profile.Name))
			}
			order++
		}
	}

	ld.finish()
	for i := range results {
		results[i].loadMark = results[i].lrun.mark
	}
	// a report that has no room is no reason to lose the smaller ones after it
	lost := false
	save := func(what, kind string, v any) {
		if err := tw.report(stdout, *out, kind+"-"+*set+"-"+stamp, v); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", what, err)
			lost = true
		}
	}
	save("detail", "detail", details)
	save("report", "correlation", results)
	lines := inSetOrder(results, variants)
	sum := summarise(lines, *base)
	if setup := ld.setup(); setup != nil {
		setup.Outcome = mainOutcome(lines)
		for i := range sum {
			sum[i].Load = setup
		}
	}
	printSummary(stdout, sum, nc.explicit)
	save("summary", "summary", sum)
	if len(profiles) > 1 {
		save("compare", "compare", compare(lines))
	}
	if tw != nil && !tw.finished(stdout, stderr, ld) {
		lost = true
	}
	if tracesFailed != nil || lost {
		return 1
	}
	return 0
}

// runs of one configuration at one window, reduced to the median and the range
// across repeats; the rows stay in the report for anything finer. A run where a
// circuit closed stopped a flow early and scored shorter traces, and one where a
// node limit acted lost something to that limit; they are counted in BrokenRuns
// and LimitedRuns and left out of every median, range and count below
type summary struct {
	Topology string `json:"topology"`
	Suite    string `json:"suite"`
	LinkKEM  string `json:"link_kem"`
	// lines of different profiles or of the bare loopback and the holder never
	// share a median
	NetNetns   string  `json:"net_netns"`
	NetProfile string  `json:"net_profile"`
	NetDelay   string  `json:"net_delay"`
	NetJitter  string  `json:"net_jitter"`
	NetLoss    float64 `json:"net_loss"`
	Traffic    string  `json:"traffic"`
	Bin        string  `json:"bin"`
	Runs       int     `json:"runs"`
	BrokenRuns int     `json:"broken_runs"`
	// runs where a relay deadline, lifetime or admission limit acted: what they
	// lost was lost to a node limit, not to the configuration under test. A run
	// can be both broken and limited
	LimitedRuns int `json:"limited_runs"`
	// a profile that did not act on the run, and setups it failed, which also
	// count as broken
	NetMismatchRuns    int `json:"net_mismatch_runs"`
	NetSetupFailedRuns int `json:"net_setup_failed_runs"`
	// neither broken nor limited nor off its profile: the runs every figure
	// below rests on
	CleanRuns int `json:"clean_runs"`
	// null when no run of the line is clean: a zero would read as a result
	AUC            *float64 `json:"auc_median"`
	AUCMin         *float64 `json:"auc_min"`
	AUCMax         *float64 `json:"auc_max"`
	TopOne         *float64 `json:"top1_median"`
	Multiplier     *float64 `json:"bandwidth_multiplier_median"`
	RelayMult      *float64 `json:"relay_link_multiplier_median"`
	DegenerateRuns *int     `json:"ci_degenerate_runs"`
	// null also when the clean runs have no latency sample
	LatencyP50Ms *float64 `json:"latency_p50_ms_median"`
	// retransmitted over sent segments, over the clean runs that sent any
	TCPRetransRatio *float64 `json:"tcp_retrans_ratio_median"`
	AUCZeroOffset   *float64 `json:"auc_zero_offset_median"`
	AUCNodeOffset   *float64 `json:"auc_node_offset_median"`
	timingSummary
	arrivalSummary

	TrueRank        *float64     `json:"true_rank_median"`
	RankAnonymity   anonymityOut `json:"rank_anonymity"`
	RankCorrected   anonymityOut `json:"rank_anonymity_corrected"`
	PooledTPR       *float64     `json:"pooled_tpr_at_fpr_0.01"`
	PooledNegatives *int         `json:"pooled_negatives"`
	PrecisionAtF    *float64     `json:"precision_at_1_over_f"`
	BaseRate        float64      `json:"base_rate"`
	PrecisionAtBase *float64     `json:"precision_at_base_rate"`

	// over the clean runs; unflagged is the line without the flagged runs
	Load              *loadSetup `json:"load"`
	LoadFlaggedRuns   int        `json:"load_flagged_runs"`
	LoadUncheckedRuns int        `json:"load_unchecked_runs"`
	LoadNativeRuns    int        `json:"load_native_runs"`
	Unflagged         *summary   `json:"unflagged,omitempty"`
	LoadNote          string     `json:"load_note"`
}

type anonymityOut struct {
	Entropy *float64 `json:"entropy_bits"`
	Degree  *float64 `json:"degree"`
	Size    *float64 `json:"size"`
}

func optAnonymity(a metrics.Anonymity) anonymityOut {
	return anonymityOut{Entropy: opt(a.Entropy), Degree: opt(a.Degree), Size: opt(a.Size)}
}

// a closure counted by a relay or a client, or a flow whose circuit closed
// before the run was read, makes the run broken
func broken(r result) bool {
	return r.NetSetupFailed || r.RelayBrokenCircuits > 0 || r.BrokenFlows > 0 || slices.Contains(r.FlowClosed, true)
}

func limited(r result) bool {
	return r.RelayTimedOut > 0 || r.RelayExpired > 0 || r.RelayRefused > 0
}

type summaryKey struct{ netns, profile, kem, traffic, bin string }

func keyOf(r result) summaryKey {
	return summaryKey{r.NetNetns, r.NetProfile, kemOf(r.LinkKEM), r.Traffic, r.Bin}
}

func (s summary) key() summaryKey {
	return summaryKey{s.NetNetns, s.NetProfile, s.LinkKEM, s.Traffic, s.Bin}
}

// the link KEM of a row; reports from before the field ran the classical link
func kemOf(s string) string {
	if s == "" {
		return link.KEMNone.String()
	}
	return s
}

func clean(r result) bool { return !broken(r) && !limited(r) && !r.NetMismatch }

// every line twice: over all rows, and over the rows without a load flag
func summarise(rows []result, base float64) []summary {
	out := summariseLines(rows, base)
	var kept []result
	for _, r := range rows {
		if !r.LoadFlagged {
			kept = append(kept, r)
		}
	}
	unflagged := map[summaryKey]summary{}
	for _, s := range summariseLines(kept, base) {
		unflagged[s.key()] = s
	}
	for i := range out {
		s := &out[i]
		k := s.key()
		for _, r := range rows {
			if keyOf(r) != k || !clean(r) {
				continue
			}
			if r.LoadFlagged {
				s.LoadFlaggedRuns++
			}
			if !r.LoadChecked {
				s.LoadUncheckedRuns++
			}
			if r.LoadHostStatus == "native" {
				s.LoadNativeRuns++
			}
		}
		u, ok := unflagged[k]
		if !ok {
			u = summary{Topology: s.Topology, Suite: s.Suite, LinkKEM: s.LinkKEM, arrivalSummary: arrivalSummary{Arrivals: s.Arrivals}, NetNetns: s.NetNetns, NetProfile: s.NetProfile, NetDelay: s.NetDelay,
				NetJitter: s.NetJitter, NetLoss: s.NetLoss, Traffic: s.Traffic, Bin: s.Bin, BaseRate: base}
		}
		s.Unflagged = &u
		s.LoadNote = metrics.LoadNote(s.LoadFlaggedRuns, s.CleanRuns, u.CleanRuns, "", "")
	}
	return out
}

// G and H_peak against the AUC and the median latency of the clean rows,
// pooled over the lines
func mainOutcome(rows []result) []loadOutcome {
	var order []summaryKey
	byLine := map[summaryKey]*[2]loadPairs{}
	for _, r := range rows {
		if !clean(r) {
			continue
		}
		k := keyOf(r)
		p, ok := byLine[k]
		if !ok {
			p = &[2]loadPairs{}
			byLine[k] = p
			order = append(order, k)
		}
		p[0].add(r.loadMark, r.AUC)
		p50 := math.NaN()
		if d, err := time.ParseDuration(r.P50); err == nil {
			p50 = float64(d) / float64(time.Millisecond)
		}
		p[1].add(r.loadMark, p50)
	}
	var auc, p50 []loadPairs
	for _, k := range order {
		auc, p50 = append(auc, byLine[k][0]), append(p50, byLine[k][1])
	}
	a, l := loadOutcomes("auc", auc), loadOutcomes("latency_p50", p50)
	return []loadOutcome{a[0], l[0], a[1], l[1]}
}

func summariseLines(rows []result, base float64) []summary {
	type key = summaryKey
	order := []key{}
	groups := map[key][]result{}
	for _, r := range rows {
		k := keyOf(r)
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], r)
	}
	out := make([]summary, 0, len(order))
	for _, k := range order {
		g := groups[k]
		s := summary{Topology: g[0].Topology, Suite: g[0].Suite, LinkKEM: k.kem, NetNetns: k.netns, NetProfile: k.profile, NetDelay: g[0].NetDelay,
			NetJitter: g[0].NetJitter, NetLoss: g[0].NetLoss, Traffic: k.traffic, Bin: k.bin, Runs: len(g), arrivalSummary: arrivalSummary{Arrivals: g[0].Arrivals}}
		var auc, top, mult, relay, p50, ranks, retrans, zero, node, conns, both []float64
		var timing []timingRow
		var counts []float64
		countsDefined := true
		var pooled []metrics.Score
		degenerate := 0
		for _, r := range g {
			b, l := broken(r), limited(r)
			if b {
				s.BrokenRuns++
			}
			if l {
				s.LimitedRuns++
			}
			if r.NetMismatch {
				s.NetMismatchRuns++
			}
			if r.NetSetupFailed {
				s.NetSetupFailedRuns++
			}
			if b || l || r.NetMismatch {
				continue
			}
			s.CleanRuns++
			auc = append(auc, r.AUC)
			top = append(top, r.TopOne)
			mult = append(mult, r.Multiplier)
			relay = append(relay, r.RelayMultiplier)
			if d, err := time.ParseDuration(r.P50); err == nil {
				p50 = append(p50, float64(d)/float64(time.Millisecond))
			}
			if r.CIDegenerate {
				degenerate++
			}
			if r.TCPOutSegs != nil && r.TCPRetransSegs != nil && *r.TCPOutSegs > 0 {
				retrans = append(retrans, float64(*r.TCPRetransSegs)/float64(*r.TCPOutSegs))
			}
			if r.AUCZeroOffset != nil {
				zero = append(zero, *r.AUCZeroOffset)
			}
			if r.AUCNodeOffset != nil {
				node = append(node, *r.AUCNodeOffset)
			}
			timing = append(timing, r.timingRow)
			if r.Connections != nil {
				conns = append(conns, r.Connections.AUC)
			}
			if r.Both != nil {
				both = append(both, r.Both.AUC)
			}
			if r.TrueRank != nil {
				ranks = append(ranks, *r.TrueRank)
			}
			switch {
			case r.RankCounts == nil || counts != nil && len(r.RankCounts) != len(counts):
				countsDefined = false
			case counts == nil:
				counts = slices.Clone(r.RankCounts)
			default:
				for i, c := range r.RankCounts {
					counts[i] += c
				}
			}
			pooled = append(pooled, r.scores...)
		}
		if len(auc) > 0 {
			s.AUC, s.AUCMin, s.AUCMax = opt(metrics.Median(auc)), opt(slices.Min(auc)), opt(slices.Max(auc))
			s.TopOne, s.Multiplier, s.RelayMult = opt(metrics.Median(top)), opt(metrics.Median(mult)), opt(metrics.Median(relay))
			s.DegenerateRuns = &degenerate
		}
		if len(p50) > 0 {
			s.LatencyP50Ms = opt(metrics.Median(p50))
		}
		if len(retrans) > 0 {
			s.TCPRetransRatio = opt(metrics.Median(retrans))
		}
		if len(zero) > 0 {
			s.AUCZeroOffset = opt(metrics.Median(zero))
		}
		if len(node) > 0 {
			s.AUCNodeOffset = opt(metrics.Median(node))
		}
		s.timingSummary = timingMedians(timing)
		s.Connections, s.Both = spreadOf(conns), spreadOf(both)
		s.TrueRank = opt(metrics.Median(ranks))
		// H is pooled over runs and not taken over one run (EXPERIMENT)
		if !countsDefined || s.CleanRuns < 2 {
			counts = nil
		}
		plugIn, corrected := metrics.RankAnonymity(counts)
		s.RankAnonymity, s.RankCorrected = optAnonymity(plugIn), optAnonymity(corrected)
		tpr := metrics.TPRAtFPR(pooled, 0.01)
		s.PooledTPR = opt(tpr)
		if len(pooled) > 0 {
			negatives := 0
			for _, sc := range pooled {
				if !sc.True {
					negatives++
				}
			}
			s.PooledNegatives = &negatives
		}
		s.PrecisionAtF = opt(metrics.PrecisionAtBaseRate(tpr, 0.01, 1/float64(g[0].Flows)))
		s.BaseRate = base
		s.PrecisionAtBase = opt(metrics.PrecisionAtBaseRate(tpr, 0.01, base))
		out = append(out, s)
	}
	return out
}

// encoding/json refuses NaN and +-Inf: one such field loses the whole report
func opt(v float64) *float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return nil
	}
	return &v
}

func printSummary(w io.Writer, sum []summary, explicit bool) {
	var load *loadSetup
	if len(sum) > 0 {
		fmt.Fprintf(w, "\nsuite %s%s", sum[0].Suite, kemTag(sum[0].LinkKEM))
		load = sum[0].Load
		if load != nil {
			fmt.Fprintf(w, "\n%s", loadLine(load))
		}
	}
	fmt.Fprintf(w, "\n%-11s %6s %4s %4s %4s %5s %20s %6s %8s %8s %10s %4s %4s %4s %s\n",
		"traffic", "bin", "runs", "brk", "lim", "clean", "auc median [min,max]", "top1", "mult", "relay-x", "p50 ms", "deg", "flg", "unc", "auc unflagged [min,max]")
	for _, s := range sum {
		if s.CleanRuns == 0 {
			fmt.Fprintf(w, "%-11s %6s %4d %4d %4d %5d  no clean run, nothing to summarise%s\n", s.Traffic, s.Bin, s.Runs, s.BrokenRuns, s.LimitedRuns, s.CleanRuns, kemTag(s.LinkKEM)+netSummaryNote(explicit, s))
			continue
		}
		p50 := "-"
		if s.LatencyP50Ms != nil {
			p50 = milliseconds(*s.LatencyP50Ms)
		}
		note := ""
		if s.CleanRuns == 1 {
			note = "  one clean run: its values, not a median"
		}
		if s.AUCNodeOffset != nil {
			note += fmt.Sprintf("  node-offset auc %.3f", *s.AUCNodeOffset)
		}
		if s.AUCLag != nil {
			note += fmt.Sprintf("  lag auc %.3f", *s.AUCLag)
		}
		if s.Connections != nil && s.Both != nil {
			note += fmt.Sprintf("  connections auc %.3f, with cells %.3f", s.Connections.Median, s.Both.Median)
		}
		note += kemTag(s.LinkKEM) + netSummaryNote(explicit, s) + loadNoteSuffix(s.LoadNote)
		fmt.Fprintf(w, "%-11s %6s %4d %4d %4d %5d %6.3f [%.3f, %.3f] %6.3f %8.2f %8.2f %10s %4d %4d %4d %s%s\n",
			s.Traffic, s.Bin, s.Runs, s.BrokenRuns, s.LimitedRuns, s.CleanRuns, *s.AUC, *s.AUCMin, *s.AUCMax, *s.TopOne, *s.Multiplier, *s.RelayMult, p50, *s.DegenerateRuns,
			s.LoadFlaggedRuns, s.LoadUncheckedRuns, unflaggedAUC(s.Unflagged), note)
	}
	fmt.Fprintln(w, "brk: runs where a circuit closed; lim: runs where a relay deadline, lifetime or admission limit acted")
	fmt.Fprintln(w, "both are left out of the medians, ranges and deg, which rest on the clean runs")
	if explicit {
		fmt.Fprintln(w, "off: runs the profile did not act on, set up: runs whose flows the profile kept from being set up, counted in brk; both are left out as well")
	}
	printLoadFooter(w, load, "auc unflagged")
}

func unflaggedAUC(u *summary) string {
	if u == nil || u.CleanRuns == 0 || u.AUC == nil {
		return "     -  every clean run flagged"
	}
	return fmt.Sprintf("%6.3f [%.3f, %.3f]", *u.AUC, *u.AUCMin, *u.AUCMax)
}

// the report keeps latency to the microsecond, and the median of an even
// number of runs can fall half way between two microseconds
func milliseconds(v float64) string {
	halves := math.Round(v * 2000)
	if math.Mod(halves, 2) != 0 {
		return strconv.FormatFloat(halves/2000, 'f', 4, 64)
	}
	return strconv.FormatFloat(halves/2000, 'f', 3, 64)
}

// the first three fields of /proc/loadavg; empty where there is no such file
func loadavg() string {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return ""
	}
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return ""
	}
	return strings.Join(f[:3], " ")
}

func parseBins(list string) ([]time.Duration, error) {
	var bins []time.Duration
	for _, f := range strings.Split(list, ",") {
		d, err := time.ParseDuration(strings.TrimSpace(f))
		if err != nil {
			return nil, err
		}
		if d <= 0 {
			return nil, fmt.Errorf("window %v must be positive", d)
		}
		bins = append(bins, d)
	}
	return bins, nil
}

func analyse(run *lab.Run, traffic string, bin time.Duration) (result, detail) {
	cfg := run.Config
	window := cfg.Duration
	// the attack knows the mean delay of the paths: each window opens that much
	// after the client's, or a constant shift of tens of bins would pass for a
	// defence
	exitAt, exitBackAt, entryBackAt := cfg.Net.Offsets(cfg.Hops)
	entryEvents := sinceOrigin(run.Entry, run.Origin)
	exitEvents := sinceOrigin(run.Exit, run.Origin+exitAt)

	entry := make([][]float64, len(entryEvents))
	for i, e := range entryEvents {
		entry[i] = metrics.Bin(e, window, bin)
	}
	exit := make([][]float64, len(exitEvents))
	for i, e := range exitEvents {
		exit[i] = metrics.Bin(e, window, bin)
	}

	// the observer never sees the pairing; it only scores the attack
	truth := make(map[int]int, len(entry))
	for i := range entry {
		truth[i] = i
	}

	scores := metrics.ScorePairs(entry, exit, truth)
	ci := metrics.BootstrapAUC(scores, len(entry), 10000, 7)

	matrix := make([][]float64, len(entry))
	for i := range matrix {
		matrix[i] = make([]float64, len(exit))
	}
	for _, sc := range scores {
		matrix[sc.Entry][sc.Exit] = sc.Value
	}

	cells := metrics.CellsWithin(entryEvents, window)
	cost := func(traces []*lab.Trace, offset time.Duration) float64 {
		return metrics.Multiplier(metrics.CellsWithin(sinceOrigin(traces, run.Origin+offset), window), run.Sent)
	}

	res := result{
		Topology:    echoTopology,
		Traffic:     traffic,
		Bin:         bin.String(),
		Seed:        cfg.Seed,
		Suite:       cfg.Suite.String(),
		LinkKEM:     cfg.KEM().String(),
		Mode:        modeName(cfg.Mode),
		Rate:        cfg.Rate.String(),
		CoverEvery:  cfg.CoverEvery.String(),
		RelayPeriod: cfg.RelayPeriod.String(),
		RelayDelay:  cfg.RelayDelay.String(),
		Jitter:      cfg.Jitter.String(),
		Send:        cfg.SendEvery.String(),
		Payload:     cfg.Payload,
		Duration:    cfg.Duration.String(),
		Flows:       cfg.Flows,
		Hops:        cfg.Hops,

		Cells:               cells,
		Messages:            run.Sent,
		Multiplier:          metrics.Multiplier(cells, run.Sent),
		EntryBackMultiplier: cost(run.EntryBack, entryBackAt),
		RelayMultiplier:     cost(run.Exit, exitAt),
		RelayBackMultiplier: cost(run.ExitBack, exitBackAt),

		AUC:      ci.Point,
		AUCLow:   ci.Low,
		AUCHigh:  ci.High,
		CIMethod: ci.Method + "-10000",
		TPR:      metrics.TPRAtFPR(scores, 0.01),
		TopOne:   metrics.TopOneAccuracy(scores, len(entry)),

		UndefinedPairs: metrics.UndefinedPairs(scores),
		CIDegenerate:   ci.Low == ci.High,

		DropRate:            float64(run.Dropped) / float64(run.Sent),
		RelayDroppedCells:   run.RelayDropped,
		RelayDelayedCells:   run.RelayDelayed,
		RelayDelayHeldCells: run.RelayDelayHeld,
		RelayTimedOut:       run.RelayTimedOut,
		RelayExpired:        run.RelayExpired,
		RelayRefused:        run.RelayRefused,
		LatencySamples:      len(run.Latency),
		Unanswered:          run.Unanswered,
		P50:                 percentile(run.Latency, 0.5),
		P95:                 percentile(run.Latency, 0.95),
		P99:                 percentile(run.Latency, 0.99),

		RelayBrokenCircuits: run.RelayBroken,
		BrokenFlows:         run.BrokenFlows,
		FlowClosed:          make([]bool, len(run.Closures)),
		FlowClosedAfter:     make([]string, len(run.Closures)),

		TrueRank:   opt(metrics.TrueRank(scores)),
		RankCounts: metrics.RankCounts(scores),
		scores:     scores,
	}
	for i, c := range run.Closures {
		if !c.Closed {
			continue
		}
		res.FlowClosed[i] = true
		// a circuit can close while the others are still being built
		res.FlowClosedAfter[i] = max(c.At-run.Origin, 0).Round(time.Millisecond).String()
	}
	if exitAt > 0 {
		res.AUCZeroOffset = opt(zeroOffsetAUC(run, entry, bin))
	}
	// without padding a delayed exit trace is shifted by several windows, which
	// the main AUC would count as protection; this one is what claims on the
	// node measures rest on
	if node := lab.NodeOffset(cfg); node > 0 {
		res.AUCNodeOffset = opt(shiftedAUC(run, entry, bin, exitAt+node))
	}
	if run.Links != nil {
		res.addConnections(run, scores, truth)
	}
	return res, detail{Topology: echoTopology, Traffic: traffic, Bin: bin.String(), Entry: entry, Exit: exit, Scores: matrix}
}

// the window opens when the flows start sending: circuit setup and the cover
// sent while the other circuits were still being built fall before it
func sinceOrigin(traces []*lab.Trace, origin time.Duration) [][]time.Duration {
	out := make([][]time.Duration, len(traces))
	for i, t := range traces {
		for _, e := range t.Events() {
			if e >= origin {
				out[i] = append(out[i], e-origin)
			}
		}
	}
	return out
}

func percentile(samples []time.Duration, q float64) string {
	v, ok := metrics.Percentile(samples, q)
	if !ok {
		return ""
	}
	return v.Round(time.Microsecond).String()
}

func modeName(m client.Mode) string {
	if m == client.ConstantRate {
		return "constant-rate"
	}
	return "immediate"
}

func write(stdout io.Writer, dir, base string, v any) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	name := filepath.Join(dir, base+".json")
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\nreport: %s\n", name)
	return nil
}

// the point AUC of the same windows with the exit trace left where the
// observer saw it, the artefact the offsets remove
func zeroOffsetAUC(run *lab.Run, entry [][]float64, bin time.Duration) float64 {
	return shiftedAUC(run, entry, bin, 0)
}

// the point AUC of the same entry windows against exit windows opening offset
// after them
func shiftedAUC(run *lab.Run, entry [][]float64, bin time.Duration, offset time.Duration) float64 {
	events := sinceOrigin(run.Exit, run.Origin+offset)
	exit := make([][]float64, len(events))
	for i, e := range events {
		exit[i] = metrics.Bin(e, run.Config.Duration, bin)
	}
	truth := make(map[int]int, len(entry))
	for i := range entry {
		truth[i] = i
	}
	return metrics.AUC(metrics.ScorePairs(entry, exit, truth))
}

// a run whose flows the profile kept from being set up: broken, with the
// configuration and nothing measured
func setupFailedResult(cfg lab.Config, traffic string, bin time.Duration) result {
	return result{
		Topology: echoTopology, arrivalRow: arrivalRow{Arrivals: spanOf(cfg)}, Traffic: traffic, Bin: bin.String(), Seed: cfg.Seed, Suite: cfg.Suite.String(), LinkKEM: cfg.KEM().String(),
		Mode: modeName(cfg.Mode), Rate: cfg.Rate.String(), CoverEvery: cfg.CoverEvery.String(), RelayPeriod: cfg.RelayPeriod.String(),
		RelayDelay: cfg.RelayDelay.String(), Jitter: cfg.Jitter.String(), Send: cfg.SendEvery.String(), Payload: cfg.Payload, Duration: cfg.Duration.String(),
		Flows: cfg.Flows, Hops: cfg.Hops, FlowClosed: []bool{}, FlowClosedAfter: []string{},
	}
}

func netNote(explicit bool, profile string) string {
	if !explicit {
		return ""
	}
	return "  net=" + profile
}

func netSummaryNote(explicit bool, s summary) string {
	if !explicit {
		return ""
	}
	return fmt.Sprintf("  net=%s off %d set up %d", s.NetProfile, s.NetMismatchRuns, s.NetSetupFailedRuns)
}
