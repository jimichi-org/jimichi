package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
)

// L = ceil((ARate + BRate + 3 Hops RelayPeriod + 2 Jitter + 50 ms) / bin):
//
//	10 ms, 200/200, 3 hops, no relay period: (200 + 200 + 50)/10 = 45
//	100 ms, 200/200: 450/100 = 4.5, 5
//	100 ms, 200/400: 650/100 = 6.5, 7
//	10 ms, 200/400: 650/10 = 65
//	100 ms, 200/200, relay period 10 ms: 450 + 3*3*10 = 540, 5.4, 6
//	10 ms, 200/200, jitter 5 ms: 450 + 2*5 = 460, 46
func TestLeadSpanKnownAnswer(t *testing.T) {
	ms := time.Millisecond
	for _, c := range []struct {
		bin, a, b, period, jitter time.Duration
		want                      int
	}{
		{10 * ms, 200 * ms, 200 * ms, 0, 0, 45},
		{100 * ms, 200 * ms, 200 * ms, 0, 0, 5},
		{100 * ms, 200 * ms, 400 * ms, 0, 0, 7},
		{10 * ms, 200 * ms, 400 * ms, 0, 0, 65},
		{100 * ms, 200 * ms, 200 * ms, 10 * ms, 0, 6},
		{10 * ms, 200 * ms, 200 * ms, 0, 5 * ms, 46},
	} {
		if got := leadSpan(c.bin, c.a, c.b, 3, c.period, c.jitter); got != c.want {
			t.Errorf("%+v: L = %d, want %d", c, got, c.want)
		}
	}
}

func TestConversationFlagsAreRefused(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-peer-rate", "100ms"}, "requires -set conversation"},
		// the check of every set refuses it before the conversation set starts
		{[]string{"-set", "conversation", "-flows", "1"}, "at least 2 flows"},
		{[]string{"-set", "conversation", "-hops", "4", "-suite", "gost"}, "fits at most 3"},
		{[]string{"-set", "conversation", "-flows", "257"}, "at most 512 client links"},
		// 200 ms is not a multiple of 30 ms
		{[]string{"-set", "conversation", "-bins", "30ms"}, "not a multiple"},
		{[]string{"-set", "conversation", "-bins", "1s"}, "not a multiple"},
		// 9 windows, L 5 at 200/200 and 7 at 200/400: 9 - 7 < 4.5
		{[]string{"-set", "conversation", "-duration", "900ms", "-bins", "100ms"}, "fewer than half"},
		// 2050 ms leaves a last window of 50 ms
		{[]string{"-set", "conversation", "-duration", "2050ms", "-bins", "100ms"}, "-duration 2.05s is not a multiple"},
		{[]string{"-set", "conversation", "-nodes", "7"}, "-nodes is not read"},
		{[]string{"-set", "conversation", "-rogue", "1"}, "-rogue is not read"},
		{[]string{"-set", "conversation", "-samples", "10"}, "-samples is not read"},
		{[]string{"-set", "conversation", "-missing", "0"}, "-missing is not read"},
		{[]string{"-set", "conversation", "-leftout", "1"}, "-leftout is not read"},
		{[]string{"-set", "conversation", "-withhold", "1"}, "-withhold is not read"},
		{[]string{"-set", "conversation", "-train", "2"}, "-train is not read"},
		// 4R is 800 ms
		{[]string{"-set", "conversation", "-send", "700ms"}, "want at least 4 x -peer-rate"},
		{[]string{"-set", "conversation", "-repeats", "3"}, "-claims must be given"},
		{[]string{"-set", "conversation", "-peer-rate", "20ms"}, "-peer-rate 20ms: want at least"},
		{[]string{"-set", "conversation", "-peer-rate", "3001ms"}, "-peer-rate 3.001s: want at most 3s"},
		// the level that fetches every 2 periods is past the bound at 1.6 s
		{[]string{"-set", "conversation", "-peer-rate", "1600ms", "-duration", "4m", "-bins", "100ms"}, "want at most 3s"},
		{[]string{"-set", "conversation", "-duration", "5m"}, "at most 4m0s"},
		{[]string{"-set", "conversation", "-corridor", "0.5"}, "-corridor 0.5 must lie"},
	} {
		var out, errOut bytes.Buffer
		code := command(append(c.args, "-out", t.TempDir()), &out, &errOut)
		if code != 2 || !strings.Contains(errOut.String(), c.want) {
			t.Errorf("%v: code %d, stderr %q, want 2 and %q", c.args, code, errOut.String(), c.want)
		}
	}
}

// tick 100 ms, window 450 ms.
//
// Trace 0, frames 0, 100, 203, 301, 400 and 450 (past the window): offsets
// from the first frame 0, 0, 3, 1, 0, median 0, so the lags are 0, 0, 3, 1 and
// 0 ms. A Send at 150 falls in (100, 203], so the frame at 203 carries it. The
// frame at 301 lags 1 ms of its own; the gap 203 to 301 would have shown 2 ms,
// the lateness of the frame before it.
//
// Trace 1, frames 5, 100, 200, 300: offsets 0, -5, -5, -5 (95 folded), median
// -5, lags 5, 0, 0, 0 ms; the grid is not set by the late first frame. A Send
// at 50 falls in (5, 100], so the frame at 100 carries it; the first frame has
// no frame before it and no Send at or before 5.
//
// message {3, 0}, empty {0, 0, 1, 0, 5, 0, 0} ms
func TestSealLagKnownAnswer(t *testing.T) {
	ms := time.Millisecond
	traces := [][]time.Duration{
		{0, 100 * ms, 203 * ms, 301 * ms, 400 * ms, 450 * ms},
		{5 * ms, 100 * ms, 200 * ms, 300 * ms},
	}
	sends := [][]time.Duration{{150 * ms}, {50 * ms}}
	message, empty := sealLag(traces, sends, 450*ms, 100*ms)
	if !slices.Equal(message, []time.Duration{3 * ms, 0}) || !slices.Equal(empty, []time.Duration{0, 0, ms, 0, 5 * ms, 0, 0}) {
		t.Errorf("message %v, empty %v", message, empty)
	}
	for _, c := range []struct{ x, want time.Duration }{{95 * ms, -5 * ms}, {50 * ms, -50 * ms}, {-50 * ms, -50 * ms}, {-51 * ms, 49 * ms}, {205 * ms, 5 * ms}} {
		if got := foldToTick(c.x, 100*ms); got != c.want {
			t.Errorf("fold %v: %v, want %v", c.x, got, c.want)
		}
	}
}

// need = 2K x 216 KiB + Hops x 2K x 6 pages; at K = 2, 3 hops and 4 KiB pages
// 884736 + 294912 = 1179648 bytes
func TestConversationMemlock(t *testing.T) {
	need := memlockNeed(2, 3)
	if page := os.Getpagesize(); page == 4096 && need != 1179648 {
		t.Errorf("need %d, want 1179648", need)
	}
	if err := conversationMemlock(2, 3, need-1, nil); err == nil || !strings.Contains(err.Error(), "2 conversations need") {
		t.Errorf("a budget below the need: %v", err)
	}
	for _, c := range []struct {
		budget uint64
		err    error
	}{{need, nil}, {^uint64(0), nil}, {0, errors.New("no linux")}} {
		if err := conversationMemlock(2, 3, c.budget, c.err); err != nil {
			t.Errorf("budget %d, %v: %v", c.budget, c.err, err)
		}
	}
}

// both are main packages, so the copy is tied to the client by reading its source
func TestPeerMemlockMatchesTheClient(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filepath.Join("..", "client", "peer.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var expr ast.Expr
	ast.Inspect(file, func(n ast.Node) bool {
		if spec, ok := n.(*ast.ValueSpec); ok {
			for i, name := range spec.Names {
				if name.Name == "minPeerMemlock" && i < len(spec.Values) {
					expr = spec.Values[i]
				}
			}
		}
		return expr == nil
	})
	if expr == nil {
		t.Fatal("no minPeerMemlock in cmd/client/peer.go")
	}
	tv, err := types.Eval(fset, nil, token.NoPos, types.ExprString(expr))
	if err != nil {
		t.Fatalf("minPeerMemlock = %s: %v", types.ExprString(expr), err)
	}
	if got := tv.Value.ExactString(); got != strconv.Itoa(peerMemlock) {
		t.Errorf("minPeerMemlock is %s, the copy peerMemlock is %d", got, peerMemlock)
	}
}

func syntheticConversationRow(traffic string, repeat int, auc float64) conversationRow {
	role := roleClaim
	if strings.HasPrefix(traffic, leakPrefix) {
		role = roleControl
	}
	return conversationRow{
		Topology: conversationTopology, Traffic: traffic, Role: role, Bin: "10ms", Repeat: repeat, K: 2, Suite: "c25519",
		SessionsReady: true, Pairs: 4, AUC: &auc, RankCounts: []float64{1, 1},
		ClientClosed: make([]bool, 4),
		scores:       []metrics.Score{{Entry: 0, Exit: 0, Value: auc, True: true}, {Entry: 0, Exit: 1, Value: 0.1}},
	}
}

// the ask counters of a run reach its row under their own names and set no
// run class
func TestAskCountersAndKEMsReachTheRow(t *testing.T) {
	run := &lab.Run{
		Config: lab.Config{Flows: 1, Hops: 3, Duration: time.Second, Conversation: &lab.ConversationConfig{ARate: 200 * time.Millisecond, BRate: 200 * time.Millisecond}},
		Conversation: &lab.ConversationRun{
			A: []*lab.Trace{{}}, ABack: []*lab.Trace{{}}, B: []*lab.Trace{{}}, BBack: []*lab.Trace{{}},
			Asks: 3, Answers: 1, AsksReceived: 7,
		},
	}
	row, _ := analyseConversation(run, conversationLevel{traffic: "nocover"}, 10*time.Millisecond)
	raw := encode(t, row)
	for _, field := range []string{`"asks":3`, `"answers":1`, `"asks_received":7`,
		`"link_kem":"` + run.Config.KEM().String() + `"`, `"e2e_kem":"` + lab.E2EKEM.String() + `"`, `"e2e_renew":"0s"`} {
		if !strings.Contains(raw, field) {
			t.Errorf("want %s in %s", field, raw)
		}
	}
	if !row.eligible() {
		t.Errorf("the counters made the run broken, limited or unready: %s", raw)
	}
}

func lineOf(t *testing.T, sum conversationSummary, traffic string) conversationLine {
	t.Helper()
	for _, l := range sum.Lines {
		if l.Traffic == traffic {
			return l
		}
	}
	t.Fatalf("no line for %s in %s", traffic, encode(t, sum))
	return conversationLine{}
}

func TestConversationSummaryClasses(t *testing.T) {
	var rows []conversationRow
	add := func(traffic string, repeat int, auc float64, change func(*conversationRow)) {
		r := syntheticConversationRow(traffic, repeat, auc)
		if change != nil {
			change(&r)
		}
		rows = append(rows, r)
	}
	// cover: two clean runs and one of each class that stays out
	add("cover", 0, 0.5, nil)
	add("cover", 1, 0.6, nil)
	add("cover", 2, 0.9, func(r *conversationRow) { r.RelayBrokenCircuits = 1 })
	add("cover", 3, 0.9, func(r *conversationRow) { r.UndeliveredAB = 1 })
	add("cover", 4, 0.9, func(r *conversationRow) { r.SessionsReady = false })
	add("cover", 5, 0.9, func(r *conversationRow) { r.UndefinedPairs = 4 })
	add("leak-cover", 0, 0.9, nil)
	add("leak-cover", 1, 0.9, func(r *conversationRow) { r.LeakFailed = 1 })
	// nocover: every run that is neither broken, limited nor unready is degenerate
	add("nocover", 0, 0.5, func(r *conversationRow) { r.UndefinedPairs = 4 })
	add("nocover", 1, 0.5, func(r *conversationRow) { r.UndefinedPairs = 4 })
	// nocover-fetch-2x: a clean run with some undefined pairs
	add("nocover-fetch-2x", 0, 0.5, func(r *conversationRow) { r.UndefinedPairs = 1 })
	add("nocover-fetch-2x", 1, 0.5, nil)

	sum := summariseConversation(rows, 0.2, 1, 0.001)
	if _, err := json.Marshal(sum); err != nil {
		t.Fatal(err)
	}
	cover := lineOf(t, sum, "cover")
	if cover.Runs != 6 || cover.BrokenRuns != 1 || cover.LimitedRuns != 1 || cover.UnreadyRuns != 1 || cover.DegenerateRuns != 1 || cover.CleanRuns != 2 {
		t.Errorf("cover classes: %s", encode(t, cover))
	}
	// the median of 0.5 and 0.6, the others left out
	if cover.AUC.Median == nil || *cover.AUC.Median != 0.55 || *cover.AUCMax != 0.6 {
		t.Errorf("cover AUC %s", encode(t, cover.AUC))
	}
	// two clean runs give no bound of the median at m = 1: 0.5^2 > 0.025
	if cover.VerdictReason != "few_runs" || cover.Verdict != nil {
		t.Errorf("cover: %s, verdict %v", cover.VerdictReason, cover.Verdict)
	}
	if got := lineOf(t, sum, "nocover").VerdictReason; got != "constant" {
		t.Errorf("nocover: %s, want constant", got)
	}
	if got := lineOf(t, sum, "nocover-fetch-2x").VerdictReason; got != "partly_undefined" {
		t.Errorf("nocover-fetch-2x: %s, want partly_undefined", got)
	}
	// repeat 1 of leak-cover is broken, so only repeat 0 pairs
	var test *coverTest
	for i, ts := range sum.Tests {
		if ts.Name == "leak-cover against cover at 10ms" {
			test = &sum.Tests[i]
		}
	}
	if test == nil || test.Pairs != 1 || test.DroppedPairs != 1 {
		t.Errorf("tests %s", encode(t, sum.Tests))
	}

	// nothing clean: null fields, not zeros
	none := summariseConversation(nil, 0.2, 1, 0.001)
	if len(none.Lines) != 0 {
		t.Errorf("lines without rows: %s", encode(t, none))
	}
	broken := syntheticConversationRow("cover", 0, 0.5)
	broken.Rebuilds = 1
	l := lineOf(t, summariseConversation([]conversationRow{broken}, 0.2, 1, 0.001), "cover")
	raw := encode(t, l)
	for _, field := range []string{`"auc_min":null`, `"top1_median":null`, `"pooled_tpr_at_fpr_0.01":null`, `"auc_median":{"median":null`} {
		if !strings.Contains(raw, field) {
			t.Errorf("no clean run: want %s in %s", field, raw)
		}
	}
}

// n = 5 and m = 1: the median bound needs 0.5^n <= 0.025, and 0.5^5 = 0.031,
// so a control at 0.9 has no defined detects and the claim has too few runs,
// not a blind control
func TestConversationFewRunsBeforeBlind(t *testing.T) {
	var rows []conversationRow
	for r := range 5 {
		rows = append(rows, syntheticConversationRow("cover", r, 0.5+0.001*float64(r)), syntheticConversationRow("leak-cover", r, 0.9))
	}
	sum := summariseConversation(rows, 0.2, 1, 0.001)
	control, claim := lineOf(t, sum, "leak-cover"), lineOf(t, sum, "cover")
	if control.Detects != nil || claim.VerdictReason != "few_runs" {
		t.Errorf("detects %v, reason %s", control.Detects, claim.VerdictReason)
	}
}

// 30 clean runs at AUC 0.50 + 0.001 i, i = 0..29, m = 1, s = 0.2. Bin(30, 0.2):
// P(K <= 1) = 0.8^30 + 30 0.2 0.8^29 = 0.00124 + 0.00928 = 0.0105 <= 0.025 and
// P(K <= 2) = 0.0442 > 0.025, so the lower bound of the 0.2-quantile is x_(2) =
// 0.501; the upper bound of the 0.8-quantile by symmetry x_(29) = 0.528; both
// in [0.45, 0.55]: equivalent. A control at 0.9 has a median bound of 0.9 >
// 0.55 and detects; at 0.5 it does not, and the claim is control_blind. this
// checks the logic, not that such AUCs are plausible
func TestConversationVerdictKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		control float64
		reason  string
	}{{0.9, "equivalent"}, {0.5, "control_blind"}} {
		var rows []conversationRow
		for i := range 30 {
			rows = append(rows, syntheticConversationRow("cover", i, 0.5+0.001*float64(i)), syntheticConversationRow("leak-cover", i, c.control))
		}
		sum := summariseConversation(rows, 0.2, 1, 0.001)
		claim, control := lineOf(t, sum, "cover"), lineOf(t, sum, "leak-cover")
		if claim.CorridorLow == nil || claim.CorridorHigh == nil || !near(*claim.CorridorLow, 0.501) || !near(*claim.CorridorHigh, 0.528) {
			t.Errorf("control %v: corridor %s", c.control, encode(t, claim))
		}
		if claim.VerdictReason != c.reason {
			t.Errorf("control %v: %s, want %s", c.control, claim.VerdictReason, c.reason)
		}
		if want := c.control > 0.55; control.Detects == nil || *control.Detects != want {
			t.Errorf("control %v: detects %v", c.control, control.Detects)
		}
		if (claim.Verdict != nil) != (c.reason == "equivalent") {
			t.Errorf("control %v: verdict %v", c.control, claim.Verdict)
		}
	}
}

func jsonKeys(v any) []string {
	var keys []string
	ty := reflect.TypeOf(v)
	for i := range ty.NumField() {
		if tag, ok := ty.Field(i).Tag.Lookup("json"); ok {
			keys = append(keys, strings.Split(tag, ",")[0])
		}
	}
	return keys
}

// the echo reports gain topology and the network fields and keep every other
// key; the embedded network groups carry no tag of their own
func TestEchoReportsNameTheirTopology(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
	}{
		{result{}, "traffic bin repeat base_seed seed suite link_kem mode rate cover_every relay_period relay_delay jitter send_mean_gap payload_bytes duration flows hops rev goos num_cpu gomaxprocs loadavg_before loadavg_after cells messages bandwidth_multiplier entry_back_multiplier relay_link_multiplier relay_link_back_multiplier auc auc_ci_low auc_ci_high auc_ci_method tpr_at_fpr_0.01 top1_accuracy undefined_pairs ci_degenerate drop_rate relay_dropped_cells relay_delayed_cells relay_delay_held_cells latency_samples unanswered latency_p50 latency_p95 latency_p99 relay_broken_circuits broken_flows flow_closed flow_closed_after relay_timed_out relay_expired relay_refused true_rank rank_counts order_index kernel auc_zero_offset auc_node_offset"},
		{summary{}, "suite link_kem net_netns net_profile net_delay net_jitter net_loss traffic bin runs broken_runs limited_runs net_mismatch_runs net_setup_failed_runs clean_runs auc_median auc_min auc_max top1_median bandwidth_multiplier_median relay_link_multiplier_median ci_degenerate_runs latency_p50_ms_median tcp_retrans_ratio_median auc_zero_offset_median auc_node_offset_median true_rank_median rank_anonymity rank_anonymity_corrected pooled_tpr_at_fpr_0.01 pooled_negatives precision_at_1_over_f base_rate precision_at_base_rate load load_flagged_runs load_unchecked_runs load_native_runs unflagged load_note"},
		{detail{}, "traffic bin entry exit scores"},
	} {
		got := jsonKeys(c.v)
		if want := append([]string{"topology"}, strings.Fields(c.want)...); !slices.Equal(got, want) {
			t.Errorf("%T keys %v, want %v", c.v, got, want)
		}
	}
	res, d := analyse(syntheticRun(0, 0), "none", 100*time.Millisecond)
	sum := summarise([]result{res}, 0.001)
	if res.Topology != "echo" || d.Topology != "echo" || sum[0].Topology != "echo" {
		t.Errorf("topology %q, %q, %q", res.Topology, d.Topology, sum[0].Topology)
	}
}

// L = (50 + 50 + 50)/10 = 15 at cover and nocover, (50 + 100 + 50)/10 = 20 at
// fetch-2x; n = 2 s / 10 ms = 200, n - L >= 180 >= 100; MinRate about 39 ms
// is below 50 ms, and -send 200ms is 4R
func TestConversationSetFromTheCommandLine(t *testing.T) {
	if testing.Short() {
		t.Skip("runs six levels of two conversations over a live chain")
	}
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	status := command([]string{"-set", "conversation", "-suite", "c25519", "-flows", "2", "-peer-rate", "50ms", "-duration", "2s",
		"-bins", "10ms", "-send", "200ms", "-repeats", "1", "-seed", "3", "-rev", "abc", "-out", dir}, &out, &errOut)
	if status != 0 || errOut.Len() != 0 {
		t.Fatalf("status %d, stderr %q", status, errOut.String())
	}
	named := regexp.MustCompile(`^(correlation|detail|summary)-conversation-\d{8}-\d{6}\.json$`)
	files := map[string]string{}
	for _, n := range reports(t, dir) {
		m := named.FindStringSubmatch(n)
		if m == nil {
			t.Fatalf("report %s", n)
		}
		files[m[1]] = filepath.Join(dir, n)
	}
	if len(files) != 3 {
		t.Fatalf("reports %v", files)
	}
	read := func(kind string, v any) {
		raw, err := os.ReadFile(files[kind])
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, v); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}
	var rows []conversationRow
	read("correlation", &rows)
	if len(rows) != 6 {
		t.Fatalf("%d rows, want 6 levels at one window", len(rows))
	}
	positions := map[int]bool{}
	for _, r := range rows {
		positions[r.Position] = true
		span := 15
		if strings.HasSuffix(r.Traffic, "fetch-2x") {
			span = 20
		}
		if r.Topology != "conversation" || r.Claims != 3 || r.Bin != "10ms" || r.SpanBins != span || r.K != 2 || r.Clients != 4 ||
			r.Seed != lab.Derive(3, 0) || r.Rev != "abc" || r.Direction != "a-forward:b-forward" || !r.Deseasoned || r.FramesA == 0 {
			t.Errorf("row %s", encode(t, r))
		}
	}
	if len(positions) != 6 {
		t.Errorf("positions %v", positions)
	}
	var details []conversationDetail
	read("detail", &details)
	if len(details) != 6 || details[0].Topology != "conversation" || len(details[0].Scores) != 2 {
		t.Errorf("%d details", len(details))
	}
	var sum conversationSummary
	read("summary", &sum)
	if sum.Topology != "conversation" || len(sum.Lines) != 6 || len(sum.Tests) != 3 {
		t.Errorf("summary %s", encode(t, sum))
	}
}
