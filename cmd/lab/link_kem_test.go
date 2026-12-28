package main

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/perf"
	"github.com/jimichi-org/jimichi/link"
)

// report structs that name a suite and no link of their own: the denial of a
// transcript, the copy of a session, the container and the password stretch
// measure none, and a benchmark of link has the KEM in the name of its leaf
var withoutALink = map[string]bool{"benchRow": true, "benchExpected": true, "denyReport": true, "renewalReport": true, "VaultReport": true, "StretchTrial": true, "StretchManifest": true}

// every row and every summary that names its suite names the KEM of its links
func TestReportsNameTheLinkKEM(t *testing.T) {
	seen := 0
	for _, pattern := range []string{"*.go", "../../lab/keymem/report.go", "../../lab/keymem/stretch.go", "../../lab/keymem/e2e.go", "../../lab/scenario/*.go"} {
		names, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				spec, ok := n.(*ast.TypeSpec)
				if !ok {
					return true
				}
				st, ok := spec.Type.(*ast.StructType)
				if !ok {
					return true
				}
				tags := ""
				for _, field := range st.Fields.List {
					if field.Tag != nil {
						tags += field.Tag.Value
					}
				}
				if !strings.Contains(tags, `json:"suite"`) || withoutALink[spec.Name.Name] {
					return true
				}
				seen++
				if !strings.Contains(tags, `json:"link_kem"`) {
					t.Errorf("%s: %s names a suite and no link_kem", name, spec.Name.Name)
				}
				return true
			})
		}
	}
	if seen < 19 {
		t.Fatalf("%d report structs found, want the 19 with a suite and a link", seen)
	}
}

// a row names the link its run was given: none without a choice, never the rule
// "suite" that an empty choice means to a node
func TestReportsCarryTheKEMOfTheRun(t *testing.T) {
	for _, c := range []struct {
		kem  link.KEM
		want string
	}{{link.KEMDefault, "none"}, {link.KEMNone, "none"}, {link.KEMMLKEM1024, "mlkem1024"}} {
		run := syntheticRun(0, 0)
		run.Config.LinkKEM = c.kem
		run.Silent = make([]bool, len(run.Entry))
		res, _ := analyse(run, "none", 100*time.Millisecond)
		for name, got := range map[string]string{
			"main":         res.LinkKEM,
			"failed setup": setupFailedResult(run.Config, "none", time.Second).LinkKEM,
			"cover":        coverBase(run, "add-1x").LinkKEM,
			"silent":       silentBase(run, "add-1x").LinkKEM,
			"line":         summarise([]result{res}, 0.001)[0].LinkKEM,
			"unflagged":    summarise([]result{res}, 0.001)[0].Unflagged.LinkKEM,
		} {
			if got != c.want {
				t.Errorf("%s over %v says %q, want %q", name, c.kem, got, c.want)
			}
		}
	}
}

func TestReportsNameTheEndToEndKEM(t *testing.T) {
	if lab.E2EKEM.String() != "none" {
		t.Fatalf("the contacts of the harness run %v: its rows no longer compare with the recorded series", lab.E2EKEM)
	}
	for _, v := range []any{conversationRow{}, conversationLine{}, conversationSummary{}, eventsRow{}, eventsSummary{}, denyRow{}} {
		if !slices.Contains(jsonKeys(v), "e2e_kem") {
			t.Errorf("%T names no KEM of the end-to-end handshake", v)
		}
	}
}

func TestChildOverAnotherLinkIsRefused(t *testing.T) {
	c := perfCell{part: "node", kem: link.KEMMLKEM1024}
	for said, ok := range map[string]bool{"mlkem1024": true, "none": false, "": false} {
		if err := sameLink(perf.Ready{LinkKEM: said}, c); (err == nil) != ok {
			t.Errorf("a child over %q for a cell over %v: %v", said, c.kem, err)
		}
	}
}

func TestReportsNameThePauseBetweenRenewals(t *testing.T) {
	if lab.E2ERenew != 0 {
		t.Fatalf("the clients of the harness renew their keys every %v: its rows no longer compare with the recorded series", lab.E2ERenew)
	}
	for _, v := range []any{conversationRow{}, conversationLine{}, conversationSummary{}, eventsRow{}, eventsSummary{}} {
		if !slices.Contains(jsonKeys(v), "e2e_renew") {
			t.Errorf("%T names no pause between renewals", v)
		}
	}
}

// a row over another KEM starts a line of its own, and a row from before the
// field joins the classical one
func TestLinesDoNotMixLinkKEMs(t *testing.T) {
	kems := []string{"", "none", "mlkem1024", "none"}

	var rows []result
	for i, k := range kems {
		rows = append(rows, result{Traffic: "none", Bin: "1s", LinkKEM: k, AUC: []float64{0.5, 0.6, 0.9, 0.7}[i]})
	}
	lines := summarise(rows, 0.001)
	if len(lines) != 2 || lines[0].LinkKEM != "none" || lines[0].Runs != 3 || *lines[0].AUC != 0.6 || lines[1].LinkKEM != "mlkem1024" || lines[1].Runs != 1 || *lines[1].AUC != 0.9 {
		t.Errorf("main: %s", encode(t, lines))
	}
	if lines[0].Unflagged.Runs != 3 || lines[1].Unflagged.Runs != 1 {
		t.Errorf("main, unflagged: %s", encode(t, lines))
	}

	var cover []coverRow
	for i, k := range kems {
		r := claimRow("add-1x", "immediate", i, f([]float64{0.5, 0.6, 0.9, 0.7}[i]), nil, nil, nil, nil)
		r.LinkKEM = k
		cover = append(cover, r)
	}
	levels := summariseCover(cover, 0.2, 1)
	if len(levels.Levels) != 2 || levels.LinkKEM != "none" || *levels.Levels[0].AUC.Median != 0.6 || levels.Levels[1].LinkKEM != "mlkem1024" || *levels.Levels[1].AUC.Median != 0.9 {
		t.Errorf("cover: %s", encode(t, levels))
	}
	for _, ts := range levels.Tests {
		if ts.Family == "modes" {
			t.Errorf("the two KEMs of one level compared as two modes: %s", encode(t, ts))
		}
	}

	// the clock plan pairs its levels over the link of the summary, and rows of
	// both-2x over another KEM stay out of the pairs
	var clock []coverRow
	for i, k := range kems {
		for _, traffic := range []string{"fixed-2x", "both-2x"} {
			r := claimRow(traffic, "constant-rate", i, f(0.5), nil, nil, nil, nil)
			r.LinkKEM = k
			clock = append(clock, r)
		}
	}
	plan, _ := coverPlanNamed("clock")
	// repeat 2 came over the other link: one dropped pair, not two rows gone
	pairs, dropped := -1, -1
	for _, ts := range summarisePlan(clock, plan, 0.2, 1).Tests {
		if ts.Family == "clock" && ts.Name == "lda_auc" {
			pairs, dropped = ts.Pairs, ts.DroppedPairs
		}
	}
	if pairs != 3 || dropped != 1 {
		t.Errorf("clock: %d pairs and %d dropped, want the 3 repeats over the classical link and 1", pairs, dropped)
	}

	var quiet []silentRow
	for i, k := range kems {
		r := silentRowOf("add-1x", i, []float64{0.5, 0.6, 0.9, 0.7}[i], 0.1, 0.5, 0.1, 1, 1)
		r.LinkKEM = k
		quiet = append(quiet, r)
	}
	still := summariseSilent(quiet, 10, 2)
	if len(still.Levels) != 2 || still.LinkKEM != "none" || still.Levels[0].Runs != 3 || *still.Levels[0].KS.Median != 0.6 ||
		still.Levels[1].LinkKEM != "mlkem1024" || *still.Levels[1].KS.Median != 0.9 || still.Levels[1].Unflagged.Runs != 1 {
		t.Errorf("silent: %s", encode(t, still))
	}

	var talk []conversationRow
	for i, k := range kems {
		r := syntheticConversationRow("cover", i, []float64{0.5, 0.6, 0.9, 0.7}[i])
		r.LinkKEM = k
		talk = append(talk, r)
	}
	sum := summariseConversation(talk, 0.2, 1, 0.001)
	if len(sum.Lines) != 2 || sum.LinkKEM != "none" || sum.Lines[0].LinkKEM != "mlkem1024" || *sum.Lines[0].AUC.Median != 0.9 || sum.Lines[1].LinkKEM != "none" || *sum.Lines[1].AUC.Median != 0.6 {
		t.Errorf("conversation: %s", encode(t, sum.Lines))
	}
	for i := range talk {
		talk[i].LinkKEM, talk[i].E2EKEM = "none", kems[i]
	}
	sum = summariseConversation(talk, 0.2, 1, 0.001)
	if len(sum.Lines) != 2 || sum.E2EKEM != "none" || sum.Lines[0].E2EKEM != "mlkem1024" || *sum.Lines[0].AUC.Median != 0.9 || sum.Lines[1].E2EKEM != "none" || *sum.Lines[1].AUC.Median != 0.6 ||
		sum.Lines[0].Unflagged.E2EKEM != "mlkem1024" || sum.Lines[0].Unflagged.Runs != 1 {
		t.Errorf("conversation over two handshakes: %s", encode(t, sum.Lines))
	}
	for i := range talk {
		talk[i].E2EKEM, talk[i].E2ERenew = "none", []string{"", "0s", "1m0s", "0s"}[i]
	}
	// a row from before the field joins the ones without renewals: 0.5, 0.6, 0.7
	sum = summariseConversation(talk, 0.2, 1, 0.001)
	if len(sum.Lines) != 2 || sum.E2ERenew != "0s" || sum.Lines[0].E2ERenew != "0s" || sum.Lines[0].Runs != 3 || *sum.Lines[0].AUC.Median != 0.6 ||
		sum.Lines[1].E2ERenew != "1m0s" || *sum.Lines[1].AUC.Median != 0.9 || sum.Lines[1].Unflagged.E2ERenew != "1m0s" || sum.Lines[1].Unflagged.Runs != 1 {
		t.Errorf("conversation with renewals and without: %s", encode(t, sum.Lines))
	}

	var timed []perfRow
	for i, k := range kems {
		r := synthRow(rowSpec{part: "latency", suite: "c25519", keymem: "heap", repeat: i, a: 1, value: []float64{100, 110, 900, 120}[i]})
		r.LinkKEM = k
		timed = append(timed, r)
	}
	byPlan := summarisePerf(timed, testPlan([]string{"latency"}, []string{"heap"}, nil, nil, nil, 1))
	if byPlan.Unplanned != 1 {
		t.Errorf("perf: %d unplanned rows, want the one over the other link", byPlan.Unplanned)
	}
	for _, l := range byPlan.Lines {
		if l.LinkKEM != "none" || l.Suite == "c25519" && *l.Hops == 1 && l.Runs != 3 {
			t.Errorf("perf: %s", encode(t, l))
		}
	}
}

// three rows over a link the plan does not run are counted, and nothing else in
// the summary moves
func TestUnplannedPerfRowsAreCounted(t *testing.T) {
	plan := testPlan([]string{"latency"}, []string{"heap"}, nil, nil, nil, 1)
	var rows []perfRow
	for r := range 3 {
		rows = append(rows, synthRow(rowSpec{part: "latency", suite: "c25519", keymem: "heap", repeat: r, a: 1, value: 100}))
	}
	want := summarisePerf(rows, plan)
	if want.Unplanned != 0 || strings.Contains(encode(t, want), "unplanned_rows") {
		t.Fatalf("a planned series reports %d unplanned rows", want.Unplanned)
	}
	for r := range 3 {
		x := synthRow(rowSpec{part: "latency", suite: "c25519", keymem: "heap", repeat: r, a: 1, value: 900})
		x.LinkKEM = "mlkem1024"
		rows = append(rows, x)
	}
	got := summarisePerf(rows, plan)
	var printed bytes.Buffer
	printPerf(&printed, got)
	if got.Unplanned != 3 || !strings.Contains(printed.String(), "unplanned rows 3") {
		t.Errorf("%d unplanned rows, want 3 and a printed line:\n%s", got.Unplanned, printed.String())
	}
	got.Unplanned = 0
	if encode(t, got) != encode(t, want) {
		t.Error("the rows over another link moved the summary")
	}
}

// one repeat under lan and wan30 over both links: two lines of one pair each,
// 0.5 - 0.6 = -0.1 and 0.4 - 0.9 = -0.5
func TestCompareKeepsTheLinksApart(t *testing.T) {
	var rows []result
	for _, x := range []struct {
		profile, kem string
		auc          float64
	}{{"lan", "none", 0.6}, {"wan30", "none", 0.5}, {"lan", "mlkem1024", 0.9}, {"wan30", "mlkem1024", 0.4}} {
		r := netRow(x.profile, 0, x.auc)
		r.LinkKEM = x.kem
		rows = append(rows, r)
	}
	got := compare(rows)
	if len(got) != 2 || got[0].LinkKEM != "" || got[0].Pairs != 1 || !near(*got[0].AUCDiffMedian, -0.1) ||
		got[1].LinkKEM != "mlkem1024" || got[1].Pairs != 1 || !near(*got[1].AUCDiffMedian, -0.5) {
		t.Errorf("%s", encode(t, got))
	}
}

// over a KEM every test and every printed line names it; over the classical
// link the golden bytes hold them as they were
func TestNamesCarryTheKEM(t *testing.T) {
	const kem = "mlkem1024"
	var cover []coverRow
	for _, r := range coverKnownRows() {
		r.LinkKEM = kem
		cover = append(cover, r)
	}
	var quiet []silentRow
	for _, r := range goldenSilentRows() {
		r.LinkKEM = kem
		quiet = append(quiet, r)
	}
	var talk []conversationRow
	for _, r := range goldenConversationRows() {
		r.LinkKEM = kem
		talk = append(talk, r)
	}
	var lines []result
	for _, r := range goldenMainRows() {
		r.LinkKEM = kem
		lines = append(lines, r)
	}
	c, s, v, m := summariseCover(cover, 0.2, 1), summariseSilent(quiet, 10, 2), summariseConversation(talk, 0.2, 3, 0.001), summarise(lines, 0.001)
	for _, x := range []struct {
		tests []coverTest
		want  []string
	}{
		{c.Tests, []string{"add-1x kem=mlkem1024 ks_distance against ks_null", "fixed-2x kem=mlkem1024 tv against tv_null", "lda_auc kem=mlkem1024", "ks_excess kem=mlkem1024"}},
		{s.Tests, []string{"fixed-2x kem=mlkem1024 ks_distance against ks_null"}},
		{v.Tests, []string{"leak-cover against cover kem=mlkem1024 at 10ms"}},
	} {
		var names []string
		for _, ts := range x.tests {
			names = append(names, ts.Name)
			if !strings.Contains(ts.Name, " kem=mlkem1024") {
				t.Errorf("the test %q does not name its link", ts.Name)
			}
		}
		for _, w := range x.want {
			if !slices.Contains(names, w) {
				t.Errorf("no test %q in %q", w, names)
			}
		}
	}
	for name, x := range map[string]struct {
		print func(*bytes.Buffer)
		n     int
	}{
		// the header and a line for each level; the tests of a set besides
		"cover":        {func(b *bytes.Buffer) { printCoverSummary(b, c) }, 1 + 2 + 7},
		"silent":       {func(b *bytes.Buffer) { printSilentSummary(b, s) }, 1 + 2 + 4},
		"conversation": {func(b *bytes.Buffer) { printConversationSummary(b, v) }, 1 + 6 + 3},
		"main":         {func(b *bytes.Buffer) { printSummary(b, m, false) }, 1 + 4},
	} {
		var b bytes.Buffer
		x.print(&b)
		if n := strings.Count(b.String(), " kem=mlkem1024"); n != x.n {
			t.Errorf("%s: the link named %d times, want %d:\n%s", name, n, x.n, b.String())
		}
	}
}

// the KEM of the end-to-end handshake has a name of its own beside that of the
// link: in the header, on each of the six lines and in the three tests. The pause
// between renewals stands in the same places
func TestNamesCarryTheE2EKEMAndTheRenewals(t *testing.T) {
	var talk []conversationRow
	for _, r := range goldenConversationRows() {
		r.E2EKEM, r.E2ERenew = "mlkem1024", "1m0s"
		talk = append(talk, r)
	}
	sum := summariseConversation(talk, 0.2, 3, 0.001)
	if !slices.ContainsFunc(sum.Tests, func(ts coverTest) bool {
		return ts.Name == "leak-cover against cover e2e_kem=mlkem1024 e2e_renew=1m0s at 10ms"
	}) {
		t.Errorf("no test names the handshake: %s", encode(t, sum.Tests))
	}
	var b bytes.Buffer
	printConversationSummary(&b, sum)
	if n := strings.Count(b.String(), " e2e_kem=mlkem1024 e2e_renew=1m0s"); n != 1+6+3 || strings.Contains(b.String(), " kem=") {
		t.Errorf("the handshake named %d times, want 10, and the link never:\n%s", n, b.String())
	}
}

func TestLinkKEMRefusals(t *testing.T) {
	const requires = "-link-kem requires -set main, rates, paced, cover, conversation, silent or perf"
	type refusal struct {
		args []string
		want string
	}
	cases := []refusal{
		{[]string{"-set", "main", "-link-kem", "suite"}, "none or mlkem1024"},
		{[]string{"-set", "main", "-link-kem", "mlkem768"}, "none or mlkem1024"},
		{[]string{"-set", "main", "-link-kem", ""}, "none or mlkem1024"},
		{[]string{"-set", "cover", "-link-kem", "none,none"}, "each at most once"},
		{[]string{"-set", "perf", "-link-kem", "mlkem1024"}, "the control first"},
		{[]string{"-set", "perf", "-link-kem", "mlkem1024,none"}, "the control first"},
		{[]string{"-set", "perf", "-link-kem", "none,mlkem1024,none"}, "each at most once"},
	}
	for _, set := range []string{"main", "rates", "paced", "cover", "conversation", "silent"} {
		cases = append(cases,
			refusal{[]string{"-set", set, "-link-kem", "none,mlkem1024"}, "runs over one link"},
			refusal{[]string{"-set", set, "-suite", "gost", "-link-kem", "mlkem1024"}, jcrypto.ErrNoKEM.Error()})
	}
	for _, set := range []string{"mark", "keymem", "bench", "vault", "paths", "deny", "renewal"} {
		cases = append(cases, refusal{[]string{"-set", set, "-link-kem", "none"}, requires})
	}
	for _, set := range []string{"compromise", "collude", "mailbox"} {
		cases = append(cases, refusal{[]string{"-set", set, "-link-kem", "none"}, "nodeview: invalid_"})
	}
	for _, c := range cases {
		status, _, stderr, dir := runCommand(t, c.args...)
		if status != 2 || !strings.Contains(stderr, c.want) {
			t.Errorf("%v: status %d, stderr %q, want 2 and %q", c.args, status, stderr, c.want)
		}
		empty(t, dir)
	}
	// both levels of memory together with both links, on any system: the plan
	// is built by hand, since the flag of the levels needs linux
	p := perfFlags{explicit: map[string]bool{}, kems: []link.KEM{link.KEMNone, link.KEMMLKEM1024}, parts: "latency", cores: "1", circuits: "1,2", ladder: "1,2", net: netCtx{profile: netProfile(t, "lan")}}
	p.explicit["perf-parts"] = true
	var errOut bytes.Buffer
	if _, code := planPerf(p, &errOut); runtime.GOOS == "linux" && (code != 2 || !strings.Contains(errOut.String(), "one key memory level")) {
		t.Errorf("both links at both levels: code %d, stderr %q", code, errOut.String())
	}
}

func TestABrokenKEMStopsTheCommand(t *testing.T) {
	prev := checkKEM
	t.Cleanup(func() { checkKEM = prev })
	checkKEM = func(jcrypto.CryptoProvider, link.KEM) error { return errors.New("the KEM does not agree with itself") }
	for _, set := range []string{"main", "perf"} {
		kem := "mlkem1024"
		if set == "perf" {
			kem = "none,mlkem1024"
		}
		status, _, stderr, dir := runCommand(t, "-set", set, "-link-kem", kem)
		if status != 1 || !strings.Contains(stderr, "does not agree with itself") {
			t.Errorf("%s: status %d, stderr %q, want 1", set, status, stderr)
		}
		empty(t, dir)
	}
}

// the plan over both links: c25519 over none and mlkem1024, GOST over none
// alone, the control first; with none alone the cells are those of the plan
// without the flag
func TestPerfCellsOverBothLinks(t *testing.T) {
	p := testPlan([]string{"latency", "chain"}, []string{"heap"}, []int{4, 8}, nil, nil, 1)
	bare := p.cells()
	p.kems = []link.KEM{link.KEMNone}
	if !slices.Equal(p.cells(), bare) {
		t.Error("none alone moves the cells")
	}
	p.kems = append(p.kems, link.KEMMLKEM1024)
	var got []string
	for _, c := range p.cells() {
		got = append(got, c.part+" "+c.suite.String()+" "+c.kem.String()+" "+c.stepLabel())
	}
	var want []string
	for part, steps := range [][]string{{"hops=1", "hops=2", "hops=3"}, {"flows=4", "flows=8"}} {
		for _, l := range []string{"c25519 none", "c25519 mlkem1024", "gost none"} {
			for _, s := range steps {
				want = append(want, p.parts[part]+" "+l+" "+s)
			}
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("cells %q, want %q", got, want)
	}
}

// the two links saturate apart: at flows 1 and 2 none is flat at 100 and
// mlkem1024 rises from 100 to 200
func TestPerfLinksSaturateApart(t *testing.T) {
	p := testPlan([]string{"chain"}, []string{"heap"}, []int{1, 2}, nil, nil, 1)
	p.kems = []link.KEM{link.KEMNone, link.KEMMLKEM1024}
	var rows []perfRow
	for r := range 3 {
		for flows := 1; flows <= 2; flows++ {
			a := synthRow(rowSpec{part: "chain", suite: "c25519", keymem: "heap", repeat: r, a: flows, value: 100})
			b := synthRow(rowSpec{part: "chain", suite: "c25519", keymem: "heap", repeat: r, a: flows, value: 100 * float64(flows)})
			b.LinkKEM = "mlkem1024"
			rows = append(rows, a, b)
		}
	}
	s := summarisePerf(rows, p)
	if s.Unplanned != 0 {
		t.Fatalf("%d unplanned rows", s.Unplanned)
	}
	sat := map[string]string{}
	for _, x := range s.Saturation {
		if x.Suite == "c25519" {
			sat[x.LinkKEM] = show(x.Sat, "%.0f") + " " + x.Reason
		}
	}
	if sat["none"] != "100 " || sat["mlkem1024"] != "- rising" || len(s.Saturation) != 3 {
		t.Errorf("saturation %v", sat)
	}
}

// every set that takes the flag over a hybrid link: its rows name the link and
// its runs are clean, which for cover includes that the labels agree with the
// frames the taps counted
func TestSetsOverAHybridLink(t *testing.T) {
	if testing.Short() {
		t.Skip("runs live chains")
	}
	start := time.Now()
	coarse := clockStep(func() time.Duration { return time.Since(start) }, 20) > coverClockLimit
	common := []string{"-flows", "2", "-hops", "2", "-link-kem", "mlkem1024"}
	for _, c := range []struct {
		set, prefix string
		args        []string
		rows        int
	}{
		{"main", "correlation-", []string{"-duration", "300ms", "-send", "30ms"}, 7},
		{"rates", "correlation-", []string{"-duration", "300ms", "-send", "30ms"}, 8},
		{"paced", "correlation-", []string{"-duration", "300ms", "-send", "30ms"}, 8},
		{"cover", "cells-", []string{"-duration", "1s", "-train", "1"}, 4},
		{"silent", "flows-", []string{"-duration", "1s", "-silent", "1"}, 2},
		{"conversation", "correlation-", []string{"-duration", "2s", "-peer-rate", "50ms", "-send", "200ms", "-bins", "10ms", "-claims", "1"}, 6},
	} {
		t.Run(c.set, func(t *testing.T) {
			if coarse && (c.set == "cover" || c.set == "silent") {
				t.Skip("the monotonic clock is too coarse for the set")
			}
			status, stdout, stderr, dir := runCommand(t, slices.Concat([]string{"-set", c.set}, common, c.args)...)
			if status != 0 {
				t.Fatalf("status %d, stderr %q", status, stderr)
			}
			rows := readNetReport[[]map[string]any](t, dir, c.prefix)
			if len(rows) != c.rows {
				t.Fatalf("%d rows, want %d", len(rows), c.rows)
			}
			for i, r := range rows {
				if r["link_kem"] != "mlkem1024" || r["relay_broken_circuits"] != 0.0 || r["relay_refused"] != 0.0 || r["broken_flows"] != 0.0 || c.set == "cover" && r["label_mismatch"] != false {
					t.Errorf("row %d: link_kem %v, broken %v, refused %v, broken flows %v, label mismatch %v", i, r["link_kem"], r["relay_broken_circuits"], r["relay_refused"], r["broken_flows"], r["label_mismatch"])
				}
			}
			if !strings.Contains(stdout, " kem=mlkem1024") {
				t.Errorf("the link is not printed:\n%s", stdout)
			}
		})
	}
}
