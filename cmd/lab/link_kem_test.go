package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab"
)

// report structs that name a suite and measure no link: the benchmarks of relay
// and wire, the denial of a transcript, the container and the password stretch
var withoutALink = map[string]bool{"benchRow": true, "benchExpected": true, "denyReport": true, "VaultReport": true, "StretchTrial": true, "StretchManifest": true}

// every row and every summary that names its suite names the KEM of its links
func TestReportsNameTheLinkKEM(t *testing.T) {
	seen := 0
	for _, pattern := range []string{"*.go", "../../lab/keymem/report.go", "../../lab/keymem/stretch.go", "../../lab/scenario/*.go"} {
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
	if seen < 18 {
		t.Fatalf("%d report structs found, want the 18 with a suite and a link", seen)
	}
}

func TestReportsCarryTheKEMOfTheHarness(t *testing.T) {
	want := lab.LinkKEM.String()
	if want != "none" {
		t.Fatalf("the harness runs %s: its rows no longer compare with the recorded series", want)
	}
	res, _ := analyse(syntheticRun(0, 0), "none", 100*time.Millisecond)
	if res.LinkKEM != want || setupFailedResult(lab.Config{}, "none", time.Second).LinkKEM != want {
		t.Errorf("a row says %q, want %q", res.LinkKEM, want)
	}
	run := syntheticRun(0, 0)
	run.Silent = make([]bool, len(run.Entry))
	if got := silentBase(run, "add-1x").LinkKEM; got != want {
		t.Errorf("a silent row says %q, want %q", got, want)
	}
	if got := summarise([]result{res}, 0.001)[0]; got.LinkKEM != want || got.Unflagged.LinkKEM != want {
		t.Errorf("a line says %q, want %q", got.LinkKEM, want)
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
	pairs := -1
	for _, ts := range summarisePlan(clock, plan, 0.2, 1).Tests {
		if ts.Family == "clock" && ts.Name == "lda_auc" {
			pairs = ts.Pairs
		}
	}
	if pairs != 3 {
		t.Errorf("clock: %d pairs, want the 3 repeats over the classical link", pairs)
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

	var perf []perfRow
	for i, k := range kems {
		r := synthRow(rowSpec{part: "latency", suite: "c25519", keymem: "heap", repeat: i, a: 1, value: []float64{100, 110, 900, 120}[i]})
		r.LinkKEM = k
		perf = append(perf, r)
	}
	for _, l := range summarisePerf(perf, testPlan([]string{"latency"}, []string{"heap"}, nil, nil, nil, 1)).Lines {
		if l.LinkKEM != "none" || l.Suite == "c25519" && *l.Hops == 1 && l.Runs != 3 {
			t.Errorf("perf: %s", encode(t, l))
		}
	}
}
