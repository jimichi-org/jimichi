package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab/perf"
	"github.com/jimichi-org/jimichi/link"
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

func TestChildOverAnotherLinkIsRefused(t *testing.T) {
	c := perfCell{part: "node", kem: link.KEMMLKEM1024}
	for said, ok := range map[string]bool{"mlkem1024": true, "none": false, "": false} {
		if err := sameLink(perf.Ready{LinkKEM: said}, c); (err == nil) != ok {
			t.Errorf("a child over %q for a cell over %v: %v", said, c.kem, err)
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

	var timed []perfRow
	for i, k := range kems {
		r := synthRow(rowSpec{part: "latency", suite: "c25519", keymem: "heap", repeat: i, a: 1, value: []float64{100, 110, 900, 120}[i]})
		r.LinkKEM = k
		timed = append(timed, r)
	}
	for _, l := range summarisePerf(timed, testPlan([]string{"latency"}, []string{"heap"}, nil, nil, nil, 1)).Lines {
		if l.LinkKEM != "none" || l.Suite == "c25519" && *l.Hops == 1 && l.Runs != 3 {
			t.Errorf("perf: %s", encode(t, l))
		}
	}
}
