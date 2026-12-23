package keymem

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

// a body of 368 bytes: (368 - 32) / 2 = 168 zeroes, the marker in 168..199,
// 368 - 200 = 168 zeroes. What the buffer held before is gone
func TestE2EFeaturesAndBody(t *testing.T) {
	if bodyMarkerAt != 168 {
		t.Fatalf("marker at %d", bodyMarkerAt)
	}
	marker := bytes.Repeat([]byte{0xA7}, 32)
	body := bytes.Repeat([]byte{0xFF}, 368)
	fillBody(body, marker)
	want := append(append(make([]byte, 168), marker...), make([]byte, 168)...)
	if !bytes.Equal(body, want) {
		t.Fatalf("body %x", body)
	}
	if got := fmt.Sprint(e2eFeatures); got != "[fetch body_in body_out live_marker dead_marker swept_marker negative]" {
		t.Fatalf("features %v", got)
	}
}

// 4 policies x 4 points x 30 repeats = 480 trials a suite, every repeat a
// block of the 16 conditions, and the schedule a function of the seed
func TestPlanE2E(t *testing.T) {
	c := Config{Suite: jcrypto.SuiteGOST, Repeats: 30, Seed: 1}
	cells := planE2E(c)
	if len(cells) != 480 {
		t.Fatalf("%d cells", len(cells))
	}
	seen := map[string]int{}
	for i, cell := range cells {
		if cell.Order != i || cell.ID != uint64(i+1) || cell.Repeat != i/16 {
			t.Fatalf("cell %d: %+v", i, cell)
		}
		seen[fmt.Sprint(cell.Repeat, cell.Policy, cell.Checkpoint)]++
	}
	for _, policy := range []string{"none", "offheap,lock,dontdump,zero", "offheap,lock,dontdump,secret", "all"} {
		for _, point := range []string{"exchanged", "closed-now", "closed-1s", "closed-gc"} {
			for repeat := range 30 {
				if seen[fmt.Sprint(repeat, policy, point)] != 1 {
					t.Fatalf("repeat %d, %s, %s: %d", repeat, policy, point, seen[fmt.Sprint(repeat, policy, point)])
				}
			}
		}
	}
	if fmt.Sprint(planE2E(c)) != fmt.Sprint(cells) {
		t.Fatal("the same seed gave another schedule")
	}
}

// 31 planned trials of one condition: one whose circuit ended (workload_failed),
// so the match in its views does not count, and 30 more. R2 failed its control in 2, so 28 are evaluated and 1 + 2 = 3
// excluded; fetch in 7 of them is 7 / 28 = 0.25, whatever the number of copies.
// R1 is evaluated in 30: body_in in 3 is 3 / 30 = 0.1, body_out in none is 0.
// Wilson at 0.95, z^2 = 3.841459: 0 of 30 ends at z^2 / (30 + z^2) = 0.113513;
// 7 of 28 has the centre (0.25 + z^2/56) / (1 + z^2/28) = 0.318598 / 1.137195 =
// 0.280161 and the half width 1.959964 / 1.137195 * sqrt(0.1875/28 +
// z^2/3136) = 1.723507 * 0.089002 = 0.153396, so [0.126765, 0.433557]
func TestAggregateE2E(t *testing.T) {
	r := newE2EReport(Config{Suite: jcrypto.SuiteC25519, Repeats: 1, Seed: 1})
	row := r.Trials[0]
	row.Policy, row.Point = "all", "exchanged"
	r.Trials = nil
	lost := row
	lost.Status, lost.Views = "evaluated", []StretchView{{View: viewResident, Status: "evaluated", Counts: map[string]uint64{"fetch": 1}}}
	lost.exclude("workload_failed")
	r.Trials = append(r.Trials, lost)
	for i := range 30 {
		counts := func() map[string]uint64 {
			out := map[string]uint64{}
			for _, f := range e2eFeatures {
				out[f] = 0
			}
			return out
		}
		heap := StretchView{View: view, Status: "evaluated", Counts: counts()}
		resident := StretchView{View: viewResident, Status: "evaluated", Counts: counts()}
		if i < 3 {
			heap.Counts["body_in"] = 1
		}
		if i < 7 {
			resident.Counts["fetch"] = uint64(i + 1)
		}
		if i >= 28 {
			resident.Status, resident.Counts = "control_failed", nil
		}
		good := row
		good.Status, good.ErrorClass, good.Views = "evaluated", nil, []StretchView{heap, resident}
		r.Trials = append(r.Trials, good)
	}
	r.Manifest.Planned = 31
	if r.finish() == nil || r.Manifest.Evaluated != 30 || r.Manifest.Completion != "partial" {
		t.Fatalf("evaluated %d, %s", r.Manifest.Evaluated, r.Manifest.Completion)
	}
	near := func(p *float64, want float64) bool { return p != nil && math.Abs(*p-want) < 1e-9 }
	r2 := r.Summary["c25519/all/exchanged/"+viewResident]
	if r2.Planned != 31 || r2.Evaluated != 28 || r2.Excluded != 3 || r2.ExcludedByReason["workload_failed"] != 1 || r2.ExcludedByReason["control_failed"] != 2 {
		t.Fatalf("R2 %+v", r2)
	}
	six := func(p *float64, want float64) bool { return p != nil && math.Abs(*p-want) < 1e-6 }
	if f := r2.Features["fetch"]; f.TrialsWithMatch != 7 || !near(f.Proportion, 0.25) || !six(f.Low, 0.126765) || !six(f.High, 0.433557) {
		t.Fatalf("fetch %+v", f)
	}
	r1 := r.Summary["c25519/all/exchanged/"+view]
	if r1.Evaluated != 30 || r1.Excluded != 1 || !near(r1.Features["body_in"].Proportion, 0.1) || !near(r1.Features["body_out"].Proportion, 0) {
		t.Fatalf("R1 %+v", r1)
	}
	if f := r1.Features["body_out"]; !near(f.Low, 0) || !six(f.High, 0.113513) {
		t.Fatalf("body_out %+v", f)
	}
	r.Trials = r.Trials[:1]
	_ = r.finish()
	if f := r.Summary["c25519/all/exchanged/"+view].Features["fetch"]; f.Proportion != nil || f.Low != nil || f.High != nil {
		t.Fatalf("a share of no trial: %+v", f)
	}
}

func TestE2ELifecycle(t *testing.T) {
	for _, c := range []struct {
		name, point string
		closed      [3]bool
		requests    [3]uint64
		want        bool
	}{
		{"live to the end, requests go on", "exchanged", [3]bool{}, [3]uint64{6, 6, 8}, true},
		{"closed during the exports", "exchanged", [3]bool{false, false, true}, [3]uint64{6, 6, 6}, false},
		{"closed, one request before the end", "closed-now", [3]bool{false, true, true}, [3]uint64{6, 7, 7}, true},
		{"closed a second ago", "closed-1s", [3]bool{false, true, true}, [3]uint64{6, 6, 6}, true},
		{"closed, then collected", "closed-gc", [3]bool{false, true, true}, [3]uint64{6, 6, 6}, true},
		{"never closed before the collection", "closed-gc", [3]bool{}, [3]uint64{6, 6, 6}, false},
		{"never closed", "closed-now", [3]bool{}, [3]uint64{6, 6, 6}, false},
		{"closed too late", "closed-1s", [3]bool{false, false, true}, [3]uint64{6, 6, 6}, false},
		{"closed before the point", "closed-now", [3]bool{true, true, true}, [3]uint64{6, 6, 6}, false},
		{"a request after the close", "closed-1s", [3]bool{false, true, true}, [3]uint64{6, 6, 7}, false},
	} {
		class := ""
		if !c.want {
			class = "lifecycle_failed"
		}
		if got := e2eExclusion(false, c.point, c.closed, c.requests); got != class {
			t.Errorf("%s: %q", c.name, got)
		}
		if got := e2eExclusion(true, c.point, c.closed, c.requests); got != "workload_failed" {
			t.Errorf("%s, a circuit ended: %q", c.name, got)
		}
	}
}

// a report of 16 planned trials none of which ran: three files, a flat row per
// trial, null where nothing was measured
func TestE2EReportWrite(t *testing.T) {
	r := newE2EReport(Config{Suite: jcrypto.SuiteGOST, Repeats: 1, Seed: 1, Revision: strings.Repeat("0", 40)})
	if r.finish() == nil {
		t.Fatal("a series that did not run is complete")
	}
	dir, err := r.Write(t.TempDir())
	if err != nil || !strings.HasPrefix(filepath.Base(dir), "keymem-e2e-") {
		t.Fatalf("%s, %v", dir, err)
	}
	f, err := os.Open(filepath.Join(dir, "trials.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows := 0
	for s := bufio.NewScanner(f); s.Scan(); rows++ {
		var row map[string]any
		if err := json.Unmarshal(s.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		if row["schema"] != "keymem-e2e-v1" || row["suite"] != "gost" || row["status"] != "not_started" || row["link_kem"] != "none" {
			t.Fatalf("row %v", row)
		}
		for _, name := range []string{"views", "requests", "role", "automatic_gc", "closed", "body_gc"} {
			if v, ok := row[name]; !ok || v != nil {
				t.Fatalf("%s is %v", name, v)
			}
		}
	}
	if rows != 16 {
		t.Fatalf("%d rows", rows)
	}
	for _, name := range []string{"manifest.json", "summary.json"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !json.Valid(b) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
