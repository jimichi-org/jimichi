//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/perf"
)

// without -net the node part plans, and its configuration, an external exit
// on the network of the plan, passes the check of lab
func TestPerfNodeWithoutNetPassesTheCheck(t *testing.T) {
	if _, err := perf.Topology(1); errors.Is(err, perf.ErrCoresUnavailable) {
		t.Skipf("cores_unavailable: %v", err)
	}
	lan, err := lab.ParseProfiles("lan")
	if err != nil {
		t.Fatal(err)
	}
	f := perfFlags{explicit: map[string]bool{"perf-parts": true, "perf-keymem": true},
		parts: "node", keymem: "nolock", cores: "1", circuits: "1,2", ladder: "4,8", inflight: 2,
		warmup: 100 * time.Millisecond, duration: time.Second, flows: 4, send: 20 * time.Millisecond,
		plateau: 0.05, margin: 0.05, maxForeign: 0.25, maxStall: 100 * time.Millisecond,
		maxStallLatency: 25 * time.Millisecond, quiet: 100 * time.Millisecond,
		repeats: 1, seed: 1, rev: testRev, out: t.TempDir(), net: netCtx{profile: lan[0]}}
	var errOut bytes.Buffer
	plan, code := planPerf(f, &errOut)
	if code != 0 {
		t.Fatalf("planPerf exit %d: %s", code, errOut.String())
	}
	cfg := lab.Config{Hops: 3, Flows: 2, Window: plan.inflight, FullPayload: true, Exit: &client.Node{}, Net: plan.net.profile.Network}
	if err := lab.Validate(cfg); err != nil {
		t.Fatalf("the node part under lan: %v", err)
	}
}

// a runner with few CPUs and SMT has nothing left for the load once the
// controller's core and the siblings are reserved; that is a skip, not a fault
func TestPerfNodeFromTheCommandLine(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a pinned child for seconds")
	}
	if _, err := perf.Topology(1); errors.Is(err, perf.ErrCoresUnavailable) {
		t.Skipf("cores_unavailable: %v", err)
	} else if err != nil {
		t.Fatalf("Topology: %v", err)
	}
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	args := []string{"-set", "perf", "-perf-parts", "node", "-perf-cores", "1", "-perf-circuits", "1,2", "-perf-keymem", "nolock",
		"-duration", "1s", "-perf-warmup", "100ms", "-perf-inflight", "2", "-repeats", "1", "-perf-quiet", "200ms", "-rev", testRev, "-out", dir}
	if code := command(args, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	files, _ := filepath.Glob(filepath.Join(dir, "perf-*.json"))
	if len(files) != 1 {
		t.Fatalf("reports %v", files)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2*2+1 {
		t.Fatalf("%d rows, want 4 and a warmup", len(rows))
	}
	// noise and the class rest on exact idle; on another kernel they are
	// undefined, which is logged and not a fault. A stall is not asserted:
	// a CI runner may stop
	acc, ok := perf.KernelAccounting()
	exact := ok && acc.IdleExact()
	for _, r := range rows {
		if r["affinity_ok"] != true || r["node_dumpable"] != 0.0 || r["stall_pinned"] != true {
			t.Fatalf("row affinity %v, node_dumpable %v, stall_pinned %v: want a pinned, hardened child and a pinned heartbeat", r["affinity_ok"], r["node_dumpable"], r["stall_pinned"])
		}
		for _, k := range []string{"foreign_pre_cores", "foreign_post_cores", "foreign_run_cores", "host_idle_s", "window_started_at", "stall_lost_ms"} {
			if r[k] == nil || r[k] == "" {
				t.Fatalf("row %s %v, want a value", k, r[k])
			}
		}
		if !exact {
			t.Logf("accounting %+v (%v): noise_checked %v, node_busy_utilisation %v, bound %q", acc, ok, r["noise_checked"], r["node_busy_utilisation"], r["bound"])
			continue
		}
		if r["noise_checked"] != true || r["node_busy_utilisation"] == nil || r["bound"] == "" || r["bound"] == nil {
			t.Fatalf("row noise_checked %v, node_busy_utilisation %v, bound %v: want all on a tickless kernel", r["noise_checked"], r["node_busy_utilisation"], r["bound"])
		}
	}
}

// the rows of a series live to its end, so a row that holds its run keeps the
// samples of every run until memory runs out. Each echo leaves its latency,
// completion time and flow (3 x 8 bytes) in the run, so a retained run keeps 24
// bytes per echo or more. The first run of a process leaves one-time setup of
// its own, so it runs before the baseline
func TestPerfRowKeepsNoRun(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a chain for seconds")
	}
	f := perfFlags{explicit: map[string]bool{"perf-parts": true, "perf-keymem": true, "perf-flows": true},
		parts: "chain", keymem: "nolock", cores: "1,2", circuits: "1,2", ladder: "4,8", inflight: 8,
		warmup: 100 * time.Millisecond, duration: time.Second, flows: 4, send: 20 * time.Millisecond,
		plateau: 0.05, margin: 0.05, maxForeign: 0.25, maxStall: 100 * time.Millisecond,
		maxStallLatency: 25 * time.Millisecond, quiet: 100 * time.Millisecond,
		claims: 1, repeats: 1, seed: 1, rev: testRev, out: t.TempDir()}
	var errOut bytes.Buffer
	plan, code := planPerf(f, &errOut)
	if code != 0 {
		t.Fatalf("planPerf exit %d: %s", code, errOut.String())
	}
	env := perfEnvironment(plan)
	cell := plan.cells()[0]
	if _, err := runPerfCell(plan, env, cell, 0, nil); err != nil {
		t.Fatalf("first run: %v", err)
	}
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	rows := []perfRow{}
	echoes := 0
	for r := range 3 {
		row, err := runPerfCell(plan, env, cell, r, nil)
		if err != nil {
			t.Fatalf("run %d: %v", r, err)
		}
		rows = append(rows, row)
		echoes += row.perfChain.Echoes
	}
	var after runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)
	kept := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if echoes == 0 {
		t.Fatal("no echoes")
	}
	t.Logf("%d rows keep %d bytes over %d echoes", len(rows), kept, echoes)
	if kept >= int64(24*echoes) {
		t.Fatalf("%d rows keep %d bytes over %d echoes: a row holds its run", len(rows), kept, echoes)
	}
	runtime.KeepAlive(rows)
}

// the middle part on the command line: a pinned child as node 1 of three, the
// entry and exit in the parent. keys_locked stays null, since the generator's
// relays run under nolock, and the middle reports what it forwarded
func TestPerfMiddleFromTheCommandLine(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a pinned child for seconds")
	}
	if _, err := perf.Topology(1); errors.Is(err, perf.ErrCoresUnavailable) {
		t.Skipf("cores_unavailable: %v", err)
	} else if err != nil {
		t.Fatalf("Topology: %v", err)
	}
	var out, errOut bytes.Buffer
	if code := command([]string{"-set", "perf", "-perf-parts", "middle", "-net", "wan30", "-rev", testRev}, &out, &errOut); code != 2 ||
		!bytes.Contains(errOut.Bytes(), []byte("runs only with -perf-parts latency")) {
		t.Fatalf("middle under wan30: exit %d, stderr %q", code, errOut.String())
	}
	dir := t.TempDir()
	out.Reset()
	errOut.Reset()
	args := []string{"-set", "perf", "-perf-parts", "middle", "-perf-cores", "1", "-perf-circuits", "1,2", "-perf-keymem", "nolock",
		"-duration", "1s", "-perf-warmup", "100ms", "-perf-inflight", "2", "-repeats", "1", "-perf-quiet", "200ms", "-rev", testRev, "-out", dir}
	if code := command(args, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	files, _ := filepath.Glob(filepath.Join(dir, "perf-*.json"))
	if len(files) != 1 {
		t.Fatalf("reports %v", files)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2*2+1 {
		t.Fatalf("%d rows, want 4 and a warmup", len(rows))
	}
	for _, r := range rows {
		if r["part"] != "middle" || r["keys_locked"] != nil || r["local_relays"] != 2.0 || r["affinity_ok"] != true {
			t.Fatalf("row part %v, keys_locked %v, local_relays %v, affinity_ok %v", r["part"], r["keys_locked"], r["local_relays"], r["affinity_ok"])
		}
		fwd, ok := r["node_forwarded"].(float64)
		if !ok || fwd <= 0 || r["node_delivered"] != 0.0 || r["node_cells_per_s"] == nil {
			t.Fatalf("row node_forwarded %v, node_delivered %v, node_cells_per_s %v", r["node_forwarded"], r["node_delivered"], r["node_cells_per_s"])
		}
	}
}

// both links through a pinned child: the node of each cell runs its links over
// the KEM of the cell, or the run ends at spawn, and passes cells
func TestPerfNodeOverBothLinksFromTheCommandLine(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a pinned child for seconds")
	}
	if _, err := perf.Topology(1); errors.Is(err, perf.ErrCoresUnavailable) {
		t.Skipf("cores_unavailable: %v", err)
	} else if err != nil {
		t.Fatalf("Topology: %v", err)
	}
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	args := []string{"-set", "perf", "-perf-parts", "node", "-link-kem", "none,mlkem1024", "-perf-cores", "1", "-perf-circuits", "1,2", "-perf-keymem", "nolock",
		"-duration", "1s", "-perf-warmup", "100ms", "-perf-inflight", "2", "-repeats", "1", "-perf-quiet", "200ms", "-rev", testRev, "-out", dir}
	if code := command(args, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	rows := readNetReport[[]map[string]any](t, dir, "perf-")
	if len(rows) != 3*2+1 {
		t.Fatalf("%d rows, want two steps of three pairs and a warmup", len(rows))
	}
	over := map[string]int{}
	for _, r := range rows {
		if r["warmup"] == false {
			over[r["suite"].(string)+" "+r["link_kem"].(string)]++
		}
		if r["node_delivered"].(float64) == 0 || r["relay_broken_circuits"] != 0.0 {
			t.Errorf("%v over %v: delivered %v, broken %v", r["suite"], r["link_kem"], r["node_delivered"], r["relay_broken_circuits"])
		}
	}
	if over["c25519 none"] != 2 || over["c25519 mlkem1024"] != 2 || over["gost none"] != 2 {
		t.Errorf("rows %v, want two of each pair", over)
	}
}
