//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jimichi-org/jimichi/lab/perf"
)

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
