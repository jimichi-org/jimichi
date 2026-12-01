package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// T20: the sampler on this host for about 3 s at a period of 1 s, then its
// stop file: a hostload-v1 header, at least two samples, the monotonic clock
// rising, the total time of each interval within 5% of every processor busy or
// idle for its length, (Δtotal/hz)/(Δmono/qpf)/cpus in [0.95, 1.05], and the
// last line "# stop"
func TestHostloadSamplerOnWindows(t *testing.T) {
	ps, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("no powershell.exe")
	}
	dir := t.TempDir()
	out, stop := filepath.Join(dir, "hostload.log"), filepath.Join(dir, "hostload.stop")
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(".", "hostload.ps1"),
		"-Out", out, "-Stop", stop, "-ParentPid", strconv.Itoa(os.Getpid()), "-Period", "1")
	var errOut strings.Builder
	cmd.Stderr = &errOut
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	// Add-Type compiles the sampler first, which takes a moment of its own
	deadline := time.Now().Add(30 * time.Second)
	for {
		if b, _ := os.ReadFile(out); strings.Count(string(b), "\n") >= 4 {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatalf("no samples within 30 s; stderr %q", errOut.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err := os.WriteFile(stop, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("sampler: %v; stderr %q", err, errOut.String())
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("the sampler did not stop on its stop file")
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	header := map[string]string{}
	for _, f := range strings.Fields(lines[0])[2:] {
		if k, v, ok := strings.Cut(f, "="); ok {
			header[k] = v
		}
	}
	if !strings.HasPrefix(lines[0], "# hostload-v1 os=windows ") || !strings.HasPrefix(lines[len(lines)-1], "# stop ") {
		t.Fatalf("record\n%s", b)
	}
	num := func(s string) float64 {
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		return v
	}
	cpus, hz, qpf := num(header["cpus"]), num(header["hz"]), num(header["qpf"])
	var mono, total []float64
	for _, l := range lines[1 : len(lines)-1] {
		f := strings.Fields(l)
		if _, err := time.Parse(time.RFC3339Nano, f[0]); err != nil {
			t.Fatalf("wall %q: %v", f[0], err)
		}
		kv := map[string]string{}
		for _, p := range f[1:] {
			if k, v, ok := strings.Cut(p, "="); ok {
				kv[k] = v
			}
		}
		mono, total = append(mono, num(kv["mono"])), append(total, num(kv["total"]))
	}
	if len(mono) < 2 {
		t.Fatalf("%d samples", len(mono))
	}
	for i := 1; i < len(mono); i++ {
		dt := (mono[i] - mono[i-1]) / qpf
		if !(dt > 0) {
			t.Fatalf("mono did not rise: %v", mono)
		}
		if ratio := (total[i] - total[i-1]) / hz / dt / cpus; ratio < 0.95 || ratio > 1.05 {
			t.Errorf("interval %d: total over the processors %.4f", i, ratio)
		}
	}
}
