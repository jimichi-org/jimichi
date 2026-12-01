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

type hostSampler struct {
	cmd       *exec.Cmd
	out, stop string
	errOut    *strings.Builder
	done      chan error
}

func startHostSampler(t *testing.T, parent int) *hostSampler {
	t.Helper()
	ps, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("no powershell.exe")
	}
	dir := t.TempDir()
	s := &hostSampler{out: filepath.Join(dir, "hostload.log"), stop: filepath.Join(dir, "hostload.stop"), errOut: &strings.Builder{}, done: make(chan error, 1)}
	s.cmd = exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(".", "hostload.ps1"),
		"-Out", s.out, "-Stop", s.stop, "-ParentPid", strconv.Itoa(parent), "-Period", "1")
	s.cmd.Stderr = s.errOut
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { s.done <- s.cmd.Wait() }()
	t.Cleanup(func() { _ = s.cmd.Process.Kill() })
	return s
}

// Add-Type compiles the sampler first, which takes a moment of its own
func (s *hostSampler) waitLines(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if b, _ := os.ReadFile(s.out); strings.Count(string(b), "\n") >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no samples within 30 s; stderr %q", s.errOut.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (s *hostSampler) exited(t *testing.T, within time.Duration, why string) {
	t.Helper()
	select {
	case err := <-s.done:
		if err != nil {
			t.Fatalf("sampler: %v; stderr %q", err, s.errOut.String())
		}
	case <-time.After(within):
		t.Fatalf("the sampler did not stop %s", why)
	}
}

func (s *hostSampler) record(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(s.out)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if !strings.HasPrefix(lines[0], "# hostload-v1 os=windows ") || !strings.HasPrefix(lines[len(lines)-1], "# stop ") {
		t.Fatalf("record\n%s", b)
	}
	return lines
}

func fieldsOf(fields []string) map[string]string {
	kv := map[string]string{}
	for _, f := range fields {
		if k, v, ok := strings.Cut(f, "="); ok {
			kv[k] = v
		}
	}
	return kv
}

// T20: the sampler on this host for about 3 s at a period of 1 s, then its
// stop file: a hostload-v1 header, at least two samples, the monotonic clock
// rising, the total time of each interval within 5% of every processor busy or
// idle for its length, (Δtotal/hz)/(Δmono/qpf)/cpus in [0.95, 1.05], and the
// last line "# stop". The record names no process but the VM's: the header
// lists only vmmem*, vmwp and vmcompute, and a sample has only its counters
func TestHostloadSamplerOnWindows(t *testing.T) {
	s := startHostSampler(t, os.Getpid())
	s.waitLines(t, 4)
	if err := os.WriteFile(s.stop, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	s.exited(t, 10*time.Second, "on its stop file")
	lines := s.record(t)
	header := fieldsOf(strings.Fields(lines[0])[2:])
	if header["vmproc"] != "" {
		for _, p := range strings.Split(header["vmproc"], ",") {
			name, _, _ := strings.Cut(strings.ToLower(p), ":")
			if !strings.HasPrefix(name, "vmmem") && name != "vmwp" && name != "vmcompute" {
				t.Errorf("the header names %q", p)
			}
		}
	}
	num := func(s string) float64 {
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		return v
	}
	cpus, hz, qpf := num(header["cpus"]), num(header["hz"]), num(header["qpf"])
	keys := "busy mono self total vm vmaux vmother vmpids"
	var mono, total []float64
	for _, l := range lines[1 : len(lines)-1] {
		f := strings.Fields(l)
		if _, err := time.Parse(time.RFC3339Nano, f[0]); err != nil {
			t.Fatalf("wall %q: %v", f[0], err)
		}
		if len(f) != len(strings.Fields(keys))+1 {
			t.Fatalf("sample %q: want only %s", l, keys)
		}
		kv := fieldsOf(f[1:])
		for _, k := range strings.Fields(keys) {
			if _, ok := kv[k]; !ok {
				t.Fatalf("sample %q lacks %s", l, k)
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

// a sweep killed before its trap leaves no stop file: the sampler stops when
// the process it watches is gone, and refuses to start with no process to
// watch
func TestHostloadSamplerStopsWithItsParent(t *testing.T) {
	ping, err := exec.LookPath("ping.exe")
	if err != nil {
		t.Skip("no ping.exe")
	}
	parent := exec.Command(ping, "-n", "120", "127.0.0.1")
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	go func() { _ = parent.Wait(); close(gone) }()
	t.Cleanup(func() { _ = parent.Process.Kill() })
	s := startHostSampler(t, parent.Process.Pid)
	s.waitLines(t, 3)
	if err := parent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-gone
	s.exited(t, 10*time.Second, "when its parent was gone")
	s.record(t)

	s = startHostSampler(t, 0)
	select {
	case err := <-s.done:
		if err == nil {
			t.Fatal("the sampler ran with -ParentPid 0")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the sampler did not refuse -ParentPid 0")
	}
	if _, err := os.Stat(s.out); err == nil {
		t.Fatal("the sampler wrote a record with -ParentPid 0")
	}
}
