//go:build linux

package perf

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/cputime"
	"github.com/jimichi-org/jimichi/lab/metrics"
	"golang.org/x/sys/unix"
)

func TestParseListKnownAnswer(t *testing.T) {
	got, err := parseList("0-2,5,7-8\n")
	if err != nil || !slices.Equal(got, []int{0, 1, 2, 5, 7, 8}) {
		t.Fatalf("parseList = %v, %v, want [0 1 2 5 7 8]", got, err)
	}
}

func TestChildPinsAndReports(t *testing.T) {
	allowed := Allowed()
	if len(allowed) < 2 {
		t.Skipf("%d allowed cpus, the test needs 2", len(allowed))
	}
	cpu := allowed[len(allowed)-1]
	dir := t.TempDir()
	child, err := Spawn(context.Background(), ChildConfig{Suite: jcrypto.SuiteC25519, KeyMem: "nolock", CPUs: []int{cpu}, Dir: dir})
	if err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	defer child.Kill()
	ready := child.Ready()
	if !ready.AffinityOK || ready.GOMAXPROCS != 1 || !slices.Equal(ready.CPUs, []int{cpu}) {
		t.Fatalf("ready %+v, want affinity on cpu %d and gomaxprocs 1", ready, cpu)
	}
	if ready.Dumpable == nil || *ready.Dumpable != 0 {
		t.Fatalf("ready dumpable %v, want 0: the child holds relay keys", ready.Dumpable)
	}
	before, err := child.Snap()
	if err != nil {
		t.Fatalf("Snap: %v", err)
	}
	node := child.Node()
	if _, err := lab.Execute(lab.Config{Hops: 1, Flows: 2, Window: 2, Duration: 300 * time.Millisecond, Exit: &node, Seed: 2}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	after, err := child.Snap()
	if err != nil {
		t.Fatalf("Snap: %v", err)
	}
	final, err := child.Close()
	if err != nil {
		t.Fatalf("Close: %v; %s", err, child.Stderr())
	}
	for _, s := range []Snapshot{before, after, final} {
		if !s.AffinityOK || s.GOMAXPROCS != 1 {
			t.Fatalf("snapshot %+v: every thread on cpu %d with gomaxprocs 1 expected", s, cpu)
		}
	}
	if after.Counters.Delivered <= before.Counters.Delivered || after.MonoNs <= before.MonoNs || after.CPUNs < before.CPUNs || final.MonoNs < after.MonoNs {
		t.Fatalf("snapshots do not grow: %+v, %+v, %+v", before, after, final)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("the child left %d entries in its working directory (%v)", len(entries), err)
	}
}

func TestChildLockedUnderAll(t *testing.T) {
	if budget, err := secmem.MemlockBudget(); err != nil || budget < 1<<20 {
		t.Skipf("memlock budget %d below 1 MiB (%v)", budget, err)
	}
	for _, c := range []struct {
		level  string
		locked bool
	}{{"all", true}, {"nolock", false}} {
		child, err := Spawn(context.Background(), ChildConfig{Suite: jcrypto.SuiteC25519, KeyMem: c.level})
		if err != nil {
			t.Fatalf("%s: Spawn: %v", c.level, err)
		}
		locked, dumpable := child.Ready().Locked, child.Ready().Dumpable
		if _, err := child.Close(); err != nil {
			t.Fatalf("%s: Close: %v", c.level, err)
		}
		if locked != c.locked || dumpable == nil || *dumpable != 0 {
			t.Fatalf("%s: locked %v, dumpable %v, want locked %v and dumpable 0", c.level, locked, dumpable, c.locked)
		}
	}
}

// both levels harden the child, so they differ only in Lock
func TestChildIsNotDumpable(t *testing.T) {
	child, err := Spawn(context.Background(), ChildConfig{Suite: jcrypto.SuiteC25519, KeyMem: "nolock", Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	defer child.Kill()
	if d := child.Ready().Dumpable; d == nil || *d != 0 {
		t.Fatalf("dumpable %v, want 0", d)
	}
	if _, err := child.Close(); err != nil {
		t.Fatalf("Close: %v; %s", err, child.Stderr())
	}
}

// HostTimesSets in one read: the sums of idle and iowait and every other
// column only grow; idle and iowait alone may not, since a share of iowait
// moves to idle when a CPU leaves idle, so they only go to the log
func TestHostReadsMonotone(t *testing.T) {
	cpus := Allowed()
	a, ok := HostTimesSets(cpus, cpus[:1])
	cpuA, okA := cputime.Process()
	taskA, okT := HostTask(cpus)
	if !ok || !okA || len(a) != 2 {
		t.Fatal("HostTimesSets or cputime.Process unreadable on linux")
	}
	deadline := time.Now().Add(50 * time.Millisecond)
	for time.Now().Before(deadline) {
	}
	b, ok := HostTimesSets(cpus, cpus[:1])
	cpuB, okB := cputime.Process()
	if !ok || !okB {
		t.Fatal("HostTimesSets or cputime.Process unreadable on linux")
	}
	for i := range a {
		d := b[i].Sub(a[i])
		t.Logf("set %d: idle %v, iowait %v", i, d.Idle, d.Iowait)
		for name, v := range map[string]time.Duration{"user": d.User, "nice": d.Nice, "system": d.System, "idle+iowait": d.Idle + d.Iowait,
			"irq": d.Irq, "softirq": d.Softirq, "steal": d.Steal, "process": cpuB - cpuA} {
			if v < 0 {
				t.Fatalf("set %d: %s went back by %v", i, name, -v)
			}
		}
	}
	if okT {
		taskB, ok := HostTask(cpus)
		if !ok || taskB < taskA {
			t.Fatalf("rq_cpu_time %v then %v (%v)", taskA, taskB, ok)
		}
	} else {
		t.Log("/proc/schedstat not readable")
	}
	pids := FindKsoftirqd(cpus)
	if pids == nil {
		t.Skip("ksoftirqd not visible from this pid namespace")
	}
	x, okX := TaskCPU(pids)
	y, okY := TaskCPU(pids)
	if !okX || !okY || y < x {
		t.Fatalf("ksoftirqd run time %v then %v", x, y)
	}
}

func TestKernelAccountingReads(t *testing.T) {
	release, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	_, errProc := os.Stat("/proc/config.gz")
	_, errBoot := os.Stat("/boot/config-" + strings.TrimSpace(string(release)))
	if errProc != nil && errBoot != nil {
		t.Skip("no kernel config on this host")
	}
	a, ok := KernelAccounting()
	if !ok || a.Source == "" {
		t.Fatalf("KernelAccounting = %+v, %v with a config present", a, ok)
	}
	t.Logf("accounting %+v, idle exact %v, irq time %v", a, a.IdleExact(), a.IrqTimeOn())
}

// one side only: busy time from idle on a CPU covers the processor time of a
// process pinned there. The tick truncation of 2 columns over 3 s is
// NoiseBound(2, 1, 10 ms, 0, 3 s) = 0.02/3 = 0.0067 cores, and 0.01 leaves room
// for the reading brackets; foreign work on the CPU and wakeups from idle only
// raise busy, so there is no upper check
func TestIdleBusyCoversTheProcess(t *testing.T) {
	allowed := Allowed()
	if len(allowed) < 2 {
		t.Skipf("%d allowed cpus, the test needs 2", len(allowed))
	}
	if a, ok := KernelAccounting(); ok && !a.IdleExact() {
		t.Skipf("idle is sampled on this kernel: %+v", a)
	}
	c := allowed[len(allowed)-1]
	t0 := time.Now()
	a, okA := HostTimesSets([]int{c})
	taskA, _ := HostTask([]int{c})
	cmd := exec.Command(os.Args[0], burstArg, strconv.Itoa(c))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("burst: %v", err)
	}
	beforePin, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		t.Fatalf("burst printed %q: %v", out, err)
	}
	b, okB := HostTimesSets([]int{c})
	taskB, okT := HostTask([]int{c})
	wall := time.Since(t0)
	if !okA || !okB {
		t.Fatal("HostTimesSets unreadable on linux")
	}
	d := b[0].Sub(a[0])
	busy, _ := metrics.BusyFromIdle(1, wall, d.Idle+d.Iowait, 0)
	// the start of the process ran wherever the scheduler put it, before Pin
	own := cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime() - time.Duration(beforePin)
	busyShare, ownShare := float64(busy)/float64(wall), float64(own)/float64(wall)
	t.Logf("cpu %d over %v: busy by idle %.4f, process %.4f, tick %.4f", c, wall, busyShare, ownShare, float64(d.Worked())/float64(wall))
	if okT {
		t.Logf("rq_cpu_time %.4f", float64(taskB-taskA)/float64(wall))
	}
	if busyShare < ownShare-0.01 {
		t.Fatalf("busy by idle %.4f below the process %.4f by more than 0.01", busyShare, ownShare)
	}
}

func startPinnedHeartbeat(t *testing.T) *Heartbeat {
	t.Helper()
	hb, err := StartHeartbeat(context.Background(), Allowed()[0])
	if err != nil {
		t.Fatalf("StartHeartbeat: %v", err)
	}
	t.Cleanup(func() { _ = hb.Close() })
	return hb
}

func mark(t *testing.T, hb *Heartbeat) Beat {
	t.Helper()
	b, err := hb.Mark()
	if err != nil {
		t.Fatalf("Mark: %v", err)
	}
	return b
}

// a stop of 300 ms gives one wakeup late by 300 - p at least, so lost grows by
// 300 - 10 - 5 = 285 ms at least and maxLate is 290 ms at least. The same pair
// without a stop must lose under half of that, 142 ms: a loose bound, since
// the CPU may be shared with other tests, but no stop of 300 ms passes it
func TestHeartbeatSeesAStoppedProcess(t *testing.T) {
	hb := startPinnedHeartbeat(t)
	a := mark(t, hb)
	if err := syscall.Kill(hb.p.pid, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if err := syscall.Kill(hb.p.pid, syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	b := mark(t, hb)
	lost := time.Duration(b.LostNs - a.LostNs)
	if lost < 285*time.Millisecond || time.Duration(b.MaxLateNs) < 290*time.Millisecond {
		t.Fatalf("lost %v and maxLate %v over a 300 ms stop, want at least 285 and 290 ms", lost, time.Duration(b.MaxLateNs))
	}
	c := mark(t, hb)
	time.Sleep(300 * time.Millisecond)
	d := mark(t, hb)
	lost = time.Duration(d.LostNs - c.LostNs)
	t.Logf("lost %v over 300 ms without a stop", lost)
	if lost >= 142*time.Millisecond {
		t.Fatalf("lost %v over 300 ms without a stop, want under 142 ms", lost)
	}
}

// 20 marks 200 ms apart are 400 wakeups: marks alone must not add up to a
// stall. The bound is the chain limit of 100 ms, loose since the CPU may be
// shared with other tests; the value goes to the log
func TestHeartbeatSparseMarks(t *testing.T) {
	hb := startPinnedHeartbeat(t)
	first := mark(t, hb)
	last := first
	for range 19 {
		time.Sleep(200 * time.Millisecond)
		last = mark(t, hb)
	}
	lost := time.Duration(last.LostNs - first.LostNs)
	t.Logf("lost %v over 20 sparse marks", lost)
	if lost >= 100*time.Millisecond {
		t.Fatalf("lost %v over 20 sparse marks, want under 100 ms", lost)
	}
}

func TestHeartbeatIsPinned(t *testing.T) {
	hb := startPinnedHeartbeat(t)
	mark(t, hb)
	cpu := Allowed()[0]
	if r := hb.Ready(); !r.Pinned || r.CPU != cpu {
		t.Fatalf("ready %+v, want pinned on cpu %d", r, cpu)
	}
	entries, err := os.ReadDir(filepath.Join("/proc", strconv.Itoa(hb.p.pid), "task"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("threads of the heartbeat: %v", err)
	}
	want := cpuSet([]int{cpu})
	for _, e := range entries {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		var set unix.CPUSet
		if err := unix.SchedGetaffinity(tid, &set); err != nil {
			t.Fatalf("thread %d: %v", tid, err)
		}
		if set != want {
			t.Fatalf("thread %d of the heartbeat runs on %v, want only cpu %d", tid, set, cpu)
		}
	}
}

func TestVirtualizedReads(t *testing.T) {
	if _, ok := Virtualized(); !ok {
		t.Fatal("Virtualized could not read /proc/cpuinfo")
	}
}

func TestSpareLeavesTheReservedCore(t *testing.T) {
	allowed := Allowed()
	spare := Spare()
	if slices.Contains(spare, allowed[0]) {
		t.Fatalf("spare %v holds cpu %d, the heartbeat's", spare, allowed[0])
	}
	for _, c := range spare {
		if !slices.Contains(allowed, c) {
			t.Fatalf("spare %v holds cpu %d outside the allowed %v", spare, c, allowed)
		}
	}
	if topo, err := Topology(1); err == nil {
		for _, c := range append(slices.Clone(topo.Node), topo.Load...) {
			if !slices.Contains(spare, c) {
				t.Fatalf("cpu %d of the topology %+v is not spare %v", c, topo, spare)
			}
		}
	}
}

func TestTopologyLeavesTheFirstCoreAlone(t *testing.T) {
	topo, err := Topology(1)
	if err != nil {
		t.Skipf("Topology(1): %v", err)
	}
	first := Allowed()[0]
	for _, c := range append(append(slices.Clone(topo.Node), topo.Siblings...), topo.Load...) {
		if c == first {
			t.Fatalf("cpu %d, the smallest allowed, was handed out: %+v", first, topo)
		}
	}
	if len(topo.Node) != 1 || len(topo.Load) < 1 {
		t.Fatalf("topology %+v: one node cpu and some load expected", topo)
	}
}
