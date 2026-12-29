package perf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"runtime/metrics"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/cputime"
)

// the protocol without pinning, on any system: the child serves a chain of one
// node, its counters and clocks only grow, and the final snapshot comes on EOF
func TestChildServesAChainOfOneNode(t *testing.T) {
	child, err := Spawn(context.Background(), ChildConfig{Suite: jcrypto.SuiteC25519, KeyMem: "nolock", Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	defer child.Kill()
	before, err := child.Snap()
	if err != nil {
		t.Fatalf("Snap: %v; %s", err, child.Stderr())
	}
	node := child.Node()
	run, err := lab.Execute(lab.Config{Hops: 1, Flows: 2, Window: 2, FullPayload: true, Duration: 300 * time.Millisecond, Exit: &node, Seed: 1})
	if err != nil {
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
	if len(run.Latency) == 0 || run.LocalRelays != 0 {
		t.Fatalf("%d echoes and %d local relays, want echoes through the child alone", len(run.Latency), run.LocalRelays)
	}
	if after.Counters.Delivered <= before.Counters.Delivered || final.Counters.Delivered < after.Counters.Delivered {
		t.Fatalf("delivered %d, %d, %d: want growth", before.Counters.Delivered, after.Counters.Delivered, final.Counters.Delivered)
	}
	if after.MonoNs <= before.MonoNs || final.MonoNs < after.MonoNs || after.CPUNs < before.CPUNs {
		t.Fatalf("clocks %d, %d, %d and cpu %d, %d: want growth", before.MonoNs, after.MonoNs, final.MonoNs, before.CPUNs, after.CPUNs)
	}
}

// the child sweeps by its own clock with no circuit at all, and does not with
// the period at zero or where the build cannot erase; it takes no negative one
func TestChildSweeps(t *testing.T) {
	for _, every := range []time.Duration{10 * time.Millisecond, 0} {
		child, err := Spawn(context.Background(), ChildConfig{Suite: jcrypto.SuiteC25519, KeyMem: "nolock", SweepEvery: every, Dir: t.TempDir()})
		if err != nil {
			t.Fatalf("Spawn: %v", err)
		}
		defer child.Kill()
		time.Sleep(500 * time.Millisecond)
		s, err := child.Close()
		if err != nil {
			t.Fatalf("Close: %v; %s", err, child.Stderr())
		}
		if want := every > 0 && secmem.SecretAvailable(); (s.Forced > 1) != want || want && s.GCPauseMaxNs <= 0 {
			t.Fatalf("sweep every %v: %d forced collections, longest pause %d ns, want sweeps: %v", every, s.Forced, s.GCPauseMaxNs, want)
		}
	}
	if c, err := Spawn(context.Background(), ChildConfig{Suite: jcrypto.SuiteC25519, KeyMem: "nolock", SweepEvery: -1}); err == nil {
		c.Kill()
		t.Fatal("a negative period accepted")
	}
}

// edges 0, 1, 2 and 4 s with 5, 3 and 0 values: the highest bucket in use is
// [1, 2), so 2 s; with one value in a last bucket [2, +Inf) its lower edge, 2 s;
// nothing gives 0
func TestTopOfHistogram(t *testing.T) {
	for _, c := range []struct {
		counts  []uint64
		buckets []float64
		want    time.Duration
	}{
		{[]uint64{5, 3, 0}, []float64{0, 1, 2, 4}, 2 * time.Second},
		{[]uint64{0, 0, 1}, []float64{0, 1, 2, math.Inf(1)}, 2 * time.Second},
		{[]uint64{0, 0, 0}, []float64{0, 1, 2, 4}, 0},
	} {
		if got := topOf(&metrics.Float64Histogram{Counts: c.counts, Buckets: c.buckets}); got != c.want {
			t.Errorf("topOf(%v, %v) = %v, want %v", c.counts, c.buckets, got, c.want)
		}
	}
}

func TestChildEnvIsMinimal(t *testing.T) {
	t.Setenv("GOTRACEBACK", "crash")
	t.Setenv("GOGC", "off")
	want := []string{"PATH=" + os.Getenv("PATH"), "GOTRACEBACK=none"}
	if runtime.GOOS == "windows" {
		want = append(want, "SYSTEMROOT="+os.Getenv("SYSTEMROOT"))
	}
	if got := childEnv(); !slices.Equal(got, want) {
		t.Fatalf("childEnv = %q, want %q", got, want)
	}
}

func TestMaybeRunChildRefusesExtraArguments(t *testing.T) {
	if handled, code := MaybeRunChild([]string{childArg, "x"}); !handled || code != 2 {
		t.Fatalf("MaybeRunChild with an extra argument = %v, %d, want true, 2", handled, code)
	}
	if handled, code := MaybeRunChild([]string{heartbeatArg, "x"}); !handled || code != 2 {
		t.Fatalf("MaybeRunChild of the heartbeat with an extra argument = %v, %d, want true, 2", handled, code)
	}
	if handled, _ := MaybeRunChild([]string{"-set", "perf"}); handled {
		t.Fatal("MaybeRunChild took ordinary arguments")
	}
}

// a child that never answers is killed at the deadline, and the error names it
func TestSpawnNamesTheTimeout(t *testing.T) {
	p, err := spawn(context.Background(), "", silentArg, struct{}{}, 100*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "no answer from the child in 100ms") {
		t.Fatalf("spawn = %v, want no answer in 100ms", err)
	}
	if p == nil {
		t.Fatal("spawn gave no process to wait for")
	}
	select {
	case <-p.waited:
	case <-time.After(time.Second):
		t.Fatal("the silent child still runs a second after its deadline")
	}
}

func TestHeartbeatAnswersMarks(t *testing.T) {
	hb, err := StartHeartbeat(context.Background(), -1)
	if err != nil {
		t.Fatalf("StartHeartbeat: %v", err)
	}
	defer hb.Close()
	if r := hb.Ready(); r.Pinned || r.CPU != -1 {
		t.Fatalf("ready %+v, want unpinned", r)
	}
	a, err := hb.Mark()
	if err != nil {
		t.Fatalf("Mark: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	b, err := hb.Mark()
	if err != nil {
		t.Fatalf("Mark: %v", err)
	}
	if b.Ticks <= a.Ticks || b.LostNs < a.LostNs || a.CPUNs < 0 || b.CPUNs < a.CPUNs || a.MaxLateNs < 0 || b.MaxLateNs < 0 {
		t.Fatalf("beats %+v, %+v: ticks grow, lost and cpu do not go down", a, b)
	}
	// GetProcessTimes moves in steps of about 15.6 ms, so 200 ms of a sleeping
	// loop may read 0 off linux
	if runtime.GOOS == "linux" && b.CPUNs <= 0 {
		t.Fatalf("heartbeat cpu %d after 200 ms, want above 0", b.CPUNs)
	}
	if err := hb.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

const standConfig = `CONFIG_TICK_CPU_ACCOUNTING=y
# CONFIG_VIRT_CPU_ACCOUNTING_GEN is not set
# CONFIG_IRQ_TIME_ACCOUNTING is not set
CONFIG_NO_HZ_COMMON=y
# CONFIG_HZ_PERIODIC is not set
CONFIG_NO_HZ_IDLE=y
# CONFIG_NO_HZ_FULL is not set
CONFIG_HZ=100
`

func TestParseKernelConfig(t *testing.T) {
	r := strings.NewReader
	parse := func(cfg, cmdline, timerList io.Reader) Accounting {
		t.Helper()
		a, err := parseKernelConfig(cfg, cmdline, timerList)
		if err != nil {
			t.Fatalf("parseKernelConfig: %v", err)
		}
		return a
	}
	stand := parse(r(standConfig), r("console=hvc0 quiet"), nil)
	if !stand.Tick || !stand.IdleExact() || stand.IrqTimeOn() || stand.HZ != 100 || stand.NoHzActive != nil {
		t.Fatalf("stand %+v: tick, idle exact, no irq time, HZ 100", stand)
	}
	irq := standConfig + "CONFIG_IRQ_TIME_ACCOUNTING=y\n"
	if a := parse(r(irq), nil, nil); !a.IrqTimeOn() {
		t.Fatalf("%+v: irq time on", a)
	}
	if a := parse(r(irq), r("tsc=noirqtime"), nil); a.IrqTimeOn() || !a.NoIrqTime {
		t.Fatalf("%+v: tsc=noirqtime turns irq time off", a)
	}
	full := "CONFIG_NO_HZ_FULL=y\nCONFIG_HZ=250\n"
	if a := parse(r(full), nil, nil); !a.IdleExact() {
		t.Fatalf("%+v: NO_HZ_FULL alone is tickless idle", a)
	}
	if a := parse(r("CONFIG_HZ_PERIODIC=y\nCONFIG_NO_HZ_IDLE=y\n"), nil, nil); a.IdleExact() {
		t.Fatalf("%+v: a periodic tick samples idle", a)
	}
	if a := parse(r(standConfig), r("ro nohz=off"), nil); a.IdleExact() || !a.NoHzOff {
		t.Fatalf("%+v: nohz=off samples idle", a)
	}
	timers := "cpu: 0\n .nohz_mode      : 2\ncpu: 1\n .nohz_mode      : 0\n"
	if a := parse(r(standConfig), nil, r(timers)); a.IdleExact() || a.NoHzActive == nil || *a.NoHzActive {
		t.Fatalf("%+v: a CPU out of nohz samples idle", a)
	}
	if a := parse(r(standConfig), nil, r("cpu: 0\n .nohz_mode      : 2\n")); !a.IdleExact() || a.NoHzActive == nil || !*a.NoHzActive {
		t.Fatalf("%+v: every CPU in nohz", a)
	}
	if a := parse(r("CONFIG_VIRT_CPU_ACCOUNTING_GEN=y\n"), nil, nil); !a.VirtGen {
		t.Fatalf("%+v: virt gen", a)
	}
	if a := parse(r(""), r(""), r("")); a.IdleExact() || a.IrqTimeOn() || a.Tick || a.HZ != 0 {
		t.Fatalf("%+v: an empty config says nothing", a)
	}
	broken := io.MultiReader(r("CONFIG_NO_HZ_IDLE=y\n"), iotest.ErrReader(errors.New("truncated")))
	if _, err := parseKernelConfig(broken, nil, nil); err == nil {
		t.Fatal("a config that fails midway parsed, want an error")
	}
	brokenTimers := io.MultiReader(r("cpu: 0\n .nohz_mode      : 2\n"), iotest.ErrReader(errors.New("truncated")))
	if a := parse(r(standConfig), nil, brokenTimers); a.NoHzActive != nil {
		t.Fatalf("%+v: a timer list that fails midway is unreadable", a)
	}
}

// busy-waits 0.2 ms and sleeps 1.8 ms for 3 s, pinned to cpu: work in bursts
// shorter than a tick
func burst(cpu int) int {
	if _, err := Pin([]int{cpu}); err != nil {
		return 1
	}
	runtime.GOMAXPROCS(1)
	pinned, _ := cputime.Process()
	fmt.Println(int64(pinned))
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		spin := time.Now().Add(200 * time.Microsecond)
		for time.Now().Before(spin) {
		}
		time.Sleep(1800 * time.Microsecond)
	}
	return 0
}

func TestStderrStopsAtTheFirstStack(t *testing.T) {
	dump := "perf child: pin: invalid argument\nfatal error: stack overflow\n\nruntime stack:\nruntime.throw({0x5b1e2a, 0xe})\n\t/go/src/runtime/panic.go:1023 +0x5c\n\ngoroutine 1 [running]:\nmain.walk(0x2a, 0xc000012345)\n"
	c := &Child{p: &proc{stderr: &limitedBuffer{}}}
	if _, err := c.p.stderr.Write([]byte(dump)); err != nil {
		t.Fatal(err)
	}
	want := "perf child: pin: invalid argument\nfatal error: stack overflow\n\n[stack cut]\n"
	if got := c.Stderr(); got != want {
		t.Fatalf("Stderr %q, want %q", got, want)
	}
	panicked := "panic: boom\n\ngoroutine 7 [running]:\nmain.f(0xdeadbeef)\n"
	if got := stackless(panicked); got != "panic: boom\n\n[stack cut]\n" {
		t.Fatalf("stackless %q", got)
	}
	if plain := "perf child: harden: denied\n"; stackless(plain) != plain {
		t.Fatalf("stackless changed %q", plain)
	}
}
