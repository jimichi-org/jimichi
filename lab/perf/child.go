package perf

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync"
	"time"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/cputime"
	"github.com/jimichi-org/jimichi/link"
)

const childArg = "--perf-node-child-v1"

// the policy of a level of block 6 by name; the levels differ only in Lock
func KeyMemPolicy(level string) (secmem.Policy, error) {
	switch level {
	case "all":
		return secmem.Protected, nil
	case "nolock":
		p := secmem.Protected
		p.Lock = false
		return p, nil
	}
	return secmem.Policy{}, fmt.Errorf("perf: keymem level %q", level)
}

// a binary that may be started as the child or the heartbeat calls this first
// with its arguments; handled is true when it ran as one of them, and code is
// its exit status: 0 done, 1 the relay or the pinning failed, 2 a protocol
// error
func MaybeRunChild(args []string) (handled bool, code int) {
	if len(args) == 0 || args[0] != childArg && args[0] != heartbeatArg {
		return false, 0
	}
	if len(args) != 1 {
		return true, 2
	}
	if args[0] == heartbeatArg {
		return true, runHeartbeat(os.Stdin, os.Stdout)
	}
	return true, runChild(os.Stdin, os.Stdout)
}

func runChild(stdin io.Reader, stdout io.Writer) int {
	start := time.Now()
	in := bufio.NewScanner(stdin)
	if !in.Scan() {
		return 2
	}
	var cfg ChildConfig
	if err := json.Unmarshal(in.Bytes(), &cfg); err != nil {
		return 2
	}
	policy, err := KeyMemPolicy(cfg.KeyMem)
	if err != nil {
		return 2
	}
	// before any key: a policy acts on the buffers made after it
	if err := secmem.SetPolicy(policy); err != nil {
		return 2
	}
	dumpable, err := harden()
	if err != nil {
		fmt.Fprintf(os.Stderr, "perf child: harden: %v\n", err)
		return 1
	}
	affinity := false
	if len(cfg.CPUs) > 0 {
		ok, err := Pin(cfg.CPUs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "perf child: pin: %v\n", err)
			return 1
		}
		affinity = ok
		// set by hand, so the runtime does not move it after the mask
		runtime.GOMAXPROCS(len(cfg.CPUs))
	}
	p, err := suite.New(cfg.Suite)
	if err != nil {
		return 2
	}
	kem := link.KEMNone
	if cfg.LinkKEM != "" {
		if kem, err = link.ParseKEM(cfg.LinkKEM); err != nil || kem == link.KEMDefault {
			return 2
		}
	}
	if cfg.Period < 0 || cfg.SweepEvery < 0 {
		return 2
	}
	node, err := lab.StartNode(p, cfg.Period, kem)
	if err != nil {
		fmt.Fprintf(os.Stderr, "perf child: %v\n", err)
		return 1
	}
	defer node.Stop()
	swept := make(chan struct{})
	defer close(swept)
	go secmem.RunSweep(swept, cfg.SweepEvery)
	snap := func() Snapshot {
		cpu, _ := cputime.Process()
		ok := len(cfg.CPUs) > 0 && MasksOK(cfg.CPUs)
		pause := longestPause()
		return Snapshot{Counters: node.Counters(), CPUNs: int64(cpu), MonoNs: int64(time.Since(start)), AffinityOK: ok, GOMAXPROCS: runtime.GOMAXPROCS(0),
			Forced: ForcedCollections(), GCPauseMaxNs: int64(pause)}
	}
	addr := node.Client()
	ready := Ready{Addr: addr.Addr, Pub: addr.StaticPub, Locked: node.KeyLocked(), LinkKEM: node.LinkKEM().String(), CPUs: cfg.CPUs, GOMAXPROCS: runtime.GOMAXPROCS(0), AffinityOK: affinity, Dumpable: dumpable}
	if b, err := secmem.MemlockBudget(); err == nil {
		ready.MemlockBudget = &b
	}
	if writeLine(stdout, ready) != nil {
		return 2
	}
	for in.Scan() {
		if in.Text() != cmdSnap {
			return 2
		}
		if writeLine(stdout, snap()) != nil {
			return 2
		}
	}
	if in.Err() != nil {
		return 2
	}
	node.Stop()
	if writeLine(stdout, snap()) != nil {
		return 2
	}
	return 0
}

// ForcedCollections counts the collections the code of this process asked for
func ForcedCollections() uint64 {
	s := []metrics.Sample{{Name: "/gc/cycles/forced:gc-cycles"}}
	metrics.Read(s)
	return s[0].Value.Uint64()
}

func longestPause() time.Duration {
	s := []metrics.Sample{{Name: "/sched/pauses/total/gc:seconds"}}
	metrics.Read(s)
	return topOf(s[0].Value.Float64Histogram())
}

// the upper edge of the highest bucket that holds anything, or its lower edge
// where the upper one is infinite; zero for an empty histogram
func topOf(h *metrics.Float64Histogram) time.Duration {
	for i := len(h.Counts) - 1; i >= 0; i-- {
		if h.Counts[i] == 0 {
			continue
		}
		edge := h.Buckets[i+1]
		if math.IsInf(edge, 1) {
			edge = h.Buckets[i]
		}
		return time.Duration(edge * float64(time.Second))
	}
	return 0
}

// GOTRACEBACK, GODEBUG, GOGC and GOMEMLIMIT of the parent do not reach the
// measured node; windows needs SYSTEMROOT for its sockets
func childEnv() []string {
	env := []string{"PATH=" + os.Getenv("PATH"), "GOTRACEBACK=none"}
	if runtime.GOOS == "windows" {
		env = append(env, "SYSTEMROOT="+os.Getenv("SYSTEMROOT"))
	}
	return env
}

// a process of this binary under the parent: one config line in, one answer
// line per command out, stderr kept in memory
type proc struct {
	cancel  context.CancelFunc
	stdin   io.WriteCloser
	lines   chan []byte
	stderr  *limitedBuffer
	waited  chan error
	done    chan struct{}
	stop    sync.Once
	closed  bool
	timeout time.Duration
	pid     int
	first   json.RawMessage
}

type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := stderrLimit - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// starts this binary with arg in dir, the parent's when empty, sends cfg and
// waits for the first answer, which stays in first; every answer comes within
// timeout, or the process is killed. The child's stderr stays in memory, at
// most 64 KiB of it. On an error after the start the killed process comes back
// with it, so a caller may wait for it
func spawn(ctx context.Context, dir, arg string, cfg any, timeout time.Duration) (*proc, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, exe, arg)
	cmd.Dir = dir
	cmd.Env = childEnv()
	stderr := &limitedBuffer{}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	p := &proc{cancel: cancel, stdin: stdin, lines: make(chan []byte, 4), stderr: stderr, waited: make(chan error, 1),
		done: make(chan struct{}), timeout: timeout, pid: cmd.Process.Pid}
	go func() {
		out := bufio.NewScanner(stdout)
		// lines nobody waits for are read and dropped, so Wait always runs
		for out.Scan() {
			select {
			case p.lines <- bytes.Clone(out.Bytes()):
			case <-p.done:
			}
		}
		close(p.lines)
		p.waited <- cmd.Wait()
	}()
	if err := writeLine(stdin, cfg); err != nil {
		p.kill()
		return p, err
	}
	if err := p.answer(&p.first); err != nil {
		p.kill()
		return p, fmt.Errorf("%w; child stderr: %s", err, p.stderrHead())
	}
	return p, nil
}

// a fatal error in the runtime prints stacks with their argument words
// whatever GOTRACEBACK says, and the stderr goes into an error that reaches a
// file, so it is cut at the first stack
func (p *proc) stderrHead() string { return stackless(p.stderr.String()) }

func stackless(s string) string {
	for i := 0; i < len(s); {
		line, _, _ := strings.Cut(s[i:], "\n")
		if strings.HasPrefix(line, "goroutine ") || line == "runtime stack:" {
			return s[:i] + "[stack cut]\n"
		}
		i += len(line) + 1
	}
	return s
}

func (p *proc) kill() {
	p.closed = true
	p.stop.Do(func() { close(p.done) })
	p.cancel()
	_ = p.stdin.Close()
}

func (p *proc) answer(v any) error {
	timer := time.NewTimer(p.timeout)
	defer timer.Stop()
	select {
	case line, ok := <-p.lines:
		if !ok {
			return errors.New("perf: the child ended")
		}
		return json.Unmarshal(line, v)
	case <-timer.C:
		p.kill()
		return fmt.Errorf("perf: no answer from the child in %v", p.timeout)
	}
}

func (p *proc) ask(cmd string, v any) error {
	if p.closed {
		return errors.New("perf: child closed")
	}
	if _, err := io.WriteString(p.stdin, cmd+"\n"); err != nil {
		return err
	}
	return p.answer(v)
}

// ends stdin and, when final is not nil, takes the last answer into it; an
// exit status other than 0 is an error
func (p *proc) close(final any) error {
	if p.closed {
		return errors.New("perf: child closed")
	}
	p.closed = true
	_ = p.stdin.Close()
	var err error
	if final != nil {
		err = p.answer(final)
	}
	p.stop.Do(func() { close(p.done) })
	timer := time.NewTimer(p.timeout)
	defer timer.Stop()
	select {
	case werr := <-p.waited:
		if err == nil && werr != nil {
			err = fmt.Errorf("perf: child: %w", werr)
		}
	case <-timer.C:
		if err == nil {
			err = fmt.Errorf("perf: the child did not exit in %v", p.timeout)
		}
	}
	p.cancel()
	return err
}

// the parent's handle on a running child
type Child struct {
	p     *proc
	ready Ready
}

// starts this binary as the child and waits for its relay; the child's stderr
// is shown only through Stderr
func Spawn(ctx context.Context, cfg ChildConfig) (*Child, error) {
	p, err := spawn(ctx, cfg.Dir, childArg, cfg, answerTimeout)
	if err != nil {
		return nil, err
	}
	c := &Child{p: p}
	if err := json.Unmarshal(p.first, &c.ready); err != nil {
		p.kill()
		return nil, err
	}
	return c, nil
}

// ends the child at once, for a run that failed
func (c *Child) Kill() { c.p.kill() }

func (c *Child) Ready() Ready { return c.ready }

func (c *Child) Node() client.Node { return client.Node{Addr: c.ready.Addr, StaticPub: c.ready.Pub} }

// the child's stderr up to its first stack
func (c *Child) Stderr() string { return c.p.stderrHead() }

func (c *Child) Snap() (Snapshot, error) {
	var s Snapshot
	return s, c.p.ask(cmdSnap, &s)
}

// ends stdin, which stops the relay and releases its key, and takes the final
// snapshot; an exit status other than 0 is an error
func (c *Child) Close() (Snapshot, error) {
	var s Snapshot
	return s, c.p.close(&s)
}
