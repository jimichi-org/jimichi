package perf

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/jimichi-org/jimichi/lab/cputime"
	"github.com/jimichi-org/jimichi/lab/metrics"
)

const heartbeatArg = "--perf-heartbeat-v1"

// a process that sleeps in a loop on its own CPU and sums how late it wakes:
// the guest's monotonic clock runs on while the VM is stopped, so a stop of
// the whole VM shows as one late wakeup. It holds no key and writes no file
type Heartbeat struct {
	p     *proc
	ready HeartbeatReady
	mu    sync.Mutex
}

// cpu below 0 leaves the heartbeat unpinned
func StartHeartbeat(ctx context.Context, cpu int) (*Heartbeat, error) {
	p, err := spawn(ctx, "", heartbeatArg, HeartbeatConfig{CPU: cpu, PeriodNs: int64(StallPeriod), FloorNs: int64(StallFloor)}, answerTimeout)
	if err != nil {
		return nil, err
	}
	h := &Heartbeat{p: p}
	if err := json.Unmarshal(p.first, &h.ready); err != nil {
		p.kill()
		return nil, err
	}
	return h, nil
}

func (h *Heartbeat) Ready() HeartbeatReady { return h.ready }

func (h *Heartbeat) Mark() (Beat, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var b Beat
	if err := h.p.ask(cmdMark, &b); err != nil {
		return Beat{}, fmt.Errorf("%w; heartbeat stderr: %s", err, h.p.stderrHead())
	}
	return b, nil
}

func (h *Heartbeat) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.p.close(nil)
}

func runHeartbeat(stdin io.Reader, stdout io.Writer) int {
	in := bufio.NewScanner(stdin)
	if !in.Scan() {
		return 2
	}
	var cfg HeartbeatConfig
	if err := json.Unmarshal(in.Bytes(), &cfg); err != nil || cfg.PeriodNs <= 0 || cfg.FloorNs < 0 {
		return 2
	}
	pinned := false
	if cfg.CPU >= 0 {
		ok, err := Pin([]int{cfg.CPU})
		if err != nil {
			fmt.Fprintf(os.Stderr, "perf heartbeat: pin: %v\n", err)
			return 1
		}
		pinned = ok
	}
	// the reader below blocks in read(2) on stdin and holds its P; with one P
	// the sleeper would wait for sysmon to retake it after every mark
	runtime.GOMAXPROCS(2)
	period := time.Duration(cfg.PeriodNs)
	meter := metrics.NewStallMeter(time.Now(), period, time.Duration(cfg.FloorNs))
	go func() {
		for {
			time.Sleep(period)
			meter.Tick(time.Now())
		}
	}()
	if cfg.CPU >= 0 {
		pinned = pinned && MasksOK([]int{cfg.CPU})
	}
	if writeLine(stdout, HeartbeatReady{CPU: cfg.CPU, Pinned: pinned}) != nil {
		return 2
	}
	for in.Scan() {
		if in.Text() != cmdMark {
			return 2
		}
		lost, late, ticks := meter.Mark(time.Now())
		cpu, _ := cputime.Process()
		if writeLine(stdout, Beat{LostNs: int64(lost), MaxLateNs: int64(late), Ticks: ticks, CPUNs: int64(cpu)}) != nil {
			return 2
		}
	}
	if in.Err() != nil {
		return 2
	}
	return 0
}
