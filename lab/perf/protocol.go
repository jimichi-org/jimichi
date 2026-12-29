package perf

import (
	"encoding/json"
	"errors"
	"io"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/relay"
)

var (
	ErrNoAffinity       = errors.New("perf: cpu affinity needs linux")
	ErrCoresUnavailable = errors.New("perf: cores_unavailable")
)

// the child takes one line of it on stdin before anything else
type ChildConfig struct {
	Suite  jcrypto.Suite `json:"suite"`
	KeyMem string        `json:"keymem"` // "all" or "nolock"
	// "none" or "mlkem1024"; empty is the classical link
	LinkKEM string `json:"link_kem"`
	CPUs    []int  `json:"cpus"`
	// the tick of its relay; zero forwards at once
	Period time.Duration `json:"period_ns"`
	// how often it sweeps, as -sweep-every of a relay; zero never. Under a level
	// without secret, or on a build that cannot erase, a sweep does nothing
	SweepEvery time.Duration `json:"sweep_ns"`
	// working directory of the child; empty keeps the parent's
	Dir string `json:"-"`
}

// the child's answer once its relay serves: only the public key and aggregates
// cross the pipe
type Ready struct {
	Addr          string  `json:"addr"`
	Pub           []byte  `json:"pub"`
	Locked        bool    `json:"locked"`
	LinkKEM       string  `json:"link_kem"`
	MemlockBudget *uint64 `json:"memlock_budget"`
	CPUs          []int   `json:"cpus"`
	GOMAXPROCS    int     `json:"gomaxprocs"`
	AffinityOK    bool    `json:"affinity_ok"`
	// PR_GET_DUMPABLE after hardening; null off linux
	Dumpable *int `json:"dumpable"`
}

type Snapshot struct {
	Counters relay.Counters
	// processor time of the child by getrusage and its monotonic clock since it
	// started
	CPUNs      int64
	MonoNs     int64
	AffinityOK bool
	GOMAXPROCS int
	// collections its code asked for, the sweeps, since it started, and the
	// longest pause of any collection
	Forced       uint64
	GCPauseMaxNs int64
}

// the columns of /proc/stat; Idle and Iowait come from the nohz clocks of a
// tickless kernel, the others are sampled at the tick
type CPUTimes struct {
	User, Nice, System, Idle, Iowait, Irq, Softirq, Steal time.Duration
}

// the former tick residual of the noise rule, kept as a diagnostic
func (t CPUTimes) Busy() time.Duration { return t.User + t.Nice + t.System + t.Steal }

// what the CPUs worked by the tick, interrupts included and time taken by the
// hypervisor left out
func (t CPUTimes) Worked() time.Duration {
	return t.User + t.Nice + t.System + t.Irq + t.Softirq
}

func (t CPUTimes) columns() [8]time.Duration {
	return [8]time.Duration{t.User, t.Nice, t.System, t.Idle, t.Iowait, t.Irq, t.Softirq, t.Steal}
}

func fromColumns(c [8]time.Duration) CPUTimes {
	return CPUTimes{c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]}
}

func (t CPUTimes) Sub(u CPUTimes) CPUTimes {
	a, b := t.columns(), u.columns()
	for i := range a {
		a[i] -= b[i]
	}
	return fromColumns(a)
}

func (t CPUTimes) Mid(u CPUTimes) CPUTimes {
	a, b := t.columns(), u.columns()
	for i := range a {
		a[i] += (b[i] - a[i]) / 2
	}
	return fromColumns(a)
}

type Topo struct {
	Node, Siblings, Load []int // siblings: SMT siblings of node CPUs, given to nobody
	Known                bool  // physical topology read and not under a hypervisor
	Virtualized          bool
	L3Group              string
}

// the heartbeat takes one line of it on stdin before anything else
type HeartbeatConfig struct {
	CPU      int   `json:"cpu"` // below 0: not pinned
	PeriodNs int64 `json:"period_ns"`
	FloorNs  int64 `json:"floor_ns"`
}

type HeartbeatReady struct {
	CPU    int  `json:"cpu"`
	Pinned bool `json:"pinned"`
}

// the stall meter of the heartbeat at a mark and its own processor time
type Beat struct {
	LostNs    int64 `json:"lost_ns"`
	MaxLateNs int64 `json:"max_late_ns"`
	Ticks     int64 `json:"ticks"`
	CPUNs     int64 `json:"cpu_ns"`
}

const (
	StallPeriod = 10 * time.Millisecond
	StallFloor  = 5 * time.Millisecond
	// USER_HZ, the unit of /proc/stat
	StatTick = time.Second / 100
)

const (
	cmdSnap = "snap"
	cmdMark = "mark"
	// every answer comes within this, or the parent kills the child
	answerTimeout = 10 * time.Second
	stderrLimit   = 64 << 10
)

func writeLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}
