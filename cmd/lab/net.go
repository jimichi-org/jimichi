package main

import (
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jimichi-org/jimichi/lab"
)

// stand-ins for tests
var (
	execute  = lab.Execute
	probeRTT = lab.ProbeRTT
)

var netSets = []string{"main", "rates", "paced", "cover", "perf"}

// the profile of a run and the environment it ran in, the same for every run of
// an invocation
type netStatic struct {
	NetProfile string      `json:"net_profile"`
	NetDelay   string      `json:"net_delay"`
	NetJitter  string      `json:"net_jitter"`
	NetLoss    float64     `json:"net_loss"`
	NetHost    string      `json:"net_host"`
	NetLoMTU   *int        `json:"net_lo_mtu"`
	NetNetns   string      `json:"net_netns"`
	NetOffsets *netOffsets `json:"net_offsets"`
}

type netOffsets struct {
	Exit      string `json:"exit"`
	ExitBack  string `json:"exit_back"`
	EntryBack string `json:"entry_back"`
}

// what the network did around one run; the probes are null without an explicit
// -net, and so are the counters where the kernel has none or one went back
type netRun struct {
	NetExplicit       bool      `json:"net_explicit"`
	NetProbeBefore    *probeOut `json:"net_probe_before"`
	NetProbeAfter     *probeOut `json:"net_probe_after"`
	NetMismatch       bool      `json:"net_mismatch"`
	NetMismatchReason string    `json:"net_mismatch_reason"`
	NetSetupFailed    bool      `json:"net_setup_failed"`
	TCPOutSegs        *uint64   `json:"tcp_out_segs"`
	TCPRetransSegs    *uint64   `json:"tcp_retrans_segs"`
}

type probeOut struct {
	Planned int    `json:"planned"`
	Samples int    `json:"samples"`
	P50     string `json:"rtt_p50"`
	IQR     string `json:"rtt_iqr"`
	Min     string `json:"rtt_min"`
	Max     string `json:"rtt_max"`
	Want    string `json:"want"`
	Tol     string `json:"tolerance"`
	OK      bool   `json:"ok"`
	Reason  string `json:"reason"`
}

func outOf(p *lab.Probe) *probeOut {
	if p == nil {
		return nil
	}
	us := func(d time.Duration) string { return d.Round(time.Microsecond).String() }
	return &probeOut{Planned: p.Planned, Samples: p.Samples, P50: us(p.P50), IQR: us(p.IQR), Min: us(p.Min), Max: us(p.Max),
		Want: us(p.Want), Tol: us(p.Tol), OK: p.OK, Reason: p.Reason}
}

// the MTU of lo tells the bare loopback of the published series, 65536, from
// the holder of scripts/netem.sh, 1500; sysfs rather than netlink, which lab
// does not speak
func loMTU() *int {
	if runtime.GOOS != "linux" {
		return nil
	}
	b, err := os.ReadFile("/sys/class/net/lo/mtu")
	if err != nil {
		return nil
	}
	mtu, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return nil
	}
	return &mtu
}

func netnsOf(mtu *int) string {
	switch {
	case mtu == nil:
		return "unknown"
	case *mtu == 65536:
		return "bare"
	case *mtu == 1500:
		return "shaped"
	}
	return "unknown"
}

// hops 0 leaves the offsets null, for a record over several hop counts
func staticOf(p lab.Profile, hops int) netStatic {
	mtu := loMTU()
	s := netStatic{NetProfile: p.Name, NetDelay: p.Delay.String(), NetJitter: p.Jitter.String(), NetLoss: p.Loss,
		NetHost: p.ListenHost(), NetLoMTU: mtu, NetNetns: netnsOf(mtu)}
	if hops > 0 {
		exit, exitBack, entryBack := p.Offsets(hops)
		s.NetOffsets = &netOffsets{Exit: exit.String(), ExitBack: exitBack.String(), EntryBack: entryBack.String()}
	}
	return s
}

// the profile of an invocation and whether -net named it
type netCtx struct {
	profile  lab.Profile
	explicit bool
}

func plannedProbe(n lab.Network) int {
	_, conns, per := lab.ProbeSchedule(n)
	return conns * per
}

// nil without an explicit -net
func (c netCtx) probe() *lab.Probe {
	if !c.explicit {
		return nil
	}
	planned := plannedProbe(c.profile.Network)
	rtts, err := probeRTT(c.profile.Network)
	if err != nil {
		p := lab.ProbeFailed(c.profile.Network, planned, err)
		return &p
	}
	p := lab.CheckProbe(c.profile.Network, planned, rtts)
	return &p
}

// a failed setup is a result of a profile that is not lan; under lan it
// stays the failure it always was
func (c netCtx) setupFailed(err error) bool {
	return errors.Is(err, lab.ErrFlowSetup) && c.profile.Netem() != nil
}

type tcpSnap struct {
	out, retrans uint64
	ok           bool
}

// the counters are those of the whole network namespace; tests stand in for it
var tcpNow = func() tcpSnap {
	out, retrans, ok := lab.TCPCounters()
	return tcpSnap{out, retrans, ok}
}

// null where the kernel has no counters or one went back, a reset
func tcpDiff(a, b tcpSnap) (out, retrans *uint64) {
	if !a.ok || !b.ok || b.out < a.out || b.retrans < a.retrans {
		return nil, nil
	}
	o, r := b.out-a.out, b.retrans-a.retrans
	return &o, &r
}

// the first condition of an acting profile the run fails, "" when it meets all
// or -net was not given. A lossy profile that sent 4000 segments, at least
// half of them data, lost none of them with probability 0.995^2000 ≈ 4.4e-5,
// so no retransmission means the loss did not act; an echo faster than 2h
// traversals at d - j went round netem
func mismatch(n lab.Network, explicit bool, before, after *lab.Probe, out, retrans *uint64, latency []time.Duration, hops int) string {
	switch {
	case !explicit:
		return ""
	case before != nil && !before.OK:
		return "probe_before"
	case after != nil && !after.OK:
		return "probe_after"
	case n.Loss > 0 && out != nil && retrans != nil && *out >= 4000 && *retrans == 0:
		return "retrans"
	case n.Delay > 0 && len(latency) > 0 && slices.Min(latency) < n.EchoFloor(hops)-500*time.Microsecond:
		return "bypass_run"
	}
	return ""
}

func (c netCtx) record(nr *netRun, before, after *lab.Probe, latency []time.Duration, hops int) {
	nr.NetExplicit = c.explicit
	nr.NetProbeBefore, nr.NetProbeAfter = outOf(before), outOf(after)
	nr.NetMismatchReason = mismatch(c.profile.Network, c.explicit, before, after, nr.TCPOutSegs, nr.TCPRetransSegs, latency, hops)
	nr.NetMismatch = nr.NetMismatchReason != ""
}

// one Execute under the profile with the probes and counters around it; a
// setup the profile failed comes back with no run and no error
func (c netCtx) run(cfg lab.Config) (*lab.Run, netRun, error) {
	cfg.Net = c.profile.Network
	var nr netRun
	before := c.probe()
	t0 := tcpNow()
	run, err := execute(cfg)
	nr.TCPOutSegs, nr.TCPRetransSegs = tcpDiff(t0, tcpNow())
	after := c.probe()
	if err != nil {
		if !c.setupFailed(err) {
			return nil, nr, err
		}
		nr.NetSetupFailed = true
		c.record(&nr, before, after, nil, cfg.Hops)
		return nil, nr, nil
	}
	c.record(&nr, before, after, run.Latency, run.Config.Hops)
	return run, nr, nil
}

// each profile of an explicit -net is probed once before the first run: a
// profile that does not act here stops the invocation before any report
func netPreflight(profiles []lab.Profile, explicit bool, stderr io.Writer) int {
	if !explicit {
		return 0
	}
	for _, p := range profiles {
		planned := plannedProbe(p.Network)
		rtts, err := probeRTT(p.Network)
		if err != nil {
			fmt.Fprintf(stderr, "net: profile %s does not act here: probe: %v; run inside scripts/netem.sh lab-up\n", p.Name, err)
			return 2
		}
		if c := lab.CheckProbe(p.Network, planned, rtts); !c.OK {
			fmt.Fprintf(stderr, "net: profile %s does not act here: rtt p50 %v, want %v ± %v (%s); run inside scripts/netem.sh lab-up\n",
				p.Name, c.P50.Round(time.Microsecond), c.Want, c.Tol.Round(time.Microsecond), c.Reason)
			return 2
		}
	}
	return 0
}

// the profiles of block (v, r) one after another in a drawn order, so drift of
// the host falls on every profile alike on average
func netOrder(seed int64, r, v, profiles int) []int {
	return rand.New(rand.NewSource(lab.Derive(seed, lab.StreamNetOrder, uint64(r), uint64(v)))).Perm(profiles)
}
