package lab

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// the network a run crosses: every link has one end on Host, where netem of the
// netns holder delays and drops each packet of both directions once
type Network struct {
	// listener host of the relays; "" is 127.0.0.1, which netem leaves alone
	Host string
	// one traversal
	Delay time.Duration
	// half width of the uniform spread
	Jitter time.Duration
	// per packet and traversal
	Loss float64
}

type Profile struct {
	Name string
	Network
}

// the order of -net and of scripts/netem.sh, which holds a copy of the table
var Profiles = []Profile{
	{Name: "lan"},
	{Name: "wan30", Network: Network{Host: "127.0.30.1", Delay: 30 * time.Millisecond, Jitter: 5 * time.Millisecond}},
	{Name: "wan100", Network: Network{Host: "127.0.100.1", Delay: 100 * time.Millisecond, Jitter: 20 * time.Millisecond, Loss: 0.005}},
}

// the setup of a flow failed: under a lossy profile the run is counted and the
// series goes on
var ErrFlowSetup = errors.New("flow setup")

func ParseProfiles(list string) ([]Profile, error) {
	var out []Profile
	var names []string
	for _, name := range strings.Split(list, ",") {
		i := slices.IndexFunc(Profiles, func(p Profile) bool { return p.Name == name })
		if i < 0 {
			return nil, fmt.Errorf("net: unknown profile %q, want a comma list of lan, wan30 and wan100", name)
		}
		if slices.Contains(names, name) {
			return nil, fmt.Errorf("net: profile %s given twice", name)
		}
		names = append(names, name)
		out = append(out, Profiles[i])
	}
	return out, nil
}

func (n Network) shaped() bool { return n.Delay > 0 || n.Loss > 0 }

// the arguments of tc qdisc ... netem; nil for a network netem leaves alone
func (n Network) Netem() []string {
	if !n.shaped() {
		return nil
	}
	args := []string{"limit", "100000", "delay", n.Delay.String(), n.Jitter.String()}
	if n.Loss > 0 {
		args = append(args, "loss", "random", strconv.FormatFloat(n.Loss*100, 'f', -1, 64)+"%")
	}
	return args
}

// every listener of a profile stays on the loopback, whoever built the profile
func (n Network) checkHost() error {
	if n.Host == "" {
		return nil
	}
	if ip := net.ParseIP(n.Host).To4(); ip == nil || ip[0] != 127 {
		return fmt.Errorf("lab: network host %q outside 127.0.0.0/8", n.Host)
	}
	return nil
}

func (n Network) ListenHost() string {
	if n.Host == "" {
		return "127.0.0.1"
	}
	return n.Host
}

// where the exit and the back traces sit behind the client's send on average:
// the exit h-1 links on, the back of the exit link h+1, the back of the entry
// link a whole echo
func (n Network) Offsets(hops int) (exit, exitBack, entryBack time.Duration) {
	h := time.Duration(hops)
	return (h - 1) * n.Delay, (h + 1) * n.Delay, 2 * h * n.Delay
}

// the shortest echo the profile lets through: 2h traversals, each at least d-j
func (n Network) EchoFloor(hops int) time.Duration {
	return 2 * time.Duration(hops) * (n.Delay - n.Jitter)
}

func (n Network) worst() time.Duration { return n.Delay + n.Jitter }

// from the return of client.Dial until the setup crossed the last link: one
// traversal to R1, five per middle relay (connect, link handshake, setup) and
// connect plus handshake on the last link, 5h-5 in all; with loss two lost
// SYNs cost 1 s and 2 s more
func (n Network) setupExtra(hops int) time.Duration {
	if !n.shaped() {
		return 0
	}
	extra := time.Duration(5*hops-5) * n.worst()
	if n.Loss > 0 {
		extra += 3 * time.Second
	}
	return extra
}

// an echo of every message still under way, and with loss two lost segments in
// a row, RTO and twice RTO at about a round trip plus 200 ms
func (n Network) drainExtra(hops int) time.Duration {
	if !n.shaped() {
		return 0
	}
	extra := 2 * time.Duration(hops) * n.worst()
	if n.Loss > 0 {
		extra += 3 * (2*n.worst() + 200*time.Millisecond)
	}
	return extra
}

// the shortest time from the close of the window to the return of Execute, so
// the traces shifted by the largest offset are written to the end
func (n Network) tail(hops int) time.Duration {
	if !n.shaped() {
		return 0
	}
	return 2*time.Duration(hops)*n.worst() + 50*time.Millisecond
}
