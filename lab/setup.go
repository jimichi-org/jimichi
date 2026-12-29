package lab

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/relay"
)

// a circuit whose echo takes longer has failed; a relay gives its next hop as
// long
const setupEchoLimit = 5 * time.Second

// SetupConfig is a chain of authenticated relays that sets up one circuit at a
// time: NK from the client to the entry and KK between the relays, as a
// deployed network links, where Execute runs NN between its own
type SetupConfig struct {
	Hops  int
	Suite jcrypto.Suite
	// zero is the classical link, as in Config
	LinkKEM link.KEM
	// circuits start within it, and the last one runs to its end
	Duration time.Duration
	// from the close of a circuit to the next one, so that its teardown does not
	// run under the setup of the next
	Gap time.Duration
	// as in Config
	KeyMem   *secmem.Policy
	OnWindow func(open bool)

	// a stand-in for tests; nil is the provider of the suite
	provider jcrypto.CryptoProvider
}

func (c SetupConfig) check() error {
	switch {
	case c.Hops < 1 || c.Hops > 3:
		return fmt.Errorf("lab: %d hops of a measured setup outside 1..3", c.Hops)
	case c.Duration <= 0:
		return fmt.Errorf("lab: setups over %v", c.Duration)
	case c.Gap < 0:
		return fmt.Errorf("lab: a gap of %v between setups", c.Gap)
	}
	return Config{Suite: c.Suite, LinkKEM: c.LinkKEM}.checkKEM()
}

// SetupTime of one circuit; At is when it began, after the window opened. Dial
// ends when client.Dial returns, with the setup cell written to the entry, and
// Ready at the first echo, once every link and hop key of the chain is there
type SetupTime struct {
	At, Dial, Ready time.Duration
}

type SetupRun struct {
	Circuits []SetupTime
	// circuits that could not be dialled or gave no echo in time
	Failed int
	// the pattern of each link from the client on
	LinkModes string
	// summed over the relays
	FailedExtend, FailedLocal, Dropped, Broken, TimedOut, Expired, Refused uint64

	Relays     int
	KeysLocked bool
	Payload    int
}

// MeasureSetup sets circuits up and closes them one after another
func MeasureSetup(cfg SetupConfig) (*SetupRun, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	release, err := holdKeyMem(cfg.KeyMem)
	if err != nil {
		return nil, err
	}
	defer release()
	p := cfg.provider
	if p == nil {
		if p, err = suite.New(cfg.Suite); err != nil {
			return nil, err
		}
	}
	nodes, chain, err := startRoster(p, cfg.LinkKEM, cfg.Hops)
	defer func() {
		for _, n := range nodes {
			stopNode(n)
		}
	}()
	if err != nil {
		return nil, err
	}

	run := &SetupRun{LinkModes: "nk" + strings.Repeat(",kk", cfg.Hops-1), Relays: len(nodes), KeysLocked: true, Payload: Config{}.withDefaults().Payload}
	payload := make([]byte, run.Payload)
	open := time.Now()
	if cfg.OnWindow != nil {
		cfg.OnWindow(true)
	}
	for at := time.Duration(0); at < cfg.Duration; at = time.Since(open) {
		if v, err := setUpOnce(p, cfg.LinkKEM, chain, payload); err != nil {
			run.Failed++
		} else {
			v.At = at
			run.Circuits = append(run.Circuits, v)
		}
		time.Sleep(cfg.Gap)
	}
	if cfg.OnWindow != nil {
		cfg.OnWindow(false)
	}
	for _, n := range nodes {
		run.KeysLocked = run.KeysLocked && n.priv.Locked()
		c := n.relay.Stats().Snapshot()
		run.FailedExtend += c.FailedExtend
		run.FailedLocal += c.FailedLocal
		run.Dropped += c.Dropped
		run.Broken += c.Broken
		run.TimedOut += c.TimedOut
		run.Expired += c.Expired
		run.Refused += Refused(c)
	}
	return run, nil
}

var errNoEcho = errors.New("lab: no echo of a circuit")

func setUpOnce(p jcrypto.CryptoProvider, kem link.KEM, chain []client.Node, payload []byte) (SetupTime, error) {
	start := time.Now()
	c, err := client.Dial(client.Config{Provider: p, Chain: chain, LinkKEM: linkKEM(kem), DialTimeout: setupEchoLimit, HandshakeTimeout: setupEchoLimit})
	if err != nil {
		return SetupTime{}, err
	}
	defer c.Close()
	v := SetupTime{Dial: time.Since(start)}
	if err := c.Send(payload); err != nil {
		return SetupTime{}, err
	}
	limit := time.NewTimer(setupEchoLimit)
	defer limit.Stop()
	select {
	case _, ok := <-c.Replies():
		v.Ready = time.Since(start)
		if !ok {
			return SetupTime{}, errNoEcho
		}
		return v, nil
	case <-limit.C:
		return SetupTime{}, errNoEcho
	}
}

// relays that know each other by address, link key and identity and take no
// anonymous link from anyone but a client that names their key. The nodes
// started so far come back with an error as well
func startRoster(p jcrypto.CryptoProvider, kem link.KEM, hops int) ([]*node, []client.Node, error) {
	nodes, chain, _, err := startRosterWith(p, hops, rosterOptions{kem: kem})
	return nodes, chain, err
}

// the zero value is a chain of echo relays that forward at once
type rosterOptions struct {
	kem      link.KEM
	period   time.Duration
	lifetime time.Duration
	// of the last relay; nil echoes
	deliver relay.Deliver
	// addresses every node listens on and is known by, at least one; the first
	// is the one it names itself by
	addrs int
	// how the node before hop dials it, given the addresses of hop; nil dials
	// plainly
	dial func(hop int, addrs []string) linkDialer
}

func startRosterWith(p jcrypto.CryptoProvider, hops int, o rosterOptions) ([]*node, []client.Node, [][]string, error) {
	roster := map[string]relay.Peer{}
	nodes := make([]*node, 0, hops)
	chain := make([]client.Node, 0, hops)
	addrs := make([][]string, 0, hops)
	type seat struct {
		lns  []net.Listener
		priv *secmem.Buffer
		cfg  relay.Config
	}
	seats := make([]seat, 0, hops)
	// a seat gives its listeners and key away to its node
	defer func() {
		for _, s := range seats[len(nodes):] {
			for _, ln := range s.lns {
				_ = ln.Close()
			}
			s.priv.Release()
		}
	}()
	for range hops {
		signer, identity, err := p.GenerateSigning()
		if err != nil {
			return nodes, nil, nil, err
		}
		signer.Release()
		priv, pub, err := p.GenerateEphemeral()
		if err != nil {
			return nodes, nil, nil, err
		}
		seats = append(seats, seat{priv: priv})
		s := &seats[len(seats)-1]
		var at []string
		for range max(o.addrs, 1) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return nodes, nil, nil, err
			}
			s.lns = append(s.lns, ln)
			at = append(at, ln.Addr().String())
			roster[ln.Addr().String()] = relay.Peer{LinkPub: pub, Identity: identity}
		}
		s.cfg = relay.Config{Provider: p, Addr: at[0], StaticPriv: priv, StaticPub: pub, Identity: identity, Deliver: echo, LinkKEM: linkKEM(o.kem),
			Period: o.period, CircuitLifetime: o.lifetime, MaxHandshakes: maxHandshakes,
			Peers: func(addr string) (relay.Peer, bool) { peer, ok := roster[addr]; return peer, ok }}
		withoutSourceLimits(&s.cfg)
		addrs = append(addrs, at)
		chain = append(chain, client.Node{Addr: at[0], StaticPub: pub, Identity: identity})
	}
	for i, s := range seats {
		if i == hops-1 && o.deliver != nil {
			s.cfg.Deliver = o.deliver
		}
		if i < hops-1 && o.dial != nil {
			s.cfg.Dial = o.dial(i+1, addrs[i+1])
		}
		n, err := serveRelay(s.cfg, s.lns[0])
		if err != nil {
			return nodes, nil, nil, err
		}
		for _, ln := range s.lns[1:] {
			n.serveOn(ln)
		}
		nodes = append(nodes, n)
	}
	return nodes, chain, addrs, nil
}
