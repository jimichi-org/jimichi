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
		run.Refused += refused(c)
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
	roster := map[string]relay.Peer{}
	nodes := make([]*node, 0, hops)
	chain := make([]client.Node, 0, hops)
	type seat struct {
		ln   net.Listener
		priv *secmem.Buffer
		cfg  relay.Config
	}
	seats := make([]seat, 0, hops)
	// a seat gives its listener and key away to its node
	defer func() {
		for _, s := range seats[len(nodes):] {
			_ = s.ln.Close()
			s.priv.Release()
		}
	}()
	for range hops {
		signer, identity, err := p.GenerateSigning()
		if err != nil {
			return nodes, nil, err
		}
		signer.Release()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nodes, nil, err
		}
		priv, pub, err := p.GenerateEphemeral()
		if err != nil {
			_ = ln.Close()
			return nodes, nil, err
		}
		addr := ln.Addr().String()
		cfg := relay.Config{Provider: p, Addr: addr, StaticPriv: priv, StaticPub: pub, Identity: identity, Deliver: echo, LinkKEM: linkKEM(kem),
			Peers: func(addr string) (relay.Peer, bool) { peer, ok := roster[addr]; return peer, ok }}
		withoutSourceLimits(&cfg)
		seats = append(seats, seat{ln, priv, cfg})
		roster[addr] = relay.Peer{LinkPub: pub, Identity: identity}
		chain = append(chain, client.Node{Addr: addr, StaticPub: pub, Identity: identity})
	}
	for _, s := range seats {
		n, err := serveRelay(s.cfg, s.ln)
		if err != nil {
			return nodes, nil, err
		}
		nodes = append(nodes, n)
	}
	return nodes, chain, nil
}
