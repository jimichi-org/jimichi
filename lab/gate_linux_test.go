//go:build linux

package lab

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/relay"
)

const (
	asGateNode = "JIMICHI_GATE_NODE"
	gateLine   = "gate: "
	// addresses the circuits come from, so that none goes over the share of the
	// handshakes one address has
	gateSources = 8
	// half a processor, the limit of a relay in deploy/base
	gateQuota = "50000 100000"
	gateRuns  = 10
)

type gatePeer struct {
	Addr               string
	Link, Onion, Ident []byte
}

// a relay of the production limits between authenticated peers, whose onion key
// has just been replaced, so a setup is tried under two keys
type gateNode struct {
	Suite      string
	KeyMem     string
	Handshakes int
	Peers      []gatePeer
}

// circuits that arrive together at a GOST middle node on half a processor: the
// KK handshake with the node before it, a setup under two onion keys and the KK
// handshake with the node after it all fit into the time limits of the node, so
// every circuit echoes and the node counts no timeout and no failed extend.
// It needs a quiet host and a cgroup, so it runs only under JIMICHI_GATE=setup
// with JIMICHI_GATE_CGROUP naming a cgroup whose cpu.max is 50000 100000;
// JIMICHI_GATE_CIRCUITS, 8 without it, is also the -max-handshakes of the node,
// and JIMICHI_GATE_KEYMEM, all without it, its -keymem, for a node to compare with.
// A relay runs under all,lockall by default and in its sandbox; the measured
// node takes lockall only when named, and is neither hardened nor sandboxed
func TestGateSetupBurst(t *testing.T) {
	if raw := os.Getenv(asGateNode); raw != "" {
		runGateNode(t, raw)
		return
	}
	if os.Getenv("JIMICHI_GATE") != "setup" {
		t.Skip("a gate for a quiet host: JIMICHI_GATE=setup")
	}
	if !secmem.SecretAvailable() {
		t.Fatal("the build cannot erase: GOEXPERIMENT=runtimesecret")
	}
	cgroup := os.Getenv("JIMICHI_GATE_CGROUP")
	if quota, err := os.ReadFile(filepath.Join(cgroup, "cpu.max")); err != nil || strings.TrimSpace(string(quota)) != gateQuota {
		t.Fatalf("cpu.max of the cgroup %q is %q (%v), want %s", cgroup, quota, err, gateQuota)
	}
	circuits := relay.DefaultMaxHandshakesGOST
	if s := os.Getenv("JIMICHI_GATE_CIRCUITS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > gateSources && n%gateSources != 0 {
			t.Fatalf("JIMICHI_GATE_CIRCUITS %q: want 1 to %d or a multiple of it", s, gateSources)
		}
		circuits = n
	}
	keymem := "all"
	if s := os.Getenv("JIMICHI_GATE_KEYMEM"); s != "" {
		keymem = s
	}
	policy, err := secmem.ParsePolicy(keymem)
	if err != nil {
		t.Fatalf("JIMICHI_GATE_KEYMEM: %v", err)
	}
	t.Logf("the measured node: -keymem %v, -max-handshakes %d, not hardened, no sandbox", policy, circuits)
	short := 0
	for i := range gateRuns {
		built, last, c := setupBurst(t, cgroup, keymem, circuits)
		t.Logf("run %d: %d of %d circuits, the last after %v; timed_out %d, failed_extend %d, refused_busy %d", i+1, built, circuits, last.Round(time.Millisecond), c.TimedOut, c.FailedExtend, c.RefusedBusy)
		if built != circuits || c.TimedOut != 0 || c.FailedExtend != 0 {
			short++
		}
	}
	if short > 0 {
		t.Fatalf("%d of %d runs lost a circuit", short, gateRuns)
	}
}

func setupBurst(t *testing.T, cgroup, keymem string, circuits int) (built int, last time.Duration, end relay.Counters) {
	t.Helper()
	p, err := suite.New(jcrypto.SuiteGOST)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	roster := map[string]relay.Peer{}
	lookup := func(addr string) (relay.Peer, bool) {
		mu.Lock()
		defer mu.Unlock()
		peer, ok := roster[addr]
		return peer, ok
	}
	// the nodes around the measured one: an entry at every source address and
	// one exit, none of them limited
	start := func(host string) gatePeer {
		ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatal(err)
		}
		cfg, me := gateRelay(t, p, ln.Addr().String(), lookup)
		cfg.Dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(host)}
		cfg.MaxHandshakes, cfg.HandshakeTimeout = -1, -1
		withoutSourceLimits(&cfg)
		n, err := serveRelay(cfg, ln)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { stopNode(n) })
		roster[me.Addr] = relay.Peer{LinkPub: me.Link, Identity: me.Ident}
		return me
	}
	entries := make([]gatePeer, gateSources)
	for i := range entries {
		entries[i] = start(fmt.Sprintf("127.0.1.%d", i+1))
	}
	exit := start("127.0.2.1")

	node, stop := startGateNode(t, cgroup, gateNode{Suite: p.Suite().String(), KeyMem: keymem, Handshakes: circuits, Peers: append([]gatePeer{exit}, entries...)})
	mu.Lock()
	roster[node.Addr] = relay.Peer{LinkPub: node.Link, Identity: node.Ident}
	mu.Unlock()

	type result struct {
		c     *client.Client
		after time.Duration
		err   error
	}
	results := make(chan result, circuits)
	at := func(n gatePeer) client.Node {
		return client.Node{Addr: n.Addr, StaticPub: n.Onion, LinkPub: n.Link, Identity: n.Ident}
	}
	begin := time.Now()
	for i := range circuits {
		go func() {
			c, err := client.Dial(client.Config{Provider: p, LinkKEM: link.KEMNone, Chain: []client.Node{at(entries[i%gateSources]), at(node), at(exit)}})
			if err == nil {
				err = echoes(c)
			}
			results <- result{c, time.Since(begin), err}
		}()
	}
	for range circuits {
		r := <-results
		// every circuit stays until the last one is up, as they would
		if r.c != nil {
			defer r.c.Close()
		}
		if r.err == nil {
			built++
			last = max(last, r.after)
		}
	}
	return built, last, stop()
}

func echoes(c *client.Client) error {
	if err := c.Send([]byte("ping")); err != nil {
		return err
	}
	select {
	case _, ok := <-c.Replies():
		if ok {
			return nil
		}
	case <-time.After(20 * time.Second):
	}
	return errNoEcho
}

func gateRelay(t *testing.T, p jcrypto.CryptoProvider, addr string, peers func(string) (relay.Peer, bool)) (relay.Config, gatePeer) {
	t.Helper()
	signer, identity, err := p.GenerateSigning()
	if err != nil {
		t.Fatal(err)
	}
	signer.Release()
	priv, pub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	return relay.Config{Provider: p, Addr: addr, StaticPriv: priv, StaticPub: pub, Identity: identity, Deliver: echo, Peers: peers, LinkKEM: link.KEMNone},
		gatePeer{Addr: addr, Link: pub, Onion: pub, Ident: identity}
}

// the measured node in a process of its own, inside the cgroup from its first
// instruction; stop ends it and gives its counters
func startGateNode(t *testing.T, cgroup string, cfg gateNode) (gatePeer, func() relay.Counters) {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(cgroup)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGateSetupBurst$")
	cmd.Env = append(os.Environ(), asGateNode+"="+string(raw))
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd())}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(out)
	read := func(v any) error {
		var said []string
		for lines.Scan() {
			if text, ok := strings.CutPrefix(lines.Text(), gateLine); ok {
				return json.Unmarshal([]byte(text), v)
			}
			said = append(said, lines.Text())
		}
		return errors.Join(fmt.Errorf("the node ended without an answer: %s", strings.Join(said, "\n")), lines.Err())
	}
	var me gatePeer
	if err := read(&me); err != nil {
		t.Fatal(err)
	}
	return me, func() relay.Counters {
		_ = in.Close()
		var c relay.Counters
		if err := read(&c); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
		return c
	}
}

// a node asked for lockall locks its pages or does not start: a run under that
// name must not measure a node without it
func TestGateNodeTakesLockAll(t *testing.T) {
	raw, err := json.Marshal(gateNode{Suite: jcrypto.SuiteGOST.String(), KeyMem: "all,lockall", Handshakes: 1})
	if err != nil {
		t.Fatal(err)
	}
	// a hard limit below unlimited, which LockProcess refuses
	cmd := exec.Command("sh", "-c", `ulimit -l 64 && exec "$0" "$@"`, os.Args[0], "-test.run=^TestGateSetupBurst$")
	cmd.Env = append(os.Environ(), asGateNode+"="+string(raw))
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), secmem.ErrLockAll.Error()+": RLIMIT_MEMLOCK") || strings.Contains(string(out), gateLine) {
		t.Fatalf("the node under a limit of 64 KiB: %v\n%s", err, out)
	}
}

func runGateNode(t *testing.T, raw string) {
	var cfg gateNode
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	policy, err := secmem.ParsePolicy(cfg.KeyMem)
	if err != nil {
		t.Fatal(err)
	}
	if err := secmem.SetPolicy(policy); err != nil {
		t.Fatal(err)
	}
	if err := secmem.LockProcess(policy); err != nil {
		t.Fatal(err)
	}
	s, err := suite.Parse(cfg.Suite)
	if err != nil {
		t.Fatal(err)
	}
	p, err := suite.New(s)
	if err != nil {
		t.Fatal(err)
	}
	roster := map[string]relay.Peer{}
	for _, n := range cfg.Peers {
		roster[n.Addr] = relay.Peer{LinkPub: n.Link, Identity: n.Ident}
	}
	ln, err := net.Listen("tcp", "127.0.3.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rc, me := gateRelay(t, p, ln.Addr().String(), func(addr string) (relay.Peer, bool) { peer, ok := roster[addr]; return peer, ok })
	rc.MaxHandshakes = cfg.Handshakes
	first, firstPub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	if rc.Onion, err = relay.NewOnionRing(p, first, firstPub, 0); err != nil {
		t.Fatal(err)
	}
	defer rc.Onion.Close()
	second, secondPub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rc.Onion.Rotate(second, secondPub); err != nil {
		t.Fatal(err)
	}
	me.Onion = secondPub
	n, err := serveRelay(rc, ln)
	if err != nil {
		t.Fatal(err)
	}
	swept := make(chan struct{})
	defer close(swept)
	go secmem.RunSweep(swept, secmem.DefaultSweepEvery)
	say := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("\n%s%s\n", gateLine, b)
	}
	say(me)
	// the parent closes stdin once every circuit has echoed or given up
	for in := bufio.NewScanner(os.Stdin); in.Scan(); {
	}
	say(n.relay.Stats().Snapshot())
	stopNode(n)
}
