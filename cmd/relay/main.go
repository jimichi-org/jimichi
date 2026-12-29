package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/internal/cmdline"
	"github.com/jimichi-org/jimichi/internal/fetch"
	"github.com/jimichi-org/jimichi/internal/loopback"
	"github.com/jimichi-org/jimichi/internal/sandbox"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/mailbox"
	"github.com/jimichi-org/jimichi/pki"
	"github.com/jimichi-org/jimichi/relay"
	"github.com/jimichi-org/jimichi/wire"
)

type config struct {
	listen, info, stats string
	counters            counterMode
	logEvery            time.Duration
	exit                string
	mailbox             mailbox.Limits
	period, delay       time.Duration
	queue, setupCache   int
	auth                bool
	name, advertise     string
	descriptorTTL       time.Duration
	onionRotate         time.Duration
	peerInfoPort        string
	peers               []string
	consistency         bool
	consistencyEvery    time.Duration
	// refuse to run with keys in memory that could not be locked
	lock bool
	// for the startup line only
	keymem  string
	lockAll bool
	secret  bool
	harden  bool
	// how often the garbage that held key material is collected; zero never
	sweepEvery time.Duration
	// the KEM of its links, resolved against the suite
	linkKEM link.KEM
	// as typed, and parsed; the zero level is off, for the nodes the tests run
	// in their own process
	sandboxFlag string
	sandbox     sandbox.Level
	// only the limit fields are set, straight from the flags
	limits     relay.Config
	infoLimits infoLimits
	// time.Now when nil
	now func() time.Time
}

func main() {
	var cfg config
	suiteName, linkKEM, peers := registerFlags(flag.CommandLine, &cfg)
	flag.Parse()
	cfg.peers = splitList(*peers)

	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)

	for _, err := range []error{cmdline.Stray(flag.CommandLine, os.Args[1:]), checkValues(cfg)} {
		if err != nil {
			logger.Print(err)
			// the status the flag package ends with on a value it cannot read
			os.Exit(2)
		}
	}

	if cfg.auth {
		if err := checkAuthFlags(cfg.stats, cfg.name, cfg.advertise, cfg.descriptorTTL); err != nil {
			logger.Fatal(err)
		}
	} else if err := checkTTL(cfg.descriptorTTL); err != nil {
		logger.Fatal(err)
	}
	if err := checkPeerFlags(cfg.auth, cfg.advertise, cfg.peerInfoPort, cfg.peers); err != nil {
		logger.Fatal(err)
	}
	if err := checkRotateFlags(cfg.onionRotate, cfg.descriptorTTL); err != nil {
		logger.Fatal(err)
	}
	if err := checkConsistencyFlags(cfg.consistencyEvery); err != nil {
		logger.Fatal(err)
	}
	if err := checkExit(cfg.exit, cfg.mailbox); err != nil {
		logger.Fatal(err)
	}
	if err := checkSweep(cfg.sweepEvery); err != nil {
		logger.Fatal(err)
	}

	level, err := sandbox.ParseLevel(cfg.sandboxFlag)
	if err != nil {
		logger.Fatalf("-sandbox %v", err)
	}
	cfg.sandbox = level
	policy, err := secmem.ParsePolicy(cfg.keymem)
	if err != nil {
		logger.Fatalf("keymem: %v", err)
	}
	if err := secmem.SetPolicy(policy); err != nil {
		logger.Fatalf("keymem: %v", err)
	}
	if cfg.harden {
		if err := secmem.HardenProcess(); err != nil {
			logger.Fatalf("harden: %v", err)
		}
	}
	if err := secmem.LockProcess(policy); err != nil {
		logger.Fatal(err)
	}
	if err := secmem.RequireSecret(policy); err != nil {
		logger.Fatal(err)
	}
	if line := secmem.SwapNotice(policy); line != "" {
		logger.Print(line)
	}
	cfg.lock = policy.Lock
	cfg.lockAll = policy.LockAll
	cfg.secret = policy.Secret
	cfg.keymem = policy.String()

	chosen, err := suite.Parse(*suiteName)
	if err != nil {
		logger.Fatal(err)
	}
	provider, err := suite.New(chosen)
	if err != nil {
		logger.Fatal(err)
	}
	if cfg.linkKEM, err = parseLinkKEM(provider, *linkKEM); err != nil {
		logger.Fatal(err)
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	// logger.Fatal would skip deferred calls; serveNode has released every key
	// by the time it returns
	if err := serveNode(provider, cfg, logger, stop); err != nil {
		logger.Print(err)
		os.Exit(1)
	}
}

func registerFlags(fs *flag.FlagSet, cfg *config) (suiteName, linkKEM, peers *string) {
	fs.StringVar(&cfg.listen, "listen", ":9000", "address for cells")
	fs.StringVar(&cfg.info, "info", ":9100", "address for the node descriptor and health check")
	fs.StringVar(&cfg.stats, "stats", "127.0.0.1:9101", "loopback address for the node state, counters and enrollment")
	fs.Var(&cfg.counters, "counters", fmt.Sprintf("what the node tells about its traffic in /stats and on stdout: off, the default, tells nothing and /stats keeps the state of the node alone; coarse tells once per %v the bins of that period, and nothing but that circuits were few when any sample of it found fewer than %d open; exact tells every counter at any moment, for a testbed only", coarsePeriod, minCircuits))
	fs.DurationVar(&cfg.logEvery, "log-every", time.Minute, "with -counters exact: print the counters to stdout this often; 0 disables")
	fs.BoolVar(&cfg.harden, "harden", true, "disable core dumps and ptrace access for the process")
	fs.StringVar(&cfg.sandboxFlag, "sandbox", sandbox.Strict.String(), "rights the running node gives up for good: strict refuses with Landlock to open, create or remove any file but for reading the resolver configuration, and with seccomp every system call outside a list, and does not start where either is missing; auto takes what the system has and warns about the rest; landlock or seccomp takes one layer; off is the baseline for measurements")
	suiteName = fs.String("suite", suite.Default.String(), "primitive suite: gost or c25519")
	linkKEM = fs.String("link-kem", link.KEMDefault.String(), "KEM of the link handshake: suite, mlkem1024 or none; suite is mlkem1024 on c25519 and none on gost, which has no KEM; it must be the same at every node and client, a side set otherwise is refused and nothing falls back; none leaves a recorded link of c25519 to X25519 alone")
	fs.StringVar(&cfg.keymem, "keymem", "all,lockall", "key memory measures: all, none, or a list of offheap, lock, dontdump, zero, secret, lockall; all,lockall adds lockall to all: every page of the process stays out of swap, which needs an unlimited RLIMIT_MEMLOCK")
	fs.DurationVar(&cfg.sweepEvery, "sweep-every", secmem.DefaultSweepEvery, "with the measures secret and zero: collect garbage this often, by the clock and not by the traffic, and right after an onion key is released, which erases what operations with keys left on the heap; 0 turns it off and leaves the moment to the runtime, up to two minutes on an idle node")
	fs.StringVar(&cfg.exit, "exit", exitMailbox, "as an exit: mailbox keeps queues of end-to-end records and answers every request, none sends a cover reply")
	cfg.mailbox = mailbox.DefaultLimits()
	fs.DurationVar(&cfg.mailbox.TTL, "mailbox-ttl", cfg.mailbox.TTL, "with -exit mailbox: how long a record waits for its fetch, and how long a queue nobody fetches is held against eviction")
	fs.IntVar(&cfg.mailbox.Depth, "mailbox-depth", cfg.mailbox.Depth, "with -exit mailbox: records one queue holds; -mailbox-queues times this must fit -mailbox-records")
	fs.IntVar(&cfg.mailbox.Queues, "mailbox-queues", cfg.mailbox.Queues, "with -exit mailbox: queues the node holds; a put for a new one evicts the queue fetched least recently only if nobody fetched it within -mailbox-ttl; this times -mailbox-depth must fit -mailbox-records")
	fs.IntVar(&cfg.mailbox.Records, "mailbox-records", cfg.mailbox.Records, fmt.Sprintf("with -exit mailbox: records the node holds in all, %d bytes each; at least -mailbox-queues times -mailbox-depth, so that full queues of others leave room for any one queue", mailbox.RecordSize))
	fs.DurationVar(&cfg.period, "period", 0, "send one frame per circuit and direction every period, padding when idle; 0 forwards at once")
	fs.DurationVar(&cfg.delay, "delay", 0, "hold every data cell for an exponential time of this mean before it is queued or sent, in the order of its circuit; setup cells and padding are not held; 0 sends at once; at most 400ms")
	fs.IntVar(&cfg.queue, "queue", 64, "cells a circuit may queue per direction when -period or -delay is set; with both, each holds this many; 0 for the default")
	fs.IntVar(&cfg.setupCache, "setup-cache", wire.DefaultSetupCache, fmt.Sprintf("setups remembered per onion key to refuse a replay, 0 for the default, at most %d; when full the node refuses new circuits under that key, until restart or, with -onion-rotate, until the next key is published", relay.MaxSetupCache))
	fs.BoolVar(&cfg.auth, "auth", true, "serve a descriptor signed under a certificate from jimichi enroll and extend only to the roster nodes it names, over authenticated links; false serves it unsigned and extends to any address over anonymous links")
	fs.StringVar(&cfg.name, "name", "", "node name for its certificate, required with -auth")
	fs.StringVar(&cfg.advertise, "advertise", "", fmt.Sprintf("host:port clients dial, bound into the certificate, at most %d bytes, required with -auth; without -auth the address this node lists itself under in /descriptors", wire.AddrSize))
	fs.DurationVar(&cfg.descriptorTTL, "descriptor-ttl", time.Hour, fmt.Sprintf("lifetime of a signed descriptor, re-signed once half of it has passed; from %v to %v", minDescriptorTTL, pki.MaxDescriptorLife))
	fs.DurationVar(&cfg.onionRotate, "onion-rotate", time.Hour, fmt.Sprintf("replace the onion key this often and release the replaced one -descriptor-ttl plus %v later, once no valid descriptor names it; a setup cell recorded before that no longer opens with what the node holds; the next rotation waits for that release; not shorter than -descriptor-ttl; 0 is the baseline for measurements: the link key is the onion key for the life of the process and recorded setups never stop opening", pki.Skew))
	fs.StringVar(&cfg.peerInfoPort, "peer-info-port", "9100", "port where the other nodes publish their descriptors")
	peers = fs.String("peers", "", "without -auth only: comma separated host:port of the other nodes, whose unsigned descriptors this node serves in /descriptors; with -auth they come from the roster")
	fs.BoolVar(&cfg.consistency, "consistency", true, "with -auth: read the mirrors of roster peers once per -consistency-every, keep every descriptor a peer signed, refuse a peer whose descriptors contradict each other and carry the pair in /descriptors as proof; a peer's descriptor shorter than 16 min does not pass; false is the baseline without the check")
	fs.DurationVar(&cfg.consistencyEvery, "consistency-every", defaultCrossEvery, fmt.Sprintf("how often a node reads the mirrors of %d roster peers drawn at random, from %v to %v", crossPeers, minCrossEvery, maxCrossEvery))
	fs.DurationVar(&cfg.limits.HandshakeTimeout, "handshake-timeout", relay.DefaultHandshakeTimeout, "close a connection whose link handshake has not finished this long after it was accepted; an initiator sends its hello at once; negative turns it off")
	fs.DurationVar(&cfg.limits.SetupTimeout, "setup-timeout", relay.DefaultSetupTimeout, "close a link that has opened no circuit this long after its handshake; clients and relays send the setup at once; negative turns it off")
	fs.DurationVar(&cfg.limits.WriteTimeout, "write-timeout", 0, "longest one frame may wait to be written before its circuit is torn down, so a peer that stops reading cannot hold a sender; 0 picks 4 periods and at least 1s, or 5s without -period; negative turns it off")
	fs.DurationVar(&cfg.limits.IdleTimeout, "idle-timeout", relay.DefaultIdleTimeout, "tear down a circuit that carried no cell either way this long, so an abandoned paced circuit stops sending padding; the stand client sends every 200ms; negative turns it off")
	fs.DurationVar(&cfg.limits.CircuitLifetime, "circuit-lifetime", relay.DefaultCircuitLifetime, "tear down any circuit this old, which bounds how long one set of circuit keys lives; the client builds a new one; negative turns it off")
	fs.IntVar(&cfg.limits.MaxHandshakes, "max-handshakes", 0, fmt.Sprintf("link handshakes running at once, each counted from its whole first message; more would only queue for the CPU; connections that have not sent one yet are held to the same number or to %[1]d, whichever is larger; 0 picks %[1]d on c25519 and %[2]d on gost, whose handshake is dearer; negative turns both off", relay.DefaultMaxHandshakes, relay.DefaultMaxHandshakesGOST))
	fs.IntVar(&cfg.limits.MaxHandshakesPerSource, "max-handshakes-per-source", 0, "link handshakes one address may have open at once, counted from the connection, so it cannot hold every place; 0 picks an eighth of -max-handshakes and at least 1, on gost no less than 4 or half of -max-handshakes, whichever is smaller, and 4 when -max-handshakes is off; a preceding relay is one address, so every circuit it forwards here shares them; negative turns it off")
	fs.IntVar(&cfg.limits.MaxLinks, "max-links", relay.DefaultMaxLinks, "open inbound links; keeps the sockets, goroutines and locked key pages of their circuits inside a 128 MiB pod; negative turns it off")
	fs.IntVar(&cfg.limits.MaxLinksPerSource, "max-links-per-source", relay.DefaultMaxLinksPerSource, "open inbound links from one address, an IPv6 /64 counting as one, so one peer cannot take every slot; a preceding relay is one address, so every circuit it forwards here shares this allowance; negative turns it off")
	fs.Float64Var(&cfg.limits.SourceLinkRate, "source-link-rate", relay.DefaultSourceLinkRate, "new links per second one address may open, checked before any key agreement; every connection costs one, refused or not; negative turns it off")
	fs.IntVar(&cfg.limits.SourceLinkBurst, "source-link-burst", relay.DefaultSourceLinkBurst, "links one address may open at once before -source-link-rate applies; covers a client building several circuits; 0 for the default, a negative -source-link-rate turns the limit off")
	fs.Float64Var(&cfg.limits.SourceSetupRate, "source-setup-rate", relay.DefaultSourceSetupRate, "circuit setups per second from one address, checked after the link handshake and before the agreement with the node key, each costing that agreement, twice while a replaced onion key is held, a dial onwards and a tag held as long as the onion key; at the default one address needs about 91 hours to fill -setup-cache; negative turns it off")
	fs.IntVar(&cfg.limits.SourceSetupBurst, "source-setup-burst", relay.DefaultSourceSetupBurst, "setups one address may send at once before -source-setup-rate applies; 0 for the default, a negative -source-setup-rate turns the limit off")
	fs.IntVar(&cfg.limits.MaxSetupFrames, "max-setup-frames", relay.DefaultMaxSetupFrames, "frames, padding and cells alike, a link may send before it carries a circuit, the setup among them; clients and relays send the setup first; the link is closed after the last; 0 for the default, negative turns it off")
	fs.Float64Var(&cfg.limits.LinkFrameRate, "link-frame-rate", 0, "frames per second, padding and cells alike, read from one link in one direction; a frame over the rate waits and the link stays open; 0 picks two per -period and, without -period, no limit, since then no pace is set; not below 1.25 per -period, since closer to one per -period a link never catches up after a stall; negative turns it off")
	fs.IntVar(&cfg.limits.LinkFrameBurst, "link-frame-burst", 0, "frames one link may deliver at once before -link-frame-rate applies; 0 picks the most of two full -queue, 30s of one frame per -period and 30s at half the rate, and 4 on top; below that default an honest link waits after a shorter stall, and with a few frames after any jitter that bunches them, which delays its cells and loses none; a negative -link-frame-rate turns the limit off")
	fs.DurationVar(&cfg.infoLimits.timeout, "info-timeout", defaultInfoTimeout, "longest the info port waits for one request and then for its answer to be taken; clients and nodes give up after the same 5s; 0 for the default, negative turns it off; the header of a request has 5s at most whatever the value")
	fs.DurationVar(&cfg.infoLimits.idle, "info-idle-timeout", defaultInfoIdle, "close a connection to the info port that brings no further request this long; 0 for the default, negative turns it off")
	fs.IntVar(&cfg.infoLimits.conns, "max-info-conns", defaultInfoConns, "open connections to the info port, about 20 KiB each; a roster of 58 nodes needs at most 114; 0 for the default, negative turns it off")
	fs.IntVar(&cfg.infoLimits.perSource, "max-info-conns-per-source", defaultInfoConnsPerSource, "open connections to the info port from one address, an IPv6 /64 counting as one; a client or a probe holds one and a node two; 0 for the default, negative turns it off")
	return suiteName, linkKEM, peers
}

func parseLinkKEM(p jcrypto.CryptoProvider, name string) (link.KEM, error) {
	k, err := link.ParseKEM(name)
	if err != nil {
		return 0, fmt.Errorf("-link-kem %w", err)
	}
	if k, err = k.Resolve(p); err != nil {
		return 0, fmt.Errorf("-link-kem %s on suite %s: %w", name, p.Suite(), err)
	}
	return k, nil
}

func serveNode(provider jcrypto.CryptoProvider, cfg config, logger *log.Logger, stop <-chan os.Signal) error {
	// before any key: below the minimum a node fails on whichever allocation
	// finds no room, and that names no limit
	if cfg.lock {
		if err := checkMemlock(); err != nil {
			return err
		}
	}
	// a node that could not start would otherwise print an identity first
	if err := sandbox.Check(cfg.sandbox); err != nil {
		return err
	}
	// before any key as well: once the relay is built the link key, the onion
	// key and the identity exist and the pin is printed
	kem, err := cfg.linkKEM.Resolve(provider)
	if err != nil {
		return fmt.Errorf("link KEM: %w", err)
	}
	if err := link.CheckKEM(provider, kem); err != nil {
		return fmt.Errorf("link KEM: %w", err)
	}
	cfg.linkKEM = kem
	if kem == link.KEMNone && provider.Suite() == jcrypto.SuiteC25519 {
		logger.Print("WARNING: -link-kem none, a link recorded today opens once X25519 falls")
	}
	staticPriv, staticPub, err := provider.GenerateEphemeral()
	if err != nil {
		return fmt.Errorf("static key: %w", err)
	}
	defer staticPriv.Release()
	if cfg.lock && !staticPriv.Locked() {
		return errors.New("key memory is not locked, refusing to start")
	}

	clock := cfg.now
	if clock == nil {
		clock = time.Now
	}
	n := &node{
		p: provider, name: cfg.name, addr: cfg.advertise,
		ttl: cfg.descriptorTTL, now: clock, logger: logger,
		wake:        make(chan struct{}),
		fetchPeer:   peerFetcher(fetch.NewClient(), cfg.peerInfoPort),
		fetchMirror: mirrorFetcher(fetch.NewClient(), cfg.peerInfoPort),
		check:       cfg.auth && cfg.consistency,
		crossEvery:  cfg.consistencyEvery,
		counters:    cfg.counters,
		coarse:      coarseCounters{since: time.Now()},
	}
	if cfg.counters == countersExact {
		logger.Print("WARNING: -counters exact, with few circuits the counters of this node describe single users")
	}
	// the start line then says what the node does and not what it was asked
	if !secmem.Sweeps(secmem.CurrentPolicy()) {
		cfg.sweepEvery = 0
	}
	if cfg.sweepEvery > 0 {
		n.sweep = secmem.Sweep
	}
	if cfg.consistency && !cfg.auth {
		logger.Print("WARNING: -consistency needs -auth, the check is off")
	}
	// a rotating node opens setups with a key of its own from the start: the
	// link key lives as long as the process, so an epoch under it would not end
	onionPub := staticPub
	if cfg.onionRotate == 0 {
		logger.Print("WARNING: -onion-rotate=0, the link key opens setup layers for the life of the process, so a recorded setup opens with a key taken from memory at any later time")
	} else {
		onionPriv, pub, err := provider.GenerateEphemeral()
		if err != nil {
			return fmt.Errorf("onion key: %w", err)
		}
		if cfg.lock && !onionPriv.Locked() {
			onionPriv.Release()
			return errors.New("onion key memory is not locked, refusing to start")
		}
		ring, err := relay.NewOnionRing(provider, onionPriv, pub, cfg.setupCache)
		if err != nil {
			onionPriv.Release()
			return fmt.Errorf("onion key: %w", err)
		}
		onionPub = pub
		n.link = staticPub
		n.onion = newOnionKeys(ring, cfg.onionRotate, cfg.descriptorTTL, cfg.lock, n.now())
		defer n.closeOnion()
	}
	if cfg.auth {
		id, err := pki.NewIdentity(provider, cfg.name, cfg.advertise)
		if err != nil {
			return fmt.Errorf("identity: %w", err)
		}
		defer id.Close()
		if cfg.lock && !id.Locked() {
			return errors.New("identity key memory is not locked, refusing to start")
		}
		id.SetKeys(staticPub, onionPub, 0)
		n.id = id
		// printed before any listener serves, so whoever reads the pin from this
		// log finds it once the pod is ready; the full hash is the pin, the
		// fingerprint is for people
		logger.Printf("identity=%s identity_hash=%s name=%s awaiting enrollment", id.Fingerprint(), id.KeyHash(), cfg.name)
	} else if n.unsigned, err = pki.Unsigned(provider, staticPub, onionPub); err != nil {
		return fmt.Errorf("descriptor: %w", err)
	}

	if !cfg.auth && cfg.advertise != "" {
		n.setPeers(cfg.peers, unverifiedPeer(provider))
	}

	var store *mailbox.Store
	if cfg.exit == exitMailbox {
		if store, err = mailbox.NewStore(provider, cfg.mailbox, cfg.now); err != nil {
			return fmt.Errorf("mailbox: %w", err)
		}
		// deferred before the relay, so it runs after r.Close and no Deliver
		// comes once the records are zeroed
		defer store.Close()
	}

	r, err := relay.New(relayConfig(provider, staticPriv, staticPub, cfg, n, deliverFor(store)))
	if err != nil {
		return fmt.Errorf("relay: %w", err)
	}
	defer r.Close()
	// after the pair check of the link key, whose pages are given back by now:
	// held first, they could leave the check without room
	if n.onion != nil {
		n.onion.hold()
	}

	// bound here rather than inside the serving goroutines: a node whose
	// enrollment port is taken would otherwise run on and never get a certificate
	var lns [3]net.Listener
	for i, addr := range []string{cfg.listen, cfg.info, cfg.stats} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("listen: %w", err)
		}
		defer ln.Close()
		lns[i] = ln
	}
	cells, infoLn, adminLn := lns[0], lns[1], lns[2]

	// after the listeners, since no port opens under it, and before the first
	// connection: until then those wait in the queue of the kernel
	box, err := sandbox.Apply(cfg.sandbox, func(line string) { logger.Print(line) })
	if err != nil {
		return err
	}

	served := make(chan error, 1)
	go func() { served <- r.Serve(cells) }()
	n.serving = r.Serving
	go serveInfo(infoLn, n.infoMux(), cfg.infoLimits, &n.infoRefused, logger)
	var mailboxStats func() mailbox.Counters
	if store != nil {
		mailboxStats = store.Stats
		stopped := make(chan struct{})
		defer close(stopped)
		go store.Run(stopped)
	}
	go serve(adminLn, &http.Server{Handler: loopback.Guard(adminLn.Addr(), n.adminMux(r.Stats().Snapshot, mailboxStats)), ReadHeaderTimeout: headerTimeout}, logger)
	if n.id != nil {
		go n.keepFresh()
	}
	if n.onion != nil {
		stopped := make(chan struct{})
		defer close(stopped)
		go n.keepOnion(stopped)
	}
	go n.keepPeers(nil)
	swept := make(chan struct{})
	defer close(swept)
	go secmem.RunSweep(swept, cfg.sweepEvery)
	switch {
	case cfg.counters == countersCoarse:
		stopped := make(chan struct{})
		defer close(stopped)
		go n.keepCoarse(r, stopped, logger)
	case cfg.counters == countersExact && cfg.logEvery > 0:
		go logCounters(r, n, cfg.logEvery, logger)
	}

	logger.Printf("relay listening on %s, info on %s, suite=%s, link_kem=%s, keymem=%s, lockall=%s, secret=%s, sweep_every=%v, locked=%v, harden=%v, sandbox=%v, %v, period=%v, delay=%v, auth=%v, onion_rotate=%v, consistency=%v, counters=%v, exit=%s",
		cells.Addr(), infoLn.Addr(), provider.Suite(), cfg.linkKEM, cfg.keymem, onOff(cfg.lockAll), onOff(cfg.secret), cfg.sweepEvery, staticPriv.Locked(), cfg.harden, cfg.sandbox, box, cfg.period, cfg.delay, cfg.auth, cfg.onionRotate, n.check, cfg.counters, cfg.exit)
	return untilStopped(stop, served, logger)
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// a node that no longer accepts must not stay up looking ready: the error makes
// the process exit, and the orchestrator starts a fresh one
func untilStopped(stop <-chan os.Signal, served <-chan error, logger *log.Logger) error {
	select {
	case <-stop:
		logger.Print("shutting down")
		return nil
	case err := <-served:
		return fmt.Errorf("serve stopped: %v", err)
	}
}

func relayConfig(provider jcrypto.CryptoProvider, staticPriv *secmem.Buffer, staticPub []byte, cfg config, n *node, deliver relay.Deliver) relay.Config {
	rc := relay.Config{
		AllowAnonymous: !cfg.auth,
		Provider:       provider,
		Addr:           cfg.advertise,
		StaticPriv:     staticPriv,
		StaticPub:      staticPub,
		Deliver:        deliver,
		Period:         cfg.period,
		Delay:          cfg.delay,
		QueueCells:     cfg.queue,
		SetupCache:     cfg.setupCache,
		LinkKEM:        cfg.linkKEM,

		HandshakeTimeout:       cfg.limits.HandshakeTimeout,
		SetupTimeout:           cfg.limits.SetupTimeout,
		WriteTimeout:           cfg.limits.WriteTimeout,
		IdleTimeout:            cfg.limits.IdleTimeout,
		CircuitLifetime:        cfg.limits.CircuitLifetime,
		MaxHandshakes:          cfg.limits.MaxHandshakes,
		MaxHandshakesPerSource: cfg.limits.MaxHandshakesPerSource,
		MaxLinks:               cfg.limits.MaxLinks,
		MaxLinksPerSource:      cfg.limits.MaxLinksPerSource,
		SourceLinkRate:         cfg.limits.SourceLinkRate,
		SourceLinkBurst:        cfg.limits.SourceLinkBurst,
		SourceSetupRate:        cfg.limits.SourceSetupRate,
		SourceSetupBurst:       cfg.limits.SourceSetupBurst,
		MaxSetupFrames:         cfg.limits.MaxSetupFrames,
		LinkFrameRate:          cfg.limits.LinkFrameRate,
		LinkFrameBurst:         cfg.limits.LinkFrameBurst,
	}
	// both from the start: before a roster the node extends nowhere, and before
	// a certificate it serves no descriptor that would name its keys
	if cfg.auth {
		rc.Peers = n.peerKey
		if n.id != nil {
			rc.Identity = n.id.Public()
		}
	}
	if n.onion != nil {
		rc.Onion = n.onion.ring
	}
	return rc
}

const (
	exitMailbox = "mailbox"
	exitNone    = "none"
)

// the period bounds the pass: above k fetch timeouts, so a pass never outlasts
// its period, and below an hour, which is the longest a mirror may differ. It
// is checked whatever the switch says, so the baseline differs from the
// measured configuration in the switch alone
func checkConsistencyFlags(every time.Duration) error {
	if every < minCrossEvery || every > maxCrossEvery {
		return fmt.Errorf("-consistency-every %v: want between %v and %v", every, minCrossEvery, maxCrossEvery)
	}
	return nil
}

func checkSweep(every time.Duration) error {
	if every < 0 {
		return fmt.Errorf("-sweep-every %v: must not be negative; 0 turns it off", every)
	}
	return nil
}

func checkExit(exit string, lim mailbox.Limits) error {
	switch exit {
	case exitNone:
		return nil
	case exitMailbox:
		if lim.TTL <= 0 || lim.Depth <= 0 || lim.Queues <= 0 || lim.Records <= 0 {
			return errors.New("-mailbox-ttl, -mailbox-depth, -mailbox-queues and -mailbox-records must be positive")
		}
		if !lim.Roomy() {
			return fmt.Errorf("-mailbox-records %d: must hold -mailbox-queues %d full to -mailbox-depth %d", lim.Records, lim.Queues, lim.Depth)
		}
		return nil
	}
	return fmt.Errorf("-exit %q: want mailbox or none", exit)
}

// the payload is never logged: that would hand out exactly the metadata the
// node exists to withhold. A nil Deliver makes every reply a cover reply
func deliverFor(store *mailbox.Store) relay.Deliver {
	if store == nil {
		return nil
	}
	return store.Deliver
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// a setup holds a handful of key pages at once, the static and identity keys
// one more each, and a rotating node two onion keys, the rotationPages it keeps
// for the next one and one more page per setup while both keys are tried; below
// this the node would start and then fail its first circuits. One circuit
// through a rotating node with -auth peaks at 17 pages on c25519 with the hybrid
// link and 16 on gost, by TestExtendingNodeRunsAtTheMemlockMinimum; two setups
// at once are not promised room
const minMemlock = 80 << 10

func checkMemlock() error {
	budget, err := secmem.MemlockBudget()
	if err != nil {
		return err
	}
	if budget < minMemlock {
		return fmt.Errorf("RLIMIT_MEMLOCK is %d bytes, need at least %d to lock key pages", budget, minMemlock)
	}
	return nil
}

func serve(ln net.Listener, srv *http.Server, logger *log.Logger) {
	// left to itself the server reports to stderr each accept that failed for want
	// of file descriptors, which open circuits use up, and a panic of a handler
	// with the address of the client
	srv.ErrorLog = log.New(io.Discard, "", 0)
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		logger.Printf("http %s: %v", ln.Addr(), err)
	}
}

func logCounters(r *relay.Relay, n *node, every time.Duration, logger *log.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for range t.C {
		logger.Print(countersLine(r.Stats().Snapshot(), n))
	}
}

func countersLine(s relay.Counters, n *node) string {
	roster, held, refused := n.peerState()
	return fmt.Sprintf("counters accepted=%d forwarded=%d delivered=%d dropped=%d padding=%d delayed=%d delay_held=%d broken=%d"+
		" accept_retries=%d refused_links=%d refused_busy=%d refused_source=%d refused_rate=%d refused_setups=%d refused_no_circuit=%d slowed_frames=%d refused_extend=%d failed_extend=%d failed_local=%d timed_out=%d expired=%d"+
		" cert=%s roster=%d peers=%d descriptor_requests=%d mirror_requests=%d peer_mirror_requests=%d refused_info=%d peers_refused=%d onion_epoch=%d onion_rotate_failed=%d",
		s.Accepted, s.Forwarded, s.Delivered, s.Dropped, s.Padding, s.Delayed, s.DelayHeld, s.Broken,
		s.AcceptRetries, s.RefusedLinks, s.RefusedBusy, s.RefusedSource, s.RefusedRate, s.RefusedSetups, s.RefusedNoCircuit, s.SlowedFrames, s.RefusedExtend, s.FailedExtend, s.FailedLocal, s.TimedOut, s.Expired,
		n.certState(), roster, held, n.descriptorRequests.Load(), n.mirrorRequests.Load(), n.peerMirrorRequests.Load(), n.infoRefused.Load(), refused, n.onionEpoch(), n.onionFailures())
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
