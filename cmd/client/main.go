package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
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

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/internal/cmdline"
	"github.com/jimichi-org/jimichi/internal/fetch"
	"github.com/jimichi-org/jimichi/internal/verify"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/pki"
	"github.com/jimichi-org/jimichi/wire"
)

const (
	fetchAttempts = 30
	fetchPause    = time.Second
)

// 1 is any other failure and exitFlags, what the flag package exits with, a
// command line that does not pass the checks
const exitRefused = 3

var errTooFew = errors.New("too many listed nodes left out by the entry or not passing the check")

func main() {
	nodes := flag.String("nodes", "", "comma separated host:port of the nodes the chain is drawn from, at least -hops of them")
	hops := flag.Int("hops", 3, "nodes in the chain; one setup cell carries at most 4 on c25519 and 3 on gost")
	fixed := flag.Bool("fixed-chain", false, "take the first -hops nodes of -nodes in the listed order instead of drawing the chain at random, for measurements that need a known path")
	infoPort := flag.String("info-port", "9100", "port where the entry publishes the descriptors of every listed node")
	message := flag.String("message", "hello from the chain", "payload to send")
	count := flag.Int("count", 1, "how many messages to send, 0 for endless; with -peer the process goes on fetching and answering after the last")
	interval := flag.Duration("interval", time.Second, "pause between messages; with -peer 0 sends none")
	cover := flag.Duration("cover", 0, "with -mode immediate: cover traffic added on top of payload, 0 disables it")
	mode := flag.String("mode", modeImmediate, "immediate or fixed: fixed sends one cell per tick and a payload takes a cover slot")
	rate := flag.Duration("rate", 200*time.Millisecond, "cell period in fixed mode, the request period with -peer")
	jitter := flag.Duration("jitter", 0, "random delay added before each cell")
	suiteName := flag.String("suite", suite.Default.String(), "primitive suite: gost or c25519, must match the nodes")
	linkKEM := flag.String("link-kem", link.KEMDefault.String(), "KEM of the link handshake: suite, mlkem1024 or none; suite is mlkem1024 on c25519 and none on gost, which has no KEM; it must be the same at every node and client, a side set otherwise is refused and nothing falls back; none leaves a recorded link of c25519 to X25519 alone")
	harden := flag.Bool("harden", true, "disable core dumps and ptrace access for the process")
	keymem := flag.String("keymem", "all", "key memory measures: all, none, or a list of offheap, lock, dontdump, zero, secret, lockall; all,lockall adds lockall to all: every page of the process stays out of swap, which needs an unlimited RLIMIT_MEMLOCK")
	auth := flag.Bool("auth", true, "verify the descriptor of every listed node against -ca before building the circuit; false takes the keys unverified")
	ca := flag.String("ca", "", "trust anchor <suite>:<base64>, the CA public key printed by jimichi enroll")
	skew := flag.Duration("skew", pki.Skew, "tolerated lag of this clock behind the nodes' clocks")
	missing := flag.Int("missing", 1, "listed nodes the entry may leave out of its descriptors, at most the nodes beyond -hops; a listed node whose bundle does not pass the check counts as left out; the chain is drawn among the rest, and the entry's own bundle must pass")
	consistency := flag.Bool("consistency", true, "refuse a listed node the entry serves a proof of inconsistency against, two descriptors it signed that contradict each other, both verified against -ca; such a node is counted apart from -missing, and a descriptor shorter than 16 min does not pass; false counts the node as left out and sets no least lifetime")
	peer := flag.Bool("peer", false, "talk to one contact through a mailbox at the exit: print card_hash (with -vault none), hand out the card on GET /card of -admin and pin the contact's card on PUT /contact")
	mailboxAddr := flag.String("mailbox", "", "with -peer: host:port of the node of -nodes that keeps the queues of the conversation and ends every chain")
	admin := flag.String("admin", "127.0.0.1:9201", "with -peer: loopback IP literal and port of the admin listener")
	e2eKEM := flag.String("e2e-kem", noise.KEMDefault.String(), "with -peer: KEM of the end-to-end handshake: suite, mlkem1024 or none; suite is mlkem1024 on c25519 and none on gost, which has no KEM; the card carries the choice and a contact with another one is refused, nothing falls back; none leaves a recorded conversation of c25519 to X25519 alone")
	coverPuts := flag.Bool("cover-puts", true, "with -peer: put a record into the contact's queue with every request, a dummy when no message waits, so the mailbox does not see when messages go")
	drainEvery := flag.Int("drain-every", 0, "with -peer, only with -cover-puts: every N-th request of a circuit carries no put, so a backlog drains; 0 turns it off, else 4, 8 or 16")
	respond := flag.Bool("respond", false, "with -peer: answer every message of the contact with its number and text")
	handshakeTimeout := flag.Duration("handshake-timeout", 60*time.Second, "with -peer: how long the initiator waits for the answer to its handshake once the mailbox holds it, then starts over; it also keeps the private half of that handshake in memory for at most 5.5 min plus twice this, or until the host wakes if it sleeps past that; with a KEM at least 40 times -rate, which is checked, and 40 times the -rate of a slower peer, which is not")
	vaultPath := flag.String("vault", "", "with -peer: the container file whose volume gives the identity and holds the contact, opened by PUT /vault/init or /vault/unlock of -admin; empty keeps the identity in RAM for the process only")
	flag.Parse()

	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	refuse := func(err error) {
		logger.Print(err)
		os.Exit(exitFlags)
	}
	if err := cmdline.Stray(flag.CommandLine, os.Args[1:]); err != nil {
		refuse(err)
	}

	if *vaultPath != "" && !*peer {
		logger.Print("-vault: only a -peer client holds a container")
		os.Exit(exitFlags)
	}
	flags := peerFlags{
		nodes: *nodes, mailbox: *mailboxAddr, admin: *admin, infoPort: *infoPort,
		suite: *suiteName, linkKEM: *linkKEM, e2eKEM: *e2eKEM, keymem: *keymem, ca: *ca, mode: *mode, message: *message,
		hops: *hops, count: *count, missing: *missing, drainEvery: *drainEvery,
		fixed: *fixed, auth: *auth, consistency: *consistency, harden: *harden, coverPuts: *coverPuts, respond: *respond,
		rate: *rate, jitter: *jitter, cover: *cover, interval: *interval,
		skew: *skew, handshakeTimeout: *handshakeTimeout, vault: *vaultPath,
	}
	if *peer {
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
		os.Exit(runPeer(flags, logger, stop))
	}
	if err := checkValues(flags); err != nil {
		refuse(err)
	}

	policy, err := secmem.ParsePolicy(*keymem)
	if err != nil {
		refuse(fmt.Errorf("keymem: %w", err))
	}
	if err := secmem.SetPolicy(policy); err != nil {
		logger.Fatalf("keymem: %v", err)
	}
	if *harden {
		if err := secmem.HardenProcess(); err != nil {
			logger.Fatalf("harden: %v", err)
		}
	}
	if err := secmem.LockProcess(policy); err != nil {
		logger.Fatal(err)
	}
	if line := secmem.SwapNotice(policy); line != "" {
		logger.Print(line)
	}
	// the circuit keys come later, so a probe buffer tells now whether locking
	// works at all; a client that asked for it must not run without it
	if policy.Lock {
		probe, err := secmem.New(32)
		if err != nil {
			logger.Fatalf("key memory: %v", err)
		}
		locked := probe.Locked()
		probe.Release()
		if !locked {
			logger.Fatal("key memory is not locked, refusing to start")
		}
	}
	if err := secmem.RequireSecret(policy); err != nil {
		logger.Fatal(err)
	}

	chosen, err := suite.Parse(*suiteName)
	if err != nil {
		refuse(err)
	}
	provider, err := suite.New(chosen)
	if err != nil {
		logger.Fatal(err)
	}
	kem, code := chooseLinkKEM(provider, *linkKEM, logger)
	if code != 0 {
		os.Exit(code)
	}
	addrs := splitList(*nodes)
	if err := checkNodes(provider, addrs, *hops, *infoPort); err != nil {
		refuse(err)
	}
	if err := checkMessage(provider, *hops, *message); err != nil {
		refuse(err)
	}
	trust, err := trustPolicy(*auth, *ca, chosen, *skew, *consistency)
	if err != nil {
		refuse(err)
	}
	if !*auth {
		logger.Print("WARNING: -auth=false, node keys are taken unverified from whoever answers the descriptor request")
	}
	if *hops == 1 {
		logger.Print("WARNING: -hops 1, a single node sees both the sender and what it sends on")
	}

	sel := selection{
		addrs: addrs, hops: *hops, fixed: *fixed, missing: *missing, infoPort: *infoPort,
		auth: *auth, trust: trust, consistency: *consistency,
		web: fetch.NewClient(), attempts: fetchAttempts, pause: fetchPause,
		rnd: rand.Reader, now: time.Now,
	}
	chain, err := sel.chain(provider, logger)
	if err != nil {
		logger.Fatalf("refusing to build the circuit: %v", err)
	}

	cfg := client.Config{
		Provider:  provider,
		Chain:     chain,
		CoverRate: *cover,
		Jitter:    *jitter,
		LinkKEM:   kem,
	}
	if *mode == modeFixed {
		cfg.Mode = client.ConstantRate
		cfg.Rate = *rate
	}

	c, err := client.Dial(cfg)
	if err != nil {
		logger.Fatalf("dial: %s", sel.cause(err))
	}
	// Fatal would skip a deferred Close and leave the circuit keys unzeroed
	exit := func(code int, line string) {
		_ = c.Close()
		logger.Print(line)
		os.Exit(code)
	}
	defer c.Close()

	logger.Printf("circuit of %d hops among %d listed nodes, message limit %d bytes, mode %s, link_kem=%s", len(chain), len(addrs), c.MaxPayload()-numberSize, *mode, kem)

	if code, line := newExchange(c, logger, flags, sel.cause).run(); code != 0 {
		exit(code, line)
	}
}

func chooseLinkKEM(p jcrypto.CryptoProvider, name string, logger *log.Logger) (link.KEM, int) {
	return chooseKEM(p, "link", name, "a link recorded today", logger)
}

func chooseE2EKEM(p jcrypto.CryptoProvider, name string, logger *log.Logger) (e2e.KEM, int) {
	return chooseKEM(p, "e2e", name, "a conversation recorded today", logger)
}

// the choice of -link-kem or -e2e-kem checked and working, or the exit code of a
// -peer client with the reason logged
func chooseKEM(p jcrypto.CryptoProvider, layer, name, exposed string, logger *log.Logger) (noise.KEM, int) {
	k, err := parseKEM(p, layer, name)
	if err != nil {
		logger.Print(err)
		return 0, exitFlags
	}
	if err := noise.CheckKEM(p, k); err != nil {
		logger.Printf("%s KEM: %v", layer, err)
		return 0, 1
	}
	if k == noise.KEMNone && p.Suite() == jcrypto.SuiteC25519 {
		logger.Printf("WARNING: -%s-kem none, %s opens once X25519 falls", layer, exposed)
	}
	return k, 0
}

func parseKEM(p jcrypto.CryptoProvider, layer, name string) (noise.KEM, error) {
	k, err := noise.ParseKEM(name)
	if err != nil {
		return 0, fmt.Errorf("-%s-kem %w", layer, err)
	}
	if k, err = k.Resolve(p); err != nil {
		return 0, fmt.Errorf("-%s-kem %s on suite %s: %w", layer, name, p.Suite(), err)
	}
	return k, nil
}

type circuit interface {
	Send(payload []byte) error
	Replies() <-chan []byte
	Refused() error
}

const (
	// ahead of the text, so that a reply which comes late is not taken for the
	// answer to a later message
	numberSize = 4
	replyWait  = 5 * time.Second
)

// messages to an exit that sends every payload back
type exchange struct {
	c       circuit
	logger  *log.Logger
	message []byte
	// 0 is endless
	count    int
	interval time.Duration
	// how long one message waits for its reply before the next is sent
	wait  time.Duration
	cause func(error) string

	// when each message without a reply was sent
	sent     map[uint32]time.Time
	answered int
}

func newExchange(c circuit, logger *log.Logger, f peerFlags, cause func(error) string) *exchange {
	return &exchange{
		c: c, logger: logger, message: []byte(f.message), count: f.count, interval: f.interval,
		wait: waitFor(f.mode == modeFixed, f.rate, f.jitter), cause: cause,
	}
}

// a message waits for its slot up to one rate and, behind a cell under way,
// up to two jitters before it leaves
func waitFor(fixed bool, rate, jitter time.Duration) time.Duration {
	if fixed {
		return replyWait + rate + 2*jitter
	}
	return replyWait + jitter
}

// a code other than 0 comes with its line: the end of the circuit, or a
// bounded run in which some message got no reply
func (x *exchange) run() (code int, line string) {
	x.sent = make(map[uint32]time.Time)
	for i := 0; x.count == 0 || i < x.count; i++ {
		seq := uint32(i)
		delete(x.sent, seq-maxWaiting)
		x.sent[seq] = time.Now()
		if err := x.c.Send(append(binary.BigEndian.AppendUint32(nil, seq), x.message...)); err != nil {
			// the class is set before the link closes, so a send that failed on
			// that close is reported as the refusal it follows, and a send refused
			// after the link ended as that end
			if refused := x.c.Refused(); refused != nil || errors.Is(err, client.ErrCircuitClosed) {
				return ending(refused)
			}
			return 1, "send: " + x.cause(err)
		}
		replied := func() bool {
			_, waiting := x.sent[seq]
			return !waiting
		}
		// a dead circuit would otherwise swallow every message silently;
		// exiting lets the orchestrator restart the client on a fresh one
		if !x.read(x.wait, replied) {
			return ending(x.c.Refused())
		}
		if !replied() {
			x.logger.Printf("no reply within %s", x.wait)
		}
		if x.count == 0 || i+1 < x.count {
			if !x.read(x.interval, func() bool { return false }) {
				return ending(x.c.Refused())
			}
		}
	}
	if x.answered < x.count {
		return 1, fmt.Sprintf("%d of %d messages got no reply", x.count-x.answered, x.count)
	}
	return 0, ""
}

// takes replies for d or until done; false once the circuit has ended
func (x *exchange) read(d time.Duration, done func() bool) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	for !done() {
		select {
		case reply, open := <-x.c.Replies():
			if !open {
				return false
			}
			x.take(reply)
		case <-timer.C:
			return true
		}
	}
	return true
}

// a reply that answers no message is dropped without a line: an exit can send
// one for every cell
func (x *exchange) take(reply []byte) {
	if len(reply) < numberSize || !bytes.Equal(reply[numberSize:], x.message) {
		return
	}
	seq := binary.BigEndian.Uint32(reply)
	at, waiting := x.sent[seq]
	if !waiting {
		return
	}
	delete(x.sent, seq)
	x.answered++
	x.logger.Printf("round trip %d bytes in %s", len(x.message), time.Since(at).Round(time.Microsecond))
}

// the line of a refusal names the check the reply failed and nothing of the
// circuit; the plain line is any other end and does not mean an honest path
func ending(refused error) (code int, line string) {
	if refused != nil {
		return exitRefused, "circuit closed: " + refused.Error()
	}
	return 1, "circuit closed"
}

func splitList(s string) []string {
	out := make([]string, 0, 3)
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

const (
	modeImmediate = "immediate"
	modeFixed     = "fixed"
)

// what a client without -peer takes. A value that would leave a measure off
// without a word is refused, a cover period beside the fixed schedule too,
// since the schedule sends no cells but its own
func checkValues(f peerFlags) error {
	switch {
	case f.mode != modeImmediate && f.mode != modeFixed:
		return fmt.Errorf("-mode %q: want immediate or fixed", f.mode)
	case f.mode == modeFixed && f.rate <= 0:
		return fmt.Errorf("-rate %v: must be positive with -mode fixed", f.rate)
	case f.mode == modeFixed && f.cover > 0:
		return fmt.Errorf("-cover %v: only with -mode immediate, the fixed schedule fills its own slots", f.cover)
	case f.cover < 0:
		return fmt.Errorf("-cover %v: must not be negative; 0 turns it off", f.cover)
	case f.jitter < 0:
		return fmt.Errorf("-jitter %v: must not be negative; 0 turns it off", f.jitter)
	case f.count < 0:
		return fmt.Errorf("-count %d: must not be negative; 0 is endless", f.count)
	case f.interval < 0:
		return fmt.Errorf("-interval %v: must not be negative", f.interval)
	case f.missing < 0:
		return fmt.Errorf("-missing %d: must not be negative", f.missing)
	}
	return nil
}

func checkMessage(p jcrypto.CryptoProvider, hops int, message string) error {
	room, err := wire.MaxPayload(p, hops)
	if err != nil {
		return err
	}
	if room -= numberSize; len(message) > room {
		return fmt.Errorf("-message: %d bytes, a chain of %d hops carries at most %d", len(message), hops, room)
	}
	return nil
}

// settled before any network request and before anything is drawn: a list the
// client cannot build a chain from must fail the same way at every start, not
// only when the draw reaches the bad entry
func checkNodes(p jcrypto.CryptoProvider, addrs []string, hops int, infoPort string) error {
	if len(addrs) == 0 {
		return errors.New("no nodes given")
	}
	limit, err := wire.MaxLayers(p)
	if err != nil {
		return err
	}
	switch {
	case hops < 1:
		return fmt.Errorf("-hops %d: want at least 1", hops)
	case hops > limit:
		return fmt.Errorf("-hops %d: a setup cell of suite %s carries at most %d hops", hops, p.Suite(), limit)
	case len(addrs) < hops:
		return fmt.Errorf("-nodes lists %d nodes, -hops %d needs at least as many", len(addrs), hops)
	case !pki.ValidPort(infoPort):
		return fmt.Errorf("-info-port %q: want a port number", infoPort)
	}
	// the refusals name a place in the list and not the address, which a -peer
	// client never writes to its log
	seen := make(map[string]int, len(addrs))
	for i, addr := range addrs {
		if !pki.ValidAddr(addr) {
			return fmt.Errorf("-nodes: node %d: want host:port in printable ASCII, lower case, at most %d bytes", i+1, wire.AddrSize)
		}
		if first, ok := seen[addr]; ok {
			return fmt.Errorf("-nodes: node %d repeats node %d", i+1, first)
		}
		seen[addr] = i + 1
	}
	return nil
}

// settled before any network request, so a client that cannot check what it
// fetches never asks for it
func trustPolicy(auth bool, ca string, s jcrypto.Suite, skew time.Duration, consistency bool) (pki.Policy, error) {
	if !auth {
		return pki.Policy{}, nil
	}
	if ca == "" {
		return pki.Policy{}, errors.New("-auth needs -ca, the anchor printed by jimichi enroll")
	}
	anchor, err := pki.ParseAnchor(ca)
	if err != nil {
		return pki.Policy{}, fmt.Errorf("-ca: %w", err)
	}
	if anchor.Suite != s {
		return pki.Policy{}, fmt.Errorf("-ca is an anchor for suite %s, the client runs %s: %w", anchor.Suite, s, pki.ErrSuite)
	}
	if skew < 0 {
		return pki.Policy{}, fmt.Errorf("-skew %v: must not be negative", skew)
	}
	pol := pki.Policy{Anchor: anchor, Skew: skew}
	if consistency {
		pol.MinLife = pki.MinDescriptorLife
	}
	return pol, nil
}

// how the chain is taken from the listed nodes
type selection struct {
	addrs []string
	hops  int
	fixed bool
	// listed nodes the entry may leave out of its descriptors
	missing  int
	infoPort string
	auth     bool
	trust    pki.Policy
	// verify the proofs of inconsistency in the entry's mirror and refuse the
	// nodes they are against; without it a proof item is a node not served
	consistency bool
	web         *http.Client
	attempts    int
	pause       time.Duration
	rnd         io.Reader
	now         func() time.Time
}

// the entry is drawn first and asked for the bundles of every listed node, so
// the request is the same whatever path follows; the other hops are drawn only
// once the bundles the entry served have been checked. Nothing here logs the
// entry or any other node of the path: the lines are the same for every draw
func (s selection) chain(p jcrypto.CryptoProvider, logger *log.Logger) ([]client.Node, error) {
	entry := 0
	if !s.fixed {
		var err error
		if entry, err = client.ChooseEntry(len(s.addrs), s.rnd); err != nil {
			return nil, err
		}
	}
	view, err := s.mirror(context.Background(), p, entry)
	if err != nil {
		return nil, s.named(err)
	}
	nodes := view.Nodes()
	if err := s.enough(view, entry); err != nil {
		return nil, err
	}
	if s.auth {
		for _, v := range nodes {
			// the entry's own descriptor is the freshest in its mirror, so its time
			// stays out of the log unless the chain is fixed anyway
			if s.fixed {
				logger.Printf("node %s identity=%s certificate until %s, descriptor until %s",
					v.Name, pki.Fingerprint(p, v.Identity),
					v.CertUntil.UTC().Format(time.RFC3339), v.DescUntil.UTC().Format(time.RFC3339))
				continue
			}
			logger.Printf("node %s identity=%s certificate until %s",
				v.Name, pki.Fingerprint(p, v.Identity), v.CertUntil.UTC().Format(time.RFC3339))
		}
	}
	if s.auth {
		line := fmt.Sprintf("%d of %d listed nodes verified", len(nodes), len(s.addrs))
		if refused := refusedBy(view); refused > 0 {
			line += fmt.Sprintf(", %d refused by proof", refused)
		}
		logger.Print(line)
	}
	path := make([]int, s.hops)
	for i := range path {
		path[i] = i
	}
	if !s.fixed {
		if path, err = view.Draw(entry, s.hops, s.rnd); err != nil {
			return nil, err
		}
	}
	return view.Chain(path), nil
}

// the entry lists a bundle from the moment its own clock reaches the bundle's
// start, so the time is read once the mirror is here, after any retries
func (s selection) mirror(ctx context.Context, p jcrypto.CryptoProvider, entry int) (verify.View, error) {
	entries, err := nodeBundles(ctx, s.web, s.addrs, entry, s.infoPort, s.attempts, s.pause)
	if err != nil {
		return verify.View{}, err
	}
	now := s.now()
	return verify.MirrorEntries(p, verify.Options{Auth: s.auth, Trust: s.trust, Proofs: s.consistency}, s.addrs, entries, now)
}

// how many listed nodes the entry proved inconsistent, which the log counts
// without naming them
func refusedBy(v verify.View) int {
	n := 0
	for _, r := range v.Refused() {
		if r {
			n++
		}
	}
	return n
}

// a mirror that waits for every node would let one node that withholds its
// descriptor empty the mirrors of all the others, so the entry may leave out a
// bounded number of nodes, and a fixed chain needs exactly its own
func (s selection) enough(v verify.View, entry int) error {
	if s.fixed {
		for i := 0; i < s.hops; i++ {
			if err := v.Missing(i); err != nil {
				return fmt.Errorf("node %s: %w", s.addrs[i], err)
			}
		}
		return nil
	}
	switch verdict, absent, allowed := v.Judge(entry, s.hops, s.missing); verdict {
	case client.MirrorTaken:
		return nil
	case client.MirrorLacksEntry:
		// the client connects to the entry, so it needs the entry's own bundle
		// to pass
		return &entryError{v.Missing(entry)}
	default:
		return fmt.Errorf("%w: %d of %d listed nodes, at most %d may be", errTooFew, absent, len(s.addrs), allowed)
	}
}

// with a fixed chain the entry is the first listed node, which the
// configuration already says, so its failure is reported in full
func (s selection) named(err error) error {
	var failed *entryError
	if s.fixed && errors.As(err, &failed) {
		return fmt.Errorf("node %s: %w", s.addrs[0], failed.err)
	}
	return err
}

// what a failure on the circuit is reported as: with a drawn chain only its
// class, since the error of a connection names the entry it was made to
func (s selection) cause(err error) string {
	if s.fixed {
		return err.Error()
	}
	return failureClass(err)
}

// a request to the entry that failed. The entry is the first node of the
// path, so the text carries neither its address nor the error itself, which
// names the address dialled
type entryError struct{ err error }

func (e *entryError) Error() string { return "the entry: " + failureClass(e.err) }

func (e *entryError) Unwrap() error { return e.err }

var knownFailures = []error{
	verify.ErrNoBundle, fetch.ErrTooLarge,
	pki.ErrFormat, pki.ErrVersion, pki.ErrDuplicate, pki.ErrSuite, pki.ErrUnknownCA, pki.ErrCertSignature, pki.ErrCertTime,
	pki.ErrWrongAddr, pki.ErrCertMismatch, pki.ErrDescSignature, pki.ErrDescTime, pki.ErrDescLife, pki.ErrKeySize,
	pki.ErrConflict, pki.ErrNoConflict,
	link.ErrHandshake, client.ErrNodeKey, wire.ErrPayloadSize,
}

// one of a fixed set of texts, none of which names a node
func failureClass(err error) string {
	var status *fetch.StatusError
	if errors.As(err, &status) {
		return status.Error()
	}
	for _, known := range knownFailures {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return "timed out"
	}
	return "connection failed"
}

// every item comes from the entry, the one node the client connects to anyway;
// each is verified afterwards, so the entry can withhold a bundle, one it
// alters counts as withheld, and a proof it serves is checked under the
// client's own anchor
func nodeBundles(ctx context.Context, web *http.Client, addrs []string, entry int, infoPort string, attempts int, pause time.Duration) ([]pki.MirrorEntry, error) {
	url, err := fetch.URL(addrs[entry], infoPort, "/descriptors")
	if err != nil {
		return nil, &entryError{err}
	}
	items, err := fetch.MirrorContext(ctx, web, url, attempts, pause)
	if err != nil {
		return nil, &entryError{err}
	}
	held := make(map[string]pki.MirrorEntry, len(items))
	for _, e := range items {
		held[e.Addr] = e
	}
	// a listed node the entry does not serve keeps the zero entry
	entries := make([]pki.MirrorEntry, len(addrs))
	for i, addr := range addrs {
		entries[i] = held[addr]
	}
	return entries, nil
}
