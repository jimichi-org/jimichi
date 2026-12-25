package main

import (
	"context"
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
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/internal/cmdline"
	"github.com/jimichi-org/jimichi/internal/fetch"
	"github.com/jimichi-org/jimichi/internal/sandbox"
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
	hops := flag.Int("hops", 3, "nodes in the chain, at least 2; one setup cell carries at most 4 on c25519 and 3 on gost")
	fixed := flag.Bool("fixed-chain", false, "take the first -hops nodes of -nodes in the listed order instead of drawing the chain at random, for measurements that need a known path")
	infoPort := flag.String("info-port", "9100", "port where the entry publishes the descriptors of every listed node")
	message := flag.String("message", "hello from the chain", fmt.Sprintf("text of every message, at most %d bytes", maxText))
	count := flag.Int("count", 1, "how many messages to send once the contact is pinned, 0 for endless; the process goes on fetching and answering after the last")
	interval := flag.Duration("interval", time.Second, "pause between messages; 0 sends none")
	rate := flag.Duration("rate", 200*time.Millisecond, "period of the requests to the mailbox: one goes on every tick, with a message or without")
	jitter := flag.Duration("jitter", 0, "random delay added before each cell")
	suiteName := flag.String("suite", suite.Default.String(), "primitive suite: gost or c25519, must match the nodes")
	linkKEM := flag.String("link-kem", link.KEMDefault.String(), "KEM of the link handshake: suite, mlkem1024 or none; suite is mlkem1024 on c25519 and none on gost, which has no KEM; it must be the same at every node and client, a side set otherwise is refused and nothing falls back; none leaves a recorded link of c25519 to X25519 alone")
	harden := flag.Bool("harden", true, "disable core dumps and ptrace access for the process")
	sandboxLevel := flag.String("sandbox", sandbox.Strict.String(), "rights the client gives up for good before it reaches the network: strict refuses with Landlock to open, create or remove any file but for reading the resolver configuration and the container of -vault, which ends once the container is read, and with seccomp every system call outside a list, and does not start where either is missing; a container still to be created leaves its directory and all its subdirectories within reach until it is written, so strict and landlock want that directory empty and auto warns where it is not; auto takes what the system has and warns about the rest; landlock or seccomp takes one layer; off is the baseline for measurements")
	keymem := flag.String("keymem", "all", "key memory measures: all, none, or a list of offheap, lock, dontdump, zero, secret, lockall; all,lockall adds lockall to all: every page of the process stays out of swap, which needs an unlimited RLIMIT_MEMLOCK")
	auth := flag.Bool("auth", true, "verify the descriptor of every listed node against -ca before building the circuit; false takes the keys unverified")
	ca := flag.String("ca", "", "trust anchor <suite>:<base64>, the CA public key printed by jimichi enroll")
	skew := flag.Duration("skew", pki.Skew, "tolerated lag of this clock behind the nodes' clocks")
	missing := flag.Int("missing", 1, "listed nodes the entry may leave out of its descriptors, at most the nodes beyond -hops; a listed node whose bundle does not pass the check counts as left out; the chain is drawn among the rest, and the entry's own bundle must pass")
	consistency := flag.Bool("consistency", true, "refuse a listed node the entry serves a proof of inconsistency against, two descriptors it signed that contradict each other, both verified against -ca; such a node is counted apart from -missing, and a descriptor shorter than 16 min does not pass; false counts the node as left out and sets no least lifetime")
	peer := flag.Bool("peer", true, "the one mode of the client, for a command line to state: a conversation with one contact under an end-to-end session, through a mailbox at the exit; false is refused")
	mailboxAddr := flag.String("mailbox", "", "required: host:port of the node of -nodes that keeps the queues of the conversation and ends every chain")
	admin := flag.String("admin", "127.0.0.1:9201", "loopback IP literal and port of the admin listener: GET /card hands out the card, whose card_hash is printed without -vault, and PUT /contact pins the contact's")
	e2eKEM := flag.String("e2e-kem", noise.KEMDefault.String(), "KEM of the end-to-end handshake: suite, mlkem1024 or none; suite is mlkem1024 on c25519 and none on gost, which has no KEM; the card carries the choice and a contact with another one is refused, nothing falls back; none leaves a recorded conversation of c25519 to X25519 alone")
	coverPuts := flag.Bool("cover-puts", true, "put a record into the contact's queue with every request, a dummy when no message waits, so the mailbox does not see when messages go")
	drainEvery := flag.Int("drain-every", 0, "only with -cover-puts: every N-th request of a circuit carries no put, so a backlog drains; 0 turns it off, else 4, 8 or 16")
	respond := flag.Bool("respond", false, "answer every message of the contact with its number and text")
	handshakeTimeout := flag.Duration("handshake-timeout", 60*time.Second, "how long the initiator waits for the answer to its handshake once the mailbox holds it, then starts over; it also keeps the private half of that handshake in memory for at most 5.5 min plus twice this, or until the host wakes if it sleeps past that; with a KEM at least 40 times -rate, which is checked, and 40 times the -rate of a slower peer, which is not")
	renewEvery := flag.Duration("renew-every", 60*time.Second, "pause between two renewals of the keys of the conversation, 10s to 10m and at least 40 times -rate with a KEM or 20 times without one; keys are erased 15 min past this pause after they were made, renewed or not; 0 turns both off and leaves a copy of the keys good for the whole session; set it the same at both clients")
	vaultPath := flag.String("vault", "", "the container file whose volume gives the identity and holds the contact, opened by PUT /vault/init or /vault/unlock of -admin; under -sandbox strict a new one wants an empty directory, not the root of a volume with lost+found; empty keeps the identity in RAM for the process only")
	flag.Parse()

	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	refuse := func(err error) {
		logger.Print(err)
		os.Exit(exitFlags)
	}
	if err := cmdline.Stray(flag.CommandLine, os.Args[1:]); err != nil {
		refuse(err)
	}

	// an older image takes a command line without -peer and sends its messages in
	// the clear, so the flag stays and every manifest passes it
	if !*peer {
		refuse(errors.New("-peer=false: the client has no mode without the end-to-end session"))
	}

	level, err := sandbox.ParseLevel(*sandboxLevel)
	if err != nil {
		refuse(fmt.Errorf("-sandbox %w", err))
	}

	flags := peerFlags{
		nodes: *nodes, mailbox: *mailboxAddr, admin: *admin, infoPort: *infoPort,
		suite: *suiteName, linkKEM: *linkKEM, e2eKEM: *e2eKEM, keymem: *keymem, ca: *ca, message: *message,
		hops: *hops, count: *count, missing: *missing, drainEvery: *drainEvery,
		fixed: *fixed, auth: *auth, consistency: *consistency, harden: *harden, coverPuts: *coverPuts, respond: *respond,
		rate: *rate, jitter: *jitter, interval: *interval,
		skew: *skew, handshakeTimeout: *handshakeTimeout, renewEvery: *renewEvery, vault: *vaultPath, sandbox: level,
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	os.Exit(runPeer(flags, logger, stop))
}

func chooseLinkKEM(p jcrypto.CryptoProvider, name string, logger *log.Logger) (link.KEM, int) {
	return chooseKEM(p, "link", name, "a link recorded today", logger)
}

func chooseE2EKEM(p jcrypto.CryptoProvider, name string, logger *log.Logger) (e2e.KEM, int) {
	return chooseKEM(p, "e2e", name, "a conversation recorded today", logger)
}

// the choice of -link-kem or -e2e-kem checked and working, or the exit code with
// the reason logged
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

func splitList(s string) []string {
	out := make([]string, 0, 3)
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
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
	case hops < 2:
		return fmt.Errorf("-hops %d: want at least 2, or the mailbox would be the entry", hops)
	case hops > limit:
		return fmt.Errorf("-hops %d: a setup cell of suite %s carries at most %d hops", hops, p.Suite(), limit)
	case len(addrs) < hops:
		return fmt.Errorf("-nodes lists %d nodes, -hops %d needs at least as many", len(addrs), hops)
	case !pki.ValidPort(infoPort):
		return fmt.Errorf("-info-port %q: want a port number", infoPort)
	}
	// the refusals name a place in the list and not the address, which the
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
	link.ErrHandshake, client.ErrNodeKey,
}

// one of a fixed set of texts, none of which names a node
func failureClass(err error) string {
	var status *fetch.StatusError
	if errors.As(err, &status) {
		return status.Error()
	}
	// under the sandbox a replaced resolv.conf ends here, and it must not look
	// like an entry that is down
	var name *net.DNSError
	if errors.As(err, &name) {
		return "name not resolved"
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
