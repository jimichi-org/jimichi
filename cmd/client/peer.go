package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/conversation"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/internal/fetch"
	"github.com/jimichi-org/jimichi/internal/loopback"
	"github.com/jimichi-org/jimichi/internal/sandbox"
	"github.com/jimichi-org/jimichi/internal/verify"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/mailbox"
	"github.com/jimichi-org/jimichi/pki"
)

const (
	exitFlags = 2

	// a client at its peak locks about 23 pages besides its outbox: the circuit and
	// its link about 10, the identity and F 2, a session 11, its two key trees and 9
	// of the initiator that finishes a hybrid renewal over them; about 26 while a
	// hybrid entry link is rebuilt. GOST has no KEM and takes 20, a session of its
	// 8, since its MixKey holds its seed and its output at once. With -vault a draft
	// not yet written adds its key and buffer, and a write while the session runs
	// the key and the buffer of its read back: 27 at most, since the first write
	// comes before the pairing. The link handshake of a rebuild at that point adds
	// 3, 2 on GOST: 30, a sum of peaks, and one page is left over. An unlock or an
	// init holds at most 20 before any circuit. The outbox is 23 pages for as long
	// as the conversation runs, full or empty
	minPeerMemlock = (31 + 23) * 4 << 10

	// how often one process may draw new middle hops after the first chain;
	// past this it dials its last chain again however often that fails
	maxRedraws = 2
	// circuits in a row through one chain that end before any reply, after
	// which the chain counts as one that cannot be dialled: a setup the entry
	// or a middle hop does not carry on shows only as a circuit that closes
	silentCircuits = 2

	// the body of the stand: u8 kind | u32be sequence number | text
	bodyHeader  = 5
	kindMessage = 1
	kindReply   = 2
	maxText     = e2e.MaxBody - bodyHeader
	// sent messages waiting for their reply; past this the oldest is forgotten
	maxWaiting = 1024

	minRenewEvery = 10 * time.Second
	maxRenewEvery = 10 * time.Minute
)

// variables so that a test can shorten them in a client process of its own
var (
	reportEvery = time.Minute
	rebuildFor  = conversation.DefaultRebuildFor
	staleAfter  = conversation.DefaultStaleAfter
	keepalive   = conversation.DefaultKeepalive
)

// replaced in tests to make the stretch of a password cheap
var newProvider = suite.New

var (
	errNoMailbox = errors.New("the entry holds no bundle for the mailbox")
	errNotServed = errors.New("the entry holds no bundle for a node of the chain")
	errSilent    = errors.New("circuits through the chain ended before any reply")
	errStopped   = errors.New("stopped before the first circuit")
)

type peerFlags struct {
	nodes, mailbox, admin, infoPort string
	suite, linkKEM, e2eKEM, keymem  string
	ca, message, vault              string
	hops, count, missing            int
	drainEvery                      int
	fixed, auth, consistency        bool
	harden                          bool
	coverPuts, respond              bool
	rate, jitter, interval          time.Duration
	skew, handshakeTimeout          time.Duration
	renewEvery                      time.Duration
	// the zero level is off, for the clients the tests run in their own process
	sandbox sandbox.Level
}

// what every start settles before the identity
type peerSetup struct {
	p      jcrypto.CryptoProvider
	kem    link.KEM
	e2eKEM e2e.KEM
	addrs  []string
	exit   int
	trust  pki.Policy
}

// runs the client until a signal or the end of the conversation and
// returns the exit code; every key is released by the time it returns
func runPeer(f peerFlags, logger *log.Logger, stop <-chan os.Signal) int {
	set, code := prelude(f, logger)
	if set == nil {
		return code
	}
	if f.vault != "" {
		return runVaultPeer(set, f, logger, stop)
	}
	p := set.p

	capability, id, err := newPeerIdentity(p, set.e2eKEM, f.mailbox)
	if err != nil {
		logger.Printf("identity: %v", err)
		return 1
	}
	defer capability.Release()
	defer id.Close()
	own := id.Card()
	hash, err := e2e.CardHash(p, own)
	if err != nil {
		logger.Printf("identity: %v", err)
		return 1
	}
	// the card itself goes only to GET /card: this log reaches the disk of the
	// node, and whoever holds the card can put into the queue
	logger.Printf("card_hash=%x", hash)

	ln, _, err := confine(f, sandbox.Files{}, logger)
	if err != nil {
		logger.Print(err)
		return 1
	}
	var door lateHandler
	srv := serveAdmin(ln, &door, logger)
	defer srv.Close()

	r := peerRoute(set, f, logger)
	first, err := firstCircuit(r.first, stop, func() { logger.Print("shutting down") })
	if err == errStopped {
		return 0
	}
	if err != nil {
		logger.Printf("refusing to build the circuit: %s", peerCause(err))
		return 1
	}
	logger.Print(openedLine(f, len(set.addrs), set.kem, set.e2eKEM))

	conv, err := startConversation(p, f, logger, id, capability, first, r.rebuild)
	if err != nil {
		_ = first.Close()
		logger.Printf("conversation: %v", err)
		return 1
	}
	defer conv.Close()

	ct := &contact{
		p: p, own: own, text: own.String(), conv: conv, logger: logger, now: time.Now,
		paired: make(chan struct{}),
		halt:   release(conv, id, capability),
	}
	door.open(ct.handler())
	logger.Printf("admin listening on %s", ln.Addr())

	return serve(conv, ct, newTalk(conv, f, logger, false), logger, stop, true, nil)
}

// the sandbox goes between the admin port, since no port opens under it, and
// the first byte to the network
func confine(f peerFlags, files sandbox.Files, logger *log.Logger) (net.Listener, *sandbox.Kept, error) {
	ln, err := net.Listen("tcp", f.admin)
	if err != nil {
		return nil, nil, fmt.Errorf("admin: %w", err)
	}
	box, err := sandbox.ApplyKeeping(f.sandbox, files, func(line string) { logger.Print(line) })
	if err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	logger.Printf("sandbox=%v, %v", f.sandbox, box)
	return ln, box, nil
}

func serveAdmin(ln net.Listener, h http.Handler, logger *log.Logger) *http.Server {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			logger.Printf("admin: %v", err)
		}
	}()
	return srv
}

func openedLine(f peerFlags, listed int, kem link.KEM, e2eKEM e2e.KEM) string {
	return fmt.Sprintf("circuit of %d hops among %d listed nodes to the mailbox, request period %v, link_kem=%s, e2e_kem=%s, renew=%gs",
		f.hops, listed, f.rate, kem, e2eKEM, f.renewEvery.Seconds())
}

// the port is open minutes before the conversation it serves
type lateHandler struct {
	h atomic.Pointer[http.Handler]
}

func (l *lateHandler) open(h http.Handler) { l.h.Store(&h) }

func (l *lateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h := l.h.Load(); h != nil {
		(*h).ServeHTTP(w, r)
		return
	}
	starting.ServeHTTP(w, r)
}

var starting = loopback.Only(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "the first circuit is not up yet", http.StatusServiceUnavailable)
}))

// the first circuit takes minutes over an entry that does not answer. A stop is told
// at once, then ends the build and waits for it, since it holds the keys of a circuit
func firstCircuit(build func(context.Context) (conversation.Circuit, error), stop <-chan os.Signal, stopped func()) (conversation.Circuit, error) {
	type result struct {
		c   conversation.Circuit
		err error
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	built := make(chan result, 1)
	go func() {
		c, err := build(ctx)
		built <- result{c, err}
	}()
	select {
	case r := <-built:
		return r.c, r.err
	case <-stop:
	}
	stopped()
	cancel()
	if r := <-built; r.c != nil {
		_ = r.c.Close()
	}
	return nil, errStopped
}

// the memory policy, the flags and the trust anchor; nil with the exit code
// when the client cannot run
func prelude(f peerFlags, logger *log.Logger) (*peerSetup, int) {
	policy, err := secmem.ParsePolicy(f.keymem)
	if err != nil {
		logger.Printf("keymem: %v", err)
		return nil, exitFlags
	}
	if err := secmem.SetPolicy(policy); err != nil {
		logger.Printf("keymem: %v", err)
		return nil, 1
	}
	if f.harden {
		if err := secmem.HardenProcess(); err != nil {
			logger.Printf("harden: %v", err)
			return nil, 1
		}
	}
	if err := secmem.LockProcess(policy); err != nil {
		logger.Print(err)
		return nil, 1
	}
	if line := secmem.SwapNotice(policy); line != "" {
		logger.Print(line)
	}
	if policy.Lock {
		if err := checkMemlock(minPeerMemlock); err != nil {
			logger.Print(err)
			return nil, 1
		}
		probe, err := secmem.New(32)
		if err != nil {
			logger.Printf("key memory: %v", err)
			return nil, 1
		}
		locked := probe.Locked()
		probe.Release()
		if !locked {
			logger.Print("key memory is not locked, refusing to start")
			return nil, 1
		}
	}
	if err := secmem.RequireSecret(policy); err != nil {
		logger.Print(err)
		return nil, 1
	}

	chosen, err := suite.Parse(f.suite)
	if err != nil {
		logger.Print(err)
		return nil, exitFlags
	}
	p, err := newProvider(chosen)
	if err != nil {
		logger.Print(err)
		return nil, 1
	}
	kem, code := chooseLinkKEM(p, f.linkKEM, logger)
	if code != 0 {
		return nil, code
	}
	e2eKEM, code := chooseE2EKEM(p, f.e2eKEM, logger)
	if code != 0 {
		return nil, code
	}
	addrs, exit, err := checkPeer(p, e2eKEM, f)
	if err != nil {
		logger.Print(err)
		return nil, exitFlags
	}
	trust, err := trustPolicy(f.auth, f.ca, chosen, f.skew, f.consistency)
	if err != nil {
		logger.Print(err)
		return nil, exitFlags
	}
	if f.renewEvery == 0 {
		logger.Print("WARNING: -renew-every 0, a copy of the keys opens every later record of the session")
	}
	if !f.auth {
		logger.Print("WARNING: -auth=false, node keys are taken unverified from whoever answers the descriptor request")
	}
	// a client that could not start would otherwise print an identity first
	if err := sandbox.Check(f.sandbox); err != nil {
		logger.Print(err)
		return nil, 1
	}
	return &peerSetup{p: p, kem: kem, e2eKEM: e2eKEM, addrs: addrs, exit: exit, trust: trust}, 0
}

func peerRoute(set *peerSetup, f peerFlags, logger *log.Logger) *route {
	return &route{
		p: set.p, exit: set.exit, logger: logger,
		sel: selection{
			addrs: set.addrs, hops: f.hops, fixed: f.fixed, missing: f.missing, infoPort: f.infoPort,
			auth: f.auth, trust: set.trust, consistency: f.consistency,
			web: fetch.NewClient(), attempts: fetchAttempts, pause: fetchPause,
			rnd: rand.Reader, now: time.Now,
		},
		dial: func(ctx context.Context, chain []client.Node) (conversation.Circuit, error) {
			c, err := client.DialContext(ctx, client.Config{Provider: set.p, Chain: chain, Jitter: f.jitter, LinkKEM: set.kem})
			if err != nil {
				return nil, err
			}
			return c, nil
		},
	}
}

func startConversation(p jcrypto.CryptoProvider, f peerFlags, logger *log.Logger, id *e2e.Identity, capability *secmem.Buffer,
	first conversation.Circuit, dial func(context.Context) (conversation.Circuit, error)) (*conversation.Conversation, error) {
	return conversation.Start(conversation.Config{
		Provider:   p,
		Self:       id,
		Fetch:      capability,
		First:      first,
		Dial:       dial,
		Rate:       f.rate,
		CoverPuts:  f.coverPuts,
		DrainEvery: f.drainEvery,
		Keepalive:  keepalive,
		StaleAfter: staleAfter,
		RebuildFor: rebuildFor,
		Session:    e2e.Options{HandshakeTimeout: f.handshakeTimeout, RenewEvery: f.renewEvery},
		Events: func(ev conversation.Event) {
			switch ev.Kind {
			case conversation.CircuitEnded:
				logger.Print(endLine(ev.Cause))
			case conversation.CircuitRebuilt:
				logger.Print("circuit rebuilt through the same entry")
			}
		},
	})
}

func newTalk(conv *conversation.Conversation, f peerFlags, logger *log.Logger, quiet bool) *talk {
	return &talk{
		conv: conv, logger: logger, now: time.Now, quiet: quiet,
		message: []byte(f.message), count: f.count, interval: f.interval, respond: f.respond,
		waiting: make(map[uint32]time.Time),
	}
}

// the talk loops and the main loop of a running conversation; report writes
// the counter line of every reportEvery, and exit carries the code of an exit
// the admin port decided on
func serve(conv *conversation.Conversation, ct *contact, tk *talk, logger *log.Logger, stop <-chan os.Signal, report bool, exit <-chan int) int {
	quit := make(chan struct{})
	var loops sync.WaitGroup
	loops.Add(2)
	go func() {
		defer loops.Done()
		tk.send(ct.paired, quit)
	}()
	go func() {
		defer loops.Done()
		tk.receive()
	}()
	defer func() {
		close(quit)
		conv.Close()
		loops.Wait()
	}()

	var lines <-chan time.Time
	if report {
		ticker := time.NewTicker(reportEvery)
		defer ticker.Stop()
		lines = ticker.C
	}
	done := conv.Done()
	for {
		select {
		case <-stop:
			logger.Print("shutting down")
			return 0
		case code := <-exit:
			return code
		case <-done:
			if ct.halted() {
				// the stopped state outlives the conversation: only the operator
				// ends it, by restarting the client
				done = nil
				continue
			}
			err := conv.Err()
			logger.Printf("conversation ended: %v", err)
			if errors.Is(err, conversation.ErrRefused) {
				return exitRefused
			}
			return 1
		case <-lines:
			ct.report(conv.Stats())
		}
	}
}

// settled before any network request: a configuration the client cannot run
// fails the same way at every start
func checkPeer(p jcrypto.CryptoProvider, kem e2e.KEM, f peerFlags) (addrs []string, exit int, err error) {
	addrs = splitList(f.nodes)
	if err := checkNodes(p, addrs, f.hops, f.infoPort); err != nil {
		return nil, 0, err
	}
	minRate, maxRate := conversation.MinRate(conversation.DefaultReplyTimeout), conversation.MaxRate(conversation.DefaultStaleAfter)
	switch {
	case f.rate < minRate:
		return nil, 0, fmt.Errorf("-rate %v: want at least %v, the requests sent while one waits %v for its reply must fit the reply buffer", f.rate, minRate, conversation.DefaultReplyTimeout)
	case f.rate > maxRate:
		return nil, 0, fmt.Errorf("-rate %v: want at most %v, a silent circuit must be replaced before the contact goes stale", f.rate, maxRate)
	case f.jitter < 0 || f.jitter >= f.rate:
		return nil, 0, fmt.Errorf("-jitter %v: want at least 0 and below -rate %v", f.jitter, f.rate)
	case len(f.message) > maxText:
		return nil, 0, fmt.Errorf("-message: %d bytes, a record carries at most %d", len(f.message), maxText)
	case f.count < 0:
		return nil, 0, fmt.Errorf("-count %d: must not be negative", f.count)
	case f.interval < 0:
		return nil, 0, fmt.Errorf("-interval %v: must not be negative", f.interval)
	case f.missing < 0:
		return nil, 0, fmt.Errorf("-missing %d: must not be negative", f.missing)
	case f.handshakeTimeout <= 0:
		return nil, 0, fmt.Errorf("-handshake-timeout %v: must be positive", f.handshakeTimeout)
	case f.handshakeTimeout < conversation.MinHandshakeTimeout(kem, f.rate):
		return nil, 0, fmt.Errorf("-handshake-timeout %v: want at least %v, 40 periods of -rate %v with -e2e-kem %s, and 40 periods of a slower peer", f.handshakeTimeout, conversation.MinHandshakeTimeout(kem, f.rate), f.rate, kem)
	case f.renewEvery != 0 && (f.renewEvery < minRenewEvery || f.renewEvery > maxRenewEvery):
		return nil, 0, fmt.Errorf("-renew-every %v: want 0 or %v to %v", f.renewEvery, minRenewEvery, maxRenewEvery)
	case f.renewEvery != 0 && f.renewEvery < conversation.MinRenewEvery(kem, f.rate):
		return nil, 0, fmt.Errorf("-renew-every %v: want 0 or at least %v for -rate %v with -e2e-kem %s", f.renewEvery, conversation.MinRenewEvery(kem, f.rate), f.rate, kem)
	case f.drainEvery != 0 && f.drainEvery != 4 && f.drainEvery != 8 && f.drainEvery != 16:
		return nil, 0, fmt.Errorf("-drain-every %d: want 0, 4, 8 or 16", f.drainEvery)
	case f.drainEvery != 0 && !f.coverPuts:
		return nil, 0, fmt.Errorf("-drain-every %d: only with -cover-puts", f.drainEvery)
	case f.mailbox == "":
		return nil, 0, errors.New("no -mailbox, the node that keeps the queues of the conversation")
	}
	if err := checkAdmin(f.admin); err != nil {
		return nil, 0, err
	}
	exit = slices.Index(addrs, f.mailbox)
	switch {
	case exit < 0:
		return nil, 0, errors.New("-mailbox is not one of -nodes")
	case f.fixed && exit != f.hops-1:
		return nil, 0, fmt.Errorf("-fixed-chain: node %d of -nodes ends the chain and must be the mailbox", f.hops)
	}
	if f.vault != "" {
		if st, err := os.Stat(filepath.Dir(f.vault)); err != nil || !st.IsDir() {
			return nil, 0, errors.New("-vault: the directory of the file does not exist")
		}
	}
	return addrs, exit, nil
}

// the admin port hands out the card and takes the contact's, so it listens on
// loopback only and is reached through a port-forward
func checkAdmin(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("-admin %q: want a loopback IP literal and a port", addr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() || ip.Zone() != "" {
		return fmt.Errorf("-admin %q: want a loopback IP literal and a port", addr)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("-admin %q: want a loopback IP literal and a port", addr)
	}
	return nil
}

func checkMemlock(least uint64) error {
	budget, err := secmem.MemlockBudget()
	if err != nil {
		return err
	}
	return memlockFits(budget, least)
}

func memlockFits(budget, least uint64) error {
	if budget < least {
		return fmt.Errorf("RLIMIT_MEMLOCK is %d bytes, need at least %d to lock key pages", budget, least)
	}
	return nil
}

// F is drawn straight into locked memory and the queue in the card is the one
// it fetches
func newPeerIdentity(p jcrypto.CryptoProvider, kem e2e.KEM, mailboxAddr string) (*secmem.Buffer, *e2e.Identity, error) {
	f, err := secmem.New(mailbox.CapSize)
	if err != nil {
		return nil, nil, err
	}
	for {
		if _, err := rand.Read(f.Bytes()); err != nil {
			f.Release()
			return nil, nil, err
		}
		if !zeroes(f.Bytes()) {
			break
		}
	}
	queue, err := mailbox.QueueIDSecret(p, f.Bytes())
	if err != nil {
		f.Release()
		return nil, nil, err
	}
	id, err := e2e.NewIdentity(p, kem, mailboxAddr, queue)
	if err != nil {
		f.Release()
		return nil, nil, err
	}
	return f, id, nil
}

// the conversation reads F on every tick, so it goes before the keys
func release(conv *conversation.Conversation, id *e2e.Identity, f *secmem.Buffer) func() {
	return func() {
		conv.Close()
		id.Close()
		f.Release()
	}
}

func zeroes(b []byte) bool {
	var acc byte
	for _, x := range b {
		acc |= x
	}
	return acc == 0
}

// the line names the class of the end and nothing of the circuit
func endLine(cause error) string {
	if cause == nil {
		return "circuit closed"
	}
	return "circuit closed: " + cause.Error()
}

// the text of a failure to build or rebuild the chain: a fixed class, a count
// or a verdict, none of which names a node
func peerCause(err error) string {
	var entry *entryError
	var node *nodeError
	switch {
	case errors.As(err, &entry), errors.As(err, &node),
		errors.Is(err, errTooFew), errors.Is(err, errNoMailbox), errors.Is(err, errNotServed), errors.Is(err, errSilent),
		errors.Is(err, client.ErrChoice):
		return err.Error()
	}
	return failureClass(err)
}

// a node of a fixed chain the mirror does not hold; a fixed chain is the
// configuration, but the line still names no node
type nodeError struct{ err error }

func (e *nodeError) Error() string { return "a node of the fixed chain: " + failureClass(e.err) }

func (e *nodeError) Unwrap() error { return e.err }

// the chain of the client: the entry is drawn once for the process and the
// exit is the mailbox. A rebuild dials the chain it dialled last, through a
// fresh mirror of the same entry; it draws new middle hops only when that chain
// cannot be dialled, and at most maxRedraws times per process. An entry that
// closes every circuit through honest middle hops therefore steers the client
// at most that many times; past the bound it can only stall the conversation,
// which it can do anyway
type route struct {
	p      jcrypto.CryptoProvider
	sel    selection
	exit   int
	dial   func(context.Context, []client.Node) (conversation.Circuit, error)
	logger *log.Logger

	entry int
	// listed indices of the chain dialled last, the entry first, the mailbox last
	path []int
	// the first draw of the middle hops and every redraw
	draws int
	// the circuit handed out last, and how many circuits in a row on the
	// current chain ended without a single reply
	last   *watched
	silent int
}

func (r *route) first(ctx context.Context) (conversation.Circuit, error) {
	if !r.sel.fixed {
		entry, err := client.ChooseEntryExcept(len(r.sel.addrs), r.exit, r.sel.rnd)
		if err != nil {
			return nil, err
		}
		r.entry = entry
	}
	v, err := r.mirror(ctx, r.sel.attempts)
	if err != nil {
		return nil, err
	}
	if r.sel.fixed {
		r.path = make([]int, r.sel.hops)
		for i := range r.path {
			r.path[i] = i
		}
	} else if err := r.draw(v); err != nil {
		return nil, err
	}
	return r.open(ctx, v)
}

// Dial of the conversation. A close by the far side, a reply timeout, a
// refused reply and a failed send all come here alike: the same chain is
// dialled again, and it counts as one that cannot be dialled only when the
// mirror lacks a node of it, its setup fails, or silentCircuits circuits in a
// row through it ended before any reply
func (r *route) rebuild(ctx context.Context) (conversation.Circuit, error) {
	if r.last != nil {
		if r.last.answered.Load() {
			r.silent = 0
		} else {
			r.silent++
		}
		r.last = nil
	}
	// a stop has its own line, and what it cut short tells nothing of the chain
	fail := func(err error) (conversation.Circuit, error) {
		if ctx.Err() == nil {
			r.logger.Printf("circuit rebuild failed: %s", peerCause(err))
		}
		return nil, err
	}
	// one request per attempt: the conversation spaces the attempts out itself
	v, err := r.mirror(ctx, 1)
	if err != nil {
		return fail(err)
	}
	exhausted := r.sel.fixed || r.draws > maxRedraws
	err = errNotServed
	if r.silent >= silentCircuits && !exhausted {
		err = errSilent
	} else if v.Holds(r.path) {
		c, dialErr := r.open(ctx, v)
		if dialErr == nil {
			return c, nil
		}
		err = dialErr
	}
	if exhausted || ctx.Err() != nil {
		return fail(err)
	}
	if err := r.draw(v); err != nil {
		return fail(err)
	}
	r.logger.Printf("the chain could not be dialled again, new middle hops drawn, redraw %d of %d", r.draws-1, maxRedraws)
	c, err := r.open(ctx, v)
	if err != nil {
		return fail(err)
	}
	return c, nil
}

func (r *route) open(ctx context.Context, v verify.View) (conversation.Circuit, error) {
	c, err := r.dial(ctx, v.Chain(r.path))
	if err != nil {
		return nil, err
	}
	r.last = watch(c)
	return r.last, nil
}

func (r *route) draw(v verify.View) error {
	path, err := v.DrawTo(r.entry, r.exit, r.sel.hops, r.sel.rnd)
	if err != nil {
		return err
	}
	r.draws, r.silent = r.draws+1, 0
	r.path = path
	return nil
}

// the mirror of the entry when the client takes it: with a drawn chain the
// rule of JudgeMirrorTo, with a fixed one every node of the chain. A mirror that
// had to hold every node would let one that withholds its descriptor empty the
// mirrors of all the others, so a bounded number may be missing
func (r *route) mirror(ctx context.Context, attempts int) (verify.View, error) {
	sel := r.sel
	sel.attempts = attempts
	v, err := sel.mirror(ctx, r.p, r.entry)
	if err != nil {
		return v, err
	}
	if r.sel.fixed {
		for i := 0; i < r.sel.hops; i++ {
			if err := v.Missing(i); err != nil {
				return v, &nodeError{err}
			}
		}
		return v, nil
	}
	switch verdict, absent, allowed := v.JudgeTo(r.entry, r.exit, r.sel.hops, r.sel.missing); verdict {
	case client.MirrorTaken:
		return v, nil
	case client.MirrorLacksEntry:
		return v, &entryError{v.Missing(r.entry)}
	case client.MirrorLacksExit:
		return v, errNoMailbox
	default:
		return v, fmt.Errorf("%w: %d of %d listed nodes, at most %d may be", errTooFew, absent, len(r.sel.addrs), allowed)
	}
}

// the messages of the stand: the sender's and the answers of -respond
type talk struct {
	conv     *conversation.Conversation
	logger   *log.Logger
	now      func() time.Time
	message  []byte
	count    int
	interval time.Duration
	respond  bool
	// with -vault no line names a round trip: GET /status reads these
	quiet    bool
	trips    atomic.Uint64
	lastAt   atomic.Int64
	lastTook atomic.Int64

	mu      sync.Mutex
	next    uint32
	waiting map[uint32]time.Time
	order   []uint32
}

func body(kind byte, seq uint32, text []byte) []byte {
	b := make([]byte, bodyHeader, bodyHeader+len(text))
	b[0] = kind
	binary.BigEndian.PutUint32(b[1:], seq)
	return append(b, text...)
}

// one message every interval once the contact is pinned, count of them or
// without end for 0; the process goes on fetching and answering afterwards,
// since an exit would take the identity with it
func (t *talk) send(paired, quit <-chan struct{}) {
	if t.interval <= 0 {
		return
	}
	select {
	case <-paired:
	case <-quit:
		return
	}
	tick := time.NewTicker(t.interval)
	defer tick.Stop()
	for sent := 0; t.count == 0 || sent < t.count; sent++ {
		if sent > 0 {
			select {
			case <-tick.C:
			case <-quit:
				return
			}
		}
		b := body(kindMessage, t.number(), t.message)
		err := t.conv.Send(b)
		clear(b)
		if err != nil {
			return
		}
	}
}

// the number of the next message, whose reply is awaited from now on
func (t *talk) number() uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	seq := t.next
	t.next++
	t.waiting[seq] = t.now()
	t.order = append(t.order, seq)
	if len(t.order) > maxWaiting {
		delete(t.waiting, t.order[0])
		t.order = t.order[1:]
	}
	return seq
}

func (t *talk) receive() {
	for m := range t.conv.Messages() {
		t.take(m)
		clear(m)
	}
}

// neither the text nor the number of a message is logged; a reply logs only
// how long its round trip took
func (t *talk) take(m []byte) {
	if len(m) < bodyHeader {
		return
	}
	seq := binary.BigEndian.Uint32(m[1:bodyHeader])
	switch m[0] {
	case kindMessage:
		if t.respond {
			b := body(kindReply, seq, m[bodyHeader:])
			_ = t.conv.Send(b)
			clear(b)
		}
	case kindReply:
		t.mu.Lock()
		sentAt, ok := t.waiting[seq]
		delete(t.waiting, seq)
		t.mu.Unlock()
		// a duplicate finds nothing waiting
		if !ok {
			return
		}
		now := t.now()
		took := now.Sub(sentAt).Round(time.Microsecond)
		if !t.quiet {
			t.logger.Printf("e2e round trip in %s", took)
			return
		}
		t.lastAt.Store(now.UnixNano())
		t.lastTook.Store(int64(took))
		t.trips.Add(1)
	}
}

// a circuit that tells whether any reply came through it. Replies pass on
// one by one in order; Close stops the passing, as the conversation stops
// reading when it closes a circuit
type watched struct {
	conversation.Circuit
	out      chan []byte
	quit     chan struct{}
	once     sync.Once
	answered atomic.Bool
}

func watch(c conversation.Circuit) *watched {
	w := &watched{Circuit: c, out: make(chan []byte), quit: make(chan struct{})}
	go w.pass(c.Replies())
	return w
}

func (w *watched) pass(in <-chan []byte) {
	defer close(w.out)
	for {
		select {
		case b, ok := <-in:
			if !ok {
				return
			}
			w.answered.Store(true)
			select {
			case w.out <- b:
			case <-w.quit:
				return
			}
		case <-w.quit:
			return
		}
	}
}

func (w *watched) Replies() <-chan []byte { return w.out }

func (w *watched) Close() error {
	w.once.Do(func() { close(w.quit) })
	return w.Circuit.Close()
}
