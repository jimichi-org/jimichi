//go:build linux && amd64

package keymem

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"runtime"
	"slices"
	"unsafe"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/conversation"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
	"github.com/jimichi-org/jimichi/noise"
	"golang.org/x/sys/unix"
)

const (
	// swept 32, live 32 and its address 8, F, the marker of the child's body;
	// the card follows as a frame, then the received body and dead 32
	e2eHeadBytes = 72 + mailbox.CapSize + bodyMarker
	e2eTailBytes = e2e.MaxBody + 32
)

var (
	errCircuitEnded = errors.New("workload_failed")
	errWrongBody    = errors.New("workload_failed")
)

type e2eChildConfig struct {
	Version int           `json:"version"`
	Nonce   string        `json:"nonce"`
	Suite   string        `json:"suite"`
	Policy  string        `json:"policy"`
	Point   string        `json:"point"`
	Anchor  string        `json:"anchor"`
	Relays  []relayPublic `json:"relays"`
	// of the contact, as the user would paste it
	Card string `json:"card"`
}

func (c e2eChildConfig) validate() error {
	if c.Version != 1 || !noncePattern.MatchString(c.Nonce) || (c.Suite != "c25519" && c.Suite != "gost") || !slices.Contains(stretchPolicies, c.Policy) || !slices.Contains(e2ePoints, c.Point) || len(c.Anchor) > 256 || len(c.Relays) != 3 {
		return errProtocolInvalid
	}
	return validateRelays(c.Suite, c.Anchor, c.Relays)
}

type e2eCard struct {
	Card string `json:"card"`
}

// one side of the conversation, built as cmd/client -peer builds it
type peer struct {
	fetch *secmem.Buffer
	id    *e2e.Identity
	conv  *conversation.Conversation
	// a circuit that ended: the trial is over, nothing is rebuilt
	ended chan struct{}
}

// on an error the peer comes back closed
func newPeer(p jcrypto.CryptoProvider, anchor string, relays []relayPublic) (pr *peer, err error) {
	pr = &peer{ended: make(chan struct{}, 1)}
	defer func() {
		if err != nil {
			pr.close()
		}
	}()
	if pr.fetch, err = secmem.New(mailbox.CapSize); err != nil {
		return pr, err
	}
	for bytes.Count(pr.fetch.Bytes(), []byte{0}) == mailbox.CapSize {
		if err = randomFill(pr.fetch.Bytes()); err != nil {
			return pr, err
		}
	}
	queue, err := mailbox.QueueIDSecret(p, pr.fetch.Bytes())
	if err != nil {
		return pr, err
	}
	if pr.id, err = e2e.NewIdentity(p, e2e.KEMNone, relays[len(relays)-1].Address, queue); err != nil {
		return pr, err
	}
	chain, err := verifiedChain(p, anchor, relays)
	if err != nil {
		return pr, err
	}
	first, err := client.Dial(client.Config{Provider: p, Chain: chain, Mode: client.Immediate, LinkKEM: linkKEM})
	if err != nil {
		return pr, err
	}
	pr.conv, err = conversation.Start(conversation.Config{
		Provider: p, Self: pr.id, Fetch: pr.fetch, First: first,
		Dial: func(context.Context) (conversation.Circuit, error) { return nil, errCircuitEnded },
		Rate: requestPeriod, CoverPuts: true,
		Events: func(conversation.Event) {
			select {
			case pr.ended <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		_ = first.Close()
		return pr, err
	}
	return pr, nil
}

func (pr *peer) lost() bool { return len(pr.ended) > 0 }

// whether the conversation has ended and the identity and F are gone
func (pr *peer) closed() bool {
	if pr.conv != nil {
		select {
		case <-pr.conv.Done():
		default:
			return false
		}
		if !errors.Is(pr.conv.Send(nil), conversation.ErrClosed) {
			return false
		}
	}
	if pr.id != nil {
		if _, err := pr.id.Static().Agree(nil, jcrypto.Context{}); !errors.Is(err, noise.ErrClosed) {
			return false
		}
	}
	return pr.fetch == nil || pr.fetch.Len() == 0
}

func (pr *peer) close() {
	if pr.conv != nil {
		pr.conv.Close()
	}
	if pr.id != nil {
		pr.id.Close()
	}
	if pr.fetch != nil {
		pr.fetch.Release()
	}
}

func RunE2E(ctx context.Context, c Config) (E2EReport, error) {
	if e := c.validate(); e != nil {
		return E2EReport{}, e
	}
	r := newE2EReport(c)
	unavailable := func(class string) (E2EReport, error) {
		for i := range r.Trials {
			r.Trials[i].fail(class)
		}
		_ = r.finish()
		return r, errors.New(class)
	}
	if !supportedRuntime(runtime.Version()) {
		return unavailable("unsupported_runtime")
	}
	if secmem.RequireSecret(secmem.Protected) != nil || secmem.SetPolicy(secmem.Protected) != nil || secmem.HardenProcess() != nil {
		return unavailable("protection_unavailable")
	}
	protection, e := inspectProtection("all", true)
	if e != nil {
		return unavailable(childClass(e, "protection_unavailable"))
	}
	r.Manifest.Controller = &protection
	p, e := suite.New(c.Suite)
	if e != nil {
		return unavailable("controller_failed")
	}
	digest, e := ownDigest(p)
	if e != nil {
		return unavailable("controller_failed")
	}
	r.Manifest.BinaryDigest = &digest
	env, e := environment()
	if e != nil {
		return unavailable("controller_failed")
	}
	r.Manifest.Environment = &env
	if b, e := os.ReadFile("/proc/swaps"); e == nil && len(b) <= 4096 {
		r.Manifest.Swaps = string(b)
	}
	for i := range r.Trials {
		if ctx.Err() != nil {
			break
		}
		tctx, cancel := context.WithTimeout(ctx, trialTimeout)
		runE2ETrial(tctx, &r.Trials[i], p)
		if tctx.Err() != nil {
			class := "controller_failed"
			if errors.Is(tctx.Err(), context.DeadlineExceeded) {
				class = "capture_timeout"
			}
			r.Trials[i].exclude(class)
		}
		cancel()
	}
	e = r.finish()
	if ctx.Err() != nil {
		return r, errControllerFailed
	}
	return r, e
}

func runE2ETrial(ctx context.Context, t *E2ETrial, p jcrypto.CryptoProvider) {
	store, e := mailbox.NewStore(p, mailbox.DefaultLimits(), nil)
	if e != nil {
		t.fail("fixture_failed")
		return
	}
	defer store.Close()
	f, e := newFixtureWith(ctx, p, store.Deliver)
	if e != nil {
		t.fail(childClass(e, "fixture_failed"))
		if errors.Is(e, errFixtureCleanup) {
			t.CleanupError = pointer("fixture_cleanup_failed")
		}
		return
	}
	defer func() {
		if f.close() != nil {
			t.exclude("cleanup_failed")
			t.CleanupError = pointer("fixture_cleanup_failed")
		}
	}()
	contact, e := newPeer(p, f.ca.Anchor().String(), f.public)
	if e != nil {
		t.fail(childClass(e, "fixture_failed"))
		return
	}
	defer contact.close()

	var nonce [16]byte
	if randomFill(nonce[:]) != nil {
		t.fail("controller_failed")
		return
	}
	cfg := e2eChildConfig{Version: 1, Nonce: hex.EncodeToString(nonce[:]), Suite: p.Suite().String(), Policy: t.Policy, Point: t.Point, Anchor: f.ca.Anchor().String(), Relays: f.public, Card: contact.id.Card().String()}
	c, class := startViewChild(ctx, e2eArg)
	if class != "" {
		t.fail(class)
		return
	}
	defer c.close()
	t.Started = true
	if writeFrame(c.command, cfg, maxConfigBytes) != nil {
		t.fail("protocol_invalid")
		c.kill()
		return
	}
	_ = c.command.Close()

	pats, e := t.exchange(ctx, c, contact)
	defer pats.release()
	switch {
	case errors.Is(e, errOracleInvalid):
		// the child ended early and says why in its status
	case e != nil:
		t.fail(childClass(e, e.Error()))
		c.kill()
		return
	}
	st := c.settle(&t.StretchTrial, pats, e2eFeatures, e == nil, t.Policy)
	if t.Status != "evaluated" {
		return
	}
	t.Requests, t.Closed, t.BodyGC = &st.Requests, &st.Closed, &st.BodyGC
	if class := e2eExclusion(st.Lost || contact.lost(), t.Point, st.Closed, st.Requests); class != "" {
		t.exclude(class)
	}
}

// both bodies across and checked, and the patterns of the trial in the order
// of e2eFeatures
func (t *E2ETrial) exchange(ctx context.Context, c *viewChild, contact *peer) (*viewPatterns, error) {
	pats := &viewPatterns{}
	var bufs [3]*secmem.Buffer
	for i, n := range []int{e2eHeadBytes + e2eTailBytes, e2e.MaxBody, 64} {
		b, e := secmem.New(n)
		if e != nil {
			return pats, allocationClass(e)
		}
		defer b.Release()
		bufs[i] = b
	}
	oracle, body, own := bufs[0].Bytes(), bufs[1].Bytes(), bufs[2].Bytes()
	head, tail := oracle[:e2eHeadBytes], oracle[e2eHeadBytes:]
	inbound, negative := own[:bodyMarker], own[bodyMarker:]
	if randomFill(own) != nil {
		return pats, errControllerFailed
	}

	if _, e := io.ReadFull(c.oracle, head); e != nil {
		return pats, errOracleInvalid
	}
	var told e2eCard
	b, e := readFrame(c.oracle, maxConfigBytes)
	if e != nil || decodeStrict(b, &told) != nil {
		return pats, errOracleInvalid
	}
	card, e := e2e.ParseCard(told.Card)
	if e != nil {
		return pats, errProtocolInvalid
	}
	t.Role = pointer("responder")
	if bytes.Compare(card.Static, contact.id.Card().Static) < 0 {
		t.Role = pointer("initiator")
	}
	if e = contact.conv.Pair(card); e != nil {
		return pats, errCircuitEnded
	}

	// read aside, so a child that ends early is seen while the contact waits
	rest := make(chan error, 1)
	go func() {
		_, e := io.ReadFull(c.oracle, tail)
		rest <- e
	}()
	joined := false
	defer func() {
		if !joined {
			c.kill()
			<-rest
		}
	}()
	fetch, outbound := head[72:72+mailbox.CapSize], head[72+mailbox.CapSize:]
	select {
	case got, ok := <-contact.conv.Messages():
		fillBody(body, outbound)
		same := ok && bytes.Equal(got, body)
		clear(got)
		if !same {
			return pats, errWrongBody
		}
	case <-contact.ended:
		return pats, errCircuitEnded
	case <-rest:
		joined = true
		return pats, errOracleInvalid
	case <-ctx.Done():
		return pats, errControllerFailed
	}
	fillBody(body, inbound)
	if contact.conv.Send(body) != nil {
		return pats, errCircuitEnded
	}
	select {
	case e = <-rest:
		joined = true
	case <-contact.ended:
		return pats, errCircuitEnded
	}
	if e != nil {
		return pats, errOracleInvalid
	}
	if !bytes.Equal(tail[:e2e.MaxBody], body) {
		return pats, errWrongBody
	}
	for _, b := range [][]byte{fetch, inbound, outbound, head[32:64], tail[e2e.MaxBody:], head[:32], negative} {
		if e := pats.add(bytes.Clone(b)); e != nil {
			return pats, allocationClass(e)
		}
	}
	pats.liveAdr = binary.LittleEndian.Uint64(head[64:72])
	return pats, nil
}

func runE2EChild() int {
	files, ok := viewChildFiles()
	if !ok {
		return 2
	}
	defer closeAll(files)
	status := files[4]
	fail := func(class string) int {
		_ = writeFrame(status, viewStatus{Class: class}, maxStatusBytes)
		return 1
	}
	var c e2eChildConfig
	b, e := readFrame(files[0], maxConfigBytes)
	if e != nil || decodeStrict(b, &c) != nil || c.validate() != nil {
		return fail("protocol_invalid")
	}
	contact, e := e2e.ParseCard(c.Card)
	if e != nil {
		return fail("protocol_invalid")
	}
	var st viewStatus
	p, class := st.protect(c.Policy, c.Suite)
	if class != "" {
		return fail(class)
	}
	snap, e := newSnapshot()
	if e != nil {
		return fail("allocation_failed")
	}
	defer snap.release()
	// the caller's buffer of the body, outside both views: a match of body_out
	// is a copy the system made
	hidden, e := hiddenPages(os.Getpagesize())
	if e != nil {
		return fail("allocation_failed")
	}
	defer unix.Munmap(hidden)

	writeOracle := func(b []byte) bool { return writeAll(files[1], b) == nil }
	swept = new([32]byte)
	live = new([32]byte)
	marker := hidden[e2e.MaxBody : e2e.MaxBody+bodyMarker]
	if randomFill(swept[:]) != nil || randomFill(live[:]) != nil || randomFill(marker) != nil {
		return fail("workload_failed")
	}
	var addr [8]byte
	binary.LittleEndian.PutUint64(addr[:], uint64(uintptr(unsafe.Pointer(live))))
	if !writeOracle(swept[:]) || !writeOracle(live[:]) || !writeOracle(addr[:]) {
		return fail("oracle_invalid")
	}
	swept = nil

	me, e := newPeer(p, c.Anchor, c.Relays)
	if e != nil {
		return fail(childClass(e, "workload_failed"))
	}
	defer me.close()
	if !writeOracle(me.fetch.Bytes()) || !writeOracle(marker) || writeFrame(files[1], e2eCard{Card: me.id.Card().String()}, maxConfigBytes) != nil {
		return fail("oracle_invalid")
	}
	if me.conv.Pair(contact) != nil {
		return fail("workload_failed")
	}
	fillBody(hidden[:e2e.MaxBody], marker)
	e = me.conv.Send(hidden[:e2e.MaxBody])
	clear(hidden)
	if e != nil {
		return fail("workload_failed")
	}
	st.BodyGC[0] = snap.collections()
	select {
	case got, ok := <-me.conv.Messages():
		// the check is the controller's; cleared as cmd/client clears a message
		// it has read
		ok = ok && len(got) == e2e.MaxBody && writeOracle(got)
		clear(got)
		if !ok {
			return fail("workload_failed")
		}
	case <-me.ended:
		return fail("workload_failed")
	}
	st.BodyGC[1] = snap.collections()
	dead = new([32]byte)
	if randomFill(dead[:]) != nil || !writeOracle(dead[:]) {
		return fail("oracle_invalid")
	}
	dead = nil

	snap.observe = func(i int) {
		st.Requests[i], st.Closed[i] = me.conv.Stats().Requests, me.closed()
	}
	end := func() {
		st.Lost = me.lost()
		me.close()
	}
	if !snap.take(&st, files, c.Point, end) {
		return fail("capture_incomplete")
	}
	if writeFrame(status, st, maxStatusBytes) != nil {
		return 1
	}
	return 0
}
