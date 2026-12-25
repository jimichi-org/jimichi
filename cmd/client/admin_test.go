package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/conversation"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/noise"
)

const testMailbox = "relay-5.jimichi.svc.cluster.local:9000"

// the conversation as the admin port sees it: Pair records the cards and
// answers what the test sets
type fakePairing struct {
	mu    sync.Mutex
	cards []e2e.Card
	err   error
}

func (f *fakePairing) Pair(c e2e.Card) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cards = append(f.cards, c)
	return f.err
}

func (f *fakePairing) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.cards)
}

// the choice of a client that leaves -e2e-kem alone
func suiteKEM(t testing.TB, p jcrypto.CryptoProvider) e2e.KEM {
	t.Helper()
	k, err := noise.KEMDefault.Resolve(p)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type peerID struct {
	f    *secmem.Buffer
	id   *e2e.Identity
	card e2e.Card
	hash string
}

func newPeerID(t *testing.T, p jcrypto.CryptoProvider, mailboxAddr string) peerID {
	t.Helper()
	return newPeerIDOf(t, p, suiteKEM(t, p), mailboxAddr)
}

func newPeerIDOf(t *testing.T, p jcrypto.CryptoProvider, kem e2e.KEM, mailboxAddr string) peerID {
	t.Helper()
	f, id, err := newPeerIdentity(p, kem, mailboxAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		id.Close()
		f.Release()
	})
	card := id.Card()
	h, err := e2e.CardHash(p, card)
	if err != nil {
		t.Fatal(err)
	}
	return peerID{f: f, id: id, card: card, hash: hex.EncodeToString(h)}
}

type adminBed struct {
	ct     *contact
	conv   *fakePairing
	own    peerID
	url    string
	out    *logBuffer
	halts  int
	clock  time.Time
	haltMu sync.Mutex
}

type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newAdminBed(t *testing.T, p jcrypto.CryptoProvider) *adminBed {
	t.Helper()
	b := &adminBed{conv: &fakePairing{}, own: newPeerID(t, p, testMailbox), out: &logBuffer{}, clock: t0}
	b.ct = &contact{
		p: p, own: b.own.card, text: b.own.card.String(), conv: b.conv,
		logger: log.New(b.out, "", 0), now: func() time.Time { return b.clock },
		paired: make(chan struct{}),
		halt: func() {
			b.haltMu.Lock()
			b.halts++
			b.haltMu.Unlock()
		},
	}
	srv := httptest.NewServer(b.ct.handler())
	t.Cleanup(srv.Close)
	b.url = srv.URL
	return b
}

func (b *adminBed) call(t *testing.T, method, path, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, b.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(text)
}

func (b *adminBed) halted() int {
	b.haltMu.Lock()
	defer b.haltMu.Unlock()
	return b.halts
}

func isPaired(ct *contact) bool {
	select {
	case <-ct.paired:
		return true
	default:
		return false
	}
}

// the card goes out on GET /card and in no line of the log
func TestAdminHandsOutTheCard(t *testing.T) {
	b := newAdminBed(t, provider(t, jcrypto.SuiteC25519))
	code, text := b.call(t, http.MethodGet, "/card", "")
	if code != http.StatusOK || text != b.own.card.String()+"\n" {
		t.Fatalf("GET /card = %d %q", code, text)
	}
	if card, err := e2e.ParseCard(strings.TrimSpace(text)); err != nil || !bytes.Equal(card.Bytes(), b.own.card.Bytes()) {
		t.Fatalf("the card handed out does not parse back: %v", err)
	}
	if code, _ := b.call(t, http.MethodPost, "/card", ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /card = %d", code)
	}
	if b.out.String() != "" {
		t.Fatalf("GET /card logged %q", b.out.String())
	}
}

// the order of the checks: a body larger than a card is 413 and one that is
// not a canonical card 400, before and after pinning, and neither changes the
// state; a first card must be another client of the suite on the same mailbox
// whose key the conversation takes; the same card again is 204 without a
// second Pair
func TestPinningChecksInOrder(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) { pinsInOrder(t, s) })
	}
}

func otherSuite(s jcrypto.Suite) jcrypto.Suite {
	if s == jcrypto.SuiteGOST {
		return jcrypto.SuiteC25519
	}
	return jcrypto.SuiteGOST
}

func pinsInOrder(t *testing.T, s jcrypto.Suite) {
	p := provider(t, s)
	b := newAdminBed(t, p)
	peer := newPeerID(t, p, testMailbox)
	foreign := newPeerID(t, provider(t, otherSuite(s)), testMailbox)
	elsewhere := newPeerID(t, p, "relay-4.jimichi.svc.cluster.local:9000")

	garbage := []struct {
		body string
		code int
	}{
		{strings.Repeat("a", maxContactBody+1), http.StatusRequestEntityTooLarge},
		{"", http.StatusBadRequest},
		{"hello", http.StatusBadRequest},
		{peer.card.String() + "\n\n", http.StatusBadRequest},
		{" " + peer.card.String(), http.StatusBadRequest},
		{strings.Replace(peer.card.String(), s.String()+":", otherSuite(s).String()+":", 1), http.StatusBadRequest},
	}
	for _, g := range garbage {
		if code, _ := b.call(t, http.MethodPut, "/contact", g.body); code != g.code {
			t.Fatalf("PUT %.20q = %d, want %d", g.body, code, g.code)
		}
	}
	ownStatic, ownQueue := peer.card, peer.card
	ownStatic.Static = b.own.card.Static
	ownQueue.Queue = b.own.card.Queue
	type refusal struct{ name, card, why string }
	refused := []refusal{
		{"another suite", foreign.card.String(), "the card is of another suite\n"},
		{"another mailbox", elsewhere.card.String(), "the card names another mailbox\n"},
		{"its own card", b.own.card.String(), "the card is this client's own\n"},
		{"its own key with another queue", ownStatic.String(), "the card is this client's own\n"},
		{"its own queue with another key", ownQueue.String(), "the card is this client's own\n"},
	}
	// GOST has no KEM, so no card of it names another
	if s == jcrypto.SuiteC25519 {
		refused = append(refused, refusal{"another KEM", newPeerIDOf(t, p, e2e.KEMNone, testMailbox).card.String(), "the card is of another KEM\n"})
	}
	for _, r := range refused {
		if code, why := b.call(t, http.MethodPut, "/contact", r.card); code != http.StatusBadRequest || why != r.why {
			t.Fatalf("%s: %d %q, want 400 %q", r.name, code, why, r.why)
		}
	}
	if b.conv.calls() != 0 || isPaired(b.ct) {
		t.Fatal("a refused card reached the conversation")
	}

	b.conv.err = e2e.ErrCard
	if code, why := b.call(t, http.MethodPut, "/contact", peer.card.String()); code != http.StatusBadRequest || why != keyRefused+"\n" {
		t.Fatalf("a key the conversation refuses: %d %q", code, why)
	}
	b.conv.err = conversation.ErrClosed
	if code, _ := b.call(t, http.MethodPut, "/contact", peer.card.String()); code != http.StatusServiceUnavailable {
		t.Fatalf("an ended conversation: %d", code)
	}
	if isPaired(b.ct) || b.out.String() != "" {
		t.Fatalf("a failed Pair pinned the card: %q", b.out.String())
	}

	b.conv.err = nil
	if code, _ := b.call(t, http.MethodPut, "/contact", peer.card.String()+"\n"); code != http.StatusNoContent {
		t.Fatalf("first card: %d", code)
	}
	if !isPaired(b.ct) {
		t.Fatal("not paired after 204")
	}
	role := e2e.RoleResponder
	if bytes.Compare(b.own.card.Static, peer.card.Static) < 0 {
		role = e2e.RoleInitiator
	}
	if want := "contact pinned card_hash=" + peer.hash + " role=" + role.String() + "\n"; b.out.String() != want {
		t.Fatalf("log %q, want %q", b.out.String(), want)
	}
	calls := b.conv.calls()
	if code, _ := b.call(t, http.MethodPut, "/contact", peer.card.String()); code != http.StatusNoContent || b.conv.calls() != calls {
		t.Fatalf("the same card again: %d, %d Pair calls", code, b.conv.calls())
	}
	for _, g := range garbage {
		if code, _ := b.call(t, http.MethodPut, "/contact", g.body); code != g.code {
			t.Fatalf("after pinning, PUT %.20q = %d, want %d", g.body, code, g.code)
		}
	}
	if b.ct.halted() || b.halted() != 0 {
		t.Fatal("a body that is no card stopped the client")
	}
	if code, text := b.call(t, http.MethodGet, "/card", ""); code != http.StatusOK || text != b.own.card.String()+"\n" {
		t.Fatalf("GET /card after pinning = %d %q", code, text)
	}
}

// any other card after pinning, even one the first check would have refused,
// stops the client: 409, the conversation and the keys go once, the line names
// the pinned card only, and from then on every request is 409 while the
// process lives on
func TestAnotherCardStopsTheClient(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) { stopsOnAnotherCard(t, s) })
	}
}

func stopsOnAnotherCard(t *testing.T, s jcrypto.Suite) {
	p := provider(t, s)
	for _, c := range []struct {
		name  string
		other func(t *testing.T) string
	}{
		{"another client", func(t *testing.T) string { return newPeerID(t, p, testMailbox).card.String() }},
		{"another suite", func(t *testing.T) string {
			return newPeerID(t, provider(t, otherSuite(s)), testMailbox).card.String()
		}},
		{"its own card", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newAdminBed(t, p)
			peer := newPeerID(t, p, testMailbox)
			if code, _ := b.call(t, http.MethodPut, "/contact", peer.card.String()); code != http.StatusNoContent {
				t.Fatalf("first card: %d", code)
			}
			other := b.own.card.String()
			if c.other != nil {
				other = c.other(t)
			}
			if code, _ := b.call(t, http.MethodPut, "/contact", other); code != http.StatusConflict {
				t.Fatalf("another card: %d", code)
			}
			if !b.ct.halted() || b.halted() != 1 {
				t.Fatalf("stopped %v, %d halts", b.ct.halted(), b.halted())
			}
			lines := strings.Split(strings.TrimSpace(b.out.String()), "\n")
			if len(lines) != 2 || lines[1] != "contact card changed, refusing: pinned card_hash="+peer.hash {
				t.Fatalf("log:\n%s", b.out.String())
			}
			for _, req := range []struct{ method, path, body string }{
				{http.MethodGet, "/card", ""},
				{http.MethodPut, "/contact", peer.card.String()},
				{http.MethodPut, "/contact", other},
				{http.MethodPut, "/contact", "hello"},
				{http.MethodGet, "/nothing", ""},
			} {
				if code, _ := b.call(t, req.method, req.path, req.body); code != http.StatusConflict {
					t.Fatalf("stopped: %s %s = %d", req.method, req.path, code)
				}
			}
			if b.halted() != 1 || len(strings.Split(strings.TrimSpace(b.out.String()), "\n")) != 2 {
				t.Fatalf("%d halts, log:\n%s", b.halted(), b.out.String())
			}
			if strings.Contains(b.out.String(), other) || strings.Contains(b.out.String(), b.own.card.String()) {
				t.Fatal("a card reached the log")
			}
		})
	}
}

const testAdmin = "127.0.0.1:9201"

// a request that names another host, or that a page sent, changes nothing in
// any state and learns nothing of it
func foreignRequests(t *testing.T, h http.Handler, paths map[string]string, body string) {
	t.Helper()
	for path, method := range paths {
		for _, c := range []struct{ host, origin string }{
			{"rebound.example:9201", ""}, {testAdmin, "http://rebound.example:9201"}, {testAdmin, "null"},
		} {
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req.Host = c.host
			if c.origin != "" {
				req.Header.Set("Origin", c.origin)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden || !strings.HasPrefix(rec.Body.String(), "this port takes ") {
				t.Errorf("%s %s with host %q and origin %q: %d %q", method, path, c.host, c.origin, rec.Code, rec.Body)
			}
		}
	}
}

func TestAdminPortRefusesAnotherHostAndAnyOrigin(t *testing.T) {
	p := provider(t, jcrypto.SuiteC25519)
	b := newAdminBed(t, p)
	paths := map[string]string{"/card": http.MethodGet, "/contact": http.MethodPut, "/none": http.MethodGet}
	other := newPeerID(t, p, testMailbox).card.String()
	foreignRequests(t, b.ct.handler(), paths, other)
	card := newPeerID(t, p, testMailbox).card.String()
	if code, _ := b.call(t, http.MethodPut, "/contact", card); code != http.StatusNoContent {
		t.Fatalf("the first card after the refused ones: %d", code)
	}
	foreignRequests(t, b.ct.handler(), paths, other)
	if code, _ := b.call(t, http.MethodPut, "/contact", card); code != http.StatusNoContent || b.ct.halted() {
		t.Fatalf("the pinned card after the refused ones: %d, halted %v", code, b.ct.halted())
	}
	if code, _ := b.call(t, http.MethodPut, "/contact", other); code != http.StatusConflict {
		t.Fatalf("another card: %d", code)
	}
	foreignRequests(t, b.ct.handler(), paths, card)
}

// the 409 is written and flushed before the stop, which may wait for a rebuild
// under way
func TestAnotherCardIsAnsweredBeforeTheStop(t *testing.T) {
	p := provider(t, jcrypto.SuiteC25519)
	b := newAdminBed(t, p)
	if code, _ := b.call(t, http.MethodPut, "/contact", newPeerID(t, p, testMailbox).card.String()); code != http.StatusNoContent {
		t.Fatalf("first card: %d", code)
	}
	rec := httptest.NewRecorder()
	var code int
	var flushed bool
	var body string
	b.ct.halt = func() { code, flushed, body = rec.Code, rec.Flushed, rec.Body.String() }
	req := httptest.NewRequest(http.MethodPut, "/contact", strings.NewReader(newPeerID(t, p, testMailbox).card.String()))
	req.Host = testAdmin
	b.ct.handler().ServeHTTP(rec, req)
	if code != http.StatusConflict || !flushed || !strings.HasPrefix(body, "stopped: ") {
		t.Fatalf("at the stop: %d, flushed %v, body %q; want the flushed 409", code, flushed, body)
	}
}

// the stop of the admin port ends the conversation, then releases the
// identity key and F
func TestStopReleasesTheConversationAndTheKeys(t *testing.T) {
	p := provider(t, jcrypto.SuiteC25519)
	own, peer := newPeerID(t, p, testMailbox), newPeerID(t, p, testMailbox)
	conv, err := conversation.Start(conversation.Config{
		Provider: p, Self: own.id, Fetch: own.f,
		First: &fakeCircuit{replies: make(chan []byte)},
		Dial:  func(context.Context) (conversation.Circuit, error) { return nil, errEntryRefuses },
		Rate:  50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conv.Close)
	ctx, err := jcrypto.NewContext(p, "test", []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	agree := func() error {
		k, err := own.id.Static().Agree(peer.card.Static, ctx)
		if err == nil {
			k.Release()
		}
		return err
	}
	if err := agree(); err != nil {
		t.Fatalf("the identity key before the stop: %v", err)
	}

	release(conv, own.id, own.f)()
	select {
	case <-conv.Done():
	default:
		t.Fatal("the conversation runs on after the stop")
	}
	if own.f.Bytes() != nil {
		t.Fatal("F is still held after the stop")
	}
	if err := agree(); !errors.Is(err, noise.ErrClosed) {
		t.Fatalf("the identity key after the stop: %v, want it released", err)
	}
}

// the line of every minute names the state and counts; a pinned peer silent
// for more than a minute gets the line that tells the operator to look at it
func TestReportLines(t *testing.T) {
	p := provider(t, jcrypto.SuiteC25519)
	b := newAdminBed(t, p)
	b.ct.report(conversation.Stats{Requests: 7})
	if got := b.out.String(); !strings.HasPrefix(got, "e2e state=unpaired requests=7 puts=0 ") || strings.Count(got, "\n") != 1 {
		t.Fatalf("unpaired: %q", got)
	}
	for _, key := range []string{"put_refused=", "window_full=", "hits=", "sent=", "received=", "dummies_sent=", "dummies_received=",
		"copies=", "late=", "lost=", "window=", "bad=", "bad_replies=", "handshakes=", "refused_handshakes=", "replayed_handshakes=",
		"stale=", "rebuilds=", "refusals=", "outbox_dropped=", "held_dropped=", "inbox_dropped=", "unanswered=",
		"drain_slots=", "asks=", "answers=", "asks_received=",
		"renewals=", "step_failures=", "expired=", "renewal_last_ms=", "renewal_worst_ms="} {
		if !strings.Contains(b.out.String(), " "+key) {
			t.Fatalf("no %s in %q", key, b.out.String())
		}
	}

	peer := newPeerID(t, p, testMailbox)
	if code, _ := b.call(t, http.MethodPut, "/contact", peer.card.String()); code != http.StatusNoContent {
		t.Fatal(code)
	}
	b.out = &logBuffer{}
	b.ct.logger = log.New(b.out, "", 0)
	b.clock = t0.Add(50 * time.Second)
	b.ct.report(conversation.Stats{Paired: true, State: e2e.StateEstablished})
	if got := b.out.String(); !strings.HasPrefix(got, "e2e state=established ") || strings.Count(got, "\n") != 1 {
		t.Fatalf("paired: %q", got)
	}
	b.clock = t0.Add(3 * time.Minute)
	b.ct.report(conversation.Stats{Paired: true, State: e2e.StateStale, LastOpened: t0.Add(time.Minute)})
	lines := strings.Split(strings.TrimSpace(b.out.String()), "\n")
	if want := "e2e peer not reachable for 2m0s, pinned card_hash=" + peer.hash; len(lines) != 3 || lines[2] != want {
		t.Fatalf("silent peer:\n%s\nwant %q", b.out.String(), want)
	}

	if code, _ := b.call(t, http.MethodPut, "/contact", newPeerID(t, p, testMailbox).card.String()); code != http.StatusConflict {
		t.Fatal(code)
	}
	b.out = &logBuffer{}
	b.ct.logger = log.New(b.out, "", 0)
	b.ct.report(conversation.Stats{Paired: true, State: e2e.StateStale})
	if got := b.out.String(); !strings.HasPrefix(got, "e2e state=stopped ") || strings.Count(got, "\n") != 1 {
		t.Fatalf("stopped: %q", got)
	}
}

func TestPeerFlagsAreCheckedBeforeTheNetwork(t *testing.T) {
	p := provider(t, jcrypto.SuiteC25519)
	nodes := []string{addrOf("relay-1"), addrOf("relay-2"), addrOf("relay-3"), addrOf("relay-4"), addrOf("relay-5")}
	good := func() peerFlags {
		return peerFlags{
			nodes: strings.Join(nodes, ","), mailbox: nodes[4], admin: "127.0.0.1:9201", infoPort: "9100",
			message: "hi", hops: 3, missing: 1, count: 0, rate: 200 * time.Millisecond,
			jitter: 0, interval: 2 * time.Second, handshakeTimeout: time.Minute, coverPuts: true,
			renewEvery: time.Minute,
		}
	}
	if _, exit, err := checkPeer(p, suiteKEM(t, p), good()); err != nil || exit != 4 {
		t.Fatalf("good flags: exit %d, %v", exit, err)
	}
	for _, c := range []struct {
		name   string
		change func(*peerFlags)
	}{
		{"no mailbox", func(f *peerFlags) { f.mailbox = "" }},
		{"a mailbox off the list", func(f *peerFlags) { f.mailbox = addrOf("relay-6") }},
		{"one hop", func(f *peerFlags) { f.hops = 1 }},
		{"five hops", func(f *peerFlags) { f.hops = 5 }},
		{"a rate below the reply buffer", func(f *peerFlags) { f.rate = 39 * time.Millisecond }},
		{"a rate that lets the contact go stale", func(f *peerFlags) { f.rate = 3*time.Second + 1 }},
		{"jitter as long as the rate", func(f *peerFlags) { f.jitter = f.rate }},
		{"negative jitter", func(f *peerFlags) { f.jitter = -time.Millisecond }},
		{"admin on a name", func(f *peerFlags) { f.admin = "localhost:9201" }},
		{"admin on all addresses", func(f *peerFlags) { f.admin = ":9201" }},
		{"admin on another address", func(f *peerFlags) { f.admin = "10.0.0.1:9201" }},
		{"admin without a port", func(f *peerFlags) { f.admin = "127.0.0.1" }},
		{"a message longer than a record carries", func(f *peerFlags) { f.message = strings.Repeat("m", maxText+1) }},
		{"negative count", func(f *peerFlags) { f.count = -1 }},
		{"negative interval", func(f *peerFlags) { f.interval = -time.Second }},
		{"negative missing", func(f *peerFlags) { f.missing = -1 }},
		{"a handshake timeout of 39 periods", func(f *peerFlags) { f.handshakeTimeout = 7800 * time.Millisecond }},
		{"a rate past a 40th of the handshake timeout", func(f *peerFlags) { f.rate = 1501 * time.Millisecond }},
		{"no handshake timeout", func(f *peerFlags) { f.handshakeTimeout = 0 }},
		{"a pause of less than 10 s", func(f *peerFlags) { f.renewEvery = 10*time.Second - 1 }},
		{"a pause of more than 10 min", func(f *peerFlags) { f.renewEvery = 10*time.Minute + 1 }},
		{"a negative pause", func(f *peerFlags) { f.renewEvery = -time.Minute }},
		{"a pause of less than 40 periods", func(f *peerFlags) { f.rate, f.renewEvery = 500*time.Millisecond, 20*time.Second-1 }},
		{"a drain slot every 2 requests", func(f *peerFlags) { f.drainEvery = 2 }},
		{"a drain slot every 5 requests", func(f *peerFlags) { f.drainEvery = 5 }},
		{"a negative drain period", func(f *peerFlags) { f.drainEvery = -4 }},
		{"drain slots without cover puts", func(f *peerFlags) { f.coverPuts, f.drainEvery = false, 4 }},
		{"a fixed chain that does not end on the mailbox", func(f *peerFlags) { f.fixed = true }},
		{"a node listed twice", func(f *peerFlags) { f.nodes += "," + nodes[0] }},
	} {
		f := good()
		c.change(&f)
		if _, _, err := checkPeer(p, suiteKEM(t, p), f); err == nil {
			t.Errorf("%s: taken", c.name)
		} else if strings.Contains(err.Error(), "relay-") {
			t.Errorf("%s: the refusal names a node: %v", c.name, err)
		}
	}
	for _, f := range []func(*peerFlags){
		func(f *peerFlags) { f.message = strings.Repeat("m", maxText) },
		func(f *peerFlags) { f.admin = "[::1]:9201" },
		func(f *peerFlags) { f.admin = "127.0.0.1:0" },
		func(f *peerFlags) {
			f.rate, f.jitter = conversation.MinRate(conversation.DefaultReplyTimeout), time.Millisecond
		},
		func(f *peerFlags) {
			f.rate, f.handshakeTimeout, f.renewEvery = 3*time.Second, 2*time.Minute, 2*time.Minute
		},
		func(f *peerFlags) { f.rate, f.renewEvery = 500*time.Millisecond, 20*time.Second },
		func(f *peerFlags) { f.renewEvery = 0 },
		func(f *peerFlags) { f.renewEvery = 10 * time.Second },
		func(f *peerFlags) { f.renewEvery = 10 * time.Minute },
		func(f *peerFlags) { f.rate = 1500 * time.Millisecond },
		func(f *peerFlags) { f.handshakeTimeout = 8 * time.Second },
		func(f *peerFlags) { f.fixed, f.mailbox = true, nodes[2] },
		func(f *peerFlags) { f.hops = 2 },
		func(f *peerFlags) { f.hops = 4 },
		func(f *peerFlags) { f.drainEvery = 4 },
		func(f *peerFlags) { f.drainEvery = 8 },
		func(f *peerFlags) { f.drainEvery = 16 },
	} {
		flags := good()
		f(&flags)
		if _, _, err := checkPeer(p, suiteKEM(t, p), flags); err != nil {
			t.Errorf("%+v: %v", flags, err)
		}
	}
	policy := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(policy) })
	long := good()
	long.rate, long.suite, long.linkKEM, long.e2eKEM, long.keymem = 3001*time.Millisecond, "c25519", "none", "none", "none"
	var out logBuffer
	if set, code := prelude(long, log.New(&out, "", 0)); set != nil || code != 2 ||
		!strings.Contains(out.String(), "-rate 3.001s: want at most 3s, a silent circuit must be replaced before the contact goes stale") {
		t.Errorf("a rate of 3.001 s: code %d, %q", code, out.String())
	}

	// without a KEM the handshake timeout has no lower bound but zero
	short := good()
	short.handshakeTimeout = short.rate
	if _, _, err := checkPeer(p, e2e.KEMNone, short); err != nil {
		t.Errorf("a short handshake timeout without a KEM: %v", err)
	}
	// without a KEM the default pause of 60 s fits up to the longest period
	short.rate, short.renewEvery = 3*time.Second, 60*time.Second
	if _, _, err := checkPeer(p, e2e.KEMNone, short); err != nil {
		t.Errorf("the default pause at the longest period: %v", err)
	}
	short.renewEvery--
	if _, _, err := checkPeer(p, e2e.KEMNone, short); err == nil || err.Error() != "-renew-every 59.999999999s: want 0 or at least 1m0s for -rate 3s with -e2e-kem none" {
		t.Errorf("a pause of less than 20 periods: %v", err)
	}
	long.rate, long.e2eKEM, long.handshakeTimeout = 200*time.Millisecond, "suite", 7*time.Second
	out = logBuffer{}
	if set, code := prelude(long, log.New(&out, "", 0)); set != nil || code != 2 ||
		!strings.Contains(out.String(), "-handshake-timeout 7s: want at least 8s, 40 periods of -rate 200ms with -e2e-kem mlkem1024, and 40 periods of a slower peer") {
		t.Errorf("a handshake timeout of 7 s: code %d, %q", code, out.String())
	}

	gost := provider(t, jcrypto.SuiteGOST)
	f := good()
	f.hops = 4
	if _, _, err := checkPeer(gost, suiteKEM(t, gost), f); err == nil {
		t.Error("four hops on gost taken")
	}
}

// the design sets 216 KiB, 54 pages of 4 KiB: 23 of the outbox, 256 x 368 bytes,
// and 31 of the keys. A client at its peak locks about 23 for keys, 20 on GOST;
// with -vault 27 while its container waits for the write, 24 on GOST; on c25519
// the hybrid link handshake of a rebuild adds 3 to its 27, and one is left over
func TestPeerMemlockMinimumIs216KiB(t *testing.T) {
	if minPeerMemlock != 221184 {
		t.Fatalf("minPeerMemlock is %d bytes, want 216 KiB", minPeerMemlock)
	}
	if err := memlockFits(221184, minPeerMemlock); err != nil {
		t.Fatalf("a limit of 216 KiB refused: %v", err)
	}
	err := memlockFits(221183, minPeerMemlock)
	if err == nil || err.Error() != "RLIMIT_MEMLOCK is 221183 bytes, need at least 221184 to lock key pages" {
		t.Fatalf("a limit one byte short: %v", err)
	}
}

// the port is open before the first circuit is: until then it answers 503, to
// loopback alone, and changes nothing
func TestAdminPortAnswersBeforeTheConversation(t *testing.T) {
	var door lateHandler
	call := func(host string) int {
		r := httptest.NewRequest(http.MethodPut, "http://"+host+"/contact", strings.NewReader("card"))
		w := httptest.NewRecorder()
		door.ServeHTTP(w, r)
		return w.Code
	}
	if code := call("127.0.0.1:9201"); code != http.StatusServiceUnavailable {
		t.Errorf("before the conversation: %d", code)
	}
	if code := call("jimichi.example"); code != http.StatusForbidden {
		t.Errorf("another host before the conversation: %d", code)
	}
	door.open(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	if code := call("127.0.0.1:9201"); code != http.StatusNoContent {
		t.Errorf("once the conversation runs: %d", code)
	}
}
