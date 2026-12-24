package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/conversation"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/internal/fetch"
	"github.com/jimichi-org/jimichi/internal/verify"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/pki"
)

var t0 = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

func provider(t *testing.T, s jcrypto.Suite) jcrypto.CryptoProvider {
	t.Helper()
	p, err := suite.New(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func addrOf(name string) string { return name + ".jimichi.svc.cluster.local:9000" }

type relayKeys struct {
	addr     string
	onion    []byte
	link     []byte
	identity []byte
	// the identity that signed the bundle, so a test can have the node sign
	// another
	signer *pki.Identity
}

// a node enrolled under ca the way jimichi enroll does it, serving a
// descriptor signed at t0
func enrolled(t *testing.T, p jcrypto.CryptoProvider, ca *pki.CA, name string, notAfter time.Time) (relayKeys, []byte) {
	t.Helper()
	return enrolledWith(t, p, ca, name, notAfter, agreementKey(t, p))
}

// the same with the onion key given
func enrolledWith(t *testing.T, p jcrypto.CryptoProvider, ca *pki.CA, name string, notAfter time.Time, onion []byte) (relayKeys, []byte) {
	t.Helper()
	id, err := pki.NewIdentity(p, name, addrOf(name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Close)
	var nonce [pki.NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	raw, err := id.Request(nonce)
	if err != nil {
		t.Fatal(err)
	}
	req, err := pki.ParseRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.Issue(req, t0, notAfter)
	if err != nil {
		t.Fatal(err)
	}
	if err := id.Install(cert.Marshal(), t0); err != nil {
		t.Fatal(err)
	}
	k := relayKeys{addr: addrOf(name), onion: onion, link: agreementKey(t, p), identity: id.Public(), signer: id}
	id.SetKeys(k.link, k.onion, 0)
	if err := id.Refresh(t0, time.Hour); err != nil {
		t.Fatal(err)
	}
	b, ok := id.Bundle()
	if !ok {
		t.Fatal("no bundle")
	}
	return k, b
}

func agreementKey(t *testing.T, p jcrypto.CryptoProvider) []byte {
	t.Helper()
	priv, pub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	priv.Release()
	return pub
}

func newCA(t *testing.T, p jcrypto.CryptoProvider) *pki.CA {
	t.Helper()
	ca, err := pki.NewCA(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.Close)
	return ca
}

func TestTrustPolicyIsSettledBeforeAnyFetch(t *testing.T) {
	p := provider(t, jcrypto.SuiteC25519)
	anchor := newCA(t, p).Anchor().String()
	gostAnchor := newCA(t, provider(t, jcrypto.SuiteGOST)).Anchor().String()

	for _, c := range []struct {
		name string
		auth bool
		ca   string
		skew time.Duration
		ok   bool
	}{
		{"anchor of the suite", true, anchor, pki.Skew, true},
		{"no anchor", true, "", pki.Skew, false},
		{"malformed anchor", true, "c25519:not base64", pki.Skew, false},
		{"unknown suite", true, "rsa:" + strings.SplitN(anchor, ":", 2)[1], pki.Skew, false},
		{"anchor of the other suite", true, gostAnchor, pki.Skew, false},
		{"negative skew", true, anchor, -time.Second, false},
		{"no anchor without auth", false, "", pki.Skew, true},
	} {
		_, err := trustPolicy(c.auth, c.ca, jcrypto.SuiteC25519, c.skew, true)
		if (err == nil) != c.ok {
			t.Errorf("%s: trustPolicy = %v, want ok %v", c.name, err, c.ok)
		}
	}
}

// the info port of one node: its own bundle and whatever mirror the test gives
// it, with every request counted
type infoServer struct {
	requests atomic.Int32
	mirror   atomic.Pointer[[]byte]
	// answers 503 to this many mirror requests first
	unready atomic.Int32
}

func serveInfo(t *testing.T, own []byte) (*infoServer, string) {
	t.Helper()
	s := &infoServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /descriptor", func(w http.ResponseWriter, _ *http.Request) {
		s.requests.Add(1)
		_, _ = w.Write(own)
	})
	mux.HandleFunc("GET /descriptors", func(w http.ResponseWriter, _ *http.Request) {
		s.requests.Add(1)
		m := s.mirror.Load()
		if m == nil || s.unready.Add(-1) >= 0 {
			http.Error(w, "incomplete", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(*m)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return s, strings.TrimPrefix(srv.URL, "http://")
}

func mirrorOf(t *testing.T, addrs []string, bundles [][]byte) []byte {
	t.Helper()
	entries := make([]pki.MirrorEntry, len(addrs))
	for i := range addrs {
		entries[i] = pki.MirrorEntry{Addr: addrs[i], Bundle: bundles[i]}
	}
	raw, err := pki.MarshalMirror(entries)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type testbed struct {
	p       jcrypto.CryptoProvider
	trust   pki.Policy
	keys    []relayKeys
	addrs   []string
	bundles [][]byte
	info    []*infoServer
	routes  map[string]string
	web     *http.Client
}

// n enrolled nodes whose info ports the client reaches by the names in their
// certificates
func newTestbed(t *testing.T, s jcrypto.Suite, n int) *testbed {
	t.Helper()
	p := provider(t, s)
	ca := newCA(t, p)
	tb := &testbed{p: p, trust: pki.Policy{Anchor: ca.Anchor(), Skew: pki.Skew}, routes: make(map[string]string)}
	for i := 1; i <= n; i++ {
		k, b := enrolled(t, p, ca, fmt.Sprintf("relay-%d", i), t0.Add(72*time.Hour))
		srv, at := serveInfo(t, b)
		tb.routes[infoAddr(t, k.addr)] = at
		tb.keys = append(tb.keys, k)
		tb.addrs = append(tb.addrs, k.addr)
		tb.bundles = append(tb.bundles, b)
		tb.info = append(tb.info, srv)
	}
	tb.web = fetch.NewClient()
	// a kept connection would outlive the removal of its route, and whether it
	// has gone idle by then is a race
	tb.web.Transport.(*http.Transport).DisableKeepAlives = true
	tb.web.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		to, ok := tb.routes[addr]
		if !ok {
			return nil, fmt.Errorf("no node at %s", addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, to)
	}
	return tb
}

func infoAddr(t *testing.T, addr string) string {
	t.Helper()
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return net.JoinHostPort(host, "9100")
}

func (tb *testbed) publish(t *testing.T, bundles [][]byte) {
	t.Helper()
	m := mirrorOf(t, tb.addrs, bundles)
	for _, srv := range tb.info {
		srv.mirror.Store(&m)
	}
}

func (tb *testbed) requests() []int32 {
	out := make([]int32, len(tb.info))
	for i, srv := range tb.info {
		out[i] = srv.requests.Load()
	}
	return out
}

func (tb *testbed) selection(hops int, rnd io.Reader) selection {
	return selection{
		addrs: tb.addrs, hops: hops, infoPort: "9100", auth: true, trust: tb.trust, consistency: true,
		web: tb.web, attempts: 1, rnd: rnd, now: func() time.Time { return t0 },
	}
}

// node i signs another descriptor of epoch 0 with the given onion key, at the
// given time and for the given life, and the bundle it then serves comes back
func (tb *testbed) resigned(t *testing.T, i int, onion []byte, at time.Time, ttl time.Duration) []byte {
	t.Helper()
	k := tb.keys[i]
	k.signer.SetKeys(k.link, onion, 0)
	if err := k.signer.Refresh(at, ttl); err != nil {
		t.Fatal(err)
	}
	b, ok := k.signer.Bundle()
	if !ok {
		t.Fatal("no bundle")
	}
	return b
}

// the listed bundle of node i paired with one it signs a second later in the
// same epoch under the given onion key: a proof when the key differs from the
// listed one, two consistent statements when it is the same
func (tb *testbed) proofAgainst(t *testing.T, i int, onion []byte) *pki.Proof {
	t.Helper()
	pr, err := pki.NewProof(tb.bundles[i], tb.resigned(t, i, onion, t0.Add(time.Second), time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return pr
}

// every info server serves the listed bundles, with the proof in place of the
// bundle for each node in proofs
func (tb *testbed) publishWithProofs(t *testing.T, proofs map[int]*pki.Proof) {
	t.Helper()
	entries := make([]pki.MirrorEntry, len(tb.addrs))
	for i, addr := range tb.addrs {
		entries[i] = pki.MirrorEntry{Addr: addr, Bundle: tb.bundles[i]}
		if pr, ok := proofs[i]; ok {
			entries[i] = pki.MirrorEntry{Addr: addr, Proof: pr}
		}
	}
	raw, err := pki.MarshalMirror(entries)
	if err != nil {
		t.Fatal(err)
	}
	for _, srv := range tb.info {
		srv.mirror.Store(&raw)
	}
}

// a stream of the given 64-bit values, one per draw
func words(values ...uint64) *bytes.Reader {
	b := make([]byte, 0, 8*len(values))
	for _, v := range values {
		b = binary.BigEndian.AppendUint64(b, v)
	}
	return bytes.NewReader(b)
}

// the first chain of a client whose mailbox is listed node exit, nil when it
// dials none. Whatever the outcome the route logs nothing, and the line of a
// refusal names no node
func (tb *testbed) build(t *testing.T, s selection, exit int) ([]client.Node, error) {
	t.Helper()
	var out bytes.Buffer
	var chain []client.Node
	r := &route{p: tb.p, sel: s, exit: exit, logger: log.New(&out, "", 0), dial: func(_ context.Context, nodes []client.Node) (conversation.Circuit, error) {
		chain = nodes
		return &fakeCircuit{replies: make(chan []byte)}, nil
	}}
	c, err := r.first(t.Context())
	end(c)
	if out.Len() != 0 {
		t.Fatalf("the first chain logged %q", out.String())
	}
	if err != nil && (chain != nil || namesAny(peerCause(err), tb.addrs)) {
		t.Fatalf("chain %v, refusal %q", chain, peerCause(err))
	}
	return chain, err
}

// the listed indices of the hops
func (tb *testbed) path(chain []client.Node) []int {
	path := make([]int, len(chain))
	for i, node := range chain {
		path[i] = slices.Index(tb.addrs, node.Addr)
	}
	return path
}

func namesAny(text string, addrs []string) bool {
	for _, addr := range addrs {
		host, _, _ := net.SplitHostPort(addr)
		if strings.Contains(text, host) {
			return true
		}
	}
	return false
}

func TestNodeListIsCheckedBeforeAnythingIsDrawn(t *testing.T) {
	list := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = addrOf(fmt.Sprintf("relay-%d", i+1))
		}
		return out
	}
	for _, c := range []struct {
		name  string
		suite jcrypto.Suite
		addrs []string
		hops  int
		port  string
		ok    bool
	}{
		{"three of five", jcrypto.SuiteC25519, list(5), 3, "9100", true},
		{"as many hops as nodes", jcrypto.SuiteC25519, list(3), 3, "9100", true},
		{"four hops fit a c25519 setup cell", jcrypto.SuiteC25519, list(5), 4, "9100", true},
		{"five do not", jcrypto.SuiteC25519, list(5), 5, "9100", false},
		{"three hops fit a gost setup cell", jcrypto.SuiteGOST, list(5), 3, "9100", true},
		{"four do not", jcrypto.SuiteGOST, list(5), 4, "9100", false},
		{"two hops", jcrypto.SuiteC25519, list(5), 2, "9100", true},
		{"one hop", jcrypto.SuiteC25519, list(5), 1, "9100", false},
		{"no hops", jcrypto.SuiteC25519, list(5), 0, "9100", false},
		{"negative hops", jcrypto.SuiteC25519, list(5), -1, "9100", false},
		{"fewer nodes than hops", jcrypto.SuiteC25519, list(2), 3, "9100", false},
		{"no nodes", jcrypto.SuiteC25519, nil, 3, "9100", false},
		{"a node listed twice", jcrypto.SuiteC25519, append(list(4), addrOf("relay-2")), 3, "9100", false},
		{"a node without a port", jcrypto.SuiteC25519, append(list(4), "relay-9"), 3, "9100", false},
		{"a node in upper case", jcrypto.SuiteC25519, append(list(4), "Relay-9:9000"), 3, "9100", false},
		{"an info port that is a path", jcrypto.SuiteC25519, list(5), 3, "9100/x", false},
	} {
		err := checkNodes(provider(t, c.suite), c.addrs, c.hops, c.port)
		if (err == nil) != c.ok {
			t.Errorf("%s: checkNodes = %v, want ok %v", c.name, err, c.ok)
		}
	}
}

func TestBundlesComeFromTheEntryOnly(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			tb := newTestbed(t, s, 3)
			tb.publish(t, tb.bundles)
			tb.info[0].unready.Store(2)

			entries, err := nodeBundles(t.Context(), tb.web, tb.addrs, 0, "9100", 5, time.Millisecond)
			if err != nil {
				t.Fatalf("nodeBundles: %v", err)
			}
			view, err := verify.MirrorEntries(tb.p, verify.Options{Auth: true, Trust: tb.trust}, tb.addrs, entries, t0)
			if err != nil || len(view.Nodes()) != len(tb.keys) {
				t.Fatalf("verify.MirrorEntries = %d nodes, %v, want all %d", len(view.Nodes()), err, len(tb.keys))
			}
			for i, k := range tb.keys {
				v := view.Nodes()[i]
				if v.Addr != k.addr || !bytes.Equal(v.OnionPub, k.onion) || !bytes.Equal(v.LinkPub, k.link) {
					t.Fatalf("node %d: %+v, want the keys of %s", i, v, k.addr)
				}
			}
			if got := tb.requests(); !slices.Equal(got, []int32{3, 0, 0}) {
				t.Fatalf("requests per node %v, want two retries and the answer at the entry and none elsewhere", got)
			}

			if _, err := nodeBundles(t.Context(), tb.web, tb.addrs, 2, "9100", 1, 0); err != nil {
				t.Fatalf("nodeBundles: %v", err)
			}
			if got := tb.requests(); !slices.Equal(got, []int32{3, 0, 1}) {
				t.Fatalf("requests per node %v, want one more at the third node as the entry", got)
			}
		})
	}
}

func TestMissingNodeIsNotAskedItself(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 3)
	m := mirrorOf(t, tb.addrs[:2], tb.bundles[:2])
	tb.info[0].mirror.Store(&m)

	entries, err := nodeBundles(t.Context(), tb.web, tb.addrs, 0, "9100", 3, time.Millisecond)
	if err != nil || len(entries) != 3 || entries[0].Bundle == nil || entries[1].Bundle == nil || entries[2].Bundle != nil || entries[2].Proof != nil {
		t.Fatalf("nodeBundles = %d entries, %v, want the two the entry serves and none for the third", len(entries), err)
	}
	if got := tb.requests(); !slices.Equal(got, []int32{1, 0, 0}) {
		t.Fatalf("requests per node %v, want one at the entry: a missing node is not asked itself", got)
	}
	// three nodes for three hops leave no node to spare, whatever -missing says
	s := tb.selection(3, words(pick(2, 0)))
	s.missing = 1
	if _, err := tb.build(t, s, 2); !errors.Is(err, errTooFew) {
		t.Fatalf("chain of three among two served nodes = %v, want %v", err, errTooFew)
	}
}

func TestEntryWithoutDescriptorsRefusesTheChain(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 3)
	_, err := nodeBundles(t.Context(), tb.web, tb.addrs, 0, "9100", 3, time.Millisecond)
	var failed *entryError
	var status *fetch.StatusError
	if !errors.As(err, &failed) || !errors.As(err, &status) || status.Code != http.StatusServiceUnavailable {
		t.Fatalf("nodeBundles = %v, want the entry's 503", err)
	}
	if got := tb.requests(); !slices.Equal(got, []int32{3, 0, 0}) {
		t.Fatalf("requests per node %v, want three tries at the entry", got)
	}
	if _, err := nodeBundles(t.Context(), tb.web, []string{"relay-1"}, 0, "9100", 1, 0); !errors.As(err, &failed) {
		t.Fatalf("nodeBundles with an entry address without a port = %v, want a failure of the entry", err)
	}
}

// every bundle has published = not_before = t0. The client's clock reads
// t0 - 179 before the first request and every connection takes 30 s of it:
// the entry answers 503 once, so the mirror arrives after two connections, at
// t0 - 179 + 60 = t0 - 119. With the allowance of 120 s that reads
// t0 + 1 >= t0 and every bundle verifies; the time before the first request
// would read t0 - 179 + 120 = t0 - 59 < t0 and refuse the chain
func TestBundlesAreCheckedAtTheTimeTheMirrorArrives(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 3)
	tb.publish(t, tb.bundles)
	tb.info[0].unready.Store(1)
	var clock atomic.Int64
	clock.Store(t0.Add(-179 * time.Second).Unix())
	transport := tb.web.Transport.(*http.Transport)
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		clock.Add(30)
		return dial(ctx, network, addr)
	}
	s := tb.selection(3, nil)
	s.fixed = true
	s.attempts = 2
	s.now = func() time.Time { return time.Unix(clock.Load(), 0) }
	chain, err := tb.build(t, s, 2)
	if err != nil || len(chain) != 3 {
		t.Fatalf("chain = %v, %v, want three hops checked at t0 - 119", chain, err)
	}
	if got := tb.requests(); !slices.Equal(got, []int32{2, 0, 0}) {
		t.Fatalf("requests per node %v, want the 503 and the answer at the entry", got)
	}
	if got := time.Unix(clock.Load(), 0); !got.Equal(t0.Add(-119 * time.Second)) {
		t.Fatalf("the client's clock reads %v after the mirror, want t0 - 119 s", got)
	}
}

// the draws below: the entry is one of the listed nodes but the mailbox, then
// each middle hop one of the usable others but the entry and the mailbox

// a listed bundle that does not pass is a node left out: -missing bounds it,
// and the chain is drawn among the others. The mailbox is node 4, node 2 does
// not pass, the entry is node 0, and the second of the usable others 1 3 is
// the middle hop
func TestTamperedBundleCountsAsLeftOut(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			tb := newTestbed(t, s, 5)
			_, foreign := enrolled(t, tb.p, newCA(t, tb.p), "relay-3", t0.Add(72*time.Hour))
			unsigned, err := pki.Unsigned(tb.p, tb.keys[2].link, tb.keys[2].onion)
			if err != nil {
				t.Fatal(err)
			}

			for _, c := range []struct {
				name  string
				third []byte
			}{
				{"node certified by another CA", foreign},
				{"bundle of another node", tb.bundles[3]},
				{"unsigned bundle", unsigned},
				{"descriptor signature altered", altered(t, tb.bundles[2])},
			} {
				bundles := slices.Clone(tb.bundles)
				bundles[2] = c.third
				tb.publish(t, bundles)
				if _, err := tb.build(t, tb.selection(3, words(pick(4, 0), pick(2, 1))), 4); !errors.Is(err, errTooFew) {
					t.Errorf("%s without -missing: %v, want %v", c.name, err, errTooFew)
				}
				sel := tb.selection(3, words(pick(4, 0), pick(2, 1)))
				sel.missing = 1
				if chain, err := tb.build(t, sel, 4); err != nil || !slices.Equal(tb.path(chain), []int{0, 3, 4}) {
					t.Errorf("%s with -missing 1: chain = %v, %v, want 0 3 4", c.name, tb.path(chain), err)
				}
			}
			if got := tb.requests(); !slices.Equal(got, []int32{8, 0, 0, 0, 0}) {
				t.Fatalf("requests per node %v, want none beyond the entry", got)
			}
		})
	}
}

// node 2 is certified by a second CA and keeps its place in the list: over
// every outcome of the two draws, the entry among 0 1 2 3 and the middle hop
// among the 2 usable others, 3 x 2 = 6 chains, none through node 2, and the 2
// outcomes that draw it as the entry end on its CA. As the mailbox such a node
// is one the entry does not hold
func TestNodeOfASecondCAIsOnNoChain(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			tb := newTestbed(t, s, 5)
			ca := newCA(t, tb.p)
			with := func(i int) [][]byte {
				bundles := slices.Clone(tb.bundles)
				_, bundles[i] = enrolled(t, tb.p, ca, fmt.Sprintf("relay-%d", i+1), t0.Add(72*time.Hour))
				return bundles
			}
			tb.publish(t, with(2))
			chains := map[string]bool{}
			refusals := 0
			eachStream([]int{4, 2}, func(values []uint64) {
				sel := tb.selection(3, words(values...))
				sel.missing = 1
				chain, err := tb.build(t, sel, 4)
				if values[0]%4 == 2 {
					var failed *entryError
					if !errors.As(err, &failed) || !errors.Is(err, pki.ErrUnknownCA) {
						t.Fatalf("the node of the second CA as the entry: %v, want the entry: %v", err, pki.ErrUnknownCA)
					}
					refusals++
					return
				}
				path := tb.path(chain)
				if err != nil || len(path) != 3 || path[0] != int(values[0]%4) || path[2] != 4 || slices.Contains(path, 2) {
					t.Fatalf("stream %v: chain = %v, %v", values, path, err)
				}
				chains[fmt.Sprint(path)] = true
			})
			if len(chains) != 6 || refusals != 2 {
				t.Fatalf("%d distinct chains and %d refusals, want 6 and 2", len(chains), refusals)
			}

			tb.publish(t, with(4))
			sel := tb.selection(3, words(pick(4, 0), pick(3, 0)))
			sel.missing = 1
			if _, err := tb.build(t, sel, 4); !errors.Is(err, errNoMailbox) {
				t.Fatalf("a mailbox of the second CA: %v, want %v", err, errNoMailbox)
			}
		})
	}
}

// a node the entry leaves out and a node whose bundle fails take one bound
// together: five nodes, three hops, no bundle of node 2 and an altered one of
// node 3, so two are lacking, more than min(1, 5 - 3) = 1 and within
// min(2, 5 - 3) = 2. From node 0 to the mailbox, node 4, the one usable other
// is node 1
func TestLeftOutAndFailingShareOneBound(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	m := mirrorOf(t, []string{tb.addrs[0], tb.addrs[1], tb.addrs[3], tb.addrs[4]}, [][]byte{tb.bundles[0], tb.bundles[1], altered(t, tb.bundles[3]), tb.bundles[4]})
	tb.info[0].mirror.Store(&m)
	s := tb.selection(3, words(pick(4, 0), pick(1, 0)))
	s.missing = 1
	if _, err := tb.build(t, s, 4); !errors.Is(err, errTooFew) {
		t.Fatalf("-missing 1: %v, want %v", err, errTooFew)
	}
	s = tb.selection(3, words(pick(4, 0), pick(1, 0)))
	s.missing = 2
	if chain, err := tb.build(t, s, 4); err != nil || !slices.Equal(tb.path(chain), []int{0, 1, 4}) {
		t.Fatalf("-missing 2: chain = %v, %v, want 0 1 4", tb.path(chain), err)
	}
}

// a mirror that lists one address twice is the entry's fault and names no node
func TestMirrorWithARepeatedAddressNamesTheClass(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 3)
	raw := mirrorOf(t, tb.addrs, tb.bundles)
	raw = bytes.Replace(raw, []byte(`"`+tb.addrs[1]+`"`), []byte(`"`+tb.addrs[0]+`"`), 1)
	for _, srv := range tb.info {
		srv.mirror.Store(&raw)
	}
	for _, fixed := range []bool{false, true} {
		s := tb.selection(3, words(pick(2, 0)))
		s.fixed, s.missing = fixed, 1
		_, err := tb.build(t, s, 2)
		if !errors.Is(err, pki.ErrDuplicate) || peerCause(err) != "the entry: "+pki.ErrDuplicate.Error() {
			t.Fatalf("fixed %v: %v, want the entry: %v", fixed, err, pki.ErrDuplicate)
		}
	}
}

// two listed nodes carry one onion key, each under its own certificate: the
// mirror is taken, and each node keeps the identity of its own certificate,
// which the setup and the link of that node bind
func TestTwoNodesWithOneOnionKeyAreTaken(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			tb := newTestbed(t, s, 3)
			ca := newCA(t, tb.p)
			tb.trust = pki.Policy{Anchor: ca.Anchor(), Skew: pki.Skew}
			until := t0.Add(72 * time.Hour)
			a, ba := enrolled(t, tb.p, ca, "relay-1", until)
			b, bb := enrolled(t, tb.p, ca, "relay-2", until)
			c, bc := enrolledWith(t, tb.p, ca, "relay-3", until, a.onion)
			tb.keys = []relayKeys{a, b, c}
			tb.publish(t, [][]byte{ba, bb, bc})

			fixed := tb.selection(3, nil)
			fixed.fixed = true
			chain, err := tb.build(t, fixed, 2)
			if err != nil || len(chain) != 3 {
				t.Fatalf("chain = %v, %v, want all three listed nodes", chain, err)
			}
			if !bytes.Equal(chain[0].StaticPub, chain[2].StaticPub) {
				t.Fatal("the test needs one onion key on two nodes")
			}
			for i, k := range tb.keys {
				if !bytes.Equal(chain[i].Identity, k.identity) {
					t.Fatalf("hop %d does not carry the identity of its own certificate", i)
				}
			}
			if bytes.Equal(chain[0].Identity, chain[2].Identity) {
				t.Fatal("the two nodes with one onion key carry one identity")
			}
		})
	}
}

// the bundle with one bit of its descriptor signature flipped
func altered(t *testing.T, bundle []byte) []byte {
	t.Helper()
	b, err := pki.ParseBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	b.Descriptor[len(b.Descriptor)-1] ^= 1
	return b.Marshal()
}

// the mailbox is node 2, the entry the second of 0 1, and node 0 is left for
// the middle
func TestUnverifiedChainUsesTheSameMirror(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 3)
	unsigned := make([][]byte, 3)
	for i, k := range tb.keys {
		b, err := pki.Unsigned(tb.p, k.link, k.onion)
		if err != nil {
			t.Fatal(err)
		}
		unsigned[i] = b
	}
	tb.publish(t, unsigned)
	s := tb.selection(3, words(pick(2, 1), pick(1, 0)))
	s.auth, s.trust = false, pki.Policy{}
	chain, err := tb.build(t, s, 2)
	if err != nil || !slices.Equal(tb.path(chain), []int{1, 0, 2}) {
		t.Fatalf("chain without auth = %v, %v, want 1 0 2", tb.path(chain), err)
	}
	if !bytes.Equal(chain[2].StaticPub, tb.keys[2].onion) {
		t.Fatal("chain without auth lost the unsigned onion key")
	}
	if got := tb.requests(); !slices.Equal(got, []int32{0, 1, 0}) {
		t.Fatalf("requests per node %v, want one at the entry", got)
	}
}

// the mailbox is node 4. Two hops: the entry is the value itself, node 1. Three:
// the entry 2, then the second of 0 1 3, node 1. Four: the entry 2, the second
// of 0 1 3, node 1, and the first of the two left, node 0
func TestDrawnChainAsksItsEntryAlone(t *testing.T) {
	for _, c := range []struct {
		suite  jcrypto.Suite
		stream []uint64
		want   []int
	}{
		{jcrypto.SuiteC25519, []uint64{pick(4, 1)}, []int{1, 4}},
		{jcrypto.SuiteGOST, []uint64{pick(4, 1)}, []int{1, 4}},
		{jcrypto.SuiteC25519, []uint64{pick(4, 2), pick(3, 1)}, []int{2, 1, 4}},
		{jcrypto.SuiteGOST, []uint64{pick(4, 2), pick(3, 1)}, []int{2, 1, 4}},
		{jcrypto.SuiteC25519, []uint64{pick(4, 2), pick(3, 1), pick(2, 0)}, []int{2, 1, 0, 4}},
	} {
		t.Run(fmt.Sprintf("%s-%d", c.suite, len(c.want)), func(t *testing.T) {
			tb := newTestbed(t, c.suite, 5)
			tb.publish(t, tb.bundles)
			stream := words(c.stream...)
			chain, err := tb.build(t, tb.selection(len(c.want), stream), 4)
			if err != nil || !slices.Equal(tb.path(chain), c.want) || stream.Len() != 0 {
				t.Fatalf("chain = %v, %v with %d bytes of the stream left, want %v and 0", tb.path(chain), err, stream.Len(), c.want)
			}
			for i, node := range c.want {
				k := tb.keys[node]
				if !bytes.Equal(chain[i].StaticPub, k.onion) || !bytes.Equal(chain[i].LinkPub, k.link) || !bytes.Equal(chain[i].Identity, k.identity) {
					t.Fatalf("hop %d: %+v, want the keys of node %d, %s", i, chain[i], node, k.addr)
				}
			}
			asked := make([]int32, 5)
			asked[c.want[0]] = 1
			if got := tb.requests(); !slices.Equal(got, asked) {
				t.Fatalf("requests per node %v, want one at the entry, node %d, and none elsewhere", got, c.want[0])
			}
		})
	}
}

// two draws give two paths from two entries, and the log says nothing of either
func TestLogIsTheSameWhateverThePath(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, bedNodes)
	tb.publish(t, tb.bundles)
	for _, c := range []struct {
		stream *bytes.Reader
		want   []int
	}{
		{words(pick(4, 2), pick(3, 1)), []int{2, 1, bedExit}},
		{words(pick(4, 1), pick(3, 0)), []int{1, 0, bedExit}},
	} {
		var d dialLog
		var out bytes.Buffer
		circ, err := newRoute(tb, c.stream, &d, &out).first(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		end(circ)
		if len(d.chains) != 1 || !slices.Equal(d.chains[0], c.want) || out.Len() != 0 {
			t.Fatalf("dialled %v, want %v, and logged %q", d.chains, c.want, out.String())
		}
	}
}

// a node off the path whose bundle does not pass counts against -missing
// like a node the entry leaves out; a fixed chain needs its own nodes only.
// Node 0 does not pass: from node 2 to the mailbox, node 4, the first of the
// usable others 1 3 is node 1
func TestNodeOffThePathCountsAsLeftOut(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	without := func(i int) [][]byte {
		bad := slices.Clone(tb.bundles)
		bad[i] = altered(t, tb.bundles[i])
		return bad
	}

	tb.publish(t, without(0))
	if _, err := tb.build(t, tb.selection(3, words(pick(4, 2), pick(2, 0))), 4); !errors.Is(err, errTooFew) {
		t.Fatalf("chain: %v, want %v", err, errTooFew)
	}
	s := tb.selection(3, words(pick(4, 2), pick(2, 0)))
	s.missing = 1
	if chain, err := tb.build(t, s, 4); err != nil || !slices.Equal(tb.path(chain), []int{2, 1, 4}) {
		t.Fatalf("chain with -missing 1 = %v, %v, want 2 1 4", tb.path(chain), err)
	}

	tb.publish(t, without(4))
	s = tb.selection(3, nil)
	s.fixed = true
	if chain, err := tb.build(t, s, 2); err != nil || !slices.Equal(tb.path(chain), []int{0, 1, 2}) {
		t.Fatalf("fixed chain = %v, %v, want the first three nodes though the fifth does not pass", tb.path(chain), err)
	}

	tb.publish(t, without(1))
	s = tb.selection(3, nil)
	s.fixed, s.missing = true, 2
	_, err := tb.build(t, s, 2)
	fixedChainFailure(t, err, pki.ErrDescSignature)
}

// a fixed chain is refused for one of its nodes with the class alone
func fixedChainFailure(t *testing.T, err, class error) {
	t.Helper()
	var node *nodeError
	if !errors.As(err, &node) || !errors.Is(err, class) || peerCause(err) != "a node of the fixed chain: "+class.Error() {
		t.Fatalf("fixed chain: %v, want a node of the fixed chain: %v", err, class)
	}
}

// the entry may leave out as many nodes as -missing allows; the chain is then
// drawn among the nodes it serves, so a node left out is on no chain. The
// mailbox is node 4 and the entry node 2, or node 3 where only 3 4 are served
func TestEntryMayLeaveOutABoundedNumberOfNodes(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	serveFrom := func(first int) {
		m := mirrorOf(t, tb.addrs[first:], tb.bundles[first:])
		for _, srv := range tb.info {
			srv.mirror.Store(&m)
		}
	}

	// the first of the served others 1 3 is node 1
	serveFrom(1)
	s := tb.selection(3, words(pick(4, 2), pick(2, 0)))
	s.missing = 1
	if chain, err := tb.build(t, s, 4); err != nil || !slices.Equal(tb.path(chain), []int{2, 1, 4}) {
		t.Fatalf("chain with one node left out = %v, %v, want 2 1 4", tb.path(chain), err)
	}
	for i := range 200 {
		s := tb.selection(3, rand.Reader)
		s.missing = 1
		chain, err := tb.build(t, s, 4)
		if err != nil {
			// node 0 was drawn as the entry and its mirror does not hold itself
			if !errors.Is(err, verify.ErrNoBundle) {
				t.Fatalf("draw %d: %v", i, err)
			}
			continue
		}
		if path := tb.path(chain); path[0] == 0 || path[1] == 0 || path[2] != 4 {
			t.Fatalf("draw %d: chain %v with node 0 left out and the mailbox at node 4", i, path)
		}
	}

	serveFrom(2)
	s = tb.selection(3, words(pick(4, 2), pick(1, 0)))
	s.missing = 1
	if _, err := tb.build(t, s, 4); !errors.Is(err, errTooFew) {
		t.Fatalf("two nodes left out with -missing 1 = %v, want %v", err, errTooFew)
	}
	s = tb.selection(3, words(pick(4, 2), pick(1, 0)))
	s.missing = 2
	if chain, err := tb.build(t, s, 4); err != nil || !slices.Equal(tb.path(chain), []int{2, 3, 4}) {
		t.Fatalf("two nodes left out with -missing 2 = %v, %v, want 2 3 4", tb.path(chain), err)
	}
	// five nodes for three hops spare two, so a larger -missing allows no more
	serveFrom(3)
	s = tb.selection(3, words(pick(4, 3)))
	s.missing = 4
	if _, err := tb.build(t, s, 4); !errors.Is(err, errTooFew) {
		t.Fatalf("three nodes left out = %v, want %v", err, errTooFew)
	}
}

// the client connects to the entry, so a bundle of its own that does not pass
// refuses the mirror whatever -missing allows, with a text that names no node.
// The entry is node 2, the mailbox node 4
func TestEntryWhoseOwnBundleFailsRefusesTheMirror(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	bad := slices.Clone(tb.bundles)
	bad[2] = altered(t, tb.bundles[2])
	tb.publish(t, bad)
	refused := func(class error) {
		t.Helper()
		for missing := range 3 {
			s := tb.selection(3, words(pick(4, 2), pick(3, 0)))
			s.missing = missing
			_, err := tb.build(t, s, 4)
			var failed *entryError
			if !errors.As(err, &failed) || !errors.Is(err, class) || peerCause(err) != "the entry: "+class.Error() {
				t.Fatalf("-missing %d: %v, want the entry: %v", missing, err, class)
			}
		}
	}
	refused(pki.ErrDescSignature)

	// a mirror that does not hold the entry at all is the other way to lack it
	m := mirrorOf(t, slices.Delete(slices.Clone(tb.addrs), 2, 3), slices.Delete(slices.Clone(tb.bundles), 2, 3))
	tb.info[2].mirror.Store(&m)
	refused(verify.ErrNoBundle)
}

func TestFixedChainNeedsItsOwnNodesOnly(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	m := mirrorOf(t, tb.addrs[:4], tb.bundles[:4])
	tb.info[0].mirror.Store(&m)
	s := tb.selection(3, nil)
	s.fixed = true
	if chain, err := tb.build(t, s, 2); err != nil || !slices.Equal(tb.path(chain), []int{0, 1, 2}) {
		t.Fatalf("fixed chain with a node off it left out = %v, %v", tb.path(chain), err)
	}

	m = mirrorOf(t, []string{tb.addrs[0], tb.addrs[2], tb.addrs[3], tb.addrs[4]}, [][]byte{tb.bundles[0], tb.bundles[2], tb.bundles[3], tb.bundles[4]})
	tb.info[0].mirror.Store(&m)
	s = tb.selection(3, nil)
	s.fixed, s.missing = true, 2
	_, err := tb.build(t, s, 2)
	fixedChainFailure(t, err, verify.ErrNoBundle)
}

// with a fixed chain the first listed node is the entry, and its own bundle
// must pass as well: one that fails or is missing refuses the mirror whatever
// -missing allows
func TestFixedChainRefusesAnEntryItCannotVerify(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			tb := newTestbed(t, s, 5)
			for _, c := range []struct {
				mirror []byte
				want   error
			}{
				{mirrorOf(t, tb.addrs, append([][]byte{altered(t, tb.bundles[0])}, tb.bundles[1:]...)), pki.ErrDescSignature},
				{mirrorOf(t, tb.addrs[1:], tb.bundles[1:]), verify.ErrNoBundle},
			} {
				tb.info[0].mirror.Store(&c.mirror)
				sel := tb.selection(3, nil)
				sel.fixed, sel.missing = true, 2
				_, err := tb.build(t, sel, 2)
				fixedChainFailure(t, err, c.want)
			}
		})
	}
}

func TestFixedChainKeepsTheListedOrder(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	tb.publish(t, tb.bundles)
	s := tb.selection(3, iotest.ErrReader(errors.New("a fixed chain draws nothing")))
	s.fixed = true
	chain, err := tb.build(t, s, 2)
	if err != nil || !slices.Equal(tb.path(chain), []int{0, 1, 2}) {
		t.Fatalf("fixed chain = %v, %v", tb.path(chain), err)
	}
	for i := range chain {
		if !bytes.Equal(chain[i].StaticPub, tb.keys[i].onion) {
			t.Fatalf("hop %d does not carry the key of the listed node %s", i, tb.addrs[i])
		}
	}
	if got := tb.requests(); !slices.Equal(got, []int32{1, 0, 0, 0, 0}) {
		t.Fatalf("requests per node %v, want one at the first listed node", got)
	}
}

func TestStreamThatEndsGivesNoChain(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, bedNodes)
	tb.publish(t, tb.bundles)
	for _, c := range []struct {
		stream *bytes.Reader
		asked  []int32
	}{
		{words(), []int32{0, 0, 0, 0, 0}},
		{words(pick(4, 2)), []int32{0, 0, 1, 0, 0}},
	} {
		var d dialLog
		var out bytes.Buffer
		r := newRoute(tb, c.stream, &d, &out)
		if _, err := r.first(t.Context()); !errors.Is(err, io.EOF) || r.draws != 0 || len(d.chains) != 0 {
			t.Fatalf("a stream that ends: %v after %d draws and %d dials, want io.EOF and none", err, r.draws, len(d.chains))
		}
		if got := tb.requests(); !slices.Equal(got, c.asked) {
			t.Fatalf("requests per node %v, want %v", got, c.asked)
		}
	}
}

func TestFailureOfTheEntryDoesNotNameIt(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	big := bytes.Repeat([]byte{' '}, fetch.MaxMirror+1)
	// a drawn chain starts at node 2, a fixed one at node 0, and neither is named
	refused := func(what string, want string) {
		t.Helper()
		for _, fixed := range []bool{false, true} {
			s := tb.selection(3, words(pick(4, 2)))
			s.fixed = fixed
			exit := 4
			if fixed {
				exit = 2
			}
			if _, err := tb.build(t, s, exit); err == nil || peerCause(err) != "the entry: "+want {
				t.Fatalf("%s, fixed %v: %v, want the entry: %s", what, fixed, err, want)
			}
		}
	}
	refused("no mirror", "no descriptors published, the node has no descriptor of its own in service")
	tb.info[0].mirror.Store(&big)
	tb.info[2].mirror.Store(&big)
	refused("a mirror past the bound", fetch.ErrTooLarge.Error())
	delete(tb.routes, infoAddr(t, tb.addrs[0]))
	delete(tb.routes, infoAddr(t, tb.addrs[2]))
	refused("no connection", "connection failed")
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func TestFailureClassNamesNoAddress(t *testing.T) {
	entry := &net.TCPAddr{IP: net.IPv4(10, 96, 0, 7), Port: 9000}
	refused := &net.OpError{Op: "dial", Net: "tcp", Addr: entry, Err: errors.New("connect: connection refused")}
	timedOut := &net.OpError{Op: "read", Net: "tcp", Addr: entry, Err: timeoutError{}}
	lookup := &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "relay-3.jimichi.svc.cluster.local", IsNotFound: true}}
	for _, c := range []struct {
		err  error
		want string
	}{
		{refused, "connection failed"},
		{lookup, "connection failed"},
		{timedOut, "timed out"},
		{fmt.Errorf("dial: %w", context.DeadlineExceeded), "timed out"},
		{fmt.Errorf("%w: %w", link.ErrHandshake, timedOut), link.ErrHandshake.Error()},
		{fmt.Errorf("%w: node %s", client.ErrNodeKey, "relay-3.jimichi.svc.cluster.local:9000"), client.ErrNodeKey.Error()},
		{fmt.Errorf("%w of %d bytes", fetch.ErrTooLarge, fetch.MaxMirror), fetch.ErrTooLarge.Error()},
		{&fetch.StatusError{Code: http.StatusNotFound}, "request answered status 404"},
		{pki.ErrFormat, pki.ErrFormat.Error()},
		{errors.New("write tcp 10.244.0.9:51234->10.96.0.7:9000: broken pipe"), "connection failed"},
	} {
		if class := failureClass(c.err); class != c.want || strings.Contains(class, "10.") || strings.Contains(class, "relay-") {
			t.Errorf("class of %q is %q, want %q", c.err, class, c.want)
		}
	}
}

const asClient = "JIMICHI_TEST_AS_CLIENT"

// with the variable set the test binary is the client itself, so a test reads
// the exit code and the lines of the real process
func TestMain(m *testing.M) {
	if os.Getenv(asClient) != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}
