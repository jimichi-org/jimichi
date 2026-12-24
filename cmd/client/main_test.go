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
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/internal/fetch"
	"github.com/jimichi-org/jimichi/internal/verify"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/pki"
	"github.com/jimichi-org/jimichi/wire"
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

// the chain a selection builds and the lines it logs on the way
func build(s selection, p jcrypto.CryptoProvider) ([]client.Node, string, error) {
	var out bytes.Buffer
	chain, err := s.chain(p, log.New(&out, "", 0))
	return chain, out.String(), err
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
		{"one hop", jcrypto.SuiteC25519, list(5), 1, "9100", true},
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
	// 3 mod 3 = 0 draws the first node, whose mirror is the one set above
	s := tb.selection(3, words(3))
	s.missing = 1
	if _, _, err := build(s, tb.p); !errors.Is(err, errTooFew) {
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
	chain, _, err := build(s, tb.p)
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

// a listed bundle that does not pass is a node left out: -missing bounds it,
// and the chain is drawn among the others. 3, 0: the entry is 3 mod 3 = 0, and
// the one other usable node is the second hop
func TestTamperedBundleCountsAsLeftOut(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 3)
	_, foreign := enrolled(t, tb.p, newCA(t, tb.p), "relay-2", t0.Add(72*time.Hour))
	unsigned, err := pki.Unsigned(tb.p, tb.keys[1].link, tb.keys[1].onion)
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name   string
		second []byte
	}{
		{"node certified by another CA", foreign},
		{"bundle of another node", tb.bundles[2]},
		{"unsigned bundle", unsigned},
		{"descriptor signature altered", altered(t, tb.bundles[1])},
	} {
		tb.publish(t, [][]byte{tb.bundles[0], c.second, tb.bundles[2]})
		s := tb.selection(2, words(3, 0))
		if chain, _, err := build(s, tb.p); !errors.Is(err, errTooFew) || namesAny(err.Error(), tb.addrs) || chain != nil {
			t.Errorf("%s without -missing: chain = %v, %v, want %v naming no node", c.name, chain, err, errTooFew)
		}
		s = tb.selection(2, words(3, 0))
		s.missing = 1
		chain, logged, err := build(s, tb.p)
		if err != nil || len(chain) != 2 || chain[0].Addr != tb.addrs[0] || chain[1].Addr != tb.addrs[2] {
			t.Errorf("%s with -missing 1: chain = %v, %v, want nodes 0 and 2", c.name, chain, err)
		}
		if !strings.HasSuffix(logged, "2 of 3 listed nodes verified\n") || strings.Contains(logged, "relay-2 ") {
			t.Errorf("%s: logged\n%s", c.name, logged)
		}
	}
	if got := tb.requests(); got[1] != 0 || got[2] != 0 {
		t.Fatalf("requests per node %v, want none beyond the entry", got)
	}
}

// a node the entry leaves out and a node whose bundle fails take one bound
// together: five nodes, three hops, the entry 7 mod 5 = 2 serves no bundle of
// node 0 and an altered one of node 1, so two are lacking, more than
// min(1, 5 - 3) = 1 and within min(2, 5 - 3) = 2
func TestLeftOutAndFailingShareOneBound(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	entries := []pki.MirrorEntry{{Addr: tb.addrs[1], Bundle: altered(t, tb.bundles[1])}}
	for i := 2; i < 5; i++ {
		entries = append(entries, pki.MirrorEntry{Addr: tb.addrs[i], Bundle: tb.bundles[i]})
	}
	raw, err := pki.MarshalMirror(entries)
	if err != nil {
		t.Fatal(err)
	}
	for _, srv := range tb.info {
		srv.mirror.Store(&raw)
	}
	s := tb.selection(3, words(7, 6, 5))
	s.missing = 1
	if chain, _, err := build(s, tb.p); !errors.Is(err, errTooFew) || namesAny(err.Error(), tb.addrs) || chain != nil {
		t.Fatalf("-missing 1: chain = %v, %v, want %v naming no node", chain, err, errTooFew)
	}
	s = tb.selection(3, words(7, 6, 5))
	s.missing = 2
	chain, _, err := build(s, tb.p)
	if err != nil || len(chain) != 3 || chain[0].Addr != tb.addrs[2] {
		t.Fatalf("-missing 2: chain = %v, %v, want three hops from node 2", chain, err)
	}
	for _, n := range chain {
		if n.Addr == tb.addrs[0] || n.Addr == tb.addrs[1] {
			t.Fatalf("chain %v holds a node the mirror lacks", chain)
		}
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
	s := tb.selection(2, words(3, 0))
	s.missing = 1
	_, _, err := build(s, tb.p)
	if !errors.Is(err, pki.ErrDuplicate) || err.Error() != "the entry: "+pki.ErrDuplicate.Error() {
		t.Fatalf("err = %v, want the entry: %v", err, pki.ErrDuplicate)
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
			chain, logged, err := build(fixed, tb.p)
			if err != nil || len(chain) != 3 {
				t.Fatalf("chain = %v, %v, want all three listed nodes", chain, err)
			}
			if !strings.HasSuffix(logged, "3 of 3 listed nodes verified\n") {
				t.Fatalf("logged\n%s", logged)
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
	s := tb.selection(3, words(7, 6, 5))
	s.auth, s.trust = false, pki.Policy{}
	// 7 mod 3 = 1 is the entry; 6 mod 2 = 0 takes node 0 of the others 0 2,
	// and the last draw has one node left
	chain, logged, err := build(s, tb.p)
	if err != nil || len(chain) != 3 || chain[0].Addr != tb.addrs[1] || chain[1].Addr != tb.addrs[0] || chain[2].Addr != tb.addrs[2] {
		t.Fatalf("chain without auth = %v, %v, want nodes 1, 0, 2", chain, err)
	}
	if !bytes.Equal(chain[2].StaticPub, tb.keys[2].onion) || logged != "" {
		t.Fatalf("chain without auth lost the unsigned onion key or logged %q", logged)
	}
	if got := tb.requests(); !slices.Equal(got, []int32{0, 1, 0}) {
		t.Fatalf("requests per node %v, want one at the entry", got)
	}
}

// the draws are worked by hand in client.TestChooseKnownAnswer: among five
// nodes the values 7, 6, 5 give the path 2, 3, 4, and a fourth hop on the value
// 9 takes 9 mod 2 = 1, the second of the remaining nodes 0 1
func TestDrawnChainAsksItsEntryAndVerifiesEveryListedNode(t *testing.T) {
	for _, c := range []struct {
		suite  jcrypto.Suite
		stream []uint64
		want   []int
	}{
		{jcrypto.SuiteC25519, []uint64{7, 6, 5}, []int{2, 3, 4}},
		{jcrypto.SuiteGOST, []uint64{7, 6, 5}, []int{2, 3, 4}},
		{jcrypto.SuiteC25519, []uint64{7, 6, 5, 9}, []int{2, 3, 4, 1}},
		{jcrypto.SuiteC25519, []uint64{6}, []int{1}},
	} {
		t.Run(fmt.Sprintf("%s-%d", c.suite, len(c.want)), func(t *testing.T) {
			tb := newTestbed(t, c.suite, 5)
			tb.publish(t, tb.bundles)
			stream := words(c.stream...)
			chain, logged, err := build(tb.selection(len(c.want), stream), tb.p)
			if err != nil {
				t.Fatalf("chain: %v", err)
			}
			if len(chain) != len(c.want) || stream.Len() != 0 {
				t.Fatalf("chain of %d hops with %d bytes of the stream left, want %d and 0", len(chain), stream.Len(), len(c.want))
			}
			for i, node := range c.want {
				k := tb.keys[node]
				if chain[i].Addr != k.addr || !bytes.Equal(chain[i].StaticPub, k.onion) || !bytes.Equal(chain[i].LinkPub, k.link) {
					t.Fatalf("hop %d: %+v, want the keys of node %d, %s", i, chain[i], node, k.addr)
				}
			}
			asked := make([]int32, 5)
			asked[c.want[0]] = 1
			if got := tb.requests(); !slices.Equal(got, asked) {
				t.Fatalf("requests per node %v, want one at the entry, node %d, and none elsewhere", got, c.want[0])
			}
			lines := strings.Split(strings.TrimSuffix(logged, "\n"), "\n")
			if len(lines) != 6 || lines[5] != "5 of 5 listed nodes verified" {
				t.Fatalf("%d lines logged, want one per listed node and their count:\n%s", len(lines), logged)
			}
			if strings.Contains(logged, "descriptor until") {
				t.Fatalf("a drawn chain logs descriptor times, and the entry's own is the freshest:\n%s", logged)
			}
			for i, line := range lines[:5] {
				if !strings.HasPrefix(line, fmt.Sprintf("node relay-%d identity=", i+1)) {
					t.Fatalf("line %d is %q, want the listed order", i, line)
				}
			}
		})
	}
}

// 6, 4, 3: the entry is 6 mod 5 = 1 of the others 0 2 3 4, then 4 mod 4 = 0
// takes node 0 and 3 mod 3 = 0 takes node 2
func TestLogIsTheSameWhateverThePath(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	tb.publish(t, tb.bundles)
	first, logFirst, err := build(tb.selection(3, words(7, 6, 5)), tb.p)
	if err != nil {
		t.Fatal(err)
	}
	second, logSecond, err := build(tb.selection(3, words(6, 4, 3)), tb.p)
	if err != nil {
		t.Fatal(err)
	}
	for i, node := range []int{1, 0, 2} {
		if second[i].Addr != tb.addrs[node] {
			t.Fatalf("hop %d of the second chain is %s, want node %d", i, second[i].Addr, node)
		}
	}
	if first[0].Addr == second[0].Addr {
		t.Fatal("both chains start at one entry, the comparison shows nothing")
	}
	if logFirst != logSecond {
		t.Fatalf("the log depends on the path:\n%s\n%s", logFirst, logSecond)
	}
}

// a node off the path whose bundle does not pass counts against -missing
// like a node the entry leaves out, and the text of a refusal names no node;
// a fixed chain needs its own nodes only. 7, 6, 5 among the four usable nodes
// 1 2 3 4: 7 mod 5 = 2 is the entry, the second usable node; among 1 3 4,
// 6 mod 3 = 0 takes node 1 and 5 mod 2 = 1 takes node 4
func TestNodeOffThePathCountsAsLeftOut(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)

	bad := slices.Clone(tb.bundles)
	bad[0] = altered(t, tb.bundles[0])
	tb.publish(t, bad)
	chain, _, err := build(tb.selection(3, words(7, 6, 5)), tb.p)
	if !errors.Is(err, errTooFew) || namesAny(err.Error(), tb.addrs) || chain != nil {
		t.Fatalf("chain = %v, %v, want %v naming no node", chain, err, errTooFew)
	}
	s := tb.selection(3, words(7, 6, 5))
	s.missing = 1
	chain, _, err = build(s, tb.p)
	if err != nil || len(chain) != 3 || chain[0].Addr != tb.addrs[2] || chain[1].Addr != tb.addrs[1] || chain[2].Addr != tb.addrs[4] {
		t.Fatalf("chain with -missing 1 = %v, %v, want nodes 2, 1, 4", chain, err)
	}

	bad = slices.Clone(tb.bundles)
	bad[4] = altered(t, tb.bundles[4])
	tb.publish(t, bad)
	s = tb.selection(3, nil)
	s.fixed = true
	chain, _, err = build(s, tb.p)
	if err != nil || len(chain) != 3 {
		t.Fatalf("fixed chain = %v, %v, want the first three nodes though the fifth does not pass", chain, err)
	}

	bad = slices.Clone(tb.bundles)
	bad[1] = altered(t, tb.bundles[1])
	tb.publish(t, bad)
	s = tb.selection(3, nil)
	s.fixed, s.missing = true, 2
	chain, _, err = build(s, tb.p)
	if !errors.Is(err, pki.ErrDescSignature) || !strings.HasPrefix(err.Error(), "node "+tb.addrs[1]+": ") || chain != nil {
		t.Fatalf("fixed chain = %v, %v, want node %s: %v", chain, err, tb.addrs[1], pki.ErrDescSignature)
	}
}

// the entry may leave out as many nodes as -missing allows; the chain is then
// drawn among the nodes it serves, so a node left out is on no chain
func TestEntryMayLeaveOutABoundedNumberOfNodes(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	one := mirrorOf(t, tb.addrs[1:], tb.bundles[1:])
	for i := range tb.info {
		tb.info[i].mirror.Store(&one)
	}

	// 7 mod 5 = 2 is the entry, second of the served nodes 1 2 3 4; among the
	// others 1 3 4, 6 mod 3 = 0 takes node 1 and 5 mod 2 = 1 takes node 4
	s := tb.selection(3, words(7, 6, 5))
	s.missing = 1
	chain, logged, err := build(s, tb.p)
	if err != nil || len(chain) != 3 || chain[0].Addr != tb.addrs[2] || chain[1].Addr != tb.addrs[1] || chain[2].Addr != tb.addrs[4] {
		t.Fatalf("chain with one node left out = %v, %v, want nodes 2, 1, 4", chain, err)
	}
	if !strings.HasSuffix(logged, "4 of 5 listed nodes verified\n") {
		t.Fatalf("log: %s", logged)
	}
	for i := 0; i < 200; i++ {
		s := tb.selection(3, rand.Reader)
		s.missing = 1
		chain, _, err := build(s, tb.p)
		if err != nil {
			// node 0 was drawn as the entry and its mirror does not hold itself
			if !errors.Is(err, verify.ErrNoBundle) || namesAny(err.Error(), tb.addrs) {
				t.Fatalf("draw %d: %v", i, err)
			}
			continue
		}
		for _, hop := range chain {
			if hop.Addr == tb.addrs[0] {
				t.Fatalf("draw %d: the node left out is on the chain %v", i, chain)
			}
		}
	}

	two := mirrorOf(t, tb.addrs[2:], tb.bundles[2:])
	for i := range tb.info {
		tb.info[i].mirror.Store(&two)
	}
	s = tb.selection(3, words(7, 6, 5))
	s.missing = 1
	if _, _, err := build(s, tb.p); !errors.Is(err, errTooFew) || namesAny(err.Error(), tb.addrs) {
		t.Fatalf("two nodes left out with -missing 1 = %v, want %v naming no node", err, errTooFew)
	}
	s = tb.selection(3, words(7, 6, 5))
	s.missing = 2
	chain, _, err = build(s, tb.p)
	if err != nil || len(chain) != 3 {
		t.Fatalf("two nodes left out with -missing 2 = %v, %v", chain, err)
	}
	// five nodes for three hops spare two, so a larger -missing allows no more
	three := mirrorOf(t, tb.addrs[3:], tb.bundles[3:])
	tb.info[3].mirror.Store(&three)
	s = tb.selection(3, words(3, 0, 0))
	s.missing = 4
	if _, _, err := build(s, tb.p); !errors.Is(err, errTooFew) {
		t.Fatalf("three nodes left out = %v, want %v", err, errTooFew)
	}
}

// the client connects to the entry, so a bundle of its own that does not pass
// refuses the mirror whatever -missing allows, with a text that names no node.
// 7 mod 5 = 2 is the entry
func TestEntryWhoseOwnBundleFailsRefusesTheMirror(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	bad := slices.Clone(tb.bundles)
	bad[2] = altered(t, tb.bundles[2])
	tb.publish(t, bad)
	s := tb.selection(3, words(7, 6, 5))
	s.missing = 2
	chain, logged, err := build(s, tb.p)
	var failed *entryError
	if !errors.As(err, &failed) || !errors.Is(err, pki.ErrDescSignature) || chain != nil {
		t.Fatalf("chain = %v, %v, want the entry: %v", chain, err, pki.ErrDescSignature)
	}
	if err.Error() != "the entry: "+pki.ErrDescSignature.Error() || namesAny(err.Error(), tb.addrs) || logged != "" {
		t.Fatalf("refusal %q with the log %q names a node or says more than its class", err, logged)
	}

	// a mirror that does not hold the entry at all is the other way to lack it
	m := mirrorOf(t, slices.Delete(slices.Clone(tb.addrs), 2, 3), slices.Delete(slices.Clone(tb.bundles), 2, 3))
	tb.info[2].mirror.Store(&m)
	s = tb.selection(3, words(7, 6, 5))
	s.missing = 2
	if _, _, err := build(s, tb.p); !errors.Is(err, verify.ErrNoBundle) || !errors.As(err, &failed) {
		t.Fatalf("mirror without the entry = %v, want the entry: %v", err, verify.ErrNoBundle)
	}
}

func TestFixedChainNeedsItsOwnNodesOnly(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	m := mirrorOf(t, tb.addrs[:4], tb.bundles[:4])
	tb.info[0].mirror.Store(&m)
	s := tb.selection(3, nil)
	s.fixed = true
	chain, _, err := build(s, tb.p)
	if err != nil || len(chain) != 3 || chain[2].Addr != tb.addrs[2] {
		t.Fatalf("fixed chain with a node off it left out = %v, %v", chain, err)
	}

	m = mirrorOf(t, []string{tb.addrs[0], tb.addrs[2], tb.addrs[3], tb.addrs[4]}, [][]byte{tb.bundles[0], tb.bundles[2], tb.bundles[3], tb.bundles[4]})
	tb.info[0].mirror.Store(&m)
	s = tb.selection(3, nil)
	s.fixed, s.missing = true, 2
	chain, _, err = build(s, tb.p)
	if !errors.Is(err, verify.ErrNoBundle) || !strings.HasPrefix(err.Error(), "node "+tb.addrs[1]+": ") || chain != nil {
		t.Fatalf("fixed chain with its second node left out = %v, %v, want node %s: %v", chain, err, tb.addrs[1], verify.ErrNoBundle)
	}
}

// with a fixed chain the first listed node is the entry, and its own bundle
// must pass as well: one that fails or is missing refuses the mirror whatever
// -missing allows, before anything is logged
func TestFixedChainRefusesAnEntryItCannotVerify(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			tb := newTestbed(t, s, 5)
			for _, c := range []struct {
				name   string
				mirror []byte
				want   error
			}{
				{"altered", mirrorOf(t, tb.addrs, append([][]byte{altered(t, tb.bundles[0])}, tb.bundles[1:]...)), pki.ErrDescSignature},
				{"missing", mirrorOf(t, tb.addrs[1:], tb.bundles[1:]), verify.ErrNoBundle},
			} {
				tb.info[0].mirror.Store(&c.mirror)
				sel := tb.selection(3, nil)
				sel.fixed, sel.missing = true, 2
				chain, logged, err := build(sel, tb.p)
				if !errors.Is(err, c.want) || !strings.HasPrefix(err.Error(), "node "+tb.addrs[0]+": ") || chain != nil {
					t.Fatalf("%s bundle of the entry: chain = %v, %v, want node %s: %v", c.name, chain, err, tb.addrs[0], c.want)
				}
				if logged != "" {
					t.Fatalf("%s bundle of the entry: logged %q before the refusal", c.name, logged)
				}
			}
		})
	}
}

func TestFixedChainKeepsTheListedOrder(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	tb.publish(t, tb.bundles)
	s := tb.selection(3, iotest.ErrReader(errors.New("a fixed chain draws nothing")))
	s.fixed = true
	chain, logged, err := build(s, tb.p)
	if err != nil || len(chain) != 3 {
		t.Fatalf("fixed chain = %v, %v", chain, err)
	}
	for i := range chain {
		if chain[i].Addr != tb.addrs[i] || !bytes.Equal(chain[i].StaticPub, tb.keys[i].onion) {
			t.Fatalf("hop %d is %s, want the listed node %s", i, chain[i].Addr, tb.addrs[i])
		}
	}
	if got := tb.requests(); !slices.Equal(got, []int32{1, 0, 0, 0, 0}) {
		t.Fatalf("requests per node %v, want one at the first listed node", got)
	}
	if strings.Count(logged, "\n") != 6 || strings.Count(logged, "descriptor until") != 5 {
		t.Fatalf("a fixed chain verifies every listed node as well, logged:\n%s", logged)
	}
}

func TestStreamThatEndsGivesNoChain(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)
	tb.publish(t, tb.bundles)
	chain, _, err := build(tb.selection(3, words()), tb.p)
	if err == nil || chain != nil {
		t.Fatalf("chain without an entry draw = %v, %v", chain, err)
	}
	if got := tb.requests(); !slices.Equal(got, make([]int32, 5)) {
		t.Fatalf("requests per node %v, want none before the entry is drawn", got)
	}
	chain, _, err = build(tb.selection(3, words(7, 6)), tb.p)
	if !errors.Is(err, io.EOF) || chain != nil {
		t.Fatalf("chain with the last draw missing = %v, %v, want io.EOF and no chain", chain, err)
	}
}

func TestFailureOfTheEntryDoesNotNameIt(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, 5)

	_, logged, err := build(tb.selection(3, words(7, 6, 5)), tb.p)
	const unpublished = "the entry: no descriptors published, the node has no descriptor of its own in service"
	if err == nil || err.Error() != unpublished || logged != "" {
		t.Fatalf("chain = %v with the log %q, want %q and no line", err, logged, unpublished)
	}

	delete(tb.routes, infoAddr(t, tb.addrs[2]))
	tb.web.CloseIdleConnections()
	_, logged, err = build(tb.selection(3, words(7, 6, 5)), tb.p)
	if err == nil || err.Error() != "the entry: connection failed" || logged != "" {
		t.Fatalf("chain = %v with the log %q, want the entry: connection failed", err, logged)
	}

	big := bytes.Repeat([]byte{' '}, fetch.MaxMirror+1)
	tb.info[1].mirror.Store(&big)
	_, _, err = build(tb.selection(3, words(6, 4, 3)), tb.p)
	if err == nil || err.Error() != "the entry: "+fetch.ErrTooLarge.Error() || namesAny(err.Error(), tb.addrs) {
		t.Fatalf("chain = %v, want the entry: %v", err, fetch.ErrTooLarge)
	}

	s := tb.selection(3, nil)
	s.fixed = true
	_, _, err = build(s, tb.p)
	if err == nil || !strings.HasPrefix(err.Error(), "node "+tb.addrs[0]+": ") {
		t.Fatalf("fixed chain = %v, want the first listed node named", err)
	}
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
		{fmt.Errorf("%w: %d > %d", wire.ErrPayloadSize, 445, 444), wire.ErrPayloadSize.Error()},
		{errors.New("write tcp 10.244.0.9:51234->10.96.0.7:9000: broken pipe"), "connection failed"},
	} {
		drawn := selection{}.cause(c.err)
		if drawn != c.want || strings.Contains(drawn, "10.") || strings.Contains(drawn, "relay-") {
			t.Errorf("cause of %q with a drawn chain is %q, want %q", c.err, drawn, c.want)
		}
		if fixed := (selection{fixed: true}).cause(c.err); fixed != c.err.Error() {
			t.Errorf("cause of %q with a fixed chain is %q, want the error itself", c.err, fixed)
		}
	}
}

// the line and the code of a refusal are fixed texts: they name the check the
// reply failed and nothing of the circuit
func TestEndingOfACircuit(t *testing.T) {
	for _, c := range []struct {
		refused error
		code    int
		line    string
	}{
		{nil, 1, "circuit closed"},
		{client.ErrReplyHeader, 3, "circuit closed: client: reply refused: bad header"},
		{client.ErrReplyNotOpened, 3, "circuit closed: client: reply refused: did not open"},
		{client.ErrReplyOutOfTurn, 3, "circuit closed: client: reply refused: out of turn"},
		{client.ErrReplyUnsolicited, 3, "circuit closed: client: reply refused: more replies than cells written"},
		{client.ErrReplyFrame, 3, "circuit closed: client: reply refused: link: frame did not open"},
	} {
		if code, line := ending(c.refused); code != c.code || line != c.line {
			t.Errorf("ending(%v) = %d, %q, want %d, %q", c.refused, code, line, c.code, c.line)
		}
	}
}

// a circuit that carries some round trips and then ends the way the test says
type endingCircuit struct {
	answered int
	// how it ends: a Send that fails, or with nil the reply channel closing
	sendErr error
	refused error
	sends   int
	replies chan []byte
}

func (c *endingCircuit) Send(payload []byte) error {
	c.sends++
	switch {
	case c.sends <= c.answered:
		c.replies <- payload
	case c.sendErr != nil:
		return c.sendErr
	default:
		close(c.replies)
	}
	return nil
}

func (c *endingCircuit) Replies() <-chan []byte { return c.replies }

func (c *endingCircuit) Refused() error { return c.refused }

// a refusal gives code 3 and its class whichever way the loop met the end of
// the circuit, a failed send or the closed reply channel, and whatever the
// chain selection; without a refusal the same two ends give code 1
func TestExchangeEndsWithTheCodeAndLineOfTheCircuit(t *testing.T) {
	brokenPipe := errors.New("write tcp 10.244.0.9:51234->10.96.0.7:9000: broken pipe")
	for _, c := range []struct {
		name     string
		count    int
		answered int
		sendErr  error
		refused  error
		fixed    bool
		code     int
		line     string
	}{
		{"every message answered", 2, 2, nil, nil, false, 0, ""},
		{"reply channel closed over a refusal", 1, 0, nil, client.ErrReplyOutOfTurn, false, 3, "circuit closed: client: reply refused: out of turn"},
		{"reply channel closed with no refusal", 1, 0, nil, nil, false, 1, "circuit closed"},
		{"send failed on the close of a refusal", 1, 0, brokenPipe, client.ErrReplyNotOpened, false, 3, "circuit closed: client: reply refused: did not open"},
		{"send failed on the close of a refusal, fixed chain", 1, 0, brokenPipe, client.ErrReplyNotOpened, true, 3, "circuit closed: client: reply refused: did not open"},
		{"send failed with no refusal", 1, 0, brokenPipe, nil, false, 1, "send: connection failed"},
		{"send failed with no refusal, fixed chain", 1, 0, brokenPipe, nil, true, 1, "send: " + brokenPipe.Error()},
		{"send refused after the far side closed", 1, 0, client.ErrCircuitClosed, nil, false, 1, "circuit closed"},
		{"send refused after the far side closed, fixed chain", 1, 0, client.ErrCircuitClosed, nil, true, 1, "circuit closed"},
		{"send refused after a frame that did not open", 1, 0, client.ErrCircuitClosed, client.ErrReplyFrame, false, 3, "circuit closed: client: reply refused: link: frame did not open"},
		{"send failed on a refusal after a round trip, endless count", 0, 1, brokenPipe, client.ErrReplyHeader, false, 3, "circuit closed: client: reply refused: bad header"},
		{"reply channel closed over a refusal after two round trips", 5, 2, nil, client.ErrReplyUnsolicited, false, 3, "circuit closed: client: reply refused: more replies than cells written"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logged bytes.Buffer
			circuit := &endingCircuit{answered: c.answered, sendErr: c.sendErr, refused: c.refused, replies: make(chan []byte, 1)}
			x := exchange{c: circuit, logger: log.New(&logged, "", 0), message: []byte("ping"), count: c.count, wait: 5 * time.Second, cause: selection{fixed: c.fixed}.cause}
			code, line := x.run()
			if code != c.code || line != c.line {
				t.Fatalf("run = %d, %q, want %d, %q", code, line, c.code, c.line)
			}
			if got := strings.Count(logged.String(), "round trip 4 bytes"); got != c.answered {
				t.Fatalf("%d round trips logged, want %d:\n%s", got, c.answered, logged.String())
			}
		})
	}
}

// a circuit whose exit answers each message the way the test says
type echoCircuit struct {
	answer  func(n int, payload []byte)
	sends   int
	replies chan []byte
}

func (c *echoCircuit) Send(payload []byte) error {
	c.sends++
	c.answer(c.sends, bytes.Clone(payload))
	return nil
}

func (c *echoCircuit) Replies() <-chan []byte { return c.replies }

func (c *echoCircuit) Refused() error { return nil }

func echoTimes(t *testing.T, logged string) []time.Duration {
	t.Helper()
	var out []time.Duration
	for line := range strings.Lines(logged) {
		if _, took, ok := strings.Cut(strings.TrimSpace(line), "round trip 4 bytes in "); ok {
			d, err := time.ParseDuration(took)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, d)
		}
	}
	return out
}

// the reply to every message comes once the next one is out, so after the
// 200 ms its own message waited. Its time counts from its own message, not from
// the next one, and only the last message stays without a reply
func TestLateReplyCountsForItsOwnMessage(t *testing.T) {
	const wait = 200 * time.Millisecond
	c := &echoCircuit{replies: make(chan []byte, 8)}
	var held []byte
	c.answer = func(_ int, payload []byte) {
		if held != nil {
			c.replies <- held
		}
		held = payload
	}
	var logged bytes.Buffer
	x := exchange{c: c, logger: log.New(&logged, "", 0), message: []byte("ping"), count: 4, wait: wait}
	code, line := x.run()
	if code != 1 || line != "1 of 4 messages got no reply" {
		t.Errorf("run = %d, %q", code, line)
	}
	trips := echoTimes(t, logged.String())
	if len(trips) != 3 || strings.Count(logged.String(), "no reply within 200ms") != 4 {
		t.Fatalf("want 3 round trips and 4 waits run out:\n%s", logged.String())
	}
	for _, d := range trips {
		if d < wait {
			t.Errorf("a round trip of %v, its message had waited %v", d, wait)
		}
	}
}

// a bounded run is a success only when every message was answered by its own
// text; an answer to nothing, a repeat among them, counts for no message
func TestBoundedRunFailsWithoutItsReplies(t *testing.T) {
	for _, c := range []struct {
		name  string
		each  func(n int, payload []byte) [][]byte
		trips int
		code  int
		line  string
	}{
		{"every message answered", func(_ int, b []byte) [][]byte { return [][]byte{b} }, 3, 0, ""},
		{"no reply at all", func(int, []byte) [][]byte { return nil }, 0, 1, "3 of 3 messages got no reply"},
		{"one lost on the way", func(n int, b []byte) [][]byte {
			if n == 2 {
				return nil
			}
			return [][]byte{b}
		}, 2, 1, "1 of 3 messages got no reply"},
		{"the first reply again and again", func(_ int, b []byte) [][]byte { return [][]byte{append(make([]byte, 4), b[4:]...)} }, 1, 1, "2 of 3 messages got no reply"},
		{"another text", func(_ int, b []byte) [][]byte { return [][]byte{append(b, '!')} }, 0, 1, "3 of 3 messages got no reply"},
		{"replies shorter than the number", func(int, []byte) [][]byte { return [][]byte{{}, {1}} }, 0, 1, "3 of 3 messages got no reply"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ec := &echoCircuit{replies: make(chan []byte, 8)}
			ec.answer = func(n int, payload []byte) {
				for _, b := range c.each(n, payload) {
					ec.replies <- b
				}
			}
			var logged bytes.Buffer
			x := exchange{c: ec, logger: log.New(&logged, "", 0), message: []byte("ping"), count: 3, wait: 300 * time.Millisecond}
			if code, line := x.run(); code != c.code || line != c.line || len(echoTimes(t, logged.String())) != c.trips {
				t.Fatalf("run = %d, %q, want %d, %q and %d round trips:\n%s", code, line, c.code, c.line, c.trips, logged.String())
			}
		})
	}
}

// the slot of a schedule slower than 5 s must not count as a lost reply: 5 s
// and one rate of 6 s, then two jitters of 1 s on top
func TestWaitCoversTheSlotOfTheMessage(t *testing.T) {
	for _, c := range []struct {
		mode         string
		rate, jitter time.Duration
		want         time.Duration
	}{
		{modeImmediate, 6 * time.Second, 0, 5 * time.Second},
		{modeImmediate, 6 * time.Second, time.Second, 6 * time.Second},
		{modeFixed, 6 * time.Second, 0, 11 * time.Second},
		{modeFixed, 6 * time.Second, time.Second, 13 * time.Second},
	} {
		x := newExchange(nil, nil, peerFlags{mode: c.mode, rate: c.rate, jitter: c.jitter}, nil)
		if x.wait != c.want {
			t.Errorf("mode %s, rate %v, jitter %v: %v, want %v", c.mode, c.rate, c.jitter, x.wait, c.want)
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

// the client process against an entry played by the test. No node behind the
// entry is needed: the entry alone decides what reaches the client's link
func TestProcessExitsWithTheCodeOfTheCircuitEnd(t *testing.T) {
	reply := func(shift uint64) func(*link.Conn, uint64) error {
		return func(conn *link.Conn, inbound uint64) error {
			cell, err := wire.NewCell(wire.Header{Kind: wire.KindData, Circuit: inbound + shift}, make([]byte, wire.BodySize))
			if err != nil {
				return err
			}
			return conn.WriteCell(cell)
		}
	}
	for _, c := range []struct {
		name string
		kem  link.KEM
		// what the entry does once the first message has reached it
		answer func(conn *link.Conn, inbound uint64) error
		code   int
		line   string
	}{
		{"a reply nobody sealed", link.KEMMLKEM1024, reply(0), 3, "circuit closed: client: reply refused: did not open"},
		{"a reply under another identifier", link.KEMMLKEM1024, reply(1), 3, "circuit closed: client: reply refused: bad header"},
		{"the entry closes the link", link.KEMMLKEM1024, func(conn *link.Conn, _ uint64) error { return conn.Close() }, 1, "circuit closed"},
		{"the entry closes a classical link", link.KEMNone, func(conn *link.Conn, _ uint64) error { return conn.Close() }, 1, "circuit closed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := provider(t, jcrypto.SuiteC25519)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			linkPriv, linkPub, err := p.GenerateEphemeral()
			if err != nil {
				t.Fatal(err)
			}
			defer linkPriv.Release()

			addrs := []string{ln.Addr().String(), "127.0.0.2:9000", "127.0.0.3:9000"}
			bundles := make([][]byte, len(addrs))
			for i := range addrs {
				linkKey := agreementKey(t, p)
				if i == 0 {
					linkKey = linkPub
				}
				if bundles[i], err = pki.Unsigned(p, linkKey, agreementKey(t, p)); err != nil {
					t.Fatal(err)
				}
			}
			info, at := serveInfo(t, nil)
			mirror := mirrorOf(t, addrs, bundles)
			info.mirror.Store(&mirror)
			_, infoPort, err := net.SplitHostPort(at)
			if err != nil {
				t.Fatal(err)
			}

			entry := make(chan error, 1)
			go func() {
				entry <- func() error {
					raw, err := ln.Accept()
					if err != nil {
						return err
					}
					defer raw.Close()
					conn, err := link.AcceptWithConfig(raw, p, link.AcceptConfig{Local: link.Local{StaticPriv: linkPriv, StaticPub: linkPub, Identity: nil}, AllowAnonymous: true, KEM: c.kem})
					if err != nil {
						return err
					}
					defer conn.Close()
					var setup, cell wire.Cell
					if err := conn.ReadCell(&setup); err != nil {
						return err
					}
					hdr, err := setup.Header()
					if err != nil {
						return err
					}
					if err := conn.ReadCell(&cell); err != nil {
						return err
					}
					if err := c.answer(conn, hdr.Circuit); err != nil {
						return err
					}
					// the link stays open until the client has made its own end
					for conn.ReadCell(&cell) == nil {
					}
					return nil
				}()
			}()

			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			args := []string{"-nodes", strings.Join(addrs, ","), "-fixed-chain", "-info-port", infoPort,
				"-suite", jcrypto.SuiteC25519.String(), "-auth=false", "-harden=false", "-keymem", "none", "-count", "1"}
			// the hybrid cases leave the flag to its default
			if c.kem == link.KEMNone {
				args = append(args, "-link-kem", c.kem.String())
			}
			cmd := exec.CommandContext(ctx, self, args...)
			cmd.Env = append(os.Environ(), asClient+"=1")
			out, err := cmd.CombinedOutput()
			_ = ln.Close()
			if cmd.ProcessState == nil {
				t.Fatalf("the client did not run: %v", err)
			}
			if err := <-entry; err != nil {
				t.Fatalf("the entry: %v\n%s", err, out)
			}

			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			// a log line is the date, the time and the text
			last := strings.SplitN(strings.TrimSpace(lines[len(lines)-1]), " ", 3)
			if code := cmd.ProcessState.ExitCode(); code != c.code || len(last) != 3 || last[2] != c.line {
				t.Fatalf("exit code %d, want %d and the last line %q:\n%s", code, c.code, c.line, out)
			}
			if !strings.Contains(string(out), ", link_kem="+c.kem.String()+"\n") ||
				strings.Contains(string(out), "WARNING: -link-kem none") != (c.kem == link.KEMNone) {
				t.Fatalf("the client does not name its link KEM %s:\n%s", c.kem, out)
			}
		})
	}
}
