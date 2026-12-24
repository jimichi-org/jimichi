package pki

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/wire"
)

// a node of a CA whose keys are the same in every fuzzing process
type fuzzNode struct {
	p              jcrypto.CryptoProvider
	pol            Policy
	addr           string
	bundle, second []byte
	// an ordinary refresh of bundle, which contradicts second as well
	refreshed []byte
	// a consistent bundle whose certificate names the CA and is not signed by it
	selfIssued []byte
	// another certificate of the same identity
	reissued []byte
}

func fuzzNodes(f *testing.F) []fuzzNode {
	f.Helper()
	var out []fuzzNode
	for _, st := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p, err := suite.New(st)
		if err != nil {
			f.Fatal(err)
		}
		providertest.FixedRandom(1, func() {
			e := newEnv(f, p)
			n := e.node(f, "relay-1")
			first := n.bundle(f, t0, time.Hour)
			again, err := e.ca.Issue(requestFor(f, n.id, n.name, n.addr), t0, until)
			if err != nil {
				f.Fatal(err)
			}
			// another onion key in the same epoch, which a node never signs
			n.id.SetKeys(n.onion, agreementKey(f, p), 0)
			second := n.bundle(f, t0.Add(time.Second), time.Hour)
			n.id.SetKeys(n.onion, n.onion, 0)
			refreshed := n.bundle(f, t0.Add(2*time.Second), time.Hour)

			own := *n.cert
			if own.Sig, err = newEnv(f, p).ca.sign(certDomain, own.body()); err != nil {
				f.Fatal(err)
			}
			impostor := &node{p: p, id: n.id, raw: own.Marshal(), onion: n.onion}
			selfIssued := impostor.pack(f, impostor.descriptor(t0, t0.Add(time.Hour)))
			out = append(out, fuzzNode{p: p, pol: e.pol, addr: n.addr, bundle: first, second: second,
				refreshed: refreshed, selfIssued: selfIssued, reissued: again.Marshal()})
		})
	}
	return out
}

func FuzzParseBundle(f *testing.F) {
	for _, n := range fuzzNodes(f) {
		f.Add(n.bundle)
		b, err := ParseBundle(n.bundle)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(Bundle{V: Version, Suite: b.Suite, Descriptor: b.Descriptor}.Marshal())
	}
	f.Add([]byte(`{"v":1,"suite":"c25519","cert":"","descriptor":"AA=="}`))
	f.Add([]byte(`{"V":1,"suite":"c25519","cert":"","descriptor":"AA=="}`))
	f.Add([]byte(`{"v":1,"suite":"c25519","cert":"","descriptor":"AB=="}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, err := ParseBundle(raw)
		if err != nil {
			return
		}
		if !bytes.Equal(b.Marshal(), raw) {
			t.Fatalf("%s is accepted and encodes again as %s", raw, b.Marshal())
		}
		if b.V != Version || b.Suite == "" || len(b.Descriptor) == 0 {
			t.Fatalf("%s is accepted as %+v", raw, b)
		}
	})
}

// a bundle passes only as the node and its CA signed it and only at the address
// of the node. The input is written over the certificate and the descriptor
// inside, so the checks behind the encoding are reached. A certificate changed
// that way already fails on its hash in the descriptor, so the signature of the
// CA is held by the self-issued bundle, where everything else agrees
func FuzzVerifyStatement(f *testing.F) {
	nodes := fuzzNodes(f)
	for i, onGOST := range []bool{false, true} {
		f.Add(onGOST, false, false, []byte{}, []byte{}, []byte{})
		f.Add(onGOST, true, false, []byte{}, []byte{}, []byte{})
		f.Add(onGOST, false, true, []byte{}, []byte{}, []byte{})
		f.Add(onGOST, false, false, nodes[i].reissued, []byte{}, []byte{})
		f.Add(onGOST, false, false, []byte{Version, 3}, []byte{}, []byte{})
		f.Add(onGOST, false, false, []byte{}, []byte{Version, 1, 0, 0, 0, 9}, []byte{})
		f.Add(onGOST, false, false, []byte{}, []byte{}, []byte("\n"))
	}
	f.Fuzz(func(t *testing.T, onGOST, selfIssued, elsewhere bool, cert, desc, tail []byte) {
		n := nodes[0]
		if onGOST {
			n = nodes[1]
		}
		base, addr := n.bundle, n.addr
		if selfIssued {
			base = n.selfIssued
		}
		if elsewhere {
			addr = addrOf("relay-2")
		}
		b, err := ParseBundle(base)
		if err != nil {
			t.Fatal(err)
		}
		copy(b.Cert, cert)
		copy(b.Descriptor, desc)
		raw := append(b.Marshal(), tail...)
		genuine := bytes.Equal(raw, n.bundle)
		v, err := VerifyStatement(n.p, n.pol, addr, raw)
		if (genuine && !elsewhere) != (err == nil) {
			t.Fatalf("a genuine bundle is %v, asked for at another address %v, VerifyStatement says %v", genuine, elsewhere, err)
		}
		if err == nil && (v.Addr != n.addr || v.Name != "relay-1") {
			t.Fatalf("the bundle names %s at %s", v.Name, v.Addr)
		}
		if u, err := Unverified(n.p, addr, raw); genuine && err != nil || err == nil && len(u.Identity) != 0 {
			t.Fatalf("read without the signatures: %+v, %v", u, err)
		}
	})
}

// a proof stands only for two bundles the node signed that contradict each
// other, whatever their order: an ordinary refresh proves nothing against it
func FuzzVerifyConflict(f *testing.F) {
	nodes := fuzzNodes(f)
	for i, n := range nodes {
		f.Add(i == 1, n.bundle, n.second)
		f.Add(i == 1, n.second, n.bundle)
		f.Add(i == 1, n.bundle, n.bundle)
		f.Add(i == 1, n.bundle, n.refreshed)
		f.Add(i == 1, n.refreshed, n.bundle)
		f.Add(i == 1, n.refreshed, n.second)
	}
	f.Fuzz(func(t *testing.T, onGOST bool, a, b []byte) {
		n := nodes[0]
		if onGOST {
			n = nodes[1]
		}
		honest := func(raw []byte) bool { return bytes.Equal(raw, n.bundle) || bytes.Equal(raw, n.refreshed) }
		genuine := honest(a) && bytes.Equal(b, n.second) || honest(b) && bytes.Equal(a, n.second)
		c, err := VerifyConflict(n.p, n.pol, n.addr, Proof{A: a, B: b})
		if honest(a) && honest(b) && !errors.Is(err, ErrNoConflict) {
			t.Fatalf("two consistent bundles of a node: %v", err)
		}
		if genuine != (err == nil) {
			t.Fatalf("a genuine proof is %v, VerifyConflict says %v", genuine, err)
		}
		if err == nil && (c.Rule != RuleOnionKeyPerEpoch || c.Addr != n.addr || bytes.Compare(c.Proof.A, c.Proof.B) >= 0) {
			t.Fatalf("the proof reads as %s at %s", c.Rule, c.Addr)
		}
	})
}

func FuzzParseAnchor(f *testing.F) {
	for _, n := range fuzzNodes(f) {
		f.Add(n.pol.Anchor.String())
	}
	f.Add("c25519:AA==\n")
	f.Add("c25519:AB==")
	f.Add("gost:")
	f.Fuzz(func(t *testing.T, s string) {
		a, err := ParseAnchor(s)
		if err != nil {
			return
		}
		if a.String() != s || !knownSuite(a.Suite) || len(a.Pub) == 0 || len(a.Pub) > maxKey {
			t.Fatalf("%q is accepted as %q", s, a.String())
		}
	})
}

func FuzzParseRoster(f *testing.F) {
	for _, n := range fuzzNodes(f) {
		r := Roster{Anchor: n.pol.Anchor}
		for _, name := range []string{"relay-1", "relay-2", "relay-3"} {
			r.Nodes = append(r.Nodes, RosterNode{Name: name, Addr: addrOf(name)})
		}
		f.Add(r.Marshal())
		r.Nodes = append(r.Nodes, RosterNode{Name: "relay-4", Addr: "relay-1.jimichi.svc.cluster.local:9001"})
		f.Add(r.Marshal())
		for i := 5; len(r.Marshal()) <= MaxRoster; i++ {
			name := fmt.Sprintf("relay-%d", i)
			r.Nodes = append(r.Nodes, RosterNode{Name: name, Addr: addrOf(name)})
		}
		r.Nodes[3].Addr = addrOf("relay-4")
		f.Add(r.Marshal())
	}
	f.Add([]byte(`{"anchor":"c25519:AA==","nodes":[{"name":"a","addr":"a:1"}]}`))
	f.Add([]byte(`{"anchor":"c25519:AA==","nodes":[{"name":"a","addr":"a:1"},{"name":"a","addr":"b:1"}]}`))
	f.Add([]byte(`{"anchor":"c25519:AA==","nodes":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := ParseRoster(raw)
		if err != nil {
			return
		}
		if !bytes.Equal(r.Marshal(), raw) || len(raw) > MaxRoster || len(r.Nodes) == 0 {
			t.Fatalf("%s is accepted and encodes again as %s", raw, r.Marshal())
		}
		names, hosts := map[string]bool{}, map[string]bool{}
		for _, n := range r.Nodes {
			host, _, err := net.SplitHostPort(n.Addr)
			if err != nil || !ValidName(n.Name) || !ValidAddr(n.Addr) || names[n.Name] || hosts[host] {
				t.Fatalf("%s is accepted with %+v", raw, n)
			}
			names[n.Name], hosts[host] = true, true
			if !r.Has(n.Name, n.Addr) {
				t.Fatalf("%+v is not in its own roster", n)
			}
		}
	})
}

// an address that passes names in a URL the host and the port it names on its
// own, and nothing else
func FuzzValidAddr(f *testing.F) {
	for _, s := range []string{addrOf("relay-1"), "127.0.0.1:9000", "[2001:db8::1]:9000", "[::ffff:1.2.3.4]:1", "127.1:80", "a.0x7f:1",
		"[a]:1", "[127.0.0.1]:9000", "[0a]:9", "Relay:9000", "relay.:9000", "relay:09000", "relay:65536", "relay:0",
		"[fe80::1%eth0]:1", "user@relay:1", "relay/x:1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !ValidAddr(s) {
			return
		}
		host, port, err := net.SplitHostPort(s)
		if err != nil || net.JoinHostPort(host, port) != s || len(s) > wire.AddrSize || strings.ToLower(s) != s {
			t.Fatalf("%q is taken as host %q and port %q: %v", s, host, port, err)
		}
		u, err := url.Parse("http://" + s + "/descriptor")
		if err != nil || u.Host != s || u.Hostname() != host || u.Port() != port || u.Path != "/descriptor" || u.User != nil || u.RawQuery != "" {
			t.Fatalf("%q reads in a URL as %+v: %v", s, u, err)
		}
		if ip := net.ParseIP(host); ip != nil && ip.String() != host {
			t.Fatalf("%q is a second spelling of %s", host, ip)
		}
	})
}
