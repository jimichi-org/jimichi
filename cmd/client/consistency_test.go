package main

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/pki"
)

// node 3 is under proof: its listed bundle and one it signed a second later in
// the same epoch with another onion key. With -consistency the client verifies
// both under its anchor, refuses node 3 and counts it apart from -missing, so
// the list is four long and -missing 0 allows min(0, 4 - 3) = 0 absent nodes,
// which is what there is. The mailbox is node 4. Over every outcome of the two
// draws, the entry among 0 1 2 3 and the middle hop among the 2 usable others:
// 3 entries x 2 = 6 distinct chains, none through node 3, and the 2 outcomes
// that draw node 3 as the entry refuse the mirror without naming it
func TestNodeUnderProofIsRefusedAndCountedApart(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			tb := newTestbed(t, s, 5)
			const refused, exit = 3, 4
			tb.publishWithProofs(t, map[int]*pki.Proof{refused: tb.proofAgainst(t, refused, agreementKey(t, tb.p))})

			chains := map[string]bool{}
			var refusals int
			eachStream([]int{4, 2}, func(values []uint64) {
				stream := words(values...)
				sel := tb.selection(3, stream)
				sel.missing = 0
				chain, err := tb.build(t, sel, exit)
				entry := int(values[0] % 4)
				if entry == refused {
					var failed *entryError
					if !errors.Is(err, pki.ErrConflict) || !errors.As(err, &failed) || peerCause(err) != "the entry: "+pki.ErrConflict.Error() {
						t.Fatalf("the refused node as the entry: %v, want the entry: %v", err, pki.ErrConflict)
					}
					if stream.Len() != 8 {
						t.Fatalf("the refused node as the entry: %d bytes of the stream left", stream.Len())
					}
					refusals++
					return
				}
				path := tb.path(chain)
				if err != nil || len(path) != 3 || path[0] != entry || path[2] != exit || slices.Contains(path, refused) || stream.Len() != 0 {
					t.Fatalf("stream %v: chain = %v, %v, %d bytes left", values, path, err, stream.Len())
				}
				chains[fmt.Sprint(path)] = true
			})
			if len(chains) != 6 || refusals != 2 {
				t.Fatalf("%d distinct chains and %d refusals, want 6 and 2", len(chains), refusals)
			}
			// each of the four is the entry in 2 of the 8 outcomes, the refused one
			// too: the mirror is fetched before it is read
			if got := tb.requests(); !slices.Equal(got, []int32{2, 2, 2, 2, 0}) {
				t.Fatalf("requests per node %v, want 2 at each but the mailbox", got)
			}
			view, err := tb.selection(3, nil).mirror(t.Context(), tb.p, 0)
			if err != nil || !slices.Equal(view.Refused(), []bool{false, false, false, true, false}) {
				t.Fatalf("refused %v, %v, want node 3 alone", view.Refused(), err)
			}
		})
	}
}

// node 3 is one the entry does not serve, within -missing: 5 listed, 3 hops, so
// -missing 0 allows min(0, 5 - 3) = 0 absent and there is 1, -missing 1 allows
// 1. The stream takes entry 0, then the first of the usable others 1 2 but the
// mailbox, node 4: the chain 0 1 4
func countsAsNotServed(t *testing.T, tb *testbed, consistency bool) {
	t.Helper()
	sel := tb.selection(3, words(pick(4, 0), pick(2, 0)))
	sel.consistency, sel.missing = consistency, 0
	if _, err := tb.build(t, sel, 4); !errors.Is(err, errTooFew) || peerCause(err) != errTooFew.Error()+": 1 of 5 listed nodes, at most 0 may be" {
		t.Fatalf("-missing 0: %v", err)
	}
	sel = tb.selection(3, words(pick(4, 0), pick(2, 0)))
	sel.consistency, sel.missing = consistency, 1
	if chain, err := tb.build(t, sel, 4); err != nil || !slices.Equal(tb.path(chain), []int{0, 1, 4}) {
		t.Fatalf("-missing 1: chain = %v, %v, want 0 1 4", tb.path(chain), err)
	}
}

// with -consistency=false a proof item is a node the entry does not serve
func TestWithoutConsistencyAProofIsANodeNotServed(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			tb := newTestbed(t, s, 5)
			tb.publishWithProofs(t, map[int]*pki.Proof{3: tb.proofAgainst(t, 3, agreementKey(t, tb.p))})
			countsAsNotServed(t, tb, false)
		})
	}
}

// two consistent bundles of a node, its listed one and a re-signing with the
// same onion key, are no proof: with -consistency the node counts as not
// served, and a fixed chain through it reports the class
func TestProofOfConsistentBundlesCountsAsNotServed(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			tb := newTestbed(t, s, 5)
			tb.publishWithProofs(t, map[int]*pki.Proof{3: tb.proofAgainst(t, 3, tb.keys[3].onion)})
			countsAsNotServed(t, tb, true)

			tb.publishWithProofs(t, map[int]*pki.Proof{1: tb.proofAgainst(t, 1, tb.keys[1].onion)})
			sel := tb.selection(3, nil)
			sel.fixed = true
			_, err := tb.build(t, sel, 2)
			fixedChainFailure(t, err, pki.ErrNoConflict)
		})
	}
}

// a node of a fixed chain under proof refuses the chain with its class, neither
// the node nor the rule the pair breaks named; a node under proof off the chain
// is in nobody's way
func TestFixedChainThroughARefusedNodeNamesTheClass(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			tb := newTestbed(t, s, 5)
			for refused := range 5 {
				tb.publishWithProofs(t, map[int]*pki.Proof{refused: tb.proofAgainst(t, refused, agreementKey(t, tb.p))})
				sel := tb.selection(3, nil)
				sel.fixed, sel.missing = true, 0
				chain, err := tb.build(t, sel, 2)
				if refused < 3 {
					fixedChainFailure(t, err, pki.ErrConflict)
				} else if err != nil || !slices.Equal(tb.path(chain), []int{0, 1, 2}) {
					t.Fatalf("fixed chain with node %d under proof: %v, %v", refused, tb.path(chain), err)
				}
			}
		})
	}
}

// the mailbox under proof is an exit the mirror does not hold, on the first
// chain and on a rebuild alike, and the text stays the one of a mailbox left
// out; a middle node under proof is counted apart, so -missing 0 still draws
// among the usable others: entry 0, exit 4, node 2 refused leaves 1 and 3 for
// the middle, and the first of them is node 1
func TestPeerRouteRefusesAMailboxUnderProof(t *testing.T) {
	tb := newTestbed(t, jcrypto.SuiteC25519, bedNodes)
	against := func(i int) *pki.Proof { return tb.proofAgainst(t, i, agreementKey(t, tb.p)) }

	tb.publishWithProofs(t, map[int]*pki.Proof{bedExit: against(bedExit)})
	for _, consistency := range []bool{true, false} {
		var d dialLog
		var out bytes.Buffer
		r := newRoute(tb, words(pick(4, rogue)), &d, &out)
		r.sel.consistency = consistency
		_, err := r.first(t.Context())
		if !errors.Is(err, errNoMailbox) || err.Error() != "the entry holds no bundle for the mailbox" || r.draws != 0 || len(d.chains) != 0 {
			t.Fatalf("consistency %v, first: %v after %d draws and %d dials", consistency, err, r.draws, len(d.chains))
		}
	}

	tb.publish(t, tb.bundles)
	var d dialLog
	var out bytes.Buffer
	r := newRoute(tb, words(pick(4, rogue), pick(3, 0)), &d, &out)
	c, err := r.first(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	end(c)
	tb.publishWithProofs(t, map[int]*pki.Proof{bedExit: against(bedExit)})
	for range 3 {
		if _, err := r.rebuild(t.Context()); !errors.Is(err, errNoMailbox) || r.draws != 1 {
			t.Fatalf("rebuild over a mirror with the mailbox under proof: %v, %d draws", err, r.draws)
		}
	}
	if !strings.Contains(out.String(), "circuit rebuild failed: the entry holds no bundle for the mailbox") || namesAny(out.String(), tb.addrs) {
		t.Fatalf("log %q", out.String())
	}

	tb.publishWithProofs(t, map[int]*pki.Proof{honestOne: against(honestOne)})
	d = dialLog{}
	out.Reset()
	r = newRoute(tb, words(pick(4, rogue), pick(2, 0)), &d, &out)
	r.sel.missing = 0
	c, err = r.first(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.chains[0], []int{rogue, colluder, bedExit}) {
		t.Fatalf("dialled %v, want the chain 0 1 4", d.chains[0])
	}
	for range 3 {
		d.answer(t, c)
		end(c)
		if c, err = r.rebuild(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	end(c)
	for i, chain := range d.chains {
		if slices.Contains(chain, honestOne) {
			t.Fatalf("dial %d took the refused node: %v", i, chain)
		}
	}
	if out.Len() != 0 {
		t.Fatalf("rebuilds of the same chain logged %q", out.String())
	}
}

// -consistency sets the least descriptor life a client takes, 16 min, and
// only together with -auth; a descriptor of 15 min then fails as a node left
// out, with its class, and passes without the flag
func TestTrustPolicyFloorsTheLifeWithConsistency(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			tb := newTestbed(t, s, 3)
			anchor := tb.trust.Anchor.String()
			for _, c := range []struct {
				auth, consistency bool
				minLife           time.Duration
			}{
				{true, true, pki.MinDescriptorLife},
				{true, false, 0},
				{false, true, 0},
				{false, false, 0},
			} {
				ca := anchor
				if !c.auth {
					ca = ""
				}
				pol, err := trustPolicy(c.auth, ca, s, pki.Skew, c.consistency)
				if err != nil || pol.MinLife != c.minLife || (len(pol.Anchor.Pub) > 0) != c.auth {
					t.Fatalf("auth %v consistency %v: %+v, %v, want MinLife %v", c.auth, c.consistency, pol, err, c.minLife)
				}
			}

			short := slices.Clone(tb.bundles)
			short[1] = tb.resigned(t, 1, tb.keys[1].onion, t0, 15*time.Minute)
			tb.publish(t, short)
			for _, consistency := range []bool{true, false} {
				trust, err := trustPolicy(true, anchor, s, pki.Skew, consistency)
				if err != nil {
					t.Fatal(err)
				}
				sel := tb.selection(3, nil)
				sel.fixed, sel.trust, sel.consistency = true, trust, consistency
				chain, err := tb.build(t, sel, 2)
				if consistency {
					fixedChainFailure(t, err, pki.ErrDescLife)
				} else if err != nil || !slices.Equal(tb.path(chain), []int{0, 1, 2}) {
					t.Fatalf("consistency off: chain = %v, %v, want the 15 min descriptor taken", tb.path(chain), err)
				}
			}
		})
	}
}

// the three new failures are classes of their own in the texts a drawn chain
// reports, so none of them falls back to connection failed or names a node
func TestConsistencyFailuresAreKnownClasses(t *testing.T) {
	addr := "relay-3.jimichi.svc.cluster.local:9000"
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("node %s: %w: two onion keys in one epoch", addr, pki.ErrConflict), pki.ErrConflict.Error()},
		{fmt.Errorf("node %s: %w", addr, pki.ErrNoConflict), pki.ErrNoConflict.Error()},
		{fmt.Errorf("node %s: %w", addr, pki.ErrDescLife), pki.ErrDescLife.Error()},
	} {
		if got := failureClass(c.err); got != c.want || strings.Contains(got, "relay-3") {
			t.Errorf("class of %v is %q, want %q", c.err, got, c.want)
		}
		if got := (&entryError{c.err}).Error(); got != "the entry: "+c.want {
			t.Errorf("the entry failing with %v reads %q", c.err, got)
		}
	}
}
