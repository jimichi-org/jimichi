package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/pki"
)

// what a node holds of a peer after two statements in turn, 20 min after t0. A
// mirror lists a bundle from its published time until 126 s before its expiry:
//
//	long    published  1 min, for 24 h:     listed from 1 min on
//	later   published  2 min, for 24 h:     listed from 2 min on
//	ending  published  5 min, for 16 min:   ends at 21 min, listed until 18:54
//	last    published  4 min 30, for 16 min: ends at 20:30, listed until 18:24
//	ahead   published 21 min, for 1 h:      listed from 21 min on
//
// a listable statement goes before one that is not, a live one before one that
// ran out, and the later published decides between equals
func TestAdoptionOrder(t *testing.T) {
	type spec struct{ published, life time.Duration }
	long, later := spec{time.Minute, 24 * time.Hour}, spec{2 * time.Minute, 24 * time.Hour}
	last, ending := spec{4*time.Minute + 30*time.Second, 16 * time.Minute}, spec{5 * time.Minute, 16 * time.Minute}
	ahead := spec{21 * time.Minute, time.Hour}
	for _, tc := range []struct {
		name          string
		held, offered spec
		// how far the clock moves between the two
		wait  time.Duration
		taken bool
	}{
		{"an earlier one does not replace a later listed one", later, long, 0, false},
		{"a later one replaces a listed one", long, later, 0, true},
		{"an earlier listable one replaces one about to end", ending, long, 0, true},
		{"one about to end does not replace a listed one", long, ending, 0, false},
		{"of two about to end the later stays", ending, last, 0, false},
		{"of two about to end the later is taken", last, ending, 0, true},
		{"an earlier listable one replaces one from ahead", ahead, long, 0, true},
		{"one from ahead does not replace a listed one", long, ahead, 0, false},
		{"one from ahead is taken once its time has come", long, ahead, time.Minute, true},
		{"an earlier live one replaces one that ran out", ending, long, 2 * time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCluster(t, jcrypto.SuiteC25519, "relay-1", "relay-2")
			c.checking(time.Minute, listedOrder)
			c.enroll(t, t0.Add(72*time.Hour))
			r := c.newRogue(t, "relay-3", t0.Add(72*time.Hour))
			cache := c.nodes[0].takeRoster(t, rosterOf(c.ca.Anchor(), "relay-1", "relay-2", "relay-3"))
			key := agreement(t, c.p)
			// an identity signs no statement published before its last one
			signed := map[spec][]byte{}
			for _, s := range []spec{long, later, last, ending, ahead} {
				signed[s] = r.sign(t, 0, key, t0.Add(s.published), s.life)
			}
			held, offered := signed[tc.held], signed[tc.offered]

			c.clock.advance(20 * time.Minute)
			if cause := cache.take(r.addr, held, c.clock.Now(), false); cause != "" || !bytes.Equal(cache.entries[r.addr].bundle, held) {
				t.Fatalf("the first statement was not taken: %q", cause)
			}
			c.clock.advance(tc.wait)
			if cause := cache.take(r.addr, offered, c.clock.Now(), false); cause != "" {
				t.Fatalf("the second statement failed the check: %s", cause)
			}
			if got := bytes.Equal(cache.entries[r.addr].bundle, offered); got != tc.taken {
				t.Fatalf("the second statement taken: %v, want %v", got, tc.taken)
			}
			if cache.refusedCount() != 0 {
				t.Fatalf("the peer was refused: %s", c.nodes[0].log.String())
			}
		})
	}
}

// a live statement that ends within the mirror's margin is a peer to extend to
// after a later one ran out: with nothing listable the live one is held. At
// 21 min the held one, published 5 min and ending at 21, is over, and the
// offered one, published 4 min and ending at 22, is live but not listed since
// 22 min - 126 s = 19:54
func TestALiveStatementReplacesOneThatRanOut(t *testing.T) {
	c := newCluster(t, jcrypto.SuiteC25519, "relay-1", "relay-2")
	c.checking(time.Minute, listedOrder)
	c.enroll(t, t0.Add(72*time.Hour))
	r := c.newRogue(t, "relay-3", t0.Add(72*time.Hour))
	n1 := c.nodes[0]
	cache := n1.takeRoster(t, rosterOf(c.ca.Anchor(), "relay-1", "relay-2", "relay-3"))
	key := agreement(t, c.p)
	live := r.sign(t, 0, key, t0.Add(4*time.Minute), 18*time.Minute)
	over := r.sign(t, 0, key, t0.Add(5*time.Minute), 16*time.Minute)

	c.clock.advance(20 * time.Minute)
	for _, b := range [][]byte{over, live} {
		if cause := cache.take(r.addr, b, c.clock.Now(), false); cause != "" {
			t.Fatal(cause)
		}
	}
	if !bytes.Equal(cache.entries[r.addr].bundle, over) {
		t.Fatal("of two live statements that no mirror lists the earlier was held")
	}
	c.clock.advance(time.Minute)
	if _, ok := n1.n.peerKey(r.addr); ok {
		t.Fatal("the node extends to a peer whose statement ran out")
	}
	if cause := cache.take(r.addr, live, c.clock.Now(), false); cause != "" {
		t.Fatal(cause)
	}
	if _, ok := n1.n.peerKey(r.addr); !ok {
		t.Fatal("the node does not extend to a peer with a live statement")
	}
}

// whatever relay-5 hands to each of the others, all of them list it and extend
// to it, or none does, so what a client reads does not depend on the entry it
// drew. relay-2 takes from it one of the cases below, the rest another one or
// nothing, from its /descriptor or from its own mirror. The nodes run every 5 s and pass over the mirrors 15 s apart; from the
// end of the first minute on, when each has made a pass, they agree at every step
//
// a bundle for 16 min is due 8 min after it was published, is refused from the
// peer itself since 10:06 and is listed until 13:54, so at an age of 10:05 it
// has 3:49 left, at 13:44 10 s, and at 14:30 it is live for 1:30 and not listed
func TestMirrorsAgreeOnAPeerWithUnequalDescriptors(t *testing.T) {
	type spec struct {
		// how long before it is handed out it was published, for how long it
		// lives and whether every step brings a new one
		age, life time.Duration
		again     bool
	}
	const least = pki.MinDescriptorLife
	names := []string{"relay-1", "relay-2", "relay-3", "relay-4", "relay-5"}
	long := &spec{age: 16 * time.Minute, life: 24 * time.Hour}
	minutes := 180
	if testing.Short() {
		minutes = 18
	}
	for _, tc := range []struct {
		name        string
		first, rest *spec
		mirror      bool
		listed      bool
	}{
		{"nothing", long, nil, false, true},
		{"old, once", long, &spec{15 * time.Minute, least, false}, false, true},
		{"old, renewed", long, &spec{15 * time.Minute, least, true}, false, true},
		{"ahead, renewed", long, &spec{time.Second - pki.Skew, time.Hour, true}, false, true},
		{"last second before the bound", &spec{10*time.Minute + 5*time.Second, least, true}, nil, false, true},
		{"at the bound", &spec{10*time.Minute + 6*time.Second, least, true}, nil, false, false},
		{"20 s listed", &spec{13*time.Minute + 34*time.Second, least, true}, nil, false, false},
		{"6 s listed", &spec{13*time.Minute + 48*time.Second, least, true}, nil, false, false},
		{"own mirror, last second before the bound", &spec{10*time.Minute + 5*time.Second, least, true}, nil, true, true},
		{"own mirror, at the bound", &spec{10*time.Minute + 6*time.Second, least, true}, nil, true, false},
		{"own mirror, 10 s listed and not listed", &spec{13*time.Minute + 44*time.Second, least, true}, &spec{14*time.Minute + 30*time.Second, least, true}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCluster(t, jcrypto.SuiteC25519, names[:4]...)
			c.checking(time.Minute, listedOrder)
			c.enroll(t, t0.Add(72*time.Hour))
			r := c.newRogue(t, "relay-5", t0.Add(72*time.Hour))
			key := agreement(t, c.p)
			for _, f := range c.nodes {
				r.hook(f)
				f.takeRoster(t, rosterOf(c.ca.Anchor(), names...))
			}
			c.clock.advance(20 * time.Minute)
			serve := func(s *spec, step int, to ...*fixture) {
				if s == nil || step > 0 && !s.again {
					return
				}
				b := r.sign(t, 0, key, c.clock.Now().Add(-s.age), s.life)
				for _, f := range to {
					if tc.mirror {
						r.mirrorTo(f, b)
					} else {
						r.serveTo(f, b)
					}
				}
			}
			for step := range 12 * minutes {
				serve(tc.first, step, c.nodes[1])
				serve(tc.rest, step, c.nodes[0], c.nodes[2], c.nodes[3])
				for i, f := range c.nodes {
					f.n.refreshIfDue()
					f.cache().refresh()
					if step%12 == 3*i {
						f.cache().cross()
					}
				}
				for i, f := range c.nodes {
					item, ok := itemOf(mirrorItems(t, f.cache()), r.addr)
					_, extends := f.n.peerKey(r.addr)
					if listed := ok && item.Bundle != nil; step >= 12 && (listed != tc.listed || extends != tc.listed) {
						t.Fatalf("%d s: relay-%d lists relay-5 %v and extends to it %v, want both %v", 5*step, i+1, listed, extends, tc.listed)
					}
				}
				c.clock.advance(5 * time.Second)
			}
			if got := strings.Contains(c.nodes[1].log.String(), errPastRenewal.Error()); got == tc.listed {
				t.Fatalf("relay-2 logged a bundle past its renewal: %v, want %v", got, !tc.listed)
			}
			for i, f := range c.nodes {
				if f.cache().refusedCount() != 0 {
					t.Fatalf("relay-%d refused a peer whose statements agree", i+1)
				}
			}
		})
	}
}

// 10:06 after it was published a bundle for 16 min is not taken from the peer
// itself, whether its /descriptor or its own mirror carries it, while the mirror
// of another peer still may. In a pair that holds no contradiction the pair
// fails as a proof and its bundles go by the same rule. The bound does not apply to a peer
// whose certificate runs out with the bundle, as it signs no later one, nor
// without the consistency check
func TestABundlePastItsRenewalIsTakenOnlyFromTheMirrorOfAnother(t *testing.T) {
	for _, tc := range []struct {
		name      string
		check     bool
		mirrorOf  string
		pair      bool
		certified time.Duration
		want      string
		taken     bool
	}{
		{"from the peer", true, "", false, 72 * time.Hour, errPastRenewal.Error(), false},
		{"from its own mirror", true, "relay-3", false, 72 * time.Hour, errPastRenewal.Error(), false},
		{"from the mirror of another", true, "relay-2", false, 72 * time.Hour, "", true},
		{"a pair in its own mirror", true, "relay-3", true, 72 * time.Hour, pki.ErrNoConflict.Error(), false},
		{"a pair in the mirror of another", true, "relay-2", true, 72 * time.Hour, pki.ErrNoConflict.Error(), true},
		{"the last bundle of the peer", true, "", false, 16 * time.Minute, "", true},
		{"the last bundle in its own mirror", true, "relay-3", false, 16 * time.Minute, "", true},
		{"without the check", false, "", false, 72 * time.Hour, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCluster(t, jcrypto.SuiteC25519, "relay-1", "relay-2")
			if tc.check {
				c.checking(time.Minute, listedOrder)
			}
			c.enroll(t, t0.Add(72*time.Hour))
			r := c.newRogue(t, "relay-3", t0.Add(tc.certified))
			cache := c.nodes[0].takeRoster(t, rosterOf(c.ca.Anchor(), "relay-1", "relay-2", "relay-3"))
			b := r.sign(t, 0, agreement(t, c.p), t0, 16*time.Minute)
			c.clock.advance(10*time.Minute + 6*time.Second)
			item := pki.MirrorEntry{Addr: r.addr, Bundle: b}
			if tc.pair {
				item = pki.MirrorEntry{Addr: r.addr, Proof: &pki.Proof{A: b, B: b}}
			}
			var got string
			if tc.mirrorOf == "" {
				got = cache.take(r.addr, b, c.clock.Now(), true)
			} else {
				got = cache.takeItem(addrOf(tc.mirrorOf), item, c.clock.Now())
			}
			if got != tc.want {
				t.Fatalf("outcome %q, want %q", got, tc.want)
			}
			if _, ok := c.nodes[0].n.peerKey(r.addr); ok != tc.taken {
				t.Fatalf("the node extends to the peer: %v, want %v", ok, tc.taken)
			}
		})
	}
}
