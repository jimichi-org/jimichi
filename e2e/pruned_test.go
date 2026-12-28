package e2e

import (
	"bytes"
	"encoding/hex"
	"math/bits"
	"reflect"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

// a receiving tree from the root 00..1f of the tree vectors that joins at n
func joinAt(t testing.TB, s *Session, n uint64) {
	t.Helper()
	c, err := s.newChain(dirI2R, seqBytes(0x20, 32), treeRoot(t), n)
	if err != nil {
		t.Fatal(err)
	}
	s.recv.release()
	s.recv = c
}

// slots by hand, bit l of n-1 zero for a held slot l: n-1 is 0; 4 = 100b;
// 65 = 1000001b; 2^31-1, every bit below 31; 2^32-3, every bit but 1
func TestATreeThatJoinsLater(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, c := range []struct {
			n     uint64
			slots []int
		}{
			{0, []int{32}},
			{1, upTo(32)},
			{5, upTo(32, 2)},
			{66, upTo(32, 0, 6)},
			{1 << 31, []int{31}},
			{1<<32 - 2, []int{1}},
		} {
			for m, want := range treeVectors[p.Suite()] {
				if m < c.n {
					continue
				}
				s := treeSession(t, p)
				joinAt(t, s, c.n)
				if s.recv.from != c.n || s.recv.n != c.n {
					t.Fatalf("joined at %d: from %d, next number %d", c.n, s.recv.from, s.recv.n)
				}
				if got := heldSlots(s, &s.recv); !reflect.DeepEqual(got, c.slots) {
					t.Fatalf("joined at %d: slots %v, want %v", c.n, got, c.slots)
				}
				if got := hex.EncodeToString(s.jump(t, m)); got != want {
					t.Errorf("joined at %d: mk_%d %s, want %s", c.n, m, got, want)
				}
				s.Close()
			}

			// each held node is the one its slot says, so with the slots above
			// nothing over a number below n is there
			s := treeSession(t, p)
			joinAt(t, s, c.n)
			first := c.n
			for _, l := range c.slots {
				if !bytes.Equal(slot(s.recv.slots, l, p.KeySize()), treeNode(t, s, l, first)) {
					t.Fatalf("joined at %d: slot %d is not the node over %d", c.n, l, first)
				}
				first += 1 << l
			}
			if first != 1<<32 {
				t.Fatalf("joined at %d: the slots end at %d", c.n, first)
			}
		}
	})
}

func TestATreeThatJoinsForgetsWhatWasSpent(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		s := treeSession(t, p)
		joinAt(t, s, 67)
		spent := nodesOver(t, s, 66)
		if len(spent) != 163 {
			t.Fatalf("%d nodes over the numbers 0 to 66, want 163", len(spent))
		}
		for i, node := range spent {
			if bytes.Contains(s.recv.slots.Bytes(), node) {
				t.Fatalf("node %d over a spent number is still held", i)
			}
		}
	})
}

// by hand: the descent from the root to n-1 has 32 levels, a set bit of n-1 costs
// one call and a clear one two, and the leaf gives no record key: 64 calls less
// the set bits of n-1
func TestWorkOfATreeThatJoins(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		tp := track(p)
		s := treeSession(t, tp)
		for _, c := range []struct {
			n            uint64
			derive, hash int
		}{{0, 0, 0}, {1, 64, 32}, {67, 62, 32}, {1 << 31, 33, 32}, {1<<32 - 2, 33, 32}} {
			if derive, hash := tp.work(func() { joinAt(t, s, c.n) }); derive != c.derive || hash != c.hash {
				t.Errorf("at %d: %d DeriveKey and %d Hash, want %d and %d", c.n, derive, hash, c.derive, c.hash)
			}
			if c.n > 0 && c.derive != 64-bits.OnesCount64(c.n-1) {
				t.Errorf("at %d: the count by hand is wrong", c.n)
			}
		}
	})
}

// the numbers may move on under one tree while another waits, so the slots of the
// other begin behind the next number
func TestATreeBehindTheNextNumber(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		s := treeSession(t, p)
		joinAt(t, s, 5)
		s.recv.n = 9
		want := treeVectors[p.Suite()]
		if got := hex.EncodeToString(s.jump(t, 66)); got != want[66] {
			t.Fatalf("mk_66 from slots at 5 with 9 next %s, want %s", got, want[66])
		}
		if got := heldSlots(s, &s.recv); s.recv.from != 67 || !reflect.DeepEqual(got, upTo(32, 1, 6)) {
			t.Fatalf("slots from %d: %v", s.recv.from, got)
		}

		var err error
		s.send.release()
		if s.send, err = s.newChain(dirI2R, seqBytes(0x20, 32), treeRoot(t), 1); err != nil {
			t.Fatal(err)
		}
		s.send.n = 5
		mk, err := s.sealDummyKey()
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(mk); got != want[5] {
			t.Fatalf("mk_5 at a sender with slots at 1 %s, want %s", got, want[5])
		}
		if s.send.from != 6 {
			t.Fatalf("the slots of the sender begin at %d after number 5", s.send.from)
		}
	})
}

// one direction goes on under another tree with a SID of its own from the number
// it stands at, the other direction keeps the tree it has
func TestADirectionUnderATreeOfItsOwn(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := livePair(t, p)
		for range 6 {
			mustReceive(t, pr.resp, sealDummy(t, pr.ini), EventDummy)
		}
		mustReceive(t, pr.ini, sealDummy(t, pr.resp), EventDummy)

		sid := seqBytes(0x20, 32)
		out, err := pr.ini.newChain(dirI2R, sid, treeRoot(t), pr.ini.send.n)
		if err != nil {
			t.Fatal(err)
		}
		pr.ini.send.release()
		pr.ini.send = out
		rec := mustSeal(t, pr.ini, "under the new tree")
		if number(rec) != 7 {
			t.Fatalf("number %d after the change, want 7", number(rec))
		}
		wantRefusedAsIs(t, "the new tree under the old one", pr.resp, rec, ErrBad)

		in, err := pr.resp.newChain(dirI2R, sid, treeRoot(t), pr.resp.recv.n)
		if err != nil {
			t.Fatal(err)
		}
		in.opened = pr.resp.recv.opened
		pr.resp.recv.release()
		pr.resp.recv = in
		if ev := mustReceive(t, pr.resp, rec, EventMessage); string(ev.Body) != "under the new tree" {
			t.Fatalf("body %q", ev.Body)
		}
		mustReceive(t, pr.ini, mustSeal(t, pr.resp, "under the old one"), EventMessage)
		mustReceive(t, pr.resp, mustSeal(t, pr.ini, "next"), EventMessage)
		if i, r := pr.ini.Stats(), pr.resp.Stats(); i.Lost != 0 || r.Lost != 0 || r.Bad != 1 {
			t.Fatalf("stats %+v and %+v", i, r)
		}
		if bytes.Equal(pr.ini.send.sid, pr.ini.recv.sid) {
			t.Fatal("both directions under one SID")
		}
	})
}

// whatever fails, the root and every buffer taken on the way are gone
func TestAFailedJoinLeavesNothing(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		fp := &failingDerive{CryptoProvider: p}
		tp := track(fp)
		s := treeSession(t, tp)
		w := watchBuffers(t)
		try := func(what string) {
			t.Helper()
			root := treeRoot(t)
			if c, err := s.newChain(dirI2R, seqBytes(0x20, 32), root, 1); err == nil || c.slots != nil {
				t.Fatalf("%s: no failure", what)
			}
			if root.Bytes() != nil || w.live() != 0 || tp.heldCount() != 0 {
				t.Fatalf("%s: root held %t, %d tree buffers, %d keys", what, root.Bytes() != nil, w.live(), tp.heldCount())
			}
		}
		for i := int64(1); i <= 64; i++ {
			fp.at.Store(i)
			try("a refused DeriveKey")
		}
		// the slots of the root, those left of them and the node
		for i := 1; i <= 3; i++ {
			w.refuse(i)
			try("no memory")
		}
		root := treeRoot(t)
		c, err := s.newChain(dirI2R, seqBytes(0x20, 32), root, 1)
		if err != nil {
			t.Fatal(err)
		}
		if root.Bytes() != nil || w.live() != 1 || tp.heldCount() != 0 {
			t.Fatalf("a tree that joined: %d tree buffers and %d keys, want the slots alone", w.live(), tp.heldCount())
		}
		c.release()
	})
}
