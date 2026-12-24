package e2e

import (
	"bytes"
	"encoding/hex"
	"math/rand"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// a session with nothing but the two trees, both from the root 00..1f under
// SID 20..3f and the direction 01
func treeSession(t testing.TB, p jcrypto.CryptoProvider) *Session {
	t.Helper()
	nonce, err := recordNonce(p, staticSize[p.Suite()])
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{p: p, sid: seqBytes(0x20, 32), established: true, role: RoleInitiator, nonce: nonce}
	for _, c := range []*chain{&s.send, &s.recv} {
		root, err := secmem.NewFrom(seqBytes(0, 32))
		if err != nil {
			t.Fatal(err)
		}
		c.dir = dirI2R
		c.slots, err = newSlots(root)
		root.Release()
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(s.Close)
	return s
}

// takes number m as Receive would and returns its record key
func (s *Session) jump(t testing.TB, m uint64) []byte {
	t.Helper()
	mk, next, err := s.openKey(m)
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Clone(mk.Bytes())
	mk.Release()
	s.recv.slots.Release()
	s.recv.slots, s.recv.n = next, m+1
	return key
}

func heldSlots(s *Session, c *chain) []int {
	var out []int
	for l := range treeDepth + 1 {
		if !allZero(slot(c.slots, l, s.p.KeySize())) {
			out = append(out, l)
		}
	}
	return out
}

func upTo(n int, but ...int) []int {
	var out []int
	for l := range n {
		if !slices.Contains(but, l) {
			out = append(out, l)
		}
	}
	return out
}

// the record keys of the root 00..1f, SID 20..3f and direction 01, from two
// implementations apart from this one: hashlib and hmac for c25519, Streebog
// and the KDF written from RFC 6986 and RFC 7836 for GOST. To recompute, walk
// from the root (32, 0): under ctx = Hash(T(e2e/tree, SID, 01, u8(l), u32be(first)))
// bit l-1 of n picks DeriveKey(node, e2e/tree/left|right, ctx), and the leaf
// gives DeriveKey(leaf, e2e/step/key, Hash(T(e2e/step, SID, 01, u32be(n))))
var treeVectors = map[jcrypto.Suite]map[uint64]string{
	jcrypto.SuiteC25519: {
		0:         "0065b58b70c652bfb18ec79c996a161b06af9d8a2c77a9247f84f1550d3409be",
		1:         "34a82c1b44b9a3d2ce92727af759a8e82746d9cc13ea7ffb18ea1b8740869205",
		5:         "b0b22cb3ca56fba5f0767f3e9b1115921923b55702d02f6c7546d1b80f365a18",
		66:        "8d9b35e863261153198ff617118ba39f6a61d5fa818c4760dd3826889ed94013",
		1 << 31:   "d7884b324abc490099e8ab8795920b68f0265fd2070792df706ca97e84b93e03",
		1<<32 - 2: "f3346a122bece5bddda3766206a41ee95997566667bb8b2ce7cfa00d61f7b49d",
	},
	jcrypto.SuiteGOST: {
		0:         "f8dd38c7e1c4337dd563bc64889e0aad14ea59dc317af891443f267c2a94463a",
		1:         "6fbabaf17a9414c4a8bea74d80677db18a4545ee2b4db1789af7cd7b7af486a6",
		5:         "f74336b01047c58b31ff30d97d1d8ff261560f6d0b98f647a6ffb6d1752be4fa",
		66:        "bb625dfbbe2c29c9b5aa0ccd48f186f46b5a617ce6e9ccd06b34397c78ea92cf",
		1 << 31:   "4ddd40cedeb9693159aa406efba3a060875c887ee7741331a33669e57c85237c",
		1<<32 - 2: "a80577460dda1bb1cfc37443f03b9134867aef43b2c1d2de91246922a43c984c",
	},
}

func TestTreeKnownKeys(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		want := treeVectors[p.Suite()]
		walk := treeSession(t, p)
		for _, n := range []uint64{0, 1, 5, 66, 1 << 31, 1<<32 - 2} {
			if got := hex.EncodeToString(treeSession(t, p).jump(t, n)); got != want[n] {
				t.Errorf("mk_%d from the root %s, want %s", n, got, want[n])
			}
			if got := hex.EncodeToString(walk.jump(t, n)); got != want[n] {
				t.Errorf("mk_%d from the slots left by the ones before %s, want %s", n, got, want[n])
			}
		}
		for n := range uint64(6) {
			got, err := walk.sealDummyKey()
			if err != nil {
				t.Fatal(err)
			}
			if w, ok := want[n]; ok && hex.EncodeToString(got) != w {
				t.Errorf("mk_%d at the sender %x, want %s", n, got, w)
			}
		}
	})
}

// the key the next seal takes, and the number spent
func (s *Session) sealDummyKey() ([]byte, error) {
	mk, err := s.sealKey(s.send.dir, s.send.n)
	if err != nil {
		return nil, err
	}
	defer mk.Release()
	secmem.Zero(slot(s.send.slots, treeDepth, s.p.KeySize()))
	s.send.n, s.send.ready = s.send.n+1, false
	return bytes.Clone(mk.Bytes()), nil
}

// by hand, bit l of n-1 zero for a held slot l: n = 1 has n-1 = 0, so 0..31;
// n = 67 has n-1 = 66 = 1000010b, so all but 1 and 6, 30 of them
func TestTreeSlots(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		s := treeSession(t, p)
		if got := heldSlots(s, &s.recv); !reflect.DeepEqual(got, []int{32}) {
			t.Fatalf("slots at n = 0: %v, want the root alone", got)
		}
		s.jump(t, 0)
		if got := heldSlots(s, &s.recv); !reflect.DeepEqual(got, upTo(32)) {
			t.Fatalf("slots at n = 1: %v", got)
		}
		s.jump(t, 66)
		got := heldSlots(s, &s.recv)
		if !reflect.DeepEqual(got, upTo(32, 1, 6)) || len(got) != 30 {
			t.Fatalf("slots at n = 67: %v", got)
		}
	})
}

// by hand: from n = 1 the slots cover 1, 2..3, 4..7, 8..15, 16..31, 32..63 and
// 64..127, so 66 lies in slot 6. From n = 5, n-1 = 100b leaves slots 0 (5),
// 1 (6..7), 3 (8..15), 4 (16..31)
func TestTreeCover(t *testing.T) {
	for _, c := range []struct {
		n, m  uint64
		level int
		first uint64
	}{
		{0, 0, 32, 0}, {0, 1<<32 - 1, 32, 0},
		{1, 1, 0, 1}, {1, 66, 6, 64}, {1, 1 << 31, 31, 1 << 31},
		{5, 5, 0, 5}, {5, 6, 1, 6}, {5, 7, 1, 6}, {5, 8, 3, 8}, {5, 15, 3, 8}, {5, 16, 4, 16}, {5, 31, 4, 16},
		{1<<32 - 2, 1<<32 - 2, 1, 1<<32 - 2}, {1<<32 - 1, 1<<32 - 1, 0, 1<<32 - 1},
	} {
		if level, first := cover(c.n, c.m); level != c.level || first != c.first {
			t.Errorf("cover(%d, %d) = %d, %d, want %d, %d", c.n, c.m, level, first, c.level, c.first)
		}
	}
}

func (p *trackingProvider) work(f func()) (derive, hash int) {
	before := p.snapshot()
	f()
	after := p.snapshot()
	for _, k := range []string{purposeLeft, purposeRight, purposeStepKey} {
		derive += after[k] - before[k]
	}
	return derive, after["hash"] - before["hash"]
}

// by hand: number n >= 1 taken in order sits under a slot of level L, the
// trailing zeroes of n, so 2L+1 calls; the first descent has 32 levels, 65
// calls. The trailing zeroes of 1..63 sum to 31+15+7+3+1 = 57, so 2*57+63 = 177
func TestTreeWorkOfAReceiver(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		tp := track(p)
		s := treeSession(t, tp)
		sum := 0
		for n := range uint64(64) {
			derive, hash := tp.work(func() { s.jump(t, n) })
			if hash != (derive+1)/2 {
				t.Fatalf("number %d: %d DeriveKey and %d Hash", n, derive, hash)
			}
			if want := []int{65, 1, 3, 1, 5, 1, 3, 1}; n < 8 && derive != want[n] {
				t.Fatalf("number %d: %d DeriveKey, want %d", n, derive, want[n])
			}
			if n > 0 {
				sum += derive
			}
		}
		if sum != 177 {
			t.Fatalf("numbers 1 to 63: %d DeriveKey, want 177", sum)
		}

		// from n = 1: 66 lies in slot 6 over 64..127, and 66-64 = 000010b turns
		// right once and left five times. A left turn derives both children, a
		// right one its own, so 5*2+1 and the record key make 12. 2^31 is the
		// first of slot 31, so 31 left turns and the record key make 63
		for _, c := range []struct {
			m            uint64
			derive, hash int
		}{{66, 12, 7}, {1 << 31, 63, 32}} {
			s := treeSession(t, tp)
			s.jump(t, 0)
			if derive, hash := tp.work(func() { s.jump(t, c.m) }); derive != c.derive || hash != c.hash {
				t.Fatalf("from 1 to %d: %d DeriveKey and %d Hash, want %d and %d", c.m, derive, hash, c.derive, c.hash)
			}
		}
	})
}

func TestTreeWorkOfASender(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		tp := track(p)
		s := treeSession(t, tp)
		for n, want := range []int{64, 0, 2, 0, 4, 0, 2, 0} {
			if derive, hash := tp.work(s.Prepare); derive != want || hash != want/2 {
				t.Fatalf("Prepare for %d: %d DeriveKey and %d Hash, want %d and %d", n, derive, hash, want, want/2)
			}
			seal := func() {
				if _, err := s.SealDummy(); err != nil {
					t.Fatal(err)
				}
			}
			if n%2 == 1 {
				seal = func() {
					if err := s.Discard(); err != nil {
						t.Fatal(err)
					}
				}
			}
			if derive, hash := tp.work(seal); derive != 1 || hash != 1 {
				t.Fatalf("the seal of %d: %d DeriveKey and %d Hash, want one of each", n, derive, hash)
			}
			if n%2 == 1 {
				if _, err := s.SealDummy(); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
}

// any order of jumps gives the keys of a direct descent, the held slots are the
// ones the number says, and none of them covers a number already taken
func TestTreeAnyOrder(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		const jumps = 12
		trials := 5
		if testing.Short() {
			trials = 2
		}
		rnd := rand.New(rand.NewSource(1))
		for range trials {
			s := treeSession(t, p)
			for i := 1; s.recv.n < lastNumber; i++ {
				m := s.recv.n + uint64(rnd.Int63n(1<<(rnd.Intn(32)+1)))
				switch {
				case s.recv.n <= 1<<31 && i == jumps/2:
					m = 1 << 31
				case m >= lastNumber || i == jumps:
					m = lastNumber - 1
				}
				direct := treeSession(t, p)
				if !bytes.Equal(s.jump(t, m), direct.jump(t, m)) {
					t.Fatalf("mk_%d depends on the way to it", m)
				}
				direct.Close()
				var want []int
				covered := uint64(1<<32) - s.recv.n
				for l := range treeDepth {
					if covered>>l&1 == 1 {
						want = append(want, l)
					}
				}
				if got := heldSlots(s, &s.recv); !reflect.DeepEqual(got, want) {
					t.Fatalf("slots at n = %d: %v, want %v", s.recv.n, got, want)
				}
				if len(want) == 0 {
					continue
				}
				// one of them against a direct descent, by its first number
				l := want[rnd.Intn(len(want))]
				first := s.recv.n + covered&(1<<l-1)
				if !bytes.Equal(slot(s.recv.slots, l, p.KeySize()), treeNode(t, s, l, first)) {
					t.Fatalf("slot %d at n = %d is not the node over %d", l, s.recv.n, first)
				}
			}
			s.Close()
		}
	})
}

// node (level, first) straight from the root
func treeNode(t *testing.T, s *Session, level int, first uint64) []byte {
	t.Helper()
	node, err := secmem.NewFrom(seqBytes(0, 32))
	if err != nil {
		t.Fatal(err)
	}
	for l := treeDepth; l > level; l-- {
		ctx, err := s.nodeContext(dirI2R, l, first>>l<<l)
		if err != nil {
			t.Fatal(err)
		}
		purpose := purposeLeft
		if first>>(l-1)&1 == 1 {
			purpose = purposeRight
		}
		child, err := s.p.DeriveKey(node, purpose, ctx, s.p.KeySize())
		if err != nil {
			t.Fatal(err)
		}
		node.Release()
		node = child
	}
	defer node.Release()
	return bytes.Clone(node.Bytes())
}

// once record 66 opened, no value on its path from the root is left, at the
// receiver and at the sender
func TestTreeForgetsThePath(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		s := treeSession(t, p)
		s.jump(t, 66)
		for range 67 {
			sealDummy(t, s)
		}
		spent := nodesOver(t, s, 66)
		// 26 of the levels 32 to 7, then 2, 3, 5, 9, 17, 34 and 67 of 6 to 0
		if len(spent) != 163 {
			t.Fatalf("%d nodes over the numbers 0 to 66, want 163", len(spent))
		}
		for _, c := range []*chain{&s.recv, &s.send} {
			if !allZero(slot(c.slots, treeDepth, p.KeySize())) {
				t.Fatal("slot 32 holds the root or a spent leaf")
			}
			for i, node := range spent {
				if bytes.Contains(c.slots.Bytes(), node) {
					t.Fatalf("node %d over a spent number is still held", i)
				}
			}
		}
	})
}

// every node from the root down that covers a number up to last
func nodesOver(t *testing.T, s *Session, last uint64) [][]byte {
	t.Helper()
	var out [][]byte
	var walk func(node *secmem.Buffer, level int, first uint64)
	walk = func(node *secmem.Buffer, level int, first uint64) {
		defer node.Release()
		out = append(out, bytes.Clone(node.Bytes()))
		if level == 0 {
			return
		}
		ctx, err := s.nodeContext(dirI2R, level, first)
		if err != nil {
			t.Fatal(err)
		}
		for i, purpose := range []string{purposeLeft, purposeRight} {
			at := first + uint64(i)<<(level-1)
			if at > last {
				continue
			}
			child, err := s.p.DeriveKey(node, purpose, ctx, s.p.KeySize())
			if err != nil {
				t.Fatal(err)
			}
			walk(child, level-1, at)
		}
	}
	root, err := secmem.NewFrom(seqBytes(0, 32))
	if err != nil {
		t.Fatal(err)
	}
	walk(root, treeDepth, 0)
	return out
}

// fails the nth DeriveKey from now on, once
type failingDerive struct {
	jcrypto.CryptoProvider
	at atomic.Int64
}

func (p *failingDerive) DeriveKey(k *secmem.Buffer, purpose string, ctx jcrypto.Context, size int) (*secmem.Buffer, error) {
	if p.at.Add(-1) == 0 {
		return nil, errInjected
	}
	return p.CryptoProvider.DeriveKey(k, purpose, ctx, size)
}

// a failure at any call of a descent gives back every buffer it took and
// leaves the session as it was; the record still opens and the seal still runs
// after it
func TestTreeFailuresReleaseTheBuffers(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		fp := &failingDerive{CryptoProvider: p}
		faulty := &faultyProvider{CryptoProvider: fp}
		pr := newPair(t, faulty, Options{})
		pr.handshake(t)
		// n = 0 at both ends: a receive of 65 calls, a seal of 65
		rec := sealDummy(t, pr.ini)
		check := func(what string, s *Session, tp *trackingProvider, f func() error) {
			t.Helper()
			before, live, held := s.view(), pr.buffers.live(), tp.heldCount()
			if err := f(); err == nil {
				t.Fatalf("%s: no failure", what)
			}
			if now := pr.buffers.live(); now != live || tp.heldCount() != held {
				t.Fatalf("%s: %d tree buffers and %d keys, were %d and %d", what, now, tp.heldCount(), live, held)
			}
			if !viewsEqual(s.view(), before) {
				t.Fatalf("%s changed the session", what)
			}
		}
		receive := func() error { _, err := pr.resp.Receive(rec); return err }
		seal := func() error { _, err := pr.resp.SealDummy(); return err }
		prepare := func() error {
			pr.resp.Prepare()
			if pr.resp.send.ready {
				return nil
			}
			return errInjected
		}
		for i := int64(1); i <= 65; i++ {
			fp.at.Store(i)
			check("a receive", pr.resp, pr.trackR, receive)
		}
		for i := int64(1); i <= 64; i += 7 {
			fp.at.Store(i)
			check("a preparation", pr.resp, pr.trackR, prepare)
			fp.at.Store(i)
			check("a seal without one", pr.resp, pr.trackR, seal)
		}
		// receive: the new slots and the node; prepare: the same; seal: the leaf
		// besides
		for i := 1; i <= 2; i++ {
			pr.buffers.refuse(i)
			check("a receive without memory", pr.resp, pr.trackR, receive)
			pr.buffers.refuse(i)
			check("a preparation without memory", pr.resp, pr.trackR, prepare)
		}
		for i := 1; i <= 2; i++ {
			pr.buffers.refuse(i)
			check("a seal without memory", pr.resp, pr.trackR, seal)
		}
		faulty.aead.Store(true)
		check("a receive without a cipher", pr.resp, pr.trackR, receive)
		faulty.aead.Store(false)
		bad := bytes.Clone(rec)
		bad[RecordSize-1] ^= 1
		check("a forged record", pr.resp, pr.trackR, func() error { _, err := pr.resp.Receive(bad); return err })

		mustReceive(t, pr.resp, rec, EventDummy)
		pr.resp.Prepare()
		live := pr.buffers.live()
		pr.buffers.refuse(1)
		if _, err := pr.resp.SealDummy(); err == nil {
			t.Fatal("no failure without memory for the leaf")
		}
		faulty.aead.Store(true)
		if _, err := pr.resp.SealDummy(); err == nil {
			t.Fatal("no failure without a cipher")
		}
		faulty.aead.Store(false)
		if now := pr.buffers.live(); now != live {
			t.Fatalf("%d tree buffers after the failed seals, were %d", now, live)
		}
		mustReceive(t, pr.ini, sealDummy(t, pr.resp), EventDummy)
	})
}

func TestPrepareOutOfTurn(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{StaleFetches: 1})
		idle := func(what string, s *Session, tp *trackingProvider) {
			t.Helper()
			before, live := s.view(), pr.buffers.live()
			if derive, hash := tp.work(s.Prepare); derive != 0 || hash != 0 {
				t.Fatalf("%s: Prepare took %d DeriveKey and %d Hash", what, derive, hash)
			}
			if !viewsEqual(s.view(), before) || pr.buffers.live() != live {
				t.Fatalf("%s: Prepare changed the session", what)
			}
		}
		idle("before the handshake", pr.ini, pr.trackI)
		pr.handshake(t)
		pr.ini.Prepare()
		idle("a second call", pr.ini, pr.trackI)
		rec := sealDummy(t, pr.ini)

		pr.resp.Fetched()
		if pr.resp.State() != StateStale {
			t.Fatal("not stale")
		}
		idle("a stale session", pr.resp, pr.trackR)
		mustReceive(t, pr.resp, rec, EventDummy)
		if derive, _ := pr.trackR.work(pr.resp.Prepare); derive != 64 {
			t.Fatalf("Prepare once a record opened again took %d DeriveKey, want 64", derive)
		}

		pr.ini.mu.Lock()
		pr.ini.send.n = lastNumber
		pr.ini.mu.Unlock()
		idle("the numbers run out", pr.ini, pr.trackI)
		pr.ini.Close()
		idle("a closed session", pr.ini, pr.trackI)
	})
}
