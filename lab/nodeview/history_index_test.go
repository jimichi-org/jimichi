package nodeview

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/wire"
)

func historyCollector(t *testing.T, size int) *collector {
	t.Helper()
	buffer, e := secmem.New(size)
	if e != nil {
		t.Fatal(e)
	}
	c := &collector{arena: &lockedArena{buffer: buffer}, keys: make(map[*secmem.Buffer]keyTag), bindings: make(map[uint64]uint32), transportIndex: make(map[transportKey][]int), contexts: make(map[[32]byte]*setupView), observerValid: true, now: func() int64 { return 1 }}
	t.Cleanup(c.close)
	return c
}

func resetHistoryCollector(c *collector) {
	a := c.arena
	clear(a.buffer.Bytes())
	resetArenaSpans(a)
	a.used, a.live, a.high = 0, 0, 0
	*c = collector{arena: a, keys: make(map[*secmem.Buffer]keyTag), bindings: make(map[uint64]uint32), transportIndex: make(map[transportKey][]int), contexts: make(map[[32]byte]*setupView), observerValid: true, now: c.now}
}

type derivedIndexes struct {
	transports map[transportKey][]int
	setups     map[uint32]int
	pairs      map[uint32][]int
	delivers   map[uint64][]int
}

func deriveIndexes(c *collector) derivedIndexes {
	d := derivedIndexes{map[transportKey][]int{}, map[uint32]int{}, map[uint32][]int{}, map[uint64][]int{}}
	for i, t := range c.transports {
		key := transportKey{t.header.Circuit, t.direction, uint8(t.header.Kind)}
		d.transports[key] = append(d.transports[key], i)
	}
	for i, s := range c.view.setups {
		if _, ok := d.setups[s.hop]; s.hop != 0 && !ok {
			d.setups[s.hop] = i
		}
	}
	for i, v := range c.view.cells {
		if v.dir != 0 {
			continue
		}
		d.pairs[v.hop] = append(d.pairs[v.hop], i)
		if !v.cover {
			d.delivers[v.circuit] = append(d.delivers[v.circuit], i)
		}
	}
	return d
}

func installIndexes(c *collector, r *rand.Rand) {
	d := deriveIndexes(c)
	c.transportIndex = d.transports
	c.setupByHop = d.setups
	c.pairIndex, c.deliverIndex = map[uint32]*indexList{}, map[uint64]*indexList{}
	for hop, items := range d.pairs {
		l := &indexList{items: items}
		for r != nil && l.head < len(items) && c.view.cells[items[l.head]].paired && r.IntN(2) == 0 {
			l.head++
		}
		c.pairIndex[hop] = l
	}
	for circuit, items := range d.delivers {
		l := &indexList{items: items}
		for r != nil && l.head < len(items) && c.view.cells[items[l.head]].delivered && r.IntN(2) == 0 {
			l.head++
		}
		c.deliverIndex[circuit] = l
	}
}

func populateHistory(c *collector, seed uint64) {
	r := rand.New(rand.NewPCG(seed, 210))
	pick := r.IntN
	flag := func() bool { return r.IntN(2) == 0 }
	data := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.IntN(2))
		}
		return b
	}
	ref := func(n int) arenaRef {
		x, _ := c.arena.copy(data(n))
		return x
	}
	framed := func() arenaRef {
		n := pick(2)
		v := uint16(n)
		if pick(4) == 0 {
			v |= 0x8000
		}
		x, _ := c.arena.copy(append(binary.BigEndian.AppendUint16(nil, v), data(n+pick(2))...))
		return x
	}
	c.publicKeySize = 2
	for g := uint32(1); g <= 4; g++ {
		c.view.connections = append(c.view.connections, connectionView{generation: g, remotePort: uint16(7 + pick(4)/3), initiator: pick(4) != 0, authenticated: pick(4) != 0})
	}
	for range 1 + pick(6) {
		c.view.frames = append(c.view.frames, frameView{connection: uint32(1 + pick(4)), direction: uint8(pick(2)), time: int64(pick(100)), data: ref(1), matched: pick(3) == 0})
	}
	kinds := []wire.Kind{wire.KindControl, wire.KindControl, wire.KindData, wire.KindData, wire.KindPadding}
	for range 4 + pick(24) {
		t := transportView{generation: uint32(pick(9)), aead: uint32(1 + pick(3)), direction: uint8(pick(2)), time: int64(pick(100)), header: wire.Header{Version: wire.Version, Kind: kinds[pick(len(kinds))], Circuit: uint64(1 + pick(2)), Counter: uint64(pick(3))}, matched: flag(), partial: pick(4) == 0, failed: pick(4) == 0, connection: uint32(pick(5))}
		t.frame = ref(1)
		if pick(4) != 0 {
			t.cell = ref(18 + c.publicKeySize + pick(3))
		}
		if t.matched {
			t.frameIndex = pick(len(c.view.frames))
		}
		c.transports = append(c.transports, t)
	}
	hops := r.Perm(9)
	for i := range 1 + pick(7) {
		s := setupView{circuit: uint64(1 + pick(2)), index: uint8(pick(2)), nextCircuit: uint64(1 + pick(2)), connection: uint32(pick(5)), input: ref(pick(2)), inner: ref(pick(3))}
		if pick(4) != 0 {
			s.nextPort = uint16(7 + pick(4)/3)
		}
		if pick(3) != 0 {
			s.hop = uint32(hops[i] + 1)
		}
		if pick(3) == 0 {
			s.outConnection = uint32(1 + pick(4))
		}
		c.view.setups = append(c.view.setups, s)
	}
	for range pick(14) {
		v := cellView{hop: uint32(1 + pick(8)), dir: uint8(pick(2)), circuit: uint64(1 + pick(3)), counter: uint64(pick(3)), outputCircuit: uint64(1 + pick(3)), outputCounter: uint64(pick(3)), localTime: int64(pick(10)), stages: stageLocal, cover: pick(3) == 0, delivered: flag(), paired: pick(3) == 0, nilReply: pick(3) == 0, outTransport: -1}
		if pick(3) == 0 {
			v.stages |= stageInput
		}
		if pick(4) == 0 {
			v.stages |= stageSealed
		}
		v.input = ref(pick(2))
		if pick(4) != 0 {
			v.inner = framed()
		}
		v.output = ref(pick(2))
		v.reply = ref(pick(2))
		if len(c.transports) > 0 && pick(3) == 0 {
			v.outTransport = pick(len(c.transports))
		}
		c.view.cells = append(c.view.cells, v)
	}
	for i := range c.view.cells {
		if pick(2) == 0 {
			c.pendingCells = append(c.pendingCells, i)
		}
	}
	for i := range c.transports {
		if pick(2) == 0 {
			c.pendingTransports = append(c.pendingTransports, i)
		}
	}
	for i := range c.view.frames {
		if pick(2) == 0 {
			c.pendingFrames = append(c.pendingFrames, i)
		}
	}
	for range pick(3) {
		c.bindings[uint64(1+pick(3))<<1|uint64(pick(2))] = uint32(1 + pick(4))
	}
	installIndexes(c, r)
}

func assertSameCollector(t *testing.T, seed uint64, want, got *collector) {
	t.Helper()
	same := reflect.DeepEqual(want.transports, got.transports) && reflect.DeepEqual(want.view.cells, got.view.cells) && reflect.DeepEqual(want.view.setups, got.view.setups) && reflect.DeepEqual(want.view.connections, got.view.connections) && reflect.DeepEqual(want.view.frames, got.view.frames)
	same = same && slices.Equal(want.pendingCells, got.pendingCells) && slices.Equal(want.pendingTransports, got.pendingTransports) && slices.Equal(want.pendingFrames, got.pendingFrames) && reflect.DeepEqual(want.bindings, got.bindings)
	same = same && want.err == got.err && want.summary == got.summary
	a, b := want.arena, got.arena
	same = same && a.used == b.used && a.live == b.live && a.high == b.high && slices.Equal(arenaSpans(a), arenaSpans(b)) && bytes.Equal(a.buffer.Bytes(), b.buffer.Bytes())
	if !same {
		t.Fatalf("seed %d: indexed state differs from the linear reference", seed)
	}
}

func TestCollectorHistoryMatchesEqualFullScan(t *testing.T) {
	want, got := historyCollector(t, 1<<16), historyCollector(t, 1<<16)
	var ambiguous, matched [3]int
	for seed := range uint64(10000) {
		resetHistoryCollector(want)
		resetHistoryCollector(got)
		populateHistory(want, seed)
		populateHistory(got, seed)
		for g := uint32(1); g <= 9; g++ {
			w := hopSetupLinear(want, g)
			s := got.setupForHop(g)
			if (w == nil) != (s == nil) || w != nil && *w != *s || want.err != got.err {
				t.Fatalf("seed %d hop %d: setup lookup differs", seed, g)
			}
		}
		for i := range want.view.setups {
			w := outboundSetupTransportLinear(want, &want.view.setups[i])
			m, amb := got.outboundSetupTransport(&got.view.setups[i])
			if amb {
				got.fail(ReasonContract)
				ambiguous[0]++
			}
			if w >= 0 {
				matched[0]++
			}
			if w != m || want.err != got.err {
				t.Fatalf("seed %d setup %d: outbound match %d/%d, err %s/%s", seed, i, w, m, want.err, got.err)
			}
		}
		for g := uint32(1); g <= 9; g++ {
			for _, cover := range []bool{false, true} {
				for _, payload := range [][]byte{{}, {0}, {1}} {
					w := exitRequestLinear(want, g, cover, payload)
					m, amb := got.exitRequest(g, cover, payload)
					if amb {
						got.fail(ReasonContract)
						ambiguous[1]++
					}
					if w >= 0 {
						matched[1]++
					}
					if w != m || want.err != got.err {
						t.Fatalf("seed %d hop %d: exit request %d/%d", seed, g, w, m)
					}
				}
			}
		}
		for circuit := uint64(1); circuit <= 4; circuit++ {
			for _, payload := range [][]byte{{}, {0}, {1}, {0, 1}} {
				for _, call := range []int64{3, 9} {
					wi, wh := deliveredRequestLinear(want, circuit, payload, call)
					gi, gh, amb := got.deliveredRequest(circuit, payload, call)
					if amb {
						got.fail(ReasonContract)
						ambiguous[2]++
					}
					if wi >= 0 {
						matched[2]++
					}
					if wi != gi || wh != gh || want.err != got.err {
						t.Fatalf("seed %d circuit %d: deliver %d/%d hop %d/%d", seed, circuit, wi, gi, wh, gh)
					}
				}
			}
		}
		assertSameCollector(t, seed, want, got)
	}
	// the exit loop breaks at its first match, so its ambiguity branch is unreachable in both
	if ambiguous[0] < 20 || ambiguous[1] != 0 || ambiguous[2] < 100 || slices.Min(matched[:]) < 500 {
		t.Fatalf("generator coverage: matched %v, ambiguous %v", matched, ambiguous)
	}
	t.Logf("matched %v, ambiguous %v", matched, ambiguous)
}

func TestAssociateMatchesLinearReference(t *testing.T) {
	want, got := historyCollector(t, 1<<16), historyCollector(t, 1<<16)
	var failed, erased int
	for seed := range uint64(10000) {
		resetHistoryCollector(want)
		resetHistoryCollector(got)
		populateHistory(want, seed)
		populateHistory(got, seed)
		live := want.arena.live
		want.associateLinear()
		got.associate()
		assertSameCollector(t, seed, want, got)
		if want.err != ReasonNone {
			failed++
		}
		if want.arena.live < live {
			erased++
		}
	}
	if failed == 0 || failed == 10000 || erased == 0 {
		t.Fatalf("generator coverage: %d failed, %d with erasure", failed, erased)
	}
}

func TestIndexListHeadTrim(t *testing.T) {
	c := &collector{}
	c.view.cells = make([]cellView, 6)
	for _, i := range []int{1, 2, 4} {
		c.view.cells[i].paired = true
		c.view.cells[i].delivered = true
	}
	for i := 1; i <= 5; i++ {
		c.view.cells[i].hop, c.view.cells[i].circuit, c.view.cells[i].localTime = 7, 9, 1
	}
	c.view.cells[3].localTime = 100
	c.pairIndex = map[uint32]*indexList{7: {items: []int{1, 2, 3, 4, 5}}}
	c.deliverIndex = map[uint64]*indexList{9: {items: []int{1, 2, 3, 4, 5}}}
	c.exitRequest(7, true, nil)
	c.deliveredRequest(9, nil, 50)
	for _, l := range []*indexList{c.pairIndex[7], c.deliverIndex[9]} {
		if l.head != 2 || !slices.Equal(l.live(), []int{3, 4, 5}) || len(l.items) != 5 {
			t.Fatalf("head %d live %v", l.head, l.live())
		}
	}
	// each: 5 candidates walked without a match, then 2 head trims over cells 1 and 2
	if c.visits[visitPair] != 7 || c.visits[visitDeliver] != 7 {
		t.Fatalf("visits pair %d deliver %d", c.visits[visitPair], c.visits[visitDeliver])
	}
}

func TestSetupHopIndexRejectsDuplicateHop(t *testing.T) {
	c := historyCollector(t, 4096)
	c.view.setups = []setupView{{context: [32]byte{1}}, {context: [32]byte{2}}}
	c.hopCreated(5, keyTag{purpose: "cell", context: [32]byte{1}})
	if c.err != ReasonNone {
		t.Fatalf("first hop failed: %s", c.err)
	}
	c.hopCreated(5, keyTag{purpose: "cell", context: [32]byte{2}})
	if c.err != ReasonContract || c.setupByHop[5] != 0 || c.setupForHop(5) != &c.view.setups[0] {
		t.Fatalf("err %s index %v", c.err, c.setupByHop)
	}
}

func TestTransportIndexCompactionDropsOnlyErased(t *testing.T) {
	c := historyCollector(t, 4096)
	key := transportKey{5, 0, byte(wire.KindData)}
	for i := 1; i <= 5; i++ {
		c.transports = append(c.transports, transportView{header: wire.Header{Kind: wire.KindData, Circuit: 5}, cell: c.copy(make([]byte, 20))})
		c.transportIndex[key] = append(c.transportIndex[key], i-1)
	}
	c.arena.erase(&c.transports[1].cell)
	c.arena.erase(&c.transports[3].cell)
	if got := c.liveTransports(key); !slices.Equal(got, []int{0, 2, 4}) || !slices.Equal(c.transportIndex[key], []int{0, 2, 4}) {
		t.Fatalf("compacted %v", got)
	}
	if c.liveTransports(transportKey{6, 0, byte(wire.KindData)}) != nil || len(c.transportIndex) != 1 {
		t.Fatal("a missing key was created")
	}
}

func TestCollectorOutboundSetupIndexedMatch(t *testing.T) {
	const port, x, y = 7000, 41, 42
	build := func(extra bool, indexed bool) *collector {
		c := historyCollector(t, 1<<20)
		c.view.connections = []connectionView{{generation: 1}, {generation: 2, remotePort: port, initiator: true, authenticated: true}}
		inner := []byte("setup inner")
		c.view.setups = []setupView{{connection: 1, nextPort: port, nextCircuit: x, index: 0, inner: c.copy(inner)}}
		cell := append(make([]byte, 18), inner...)
		add := func(circuit uint64, index bool) {
			c.transports = append(c.transports, transportView{direction: 1, matched: true, connection: 2, header: wire.Header{Kind: wire.KindControl, Circuit: circuit, Counter: 1}, cell: c.copy(cell)})
			if index {
				key := transportKey{circuit, 1, byte(wire.KindControl)}
				c.transportIndex[key] = append(c.transportIndex[key], len(c.transports)-1)
			}
		}
		for range 1000 {
			add(y, true)
		}
		add(x, indexed)
		if extra {
			add(x, true)
		}
		c.associate()
		return c
	}
	c := build(false, true)
	if c.err != ReasonNone || c.view.setups[0].outConnection != 2 || c.visits[visitSetupOut] != 1 {
		t.Fatalf("err %s out %d visits %d", c.err, c.view.setups[0].outConnection, c.visits[visitSetupOut])
	}
	if c = build(true, true); c.err != ReasonContract {
		t.Fatal("two outbound transports were not ambiguous")
	}
	if c = build(false, false); c.err != ReasonNone || c.view.setups[0].outConnection != 0 {
		t.Fatal("a transport outside the index was matched")
	}
}

func checkHistoryIndexes(t *testing.T, step int, c *collector) {
	t.Helper()
	d := deriveIndexes(c)
	if !reflect.DeepEqual(d.setups, c.setupByHop) && (len(d.setups) != 0 || len(c.setupByHop) != 0) {
		t.Fatalf("step %d: setup index %v, derived %v", step, c.setupByHop, d.setups)
	}
	lists := func(name string, derived map[uint64][]int, kept map[uint64]*indexList, dead func(int) bool) {
		if len(derived) != len(kept) {
			t.Fatalf("step %d: %s keys %d, derived %d", step, name, len(kept), len(derived))
		}
		for key, items := range derived {
			l := kept[key]
			if l == nil || !slices.Equal(l.items, items) {
				t.Fatalf("step %d: %s list %d differs", step, name, key)
			}
			for _, i := range l.items[:l.head] {
				if !dead(i) {
					t.Fatalf("step %d: %s head skipped a live entry", step, name)
				}
			}
		}
	}
	pairs, pairKept := map[uint64][]int{}, map[uint64]*indexList{}
	for k, v := range d.pairs {
		pairs[uint64(k)] = v
	}
	for k, v := range c.pairIndex {
		pairKept[uint64(k)] = v
	}
	lists("pair", pairs, pairKept, func(i int) bool { return c.view.cells[i].paired })
	lists("deliver", d.delivers, c.deliverIndex, func(i int) bool { return c.view.cells[i].delivered })
	for key, items := range d.transports {
		kept := c.transportIndex[key]
		var live, keptLive []int
		for _, i := range items {
			if c.transports[i].cell.size != 0 {
				live = append(live, i)
			}
		}
		for _, i := range kept {
			if c.transports[i].cell.size != 0 {
				keptLive = append(keptLive, i)
			}
		}
		if !slices.Equal(live, keptLive) || !slices.IsSorted(kept) || len(kept) > len(items) {
			t.Fatalf("step %d: transport list %v differs", step, key)
		}
	}
	if len(c.transportIndex) != len(d.transports) {
		t.Fatalf("step %d: transport keys %d, derived %d", step, len(c.transportIndex), len(d.transports))
	}
}

func TestCollectorIndexInvariant(t *testing.T) {
	for seed := range uint64(40) {
		r := rand.New(rand.NewPCG(seed, 2101))
		c := historyCollector(t, 4<<20)
		c.publicKeySize = 2
		clock := int64(0)
		c.now = func() int64 { clock++; return clock }
		for g := uint32(1); g <= 3; g++ {
			c.view.connections = append(c.view.connections, connectionView{generation: g, remotePort: uint16(7000 + g), initiator: g != 1})
		}
		contexts := [][32]byte{{1}, {2}, {3}, {4}, {5}, {6}}
		payload := func() []byte { return []byte{byte(r.IntN(2))} }
		deliver := observeDeliver(c, nil, func(_ uint64, b []byte) []byte {
			if r.IntN(3) == 0 {
				return nil
			}
			return b
		})
		for step := range 600 {
			c.mu.Lock()
			switch r.IntN(8) {
			case 0:
				plain := make([]byte, 73+2)
				if r.IntN(2) == 0 {
					plain[0] = 1
					copy(plain[1:65], loopback(uint16(7001+r.IntN(2))))
				}
				binary.BigEndian.PutUint64(plain[65:73], uint64(1+r.IntN(3)))
				copy(plain[73:], payload())
				c.setupOpened(c.generation(), keyTag{purpose: "setup", context: contexts[r.IntN(len(contexts))]}, providerIONonce(16, 0, uint64(1+r.IntN(3)), 0), payload(), plain, []byte{wire.Version, byte(wire.KindControl), byte(r.IntN(2))}, clock)
			case 1:
				c.hopCreated(c.generation(), keyTag{purpose: "cell", context: contexts[r.IntN(len(contexts))]})
			case 2, 3:
				if len(c.view.setups) == 0 {
					break
				}
				s := c.view.setups[r.IntN(len(c.view.setups))]
				open := r.IntN(3) != 0
				dir := uint8(0)
				if !open {
					dir = 1
				}
				counter := uint64(r.IntN(4))
				cipher := wire.BodySize - int(s.index)*16
				in, out := make([]byte, cipher), make([]byte, cipher-16)
				body := payload()
				if r.IntN(4) == 0 {
					body = nil
				}
				framing := uint16(len(body))
				if body == nil && r.IntN(2) == 0 {
					framing |= 0x8000
				}
				if open {
					binary.BigEndian.PutUint16(out, framing)
					copy(out[2:], body)
				} else {
					in, out = out, in
					binary.BigEndian.PutUint16(in, framing)
					copy(in[2:], body)
				}
				ad := make([]byte, 11)
				ad[0], ad[1], ad[10] = wire.Version, byte(wire.KindData), s.index
				binary.BigEndian.PutUint64(ad[2:10], counter)
				c.hopOperation(s.hop, open, providerIONonce(16, dir, s.circuit, counter), in, out, ad, clock)
			case 4:
				kind := []wire.Kind{wire.KindControl, wire.KindData, wire.KindPadding}[r.IntN(3)]
				cell, _ := wire.NewCell(wire.Header{Kind: kind, Circuit: uint64(1 + r.IntN(3)), Counter: uint64(r.IntN(3))}, make([]byte, wire.BodySize))
				copy(cell[18:], payload())
				c.transport(uint32(1+r.IntN(3)), r.IntN(2) == 0, payload(), cell[:], clock)
			case 5:
				c.mu.Unlock()
				(&observedConn{c: c, generation: uint32(1 + r.IntN(3))}).frame(payload(), uint8(r.IntN(2)), clock)
				c.mu.Lock()
			case 6:
				c.mu.Unlock()
				deliver(uint64(1+r.IntN(3)), payload())
				c.mu.Lock()
			case 7:
				c.released(uint32(1+r.IntN(int(c.next)+1)), keyTag{purpose: "cell"}, clock)
				c.associate()
			}
			c.mu.Unlock()
			checkHistoryIndexes(t, step, c)
		}
		if len(c.view.cells) == 0 || len(c.setupByHop) == 0 {
			t.Fatalf("seed %d: operations reached no indexed state", seed)
		}
		c.close()
		if c.setupByHop != nil || c.pairIndex != nil || c.deliverIndex != nil || c.transportIndex != nil {
			t.Fatal("close kept an index")
		}
	}
}
