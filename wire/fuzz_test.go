package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/crypto/gost"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

const fuzzHops = 3

// one chain of three nodes with everything a client and its nodes send over it
type fuzzChain struct {
	p     jcrypto.CryptoProvider
	privs []*secmem.Buffer
	pubs  [][]byte
	ids   [][]byte
	hops  []SetupHop
	keys  []*secmem.Buffer
	offs  []Offsets
	// setups[i], cells[i] and replies[i] travel the link into node i
	setups  []*Cell
	cells   []*Cell
	covers  []*Cell
	replies []*Cell
}

const (
	fuzzMessage = "a message of the seed"
	fuzzReply   = "its reply"
	fuzzCounter = 41
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newFuzzChain(p jcrypto.CryptoProvider) *fuzzChain {
	c := &fuzzChain{p: p}
	providertest.FixedRandom(1, func() { c.build() })
	return c
}

func (c *fuzzChain) build() {
	for i := range fuzzHops {
		priv, pub, err := c.p.GenerateEphemeral()
		if err != nil {
			panic(err)
		}
		c.privs, c.pubs = append(c.privs, priv), append(c.pubs, pub)
		// only its bytes take part, and one node goes without
		id := bytes.Repeat([]byte{byte(0xa0 + i)}, len(pub))
		if i == 1 {
			id = nil
		}
		c.ids = append(c.ids, id)
		hop := SetupHop{StaticPub: pub, Identity: id, Link: uint64(200 + i)}
		if i < fuzzHops-1 {
			hop.NextAddr, hop.NextCircuit = "relay-next:9000", uint64(201+i)
		}
		c.hops = append(c.hops, hop)
	}
	s := must(BuildSetup(c.p, c.hops))
	c.keys, c.offs = s.CellKeys, s.Offsets

	cell := s.Cell
	for i := range fuzzHops {
		c.setups = append(c.setups, cell)
		layer := must(OpenSetup(c.p, c.privs[i], c.pubs[i], c.ids[i], cell))
		layer.CellKey.Release()
		cell = must(ForwardSetup(layer, i))
	}
	circuit := c.circuit()
	defer circuit.Close()
	c.cells = c.forward(must(circuit.Seal(fuzzCounter, []byte(fuzzMessage))))
	c.covers = c.forward(must(circuit.SealCover(fuzzCounter + 1)))

	c.replies = make([]*Cell, fuzzHops)
	last := c.hop(fuzzHops - 1)
	c.replies[fuzzHops-1] = must(last.SealReply(c.hops[fuzzHops-1].Link, 7, []byte(fuzzReply)))
	last.Close()
	for i := fuzzHops - 2; i >= 0; i-- {
		h := c.hop(i)
		c.replies[i] = must(h.Wrap(c.replies[i+1], c.hops[i].Link))
		h.Close()
	}
}

func (c *fuzzChain) forward(cell *Cell) []*Cell {
	out := []*Cell{cell}
	for i := range fuzzHops - 1 {
		h := c.hop(i)
		cell = must(h.Peel(cell))
		h.Close()
		cell.SetCircuit(c.hops[i+1].Link)
		out = append(out, cell)
	}
	return out
}

func (c *fuzzChain) circuit() *Circuit {
	return must(NewCircuit(c.p, c.keys, c.offs, []uint64{200, 201, 202}))
}

func (c *fuzzChain) hop(i int) *Hop { return must(NewHop(c.p, c.keys[i], c.offs[i], i)) }

var fuzzChains = [2]func() *fuzzChain{
	sync.OnceValue(func() *fuzzChain { return newFuzzChain(c25519.New()) }),
	sync.OnceValue(func() *fuzzChain { return newFuzzChain(gost.New()) }),
}

func fuzzChainOn(onGOST bool) *fuzzChain {
	if onGOST {
		return fuzzChains[1]()
	}
	return fuzzChains[0]()
}

// a link delivers whole cells only, so an input is written over a genuine one:
// the mutator changes lengths more often than bytes, and a cell keeps its
// genuine tail then
func fuzzCell(genuine *Cell, raw []byte) *Cell {
	c := *genuine
	copy(c[:], raw)
	return &c
}

func FuzzCellHeader(f *testing.F) {
	for _, c := range []*Cell{fuzzChainOn(false).setups[0], fuzzChainOn(false).cells[1], NewPadding()} {
		f.Add(c[:])
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		c := fuzzCell(NewPadding(), raw)
		raw = bytes.Clone(c[:])
		h, err := c.Header()
		known := raw[1] == 1 || raw[1] == 3 || raw[1] == 4
		if (err == nil) != (raw[0] == 2 && known) {
			t.Fatalf("header % x: %v", raw[:headerSize], err)
		}
		if c.IsPadding() != (err == nil && raw[1] == 4) {
			t.Fatalf("header % x: padding is %v", raw[:headerSize], c.IsPadding())
		}
		if err != nil {
			return
		}
		again, err := NewCell(h, c.Body())
		if err != nil || !bytes.Equal(again[:], raw) {
			t.Fatalf("%+v does not encode back to % x: %v", h, raw[:headerSize], err)
		}
	})
}

// a setup opens at a node only if its layer, its link and its index are those
// of the seed, and a refused one leaves no key behind
func FuzzOpenSetup(f *testing.F) {
	for _, onGOST := range []bool{false, true} {
		c := fuzzChainOn(onGOST)
		for i, s := range c.setups {
			f.Add(onGOST, uint8(i), s[:])
		}
		f.Add(onGOST, uint8(0), c.cells[0][:])
		past := *c.setups[0]
		binary.BigEndian.PutUint64(past[10:18], MaxHops)
		f.Add(onGOST, uint8(0), past[:])
	}
	f.Fuzz(func(t *testing.T, onGOST bool, node uint8, raw []byte) {
		c, i := fuzzChainOn(onGOST), int(node%fuzzHops)
		cell := fuzzCell(c.setups[i], raw)
		raw = bytes.Clone(cell[:])
		p := providertest.Track(c.p)
		layer, err := OpenSetup(p, c.privs[i], c.pubs[i], c.ids[i], cell)
		perHop := len(c.pubs[i]) + 16 + setupHdr
		genuine := bytes.Equal(raw[:headerSize+BodySize-i*perHop], c.setups[i][:headerSize+BodySize-i*perHop])
		if genuine != (err == nil) {
			t.Fatalf("node %d: a genuine layer is %v, OpenSetup says %v", i, genuine, err)
		}
		if err != nil {
			if n := p.Live(); layer != nil || n != 0 {
				t.Fatalf("node %d: a refused setup left %d keys", i, n)
			}
			return
		}
		defer layer.CellKey.Release()
		if n := p.Live(); n != 1 {
			t.Fatalf("node %d: %d keys held after a setup, want the cell key", i, n)
		}
		if layer.NextAddr != c.hops[i].NextAddr || layer.NextCircuit != c.hops[i].NextCircuit || layer.Offsets != c.offs[i] || !layer.CellKey.Equal(c.keys[i]) {
			t.Fatalf("node %d opened another layer than the one built", i)
		}
	})
}

// whoever builds a layer seals what it likes in it: a node takes the header
// BuildSetup writes for the same next hop and nothing else
func FuzzSetupPlaintext(f *testing.F) {
	header := func(flag byte, addr string, next uint64) []byte {
		h := make([]byte, setupHdr)
		h[0] = flag
		copy(h[setupFlags:setupFlags+AddrSize], addr)
		binary.BigEndian.PutUint64(h[setupFlags+AddrSize:], next)
		return h
	}
	full := string(bytes.Repeat([]byte{'a'}, AddrSize-5)) + ":9000"
	for _, h := range [][]byte{
		header(0, "", 0), header(0, "", counterLimit-1), header(0, "", counterLimit),
		header(1, "relay-next:9000", 201), header(1, "relay-next:9000", ^uint64(0)), header(1, full, 0),
		header(2, "", 0), header(0x30, "", 0), header(2, "relay-next:9000", 201), header(255, "relay-next:9000", 201),
		header(0, "relay-next:9000", 0), header(0, "\x00relay-next:9000", 0), header(1, "", 201),
		header(1, "relay\x00next:9000", 201), header(1, "\x00relay-next:9000", 201), header(1, "relay-next:9000\x00\x00x", 201),
	} {
		f.Add(h)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		c := fuzzChainOn(false)
		header := make([]byte, setupHdr)
		copy(header, raw)
		addr, tail, _ := bytes.Cut(header[setupFlags:setupFlags+AddrSize], []byte{0})
		next := binary.BigEndian.Uint64(header[setupFlags+AddrSize:])
		canonical := bytes.Count(tail, []byte{0}) == len(tail) &&
			(header[0] == 0 && len(addr) == 0 && next < counterLimit || header[0] == 1 && len(addr) > 0)

		p := providertest.Track(c.p)
		layer, err := OpenSetup(p, c.privs[0], c.pubs[0], c.ids[0], sealedSetup(t, c.p, c.pubs[0], c.ids[0], 200, header))
		if canonical != (err == nil) {
			t.Fatalf("header % x: canonical is %v, OpenSetup says %v", header, canonical, err)
		}
		if err != nil {
			if n := p.Live(); layer != nil || n != 0 || !errors.Is(err, ErrFraming) {
				t.Fatalf("header % x is refused with %v and leaves %d keys", header, err, n)
			}
			return
		}
		layer.CellKey.Release()
		again := make([]byte, setupHdr)
		value := layer.First
		if layer.NextAddr != "" {
			again[0], value = 1, layer.NextCircuit
		}
		copy(again[setupFlags:], layer.NextAddr)
		binary.BigEndian.PutUint64(again[setupFlags+AddrSize:], value)
		if !bytes.Equal(again, header) {
			t.Fatalf("% x is accepted and encodes again as % x", header, again)
		}
	})
}

// what a client puts into a chain is what each node takes out of it
func FuzzSetupRoundTrip(f *testing.F) {
	f.Add(false, uint8(2), "relay-2.jimichi.svc.cluster.local:9000", uint64(200), uint64(201))
	f.Add(true, uint8(1), "[2001:db8::1]:9000", uint64(1)<<63, uint64(0))
	f.Add(false, uint8(0), "", uint64(0), ^uint64(0))
	f.Add(false, uint8(1), string(bytes.Repeat([]byte{'a'}, AddrSize+1)), uint64(1), uint64(2))
	f.Add(false, uint8(1), "relay\x00next:9000", uint64(1), uint64(2))
	f.Add(false, uint8(2), "relay-next:9000\x00", uint64(1), uint64(2))
	f.Add(false, uint8(1), "\x00", uint64(1), uint64(2))
	f.Fuzz(func(t *testing.T, onGOST bool, hops uint8, addr string, link, next uint64) {
		c := fuzzChainOn(onGOST)
		n := 1 + int(hops%fuzzHops)
		if addr == "" && n > 1 {
			return
		}
		chain := make([]SetupHop, n)
		for i := range chain {
			chain[i] = SetupHop{StaticPub: c.pubs[i], Identity: c.ids[i], Link: link + uint64(i)}
			if i < n-1 {
				chain[i].NextAddr, chain[i].NextCircuit = addr, next^uint64(i)
			}
		}
		s, err := BuildSetup(c.p, chain)
		if n > 1 && len(addr) > AddrSize {
			if !errors.Is(err, ErrAddrSize) {
				t.Fatalf("an address of %d bytes: %v", len(addr), err)
			}
			return
		}
		if n > 1 && bytes.IndexByte([]byte(addr), 0) >= 0 {
			if !errors.Is(err, ErrAddrNUL) {
				t.Fatalf("the address %q: %v", addr, err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			for _, k := range s.CellKeys {
				k.Release()
			}
		}()
		cell := s.Cell
		for i := range chain {
			cell.SetCircuit(chain[i].Link)
			layer, err := OpenSetup(c.p, c.privs[i], c.pubs[i], c.ids[i], cell)
			if err != nil {
				t.Fatalf("hop %d of %d: %v", i, n, err)
			}
			same := layer.CellKey.Equal(s.CellKeys[i])
			layer.CellKey.Release()
			if !same || layer.Offsets != s.Offsets[i] || layer.NextAddr != chain[i].NextAddr || layer.NextCircuit != chain[i].NextCircuit {
				t.Fatalf("hop %d of %d: %q and %d came out, %q and %d went in", i, n, layer.NextAddr, layer.NextCircuit, chain[i].NextAddr, chain[i].NextCircuit)
			}
			if i == n-1 && layer.First != firstForward(s.Offsets[:i]) {
				t.Fatalf("the exit expects %d first", layer.First)
			}
			if cell, err = ForwardSetup(layer, i); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// bytes of a cell node i authenticates: its header and its layer
func covered(i int) int { return headerSize + layerLen(i, 16) }

func FuzzHopOpen(f *testing.F) {
	for _, onGOST := range []bool{false, true} {
		c := fuzzChainOn(onGOST)
		for i := range fuzzHops {
			f.Add(onGOST, uint8(i), c.cells[i][:])
			f.Add(onGOST, uint8(i), c.covers[i][:])
		}
		f.Add(onGOST, uint8(0), c.setups[0][:])
	}
	f.Fuzz(func(t *testing.T, onGOST bool, node uint8, raw []byte) {
		c, i := fuzzChainOn(onGOST), int(node%fuzzHops)
		cell := fuzzCell(c.cells[i], raw)
		raw = bytes.Clone(cell[:])
		h := c.hop(i)
		defer h.Close()
		n := covered(i)
		data, cover := bytes.Equal(raw[:n], c.cells[i][:n]), bytes.Equal(raw[:n], c.covers[i][:n])

		if i == fuzzHops-1 {
			payload, isCover, err := h.OpenLast(cell)
			switch {
			case (err == nil) != (data || cover):
				t.Fatalf("a genuine cell is %v, OpenLast says %v", data || cover, err)
			case err == nil && (isCover != cover || data && string(payload) != fuzzMessage || cover && len(payload) != 0):
				t.Fatalf("OpenLast gives %q, cover %v", payload, isCover)
			}
			return
		}
		out, err := h.Peel(cell)
		if (err == nil) != (data || cover) {
			t.Fatalf("node %d: a genuine cell is %v, Peel says %v", i, data || cover, err)
		}
		if err != nil {
			return
		}
		want := c.cells[i+1]
		if cover {
			want = c.covers[i+1]
		}
		out.SetCircuit(c.hops[i+1].Link)
		if m := covered(i + 1); !bytes.Equal(out[:m], want[:m]) {
			t.Fatalf("node %d passes on another cell than the one sealed", i)
		}
	})
}

// a node cannot open what its next hop sends, so it wraps any data cell with a
// counter in range and refuses the rest; the client opens the outcome only if
// the layer inside is the genuine one
func FuzzHopWrap(f *testing.F) {
	for _, onGOST := range []bool{false, true} {
		c := fuzzChainOn(onGOST)
		for i := range fuzzHops - 1 {
			f.Add(onGOST, uint8(i), c.replies[i+1][:])
		}
		f.Add(onGOST, uint8(1), []byte{Version, byte(KindControl)})
		f.Add(onGOST, uint8(1), []byte{Version, byte(KindPadding)})
		past := *c.replies[1]
		past[10] |= 0x40
		f.Add(onGOST, uint8(0), past[:])
	}
	f.Fuzz(func(t *testing.T, onGOST bool, node uint8, raw []byte) {
		c, i := fuzzChainOn(onGOST), int(node%(fuzzHops-1))
		cell := fuzzCell(c.replies[i+1], raw)
		raw = bytes.Clone(cell[:])
		h := c.hop(i)
		defer h.Close()
		out, err := h.Wrap(cell, c.hops[i].Link)
		if want := raw[0] == 2 && raw[1] == 1 && raw[10] < 0x40; want != (err == nil) {
			t.Fatalf("node %d wraps a cell with the header % x: %v", i, raw[:headerSize], err)
		}
		if err != nil {
			if out != nil {
				t.Fatalf("node %d: a refused cell goes on", i)
			}
			return
		}
		counter := (binary.BigEndian.Uint64(raw[10:18]) + c.offs[i][Backward]) % (1 << 62)
		if hdr, err := out.Header(); err != nil || hdr != (Header{Version: Version, Kind: KindData, Circuit: c.hops[i].Link, Counter: counter}) {
			t.Fatalf("node %d sends on %+v, %v", i, hdr, err)
		}
		for j := i - 1; j >= 0; j-- {
			before := c.hop(j)
			out = must(before.Wrap(out, c.hops[j].Link))
			before.Close()
		}
		circuit := c.circuit()
		defer circuit.Close()
		payload, cover, err := circuit.OpenExit(out, Backward)
		genuine := bytes.Equal(raw[10:covered(i+1)], c.replies[i+1][10:covered(i+1)])
		if genuine != (err == nil) || genuine && (cover || string(payload) != fuzzReply) {
			t.Fatalf("a genuine reply is %v, the client reads %q, cover %v, %v", genuine, payload, cover, err)
		}
	})
}

func FuzzOpenExit(f *testing.F) {
	for _, onGOST := range []bool{false, true} {
		c := fuzzChainOn(onGOST)
		f.Add(onGOST, c.replies[0][:])
		f.Add(onGOST, c.replies[1][:])
		f.Add(onGOST, c.cells[0][:])
	}
	f.Fuzz(func(t *testing.T, onGOST bool, raw []byte) {
		c := fuzzChainOn(onGOST)
		cell := fuzzCell(c.replies[0], raw)
		raw = bytes.Clone(cell[:])
		circuit := c.circuit()
		defer circuit.Close()
		payload, cover, err := circuit.OpenExit(cell, Backward)
		// the client looks a circuit up by its link, so the identifier in the
		// header is not what the layers are bound to
		genuine := bytes.Equal(raw[:2], c.replies[0][:2]) && bytes.Equal(raw[10:], c.replies[0][10:])
		if genuine != (err == nil) {
			t.Fatalf("a genuine reply is %v, OpenExit says %v", genuine, err)
		}
		if err == nil && (cover || string(payload) != fuzzReply) {
			t.Fatalf("OpenExit gives %q, cover %v", payload, cover)
		}
	})
}

// any payload crosses the chain both ways unchanged, or is refused before it
// is sealed
func FuzzCircuitRoundTrip(f *testing.F) {
	f.Add(false, uint64(0), []byte(fuzzMessage), false)
	f.Add(true, cellLimit-1, bytes.Repeat([]byte{1}, BodySize-3*16-2), false)
	f.Add(false, cellLimit, []byte{}, true)
	f.Add(true, uint64(9), bytes.Repeat([]byte{1}, BodySize-3*16-1), false)
	f.Fuzz(func(t *testing.T, onGOST bool, counter uint64, payload []byte, cover bool) {
		c := fuzzChainOn(onGOST)
		circuit := c.circuit()
		defer circuit.Close()
		if cover {
			payload = nil
		}
		cell, err := circuit.seal(counter, payload, cover)
		if refused := len(payload) > circuit.MaxPayload() || counter >= cellLimit; refused != (err != nil) {
			t.Fatalf("%d bytes under counter %d: %v", len(payload), counter, err)
		}
		if err != nil {
			return
		}
		cells := c.forward(cell)
		exit := c.hop(fuzzHops - 1)
		defer exit.Close()
		got, isCover, err := exit.OpenLast(cells[fuzzHops-1])
		if err != nil || isCover != cover || !bytes.Equal(got, payload) {
			t.Fatalf("the exit reads %x, cover %v: %v", got, isCover, err)
		}
		back, err := exit.sealReply(c.hops[fuzzHops-1].Link, counter, payload, cover)
		if err != nil {
			t.Fatal(err)
		}
		for i := fuzzHops - 2; i >= 0; i-- {
			h := c.hop(i)
			back, err = h.Wrap(back, c.hops[i].Link)
			h.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
		h, err := back.Header()
		if err != nil || circuit.ReplyNumber(h.Counter) != counter {
			t.Fatalf("a reply numbered %d arrives as %d: %v", counter, circuit.ReplyNumber(h.Counter), err)
		}
		got, isCover, err = circuit.OpenExit(back, Backward)
		if err != nil || isCover != cover || !bytes.Equal(got, payload) {
			t.Fatalf("the client reads %x, cover %v: %v", got, isCover, err)
		}
	})
}

func FuzzUnframe(f *testing.F) {
	for _, cover := range []bool{false, true} {
		inner := make([]byte, 64)
		payload := []byte(fuzzMessage)
		if cover {
			payload = nil
		}
		if err := frame(inner, payload, cover); err != nil {
			f.Fatal(err)
		}
		f.Add(inner)
	}
	f.Add([]byte{0, 1})
	f.Add([]byte{0x80, 1, 0})
	f.Add([]byte{0})
	f.Fuzz(func(t *testing.T, inner []byte) {
		payload, cover, err := unframe(inner)
		ok := false
		if len(inner) >= 2 {
			n := int(inner[0]&0x7f)<<8 | int(inner[1])
			ok = n <= len(inner)-2 && (inner[0] < 0x80 || n == 0)
		}
		if ok != (err == nil) {
			t.Fatalf("% x: %v", inner[:min(len(inner), 8)], err)
		}
		if err != nil {
			if payload != nil || !errors.Is(err, ErrFraming) {
				t.Fatalf("a refused frame gives %x and %v", payload, err)
			}
			return
		}
		again := make([]byte, len(inner))
		if err := frame(again, payload, cover); err != nil || !bytes.Equal(again[:2+len(payload)], inner[:2+len(payload)]) {
			t.Fatalf("% x frames again as % x: %v", inner[:2+len(payload)], again[:2+len(payload)], err)
		}
	})
}

// against a set of the values taken: strictly one after another, none twice
func FuzzSequence(f *testing.F) {
	f.Add(uint64(0), false, []byte{0, 0, 0, 1, 0})
	f.Add(counterLimit-2, true, []byte{0, 0, 0, 0, 2})
	f.Add(counterLimit, false, []byte{0, 3})
	f.Fuzz(func(t *testing.T, first uint64, fixed bool, steps []byte) {
		var s Sequence
		if fixed {
			if first >= counterLimit {
				return
			}
			s.Expect(first)
		}
		due, started := first, fixed
		taken := map[uint64]bool{}
		for _, step := range steps {
			// 0 is the value due, the others lie around it
			v := due + uint64(int64(int8(step)))
			want := v < counterLimit && (!started || v == due)
			if got := s.Next(v); got != want || got && taken[v] {
				t.Fatalf("value %d with %d due: taken is %v", v, due, got)
			}
			if want {
				taken[v], started = true, true
				due = (v + 1) % counterLimit
			}
		}
	})
}

func FuzzSetupCache(f *testing.F) {
	f.Add(uint8(2), []byte{1, 2, 1, 3, 2})
	f.Add(uint8(1), []byte{0, 0, 1})
	f.Fuzz(func(t *testing.T, size uint8, tags []byte) {
		if size == 0 {
			return
		}
		c := NewSetupCache(int(size))
		seen := map[byte]bool{}
		for _, b := range tags {
			var want error
			switch {
			case seen[b]:
				want = ErrSetupReplay
			case len(seen) == int(size):
				want = ErrSetupCacheFull
			default:
				seen[b] = true
			}
			if err := c.Add(SetupTag{15: b}); err != want {
				t.Fatalf("tag %d with %d of %d held: %v, want %v", b, len(seen), size, err, want)
			}
		}
	})
}
