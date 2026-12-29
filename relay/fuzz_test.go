package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"slices"
	"sync"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/wire"
)

const (
	fuzzSetup = iota
	fuzzOne
	fuzzCover
	fuzzTwo
	fuzzCells
)

const fuzzReplies = 3

// a circuit that ends at the node and one that goes on from it, the same in
// every process
type fuzzFixture struct {
	node  *providertest.Constant
	priv  *secmem.Buffer
	pub   []byte
	cells [fuzzCells]*wire.Cell

	exitPriv *secmem.Buffer
	exitPub  []byte
	through  *wire.SetupResult
	// what the exit of the second circuit answers, in turn
	replies [fuzzReplies]*wire.Cell
}

var fuzzCircuit = sync.OnceValue(func() *fuzzFixture {
	p := c25519.New()
	check := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	f := &fuzzFixture{}
	var err error
	f.node, err = providertest.NewConstant(p, 1, "")
	check(err)
	f.priv, f.pub, err = f.node.GenerateEphemeral()
	check(err)
	providertest.FixedRandom(2, func() {
		s, err := wire.BuildSetup(p, []wire.SetupHop{{StaticPub: f.pub, Link: 5}})
		check(err)
		c, err := wire.NewCircuit(p, s.CellKeys, s.Offsets, []uint64{5})
		check(err)
		defer c.Close()
		f.cells[fuzzSetup] = s.Cell
		f.cells[fuzzOne], err = c.Seal(0, []byte("one"))
		check(err)
		f.cells[fuzzCover], err = c.SealCover(1)
		check(err)
		f.cells[fuzzTwo], err = c.Seal(2, []byte("two"))
		check(err)
		for _, k := range s.CellKeys {
			k.Release()
		}
	})
	providertest.FixedRandom(3, func() {
		f.exitPriv, f.exitPub, err = p.GenerateEphemeral()
		check(err)
		f.through, err = wire.BuildSetup(p, []wire.SetupHop{
			{StaticPub: f.pub, Link: 5, NextAddr: "relay-2:9000", NextCircuit: 6},
			{StaticPub: f.exitPub, Link: 6},
		})
		check(err)
		exit, err := wire.NewHop(p, f.through.CellKeys[1], f.through.Offsets[1], 1)
		check(err)
		defer exit.Close()
		f.replies[0], err = exit.SealReply(6, 0, []byte("one"))
		check(err)
		f.replies[1], err = exit.SealCoverReply(6, 1)
		check(err)
		f.replies[2], err = exit.SealReply(6, 2, []byte("two"))
		check(err)
	})
	return f
})

// a stranger's link carries the genuine cells of a circuit in any order, one
// of them overwritten: the node delivers and answers the genuine ones in turn
// and nothing else, hangs up on a link that opens no circuit in its frames, and
// once the link is gone it holds no circuit, no link and
// no key of either
func FuzzRoute(f *testing.F) {
	f.Add([]byte{fuzzSetup, fuzzOne, fuzzCover, fuzzTwo}, uint8(9), []byte{})
	f.Add([]byte{fuzzSetup, fuzzOne, fuzzOne, fuzzCover}, uint8(9), []byte{})
	f.Add([]byte{fuzzOne, fuzzSetup, fuzzSetup, fuzzOne}, uint8(9), []byte{})
	f.Add([]byte{fuzzSetup, fuzzOne, fuzzCover}, uint8(1), []byte{wire.Version, byte(wire.KindData), 1})
	f.Add([]byte{fuzzSetup, fuzzOne, fuzzCover}, uint8(1), []byte{wire.Version, byte(wire.KindPadding)})
	late := bytes.Repeat([]byte{fuzzOne}, DefaultMaxSetupFrames-1)
	f.Add(slices.Concat(late, []byte{fuzzSetup, fuzzOne}), uint8(12), []byte{})
	f.Add(slices.Concat(late, []byte{fuzzOne, fuzzSetup}), uint8(12), []byte{})
	f.Add(late, uint8(12), []byte{})
	f.Add(slices.Concat(late, []byte{fuzzOne, fuzzSetup}), uint8(3), []byte{wire.Version, byte(wire.KindPadding)})
	f.Add([]byte{fuzzSetup, fuzzOne}, uint8(0), []byte{wire.Version, byte(wire.KindControl), 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 9})
	f.Fuzz(func(t *testing.T, order []byte, at uint8, raw []byte) {
		if len(order) > 12 {
			order = order[:12]
		}
		fx := fuzzCircuit()
		var delivered []string
		tracked := providertest.Track(fx.node.CryptoProvider)
		r, err := New(Config{Provider: tracked, StaticPriv: fx.priv, StaticPub: fx.pub, AllowAnonymous: true, LinkKEM: link.KEMNone,
			Deliver: func(_ uint64, payload []byte) []byte {
				delivered = append(delivered, string(payload))
				return payload
			}})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		near, far := net.Pipe()
		src := SourceOf(far.RemoteAddr())
		if err := r.admit(far, src); err != nil {
			t.Fatal(err)
		}
		served := make(chan struct{})
		go func() { defer close(served); r.handle(far, src) }()
		lc, err := link.DialWithConfig(near, fx.node.CryptoProvider, link.DialConfig{Anonymous: true, KEM: link.KEMNone})
		if err != nil {
			t.Fatal(err)
		}
		answers := make(chan int)
		go func() {
			n := 0
			for {
				var cell wire.Cell
				if lc.ReadCell(&cell) != nil {
					answers <- n
					return
				}
				n++
			}
		}()

		var want []string
		replies, due, open, over, bare := 0, fuzzOne, false, false, false
		for i, b := range order {
			which := int(b % fuzzCells)
			cell := *fx.cells[which]
			if i == int(at) {
				copy(cell[:], raw)
			}
			if err := lc.WriteCell(&cell); err != nil {
				if !over {
					t.Fatalf("cell %d of % x: the node hung up", i, order)
				}
				break
			}
			if over {
				continue
			}
			genuine := -1
			for j, c := range fx.cells {
				if cell == *c {
					genuine = j
				}
			}
			h, err := cell.Header()
			switch {
			case err != nil || h.Kind == wire.KindPadding:
			case h.Kind == wire.KindControl:
				// a second setup on a link is dropped, a bad first one ends it
				over = !open && genuine != fuzzSetup
				open = open || genuine == fuzzSetup
			case !open || genuine < 0:
			case genuine != due:
				over = true
			default:
				if genuine != fuzzCover {
					want = append(want, map[int]string{fuzzOne: "one", fuzzTwo: "two"}[genuine])
				}
				replies++
				due++
			}
			if i+1 == DefaultMaxSetupFrames && !open && !over {
				over, bare = true, true
			}
		}
		// a pipe hands a frame over as the node reads it, so padding taken means
		// the cells before it are done with
		if err := lc.WriteCell(wire.NewPadding()); err != nil && !over {
			t.Fatalf("% x: the node hung up", order)
		}
		// it is a frame as well, and may be the last one a bare link had
		bare = bare || !open && !over && len(order)+1 == DefaultMaxSetupFrames
		_ = lc.Close()
		<-served
		if got := <-answers; got != replies {
			t.Fatalf("% x: %d answers, want %d", order, got, replies)
		}
		if !slices.Equal(delivered, want) {
			t.Fatalf("% x: %q delivered, want %q", order, delivered, want)
		}
		if n := r.Stats().Snapshot().RefusedNoCircuit; (n == 1) != bare || n > 1 {
			t.Fatalf("% x: a link without a circuit is %v, %d counted", order, bare, n)
		}
		nothingLeft(t, r, tracked)
	})
}

func nothingLeft(t *testing.T, r *Relay, tracked *providertest.Tracker) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.circuits) != 0 || len(r.owners) != 0 || len(r.conns) != 0 || r.inbound != 0 || r.arriving != 0 || r.handshaking != 0 {
		t.Fatalf("%d circuits and %d links left behind", len(r.circuits), r.inbound)
	}
	if b, c := tracked.Live(), tracked.Ciphers(); b != 0 || c != 0 {
		t.Fatalf("%d keys and %d ciphers left behind", b, c)
	}
}

// a next hop answers with the genuine replies of a circuit in any order, one of
// them overwritten. The node cannot open them: it passes on the data cells
// whose counters follow one another, whatever they hold, ends the circuit at
// the first other cell, and the client opens the genuine ones only
func FuzzBackward(f *testing.F) {
	f.Add([]byte{0, 1, 2}, uint8(9), []byte{})
	f.Add([]byte{0, 0, 1}, uint8(9), []byte{})
	f.Add([]byte{1, 2, 0}, uint8(9), []byte{})
	f.Add([]byte{0, 1, 2}, uint8(1), []byte{wire.Version, byte(wire.KindControl)})
	f.Add([]byte{0, 1, 2}, uint8(1), []byte{wire.Version, byte(wire.KindPadding)})
	f.Add([]byte{0, 1, 2}, uint8(1), []byte{wire.Version, byte(wire.KindData), 9})
	f.Add([]byte{0, 1, 2}, uint8(0), []byte{wire.Version + 1})
	f.Add([]byte{0}, uint8(0), append(make([]byte, 0, wire.CellSize), wire.Version, byte(wire.KindData), 0, 0, 0, 0, 0, 0, 0, 6, 0x40))
	f.Add([]byte{0, 1}, uint8(0), bytes.Repeat([]byte{wire.Version, byte(wire.KindData)}, 40))
	f.Fuzz(func(t *testing.T, order []byte, at uint8, raw []byte) {
		if len(order) > 12 {
			order = order[:12]
		}
		fx := fuzzCircuit()
		p := fx.node.CryptoProvider
		tracked := providertest.Track(p)
		ours, theirs := net.Pipe()
		r, err := New(Config{Provider: tracked, StaticPriv: fx.priv, StaticPub: fx.pub, AllowAnonymous: true, LinkKEM: link.KEMNone,
			Dial: func(context.Context, string, string) (net.Conn, error) { return ours, nil }})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		near, far := net.Pipe()
		src := SourceOf(far.RemoteAddr())
		if err := r.admit(far, src); err != nil {
			t.Fatal(err)
		}
		served := make(chan struct{})
		go func() { defer close(served); r.handle(far, src) }()
		lc, err := link.DialWithConfig(near, p, link.DialConfig{Anonymous: true, KEM: link.KEMNone})
		if err != nil {
			t.Fatal(err)
		}
		defer lc.Close()
		if err := lc.WriteCell(fx.through.Cell); err != nil {
			t.Fatal(err)
		}
		next, err := link.AcceptWithConfig(theirs, p, link.AcceptConfig{
			Local: link.Local{StaticPriv: fx.exitPriv, StaticPub: fx.exitPub}, AllowAnonymous: true, KEM: link.KEMNone})
		if err != nil {
			t.Fatal(err)
		}
		defer next.Close()
		var setup wire.Cell
		if err := next.ReadCell(&setup); err != nil {
			t.Fatal(err)
		}
		arrived := make(chan []wire.Cell)
		go func() {
			var got []wire.Cell
			for {
				var cell wire.Cell
				if lc.ReadCell(&cell) != nil {
					arrived <- got
					return
				}
				got = append(got, cell)
			}
		}()

		// the reply each cell passed on holds, or -1 where nobody sealed it
		var want []int
		over, due, seeded := false, uint64(0), false
		for i, b := range order {
			cell := *fx.replies[int(b)%fuzzReplies]
			if i == int(at) {
				copy(cell[:], raw)
			}
			if err := next.WriteCell(&cell); err != nil {
				if !over {
					t.Fatalf("cell %d of % x: the node hung up", i, order)
				}
				break
			}
			if over || cell.IsPadding() {
				continue
			}
			// the layer of the exit is bound to the counter and leaves room for the
			// tag of the node before it; the identifier of this link goes no further
			const layer = wire.CellSize - 16
			counter := binary.BigEndian.Uint64(cell[10:18])
			if cell[0] != wire.Version || cell[1] != byte(wire.KindData) || counter >= 1<<62 || seeded && counter != due {
				over = true
				continue
			}
			seeded, due = true, (counter+1)%(1<<62)
			want = append(want, slices.IndexFunc(fx.replies[:], func(r *wire.Cell) bool { return bytes.Equal(r[10:layer], cell[10:layer]) }))
		}
		// as in FuzzRoute, padding taken means the cells before it are done with
		if err := next.WriteCell(wire.NewPadding()); err != nil && !over {
			t.Fatalf("% x: the node hung up", order)
		}
		_ = next.Close()
		got := <-arrived
		<-served
		if len(got) != len(want) {
			t.Fatalf("% x: %d cells passed on, want %d", order, len(got), len(want))
		}
		circuit, err := wire.NewCircuit(p, fx.through.CellKeys, fx.through.Offsets, []uint64{5, 6})
		if err != nil {
			t.Fatal(err)
		}
		defer circuit.Close()
		for i := range got {
			if h, err := got[i].Header(); err != nil || h.Kind != wire.KindData || h.Circuit != 5 {
				t.Fatalf("% x: cell %d goes to the client as %+v, %v", order, i, h, err)
			}
			payload, cover, err := circuit.OpenExit(&got[i], wire.Backward)
			if (want[i] >= 0) != (err == nil) {
				t.Fatalf("% x: cell %d is reply %d and opens with %v", order, i, want[i], err)
			}
			if err == nil && (cover != (want[i] == 1) || string(payload) != []string{"one", "", "two"}[want[i]]) {
				t.Fatalf("% x: cell %d is reply %d and reads %q, cover %v", order, i, want[i], payload, cover)
			}
		}
		if st := r.Stats().Snapshot(); (st.Broken == 1) != over || st.Broken > 1 {
			t.Fatalf("% x: a broken circuit is %v, %d counted", order, over, st.Broken)
		}
		nothingLeft(t, r, tracked)
	})
}
