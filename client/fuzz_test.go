package client

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/wire"
)

// an entry writes over the replies of its circuit: a cell gives a payload only
// if it is genuine, in turn and answers a cell the client wrote, and any other
// is refused under the class of the first check it fails
func FuzzOpenReply(f *testing.F) {
	type chain struct {
		c       *Client
		replies [3]*wire.Cell
	}
	var chains [2]chain
	for i, st := range replySuites {
		p, err := suite.New(st)
		if err != nil {
			f.Fatal(err)
		}
		providertest.FixedRandom(1, func() {
			c, back := builtCircuit(f, p, 0)
			chains[i] = chain{c, [3]*wire.Cell{back.reply(f, 0, "one"), back.cover(f, 1), back.reply(f, 2, "two")}}
		})
		onGOST := st == replySuites[1]
		for n := range uint8(3) {
			f.Add(onGOST, n, n, n+1, []byte{})
		}
		f.Add(onGOST, uint8(0), uint8(1), uint8(2), []byte{})
		f.Add(onGOST, uint8(1), uint8(0), uint8(2), []byte{})
		f.Add(onGOST, uint8(0), uint8(0), uint8(0), []byte{})
		f.Add(onGOST, uint8(2), uint8(2), uint8(2), []byte{})
		f.Add(onGOST, uint8(0), uint8(0), uint8(1), []byte{wire.Version, byte(wire.KindControl)})
		f.Add(onGOST, uint8(0), uint8(0), uint8(1), []byte{wire.Version, byte(wire.KindData), 1})
		f.Add(onGOST, uint8(0), uint8(0), uint8(1), chains[i].replies[1][:20])
	}
	f.Fuzz(func(t *testing.T, onGOST bool, which, want, sent uint8, raw []byte) {
		ch := chains[0]
		if onGOST {
			ch = chains[1]
		}
		c := &Client{circuit: ch.c.circuit, inbound: ch.c.inbound}
		c.sent.Store(uint64(sent))
		cell := *ch.replies[which%3]
		copy(cell[:], raw)
		number := slices.IndexFunc(ch.replies[:], func(r *wire.Cell) bool { return *r == cell })

		var refusal error
		switch {
		case cell[0] != wire.Version || cell[1] != byte(wire.KindData) || binary.BigEndian.Uint64(cell[2:10]) != c.inbound:
			refusal = ErrReplyHeader
		case number < 0:
			refusal = ErrReplyNotOpened
		case number != int(want):
			refusal = ErrReplyOutOfTurn
		case want >= sent:
			refusal = ErrReplyUnsolicited
		}
		payload, cover, err := c.open(&cell, uint64(want))
		if err != refusal {
			t.Fatalf("reply %d with %d due and %d cells written: %v, want %v", number, want, sent, err, refusal)
		}
		if err != nil {
			if payload != nil || cover {
				t.Fatalf("a refused reply gives %q, cover %v", payload, cover)
			}
			return
		}
		if cover != (number == 1) || !bytes.Equal(payload, [][]byte{[]byte("one"), nil, []byte("two")}[number]) {
			t.Fatalf("reply %d reads %q, cover %v", number, payload, cover)
		}
	})
}
