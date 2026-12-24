package link

import (
	"errors"
	"net"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/internal/limittest"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/wire"
)

// a frame key at its message limit closes the link, whichever side finds it
// first and whether the frames were cells or padding. It is not a frame that
// did not open, so nobody is blamed, and a frame past the limit is never sent
func TestFrameKeyAtItsLimitClosesTheLink(t *testing.T) {
	for _, kind := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		for _, side := range []string{"send", "recv"} {
			t.Run(kind.String()+"/"+side, func(t *testing.T) {
				from, to, out, in := livePair(t, kind)
				holder := from
				if side == "recv" {
					holder = to
				}
				limittest.Leave(t, holder, side, 0, 2)
				frame := func(cell *wire.Cell) (sent, read error) {
					done := make(chan error, 1)
					go func() { done <- from.WriteCell(cell) }()
					var got wire.Cell
					read = to.ReadFrame(&got)
					return awaitOperation(t, done), read
				}
				cell, err := wire.NewCell(wire.Header{Kind: wire.KindData}, make([]byte, wire.BodySize))
				if err != nil {
					t.Fatal(err)
				}
				for i, c := range []*wire.Cell{cell, wire.NewPadding()} {
					if sent, read := frame(c); sent != nil || read != nil {
						t.Fatalf("frame %d before the limit: %v, %v", i, sent, read)
					}
				}

				writes := out.writes.Load()
				sent, read := frame(cell)
				failed, conn, gate := sent, from, out
				if side == "recv" {
					failed, conn, gate = read, to, in
				} else if out.writes.Load() != writes {
					t.Fatal("a frame past the limit went out")
				}
				if !errors.Is(failed, noise.ErrLimit) || errors.Is(failed, ErrFrame) || errors.Is(failed, net.ErrClosed) {
					t.Fatalf("the frame past the limit: %v, want %v alone", failed, noise.ErrLimit)
				}
				assertTerminalNoIO(t, conn, gate, noise.ErrLimit)
			})
		}
	}
}
