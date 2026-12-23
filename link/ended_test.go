package link

import (
	"errors"
	"io"
	"net"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/wire"
)

// a write that meets the end of the link before a read does reports a closed
// link, as the read would have made it report; any other failure keeps its error
func TestAWriteThatMeetsTheEndReportsAClosedLink(t *testing.T) {
	for _, tc := range []struct {
		err    error
		closed bool
	}{
		{&net.OpError{Op: "write", Net: "tcp", Err: peerEnds[0]}, true},
		{&net.OpError{Op: "write", Net: "tcp", Err: peerEnds[1]}, true},
		{io.ErrShortWrite, false},
	} {
		c, _, g, _ := livePair(t, jcrypto.SuiteC25519)
		g.writeErr = tc.err
		g.enabled.Store(true)
		for range 2 {
			err := c.WriteCell(wire.NewPadding())
			if !errors.Is(err, tc.err) || errors.Is(err, net.ErrClosed) != tc.closed {
				t.Fatalf("a write that failed with %v returned %v, want a closed link %v", tc.err, err, tc.closed)
			}
		}
	}
}
