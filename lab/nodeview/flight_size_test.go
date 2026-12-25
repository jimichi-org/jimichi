package nodeview

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
)

func TestFlightSizeMatchesTheReassembler(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		if err := checkFlightSize(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	if err := checkFlightSize(99); !errors.Is(err, ErrInvalid) {
		t.Errorf("an unknown suite: %v, want %v", err, ErrInvalid)
	}
}

// the first message of a link as the listener's socket gives it
func firstFlight(t *testing.T, p jcrypto.CryptoProvider, cfg link.DialConfig) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	go func() { _, _ = link.DialWithConfig(a, p, cfg) }()
	out := make([]byte, flightSize)
	for n := 0; n < len(out); {
		k, e := b.Read(out[n:])
		if e != nil {
			t.Fatal(e)
		}
		n += k
	}
	return out
}

// the node learns its predecessor from the message it opens itself; the bytes on
// the wire do not name it, and a client names nobody
func TestNodeReadsItsPredecessorFromTheFlight(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			p, e := suite.New(s)
			if e != nil {
				t.Fatal(e)
			}
			local := func(addr string) link.Local {
				priv, pub, e := p.GenerateEphemeral()
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(priv.Release)
				return link.Local{StaticPriv: priv, StaticPub: pub, Addr: addr}
			}
			peer, node, other := local(loopback(20001)), local(loopback(20002)), local(loopback(20003))
			to := link.Peer{LinkPub: node.StaticPub}
			fromPeer := firstFlight(t, p, link.DialConfig{Local: &peer, Peer: to, KEM: linkKEM})
			fromClient := firstFlight(t, p, link.DialConfig{Peer: to, KEM: linkKEM})
			if bytes.Contains(fromPeer, []byte(peer.Addr)) {
				t.Fatal("the message names its author on the wire")
			}
			for _, c := range []struct {
				name   string
				reader link.Local
				flight []byte
				want   uint16
			}{
				{"a peer", node, fromPeer, 20001},
				{"a client", node, fromClient, 0},
				{"a message for another node", other, fromPeer, 0},
				{"a short message", node, fromPeer[:100], 0},
			} {
				if got := flightReader(p, c.reader.StaticPriv, c.reader.StaticPub)(c.flight); got != c.want {
					t.Errorf("%s: port %d, want %d", c.name, got, c.want)
				}
			}
			if node.StaticPriv.Bytes() == nil {
				t.Fatal("the reader released the key of the node")
			}

			for _, initiator := range []bool{false, true} {
				c := providerIOCollector(t)
				c.readFlight = flightReader(p, node.StaticPriv, node.StaticPub)
				raw := &providerIOConn{local: 20002, remote: 40000, reads: []providerIOStep{{fromPeer, nil}}}
				o, e := observeConn(raw, c, initiator)
				if e != nil {
					t.Fatal(e)
				}
				if n, e := o.Read(make([]byte, flightSize)); n != flightSize || e != nil {
					t.Fatalf("read %d, %v", n, e)
				}
				want := uint16(20001)
				if initiator {
					want = 0
				}
				if got := c.view.connections[0].selectorPort; got != want || len(c.view.frames) != 0 {
					t.Errorf("initiator %v: port %d and %d frames, want %d and none", initiator, got, len(c.view.frames), want)
				}
			}
		})
	}
}
