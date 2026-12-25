package relay_test

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/relay"
)

type hello struct {
	net.Conn
	sent bytes.Buffer
}

func (h *hello) Write(b []byte) (int, error) {
	h.sent.Write(b)
	return h.Conn.Write(b)
}

// a running node answers a first message once, of a client and of a node alike
func TestANodeAnswersAFirstMessageOnce(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			p, err := suite.New(s)
			if err != nil {
				t.Fatal(err)
			}
			priv, pub, err := p.GenerateEphemeral()
			if err != nil {
				t.Fatal(err)
			}
			defer priv.Release()
			from := link.Local{StaticPriv: priv, StaticPub: pub, Addr: "relay-1:9000"}
			n := startRelay(t, p, relay.Config{Peers: func(string) (relay.Peer, bool) { return relay.Peer{LinkPub: pub}, true }})
			dial := func() net.Conn {
				c, err := net.Dial("tcp", n.addr)
				if err != nil {
					t.Fatal(err)
				}
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				return c
			}
			for role, local := range map[string]*link.Local{"client": nil, "node": &from} {
				h := &hello{Conn: dial()}
				lc, err := link.DialWithConfig(h, p, link.DialConfig{Local: local, Peer: link.Peer{LinkPub: n.pub}})
				if err != nil {
					t.Fatalf("%s: %v", role, err)
				}
				_ = lc.Close()
				again := dial()
				if _, err := again.Write(h.sent.Bytes()); err != nil {
					t.Fatal(err)
				}
				if got, err := io.ReadAll(again); len(got) != 0 || err != nil {
					t.Errorf("%s: a copy got %d bytes, %v", role, len(got), err)
				}
				_ = again.Close()
			}
		})
	}
}
