package lab

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
)

// holds every agreement of a node until let go, so a handshake stays in progress
type heldProvider struct {
	jcrypto.CryptoProvider
	held atomic.Int32
	let  chan struct{}
}

func (p *heldProvider) NoiseDH(priv *secmem.Buffer, peerPub []byte) (*secmem.Buffer, error) {
	p.held.Add(1)
	<-p.let
	return p.CryptoProvider.NoiseDH(priv, peerPub)
}

// a node of the harness works on 32 whole first messages at once on either
// suite, not on the 8 of the GOST default, and refuses the next connection
func TestHarnessNodesKeepTheirHandshakeLimit(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		for name, start := range map[string]func(jcrypto.CryptoProvider) ([]*node, error){
			"alone": func(p jcrypto.CryptoProvider) ([]*node, error) {
				n, err := StartNode(p, 0, link.KEMNone)
				if err != nil {
					return nil, err
				}
				return []*node{n.n}, nil
			},
			"of a roster": func(p jcrypto.CryptoProvider) ([]*node, error) {
				nodes, _, err := startRoster(p, link.KEMNone, 1)
				return nodes, err
			},
		} {
			t.Run(s.String()+" "+name, func(t *testing.T) {
				inner, err := suite.New(s)
				if err != nil {
					t.Fatal(err)
				}
				p := &heldProvider{CryptoProvider: inner, let: make(chan struct{})}
				nodes, err := start(p)
				for _, n := range nodes {
					defer stopNode(n)
				}
				// a node waits for its handshakes when it stops
				defer close(p.let)
				if err != nil {
					t.Fatal(err)
				}
				n := nodes[0]
				busy := func() uint64 { return n.relay.Stats().Snapshot().RefusedBusy }
				size, err := link.HandshakeSize(p, link.KEMNone)
				if err != nil {
					t.Fatal(err)
				}
				dial := func() net.Conn {
					conn, err := net.Dial("tcp", n.addr)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = conn.Close() })
					return conn
				}
				for range 32 {
					if _, err := dial().Write(bytes.Repeat([]byte{1}, size)); err != nil {
						t.Fatal(err)
					}
				}
				for end := time.Now().Add(10 * time.Second); p.held.Load() < 32 && busy() == 0 && time.Now().Before(end); {
					time.Sleep(5 * time.Millisecond)
				}
				if held, refused := p.held.Load(), busy(); held != 32 || refused != 0 {
					t.Fatalf("%d of 32 handshakes in progress, %d refused", held, refused)
				}
				last := dial()
				_ = last.SetReadDeadline(time.Now().Add(5 * time.Second))
				if _, err := last.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("the 33rd connection was not refused: %v", err)
				}
				if got := busy(); got != 1 {
					t.Fatalf("%d connections refused, want 1", got)
				}
			})
		}
	}
}

// a request of a conversation is 427 bytes and its reply 396, so only an echo of
// the longest payload fills a cell of either way: 444 bytes over three hops
func TestEchoReturnsAFullCell(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			p, err := suite.New(s)
			if err != nil {
				t.Fatal(err)
			}
			chain := make([]client.Node, 3)
			for i := range chain {
				n, err := StartNode(p, 0, link.KEMNone)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(n.Stop)
				chain[i] = n.Client()
			}
			c, err := client.Dial(client.Config{Provider: p, Chain: chain, LinkKEM: link.KEMNone})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if c.MaxPayload() != 444 {
				t.Fatalf("a payload of %d bytes, want 444", c.MaxPayload())
			}
			for i := range 3 {
				sent := make([]byte, c.MaxPayload())
				if _, err := rand.Read(sent); err != nil {
					t.Fatal(err)
				}
				if err := c.Send(bytes.Clone(sent)); err != nil {
					t.Fatal(err)
				}
				select {
				case got, ok := <-c.Replies():
					if !ok || !bytes.Equal(got, sent) {
						t.Fatalf("echo %d: %d bytes, open %v, refused %v, want the %d sent", i, len(got), ok, c.Refused(), len(sent))
					}
				case <-time.After(30 * time.Second):
					t.Fatalf("no echo %d", i)
				}
			}
		})
	}
}
