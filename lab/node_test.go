package lab

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
)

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
