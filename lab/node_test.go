package lab

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
)

// 32 silent connections hold every handshake of a node of the harness and the
// next one is refused, on either suite
func TestHarnessNodesKeepTheirHandshakeLimit(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p, err := suite.New(s)
		if err != nil {
			t.Fatal(err)
		}
		alone, err := StartNode(p, 0, link.KEMNone)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(alone.Stop)
		roster, _, err := startRoster(p, link.KEMNone, 1)
		for _, n := range roster {
			t.Cleanup(func() { stopNode(n) })
		}
		if err != nil {
			t.Fatal(err)
		}
		for name, n := range map[string]*node{"alone": alone.n, "of a roster": roster[0]} {
			var last net.Conn
			for range 33 {
				if last, err = net.Dial("tcp", n.addr); err != nil {
					t.Fatal(err)
				}
				defer last.Close()
			}
			_ = last.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := last.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("%v, a node %s: the 33rd connection was not refused: %v", s, name, err)
			}
			if got := n.relay.Stats().Snapshot().RefusedBusy; got != 1 {
				t.Fatalf("%v, a node %s: %d of 33 connections refused, want 1", s, name, got)
			}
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
