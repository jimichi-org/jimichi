package relay_test

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/crypto/gost"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/relay"
)

type otherKEM struct {
	jcrypto.CryptoProvider
	info jcrypto.KEMInfo
}

func (p otherKEM) KEMInfo() jcrypto.KEMInfo { return p.info }

// a network is hybrid or classical as a whole: where two neighbours differ the
// link fails on one connection, and nobody tries again without the KEM
func TestNeighboursMustAgreeOnTheKEM(t *testing.T) {
	p := c25519.New()
	echo := func(_ uint64, payload []byte) []byte { return payload }
	dialled := func(n *atomic.Int32, written *atomic.Int64) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := countDials(n)(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return writeCounter{Conn: c, written: written}, nil
		}
	}
	for _, tc := range []struct {
		name                string
		client, entry, exit link.KEM
	}{
		{"all hybrid", link.KEMDefault, link.KEMMLKEM1024, link.KEMDefault},
		{"all classical", link.KEMNone, link.KEMNone, link.KEMNone},
		{"a classical client", link.KEMNone, link.KEMDefault, link.KEMDefault},
		{"a hybrid client", link.KEMDefault, link.KEMNone, link.KEMNone},
		{"a classical exit", link.KEMDefault, link.KEMDefault, link.KEMNone},
		{"a hybrid exit", link.KEMNone, link.KEMNone, link.KEMDefault},
	} {
		for _, auth := range []bool{true, false} {
			t.Run(tc.name+map[bool]string{true: "/authenticated", false: "/anonymous"}[auth], func(t *testing.T) {
				var clientDials, relayDials atomic.Int32
				var clientBytes, relayBytes atomic.Int64
				exitCfg, entryCfg := relay.Config{Deliver: echo, LinkKEM: tc.exit}, relay.Config{LinkKEM: tc.entry, Dial: dialled(&relayDials, &relayBytes)}
				back := &peerBook{}
				if auth {
					exitCfg.Peers = back.peer
				}
				exit := startRelay(t, p, exitCfg)
				if auth {
					entryCfg.Peers = peersOf(exit)
				}
				entry := startRelay(t, p, entryCfg)
				back.add(entry)

				cl, err := client.Dial(client.Config{Provider: p, Chain: chainOf(entry, exit), LinkKEM: tc.client, Dial: dialled(&clientDials, &clientBytes)})
				version, hello := relay.HelloFormat(p, tc.client)
				if v, _ := relay.HelloFormat(p, tc.entry); v != version {
					if cl != nil || !errors.Is(err, link.ErrHandshake) {
						t.Fatalf("Dial = %v, want %v", err, link.ErrHandshake)
					}
					if n, b := clientDials.Load(), clientBytes.Load(); n != 1 || b != int64(hello) {
						t.Fatalf("the client dialled %d times and wrote %d bytes, want one hello of %d", n, b, hello)
					}
					if got := entry.r.Stats().Snapshot(); got.Accepted != 0 || relayDials.Load() != 0 {
						t.Fatal("a refused client got as far as a setup")
					}
					return
				}
				if err != nil {
					t.Fatalf("Dial: %v", err)
				}
				defer cl.Close()
				version, hello = relay.HelloFormat(p, tc.entry)
				if v, _ := relay.HelloFormat(p, tc.exit); v != version {
					expectEnd(t, cl)
					if n, b := relayDials.Load(), relayBytes.Load(); n != 1 || b != int64(hello) {
						t.Fatalf("the entry dialled %d times and wrote %d bytes, want one hello of %d", n, b, hello)
					}
					if got := entry.r.Stats().Snapshot(); got.FailedExtend != 1 {
						t.Fatalf("%d failed extends, want 1", got.FailedExtend)
					}
					if got := exit.r.Stats().Snapshot(); got.Accepted != 0 {
						t.Fatal("the exit took a cell over a link it refused")
					}
					return
				}
				if err := cl.Send([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				select {
				case got, open := <-cl.Replies():
					if !open || string(got) != "ping" {
						t.Fatalf("reply %q, open %v", got, open)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("no reply")
				}
			})
		}
	}
}

// the choice is settled before a listener or a socket is used
func TestRelayAndClientRefuseAKEMTheSuiteCannotServe(t *testing.T) {
	foreign := c25519.New().KEMInfo()
	foreign.Name = "MLKEM768"
	for _, tc := range []struct {
		name string
		p    jcrypto.CryptoProvider
		kem  link.KEM
		want error
	}{
		{"c25519 without its KEM", otherKEM{CryptoProvider: c25519.New()}, link.KEMDefault, jcrypto.ErrNoKEM},
		{"c25519 with another KEM", otherKEM{c25519.New(), foreign}, link.KEMDefault, link.ErrHandshake},
		{"GOST with ML-KEM", gost.New(), link.KEMMLKEM1024, jcrypto.ErrNoKEM},
	} {
		priv, pub, err := tc.p.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		defer priv.Release()
		r, err := relay.New(relay.Config{Provider: tc.p, StaticPriv: priv, StaticPub: pub, AllowAnonymous: true, LinkKEM: tc.kem})
		if r != nil || !errors.Is(err, tc.want) || !errors.Is(err, link.ErrHandshake) {
			t.Errorf("%s: relay.New = %v, want %v", tc.name, err, tc.want)
		}
		var dials atomic.Int32
		cl, err := client.Dial(client.Config{Provider: tc.p, Chain: []client.Node{{Addr: "127.0.0.1:1", StaticPub: pub}}, LinkKEM: tc.kem, Dial: countDials(&dials)})
		if cl != nil || !errors.Is(err, tc.want) || !errors.Is(err, link.ErrHandshake) || dials.Load() != 0 {
			t.Errorf("%s: client.Dial = %v after %d dials, want %v and none", tc.name, err, dials.Load(), tc.want)
		}
	}
}
