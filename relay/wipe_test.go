package relay

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/wire"
)

// a request of 427 bytes with F = 0xAA x 16 at [3:19]
func fetchRequest() []byte {
	r := make([]byte, 427)
	r[0] = 0x01
	for i := 3; i < 19; i++ {
		r[i] = 0xAA
	}
	return r
}

// the exit of a one-hop circuit whose replies the client end reads
func exitCircuit(t *testing.T, deliver func(uint64, []byte) []byte) (*Relay, *wire.Circuit) {
	t.Helper()
	p := c25519.New()
	priv, pub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(priv.Release)
	r, err := New(Config{Provider: p, StaticPriv: priv, StaticPub: pub, Deliver: deliver})
	if err != nil {
		t.Fatal(err)
	}
	hop, client := oneHop(t, p, 7)
	clientEnd, from := linkPair(t, p)
	go func() {
		var cell wire.Cell
		for clientEnd.ReadCell(&cell) == nil {
		}
	}()
	c := &circuit{hop: hop, in: from, isExit: true, inbound: 7, done: make(chan struct{})}
	r.circuits[7] = c
	r.owners[from] = 7
	return r, client
}

// the first cell reaches Deliver; a replay of it, which a middle relay can
// make, is out of turn and its payload, opened again, is 427 zeroes; so is
// the payload of an exit with no Deliver
func TestExitClearsDroppedPayloads(t *testing.T) {
	req := fetchRequest()
	var dropped [][]byte
	orig := discard
	t.Cleanup(func() { discard = orig })
	discard = func(p []byte) {
		dropped = append(dropped, p)
		orig(p)
	}

	var delivered []byte
	r, client := exitCircuit(t, func(_ uint64, p []byte) []byte {
		delivered = bytes.Clone(p)
		return nil
	})
	cell, err := client.Seal(0, req)
	if err != nil {
		t.Fatal(err)
	}
	replay := *cell
	from := r.circuits[7].in
	if err := r.route(cell, from, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(delivered, req) || len(dropped) != 0 {
		t.Fatalf("Deliver got %x, %d dropped", delivered, len(dropped))
	}
	if err := r.route(&replay, from, netip.Addr{}); !errors.Is(err, errOutOfTurn) {
		t.Fatalf("the replay gave %v", err)
	}
	if len(dropped) != 1 || len(dropped[0]) != 427 || !bytes.Equal(dropped[0], make([]byte, 427)) {
		t.Fatalf("the replayed payload is %x", dropped)
	}

	dropped = nil
	r, client = exitCircuit(t, nil)
	if cell, err = client.Seal(0, req); err != nil {
		t.Fatal(err)
	}
	if err := r.route(cell, r.circuits[7].in, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if len(dropped) != 1 || len(dropped[0]) != 427 || !bytes.Equal(dropped[0], make([]byte, 427)) {
		t.Fatalf("with no Deliver the payload is %x", dropped)
	}
}
