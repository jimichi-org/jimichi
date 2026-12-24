package scenario

import (
	"bytes"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
)

func c25519(t *testing.T) jcrypto.CryptoProvider {
	t.Helper()
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// a sender key with first byte 0x10 leaves 1/16 of fresh keys below it: 1024
// draws all miss with probability (15/16)^1024, about 2e-29, while 64 draws
// missed in 1.6 percent of calls
func TestFreshIdentityFindsTheNarrowSide(t *testing.T) {
	p := c25519(t)
	sender := e2e.Card{Static: append([]byte{0x10}, make([]byte, 31)...)}
	own := e2e.Card{KEM: e2e.KEMNone, Mailbox: Mailbox, Queue: recipientQueue, Static: make([]byte, 32)}
	id, err := freshIdentity(p, own, sender)
	if err != nil {
		t.Fatal(err)
	}
	defer id.Close()
	if !initiates(id.Card(), sender) {
		t.Fatalf("fresh key %x does not initiate against %x", id.Card().Static, sender.Static)
	}
	if id.Card().Mailbox != own.Mailbox || id.Card().Queue != own.Queue {
		t.Fatal("the fresh card differs from the recipient's in more than the key")
	}
}

// no key is above all 0xff and own equals it, so every draw misses and the
// search stops after FreshDraws identities instead of looping
func TestFreshIdentityStopsWhenNoKeyFits(t *testing.T) {
	spy := &counting{CryptoProvider: c25519(t)}
	top := bytes.Repeat([]byte{0xff}, 32)
	sender := e2e.Card{Static: top}
	own := e2e.Card{KEM: e2e.KEMNone, Mailbox: Mailbox, Queue: recipientQueue, Static: top}
	if id, err := freshIdentity(spy, own, sender); err == nil {
		id.Close()
		t.Fatal("a fresh key took a role no key can take")
	}
	if n := spy.draws; n != FreshDraws {
		t.Fatalf("drew %d keys, want %d", n, FreshDraws)
	}
}

type counting struct {
	jcrypto.CryptoProvider
	draws int
}

func (c *counting) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	c.draws++
	return c.CryptoProvider.GenerateEphemeral()
}
