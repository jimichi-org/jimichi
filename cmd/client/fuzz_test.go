package main

import (
	"bytes"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/e2e"
)

// a body of POST /init gives one or two volumes with nothing of it left over,
// or a refusal
func FuzzParseInit(f *testing.F) {
	const mailbox = "relay-5.jimichi.svc.cluster.local:9000"
	kemOf := func(s jcrypto.Suite) e2e.KEM {
		if s == jcrypto.SuiteC25519 {
			return e2e.KEMMLKEM1024
		}
		return e2e.KEMNone
	}
	card := func(s jcrypto.Suite, size int, id byte) string {
		return e2e.Card{Suite: s, KEM: kemOf(s), Mailbox: mailbox, Queue: [e2e.QueueSize]byte{id}, Static: bytes.Repeat([]byte{id}, size)}.String()
	}
	a, b := card(jcrypto.SuiteC25519, 32, 1), card(jcrypto.SuiteC25519, 32, 2)
	g := card(jcrypto.SuiteGOST, 64, 3)
	f.Add([]byte("first\n"+a+"\n"), false)
	f.Add([]byte("first\n\nsecond\n"+b+"\n"), false)
	f.Add([]byte("first\r\n"+a+"\r\nsecond\r\n"+b+"\r\n"), false)
	f.Add([]byte("first\n"+a+"\nsecond\n"+a+"\n"), false)
	f.Add([]byte("first\n"+a+"\nsecond\n\n"), false)
	f.Add([]byte("first\n"+a+"\nsecond\n"+b+"\nthird\n"+card(jcrypto.SuiteC25519, 32, 4)+"\n"), false)
	f.Add([]byte("first\n"+g+"\n"), true)
	classical := e2e.Card{Suite: jcrypto.SuiteC25519, KEM: e2e.KEMNone, Mailbox: mailbox, Queue: [e2e.QueueSize]byte{5}, Static: bytes.Repeat([]byte{5}, 32)}
	f.Add([]byte("first\n"+classical.String()+"\n"), false)
	f.Add([]byte("first\n"+g), true)
	f.Fuzz(func(t *testing.T, body []byte, onGOST bool) {
		s := jcrypto.SuiteC25519
		if onGOST {
			s = jcrypto.SuiteGOST
		}
		kems := []e2e.KEM{e2e.KEMNone}
		if s == jcrypto.SuiteC25519 {
			kems = append(kems, e2e.KEMMLKEM1024)
		}
		for _, kem := range kems {
			blocks, refusal := parseInit(bytes.Clone(body), s, kem, mailbox)
			if refusal != "" {
				if blocks != nil {
					t.Fatalf("refused with %q and %d blocks", refusal, len(blocks))
				}
				continue
			}
			if len(blocks) < 1 || len(blocks) > 2 || len(blocks) == 2 && blocks[1].card == nil {
				t.Fatalf("%q gives %d blocks", body, len(blocks))
			}
			var again []byte
			for _, bl := range blocks {
				if !jcrypto.ValidPassword(bl.password) {
					t.Fatalf("%q is taken as a password", bl.password)
				}
				again = append(append(again, bl.password...), '\n')
				if bl.card != nil {
					if bl.card.Suite != s || bl.card.KEM != kem || bl.card.Mailbox != mailbox {
						t.Fatalf("a card of %s with %s on %s is taken", bl.card.Suite, bl.card.KEM, bl.card.Mailbox)
					}
					again = append(again, bl.card.String()...)
				}
				again = append(again, '\n')
			}
			if want := bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n")); !bytes.Equal(again, want) {
				t.Fatalf("%q is read as %q", want, again)
			}
			if len(blocks) == 2 && blocks[0].card != nil && (blocks[0].card.Queue == blocks[1].card.Queue || bytes.Equal(blocks[0].card.Static, blocks[1].card.Static)) {
				t.Fatal("one contact is taken for two volumes")
			}
		}
	})
}
