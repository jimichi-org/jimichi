package link

import (
	"bytes"
	"errors"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

// what the peer sent, withheld or published is its own failure, whichever step
// of the handshake finds it
func TestAFailureOfThePeerIsNotLocal(t *testing.T) {
	f := flights(t, jcrypto.SuiteC25519, modePeer)
	genuine := Peer{LinkPub: f.peer.StaticPub}
	for _, tc := range []struct {
		name   string
		peer   Peer
		answer []byte
		writes int
	}{
		{"no answer", genuine, nil, 1},
		{"a foreign answer", genuine, bytes.Repeat([]byte{0xA5}, f.f.size), 1},
		{"a published key of small order", Peer{LinkPub: make([]byte, f.f.pub)}, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := &scriptedSocket{input: tc.answer}
			_, err := DialWithConfig(raw, f.p, DialConfig{Local: &f.local, Peer: tc.peer})
			if !errors.Is(err, ErrHandshake) || errors.Is(err, ErrLocal) || raw.writes != tc.writes {
				t.Fatalf("Dial = %v after %d writes, want a failure of the peer after %d", err, raw.writes, tc.writes)
			}
		})
	}
	garbage := append(bytes.Clone(f.first[:3+len(f.local.Addr)]), bytes.Repeat([]byte{0xA5}, f.f.size-3-len(f.local.Addr))...)
	for name, hello := range map[string][]byte{"no hello": nil, "a hello that does not open": garbage} {
		_, err := AcceptWithConfig(&scriptedSocket{input: hello}, f.p, AcceptConfig{Local: f.peer,
			Peers: func(string) (Peer, bool) { return Peer{LinkPub: f.local.StaticPub}, true }})
		if !errors.Is(err, ErrHandshake) || errors.Is(err, ErrLocal) {
			t.Fatalf("%s: Accept = %v, want a failure of the peer", name, err)
		}
	}
}
