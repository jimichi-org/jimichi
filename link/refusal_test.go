package link

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// a side that sends a bad point as its ephemeral key and works on with zeroes in
// place of every agreement the point takes part in: X25519 without the check
// gives the other side the same zeroes, so but for the check the handshake would
// complete
type badPointSender struct {
	jcrypto.CryptoProvider
	bad []byte
	// which of its keys is bad: an initiator makes that of the handshake first
	// and that of the envelope second
	at, made int
	priv     *secmem.Buffer
}

func (p *badPointSender) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv, pub, err := p.CryptoProvider.GenerateEphemeral()
	p.made++
	if p.made-1 != p.at {
		return priv, pub, err
	}
	p.priv = priv
	return priv, bytes.Clone(p.bad), err
}

func (p *badPointSender) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	if priv == p.priv {
		return secmem.New(32)
	}
	return p.CryptoProvider.NoiseDH(priv, pub)
}

type uncheckedPoints struct {
	jcrypto.CryptoProvider
	bad []byte
}

func (p *uncheckedPoints) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	if bytes.Equal(pub, p.bad) {
		return secmem.New(32)
	}
	return p.CryptoProvider.NoiseDH(priv, pub)
}

func eachSuiteAndMode(t *testing.T, run func(t *testing.T, p jcrypto.CryptoProvider, mode byte, i, r Local)) {
	t.Helper()
	for _, kind := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(kind.String(), func(t *testing.T) {
			eachLinkMode(t, func(t *testing.T, mode byte) {
				fx := flights(t, kind, mode)
				run(t, fx.p, mode, fx.local, fx.peer)
			})
		})
	}
}

func TestLinkRefusesABadPoint(t *testing.T) {
	eachSuiteAndMode(t, func(t *testing.T, p jcrypto.CryptoProvider, mode byte, i, r Local) {
		for _, pt := range providertest.BadPoints(p.Suite()) {
			t.Run(pt.Name, func(t *testing.T) {
				if m := meet(t, mode, i, r, &badPointSender{CryptoProvider: p, bad: pt.Raw}, &uncheckedPoints{p, pt.Raw}, KEMDefault, KEMDefault, nil); m.dialErr != nil || m.accErr != nil {
					t.Fatalf("the messages of this test fail without the check as well: %v, %v", m.dialErr, m.accErr)
				}
				m := meet(t, mode, i, r, &badPointSender{CryptoProvider: p, bad: pt.Raw}, p, KEMDefault, KEMDefault, nil)
				if !errors.Is(m.accErr, ErrHandshake) || m.accept != nil || len(m.answered) != 0 {
					t.Errorf("from the initiator: %v and %d answers, want a refusal in silence", m.accErr, len(m.answered))
				}
				m = meet(t, mode, i, r, p, &badPointSender{CryptoProvider: p, bad: pt.Raw}, KEMDefault, KEMDefault, nil)
				if !errors.Is(m.dialErr, ErrHandshake) || m.dial != nil || len(m.sent) != 1 {
					t.Errorf("from the responder: %v after %d writes, want a refusal after the first message", m.dialErr, len(m.sent))
				}
				if mode == modeAnonymous {
					return
				}
				envelope := func() *badPointSender { return &badPointSender{CryptoProvider: p, bad: pt.Raw, at: 1} }
				// a zero key says that there is no envelope, so it fails without the check as well
				if m := meet(t, mode, i, r, envelope(), &uncheckedPoints{p, pt.Raw}, KEMDefault, KEMDefault, nil); !allZero(pt.Raw) && (m.dialErr != nil || m.accErr != nil) {
					t.Fatalf("the envelope of this test fails without the check as well: %v, %v", m.dialErr, m.accErr)
				}
				m = meet(t, mode, i, r, envelope(), p, KEMDefault, KEMDefault, nil)
				if !errors.Is(m.accErr, ErrHandshake) || m.accept != nil || len(m.answered) != 0 {
					t.Errorf("as the key of the envelope: %v and %d answers, want a refusal in silence", m.accErr, len(m.answered))
				}
			})
		}
	})
}

// both suites have messages of one size, and nothing in them names the suite: the
// point and the transcript tell them apart
func TestSuitesDoNotMeet(t *testing.T) {
	eachLinkMode(t, func(t *testing.T, mode byte) {
		for _, tc := range []struct {
			dial, accept jcrypto.Suite
			kem          KEM
		}{
			{jcrypto.SuiteC25519, jcrypto.SuiteGOST, KEMNone},
			{jcrypto.SuiteGOST, jcrypto.SuiteC25519, KEMNone},
			{jcrypto.SuiteC25519, jcrypto.SuiteGOST, KEMDefault},
			{jcrypto.SuiteGOST, jcrypto.SuiteC25519, KEMDefault},
		} {
			t.Run(fmt.Sprintf("%v to %v, KEM %v", tc.dial, tc.accept, tc.kem), func(t *testing.T) {
				from, to := flights(t, tc.dial, mode), flights(t, tc.accept, mode)
				a, b := net.Pipe()
				_ = a.SetDeadline(time.Now().Add(5 * time.Second))
				_ = b.SetDeadline(time.Now().Add(5 * time.Second))
				wb := &written{Conn: b}
				done := make(chan error, 1)
				go func() {
					c, err := AcceptWithConfig(wb, to.p, AcceptConfig{Local: to.peer, AllowAnonymous: true, KEM: tc.kem,
						Peers: func(string) (Peer, bool) { return Peer{LinkPub: to.local.StaticPub}, true }})
					if c != nil {
						_ = c.Close()
					}
					done <- err
				}()
				cfg := DialConfig{Anonymous: true, KEM: tc.kem}
				if mode != modeAnonymous {
					cfg = DialConfig{Peer: Peer{LinkPub: from.peer.StaticPub}, KEM: tc.kem}
				}
				if mode == modePeer {
					cfg.Local = &from.local
				}
				c, err := DialWithConfig(a, from.p, cfg)
				if c != nil || !errors.Is(err, ErrHandshake) {
					t.Errorf("the initiator: %v", err)
				}
				if err := <-done; !errors.Is(err, ErrHandshake) || len(wb.out) != 0 {
					t.Errorf("the responder: %v and %d answers", err, len(wb.out))
				}
			})
		}
	})
}
