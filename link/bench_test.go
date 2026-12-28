package link

import (
	"bytes"
	"errors"
	"runtime"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

// the levels of block 6; off linux no policy changes where a buffer lives
func benchKeyMem() []string {
	if runtime.GOOS == "linux" {
		return []string{"all", "nolock"}
	}
	return []string{"heap"}
}

func withKeyMem(b *testing.B, level string) {
	b.Helper()
	p := secmem.Protected
	switch level {
	case "heap":
		return
	case "nolock":
		p = secmem.Policy{OffHeap: true, DontDump: true, Zero: true}
	}
	prev := secmem.CurrentPolicy()
	if err := secmem.SetPolicy(p); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = secmem.SetPolicy(prev) })
	buf, err := secmem.New(32)
	if errors.Is(err, secmem.ErrNotLocked) {
		b.Skip("keymem=all: memory locking unavailable, RLIMIT_MEMLOCK")
	}
	if err != nil {
		b.Fatal(err)
	}
	buf.Release()
}

type benchPair struct {
	p         jcrypto.CryptoProvider
	kem       KEM
	f         format
	mode      byte
	local     Local
	responder Local
	header    []byte
}

func newBenchPair(b testing.TB, p jcrypto.CryptoProvider, mode byte, kem KEM) *benchPair {
	b.Helper()
	f, err := formatOf(p, kem)
	if err != nil {
		b.Fatal(err)
	}
	local := func(addr string) Local {
		priv, pub, err := p.GenerateEphemeral()
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(priv.Release)
		idPriv, id, err := p.GenerateSigning()
		if err != nil {
			b.Fatal(err)
		}
		idPriv.Release()
		return Local{StaticPriv: priv, StaticPub: pub, Identity: id, Addr: addr}
	}
	v := &benchPair{p: p, kem: kem, f: f, mode: mode, local: local("relay-1.jimichi.svc.cluster.local:9000"), responder: local("relay-2.jimichi.svc.cluster.local:9000")}
	selector := ""
	if mode == modePeer {
		selector = v.local.Addr
	}
	v.header = appendHeader(nil, f.version, mode, selector)
	return v
}

func (v *benchPair) dial() DialConfig {
	if v.mode == modeAnonymous {
		return DialConfig{Anonymous: true, KEM: v.kem}
	}
	cfg := DialConfig{Peer: Peer{LinkPub: v.responder.StaticPub, Identity: v.responder.Identity}, KEM: v.kem}
	if v.mode == modePeer {
		cfg.Local = &v.local
	}
	return cfg
}

func (v *benchPair) accept() AcceptConfig {
	if v.mode == modeAnonymous {
		return AcceptConfig{AllowAnonymous: true, KEM: v.kem}
	}
	return AcceptConfig{Local: v.responder, KEM: v.kem, Peers: func(string) (Peer, bool) {
		return Peer{LinkPub: v.local.StaticPub, Identity: v.local.Identity}, true
	}}
}

func (v *benchPair) hello(b testing.TB) []byte {
	b.Helper()
	return v.seal(b, v.message(b))
}

func (v *benchPair) seal(b testing.TB, message []byte) []byte {
	b.Helper()
	flight, err := sealFlight(v.p, v.f, v.mode, v.responder.StaticPub, v.header, message)
	if err != nil {
		b.Fatal(err)
	}
	return flight
}

func (v *benchPair) message(b testing.TB) []byte {
	b.Helper()
	hs, err := newHandshake(v.p, v.f, v.mode, true, v.local, Peer{LinkPub: v.responder.StaticPub, Identity: v.responder.Identity}, v.header)
	if err != nil {
		b.Fatal(err)
	}
	defer hs.Close()
	msg, err := hs.WriteMessage(make([]byte, v.f.firstPayload(v.mode)))
	if err != nil {
		b.Fatal(err)
	}
	return msg
}

func (v *benchPair) answer(hello []byte) ([]byte, error) {
	_, _, message, err := openFlight(v.p, v.f, v.accept(), hello)
	if err != nil {
		return nil, err
	}
	hs, err := newHandshake(v.p, v.f, v.mode, false, v.responder, Peer{LinkPub: v.local.StaticPub, Identity: v.local.Identity}, v.header)
	if err != nil {
		return nil, err
	}
	defer hs.Close()
	if _, err := hs.ReadMessage(message); err != nil {
		return nil, err
	}
	return hs.WriteMessage(make([]byte, v.f.secondPayload()))
}

// the network of an initiator: the answer to its hello is made with the timer
// stopped, a fresh one each time, since a finished handshake released the keys
// a recorded one would need
type answeringSocket struct {
	scriptedSocket
	b *testing.B // nil in a test, which has no timer
	v *benchPair
}

func (s *answeringSocket) Write(hello []byte) (int, error) {
	if s.b != nil {
		s.b.StopTimer()
		defer s.b.StartTimer()
	}
	answer, err := s.v.answer(hello)
	s.input = answer
	return len(hello), err
}

// CI runs no benchmark, so the leaves are held to an open link here: each
// pattern over each KEM, from either side
func TestBenchmarkedHandshakesOpenTheLink(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p, err := suite.New(s)
		if err != nil {
			t.Fatal(err)
		}
		for _, kem := range []KEM{KEMNone, KEMMLKEM1024} {
			if s == jcrypto.SuiteGOST && kem != KEMNone {
				continue
			}
			for _, mode := range []byte{modeAnonymous, modeClient, modePeer} {
				v := newBenchPair(t, p, mode, kem)
				out, err := DialWithConfig(&answeringSocket{v: v}, p, v.dial())
				if err != nil {
					t.Errorf("%v mode %d over %v, initiator: %v", s, mode, kem, err)
					continue
				}
				_ = out.Close()
				in, err := AcceptWithConfig(&scriptedSocket{input: v.hello(t)}, p, v.accept())
				if err != nil {
					t.Errorf("%v mode %d over %v, responder: %v", s, mode, kem, err)
					continue
				}
				_ = in.Close()
			}
		}
	}
}

func eachHandshake(b *testing.B, modes map[string]byte, run func(b *testing.B, v *benchPair)) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p, err := suite.New(s)
		if err != nil {
			b.Fatal(err)
		}
		// the suites compare without the KEM, which GOST does not have
		kems := []KEM{KEMNone}
		if s == jcrypto.SuiteC25519 {
			kems = append(kems, KEMMLKEM1024)
		}
		b.Run(s.String(), func(b *testing.B) {
			for _, name := range []string{"nn", "nk", "kk"} {
				mode, ok := modes[name]
				if !ok {
					continue
				}
				for _, kem := range kems {
					b.Run(name+"/kem="+kem.String(), func(b *testing.B) { run(b, newBenchPair(b, p, mode, kem)) })
				}
			}
		})
	}
}

func atEveryKeyMem(b *testing.B, prefix string, run func(b *testing.B)) {
	for _, level := range benchKeyMem() {
		b.Run(prefix+"keymem="+level, func(b *testing.B) {
			withKeyMem(b, level)
			b.ReportAllocs()
			run(b)
		})
	}
}

// one side of a link handshake, anonymous or authenticated, over a socket in memory, from the
// call to an open link and its close. The initiator of a hybrid one expands its
// KEM seed twice, to make the key and to use it; B/op is the Go heap and sees no
// page of secmem
func BenchmarkHandshake(b *testing.B) {
	eachHandshake(b, map[string]byte{"nn": modeAnonymous, "nk": modeClient, "kk": modePeer}, func(b *testing.B, v *benchPair) {
		atEveryKeyMem(b, "side=initiator/", func(b *testing.B) {
			cfg := v.dial()
			for b.Loop() {
				c, err := DialWithConfig(&answeringSocket{b: b, v: v}, v.p, cfg)
				if err != nil {
					b.Fatal(err)
				}
				_ = c.Close()
			}
		})
		// the state of the initiator is not needed, so one hello serves all
		hello := v.hello(b)
		atEveryKeyMem(b, "side=responder/", func(b *testing.B) {
			cfg := v.accept()
			for b.Loop() {
				c, err := AcceptWithConfig(&scriptedSocket{input: hello}, v.p, cfg)
				if err != nil {
					b.Fatal(err)
				}
				_ = c.Close()
			}
		})
	})
}

// what a hello nobody meant costs a responder until the first tag fails: bytes
// no one sealed, which end at the envelope, and a good envelope over a foreign
// message, which anyone who knows the link key of the node can make. NN has no
// leaf: its first message carries no tag, so its price is the whole responder of NN
func BenchmarkHandshakeGarbage(b *testing.B) {
	eachHandshake(b, map[string]byte{"nk": modeClient}, func(b *testing.B, v *benchPair) {
		for _, part := range []string{"envelope", "message"} {
			garbage := v.garbage(b, part)
			atEveryKeyMem(b, "part="+part+"/", func(b *testing.B) {
				cfg := v.accept()
				for b.Loop() {
					if c, err := AcceptWithConfig(&scriptedSocket{input: garbage}, v.p, cfg); c != nil || !errors.Is(err, ErrHandshake) {
						b.Fatal(err)
					}
				}
			})
		}
	})
}

// a genuine key and then bytes no one sealed, in the envelope or in the message
// inside it
func (v *benchPair) garbage(b testing.TB, part string) []byte {
	b.Helper()
	if part == "envelope" {
		hello := v.hello(b)
		copy(hello[v.f.pub:], bytes.Repeat([]byte{0xA7}, len(hello)))
		return hello
	}
	message := v.message(b)
	copy(message[v.f.pub:], bytes.Repeat([]byte{0xA7}, len(message)))
	return v.seal(b, message)
}
