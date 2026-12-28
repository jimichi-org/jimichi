package link

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/crypto/gost"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/wire"
)

// both sides of one network: what the initiator sends and the responder
// answers in every mode, and the first frames after an anonymous handshake
type fuzzNet struct {
	kem           KEM
	f             format
	ini, resp     *providertest.Constant
	local, node   Local
	hello, answer [3][]byte
	frames        []byte
	cells         []*wire.Cell
}

func (n *fuzzNet) dial(mode byte) DialConfig {
	cfg := DialConfig{KEM: n.kem, Anonymous: mode == modeAnonymous}
	if mode != modeAnonymous {
		cfg.Peer = Peer{LinkPub: n.node.StaticPub, Identity: n.node.Identity}
	}
	if mode == modePeer {
		cfg.Local = &n.local
	}
	return cfg
}

func (n *fuzzNet) accept() AcceptConfig {
	return AcceptConfig{Local: n.node, KEM: n.kem, AllowAnonymous: true, Peers: func(addr string) (Peer, bool) {
		return Peer{LinkPub: n.local.StaticPub, Identity: n.local.Identity}, addr == n.local.Addr
	}}
}

// a socket that plays one side from a script and records the other
type fuzzSocket struct {
	scriptedSocket
	out []byte
}

func (s *fuzzSocket) Write(b []byte) (int, error) {
	s.out = append(s.out, b...)
	return s.scriptedSocket.Write(b)
}

func newFuzzSocket(input []byte) *fuzzSocket {
	return &fuzzSocket{scriptedSocket: scriptedSocket{input: input}}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newFuzzNet(p jcrypto.CryptoProvider, kem KEM) *fuzzNet {
	n := &fuzzNet{kem: kem, f: must(formatOf(p, kem))}
	vectors := ""
	if n.f.kem.PublicKeySize > 0 {
		vectors = "../noise/testdata/hybrid.json"
	}
	n.ini, n.resp = must(providertest.NewConstant(p, 2, vectors)), must(providertest.NewConstant(p, 3, vectors))
	static := func(addr string, seed byte) Local {
		priv, pub, err := must(providertest.NewConstant(p, seed, "")).GenerateEphemeral()
		if err != nil {
			panic(err)
		}
		return Local{StaticPriv: priv, StaticPub: pub, Addr: addr, Identity: bytes.Repeat([]byte{seed}, len(pub))}
	}
	n.local, n.node = static("relay-1:9000", 4), static("relay-2:9000", 5)
	for mode := range byte(3) {
		probe := newFuzzSocket(nil)
		_, _ = DialWithConfig(probe, n.ini, n.dial(mode))
		n.hello[mode] = probe.out
		answering := newFuzzSocket(probe.out)
		must(AcceptWithConfig(answering, n.resp, n.accept())).discard()
		n.answer[mode] = answering.out
	}
	n.record()
	return n
}

func (n *fuzzNet) record() {
	out := newFuzzSocket(n.answer[modeAnonymous])
	c := must(DialWithConfig(out, n.ini, n.dial(modeAnonymous)))
	defer c.discard()
	out.out = nil
	for i, kind := range []wire.Kind{wire.KindPadding, wire.KindControl, wire.KindData, wire.KindPadding, wire.KindData} {
		cell := wire.NewPadding()
		if kind != wire.KindPadding {
			cell = must(wire.NewCell(wire.Header{Kind: kind, Circuit: 5, Counter: uint64(i)}, bytes.Repeat([]byte{byte(i)}, wire.BodySize)))
		}
		if err := c.WriteCell(cell); err != nil {
			panic(err)
		}
		n.cells = append(n.cells, cell)
	}
	n.frames = out.out
}

var fuzzNets = [...]func() *fuzzNet{
	sync.OnceValue(func() *fuzzNet { return newFuzzNet(c25519.New(), KEMNone) }),
	sync.OnceValue(func() *fuzzNet { return newFuzzNet(gost.New(), KEMNone) }),
	sync.OnceValue(func() *fuzzNet { return newFuzzNet(c25519.New(), KEMMLKEM1024) }),
}

func fuzzNetOf(which uint8) *fuzzNet { return fuzzNets[int(which)%len(fuzzNets)]() }

// written over the genuine message, so an input shorter than it keeps a
// genuine tail; the cut decides how much of it arrives
func fuzzMessage(genuine, raw []byte, cut uint16) []byte {
	out := bytes.Clone(genuine)
	copy(out, raw)
	if len(raw) > len(out) {
		out = append(out, raw[len(out):]...)
	}
	return out[:max(0, len(out)-int(cut))]
}

// a refused hello gets no answer, is read as a whole before it is judged,
// costs one agreement at most until its envelope opens and leaves no key; an
// authenticated one is accepted only as the initiator wrote it
func FuzzAccept(f *testing.F) {
	for which := range uint8(len(fuzzNets)) {
		n := fuzzNetOf(which)
		for mode := range uint8(3) {
			f.Add(which, mode, uint16(0), []byte{})
			f.Add(which, mode, uint16(1), n.hello[mode][:80])
		}
		anonymous := n.hello[modeAnonymous]
		filled := bytes.Clone(anonymous)
		filled[flightSize-n.f.tag-1] = 1
		f.Add(which, uint8(modeAnonymous), uint16(0), filled)
		for _, header := range [][]byte{{n.f.version, 3, 0}, {n.f.version, 1, 0}, {n.f.version, 2, wire.AddrSize + 1}, {n.f.version ^ 1, 0, 0}} {
			f.Add(which, uint8(modeAnonymous), uint16(0), append(make([]byte, n.f.pub), header...))
		}
	}
	f.Fuzz(func(t *testing.T, which, mode uint8, cut uint16, raw []byte) {
		n := fuzzNetOf(which)
		hello := fuzzMessage(n.hello[mode%3], raw, cut)
		p := providertest.Track(n.resp)
		s := newFuzzSocket(hello)
		c, err := AcceptWithConfig(s, p, n.accept())
		if read := len(hello) - len(s.input); read != min(len(hello), flightSize) {
			t.Fatalf("%d bytes read of a hello of %d", read, len(hello))
		}
		if err != nil {
			if c != nil || !s.closed || len(s.out) > 0 || p.Live() != 0 || !errors.Is(err, ErrHandshake) {
				t.Fatalf("refused with %v: closed %v, %d bytes sent, %d keys held", err, s.closed, len(s.out), p.Live())
			}
			if len(hello) >= flightSize && bytes.Equal(hello[:flightSize], n.hello[mode%3]) {
				t.Fatalf("a genuine hello of mode %d is refused: %v", mode%3, err)
			}
			return
		}
		defer c.discard()
		if len(hello) < flightSize || len(s.out) != flightSize || s.closed {
			t.Fatalf("accepted a hello of %d bytes with %d sent", len(hello), len(s.out))
		}
		if p.Live() != 0 {
			t.Fatalf("%d keys held outside the ciphers", p.Live())
		}
		hello = hello[:flightSize]
		if anonymous := allZero(hello[:n.f.pub]); !anonymous {
			if !bytes.Equal(hello, n.hello[modeClient]) && !bytes.Equal(hello, n.hello[modePeer]) {
				t.Fatal("a hello its initiator did not write is accepted")
			}
		} else {
			// nothing but the filling follows the keys of an anonymous hello
			at := n.f.pub + headerSize
			if !bytes.Equal(hello[n.f.pub:at], n.hello[modeAnonymous][n.f.pub:at]) || !allZero(hello[at+n.f.pub+n.f.kem.PublicKeySize:]) {
				t.Fatalf("an anonymous hello with the header % x and a filling of its own is accepted", hello[n.f.pub:at])
			}
		}
		if _, confirmed := c.status(both); confirmed {
			t.Fatal("a hello confirms the keys on its own")
		}
	})
}

// an initiator takes only the answer of the node it dialled to this very hello
func FuzzDial(f *testing.F) {
	for which := range uint8(len(fuzzNets)) {
		for mode := range uint8(3) {
			f.Add(which, mode, uint16(0), []byte{})
			f.Add(which, mode, uint16(0), fuzzNetOf(which).answer[(mode+1)%3][:80])
		}
	}
	f.Fuzz(func(t *testing.T, which, mode uint8, cut uint16, raw []byte) {
		n := fuzzNetOf(which)
		mode %= 3
		answer := fuzzMessage(n.answer[mode], raw, cut)
		p := providertest.Track(n.ini)
		s := newFuzzSocket(answer)
		c, err := DialWithConfig(s, p, n.dial(mode))
		if !bytes.Equal(s.out, n.hello[mode]) {
			t.Fatalf("mode %d sends another hello", mode)
		}
		if read := len(answer) - len(s.input); read > flightSize {
			t.Fatalf("%d bytes read of an answer of %d", read, flightSize)
		}
		genuine := len(answer) >= flightSize && bytes.Equal(answer[:flightSize], n.answer[mode])
		if genuine != (err == nil) {
			t.Fatalf("mode %d: a genuine answer is %v, Dial says %v", mode, genuine, err)
		}
		if p.Live() != 0 {
			t.Fatalf("%d keys held after the handshake", p.Live())
		}
		if err != nil {
			if c != nil || !s.closed || !errors.Is(err, ErrHandshake) {
				t.Fatalf("refused with %v: closed %v", err, s.closed)
			}
			return
		}
		c.discard()
	})
}

// a link gives out the genuine cells in their order up to the first frame that
// is not genuine, and nothing after it
func FuzzReadCell(f *testing.F) {
	for which := range uint8(2) {
		n := fuzzNetOf(which)
		f.Add(which, uint16(0), []byte{})
		f.Add(which, uint16(1), n.frames[:16])
		size := n.f.tag + wire.CellSize
		f.Add(which, uint16(0), n.frames[size:2*size])
		f.Add(which, uint16(0), append(bytes.Clone(n.frames[:2*size]), n.frames[size:2*size]...))
	}
	f.Fuzz(func(t *testing.T, which uint8, cut uint16, raw []byte) {
		n := fuzzNetOf(which % 2)
		stream := fuzzMessage(n.frames, raw, cut)
		s := newFuzzSocket(n.hello[modeAnonymous])
		c, err := AcceptWithConfig(s, n.resp, n.accept())
		if err != nil {
			t.Fatal(err)
		}
		defer c.discard()
		s.input, s.out = stream, nil

		size := c.FrameSize()
		genuine := 0
		for genuine < len(n.cells) && len(stream) >= (genuine+1)*size && bytes.Equal(stream[genuine*size:(genuine+1)*size], n.frames[genuine*size:(genuine+1)*size]) {
			genuine++
		}
		for _, want := range n.cells[:genuine] {
			if want.IsPadding() {
				continue
			}
			var got wire.Cell
			if err := c.ReadCell(&got); err != nil || got != *want {
				t.Fatalf("a genuine frame does not give its cell: %v", err)
			}
		}
		var got wire.Cell
		first := c.ReadCell(&got)
		if first == nil || got != (wire.Cell{}) && !got.IsPadding() || !s.closed {
			t.Fatalf("a cell after %d genuine frames: %v", genuine, first)
		}
		if read := len(stream) - len(s.input); read > (genuine+1)*size {
			t.Fatalf("%d bytes read with %d genuine frames", read, genuine)
		}
		if _, confirmed := c.status(both); confirmed != (genuine > 0) {
			t.Fatalf("the initiator is confirmed: %v, after %d genuine frames", confirmed, genuine)
		}
		left := len(s.input)
		if again := c.ReadCell(&got); again != first || len(s.input) != left {
			t.Fatalf("a dead link reads on: %v after %v", again, first)
		}
		if err := c.WriteCell(wire.NewPadding()); err == nil || len(s.out) > 0 {
			t.Fatal("a dead link writes")
		}
	})
}
