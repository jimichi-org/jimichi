package link_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/wire"
)

// counts what a responder spends; the frames of a link are not in it
type meteredProvider struct {
	jcrypto.CryptoProvider
	agreements, ephemerals, kems int
}

func (p *meteredProvider) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	p.agreements++
	return p.CryptoProvider.NoiseDH(priv, pub)
}

func (p *meteredProvider) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	p.ephemerals++
	return p.CryptoProvider.GenerateEphemeral()
}

func (p *meteredProvider) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	p.kems++
	return p.CryptoProvider.Encapsulate(pub)
}

func (p *meteredProvider) spent() [3]int { return [3]int{p.agreements, p.ephemerals, p.kems} }

type answer struct {
	read, sent int
	spent      [3]int
	asked      []string
	err        error
}

// what a responder with a link key and a roster does with a hello
func offer(t *testing.T, p jcrypto.CryptoProvider, cfg link.AcceptConfig, hello []byte) answer {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	// a byte more than a hello, which nobody may read
	go func() { _, _ = a.Write(append(bytes.Clone(hello), 0xEE)) }()
	go func() { _, _ = io.Copy(io.Discard, a) }()
	var out answer
	peers := cfg.Peers
	cfg.Peers = func(addr string) (link.Peer, bool) {
		out.asked = append(out.asked, addr)
		if peers == nil {
			return link.Peer{}, false
		}
		return peers(addr)
	}
	m, counted := &meter{Conn: b}, &meteredProvider{CryptoProvider: p}
	c, err := link.AcceptWithConfig(m, counted, cfg)
	if c != nil {
		_ = c.Close()
	}
	out.read, out.sent = m.totals()
	out.spent, out.err = counted.spent(), err
	return out
}

func eachFormat(t *testing.T, run func(t *testing.T, p jcrypto.CryptoProvider, kem link.KEM, f wireFormat)) {
	t.Helper()
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for kem, f := range formats {
			if kem != link.KEMNone && p.Suite() == jcrypto.SuiteGOST {
				continue
			}
			t.Run(kem.String(), func(t *testing.T) { run(t, p, kem, f) })
		}
	})
}

// inside a good envelope, which anyone can make, the header has one form for a
// client and one for a node; whatever else it says is refused after the one
// agreement that opened it, with all 2112 bytes read and nothing written.
// The controls go on to the message, whose key is not a key: they show that a
// refusal is not for another reason
func TestListenerRefusesEveryOtherHeader(t *testing.T) {
	eachFormat(t, func(t *testing.T, p jcrypto.CryptoProvider, kem link.KEM, f wireFormat) {
		_, r := peerLocals(t, p)
		const known = "sender.test:9000"
		peerPub := r.StaticPub
		cfg := link.AcceptConfig{Local: r, KEM: kem, AllowAnonymous: true, Peers: func(addr string) (link.Peer, bool) {
			return link.Peer{LinkPub: peerPub}, addr == known
		}}
		message := bytes.Repeat([]byte{0xA7}, 2112-len(r.StaticPub)-16-67)
		_, eph := keyPair(t, p)
		copy(message, eph)
		set := func(h []byte, at int, b byte) []byte { h = bytes.Clone(h); h[at] = b; return h }
		client, node := headerOf(f.version, 1, ""), headerOf(f.version, 2, known)

		for name, tc := range map[string]struct {
			hello []byte
			asked int
			// agreements: that of the envelope and es of the message, which has no tag
			// before ss in a classical KK
			agreements int
		}{
			"a client": {sealedHello(t, p, r.StaticPub, client, message), 0, 2},
			"a node":   {sealedHello(t, p, r.StaticPub, node, message), 1, map[bool]int{true: 2, false: 3}[f.ek > 0]},
		} {
			got := offer(t, p, cfg, tc.hello)
			if !errors.Is(got.err, link.ErrHandshake) || len(got.asked) != tc.asked || got.spent != [3]int{tc.agreements, 0, 0} {
				t.Fatalf("the control, %s: %v after %v, asked for %q", name, got.err, got.spent, got.asked)
			}
		}

		headers := map[string][]byte{
			"mode 0":                             headerOf(f.version, 0, ""),
			"mode 3":                             headerOf(f.version, 3, ""),
			"mode 255":                           headerOf(f.version, 255, ""),
			"a client with an address":           headerOf(f.version, 1, known),
			"a node without an address":          headerOf(f.version, 2, ""),
			"an address too long":                set(node, 2, wire.AddrSize+1),
			"an address of 255 bytes":            set(node, 2, 255),
			"a byte behind the address":          set(node, 66, 1),
			"a byte right behind the address":    set(node, 3+len(known), 1),
			"a byte in the address of a client":  set(client, 3, 1),
			"a byte at the end of a client's":    set(client, 66, 1),
			"a length short of the address":      set(node, 2, byte(len(known)-1)),
			"a length past the address":          set(node, 2, byte(len(known)+1)),
			"an address in capitals":             headerOf(f.version, 2, strings.ToUpper(known)),
			"an address without a port":          headerOf(f.version, 2, "sender.test"),
			"an address no roster could contain": headerOf(f.version, 2, strings.Repeat("a", 64)),
		}
		for _, version := range []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 255} {
			if version != f.version {
				headers[fmt.Sprintf("a client of version %d", version)] = headerOf(version, 1, "")
				headers[fmt.Sprintf("a node of version %d", version)] = headerOf(version, 2, known)
			}
		}
		for name, header := range headers {
			got := offer(t, p, cfg, sealedHello(t, p, r.StaticPub, header, message))
			if !errors.Is(got.err, link.ErrHandshake) || got.read != 2112 || got.sent != 0 || got.spent != [3]int{1, 0, 0} || len(got.asked) != 0 {
				t.Errorf("%s: %v, %d bytes read, %d sent, %v spent, asked for %q", name, got.err, got.read, got.sent, got.spent, got.asked)
			}
		}
		stranger := offer(t, p, cfg, sealedHello(t, p, r.StaticPub, headerOf(f.version, 2, "other.test:9000"), message))
		if !errors.Is(stranger.err, link.ErrHandshake) || stranger.sent != 0 || stranger.spent != [3]int{1, 0, 0} || len(stranger.asked) != 1 {
			t.Errorf("an address outside the roster: %v, %d sent, %v spent", stranger.err, stranger.sent, stranger.spent)
		}
	})
}

// a zero key stands for no envelope, and then the header is that of the
// anonymous mode or nothing at all; none of it costs an agreement
func TestListenerRefusesEveryOtherAnonymousHeader(t *testing.T) {
	eachFormat(t, func(t *testing.T, p jcrypto.CryptoProvider, kem link.KEM, f wireFormat) {
		_, r := peerLocals(t, p)
		pub := len(r.StaticPub)
		cfg := link.AcceptConfig{Local: r, KEM: kem, AllowAnonymous: true}
		_, eph := keyPair(t, p)
		message := append(bytes.Clone(eph), make([]byte, 2112-2*pub-16-67)...)
		good := clearHello(pub, headerOf(f.version, 0, ""), message)
		if got := offer(t, p, cfg, good); got.err != nil || got.sent != 2112 || got.spent != [3]int{1, 1, map[bool]int{true: 1, false: 0}[f.ek > 0]} {
			t.Fatalf("the control: %v, %d sent, %v spent", got.err, got.sent, got.spent)
		}
		tail := bytes.Clone(good)
		tail[2111] = 1
		first := bytes.Clone(good)
		first[2112-16] = 1
		short := headerOf(f.version, 0, "")
		short[66] = 1
		for name, hello := range map[string][]byte{
			"mode 1":                        clearHello(pub, headerOf(f.version, 1, ""), message),
			"mode 2":                        clearHello(pub, headerOf(f.version, 2, "sender.test:9000"), message),
			"mode 3":                        clearHello(pub, headerOf(f.version, 3, ""), message),
			"the version of the other KEM":  clearHello(pub, headerOf(f.version^1, 0, ""), message),
			"the former version":            clearHello(pub, headerOf(f.version-2, 0, ""), message),
			"an address":                    clearHello(pub, headerOf(f.version, 0, "sender.test:9000"), message),
			"a byte at the end of a header": clearHello(pub, short, message),
			"a byte at the end":             tail,
			"a byte before the end":         first,
			"zeroes":                        make([]byte, 2112),
		} {
			if got := offer(t, p, cfg, hello); !errors.Is(got.err, link.ErrHandshake) || got.read != 2112 || got.sent != 0 || got.spent != [3]int{} || len(got.asked) != 0 {
				t.Errorf("%s: %v, %d bytes read, %d sent, %v spent", name, got.err, got.read, got.sent, got.spent)
			}
		}
		cfg.AllowAnonymous = false
		if got := offer(t, p, cfg, good); !errors.Is(got.err, link.ErrHandshake) || got.read != 2112 || got.sent != 0 || got.spent != [3]int{} {
			t.Errorf("where it is not allowed: %v, %d sent, %v spent", got.err, got.sent, got.spent)
		}
	})
}

// what nobody sealed costs one agreement and no KEM operation, with one node in
// the roster and with 64 alike, and nothing at a listener without a link key.
// It is read to its end and not answered, wherever it is wrong, and is never
// taken for an anonymous hello
func TestAHelloNobodySealedCostsOneAgreement(t *testing.T) {
	eachFormat(t, func(t *testing.T, p jcrypto.CryptoProvider, kem link.KEM, f wireFormat) {
		_, r := peerLocals(t, p)
		_, eph := keyPair(t, p)
		noise := append(bytes.Clone(eph), bytes.Repeat([]byte{0xA7}, 2112-len(eph))...)
		zeroes := append(bytes.Clone(eph), make([]byte, 2112-len(eph))...)
		// good for the anonymous mode but for one bit of the zero key
		almost := clearHello(len(eph), headerOf(f.version, 0, ""), append(bytes.Clone(eph), make([]byte, 2112-2*len(eph)-16-67)...))
		almost[0] = 1
		_, otherPub := keyPair(t, p)
		message := make([]byte, 2112-len(eph)-16-67)
		foreign := sealedHello(t, p, otherPub, headerOf(f.version, 1, ""), message)
		former := append([]byte{f.version - 2, 1, 0}, noise[:2109]...)

		for _, nodes := range []int{1, 64} {
			roster := map[string]link.Peer{}
			for i := range nodes {
				roster[strings.Repeat("a", i+1)+".test:9000"] = link.Peer{LinkPub: otherPub}
			}
			cfg := link.AcceptConfig{Local: r, KEM: kem, AllowAnonymous: true, Peers: func(addr string) (link.Peer, bool) {
				peer, ok := roster[addr]
				return peer, ok
			}}
			for name, hello := range map[string][]byte{"a key and noise": noise, "a key and zeroes": zeroes, "an anonymous hello with a key": almost,
				"a hello for another node": foreign, "a hello of the former format": former} {
				got := offer(t, p, cfg, hello)
				if !errors.Is(got.err, link.ErrHandshake) || errors.Is(got.err, link.ErrLocal) || got.read != 2112 || got.sent != 0 || got.spent != [3]int{1, 0, 0} || len(got.asked) != 0 {
					t.Errorf("%s, a roster of %d: %v, %d bytes read, %d sent, %v spent", name, nodes, got.err, got.read, got.sent, got.spent)
				}
			}
		}
		bare := link.AcceptConfig{KEM: kem, AllowAnonymous: true}
		if got := offer(t, p, bare, noise); !errors.Is(got.err, link.ErrHandshake) || got.read != 2112 || got.sent != 0 || got.spent != [3]int{} {
			t.Errorf("without a link key: %v, %d bytes read, %v spent", got.err, got.read, got.spent)
		}
	})
}

// a copy of a hello costs the one agreement that opens it and is not answered,
// whether a client or a node made it and whether the hello was answered or
// refused, so its time says nothing of what it holds. Another listener with a
// set of its own under the same link key answers it once more
func TestACopyOfAHelloIsRefusedBeforeItsHeader(t *testing.T) {
	eachFormat(t, func(t *testing.T, p jcrypto.CryptoProvider, kem link.KEM, f wireFormat) {
		i, r := peerLocals(t, p)
		hello := func(local *link.Local) []byte {
			a, b := net.Pipe()
			defer b.Close()
			rec := &recorder{Conn: a}
			go func() { _, _ = io.ReadFull(b, make([]byte, 2112)); _ = b.Close() }()
			if c, err := link.DialWithConfig(rec, p, link.DialConfig{Local: local, Peer: link.Peer{LinkPub: r.StaticPub, Identity: r.Identity}, KEM: kem}); c != nil || err == nil {
				t.Fatal("a link without an answer")
			}
			return rec.seen.Bytes()
		}
		message := make([]byte, 2112-len(r.StaticPub)-16-67)
		listener := func() link.AcceptConfig {
			return link.AcceptConfig{Local: r, KEM: kem, Replays: link.NewReplays(), Peers: func(addr string) (link.Peer, bool) {
				return link.Peer{LinkPub: i.StaticPub, Identity: i.Identity}, addr == i.Addr
			}}
		}
		cfg := listener()
		for _, tc := range []struct {
			name       string
			hello      []byte
			agreements int
			answered   bool
		}{
			{"a client", hello(nil), 3, true},
			{"a node", hello(&i), 5, true},
			{"a header of another version", sealedHello(t, p, r.StaticPub, headerOf(f.version^1, 1, ""), message), 1, false},
		} {
			for _, at := range []link.AcceptConfig{cfg, listener()} {
				got := offer(t, p, at, tc.hello)
				if (got.err == nil) != tc.answered || (got.sent == 2112) != tc.answered || got.spent[0] != tc.agreements {
					t.Fatalf("%s, the first time: %v, %d sent, %v spent", tc.name, got.err, got.sent, got.spent)
				}
			}
			for range 3 {
				got := offer(t, p, cfg, tc.hello)
				if !errors.Is(got.err, link.ErrHandshake) || errors.Is(got.err, link.ErrLocal) || got.read != 2112 || got.sent != 0 || got.spent != [3]int{1, 0, 0} || len(got.asked) != 0 {
					t.Errorf("%s, a copy: %v, %d bytes read, %d sent, %v spent, asked for %q", tc.name, got.err, got.read, got.sent, got.spent, got.asked)
				}
			}
		}
	})
}

// what does not open leaves no trace: its key is anyone's, and the hello that
// key belongs to must still be answered
func TestAHelloThatDoesNotOpenIsNotRemembered(t *testing.T) {
	eachFormat(t, func(t *testing.T, p jcrypto.CryptoProvider, kem link.KEM, f wireFormat) {
		_, r := peerLocals(t, p)
		cfg := link.AcceptConfig{Local: r, KEM: kem, Replays: link.NewReplays()}
		message := make([]byte, 2112-len(r.StaticPub)-16-67)
		_, eph := keyPair(t, p)
		copy(message, eph)
		good := sealedHello(t, p, r.StaticPub, headerOf(f.version, 1, ""), message)
		broken := bytes.Clone(good)
		broken[2111] ^= 1
		if got := offer(t, p, cfg, broken); got.spent != [3]int{1, 0, 0} {
			t.Fatalf("a broken hello: %v spent", got.spent)
		}
		// past the header: es of the message is the second agreement
		if got := offer(t, p, cfg, good); got.spent[0] != 2 {
			t.Errorf("the hello after its broken copy: %v, %v spent", got.err, got.spent)
		}
	})
}

// two hellos of one node to another share no bytes to match them by
func TestHellosOfOneNodeDoNotRepeat(t *testing.T) {
	eachFormat(t, func(t *testing.T, p jcrypto.CryptoProvider, kem link.KEM, _ wireFormat) {
		i, r := peerLocals(t, p)
		hello := func() []byte {
			a, b := net.Pipe()
			defer b.Close()
			rec := &recorder{Conn: a}
			go func() { _, _ = b.Read(make([]byte, 2112)); _ = b.Close() }()
			if c, err := link.DialWithConfig(rec, p, link.DialConfig{Local: &i, Peer: link.Peer{LinkPub: r.StaticPub}, KEM: kem}); c != nil || err == nil {
				t.Fatal("a link without an answer")
			}
			return rec.seen.Bytes()
		}
		one, two := hello(), hello()
		if len(one) != 2112 || len(two) != 2112 {
			t.Fatalf("hellos of %d and %d bytes", len(one), len(two))
		}
		for at := 0; at+8 <= len(one); at++ {
			if bytes.Contains(two, one[at:at+8]) {
				t.Fatalf("the bytes from %d on come again", at)
			}
		}
	})
}

var errStep = errors.New("injected failure of a step")

// fails the n-th call that makes a secret or a cipher
type failingProvider struct {
	*trackingProvider
	left int
}

func (p *failingProvider) step() error {
	p.left--
	if p.left == 0 {
		return errStep
	}
	return nil
}

func (p *failingProvider) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	if err := p.step(); err != nil {
		return nil, nil, err
	}
	return p.trackingProvider.GenerateEphemeral()
}

func (p *failingProvider) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	if err := p.step(); err != nil {
		return nil, err
	}
	return p.trackingProvider.NoiseDH(priv, pub)
}

func (p *failingProvider) NoiseKDF2(ck, in *secmem.Buffer) (*secmem.Buffer, *secmem.Buffer, error) {
	if err := p.step(); err != nil {
		return nil, nil, err
	}
	return p.trackingProvider.NoiseKDF2(ck, in)
}

func (p *failingProvider) NewAEAD(k *secmem.Buffer) (jcrypto.AEAD, error) {
	if err := p.step(); err != nil {
		return nil, err
	}
	return p.trackingProvider.NewAEAD(k)
}

// whichever step of its own fails at a side, the envelope included, the side
// says that it was its own and keeps no secret
func TestAFailureAtAnyStepLeavesNoSecret(t *testing.T) {
	eachFormat(t, func(t *testing.T, p jcrypto.CryptoProvider, kem link.KEM, f wireFormat) {
		i, r := peerLocals(t, p)
		run := func(pi, pr jcrypto.CryptoProvider) (dialled, accepted error) {
			a, b := net.Pipe()
			_ = a.SetDeadline(time.Now().Add(5 * time.Second))
			_ = b.SetDeadline(time.Now().Add(5 * time.Second))
			done := make(chan error, 1)
			go func() {
				c, err := link.AcceptWithConfig(b, pr, link.AcceptConfig{Local: r, KEM: kem, Peers: func(string) (link.Peer, bool) {
					return link.Peer{LinkPub: i.StaticPub, Identity: i.Identity}, true
				}})
				if c != nil {
					_ = c.Close()
				}
				done <- err
			}()
			c, err := link.DialWithConfig(a, pi, link.DialConfig{Local: &i, Peer: link.Peer{LinkPub: r.StaticPub, Identity: r.Identity}, KEM: kem})
			if c != nil {
				_ = c.Close()
			}
			return err, <-done
		}
		for _, side := range []string{"initiator", "responder"} {
			steps := 0
			for ; ; steps++ {
				failing := &failingProvider{&trackingProvider{CryptoProvider: p}, steps + 1}
				var own, dialled, accepted error
				if side == "initiator" {
					dialled, accepted = run(failing, p)
					own = dialled
				} else {
					dialled, accepted = run(p, failing)
					own = accepted
				}
				if failing.left > 0 {
					if dialled != nil || accepted != nil {
						t.Fatalf("%s: %v and %v without a failure", side, dialled, accepted)
					}
					break
				}
				if !errors.Is(own, errStep) || !errors.Is(own, link.ErrLocal) || !errors.Is(own, link.ErrHandshake) {
					t.Errorf("%s, step %d: %v", side, steps+1, own)
				}
				if _, live := failing.counts(); live != 0 {
					t.Errorf("%s, step %d: %d secrets held", side, steps+1, live)
				}
			}
			// the envelope: a key at the initiator, an agreement, its KDF and a cipher.
			// KK: four agreements with a KDF each, a key and two ciphers. Split: a KDF
			// and two ciphers. The KEM adds two ciphers and a KDF. That is 4 + 11 + 3 = 18
			// at the initiator and 3 + 11 + 3 = 17 at the responder
			want := map[string]int{"initiator": 18, "responder": 17}[side]
			if f.ek > 0 {
				want += 3
			}
			if steps != want {
				t.Errorf("%s: %d steps, want %d", side, steps, want)
			}
		}
	})
}
