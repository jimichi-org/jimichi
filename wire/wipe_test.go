package wire

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"unsafe"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/crypto/gost"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// keeps every plaintext handed to Seal, every plaintext Open returns and the
// length of each ciphertext Open is given
type kept struct {
	jcrypto.CryptoProvider
	mu     sync.Mutex
	sealed [][]byte
	opened [][]byte
	ctLen  []int
}

type keptAEAD struct {
	jcrypto.AEAD
	k *kept
}

func (k *kept) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	a, err := k.CryptoProvider.NewAEAD(key)
	if err != nil {
		return nil, err
	}
	return &keptAEAD{AEAD: a, k: k}, nil
}

func (a *keptAEAD) Seal(dst, nonce, pt, ad []byte) []byte {
	a.k.mu.Lock()
	a.k.sealed = append(a.k.sealed, pt)
	a.k.mu.Unlock()
	return a.AEAD.Seal(dst, nonce, pt, ad)
}

func (a *keptAEAD) Open(dst, nonce, ct, ad []byte) ([]byte, error) {
	out, err := a.AEAD.Open(dst, nonce, ct, ad)
	a.k.mu.Lock()
	a.k.opened = append(a.k.opened, out)
	a.k.ctLen = append(a.k.ctLen, len(ct))
	a.k.mu.Unlock()
	return out, err
}

type chainOf struct {
	circuit *Circuit
	hops    []*Hop
	client  *kept
	exit    *kept
}

// three hops made under the policy in force, the exit's AEAD apart from the
// client's so each side's plaintexts can be told apart
func newChain(t *testing.T, p jcrypto.CryptoProvider) *chainOf {
	t.Helper()
	const n = 3
	links := []uint64{100, 101, 102}
	keys := make([]*secmem.Buffer, n)
	offsets := make([]Offsets, n)
	ch := &chainOf{hops: make([]*Hop, n), client: &kept{CryptoProvider: p}, exit: &kept{CryptoProvider: p}}
	for i := range keys {
		k, err := secmem.New(p.KeySize())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Release)
		for j := range k.Bytes() {
			k.Bytes()[j] = byte(i*31 + j)
		}
		keys[i] = k
		offsets[i] = Offsets{uint64(i + 1), uint64(i + 7)}
		hp := p
		if i == n-1 {
			hp = ch.exit
		}
		if ch.hops[i], err = NewHop(hp, k, offsets[i], i); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ch.hops[i].Close)
	}
	c, err := NewCircuit(ch.client, keys, offsets, links)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	ch.circuit = c
	return ch
}

// through the first two hops to the exit's layer
func (ch *chainOf) toExit(t *testing.T, cell *Cell) *Cell {
	t.Helper()
	for i, h := range ch.hops[:2] {
		var err error
		if cell, err = h.Peel(cell); err != nil {
			t.Fatal(err)
		}
		cell.SetCircuit(ch.circuit.links[i+1])
	}
	return cell
}

func withPolicy(t *testing.T, p secmem.Policy) {
	t.Helper()
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	if err := secmem.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
}

func zeroes(b []byte) bool { return bytes.Equal(b, make([]byte, len(b))) }

// a request of 1 + 2 + 16 + 16 + 392 = 427 bytes with F = 0xAA x 16 at [3:19]
func request() []byte {
	r := make([]byte, 427)
	r[0] = 0x01
	for i := 3; i < 19; i++ {
		r[i] = 0xAA
	}
	for i := 35; i < len(r); i++ {
		r[i] = byte(i)
	}
	return r
}

var suites = []func() jcrypto.CryptoProvider{
	func() jcrypto.CryptoProvider { return c25519.New() },
	func() jcrypto.CryptoProvider { return gost.New() },
}

// three hops of overhead 16: BodySize = 512 - 18 = 494, the client's frame
// 494 - 3 x 16 = 446, MaxPayload 446 - 2 = 444. Under zeroing the frame is
// 446 zeroes once Seal returned, a failed padding included; with zeroing off
// it keeps the request
func TestSealClearsTheFrame(t *testing.T) {
	req := request()
	for _, newP := range suites {
		for _, pol := range []secmem.Policy{secmem.Protected, secmem.Baseline} {
			withPolicy(t, pol)
			ch := newChain(t, newP())
			if ch.circuit.MaxPayload() != 444 {
				t.Fatalf("MaxPayload %d, want 444", ch.circuit.MaxPayload())
			}
			if _, err := ch.circuit.Seal(0, req); err != nil {
				t.Fatal(err)
			}
			frame := ch.client.sealed[0]
			if len(frame) != 446 {
				t.Fatalf("the frame is %d bytes, want 446", len(frame))
			}
			if pol.Zero && !zeroes(frame) {
				t.Fatalf("under %v the frame is %x once Seal returned", pol, frame)
			}
			if !pol.Zero && !bytes.Equal(frame[2:2+len(req)], req) {
				t.Fatalf("under %v the frame lost the request", pol)
			}

			orig := randRead
			var tail []byte
			randRead = func(b []byte) error {
				tail = b
				return errors.New("no randomness")
			}
			_, err := ch.circuit.Seal(1, req)
			randRead = orig
			if err == nil {
				t.Fatal("Seal with no padding succeeded")
			}
			// the padding starts after the prefix and the request: 446 - 2 - 427 = 17
			if len(tail) != 17 {
				t.Fatalf("padding of %d bytes, want 17", len(tail))
			}
			whole := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(unsafe.SliceData(tail)), -429)), 446)
			if zeroes(whole) != pol.Zero {
				t.Fatalf("under %v a failed padding left the frame %x", pol, whole)
			}
		}
	}
}

// the exit opens layerLen(2) = 494 - 2 x 16 = 462 bytes into 446 = 2 + 427 +
// 17; F lies at [2 + 3 : 2 + 19] = [5:21]. Under zeroing OpenLast leaves 446
// zeroes, with zeroing off F stays
func TestOpenLastClearsTheFrame(t *testing.T) {
	req := request()
	for _, newP := range suites {
		for _, pol := range []secmem.Policy{secmem.Protected, secmem.Baseline} {
			withPolicy(t, pol)
			ch := newChain(t, newP())
			cell, err := ch.circuit.Seal(0, req)
			if err != nil {
				t.Fatal(err)
			}
			payload, cover, err := ch.hops[2].OpenLast(ch.toExit(t, cell))
			if err != nil || cover || !bytes.Equal(payload, req) {
				t.Fatalf("OpenLast: cover %v, %v", cover, err)
			}
			if len(ch.exit.opened) != 1 || ch.exit.ctLen[0] != 462 || len(ch.exit.opened[0]) != 446 {
				t.Fatalf("the exit opened %v bytes into %d", ch.exit.ctLen, len(ch.exit.opened[0]))
			}
			frame := ch.exit.opened[0]
			if pol.Zero && !zeroes(frame) {
				t.Fatalf("under %v the opened frame is %x", pol, frame)
			}
			if !pol.Zero && !bytes.Equal(frame[5:21], bytes.Repeat([]byte{0xAA}, 16)) {
				t.Fatalf("under %v F is gone from the frame: %x", pol, frame[5:21])
			}
		}
	}
}

// a frame no honest client builds, sealed through all three layers
func sealFrame(t *testing.T, c *Circuit, counter uint64, frame []byte) *Cell {
	t.Helper()
	cell, err := NewCell(Header{Kind: KindData, Circuit: c.links[0], Counter: counter}, make([]byte, BodySize))
	if err != nil {
		t.Fatal(err)
	}
	body := frame
	for i := len(c.hops) - 1; i >= 0; i-- {
		value := c.valueAt(i, Forward, counter)
		nonce, err := nonceFor(c.hops[i].NonceSize(), Forward, c.links[i], value)
		if err != nil {
			t.Fatal(err)
		}
		body = c.hops[i].Seal(nil, nonce, body, cell.aad(value, i))
	}
	copy(cell.Body(), body)
	return cell
}

// the exit reads the frame of its own layer, 446 bytes: a length of 444 fits,
// 445 and 492, which the refill of Peel used to cover, do not
func TestOpenLastFramingBound(t *testing.T) {
	for _, newP := range suites {
		ch := newChain(t, newP())
		for i, tc := range []struct {
			n  uint16
			ok bool
		}{{444, true}, {445, false}, {492, false}} {
			frame := make([]byte, 446)
			frame[0], frame[1] = byte(tc.n>>8), byte(tc.n)
			_, _, err := ch.hops[2].OpenLast(ch.toExit(t, sealFrame(t, ch.circuit, uint64(i), frame)))
			if (err == nil) != tc.ok || (!tc.ok && !errors.Is(err, ErrFraming)) {
				t.Fatalf("length %d: %v", tc.n, err)
			}
		}
	}
}

// fails NewAEAD from the given call on
type failingAEAD struct {
	*kept
	from, calls int
}

var errNoCipher = errors.New("no cipher")

func (f *failingAEAD) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	if f.calls++; f.calls >= f.from {
		return nil, errNoCipher
	}
	return f.kept.NewAEAD(key)
}

// a setup of three hops seals the layers from the exit inwards, so the
// plaintexts handed to Seal are those of hops 2, 1 and 0. Each one but the
// exit's starts with 01 and the address of the next relay. Once BuildSetup
// returned, or stopped at the third cipher, they are zeroes, and with zeroing
// off they stay
func TestBuildSetupClearsTheRoute(t *testing.T) {
	for _, newP := range suites {
		for _, pol := range []secmem.Policy{secmem.Protected, secmem.Baseline} {
			withPolicy(t, pol)
			p := newP()
			if _, err := PublicKeySize(p); err != nil {
				t.Fatal(err)
			}
			chain := make([]SetupHop, 3)
			for i := range chain {
				priv, pub, err := p.GenerateEphemeral()
				if err != nil {
					t.Fatal(err)
				}
				priv.Release()
				chain[i] = SetupHop{StaticPub: pub, Link: uint64(i + 1), NextCircuit: uint64(i + 2)}
			}
			chain[0].NextAddr, chain[1].NextAddr = "relay-1:9000", "relay-2:9000"

			for _, from := range []int{4, 3} {
				k := &failingAEAD{kept: &kept{CryptoProvider: p}, from: from}
				res, err := BuildSetup(k, chain)
				if from == 4 {
					if err != nil {
						t.Fatal(err)
					}
					for _, key := range res.CellKeys {
						key.Release()
					}
				} else if !errors.Is(err, errNoCipher) {
					t.Fatalf("BuildSetup = %v", err)
				}
				if len(k.sealed) != from-1 {
					t.Fatalf("%d layers sealed, want %d", len(k.sealed), from-1)
				}
				for i, plain := range k.sealed {
					if zeroes(plain) != pol.Zero {
						t.Fatalf("under %v layer %d of %d holds %x", pol, i, from-1, plain[:setupHdr])
					}
				}
				if !pol.Zero && !bytes.HasPrefix(k.sealed[1], []byte("\x01relay-2:9000\x00")) {
					t.Fatalf("the middle layer starts with %x", k.sealed[1][:setupHdr])
				}
			}
		}
	}
}
