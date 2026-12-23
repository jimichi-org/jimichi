package link

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/wire"
)

// the fixed keys of the production vectors of noise, public halves included
type fixedKeys struct{ Suite, Pattern, SI, SPubI, SR, SPubR, EI, EPubI, ER, EPubR string }

func readKeys(t *testing.T, kind jcrypto.Suite) fixedKeys {
	t.Helper()
	raw, err := os.ReadFile("../noise/testdata/production.json")
	if err != nil {
		t.Fatal(err)
	}
	var all []fixedKeys
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	for _, k := range all {
		if k.Suite == kind.String() && k.Pattern == "KK" {
			return k
		}
	}
	t.Fatalf("no fixed keys for %s", kind)
	return fixedKeys{}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixedSecret(t *testing.T, s string) *secmem.Buffer {
	t.Helper()
	b, err := secmem.NewFrom(unhex(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type fixedProvider struct {
	jcrypto.CryptoProvider
	t         *testing.T
	priv, pub string
}

func (p *fixedProvider) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	return fixedSecret(p.t, p.priv), unhex(p.t, p.pub), nil
}

type written struct {
	net.Conn
	mu  sync.Mutex
	out [][]byte
}

func (w *written) Write(b []byte) (int, error) {
	w.mu.Lock()
	w.out = append(w.out, bytes.Clone(b))
	w.mu.Unlock()
	return w.Conn.Write(b)
}

// taken from the link before it had a hybrid mode: with the KEM off both
// flights and the first frame each way stay as they were, byte for byte
func TestClassicalLinkGolden(t *testing.T) {
	// the opening bytes of the suite's hash: hello, answer, first frame of the
	// initiator, first frame of the responder
	want := map[string][4]string{
		"c25519/nn": {"b0cda0ee0ea1a572dff3908657f68ee3", "4d216a558927dc95ab1c0068684fc48e", "057168e19e87079bce7fe8ad261df66f", "febaf79f56fa647f972af0baef0d5ba0"},
		"c25519/nk": {"bc5a49225e0e999966288c5a4f4bf12e", "24eea9edb0338de0703dbaf097020928", "f7c5ef9b1e68ca5fe0babf12bfdf1298", "8f9755ce0c6b5eec843eac619118077a"},
		"c25519/kk": {"dd3242939a8c3a69154a0920fddf3c77", "d7bf35ec856e676165aa77a8911f37f7", "9c53779eface705b24f8ad14d9d0b6c2", "34ac0f18c304fd78342f2502601b30f9"},
		"gost/nn":   {"ba8a5b01ff3448fe6b4aef41d112f943", "ea29bbb5f94365fc67eedb130a29e40b", "e5ee5cedd6dd6f51cf7191802c97e592", "52ee773761cb7e0ed3071cd18b83921a"},
		"gost/nk":   {"b1b69dd0a49e1bf44b28778d2b894a5b", "efb2ee46e25e59644c6bae05afaa17be", "6df9874fec8392924923c921b0de4d12", "478cd53912f203e9a89aefd9c42361e8"},
		"gost/kk":   {"c272a8f3e5a52c0a50d7cedfe3e69b60", "4ef1cca0655957aa022bf706ba6e1561", "01b5eb62e845b7b3054e72a662cda367", "7a5736d362b2b014b334d2c1d5bbd7e4"},
	}
	for _, kind := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		for mode, name := range []string{"nn", "nk", "kk"} {
			t.Run(kind.String()+"/"+name, func(t *testing.T) {
				base, err := suite.New(kind)
				if err != nil {
					t.Fatal(err)
				}
				k := readKeys(t, kind)
				static := func(priv, pub string, id byte, addr string) Local {
					b := fixedSecret(t, priv)
					t.Cleanup(b.Release)
					return Local{StaticPriv: b, StaticPub: unhex(t, pub), Addr: addr, Identity: bytes.Repeat([]byte{id}, len(pub)/2)}
				}
				i, r := static(k.SI, k.SPubI, 0x11, "relay-1:9000"), static(k.SR, k.SPubR, 0x22, "relay-2:9000")
				a, b := net.Pipe()
				_ = a.SetDeadline(time.Now().Add(5 * time.Second))
				_ = b.SetDeadline(time.Now().Add(5 * time.Second))
				wa, wb := &written{Conn: a}, &written{Conn: b}
				accepted := make(chan *Conn, 1)
				go func() {
					c, err := AcceptWithConfig(wb, &fixedProvider{base, t, k.ER, k.EPubR}, AcceptConfig{Local: r, AllowAnonymous: true, KEM: KEMNone,
						Peers: func(string) (Peer, bool) { return Peer{LinkPub: i.StaticPub, Identity: i.Identity}, true }})
					if err != nil {
						t.Error(err)
						_ = b.Close()
					}
					accepted <- c
				}()
				p := &fixedProvider{base, t, k.EI, k.EPubI}
				var c *Conn
				switch mode {
				case modeAnonymous:
					c, err = DialWithConfig(wa, p, DialConfig{Anonymous: true, KEM: KEMNone})
				case modeClient:
					c, err = DialWithConfig(wa, p, DialConfig{Peer: Peer{LinkPub: r.StaticPub, Identity: r.Identity}, KEM: KEMNone})
				default:
					c, err = DialWithConfig(wa, p, DialConfig{Local: &i, Peer: Peer{LinkPub: r.StaticPub, Identity: r.Identity}, KEM: KEMNone})
				}
				if err != nil {
					t.Fatal(err)
				}
				s := <-accepted
				if s == nil {
					t.FailNow()
				}
				cell, _ := wire.NewCell(wire.Header{Kind: wire.KindData, Circuit: 7, Counter: 9}, make([]byte, wire.BodySize))
				for _, dir := range [][2]*Conn{{c, s}, {s, c}} {
					go func() { _ = dir[0].WriteCell(cell) }()
					var got wire.Cell
					if err := dir[1].ReadCell(&got); err != nil {
						t.Fatal(err)
					}
				}
				_ = c.Close()
				_ = s.Close()
				var got [4]string
				for at, msg := range [][]byte{wa.out[0], wb.out[0], wa.out[1], wb.out[1]} {
					if len(msg) != 528 {
						t.Fatalf("message %d has %d bytes, want 528", at, len(msg))
					}
					got[at] = hex.EncodeToString(base.Hash(msg)[:16])
				}
				if got != want[kind.String()+"/"+name] {
					t.Errorf("%q: {%q, %q, %q, %q},", kind.String()+"/"+name, got[0], got[1], got[2], got[3])
				}
			})
		}
	}
}
