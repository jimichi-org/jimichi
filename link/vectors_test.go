package link

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/wire"
)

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

type linkVector struct {
	Suite, Mode, KEM, Name         string
	SI, StaticI, SR, StaticR       string
	EI, EphemeralI, ER, EphemeralR string
	Prologue, First, Second, H     string
	I2R, R2I                       string
	FramesI, FramesR               []string
}

// both flights and the first two frames each way, byte for byte, in every mode
// of every link. The classical messages are those the link sent before it had a
// hybrid mode
func TestLinkKnownAnswer(t *testing.T) {
	raw, err := os.ReadFile("testdata/link.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Links []linkVector }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Links) != 9 {
		t.Fatalf("%d links, want 9", len(file.Links))
	}
	raw, err = os.ReadFile("../noise/testdata/hybrid.json")
	if err != nil {
		t.Fatal(err)
	}
	var kem struct{ Seed, EK, CT, K string }
	if err := json.Unmarshal(raw, &kem); err != nil {
		t.Fatal(err)
	}
	for _, v := range file.Links {
		t.Run(v.Suite+"/"+v.Mode+"/"+v.KEM, func(t *testing.T) {
			kind, err := suite.Parse(v.Suite)
			if err != nil {
				t.Fatal(err)
			}
			choice, err := ParseKEM(v.KEM)
			if err != nil {
				t.Fatal(err)
			}
			base := providerOf(t, kind)
			mode := byte(slices.Index([]string{"nn", "nk", "kk"}, v.Mode))
			side := func(priv, pub, eph, ephPub string, id byte, addr string) (Local, jcrypto.CryptoProvider) {
				b := fixedSecret(t, priv)
				t.Cleanup(b.Release)
				var p jcrypto.CryptoProvider = &fixedProvider{base, t, eph, ephPub}
				if choice == KEMMLKEM1024 {
					p = &hybridFixture{base, t, eph, kem.Seed, kem.EK, kem.K, kem.CT}
				}
				return Local{StaticPriv: b, StaticPub: unhex(t, pub), Addr: addr, Identity: bytes.Repeat([]byte{id}, len(pub)/2)}, p
			}
			i, pi := side(v.SI, v.StaticI, v.EI, v.EphemeralI, 0x11, "relay-1:9000")
			r, pr := side(v.SR, v.StaticR, v.ER, v.EphemeralR, 0x22, "")

			header := unhex(t, v.First)[:3]
			header = unhex(t, v.First)[:3+int(header[2])]
			f, err := formatOf(base, choice)
			if err != nil {
				t.Fatal(err)
			}
			var idI, idR []byte
			if mode == modePeer {
				idI = i.Identity
			}
			if mode != modeAnonymous {
				idR = r.Identity
			}
			if got := hex.EncodeToString(handshakePrologue(base, mode, header, idI, idR)); got != v.Prologue {
				t.Fatalf("prologue %s, want %s", got, v.Prologue)
			}
			ini, err := newHandshake(pi, f, mode, true, i, Peer{LinkPub: r.StaticPub, Identity: idR}, header)
			if err != nil {
				t.Fatal(err)
			}
			defer ini.Close()
			first, err := ini.WriteMessage(make([]byte, f.firstPayload(mode, len(header))))
			if err != nil || hex.EncodeToString(append(header, first...)) != v.First {
				t.Fatalf("another first message, %v", err)
			}
			if _, err := ini.ReadMessage(unhex(t, v.Second)); err != nil {
				t.Fatal(err)
			}
			i2r, r2i, h, err := ini.Split()
			if err != nil {
				t.Fatal(err)
			}
			defer i2r.Release()
			defer r2i.Release()
			if hex.EncodeToString(h) != v.H || hex.EncodeToString(i2r.Bytes()) != v.I2R || hex.EncodeToString(r2i.Bytes()) != v.R2I {
				t.Fatal("h or the Split keys differ from the known answer")
			}

			a, b := net.Pipe()
			_ = a.SetDeadline(time.Now().Add(5 * time.Second))
			_ = b.SetDeadline(time.Now().Add(5 * time.Second))
			wa, wb := &written{Conn: a}, &written{Conn: b}
			accepted := make(chan *Conn, 1)
			go func() {
				c, err := AcceptWithConfig(wb, pr, AcceptConfig{Local: r, AllowAnonymous: true, KEM: choice,
					Peers: func(addr string) (Peer, bool) {
						return Peer{LinkPub: i.StaticPub, Identity: i.Identity}, addr == i.Addr
					}})
				if err != nil {
					t.Error(err)
					_ = b.Close()
				}
				accepted <- c
			}()
			cfg := DialConfig{Anonymous: true, KEM: choice}
			if mode != modeAnonymous {
				cfg = DialConfig{Peer: Peer{LinkPub: r.StaticPub, Identity: r.Identity}, KEM: choice}
			}
			if mode == modePeer {
				cfg.Local = &i
			}
			c, err := DialWithConfig(wa, pi, cfg)
			if err != nil {
				t.Fatal(err)
			}
			s := <-accepted
			if s == nil {
				t.FailNow()
			}
			defer c.Close()
			defer s.Close()
			cell, _ := wire.NewCell(wire.Header{Kind: wire.KindData, Circuit: 7, Counter: 9}, make([]byte, wire.BodySize))
			for _, dir := range [][2]*Conn{{c, s}, {s, c}} {
				sent := make(chan error, 1)
				go func() {
					// the last cell lets the reader past the padding
					sent <- errors.Join(dir[0].WriteCell(cell), dir[0].WriteCell(wire.NewPadding()), dir[0].WriteCell(cell))
				}()
				for range 2 {
					var got wire.Cell
					if err := dir[1].ReadCell(&got); err != nil {
						t.Fatal(err)
					}
				}
				if err := <-sent; err != nil {
					t.Fatal(err)
				}
			}
			for _, side := range []struct {
				name string
				out  [][]byte
				want []string
			}{{"initiator", wa.out, append([]string{v.First}, v.FramesI...)}, {"responder", wb.out, append([]string{v.Second}, v.FramesR...)}} {
				for at, want := range side.want {
					if hex.EncodeToString(side.out[at]) != want {
						t.Errorf("write %d of the %s differs from the known answer", at, side.name)
					}
				}
			}
		})
	}
}
