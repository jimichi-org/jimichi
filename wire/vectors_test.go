package wire_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/wire"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalText(s []byte) (err error) {
	*h, err = hex.DecodeString(string(s))
	return err
}

type hexUint uint64

func (h *hexUint) UnmarshalText(s []byte) error {
	v, err := strconv.ParseUint(string(s), 16, 64)
	*h = hexUint(v)
	return err
}

type cellVector struct {
	Number  hexUint
	Payload hexBytes
	Cover   bool
	Cells   []hexBytes
}

type chainVector struct {
	Name, Suite, Seed string
	Hops              []struct {
		Addr                          string
		Link                          hexUint
		OnionPriv, OnionPub, Identity hexBytes
		EphemeralPriv, EphemeralPub   hexBytes
		Context, Secret               hexBytes
		SetupKey, CellKey, ReplayTag  hexBytes
		OffsetForward, OffsetBackward hexUint
	}
	FirstForward      hexUint
	Setup             []hexBytes
	Forward, Backward []cellVector
}

// the streams of testdata/chain.json: SHA-256(seed || u32be(i)) for i = 0, 1, ...
type seededReader struct {
	seed []byte
	n    uint32
	buf  []byte
}

func (r *seededReader) Read(b []byte) (int, error) {
	for len(r.buf) < len(b) {
		sum := sha256.Sum256(binary.BigEndian.AppendUint32(bytes.Clone(r.seed), r.n))
		r.buf = append(r.buf, sum[:]...)
		r.n++
	}
	n := copy(b, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// an agreement of the GOST suite draws a number that never reaches the wire,
// so the streams of the vectors do not hold it
type agreesOffStream struct {
	jcrypto.CryptoProvider
	system io.Reader
}

func (p agreesOffStream) Agree(priv *secmem.Buffer, peerPub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	stream := rand.Reader
	rand.Reader = p.system
	defer func() { rand.Reader = stream }()
	return p.CryptoProvider.Agree(priv, peerPub, ctx)
}

func eachChainVector(t *testing.T, run func(t *testing.T, p jcrypto.CryptoProvider, v chainVector, draw func(what string))) {
	raw, err := os.ReadFile("testdata/chain.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Cases []chainVector }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("no cases")
	}
	orig := rand.Reader
	t.Cleanup(func() { rand.Reader = orig })
	for _, v := range file.Cases {
		t.Run(v.Name, func(t *testing.T) {
			kind, err := suite.Parse(v.Suite)
			if err != nil {
				t.Fatal(err)
			}
			p, err := suite.New(kind)
			if err != nil {
				t.Fatal(err)
			}
			// the size probe draws a key once per suite and must not take a fixed one
			if _, err := wire.PublicKeySize(p); err != nil {
				t.Fatal(err)
			}
			run(t, agreesOffStream{p, orig}, v, func(what string) { rand.Reader = &seededReader{seed: []byte(v.Seed + what)} })
		})
	}
}

func (v chainVector) hops() ([]wire.SetupHop, []uint64) {
	chain, links := make([]wire.SetupHop, len(v.Hops)), make([]uint64, len(v.Hops))
	for i, h := range v.Hops {
		links[i] = uint64(h.Link)
		chain[i] = wire.SetupHop{StaticPub: h.OnionPub, Identity: h.Identity, Link: links[i]}
		if i > 0 {
			chain[i-1].NextAddr, chain[i-1].NextCircuit = h.Addr, links[i]
		}
	}
	return chain, links
}

func (v chainVector) offsets(i int) wire.Offsets {
	return wire.Offsets{uint64(v.Hops[i].OffsetForward), uint64(v.Hops[i].OffsetBackward)}
}

func secretFrom(t *testing.T, b []byte) *secmem.Buffer {
	t.Helper()
	s, err := secmem.NewFrom(bytes.Clone(b))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Release)
	return s
}

func sameCell(t *testing.T, what string, got *wire.Cell, want []byte) {
	t.Helper()
	if !bytes.Equal(got[:], want) {
		at := 0
		for at < len(want) && at < len(got) && got[at] == want[at] {
			at++
		}
		t.Fatalf("%s differs from the known answer at byte %d of %d", what, at, len(want))
	}
}

func asCell(t *testing.T, b []byte) *wire.Cell {
	t.Helper()
	var c wire.Cell
	if copy(c[:], b) != len(c) || len(b) != len(c) {
		t.Fatalf("a cell of %d bytes", len(b))
	}
	return &c
}

func TestSetupKnownAnswer(t *testing.T) {
	eachChainVector(t, func(t *testing.T, p jcrypto.CryptoProvider, v chainVector, draw func(string)) {
		chain, _ := v.hops()
		draw("setup")
		built, err := wire.BuildSetup(p, chain)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range built.CellKeys {
			defer k.Release()
		}
		sameCell(t, "the setup cell of the client", built.Cell, v.Setup[0])

		for i, h := range v.Hops {
			if !bytes.Equal(built.CellKeys[i].Bytes(), h.CellKey) || built.Offsets[i] != v.offsets(i) {
				t.Fatalf("hop %d: the client keeps another key or other offsets", i)
			}
			parts := [][]byte{{wire.Version}, {byte(i)}, binary.BigEndian.AppendUint64(nil, uint64(h.Link)), h.OnionPub, h.EphemeralPub}
			if len(h.Identity) > 0 {
				parts = append(parts, h.Identity)
			}
			ctx, err := jcrypto.NewContext(p, "setup", parts...)
			if err != nil || !bytes.Equal(ctx.Sum(), h.Context) {
				t.Fatalf("hop %d: context %x, %v", i, ctx.Sum(), err)
			}
			secret, err := p.Agree(secretFrom(t, h.EphemeralPriv), h.OnionPub, ctx)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(secret.Release)
			setupKey, err := p.DeriveKey(secret, "setup", ctx, 32)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(setupKey.Release)
			if !bytes.Equal(secret.Bytes(), h.Secret) || !bytes.Equal(setupKey.Bytes(), h.SetupKey) {
				t.Fatalf("hop %d: another secret or setup key", i)
			}

			layer, err := wire.OpenSetup(p, secretFrom(t, h.OnionPriv), h.OnionPub, h.Identity, asCell(t, v.Setup[i]))
			if err != nil {
				t.Fatalf("hop %d: %v", i, err)
			}
			defer layer.CellKey.Release()
			if !bytes.Equal(layer.CellKey.Bytes(), h.CellKey) || !bytes.Equal(layer.Tag[:], h.ReplayTag) || layer.Offsets != v.offsets(i) {
				t.Fatalf("hop %d: the node takes another key, tag or other offsets", i)
			}
			if layer.NextAddr != chain[i].NextAddr || layer.NextCircuit != chain[i].NextCircuit {
				t.Fatalf("hop %d: next %q on %x", i, layer.NextAddr, layer.NextCircuit)
			}
			if i == len(v.Hops)-1 {
				if layer.First != uint64(v.FirstForward) {
					t.Fatalf("first forward counter %x, want %x", layer.First, uint64(v.FirstForward))
				}
				break
			}
			draw("setup forward " + strconv.Itoa(i))
			next, err := wire.ForwardSetup(layer, i)
			if err != nil {
				t.Fatal(err)
			}
			sameCell(t, "the setup cell after hop "+strconv.Itoa(i), next, v.Setup[i+1])
		}
	})
}

func vectorChain(t *testing.T, p jcrypto.CryptoProvider, v chainVector) (*wire.Circuit, []*wire.Hop) {
	t.Helper()
	_, links := v.hops()
	keys, offsets, nodes := make([]*secmem.Buffer, len(links)), make([]wire.Offsets, len(links)), make([]*wire.Hop, len(links))
	for i, h := range v.Hops {
		keys[i], offsets[i] = secretFrom(t, h.CellKey), v.offsets(i)
		hop, err := wire.NewHop(p, keys[i], offsets[i], i)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(hop.Close)
		nodes[i] = hop
	}
	circuit, err := wire.NewCircuit(p, keys, offsets, links)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(circuit.Close)
	return circuit, nodes
}

func TestCellKnownAnswer(t *testing.T) {
	eachChainVector(t, func(t *testing.T, p jcrypto.CryptoProvider, v chainVector, draw func(string)) {
		circuit, nodes := vectorChain(t, p, v)
		_, links := v.hops()
		exit := len(nodes) - 1

		for j, m := range v.Forward {
			name := "forward " + strconv.Itoa(j)
			draw(name)
			var cell *wire.Cell
			var err error
			if m.Cover {
				cell, err = circuit.SealCover(uint64(m.Number))
			} else {
				cell, err = circuit.Seal(uint64(m.Number), m.Payload)
			}
			if err != nil {
				t.Fatal(err)
			}
			sameCell(t, name+" from the client", cell, m.Cells[0])
			for i := range exit {
				draw(name + " peel " + strconv.Itoa(i))
				if cell, err = nodes[i].Peel(cell); err != nil {
					t.Fatalf("%s at hop %d: %v", name, i, err)
				}
				cell.SetCircuit(links[i+1])
				sameCell(t, name+" after hop "+strconv.Itoa(i), cell, m.Cells[i+1])
			}
			payload, cover, err := nodes[exit].OpenLast(cell)
			if err != nil || cover != m.Cover || !bytes.Equal(payload, m.Payload) {
				t.Fatalf("%s at the exit: %x, cover %v, %v", name, payload, cover, err)
			}
		}

		for j, m := range v.Backward {
			name := "backward " + strconv.Itoa(j)
			draw(name)
			var cell *wire.Cell
			var err error
			if m.Cover {
				cell, err = nodes[exit].SealCoverReply(links[exit], uint64(m.Number))
			} else {
				cell, err = nodes[exit].SealReply(links[exit], uint64(m.Number), m.Payload)
			}
			if err != nil {
				t.Fatal(err)
			}
			sameCell(t, name+" from the exit", cell, m.Cells[0])
			for i := exit - 1; i >= 0; i-- {
				draw(name + " wrap " + strconv.Itoa(i))
				if cell, err = nodes[i].Wrap(cell, links[i]); err != nil {
					t.Fatalf("%s at hop %d: %v", name, i, err)
				}
				sameCell(t, name+" after hop "+strconv.Itoa(i), cell, m.Cells[exit-i])
			}
			h, err := cell.Header()
			if err != nil {
				t.Fatal(err)
			}
			payload, cover, err := circuit.OpenExit(cell, wire.Backward)
			if err != nil || cover != m.Cover || !bytes.Equal(payload, m.Payload) || circuit.ReplyNumber(h.Counter) != uint64(m.Number) {
				t.Fatalf("%s at the client: %x, cover %v, number %x, %v", name, payload, cover, circuit.ReplyNumber(h.Counter), err)
			}
		}
	})
}

// a changed byte of the header or of the layer of a hop is refused there; the
// tail behind the layer is filler no key covers, and a hop drops it, so a mark
// put into it reaches no further link
func TestEveryChangedByteOfACell(t *testing.T) {
	eachChainVector(t, func(t *testing.T, p jcrypto.CryptoProvider, v chainVector, draw func(string)) {
		_, nodes := vectorChain(t, p, v)
		exit := len(nodes) - 1
		m := v.Forward[0]
		for i, node := range nodes {
			layer := 18 + wire.BodySize - 16*i
			step := 1
			if testing.Short() {
				step = 7
			}
			for at := 0; at < wire.CellSize; at += step {
				cell := asCell(t, m.Cells[i])
				cell[at] ^= 0x01
				var err error
				if i == exit {
					var payload []byte
					payload, _, err = node.OpenLast(cell)
					if at >= layer && !bytes.Equal(payload, m.Payload) {
						t.Fatalf("hop %d, filler byte %d: another payload, %v", i, at, err)
					}
				} else {
					draw("forward 0 peel " + strconv.Itoa(i))
					cell, err = node.Peel(cell)
					if at >= layer {
						if err != nil {
							t.Fatalf("hop %d, filler byte %d: %v", i, at, err)
						}
						cell.SetCircuit(uint64(v.Hops[i+1].Link))
						sameCell(t, "the cell behind changed filler", cell, m.Cells[i+1])
					}
				}
				want := jcrypto.ErrOpen
				switch {
				case at == 0:
					want = wire.ErrVersion
				case at == 1:
					want = wire.ErrKind
				case at >= layer:
					want = nil
				}
				if !errors.Is(err, want) {
					t.Fatalf("hop %d, byte %d: %v, want %v", i, at, err, want)
				}
			}
		}
	})
}

// as above for a setup layer: only the onion key it was built for opens it, and
// only as it was built
func TestEveryChangedByteOfASetup(t *testing.T) {
	eachChainVector(t, func(t *testing.T, p jcrypto.CryptoProvider, v chainVector, _ func(string)) {
		perHop := len(v.Hops[0].OnionPub) + 16 + 73
		for i, h := range v.Hops {
			priv := secretFrom(t, h.OnionPriv)
			step := 1
			if testing.Short() || p.Suite() == jcrypto.SuiteGOST {
				step = 11
			}
			for at := 0; at < wire.CellSize; at += step {
				cell := asCell(t, v.Setup[i])
				cell[at] ^= 0x01
				layer, err := wire.OpenSetup(p, priv, h.OnionPub, h.Identity, cell)
				if layer != nil {
					layer.CellKey.Release()
				}
				if filler := at >= 18+wire.BodySize-perHop*i; (err == nil) != filler {
					t.Fatalf("hop %d, byte %d: %v", i, at, err)
				}
			}
		}
	})
}
