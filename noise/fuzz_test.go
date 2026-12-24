package noise_test

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/crypto/gost"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/noise"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// one handshake with constant keys, so its two messages are the same in every
// process
type fuzzHandshake struct {
	name          string
	ini, resp     *providertest.Constant
	si, sr        *noise.KeyPair
	pattern       noise.Pattern
	legacy        bool
	first, second []byte
}

const (
	fuzzFirst  = "payload of the initiator"
	fuzzSecond = "payload of the responder"
)

func newFuzzHandshake(p jcrypto.CryptoProvider, name string, pattern noise.Pattern) *fuzzHandshake {
	h := &fuzzHandshake{name: name, pattern: pattern, legacy: strings.HasPrefix(name, "legacy")}
	vectors := ""
	if strings.HasSuffix(name, "hfs") {
		vectors = "testdata/hybrid.json"
	}
	h.ini, h.resp = must(providertest.NewConstant(p, 6, vectors)), must(providertest.NewConstant(p, 7, vectors))
	static := func(seed byte) *noise.KeyPair {
		priv, pub, err := must(providertest.NewConstant(p, seed, "")).GenerateEphemeral()
		if err != nil {
			panic(err)
		}
		return noise.NewKeyPair(p, priv, pub)
	}
	h.si, h.sr = static(8), static(9)
	ini, resp := h.side(h.ini, true), h.side(h.resp, false)
	defer ini.Close()
	defer resp.Close()
	h.first = must(ini.WriteMessage([]byte(fuzzFirst)))
	must(resp.ReadMessage(h.first))
	h.second = must(resp.WriteMessage([]byte(fuzzSecond)))
	return h
}

func (h *fuzzHandshake) side(p jcrypto.CryptoProvider, initiator bool) *noise.HandshakeState {
	own, peer := h.si, h.sr
	if !initiator {
		own, peer = peer, own
	}
	nn, nk := strings.Contains(h.name, "nn"), strings.Contains(h.name, "nk")
	var local *noise.KeyPair
	var remote []byte
	if !nn && !(nk && initiator) {
		local = own
	}
	if !nn && !(nk && !initiator) {
		remote = peer.Public()
	}
	if h.legacy {
		cfg := noise.Config{Provider: p, Pattern: h.pattern, Name: "fuzz", Initiator: initiator, Prologue: [][]byte{[]byte("prologue")}, RemoteStatic: remote}
		if local != nil {
			cfg.Local = local
		}
		return must(noise.New(cfg))
	}
	cfg := noise.NoiseConfig{Provider: p, Pattern: h.pattern, Initiator: initiator, Prologue: []byte("prologue"), RemoteStatic: remote}
	if local != nil {
		cfg.Local = local
	}
	return must(noise.NewNoise(cfg))
}

var fuzzHandshakes = sync.OnceValue(func() []*fuzzHandshake {
	c, g := c25519.New(), gost.New()
	var out []*fuzzHandshake
	for _, p := range []jcrypto.CryptoProvider{c, g} {
		out = append(out,
			newFuzzHandshake(p, "legacy kk", noise.KK),
			newFuzzHandshake(p, "nn", noise.NN),
			newFuzzHandshake(p, "nk", noise.NK),
			newFuzzHandshake(p, "kk", noise.KK))
	}
	return append(out,
		newFuzzHandshake(c, "nn hfs", noise.NNhfs),
		newFuzzHandshake(c, "nk hfs", noise.NKhfs),
		newFuzzHandshake(c, "kk hfs", noise.KKhfs))
})

func fuzzMessage(genuine, raw []byte, cut uint16) []byte {
	out := bytes.Clone(genuine)
	copy(out, raw)
	if len(raw) > len(out) {
		out = append(out, raw[len(out):]...)
	}
	return out[:max(0, len(out)-int(cut))]
}

// a message is taken only as its author wrote it, but for the first of NN,
// which nothing protects. A refused one leaves no key and breaks nothing: the
// genuine message still opens, except in a hybrid initiator, whose KEM key
// serves one attempt
func FuzzReadMessage(f *testing.F) {
	for i, h := range fuzzHandshakes() {
		for _, second := range []bool{false, true} {
			f.Add(uint8(i), second, uint16(0), []byte{})
			f.Add(uint8(i), second, uint16(1), h.first[:40])
		}
	}
	f.Fuzz(func(t *testing.T, which uint8, second bool, cut uint16, raw []byte) {
		all := fuzzHandshakes()
		h := all[int(which)%len(all)]
		hybrid := strings.HasSuffix(h.name, "hfs")
		genuine, want := h.first, fuzzFirst
		provider := h.resp
		if second {
			genuine, want, provider = h.second, fuzzSecond, h.ini
		}
		msg := fuzzMessage(genuine, raw, cut)
		p := providertest.Track(provider)
		hs := h.side(p, second)
		defer func() {
			hs.Close()
			if n := p.Live(); n != 0 {
				t.Errorf("%s: %d keys held after Close", h.name, n)
			}
		}()
		if second {
			if out, err := hs.WriteMessage([]byte(fuzzFirst)); err != nil || !bytes.Equal(out, h.first) {
				t.Fatalf("%s: the initiator writes another message: %v", h.name, err)
			}
		}
		held := p.Live()
		pt, err := hs.ReadMessage(msg)
		same := bytes.Equal(msg, genuine)
		plain := !second && strings.HasPrefix(h.name, "nn")
		if err == nil {
			if !same && !plain || same && string(pt) != want {
				t.Fatalf("%s, second %s: a message nobody wrote gives %q", h.name, strconv.FormatBool(second), pt)
			}
			if plain && !bytes.HasSuffix(msg, pt) {
				t.Fatalf("%s: the payload %x is not the tail of the message", h.name, pt)
			}
			return
		}
		if same || pt != nil {
			t.Fatalf("%s: a genuine message is %v, refused with %v and %x", h.name, same, err, pt)
		}
		if !errors.Is(err, noise.ErrMessage) && !errors.Is(err, noise.ErrMessageTooLarge) {
			t.Fatalf("%s: a bad message fails with %v", h.name, err)
		}
		if second && hybrid {
			if n := p.Live(); n != 0 {
				t.Fatalf("%s: %d keys held after the one attempt", h.name, n)
			}
			if _, err := hs.ReadMessage(genuine); !errors.Is(err, noise.ErrState) {
				t.Fatalf("%s: a second attempt under one KEM key: %v", h.name, err)
			}
			return
		}
		if n := p.Live(); n != held {
			t.Fatalf("%s: %d keys held after a refusal, %d before", h.name, n, held)
		}
		if pt, err := hs.ReadMessage(genuine); err != nil || string(pt) != want {
			t.Fatalf("%s: a refused message broke the handshake: %q, %v", h.name, pt, err)
		}
	})
}
