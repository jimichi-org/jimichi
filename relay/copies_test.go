package relay_test

import (
	"crypto/rand"
	"encoding/hex"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/relay"
	"github.com/jimichi-org/jimichi/wire"
)

// the address of the next relay goes from the memory of the node with the layer
// that named it, one sweep after nothing holds the layer: the opened plaintext
// and the string taken from it were both made under Secret
func TestOpenedLayerLeavesNoAddress(t *testing.T) {
	onEverySuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		providertest.LeavesNoCopy(t, []providertest.CopyCase{{Name: "OnionRing", Prepare: func(t testing.TB, v providertest.Values) func() {
			priv, pub, err := p.GenerateEphemeral()
			if err != nil {
				t.Fatal(err)
			}
			ring, err := relay.NewOnionRing(p, priv, pub, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(ring.Close)
			addr := v.Put(t, "next address", 40, func(dst []byte) {
				raw := make([]byte, len(dst)/2)
				rand.Read(raw)
				hex.Encode(dst, raw)
			})
			setup, err := wire.BuildSetup(p, []wire.SetupHop{{StaticPub: pub, Link: setupLinks.Add(1), NextAddr: string(addr.Bytes()), NextCircuit: 1}})
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range setup.CellKeys {
				k.Release()
			}
			return func() {
				layer, err := ring.Open(p, nil, setup.Cell)
				if err != nil {
					panic(err)
				}
				if len(layer.NextAddr) != 40 {
					panic("the layer names another address")
				}
				layer.CellKey.Release()
			}
		}}})
	})
}
