package wire_test

import (
	"bytes"
	"errors"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/wire"
)

// takes a bad point for a key and any agreement with it for zeroes, on the side
// that sends it and on one that does not check
type badPointProvider struct {
	jcrypto.CryptoProvider
	bad    []byte
	sender bool
}

func (p *badPointProvider) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	priv, _, err := p.CryptoProvider.GenerateEphemeral()
	return priv, bytes.Clone(p.bad), err
}

func (p *badPointProvider) Agree(priv *secmem.Buffer, pub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	if p.sender || bytes.Equal(pub, p.bad) {
		return secmem.New(32)
	}
	return p.CryptoProvider.Agree(priv, pub, ctx)
}

func TestSetupRefusesABadPoint(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p, err := suite.New(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := wire.PublicKeySize(p); err != nil {
			t.Fatal(err)
		}
		privs, pubs := staticKeys(t, p, hops)
		for _, pt := range providertest.BadPoints(s) {
			t.Run(s.String()+"/"+pt.Name, func(t *testing.T) {
				built, err := wire.BuildSetup(&badPointProvider{CryptoProvider: p, bad: pt.Raw, sender: true}, chainTo(pubs))
				if err != nil {
					t.Fatal(err)
				}
				for _, k := range built.CellKeys {
					defer k.Release()
				}
				layer, err := wire.OpenSetup(&badPointProvider{CryptoProvider: p, bad: pt.Raw}, privs[0], pubs[0], nil, built.Cell)
				if err != nil {
					t.Fatalf("the cell of this test fails without the check as well: %v", err)
				}
				layer.CellKey.Release()
				if _, err := wire.OpenSetup(p, privs[0], pubs[0], nil, built.Cell); !errors.Is(err, jcrypto.ErrBadPublicKey) {
					t.Errorf("as the key of a client: %v, want ErrBadPublicKey", err)
				}
				if _, err := wire.BuildSetup(p, chainTo([][]byte{pubs[0], pt.Raw, pubs[2]})); !errors.Is(err, jcrypto.ErrBadPublicKey) {
					t.Errorf("as an onion key: %v, want ErrBadPublicKey", err)
				}
			})
		}
	}
}
