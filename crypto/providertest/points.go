package providertest

import (
	"encoding/hex"
	"errors"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

type BadPoint struct {
	Name string
	Raw  []byte
}

// BadPoints are public keys of the right length that every agreement of the
// suite must refuse. X25519: every encoding of a point of small order, under
// which any private key gives zeroes: the seven values below 2^255, each also
// with the top bit set. GOST paramSetA: the 4-torsion, points off the curve and
// a point of the curve, x = 6, written with x + p
func BadPoints(s jcrypto.Suite) []BadPoint {
	list := map[jcrypto.Suite][][2]string{
		jcrypto.SuiteC25519: {
			{"u = 0", "0000000000000000000000000000000000000000000000000000000000000000"},
			{"u = 1", "0100000000000000000000000000000000000000000000000000000000000000"},
			{"order 8", "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"},
			{"order 8, the other", "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"},
			{"u = p-1", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
			{"u = p", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
			{"u = p+1", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
			{"u = 0, top bit set", "0000000000000000000000000000000000000000000000000000000000000080"},
			{"u = 1, top bit set", "0100000000000000000000000000000000000000000000000000000000000080"},
			{"order 8, top bit set", "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880"},
			{"order 8, the other, top bit set", "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7"},
			{"u = p-1, top bit set", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
			{"u = p, top bit set", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
			{"u = p+1, top bit set", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
		},
		jcrypto.SuiteGOST: {
			{"order 2", smallOrderKeys[jcrypto.SuiteGOST][0]},
			{"order 4", smallOrderKeys[jcrypto.SuiteGOST][1]},
			{"order 4, mirrored", smallOrderKeys[jcrypto.SuiteGOST][2]},
			{"zeroes", hex.EncodeToString(make([]byte, 64))},
			{"off the curve", "010ad8811b8280e56a2c9b37b7170a3de04039df9151482097e3cc0669ecb7a0" +
				"623f29508cc68b124c3d15a4e2a26e3e71dc391fb2c62d558071878e6814f9a3"},
			{"x not below p", "9dfdffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" +
				"62510d2db962d2e85b02375ebb59388860869bbb1a74706e89c5620cc03242c5"},
		},
	}[s]
	out := make([]BadPoint, len(list))
	for i, p := range list {
		raw, err := hex.DecodeString(p[1])
		if err != nil {
			panic(err)
		}
		out[i] = BadPoint{p[0], raw}
	}
	return out
}

func testBadPoints(t *testing.T, p jcrypto.CryptoProvider) {
	points := BadPoints(p.Suite())
	if len(points) == 0 {
		t.Fatalf("no bad points listed for suite %v", p.Suite())
	}
	priv, _ := mustEphemeral(t, p)
	defer priv.Release()
	for _, pt := range points {
		if out, err := p.Agree(priv, pt.Raw, mustContext(t, p, "test", pt.Raw)); !errors.Is(err, jcrypto.ErrBadPublicKey) {
			drop(out)
			t.Errorf("Agree with %s: %v, want ErrBadPublicKey", pt.Name, err)
		}
		if out, err := p.NoiseDH(priv, pt.Raw); !errors.Is(err, jcrypto.ErrBadPublicKey) {
			drop(out)
			t.Errorf("NoiseDH with %s: %v, want ErrBadPublicKey", pt.Name, err)
		}
	}
}
