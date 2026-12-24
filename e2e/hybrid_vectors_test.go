package e2e

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/wire"
)

// The hybrid handshake and the first records. The static and ephemeral keys, F
// and the mailbox are those of the c25519 vector in vectors_test.go; the KEM seed
// 81..c0, its key ek and m = c1..e0 with its ct and K are those of
// noise/testdata/hybrid.json. T is the transcript of vectors_test.go.
//
//	card     = 02 | 02 | 01 | 26 | mailbox | Q | S
//	P        = T(e2e/kkhfs, 02, card_I, card_R)
//	m1, m2   = KKhfs under the prologue P with 110 zero bytes of payload, h and ck
//	           per token as in noise/hybrid_vectors_test.go; SID = h
//	fk       = Agree(ss) under Hash(T(e2e/part/key, 02, card_I, card_R))
//	part i   = kind | m[0:32] | u8(i) | m[32+342i : 32+342(i+1)]
//	tag      = DeriveKey(fk, e2e/part/tag, Hash(T(e2e/part, part)))[:16], in kk2
//	           Hash(T(e2e/part, E_I, part))
//
// The values come from the Python implementation behind both files (FIPS 203
// written from the standard, X25519 and ChaCha20-Poly1305 of the cryptography
// package), which first reproduced the classical c25519 vector.
const (
	hybridCardHashI = "501481f02ad6913640c77cfc2b81ef86a2cf8ae0d2bc426bdd4be6e8009f26e6"
	hybridCardHashR = "a6b0f2b5efdc0ef7cf34ec6ec4b89146baa4d269f283cffad193351c12fdd352"
	hybridP         = "6e7e95a4a07604529e6475e0951e1786a431fd4ff60f1520a6d465917077aedf"
	hybridFK        = "6fbd10a867b8eaf4ac2d60a1236b2b8017c970c0deaa6cd8bd0e21c3a7bab51d"
	hybridK         = "490d409cef6b825f9f09ea373335e88a690309e96bd50d611b0f821214c5aa63"
	hybridM1        = "1044fc972215404ed8be4dceeb06f5ad072d73fcb01db109b81ced446582f310"
	hybridM2        = "ec7db4958423438846c013b43f582c6cf237c05afc088283ae4aed18e407a88e"
	hybridSID       = "6aab938c1a55d3b017d9d211b8d606e6f463d11ab961c671355c00fc8490634a"
	hybridI2R       = "11a81d5d2f906234b483dd07ee4186b8da6c97a0742fb30a745419d8534f4c74"
	hybridR2I       = "a322f29edd5bf4ef77e7dbb556ae4d85a02767bf2d2f4476b13e2db4fd4f20a0"

	hybridHelloI  = "0667dd39d21287607c03466ff0c49f2e80a36c16b616b0fbab291a1b07e25949"
	hybridHelloR  = "53b228504aca2f4260b943141fa4453ba24a54800601b01e4a4e7b102cd5252f"
	hybridHelloI5 = "da02523b7c2a75122af089d2dc714c2dc3c85137aaf6ec947fc797071c72b4b6"
	hybridDummyI  = "3f431fdfd9db8e335e3c90434955832db240510148148e1bc22d0b80566e536b"
)

var (
	// ck after es, ss, ee, ekem1 and se
	hybridCK = []string{
		"580cdf9453cbba259ffce452fcc73bb108ec62be22a750ca32c78386089787a8",
		"419d628d345081bb578cc9e3ab5ea6fa456222a88906cf4c58cf591ae7add472",
		"dcffcf4bc9f816165d3423d2398c3cdf9bdfc71df5bc4cff349906c7acf8203d",
		"889e5cf062a18a8c41670d2da49ff6aecd4a90ed609161bb7b3bef963a98b149",
		"cca484eacdce9f202fae0c02018b10721fac2b8405c5f99ea660378f8f4f7569",
	}
	// the hash of each record and its tag
	hybridKK1 = [partCount][2]string{
		{"9f3d3a003491b13ca9436f82116072d2f958ea4476f502c7b64a520c8da8c8a4", "a6fb71139884e32d2c8224b63701e64d"},
		{"af3bf872c8d88a7e592e1adf343416afce365f78a9ad8236585c58cf1493d20d", "361d1dbf53c7357889aceff810dc8dab"},
		{"6afbe0d32ffad959ef3c840026cd908a8f8aeab2d4aea3055c9cf212918162d7", "7fdebf2284510d2ef41e22a9aef8b155"},
		{"c0d1baac72d2f7bbb270a91f38f8394003afa233813d73867b23f93e661a517b", "e6e21aa5b7d2888448315a65dc9ba737"},
		{"f94ed6ac80a77ccf06dceb0bf47a2f5fa97ac5c5e5aa877613f93d2d84fccfce", "bf81ae980a4fa46220ef1eb17cae03ac"},
	}
	hybridKK2 = [partCount][2]string{
		{"da1a46b922fae3e767ffec430a5c05df32cb134cb1acd19b98f2e469cd66ebd6", "3735237a1c2b3a81a8ca4d70390eacde"},
		{"bf37a9dc3dc0d3dac2655cd863b7fcef512708a64b3cc914132c071df2f3ff1b", "6c038095537c0544f1e73dd28720072f"},
		{"3fd9a27ade03c71c410772572c216ba6d5b7d7b40ea5e68366f63e04fbcb222f", "c23f7441ac1dcdd282d1a19d0ca121f1"},
		{"60e9f8bc126f53f27b2e2d80bd71f032315a57cfd7c928858625894c737e356d", "0208f5e56cc24f8fdc0685d09837ac82"},
		{"10f3789afa2c0a705daeb5eb852f43312fee7c4b10940fc835184873d6dc0e2b", "d8c8e120855b0bb3593d201dd593f7b7"},
	}
)

type kemVector struct{ Seed, EK, CT, K string }

func loadKEM(t testing.TB) kemVector {
	t.Helper()
	raw, err := os.ReadFile("../noise/testdata/hybrid.json")
	if err != nil {
		t.Fatal(err)
	}
	var v kemVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

type fixedKEM struct {
	jcrypto.CryptoProvider
	t testing.TB
	v kemVector
}

func (f *fixedKEM) GenerateKEM() (*secmem.Buffer, []byte, error) {
	seed, err := secmem.NewFrom(unhexT(f.t, f.v.Seed))
	return seed, unhexT(f.t, f.v.EK), err
}

func (f *fixedKEM) Encapsulate([]byte) (*secmem.Buffer, []byte, error) {
	k, err := secmem.NewFrom(unhexT(f.t, f.v.K))
	return k, unhexT(f.t, f.v.CT), err
}

func hybridSession(t *testing.T, kem kemVector, initiator bool) vectorSide {
	t.Helper()
	v := e2eVectors[slices.IndexFunc(e2eVectors, func(v e2eVector) bool { return v.suite == jcrypto.SuiteC25519 })]
	p := &fixedKEM{CryptoProvider: hybrid(t), t: t, v: kem}
	return vectorSessionWith(t, p, v, noise.KEMMLKEM1024, initiator)
}

func TestHybridVectors(t *testing.T) {
	p, kem := hybrid(t), loadKEM(t)
	if _, err := wire.PublicKeySize(p); err != nil {
		t.Fatal(err)
	}
	if kem.K != hybridK {
		t.Fatal("another K in the fixture")
	}
	ini, resp := hybridSession(t, kem, true), hybridSession(t, kem, false)
	cardI, cardR := ini.id.Card(), resp.id.Card()
	if raw := cardI.Bytes(); len(raw) != 90 || !slices.Equal(raw[:4], []byte{2, 2, 1, 38}) || len(cardI.String()) != 127 {
		t.Fatalf("card_I %x", raw)
	}
	hI, _ := CardHash(p, cardI)
	hR, _ := CardHash(p, cardR)
	checkHex(t, "card_hash_I", hI, hybridCardHashI)
	checkHex(t, "card_hash_R", hR, hybridCardHashR)

	recs := func(s *Session, want [partCount][2]string) ([][]byte, []byte) {
		out := message(t, s)
		msg := slices.Clone(out[0][1 : 1+partE])
		for i, rec := range out {
			checkHex(t, "a record", p.Hash(rec), want[i][0])
			checkHex(t, "a tag", rec[RecordSize-partTagSize:], want[i][1])
			msg = append(msg, rec[partHeader:RecordSize-partTagSize]...)
		}
		return out, msg
	}
	kk1, m1 := recs(ini.s, hybridKK1)
	checkHex(t, "Hash(m1)", p.Hash(m1), hybridM1)
	deliver(t, resp.s, kk1)
	kk2, m2 := recs(resp.s, hybridKK2)
	checkHex(t, "Hash(m2)", p.Hash(m2), hybridM2)
	deliver(t, ini.s, kk2)

	for _, side := range []vectorSide{ini, resp} {
		role := side.s.Role()
		checkHex(t, "Hash(P)", p.Hash(side.s.hybridPrologue), hybridP)
		checkHex(t, "SID", side.s.sid, hybridSID)
		for i, k := range append([]string{hybridFK, hybridI2R, hybridR2I}, hybridCK...) {
			if !side.tp.keys[k] {
				t.Errorf("%v: secret %d never derived", role, i)
			}
		}
		if role == RoleInitiator && !side.tp.keys[hybridK] {
			t.Error("the initiator decapsulated another K")
		}
	}

	hello := mustSeal(t, ini.s, "hello")
	checkHex(t, "Hash(data i2r n=0)", p.Hash(hello), hybridHelloI)
	mustReceive(t, resp.s, hello, EventMessage)
	reply := mustSeal(t, resp.s, "hello")
	checkHex(t, "Hash(data r2i n=0)", p.Hash(reply), hybridHelloR)
	mustReceive(t, ini.s, reply, EventMessage)
	for range 5 {
		hello = mustSeal(t, ini.s, "hello")
	}
	checkHex(t, "Hash(data i2r n=5)", p.Hash(hello), hybridHelloI5)

	again, other := hybridSession(t, kem, true), hybridSession(t, kem, false)
	deliver(t, other.s, message(t, again.s))
	deliver(t, again.s, message(t, other.s))
	checkHex(t, "Hash(dummy i2r n=0)", p.Hash(sealDummy(t, again.s)), hybridDummyI)
}
