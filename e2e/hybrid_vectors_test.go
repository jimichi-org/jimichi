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
//	P        = T(e2e/kkhfs, 03, card_I, card_R)
//	m1, m2   = KKhfs under the prologue P with 110 zero bytes of payload, h and ck
//	           per token as in noise/hybrid_vectors_test.go; SID = h
//	fk       = Agree(ss) under Hash(T(e2e/part/key, 03, card_I, card_R))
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
	hybridP         = "d552da07917d200fe404cb32b5f7d3fff66003f514765a45bbb9d33eedde1c4a"
	hybridFK        = "759fc08e91ca954a9731f91b988612c39ecd7559f0d338f7f85ab6b7e4f56c29"
	hybridK         = "490d409cef6b825f9f09ea373335e88a690309e96bd50d611b0f821214c5aa63"
	hybridM1        = "a25a9d4afffc3d37b55f34a597041561c837f56aa7786b947ae64c8627c6df78"
	hybridM2        = "751404a9289b95a4ee46e7df96ac801cdcdd967385cb7e1c3385ad032973f149"
	hybridSID       = "b754767570d147870207db5328575a77532d17b93196f2f8229e9f0a269e0a95"
	hybridI2R       = "11a81d5d2f906234b483dd07ee4186b8da6c97a0742fb30a745419d8534f4c74"
	hybridR2I       = "a322f29edd5bf4ef77e7dbb556ae4d85a02767bf2d2f4476b13e2db4fd4f20a0"

	hybridHelloI  = "5b8e4e2295902f9a3a61ba0e289dceb76be76b249da7a230c559e0583f9875bf"
	hybridHelloR  = "636212644717e9d2fc756199105472842afb95492360935dab57309f77d13a7a"
	hybridHelloI5 = "737233afc441c32b3f11ffe1cb3f959e7844d60046a62fb29dd27e44496a0ed8"
	hybridDummyI  = "7cced808b042eab8876e48c6f8ab2cf62e0c1d67e78528c52cfa9dc8020c9872"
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
		{"f7844482ebeda81cdbedc0c455c513af9adb5475694285c0cc2cf86051501d6f", "c164cf489ca36a3d11df1b248f29002d"},
		{"6c4f625e2417e9749892b9b9fa2c70758367e5c82abc65b96809b5634fbf1a2b", "4bdc3325e77a9d8c304db4ebce772598"},
		{"6467ed7acd315ae1fd7038d3bf886f8081a16f307a762d905078d9e5fda63fc0", "45f7b79809f36ee95b797686eaeefe42"},
		{"c602c5c8c5934335fa2b656cb9624bef79d0e6a4a1c0db9777c51a3db0978022", "dbc81e0b0e5359f8fc6faf1616388eb6"},
		{"20429091d3f2be64d1883e2c4fb719350350d1c1201f16695b34eb18779e6fe8", "56884e537ee7d906d73e8e21b6aa6b82"},
	}
	hybridKK2 = [partCount][2]string{
		{"ba0255106b6b0bf06a8f9b1f4d6b9ea89c86e2df622b6cfcdd742016708b09ec", "098bb4b760283e5b7ed99e0caf114060"},
		{"d5be277208badb76115d2fe1998fce194d1acf84ee02c2284e016bff4d8a0c2c", "b2bb9f82d2aed8e150f282a24728ac1d"},
		{"ebc9cf08b979059aea6d7c9153e521b3862f159df8682d1aeb2d17223e39a909", "4c2103aece0aa420d95c8a1c93237b5e"},
		{"b48980e7c8c700108b93c68021516e072f15542e31cf39d25cc7140ee1123025", "676aea3ceffa6317b41dc78d316d5b5d"},
		{"744b7cdb25187f76639bb05d0de3bee3a24f7c9eeb73dc32496ef9805a993a7a", "57b5a502b032b544034275560af4b751"},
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
		checkHex(t, "SID of the sending tree", side.s.send.sid, hybridSID)
		checkHex(t, "SID of the receiving tree", side.s.recv.sid, hybridSID)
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
