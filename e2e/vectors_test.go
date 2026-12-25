package e2e

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/wire"
)

// Full KK and the first records, both suites. Inputs: the static keys, e_I and
// e_R below, F_I = c0..cf, F_R = d0..df, mailbox relay-5.jimichi.svc.cluster.
// local:9000, zero handshake payloads, the body "hello" with flags 0.
//
//	T  = "jimichi/v2/<suite>/transcript/<exchange>" || 00 || u8(n) || n times (u16be(len) || part)
//	Q        = Hash(T(mailbox/queue, F))[0:16]
//	card     = 01 | suite | 26 | mailbox | Q | S
//	h0       = Hash(T(noise/e2e/kk, 03, card_I, card_R)); MixHash(S_I), MixHash(S_R)
//	MixHash  h = Hash(T(noise/hash, h, d))
//	kk1      MixHash(01), MixHash(E_I), es and ss under Hash(T(noise/dh, h, 04)) and
//	         (.., 06), ck = MixKey(es, ss), k1 = DeriveKey(ck, noise/key, Hash(T(noise/key, h))),
//	         c1 = AEAD(k1, nonce 0, zeroes, ad h), MixHash(c1); record 01 | E_I | c1
//	kk2      MixHash(02), MixHash(E_R), ee (03) and se (05) mixed into ck in turn,
//	         k2 and c2 as above; record 02 | E_R | c2
//	split    SID = h; i2r, r2i = DeriveKey(ck, noise/split/i2r|r2i, Hash(T(noise/split, h)))
//	tree     node (32, 0) = i2r or r2i; for l = 32..1 under ctx = Hash(T(e2e/tree, SID, d,
//	         u8(l), u32be(first))) bit l-1 of n picks DeriveKey(node, e2e/tree/left|right, ctx),
//	         right adding 2^(l-1) to first
//	mk_n     DeriveKey(leaf n, e2e/step/key, Hash(T(e2e/step, SID, d, u32be(n))))
//	record   03 | u32be(n) | AEAD(mk, nonce 0, flags | u16be(len) | body | zeroes to 371, ad 03 | u32be(n))
//
// How to recompute without this code: c25519 Hash is sha256sum; Agree is
// HMAC(HMAC(key th, Z), label(agree) | 00 | th | 01) with Z = X25519 (for ss the
// Z of RFC 7748, 6.1); MixKey is HMAC(HMAC(key chain, secret), label(mix) | 00 |
// th | 01); DeriveKey is HMAC(secret, label | 00 | th | 01)[:size]; the AEAD is
// XChaCha20-Poly1305: subkey HChaCha20(k, 0^16), then ChaCha20-Poly1305 with
// nonce 0^12. GOST: the formulas next to the golden vectors of
// crypto/providertest (Streebog in the byte order of RFC 6986,
// KDF_GOSTR3411_2012_256, VKO with UKM = th[0:8]) and Kuznyechik-MGM with nonce
// 0^16.
//
// The c25519 values come from a Python implementation (hashlib, hmac, X25519
// and ChaCha20-Poly1305 from the cryptography package, HChaCha20 written out)
// that first reproduced every c25519 golden vector of providertest and the
// HChaCha20 example of draft-irtf-cfrg-xchacha-03, 2.2.1. The GOST values come
// from a composition harness over the providers of this module that reproduced
// every c25519 value of the Python one byte for byte; each GOST primitive is
// held by a standard example in crypto/gost and providertest. A separate Python
// implementation of both suites, with Streebog, Kuznyechik, MGM and VKO written
// from the standards, has since given the same values. The KEK of each GOST
// agreement, for whoever recomputes VKO: es ada909b1.., ss a6db5793..,
// ee ba8b855c.., se 193dfe61...
type e2eVector struct {
	suite                  jcrypto.Suite
	sI, SI, sR, SR         string
	eI, EI, eR, ER         string
	queue0                 string
	qI, qR                 string
	cardHashI, cardHashR   string
	h0, hPre, hKind1, hE1  string
	es, ss, ck1, k1        string
	hKK1, hashKK1          string
	hE2, ee, se, ck2, k2   string
	hashKK2, sid, i2r, r2i string
	mk0I, dataI            string
	mk0R, dataR, dummyI    string
	// mk_1..mk_3 of i2r and the record n = 3 with the body "hello"
	mkI   []string
	data3 string
	// GOST only: th[0:8] of the context of each DH token
	ukm []string
}

var e2eVectors = []e2eVector{
	{
		suite:     jcrypto.SuiteC25519,
		sI:        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
		SI:        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
		sR:        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
		SR:        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
		eI:        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
		EI:        "d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66",
		eR:        "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
		ER:        "34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847",
		queue0:    "069cdb04a5dd31eb20f345b4a3c404f1",
		qI:        "1b76bac7bbf4ab62e913962b3ae233c1",
		qR:        "2bb76210f9e763355d2e7ceb5d405651",
		cardHashI: "f74f1d9262641938452a6c904f336237c83804d8db698a7cd54448d24a5ce293",
		cardHashR: "ca0098fbb33562ca5e68670fc7c68e9be483598671b9295ddc5bcbe60ce0354b",
		h0:        "e98dd7820ac3f2d990d4b16455f7ca5a76813100849ac7b10016f1da729685d8",
		hPre:      "b3436a2a4ffe7d2a5dc91545f055ea38d1ab2709f239fa163f8203a8bbd740bd",
		hKind1:    "2c415a675d6d8c57f51a73cf2719927c3312a9198bf04122d33f26fd7a63710e",
		hE1:       "941173619526ab314f6d18245ee3a3164911c53f0e094b80cdcac63520c58a10",
		es:        "2c92d50b2ceceedd7af1cc63542dc25d3816a259b54e409aec957209157515ca",
		ss:        "55fcb5c67793ee67fa0c9ca51c2c3ad0b1b2ea2b32bef7559418e5d4320632e2",
		ck1:       "8d1d1576d9c5f2f55e3ef147d040c4bd6e41bd2ac58307aab9e6995b79849a00",
		k1:        "5be2aac9063ff57cbda5cee2591ca6484a19183b686c295b631635c6bd740256",
		hKK1:      "58620ea742a42fa37353091e334d1ada56087349da798dd84420281f2d4616b3",
		hashKK1:   "5de838dd2850ea3bad1a99bb15249682a6433017f5c6ab4a42c37de24d2ea085",
		hE2:       "8c5ca95963b947fe5632a49485a83c3657b7da5352128928f28219b6756994f7",
		ee:        "8c16d111d8ce4ca2d6727c89cc2d59b1303f768ec7b00a389fc454ac612756e6",
		se:        "66722172b06fd4ca2bcc4528ed8ae89b228649281d999ff536546e49031fab18",
		ck2:       "f550e51ba52efa9ce3032f7dfafbc8e5215077f98839e9272fb2569f3571b2d3",
		k2:        "86d1624a8378ca6d8140c2f097517ff28b23446827fec6da4936bfcb2035322f",
		hashKK2:   "9903f803dd03fbba6ed2423e10067c5650608ddce1e168ed1feb72030e8c2c58",
		sid:       "3351ba984268105a1fa02837a94131dbee88eff69d5f0876cbe59dad02d753db",
		i2r:       "0b367a654803c26bcfb99d4b6928fa06687d5005132aeb9027a9fe154159db1b",
		r2i:       "b7c71927307639a96dcb6467b2275975b15244131cb1633efcfb2bc627b0ffbb",
		mk0I:      "60a8ce808cef47d322fece79f1c824a67b1b8e86723677d8c6d3c22b916d49d2",
		dataI:     "7ada3f058421b5f6c057756a7ee3f22b86fe4ad5cdf9c3047305e909bf3034e2",
		mk0R:      "7a429039ae027f4c202a174507f852a5d5aeff859132c43ca93ebde1778b86bd",
		dataR:     "df05e153dafd5a6618f85d28d53050665957aa85a293949b47a6a2fd4224aaa5",
		dummyI:    "dce9c7be142534a943292da4969c22377bfea9a352b596bd83adbd65ae700f33",
		mkI: []string{
			"0c7336269923b4a18f95dbc1253643caa60418c0a9af3e7e262b52248e4278f2",
			"05d0b86c0b979f84de110dc358d89074ee20e45c12b29a8faab3e4b907179897",
			"9f9cf59de01f3603a620315af60dc002b8307be4efa8b07b4ed308df8e1034e0",
		},
		data3: "2b5570aac9f58aab20b900db75bb00e19d87a1f4859ed43d3bd93f16a2f27d52",
	},
	{
		suite: jcrypto.SuiteGOST,
		sI:    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
		SI: "000ad8811b8280e56a2c9b37b7170a3de04039df9151482097e3cc0669ecb7a0" +
			"623f29508cc68b124c3d15a4e2a26e3e71dc391fb2c62d558071878e6814f9a3",
		sR: "1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30",
		SR: "b6749ce1d202dd4550a1ad7a8797e16e47cfdb0a0b446465e447f56abb4dae1b" +
			"43cad001b96e51d4f10df16549327c9eea30e0a74adf0ce5a01c5934ec52edc6",
		eI: "02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021",
		EI: "53ddc6829b4cfc4049e8f4d6cac5b8824f0edcd3c14b5bd9a5ffa90e5e5ec868" +
			"fdcfa3dad8e37799a07ab5bcc646eb17cc69ed2753a4e5bd644300f0344e2053",
		eR: "12131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031",
		ER: "21e1563b5d5cd461ac52f42c9e84a1209ca6249301fb660047478298cb59847a" +
			"9b63caa62ac3e95124f43ce1c2f0ad056f589dcb0007679d5edd08e8520348d3",
		queue0:    "f0cac9c3b1105dc46c814d8db9af8d04",
		qI:        "43611fb8fd90df8a0e1e036177d0a24a",
		qR:        "68a5779ba1e5a07385e74bd9fa049055",
		cardHashI: "644a67e8f423a437c9cfe491cac7acd682d4ccd286777fefb9ae04a3d3cbb72d",
		cardHashR: "d5f7b34d623e3c44812a8e4ad7cceb2f57450d2f41d704bfe27c8a667ab5ba90",
		h0:        "9fb4ac80e6e38b5ce9e708bdcb81c7c4ce4f38d812638691790ad983afa4119e",
		hPre:      "2a00893cb02529eec2e26b66d2abbbc38867022317e8576e3646c48667841a77",
		hKind1:    "962c05addab1ed76009063bba3c28f0cbb29e7f5f98c6fa6e78e6f44d377d8c3",
		hE1:       "51e278f482109c25f7514b3033afe4717cb7caf21b03a5616fe4f2db379c716f",
		es:        "5f690dc67e0910b0b93e27f3570d4e6cd0ee86bda8536f45373ffb8d09a7a01a",
		ss:        "9a66b4473d29974fae1aef3b5a236c928ba2d12324968c98232aba5fa349cb18",
		ck1:       "4029bd894fb8d156d3ddb59dbb46389ad858d284ff1ca3453fbe6cd298c2fe18",
		k1:        "28538d6443cc4aeecdee793bbebbfbc9adb6afd9e2d0fe1bd743fae867aafc19",
		hKK1:      "1a49c8e8e668d90dc592ad6cb4351879fc6fa05fb12934e0218cff581127cb49",
		hashKK1:   "9cc55bc095baad1d6f02b9d304fbaf8a650876de3b8c2124294661fd69027f82",
		hE2:       "20bb898333d8f20cbe24598c2dc72aba473c8269b33099b14302e8e89a84d7cb",
		ee:        "8c9b28a1879fd0809726e9ac39cd1defea2bb6cb23b9829b6e7c2a4321e67a7a",
		se:        "7efe828d0b6861af7446b4e89248890a75106ff8571abde300c29daf73de3214",
		ck2:       "164fc6efb033a0b8c22cda6d45e11634395304a8e16a73a5da1af3ee318faf05",
		k2:        "3c4bf98d73282a007c52fa71e6e1fe5418ba91b45633451f0c5baf5302d185be",
		hashKK2:   "f2ff5f194348038a8c02b1fb9aa5ec198726a966c8d43d25617feca20c1c98d9",
		sid:       "241bd92b62423f02c427374a08800138616b08c53ec6f12aa5cf25e9cb34ab53",
		i2r:       "50d36ffbefc80eed837e23cb269114403c995338405ff305216ee3b27439c43b",
		r2i:       "c5c2f2200476f08a6347fd28ec3114e0b390fb3c33bc7f7f9e28ba9a88aa5628",
		mk0I:      "6b5fca2f4145a36007e118cc29aa12be7fa2da574187dc6113d814685f572cdd",
		dataI:     "16ae2537fa9c1a6b94d6c6cb77c6ab0d44aa3674c48256cd53340ef1e469e930",
		mk0R:      "3d44d916f0dd62be325d6d4e4aa2f387f417b7c46b29101295fad40fccd28684",
		dataR:     "f4bc3a41c38796ac4eeb06038a9f4d921ca62e6a7481eb3c840f01b5a3110842",
		dummyI:    "0c55e54c908b517ac6a550a16d9428ff2d959802456ae9e64f98c450db0a061f",
		mkI: []string{
			"aaa7a63be772c75e872df0d2e0b8f08db45233e2b937aac8247ad06e3212bf03",
			"f300a2f668f77d8bc6794d9e7b18b86e2c2a51fa07070304558bf94c14a2910e",
			"bda50073f5629952dbf01ed7bb34cccdf0c5f526760cdc2ede714b82a37adc45",
		},
		data3: "124c3593b3ffcce86f0ed6464e374d5964f2537f5a59861798c0447387f7a739",
		ukm:   []string{"2053dfcbc11dda50", "c9bc719601da733c", "1ee278365dd6c2c7", "7c8c7265ea7babfc"},
	},
}

// hands out the listed ephemeral keys in order, an empty one passing the call
// to the provider underneath: the session's key check draws first
type fixedEphemeral struct {
	jcrypto.CryptoProvider
	t    *testing.T
	keys [][2]string
}

func (f *fixedEphemeral) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	if len(f.keys) == 0 {
		f.t.Fatal("no fixed ephemeral key left")
	}
	k := f.keys[0]
	f.keys = f.keys[1:]
	if k[0] == "" {
		return f.CryptoProvider.GenerateEphemeral()
	}
	priv, err := secmem.NewFrom(unhexT(f.t, k[0]))
	if err != nil {
		return nil, nil, err
	}
	return priv, unhexT(f.t, k[1]), nil
}

func unhexT(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type vectorSide struct {
	tp *trackingProvider
	id *Identity
	s  *Session
}

func queueOf(t *testing.T, p jcrypto.CryptoProvider, f []byte) [QueueSize]byte {
	t.Helper()
	ctx, err := jcrypto.NewContext(p, "mailbox/queue", f)
	if err != nil {
		t.Fatal(err)
	}
	var q [QueueSize]byte
	copy(q[:], ctx.Sum())
	return q
}

func vectorSession(t *testing.T, p jcrypto.CryptoProvider, v e2eVector, initiator bool) vectorSide {
	t.Helper()
	return vectorSessionWith(t, p, v, noise.KEMNone, initiator)
}

func vectorSessionWith(t *testing.T, p jcrypto.CryptoProvider, v e2eVector, kem noise.KEM, initiator bool) vectorSide {
	t.Helper()
	priv, pub, eph, ephPub, peerPub, f, peerF := v.sI, v.SI, v.eI, v.EI, v.SR, seqBytes(0xc0, 16), seqBytes(0xd0, 16)
	if !initiator {
		priv, pub, eph, ephPub, peerPub, f, peerF = v.sR, v.SR, v.eR, v.ER, v.SI, peerF, f
	}
	tp := track(&fixedEphemeral{CryptoProvider: p, t: t, keys: [][2]string{{}, {eph, ephPub}}})
	b, err := secmem.NewFrom(unhexT(t, priv))
	if err != nil {
		t.Fatal(err)
	}
	kp := noise.NewKeyPair(tp, b, unhexT(t, pub))
	t.Cleanup(kp.Close)
	own := Card{Suite: v.suite, KEM: kem, Mailbox: testMailbox, Queue: queueOf(t, p, f), Static: unhexT(t, pub)}
	peer := Card{Suite: v.suite, KEM: kem, Mailbox: testMailbox, Queue: queueOf(t, p, peerF), Static: unhexT(t, peerPub)}
	id, err := NewIdentityFrom(tp, kp, own)
	if err != nil {
		t.Fatal(err)
	}
	return vectorSide{tp: tp, id: id, s: newSession(t, tp, id, peer, Options{})}
}

func seqBytes(first byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = first + byte(i)
	}
	return out
}

func checkHex(t *testing.T, what string, got []byte, want string) {
	t.Helper()
	if h := hex.EncodeToString(got); h != want {
		t.Fatalf("%s mismatch", what)
	}
}

func TestVectors(t *testing.T) {
	for _, v := range e2eVectors {
		t.Run(v.suite.String(), func(t *testing.T) {
			base, err := suite.New(v.suite)
			if err != nil {
				t.Fatal(err)
			}
			p := noSigning{CryptoProvider: base, t: t}
			// the size probe of wire draws an ephemeral key once per suite; it
			// must not take one of the fixed keys
			if _, err := wire.PublicKeySize(p); err != nil {
				t.Fatal(err)
			}
			q0 := queueOf(t, p, seqBytes(0, 16))
			checkHex(t, "QueueID(00..0f)", q0[:], v.queue0)

			ini, resp := vectorSession(t, p, v, true), vectorSession(t, p, v, false)
			cardI, cardR := ini.id.Card(), resp.id.Card()
			checkHex(t, "Q_I", cardI.Queue[:], v.qI)
			checkHex(t, "Q_R", cardR.Queue[:], v.qR)
			if raw := cardI.Bytes(); len(raw) != map[jcrypto.Suite]int{jcrypto.SuiteC25519: 89, jcrypto.SuiteGOST: 121}[v.suite] ||
				!bytes.Equal(raw[:3], []byte{1, byte(v.suite), 38}) {
				t.Fatalf("card_I %x", raw)
			}
			hI, _ := CardHash(p, cardI)
			hR, _ := CardHash(p, cardR)
			checkHex(t, "card_hash_I", hI, v.cardHashI)
			checkHex(t, "card_hash_R", hR, v.cardHashR)
			if ini.s.Role() != RoleInitiator || resp.s.Role() != RoleResponder {
				t.Fatal("the smaller key is not the initiator")
			}

			kk1 := mustHandshake(t, ini.s)
			checkHex(t, "E_I", kk1[1:1+len(v.EI)/2], v.EI)
			checkHex(t, "Hash(kk1)", p.Hash(kk1), v.hashKK1)
			ini.s.Stored(kk1)
			mustReceive(t, resp.s, kk1, EventSession)
			kk2 := mustHandshake(t, resp.s)
			checkHex(t, "E_R", kk2[1:1+len(v.ER)/2], v.ER)
			checkHex(t, "Hash(kk2)", p.Hash(kk2), v.hashKK2)
			mustReceive(t, ini.s, kk2, EventSession)

			for _, side := range []struct {
				name string
				vs   vectorSide
			}{{"initiator", ini}, {"responder", resp}} {
				checkHex(t, side.name+" SID of the sending tree", side.vs.s.send.sid, v.sid)
				checkHex(t, side.name+" SID of the receiving tree", side.vs.s.recv.sid, v.sid)
				// the transcript hashes are outputs of Hash, the secrets outputs of
				// Agree, MixKey and DeriveKey; both sides reach every one of them
				for _, h := range []struct{ name, want string }{
					{"h0", v.h0}, {"h after S_I, S_R", v.hPre}, {"h after kind 01", v.hKind1},
					{"h after E_I", v.hE1}, {"h after kk1", v.hKK1}, {"h after kind 02 and E_R", v.hE2},
				} {
					if !side.vs.tp.hashes[h.want] {
						t.Fatalf("%s: %s %s never computed", side.name, h.name, h.want)
					}
				}
				for _, k := range []struct{ name, want string }{
					{"es", v.es}, {"ss", v.ss}, {"ck1", v.ck1}, {"k1", v.k1}, {"ee", v.ee}, {"se", v.se},
					{"ck2", v.ck2}, {"k2", v.k2}, {"i2r", v.i2r}, {"r2i", v.r2i},
				} {
					if !side.vs.tp.keys[k.want] {
						t.Fatalf("%s: %s never derived", side.name, k.name)
					}
				}
				for _, u := range v.ukm {
					found := false
					for h := range side.vs.tp.hashes {
						found = found || strings.HasPrefix(h, u)
					}
					if !found {
						t.Fatalf("%s: no DH context starts with the UKM %s", side.name, u)
					}
				}
			}

			data := mustSeal(t, ini.s, "hello")
			checkHex(t, "Hash(data i2r n=0)", p.Hash(data), v.dataI)
			if ev := mustReceive(t, resp.s, data, EventMessage); string(ev.Body) != "hello" {
				t.Fatal("message body mismatch")
			}
			reply := mustSeal(t, resp.s, "hello")
			checkHex(t, "Hash(data r2i n=0)", p.Hash(reply), v.dataR)
			mustReceive(t, ini.s, reply, EventMessage)
			for _, k := range []struct {
				name, want string
				tp         *trackingProvider
			}{
				{"mk_0 i2r", v.mk0I, ini.tp}, {"mk_0 i2r", v.mk0I, resp.tp},
				{"mk_0 r2i", v.mk0R, resp.tp}, {"mk_0 r2i", v.mk0R, ini.tp},
			} {
				if !k.tp.keys[k.want] {
					t.Fatalf("%s never derived", k.name)
				}
			}

			// three more records of i2r from the slots the first left
			var last []byte
			for range 3 {
				last = mustSeal(t, ini.s, "hello")
				mustReceive(t, resp.s, last, EventMessage)
			}
			checkHex(t, "Hash(data i2r n=3)", p.Hash(last), v.data3)
			for i, want := range v.mkI {
				for _, side := range []vectorSide{ini, resp} {
					if !side.tp.keys[want] {
						t.Fatalf("mk_%d i2r never derived", i+1)
					}
				}
			}

			// the same inputs once more: the first record a dummy
			again, other := vectorSession(t, p, v, true), vectorSession(t, p, v, false)
			first := mustHandshake(t, again.s)
			mustReceive(t, other.s, first, EventSession)
			mustReceive(t, again.s, mustHandshake(t, other.s), EventSession)
			checkHex(t, "Hash(dummy i2r n=0)", p.Hash(sealDummy(t, again.s)), v.dummyI)
		})
	}
}
