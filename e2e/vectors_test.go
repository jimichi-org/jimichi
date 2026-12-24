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
//	h0       = Hash(T(noise/e2e/kk, 02, card_I, card_R)); MixHash(S_I), MixHash(S_R)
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
// agreement, for whoever recomputes VKO: es 46938105.., ss 7c203bd7..,
// ee 2738d397.., se 372edd27...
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
		h0:        "46a2dacf36e5ebceaaa171e63143123342f59d261c0232cd12ec4d267755c741",
		hPre:      "94355018f59cd4752ac0ebf9b0bf409bc888748de89b8d4335d48c0a089b41d4",
		hKind1:    "b7789026f122f9c7c8282f5ef4ec39156eb3d6a6ef8e47caf007e81c71ea70b7",
		hE1:       "113fc344cc427dfe6c9b3101015533569c4736acfa6f4d2c03c9d1f17ec58f6a",
		es:        "9b88aa7fa1826ad06388566d0dff488a23b3d96c235006ec0a6f46908ed5767d",
		ss:        "35eeab2e68e07983f9b10acc86c7c32c343b615fa1d5eaa9421d59e1749c5554",
		ck1:       "ac06fb603cace7b62eb5327d5fb89799a22d320fee1648a0d5980de227897be6",
		k1:        "1008f8f0c387bc30985b30cd2d261f301c5bdc1653a9f8f40c993338b6aff5f1",
		hKK1:      "dfb70f950a4f429132a5e72869e723107ab52ef4f18c4942710632d0d2338b6e",
		hashKK1:   "17e9dc82f4f5f5e756360a3a3913c646c6ae0f6a83138d494af1cdea26fecaf4",
		hE2:       "a904ba3a46ecd66cb2851e0a2fcc8e6d00f49cc65fe35969e3cef1b5d336984a",
		ee:        "8a87024cf224646d1c149ef897b9b3a5f34ce8839a8a708feb7e932426f0fe78",
		se:        "3fc65eb0c10b6ed603efd05d76a62e66924138982d0f181240ba073f5048fbb5",
		ck2:       "e13b8042158e9f2b88109ff162a53f013eb0b444c7fdc603ffa736364b0fb2a0",
		k2:        "f58710d07fe9e7a314f2829f39174b36f0ed5e9fb0f78a1f876f14a3f0fdaee8",
		hashKK2:   "f53ec89df5f2010315deac96b0542c4b2294832cb1b7db58ea5c8cc98d73aa7c",
		sid:       "f818b68beafa05416a9180ddfbd40c0504d730e58916ffcbcd12dac3d8fdafdd",
		i2r:       "266b96f6cf943ccdf161b63fa30ca6d662a3b0a2293edc9477c46eec8e1790a4",
		r2i:       "5e53d8dfa88b3e9c8c65ecf28067f82a1dee7b16bb3a094f40c6b4377800051d",
		mk0I:      "3ef3c91d88cd851ca392c2dc2b78a42ada9dd263d22651994976c45672b32eb0",
		dataI:     "c6241987525c1e598b3beffddc04f3702709ae5dad35359d95e3d826f5c43478",
		mk0R:      "6af99273cc035689dd06988d0e878305e335dec2bc4bb6e8dcbc964b5e31f5f3",
		dataR:     "bd89f7a7ae23d7091cd92239fe08ba96570432029cf45a5bd37038f6e35ddd14",
		dummyI:    "4441d232e9d1120c05119323e927a71c3f190578f06e2af407298d60c24d61ef",
		mkI: []string{
			"cfe2dc7978fd8bacedb924e30afde3c41aa5bfba1d8ca64a41994696fb25523b",
			"ef9052211f6dfda8f5ba0e25f4c0b642ad07bd0ff5ea66f46cee0a38f871aaa4",
			"a43d27ed84c8362c8517323760e28e5205285454969ad4b3e86882ba58d4ba74",
		},
		data3: "b025772040768b9a6cd31dd9e297282d64855b0f528bd3cef1f01355466a8cc8",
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
		h0:        "73901b97cf6a3d007c5d959bc9d5cf842df5967547816c1037c4330506d2d663",
		hPre:      "1321140c03620157a62fbd94c1c161551e1c2c3954c2086ae699c9a77e95a7c0",
		hKind1:    "136637613884cf554b43c17764f2780cb3da5ba783a4d7164a529d1e7d7571ac",
		hE1:       "01cb7162469e1c700bd2e8c351f1edad1c9a4c5c709ef5a1088ee69835315fcd",
		es:        "221e74b7281bf44c387d53f01307588c43da65c88a307f64eaf67051e54abdf0",
		ss:        "9976183cb41e254671142b0d73be5bea9b20a423142d2eea2b337789ee6abbd9",
		ck1:       "d6d9e6e041c1c47c94f3486283cad0f766024c69053be7871c95126c6abf5991",
		k1:        "f1f48fd14fd1c3c295f2fe9412d3945cbc19b67e5972373c74f6fc776e242526",
		hKK1:      "ccbaa0b5561bc22b6b36c92d409b60e46a26c6dfa8ed48053944585a5801d767",
		hashKK1:   "6f06077e300f4074402a477a37d7ec59f71a7e7b89295b2f8b2417172bc86eb3",
		hE2:       "b4d69026d0b1e953f0994e00a5ef9e465a0265c29c7697389ba33e7d72196844",
		ee:        "f00e55f8e5cd83203fba9167e3332c64869c5d2a9336c998e6e3d090d8abbe87",
		se:        "1c4c00703b52ef4e191cf080b5c729df9d85df12727fa703cdaf031b83450573",
		ck2:       "3e1824ca8bc4ea2eba2d42f2b9cfdb22f20606a0f600a96e02f53ce574fc441e",
		k2:        "0d95bccd2a0361beeaeb3cf61e1f161fc317283722c7f25126a76b83541e7350",
		hashKK2:   "867744f8ecdccd7b25b1ef36de69d2ce7197679296422afc41b8d6fde9363cdc",
		sid:       "cf306af63cc9e7a2c4c37e7968b9d62d4bd98a3fec087553e284dc54c6cce1f7",
		i2r:       "6a464068b762b8a5beaedf1f63deeabaa229d6386f33fb5044d1214cf3f184af",
		r2i:       "5ceb1666105771e7b09a7a5685f558da065297cf5b53c9b21caff5c33b301c72",
		mk0I:      "c607203477762da21e096bd7c5144c6577c860d26f82d8ea1b73983e5827cfa1",
		dataI:     "72b9d97c2838602a891b997e67ae320043c51d3c6533945d47e409376c5cab1d",
		mk0R:      "c13e4ec7ce48bbed5b07f80f7a3f812734ef500e882f45caa5cf12674a5ba5fe",
		dataR:     "a4ed0408ff92eabb1437a7aa21deccb1f2a63fefa51fee549acf7c221b41bf8f",
		dummyI:    "688180e56e9ded54a0bd438aa652e1603e0b52cb701f130750e3d4183319885d",
		mkI: []string{
			"655f1155d78c162f0e3262c479755f22295c7bb574ac88fa27fcd21a6895d5e5",
			"dadccd1dbdc1c48c493f653e426b20f48bc6c244fedd61f05fd099bbaca96229",
			"ffdb064faf8f3b6dc6cfde43399445027804ea0a6dded8749cd1d10136de4c08",
		},
		data3: "274adbc694720e5006e4ad4a72eb49567be86d36c709b5c53e035c9ee4261b2b",
		ukm:   []string{"88d2bb4fc893e05b", "5dd07adc4e02f289", "783954b888d11855", "6c802ed1eb0c4baa"},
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
				checkHex(t, side.name+" SID", side.vs.s.sid, v.sid)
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
