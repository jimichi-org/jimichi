package crypto_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

var suites = []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST}

func provider(t *testing.T, s jcrypto.Suite) jcrypto.CryptoProvider {
	t.Helper()
	p, err := suite.New(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func seq(first byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = first + byte(i)
	}
	return out
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// every label of the scheme, written out; none holds a zero byte and none is
// longer than 50 bytes
func TestLabels(t *testing.T) {
	for _, tc := range []struct {
		suite   jcrypto.Suite
		purpose string
		want    string
	}{
		{jcrypto.SuiteC25519, "agree", "jimichi/v2/c25519/agree"},
		{jcrypto.SuiteC25519, "mix", "jimichi/v2/c25519/mix"},
		{jcrypto.SuiteC25519, "setup", "jimichi/v2/c25519/setup"},
		{jcrypto.SuiteC25519, "cell", "jimichi/v2/c25519/cell"},
		{jcrypto.SuiteC25519, "setup/replay", "jimichi/v2/c25519/setup/replay"},
		{jcrypto.SuiteC25519, "counter/fwd", "jimichi/v2/c25519/counter/fwd"},
		{jcrypto.SuiteC25519, "counter/bwd", "jimichi/v2/c25519/counter/bwd"},
		{jcrypto.SuiteC25519, "link/i2r", "jimichi/v2/c25519/link/i2r"},
		{jcrypto.SuiteC25519, "link/r2i", "jimichi/v2/c25519/link/r2i"},
		{jcrypto.SuiteGOST, "agree", "jimichi/v2/gost/agree"},
		{jcrypto.SuiteGOST, "mix", "jimichi/v2/gost/mix"},
		{jcrypto.SuiteGOST, "setup", "jimichi/v2/gost/setup"},
		{jcrypto.SuiteGOST, "cell", "jimichi/v2/gost/cell"},
		{jcrypto.SuiteGOST, "setup/replay", "jimichi/v2/gost/setup/replay"},
		{jcrypto.SuiteGOST, "counter/fwd", "jimichi/v2/gost/counter/fwd"},
		{jcrypto.SuiteGOST, "counter/bwd", "jimichi/v2/gost/counter/bwd"},
		{jcrypto.SuiteGOST, "link/i2r", "jimichi/v2/gost/link/i2r"},
		{jcrypto.SuiteGOST, "link/r2i", "jimichi/v2/gost/link/r2i"},
		{jcrypto.SuiteC25519, "pair/1", "jimichi/v2/c25519/pair/1"},
		{jcrypto.SuiteGOST, "pair/1", "jimichi/v2/gost/pair/1"},
		{jcrypto.SuiteC25519, "password/1", "jimichi/v2/c25519/password/1"},
		{jcrypto.SuiteGOST, "password/1", "jimichi/v2/gost/password/1"},
	} {
		got, err := jcrypto.Label(tc.suite, tc.purpose)
		if err != nil || string(got) != tc.want {
			t.Fatalf("Label(%v, %q) = %q, %v; want %q", tc.suite, tc.purpose, got, err, tc.want)
		}
		if bytes.IndexByte(got, 0x00) >= 0 || len(got) > 50 {
			t.Fatalf("label %q holds a zero byte or is %d bytes long", got, len(got))
		}
	}

	longest, err := jcrypto.Label(jcrypto.SuiteC25519, strings.Repeat("a", 32))
	if err != nil || len(longest) != 50 {
		t.Fatalf("the longest label is %d bytes, %v; want 50", len(longest), err)
	}
}

func TestBadPurposeIsRefused(t *testing.T) {
	for _, purpose := range []string{
		"", "Cell", "cell ", "cell\x00", "cell\x00x", "/cell", "cell/", "link//i2r", "link_i2r",
		"link.i2r", "Ñ", strings.Repeat("a", 33),
	} {
		for _, s := range suites {
			if _, err := jcrypto.Label(s, purpose); !errors.Is(err, jcrypto.ErrBadLabel) {
				t.Fatalf("Label(%q): %v, want ErrBadLabel", purpose, err)
			}
			if _, err := jcrypto.DeriveLabel(s, purpose); !errors.Is(err, jcrypto.ErrBadLabel) {
				t.Fatalf("DeriveLabel(%q): %v, want ErrBadLabel", purpose, err)
			}
			if _, err := jcrypto.TranscriptBytes(s, purpose, []byte{1}); !errors.Is(err, jcrypto.ErrBadLabel) {
				t.Fatalf("TranscriptBytes(%q): %v, want ErrBadLabel", purpose, err)
			}
		}
	}
	for _, s := range []jcrypto.Suite{0, 3, 99} {
		if _, err := jcrypto.Label(s, "cell"); !errors.Is(err, jcrypto.ErrBadLabel) {
			t.Fatalf("Label under suite %d: %v, want ErrBadLabel", s, err)
		}
		if _, err := jcrypto.TranscriptBytes(s, "setup", []byte{1}); !errors.Is(err, jcrypto.ErrBadContext) {
			t.Fatalf("TranscriptBytes under suite %d: %v, want ErrBadContext", s, err)
		}
	}
}

// a caller of DeriveKey must not reach the labels of Agree, MixKey, DerivePair
// and PasswordKey or the transcript prefix; the providers get them through Label
func TestReservedPurposes(t *testing.T) {
	for _, s := range suites {
		for _, purpose := range []string{
			"agree", "mix", "transcript/setup", "transcript/link", "transcript/x", "pair", "pair/1", "pair/2",
			"password", "password/1", "password/2",
		} {
			if _, err := jcrypto.DeriveLabel(s, purpose); !errors.Is(err, jcrypto.ErrBadLabel) {
				t.Fatalf("DeriveLabel(%q): %v, want ErrBadLabel", purpose, err)
			}
		}
		for _, purpose := range []string{"agree", "mix", "pair/1", "password/1"} {
			if _, err := jcrypto.Label(s, purpose); err != nil {
				t.Fatalf("Label(%q): %v", purpose, err)
			}
		}
		for _, purpose := range []string{
			"agree/x", "mixer", "transcript", "e2e/send", "auth/tag", "link/ratchet", "cell/ratchet",
			"pairs", "pair2", "pairing", "pairs/1", "passwords", "password2", "passwordkey/1",
		} {
			got, err := jcrypto.DeriveLabel(s, purpose)
			want, _ := jcrypto.Label(s, purpose)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("DeriveLabel(%q) = %q, %v", purpose, got, err)
			}
		}
	}
}

// n is the size of an agreement key, s the size of an identity key
func goldenParts(n, s int) [5][][]byte {
	return [5][][]byte{
		{{0x02}, {0x00}, {0, 0, 0, 0, 0, 0, 0, 200}, seq(0x80, n), seq(0x00, n)},
		{{0x02}, {0x01}, seq(0x00, n), seq(0x40, n), seq(0x80, n)},
		{{0x02}, {0x00}, seq(0x00, n), seq(0x40, n)},
		{{0x02}, {0x00}, {0, 0, 0, 0, 0, 0, 0, 200}, seq(0x80, n), seq(0x00, n), seq(0xc0, s)},
		{{0x02}, {0x01}, seq(0x00, n), seq(0x40, n), seq(0x80, n), seq(0xc0, s)},
	}
}

var goldenExchange = [5]string{"setup", "link", "link", "setup", "link"}

func hexSeq(first byte, n int) string { return hex.EncodeToString(seq(first, n)) }

// the transcripts G1 to G5 of the golden vectors, byte for byte: the ASCII
// head, a zero byte, the number of parts, then every part behind its two-byte
// big-endian length. The agreement keys take 32 bytes on c25519 and 64 on GOST,
// and so do the identity keys of G4 and G5, which gives 120, 143, 109, 154, 177
// and 182, 237, 171, 248, 303 bytes
func TestTranscriptBytes(t *testing.T) {
	for _, tc := range []struct {
		suite   jcrypto.Suite
		pub     int
		head    string
		lenPub  string
		lengths [5]int
		sums    [5]string
	}{
		{
			jcrypto.SuiteC25519, 32, "jimichi/v2/c25519/transcript/", "0020", [5]int{120, 143, 109, 154, 177},
			[5]string{
				"b14c23db2eb7be7e6fb80d79859e002ef40b6c2262082d633aa6d44a2e00928c",
				"7b9ee2ddeffae097fbe33d8a86e4f800bad67ed18db7886ee15105fa47945c28",
				"9316cc227c129bc7bc39fe454668267767c8b86735e7d11e6b78de56fbdac044",
				"3f1268d9cdfeaff916445d4aa1648775fb3a3f290da1142fb0e9128c04422ecb",
				"bd1fd058596e45ce436a42fe19f45c2f64bef277aef7bcfd0f3353f6737ef7b3",
			},
		},
		{
			jcrypto.SuiteGOST, 64, "jimichi/v2/gost/transcript/", "0040", [5]int{182, 237, 171, 248, 303},
			[5]string{
				"c4aff7e929db19a4171ed91d841bfe6ce2658d957a5fa5dc80ef69a76cae1080",
				"95d4af2336fd54e2bbcfbc13378c70c73107c3065996119a68aba055bcda8d76",
				"bafb88554bdd02d048d3d96a04233f38bedf2fdac0d69b1550dbf9ff5ead0d1a",
				"d7117c1346e610f6d636fed3a24a065a1ff72ada68631ad72a1bc2970cfdd646",
				"9e660f347729b9614cb118a0fbc0135beed6faecab74a0e0974c185049c8c5af",
			},
		},
	} {
		n, l := tc.pub, tc.lenPub
		setup := hex.EncodeToString([]byte(tc.head+"setup")) + "00 %02x" + "0001 02" + "0001 00" + "0008 00000000000000c8" +
			l + hexSeq(0x80, n) + l + hexSeq(0x00, n)
		authenticated := hex.EncodeToString([]byte(tc.head+"link")) + "00 %02x" + "0001 02" + "0001 01" +
			l + hexSeq(0x00, n) + l + hexSeq(0x40, n) + l + hexSeq(0x80, n)
		identity := l + hexSeq(0xc0, n)
		want := [5]string{
			fmt.Sprintf(setup, 5),
			fmt.Sprintf(authenticated, 5),
			hex.EncodeToString([]byte(tc.head+"link")) + "00 04" + "0001 02" + "0001 00" +
				l + hexSeq(0x00, n) + l + hexSeq(0x40, n),
			fmt.Sprintf(setup, 6) + identity,
			fmt.Sprintf(authenticated, 6) + identity,
		}
		parts := goldenParts(n, n)
		p := provider(t, tc.suite)
		for i := range parts {
			got, err := jcrypto.TranscriptBytes(tc.suite, goldenExchange[i], parts[i]...)
			if err != nil {
				t.Fatalf("%v G%d: %v", tc.suite, i+1, err)
			}
			if !bytes.Equal(got, unhex(t, want[i])) || len(got) != tc.lengths[i] {
				t.Fatalf("%v T(G%d) = %x (%d bytes)\nwant %s (%d bytes)", tc.suite, i+1, got, len(got), want[i], tc.lengths[i])
			}
			ctx, err := jcrypto.NewContext(p, goldenExchange[i], parts[i]...)
			if err != nil {
				t.Fatalf("%v G%d: %v", tc.suite, i+1, err)
			}
			if !bytes.Equal(ctx.Sum(), p.Hash(got)) || hex.EncodeToString(ctx.Sum()) != tc.sums[i] {
				t.Fatalf("%v th(G%d) = %x, want %s", tc.suite, i+1, ctx.Sum(), tc.sums[i])
			}
			if !ctx.Valid() || ctx.Suite() != tc.suite {
				t.Fatalf("%v G%d: context is not valid or names suite %v", tc.suite, i+1, ctx.Suite())
			}
		}
	}

	// T(G1) on c25519 once more as one literal string
	g1 := unhex(t, "6a696d696368692f76322f6332353531392f7472616e7363726970742f7365747570 00 05"+
		"0001 02 0001 00 0008 00000000000000c8"+
		"0020 808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"+
		"0020 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	got, err := jcrypto.TranscriptBytes(jcrypto.SuiteC25519, "setup", goldenParts(32, 32)[0]...)
	if err != nil || !bytes.Equal(got, g1) {
		t.Fatalf("T(G1) = %x, %v", got, err)
	}

	// parts past 255 bytes: the length takes both of its bytes, high one first
	for _, tc := range []struct {
		size   int
		length []byte
	}{{0x0100, []byte{0x01, 0x00}}, {0x0102, []byte{0x01, 0x02}}, {0xffff, []byte{0xff, 0xff}}} {
		long := seq(0x00, tc.size)
		want := append([]byte("jimichi/v2/gost/transcript/test"), 0x00, 0x02)
		want = append(append(want, tc.length...), long...)
		want = append(want, 0x00, 0x01, 0xee)
		got, err := jcrypto.TranscriptBytes(jcrypto.SuiteGOST, "test", long, []byte{0xee})
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("a part of %d bytes: %v, the transcript is not the one written out with the length %x", tc.size, err, tc.length)
		}
	}
}

// the same bytes cut at different places are different transcripts
func TestTranscriptIsInjective(t *testing.T) {
	for _, s := range suites {
		p := provider(t, s)
		sums := map[string]string{}
		for name, parts := range map[string][][]byte{
			"ab, c":    {[]byte("ab"), []byte("c")},
			"a, bc":    {[]byte("a"), []byte("bc")},
			"abc":      {[]byte("abc")},
			"a, b, c":  {[]byte("a"), []byte("b"), []byte("c")},
			"c, ab":    {[]byte("c"), []byte("ab")},
			"abc, 00":  {[]byte("abc"), {0x00}},
			"0003abc":  {{0x00, 0x03, 'a', 'b', 'c'}},
			"ab, 0001": {[]byte("ab"), {0x00, 0x01}},
		} {
			ctx, err := jcrypto.NewContext(p, "test", parts...)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			key := string(ctx.Sum())
			if other, seen := sums[key]; seen {
				t.Fatalf("%v: %q and %q hash to one context", s, name, other)
			}
			sums[key] = name
		}

		one, err := jcrypto.NewContext(p, "setup", []byte("abc"))
		if err != nil {
			t.Fatal(err)
		}
		other, err := jcrypto.NewContext(p, "link", []byte("abc"))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(one.Sum(), other.Sum()) {
			t.Fatalf("%v: two exchanges gave one context", s)
		}
	}

	parts := [][]byte{[]byte("abc")}
	c, err := jcrypto.TranscriptBytes(jcrypto.SuiteC25519, "test", parts...)
	if err != nil {
		t.Fatal(err)
	}
	g, err := jcrypto.TranscriptBytes(jcrypto.SuiteGOST, "test", parts...)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(c, g) {
		t.Fatal("the transcript does not name the suite")
	}
}

func TestBadContextIsRefused(t *testing.T) {
	var zero jcrypto.Context
	if zero.Valid() {
		t.Fatal("the zero Context is valid")
	}
	if _, err := jcrypto.NewContext(nil, "test", []byte{1}); !errors.Is(err, jcrypto.ErrBadContext) {
		t.Fatalf("NewContext without a provider: %v, want ErrBadContext", err)
	}

	many := make([][]byte, 256)
	for i := range many {
		many[i] = []byte{byte(i)}
	}
	for _, s := range suites {
		p := provider(t, s)
		for name, parts := range map[string][][]byte{
			"no parts":           nil,
			"256 parts":          many,
			"an empty part":      {[]byte("a"), {}, []byte("b")},
			"a nil part":         {nil},
			"a part of 65536":    {make([]byte, 65536)},
			"an empty last part": append(many[:254:254], nil),
		} {
			if _, err := jcrypto.NewContext(p, "test", parts...); !errors.Is(err, jcrypto.ErrBadContext) {
				t.Fatalf("%v, %s: %v, want ErrBadContext", s, name, err)
			}
			if _, err := jcrypto.TranscriptBytes(s, "test", parts...); !errors.Is(err, jcrypto.ErrBadContext) {
				t.Fatalf("%v, %s: TranscriptBytes gave %v, want ErrBadContext", s, name, err)
			}
		}
		for name, parts := range map[string][][]byte{
			"255 parts":       many[:255],
			"a part of 65535": {make([]byte, 65535)},
			"one byte":        {{0x00}},
		} {
			ctx, err := jcrypto.NewContext(p, "test", parts...)
			if err != nil || !ctx.Valid() || ctx.Suite() != s {
				t.Fatalf("%v, %s: %v", s, name, err)
			}
		}
	}
}

// the parts are hashed when the context is made, and Sum hands out a copy, so
// neither a later write to a part nor one to the sum reaches the context
func TestContextIsFixedAtCreation(t *testing.T) {
	for _, s := range suites {
		p := provider(t, s)
		part := []byte("cell body")
		ctx, err := jcrypto.NewContext(p, "test", part)
		if err != nil {
			t.Fatal(err)
		}
		before := ctx.Sum()
		part[0] ^= 0xff
		sum := ctx.Sum()
		sum[0] ^= 0xff
		if !bytes.Equal(ctx.Sum(), before) || len(before) != jcrypto.ContextSize {
			t.Fatalf("%v: the context changed after it was made", s)
		}
	}
}

// keeps the transcript it is asked to hash, or answers with a sum one byte
// short
type keptTranscript struct {
	jcrypto.CryptoProvider
	t     []byte
	short bool
}

func (k *keptTranscript) Hash(data ...[]byte) []byte {
	k.t = data[0]
	sum := k.CryptoProvider.Hash(data...)
	if k.short {
		return sum[:len(sum)-1]
	}
	return sum
}

// the transcript of a queue holds F, so NewContext clears it under any
// policy, on the refusal of a short sum too:
//
//	c25519: "jimichi/v2/c25519/transcript/mailbox/queue" 42 + 00 01 = 44 + 00 10 = 46 + F 16 = 62
//	gost:   "jimichi/v2/gost/transcript/mailbox/queue"   40 + 2 + 2 + 16                  = 60
func TestNewContextClearsTheTranscript(t *testing.T) {
	f := seq(0x00, 16)
	policy := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(policy) })
	for _, tc := range []struct {
		suite  jcrypto.Suite
		size   int
		policy secmem.Policy
	}{{jcrypto.SuiteC25519, 62, secmem.Protected}, {jcrypto.SuiteGOST, 60, secmem.Protected}, {jcrypto.SuiteC25519, 62, secmem.Baseline}, {jcrypto.SuiteGOST, 60, secmem.Baseline}} {
		if err := secmem.SetPolicy(tc.policy); err != nil {
			t.Fatal(err)
		}
		p := provider(t, tc.suite)
		want, err := jcrypto.NewContext(p, "mailbox/queue", f)
		if err != nil {
			t.Fatal(err)
		}
		k := &keptTranscript{CryptoProvider: p}
		ctx, err := jcrypto.NewContext(k, "mailbox/queue", f)
		if err != nil || !bytes.Equal(ctx.Sum(), want.Sum()) {
			t.Fatalf("%v: the sum changed: %v", tc.suite, err)
		}
		if len(k.t) != tc.size || !bytes.Equal(k.t, make([]byte, tc.size)) {
			t.Fatalf("%v: the transcript is %d bytes %x once NewContext returned, want %d zeroes", tc.suite, len(k.t), k.t, tc.size)
		}
		k = &keptTranscript{CryptoProvider: p, short: true}
		if _, err := jcrypto.NewContext(k, "mailbox/queue", f); !errors.Is(err, jcrypto.ErrBadContext) {
			t.Fatalf("%v: a sum of 31 bytes gave %v", tc.suite, err)
		}
		if len(k.t) != tc.size || !bytes.Equal(k.t, make([]byte, tc.size)) {
			t.Fatalf("%v: after a refused sum the transcript is %x", tc.suite, k.t)
		}
	}
}
