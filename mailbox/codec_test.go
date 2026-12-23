package mailbox

import (
	"bytes"
	"encoding/hex"
	"errors"
	"go/build"
	"runtime/debug"
	"strings"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/internal/memscan"
)

func providerOf(t *testing.T, s jcrypto.Suite) jcrypto.CryptoProvider {
	t.Helper()
	p, err := suite.New(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// T = "jimichi/v2/<suite>/transcript/mailbox/queue" || 00 || 01 || 0010 || F,
// 62 bytes on c25519 and 60 on GOST, and the identifier is the first half of
// its hash: on c25519 `printf 'jimichi/v2/c25519/transcript/mailbox/queue\x00\x01\x00\x10\x00\x01...\x0f' | sha256sum`,
// on GOST the same bytes under Streebog-256 (gost34112012256 called directly; it reproduces example M1 of GOST R 34.11-2012)
func TestQueueIDVectors(t *testing.T) {
	f := make([]byte, CapSize)
	for i := range f {
		f[i] = byte(i)
	}
	for _, c := range []struct {
		suite jcrypto.Suite
		size  int
		want  string
	}{
		{jcrypto.SuiteC25519, 62, "069cdb04a5dd31eb20f345b4a3c404f1"},
		{jcrypto.SuiteGOST, 60, "f0cac9c3b1105dc46c814d8db9af8d04"},
	} {
		t.Run(c.suite.String(), func(t *testing.T) {
			tr, err := jcrypto.TranscriptBytes(c.suite, "mailbox/queue", f)
			if err != nil {
				t.Fatal(err)
			}
			if len(tr) != c.size {
				t.Fatalf("transcript of %d bytes, want %d", len(tr), c.size)
			}
			id, err := QueueID(providerOf(t, c.suite), f)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(id[:]); got != c.want {
				t.Fatalf("QueueID = %s, want %s", got, c.want)
			}
		})
	}
}

func TestQueueIDTakesSixteenBytes(t *testing.T) {
	p := providerOf(t, jcrypto.SuiteC25519)
	for _, n := range []int{0, 15, 17} {
		if _, err := QueueID(p, make([]byte, n)); !errors.Is(err, ErrCap) {
			t.Fatalf("QueueID of %d bytes: %v, want ErrCap", n, err)
		}
	}
	if _, err := QueueID(p, make([]byte, CapSize)); err != nil {
		t.Fatalf("a zero F is hashed like any other: %v", err)
	}
}

func filled(n int, b byte) []byte { return bytes.Repeat([]byte{b}, n) }

func sampleRequest() Request {
	var r Request
	r.Tag = 0x1234
	copy(r.Fetch[:], filled(CapSize, 0xf1))
	copy(r.Put[:], filled(IDSize, 0xa2))
	copy(r.Record[:], filled(RecordSize, 0x5c))
	return r
}

func TestRequestLayout(t *testing.T) {
	if RequestSize != 427 || ReplySize != 396 || RecordSize != 392 {
		t.Fatalf("sizes %d, %d, %d, want 427, 396, 392", RequestSize, ReplySize, RecordSize)
	}
	r := sampleRequest()
	b := r.Bytes()
	want := append([]byte{0x01, 0x12, 0x34}, filled(CapSize, 0xf1)...)
	want = append(want, filled(IDSize, 0xa2)...)
	want = append(want, filled(RecordSize, 0x5c)...)
	if !bytes.Equal(b, want) {
		t.Fatalf("request bytes differ from the layout")
	}
	back, err := ParseRequest(b)
	if err != nil || back != r {
		t.Fatalf("ParseRequest(Bytes) = %v, %v", back.Tag, err)
	}
	for _, bad := range [][]byte{nil, b[:RequestSize-1], append(b, 0), append([]byte{0x02}, b[1:]...), append([]byte{0x00}, b[1:]...)} {
		if _, err := ParseRequest(bad); !errors.Is(err, ErrRequest) {
			t.Fatalf("ParseRequest of %d bytes starting %x: %v, want ErrRequest", len(bad), bad[:min(1, len(bad))], err)
		}
	}
}

func replyBytes(tag uint16, status byte, rec []byte) []byte {
	r := Reply{Tag: tag, Status: status}
	copy(r.Record[:], rec)
	return r.Bytes()
}

func TestReplyLayout(t *testing.T) {
	b := replyBytes(0xbeef, StatusRecord|PutStored, filled(RecordSize, 0x33))
	want := append([]byte{0x01, 0xbe, 0xef, 0x05}, filled(RecordSize, 0x33)...)
	if !bytes.Equal(b, want) {
		t.Fatal("reply bytes differ from the layout")
	}
	r, err := ParseReply(b)
	if err != nil || r.Tag != 0xbeef || r.Status != 0x05 || r.Record[0] != 0x33 {
		t.Fatalf("ParseReply = %+v, %v", r.Tag, err)
	}
}

func TestParseReplyIsStrict(t *testing.T) {
	rec := filled(RecordSize, 0x77)
	good := []struct {
		status byte
		rec    []byte
	}{
		{PutNone, nil}, {PutStored, nil}, {PutFull, nil}, {PutRefused, nil},
		{StatusRecord, rec}, {StatusRecord | PutStored, rec}, {StatusRecord | PutRefused, rec},
		{StatusBad, nil},
	}
	for _, g := range good {
		if _, err := ParseReply(replyBytes(7, g.status, g.rec)); err != nil {
			t.Fatalf("status %#02x refused: %v", g.status, err)
		}
	}

	valid := replyBytes(7, PutStored, nil)
	bad := map[string][]byte{
		"empty":                        nil,
		"one byte short":               valid[:ReplySize-1],
		"one byte long":                append(append([]byte{}, valid...), 0),
		"version 0":                    append([]byte{0x00}, valid[1:]...),
		"version 2":                    append([]byte{0x02}, valid[1:]...),
		"0x80 with a put outcome":      replyBytes(7, StatusBad|PutStored, nil),
		"0x80 with a record":           replyBytes(7, StatusBad|StatusRecord, rec),
		"record without 0x04":          replyBytes(7, PutStored, rec),
		"one record byte without 0x04": replyBytes(7, PutNone, []byte{0, 0, 1}),
		"0x80 with a record tail":      replyBytes(7, StatusBad, []byte{1}),
	}
	for bit := 3; bit <= 6; bit++ {
		bad["reserved bit "+string(rune('0'+bit))] = replyBytes(7, 1<<bit, nil)
	}
	for name, b := range bad {
		if _, err := ParseReply(b); !errors.Is(err, ErrReply) {
			t.Fatalf("%s: %v, want ErrReply", name, err)
		}
	}
}

func TestReplyAnswersItsRequest(t *testing.T) {
	both := sampleRequest()
	fetchOnly := both
	fetchOnly.Put = [IDSize]byte{}
	putOnly := both
	putOnly.Fetch = [CapSize]byte{}
	neither := both
	neither.Fetch, neither.Put = [CapSize]byte{}, [IDSize]byte{}

	for _, c := range []struct {
		name   string
		req    Request
		tag    uint16
		status byte
		ok     bool
	}{
		{"stored and fetched", both, both.Tag, PutStored | StatusRecord, true},
		{"full, empty queue", both, both.Tag, PutFull, true},
		{"refused", both, both.Tag, PutRefused, true},
		{"fetch only", fetchOnly, both.Tag, StatusRecord, true},
		{"put only", putOnly, both.Tag, PutStored, true},
		{"nothing asked", neither, both.Tag, PutNone, true},
		{"other tag", both, both.Tag + 1, PutStored, false},
		{"0x80 on a correct request", both, both.Tag, StatusBad, false},
		{"put outcome without a put", fetchOnly, both.Tag, PutStored, false},
		{"refusal without a put", fetchOnly, both.Tag, PutRefused, false},
		{"no put outcome for a put", both, both.Tag, PutNone, false},
		{"record without F", putOnly, both.Tag, PutStored | StatusRecord, false},
	} {
		r := Reply{Tag: c.tag, Status: c.status}
		if err := r.Answers(&c.req); (err == nil) != c.ok {
			t.Fatalf("%s: Answers = %v", c.name, err)
		}
	}
}

// the store keeps records as opaque bytes: the end-to-end layer stays out of
// the exit, and the exit stays out of the layer; secmem only for Secret
func TestImportsOnlyCrypto(t *testing.T) {
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range pkg.Imports {
		if strings.Contains(imp, ".") && imp != "github.com/jimichi-org/jimichi/crypto" && imp != "github.com/jimichi-org/jimichi/crypto/secmem" {
			t.Fatalf("mailbox imports %s", imp)
		}
	}
}

// records whether the transcript of a queue was hashed under Secret
type secretHash struct {
	jcrypto.CryptoProvider
	active []bool
}

func (s *secretHash) Hash(data ...[]byte) []byte {
	s.active = append(s.active, secmem.SecretActive())
	return s.CryptoProvider.Hash(data...)
}

// the identifier is QueueID's, and the hash that holds F runs under Secret
// exactly when the policy asks for it and the build can erase
func TestQueueIDSecret(t *testing.T) {
	policy := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(policy) })
	f := make([]byte, CapSize)
	for i := range f {
		f[i] = byte(i)
	}
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		for _, pol := range []secmem.Policy{secmem.Protected, {OffHeap: true, Lock: true, DontDump: true, Zero: true}} {
			if err := secmem.SetPolicy(pol); err != nil {
				t.Fatal(err)
			}
			p := &secretHash{CryptoProvider: providerOf(t, s)}
			want, err := QueueID(p.CryptoProvider, f)
			if err != nil {
				t.Fatal(err)
			}
			got, err := QueueIDSecret(p, f)
			if err != nil || got != want {
				t.Fatalf("%v under %v: QueueIDSecret = %x, %v; want %x", s, pol, got, err, want)
			}
			if len(p.active) != 1 || p.active[0] != (pol.Secret && secmem.SecretAvailable()) {
				t.Fatalf("%v under %v: hashed under Secret %v", s, pol, p.active)
			}
			if _, err := QueueIDSecret(p, f[:15]); !errors.Is(err, ErrCap) {
				t.Fatalf("%v: a short capability gave %v", s, err)
			}
		}
	}
}

// what the exit does on every request, without Secret: once F itself is
// cleared, the process holds no part of it
func TestQueueIDKeepsNoCapability(t *testing.T) {
	if !memscan.Available {
		t.Skip("the scan needs linux without the race detector")
	}
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p := providerOf(t, s)
		secret := memscan.NewSecret(CapSize)
		f := make([]byte, CapSize)
		secret.Put(f)
		release := memscan.Spread(func() {
			if _, err := QueueID(p, f); err != nil {
				t.Error(err)
			}
		})
		clear(f)
		n, guards, err := secret.Scan()
		release()
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%v: stepped over %d guard pages", s, guards)
		if n != 0 {
			t.Errorf("%v: QueueID left %d pieces of 8 bytes of F", s, n)
		}
	}
}

// the same through Deliver, which holds F on its way to the hash. A request of
// an unknown version is hashed like any other and refused before it is parsed,
// so no copy of a parsed Request is counted
func TestDeliverKeepsNoCapability(t *testing.T) {
	if !memscan.Available {
		t.Skip("the scan needs linux without the race detector")
	}
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		st, err := NewStore(providerOf(t, s), DefaultLimits(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		secret := memscan.NewSecret(CapSize)
		release := memscan.Spread(func() {
			// on the heap, as the payload is at the exit
			payload := bytes.Repeat([]byte{Version + 1}, RequestSize)
			secret.Put(payload[3 : 3+CapSize])
			st.Deliver(1, payload)
		})
		n, guards, err := secret.Scan()
		release()
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%v: stepped over %d guard pages", s, guards)
		if n != 0 {
			t.Errorf("%v: Deliver left %d pieces of 8 bytes of F", s, n)
		}
		if c := st.Stats(); c.Bad == 0 || c.Bad != c.Requests {
			t.Errorf("%v: %d of %d requests refused, want all", s, c.Bad, c.Requests)
		}
	}
}
