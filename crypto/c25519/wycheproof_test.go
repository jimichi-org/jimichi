package c25519_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

type wycheproofCase struct {
	ID              int `json:"tcId"`
	Comment, Result string
	Flags           []string

	Public, Private, Shared string
	PK, SK, Msg, Sig        string
	Key, IV, AAD, CT, Tag   string
}

// the fields and the results are those of Wycheproof; its license and source are
// in the file, and so is the origin of the vectors that are not from it
func readWycheproof(t *testing.T, name string, want int) []wycheproofCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Tests []wycheproofCase }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Tests) != want {
		t.Fatalf("%s: %d cases, want %d", name, len(file.Tests), want)
	}
	return file.Tests
}

func lockedKey(t *testing.T, s string) *secmem.Buffer {
	t.Helper()
	b, err := secmem.NewFrom(unhex(t, s))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Release)
	return b
}

// "acceptable" leaves a key on the twist, a second encoding and a zero result to
// the implementation: this one takes the first two and refuses the third
func TestWycheproofX25519(t *testing.T) {
	p := c25519.New()
	refused := 0
	for _, c := range readWycheproof(t, "wycheproof/x25519.json", 87) {
		if c.Result != "valid" && c.Result != "acceptable" {
			t.Fatalf("%d: result %q", c.ID, c.Result)
		}
		want := unhex(t, c.Shared)
		got, err := p.NoiseDH(lockedKey(t, c.Private), unhex(t, c.Public))
		if bytes.Equal(want, make([]byte, 32)) {
			refused++
			if !errors.Is(err, jcrypto.ErrBadPublicKey) {
				t.Errorf("%d %s: a shared secret of zeroes gave %v", c.ID, c.Comment, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%d %s: %v", c.ID, c.Comment, err)
			continue
		}
		if !bytes.Equal(got.Bytes(), want) {
			t.Errorf("%d %s: another shared secret", c.ID, c.Comment)
		}
		got.Release()
	}
	if refused == 0 {
		t.Fatal("no case with a shared secret of zeroes")
	}
}

func TestWycheproofEd25519(t *testing.T) {
	p := c25519.New()
	for _, c := range readWycheproof(t, "wycheproof/ed25519.json", 145) {
		pk, msg, sig := unhex(t, c.PK), unhex(t, c.Msg), unhex(t, c.Sig)
		if got := p.Verify(pk, msg, sig); got != (c.Result == "valid") {
			t.Errorf("%d %s: Verify = %v, want %s", c.ID, c.Comment, got, c.Result)
		}
		if c.Result != "valid" {
			continue
		}
		got, err := p.Sign(lockedKey(t, c.SK+c.PK), msg)
		if err != nil || !bytes.Equal(got, sig) {
			t.Errorf("%d %s: another signature, %v", c.ID, c.Comment, err)
		}
	}
}

func TestXChaCha20Poly1305KnownAnswer(t *testing.T) {
	p := c25519.New()
	for _, c := range readWycheproof(t, "xchacha20_poly1305.json", 71) {
		a, err := p.NewAEAD(lockedKey(t, c.Key))
		if err != nil {
			t.Fatal(err)
		}
		nonce, ad, msg := unhex(t, c.IV), unhex(t, c.AAD), unhex(t, c.Msg)
		sealed := unhex(t, c.CT+c.Tag)
		opened, err := a.Open(nil, nonce, sealed, ad)
		if c.Result == "valid" {
			if err != nil || !bytes.Equal(opened, msg) {
				t.Errorf("%d %s: Open gave another message, %v", c.ID, c.Comment, err)
			}
			if !bytes.Equal(a.Seal(nil, nonce, msg, ad), sealed) {
				t.Errorf("%d %s: Seal gave other bytes", c.ID, c.Comment)
			}
		} else if !errors.Is(err, jcrypto.ErrOpen) || opened != nil {
			t.Errorf("%d %s: Open = %v, want ErrOpen", c.ID, c.Comment, err)
		}
		a.Destroy()
	}
}
