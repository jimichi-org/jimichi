package vault

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// an area sealed by whoever holds the password opens only in the one form
// fillContent writes: a length of 1 to MaxContent and zeroes after the content
func FuzzOpenContent(f *testing.F) {
	f.Add([]byte{0, 4, 'c', 'a', 'r', 'd'}, []byte{})
	f.Add([]byte{0, 4, 'c', 'a', 'r', 'd', 0, 1}, []byte{})
	f.Add([]byte{0, 0}, []byte{})
	f.Add([]byte{MaxContent >> 8, MaxContent & 0xff}, []byte{1})
	f.Add([]byte{0xff, 0xff}, []byte{})
	p := cheap{provider(f, suites[0])}
	pw := password(f, "fuzz")
	seed, own := fixedFile(f, p, "fuzz", []byte("seed content"))
	w, err := passwordKey(p, seed[:SaltSize], pw)
	if err != nil {
		f.Fatal(err)
	}
	defer w.Release()
	k, err := volumeKey(p, w, seed[:SaltSize], own)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(k.Release)
	f.Fuzz(func(t *testing.T, head, tail []byte) {
		plain := make([]byte, plainSize)
		copy(plain, head)
		if len(tail) > 0 {
			copy(plain[max(0, plainSize-len(tail)):], tail)
		}
		file := bytes.Clone(seed)
		if err := sealArea(p, k, own, seq(0x20, rSize), plain, areaOf(file, own)); err != nil {
			t.Fatal(err)
		}
		n := int(plain[0])<<8 | int(plain[1])
		canonical := n > 0 && n <= MaxContent && len(bytes.Trim(plain[min(plainSize, lenSize+n):], "\x00")) == 0
		v, s, err := open(p, file, pw)
		if canonical != (err == nil) {
			t.Fatalf("a length of %d is canonical: %v, open says %v", n, canonical, err)
		}
		if err != nil {
			if v != nil || !errors.Is(err, ErrCorrupt) {
				t.Fatalf("refused with %v", err)
			}
			return
		}
		defer v.Close()
		again, err := secmem.New(plainSize)
		if err != nil {
			t.Fatal(err)
		}
		defer again.Release()
		if _, err := fillContent(again.Bytes(), nil, content(v.Content())); err != nil || s != own || !bytes.Equal(again.Bytes(), plain) {
			t.Fatalf("%d bytes of area %d seal again as other bytes: %v", len(v.Content()), s, err)
		}
	})
}
