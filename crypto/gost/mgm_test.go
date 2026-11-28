package gost

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/pedroalbanese/gogost/gost3412128"
	"github.com/pedroalbanese/gogost/mgm"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// the cell size of wire, the longest input the cell path seals
const cellSize = 512

// the AEAD on the table cipher against MGM on gogost's cipher, which the
// provider used before: byte-identical Seal output, and the same Open result
// for the other side's ciphertext, a corrupted one and a wrong ad. MGM refuses
// an input with neither text nor ad, so that pair is left out
func TestAEADMatchesGogostMGM(t *testing.T) {
	lengths := []int{0, 1, 15, 16, 17, cellSize}
	for _, adLen := range lengths {
		for _, ptLen := range lengths {
			if adLen == 0 && ptLen == 0 {
				continue
			}
			t.Run(fmt.Sprintf("ad=%d/pt=%d", adLen, ptLen), func(t *testing.T) {
				for trial := range 20 {
					compareMGM(t, adLen, ptLen, trial%2 == 1)
				}
			})
		}
	}
}

func compareMGM(t *testing.T, adLen, ptLen int, prefix bool) {
	t.Helper()
	raw := random(t, keySize)
	key, err := secmem.NewFrom(bytes.Clone(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer key.Release()
	a, err := New().NewAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Destroy()
	ref, err := mgm.NewMGM(gost3412128.NewCipher(raw), tagSize)
	if err != nil {
		t.Fatal(err)
	}
	nonce := random(t, nonceSize)
	nonce[0] &= 0x7f
	ad, pt := random(t, adLen), random(t, ptLen)
	var dst []byte
	if prefix {
		dst = random(t, 7)
	}

	got := a.Seal(bytes.Clone(dst), nonce, pt, ad)
	want := ref.Seal(bytes.Clone(dst), nonce, pt, ad)
	if !bytes.Equal(got, want) {
		t.Fatalf("key %x nonce %x: Seal\n%x\ngogost\n%x", raw, nonce, got, want)
	}
	sealed := got[len(dst):]
	opened, err := a.Open(nil, nonce, sealed, ad)
	refOpened, refErr := ref.Open(nil, nonce, sealed, ad)
	if err != nil || refErr != nil || !bytes.Equal(opened, pt) || !bytes.Equal(refOpened, pt) {
		t.Fatalf("key %x nonce %x: Open %v, gogost %v", raw, nonce, err, refErr)
	}

	bad := bytes.Clone(sealed)
	r := random(t, 3)
	bad[(int(r[0])<<8|int(r[1]))%len(bad)] ^= 1 << (r[2] % 8)
	if _, err := a.Open(nil, nonce, bad, ad); err == nil {
		t.Fatal("Open took a corrupted ciphertext")
	}
	if _, err := ref.Open(nil, nonce, bad, ad); err == nil {
		t.Fatal("gogost took a corrupted ciphertext")
	}
	tag := bytes.Clone(sealed)
	tag[len(tag)-1-int(r[0])%tagSize] ^= 1 << (r[1] % 8)
	if _, err := a.Open(nil, nonce, tag, ad); err == nil {
		t.Fatal("Open took a corrupted tag")
	}
	if _, err := ref.Open(nil, nonce, tag, ad); err == nil {
		t.Fatal("gogost took a corrupted tag")
	}
	if adLen > 0 {
		wrong := bytes.Clone(ad)
		wrong[0] ^= 0x80
		_, err := a.Open(nil, nonce, sealed, wrong)
		_, refErr := ref.Open(nil, nonce, sealed, wrong)
		if err == nil || refErr == nil {
			t.Fatalf("a wrong ad opened: %v, gogost %v", err, refErr)
		}
	}
}

func random(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}
