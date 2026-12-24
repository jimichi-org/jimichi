package leaktest

import (
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

func TestLeftNamesAGoroutineUntilItEnds(t *testing.T) {
	before := running()
	stop := make(chan struct{})
	go func() { <-stop }()
	extra := left(before, 20*time.Millisecond)
	if len(extra) != 1 || !strings.Contains(extra[0], "TestLeftNamesAGoroutineUntilItEnds") {
		t.Fatalf("one goroutine waits, left names %d: %q", len(extra), extra)
	}
	close(stop)
	if extra := left(before, settle); len(extra) != 0 {
		t.Fatalf("the goroutine ended, left still names %q", extra)
	}
}

// Keys embeds the provider, so a method added to the interface later would pass
// through uncounted: 13 buffers and one cipher come out of one call of each
// method, and TestKeysCountsEverySecret makes them all
func TestEverySecretOfTheProviderIsKnown(t *testing.T) {
	var buffers, ciphers int
	for m := range reflect.TypeFor[jcrypto.CryptoProvider]().Methods() {
		for out := range m.Type.Outs() {
			switch out {
			case reflect.TypeFor[*secmem.Buffer]():
				buffers++
			case reflect.TypeFor[jcrypto.AEAD]():
				ciphers++
			}
		}
	}
	if buffers != 13 || ciphers != 1 {
		t.Fatalf("the provider returns %d buffers and %d ciphers, want 13 and 1: count the new ones in Keys", buffers, ciphers)
	}
}

// each call of the provider that returns a secret adds the buffers it returns:
// two ephemeral keys, one NoiseDH and the two halves of NoiseKDF2, one Agree,
// one DeriveKey, one MixKey, one DerivePair, one PasswordKey and one signing key
// make 11, the KEM of c25519 3 more; one cipher
func TestKeysCountsEverySecret(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			p, err := suite.New(s)
			if err != nil {
				t.Fatal(err)
			}
			// fixed bytes, since a random secret may hold one a password must not
			password, err := secmem.New(8)
			if err != nil {
				t.Fatal(err)
			}
			defer password.Release()
			copy(password.Bytes(), "password")
			k := Track(p)
			base := Locked(t)
			var held []*secmem.Buffer
			keep := func(b *secmem.Buffer, err error) *secmem.Buffer {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
				held = append(held, b)
				return b
			}
			a, aPub, err := k.GenerateEphemeral()
			keep(a, err)
			b, bPub, err := k.GenerateEphemeral()
			keep(b, err)
			dh, err := k.NoiseDH(a, bPub)
			keep(dh, err)
			ck, first, err := k.NoiseKDF2(dh, dh)
			keep(ck, err)
			keep(first, err)
			ctx, err := jcrypto.NewContext(k, "leaktest", aPub, bPub)
			if err != nil {
				t.Fatal(err)
			}
			secret, err := k.Agree(a, bPub, ctx)
			keep(secret, err)
			key, err := k.DeriveKey(secret, "leaktest", ctx, k.KeySize())
			keep(key, err)
			keep(k.MixKey(secret, key, ctx))
			pair, _, err := k.DerivePair(secret, ctx)
			keep(pair, err)
			keep(k.PasswordKey(password, ctx))
			sign, _, err := k.GenerateSigning()
			keep(sign, err)
			want := 11
			if k.KEMInfo().Valid() {
				seed, pub, err := k.GenerateKEM()
				keep(seed, err)
				sent, ct, err := k.Encapsulate(pub)
				keep(sent, err)
				keep(k.Decapsulate(seed, ct))
				want += 3
			}
			c, err := k.NewAEAD(key)
			if err != nil {
				t.Fatal(err)
			}
			k.Expect(t, "with everything held", Count{want, 1})
			// each buffer has a page of its own
			if got, pages := Locked(t)-base, want*os.Getpagesize()/1024; runtime.GOOS == "linux" && got != pages {
				t.Errorf("the kernel holds %d KiB locked for %d buffers, want %d", got, want, pages)
			}
			for i, b := range held {
				b.Release()
				b.Release()
				k.Expect(t, "after a release", Count{want - i - 1, 1})
			}
			c.Destroy()
			c.Destroy()
			k.Expect(t, "after everything is released", Count{})
			if made := k.Made(); made != (Count{want, 1}) {
				t.Errorf("made %+v, want %d buffers and a cipher", made, want)
			}
			if got := Locked(t); got != base {
				t.Errorf("the kernel holds %d KiB locked, %d before", got, base)
			}
		})
	}
}
