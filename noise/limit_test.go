package noise

import (
	"bytes"
	"errors"
	"math"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

// a key takes the messages its suite allows and then nothing, sealed or
// opened: the nonce stays where it was. A message that did not open is one of
// them. Limit 3, so of five attempts at each side the first three go through
func TestKeyStopsAtItsMessageLimit(t *testing.T) {
	for kind, limit := range map[jcrypto.Suite]uint64{jcrypto.SuiteGOST: 1 << 28, jcrypto.SuiteC25519: math.MaxUint64} {
		t.Run(kind.String(), func(t *testing.T) {
			p, err := suite.New(kind)
			if err != nil {
				t.Fatal(err)
			}
			key, err := secmem.New(p.KeySize())
			if err != nil {
				t.Fatal(err)
			}
			defer key.Release()
			state := func() *CipherState {
				c, err := newCipherState(p, key, 0, p.HandshakeInfo())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(c.Destroy)
				if c.limit != limit {
					t.Fatalf("a key takes %d messages, want %d", c.limit, limit)
				}
				c.limit = 3
				return c
			}
			send, recv, foreign := state(), state(), state()
			for i := range 5 {
				out, err := send.Encrypt(nil, []byte("frame"))
				if i >= 3 {
					if out != nil || !errors.Is(err, ErrLimit) || !errors.Is(err, jcrypto.ErrLimit) || errors.Is(err, ErrNonce) || send.nonce != 3 {
						t.Fatalf("message %d: %x, %v, nonce %d", i, out, err, send.nonce)
					}
					out = make([]byte, 21)
				} else if err != nil {
					t.Fatalf("message %d: %v", i, err)
				}
				if _, err := recv.Decrypt(nil, out); errors.Is(err, ErrLimit) != (i >= 3) || (err != nil) != (i >= 3) || recv.nonce != uint64(min(i+1, 3)) {
					t.Fatalf("message %d read: %v, nonce %d", i, err, recv.nonce)
				}
				if _, err := foreign.Decrypt(nil, make([]byte, 21)); err == nil || errors.Is(err, ErrLimit) != (i >= 3) || foreign.nonce != 0 {
					t.Fatalf("foreign message %d: %v, nonce %d", i, err, foreign.nonce)
				}
			}
		})
	}
}

// the nonce a frame key is changed under is that of no frame: the bytes before
// the number are zero in every frame and are not in it
func TestRekeyNonceIsNoFrameNonce(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		r := providertest.RekeyNoncesOf(s).Link
		head := len(r) - 8
		if bytes.Equal(r[:head], make([]byte, head)) {
			t.Fatalf("%v: %x has the shape of a frame nonce", s, r)
		}
		for _, n := range []uint64{0, 1, 1 << 63, math.MaxUint64} {
			if f := cipherNonce(len(r), n); !bytes.Equal(f[:head], make([]byte, head)) {
				t.Fatalf("%v: frame %d has the nonce %x", s, n, f)
			}
		}
	}
}
