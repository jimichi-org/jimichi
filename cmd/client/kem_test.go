package main

import (
	"log"
	"strings"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// a KEM whose two halves disagree: the library reports no error, so only the
// check of the start tells
type damagedKEM struct{ jcrypto.CryptoProvider }

func (p damagedKEM) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	k, ct, err := p.CryptoProvider.Encapsulate(pub)
	if err == nil {
		ct[0] ^= 1
	}
	return k, ct, err
}

func (p damagedKEM) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	panic("a key was made before the KEM was checked")
}

// a bad choice is a flag error, code 2, and a KEM that does not work code 1,
// both before the flags that name nodes are looked at; the link comes first
func TestPreludeChecksTheKEMs(t *testing.T) {
	before, policy := newProvider, secmem.CurrentPolicy()
	t.Cleanup(func() { newProvider = before; _ = secmem.SetPolicy(policy) })
	for _, tc := range []struct {
		suite, link, e2e string
		damaged          bool
		code             int
		line             string
	}{
		{"gost", "mlkem1024", "suite", false, exitFlags, "-link-kem mlkem1024 on suite gost: " + jcrypto.ErrNoKEM.Error()},
		{"gost", "suite", "mlkem1024", false, exitFlags, "-e2e-kem mlkem1024 on suite gost: " + jcrypto.ErrNoKEM.Error()},
		{"gost", "suite", "suite", false, exitFlags, "no nodes given"},
		{"gost", "suite", "none", false, exitFlags, "no nodes given"},
		{"c25519", "x25519", "suite", false, exitFlags, `-link-kem "x25519": want suite, mlkem1024 or none`},
		{"c25519", "suite", "mlkem768", false, exitFlags, `-e2e-kem "mlkem768": want suite, mlkem1024 or none`},
		{"c25519", "suite", "suite", true, 1, "link KEM: noise: the KEM does not agree with itself"},
		{"c25519", "none", "suite", true, 1, "WARNING: -link-kem none, a link recorded today opens once X25519 falls\ne2e KEM: noise: the KEM does not agree with itself"},
		{"c25519", "none", "none", true, exitFlags, "WARNING: -link-kem none, a link recorded today opens once X25519 falls\nWARNING: -e2e-kem none, a conversation recorded today opens once X25519 falls\nno nodes given"},
		{"c25519", "suite", "none", false, exitFlags, "WARNING: -e2e-kem none, a conversation recorded today opens once X25519 falls\nno nodes given"},
		{"c25519", "suite", "suite", false, exitFlags, "no nodes given"},
		{"c25519", "mlkem1024", "mlkem1024", false, exitFlags, "no nodes given"},
	} {
		newProvider = func(s jcrypto.Suite) (jcrypto.CryptoProvider, error) {
			p, err := before(s)
			if tc.damaged {
				p = damagedKEM{p}
			}
			return p, err
		}
		var out logBuffer
		set, code := prelude(peerFlags{keymem: "none", suite: tc.suite, linkKEM: tc.link, e2eKEM: tc.e2e}, log.New(&out, "", 0))
		want := tc.line
		// on a host with swap the memory policy comes first, with its warning
		if notice := secmem.SwapNotice(secmem.Baseline); notice != "" {
			want = notice + "\n" + want
		}
		if set != nil || code != tc.code || strings.TrimSpace(out.String()) != want {
			t.Errorf("-suite %s -link-kem %s -e2e-kem %s: code %d, %q; want %d, %q", tc.suite, tc.link, tc.e2e, code, out.String(), tc.code, want)
		}
	}
}
