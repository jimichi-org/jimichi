package noise

import (
	"errors"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

type asSuite struct {
	jcrypto.CryptoProvider
	suite jcrypto.Suite
}

func (p asSuite) Suite() jcrypto.Suite { return p.suite }

func providerOf(t *testing.T, s jcrypto.Suite) jcrypto.CryptoProvider {
	t.Helper()
	p, err := suite.New(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseKEM(t *testing.T) {
	for s, want := range map[string]KEM{"suite": KEMDefault, "none": KEMNone, "mlkem1024": KEMMLKEM1024} {
		if k, err := ParseKEM(s); err != nil || k != want || k.String() != s {
			t.Errorf("ParseKEM(%q) = %v, %v", s, k, err)
		}
	}
	for _, s := range []string{"", "MLKEM1024", "mlkem768", "None", " none", "KEM(3)"} {
		if _, err := ParseKEM(s); err == nil {
			t.Errorf("ParseKEM(%q) took it", s)
		}
	}
	var zero KEM
	if zero != KEMDefault {
		t.Error("the zero value is not the KEM of the suite")
	}
}

func TestResolveKEM(t *testing.T) {
	absent, known, foreign, broken, other := &jcrypto.KEMInfo{}, mlkem1024, mlkem1024, mlkem1024, jcrypto.Suite(9)
	foreign.Name, foreign.PublicKeySize, foreign.CiphertextSize = "MLKEM768", 1184, 1088
	resized := mlkem1024
	resized.PublicKeySize--
	broken.SecretSize = 0
	c, g := jcrypto.SuiteC25519, jcrypto.SuiteGOST
	for _, tc := range []struct {
		choice KEM
		suite  jcrypto.Suite
		info   *jcrypto.KEMInfo
		want   KEM
		err    error
	}{
		{KEMDefault, c, &known, KEMMLKEM1024, nil},
		{KEMDefault, c, absent, 0, jcrypto.ErrNoKEM},
		{KEMDefault, g, absent, KEMNone, nil},
		{KEMNone, c, absent, KEMNone, nil},
		{KEMNone, c, &known, KEMNone, nil},
		{KEMNone, c, &foreign, KEMNone, nil},
		{KEMNone, g, absent, KEMNone, nil},
		{KEMNone, g, &known, KEMNone, nil},
		{KEMMLKEM1024, c, &known, KEMMLKEM1024, nil},
		{KEMMLKEM1024, c, absent, 0, jcrypto.ErrNoKEM},
		{KEMMLKEM1024, g, absent, 0, jcrypto.ErrNoKEM},
		{KEMDefault, c, &foreign, 0, errKEMInfo},
		{KEMDefault, c, &resized, 0, errKEMInfo},
		{KEMDefault, g, &foreign, 0, errKEMInfo},
		{KEMDefault, g, &known, 0, errKEMInfo},
		{KEMMLKEM1024, c, &foreign, 0, errKEMInfo},
		{KEMMLKEM1024, g, &foreign, 0, errKEMInfo},
		{KEMMLKEM1024, g, &known, 0, errKEMInfo},
		{KEMDefault, c, &broken, 0, errKEMInfo},
		{KEMDefault, g, &broken, 0, errKEMInfo},
		{KEMNone, c, &broken, 0, errKEMInfo},
		{KEMNone, g, &broken, 0, errKEMInfo},
		{KEMMLKEM1024, c, &broken, 0, errKEMInfo},
		{KEMDefault, other, absent, 0, errKEMSuite},
		{KEMNone, other, absent, 0, errKEMSuite},
		{KEMNone, other, &known, 0, errKEMSuite},
		{KEMMLKEM1024, other, &known, 0, errKEMSuite},
		{KEMMLKEM1024 + 1, c, &known, 0, errKEMChoice},
	} {
		p := asSuite{&kemProvider{CryptoProvider: providerOf(t, c), info: tc.info}, tc.suite}
		if got, err := tc.choice.Resolve(p); got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s on suite %d with %q: %s, %v; want %s, %v", tc.choice, tc.suite, tc.info.Name, got, err, tc.want, tc.err)
		}
	}
	for s, want := range map[jcrypto.Suite]KEM{c: KEMMLKEM1024, g: KEMNone} {
		if got, err := KEMDefault.Resolve(providerOf(t, s)); got != want || err != nil {
			t.Errorf("%s: the default is %s, %v; want %s", s, got, err, want)
		}
	}
	if _, err := KEMNone.Resolve(nil); err == nil {
		t.Error("a missing provider resolved")
	}
}

func TestCheckKEM(t *testing.T) {
	c := providerOf(t, jcrypto.SuiteC25519)
	for _, k := range []KEM{KEMDefault, KEMMLKEM1024} {
		held := &faultProvider{CryptoProvider: c}
		p := &kemProvider{CryptoProvider: held}
		if err := CheckKEM(p, k); err != nil || p.calls() != [3]int{1, 1, 1} || held.live() != 0 {
			t.Errorf("%s: %v, calls %v, %d secrets live", k, err, p.calls(), held.live())
		}
	}
	if p := (&kemProvider{CryptoProvider: c}); CheckKEM(p, KEMNone) != nil || p.calls() != [3]int{} {
		t.Error("a handshake without the KEM checked it")
	}
	gost := providerOf(t, jcrypto.SuiteGOST)
	if err := CheckKEM(gost, KEMDefault); err != nil {
		t.Errorf("GOST: %v", err)
	}
	if err := CheckKEM(gost, KEMMLKEM1024); !errors.Is(err, jcrypto.ErrNoKEM) {
		t.Errorf("GOST with ML-KEM: %v, want %v", err, jcrypto.ErrNoKEM)
	}
	for _, op := range []string{"generateKEM", "encapsulate", "decapsulate"} {
		p := &faultProvider{CryptoProvider: c, op: op}
		if err := CheckKEM(p, KEMDefault); !errors.Is(err, faultError) || p.live() != 0 {
			t.Errorf("a failing %s: %v, %d secrets live", op, err, p.live())
		}
	}
	// implicit rejection: a KEM that damages its ciphertext reports no error
	held := &faultProvider{CryptoProvider: c}
	p := &kemProvider{CryptoProvider: held, sealed: func(k *secmem.Buffer, ct []byte) (*secmem.Buffer, []byte) { ct[9] ^= 1; return k, ct }}
	if err := CheckKEM(p, KEMDefault); !errors.Is(err, errKEMRound) || held.live() != 0 {
		t.Errorf("a KEM that disagrees with itself: %v, %d secrets live", err, held.live())
	}
	for _, n := range []int{0, 1, 31, 33} {
		held := &faultProvider{CryptoProvider: c}
		sized := func(k *secmem.Buffer) *secmem.Buffer {
			k.Release()
			if n == 0 {
				return nil
			}
			b, err := held.allocate(n)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		p := &kemProvider{CryptoProvider: held, opened: sized, sealed: func(k *secmem.Buffer, ct []byte) (*secmem.Buffer, []byte) { return sized(k), ct }}
		if err := CheckKEM(p, KEMDefault); !errors.Is(err, errKEMRound) || held.live() != 0 {
			t.Errorf("both sides agree on %d bytes: %v, %d secrets live", n, err, held.live())
		}
	}
}
