package noise

import (
	"errors"
	"fmt"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

// the KEM a KK, NK or NN handshake adds. Both sides must be set alike: nothing
// is negotiated, and a side never retries without the KEM
type KEM uint8

const (
	// the KEM of the suite, none on GOST; c25519 without one is an error
	KEMDefault KEM = iota
	KEMNone
	KEMMLKEM1024
)

var mlkem1024 = jcrypto.KEMInfo{Name: "MLKEM1024", PrivateKeySize: 64, PublicKeySize: 1568, CiphertextSize: 1568, SecretSize: 32}

var (
	errKEMInfo   = errors.New("noise: the provider reports a KEM the handshake does not know")
	errKEMSuite  = errors.New("noise: no KEM is defined for the suite")
	errKEMChoice = errors.New("noise: unknown KEM choice")
	errKEMRound  = errors.New("noise: the KEM does not agree with itself")
)

func (k KEM) String() string {
	switch k {
	case KEMDefault:
		return "suite"
	case KEMNone:
		return "none"
	case KEMMLKEM1024:
		return "mlkem1024"
	}
	return fmt.Sprintf("KEM(%d)", uint8(k))
}

func ParseKEM(s string) (KEM, error) {
	for _, k := range []KEM{KEMDefault, KEMNone, KEMMLKEM1024} {
		if s == k.String() {
			return k, nil
		}
	}
	return 0, fmt.Errorf("%q: want suite, mlkem1024 or none", s)
}

// KEMNone or KEMMLKEM1024. The suite decides and not what the provider reports
// alone, so a c25519 provider that lost its KEM is an error and never a
// classical handshake
func (k KEM) Resolve(p jcrypto.CryptoProvider) (KEM, error) {
	if p == nil {
		return 0, ErrConfig
	}
	info, absent := p.KEMInfo(), jcrypto.KEMInfo{}
	suite := p.Suite()
	switch {
	case k > KEMMLKEM1024:
		return 0, errKEMChoice
	case suite != jcrypto.SuiteC25519 && suite != jcrypto.SuiteGOST:
		return 0, errKEMSuite
	case info != absent && !info.Valid():
		return 0, errKEMInfo
	case k == KEMNone:
		return KEMNone, nil
	case info == absent && suite == jcrypto.SuiteGOST && k == KEMDefault:
		return KEMNone, nil
	case info == absent:
		return 0, jcrypto.ErrNoKEM
	case info != mlkem1024 || suite != jcrypto.SuiteC25519:
		return 0, errKEMInfo
	}
	return KEMMLKEM1024, nil
}

// CheckKEM runs one exchange with itself, so a library that does not work is
// found before a process has any key
func CheckKEM(p jcrypto.CryptoProvider, k KEM) error {
	k, err := k.Resolve(p)
	if err != nil || k == KEMNone {
		return err
	}
	priv, pub, err := p.GenerateKEM()
	if err != nil {
		return err
	}
	if priv == nil {
		return errKEMRound
	}
	defer priv.Release()
	sent, ct, err := p.Encapsulate(pub)
	if err != nil {
		return err
	}
	if sent == nil {
		return errKEMRound
	}
	defer sent.Release()
	got, err := p.Decapsulate(priv, ct)
	if err != nil {
		return err
	}
	if got == nil {
		return errKEMRound
	}
	defer got.Release()
	// two short secrets can be equal as well
	if len(got.Bytes()) != mlkem1024.SecretSize || !got.Equal(sent) {
		return errKEMRound
	}
	return nil
}
