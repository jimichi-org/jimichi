package c25519

import (
	"crypto/mlkem"
	"crypto/subtle"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"unsafe"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// the struct behind mlkem.DecapsulationKey1024: d, z, two hashes, t, A and s
const expandedKEMSize = 12416

var errKEMLayout = errors.New("c25519: crypto/mlkem key layout changed")

func (p *Provider) KEMInfo() jcrypto.KEMInfo {
	return jcrypto.KEMInfo{Name: "MLKEM1024", PrivateKeySize: mlkem.SeedSize, PublicKeySize: mlkem.EncapsulationKeySize1024,
		CiphertextSize: mlkem.CiphertextSize1024, SecretSize: mlkem.SharedKeySize}
}

func (p *Provider) GenerateKEM() (*secmem.Buffer, []byte, error) {
	priv, err := p.noiseBuffer(mlkem.SeedSize)
	if err != nil {
		return nil, nil, err
	}
	pub := make([]byte, mlkem.EncapsulationKeySize1024)
	secmem.Secret(func() {
		if err = readRandom(priv.Bytes()); err != nil {
			return
		}
		key, raw, e := expandKEM(priv.Bytes())
		if e != nil {
			err = e
			return
		}
		copy(pub, key.EncapsulationKey().Bytes())
		secmem.Zero(raw)
	})
	if err != nil {
		priv.Release()
		return nil, nil, err
	}
	return priv, pub, nil
}

func (p *Provider) Encapsulate(peerPub []byte) (*secmem.Buffer, []byte, error) {
	if len(peerPub) != mlkem.EncapsulationKeySize1024 {
		return nil, nil, jcrypto.ErrBadPublicKey
	}
	out, err := p.noiseBuffer(mlkem.SharedKeySize)
	if err != nil {
		return nil, nil, err
	}
	ciphertext := make([]byte, mlkem.CiphertextSize1024)
	secmem.Secret(func() {
		ek, e := mlkem.NewEncapsulationKey1024(peerPub)
		if e != nil {
			err = fmt.Errorf("%w: %v", jcrypto.ErrBadPublicKey, e)
			return
		}
		shared, ct := kemEncapsulate(ek)
		copy(out.Bytes(), shared)
		copy(ciphertext, ct)
		// past its length the slice holds the randomness of the encryption
		secmem.Zero(shared[:cap(shared)])
	})
	if err != nil {
		out.Release()
		return nil, nil, err
	}
	return out, ciphertext, nil
}

func (p *Provider) Decapsulate(priv *secmem.Buffer, ciphertext []byte) (*secmem.Buffer, error) {
	if priv == nil || priv.Len() != mlkem.SeedSize {
		return nil, jcrypto.ErrBadKeySize
	}
	if len(ciphertext) != mlkem.CiphertextSize1024 {
		return nil, jcrypto.ErrBadCiphertext
	}
	out, err := p.noiseBuffer(mlkem.SharedKeySize)
	if err != nil {
		return nil, err
	}
	secmem.Secret(func() {
		key, raw, e := expandKEM(priv.Bytes())
		if e != nil {
			err = e
			return
		}
		defer secmem.Zero(raw)
		shared, e := kemDecapsulate(key, ciphertext)
		if e != nil {
			err = fmt.Errorf("c25519: decapsulate: %w", e)
			return
		}
		copy(out.Bytes(), shared)
		secmem.Zero(shared[:cap(shared)])
	})
	return made(out, err)
}

// variables so an internal test can see what the library leaves on the heap and
// set the randomness of a vector
var (
	newKEMKey      = mlkem.NewDecapsulationKey1024
	kemEncapsulate = (*mlkem.EncapsulationKey1024).Encapsulate
	kemDecapsulate = (*mlkem.DecapsulationKey1024).Decapsulate
)

// a variable so an internal test can see a changed layout refused
var kemLayout = sync.OnceValue(func() bool {
	return kemLayoutOf(reflect.TypeFor[mlkem.DecapsulationKey1024]())
})

func kemLayoutOf(t reflect.Type) bool {
	if t.Kind() != reflect.Struct || t.NumField() != 1 || t.Field(0).Type.Kind() != reflect.Pointer {
		return false
	}
	s := t.Field(0).Type.Elem()
	return s.Kind() == reflect.Struct && s.Name() == "DecapsulationKey1024" &&
		s.PkgPath() == "crypto/internal/fips140/mlkem" && s.Size() == expandedKEMSize
}

// raw is the memory of the expanded key, for the caller to clear: the library
// offers no way to. The type is checked before there is a key to leave behind
func expandKEM(seed []byte) (key *mlkem.DecapsulationKey1024, raw []byte, err error) {
	if !kemLayout() {
		return nil, nil, errKEMLayout
	}
	key, err = newKEMKey(seed)
	if err != nil {
		return nil, nil, fmt.Errorf("c25519: expand KEM key: %w", err)
	}
	raw = unsafe.Slice((*byte)(reflect.ValueOf(key).Elem().Field(0).UnsafePointer()), expandedKEMSize)
	if subtle.ConstantTimeCompare(raw[:mlkem.SeedSize], seed) != 1 {
		secmem.Zero(raw)
		return nil, nil, errKEMLayout
	}
	return key, raw, nil
}
