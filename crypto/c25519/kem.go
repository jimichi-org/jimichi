package c25519

import (
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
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
	if _, err := io.ReadFull(rand.Reader, priv.Bytes()); err != nil {
		priv.Release()
		return nil, nil, fmt.Errorf("c25519: read random: %w", err)
	}
	key, raw, err := expandKEM(priv.Bytes())
	if err != nil {
		priv.Release()
		return nil, nil, err
	}
	defer secmem.Zero(raw)
	return priv, key.EncapsulationKey().Bytes(), nil
}

func (p *Provider) Encapsulate(peerPub []byte) (*secmem.Buffer, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey1024(peerPub)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", jcrypto.ErrBadPublicKey, err)
	}
	out, err := p.noiseBuffer(mlkem.SharedKeySize)
	if err != nil {
		return nil, nil, err
	}
	shared, ciphertext := kemEncapsulate(ek)
	// past its length the slice holds the randomness of the encryption
	defer secmem.Zero(shared[:cap(shared)])
	copy(out.Bytes(), shared)
	return out, ciphertext, nil
}

func (p *Provider) Decapsulate(priv *secmem.Buffer, ciphertext []byte) (*secmem.Buffer, error) {
	if priv == nil || len(priv.Bytes()) != mlkem.SeedSize {
		return nil, jcrypto.ErrBadKeySize
	}
	if len(ciphertext) != mlkem.CiphertextSize1024 {
		return nil, jcrypto.ErrBadCiphertext
	}
	out, err := p.noiseBuffer(mlkem.SharedKeySize)
	if err != nil {
		return nil, err
	}
	key, raw, err := expandKEM(priv.Bytes())
	if err != nil {
		out.Release()
		return nil, err
	}
	defer secmem.Zero(raw)
	shared, err := kemDecapsulate(key, ciphertext)
	if err != nil {
		out.Release()
		return nil, fmt.Errorf("c25519: decapsulate: %w", err)
	}
	defer secmem.Zero(shared[:cap(shared)])
	copy(out.Bytes(), shared)
	return out, nil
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
