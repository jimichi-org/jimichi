package gost

import (
	"crypto/pbkdf2"
	"fmt"
	"unsafe"

	"github.com/pedroalbanese/gogost/gost34112012512"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// targets the core-seconds per guess of Argon2id in c25519; LIMITATIONS has the measured ratio;
// the count belongs to the purpose password/1
const passwordIterations = 2600

// PBKDF2 with HMAC_GOSTR3411_2012_512 (R 50.1.111-2016), since the suite has
// no memory-hard function; 32 bytes are the start of block T_1
func (p *Provider) PasswordKey(password *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, error) {
	var pw []byte
	if password != nil {
		pw = password.Bytes()
	}
	if !jcrypto.ValidPassword(pw) {
		return nil, jcrypto.ErrBadPassword
	}
	if !p.owns(ctx) {
		return nil, jcrypto.ErrBadContext
	}
	label, err := jcrypto.Label(p.Suite(), "password/1")
	if err != nil {
		return nil, err
	}
	salt := append(append(label, 0x00), ctx.Sum()...)
	// before Secret: what Secret allocates is erased once freed, the key must
	// outlive it
	out, err := secmem.New(keySize)
	if err != nil {
		return nil, err
	}
	// after Secret returns: the forced collection erases what the stretch left
	defer secmem.ReturnFreed()
	secmem.Secret(func() {
		key, e := pbkdf2Streebog(pw, salt, passwordIterations, keySize)
		if e != nil {
			err = e
			return
		}
		copy(out.Bytes(), key)
		// the library returns the start of the whole block T_1, whose tail
		// checks a password guess as well as the key does
		secmem.Zero(key[:cap(key)])
	})
	if err != nil {
		out.Release()
		return nil, fmt.Errorf("gost: pbkdf2: %w", err)
	}
	return out, nil
}

// a variable so an internal test can see what goes into the stretch and what
// is left of its output. The string views the caller's bytes, yet crypto/pbkdf2
// copies it into a []byte for the HMAC key and every HMAC state holds it XOR
// ipad: those copies are made under Secret. Under GODEBUG=fips140=only it
// refuses Streebog
var pbkdf2Streebog = func(password, salt []byte, iter, size int) ([]byte, error) {
	view := unsafe.String(unsafe.SliceData(password), len(password))
	return pbkdf2.Key(gost34112012512.New, view, salt, iter, size)
}
