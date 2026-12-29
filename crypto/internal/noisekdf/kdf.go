package noisekdf

import (
	"hash"
	"io"

	"golang.org/x/crypto/hkdf"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

func Pair(h func() hash.Hash, ck, input *secmem.Buffer, allocate func(int) (*secmem.Buffer, error)) (*secmem.Buffer, *secmem.Buffer, error) {
	if ck == nil || ck.Len() != 32 || input != nil && input.Len() != 32 {
		return nil, nil, jcrypto.ErrBadKeySize
	}
	first, err := allocate(32)
	if err != nil {
		return nil, nil, err
	}
	second, err := allocate(32)
	if err != nil {
		first.Release()
		return nil, nil, err
	}
	secmem.Secret(func() {
		var ikm []byte
		if input != nil {
			ikm = input.Bytes()
		}
		err = derive(h, ck.Bytes(), ikm, nil, first.Bytes(), second.Bytes())
	})
	if err != nil {
		first.Release()
		second.Release()
		return nil, nil, err
	}
	return first, second, nil
}

func derive(h func() hash.Hash, salt, input, info, first, second []byte) error {
	prk := hkdf.Extract(h, input, salt)
	defer secmem.Zero(prk)
	r := hkdf.Expand(h, prk, info)
	if _, err := io.ReadFull(r, first); err != nil {
		return err
	}
	_, err := io.ReadFull(r, second)
	return err
}
