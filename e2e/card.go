package e2e

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/pki"
)

const (
	cardClassical = 1
	cardWithKEM   = 2
	// the byte of ML-KEM-1024 on the wire, apart from the numbers of noise.KEM
	cardMLKEM1024 = 1
	exchangeCard  = "e2e/card"
)

var (
	ErrCard    = errors.New("e2e: bad contact card")
	ErrCardKEM = fmt.Errorf("%w: the contact has another KEM choice", ErrCard)
)

// the agreement key length is a part of the card format, so a card decodes
// without a provider; a test holds it equal to wire.PublicKeySize
var staticSize = map[jcrypto.Suite]int{
	jcrypto.SuiteGOST:   64,
	jcrypto.SuiteC25519: 32,
}

// the KEM of the handshake a card asks for
type KEM = noise.KEM

const (
	KEMNone      = noise.KEMNone
	KEMMLKEM1024 = noise.KEMMLKEM1024
)

type Card struct {
	Suite jcrypto.Suite
	// KEMNone or KEMMLKEM1024; the zero value is no card
	KEM     KEM
	Mailbox string
	Queue   [QueueSize]byte
	Static  []byte
}

// u8 version | u8 suite | u8 KEM in version 2 only | u8 len(mailbox) | mailbox |
// queue | static key. Without a choice of the KEM the version is 0, which no
// parser takes
func (c Card) Bytes() []byte {
	b := make([]byte, 0, 4+len(c.Mailbox)+QueueSize+len(c.Static))
	switch c.KEM {
	case KEMNone:
		b = append(b, cardClassical, byte(c.Suite))
	case KEMMLKEM1024:
		b = append(b, cardWithKEM, byte(c.Suite), cardMLKEM1024)
	default:
		b = append(b, 0, byte(c.Suite))
	}
	b = append(b, byte(len(c.Mailbox)))
	b = append(b, c.Mailbox...)
	b = append(b, c.Queue[:]...)
	return append(b, c.Static...)
}

func (c Card) String() string {
	return c.Suite.String() + ":" + base64.StdEncoding.EncodeToString(c.Bytes())
}

func (c Card) valid() bool {
	size, ok := staticSize[c.Suite]
	ok = ok && (c.KEM == KEMNone || c.KEM == KEMMLKEM1024 && c.Suite == jcrypto.SuiteC25519)
	return ok && pki.ValidAddr(c.Mailbox) && c.Queue != [QueueSize]byte{} && len(c.Static) == size
}

// only the canonical encoding decodes: no trailing bytes, a known suite, a
// mailbox address as pki spells it and a queue that is not all zeroes
func DecodeCard(b []byte) (Card, error) {
	if len(b) < 4 {
		return Card{}, ErrCard
	}
	c, rest := Card{Suite: jcrypto.Suite(b[1])}, b[2:]
	switch {
	case b[0] == cardClassical:
		c.KEM = KEMNone
	case b[0] == cardWithKEM && b[2] == cardMLKEM1024:
		c.KEM, rest = KEMMLKEM1024, b[3:]
	default:
		return Card{}, ErrCard
	}
	n, rest := int(rest[0]), rest[1:]
	size, ok := staticSize[c.Suite]
	if !ok || len(rest) != n+QueueSize+size {
		return Card{}, ErrCard
	}
	c.Mailbox = string(rest[:n])
	copy(c.Queue[:], rest[n:])
	c.Static = bytes.Clone(rest[n+QueueSize:])
	if !c.valid() {
		return Card{}, ErrCard
	}
	return c, nil
}

// "<suite>:<base64 with padding>", the suite named in the prefix and in the
// card the same
func ParseCard(s string) (Card, error) {
	name, enc, ok := strings.Cut(s, ":")
	if !ok {
		return Card{}, ErrCard
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(enc)
	if err != nil {
		return Card{}, ErrCard
	}
	c, err := DecodeCard(raw)
	if err != nil || c.Suite.String() != name {
		return Card{}, ErrCard
	}
	// the decoder skips line breaks, so only a round trip proves the one spelling
	if c.String() != s {
		return Card{}, ErrCard
	}
	return c, nil
}

// the whole transcript hash: a short fingerprint could be matched by a key
// ground out for the purpose
func CardHash(p jcrypto.CryptoProvider, c Card) ([]byte, error) {
	if p == nil || c.Suite != p.Suite() || !c.valid() {
		return nil, ErrCard
	}
	ctx, err := jcrypto.NewContext(p, exchangeCard, c.Bytes())
	if err != nil {
		return nil, err
	}
	return ctx.Sum(), nil
}

func (c Card) equal(o Card) bool { return bytes.Equal(c.Bytes(), o.Bytes()) }
