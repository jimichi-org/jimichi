package crypto

import (
	"errors"
	"math"
)

var ErrLimit = errors.New("crypto: message limit of the key reached")

// the bound on what MGM gives away grows with the square of the messages under
// a key (RFC 9058); at this many of a frame each it is about 2^-60
const mgmMessages = 1 << 28

// how many messages no longer than a frame one AEAD key may process. A suite
// not known to do without a bound gets the one of MGM; MaxUint64 leaves the
// nonce as the only limit
func MessageLimit(s Suite) uint64 {
	if s == SuiteC25519 {
		return math.MaxUint64
	}
	return mgmMessages
}
