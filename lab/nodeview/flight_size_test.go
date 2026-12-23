package nodeview

import (
	"errors"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

func TestFlightSizeMatchesTheReassembler(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		if err := checkFlightSize(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	if err := checkFlightSize(99); !errors.Is(err, ErrInvalid) {
		t.Errorf("an unknown suite: %v, want %v", err, ErrInvalid)
	}
}
