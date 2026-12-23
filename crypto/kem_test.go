package crypto_test

import (
	"strings"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

// the zero value says that a suite has no KEM; one that is neither zero nor
// valid is a provider error, so every single field has to count
func TestKEMInfoValid(t *testing.T) {
	good := jcrypto.KEMInfo{Name: "MLKEM1024", PrivateKeySize: 64, PublicKeySize: 1568, CiphertextSize: 1568, SecretSize: 32}
	if !good.Valid() {
		t.Fatalf("%+v refused", good)
	}
	for name, spoil := range map[string]func(*jcrypto.KEMInfo){
		"the zero value":          func(k *jcrypto.KEMInfo) { *k = jcrypto.KEMInfo{} },
		"no name":                 func(k *jcrypto.KEMInfo) { k.Name = "" },
		"a separator in the name": func(k *jcrypto.KEMInfo) { k.Name = "MLKEM_1024" },
		"a name past 64 bytes":    func(k *jcrypto.KEMInfo) { k.Name = strings.Repeat("a", 65) },
		"no private key":          func(k *jcrypto.KEMInfo) { k.PrivateKeySize = 0 },
		"no public key":           func(k *jcrypto.KEMInfo) { k.PublicKeySize = 0 },
		"a negative ciphertext":   func(k *jcrypto.KEMInfo) { k.CiphertextSize = -1 },
		"a short secret":          func(k *jcrypto.KEMInfo) { k.SecretSize = 31 },
		"a long secret":           func(k *jcrypto.KEMInfo) { k.SecretSize = 64 },
	} {
		k := good
		spoil(&k)
		if k.Valid() {
			t.Errorf("%s: %+v is valid", name, k)
		}
	}
}
