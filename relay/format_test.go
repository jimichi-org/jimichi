package relay

import (
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/wire"
)

// HelloFormat is what a KEM choice puts into a handshake message, written out
// here and not asked of link: the version byte, which the envelope hides, and
// the size, which is one for all. The default is hybrid on c25519 and
// classical on GOST
func HelloFormat(p jcrypto.CryptoProvider, k link.KEM) (version byte, size int) {
	if k == link.KEMMLKEM1024 || k == link.KEMDefault && p.Suite() == jcrypto.SuiteC25519 {
		return 7, 2112
	}
	return 6, 2112
}

// the KK pattern of the default format and what fills its first message
func kkHello(p jcrypto.CryptoProvider, pub int) (pattern noise.Pattern, payload int) {
	payload = 2112 - 2*pub - 16 - headerSize - 16
	if version, _ := HelloFormat(p, link.KEMDefault); version == 7 {
		return noise.KKhfs, payload - 1584
	}
	return noise.KK, payload
}

const headerSize = 67

func helloHeader(version, mode byte, addr string) []byte {
	out := make([]byte, headerSize)
	copy(out, append([]byte{version, mode, byte(len(addr))}, addr...))
	return out
}

func envelope(t testing.TB, p jcrypto.CryptoProvider, cfg noise.NoiseConfig) *noise.HandshakeState {
	t.Helper()
	cfg.Provider, cfg.Pattern = p, noise.N
	cfg.Prologue = append([]byte("jimichi/link/open/v1/"+p.Suite().String()), 0, wire.Version)
	hs, err := noise.NewNoise(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return hs
}

// sealHello is the first flight around a header and a message
func sealHello(t testing.TB, p jcrypto.CryptoProvider, to, header, message []byte) []byte {
	t.Helper()
	hs := envelope(t, p, noise.NoiseConfig{Initiator: true, RemoteStatic: to})
	defer hs.Close()
	out, err := hs.WriteMessage(append(append([]byte(nil), header...), message...))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// OpenHello gives the header of a first flight to whoever holds the link key it
// is sealed to
func OpenHello(t testing.TB, p jcrypto.CryptoProvider, static noise.DHStatic, flight []byte) ([]byte, error) {
	t.Helper()
	hs := envelope(t, p, noise.NoiseConfig{Local: static})
	defer hs.Close()
	plain, err := hs.ReadMessage(flight)
	if err != nil {
		return nil, err
	}
	return plain[:headerSize], nil
}
