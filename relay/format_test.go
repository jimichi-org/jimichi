package relay

import (
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/noise"
)

// HelloFormat is what a KEM choice puts on the wire, written out here and not
// asked of link: the version byte and the size of a handshake message. The
// default is hybrid on c25519 and classical on GOST
func HelloFormat(p jcrypto.CryptoProvider, k link.KEM) (version byte, size int) {
	if k == link.KEMMLKEM1024 || k == link.KEMDefault && p.Suite() == jcrypto.SuiteC25519 {
		return 5, 2112
	}
	return 4, 528
}

// the KK pattern of the default format and what fills its first message
func kkHello(p jcrypto.CryptoProvider, header, pub int) (pattern noise.Pattern, payload int) {
	if version, size := HelloFormat(p, link.KEMDefault); version == 5 {
		return noise.KKhfs, size - header - pub - 1584 - 16
	}
	return noise.KK, 528 - header - pub - 16
}
