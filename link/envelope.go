package link

import (
	"bytes"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/pki"
	"github.com/jimichi-org/jimichi/wire"
)

func appendHeader(dst []byte, version, mode byte, selector string) []byte {
	dst = append(dst, version, mode, byte(len(selector)))
	dst = append(dst, selector...)
	return append(dst, make([]byte, wire.AddrSize-len(selector))...)
}

func selectorOf(header []byte) string { return string(header[3 : 3+int(header[2])]) }

func validHeader(f format, header []byte) bool {
	mode, n := header[1], int(header[2])
	if header[0] != f.version || mode > modePeer || n > wire.AddrSize || (mode == modePeer) != (n > 0) || !allZero(header[3+n:]) {
		return false
	}
	return mode != modePeer || pki.ValidAddr(selectorOf(header))
}

func envelopePrologue(p jcrypto.CryptoProvider) []byte {
	return append([]byte("jimichi/link/open/v1/"+p.Suite().String()), 0, wire.Version)
}

// the header and the first message of the handshake as they go on the wire: in
// a Noise N message to the link key of the responder, or in the clear behind a
// zero key in the anonymous baseline, which has no key to seal to
func sealFlight(p jcrypto.CryptoProvider, f format, mode byte, to, header, message []byte) ([]byte, error) {
	if mode == modeAnonymous {
		return bytes.Join([][]byte{make([]byte, f.pub), header, message, make([]byte, f.tag)}, nil), nil
	}
	out := make([]byte, 0, f.pub+len(header)+len(message)+f.tag)
	var err error
	// the key serves one message, and whoever has it reads in the header which
	// node dials
	secmem.Secret(func() {
		var hs *noise.HandshakeState
		if hs, err = noise.NewNoise(noise.NoiseConfig{Provider: p, Pattern: noise.N, Initiator: true, Prologue: envelopePrologue(p), RemoteStatic: to}); err != nil {
			return
		}
		defer hs.Close()
		plain := bytes.Join([][]byte{header, message}, nil)
		defer secmem.Zero(plain)
		var sealed []byte
		if sealed, err = hs.WriteMessage(plain); err == nil {
			out = append(out, sealed...)
		}
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func openEnvelope(p jcrypto.CryptoProvider, local Local, flight []byte) ([]byte, error) {
	hs, err := noise.NewNoise(noise.NoiseConfig{Provider: p, Pattern: noise.N, Prologue: envelopePrologue(p),
		Local: borrowedStatic{p, local.StaticPriv, local.StaticPub}})
	if err != nil {
		return nil, err
	}
	defer hs.Close()
	return hs.ReadMessage(flight)
}

// one agreement and one tag stand before the header whatever it says, so what
// a stranger costs does not grow with the roster. A flight that does not open is
// never read as an anonymous one. The header and the message do not alias flight
func openFlight(p jcrypto.CryptoProvider, f format, cfg AcceptConfig, flight []byte) (mode byte, header, message []byte, err error) {
	var plain []byte
	// no agreement of either suite takes the zero key, so it can stand for its
	// absence
	anonymous := allZero(flight[:f.pub])
	if anonymous {
		if !cfg.AllowAnonymous || !allZero(flight[flightSize-f.tag:]) {
			return 0, nil, nil, ErrHandshake
		}
		plain = bytes.Clone(flight[f.pub : flightSize-f.tag])
	} else {
		if !validLocal(cfg.Local, f.pub) {
			return 0, nil, nil, ErrHandshake
		}
		secmem.Secret(func() { plain, err = openEnvelope(p, cfg.Local, flight) })
		if err != nil {
			return 0, nil, nil, ownError(err)
		}
		// before the header is looked at, so that a copy costs the same whatever
		// it holds
		if !cfg.Replays.first(flight[:f.pub]) {
			secmem.Zero(plain)
			return 0, nil, nil, handshakeError(errReplayed)
		}
	}
	header, message = plain[:headerSize], plain[headerSize:]
	if !validHeader(f, header) || anonymous != (header[1] == modeAnonymous) {
		secmem.Zero(plain)
		return 0, nil, nil, ErrHandshake
	}
	return header[1], header, message, nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
