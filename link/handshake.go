package link

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/pki"
	"github.com/jimichi-org/jimichi/wire"
)

const (
	modeAnonymous = 0
	modeClient    = 1
	modePeer      = 2
)

var (
	ErrHandshake = errors.New("link: handshake failed")
	ErrFrame     = errors.New("link: frame did not open")
	// comes with ErrHandshake when the failure is this side's own, such as no
	// page left to lock, and says nothing about the peer
	ErrLocal = errors.New("link: this side could not carry the handshake through")

	errIdentityWithoutKey = errors.New("link: an identity needs the link key it goes with")
	errNoLinkKey          = errors.New("link: no link key of the peer, and the dial is not anonymous")
	errAnonymousWithKeys  = errors.New("link: an anonymous dial takes no keys")
)

type Peer struct {
	LinkPub  []byte
	Identity []byte
}

type Local struct {
	StaticPriv *secmem.Buffer
	StaticPub  []byte
	Identity   []byte
	Addr       string
}

type AcceptConfig struct {
	Local          Local
	Peers          func(string) (Peer, bool)
	AllowAnonymous bool
	KEM            KEM
	// nil answers a copy of a first message like the message itself
	Replays *Replays
	// asked once the first message is whole and before any work on it; false
	// ends the handshake, nil lets every one through
	Admit func() bool
}

type DialConfig struct {
	// nil outside KK
	Local *Local
	Peer  Peer
	// without it a missing link key of the peer is an error
	Anonymous bool
	KEM       KEM
}

type borrowedStatic struct {
	p    jcrypto.CryptoProvider
	priv *secmem.Buffer
	pub  []byte
}

func (k borrowedStatic) Public() []byte { return bytes.Clone(k.pub) }

func (k borrowedStatic) Agree(remote []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	return k.p.Agree(k.priv, remote, ctx)
}

func (k borrowedStatic) NoiseDH(remote []byte) (*secmem.Buffer, error) {
	return k.p.NoiseDH(k.priv, remote)
}

func Dial(raw net.Conn, p jcrypto.CryptoProvider, peerStatic, peerIdentity []byte) (*Conn, error) {
	return DialWithConfig(raw, p, DialConfig{
		Peer: Peer{LinkPub: peerStatic, Identity: peerIdentity}, Anonymous: peerStatic == nil,
	})
}

func DialPeer(raw net.Conn, p jcrypto.CryptoProvider, local Local, peer Peer) (*Conn, error) {
	return DialWithConfig(raw, p, DialConfig{Local: &local, Peer: peer})
}

func (cfg DialConfig) mode() (byte, error) {
	switch {
	case len(cfg.Peer.LinkPub) == 0 && len(cfg.Peer.Identity) > 0:
		return 0, errIdentityWithoutKey
	case cfg.Anonymous && (cfg.Local != nil || len(cfg.Peer.LinkPub) > 0):
		return 0, errAnonymousWithKeys
	case cfg.Anonymous:
		return modeAnonymous, nil
	case len(cfg.Peer.LinkPub) == 0:
		return 0, errNoLinkKey
	case cfg.Local != nil:
		return modePeer, nil
	}
	return modeClient, nil
}

func DialWithConfig(raw net.Conn, p jcrypto.CryptoProvider, cfg DialConfig) (result *Conn, resultErr error) {
	defer func() {
		if result == nil && raw != nil {
			_ = raw.Close()
		}
	}()
	if raw == nil {
		return nil, ErrHandshake
	}
	mode, err := cfg.mode()
	if err != nil {
		return nil, ownError(err)
	}
	var local Local
	if cfg.Local != nil {
		local = snapshotLocal(*cfg.Local)
	}
	peer := snapshotPeer(cfg.Peer)
	f, err := formatOf(p, cfg.KEM)
	if err != nil {
		return nil, ownError(err)
	}
	if mode != modeAnonymous && !validPeer(peer, f.pub) {
		return nil, handshakeError(jcrypto.ErrBadPublicKey)
	}
	selector := ""
	if mode == modePeer {
		if !validLocal(local, f.pub) || !pki.ValidAddr(local.Addr) {
			return nil, ErrHandshake
		}
		selector = local.Addr
	}
	header := appendHeader(nil, f.version, mode, selector)
	hs, err := newHandshake(p, f, mode, true, local, peer, header)
	if err != nil {
		return nil, ownError(err)
	}
	defer hs.Close()
	message, err := hs.WriteMessage(make([]byte, f.firstPayload(mode)))
	if err != nil {
		return nil, ownError(err)
	}
	flight, err := sealFlight(p, f, mode, peer.LinkPub, header, message)
	if err != nil {
		return nil, ownError(err)
	}
	if len(flight) != flightSize {
		return nil, ErrHandshake
	}
	if err := writeFull(raw, flight); err != nil {
		return nil, handshakeError(err)
	}
	answer, err := readFlight(raw)
	if err != nil {
		return nil, handshakeError(err)
	}
	if _, err := hs.ReadMessage(answer); err != nil {
		return nil, ownError(err)
	}
	return finish(raw, p, hs, true)
}

func Accept(raw net.Conn, p jcrypto.CryptoProvider, staticPriv *secmem.Buffer, staticPub, identity []byte) (*Conn, error) {
	return AcceptWithConfig(raw, p, AcceptConfig{
		Local: Local{StaticPriv: staticPriv, StaticPub: staticPub, Identity: identity}, AllowAnonymous: false,
	})
}

func AcceptWithConfig(raw net.Conn, p jcrypto.CryptoProvider, cfg AcceptConfig) (result *Conn, resultErr error) {
	defer func() {
		if result == nil && raw != nil {
			_ = raw.Close()
		}
	}()
	if raw == nil {
		return nil, ErrHandshake
	}
	cfg.Local = snapshotLocal(cfg.Local)
	f, err := formatOf(p, cfg.KEM)
	if err != nil {
		return nil, ownError(err)
	}
	// nothing is decided before the whole message is here, so the number of bytes
	// read does not tell which part was wrong; the time of a refusal still may
	flight, err := readFlight(raw)
	if err != nil {
		return nil, handshakeError(err)
	}
	if cfg.Admit != nil && !cfg.Admit() {
		return nil, ErrHandshake
	}
	mode, header, message, err := openFlight(p, f, cfg, flight)
	if err != nil {
		return nil, err
	}
	defer secmem.Zero(header)
	defer secmem.Zero(message)
	local := cfg.Local
	var peer Peer
	switch mode {
	case modeAnonymous:
		local = Local{}
	case modePeer:
		if cfg.Peers == nil {
			return nil, ErrHandshake
		}
		var ok bool
		peer, ok = cfg.Peers(selectorOf(header))
		peer = snapshotPeer(peer)
		if !ok || !validPeer(peer, f.pub) {
			return nil, ErrHandshake
		}
	}
	hs, err := newHandshake(p, f, mode, false, local, peer, header)
	if err != nil {
		return nil, ownError(err)
	}
	defer hs.Close()
	if _, err := hs.ReadMessage(message); err != nil {
		return nil, ownError(err)
	}
	answer, err := hs.WriteMessage(make([]byte, f.secondPayload()))
	if err != nil {
		return nil, ownError(err)
	}
	if len(answer) != flightSize {
		return nil, ErrHandshake
	}
	if err := writeFull(raw, answer); err != nil {
		return nil, handshakeError(err)
	}
	return finish(raw, p, hs, false)
}

func snapshotPeer(peer Peer) Peer {
	return Peer{LinkPub: bytes.Clone(peer.LinkPub), Identity: bytes.Clone(peer.Identity)}
}
func snapshotLocal(local Local) Local {
	local.StaticPub = bytes.Clone(local.StaticPub)
	local.Identity = bytes.Clone(local.Identity)
	return local
}

func readFlight(r io.Reader) ([]byte, error) {
	flight := make([]byte, flightSize)
	if _, err := io.ReadFull(r, flight); err != nil {
		return nil, err
	}
	return flight, nil
}

func validPeer(peer Peer, n int) bool {
	return len(peer.LinkPub) == n && (len(peer.Identity) == 0 || len(peer.Identity) == n)
}

func validLocal(local Local, n int) bool {
	return local.StaticPriv != nil && local.StaticPriv.Bytes() != nil && validPeer(Peer{local.StaticPub, local.Identity}, n)
}

func handshakePrologue(p jcrypto.CryptoProvider, mode byte, header, initiator, responder []byte) []byte {
	out := []byte("jimichi/link/v1/" + p.Suite().String() + "/" + []string{"nn", "nk", "kk"}[mode])
	out = append(out, 0, wire.Version)
	out = binary.BigEndian.AppendUint16(out, uint16(len(header)))
	out = append(out, header...)
	for i, id := range [][]byte{initiator, responder} {
		out = append(out, byte(i+1))
		out = binary.BigEndian.AppendUint16(out, uint16(len(id)))
		out = append(out, id...)
	}
	return out
}

func newHandshake(p jcrypto.CryptoProvider, f format, mode byte, initiator bool, local Local, peer Peer, header []byte) (*noise.HandshakeState, error) {
	payloadSize := f.firstPayload(mode)
	if initiator {
		payloadSize = f.secondPayload()
	}
	var localStatic noise.DHStatic
	var remote, initiatorIdentity, responderIdentity []byte
	if mode != modeAnonymous {
		if !initiator || mode == modePeer {
			localStatic = borrowedStatic{p, local.StaticPriv, local.StaticPub}
		}
		if initiator || mode == modePeer {
			remote = peer.LinkPub
		}
		responderIdentity = local.Identity
		if initiator {
			responderIdentity = peer.Identity
		}
		if mode == modePeer {
			initiatorIdentity = peer.Identity
			if initiator {
				initiatorIdentity = local.Identity
			}
		}
	}
	return noise.NewNoise(noise.NoiseConfig{
		Provider: p, Pattern: f.patterns[mode],
		Initiator: initiator, Local: localStatic, RemoteStatic: remote,
		Prologue:      handshakePrologue(p, mode, header, initiatorIdentity, responderIdentity),
		AcceptPayload: func(payload []byte) bool { return len(payload) == payloadSize && allZero(payload) },
	})
}

func finish(raw net.Conn, p jcrypto.CryptoProvider, hs *noise.HandshakeState, initiator bool) (*Conn, error) {
	frame, err := FrameSize(p)
	if err != nil {
		return nil, ownError(err)
	}
	i2r, r2i, _, err := hs.SplitTransport()
	if err != nil {
		return nil, ownError(err)
	}
	send, recv := i2r, r2i
	if !initiator {
		send, recv = r2i, i2r
	}
	return &Conn{raw: raw, send: send, recv: recv, frame: frame, buf: make([]byte, frame), confirmed: initiator, closed: make(chan struct{})}, nil
}

func writeFull(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func handshakeError(err error) error { return fmt.Errorf("%w: %w", ErrHandshake, err) }

// a message that does not open and a key no agreement takes come from the
// peer; whatever else stops a step of the handshake happened on this side
func ownError(err error) error {
	if errors.Is(err, noise.ErrMessage) || errors.Is(err, jcrypto.ErrBadPublicKey) {
		return handshakeError(err)
	}
	return fmt.Errorf("%w: %w: %w", ErrHandshake, ErrLocal, err)
}
