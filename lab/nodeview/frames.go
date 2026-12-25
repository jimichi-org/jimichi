package nodeview

import (
	"context"
	"net"
	"strconv"
	"sync"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/wire"
)

// the registered series run over the classical link and, between -peer clients,
// the classical end-to-end handshake
const (
	linkKEM = link.KEMNone
	e2eKEM  = e2e.KEMNone

	// a handshake message of a link, and its header with the address field in full
	flightSize   = 2112
	flightHeader = 3 + wire.AddrSize
)

// the reassembler takes the first 2112 bytes of a stream for the handshake and
// cuts the rest at 528, so the size is checked before a run
func checkFlightSize(s jcrypto.Suite) error {
	p, e := suite.New(s)
	if e != nil {
		return ErrInvalid
	}
	if n, e := link.HandshakeSize(p, linkKEM); e != nil || n != flightSize {
		return ErrInvalid
	}
	return nil
}

func addressPort(b []byte) uint16 {
	h, p, e := net.SplitHostPort(string(b))
	if e != nil || h != "127.0.0.1" {
		return 0
	}
	n, e := strconv.ParseUint(p, 10, 16)
	if e != nil || n == 0 || strconv.FormatUint(n, 10) != p {
		return 0
	}
	return uint16(n)
}
func loopback(port uint16) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))) }

type reassembler struct {
	first               bool
	flight              []byte
	have                int
	frame               []byte
	used                int
	flightRef, frameRef arenaRef
}

func newReassembler(c *collector) reassembler {
	zero := [flightSize]byte{}
	flight, frame := c.copy(zero[:]), c.copy(zero[:528])
	return reassembler{flight: c.arena.bytes(flight), frame: c.arena.bytes(frame), flightRef: flight, frameRef: frame}
}

func (r *reassembler) add(b []byte, flight func([]byte), frame func([]byte)) {
	if len(r.flight) != flightSize || len(r.frame) != 528 {
		return
	}
	if !r.first {
		n := copy(r.flight[r.have:], b)
		r.have += n
		b = b[n:]
		if r.have == len(r.flight) {
			r.first = true
			flight(r.flight[:])
			clear(r.flight[:])
		}
	}
	for len(b) > 0 {
		n := copy(r.frame[r.used:], b)
		r.used += n
		b = b[n:]
		if r.used == len(r.frame) {
			frame(r.frame[:])
			clear(r.frame[:])
			r.used = 0
		}
	}
}

type observedConn struct {
	rawDenied
	net.Conn
	c               *collector
	generation      uint32
	readMu, writeMu sync.Mutex
	read, write     reassembler
	once            sync.Once
}

func observeConn(raw net.Conn, c *collector, initiator bool) (*observedConn, error) {
	start := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.recordLocked(start, true)
	if len(c.view.connections) >= maxConnections {
		c.failAt(ReasonLimit, siteConnCap, 0)
		return nil, fail(ReasonLimit)
	}
	g := c.generation()
	local, remote := addressPort([]byte(raw.LocalAddr().String())), addressPort([]byte(raw.RemoteAddr().String()))
	for _, v := range c.view.connections {
		if v.localPort == local && v.remotePort == remote {
			var age uint64
			if v.closed != 0 && start > v.closed {
				age = uint64(start - v.closed)
			}
			c.failAt(ReasonContract, sitePortPair, age)
			return nil, fail(ReasonContract)
		}
	}
	c.view.connections = append(c.view.connections, connectionView{generation: g, localPort: local, remotePort: remote, peer: 255, initiator: initiator})
	c.inventory()
	read, write := newReassembler(c), newReassembler(c)
	if c.err != ReasonNone {
		return nil, fail(c.err)
	}
	return &observedConn{Conn: raw, c: c, generation: g, read: read, write: write}, nil
}

// flightReader gives a node the port of the peer that names itself in a first
// message, and 0 for a client or a message that does not open. The envelope is
// opened with the link key of the node, as the node does itself: what is on the
// wire names nobody
func flightReader(p jcrypto.CryptoProvider, priv *secmem.Buffer, pub []byte) func([]byte) uint16 {
	// never closed: the key is the node's
	static := noise.NewKeyPair(p, priv, pub)
	prologue := append([]byte("jimichi/link/open/v1/"+p.Suite().String()), 0, wire.Version)
	return func(flight []byte) uint16 {
		hs, e := noise.NewNoise(noise.NoiseConfig{Provider: p, Pattern: noise.N, Prologue: prologue, Local: static})
		if e != nil {
			return 0
		}
		defer hs.Close()
		plain, e := hs.ReadMessage(flight)
		if e != nil {
			return 0
		}
		defer secmem.Zero(plain)
		if len(plain) < flightHeader || plain[1] != 2 || int(plain[2]) > wire.AddrSize {
			return 0
		}
		return addressPort(plain[3 : 3+int(plain[2])])
	}
}

func (o *observedConn) flight(b []byte) {
	if o.c.readFlight == nil {
		return
	}
	port := o.c.readFlight(b)
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	for i := range o.c.view.connections {
		if v := &o.c.view.connections[i]; v.generation == o.generation && !v.initiator {
			v.selectorPort = port
		}
	}
}
func (o *observedConn) frame(b []byte, dir uint8, t int64) {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending() >= maxPendingFrames {
		c.failAt(ReasonLimit, siteFramePending, 0)
		return
	}
	if len(c.view.frames) >= maxLifecycles*2 {
		c.failAt(ReasonLimit, siteFramesCap, 0)
		return
	}
	c.view.frames = append(c.view.frames, frameView{connection: o.generation, direction: dir, time: t, data: c.copy(b)})
	c.pendingFrames = append(c.pendingFrames, len(c.view.frames)-1)
	c.inventory()
	c.associate()
}
func (o *observedConn) Read(b []byte) (int, error) {
	pre := o.c.now()
	o.readMu.Lock()
	defer o.readMu.Unlock()
	o.c.record(pre, false)
	n, e := o.Conn.Read(b)
	post := o.c.now()
	defer o.c.record(post, true)
	if n < 0 || n > len(b) {
		o.c.mu.Lock()
		o.c.fail(ReasonContract)
		o.c.mu.Unlock()
		return n, e
	}
	if n > 0 {
		t := post
		o.read.add(b[:n], o.flight, func(v []byte) { o.frame(v, 0, t) })
	}
	return n, e
}
func (o *observedConn) Write(b []byte) (int, error) {
	pre := o.c.now()
	o.writeMu.Lock()
	defer o.writeMu.Unlock()
	argument := -1
	if o.write.first {
		argument = o.c.writeArgument(o.generation, o.write.used, b)
	}
	o.c.record(pre, false)
	n, e := o.Conn.Write(b)
	post := o.c.now()
	defer o.c.record(post, true)
	if n < 0 || n > len(b) {
		o.c.mu.Lock()
		o.c.fail(ReasonContract)
		o.c.mu.Unlock()
		return n, e
	}
	o.c.writeResult(argument, n, len(b), e != nil)
	if n > 0 {
		t := post
		o.write.add(b[:n], func([]byte) {}, func(v []byte) { o.frame(v, 1, t) })
	}
	return n, e
}

func (c *collector) writeArgument(connection uint32, offset int, b []byte) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if offset < 0 || offset > 528 || len(b) > 528-offset {
		return -1
	}
	match := -1
	for _, i := range c.pendingTransports {
		t := &c.transports[i]
		if t.direction != 1 || t.frame.size != 528 {
			continue
		}
		frame := c.arena.bytes(t.frame)
		if equalBytes(frame[offset:offset+len(b)], b) {
			if match >= 0 {
				c.fail(ReasonContract)
				return -1
			}
			match = i
		}
	}
	if match >= 0 {
		t := &c.transports[match]
		if t.connection != 0 && t.connection != connection {
			c.fail(ReasonContract)
			return -1
		}
		t.connection = connection
		t.attempted = true
		c.associate()
	}
	return match
}

func (c *collector) writeResult(index, n, total int, failed bool) {
	if index < 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if index >= len(c.transports) {
		c.fail(ReasonContract)
		return
	}
	t := &c.transports[index]
	t.partial = t.partial || n > 0 && n < total
	t.failed = t.failed || failed || n == 0 && total > 0
	c.associate()
}
func (o *observedConn) Close() error {
	e := o.Conn.Close()
	post := o.c.now()
	defer o.c.record(post, true)
	o.once.Do(func() {
		o.readMu.Lock()
		defer o.readMu.Unlock()
		o.writeMu.Lock()
		defer o.writeMu.Unlock()
		t := post
		o.c.mu.Lock()
		defer o.c.mu.Unlock()
		for _, r := range []*reassembler{&o.read, &o.write} {
			o.c.arena.erase(&r.flightRef)
			o.c.arena.erase(&r.frameRef)
			r.flight, r.frame = nil, nil
			r.have, r.used = 0, 0
		}
		for i := range o.c.view.connections {
			if o.c.view.connections[i].generation == o.generation {
				o.c.view.connections[i].closed = t
			}
		}
		o.c.view.releases = append(o.c.view.releases, releaseView{connection: o.generation, time: t, kind: 2, late: o.c.cutoff != 0 && t > o.c.cutoff, cleanup: o.c.cleanup})
	})
	return e
}

type observedListener struct {
	net.Listener
	c *collector
}

func (l observedListener) Accept() (net.Conn, error) {
	raw, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	v, e := observeConn(raw, l.c, false)
	if e != nil {
		raw.Close()
		return nil, e
	}
	return v, nil
}

func ownedDial(ports map[uint16]bool, c *collector) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		p := addressPort([]byte(addr))
		if network != "tcp" || p == 0 || !ports[p] {
			return nil, fail(ReasonEnrollment)
		}
		var d net.Dialer
		raw, e := d.DialContext(ctx, network, addr)
		if e != nil {
			return nil, e
		}
		if c == nil {
			return raw, nil
		}
		out, e := observeConn(raw, c, true)
		if e != nil {
			raw.Close()
			return nil, e
		}
		return out, e
	}
}
