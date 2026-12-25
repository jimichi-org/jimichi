package lab

import (
	"net"
	"sync"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/link"
)

// what a passive observer on one link can see: the moment a cell crossed it.
// nothing else is recorded, because nothing else is visible from the wire
type Trace struct {
	mu     sync.Mutex
	start  time.Time
	events []time.Duration
}

func NewTrace(start time.Time) *Trace { return &Trace{start: start} }

func (t *Trace) Mark(at time.Time) {
	t.mu.Lock()
	t.events = append(t.events, at.Sub(t.start))
	t.mu.Unlock()
}

func (t *Trace) Events() []time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]time.Duration, len(t.events))
	copy(out, t.events)
	return out
}

func (t *Trace) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.events)
}

// counts whole frames as they pass in each direction: after the link handshake
// the wire carries nothing but encrypted frames of one size, so a frame is all
// the observer sees
type tappedConn struct {
	net.Conn
	out, in *counter
}

func (c *tappedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.out.count(n)
	return n, err
}

func (c *tappedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.in.count(n)
	return n, err
}

// one direction of a link; the dialling side writes and reads from its own
// goroutines, so each direction keeps its own state
type counter struct {
	trace   *Trace
	skip    int
	frame   int
	pending int
}

func (c *counter) count(n int) {
	now := time.Now()
	if c.skip > 0 {
		used := min(n, c.skip)
		c.skip -= used
		n -= used
	}
	c.pending += n
	for c.pending >= c.frame {
		c.pending -= c.frame
		c.trace.Mark(now)
	}
}

// taps one link from the dialling side: out counts what it writes, in what it
// reads, each after its half of the link handshake. A handshake message is four
// frames long over any link, so a tap that skipped one frame would stay aligned
// and count three more in each direction without an error
func newTapper(p jcrypto.CryptoProvider, kem link.KEM) (func(conn net.Conn, out, in *Trace) net.Conn, error) {
	frame, err := link.FrameSize(p)
	if err != nil {
		return nil, err
	}
	handshake, err := link.HandshakeSize(p, linkKEM(kem))
	if err != nil {
		return nil, err
	}
	return func(conn net.Conn, out, in *Trace) net.Conn {
		return &tappedConn{
			Conn: conn,
			out:  &counter{trace: out, skip: handshake, frame: frame},
			in:   &counter{trace: in, skip: handshake, frame: frame},
		}
	}, nil
}

// taps one link from the accepting side: what it reads is the forward
// direction after the initiator's handshake, what it writes the backward one
// after its answer
func newAcceptTapper(p jcrypto.CryptoProvider, kem link.KEM) (func(conn net.Conn, fwd, back *Trace) net.Conn, error) {
	frame, err := link.FrameSize(p)
	if err != nil {
		return nil, err
	}
	handshake, err := link.HandshakeSize(p, linkKEM(kem))
	if err != nil {
		return nil, err
	}
	return func(conn net.Conn, fwd, back *Trace) net.Conn {
		return &tappedConn{
			Conn: conn,
			out:  &counter{trace: back, skip: handshake, frame: frame},
			in:   &counter{trace: fwd, skip: handshake, frame: frame},
		}
	}, nil
}

type tapListener struct {
	net.Listener
	tap func(net.Conn) net.Conn
}

func (l *tapListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.tap(conn), nil
}
