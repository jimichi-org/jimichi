package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
)

// MemNet is a network of net.Pipe for a test on the fake clock: a synctest
// bubble waits out a pipe, while a goroutine on a socket would hold its clock
type MemNet struct {
	mu        sync.Mutex
	listeners map[string]*memListener
}

func NewMemNet() *MemNet { return &MemNet{listeners: make(map[string]*memListener)} }

func (n *MemNet) Listen() net.Listener {
	n.mu.Lock()
	defer n.mu.Unlock()
	l := &memListener{
		addr:  &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: len(n.listeners) + 1},
		conns: make(chan net.Conn),
		done:  make(chan struct{}),
	}
	n.listeners[l.addr.String()] = l
	return l
}

func (n *MemNet) Dial(ctx context.Context, _, addr string) (net.Conn, error) {
	n.mu.Lock()
	l := n.listeners[addr]
	n.mu.Unlock()
	if l == nil {
		return nil, syscall.ECONNREFUSED
	}
	near, far := MemPipe()
	err := error(syscall.ECONNREFUSED)
	select {
	case l.conns <- far:
		return near, nil
	case <-l.done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	_ = near.Close()
	_ = far.Close()
	return nil, err
}

type memListener struct {
	addr  net.Addr
	conns chan net.Conn
	once  sync.Once
	done  chan struct{}
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *memListener) Addr() net.Addr { return l.addr }

// MemPipe is net.Pipe whose ends name a closed connection as a socket does: a
// node tells a teardown from a fault by that name
func MemPipe() (near, far net.Conn) {
	a, b := net.Pipe()
	return memConn{a}, memConn{b}
}

type memConn struct{ net.Conn }

func (c memConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	return n, socketError(err)
}

func (c memConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	return n, socketError(err)
}

func socketError(err error) error {
	if errors.Is(err, io.ErrClosedPipe) {
		return net.ErrClosed
	}
	return err
}
