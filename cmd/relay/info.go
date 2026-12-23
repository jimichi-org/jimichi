package main

import (
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jimichi-org/jimichi/internal/fetch"
	"github.com/jimichi-org/jimichi/relay"
)

const (
	// clients and peers give the whole request this long, so an answer that takes
	// longer has nobody left to read it
	defaultInfoTimeout = fetch.Timeout
	// shorter than peerRetry, so a peer that asks again finds the connection
	// closed and not closing; nobody else asks twice within it
	defaultInfoIdle = 3 * time.Second
	// a peer holds up to two connections, for the descriptor and the mirror: 114
	// for a roster of 58. At about 20 KiB each the whole takes 5 MiB of a pod
	defaultInfoConns = 256
	// a client, a kubelet probe and a port-forward hold one each; what is left is
	// for several of them behind one address
	defaultInfoConnsPerSource = 16
	// a request to the info port is a line and a few headers
	maxInfoHeader = 4 << 10

	headerTimeout = 5 * time.Second
)

// zero takes the default, a negative value turns the limit off
type infoLimits struct {
	timeout, idle    time.Duration
	conns, perSource int
}

func (l infoLimits) resolved() infoLimits {
	if l.timeout == 0 {
		l.timeout = defaultInfoTimeout
	}
	if l.idle == 0 {
		l.idle = defaultInfoIdle
	}
	if l.conns == 0 {
		l.conns = defaultInfoConns
	}
	if l.perSource == 0 {
		l.perSource = defaultInfoConnsPerSource
	}
	return l
}

func serveInfo(ln net.Listener, h http.Handler, lim infoLimits, refused *atomic.Uint64, logger *log.Logger) {
	lim = lim.resolved()
	serve(&boundedListener{Listener: ln, lim: lim, refused: refused, open: make(map[netip.Addr]int)}, &http.Server{
		Handler:           h,
		ReadHeaderTimeout: headerTimeout,
		ReadTimeout:       lim.timeout,
		WriteTimeout:      lim.timeout,
		IdleTimeout:       lim.idle,
		MaxHeaderBytes:    maxInfoHeader,
	}, logger)
}

// closes a connection over a limit as soon as it is accepted, before the server
// spends a goroutine or a buffer on it
type boundedListener struct {
	net.Listener
	lim     infoLimits
	refused *atomic.Uint64

	mu    sync.Mutex
	total int
	// addresses with a connection open now and no others
	open map[netip.Addr]int
}

func (l *boundedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		src := relay.SourceOf(conn.RemoteAddr())
		if l.admit(src) {
			return &boundedConn{Conn: conn, leave: func() { l.leave(src) }}, nil
		}
		l.refused.Add(1)
		_ = conn.Close()
	}
}

func (l *boundedListener) admit(src netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lim.perSource > 0 && l.open[src] >= l.lim.perSource || l.lim.conns > 0 && l.total >= l.lim.conns {
		return false
	}
	l.total++
	l.open[src]++
	return true
}

func (l *boundedListener) leave(src netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.open[src]--; l.open[src] == 0 {
		delete(l.open, src)
	}
}

type boundedConn struct {
	net.Conn
	once  sync.Once
	leave func()
}

func (c *boundedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.leave)
	return err
}
