package lab

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

// when one TCP connection opened and closed on the trace clock, -1 for a
// moment that has not come; an observer of the link sees both
type LinkEvents struct {
	mu             sync.Mutex
	start          time.Time
	opened, closed time.Duration
}

func NewLinkEvents(start time.Time) *LinkEvents {
	return &LinkEvents{start: start, opened: -1, closed: -1}
}

func (l *LinkEvents) Open(at time.Time) {
	l.mu.Lock()
	l.opened = at.Sub(l.start)
	l.mu.Unlock()
}

// only the first sign of the end counts
func (l *LinkEvents) Close(at time.Time) {
	l.mu.Lock()
	if l.closed < 0 {
		l.closed = at.Sub(l.start)
	}
	l.mu.Unlock()
}

func (l *LinkEvents) Opened() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.opened
}

func (l *LinkEvents) Closed() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closed
}

// the dialling side of a link: it closes by its own Close or by what its
// reader meets, whichever comes first. A deadline is no event on the wire, and
// the Close that follows it is recorded
type watchedConn struct {
	net.Conn
	events *LinkEvents
}

func (c *watchedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		c.events.Close(time.Now())
	}
	return n, err
}

func (c *watchedConn) Close() error {
	c.events.Close(time.Now())
	return c.Conn.Close()
}

type linkDialer func(ctx context.Context, network, addr string) (net.Conn, error)

// the links of a run whose clients arrive at random. Setups of two flows may
// cross, so the order in which links open does not tell the flows apart; every
// node after the entry serves one address per flow instead, and the address a
// relay dials names the flow. The observer is given neither
type arrivalLinks struct {
	flows [][]*LinkEvents
	addrs [][]string
}

func newArrivalLinks(start time.Time, flows, hops int) *arrivalLinks {
	a := &arrivalLinks{flows: make([][]*LinkEvents, flows), addrs: make([][]string, hops)}
	for f := range a.flows {
		a.flows[f] = make([]*LinkEvents, hops)
		for h := range a.flows[f] {
			a.flows[f][h] = NewLinkEvents(start)
		}
	}
	return a
}

// called before the node that dials hop starts
func (a *arrivalLinks) serve(hop int, n *node, host string) error {
	a.addrs[hop] = []string{n.addr}
	for len(a.addrs[hop]) < len(a.flows) {
		addr, err := n.serveAlso(host)
		if err != nil {
			return err
		}
		a.addrs[hop] = append(a.addrs[hop], addr)
	}
	return nil
}

// dials hop for the node before it; tap, when there is one, wraps the
// connection of the flow
func (a *arrivalLinks) dial(hop int, tap func(flow int, conn net.Conn) net.Conn) linkDialer {
	flowAt := make(map[string]int, len(a.flows))
	for f, addr := range a.addrs[hop] {
		flowAt[addr] = f
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		flow, ok := flowAt[addr]
		if !ok {
			return nil, fmt.Errorf("lab: no flow of hop %d at %s", hop, addr)
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		conn = a.watch(flow, hop, conn)
		if tap != nil {
			conn = tap(flow, conn)
		}
		return conn, nil
	}
}

func (a *arrivalLinks) watch(flow, hop int, conn net.Conn) net.Conn {
	events := a.flows[flow][hop]
	events.Open(time.Now())
	return &watchedConn{Conn: conn, events: events}
}

func (a *arrivalLinks) allOpen(hop int) bool {
	for _, links := range a.flows {
		if links[hop].Opened() < 0 {
			return false
		}
	}
	return true
}
