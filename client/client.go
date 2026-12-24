// Package client builds a circuit, sends payload and cover cells through it and
// keeps no state on disk.
package client

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/wire"
)

// the keys must come from a verified descriptor: whoever supplied them can
// open the node's layer or stand in for the entry
type Node struct {
	Addr      string
	StaticPub []byte
	// the entry link key; empty means StaticPub
	LinkPub []byte
	// the key its certificate certifies; empty without node authentication
	Identity []byte
}

var ErrNodeKey = errors.New("client: node key missing or of the wrong size")

func (n Node) linkKey() []byte {
	if len(n.LinkPub) == 0 {
		return n.StaticPub
	}
	return n.LinkPub
}

type Mode uint8

const (
	// a cell leaves as soon as there is something to send, and cover cells are
	// added on top; the send pattern still follows the conversation
	Immediate Mode = iota
	// cells leave on a fixed schedule and a payload takes the slot of a cover
	// cell, so the pattern on the link does not depend on the conversation
	ConstantRate
)

// Mode, Rate and Jitter are the knobs the experiments sweep
type Config struct {
	Provider  jcrypto.CryptoProvider
	Chain     []Node
	Mode      Mode
	Rate      time.Duration
	CoverRate time.Duration
	Jitter    time.Duration
	// lets the testbed observe the entry link the way a passive network
	// adversary would; nil means a plain dial. The context carries the dial
	// timeout, so a hook cannot hold Dial either
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// zero picks the default for each
	DialTimeout      time.Duration
	HandshakeTimeout time.Duration
	// how long one cell may wait for an entry that does not read: past it the
	// circuit ends, since a caller stands in Send all that time
	WriteTimeout time.Duration
	// the KEM of the entry link, which must match the one of the nodes; zero
	// takes the one of the suite
	LinkKEM link.KEM
}

const (
	DefaultDialTimeout      = 10 * time.Second
	DefaultHandshakeTimeout = 10 * time.Second
	// half the reply timeout of a conversation, which its loop checks between sends
	DefaultWriteTimeout = 5 * time.Second
)

type Client struct {
	cfg     Config
	conn    *link.Conn
	circuit *wire.Circuit
	keys    []*secmem.Buffer
	replies chan []byte
	queue   chan []byte
	dropped uint64
	// the zeroing of the policy at Dial: the queued copies of a payload carry
	// the fetch capability of a request
	zero bool
	// the circuit identifier on the entry link, which every reply must carry
	inbound uint64
	// fixed at Dial: Close empties the circuit, and Send must not read it then
	maxPayload int

	mu      sync.Mutex
	closed  bool
	ended   bool
	refused error

	// the link has its own write lock; holding mu across a write to a stalled
	// entry would keep Close from closing the connection that unblocks it
	sendMu sync.Mutex
	// cells written, which is also the next counter; receive reads it without
	// the send lock
	sent atomic.Uint64

	stopCover chan struct{}
	coverDone sync.WaitGroup
	// goroutines still using the circuit keys; Close waits for them before it
	// destroys the keys
	busy    sync.WaitGroup
	release sync.Once
}

func Dial(cfg Config) (*Client, error) { return DialContext(context.Background(), cfg) }

// DialContext gives up as soon as ctx ends; the circuit it returns does not depend
// on ctx any more
func DialContext(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Provider == nil {
		return nil, errors.New("client: no provider")
	}
	if len(cfg.Chain) == 0 {
		return nil, errors.New("client: empty chain")
	}
	switch {
	case cfg.Mode > ConstantRate:
		return nil, fmt.Errorf("client: unknown mode %d", cfg.Mode)
	case cfg.Mode == ConstantRate && cfg.Rate <= 0:
		return nil, fmt.Errorf("client: constant rate with a period of %v", cfg.Rate)
	}
	size, err := wire.PublicKeySize(cfg.Provider)
	if err != nil {
		return nil, err
	}
	if cfg.LinkKEM, err = cfg.LinkKEM.Resolve(cfg.Provider); err != nil {
		return nil, fmt.Errorf("client: %w: %w", link.ErrHandshake, err)
	}
	for _, node := range cfg.Chain {
		if len(node.StaticPub) != size || len(node.linkKey()) != size {
			return nil, fmt.Errorf("%w: node %s", ErrNodeKey, node.Addr)
		}
	}

	links := make([]uint64, len(cfg.Chain))
	for i := range links {
		id, err := randomCircuitID()
		if err != nil {
			return nil, err
		}
		links[i] = id
	}

	chain := make([]wire.SetupHop, len(cfg.Chain))
	for i, node := range cfg.Chain {
		hop := wire.SetupHop{StaticPub: node.StaticPub, Identity: node.Identity, Link: links[i]}
		if i+1 < len(cfg.Chain) {
			hop.NextAddr = cfg.Chain[i+1].Addr
			hop.NextCircuit = links[i+1]
		}
		chain[i] = hop
	}

	setup, err := wire.BuildSetup(cfg.Provider, chain)
	if err != nil {
		return nil, err
	}
	release := func() {
		for _, k := range setup.CellKeys {
			k.Release()
		}
	}

	circuit, err := wire.NewCircuit(cfg.Provider, setup.CellKeys, setup.Offsets, links)
	if err != nil {
		release()
		return nil, err
	}

	raw, err := dialEntry(ctx, cfg)
	if err != nil {
		circuit.Close()
		release()
		return nil, err
	}
	stopWatching := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopWatching()
	// a silent entry would otherwise hold Dial, and the circuit keys, for good
	if err := raw.SetDeadline(time.Now().Add(orDefault(cfg.HandshakeTimeout, DefaultHandshakeTimeout))); err != nil {
		circuit.Close()
		release()
		_ = raw.Close()
		return nil, err
	}
	conn, err := link.DialWithConfig(raw, cfg.Provider, link.DialConfig{
		Peer: link.Peer{LinkPub: cfg.Chain[0].linkKey(), Identity: cfg.Chain[0].Identity}, KEM: cfg.LinkKEM,
	})
	if err != nil {
		circuit.Close()
		release()
		_ = raw.Close()
		return nil, err
	}
	if err := conn.WriteCell(setup.Cell); err != nil {
		circuit.Close()
		release()
		_ = conn.Close()
		return nil, err
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		circuit.Close()
		release()
		_ = conn.Close()
		return nil, err
	}
	conn.SetWriteTimeout(orDefault(cfg.WriteTimeout, DefaultWriteTimeout))
	if !stopWatching() {
		circuit.Close()
		release()
		_ = conn.Close()
		return nil, ctx.Err()
	}

	c := &Client{
		cfg:     cfg,
		conn:    conn,
		circuit: circuit,
		keys:    setup.CellKeys,
		inbound: links[0],
		replies: make(chan []byte, 64),
		queue:   make(chan []byte, 256),
		zero:    secmem.CurrentPolicy().Zero,

		maxPayload: circuit.MaxPayload(),
	}
	c.busy.Add(1)
	go c.receive()
	switch {
	case cfg.Mode == ConstantRate:
		c.startSchedule()
	case cfg.CoverRate > 0:
		c.startCover()
	}
	return c, nil
}

func dialEntry(ctx context.Context, cfg Config) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, orDefault(cfg.DialTimeout, DefaultDialTimeout))
	defer cancel()
	if cfg.Dial != nil {
		return cfg.Dial(ctx, "tcp", cfg.Chain[0].Addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", cfg.Chain[0].Addr)
}

func orDefault(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

func (c *Client) MaxPayload() int { return c.maxPayload }

// replies arrive wrapped in one layer per hop, in the reverse order
func (c *Client) Replies() <-chan []byte { return c.replies }

// the exit numbers its replies from zero and no relay drops or reorders one,
// so nothing is tolerated: the first reply that fails a check ends the circuit
func (c *Client) receive() {
	defer c.busy.Done()
	defer close(c.replies)
	for want := uint64(0); ; want++ {
		var cell wire.Cell
		if err := c.conn.ReadCell(&cell); err != nil {
			var refused error
			if errors.Is(err, link.ErrFrame) {
				refused = ErrReplyFrame
			}
			c.end(refused)
			return
		}
		payload, cover, err := c.open(&cell, want)
		if errors.Is(err, jcrypto.ErrLimit) {
			// this side's own limit, no fault of the reply
			c.end(nil)
			return
		}
		if err != nil {
			c.end(err)
			return
		}
		if cover {
			continue
		}
		select {
		case c.replies <- payload:
		default:
			if c.zero {
				dropReply(payload)
			}
		}
	}
}

// a variable so an internal test can see the reply a full channel drops
var dropReply = func(payload []byte) { clear(payload) }

// the end of the link, whichever side ended it, ends the circuit: a frame that
// did not open is refused like a reply, and a link closed by the far side or
// cut short leaves no class. The class is on record before the link closes
func (c *Client) end(refused error) {
	c.mu.Lock()
	c.ended = true
	// both the sender and the receiver may end the circuit, and the end without
	// a class must not hide a refusal
	if refused != nil {
		c.refused = refused
	}
	c.mu.Unlock()
	_ = c.conn.Close()
}

// a refusal is reported as one of these classes and nothing else: the cause
// would carry values read from the cell
var (
	ErrReply            = errors.New("client: reply refused")
	ErrReplyHeader      = fmt.Errorf("%w: bad header", ErrReply)
	ErrReplyNotOpened   = fmt.Errorf("%w: did not open", ErrReply)
	ErrReplyOutOfTurn   = fmt.Errorf("%w: out of turn", ErrReply)
	ErrReplyUnsolicited = fmt.Errorf("%w: more replies than cells written", ErrReply)
	// a frame on the link from the entry that did not open, whether it carried
	// a reply or link padding; anyone on that wire can make one, so it must
	// not count against the entry
	ErrReplyFrame = fmt.Errorf("%w: %w", ErrReply, link.ErrFrame)
)

var ErrCircuitClosed = errors.New("client: circuit closed")

func (c *Client) open(cell *wire.Cell, want uint64) ([]byte, bool, error) {
	h, err := cell.Header()
	if err != nil || h.Kind != wire.KindData || h.Circuit != c.inbound {
		return nil, false, ErrReplyHeader
	}
	// the layers come before the number, so out of turn is said only of a
	// genuine reply; every refusal ends the circuit, the order picks the class
	payload, cover, err := c.circuit.OpenExit(cell, wire.Backward)
	if errors.Is(err, wire.ErrLimit) {
		return nil, false, err
	}
	if err != nil {
		return nil, false, ErrReplyNotOpened
	}
	if c.circuit.ReplyNumber(h.Counter) != want {
		return nil, false, ErrReplyOutOfTurn
	}
	// the exit answers each cell once
	if want >= c.sent.Load() {
		return nil, false, ErrReplyUnsolicited
	}
	return payload, cover, nil
}

// the class of the reply or frame this client closed its circuit over; nil
// while the circuit lives and when the far side or Close ended it
func (c *Client) Refused() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refused
}

func (c *Client) Broken() bool { return c.Refused() != nil }

func (c *Client) Send(payload []byte) error {
	if c.cfg.Mode == ConstantRate {
		// queued under mu, so Close empties a queue no Send fills after it
		c.mu.Lock()
		defer c.mu.Unlock()
		if err := c.usable(); err != nil {
			return err
		}
		// the schedule seals a message only at its tick, where no caller is left
		// to take the error
		if len(payload) > c.maxPayload {
			return fmt.Errorf("%w: %d > %d", wire.ErrPayloadSize, len(payload), c.maxPayload)
		}
		buf := queued(payload)
		select {
		case c.queue <- buf:
			return nil
		default:
			// the schedule is full: dropping keeps the link pattern constant,
			// which is the property being measured
			if c.zero {
				clear(buf)
			}
			c.dropped++
			return nil
		}
	}
	return c.send(false, payload)
}

// a variable so an internal test can see the copy the schedule queues
var queued = func(payload []byte) []byte {
	buf := make([]byte, len(payload))
	copy(buf, payload)
	return buf
}

// how many messages the fixed schedule could not take
func (c *Client) Dropped() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dropped
}

// one cell per tick, payload if the queue has one and cover otherwise
func (c *Client) startSchedule() {
	c.stopCover = make(chan struct{})
	c.coverDone.Add(1)
	go func() {
		defer c.coverDone.Done()
		ticker := time.NewTicker(c.cfg.Rate)
		defer ticker.Stop()
		for {
			select {
			case <-c.stopCover:
				return
			case <-ticker.C:
				var err error
				select {
				case payload := <-c.queue:
					err = c.send(false, payload)
					if c.zero {
						clear(payload)
					}
				default:
					err = c.send(true, nil)
				}
				if err != nil {
					return
				}
			}
		}
	}()
}

func (c *Client) SendCover() error {
	return c.send(true, nil)
}

func (c *Client) send(cover bool, payload []byte) error {
	c.mu.Lock()
	if err := c.usable(); err != nil {
		c.mu.Unlock()
		return err
	}
	c.busy.Add(1)
	c.mu.Unlock()
	defer c.busy.Done()

	if err := c.delay(); err != nil {
		return err
	}

	// the counter is taken as the cell is written, after the jitter: relays
	// take counters only in turn, so a call whose delay ran out first must not
	// leave with a higher one behind a lower one
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.mu.Lock()
	err := c.usable()
	c.mu.Unlock()
	if err != nil {
		return err
	}
	n := c.sent.Load()
	var cell *wire.Cell
	if cover {
		cell, err = c.circuit.SealCover(n)
	} else {
		cell, err = c.circuit.Seal(n, payload)
	}
	if err != nil {
		return c.endAtLimit(err)
	}
	// counted before the write, since the reply may arrive before it returns
	c.sent.Store(n + 1)
	return c.endAtLimit(c.conn.WriteCell(cell))
}

// a key at its message limit seals nothing more, so the circuit ends here,
// with no class, as it does when the far side closes it
func (c *Client) endAtLimit(err error) error {
	if !errors.Is(err, jcrypto.ErrLimit) {
		return err
	}
	c.end(nil)
	return fmt.Errorf("%w: %w", ErrCircuitClosed, err)
}

// called with mu held
func (c *Client) usable() error {
	if !c.closed && c.conn != nil {
		if err := c.conn.Err(); err != nil {
			c.ended = true
			if errors.Is(err, link.ErrFrame) {
				c.refused = ErrReplyFrame
			}
		}
	}
	switch {
	case c.closed:
		return errors.New("client: closed")
	case c.ended:
		return ErrCircuitClosed
	}
	return nil
}

// jitter is drawn per cell, so the send pattern does not repeat
func (c *Client) delay() error {
	if c.cfg.Jitter <= 0 {
		return nil
	}
	n, err := randomBelow(int64(c.cfg.Jitter))
	if err != nil {
		return err
	}
	time.Sleep(time.Duration(n))
	return nil
}

func (c *Client) startCover() {
	c.stopCover = make(chan struct{})
	c.coverDone.Add(1)
	go func() {
		defer c.coverDone.Done()
		ticker := time.NewTicker(c.cfg.CoverRate)
		defer ticker.Stop()
		for {
			select {
			case <-c.stopCover:
				return
			case <-ticker.C:
				if err := c.SendCover(); err != nil {
					return
				}
			}
		}
	}()
}

// every call, not only the first, returns once the keys are gone
func (c *Client) Close() (err error) {
	c.release.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()

		err = c.conn.Close()
		if c.stopCover != nil {
			close(c.stopCover)
			c.coverDone.Wait()
		}
		c.busy.Wait()
		c.drain()
		c.circuit.Close()
		for _, k := range c.keys {
			k.Release()
		}
	})
	return err
}

// the payloads the schedule never sent; no Send queues once closed is set
func (c *Client) drain() {
	for {
		select {
		case b := <-c.queue:
			if c.zero {
				clear(b)
			}
		default:
			return
		}
	}
}

func randomCircuitID() (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return 0, fmt.Errorf("client: random circuit id: %w", err)
	}
	return binary.BigEndian.Uint64(b[:]), nil
}

func randomBelow(n int64) (int64, error) {
	if n <= 0 {
		return 0, nil
	}
	var b [8]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return 0, err
	}
	return int64(binary.BigEndian.Uint64(b[:])>>1) % n, nil
}
