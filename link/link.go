// Package link encrypts fixed-size cells between neighbouring nodes.
package link

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/noise"
	"github.com/jimichi-org/jimichi/wire"
)

var ErrUnconfirmed = errors.New("link: initiator transport key unconfirmed")

type direction byte

const (
	both direction = iota
	reading
	writing
)

type Conn struct {
	raw          net.Conn
	send, recv   *noise.CipherState
	frame        int
	wmu          sync.Mutex
	writeTimeout time.Duration
	rmu          sync.Mutex
	buf          []byte
	stateMu      sync.Mutex
	terminal     error
	failed       direction
	confirmed    bool
	cleanup      sync.Once
	closed       chan struct{}
}

func handshakeInfo(p jcrypto.CryptoProvider) (jcrypto.HandshakeInfo, error) {
	if p == nil {
		return jcrypto.HandshakeInfo{}, ErrHandshake
	}
	info := p.HandshakeInfo()
	if !info.Valid() || info.KeySize != p.KeySize() {
		return jcrypto.HandshakeInfo{}, ErrHandshake
	}
	return info, nil
}

func FrameSize(p jcrypto.CryptoProvider) (int, error) {
	info, err := handshakeInfo(p)
	if err != nil {
		return 0, err
	}
	return wire.CellSize + info.TagSize, nil
}

func (c *Conn) SetWriteTimeout(d time.Duration) {
	c.wmu.Lock()
	c.writeTimeout = d
	c.wmu.Unlock()
}
func (c *Conn) status(d direction) (error, bool) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.seenBy(d), c.confirmed
}

// the direction that failed keeps its error, to the other one the link is
// closed: a caller that counts failures then counts each once
func (c *Conn) seenBy(d direction) error {
	if c.terminal == nil || c.failed == both || d == both || d == c.failed {
		return c.terminal
	}
	return fmt.Errorf("%w: %w", net.ErrClosed, c.terminal)
}
func (c *Conn) fail(d direction, err error) error {
	c.stateMu.Lock()
	firstFailure := c.terminal == nil
	if firstFailure {
		c.terminal, c.failed = err, d
	}
	first := c.seenBy(d)
	c.stateMu.Unlock()
	if firstFailure {
		close(c.closed)
		_ = c.raw.Close()
	}
	return first
}
func (c *Conn) WriteCell(cell *wire.Cell) error {
	c.wmu.Lock()
	err := c.writeCell(cell)
	c.wmu.Unlock()
	if err != nil && !errors.Is(err, ErrUnconfirmed) {
		c.discard()
	}
	return err
}
func (c *Conn) writeCell(cell *wire.Cell) error {
	if err, confirmed := c.status(writing); err != nil {
		return err
	} else if !confirmed {
		return ErrUnconfirmed
	}
	frame, err := c.send.Encrypt(nil, cell[:])
	if err != nil {
		return c.fail(writing, err)
	}
	if c.writeTimeout > 0 {
		if err := c.raw.SetWriteDeadline(time.Now().Add(c.writeTimeout)); err != nil {
			return c.fail(writing, err)
		}
	}
	if err := writeFull(c.raw, frame); err != nil {
		// the write can meet the end of the link before a read does
		if errors.Is(err, peerEnds[0]) || errors.Is(err, peerEnds[1]) {
			err = fmt.Errorf("%w: %w", net.ErrClosed, err)
		}
		return c.fail(writing, err)
	}
	return nil
}

// authenticated padding confirms the initiator but never reaches a circuit
func (c *Conn) ReadCell(cell *wire.Cell) error {
	for {
		if err := c.ReadFrame(cell); err != nil {
			return err
		}
		if !cell.IsPadding() {
			return nil
		}
	}
}

// ReadFrame returns link padding as well, for a reader that counts every frame
func (c *Conn) ReadFrame(cell *wire.Cell) error {
	c.rmu.Lock()
	err := c.readFrameLocked(cell)
	c.rmu.Unlock()
	if err != nil {
		c.discard()
	}
	return err
}
func (c *Conn) readFrameLocked(cell *wire.Cell) error {
	if err, _ := c.status(reading); err != nil {
		return err
	}
	if _, err := io.ReadFull(c.raw, c.buf); err != nil {
		return c.fail(reading, err)
	}
	plain, err := c.recv.Decrypt(nil, c.buf)
	// a key at its limit says nothing against the frame or whoever sent it
	if errors.Is(err, noise.ErrLimit) {
		return c.fail(reading, err)
	}
	if err != nil {
		return c.fail(reading, fmt.Errorf("%w: %w", ErrFrame, err))
	}
	defer secmem.Zero(plain)
	if len(plain) != wire.CellSize {
		return c.fail(reading, ErrFrame)
	}
	c.stateMu.Lock()
	c.confirmed = true
	c.stateMu.Unlock()
	copy(cell[:], plain)
	return nil
}
func (c *Conn) FrameSize() int { return c.frame }

// Closed is closed once this side has given the link up, on an error or by Close
func (c *Conn) Closed() <-chan struct{} { return c.closed }
func (c *Conn) Err() error              { err, _ := c.status(both); return err }
func (c *Conn) Close() error {
	c.fail(both, net.ErrClosed)
	c.discard()
	return nil
}
func (c *Conn) discard() {
	c.cleanup.Do(func() {
		c.wmu.Lock()
		c.send.Destroy()
		c.wmu.Unlock()
		c.rmu.Lock()
		c.recv.Destroy()
		c.rmu.Unlock()
	})
}
