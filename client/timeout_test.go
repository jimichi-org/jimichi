package client_test

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/internal/leaktest"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/wire"
)

func dialWithin(t *testing.T, cfg client.Config, limit time.Duration) error {
	t.Helper()
	result := make(chan error, 1)
	go func() {
		c, err := client.Dial(cfg)
		if c != nil {
			_ = c.Close()
		}
		result <- err
	}()
	select {
	case err := <-result:
		return err
	case <-time.After(limit):
		t.Fatalf("Dial still waiting after %v", limit)
		return nil
	}
}

func silentNode(t *testing.T) client.Node {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan net.Conn, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			held <- conn
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		for {
			select {
			case conn := <-held:
				_ = conn.Close()
			default:
				return
			}
		}
	})
	_, pub, err := c25519.New().GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	return client.Node{Addr: ln.Addr().String(), StaticPub: pub}
}

func TestDialGivesUpOnASilentEntry(t *testing.T) {
	cfg := client.Config{
		Provider:         c25519.New(),
		Chain:            []client.Node{silentNode(t)},
		HandshakeTimeout: 200 * time.Millisecond,
	}
	err := dialWithin(t, cfg, 3*time.Second)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Dial returned %v, want a deadline error", err)
	}
}

func TestDialHookGetsTheDialTimeout(t *testing.T) {
	cfg := client.Config{
		Provider:    c25519.New(),
		Chain:       []client.Node{silentNode(t)},
		DialTimeout: 200 * time.Millisecond,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	err := dialWithin(t, cfg, 3*time.Second)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Dial returned %v, want the dial deadline", err)
	}
}

// an entry takes the setup and reads nothing more. The connection has no buffer,
// so the next write waits at once, as one over TCP does once its buffers are full
func TestAWriteToAnEntryThatStoppedReadingEndsTheCircuit(t *testing.T) {
	p := c25519.New()
	priv, pub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Release()
	near, far := net.Pipe()
	defer far.Close()
	go func() {
		c, err := link.AcceptWithConfig(far, p, link.AcceptConfig{Local: link.Local{StaticPriv: priv, StaticPub: pub}})
		if err != nil {
			return
		}
		var setup wire.Cell
		_ = c.ReadCell(&setup)
	}()
	const limit = 300 * time.Millisecond
	c, err := client.Dial(client.Config{
		Provider: p, Chain: []client.Node{{Addr: "entry:1", StaticPub: pub}}, WriteTimeout: limit,
		Dial: func(context.Context, string, string) (net.Conn, error) { return near, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	sent := make(chan error, 1)
	start := time.Now()
	go func() { sent <- c.Send([]byte("held")) }()
	select {
	case err := <-sent:
		if took := time.Since(start); !errors.Is(err, os.ErrDeadlineExceeded) || took < limit {
			t.Errorf("Send returned %v after %v, want the write deadline of %v", err, took, limit)
		}
	case <-time.After(5 * time.Second):
		t.Error("Send still waits after 5 s")
		_ = near.Close()
		<-sent
	}
	select {
	case _, ok := <-c.Replies():
		if ok {
			t.Error("a reply on a circuit nobody answers")
		}
	case <-time.After(5 * time.Second):
		t.Error("the circuit still stands")
	}
	if err := c.Send(nil); !errors.Is(err, client.ErrCircuitClosed) {
		t.Errorf("Send on the ended circuit: %v", err)
	}
	_ = c.Close()
}

// the end of the context ends a dial at any stage and well before its timeouts, and
// leaves no key
func TestTheContextEndsADial(t *testing.T) {
	waiting := func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	for name, hook := range map[string]func(context.Context, string, string) (net.Conn, error){"connecting": waiting, "in the handshake": nil} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			keys := leaktest.Track(c25519.New())
			start := time.Now()
			time.AfterFunc(200*time.Millisecond, cancel)
			c, err := client.DialContext(ctx, client.Config{Provider: keys, Chain: []client.Node{silentNode(t)}, Dial: hook})
			if took := time.Since(start); c != nil || err == nil || took > client.DefaultHandshakeTimeout/2 {
				t.Fatalf("a circuit %v, %v after %v", c != nil, err, took)
			}
			keys.Expect(t, "as DialContext returned", leaktest.Count{})
			if keys.Made().Buffers == 0 {
				t.Error("no key was made")
			}
		})
	}
}

// the context of the dial is not the one of the circuit
func TestACircuitOutlivesTheContextOfItsDial(t *testing.T) {
	p := c25519.New()
	priv, pub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Release()
	near, far := net.Pipe()
	defer far.Close()
	cells := make(chan struct{}, 2)
	go func() {
		c, err := link.AcceptWithConfig(far, p, link.AcceptConfig{Local: link.Local{StaticPriv: priv, StaticPub: pub}})
		if err != nil {
			return
		}
		var cell wire.Cell
		for c.ReadCell(&cell) == nil {
			cells <- struct{}{}
		}
	}()
	ctx, cancel := context.WithCancel(t.Context())
	c, err := client.DialContext(ctx, client.Config{
		Provider: p, Chain: []client.Node{{Addr: "entry:1", StaticPub: pub}},
		Dial: func(context.Context, string, string) (net.Conn, error) { return near, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cancel()
	time.Sleep(50 * time.Millisecond)
	if err := c.Send([]byte("after")); err != nil {
		t.Fatal(err)
	}
	for _, what := range []string{"setup", "cell"} {
		select {
		case <-cells:
		case <-time.After(5 * time.Second):
			t.Fatalf("no %s at the entry", what)
		}
	}
}
