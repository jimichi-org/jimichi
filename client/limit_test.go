package client

import (
	"errors"
	"slices"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/internal/limittest"
	"github.com/jimichi-org/jimichi/wire"
)

// what the end over the client's own limit looks like: the link is closed, the
// replies are over, no class is left and nothing can be sent
func expectEndWithoutClass(t *testing.T, cl *Client, s *scriptedChain) {
	t.Helper()
	s.expectClosedByClient(t)
	if err := cl.Refused(); err != nil || cl.Broken() {
		t.Fatalf("Refused = %v, Broken = %v, want no class", err, cl.Broken())
	}
	for range 2 {
		if err := cl.Send([]byte("late")); !errors.Is(err, ErrCircuitClosed) || errors.Is(err, jcrypto.ErrLimit) {
			t.Fatalf("Send after the end: %v, want %v", err, ErrCircuitClosed)
		}
	}
}

// with two cells left to a key of the client, a layer key or that of the entry
// link, two go through and the third ends the circuit
func TestOwnKeyAtItsLimitEndsTheCircuit(t *testing.T) {
	for _, suite := range replySuites {
		for _, sending := range []struct {
			name, path string
		}{{"layer", "circuit.usage"}, {"link", "conn.send"}} {
			t.Run(suite.String()+"/sending/"+sending.name, func(t *testing.T) {
				cl, s := dialScripted(t, replyProvider(t, suite))
				limittest.Leave(t, cl, sending.path, int(wire.Forward), 2)
				write(t, cl, s, 2)
				s.send(t, -1, s.reply(t, 0, "a"))
				if got := nextReply(t, cl); got != "a" {
					t.Fatalf("reply %q before the limit", got)
				}
				if err := cl.Send([]byte("one too many")); !errors.Is(err, jcrypto.ErrLimit) || !errors.Is(err, ErrCircuitClosed) {
					t.Fatalf("Send at the limit: %v, want %v and %v", err, jcrypto.ErrLimit, ErrCircuitClosed)
				}
				if left := repliesUntilClosed(t, cl); len(left) != 0 {
					t.Fatalf("replies %q after the end", left)
				}
				expectEndWithoutClass(t, cl, s)
			})
		}
		for _, receiving := range []struct {
			name, path string
		}{{"layer", "circuit.usage"}, {"link", "conn.recv"}} {
			t.Run(suite.String()+"/receiving/"+receiving.name, func(t *testing.T) {
				cl, s := dialScripted(t, replyProvider(t, suite))
				limittest.Leave(t, cl, receiving.path, int(wire.Backward), 2)
				write(t, cl, s, 3)
				s.send(t, 2, s.reply(t, 0, "a"), s.cover(t, 1), s.reply(t, 2, "c"))
				if got := repliesUntilClosed(t, cl); !slices.Equal(got, []string{"a"}) {
					t.Fatalf("replies %q, want the one below the limit", got)
				}
				expectEndWithoutClass(t, cl, s)
			})
		}
	}
}

// with a schedule or a cover stream there is no caller to take the error, and
// the circuit ends all the same: two more cells reach the entry and then the
// link closes
func TestLimitEndsTheCircuitOfASchedule(t *testing.T) {
	const tick = 5 * time.Millisecond
	for name, cfg := range map[string]Config{
		"schedule": {Mode: ConstantRate, Rate: tick},
		"cover":    {CoverRate: tick},
	} {
		for _, suite := range replySuites {
			t.Run(name+"/"+suite.String(), func(t *testing.T) {
				cl, s := dialScriptedAs(t, replyProvider(t, suite), cfg)
				cl.sendMu.Lock()
				before := cl.sent.Load()
				limittest.Leave(t, cl, "circuit.usage", int(wire.Forward), 2)
				cl.sendMu.Unlock()
				s.read(t, int(before)+2)
				if left := repliesUntilClosed(t, cl); len(left) != 0 {
					t.Fatalf("replies %q nobody sent", left)
				}
				if sent := cl.sent.Load(); sent != before+2 {
					t.Fatalf("%d cells went out, want %d", sent, before+2)
				}
				expectEndWithoutClass(t, cl, s)
			})
		}
	}
}

// the end over a limit and a refusal can meet: the class stays whichever comes
// second
func TestEndWithoutAClassKeepsTheRefusal(t *testing.T) {
	cl, _ := dialScripted(t, replyProvider(t, replySuites[0]))
	cl.end(ErrReplyOutOfTurn)
	cl.end(nil)
	if got := cl.Refused(); got != ErrReplyOutOfTurn {
		t.Fatalf("Refused = %v, want %v", got, ErrReplyOutOfTurn)
	}
}
