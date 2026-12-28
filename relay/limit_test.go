package relay

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/internal/limittest"
	"github.com/jimichi-org/jimichi/wire"
)

func onlyCircuit(t *testing.T, r *Relay) *circuit {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.circuits) != 1 {
		t.Fatalf("%d circuits, want 1", len(r.circuits))
	}
	for _, c := range r.circuits {
		return c
	}
	return nil
}

// a key of any node that has two messages left takes them and ends the circuit
// at the third: the node counts one broken circuit and no failure of its own,
// the others only lose a link, the client sees the end without a class and no
// node keeps the circuit. A layer key passes two more round trips in every
// mode; on a clock padding uses up a frame key, so there two is the most
func TestKeyAtItsLimitEndsTheCircuit(t *testing.T) {
	modes := []struct {
		name string
		cfg  Config
	}{
		{"at once", Config{}},
		{"on a clock", Config{Period: 2 * time.Millisecond}},
		{"delayed", Config{Delay: time.Millisecond}},
	}
	keys := []struct {
		path  string
		index int
	}{
		{"hop.usage", int(wire.Forward)}, {"hop.usage", int(wire.Backward)},
		{"in.recv", 0}, {"in.send", 0}, {"next.send", 0}, {"next.recv", 0},
	}
	for _, kind := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		for _, mode := range modes {
			for at, node := range []string{"entry", "middle", "exit"} {
				for _, key := range keys {
					layer := key.path == "hop.usage"
					if node == "exit" && strings.HasPrefix(key.path, "next") {
						continue
					}
					name := kind.String() + "/" + mode.name + "/" + node + "/" + key.path
					if layer {
						name += []string{"/forward", "/backward"}[key.index]
					}
					t.Run(name, func(t *testing.T) {
						p, err := suite.New(kind)
						if err != nil {
							t.Fatal(err)
						}
						nodes := make([]*served, 3)
						chain := make([]client.Node, len(nodes))
						for i := range nodes {
							cfg := mode.cfg
							cfg.Deliver = echo
							ln, err := net.Listen("tcp", "127.0.0.1:0")
							if err != nil {
								t.Fatal(err)
							}
							nodes[i] = serveOn(t, p, cfg, ln)
							chain[i] = client.Node{Addr: nodes[i].addr, StaticPub: nodes[i].pub}
						}
						cl, err := client.Dial(client.Config{Provider: p, Chain: chain})
						if err != nil {
							t.Fatal(err)
						}
						defer cl.Close()
						roundTrip(t, cl)

						limittest.Leave(t, onlyCircuit(t, nodes[at].r), key.path, key.index, 2)
						replies := 0
						for open := true; open; {
							if err := cl.Send([]byte("ping")); err != nil {
								waitClosed(t, cl, 3*time.Second)
								break
							}
							select {
							case _, open = <-cl.Replies():
								if open {
									replies++
								}
							case <-time.After(3 * time.Second):
								t.Fatalf("no reply and no end after %d replies", replies)
							}
						}
						exact := layer || mode.cfg.Period == 0
						if replies > 2 || exact && replies != 2 {
							t.Fatalf("%d replies past the setting of the limit, want 2", replies)
						}
						if refused := cl.Refused(); refused != nil {
							t.Fatalf("Refused = %v, want no class", refused)
						}
						if err := cl.Send(nil); !errors.Is(err, client.ErrCircuitClosed) || errors.Is(err, jcrypto.ErrLimit) {
							t.Fatalf("Send after the end: %v, want %v", err, client.ErrCircuitClosed)
						}
						for i, n := range nodes {
							waitNoCircuits(t, n.r)
							want := uint64(0)
							if i == at {
								want = 1
							}
							// both halves of a circuit find the key used up, and the one that counts
							// may do so after the other took the circuit out
							for end := time.Now().Add(3 * time.Second); n.r.Stats().Snapshot().Broken < want && time.Now().Before(end); {
								time.Sleep(time.Millisecond)
							}
							if s := n.r.Stats().Snapshot(); s.Broken != want || s.FailedLocal != 0 || s.TimedOut != 0 {
								t.Fatalf("node %d: broken %d, failed local %d, timed out %d; want %d, 0 and 0", i, s.Broken, s.FailedLocal, s.TimedOut, want)
							}
						}
					})
				}
			}
		}
	}
}

func waitNoCircuits(t *testing.T, r *Relay) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
		r.mu.Lock()
		n := len(r.circuits) + len(r.owners)
		r.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d circuits kept after the end", n)
		}
	}
}

// a client on the clock of 190 ms, and one forty times faster, stay below the
// limits of both suites for the whole default life of a circuit. 24 h are
// 86400 s: 454 736 cells at 190 ms and 17 280 000 at 5 ms, against 2^27 =
// 134 217 728 for a layer key each way and 2^28 for a frame key. It takes 1554
// cells a second without a pause to get there within that life
func TestLimitsLieBeyondTheLifeOfACircuit(t *testing.T) {
	for _, kind := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		cells := jcrypto.MessageLimit(kind) / 2
		for period, want := range map[time.Duration]uint64{190 * time.Millisecond: 454_736, 5 * time.Millisecond: 17_280_000} {
			got := uint64(DefaultCircuitLifetime / period)
			if got != want || got >= cells/4 {
				t.Errorf("%s at %v: %d cells in %v, want %d and well below %d", kind, period, got, DefaultCircuitLifetime, want, cells)
			}
		}
		if perSecond := cells / uint64(DefaultCircuitLifetime/time.Second); kind == jcrypto.SuiteGOST && perSecond != 1553 {
			t.Errorf("the limit of %s is met at %d cells a second, want 1553", kind, perSecond)
		}
	}
}
