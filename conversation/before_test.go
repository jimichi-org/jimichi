package conversation

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
)

// messages handed over before the contact is pinned wait in the outbox. Until
// the state that carries them, established at the initiator and confirmed at
// the responder, no tick seals one, a full outbox drops the next instead of
// letting it out, and a hybrid handshake that came in part changes nothing. The
// state is the oracle and not CanSealReal, which is what is on trial. On the
// wire a dummy looks the same, so the records sealed are counted
func TestNoBodyBeforeTheSession(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, cover := range []bool{true, false} {
			t.Run(putting{cover: cover}.String(), func(t *testing.T) {
				n := newNet(t, p, nil)
				ini, resp := n.hybridPair(t, 1, 1, func(c *Config) { c.CoverPuts, c.Outbox = cover, 3 })
				n.wrap(func(next deliverFunc) deliverFunc {
					return func(circuit uint64, payload []byte) []byte {
						if bytes.Contains(payload, []byte("body of ")) {
							t.Error("a message lies open in a request")
						}
						return next(circuit, payload)
					}
				})
				carries := map[*testPeer]e2e.State{ini: e2e.StateEstablished, resp: e2e.StateConfirmed}
				want := map[*testPeer][]string{}
				waited := map[*testPeer]int{}
				for pr, open := range carries {
					for k := range 4 {
						pr.send(t, fmt.Sprintf("body of %s %d", pr.name, k))
					}
					want[pr] = pr.outbox()
					if len(want[pr]) != 3 || pr.c.Stats().OutboxDropped != 1 {
						t.Fatalf("%s holds %q and dropped %d, want three and one", pr.name, want[pr], pr.c.Stats().OutboxDropped)
					}
					pr.around = func(tick func()) {
						before, ready := pr.c.Stats().Session.Sent, pr.state() == open
						tick()
						if ready {
							return
						}
						waited[pr]++
						if got := pr.c.Stats().Session.Sent; got != before {
							t.Errorf("%s sealed a message in the state %v", pr.name, pr.state())
						}
					}
				}
				parts, held := 0, 0
				resp.arrives = func(reply []byte) {
					if rep, err := mailbox.ParseReply(reply); err == nil && rep.Status&mailbox.StatusRecord != 0 && rep.Record[0] == 0x01 {
						parts++
					}
				}
				n.after = append(n.after, func() {
					if parts > 0 && parts < partCount && p.KEMInfo().Valid() {
						held++
						if resp.state() == e2e.StateEstablished || len(resp.got) != 0 {
							t.Errorf("%d of %d parts give the state %v and %q", parts, partCount, resp.state(), resp.got)
						}
					}
				})
				dummies := uint64(0)
				n.run(3)
				pair(t, ini, resp)
				n.until("the session confirmed", 200, func() bool {
					if resp.state() == e2e.StateEstablished {
						dummies = resp.session().DummiesSent
					}
					return confirmed(ini, resp)
				})
				if waited[ini] <= 3 || waited[resp] <= waited[ini] || held > 0 != p.KEMInfo().Valid() || dummies > 0 != cover {
					t.Fatalf("ticks without a session %d and %d, %d with a handshake in part, %d dummies of the unconfirmed responder", waited[ini], waited[resp], held, dummies)
				}

				n.until("three messages each way", 60, func() bool { return len(ini.got) >= 3 && len(resp.got) >= 3 })
				n.run(20)
				if !slices.Equal(resp.got, want[ini]) || !slices.Equal(ini.got, want[resp]) {
					t.Fatalf("the messages came as %q and %q", resp.got, ini.got)
				}
			})
		}
	})
}
