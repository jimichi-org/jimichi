package conversation

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
)

// the replies to every put of a handshake record of pr answer another tag, so
// pr never learns of an 01 and goes on offering the record
func (n *testNet) spoilHandshakes(pr *testPeer) {
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			req, err := mailbox.ParseRequest(payload)
			reply := next(circuit, payload)
			if f := pr.circ(); err == nil && f != nil && circuit == f.id && req.Puts() && !dataRecord(req) {
				reply[2]++
			}
			return reply
		}
	})
}

// turns the next spoiled reply to a put of pr into a refusal and hands it over
func (pr *testPeer) refuseNext(t *testing.T, status byte) {
	t.Helper()
	f := pr.circ()
	if len(f.flights) == 0 || !f.flights[0].reached || pr.c.pending[0].put == nil || !pr.c.pending[0].put.handshake {
		t.Fatal("the next reply is not one to a put of a handshake record")
	}
	reply := f.flights[0].reply
	f.flights = f.flights[1:]
	reply[2]--
	reply[3] = reply[3]&^mailbox.PutMask | status
	pr.c.onReply(reply)
}

// a copy of a handshake record is refused after the session stopped offering
// it, and before the next tick: the refusal is counted and changes nothing. At
// the responder its first data record has confirmed the session, at the
// initiator kk2 has come. While the record is offered a refusal turns stall
// mode on
func TestARefusedCopyOfAHandshakeRecordNoLongerOffered(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, role := range []e2e.Role{e2e.RoleInitiator, e2e.RoleResponder} {
			for _, status := range []byte{mailbox.PutFull, mailbox.PutRefused} {
				for _, offered := range []bool{false, true} {
					t.Run(fmt.Sprintf("%v/%02b/offered %v", role, status, offered), func(t *testing.T) {
						n := newNet(t, p, nil)
						pi, pr := parties(t, p)
						ini, resp := n.join("initiator", pi, 1, 1, nil), n.join("responder", pr, 1, 1, nil)
						to, done := ini, func() bool { return ini.state() == e2e.StateEstablished }
						if role == e2e.RoleResponder {
							to, done = resp, func() bool { return confirmed(ini, resp) }
						}
						to.down, to.circ().down = 8, 8
						n.spoilHandshakes(to)
						checked := false
						to.around = func(tick func()) {
							first := len(to.c.pending) > 0 && to.c.pending[0].put != nil && to.c.pending[0].put.handshake
							if !checked && first && (offered || done()) {
								checked = true
								if to.c.session.Offers(nil) != offered || to.c.stall {
									t.Fatalf("offered %v, stall %v", to.c.session.Offers(nil), to.c.stall)
								}
								before := to.c.Stats().PutRefused
								to.refuseNext(t, status)
								if to.c.stall != offered || to.c.Stats().PutRefused != before+1 {
									t.Fatalf("after the refusal: stall %v, %d refused", to.c.stall, to.c.Stats().PutRefused-before)
								}
							}
							tick()
						}
						pair(t, ini, resp)
						n.until("the refusal", 60, func() bool { return checked })
						if offered {
							return
						}
						n.until("the session confirmed", 60, func() bool { return confirmed(ini, resp) })
						ini.send(t, "there")
						resp.send(t, "back")
						n.until("messages both ways", 60, func() bool { return resp.count("there") == 1 && ini.count("back") == 1 })
						if to.c.stall || to.c.Stats().PutRefused != 1 {
							t.Fatalf("stall %v, %d refused", to.c.stall, to.c.Stats().PutRefused)
						}
					})
				}
			}
		}
	})
}

// the queue of the responder stays full, so the mailbox never stores kk1: the
// initiator writes a new one every 7.5 min on the default bounds. Another
// HandshakeTimeout goes into the limit twice: 300 + 30 + 2 x 10 s
func TestAKK1NeverStoredIsWrittenAnew(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for timeout, life := range map[time.Duration]time.Duration{0: 450 * time.Second, 10 * time.Second: 350 * time.Second} {
			n := newNet(t, p, func(l *mailbox.Limits) { l.Depth = 1 })
			pi, pr := parties(t, p)
			ini := n.join("initiator", pi, 1, 1, func(c *Config) { c.Session.HandshakeTimeout = timeout })
			resp := n.join("responder", pr, 1, 1, nil)
			resp.paused = true
			// the one place in the queue is always taken
			n.before = append(n.before, func() { n.putFrom(1<<40, resp, garbage(t, 0x7f)) })
			n.step()
			if err := ini.c.onPair(resp.party.id.Card()); err != nil {
				t.Fatal(err)
			}
			written := n.clock.Now()
			for epoch := uint64(1); epoch <= 2; epoch++ {
				n.until("a new kk1", n.steps(life)+1, func() bool { return ini.c.epoch == epoch })
				if age := n.clock.Now().Sub(written); age < life || age > life+testRate {
					t.Fatalf("epoch %d after %v, want %v", epoch, age, life)
				}
				written = n.clock.Now()
			}
			if s := ini.c.Stats(); s.PutRefused == 0 || s.Session.Stale != 0 {
				t.Fatalf("%+v", s)
			}
		}
	})
}

// tells when the initiator makes the key of a kk1, which takes a third of a
// period, against the requests it sends
type slowKeys struct {
	jcrypto.CryptoProvider
	clock *testClock
	log   []string
}

func (p *slowKeys) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	p.log = append(p.log, "key")
	p.clock.Add(testRate / 3)
	return p.CryptoProvider.GenerateEphemeral()
}

// whatever makes the initiator start over, the request of that tick leaves
// before the key of the new kk1 is made and at the time of the tick, and the
// kk1 is in the request of the next one
func TestARestartComesAfterTheRequest(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, cover := range []bool{true, false} {
			for _, cause := range []string{"no kk2", "an old kk1", "staleness"} {
				t.Run(fmt.Sprintf("%s, %v", cause, putting{cover: cover}), func(t *testing.T) {
					n := newNet(t, p, func(l *mailbox.Limits) { l.Depth = 2 })
					pi, pr := parties(t, p)
					slow := &slowKeys{CryptoProvider: p, clock: n.clock}
					ini := n.join("initiator", pi, 1, 1, func(c *Config) {
						c.Provider, c.CoverPuts = slow, cover
						c.Session.HandshakeTimeout, c.Session.HandshakeLife = ticks(40), ticks(100)
						if cause == "an old kk1" {
							c.Session.HandshakeTimeout = ticks(200)
						}
					})
					resp := n.join("responder", pr, 1, 1, coverPuts(cover))
					if cause == "staleness" {
						n.start(t, ini, resp)
					} else {
						resp.paused = true
						if err := ini.c.onPair(resp.party.id.Card()); err != nil {
							t.Fatal(err)
						}
						n.step()
					}
					resp.paused = true
					ini.circ().onSend = func() { slow.log = append(slow.log, "send") }

					epoch, restarted := ini.c.epoch, false
					ini.around = func(tick func()) {
						slow.log = nil
						at := n.clock.Now()
						tick()
						if ini.c.epoch == epoch || restarted {
							return
						}
						restarted = true
						if !slices.Equal(slow.log, []string{"send", "key"}) {
							t.Fatalf("on the tick of the restart: %v", slow.log)
						}
						last := ini.c.pending[len(ini.c.pending)-1]
						if !last.sentAt.Equal(at) || last.put != nil && last.put.handshake {
							t.Fatalf("the request of the tick left at %v, the tick was at %v; put %+v", last.sentAt, at, last.put)
						}
					}
					n.until("the restart", 600, func() bool { return restarted })
					kk1, ok := ini.c.session.Handshake()
					if !ok {
						t.Fatal("no kk1 after the restart")
					}
					n.step()
					if puts := ini.circ().puts(); !bytes.Equal(puts[len(puts)-1], kk1) || !slices.Equal(slow.log, []string{"send"}) {
						t.Fatalf("the next request does not carry the new kk1 alone: %v", slow.log)
					}
				})
			}
		}
	})
}

// gives no direction key while it fails: kk2 has opened by the time the
// handshake splits. The hybrid one splits by a KDF without an input
type failingSplit struct {
	jcrypto.CryptoProvider
	fails  bool
	failed int
}

func (p *failingSplit) DeriveKey(secret *secmem.Buffer, purpose string, ctx jcrypto.Context, size int) (*secmem.Buffer, error) {
	if p.fails && purpose == "noise/split/i2r" {
		p.failed++
		return nil, errors.New("no key memory")
	}
	return p.CryptoProvider.DeriveKey(secret, purpose, ctx, size)
}

func (p *failingSplit) NoiseKDF2(chain, secret *secmem.Buffer) (*secmem.Buffer, *secmem.Buffer, error) {
	if p.fails && secret == nil {
		p.failed++
		return nil, nil, errors.New("no key memory")
	}
	return p.CryptoProvider.NoiseKDF2(chain, secret)
}

// a kk2 that opened and then failed makes the session start over inside
// Receive, between two ticks: the next put carries the new kk1 under the new
// epoch, so the 01 of that very put takes it off
func TestAKK2ThatFailedAfterItOpenedStartsOver(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		failing := &failingSplit{CryptoProvider: p, fails: true}
		ini := n.join("initiator", pi, 1, 1, func(c *Config) { c.Provider = failing })
		resp := n.join("responder", pr, 1, 1, nil)
		var first *put
		ini.around = func(tick func()) {
			restarted := failing.failed == 1 && first == nil
			if restarted && (ini.c.epoch != 0 || ini.c.session.Epoch() != 1) {
				t.Fatalf("before the tick: epoch %d, of the session %d", ini.c.epoch, ini.c.session.Epoch())
			}
			tick()
			if restarted {
				failing.fails = false
				first = ini.c.pending[len(ini.c.pending)-1].put
			}
		}
		pair(t, ini, resp)
		n.until("the failure", 40, func() bool { return first != nil })
		if !first.handshake || first.epoch != 1 || !ini.c.session.Offers(first.rec) {
			t.Fatalf("the put after the failure is not the new kk1 under epoch 1: handshake %v, epoch %d", first.handshake, first.epoch)
		}
		n.until("the reply to the put", 5, func() bool {
			return !slices.ContainsFunc(ini.c.pending, func(r *request) bool { return r.put == first })
		})
		if ini.c.session.Offers(first.rec) {
			t.Fatal("the first 01 of the new kk1 did not take it off")
		}
		n.until("the session", 40, func() bool { return confirmed(ini, resp) })
	})
}

// no circuit can be built for longer than a kk1 lives: the private half goes in
// its time all the same, and the next circuit starts with the kk1 of the new
// epoch
func TestAKK1GrowsOldWithoutACircuit(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		ini := n.join("initiator", pi, 1, 1, nil)
		resp := n.join("responder", pr, 1, 1, nil)
		if err := ini.c.onPair(resp.party.id.Card()); err != nil {
			t.Fatal(err)
		}
		written := n.clock.Now()
		ini.dialErr = errors.New("no circuit")
		ini.circ().closed = true
		ini.c.onEnd()
		n.until("a new kk1", n.steps(451*time.Second), func() bool { return ini.c.epoch == 1 })
		if age := n.clock.Now().Sub(written); age != 450*time.Second || ini.circ() != nil {
			t.Fatalf("a new kk1 after %v, circuit %v", age, ini.circ())
		}
		ini.dialErr = nil
		n.until("a circuit", n.steps(maxPause)+1, func() bool { return ini.circ() != nil })
		n.step()
		if puts := ini.circ().puts(); len(puts) != 1 || !ini.c.session.Offers(puts[0]) {
			t.Fatal("the new circuit does not start with the new kk1")
		}
		if err := resp.c.onPair(ini.party.id.Card()); err != nil {
			t.Fatal(err)
		}
		n.until("the session", 40, func() bool { return confirmed(ini, resp) })
	})
}

// the responder is away from the start, for longer than records live, and comes
// back at any moment of the sweep and of the life of kk1, its queue empty or
// with 12 foreign records ahead: the session stands within 20 s
func TestTheResponderComesBackAfterTheTTL(t *testing.T) {
	t.Parallel()
	step := 7*time.Second + 400*time.Millisecond
	if testing.Short() || underRace {
		step *= 9
	}
	p := c25519(t)
	for _, way := range [][2]int{{1, 0}, {2, 1}, {5, 5}} {
		for _, ahead := range []int{0, 12} {
			t.Run(fmt.Sprintf("circle %d, %d ahead", way[0]+way[1], ahead), func(t *testing.T) {
				worst := time.Duration(0)
				for away := 300 * time.Second; away <= 1200*time.Second; away += step {
					n := newNet(t, p, nil)
					pi, pr := parties(t, p)
					ini, resp := n.join("initiator", pi, way[0], way[1], nil), n.join("responder", pr, way[0], way[1], nil)
					for range ahead {
						n.putFrom(1<<40, resp, garbage(t, 0x7f))
					}
					resp.paused = true
					pair(t, ini, resp)
					n.run(n.steps(away))
					resp.paused = false
					took := n.until("the session", n.steps(20*time.Second), func() bool { return confirmed(ini, resp) })
					worst = max(worst, ticks(took))
				}
				t.Logf("back within %v", worst)
			})
		}
	}
}
