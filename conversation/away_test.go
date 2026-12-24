package conversation

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
	"unsafe"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
)

// no circuit of pr for d: the one it has ends and every dial fails
func (n *testNet) away(pr *testPeer, d time.Duration) {
	n.t.Helper()
	pr.dialErr = errors.New("dial: refused")
	pr.circ().closed = true
	pr.c.onEnd()
	n.run(n.steps(d))
	pr.dialErr = nil
}

// a pair with the responder in one of the states an outage of it may begin in, and
// the messages it has sent by then: none, or the ones whose copies go on under a
// session that went stale while the initiator had no circuit
func (n *testNet) startWith(t *testing.T, state e2e.State, ini, resp *testPeer) (sent []string) {
	t.Helper()
	switch state {
	case e2e.StateConfirmed:
		n.start(t, ini, resp)
	case e2e.StateEstablished:
		pair(t, ini, resp)
		n.until("the session up at both", n.steps(2*time.Minute), func() bool {
			return ini.state() == e2e.StateEstablished && resp.state() == e2e.StateEstablished
		})
	case e2e.StateStale:
		n.start(t, ini, resp)
		n.run(n.steps(4 * time.Second))
		sent = numbered("w", 40)
		resp.send(t, sent...)
		n.away(ini, 100*time.Second)
		n.until("the initiator back", n.steps(2*time.Minute), func() bool { return ini.c.circ != nil })
	}
	if got := resp.state(); got != state {
		t.Fatalf("the responder is %v, want %v", got, state)
	}
	return sent
}

type outage struct {
	who   side
	from  e2e.State
	cover bool
	// how long every dial of that side fails
	down time.Duration
	// the periods of the initiator and of the responder, multiples of 100 ms, and the
	// steps of 100 ms a request and a reply take
	ini, resp time.Duration
	trip      int
}

func (o outage) String() string {
	return fmt.Sprintf("%v/%v/cover %v/%v/%v and %v/trip %d", o.who, o.from, o.cover, o.down, o.ini, o.resp, o.trip)
}

// one side has no circuit for longer or shorter than the stale bound, and what it
// says meanwhile and for four minutes from its return arrives, as does what the
// other side says. A responder back after that bound cannot know that the initiator
// has started over, until the kk1 behind the old records of its queue
func (o outage) run(t *testing.T, p jcrypto.CryptoProvider) {
	n := newNet(t, p, nil)
	n.beat = 100 * time.Millisecond
	ini, resp := n.silentPair(t, silentCase{put: putting{cover: o.cover}, ini: o.ini, resp: o.resp})
	for _, x := range []*testPeer{ini, resp} {
		x.up, x.down = o.trip, o.trip
		x.circ().up, x.circ().down = o.trip, o.trip
	}
	queued := n.startWith(t, o.from, ini, resp)
	if o.from == e2e.StateConfirmed {
		n.run(n.steps(10 * time.Second))
	}
	gone, stayed := ini, resp
	if o.who == silentResponder {
		gone, stayed = resp, ini
	}
	n.away(gone, o.down)
	last, later := numbered("q", 40), numbered("l", 240)
	gone.send(t, last...)
	queued = append(queued, last...)
	n.until("a circuit", n.steps(2*time.Minute), func() bool { return gone.c.circ != nil })
	for _, m := range later {
		gone.send(t, m)
		stayed.send(t, "to "+m)
		n.run(n.steps(time.Second))
	}
	lost := func() (from, to int) {
		for _, m := range append(slices.Clone(queued), later...) {
			if stayed.count(m) == 0 {
				from++
			}
		}
		for _, m := range later {
			if gone.count("to "+m) == 0 {
				to++
			}
		}
		return from, to
	}
	for end := n.tick + n.steps(20*time.Minute); n.tick < end; n.step() {
		if len(gone.outbox())+len(stayed.outbox()) == 0 && confirmed(ini, resp) {
			break
		}
	}
	// a full queue at the longer period
	n.run(n.steps(time.Minute))
	if from, to := lost(); from+to != 0 {
		t.Errorf("lost %d messages of the side that was away and %d to it", from, to)
	}
	if !confirmed(ini, resp) {
		t.Errorf("the initiator %v, the responder %v", ini.state(), resp.state())
	}
}

func TestNothingIsLostByASideThatWasAway(t *testing.T) {
	const slow = 1500 * time.Millisecond
	outages := []time.Duration{30 * time.Second, 65 * time.Second, 100 * time.Second, 280 * time.Second, 400 * time.Second}
	rates := [][2]time.Duration{{testRate, testRate}, {slow, testRate}, {testRate, slow}}
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		outages, rates, trips := outages, rates, []int{1, 5}
		if underRace || testing.Short() {
			outages, rates, trips = []time.Duration{65 * time.Second, 280 * time.Second}, rates[:1], trips[:1]
		}
		for _, s := range []struct {
			who  side
			from e2e.State
		}{
			{silentInitiator, e2e.StateConfirmed},
			{silentResponder, e2e.StateConfirmed}, {silentResponder, e2e.StateEstablished}, {silentResponder, e2e.StateStale},
		} {
			for _, cover := range []bool{true, false} {
				for _, down := range outages {
					for _, rate := range rates {
						for _, trip := range trips {
							o := outage{s.who, s.from, cover, down, rate[0], rate[1], trip}
							t.Run(o.String(), func(t *testing.T) {
								t.Parallel()
								o.run(t, p)
							})
						}
					}
				}
			}
		}
	})
}

// the initiator starts again under the same identity, and the responder has opened
// and refused its kk1: messages wait for the new session and none goes out under
// the old one
func TestARefusedKK1HoldsTheMessages(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, cover := range []bool{true, false} {
			t.Run(fmt.Sprintf("cover %v", cover), func(t *testing.T) {
				n := newNet(t, p, nil)
				ini, resp := n.silentPair(t, silentCase{put: putting{cover: cover}, ini: testRate, resp: testRate})
				n.start(t, ini, resp)
				n.run(20)
				ini = n.restart(ini, resp)
				n.until("the kk1 refused", 100, func() bool { return resp.session().RefusedHandshakes > 0 })
				bodies, sent := numbered("m", 40), resp.session().Sent
				resp.send(t, bodies...)
				epoch := resp.c.epoch
				n.until("a new session", n.steps(restartBound), func() bool {
					if resp.c.epoch == epoch && resp.session().Sent != sent {
						t.Fatal("a message sealed under the session the initiator no longer has")
					}
					return resp.c.epoch > epoch && confirmed(ini, resp)
				})
				n.until("every message", 200, func() bool { return ini.has(bodies) })
			})
		}
	})
}

// twelve messages are on their way when the circuit of the responder ends, none of them
// at the mailbox, and the initiator starts again meanwhile. By hand: the reply to the
// first request of the next circuit brings the kk1, or a part of it, before the third
// tick. So with cover puts the two records of the ticks before it are lost, without them
// the one record that goes as copies, and every other message waits for the new session.
// Without cover puts the refusal shows as no seal: the next one is still the keepalive
func TestARefusedKK1HoldsTheMessagesOfAnUnknownOutcome(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for cover, most := range map[bool]int{true: 2, false: 1} {
			t.Run(fmt.Sprintf("cover %v", cover), func(t *testing.T) {
				n := newNet(t, p, nil)
				ini, resp := n.silentPair(t, silentCase{put: putting{cover: cover}, ini: testRate, resp: testRate})
				n.start(t, ini, resp)
				n.run(20)
				ini.paused = true
				resp.circ().up = 1 << 20
				bodies := numbered("m", 12)
				resp.send(t, bodies...)
				n.run(len(bodies))
				if waiting := resp.outbox(); len(waiting) != 0 {
					t.Fatalf("no record of %q is on its way", waiting)
				}
				epoch := resp.c.epoch
				resp.dialErr = errors.New("dial: refused")
				resp.circ().closed = true
				resp.c.onEnd()
				ini = n.restart(ini, resp)
				ini.c.cfg.CoverPuts = cover
				n.run(20)
				resp.dialErr = nil
				n.until("the kk1 refused", 100, func() bool { return resp.session().RefusedHandshakes > 0 })
				sealed, last := resp.c.sealed, resp.c.lastSealed
				if !cover {
					n.until("a seal", n.steps(DefaultKeepalive), func() bool { return resp.c.sealed > sealed })
					if after := resp.c.lastSealed.Sub(last); after < DefaultKeepalive || resp.c.epoch != epoch {
						t.Fatalf("a seal %v after the last one, epoch %d, was %d", after, resp.c.epoch, epoch)
					}
				}
				n.until("a new session", n.steps(restartBound), func() bool { return resp.c.epoch > epoch && confirmed(ini, resp) })
				n.run(200)
				var lost []string
				for _, m := range bodies {
					if ini.count(m) == 0 {
						lost = append(lost, m)
					}
				}
				if len(lost) > most {
					t.Fatalf("lost %q, want at most %d", lost, most)
				}
			})
		}
	})
}

// three messages are on their way when the circuit of the responder ends 78 s after the
// last record of the initiator, which starts again under the same identity. By hand: the
// kk1 is refused within the next 10 s, the responder goes stale by the 90th second of
// fetches, and the keepalive, 30 s after the last seal, comes later than both. Only the
// record that went as copies before the kk1 is lost: a session gone stale gives no more
// copies than before
func TestTheMessagesWaitOverTheStaleness(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, cover := range []bool{true, false} {
			t.Run(fmt.Sprintf("cover %v", cover), func(t *testing.T) {
				n := newNet(t, p, nil)
				ini, resp := n.silentPair(t, silentCase{put: putting{cover: cover}, ini: testRate, resp: testRate})
				n.start(t, ini, resp)
				n.run(20)
				ini.paused = true
				n.run(n.steps(78 * time.Second))
				resp.circ().up = 1 << 20
				bodies := numbered("m", 3)
				resp.send(t, bodies...)
				n.run(len(bodies))
				epoch, last := resp.c.epoch, resp.c.lastSealed
				resp.dialErr = errors.New("dial: refused")
				resp.circ().closed = true
				resp.c.onEnd()
				ini = n.restart(ini, resp)
				ini.c.cfg.CoverPuts = cover
				n.run(5)
				resp.dialErr = nil
				n.until("the kk1 refused", 100, func() bool { return resp.session().RefusedHandshakes > 0 })
				n.until("the responder stale", 100, func() bool { return resp.state() == e2e.StateStale })
				if after := n.clock.Now().Sub(last); !cover && after >= DefaultKeepalive {
					t.Fatalf("stale %v after the last seal, want it before the keepalive", after)
				}
				n.until("a new session", n.steps(restartBound), func() bool { return resp.c.epoch > epoch && confirmed(ini, resp) })
				n.run(200)
				for _, m := range bodies[1:] {
					if ini.count(m) == 0 {
						t.Errorf("%s is lost", m)
					}
				}
			})
		}
	})
}

// twelve messages are on their way when the circuit of the responder ends 84 s after the
// last record of the initiator, which starts again under the same identity and puts a part
// of its kk1 every 1.4 s. By hand: the responder is back by the 88th second and stale
// some 4 s later, the first part comes after that, and the four parts behind it take 5.6 s
// more. No message goes out as a copy meanwhile
func TestAPartHoldsTheCopiesOfAStaleSession(t *testing.T) {
	n := newNet(t, hybrid(t), nil)
	ini, resp := n.silentPair(t, silentCase{ini: testRate, resp: testRate})
	n.start(t, ini, resp)
	n.run(20)
	ini.paused = true
	n.run(n.steps(84 * time.Second))
	resp.circ().up = 1 << 20
	bodies := numbered("m", 12)
	resp.send(t, bodies...)
	n.run(len(bodies))
	resp.circ().closed = true
	resp.c.onEnd()
	n.until("the responder stale", 100, func() bool { return resp.state() == e2e.StateStale })
	epoch, came := resp.c.epoch, false
	resp.arrives = func(reply []byte) {
		rep, err := mailbox.ParseReply(reply)
		came = came || err == nil && rep.Status&mailbox.StatusRecord != 0 && rep.Record[0] == 0x01
	}
	ini = n.restart(ini, resp)
	ini.c.cfg.CoverPuts, ini.every = false, 7
	n.until("the first part", 20, func() bool { return came })
	// the first may have reached the mailbox before the part came
	waiting, sent := resp.repeated(), len(resp.circ().sent)
	if len(waiting) < 2 || resp.c.epoch != epoch {
		t.Fatalf("%q wait at the first part, epoch %d, was %d", waiting, resp.c.epoch, epoch)
	}
	n.until("a new epoch", 60, func() bool { return resp.c.epoch > epoch })
	for i, r := range resp.circ().sent[sent:] {
		if dataRecord(r) {
			t.Fatalf("a copy in request %d after the first part", i+1)
		}
	}
	n.until("the messages that waited", n.steps(restartBound), func() bool { return ini.has(waiting[1:]) })
}

// an old kk1 the ring of the responder has forgotten, played back by the mailbox: it
// resets nothing, and the messages wait only for the next record of the initiator
func TestAReplayedKK1HoldsTheMessagesForOneRecord(t *testing.T) {
	eachHandshake(t, replayedKK1)
}

func replayedKK1(t *testing.T, p jcrypto.CryptoProvider) {
	n := newNet(t, p, nil)
	pi, pr := parties(t, p)
	ini := n.join("initiator", pi, 1, 1, nil)
	if err := ini.c.onPair(pr.id.Card()); err != nil {
		t.Fatal(err)
	}
	parts := 1
	if p.KEMInfo().Valid() {
		parts = 5
	}
	old := make([][mailbox.RecordSize]byte, parts)
	for i := range old {
		rec, ok := ini.c.session.Handshake()
		if !ok {
			t.Fatal("no kk1")
		}
		copy(old[i][:], rec)
	}
	ini.c.teardown()
	n.peers = nil
	ini = n.join("initiator again", pi, 1, 1, nil)
	resp := n.join("responder", pr, 1, 1, nil)
	n.start(t, ini, resp)
	n.run(20)
	epoch := resp.c.epoch
	for _, rec := range old {
		if got := n.putFrom(1<<40, resp, rec); got != mailbox.PutStored {
			t.Fatalf("the replay: status %#x", got)
		}
	}
	n.until("the replay refused", 40, func() bool { return resp.session().RefusedHandshakes > 0 })
	resp.send(t, "after")
	n.until("a message", 10, func() bool { return ini.count("after") == 1 })
	if resp.c.epoch != epoch || !confirmed(ini, resp) {
		t.Fatalf("epoch %d, was %d", resp.c.epoch, epoch)
	}
}

// the records of a kk1 from pr to peer that pr itself has forgotten
func (n *testNet) forgottenKK1(pr, peer *testPeer) [][mailbox.RecordSize]byte {
	n.t.Helper()
	s, err := e2e.NewSession(n.p, pr.party.id, peer.party.id.Card(), e2e.Options{Now: n.clock.Now})
	if err != nil {
		n.t.Fatal(err)
	}
	defer s.Close()
	parts := 1
	if n.p.KEMInfo().Valid() {
		parts = partCount
	}
	out := make([][mailbox.RecordSize]byte, parts)
	for i := range out {
		rec, ok := s.Handshake()
		if !ok {
			n.t.Fatal("no kk1")
		}
		out[i] = [mailbox.RecordSize]byte(rec)
	}
	return out
}

// the mailbox hands recs to pr before whatever its queue holds, one per fetch
func (n *testNet) handOutFirst(pr *testPeer, recs [][mailbox.RecordSize]byte) {
	waiting := slices.Clone(recs)
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			reply := next(circuit, payload)
			rep, err := mailbox.ParseReply(reply)
			if f := pr.circ(); err != nil || f == nil || circuit != f.id || len(waiting) == 0 {
				return reply
			}
			if rep.Status&mailbox.StatusRecord != 0 {
				waiting = append(waiting, rep.Record)
			}
			rep.Status |= mailbox.StatusRecord
			rep.Record, waiting = waiting[0], waiting[1:]
			return rep.Bytes()
		}
	})
}

// a responder back after the stale bound gets an old kk1 before the records its
// queue held: they open and end the hold of that kk1, and the messages go on waiting
// for the kk1 behind them
func TestAnOldKK1BeforeTheQueueLosesNothing(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, cover := range []bool{true, false} {
			t.Run(fmt.Sprintf("cover %v", cover), func(t *testing.T) {
				n := newNet(t, p, nil)
				ini, resp := n.silentPair(t, silentCase{put: putting{cover: cover}, ini: testRate, resp: testRate})
				n.start(t, ini, resp)
				n.run(20)
				old, epoch := n.forgottenKK1(ini, resp), ini.c.epoch
				resp.dialErr = errors.New("dial: refused")
				resp.circ().closed = true
				resp.c.onEnd()
				for i := range 8 {
					ini.send(t, fmt.Sprintf("i%d", i))
				}
				n.until("the initiator starts over", n.steps(2*time.Minute), func() bool { return ini.c.epoch > epoch })
				n.handOutFirst(resp, old)
				resp.dialErr = nil
				bodies := numbered("m", 40)
				resp.send(t, bodies...)
				n.until("the old kk1 refused", n.steps(2*time.Minute), func() bool { return resp.session().RefusedHandshakes > 0 })
				opened := resp.session().Received
				n.until("every message", n.steps(restartBound), func() bool { return ini.has(bodies) })
				if resp.c.Stats().Session.Received == opened {
					t.Fatal("no record behind the old kk1 opened")
				}
			})
		}
	})
}

// the initiator is gone for longer than the stale bound, and a responder that had no
// circuit for as long goes stale soon after it is back, with replies left to wait for.
// The kk1 of an initiator back by then ends that wait with the old session
func TestANewEpochEndsTheWaitForTheQueue(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		ini, resp := n.silentPair(t, silentCase{put: putting{cover: true}, ini: testRate, resp: testRate})
		n.start(t, ini, resp)
		n.run(20)
		ini.paused = true
		n.run(n.steps(DefaultStaleAfter - 2*time.Second))
		n.away(resp, DefaultStaleAfter+5*time.Second)
		n.until("the responder stale", n.steps(maxPause)+catchUpReplies, func() bool { return resp.state() == e2e.StateStale })
		epoch, left := resp.c.epoch, 0
		ini = n.restart(ini, resp)
		n.until("the new epoch", catchUpReplies, func() bool {
			if resp.c.epoch == epoch {
				left = resp.c.catchUp
			}
			return resp.c.epoch > epoch
		})
		if left == 0 || resp.c.catchUp != 0 {
			t.Fatalf("the new epoch comes with %d replies left to wait for and keeps %d", left, resp.c.catchUp)
		}
	})
}

// a mailbox that kept parts of two kk1s hands them to a live responder in turn. By
// hand: an epoch has three holds, so the last starts with the third part, 40 ticks
// after the first, and ends 32 replies later; the message goes out on the tick after
// that and is read 3 ticks on. A record of the initiator ends a hold at once
func TestPartsInTurnHoldTheMessagesForAWhile(t *testing.T) {
	for _, c := range []struct {
		cover bool
		bound int
	}{{true, 8}, {false, 40 + 32 + 8}} {
		t.Run(fmt.Sprintf("cover %v", c.cover), func(t *testing.T) {
			t.Parallel()
			n := newNet(t, hybrid(t), nil)
			ini, resp := n.silentPair(t, silentCase{put: putting{cover: c.cover}, ini: testRate, resp: testRate})
			n.start(t, ini, resp)
			n.run(20)
			sets := [][][mailbox.RecordSize]byte{n.forgottenKK1(ini, resp), n.forgottenKK1(ini, resp)}
			start := n.tick
			n.before = append(n.before, func() {
				if at := n.tick - start - 1; at%20 == 0 {
					n.putFrom(1<<40, resp, sets[at/20%2][at/40%2])
				}
			})
			n.until("the first part", 10, func() bool { return !resp.c.session.CanSealReal() })
			resp.send(t, "m")
			n.until("the message", c.bound, func() bool { return ini.count("m") == 1 })
			if !confirmed(ini, resp) || ini.session().Handshakes != 1 {
				t.Fatalf("the initiator %v, the responder %v", ini.state(), resp.state())
			}
		})
	}
}

// the clock of a host that sleeps: its wall clock goes on with the net and its
// running time does not
type sleepyClock struct {
	net   *testNet
	base  time.Time
	from  time.Time
	slept time.Duration
}

func (c *sleepyClock) Now() time.Time {
	return shiftWall(c.net.t, c.base.Add(c.net.clock.Now().Sub(c.from)-c.slept), c.slept)
}

// a reading of time.Now with the wall clock moved by d against the running time, as
// in the tests of e2e: the time package builds none, so the wall field is moved in
// place, 33 bits of seconds above 30 bits of nanoseconds. The checks fail if that
// ever changes
func shiftWall(t testing.TB, at time.Time, d time.Duration) time.Time {
	t.Helper()
	out := at
	*(*uint64)(unsafe.Pointer(&out)) += uint64(int64(d/time.Second)) << 30
	if ran, wall := out.Sub(at), out.Round(0).Sub(at.Round(0)); ran != 0 || wall != d {
		t.Fatalf("the clocks moved by %v and %v, want 0 and %v", ran, wall, d)
	}
	return out
}

func (n *testNet) sleepyPair(t *testing.T, cover bool) (ini, resp *testPeer, sleep func(time.Duration)) {
	t.Helper()
	pi, pr := parties(t, n.p)
	clock := &sleepyClock{net: n, base: time.Now(), from: n.clock.Now()}
	ini = n.join("initiator", pi, 1, 1, func(c *Config) { c.CoverPuts = cover })
	resp = n.join("responder", pr, 1, 1, func(c *Config) { c.CoverPuts, c.Now = cover, clock.Now })
	return ini, resp, func(d time.Duration) {
		resp.paused = true
		n.run(n.steps(d))
		resp.paused = false
		clock.slept += d
	}
}

// the host of the responder sleeps past the stale bound with messages whose record
// has no 01 yet: the initiator starts over meanwhile, and none of them may go out
// again as a copy under the old session, whether the circuit outlived the sleep or not
func TestNothingIsLostOverASleep(t *testing.T) {
	type start struct {
		from e2e.State
		// the last message has been refused, so it waits as a copy
		refused bool
	}
	sleeps := []time.Duration{100 * time.Second, 5 * time.Minute}
	if underRace || testing.Short() {
		sleeps = sleeps[:1]
	}
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, cover := range []bool{true, false} {
			for _, s := range []start{{e2e.StateConfirmed, true}, {e2e.StateConfirmed, false}, {e2e.StateEstablished, false}, {e2e.StateStale, false}} {
				for _, closed := range []bool{true, false} {
					for _, d := range sleeps {
						t.Run(fmt.Sprintf("cover %v/%v/refused %v/closed %v/%v", cover, s.from, s.refused, closed, d), func(t *testing.T) {
							t.Parallel()
							n := newNet(t, p, nil)
							ini, resp, sleep := n.sleepyPair(t, cover)
							sent := n.startWith(t, s.from, ini, resp)
							if s.from == e2e.StateConfirmed {
								n.run(20)
							}
							bodies := numbered("m", 5)
							if s.refused {
								bodies = numbered("m", 40)
								ini.paused = true
							}
							resp.send(t, bodies...)
							if s.refused {
								n.until("a refused message", 100, func() bool { return resp.c.stall && resp.c.sticky != nil && resp.c.sticky.body != nil })
								ini.paused = false
							} else {
								n.step()
							}
							if closed {
								resp.circ().flights = nil
							} else {
								for _, f := range resp.circ().flights {
									f.at = n.tick
								}
								resp.reach()
							}
							epoch := ini.c.epoch
							sleep(d)
							if ini.c.epoch == epoch {
								t.Fatal("the initiator did not start over")
							}
							if closed {
								resp.circ().closed = true
								resp.c.onEnd()
							}
							later := numbered("l", 5)
							resp.send(t, later...)
							n.until("a new session", n.steps(restartBound), func() bool { return resp.c.epoch > epoch && confirmed(ini, resp) })
							n.run(n.steps(time.Minute))
							for _, m := range slices.Concat(sent, bodies, later) {
								if ini.count(m) == 0 {
									t.Errorf("%s is lost", m)
								}
							}
						})
					}
				}
			}
		}
	})
}

// the keepalive is due by the wall clock too. The last record is 10 s old when the
// host falls asleep for 65 s: sealed on waking, the next one comes after 75 s, and by
// the running time it would come after 95 s, past the stale bound of the initiator
func TestASleepUnderTheStaleBoundKeepsTheSession(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		ini, resp, sleep := n.sleepyPair(t, false)
		n.start(t, ini, resp)
		resp.put(t, false)
		n.run(n.steps(10 * time.Second))
		epoch := ini.c.epoch
		sleep(65 * time.Second)
		n.run(n.steps(time.Minute))
		if ini.c.epoch != epoch || ini.session().Stale != 0 || !confirmed(ini, resp) {
			t.Fatalf("epoch %d, was %d, %+v", ini.c.epoch, epoch, ini.session())
		}
	})
}

// the responder has no circuit until it has a message to send, and then only ones
// that close after their first request, which reaches nobody, as with a node behind
// the entry that is down: the message goes on as a copy. Circuits that work again
// near or past the stale bound find an initiator that has started over, and no such
// copy may go out to it
func TestNothingIsLostToCircuitsThatCloseAtOnce(t *testing.T) {
	type offsets struct{ sent, back time.Duration }
	var all []offsets
	for _, sent := range []time.Duration{5, 20, 35, 50, 62, 70, 80, 88} {
		for _, back := range []time.Duration{89, 91, 93, 100, 110, 125} {
			all = append(all, offsets{sent * time.Second, back * time.Second})
		}
	}
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		all := all
		if underRace || testing.Short() {
			all = []offsets{{20 * time.Second, 93 * time.Second}, {70 * time.Second, 93 * time.Second}}
		}
		for _, cover := range []bool{true, false} {
			for _, o := range all {
				t.Run(fmt.Sprintf("cover %v/sent at %v/back at %v", cover, o.sent, o.back), func(t *testing.T) {
					t.Parallel()
					n := newNet(t, p, nil)
					ini, resp := n.silentPair(t, silentCase{put: putting{cover: cover}, ini: testRate, resp: testRate})
					n.start(t, ini, resp)
					n.run(20)
					n.away(resp, o.sent)
					resp.c.nextDial = n.clock.Now()
					resp.send(t, "m")
					down := true
					n.after = append(n.after, func() {
						if f := resp.circ(); down && f != nil && len(f.sent) > 0 {
							f.flights, f.closed = nil, true
							resp.c.onEnd()
						}
					})
					n.run(n.steps(o.back - o.sent))
					down = false
					n.until("the message", n.steps(8*time.Minute), func() bool { return ini.count("m") > 0 })
					n.until("a session", n.steps(restartBound), func() bool { return confirmed(ini, resp) })
				})
			}
		}
	})
}
