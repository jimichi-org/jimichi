package conversation

import (
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
)

func renewed(every time.Duration, drain int, cover bool) func(*Config) {
	return func(c *Config) {
		c.CoverPuts, c.DrainEvery, c.Session.RenewEvery = cover, drain, every
		c.Outbox, c.Inbox = 1<<10, 1<<13
	}
}

func (n *testNet) renewPair(t testing.TB, up, down int, change func(*Config)) (ini, resp *testPeer) {
	t.Helper()
	pi, pr := parties(t, n.p)
	return n.join("initiator", pi, up, down, change), n.join("responder", pr, up, down, change)
}

// what of a renewal the session holds, read from its fields: no caller sees it.
// parts is the length of the own message it sends, the start of one the first of
// the two, and next the trees the peer has not shown yet
type renewalState struct {
	waiting bool
	message int
	next    int
	at      int
}

func (pr *testPeer) renewal() renewalState {
	r := reflect.ValueOf(pr.c.session).Elem().FieldByName("renew")
	st := renewalState{
		waiting: !r.FieldByName("hs").IsNil(),
		message: r.FieldByName("out").FieldByName("msg").Len(),
		at:      int(r.FieldByName("out").FieldByName("pos").Int()),
	}
	for _, dir := range []string{"send", "recv"} {
		if !r.FieldByName(dir).FieldByName("slots").IsNil() {
			st.next++
		}
	}
	return st
}

func (st renewalState) idle() bool { return !st.waiting && st.message == 0 && st.next == 0 }

func (n *testNet) renewals(ini, resp *testPeer, count uint64) {
	n.t.Helper()
	n.until(fmt.Sprintf("%d renewals", count), n.steps(20*time.Minute), func() bool {
		return ini.session().Renewals >= count && resp.session().Renewals >= count && ini.renewal().idle() && resp.renewal().idle()
	})
}

func parts(p jcrypto.CryptoProvider) int {
	if kemOf(p) == e2e.KEMMLKEM1024 {
		return partCount
	}
	return 1
}

// the mailbox's log of a run with renewals is that of the same run without: the
// same requests on the same ticks, the same kinds, numbers and outcomes, at
// several round trips, with a drain period and without, quiet and with messages
func TestTheMailboxSeesNoRenewal(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		downs, drains, talks := []int{1, 2, 5}, []int{0, 4}, []bool{false, true}
		if testing.Short() || costly(p) {
			downs = []int{2}
		}
		if costly(p) {
			drains, talks = []int{4}, []bool{true}
		}
		for _, every := range drains {
			for _, talk := range talks {
				for _, down := range downs {
					t.Run(fmt.Sprintf("D %d, messages %v, down %d", every, talk, down), func(t *testing.T) {
						t.Parallel()
						var views [2][]seen
						for v, pause := range []time.Duration{0, time.Minute} {
							n := newNet(t, p, nil)
							ini, resp := n.renewPair(t, 1, down, renewed(pause, every, true))
							log, _ := watch(n, ini, resp)
							pair(t, ini, resp)
							for i := range n.steps(5 * time.Minute) {
								if talk && i%2 == 0 {
									ini.send(t, "a")
									resp.send(t, "b")
								}
								n.step()
							}
							views[v] = *log
							for _, x := range []*testPeer{ini, resp} {
								s := x.session()
								if (s.Renewals >= 4) != (pause > 0) || s.StepFailures+s.Lost+s.Late+s.Bad+s.Expired != 0 || s.Handshakes != 1 {
									t.Fatalf("pause %v, %s: %+v", pause, x.name, s)
								}
							}
						}
						sameView(t, views[0], views[1])
					})
				}
			}
		}
	})
}

// while renewals run one after another the mailbox still cannot tell a pair that
// talks from a quiet one
func TestTheMailboxSeesNoMessagesDuringRenewals(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		var views [2][]seen
		for v := range views {
			n := newNet(t, p, nil)
			ini, resp := n.renewPair(t, 1, 2, renewed(10*time.Second, 4, true))
			log, _ := watch(n, ini, resp)
			pair(t, ini, resp)
			for i := range 1000 {
				if v == 1 && i%3 == 0 {
					ini.send(t, "a")
					resp.send(t, "b")
				}
				n.step()
			}
			views[v] = *log
			if got := ini.session().Renewals; got < 8 {
				t.Fatalf("%d renewals", got)
			}
		}
		sameView(t, views[0], views[1])
	})
}

// counts the operations of a handshake on an identity or a one-time key
type heavyCounter struct {
	sealCounter
	heavy atomic.Int64
}

func (p *heavyCounter) add() {
	if p.on.Load() {
		p.heavy.Add(1)
	}
}

func (p *heavyCounter) GenerateEphemeral() (*secmem.Buffer, []byte, error) {
	p.add()
	return p.CryptoProvider.GenerateEphemeral()
}

func (p *heavyCounter) Agree(priv *secmem.Buffer, pub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	p.add()
	return p.CryptoProvider.Agree(priv, pub, ctx)
}

func (p *heavyCounter) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	p.add()
	return p.CryptoProvider.NoiseDH(priv, pub)
}

func (p *heavyCounter) GenerateKEM() (*secmem.Buffer, []byte, error) {
	p.add()
	return p.CryptoProvider.GenerateKEM()
}

func (p *heavyCounter) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	p.add()
	return p.CryptoProvider.Encapsulate(pub)
}

func (p *heavyCounter) Decapsulate(priv *secmem.Buffer, ct []byte) (*secmem.Buffer, error) {
	p.add()
	return p.CryptoProvider.Decapsulate(priv, ct)
}

// the request of a tick goes out before the work of a renewal, and a record with
// a part costs before it what any record does. A piece of a renewal is one a tick
func TestARenewalWorksAfterTheRequest(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		counter := &heavyCounter{sealCounter: sealCounter{CryptoProvider: p}}
		n := newNet(t, counter, nil)
		ini, resp := n.renewPair(t, 1, 1, renewed(10*time.Second, 4, true))
		n.start(t, ini, resp)
		pieces := map[*testPeer]int{}
		for _, x := range []*testPeer{ini, resp} {
			x.around = func(tick func()) {
				sent := false
				x.circ().onSend = func() {
					sent = true
					if got := counter.calls(); got != [3]int64{1, 1, 1} || counter.heavy.Load() != 0 {
						t.Fatalf("tick %d, %s: NewAEAD, DeriveKey, Hash before the request %v and %d agreements", n.tick, x.name, got, counter.heavy.Load())
					}
				}
				counter.calls()
				counter.heavy.Store(0)
				counter.on.Store(true)
				tick()
				counter.on.Store(false)
				if !sent {
					t.Fatal("a tick without a request")
				}
				if counter.heavy.Load() > 0 {
					pieces[x]++
				}
			}
		}
		n.run(3)
		n.run(n.steps(time.Minute))
		done := int(ini.session().Renewals)
		if done < 4 || pieces[ini] < 2*done || pieces[ini] > 2*done+2 || pieces[resp] < done || pieces[resp] > done+1 {
			t.Fatalf("%d renewals in %d and %d pieces", done, pieces[ini], pieces[resp])
		}
	})
}

// without a circuit no first message is made: it would age until one is there,
// and the keys made from it would live that much shorter
func TestNoRenewalStartsWithoutACircuit(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		ini, resp := n.renewPair(t, 1, 1, renewed(time.Minute, 0, true))
		n.start(t, ini, resp)
		n.run(20)
		ini.dialErr = errors.New("dial: refused")
		ini.circ().closed = true
		ini.c.onEnd()
		for range n.steps(80 * time.Second) {
			n.step()
			if !ini.renewal().idle() {
				t.Fatal("a renewal without a circuit")
			}
		}
		ini.dialErr = nil
		n.renewals(ini, resp, 1)
		if s := ini.session(); s.Handshakes != 1 || s.RenewalWorst > 20*time.Second {
			t.Fatalf("%+v", s)
		}
	})
}

// the mailbox answers 01 to the records of from that carry the last part and
// keeps none, so no message is whole. A message on every tick keeps other records
// between them, or a side of one part would be heard no more
func (n *testNet) dropAPart(from *testPeer) (on *bool) {
	on = new(bool)
	*on = true
	marked := map[string]bool{}
	was := from.around
	from.around = func(tick func()) {
		if *on && len(from.outbox()) < 2 {
			from.send(n.t, "filler")
		}
		before, dummies := from.renewal(), from.session().DummiesSent
		if was != nil {
			was(tick)
		} else {
			tick()
		}
		if from.session().DummiesSent > dummies && before.message > 0 && before.at == parts(n.p)-1 {
			if q := from.c.pending; len(q) > 0 && q[len(q)-1].put != nil {
				marked[string(q[len(q)-1].put.rec)] = true
			}
		}
	}
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			req, err := mailbox.ParseRequest(payload)
			if err != nil || !*on || !dataRecord(req) || !marked[string(req.Record[:])] {
				return next(circuit, payload)
			}
			req.Put, req.Record = [mailbox.IDSize]byte{}, [mailbox.RecordSize]byte{}
			clear(payload)
			reply := next(circuit, req.Bytes())
			reply[3] |= mailbox.PutStored
			return reply
		}
	})
	return on
}

// no renewal completes and then the circuit goes for good: the keys end with
// their age though nothing can be sent, and the conversation goes on without them
func TestTheKeysEndWithoutACircuit(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		ages := []time.Duration{7 * time.Minute, 11 * time.Minute, 15 * time.Minute}
		if testing.Short() || costly(p) {
			ages = ages[1:2]
		}
		for _, age := range ages {
			t.Run(fmt.Sprint(age), func(t *testing.T) {
				t.Parallel()
				n := newNet(t, p, nil)
				n.beat = time.Second
				slow := func(c *Config) { renewed(time.Minute, 0, true)(c); c.Rate = time.Second }
				ini, resp := n.renewPair(t, 1, 1, slow)
				n.start(t, ini, resp)
				n.renewals(ini, resp, 1)
				n.dropAPart(ini)
				// the first message was made that long before the switch
				born := n.clock.Now().Add(-ini.session().RenewalLast)
				n.run(n.steps(age - n.clock.Now().Sub(born)))
				if ini.session().Renewals != 1 {
					t.Fatal("a renewal without one of its parts")
				}
				held := trees(t, ini.c.session)
				ini.dialErr = errors.New("dial: refused")
				ini.circ().closed = true
				ini.c.onEnd()
				life := time.Minute + e2e.RenewDeadline
				n.until("the end of the keys", n.steps(life), func() bool { return ini.session().Expired == 1 })
				if took := n.clock.Now().Sub(born); took > life+2*time.Second || ini.c.finished || ini.state() != e2e.StateHandshaking {
					t.Fatalf("%v after the keys were made: over %v, %v", took, ini.c.finished, ini.state())
				}
				for _, b := range held {
					if b.Bytes() != nil {
						t.Fatal("a tree outlived its age")
					}
				}
				if left := len(heldTrees(ini.c.session)) + ini.renewal().next; left != 0 {
					t.Fatalf("%d trees left", left)
				}
			})
		}
	})
}

// on the tick that finds the keys too old no record goes under them, and a host
// that slept past their age finds them so on its first tick
func TestNoRecordGoesUnderKeysPastTheirAge(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, sleeps := range []bool{false, true} {
			t.Run(map[bool]string{false: "awake", true: "asleep"}[sleeps], func(t *testing.T) {
				t.Parallel()
				n := newNet(t, p, nil)
				n.beat = time.Second
				slow := func(c *Config) { renewed(time.Minute, 0, true)(c); c.Rate = time.Second }
				ini, resp := n.renewPair(t, 1, 1, slow)
				n.start(t, ini, resp)
				on := n.dropAPart(ini)
				ended := map[*testPeer]bool{}
				for _, x := range []*testPeer{ini, resp} {
					was := x.around
					x.around = func(tick func()) {
						before, seals := x.session().Expired, x.seals()
						if was != nil {
							was(tick)
						} else {
							tick()
						}
						if x.session().Expired > before {
							ended[x] = true
							if x.seals() != seals {
								t.Fatalf("%s sealed a record on the tick its keys ended", x.name)
							}
						}
					}
				}
				if sleeps {
					n.run(20)
					ini.paused, resp.paused = true, true
					n.run(n.steps(20 * time.Minute))
					ini.paused, resp.paused = false, false
					n.step()
					if !ended[ini] || !ended[resp] {
						t.Fatalf("after the sleep: %+v, %+v", ini.session(), resp.session())
					}
				} else {
					n.until("the end of the keys", n.steps(17*time.Minute), func() bool { return ended[ini] })
				}
				*on = false
				n.talkAgain(t, ini, resp, 4*time.Minute)
			})
		}
	})
}

// the messages said after the keys ended come within 10 s of it
func TestMessagesAfterTheEndOfTheKeys(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		if testing.Short() && p.Suite() == jcrypto.SuiteGOST || costly(p) {
			t.Skip("5000 ticks of GOST")
		}
		n := newNet(t, p, nil)
		ini, resp := n.renewPair(t, 1, 2, renewed(time.Minute, 0, true))
		n.start(t, ini, resp)
		on := n.dropAPart(ini)
		n.until("the end of the keys", n.steps(17*time.Minute), func() bool { return ini.session().Expired == 1 })
		*on = false
		n.talkAgain(t, ini, resp, 10*time.Second)
	})
}

// a new handshake and messages both ways after it, all within d. What a responder
// seals before the kk1 comes goes under keys the initiator has erased
func (n *testNet) talkAgain(t *testing.T, ini, resp *testPeer, d time.Duration) {
	t.Helper()
	began := resp.session().Handshakes
	took := n.until("a new session at the responder", n.steps(d), func() bool { return resp.session().Handshakes > began })
	a, b := numbered("a", 5), numbered("b", 5)
	ini.send(t, a...)
	resp.send(t, b...)
	n.until("messages both ways", n.steps(d)-took, func() bool { return resp.has(a) && ini.has(b) })
}

// the cases of TestSilentCircuitsKeepTheSession with renewals under way: the
// session keeps its epoch and what is said meanwhile arrives
func TestSilentCircuitsKeepTheSessionWithRenewals(t *testing.T) {
	const longest = 3 * time.Second
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		least := MinRenewEvery(kemOf(p), testRate)
		var cases []silentCase
		add := func(state string, put putting, who side, circuits int, every time.Duration) {
			cases = append(cases, silentCase{state, put, who, circuits, testRate, testRate, testRate, 0, every})
		}
		puts := []putting{{true, 0}, {true, 4}, {false, 0}}
		for _, every := range []time.Duration{least, 20 * time.Second, time.Minute} {
			for _, put := range puts {
				for _, who := range []side{silentInitiator, silentResponder, silentBoth} {
					for _, circuits := range []int{1, 12} {
						add("calm", put, who, circuits, every)
					}
				}
			}
		}
		for _, who := range []side{silentInitiator, silentResponder} {
			add("refused dummy", puts[0], who, 12, 20*time.Second)
			add("refused body", puts[2], who, 12, time.Minute)
		}
		add("confirming", puts[2], silentInitiator, 12, least)
		add("answer", puts[2], silentInitiator, 12, least)
		add("ask", puts[2], silentResponder, 12, least)
		if kemOf(p) == e2e.KEMNone {
			for _, who := range []side{silentInitiator, silentResponder, silentBoth} {
				cases = append(cases, silentCase{"calm", puts[0], who, 12, time.Second, longest, longest, 28 * time.Second, time.Minute})
			}
		}
		if testing.Short() || costly(p) {
			cases = slices.DeleteFunc(cases, func(c silentCase) bool { return c.renew == least || c.state == "calm" && c.who == silentBoth })
		}
		if costly(p) || testing.Short() && p.Suite() == jcrypto.SuiteGOST {
			cases = cases[:6]
		}
		for _, c := range cases {
			t.Run(c.String(), func(t *testing.T) {
				t.Parallel()
				c.run(t, p)
			})
		}
	})
}

// the silences of TestSilentCircuitsAtRandom over renewals a few seconds and a
// minute apart: every message handed out in a reply that came was opened
func TestRandomSilencesWithRenewals(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		seeds, pauses := 12, []time.Duration{MinRenewEvery(kemOf(p), testRate), 20 * time.Second, time.Minute}
		switch {
		case costly(p):
			seeds, pauses = 1, pauses[1:2]
		case testing.Short():
			seeds = 1
		case p.Suite() == jcrypto.SuiteGOST || underRace:
			seeds = 3
		}
		for _, every := range pauses {
			for _, cover := range []bool{true, false} {
				for seed := range int64(seeds) {
					t.Run(fmt.Sprintf("%v/cover %v/seed %d", every, cover, seed), func(t *testing.T) {
						t.Parallel()
						r := randomSilence{cover: cover, rate: testRate, seed: seed, renew: every}
						if handed, missed := r.run(t, p); missed != 0 {
							t.Fatalf("%d of %d messages that came back in a reply were lost", missed, handed)
						}
					})
				}
			}
		}
	})
}

// the requests of pr do not reach the mailbox for d
func (n *testNet) cutOff(pr *testPeer, d time.Duration) {
	n.t.Helper()
	for end := n.tick + n.steps(d); n.tick < end; {
		f := pr.circ()
		if f == nil {
			n.step()
			continue
		}
		f.silence(n.tick)
		f.up = 1 << 30
		for _, fl := range f.flights {
			if !fl.reached {
				fl.at = 1 << 30
			}
		}
		n.until("rebuilt", n.steps(time.Minute), func() bool { return pr.circ() != nil && pr.circ() != f })
	}
}

// the requests of one side do not reach the mailbox for a while that begins on a
// tick of a renewal. An initiator cut off keeps the session however long, since
// the responder keeps the next keys while it is stale; a responder cut off loses
// no more than without renewals
func TestASideCutOffDuringARenewal(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		cuts, ats := []time.Duration{time.Minute, 120 * time.Second, 280 * time.Second}, []int{0, 3, 6, 9, 12, 15, 18, 21, 24}
		if testing.Short() || p.Suite() == jcrypto.SuiteGOST || underRace {
			cuts, ats = cuts[1:], []int{3, 12}
		}
		if costly(p) {
			cuts, ats = cuts[:1], ats[:1]
		}
		type outcome struct {
			lost       int
			took       int
			handshakes uint64
		}
		run := func(t *testing.T, who side, cut time.Duration, at int, every time.Duration) outcome {
			n := newNet(t, p, nil)
			ini, resp := n.renewPair(t, 1, 2, renewed(every, 0, true))
			n.start(t, ini, resp)
			start := n.steps(time.Minute) + at
			if every > 0 {
				n.until("a renewal", n.steps(2*time.Minute), func() bool { return ini.renewal().waiting })
				start = at
			}
			n.run(start)
			to, from := ini, resp
			if who == silentResponder {
				to, from = resp, ini
			}
			n.cutOff(to, cut)
			there, back := numbered("t", 40), numbered("b", 40)
			from.send(t, there...)
			to.send(t, back...)
			out := outcome{}
			for out.took = 0; out.took < n.steps(5*time.Minute) && !(to.has(there) && from.has(back)); out.took++ {
				n.step()
			}
			for _, b := range there {
				out.lost += min(1, max(0, 1-to.count(b)))
			}
			for _, b := range back {
				out.lost += min(1, max(0, 1-from.count(b)))
			}
			out.handshakes = ini.session().Handshakes
			return out
		}
		for _, who := range []side{silentInitiator, silentResponder} {
			for _, cut := range cuts {
				t.Run(fmt.Sprintf("%v/%v", who, cut), func(t *testing.T) {
					t.Parallel()
					base := run(t, who, cut, 0, 0)
					for _, at := range ats {
						got := run(t, who, cut, at, time.Minute)
						if who == silentInitiator && (got.lost != 0 || got.handshakes != 1) || got.lost > base.lost || got.took > max(300, base.took+50) {
							t.Fatalf("from tick %d of a renewal: %+v, without renewals %+v", at, got, base)
						}
					}
				})
			}
		}
	})
}

// circuits that go silent, that a node closes, whose requests never arrive and
// hosts that stand still, at random moments and for random times below the age of
// the keys, on either side and on both at once. What came back in a reply was
// opened, and once the outages are over messages arrive both ways
func TestRandomOutagesWithRenewals(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		seeds := int64(20)
		switch {
		case costly(p):
			seeds = 1
		case testing.Short():
			seeds = 2
		case p.Suite() == jcrypto.SuiteGOST || underRace:
			seeds = 5
		}
		for _, cover := range []bool{true, false} {
			for seed := range seeds {
				t.Run(fmt.Sprintf("cover %v/seed %d", cover, seed), func(t *testing.T) {
					t.Parallel()
					rnd := rand.New(rand.NewSource(seed))
					n := newNet(t, p, nil)
					every := []time.Duration{MinRenewEvery(kemOf(p), testRate), 20 * time.Second, time.Minute}[seed%3]
					ini, resp := n.renewPair(t, 1+rnd.Intn(2), 1+rnd.Intn(3), renewed(every, 0, cover))
					n.start(t, ini, resp)
					peers := []*testPeer{ini, resp}
					came := n.watchOpened(t, peers)
					outages, said := 0, 0
					back := map[*testPeer]int{}
					for end := n.tick + n.steps(5*time.Minute); n.tick < end; n.step() {
						for _, x := range peers {
							if x.paused && n.tick >= back[x] {
								x.paused = false
							}
							if rnd.Intn(n.steps(500*time.Millisecond)) == 0 {
								said++
								x.send(t, fmt.Sprintf("%s:%d", x.name, said))
							}
							f := x.circ()
							if x.paused || f == nil || f.down >= 1<<29 || rnd.Intn(n.steps(12*time.Second)) != 0 {
								continue
							}
							outages++
							switch rnd.Intn(4) {
							case 0:
								f.silence(n.tick)
							case 1:
								f.closed = true
								x.c.onEnd()
							case 2:
								f.silence(n.tick)
								f.up = 1 << 30
								for _, fl := range f.flights {
									if !fl.reached {
										fl.at = 1 << 30
									}
								}
							case 3:
								x.paused = true
								back[x] = n.tick + 1 + rnd.Intn(n.steps(30*time.Second))
							}
						}
					}
					ini.paused, resp.paused = false, false
					n.until("both back and in one session", n.steps(6*time.Minute), func() bool {
						for _, x := range peers {
							if f := x.circ(); f == nil || f.down >= 1<<29 || len(x.outbox()) > 0 {
								return false
							}
						}
						return confirmed(ini, resp)
					})
					n.run(n.steps(time.Minute))
					a, b := numbered("a", 20), numbered("b", 20)
					ini.send(t, a...)
					resp.send(t, b...)
					n.until("messages both ways", n.steps(time.Minute), func() bool { return resp.has(a) && ini.has(b) })
					handed := 0
					for x, bodies := range came {
						for body, epoch := range bodies {
							handed++
							if x.count(body) == 0 && epoch {
								t.Errorf("%s never opened %q, which came back in a reply", x.name, body)
							}
						}
					}
					if handed < 100 || outages < 5 || ini.session().Renewals == 0 || ini.session().StepFailures+resp.session().StepFailures != 0 {
						t.Fatalf("%d messages over %d outages: %+v, %+v", handed, outages, ini.session(), resp.session())
					}
				})
			}
		}
	})
}

// the bodies whose records came to a peer in a reply; true while both sides stood
// in one session from the sealing on, which is when the record must open
func (n *testNet) watchOpened(t *testing.T, peers []*testPeer) map[*testPeer]map[string]bool {
	type origin struct {
		body       string
		handshakes [2]uint64
	}
	from := map[string]origin{}
	came := map[*testPeer]map[string]bool{}
	now := func() [2]uint64 { return [2]uint64{peers[0].session().Handshakes, peers[1].session().Handshakes} }
	live := func() bool {
		return peers[0].state() == e2e.StateEstablished && peers[1].state() == e2e.StateConfirmed
	}
	for _, x := range peers {
		came[x] = map[string]bool{}
		x.around = func(tick func()) {
			ok := live()
			tick()
			if len(x.c.pending) == 0 {
				return
			}
			q := x.c.pending[len(x.c.pending)-1].put
			if q == nil {
				return
			}
			it := q.body
			if q.sticky != nil {
				it = q.sticky.body
			}
			if _, known := from[string(q.rec)]; it != nil && ok && !known {
				from[string(q.rec)] = origin{string(it.body), now()}
			}
		}
		x.arrives = func(reply []byte) {
			rep, err := mailbox.ParseReply(reply)
			if err != nil || rep.Status&mailbox.StatusRecord == 0 {
				return
			}
			if o, ok := from[string(rep.Record[:])]; ok {
				came[x][o.body] = came[x][o.body] || o.handshakes == now()
			}
		}
	}
	return came
}

// without cover puts copies of records under the old keys may go before the ones
// under the new: a circuit that ends on any tick around the switch loses nothing
func TestACircuitThatEndsAroundTheSwitch(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		last := 24
		if costly(p) || testing.Short() && p.Suite() == jcrypto.SuiteGOST {
			last = 2
		}
		for _, who := range []side{silentInitiator, silentResponder} {
			for _, cover := range []bool{false, true} {
				t.Run(fmt.Sprintf("%v/cover %v", who, cover), func(t *testing.T) {
					t.Parallel()
					for at := range last {
						n := newNet(t, p, nil)
						ini, resp := n.renewPair(t, 1, 2, renewed(time.Minute, 0, cover))
						n.start(t, ini, resp)
						n.until("an answer", n.steps(3*time.Minute), func() bool { return resp.renewal().next > 0 })
						x, y := ini, resp
						if who == silentResponder {
							x, y = resp, ini
						}
						said, back := numbered("s", 10), numbered("b", 10)
						x.send(t, said...)
						n.run(at)
						x.circ().closed = true
						x.c.onEnd()
						n.until("the messages", n.steps(2*time.Minute), func() bool { return y.has(said) })
						// one handed into the closed circuit would be lost with its reply
						y.send(t, back...)
						n.until("the messages back", n.steps(2*time.Minute), func() bool { return x.has(back) })
						n.renewals(ini, resp, 1)
						for _, z := range []*testPeer{ini, resp} {
							if s := z.session(); s.Handshakes != 1 || s.StepFailures+s.Bad+s.Stale != 0 {
								t.Fatalf("tick %d, %s: %+v", at, z.name, s)
							}
						}
					}
				})
			}
		}
	})
}

// without cover puts a renewal shows as a few puts. By hand: the initiator puts
// each part of its message once, since the answer comes within StepRetry, and one
// record after the switch, and so does the responder; the other puts are the
// keepalive's
func TestPutsOfARenewalWithoutCoverPuts(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, lost := range []bool{false, true} {
			n := newNet(t, p, nil)
			ini, resp := n.renewPair(t, 1, 2, func(c *Config) {
				renewed(time.Minute, 0, false)(c)
				c.StaleAfter = 5 * time.Minute
			})
			n.start(t, ini, resp)
			n.renewals(ini, resp, 1)
			n.run(n.steps(5 * time.Second))
			if lost {
				// no answer arrives, so at either side a pass follows a pass every StepRetry
				n.lose(resp, 1<<30)
				passes := n.steps(5*e2e.StepRetry) - 1
				n.until("a renewal", n.steps(2*time.Minute), func() bool { return ini.renewal().waiting })
				seals := [2]uint64{ini.seals()}
				answered := n.until("an answer", passes, func() bool { return resp.renewal().next > 0 })
				seals[1] = resp.seals()
				n.run(passes - answered)
				got := [2]uint64{ini.seals() - seals[0]}
				n.run(answered)
				got[1] = resp.seals() - seals[1]
				if want := uint64(5 * parts(p)); got != [2]uint64{want, want} {
					t.Fatalf("%v records in 5 passes of %d parts", got, parts(p))
				}
				continue
			}
			n.until("a renewal", n.steps(2*time.Minute), func() bool { return ini.renewal().waiting })
			seals := [2]uint64{ini.seals(), resp.seals()}
			n.renewals(ini, resp, 2)
			n.run(5)
			want := uint64(parts(p) + 1)
			if got := [2]uint64{ini.seals() - seals[0], resp.seals() - seals[1]}; got != [2]uint64{want, want} {
				t.Fatalf("%v records for a renewal, want %d each", got, want)
			}
		}
	})
}

// a message waits behind one part at most, though every place of a pass is
// wanted by both
func TestAMessageWaitsForOnePart(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		ini, resp := n.renewPair(t, 1, 2, renewed(10*time.Second, 0, true))
		n.start(t, ini, resp)
		n.run(20)
		between := map[*testPeer]int{}
		for _, x := range []*testPeer{ini, resp} {
			row := 0
			x.around = func(tick func()) {
				x.send(t, "m")
				before := x.session()
				tick()
				after := x.session()
				switch {
				case after.Sent > before.Sent:
					row = 0
				case after.DummiesSent > before.DummiesSent:
					between[x]++
					if row++; row > 1 {
						t.Fatalf("tick %d, %s: %d records in a row without a message, though one waits", n.tick, x.name, row)
					}
				}
			}
		}
		n.run(n.steps(time.Minute))
		for x, got := range between {
			if least := parts(p) * int(ini.session().Renewals); got < least || ini.session().Renewals < 3 {
				t.Fatalf("%s: %d records with parts for %d renewals", x.name, got, ini.session().Renewals)
			}
		}
		if s := resp.session(); s.Lost+s.Late+s.Bad != 0 || s.Received < 200 {
			t.Fatalf("%+v", s)
		}
	})
}

// the pause of the initiator sets the pace, and different ones lose nothing while
// records are delivered. With none at the initiator the responder erases its keys
// when they are old, with none at the responder it answers all the same and has no
// bound
func TestSidesWithDifferentPauses(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, c := range []struct{ ini, resp time.Duration }{
			{10 * time.Second, 10 * time.Minute}, {10 * time.Minute, 10 * time.Second}, {0, time.Minute}, {time.Minute, 0},
		} {
			if (testing.Short() || underRace) && p.Suite() == jcrypto.SuiteGOST {
				continue
			}
			t.Run(fmt.Sprintf("%v and %v", c.ini, c.resp), func(t *testing.T) {
				t.Parallel()
				n := newNet(t, p, nil)
				pi, pr := parties(t, p)
				ini, resp := n.join("initiator", pi, 1, 2, renewed(c.ini, 0, true)), n.join("responder", pr, 1, 2, renewed(c.resp, 0, true))
				n.start(t, ini, resp)
				length := 50 * time.Minute
				if testing.Short() || underRace {
					length = 26 * time.Minute
				}
				said := 0
				for end := n.tick + n.steps(length); n.tick < end; n.step() {
					if n.tick%5 == 0 {
						ini.send(t, fmt.Sprint("i", said))
						resp.send(t, fmt.Sprint("r", said))
						said++
					}
				}
				n.run(n.steps(3 * time.Minute))
				lost := [2]int{}
				for i := range said {
					lost[0] += max(0, 1-resp.count(fmt.Sprint("i", i)))
					lost[1] += max(0, 1-ini.count(fmt.Sprint("r", i)))
				}
				i, r := ini.session(), resp.session()
				ends := uint64(length / (time.Minute + e2e.RenewDeadline))
				switch {
				case c.ini == 0:
					// what the initiator said until it went stale is lost each time
					if i.Renewals != 0 || r.Expired < ends || i.Expired != 0 || lost[0] > int(r.Expired)*95 || lost[1] > int(r.Expired)*2 {
						t.Fatalf("lost %v; %+v, %+v", lost, i, r)
					}
				case lost != [2]int{} || i.Handshakes != 1 || i.Expired+r.Expired+i.StepFailures+r.StepFailures != 0 || i.Renewals < uint64(length/(c.ini+20*time.Second)) || r.Renewals != i.Renewals && r.Renewals != i.Renewals+1:
					t.Fatalf("lost %v; %+v, %+v", lost, i, r)
				}
			})
		}
	})
}

// each side counts the age of the keys by its own pause, so in a long outage the
// side with the shorter one erases them first, and what the other says until it
// goes stale is lost. The circuits are back 15:25 to 16:35 into the session: past
// 10 s + 15 min and short of 10 min + 15 min
func TestAShorterPauseEndsTheKeysSoonerInAnOutage(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		if testing.Short() && p.Suite() == jcrypto.SuiteGOST || costly(p) {
			t.Skip("5000 ticks of GOST")
		}
		for _, pause := range []time.Duration{10 * time.Minute, 10 * time.Second} {
			t.Run(fmt.Sprint(pause), func(t *testing.T) {
				t.Parallel()
				n := newNet(t, p, nil)
				pi, pr := parties(t, p)
				ini, resp := n.join("initiator", pi, 1, 2, renewed(10*time.Minute, 0, true)), n.join("responder", pr, 1, 2, renewed(pause, 0, true))
				n.start(t, ini, resp)
				n.run(n.steps(10*time.Minute - 10*time.Second))
				for _, x := range []*testPeer{ini, resp} {
					x.dialErr = errors.New("dial: refused")
					x.circ().closed = true
					x.c.onEnd()
				}
				n.run(n.steps(5*time.Minute + 35*time.Second))
				ini.dialErr, resp.dialErr = nil, nil
				n.until("both circuits", n.steps(70*time.Second), func() bool { return ini.circ() != nil && resp.circ() != nil })
				said := numbered("i", 180)
				for _, m := range said {
					ini.send(t, m)
					n.run(5)
				}
				n.run(n.steps(3 * time.Minute))
				lost := 0
				for _, m := range said {
					lost += max(0, 1-resp.count(m))
				}
				i, r := ini.session(), resp.session()
				if pause == 10*time.Minute {
					if lost != 0 || i.Handshakes != 1 || i.Expired+r.Expired != 0 {
						t.Fatalf("lost %d; %+v, %+v", lost, i, r)
					}
				} else if lost == 0 || lost > 95 || i.Handshakes != 2 || i.Expired != 0 || r.Expired != 1 {
					t.Fatalf("lost %d; %+v, %+v", lost, i, r)
				}
			})
		}
	})
}

// 40 periods with a KEM and 20 without, to the nanosecond, any longer pause and
// none at all
func TestTheShortestPauseBetweenRenewals(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		want := 4 * time.Second
		if kemOf(p) == e2e.KEMMLKEM1024 {
			want = 8 * time.Second
		}
		if got := MinRenewEvery(kemOf(p), 200*time.Millisecond); got != want {
			t.Fatalf("%v at a period of 200 ms, want %v", got, want)
		}
		n := newNet(t, p, nil)
		pt, _ := parties(t, p)
		for every, ok := range map[time.Duration]bool{want: true, want - time.Nanosecond: false, 0: true, 10 * time.Minute: true, -time.Second: false, time.Nanosecond: false} {
			c, err := newConversation(Config{Provider: p, Self: pt.id, Fetch: pt.f, First: n.circuit(1, 1),
				Dial: (&testPeer{net: n}).dial, Rate: 200 * time.Millisecond, CoverPuts: true, Session: e2e.Options{RenewEvery: every}})
			if (err == nil) != ok || err != nil && !strings.Contains(err.Error(), "keys renewed every") {
				t.Errorf("a pause of %v: %v", every, err)
			}
			if err == nil {
				c.outbox.release()
			}
		}
	})
}
