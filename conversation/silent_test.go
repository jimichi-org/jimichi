package conversation

import (
	"fmt"
	"math/rand"
	"slices"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
)

// a silent circuit carries the requests to the mailbox and no reply back, so
// the conversation learns of it only when the reply timeout runs out

type side int

const (
	silentInitiator side = iota
	silentResponder
	silentBoth
)

func (s side) String() string { return [...]string{"initiator", "responder", "both"}[s] }

// how a side puts: the drain period under cover puts, or none
type putting struct {
	cover bool
	every int
}

func (p putting) String() string {
	if !p.cover {
		return "no cover puts"
	}
	return fmt.Sprintf("D %d", p.every)
}

type silentCase struct {
	// the state the side about to fall silent is in
	state    string
	put      putting
	who      side
	circuits int
	// the periods of the initiator and of the responder, both multiples of beat
	beat, ini, resp time.Duration
	// what the mirror, the connection and the setup of a new circuit take
	build time.Duration
	// the pause between renewals of the keys, 0 for none
	renew time.Duration
}

func (c silentCase) String() string {
	name := fmt.Sprintf("%s/%v/%v silent x%d/%v and %v/built in %v", c.state, c.put, c.who, c.circuits, c.ini, c.resp, c.build)
	if c.renew > 0 {
		name += fmt.Sprintf("/renewed every %v", c.renew)
	}
	return name
}

func (n *testNet) silentPair(t testing.TB, c silentCase) (ini, resp *testPeer) {
	t.Helper()
	change := func(rate time.Duration) func(*Config) {
		return func(x *Config) {
			x.Rate, x.CoverPuts, x.DrainEvery = rate, c.put.cover, c.put.every
			x.Outbox, x.Inbox, x.Session.RenewEvery = 1<<10, 1<<12, c.renew
		}
	}
	pi, pr := parties(t, n.p)
	return n.join("initiator", pi, 1, 1, change(c.ini)), n.join("responder", pr, 1, 1, change(c.resp))
}

func (n *testNet) steps(d time.Duration) int { return int((d + n.beat - 1) / n.beat) }

// brings the pair to the state and says which side falls silent and which one
// it talks to; without cover puts a refusal takes messages to fill the queue
func (c silentCase) reach(t testing.TB, n *testNet, ini, resp *testPeer) (to, from *testPeer) {
	t.Helper()
	to, from = ini, resp
	if c.who == silentResponder {
		to, from = resp, ini
	}
	limit := n.steps(5 * time.Minute)
	stuck := func() bool { return to.c.sticky != nil }
	switch c.state {
	case "calm":
		n.start(t, ini, resp)
		n.run(20)
	case "refused dummy", "refused body":
		n.start(t, ini, resp)
		n.run(20)
		from.paused = true
		if c.state == "refused body" {
			for i := range 40 {
				to.send(t, fmt.Sprintf("s%d", i))
			}
		}
		n.until("stall mode", limit, func() bool {
			return to.c.stall && to.c.sticky != nil && (to.c.sticky.body != nil) == (c.state == "refused body")
		})
		from.paused = false
	case "confirming":
		pair(t, ini, resp)
		n.until("the confirming record", limit, stuck)
	case "ask":
		n.loseFetch(resp, anyRecord)
		pair(t, ini, resp)
		n.until("an ask", limit, func() bool { return stuck() && to.c.sticky.ask })
	case "answer":
		n.loseFetch(resp, anyRecord)
		pair(t, ini, resp)
		n.until("an answer", limit, func() bool { return stuck() && ini.c.answersInEpoch > 0 })
	default:
		t.Fatalf("no state %q", c.state)
	}
	return to, from
}

// every circuit of the peers goes silent as soon as it is up, circuits in a row
func (n *testNet) silenceInARow(circuits int, peers ...*testPeer) {
	n.t.Helper()
	for range circuits {
		var was []*fakeCircuit
		for _, pr := range peers {
			f := pr.circ()
			f.silence(n.tick)
			was = append(was, f)
		}
		n.until("rebuilt", n.steps(2*time.Minute), func() bool {
			for i, pr := range peers {
				if pr.circ() == nil || pr.circ() == was[i] {
					return false
				}
			}
			return true
		})
	}
}

func numbered(prefix string, count int) []string {
	out := make([]string, count)
	for i := range out {
		out[i] = fmt.Sprintf("%s%d", prefix, i)
	}
	return out
}

func (pr *testPeer) has(bodies []string) bool {
	return !slices.ContainsFunc(bodies, func(b string) bool { return pr.count(b) == 0 })
}

// the least and the most copies of the bodies that came out
func (pr *testPeer) copies(bodies []string) (least, most int) {
	least = 1 << 30
	for _, b := range bodies {
		least, most = min(least, pr.count(b)), max(most, pr.count(b))
	}
	return least, most
}

func (c silentCase) run(t *testing.T, p jcrypto.CryptoProvider) {
	n := newNet(t, p, nil)
	n.beat = c.beat
	ini, resp := n.silentPair(t, c)
	to, from := c.reach(t, n, ini, resp)
	for _, x := range []*testPeer{ini, resp} {
		x.c.firstPause = firstPause + c.build
	}
	epochs := [2]uint64{ini.c.epoch, resp.c.epoch}

	// the silent side goes on talking, and none of it is lost
	during := numbered("s", 40)
	if c.who != silentBoth && c.state != "refused body" {
		to.send(t, during...)
	}
	if c.who == silentBoth {
		n.silenceInARow(c.circuits, to, from)
	} else {
		n.silenceInARow(c.circuits, to)
	}

	there, back := numbered("t", 40), numbered("b", 40)
	from.send(t, there...)
	to.send(t, back...)
	want := back
	if c.who != silentBoth {
		want = append(slices.Clone(back), during...)
	}
	n.until("every message both ways", n.steps(10*time.Minute), func() bool { return to.has(there) && from.has(want) })
	n.run(20)

	if got := [2]uint64{ini.c.epoch, resp.c.epoch}; got != epochs {
		t.Errorf("epochs %v, were %v", got, epochs)
	}
	for _, x := range []*testPeer{ini, resp} {
		if s := x.session(); s.Handshakes != 1 || s.Stale+s.Window+s.Late+s.Bad != 0 {
			t.Errorf("%s: %+v", x.name, s)
		}
	}
	if _, most := to.copies(there); most != 1 {
		t.Errorf("%d copies of a message to the silent side", most)
	}
	if _, most := from.copies(want); most > c.circuits+1 {
		t.Errorf("%d copies of a message of the silent side over %d circuits", most, c.circuits)
	}
}

const shortestRate = 39215687 * time.Nanosecond

// once kk2 is stored, any number of silent circuits in a row, at any rate the
// client accepts and from any state of a data put, leaves the session in its
// epoch and loses no message stored after them; what the silent side said
// meanwhile arrives too, at most once per circuit and once more. Twelve
// circuits outlast the stale bound. At the longest rate the next circuit takes
// the 28 s the rule leaves
func TestSilentCircuitsKeepTheSession(t *testing.T) {
	covers := []putting{{true, 0}, {true, 4}, {false, 0}}
	const longestRate = 3 * time.Second
	timing := func(rate time.Duration) (beat, build time.Duration) {
		if rate == longestRate {
			return time.Second, 28 * time.Second
		}
		return rate, 0
	}
	calm := func(rate time.Duration, circuits ...int) []silentCase {
		beat, build := timing(rate)
		var out []silentCase
		for _, c := range circuits {
			for _, put := range covers {
				for _, who := range []side{silentInitiator, silentResponder, silentBoth} {
					out = append(out, silentCase{"calm", put, who, c, beat, rate, rate, build, 0})
				}
			}
		}
		return out
	}
	states := func(rate time.Duration) []silentCase {
		beat, build := timing(rate)
		var out []silentCase
		for _, put := range covers {
			for _, state := range []string{"refused dummy", "refused body", "confirming", "ask", "answer"} {
				for _, who := range []side{silentInitiator, silentResponder} {
					switch {
					// no backlog without messages, and an ask takes none with cover puts
					case state == "refused dummy" && !put.cover, (state == "ask" || state == "answer") && put.cover:
						continue
					case (state == "confirming" || state == "answer") && who != silentInitiator, state == "ask" && who != silentResponder:
						continue
					}
					out = append(out, silentCase{state, put, who, 12, beat, rate, rate, build, 0})
				}
			}
		}
		return out
	}
	// two rates, each side the slower one in turn
	uneven := func(circuits int) []silentCase {
		var out []silentCase
		for _, put := range covers {
			for _, who := range []side{silentInitiator, silentResponder} {
				out = append(out,
					silentCase{"calm", put, who, circuits, 50 * time.Millisecond, 50 * time.Millisecond, 200 * time.Millisecond, 0, 0},
					silentCase{"calm", put, who, circuits, 50 * time.Millisecond, 200 * time.Millisecond, 50 * time.Millisecond, 0, 0},
					silentCase{"calm", put, who, circuits, time.Second, time.Second, longestRate, 28 * time.Second, 0},
					silentCase{"calm", put, who, circuits, time.Second, longestRate, time.Second, 28 * time.Second, 0})
			}
		}
		return out
	}

	cases := slices.Concat(states(testRate), calm(longestRate, 12))
	every := slices.Concat(cases, states(shortestRate), states(longestRate), uneven(12))
	for _, rate := range []time.Duration{shortestRate, 100 * time.Millisecond, 160 * time.Millisecond, testRate, longestRate} {
		every = append(every, calm(rate, 1, 2, 12, 27)...)
	}
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		run := every
		switch {
		case costly(p):
			run = slices.Concat(states(longestRate), calm(longestRate, 12))
		case testing.Short():
			run = cases
		case underRace:
			run = slices.DeleteFunc(slices.Clone(every), func(c silentCase) bool { return c.circuits > 12 })
		}
		for _, c := range run {
			t.Run(c.String(), func(t *testing.T) {
				t.Parallel()
				c.run(t, p)
			})
		}
	})
}

// a node closes every circuit of a side a second after it came up, for longer
// than the stale bound, while a refused record waits. With cover puts it is
// sealed anew on each circuit, so the peer keeps opening records
func TestClosedCircuitsKeepTheSessionWithCoverPuts(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, who := range []side{silentInitiator, silentResponder} {
			t.Run(who.String(), func(t *testing.T) {
				n := newNet(t, p, nil)
				c := silentCase{state: "refused dummy", put: putting{cover: true}, who: who, ini: testRate, resp: testRate}
				ini, resp := n.silentPair(t, c)
				to, from := c.reach(t, n, ini, resp)
				epochs := [2]uint64{ini.c.epoch, resp.c.epoch}
				for end := n.tick + n.steps(150*time.Second); n.tick < end; {
					f := to.circ()
					f.silence(n.tick)
					n.run(n.steps(time.Second))
					to.c.onEnd()
					n.until("rebuilt", 100, func() bool { return to.circ() != nil && to.circ() != f })
				}
				there, back := numbered("t", 40), numbered("b", 40)
				from.send(t, there...)
				to.send(t, back...)
				n.until("every message both ways", n.steps(10*time.Minute), func() bool { return to.has(there) && from.has(back) })
				if got := [2]uint64{ini.c.epoch, resp.c.epoch}; got != epochs || ini.session().Stale+resp.session().Stale != 0 {
					t.Fatalf("epochs %v, were %v; %+v, %+v", got, epochs, ini.session(), resp.session())
				}
			})
		}
	})
}

// without cover puts a data record stays a copy when a node closes the circuit,
// since a seal would show at the entry, but only until the keepalive. So held
// replies and a close a second before the reply timeout, for longer than the
// stale bound, leave the session as it was. At the longest rate the next circuit
// takes the 28 s the rule leaves
func TestClosedCircuitsKeepTheSessionWithoutCoverPuts(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, c := range []silentCase{
			{state: "confirming", who: silentInitiator},
			{state: "refused body", who: silentInitiator},
			{state: "answer", who: silentInitiator},
			{state: "refused body", who: silentResponder},
			{state: "ask", who: silentResponder},
			{state: "calm", who: silentInitiator},
			{state: "calm", who: silentResponder},
		} {
			for _, longest := range []bool{false, true} {
				if !longest && costly(p) {
					continue
				}
				c.beat, c.ini, c.resp, c.build = testRate, testRate, testRate, 0
				if longest {
					c.beat, c.ini, c.resp, c.build = time.Second, 3*time.Second, 3*time.Second, 28*time.Second
				}
				t.Run(fmt.Sprintf("%s/%v/%v", c.state, c.who, c.ini), func(t *testing.T) {
					n := newNet(t, p, nil)
					n.beat = c.beat
					ini, resp := n.silentPair(t, c)
					to, from := c.reach(t, n, ini, resp)
					if c.state == "calm" {
						to.put(t, false)
					}
					to.c.firstPause = firstPause + c.build
					epochs, seals := [2]uint64{ini.c.epoch, resp.c.epoch}, to.seals()
					sealed, last := seals, to.c.lastSealed
					to.around = func(tick func()) {
						tick()
						if got := to.seals(); got != sealed {
							if took := to.c.lastSealed.Sub(last); got != sealed+1 || took < DefaultKeepalive {
								t.Fatalf("%d new records %v after the last", got-sealed, took)
							}
							sealed, last = got, to.c.lastSealed
						}
					}
					start := n.tick
					for n.tick < start+n.steps(300*time.Second) {
						f := to.circ()
						f.silence(n.tick)
						n.run(n.steps(DefaultReplyTimeout - time.Second))
						to.c.onEnd()
						n.until("rebuilt", n.steps(2*time.Minute), func() bool { return to.circ() != nil && to.circ() != f })
					}
					to.around = nil
					if got := to.seals() - seals; got < 4 || got > 10 {
						t.Fatalf("%d seals in %d s", got, int(time.Duration(n.tick-start)*n.beat/time.Second))
					}
					there, back := numbered("t", 40), numbered("b", 40)
					from.send(t, there...)
					to.send(t, back...)
					if c.state == "refused body" {
						back = append(back, numbered("s", 40)...)
					}
					n.until("every message both ways", n.steps(10*time.Minute), func() bool { return to.has(there) && from.has(back) })
					if got := [2]uint64{ini.c.epoch, resp.c.epoch}; got != epochs {
						t.Fatalf("epochs %v, were %v", got, epochs)
					}
					for _, x := range []*testPeer{ini, resp} {
						if s := x.session(); s.Handshakes != 1 || s.Stale+s.Bad != 0 {
							t.Fatalf("%s: %+v", x.name, s)
						}
					}
				})
			}
		}
	})
}

// the replies stop while the responder still offers kk2, though the initiator
// has it and has sealed its first record. A handshake record is never sealed
// anew, so the initiator gets copies of kk2 alone: a few circuits fit into its
// stale bound, twelve do not, and it starts a new handshake
func TestSilenceBeforeKK2IsStored(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, put := range []putting{{cover: true}, {}} {
			for _, circuits := range []int{1, 5, 12} {
				t.Run(fmt.Sprintf("%v/x%d", put, circuits), func(t *testing.T) {
					n := newNet(t, p, nil)
					ini, resp := n.silentPair(t, silentCase{put: put, ini: testRate, resp: testRate})
					// kk2 reaches the initiator well before its 01 comes back
					resp.down, resp.circ().down = 5, 5
					pair(t, ini, resp)
					n.until("the first record of the initiator", 60, func() bool {
						return ini.state() == e2e.StateEstablished && !ini.c.session.NeedsRecord()
					})
					if !resp.c.session.Offers(nil) || resp.state() != e2e.StateEstablished {
						t.Fatalf("the responder in %v no longer offers kk2", resp.state())
					}
					epochs := [2]uint64{ini.c.epoch, resp.c.epoch}
					n.silenceInARow(circuits, resp)
					there, back := numbered("t", 40), numbered("b", 40)
					ini.send(t, there...)
					resp.send(t, back...)
					n.until("every message both ways", n.steps(10*time.Minute), func() bool { return resp.has(there) && ini.has(back) })
					kept := [2]uint64{ini.c.epoch, resp.c.epoch} == epochs && ini.session().Stale == 0
					if kept != (circuits < 12) {
						t.Fatalf("epochs %d and %d, were %v; %+v", ini.c.epoch, resp.c.epoch, epochs, ini.session())
					}
				})
			}
		}
	})
}

// the data records the mailbox handed to pr, by circuit, and the ones that came
type handover struct {
	handed map[uint64]map[uint32]bool
	came   map[uint32]bool
}

func (n *testNet) watchHandover(pr *testPeer) *handover {
	h := &handover{handed: map[uint64]map[uint32]bool{}, came: map[uint32]bool{}}
	data := func(reply []byte) (uint32, bool) {
		rep, err := mailbox.ParseReply(reply)
		if err != nil || rep.Status&mailbox.StatusRecord == 0 || rep.Record[0] != 0x03 {
			return 0, false
		}
		return number(rep.Record[:]), true
	}
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			reply := next(circuit, payload)
			if f := pr.circ(); f != nil && f.id == circuit {
				if k, ok := data(reply); ok {
					if h.handed[circuit] == nil {
						h.handed[circuit] = map[uint32]bool{}
					}
					h.handed[circuit][k] = true
				}
			}
			return reply
		}
	})
	pr.arrives = func(reply []byte) {
		if k, ok := data(reply); ok {
			h.came[k] = true
		}
	}
	return h
}

// the sticky record of a silent circuit is replaced at once, not at the next
// keepalive: the first request of the new circuit puts a record under a new
// number, though no message waits, and once that one is stored the puts are
// what they were before
func TestTheFirstPutAfterASilentCircuitIsANewRecord(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, c := range []silentCase{
			{state: "confirming", who: silentInitiator},
			{state: "ask", who: silentResponder},
			{state: "answer", who: silentInitiator},
			{state: "refused dummy", who: silentInitiator, put: putting{cover: true}},
		} {
			t.Run(c.state, func(t *testing.T) {
				c.ini, c.resp = testRate, testRate
				n := newNet(t, p, nil)
				ini, resp := n.silentPair(t, c)
				to, from := c.reach(t, n, ini, resp)
				old, asks := number(to.c.sticky.rec), to.c.sticky.ask
				n.silenceInARow(1, to)
				if to.c.sticky != nil {
					t.Fatalf("the sticky record outlived the circuit: %+v", to.c.sticky)
				}
				n.step()
				puts := to.circ().puts()
				if len(puts) != 1 || puts[0] == nil || puts[0][0] != 0x03 || number(puts[0]) <= old {
					t.Fatalf("the new circuit starts with %d puts, the last sticky record was %d", len(puts), old)
				}
				if to.c.sticky == nil || to.c.sticky.ask != asks {
					t.Fatalf("the record in its place: %+v, an ask before: %v", to.c.sticky, asks)
				}
				n.until("the record stored", 20, func() bool { return to.c.sticky == nil })
				if to.c.stall || !c.put.cover {
					return
				}
				n.run(5)
				mark := len(to.circ().sent)
				n.run(20)
				last := to.circ().puts()[mark:]
				for i := 1; i < len(last); i++ {
					if number(last[i]) != number(last[i-1])+1 {
						t.Fatalf("put %d is record %d after %d: still a copy per round trip", i, number(last[i]), number(last[i-1]))
					}
				}
				from.send(t, "through")
				n.until("a message", 60, func() bool { return to.count("through") == 1 })
			})
		}
	})
}

// a handshake record is the one that stays: its bytes go on over the silence,
// and no data record takes its place
func TestAHandshakeRecordOutlivesASilentCircuit(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		ini, resp := n.silentPair(t, silentCase{ini: testRate, resp: testRate})
		pair(t, ini, resp)
		n.until("kk2", 20, func() bool { return resp.c.session.Offers(nil) })
		kk2, _ := resp.c.session.Handshake()
		n.silenceInARow(1, resp)
		if !resp.c.session.Offers(kk2) || resp.c.sticky != nil || resp.c.again {
			t.Fatalf("after the silence: kk2 offered %v, sticky %+v, a replacement due: %v", resp.c.session.Offers(kk2), resp.c.sticky, resp.c.again)
		}
	})
}

// the queue of the peer is full for the whole of a silent circuit, so the
// message of the sticky record was never stored: it goes back to the outbox,
// in its place, and arrives with the others once the peer is back
func TestTheBodyOfAStickyRecordSurvivesASilentCircuit(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, put := range []putting{{cover: true}, {}} {
			t.Run(put.String(), func(t *testing.T) {
				n := newNet(t, p, nil)
				a, b := n.silentPair(t, silentCase{put: put, ini: testRate, resp: testRate})
				n.start(t, a, b)
				n.run(20)
				b.paused = true
				bodies := numbered("m", 40)
				a.send(t, bodies...)
				n.until("a real probe", 60, func() bool { return a.c.stall && a.c.sticky != nil && a.c.sticky.body != nil })
				probe := string(a.c.sticky.body.body)
				n.silenceInARow(1, a)
				if left := a.outbox(); len(left) == 0 || left[0] != probe {
					t.Fatalf("the outbox after the silence starts with %q, the probe was %q", left[:min(len(left), 1)], probe)
				}
				b.paused = false
				n.until("every message", 200, func() bool { return b.has(bodies) })
			})
		}
	})
}

// a replacement still due when the session changes is dropped with it: the
// responder of the new epoch puts kk2 and, without cover puts, no record it was
// not asked for
func TestANewEpochNeedsNoReplacement(t *testing.T) {
	p := c25519(t)
	n := newNet(t, p, nil)
	c := silentCase{state: "ask", who: silentResponder, ini: testRate, resp: testRate}
	ini, resp := n.silentPair(t, c)
	c.reach(t, n, ini, resp)
	n.silenceInARow(1, resp)
	if !resp.c.again {
		t.Fatal("no replacement due after the silence")
	}
	// the circuit is up and the responder stale, so nothing can be sealed
	for range resp.c.opts.StaleFetches {
		resp.c.session.Fetched()
	}
	epoch := resp.c.epoch
	n.run(3)
	if !resp.c.again {
		t.Fatal("a stale session sealed a record")
	}
	for range ini.c.opts.StaleFetches {
		ini.c.session.Fetched()
	}
	n.until("a new session at the responder", 60, func() bool { return resp.c.epoch > epoch })
	if resp.c.again || resp.c.owed != 0 {
		t.Fatal("the replacement outlived its epoch")
	}
}

// by hand: the requests of a silent circuit go out on 50 ticks, 10 s of 200 ms,
// before the oldest has waited the reply timeout, and on the tick that finds it
// late, and a, which puts on every tick, has a record waiting for each. So b loses
// the 51 numbers handed into a
// circuit silent from its first request, and over two circuits every number
// that was handed out and did not come, and no other
func TestASilentCircuitLosesOneRecordPerRequest(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 1, 1, nil)
		b := n.join("b", pr, 1, 1, nil)
		h := n.watchHandover(b)
		n.start(t, a, b)
		n.run(20)
		if lost := b.session().Lost; lost != 0 {
			t.Fatalf("%d records lost before the silence", lost)
		}
		n.silenceInARow(1, b)
		silent := b.circ()
		n.silenceInARow(1, b)
		if sent, handed := len(silent.sent), len(h.handed[silent.id]); sent != 51 || handed != 51 {
			t.Fatalf("%d requests on the silent circuit and %d records handed into it, want 51 of each", sent, handed)
		}
		n.until("a record past the gap", 10, func() bool { return b.session().Lost > 0 })
		gone := uint64(0)
		for id, numbers := range h.handed {
			for k := range numbers {
				if !h.came[k] && id != b.circ().id {
					gone++
				}
			}
		}
		if s := b.session(); s.Lost != gone || gone < 51 || s.Handshakes != 1 || s.Stale+s.Late+s.Bad+s.Window != 0 {
			t.Fatalf("%d records handed out and gone, %+v", gone, s)
		}
	})
}

// the mailbox answers 01 to every data record and keeps one in 80: the session
// lives on under it for longer than the stale bound, and each record that opens
// counts the 79 before it lost. Nothing else shows the thinning
func TestAMailboxThatDropsAlmostEverythingShowsInLost(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 1, 1, nil)
		b := n.join("b", pr, 1, 1, nil)
		n.start(t, a, b)
		n.run(20)
		start := b.session()
		if start.Lost != 0 {
			t.Fatalf("%+v before the thinning", start)
		}
		for round := range uint64(6) {
			lost := n.lose(a, 79)
			n.until("79 records dropped", 100, func() bool { return *lost == 79 })
			// the record after them, and a few more until the next round
			n.run(3)
			if s := b.session(); s.Lost != 79*(round+1) || s.Stale+s.Window+s.Bad+s.Late != 0 || s.Handshakes != 1 {
				t.Fatalf("round %d: %+v", round, s)
			}
		}
		if a.session().Stale != 0 || !confirmed(a, b) {
			t.Fatalf("a %+v", a.session())
		}
	})
}

// silences at random moments: each side in turn or both, under both kinds of
// puts and at two rates. A record counts as handed when the reply with it comes
// back; spoil, when set, may damage one that does
type randomSilence struct {
	cover bool
	rate  time.Duration
	seed  int64
	renew time.Duration
	spoil func(pr *testPeer, reply []byte)
}

func (r randomSilence) run(t *testing.T, p jcrypto.CryptoProvider) (handed, missed int) {
	t.Helper()
	rnd := rand.New(rand.NewSource(r.seed))
	n := newNet(t, p, nil)
	n.beat = r.rate
	pi, pr := parties(t, p)
	change := func(x *Config) {
		x.Rate, x.CoverPuts, x.Outbox, x.Inbox = r.rate, r.cover, 1<<10, 1<<12
		x.Session.RenewEvery = r.renew
	}
	trip := 1 + rnd.Intn(n.steps(450*time.Millisecond)+1)
	ini, resp := n.join("initiator", pi, trip, trip, change), n.join("responder", pr, trip, trip, change)
	n.start(t, ini, resp)
	n.run(20)

	peers := []*testPeer{ini, resp}
	body, came := map[string]string{}, map[*testPeer]map[string]bool{ini: {}, resp: {}}
	for _, x := range peers {
		x.around = func(tick func()) {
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
			if it != nil {
				body[string(q.rec)] = string(it.body)
			}
		}
		x.arrives = func(reply []byte) {
			rep, err := mailbox.ParseReply(reply)
			if err != nil || rep.Status&mailbox.StatusRecord == 0 {
				return
			}
			if b, ok := body[string(rep.Record[:])]; ok {
				came[x][b] = true
			}
			if r.spoil != nil {
				r.spoil(x, reply)
			}
		}
	}

	mean := n.steps(6 * time.Second)
	gap := n.steps(400 * time.Millisecond)
	who := side(r.seed % 3)
	sent, silences := 0, 0
	silence := func(x *testPeer) {
		if f := x.circ(); f != nil && f.down < 1<<29 {
			f.silence(n.tick)
			silences++
		}
	}
	for end := n.tick + n.steps(5*time.Minute); n.tick < end; n.step() {
		for i, x := range peers {
			hit := rnd.Intn(mean) == 0
			switch {
			case who == silentBoth && i == 0 && hit:
				silence(ini)
				silence(resp)
			case who != silentBoth && int(who) == i && hit:
				silence(x)
			}
			if rnd.Intn(gap) == 0 {
				sent++
				x.send(t, fmt.Sprintf("%s:%d", x.name, sent))
			}
		}
	}
	n.run(n.steps(150 * time.Second))
	for x, bodies := range came {
		for b := range bodies {
			handed++
			if x.count(b) == 0 {
				missed++
			}
		}
	}
	if handed == 0 || silences == 0 {
		t.Fatalf("%d messages handed over %d silences", handed, silences)
	}
	if r.spoil == nil {
		for _, x := range peers {
			if s := x.session(); s.Stale+s.Window+s.Bad+s.StepFailures != 0 || s.Handshakes != 1 || (r.renew > 0) != (s.Renewals > 0) {
				t.Errorf("%s after %d silences: %+v", x.name, silences, s)
			}
		}
	}
	return handed, missed
}

func TestSilentCircuitsAtRandom(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		seeds, rates := 30, []time.Duration{shortestRate, testRate}
		gost := p.Suite() == jcrypto.SuiteGOST
		switch {
		case testing.Short():
			seeds = 1
		case costly(p):
			seeds, rates = 1, rates[1:]
		case underRace:
			seeds = 5
		case gost:
			seeds = 5
		}
		for _, cover := range []bool{true, false} {
			for _, rate := range rates {
				for seed := range int64(seeds) {
					t.Run(fmt.Sprintf("cover %v/%v/seed %d", cover, rate, seed), func(t *testing.T) {
						t.Parallel()
						if handed, missed := (randomSilence{cover: cover, rate: rate, seed: seed}).run(t, p); missed != 0 {
							t.Fatalf("%d of %d messages that came back in a reply were lost", missed, handed)
						}
					})
				}
			}
		}
	})
}

// the control of the test above: the harness damages a record more than 64 past
// the last one that opened, as a hash chain with that window would refuse it,
// and the test must see messages lost
func TestTheRandomSilencesCatchAWindow(t *testing.T) {
	next := map[*testPeer]uint32{}
	epoch := map[*testPeer]uint64{}
	spoil := func(x *testPeer, reply []byte) {
		rec := reply[mailbox.ReplySize-mailbox.RecordSize:]
		if rec[0] != 0x03 {
			return
		}
		if e := x.c.session.Epoch(); e != epoch[x] {
			epoch[x], next[x] = e, 0
		}
		switch k := number(rec); {
		case k < next[x]:
		case k-next[x] > 64:
			rec[len(rec)-1] ^= 1
		default:
			next[x] = k + 1
		}
	}
	handed, missed := (randomSilence{cover: true, rate: shortestRate, seed: 0, spoil: spoil}).run(t, c25519(t))
	if missed == 0 {
		t.Fatalf("nothing of %d messages lost behind a window of 64", handed)
	}
}

// 20 minutes of silent circuits are about 109 of them, 13 stale bounds long
func TestTwentyMinutesOfSilence(t *testing.T) {
	c := silentCase{"calm", putting{cover: true}, silentResponder, 109, testRate, testRate, testRate, 0, 0}
	c.run(t, c25519(t))
	if !testing.Short() && !underRace {
		c.run(t, mustSuite(t, jcrypto.SuiteGOST))
	}
}

// for a minute, less than the stale bound, not even the requests of one side
// reach the mailbox: its queue overflows, the peer refuses nothing afterwards
// and what is said once it is back arrives both ways under the same handshake
func TestAMinuteCutOffFromTheMailbox(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, rate := range []time.Duration{testRate, shortestRate} {
			if rate == shortestRate && costly(p) {
				continue
			}
			for _, who := range []side{silentInitiator, silentResponder} {
				t.Run(fmt.Sprintf("%v/%v", rate, who), func(t *testing.T) {
					n := newNet(t, p, nil)
					n.beat = rate
					c := silentCase{state: "calm", put: putting{cover: true}, who: who, ini: rate, resp: rate}
					ini, resp := n.silentPair(t, c)
					to, from := c.reach(t, n, ini, resp)
					for end := n.tick + n.steps(time.Minute); n.tick < end; {
						f := to.circ()
						f.silence(n.tick)
						f.up = 1 << 30
						for _, fl := range f.flights {
							if !fl.reached {
								fl.at = 1 << 30
							}
						}
						n.until("rebuilt", n.steps(time.Minute), func() bool { return to.circ() != nil && to.circ() != f })
					}
					there, back := numbered("t", 40), numbered("b", 40)
					from.send(t, there...)
					to.send(t, back...)
					n.until("every message both ways", n.steps(time.Minute), func() bool { return to.has(there) && from.has(back) })
					for _, x := range []*testPeer{ini, resp} {
						if s := x.session(); s.Handshakes != 1 || s.Stale+s.Window+s.Bad != 0 {
							t.Fatalf("%s: %+v", x.name, s)
						}
					}
				})
			}
		}
	})
}

// what an observer of the entry could time: before each request goes out the
// tick makes one DeriveKey, one Hash and one NewAEAD whatever the number, on a
// drain slot as well, from the first record after the handshake on; a copy of a
// handshake record or of the confirming one makes none. The rest, which depends
// on the number, comes after
func TestEveryTickCostsTheSameBeforeTheSend(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		counter := &sealCounter{CryptoProvider: p}
		n := newNet(t, counter, nil)
		pi, pr := parties(t, counter)
		a := n.join("a", pi, 1, 1, drain(4))
		b := n.join("b", pr, 1, 1, drain(4))
		type costs struct {
			before map[[3]int64]int
			after  map[int64]int
		}
		seen := map[*testPeer]costs{}
		for _, x := range []*testPeer{a, b} {
			c := costs{map[[3]int64]int{}, map[int64]int{}}
			seen[x] = c
			x.around = func(tick func()) {
				x.circ().onSend = func() { c.before[counter.calls()]++ }
				counter.calls()
				counter.on.Store(true)
				tick()
				counter.on.Store(false)
				c.after[counter.calls()[1]]++
			}
		}
		n.start(t, a, b)
		n.run(600)
		for x, c := range seen {
			seals, copies := c.before[[3]int64{1, 1, 1}], c.before[[3]int64{}]
			if seals < 600 || copies > 12 || len(c.before) != 2 {
				t.Fatalf("%s: NewAEAD, DeriveKey, Hash before a send %v, want 1, 1, 1 or a copy", x.name, c.before)
			}
			if len(c.after) < 5 {
				t.Fatalf("%s: DeriveKey after a send %v: the work that depends on the number is missing", x.name, c.after)
			}
		}
	})
}

// the part that remains: a reply taken right before the tick does the descent
// of its record first, 2L+1 DeriveKey for number k with L trailing zeroes, and
// that delays the send. The leaf to seal is ready by then
func TestAReplyBeforeTheTickCostsByItsNumber(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		counter := &sealCounter{CryptoProvider: p}
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		// b takes its reply between a's reply and a's tick, so only a is counted
		a := n.join("a", pi, 1, 1, func(c *Config) { c.Provider = counter })
		b := n.join("b", pr, 1, 1, nil)
		n.start(t, a, b)
		n.run(5)
		took := uint32(0)
		a.arrives = func(reply []byte) {
			rep, err := mailbox.ParseReply(reply)
			if err != nil || rep.Status&mailbox.StatusRecord == 0 {
				t.Fatalf("a reply without a record: %v", err)
			}
			took = number(rep.Record[:])
			counter.calls()
			counter.on.Store(true)
		}
		levels := map[int]bool{}
		sent := 0
		a.circ().onSend = func() {
			counter.on.Store(false)
			level := 0
			for took>>level&1 == 0 {
				level++
			}
			levels[level] = true
			sent++
			if got := counter.calls(); got != [3]int64{2, int64(2*level + 2), int64(level + 2)} {
				t.Fatalf("from the reply with number %d to the send NewAEAD, DeriveKey, Hash %v", took, got)
			}
		}
		n.run(140)
		if sent != 140 || len(levels) < 8 {
			t.Fatalf("%d sends, levels %v", sent, levels)
		}
	})
}
