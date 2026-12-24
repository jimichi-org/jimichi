package conversation

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
)

// while on, the reply to every data put of pr answers another tag; the mailbox
// has stored the record all the same
func (n *testNet) spoilPuts(pr *testPeer) (on *bool) {
	on = new(bool)
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			req, err := mailbox.ParseRequest(payload)
			reply := next(circuit, payload)
			if f := pr.circ(); *on && err == nil && f != nil && circuit == f.id && dataRecord(req) {
				reply[2]++
			}
			return reply
		}
	})
	return on
}

func (pr *testPeer) seals() uint64 {
	s := pr.session()
	return s.Sent + s.DummiesSent
}

// the records put on every circuit pr has had since the call
func (pr *testPeer) watchPuts() func() [][]byte {
	from := map[*fakeCircuit]int{pr.circ(): len(pr.circ().sent)}
	order := []*fakeCircuit{pr.circ()}
	pr.net.before = append(pr.net.before, func() {
		if f := pr.circ(); f != nil && f != order[len(order)-1] {
			order = append(order, f)
		}
	})
	return func() [][]byte {
		var out [][]byte
		for _, f := range order {
			out = append(out, f.puts()[from[f]:]...)
		}
		return out
	}
}

// what a repeat may depend on: the side, and whether the record is a message or
// a keepalive dummy
func eachRepeat(t *testing.T, run func(t *testing.T, n *testNet, to, from *testPeer, message bool)) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, who := range []side{silentInitiator, silentResponder} {
			for _, message := range []bool{true, false} {
				t.Run(fmt.Sprintf("%v/%s", who, map[bool]string{true: "message", false: "keepalive"}[message]), func(t *testing.T) {
					n := newNet(t, p, nil)
					ini, resp := n.silentPair(t, silentCase{ini: testRate, resp: testRate})
					n.start(t, ini, resp)
					n.run(20)
					to, from := ini, resp
					if who == silentResponder {
						to, from = resp, ini
					}
					run(t, n, to, from, message)
				})
			}
		}
	})
}

// the record whose outcome the tests spoil, and the tick it goes out on
func (pr *testPeer) put(t *testing.T, message bool) {
	t.Helper()
	if message {
		pr.send(t, "m")
	}
	seals := pr.seals()
	pr.net.until("a seal", 200, func() bool { return pr.seals() > seals })
}

func (n *testNet) settled(t *testing.T, to, from *testPeer, message bool) {
	t.Helper()
	to.send(t, "after")
	from.send(t, "back")
	n.until("messages both ways", 60, func() bool { return from.count("after") == 1 && to.count("back") == 1 })
	n.run(20)
	if want := map[bool]int{true: 1, false: 0}[message]; from.count("m") != want || from.count("after") != 1 {
		t.Fatalf("the peer got %q", from.got)
	}
	for _, x := range []*testPeer{to, from} {
		if s := x.session(); s.Handshakes != 1 || s.Stale+s.Late+s.Bad != 0 {
			t.Fatalf("%s: %+v", x.name, s)
		}
	}
	// a keepalive of the peer handed into a silent circuit is lost to this side
	if s := from.session(); s.Lost != 0 {
		t.Fatalf("%s: %+v", from.name, s)
	}
}

// without cover puts a mailbox that spoils the reply to a put gets the same
// bytes again, however often it does so, and the client seals nothing. By hand:
// the record goes out on tick 0, its spoiled reply is back on 2, and from there
// every tick puts a copy, 98 of them up to tick 99, and the replies to the last
// two are still on their way: 97 bad replies. A dummy gives the same puts as a
// message
func TestSpoiledRepliesCallForNoSeal(t *testing.T) {
	eachRepeat(t, func(t *testing.T, n *testNet, to, from *testPeer, message bool) {
		on := n.spoilPuts(to)
		*on = true
		seals, puts := to.seals(), to.watchPuts()
		to.put(t, message)
		n.run(99)
		got := puts()
		got = got[slices.IndexFunc(got, func(rec []byte) bool { return rec != nil }):]
		if len(got) != 100 || got[1] != nil {
			t.Fatalf("%d requests from the first put on, a put on the second: %v", len(got), got[1] != nil)
		}
		for i, rec := range got[2:] {
			if !bytes.Equal(rec, got[0]) {
				t.Fatalf("request %d puts no copy", i+2)
			}
		}
		if st := to.c.Stats(); to.seals() != seals+1 || st.BadReplies != 97 || st.Rebuilds != 0 {
			t.Fatalf("%d seals, %+v", to.seals()-seals, st)
		}
		*on = false
		n.settled(t, to, from, message)
	})
}

// the same for a node that closes the circuit under the put, or lets a reply
// through that the client refuses, twelve times in a row: every circuit starts
// with the same bytes
func TestClosedCircuitsCallForNoSeal(t *testing.T) {
	eachRepeat(t, func(t *testing.T, n *testNet, to, from *testPeer, message bool) {
		to.c.cfg.MaxRefusals = 100
		seals, puts := to.seals(), to.watchPuts()
		to.put(t, message)
		for i := range 12 {
			f := to.circ()
			f.silence(n.tick)
			if i%2 == 1 {
				f.refused = errRefusedReply
			}
			n.run(3)
			to.c.onEnd()
			n.until("the rebuild", 20, func() bool { return to.circ() != nil })
			n.step()
			if first := to.circ().puts()[0]; first == nil {
				t.Fatalf("circuit %d starts without a put", i+1)
			}
		}
		var rec []byte
		for i, x := range puts() {
			switch {
			case x == nil:
			case rec == nil:
				rec = x
			case !bytes.Equal(x, rec):
				t.Fatalf("request %d puts another record", i)
			}
		}
		if got := to.seals() - seals; got != 1 {
			t.Fatalf("%d seals over 12 circuits", got)
		}
		n.settled(t, to, from, message)
	})
}

// the exception: after a silent circuit the peer may have taken the record, so
// the first request of the next one puts a new record, one a circuit, for a
// dummy as for a message
func TestASilentCircuitCostsOneSeal(t *testing.T) {
	eachRepeat(t, func(t *testing.T, n *testNet, to, from *testPeer, message bool) {
		// the record is in flight when the circuit falls silent: its reply was
		// due two ticks after it
		seals := to.seals()
		to.put(t, message)
		last := number(to.circ().puts()[len(to.circ().sent)-1])
		for i := range 5 {
			n.silenceInARow(1, to)
			n.step()
			puts := to.circ().puts()
			if len(puts) != 1 || puts[0] == nil || number(puts[0]) != last+1 || to.seals() != seals+uint64(i)+2 {
				t.Fatalf("circuit %d: %d requests, %d seals", i+1, len(puts), to.seals()-seals)
			}
			last++
		}
		n.run(20)
		if want := map[bool]int{true: 6, false: 0}[message]; from.count("m") > want || message && from.count("m") == 0 {
			t.Fatalf("the peer got %q", from.got)
		}
		if s := from.session(); s.Handshakes != 1 || s.Stale+s.Lost+s.Late+s.Bad != 0 {
			t.Fatalf("%+v", s)
		}
	})
}

// with cover puts every tick seals, and it goes on so under spoiled replies: a
// tick with a copy would be the one an observer of the entry could tell
func TestSpoiledRepliesLeaveCoverPutsSealing(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		a, b := n.silentPair(t, silentCase{put: putting{cover: true}, ini: testRate, resp: testRate})
		n.start(t, a, b)
		n.run(20)
		on := n.spoilPuts(a)
		*on = true
		a.send(t, "m")
		seals, puts := a.seals(), a.watchPuts()
		n.run(50)
		got := puts()
		for i := 1; i < len(got); i++ {
			if got[i] == nil || number(got[i]) != number(got[i-1])+1 {
				t.Fatalf("request %d puts no new record", i)
			}
		}
		if len(got) != 50 || a.seals() != seals+50 {
			t.Fatalf("%d requests, %d seals in 50 ticks", len(got), a.seals()-seals)
		}
		*on = false
		n.run(20)
		if b.count("m") == 0 || !confirmed(a, b) {
			t.Fatalf("the message did not come: %+v", b.session())
		}
	})
}

// several puts in flight at the end of a circuit, of which the mailbox got the
// first alone, and the next circuit ends too, after it put the first again. The
// records go out again one by one by their numbers and a message sent meanwhile
// after them, so the peer refuses none and takes each message once
func TestRepeatsKeepTheOrderOfSealing(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 2, 2, coverPuts(false))
		b := n.join("b", pr, 2, 2, coverPuts(false))
		n.start(t, a, b)
		n.run(10)
		seals, puts, stored := a.seals(), a.watchPuts(), n.store.Stats().Puts
		a.send(t, "r0", "r1", "r2", "r3")
		n.run(2)
		for range 2 {
			n.until("a circuit", 10, func() bool { return a.circ() != nil })
			n.step()
			a.circ().closed = true
			a.c.onEnd()
			if got := a.repeated(); !slices.Equal(got, []string{"r0", "r1", "r2"}) || !slices.Equal(a.outbox(), []string{"r3"}) {
				t.Fatalf("%q to put again, outbox %q", got, a.outbox())
			}
			if got := n.store.Stats().Puts - stored; got != 1 {
				t.Fatalf("%d records reached the mailbox", got)
			}
		}
		a.send(t, "r4")
		n.until("every message", 60, func() bool { return b.has(numbered("r", 5)) })
		n.run(20)
		if !slices.Equal(b.got, numbered("r", 5)) {
			t.Fatalf("b got %q", b.got)
		}
		last, again := uint32(0), 0
		for i, rec := range puts() {
			if rec == nil {
				continue
			}
			k := number(rec)
			if k < last {
				// the first repeat goes back to the first record in flight
				again++
				if k != last-2 {
					t.Fatalf("request %d puts record %d after %d", i, k, last)
				}
			}
			last = k
		}
		if s := b.session(); again != 1 || a.seals() != seals+5 || s.Late+s.Lost+s.Bad != 0 || s.Copies == 0 {
			t.Fatalf("%d steps back, %d seals of five messages, b %+v", again, a.seals()-seals, s)
		}
	})
}

// from now on the mailbox refuses the data puts of pr that refuse picks by their
// order, and the reply to those that spoil picks answers another tag
func (n *testNet) refusePuts(pr *testPeer, refuse, spoil func(i int) bool) {
	seen := 0
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			req, err := mailbox.ParseRequest(payload)
			if f := pr.circ(); err != nil || f == nil || circuit != f.id || !dataRecord(req) {
				return next(circuit, payload)
			}
			i := seen
			seen++
			refused := refuse(i)
			if refused {
				req.Put, req.Record = [mailbox.IDSize]byte{}, [mailbox.RecordSize]byte{}
				payload = req.Bytes()
			}
			reply := next(circuit, payload)
			if refused {
				reply[3] |= mailbox.PutFull
			}
			if spoil(i) {
				reply[2]++
			}
			return reply
		}
	})
}

// the price of a copy: the mailbox refused r0 and stored r1, which the peer
// opened, and the sender does not learn of the refusal, because the reply was
// spoiled or the circuit ended before it. The copy of r0 comes behind a number
// already taken
func TestARefusedRecordBehindAStoredOneIsLost(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, ends := range []bool{true, false} {
			t.Run(map[bool]string{true: "the circuit ends", false: "the reply is spoiled"}[ends], func(t *testing.T) {
				n := newNet(t, p, nil)
				pi, pr := parties(t, p)
				a := n.join("a", pi, 1, 5, coverPuts(false))
				b := n.join("b", pr, 1, 1, coverPuts(false))
				n.start(t, a, b)
				n.run(20)
				n.refusePuts(a, func(i int) bool { return i == 0 }, func(i int) bool { return i == 0 && !ends })
				a.send(t, "r0", "r1")
				n.until("r1 at b", 6, func() bool { return b.count("r1") == 1 })
				if ends {
					a.circ().closed = true
					a.c.onEnd()
				}
				n.until("both stored", 30, func() bool { return len(a.items()) == 0 })
				n.run(20)
				if s := b.session(); b.count("r0") != 0 || b.count("r1") != 1 || s.Late == 0 {
					t.Fatalf("b got %q, %+v", b.got, s)
				}
			})
		}
	})
}

// the mailbox refuses r0, r1 and the first put of r0 sealed anew, and spoils the
// reply to r1 alone, whose outcome turns unknown while r0 is sticky again. The
// record of r1 has the lower number and goes first, or its copies would come
// behind a number b has taken
func TestARepeatGoesBeforeALaterStickyRecord(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 2, 2, coverPuts(false))
		b := n.join("b", pr, 2, 2, coverPuts(false))
		n.start(t, a, b)
		n.run(20)
		n.refusePuts(a, func(i int) bool { return i < 3 }, func(i int) bool { return i == 1 })
		seals := a.seals()
		a.send(t, "r0", "r1")
		n.until("a repeat before the probe", 20, func() bool { return len(a.c.repeats) == 1 || slices.Equal(a.repeated(), []string{"r1", "r0"}) })
		n.step()
		if got := a.repeated(); !slices.Equal(got, []string{"r1", "r0"}) || a.c.sticky.order >= a.c.repeats[0].order {
			t.Fatalf("%q to put again", got)
		}
		n.until("both stored", 40, func() bool { return len(a.items()) == 0 })
		n.run(20)
		if s := b.session(); !slices.Equal(b.got, []string{"r1", "r0"}) || s.Late != 0 || s.Lost != 1 || a.seals() != seals+3 || a.c.Stats().Rebuilds != 0 {
			t.Fatalf("b got %q, %+v, %d seals", b.got, s, a.seals()-seals)
		}
	})
}

// copies end when a keepalive would be sealed anyway, or the peer, which refuses
// them by their number, would go stale. By hand: 30 s are 150 ticks of 200 ms, so
// with every reply to a put spoiled the requests 0, 150, 300 and 450 of 570 bring
// a new record, for a dummy as for a message, and all the others from the second on a
// copy. A responder puts no copy from 90 s, 450 ticks, after its last put with an
// answer, 25 ticks before a message here and 150 before a keepalive: that is from
// request 425 or 300 on, and its new record of request 450 is a dummy. The message
// after waits for the seal of request 600 and 32 replies more
func TestCopiesEndAtTheKeepalive(t *testing.T) {
	eachRepeat(t, func(t *testing.T, n *testNet, to, from *testPeer, message bool) {
		on := n.spoilPuts(to)
		*on = true
		seals, puts := to.seals(), to.watchPuts()
		to.put(t, message)
		n.run(569)
		got := puts()
		got = got[slices.IndexFunc(got, func(rec []byte) bool { return rec != nil }):]
		first, cutOff := number(got[0]), len(got)
		if to.state() == e2e.StateConfirmed {
			cutOff = 450 - map[bool]int{true: 25, false: 150}[message]
		}
		for i, rec := range got {
			if (rec == nil) != (i == 1 || i >= cutOff && i%150 != 0) || rec != nil && number(rec) != first+uint32(i/150) {
				t.Fatalf("request %d puts %v, the first record is %d", i, rec != nil, first)
			}
		}
		if len(got) != 570 || to.seals() != seals+4 {
			t.Fatalf("%d requests, %d seals", len(got), to.seals()-seals)
		}
		*on = false
		to.send(t, "after")
		n.until("the message after", 80, func() bool { return from.count("after") == 1 })
		if want := map[bool]int{true: 4, false: 0}[message]; from.count("m") != want {
			t.Fatalf("the peer got %q", from.got)
		}
		for _, x := range []*testPeer{to, from} {
			if s := x.session(); s.Handshakes != 1 || s.Stale+s.Late+s.Bad+s.Lost != 0 {
				t.Fatalf("%s: %+v", x.name, s)
			}
		}
	})
}

// the replies of pr wait from now on until the hold is lifted
func (n *testNet) holdReplies(pr *testPeer) (held *bool) {
	held = new(bool)
	*held = true
	n.before = append(n.before, func() {
		if f := pr.circ(); *held && f != nil && len(f.flights) > 0 {
			f.flights[0].back = max(f.flights[0].back, n.tick+1)
		}
	})
	return held
}

// whoever holds the replies back cannot pick the tick of the seal due at the
// keepalive. By hand: the first record goes out on tick 0 and every
// reply is spoiled, so a copy goes on every tick. Replies held from tick 131 on would fill
// the window of 16 with copies by tick 146; the copies stop at 15, and the new
// record goes on tick 150 whenever the replies come. Those held longest wait 9.4 s
func TestHeldRepliesDoNotMoveTheKeepaliveSeal(t *testing.T) {
	for _, release := range []int{149, 152, 157, 163, 176} {
		t.Run(fmt.Sprint(release), func(t *testing.T) {
			eachRepeat(t, func(t *testing.T, n *testNet, to, from *testPeer, message bool) {
				on := n.spoilPuts(to)
				*on = true
				to.put(t, message)
				n.run(130)
				seals, held := to.seals(), n.holdReplies(to)
				for tick := 131; tick <= 180; tick++ {
					if tick == release {
						*held = false
					}
					n.step()
					if want := map[bool]uint64{true: 1}[tick >= 150]; to.seals() != seals+want {
						t.Fatalf("%d seals on tick %d", to.seals()-seals, tick)
					}
					if tick == 148 && to.c.inflight != DefaultWindow-1 {
						t.Fatalf("%d puts in flight", to.c.inflight)
					}
				}
				if st := to.c.Stats(); st.Rebuilds != 0 || to.circ() == nil {
					t.Fatalf("%+v", st)
				}
			})
		})
	}
}

// only copies of data records without cover puts leave a slot: a handshake record,
// and the probe with cover puts, fill the window of 16 when no reply comes
func TestOtherCopiesFillTheWindow(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		ini, resp := n.silentPair(t, silentCase{ini: testRate, resp: testRate})
		n.holdReplies(ini)
		pair(t, ini, resp)
		n.run(20)
		if ini.c.inflight != DefaultWindow || !ini.c.session.Offers(nil) {
			t.Fatalf("%d puts of a handshake in flight", ini.c.inflight)
		}

		n = newNet(t, p, nil)
		c := silentCase{state: "refused dummy", put: putting{cover: true}, ini: testRate, resp: testRate}
		ini, resp = n.silentPair(t, c)
		to, _ := c.reach(t, n, ini, resp)
		probe := to.c.sticky
		n.holdReplies(to)
		n.run(20)
		if to.c.inflight != DefaultWindow || to.c.sticky != probe {
			t.Fatalf("%d puts of the probe in flight", to.c.inflight)
		}
	})
}

// the mailbox refuses r0 and spoils the reply to r1, and stores the new record of
// r0 on its first put. By the time that 01 comes the record waits behind r1, and
// the 01 counts all the same: it is not put again
func TestAStoredRecordBehindARepeatIsNotPutAgain(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 2, 2, coverPuts(false))
		b := n.join("b", pr, 2, 2, coverPuts(false))
		n.start(t, a, b)
		n.run(20)
		n.refusePuts(a, func(i int) bool { return i == 0 }, func(i int) bool { return i == 1 })
		seals, puts := a.seals(), a.watchPuts()
		a.send(t, "r0", "r1")
		n.until("r0 behind r1", 20, func() bool { return slices.Equal(a.repeated(), []string{"r1", "r0"}) })
		if !a.c.stall {
			t.Fatal("no stall mode")
		}
		n.until("r1 alone", 4, func() bool { return slices.Equal(a.repeated(), []string{"r1"}) })
		if a.c.stall || len(a.c.repeats) != 0 {
			t.Fatalf("stall mode %v, %d to put again", a.c.stall, len(a.c.repeats))
		}
		n.until("both stored", 20, func() bool { return len(a.items()) == 0 })
		n.run(20)
		times, last := 0, uint32(0)
		for _, rec := range puts() {
			if rec == nil {
				continue
			}
			switch k := number(rec); {
			case k > last:
				times, last = 1, k
			case k == last:
				times++
			}
		}
		if s := b.session(); times != 1 || a.seals() != seals+3 || !slices.Equal(b.got, []string{"r1", "r0"}) || s.Bad != 0 {
			t.Fatalf("the new record of r0 went out %d times, %d seals, b got %q, %+v", times, a.seals()-seals, b.got, s)
		}
	})
}

// a refusal is a known outcome, yet the copies of the probe end at the keepalive
// as well. By hand, with every put refused: a message is sealed on tick 0, again
// on tick 2, when its refusal is back, and then 150 ticks after the seal before,
// on 152, 302 and 452. A refused dummy is not sealed again, so the seals are on
// 0, 150, 300 and 450
func TestARefusedProbeEndsAtTheKeepalive(t *testing.T) {
	eachRepeat(t, func(t *testing.T, n *testNet, to, from *testPeer, message bool) {
		n.refusePuts(to, func(int) bool { return true }, func(int) bool { return false })
		to.put(t, message)
		var ticks []int
		for tick, seals := 1, to.seals(); tick <= 460; tick++ {
			n.step()
			if s := to.seals(); s != seals {
				ticks, seals = append(ticks, tick), s
			}
		}
		if want := map[bool][]int{true: {2, 152, 302, 452}, false: {150, 300, 450}}[message]; !slices.Equal(ticks, want) {
			t.Fatalf("seals on ticks %v, want %v", ticks, want)
		}
	})
}

// a stale session can seal nothing in place of a copy, so the copies go on past
// the keepalive
func TestAStaleSessionKeepsItsCopies(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		c := silentCase{state: "ask", who: silentResponder, ini: testRate, resp: testRate}
		ini, resp := n.silentPair(t, c)
		c.reach(t, n, ini, resp)
		n.hide(resp, anyRecord)
		on := n.spoilPuts(resp)
		*on = true
		for range resp.c.opts.StaleFetches {
			resp.c.session.Fetched()
		}
		rec, puts := resp.c.sticky.rec, resp.watchPuts()
		n.run(200)
		for i, put := range puts() {
			if !bytes.Equal(put, rec) {
				t.Fatalf("request %d puts no copy", i)
			}
		}
		if resp.state() != e2e.StateStale {
			t.Fatalf("%+v", resp.session())
		}
	})
}

// with cover puts the probe stays the same record for as long as the queue of the
// peer is full: the keepalive ends copies without them only
func TestTheProbeOutlivesTheKeepaliveWithCoverPuts(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		c := silentCase{state: "refused dummy", put: putting{cover: true}, ini: testRate, resp: testRate}
		ini, resp := n.silentPair(t, c)
		to, from := c.reach(t, n, ini, resp)
		from.paused = true
		probe, seals := to.c.sticky, to.seals()
		n.run(400)
		if to.c.sticky != probe || to.seals() != seals || !to.c.stall {
			t.Fatalf("%d seals, the probe stayed: %v", to.seals()-seals, to.c.sticky == probe)
		}
	})
}

// a dummy and a message in flight together give as many new records as two
// messages, whether the circuit fell silent or its copies ran into the
// keepalive: fewer would tell the mailbox that one of them was a dummy. The
// second goes on the first tick after the 01 of the first
func TestNewRecordsAreAsManyAsThoseTakenOff(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, silent := range []bool{true, false} {
			t.Run(map[bool]string{true: "a silent circuit", false: "the keepalive"}[silent], func(t *testing.T) {
				var seen [][]uint32
				for _, dummy := range []bool{true, false} {
					n := newNet(t, p, nil)
					a, b := n.silentPair(t, silentCase{ini: testRate, resp: testRate})
					n.start(t, a, b)
					n.run(20)
					seals := a.seals()
					a.put(t, !dummy)
					a.send(t, "second")
					n.step()
					if a.seals() != seals+2 || a.c.inflight != 2 {
						t.Fatalf("%d seals, %d puts in flight", a.seals()-seals, a.c.inflight)
					}
					last := number(a.circ().puts()[len(a.circ().sent)-1])
					if silent {
						n.silenceInARow(1, a)
					} else {
						due := n.tick + 150
						for a.seals() == seals+2 {
							f := a.circ()
							f.silence(n.tick)
							n.run(20)
							a.c.onEnd()
							n.until("rebuilt", 20, func() bool { return a.circ() != nil })
						}
						if at := a.c.lastSealed.Sub(n.clock.Now())/testRate + time.Duration(n.tick); int(at) < due || int(at) > due+6 {
							t.Fatalf("a new record on tick %d, the keepalive is due on %d", at, due)
						}
					}
					from := a.circ()
					n.run(20)
					if a.circ() != from {
						t.Fatal("another circuit")
					}
					var numbers []uint32
					for _, rec := range from.puts() {
						if rec != nil && number(rec) > last {
							numbers = append(numbers, number(rec)-last)
						}
					}
					seen = append(seen, numbers)
					if a.seals() != seals+4 || a.c.owed != 0 || a.c.again || b.count("second") == 0 {
						t.Fatalf("dummy %v: %d seals, %d due, b got %q", dummy, a.seals()-seals, a.c.owed, b.got)
					}
					if s := b.session(); s.Handshakes != 1 || s.Stale+s.Late+s.Bad+s.Lost != 0 {
						t.Fatalf("%+v", s)
					}
				}
				if len(seen[0]) == 0 || !slices.Equal(seen[0], seen[1]) {
					t.Fatalf("with a dummy the mailbox sees %v, without %v", seen[0], seen[1])
				}
			})
		}
	})
}

// a node closes one circuit of a side that talks on every tick, with a full
// window in flight, and lets every reply come late, though before the reply
// timeout. The mailbox has stored all 16 records, so 16 round trips of copies
// would outlast the stale bound of the peer
func TestOneCloseAndSlowRepliesKeepTheSession(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		trips := []time.Duration{9400 * time.Millisecond, 8200 * time.Millisecond, 6200 * time.Millisecond}
		if costly(p) {
			trips = trips[:1]
		}
		for _, who := range []side{silentInitiator, silentResponder} {
			for _, trip := range trips {
				t.Run(fmt.Sprintf("%v/%v", who, trip), func(t *testing.T) {
					n := newNet(t, p, nil)
					ini, resp := n.silentPair(t, silentCase{ini: testRate, resp: testRate})
					n.start(t, ini, resp)
					n.run(20)
					to, from := ini, resp
					if who == silentResponder {
						to, from = resp, ini
					}
					to.down = n.steps(trip) - to.up
					to.circ().down = to.down
					bodies := numbered("m", 600)
					for i, body := range bodies {
						if i == 100 {
							if to.c.inflight != DefaultWindow {
								t.Fatalf("%d puts in flight", to.c.inflight)
							}
							to.c.onEnd()
							if got := len(to.c.repeats); got != DefaultWindow-1 {
								t.Fatalf("%d records behind the sticky one", got)
							}
						}
						to.send(t, body)
						n.step()
					}
					n.until("every message", n.steps(20*time.Minute), func() bool { return from.has(bodies) })
					if st := to.c.Stats(); st.Rebuilds != 1 || st.OutboxDropped != 0 {
						t.Fatalf("%+v", st)
					}
					if _, most := from.copies(bodies); most > 2 {
						t.Fatalf("%d copies of a message", most)
					}
					// the put on its way when the circuit closed never arrives
					for _, x := range []*testPeer{ini, resp} {
						if s := x.session(); s.Handshakes != 1 || s.Stale+s.Late+s.Bad != 0 || s.Lost > 1 {
							t.Fatalf("%s: %+v", x.name, s)
						}
					}
				})
			}
		}
	})
}

// a node closes the circuit of an unconfirmed responder again and again before
// its ask reaches the mailbox, and does so under the second ask as well. The
// same bytes go out on each circuit, and the epoch costs the two asks and no
// other seal until the keepalive
func TestClosedCircuitsAddNoAsks(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		ini, resp := n.silentPair(t, silentCase{ini: testRate, resp: testRate})
		n.loseFetch(resp, anyRecord)
		n.hide(resp, func(rec []byte) bool { return rec[0] == 0x03 })
		pair(t, ini, resp)
		for ask := uint64(1); ask <= maxAsks; ask++ {
			n.until("an ask", 100, func() bool { return resp.c.sticky != nil && resp.c.sticky.ask })
			rec := resp.c.sticky.rec
			for i := range 5 {
				f := resp.circ()
				for _, fl := range f.flights {
					if !fl.reached {
						fl.at = 1 << 30
					}
				}
				f.up = 1 << 30
				n.run(3)
				for _, put := range f.puts()[len(f.sent)-3:] {
					if !bytes.Equal(put, rec) {
						t.Fatalf("ask %d, circuit %d: another record", ask, i+1)
					}
				}
				resp.c.onEnd()
				n.until("rebuilt", 20, func() bool { return resp.circ() != nil })
				if s := resp.seals(); s != ask || resp.c.sticky == nil || !resp.c.sticky.ask || !bytes.Equal(resp.c.sticky.rec, rec) {
					t.Fatalf("ask %d, circuit %d: %d seals, sticky %+v", ask, i+1, s, resp.c.sticky)
				}
			}
			n.until("the ask stored", 20, func() bool { return resp.c.Stats().Asks == ask })
		}
		n.until("the keepalive due", 200, func() bool { return n.clock.Now().Sub(resp.c.lastSealed) >= DefaultKeepalive-testRate })
		if s := resp.seals(); s != maxAsks || resp.c.Stats().Asks != maxAsks || resp.state() != e2e.StateEstablished {
			t.Fatalf("%d seals, %+v", s, resp.c.Stats())
		}
	})
}

// a new epoch makes the records to put again worthless with the others: their
// bodies go back to their places in the outbox
func TestANewEpochGivesTheRepeatsBack(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 2, 2, coverPuts(false))
		b := n.join("b", pr, 2, 2, coverPuts(false))
		n.start(t, a, b)
		n.run(10)
		on := n.spoilPuts(a)
		*on = true
		a.send(t, "r0", "r1", "r2")
		n.run(7)
		a.send(t, "r3")
		if got := a.repeated(); !slices.Equal(got, []string{"r0", "r1", "r2"}) {
			t.Fatalf("%q to put again", got)
		}
		for range a.c.opts.StaleFetches {
			a.c.session.Fetched()
		}
		epoch := a.c.epoch
		a.c.onTick()
		if a.c.epoch == epoch || len(a.c.repeats) != 0 || !a.c.session.Offers(nil) || !slices.Equal(a.outbox(), numbered("r", 4)) {
			t.Fatalf("epoch %d after %d, %d to put again, outbox %q", a.c.epoch, epoch, len(a.c.repeats), a.outbox())
		}
	})
}
