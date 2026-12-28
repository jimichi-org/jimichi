package conversation

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/mailbox"
)

// a request lost before the mailbox. A node takes counters only in turn, so the
// first request that arrives after a lost one ends the circuit (relay,
// TestALostCellEndsTheCircuitAtTheNextOne). Here the end takes as long to reach the
// client as a reply: no end comes later, and no reply on its way is lost to it. That
// is not the largest delay of a message: an earlier end takes replies with it
// (TestAnEndThatTakesRepliesPutsTheirRecordsFirst). With nothing after the lost ones
// only the reply timeout ends the circuit.
//
// by hand, in ticks of 200 ms, for k requests lost in a row from tick s on and a
// round trip of R = 4 ticks:
//
//	the end    s + k + R   the request of tick s+k arrives out of turn, or
//	           s + 51      at the timeout: 10 s are 50 ticks, and it must be late twice
//	the dial   end + 5     the pause of 1 s; the dial takes no time here
//	put again  end + 6     the first request goes a tick after the dial
//
// so what the lost request carried goes k + 10 ticks late, 57 at the timeout
const lossUp, lossDown = 2, 2

type lostFunc func(i int, req mailbox.Request) bool

func firstOnes(k int) lostFunc { return func(i int, _ mailbox.Request) bool { return i < k } }

func everyNth(n int) lostFunc { return func(i int, _ mailbox.Request) bool { return i%n == n-1 } }

// loses the requests of pr that lost picks, i counting those sent since this call
// over all its circuits, with what the nodes make of a loss. The end reaches pr
// end ticks after the request that arrived out of turn, ahead of the replies of its tick
func (n *testNet) loseRequests(pr *testPeer, lost lostFunc, end int) {
	const never = 1 << 30
	type state struct {
		seen, closeAt int
		gap           bool
	}
	states := map[*fakeCircuit]*state{pr.circ(): {seen: len(pr.circ().sent)}}
	sent, gone := 0, map[*flight]bool{}
	n.after = append(n.after, func() {
		f := pr.circ()
		if f == nil {
			return
		}
		if states[f] == nil {
			states[f] = &state{}
		}
		if st := states[f]; st.seen < len(f.sent) {
			gone[f.flights[len(f.flights)-1]] = lost(sent, f.sent[st.seen])
			st.seen++
			sent++
		}
	})
	n.before = append(n.before, func() {
		f := pr.circ()
		st := states[f]
		if f == nil || st == nil {
			return
		}
		for _, fl := range f.flights {
			switch {
			case fl.reached || fl.at > n.tick:
				continue
			case gone[fl]:
				st.gap = true
			case !st.gap:
				continue
			case st.closeAt == 0:
				st.closeAt = n.tick + end
			}
			fl.reached, fl.back = true, never
		}
		if st.closeAt == n.tick {
			f.closed = true
			pr.c.onEnd()
		}
	})
}

type lossCase struct {
	cover bool
	who   side
}

func eachLoss(t *testing.T, run func(t *testing.T, p jcrypto.CryptoProvider, c lossCase)) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, who := range []side{silentInitiator, silentResponder} {
			for _, cover := range []bool{true, false} {
				t.Run(fmt.Sprintf("%v/%v", who, putting{cover: cover}), func(t *testing.T) {
					run(t, p, lossCase{cover: cover, who: who})
				})
			}
		}
	})
}

// a pair with its session up; to is the side that loses requests
func (c lossCase) pair(t *testing.T, p jcrypto.CryptoProvider) (n *testNet, to, from *testPeer) {
	t.Helper()
	n = newNet(t, p, nil)
	pi, pr := parties(t, p)
	to = n.join("initiator", pi, lossUp, lossDown, coverPuts(c.cover))
	from = n.join("responder", pr, lossUp, lossDown, coverPuts(c.cover))
	n.start(t, to, from)
	n.run(20)
	if c.who == silentResponder {
		to, from = from, to
	}
	return n, to, from
}

type lags struct {
	// of the messages of the side that loses requests, and of its contact's
	own, contact []int
	loser        *testPeer
	// the tick of the first request that may be lost
	from int
}

// how many ticks later than without a loss each message comes. Both sides send
// one on every tick from the first request that may be lost on, and one more
// long after the last of them came. None may come twice or out of order. One
// result for each of the losses
func (c lossCase) lags(t *testing.T, p jcrypto.CryptoProvider, messages int, lost ...lostFunc) []lags {
	t.Helper()
	const later = 150
	run := func(lost lostFunc) lags {
		n, to, from := c.pair(t, p)
		out := lags{loser: to, from: n.tick + 1}
		n.loseRequests(to, lost, lossDown)
		n.after = append(n.after, func() {
			for len(out.own) < len(from.got) {
				out.own = append(out.own, n.tick)
			}
			for len(out.contact) < len(to.got) {
				out.contact = append(out.contact, n.tick)
			}
		})
		m, q := numbered("m", messages+1), numbered("q", messages+1)
		for i := range later {
			if i < messages {
				to.send(t, m[i])
				from.send(t, q[i])
			}
			n.step()
		}
		to.send(t, m[messages])
		from.send(t, q[messages])
		n.run(30)
		if !slices.Equal(from.got, m) || !slices.Equal(to.got, q) {
			t.Fatalf("the messages came as %q and %q", from.got, to.got)
		}
		for _, x := range []*testPeer{to, from} {
			if s := x.session(); s.Handshakes != 1 || s.Stale+s.Window+s.Late+s.Bad != 0 {
				t.Fatalf("%s: %+v", x.name, s)
			}
		}
		return out
	}
	base := run(firstOnes(0))
	out := make([]lags, len(lost))
	for i, l := range lost {
		late := run(l)
		for k := range base.own {
			late.own[k] -= base.own[k]
			late.contact[k] -= base.contact[k]
		}
		out[i] = late
	}
	return out
}

func same(count, lag int) []int { return slices.Repeat([]int{lag}, count) }

// one run of losses and eight messages each way, a tick apart; the ninth is sent
// long after. By hand, with the lag of the first message L = k + 10, or 57:
//
//   - with cover puts all that was in flight is sealed anew, one a tick, so every
//     message is L late. The contact goes on putting while L ticks bring no fetch:
//     the queue keeps L records more, so its messages are L late from then on, the
//     ninth too, but no more than 15: the last place of a queue of 16
//   - without them a close leaves the k + 4 records in flight to go out as copies,
//     each until its 01 a round trip later and not a tick later: 3 ticks more for
//     each one ahead. The timeout has them sealed anew: the first as copies until
//     its 01, then one a tick, 3 more in all. The queue drains, so nothing is left
//     of the lag
//   - a message of the contact waits for the first request of the new circuit. The
//     initiator's requests reach the mailbox before the puts of the same tick here,
//     so the lost one would have brought nothing of them: a tick less without cover
//     puts. With them its queue held a record already
func TestALostRunDelaysTheConversation(t *testing.T) {
	eachLoss(t, func(t *testing.T, p jcrypto.CryptoProvider, c lossCase) {
		cases := []struct {
			lost, lag, end int
			cause          error
			copies         []int
			coverLater     int
		}{
			{lost: 1, lag: 11, end: 5, copies: []int{11, 14, 17, 20, 23, 26, 26, 26}, coverLater: 11},
			{lost: 3, lag: 13, end: 7, copies: []int{13, 16, 19, 22, 25, 28, 31, 34}, coverLater: 13},
			// the last run the timeout does not overtake: 47 + 4 = 51
			{lost: 47, lag: 57, end: 51, copies: []int{57, 60, 63, 66, 69, 72, 75, 78}, coverLater: 15},
			{lost: 48, lag: 57, end: 51, cause: ErrReplyTimeout, copies: []int{57, 60, 60, 60, 60, 60, 60, 60}, coverLater: 15},
			// 51 requests go out until the timeout
			{lost: 51, lag: 57, end: 51, cause: ErrReplyTimeout, copies: []int{57, 60, 60, 60, 60, 60, 60, 60}, coverLater: 15},
		}
		if costly(p) {
			cases = cases[2:4]
		}
		losses := make([]lostFunc, len(cases))
		for i, l := range cases {
			losses[i] = firstOnes(l.lost)
		}
		for i, got := range c.lags(t, p, 8, losses...) {
			l := cases[i]
			t.Run(fmt.Sprint(l.lost), func(t *testing.T) {
				own, contact := append(same(8, l.lag), 0), append(same(8, l.lag), l.coverLater)
				if !c.cover {
					own, contact = append(slices.Clone(l.copies), 0), append(same(8, l.lag), 0)
					if c.who == silentInitiator {
						contact = append(same(8, l.lag-1), 0)
					}
				}
				if !slices.Equal(got.own, own) || !slices.Equal(got.contact, contact) {
					t.Errorf("late by %v and the contact's by %v, want %v and %v", got.own, got.contact, own, contact)
				}
				pr := got.loser
				if want := got.from + l.end + 5; !slices.Equal(pr.dials, []int{want}) {
					t.Errorf("dials on %v, want %d", pr.dials, want)
				}
				if len(pr.events) != 2 || pr.events[0].Cause != l.cause {
					t.Errorf("events %v, want an end by %v and a rebuild", pr.events, l.cause)
				}
				if st := pr.c.Stats(); st.Unanswered != uint64(l.end) {
					t.Errorf("%d requests without a reply, want %d", st.Unanswered, l.end)
				}
			})
		}
	})
}

// the end comes on the tick the node takes the request out of turn, and the replies
// on their way are lost with it. The records ahead of the lost one whose replies
// these were are in the mailbox, but the client cannot know and puts them first.
// By hand, from the tick s of the lost request, with the way up of 2 ticks:
//
//		the end    s + 3   the request of tick s+1 arrives. A reply to the request of
//		                   s-1 was due then or later, with a way down of 3 one to s-2 too
//		put again  s + 9   the first of the records ahead
//
//	  - without cover puts each record ahead takes a round trip: at R = 4 the lost one
//	    goes on s + 13, at R = 5 on s + 19. Those of s+1 and s+2 are copies as well, a
//	    round trip each and sent a tick apart, and the new ones go behind the 01 of the last
//	  - with them all are sealed anew, one a tick: the lost one goes on s + 10 or s + 11,
//	    and the receiver gets the messages ahead twice
//	  - when nothing passes from the reply to s-1 on, the timeout ends the circuit on
//	    s - 1 + 51, and the first request goes on s + 56. The record ahead is sealed anew
//	    and takes a round trip without cover puts, a tick with them, the others a tick each
func TestAnEndThatTakesRepliesPutsTheirRecordsFirst(t *testing.T) {
	const messages = 8
	eachLoss(t, func(t *testing.T, p jcrypto.CryptoProvider, c lossCase) {
		cases := []struct {
			name        string
			down, ahead int
			lost        int
			silent      bool
			copies      []int
			cover       int
		}{
			{name: "a round trip of 4", down: 2, ahead: 1, lost: 1, copies: []int{13, 16, 19, 22, 22, 22, 22}, cover: 10},
			{name: "a round trip of 5", down: 3, ahead: 2, lost: 1, copies: []int{19, 23, 27, 31, 31, 31}, cover: 11},
			{name: "timeout", down: 2, ahead: 1, lost: 50, silent: true, copies: same(7, 60), cover: 57},
		}
		if costly(p) {
			cases = cases[1:]
		}
		for _, x := range cases {
			t.Run(x.name, func(t *testing.T) {
				run := func(lost int) (came map[string]int, twice int) {
					n, to, from := c.pair(t, p)
					to.down, to.circ().down = x.down, x.down
					n.loseRequests(to, func(i int, _ mailbox.Request) bool { return i >= x.ahead && i < x.ahead+lost }, 0)
					came = map[string]int{}
					seen := 0
					n.after = append(n.after, func() {
						for ; seen < len(from.got); seen++ {
							if _, ok := came[from.got[seen]]; ok {
								twice++
								continue
							}
							came[from.got[seen]] = n.tick
						}
					})
					for i, m := range numbered("m", messages) {
						to.send(t, m)
						n.step()
						if i == 0 && lost > 0 && x.silent {
							fl := to.circ().flights
							fl[len(fl)-1].back = 1 << 30
						}
					}
					n.run(150)
					return came, twice
				}
				base, _ := run(0)
				late, twice := run(x.lost)
				var got []int
				for _, m := range numbered("m", messages) {
					if base[m] == 0 || late[m] == 0 {
						t.Fatalf("%s did not come", m)
					}
					got = append(got, late[m]-base[m])
				}
				want, again := slices.Concat(same(x.ahead, 0), x.copies), 0
				if c.cover {
					want = slices.Concat(same(x.ahead, 0), same(messages-x.ahead, x.cover))
				}
				if c.cover || x.silent {
					again = x.ahead
				}
				if !slices.Equal(got, want) || twice != again {
					t.Errorf("late by %v with %d twice, want %v and %d", got, twice, want, again)
				}
			})
		}
	})
}

// every 20th request of one side is lost, twice, 35 messages each way. By hand:
// of 20 requests the lost one and the 4 behind it do not reach the mailbox, and
// 6 ticks bring none, so 15 requests get through in 26 ticks and each loss adds 11.
// With requests counted from 0, number 19 goes on tick 19, the second circuit
// carries 24 to 38 on ticks 30 to 44, the third starts on 56.
//
// Without cover puts messages 19 to 23 go as copies a round trip each: on 30, 34,
// 38 and 42, and the last on 56, since the 01 for the fourth comes on 46, behind
// the second loss. From its 01 on 60 on a new one goes on every tick
func TestEveryNthRequestLostAddsUp(t *testing.T) {
	eachLoss(t, func(t *testing.T, p jcrypto.CryptoProvider, c lossCase) {
		nth := everyNth(20)
		got := c.lags(t, p, 35, func(i int, req mailbox.Request) bool { return i < 40 && nth(i, req) })[0]
		own := slices.Concat(same(19, 0), same(15, 11), same(1, 22), same(1, 0))
		contact := slices.Concat(same(19, 0), same(15, 11), same(1, 22))
		if c.who == silentInitiator {
			// its request 19 would have taken the contact's message 18
			contact = slices.Concat(same(18, 0), same(15, 11), same(2, 22))
		}
		if c.cover {
			// two lags of 11 are more than the 15 places ahead of the last one
			contact = append(contact, 15)
		} else {
			own = slices.Concat(same(19, 0), []int{11, 14, 17, 20, 33}, same(11, 36), same(1, 0))
			contact = append(contact, 0)
		}
		if !slices.Equal(got.own, own) || !slices.Equal(got.contact, contact) {
			t.Errorf("late by\n%v and the contact's by\n%v, want\n%v and\n%v", got.own, got.contact, own, contact)
		}
		if want := []int{got.from + 29, got.from + 55}; !slices.Equal(got.loser.dials, want) {
			t.Errorf("dials on %v, want %v", got.loser.dials, want)
		}
	})
}

// a lost request is not repeated on its circuit: until the end there is one
// request on every tick with the next tag, and no record goes in two of them. A
// missing reply shows only once the window is full: from then on nothing is put.
// Only the next circuit puts anything again: new records, and the same one without
// cover puts after a close
func TestALostRequestIsNotRepeatedOnItsCircuit(t *testing.T) {
	eachLoss(t, func(t *testing.T, p jcrypto.CryptoProvider, c lossCase) {
		losses := []int{1, 51}
		if costly(p) {
			losses = losses[:1]
		}
		for _, lost := range losses {
			t.Run(fmt.Sprint(lost), func(t *testing.T) {
				n, to, _ := c.pair(t, p)
				// without cover puts a request has a put while there are messages, up to
				// the 16 in flight
				to.send(t, numbered("m", 60)...)
				old := to.circ()
				from := len(old.sent)
				n.loseRequests(to, firstOnes(lost), lossDown)
				ticks := n.until("the end", 60, func() bool { return to.c.circ == nil })
				// the tick of the end sends nothing
				if got := len(old.sent) - from; got != ticks-1 {
					t.Fatalf("%d requests in %d ticks", got, ticks-1)
				}
				var records [][]byte
				for i, rec := range old.puts()[from:] {
					if want := uint16(from + i); old.sent[from+i].Tag != want {
						t.Fatalf("tag %d, want %d", old.sent[from+i].Tag, want)
					}
					if (rec != nil) != (i < DefaultWindow) {
						t.Fatalf("request %d after the loss has a put: %v", i, rec != nil)
					}
					if rec == nil {
						continue
					}
					if slices.ContainsFunc(records, func(x []byte) bool { return bytes.Equal(x, rec) }) {
						t.Fatalf("request %d after the loss repeats a record", i)
					}
					records = append(records, rec)
				}

				n.until("the next request", 10, func() bool { return to.circ() != nil && len(to.circ().sent) > 0 })
				first := to.circ().puts()[0]
				again := slices.IndexFunc(records, func(x []byte) bool { return bytes.Equal(x, first) })
				want := -1
				if !c.cover && lost == 1 {
					want = 0
				}
				if again != want {
					t.Fatalf("the new circuit starts with record %d of those lost, want %d", again, want)
				}
			})
		}
	})
}

// a loss while the session is set up: the request with the first kk1, kk2 or
// confirming record, on its own or with all behind it. The record goes again with
// the first request of the next circuit, so the session is up 11 ticks later, 57
// at the timeout, with the one handshake. A hybrid set loses its first part and
// the four behind it, which then go in the same five ticks
func TestALossInTheHandshakeDelaysTheSession(t *testing.T) {
	eachHandshake(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, cover := range []bool{true, false} {
			for _, x := range []struct {
				name string
				who  side
				kind byte
			}{{"kk1", silentInitiator, 0x01}, {"kk2", silentResponder, 0x02}, {"confirming", silentInitiator, 0x03}} {
				for _, l := range []struct{ lost, lag int }{{1, 11}, {51, 57}} {
					if l.lost > 1 && costly(p) {
						continue
					}
					t.Run(fmt.Sprintf("%v/%s/%d", putting{cover: cover}, x.name, l.lost), func(t *testing.T) {
						up := func(lost int) int {
							n := newNet(t, p, nil)
							pi, pr := parties(t, p)
							ini := n.join("initiator", pi, lossUp, lossDown, coverPuts(cover))
							resp := n.join("responder", pr, lossUp, lossDown, coverPuts(cover))
							to, first := ini, -1
							if x.who == silentResponder {
								to = resp
							}
							n.loseRequests(to, func(i int, req mailbox.Request) bool {
								if first < 0 && req.Puts() && req.Record[0] == x.kind {
									first = i
								}
								return first >= 0 && i < first+lost
							}, lossDown)
							ticks := n.start(t, ini, resp)
							if first < 0 || ini.session().Handshakes != 1 || resp.session().Handshakes != 1 {
								t.Fatalf("record at %d, handshakes %d and %d", first, ini.session().Handshakes, resp.session().Handshakes)
							}
							return ticks
						}
						if got := up(l.lost) - up(0); got != l.lag {
							t.Fatalf("the session is up %d ticks later, want %d", got, l.lag)
						}
					})
				}
			}
		}
	})
}
