package conversation

import (
	"encoding/binary"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/mailbox"
)

func drain(d int) func(*Config) { return func(c *Config) { c.DrainEvery = d } }

// what the mailbox sees of one request: the side, the tick, the tag, whether
// it puts, the kind of the record, the number in the header of a data record,
// and the status of the reply; the rest is ciphertext or an ephemeral key
type seen struct {
	side   string
	tick   int
	tag    uint16
	put    bool
	kind   byte
	number [4]byte
	status byte
}

// logs every request of a and b at the mailbox and keeps the depth of b's
// queue as the mailbox sees it: stored puts of a less records b took
func watch(n *testNet, a, b *testPeer) (*[]seen, *int) {
	var log []seen
	depth := 0
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			if len(payload) != mailbox.RequestSize {
				n.t.Errorf("a request of %d bytes", len(payload))
			}
			req, err := mailbox.ParseRequest(payload)
			reply := next(circuit, payload)
			rep, rerr := mailbox.ParseReply(reply)
			if err != nil || rerr != nil {
				return reply
			}
			side := ""
			switch {
			case a.circ() != nil && circuit == a.circ().id:
				side = "a"
				if rep.Status&mailbox.PutMask == mailbox.PutStored {
					depth++
				}
			case b.circ() != nil && circuit == b.circ().id:
				side = "b"
				if rep.Status&mailbox.StatusRecord != 0 {
					depth--
				}
			}
			s := seen{side: side, tick: n.tick, tag: req.Tag, put: req.Puts(), status: rep.Status}
			if s.put {
				s.kind = req.Record[0]
				if s.kind == 0x03 {
					copy(s.number[:], req.Record[1:5])
				}
			}
			log = append(log, s)
			return reply
		}
	})
	return &log, &depth
}

// a pauses of five ticks at a known tick: b's queue holds four records when b
// is back and loses one on each of a's slots without a put, so it is empty
// 13 ticks later; with the schedule off it keeps five for good. A sends tag
// s-1 on step s, and the request reaching on step s carries no put when
// s = 1 mod 4: steps 21, 25, 29, 33, 37 and 41. The queue never fills, so no
// slot passes over a copy and every slot spends
func TestABacklogDrainsOnTheSlotsWithoutAPut(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, c := range []struct {
			every int
			want  []int
		}{
			{4, []int{0, 0, 1, 2, 2, 3, 4, 4, 3, 3, 3, 3, 2, 2, 2, 2, 1, 1, 1, 1, 0, 0, 0, 0, 0}},
			{0, []int{0, 0, 1, 2, 3, 4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5}},
		} {
			t.Run(fmt.Sprintf("every %d", c.every), func(t *testing.T) {
				n := newNet(t, p, nil)
				pi, pr := parties(t, p)
				a := n.join("a", pi, 1, 1, drain(c.every))
				b := n.join("b", pr, 1, 1, drain(c.every))
				_, depth := watch(n, a, b)
				start := n.start(t, a, b)
				n.run(20 - start)
				slots, spent := a.c.Stats().DrainSlots, a.session().Spent
				var got []int
				for i := range len(c.want) {
					b.paused = i >= 2 && i < 7
					n.step()
					got = append(got, *depth)
				}
				if !slices.Equal(got, c.want) {
					t.Fatalf("depth of b's queue on steps 21 to %d: %v, want %v", n.tick, got, c.want)
				}
				// once drained, a message waits 3 ticks, or 4 when a's tick is a
				// slot without a put; with the schedule off it waits behind the
				// five for good
				for k := range 4 {
					body := fmt.Sprintf("m%d", k)
					slot := c.every > 0 && int(a.c.tag)%c.every == c.every-1
					a.send(t, body)
					took := n.until(body, 20, func() bool { return b.count(body) == 1 })
					want := 3
					if slot {
						want = 4
					}
					if c.every == 0 {
						want = 8
					}
					if took != want {
						t.Fatalf("%s took %d ticks, want %d", body, took, want)
					}
				}
				// past the handshake every slot spends, and b loses what a spent
				// once it opens a record of a past the last slot
				n.until("b past a's last slot", 4, func() bool { return b.session().Lost == a.session().Spent })
				if st := a.c.Stats(); st.DrainSlots-slots != st.Session.Spent-spent {
					t.Fatalf("a %+v: %d slots and %d numbers spent since step 20", st, st.DrainSlots-slots, st.Session.Spent-spent)
				}
			})
		}
	})
}

// the mailbox's view of a talking and of a quiet pair: through a pause, its
// drain and a circuit of the responder that ends with a reply that carried
// the confirming record, or through a pause long enough to fill b's queue
func mailboxView(t *testing.T, p jcrypto.CryptoProvider, talk, stall bool) []seen {
	n := newNet(t, p, nil)
	pi, pr := parties(t, p)
	a := n.join("a", pi, 1, 1, drain(4))
	b := n.join("b", pr, 1, 1, drain(4))
	log, _ := watch(n, a, b)
	cut, end := false, false
	if !stall {
		n.wrap(func(next deliverFunc) deliverFunc {
			return func(circuit uint64, payload []byte) []byte {
				reply := next(circuit, payload)
				if f := b.circ(); !cut && f != nil && circuit == f.id {
					if rep, err := mailbox.ParseReply(reply); err == nil && rep.Status&mailbox.StatusRecord != 0 && rep.Record[0] == 0x03 {
						cut, end = true, true
					}
				}
				return reply
			}
		})
		n.before = append(n.before, func() {
			if end {
				end = false
				b.circ().closed = true
				b.c.onEnd()
			}
		})
	}
	pair(t, a, b)
	pause := 5
	if stall {
		pause = 40
	}
	for i := range 120 {
		if talk && i%7 == 3 {
			a.send(t, fmt.Sprintf("a%d", i))
			b.send(t, fmt.Sprintf("b%d", i))
		}
		b.paused = i >= 60 && i < 60+pause
		n.step()
	}
	if talk && (len(a.got) == 0 || len(b.got) == 0) {
		t.Fatalf("a got %d, b got %d", len(a.got), len(b.got))
	}
	if !confirmed(a, b) {
		t.Fatalf("not confirmed: a %+v, b %+v", a.c.Stats(), b.c.Stats())
	}
	if !stall && (!cut || b.c.Stats().Rebuilds != 1 || b.c.Stats().Unanswered == 0) {
		t.Fatalf("cut %v, b %+v", cut, b.c.Stats())
	}
	if st := a.c.Stats(); stall && (st.PutRefused == 0 || a.session().Spent == 0) {
		t.Fatalf("a %+v: no refusal or no spent number", st)
	}
	return *log
}

func sameView(t *testing.T, quiet, talk []seen) {
	t.Helper()
	if slices.Equal(quiet, talk) {
		return
	}
	for i := range min(len(quiet), len(talk)) {
		if quiet[i] != talk[i] {
			t.Fatalf("request %d: without messages %+v, with them %+v", i, quiet[i], talk[i])
		}
	}
	t.Fatalf("%d requests without messages, %d with them", len(quiet), len(talk))
}

// the mailbox's view of every request is the same whether the sides send
// messages or not, the record numbers in the headers included; with the
// schedule a request puts exactly when its tag is not 3 modulo 4
func TestTheMailboxSeesTheSameWithAndWithoutMessages(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		quiet, talk := mailboxView(t, p, false, false), mailboxView(t, p, true, false)
		sameView(t, quiet, talk)
		// from the first data record of a side on, its requests put exactly
		// off the slots of the schedule
		putting := map[string]bool{}
		slots := 0
		for _, s := range talk {
			putting[s.side] = putting[s.side] || s.kind == 0x03
			if s.side != "" && putting[s.side] && s.put != (s.tag%4 != 3) {
				t.Fatalf("%+v: a put does not follow the tag", s)
			}
			if !s.put {
				slots++
			}
		}
		if slots == 0 {
			t.Fatal("no request without a put")
		}
	})
}

// the same with b away for 40 ticks: its queue fills, a's puts are refused
// and a puts its probe as copies, and the view is the same with messages
func TestTheMailboxSeesTheSameInStallMode(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		sameView(t, mailboxView(t, p, false, true), mailboxView(t, p, true, true))
	})
}

// counts the provider calls the seal of a record makes
type sealCounter struct {
	jcrypto.CryptoProvider
	on                   atomic.Bool
	aead, derive, hashes atomic.Int64
}

func (p *sealCounter) NewAEAD(key *secmem.Buffer) (jcrypto.AEAD, error) {
	if p.on.Load() {
		p.aead.Add(1)
	}
	return p.CryptoProvider.NewAEAD(key)
}

func (p *sealCounter) DeriveKey(secret *secmem.Buffer, purpose string, ctx jcrypto.Context, size int) (*secmem.Buffer, error) {
	if p.on.Load() {
		p.derive.Add(1)
	}
	return p.CryptoProvider.DeriveKey(secret, purpose, ctx, size)
}

func (p *sealCounter) Hash(data ...[]byte) []byte {
	if p.on.Load() {
		p.hashes.Add(1)
	}
	return p.CryptoProvider.Hash(data...)
}

func (p *sealCounter) calls() [3]int64 {
	return [3]int64{p.aead.Swap(0), p.derive.Swap(0), p.hashes.Swap(0)}
}

// an observer of a's entry sees the work of a tick: a slot does the work of
// the tick it replaces. A tick that seals a new record, on a slot or not,
// calls NewAEAD once, DeriveKey twice and Hash once, and so does a slot too
// soon after the last spent number, which throws its record away; a copy, a
// full window and a slot on such a tick call nothing. A round trip of 23 ticks fills a's
// window, and since 23 is not a multiple of 4 the put a reply frees falls on
// a slot now and then; a pause of b fills its queue, so every class comes up
func TestASlotSealsAsTheTickWouldHave(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		counter := &sealCounter{CryptoProvider: p}
		n := newNet(t, counter, nil)
		pi, pr := parties(t, counter)
		a := n.join("a", pi, 12, 11, drain(4))
		b := n.join("b", pr, 1, 1, drain(4))
		n.start(t, a, b)
		n.run(10)
		classes := map[string]int{}
		a.around = func(tick func()) {
			slot := int(a.c.tag)%4 == 3
			before, full := a.session(), a.c.Stats().WindowFull
			counter.calls()
			counter.on.Store(true)
			tick()
			counter.on.Store(false)
			got := counter.calls()
			after := a.session()
			sealed := after.Sent + after.DummiesSent + after.Spent - before.Sent - before.DummiesSent - before.Spent
			class := ""
			switch {
			case sealed == 0 && slot && got != [3]int64{}:
				class = "slot that throws away"
			case sealed == 1 && slot:
				class = "slot that spends"
			case sealed == 1:
				class = "new record"
			case slot:
				class = "slot that does not spend"
			case a.c.Stats().WindowFull > full:
				class = "full window"
			default:
				class = "copy"
			}
			classes[class]++
			want := [3]int64{}
			if sealed == 1 || class == "slot that throws away" {
				want = [3]int64{1, 2, 1}
			}
			if sealed > 1 || got != want {
				t.Fatalf("tick %d, %s: NewAEAD, DeriveKey, Hash %v, want %v", n.tick, class, got, want)
			}
		}
		n.run(60)
		b.paused = true
		n.run(80)
		b.paused = false
		n.run(80)
		for _, class := range []string{"slot that spends", "slot that throws away", "new record", "slot that does not spend", "full window", "copy"} {
			if classes[class] == 0 {
				t.Fatalf("no tick of class %q: %v", class, classes)
			}
		}
	})
}

// every slot of a quiet circuit spends one number and the peer counts it as
// lost: 25 slots in 100 tags, 25 numbers spent, and in all as many numbers
// lost at b as a spent
func TestSpentNumbersAreLost(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 1, 1, drain(4))
		b := n.join("b", pr, 1, 1, drain(4))
		n.start(t, a, b)
		n.until("a tag at 0 modulo 4", 4, func() bool { return a.c.tag%4 == 0 })
		first, spent := len(a.circ().sent), a.session().Spent
		n.run(100)
		slots := 0
		for _, r := range a.circ().sent[first:] {
			if !r.Puts() {
				slots++
				if r.Tag%4 != 3 {
					t.Fatalf("tag %d without a put", r.Tag)
				}
			}
		}
		// a seals its record past the last slot on the next step, the record
		// reaches the mailbox on the one after, and b opens it on the third
		n.run(3)
		sa, sb := a.session(), b.session()
		if slots != 25 || sa.Spent-spent != 25 || sa.Spent != sb.Lost || sb.Window+sb.Bad != 0 {
			t.Fatalf("%d slots, %d numbers spent of %d, b's session %+v", slots, sa.Spent-spent, sa.Spent, sb)
		}
	})
}

// b away for 300 ticks: its queue fills and a puts its probe as copies, and
// a copy spends nothing, so the gap at b stays far inside the ratchet window.
// A spend on every slot would have put about 75 numbers between the probe and
// the next record, past the window of 64. Hand count: a spends only until it
// learns of the first refusal, at most 17 puts and a round trip of 2 ticks,
// 25 requests and so 7 slots; in all the gap stays within 32 + 32/3 + 1 = 43
func TestAnAbsentPeerDoesNotWidenTheGap(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 1, 1, drain(4))
		b := n.join("b", pr, 1, 1, drain(4))
		n.start(t, a, b)
		n.run(10)
		spent := a.session().Spent
		b.paused = true
		n.run(300)
		if st := a.c.Stats(); st.PutRefused == 0 || !a.c.stall {
			t.Fatalf("a %+v not in stall mode", st)
		}
		during := a.session().Spent - spent
		b.paused = false
		a.send(t, "after")
		n.until("a message after the pause", 60, func() bool { return b.count("after") == 1 })
		sb := b.session()
		if sb.Window != 0 || sb.Lost > 43 || during > 7 {
			t.Fatalf("b's session %+v, a spent %d numbers while b was away", sb, during)
		}
	})
}

// a round trip that fills a's window: a put goes only when a reply frees a
// place, so slots can come with fewer than D - 1 new records between them,
// and there a slot throws its record away and spends nothing. The mailbox
// drops records after 20 s and b is away for 130 ticks, 26 s: b loses the 16
// records its queue held and the 16 in flight that were refused, 32 in all,
// and k spent numbers among them take (k - 1)(D - 1) of the 32, so the widest
// gap is 32 + 32/(D - 1) + 1: 43, 37 and 35 for D of 4, 8 and 16, and 32 with
// the schedule off. The round trip grows a tick at a time, which spreads the
// puts in flight, and the round trip and the tick b goes away on are chosen to
// reach the bound; at 63 ticks the window is full most of the time
func TestALongRoundTripDoesNotWidenTheGap(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, c := range []struct{ every, trip, settle, want int }{{0, 23, 200, 32}, {4, 23, 200, 43}, {8, 31, 204, 37}, {16, 31, 200, 35}} {
			t.Run(fmt.Sprintf("every %d", c.every), func(t *testing.T) {
				widest := 0
				for _, trip := range []int{c.trip, 63} {
					n := newNet(t, p, func(l *mailbox.Limits) { l.TTL = 20 * time.Second })
					pi, pr := parties(t, p)
					slow := func(cfg *Config) { cfg.DrainEvery, cfg.ReplyTimeout = c.every, 40*time.Second }
					a := n.join("a", pi, 1, 1, slow)
					b := n.join("b", pr, 1, 1, slow)
					expected, gap := uint32(0), uint32(0)
					n.wrap(func(next deliverFunc) deliverFunc {
						return func(circuit uint64, payload []byte) []byte {
							reply := next(circuit, payload)
							rep, err := mailbox.ParseReply(reply)
							if err != nil || circuit != b.circ().id || rep.Status&mailbox.StatusRecord == 0 || rep.Record[0] != 0x03 {
								return reply
							}
							if k := binary.BigEndian.Uint32(rep.Record[1:5]); k >= expected {
								gap, expected = max(gap, k-expected), k+1
							}
							return reply
						}
					})
					n.start(t, a, b)
					for down := 1; down < trip; down++ {
						a.circ().down = down
						n.run(2)
					}
					n.run(c.settle)
					b.paused = true
					n.run(130)
					b.paused = false
					n.run(300)
					if st := b.session(); st.Window+st.Bad != 0 || st.Handshakes != 1 {
						t.Fatalf("a round trip of %d ticks: b's session %+v", trip, st)
					}
					if a.c.Stats().WindowFull == 0 {
						t.Fatalf("a round trip of %d ticks does not fill the window", trip)
					}
					widest = max(widest, int(gap))
				}
				if widest != c.want {
					t.Fatalf("widest gap %d, want %d", widest, c.want)
				}
			})
		}
	})
}

// kk1 offered on a slot waits out the slot and goes on the next request,
// and nothing is spent before the session
func TestAHandshakeRecordWaitsOutASlot(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 1, 1, drain(4))
		b := n.join("b", pr, 1, 1, drain(4))
		n.until("a slot next", 4, func() bool { return a.c.tag%4 == 3 })
		pair(t, a, b)
		n.step()
		n.step()
		sent := a.circ().sent
		slot, next := sent[len(sent)-2], sent[len(sent)-1]
		if slot.Tag%4 != 3 || slot.Puts() || !next.Puts() || next.Record[0] != 0x01 {
			t.Fatalf("tag %d puts %v, then tag %d puts kind %#x", slot.Tag, slot.Puts(), next.Tag, next.Record[0])
		}
		if st := a.c.Stats(); st.DrainSlots != 1 || st.Session.Spent != 0 {
			t.Fatalf("a %+v", st)
		}
		n.until("the session confirmed", 60, func() bool { return confirmed(a, b) })
	})
}

// the quiet test of the window with the schedule on: three puts in four
// requests, and each side takes one record per put
func TestPutOffTheSlotsUnderThreeTickLatency(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		a := n.join("a", pi, 1, 2, drain(4))
		b := n.join("b", pr, 1, 2, drain(4))
		n.start(t, a, b)
		n.run(10)
		var puts int
		n.wrap(func(next deliverFunc) deliverFunc {
			return func(circuit uint64, payload []byte) []byte {
				if req, err := mailbox.ParseRequest(payload); err == nil && req.Puts() {
					puts++
				}
				return next(circuit, payload)
			}
		})
		hitsA, hitsB := a.c.Stats().Hits, b.c.Stats().Hits
		const ticks = 100
		n.run(ticks)
		for _, pr := range []*testPeer{a, b} {
			if st := pr.c.Stats(); st.WindowFull != 0 || st.PutRefused != 0 {
				t.Fatalf("%s: %+v", pr.name, st)
			}
		}
		if puts != 2*75 {
			t.Fatalf("the mailbox saw %d puts in %d ticks", puts, ticks)
		}
		if got := a.c.Stats().Hits - hitsA; got != 75 {
			t.Fatalf("a took %d records in %d ticks", got, ticks)
		}
		if got := b.c.Stats().Hits - hitsB; got != 75 {
			t.Fatalf("b took %d records in %d ticks", got, ticks)
		}
		if recs := n.store.Stats().Records; recs > 2 {
			t.Fatalf("%d records wait in the mailbox", recs)
		}
	})
}
