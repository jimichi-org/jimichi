package conversation

import (
	"encoding/binary"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
)

type putAt struct {
	tick int
	tag  uint16
	kind byte
}

// the puts of pr on the tick the mailbox takes them, from whichever circuit
// pr has
func (n *testNet) logPuts(pr *testPeer) *[]putAt {
	var log []putAt
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			if req, err := mailbox.ParseRequest(payload); err == nil && req.Puts() && pr.circ() != nil && circuit == pr.circ().id {
				log = append(log, putAt{tick: n.tick, tag: req.Tag, kind: req.Record[0]})
			}
			return next(circuit, payload)
		}
	})
	return &log
}

// ends the circuit of pr at the start of the step after the mailbox handed it
// a record of kind 03 that lost(rec) picks, at most once; the tick it was
// handed out on is in the result
func (n *testNet) loseFetch(pr *testPeer, lost func(rec []byte) bool) *int {
	handedAt, end := 0, false
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			reply := next(circuit, payload)
			if f := pr.circ(); f == nil || circuit != f.id || handedAt > 0 {
				return reply
			}
			if rep, err := mailbox.ParseReply(reply); err == nil && rep.Status&mailbox.StatusRecord != 0 && rep.Record[0] == 0x03 && lost(rep.Record[:]) {
				handedAt, end = n.tick, true
			}
			return reply
		}
	})
	n.before = append(n.before, func() {
		if end {
			end = false
			pr.circ().closed = true
			pr.c.onEnd()
		}
	})
	return &handedAt
}

func anyRecord([]byte) bool { return true }

// the confirming record lost on fetch with the responder's circuit: the
// responder asks on its new circuit and the initiator answers, so ping comes
// long before the keepalive. Hand trace: the confirming record is handed out
// on step 6 and the circuit ends on 7; the rebuild waits 5 ticks, step 12.
// Step 13 puts the ask on tag 0, 14 its copy on tag 1; on 15 the initiator
// takes the ask and puts its answer, the first of the epoch, and the
// responder has 01 for the ask; 16 the answer is stored and the responder
// fetches it; 17 the responder is confirmed and puts ping on tag 4, which
// the initiator has on 19
func TestALostConfirmingRecordIsAskedFor(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		ini := n.join("initiator", pi, 1, 0, coverPuts(false))
		resp := n.join("responder", pr, 1, 1, coverPuts(false))
		handedAt := n.loseFetch(resp, anyRecord)
		puts := n.logPuts(resp)
		pair(t, ini, resp)
		resp.send(t, "ping")
		n.until("ping at the initiator", 60, func() bool { return ini.count("ping") == 1 })
		if *handedAt != 6 || resp.c.Stats().Rebuilds != 1 || resp.dials[0] != 12 || n.tick != 19 {
			t.Fatalf("handed out on %d, rebuilt on %v, ping on %d", *handedAt, resp.dials, n.tick)
		}
		var after []putAt
		for _, x := range *puts {
			if x.tick > 12 {
				after = append(after, x)
			}
		}
		// the mailbox takes each put a tick after it was sent
		want := []putAt{{14, 0, 0x03}, {15, 1, 0x03}, {18, 4, 0x03}}
		if len(after) != len(want) || after[0] != want[0] || after[1] != want[1] || after[2] != want[2] {
			t.Fatalf("the responder's puts on its new circuit %v, want %v", after, want)
		}
		sti, str, si, sr := ini.c.Stats(), resp.c.Stats(), ini.session(), resp.session()
		if str.Asks != 1 || si.AsksReceived != 1 || sti.Answers != 1 || sti.Asks+str.Answers+sr.AsksReceived != 0 {
			t.Fatalf("initiator %+v, responder %+v", sti, str)
		}
		if si.DummiesSent != 2 || si.Sent != 0 || sr.Lost != 1 || sr.Bad != 0 || resp.state() != e2e.StateConfirmed {
			t.Fatalf("initiator's session %+v, responder's %+v", si, sr)
		}
	})
}

// takes out of the replies to pr every record that lost(rec) picks: the
// mailbox handed it out and removed it, and pr never sees it
func (n *testNet) hide(pr *testPeer, lost func(rec []byte) bool) *int {
	hidden := 0
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			reply := next(circuit, payload)
			rep, err := mailbox.ParseReply(reply)
			if f := pr.circ(); err != nil || f == nil || circuit != f.id || rep.Status&mailbox.StatusRecord == 0 || !lost(rep.Record[:]) {
				return reply
			}
			hidden++
			rep.Status &^= mailbox.StatusRecord
			rep.Record = [mailbox.RecordSize]byte{}
			return rep.Bytes()
		}
	})
	return &hidden
}

func number(rec []byte) uint32 { return binary.BigEndian.Uint32(rec[1:5]) }

// the ask lost on fetch as well: the mailbox hands the initiator both copies
// of the responder's first record and the initiator sees neither. The
// responder asks once more a reply timeout after the mailbox stored the first
// ask, and ping still comes long before the keepalive. Hand trace: the
// confirming record is handed out on step 6, the responder's circuit ends on
// 7 and is rebuilt on 12; the ask, record 0, goes on 13 and its copy on 14,
// the initiator fetches both on 14 and 15 and sees neither, and the
// responder has 01 on 15. Fifty ticks on, on 65, the responder seals its
// second ask, record 1, which the mailbox stores on 66 and whose 01 the
// responder has on 67; the initiator fetches it on 67 and puts its answer,
// the responder has the answer on 69, is confirmed and puts ping, and the
// initiator has ping on 71
func TestALostAskIsAskedAgain(t *testing.T) {
	keepalive := int(DefaultKeepalive / testRate)
	timeout := int(DefaultReplyTimeout / testRate)
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		ini := n.join("initiator", pi, 1, 0, coverPuts(false))
		resp := n.join("responder", pr, 1, 1, coverPuts(false))
		lostAt := n.loseFetch(resp, anyRecord)
		hidden := n.hide(ini, func(rec []byte) bool { return rec[0] == 0x03 && number(rec) == 0 })
		pair(t, ini, resp)
		resp.send(t, "ping")
		stored := map[uint64]int{}
		n.until("ping at the initiator", keepalive, func() bool {
			if a := resp.c.Stats().Asks; stored[a] == 0 {
				stored[a] = n.tick
			}
			return ini.count("ping") == 1
		})
		if *lostAt != 6 || *hidden != 2 || stored[1] != 15 || stored[2] != 67 || n.tick != 71 {
			t.Fatalf("lost on %d, %d records hidden, asks stored on %v, ping on %d", *lostAt, *hidden, stored, n.tick)
		}
		if stored[2]-stored[1] < timeout || n.tick-*lostAt >= keepalive {
			t.Fatalf("asks stored on %v, ping %d ticks after the loss", stored, n.tick-*lostAt)
		}
		sti, str, si := ini.c.Stats(), resp.c.Stats(), ini.session()
		if str.Asks != 2 || si.AsksReceived != 1 || sti.Answers != 1 || resp.state() != e2e.StateConfirmed {
			t.Fatalf("initiator %+v, responder %+v", sti, str)
		}
	})
}

// a mailbox that spoils every reply to the responder carrying a data record,
// so the responder is never confirmed, and every second one besides: each
// spoiled reply is a lost fetch, yet in 300 ticks the responder puts two
// asks, the limit of the epoch, a reply timeout apart. Hand trace: the
// confirming record comes in a spoiled reply, the ask goes on the next tick
// and its copy on the one after; of the replies to the two puts one is
// spoiled and the other carries 01, so each ask is put twice. The second ask
// is sealed 50 ticks after that 01, the initiator answers both, and the
// answers come in spoiled replies
func TestAMailboxSpoilingRepliesBuysFewAsks(t *testing.T) {
	timeout := int(DefaultReplyTimeout / testRate)
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		ini := n.join("initiator", pi, 1, 0, coverPuts(false))
		resp := n.join("responder", pr, 1, 1, func(c *Config) {
			c.CoverPuts = false
			// no keepalive within the run, so every record of the responder
			// is an ask
			c.Keepalive = 85 * time.Second
		})
		spoiled, odd := 0, false
		n.wrap(func(next deliverFunc) deliverFunc {
			return func(circuit uint64, payload []byte) []byte {
				reply := next(circuit, payload)
				rep, err := mailbox.ParseReply(reply)
				if f := resp.circ(); err != nil || f == nil || circuit != f.id || resp.state() != e2e.StateEstablished {
					return reply
				}
				odd = !odd
				if odd || rep.Status&mailbox.StatusRecord != 0 && rep.Record[0] == 0x03 {
					spoiled++
					reply[0] = 0
				}
				return reply
			}
		})
		type first struct{ tick, copies int }
		asks := map[uint32]*first{}
		var order []uint32
		n.wrap(func(next deliverFunc) deliverFunc {
			return func(circuit uint64, payload []byte) []byte {
				if req, err := mailbox.ParseRequest(payload); err == nil && dataRecord(req) && resp.circ() != nil && circuit == resp.circ().id {
					k := number(req.Record[:])
					if asks[k] == nil {
						asks[k] = &first{tick: n.tick}
						order = append(order, k)
					}
					asks[k].copies++
				}
				return next(circuit, payload)
			}
		})
		pair(t, ini, resp)
		n.run(300)
		if len(order) != 2 || asks[order[1]].tick-asks[order[0]].tick < timeout {
			t.Fatalf("records %v of the responder", order)
		}
		for _, k := range order {
			if asks[k].copies != 2 {
				t.Fatalf("record %d put %d times", k, asks[k].copies)
			}
		}
		sti, str := ini.c.Stats(), resp.c.Stats()
		if str.Asks != 2 || sti.Answers != 2 || str.BadReplies < 100 || resp.state() != e2e.StateEstablished {
			t.Fatalf("%d replies spoiled, initiator %+v, responder %+v", spoiled, sti, str)
		}
	})
}

// a responder that asks with every record: it puts one on every tick, and a
// mailbox that drops the initiator's records and answers 01 keeps it
// unconfirmed. The initiator without cover puts takes every ask, yet answers
// twice in the epoch, a reply timeout apart, and seals nothing else but its
// confirming record and the keepalive
func TestTheInitiatorAnswersRarely(t *testing.T) {
	timeout := int(DefaultReplyTimeout / testRate)
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		ini := n.join("initiator", pi, 1, 1, coverPuts(false))
		resp := n.join("responder", pr, 1, 1, nil)
		dropped := 0
		n.wrap(func(next deliverFunc) deliverFunc {
			return func(circuit uint64, payload []byte) []byte {
				req, err := mailbox.ParseRequest(payload)
				if f := ini.circ(); err != nil || f == nil || circuit != f.id || !dataRecord(req) {
					return next(circuit, payload)
				}
				dropped++
				req.Put, req.Record = [mailbox.IDSize]byte{}, [mailbox.RecordSize]byte{}
				reply := next(circuit, req.Bytes())
				reply[3] |= mailbox.PutStored
				return reply
			}
		})
		pair(t, ini, resp)
		var answers []int
		for range 300 {
			n.step()
			if a := ini.c.Stats().Answers; int(a) > len(answers) {
				answers = append(answers, n.tick)
			}
		}
		si := ini.session()
		if len(answers) != 2 || answers[1]-answers[0] < timeout {
			t.Fatalf("answers on %v", answers)
		}
		if si.AsksReceived < 250 || si.AsksReceived != si.DummiesReceived || si.Received != 0 || resp.state() != e2e.StateEstablished {
			t.Fatalf("initiator's session %+v, the responder in %v", si, resp.state())
		}
		// the confirming record, the two answers and the keepalive 150 ticks
		// after the second answer
		if si.DummiesSent != 4 || si.Sent != 0 || dropped < 4 {
			t.Fatalf("initiator's session %+v, %d puts dropped", si, dropped)
		}
	})
}

// an initiator without cover puts and a responder with them, nothing lost:
// the responder's dummies ask until the confirming record opens, and those on
// their way when the initiator sealed it open after. The first record without
// the ask withdraws them, so the initiator answers none
func TestAsksInFlightBuyNoAnswer(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		for _, way := range []int{1, 2} {
			n := newNet(t, p, nil)
			pi, pr := parties(t, p)
			ini := n.join("initiator", pi, way, way, coverPuts(false))
			resp := n.join("responder", pr, way, way, nil)
			n.start(t, ini, resp)
			late := ini.session().AsksReceived
			n.run(100)
			sti, si := ini.c.Stats(), ini.session()
			if sti.Answers != 0 || si.AsksReceived <= late || si.DummiesSent != 1 {
				t.Fatalf("%d ticks each way: %d asks before the confirmation, initiator %+v", way, late, sti)
			}
		}
	})
}

// the circuit stays open and brings nothing more past the replies due by tick
func (f *fakeCircuit) silence(tick int) {
	const never = 1 << 30
	f.down = never
	for _, fl := range f.flights {
		if fl.back > tick {
			fl.back = never
		}
	}
}

// spoils the first reply to pr that lost picks, and the tick the mailbox gave
// it on is in the result
func (n *testNet) spoilReply(pr *testPeer, lost func(rep mailbox.Reply) bool) *int {
	spoiledAt := 0
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			reply := next(circuit, payload)
			rep, err := mailbox.ParseReply(reply)
			if f := pr.circ(); spoiledAt == 0 && err == nil && f != nil && circuit == f.id && lost(rep) {
				spoiledAt = n.tick
				reply[0] = 0
			}
			return reply
		}
	})
	return &spoiledAt
}

// the confirming record in a reply the mailbox spoiled: the loss is noticed at
// once, and the answer waits out the 2 s after the initiator's last record.
// Hand trace: the initiator seals the confirming record on step 5, it is
// handed out on 6 and the responder drops the reply on 7 and puts its ask,
// which is stored on 8, past the initiator's fetch of that step, and opens on
// 9. The answer goes 10 ticks after step 5, on 15; it is stored and fetched on
// 16, the responder is confirmed on 17 and puts ping, which the initiator has
// on 19, 13 ticks or 2.6 s after the loss
func TestASpoiledConfirmingRecordWaitsForTheAnswer(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		ini := n.join("initiator", pi, 1, 0, coverPuts(false))
		resp := n.join("responder", pr, 1, 1, coverPuts(false))
		spoiledAt := n.spoilReply(resp, func(rep mailbox.Reply) bool {
			return rep.Status&mailbox.StatusRecord != 0 && rep.Record[0] == 0x03
		})
		pair(t, ini, resp)
		resp.send(t, "ping")
		n.until("the ask at the initiator", 20, func() bool { return ini.session().AsksReceived == 1 })
		opened := n.tick
		n.until("the answer", 20, func() bool { return ini.c.Stats().Answers == 1 })
		answered := n.tick
		n.until("ping at the initiator", 20, func() bool { return ini.count("ping") == 1 })
		if *spoiledAt != 6 || opened != 9 || answered != 15 || n.tick != 19 || resp.c.Stats().Rebuilds != 0 {
			t.Fatalf("spoiled on %d, asked on %d, answered on %d, ping on %d", *spoiledAt, opened, answered, n.tick)
		}
	})
}

// no cover puts on either side and nothing lost: a spoiled reply without a
// record makes the responder ask while the confirming record is on its way.
// The confirmed responder has nothing to put before its keepalive, so no
// record withdraws the ask, and it buys one needless answer. Hand trace: the
// spoiled reply of step 4 held the 01 for kk2, so the responder settles kk2 on
// its copy on 6 and seals the ask there, on the step the initiator seals the
// confirming record. The responder is confirmed on 8; the ask, stored on 7
// past the initiator's fetch, opens on 9 and is answered 10 ticks after step
// 6, on 16
func TestAnAskThatCrossesTheConfirmingRecordIsAnswered(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		ini := n.join("initiator", pi, 1, 1, coverPuts(false))
		resp := n.join("responder", pr, 1, 1, coverPuts(false))
		spoiledAt := n.spoilReply(resp, func(rep mailbox.Reply) bool {
			return resp.state() == e2e.StateEstablished && rep.Status&mailbox.StatusRecord == 0
		})
		n.start(t, ini, resp)
		confirmedAt := n.tick
		n.until("the ask at the initiator", 20, func() bool { return ini.session().AsksReceived == 1 })
		opened := n.tick
		n.until("the needless answer", 20, func() bool { return ini.c.Stats().Answers == 1 })
		if *spoiledAt != 4 || confirmedAt != 8 || opened != 9 || n.tick != 16 {
			t.Fatalf("spoiled on %d, confirmed on %d, asked on %d, answered on %d", *spoiledAt, confirmedAt, opened, n.tick)
		}
		n.run(100)
		if sti, sr := ini.c.Stats(), resp.session(); sti.Answers != 1 || sti.Session.DummiesSent != 2 || sr.Lost != 0 {
			t.Fatalf("initiator %+v, responder's session %+v", sti, sr)
		}
	})
}

// from the reply that carries the confirming record on, the circuit of pr
// stays open and brings nothing more; the tick of that reply is in the result
func (n *testNet) silence(pr *testPeer) *int {
	silentAt := 0
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			reply := next(circuit, payload)
			f := pr.circ()
			if f == nil || circuit != f.id || silentAt > 0 {
				return reply
			}
			if rep, err := mailbox.ParseReply(reply); err == nil && rep.Status&mailbox.StatusRecord != 0 && rep.Record[0] == 0x03 {
				silentAt = n.tick
				f.silence(n.tick)
			}
			return reply
		}
	})
	return &silentAt
}

// a circuit that goes silent is noticed only by the reply timeout. Hand
// trace: the confirming record is handed out on step 6 in the reply to the
// request of step 5, which has waited 50 ticks on 55 and ends the circuit on 56,
// the second tick that finds it late; the rebuild waits 5 ticks, step 61, and
// from the first tick on the new circuit, 62, the trace is the one of
// TestALostConfirmingRecordIsAskedFor from its step 13: ping on 68, 62 ticks or
// 12.4 s after the loss. With the first ask hidden from the initiator the trace
// is the one of TestALostAskIsAskedAgain: ping on 120, 114 ticks or 22.8 s after
// the loss
func TestASilentCircuitAddsTheReplyTimeout(t *testing.T) {
	for _, c := range []struct {
		name  string
		twice bool
		ping  int
		asks  uint64
	}{{"one loss", false, 68, 1}, {"the ask lost too", true, 120, 2}} {
		t.Run(c.name, func(t *testing.T) {
			eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
				n := newNet(t, p, nil)
				pi, pr := parties(t, p)
				ini := n.join("initiator", pi, 1, 0, coverPuts(false))
				resp := n.join("responder", pr, 1, 1, coverPuts(false))
				silentAt := n.silence(resp)
				if c.twice {
					n.hide(ini, func(rec []byte) bool { return rec[0] == 0x03 && number(rec) == 0 })
				}
				pair(t, ini, resp)
				resp.send(t, "ping")
				n.until("ping at the initiator", 150, func() bool { return ini.count("ping") == 1 })
				if *silentAt != 6 || len(resp.dials) != 1 || resp.dials[0] != 61 || n.tick != c.ping {
					t.Fatalf("silent from %d, rebuilt on %v, ping on %d", *silentAt, resp.dials, n.tick)
				}
				if st := resp.c.Stats(); st.Asks != c.asks || ini.c.Stats().Answers != 1 {
					t.Fatalf("initiator %+v, responder %+v", ini.c.Stats(), st)
				}
			})
		})
	}
}

// the limits of asks and answers are per epoch: a mailbox that spoils every
// reply with a data record to the responder uses up both, the initiator goes
// stale 40 s after the second ask and starts a new handshake, and the
// confirming record of the new epoch, spoiled too, is asked for and answered
// again
func TestAnotherEpochAsksAndAnswersAgain(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		ini := n.join("initiator", pi, 1, 1, func(c *Config) {
			c.CoverPuts, c.StaleAfter = false, 40*time.Second
		})
		resp := n.join("responder", pr, 1, 1, func(c *Config) {
			c.CoverPuts = false
			// the asks are its only records within an epoch
			c.Keepalive = 85 * time.Second
		})
		n.wrap(func(next deliverFunc) deliverFunc {
			return func(circuit uint64, payload []byte) []byte {
				reply := next(circuit, payload)
				rep, err := mailbox.ParseReply(reply)
				if f := resp.circ(); err == nil && f != nil && circuit == f.id && rep.Status&mailbox.StatusRecord != 0 && rep.Record[0] == 0x03 {
					reply[0] = 0
				}
				return reply
			}
		})
		pair(t, ini, resp)
		n.run(200)
		if a, b := resp.c.Stats().Asks, ini.c.Stats().Answers; a != 2 || b != 2 || resp.session().Handshakes != 1 {
			t.Fatalf("%d asks and %d answers in %d epochs, want 2 and 2 in one", a, b, resp.session().Handshakes)
		}
		n.until("an ask and an answer of the next epoch", 200, func() bool {
			return resp.c.Stats().Asks == 3 && ini.c.Stats().Answers == 3
		})
		if hs := resp.session().Handshakes; hs != 2 {
			t.Fatalf("%d handshakes", hs)
		}
	})
}
