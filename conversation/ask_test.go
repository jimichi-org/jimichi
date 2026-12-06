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
