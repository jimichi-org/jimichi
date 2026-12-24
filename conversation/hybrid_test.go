package conversation

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
)

// the records of one hybrid message, and where a part has its number
const (
	partCount    = 5
	partNumberAt = 33
)

// what a user of the default bounds waits at most after one lost part: the 60 s
// for kk2 and a new handshake. Over a longer round trip every part goes out in
// copies, so the loss costs less
const lostPartBound = 70 * time.Second

func (n *testNet) hybridPair(t testing.TB, up, down int, change func(*Config)) (ini, resp *testPeer) {
	t.Helper()
	pi, pr := parties(t, n.p)
	return n.join("initiator", pi, up, down, change), n.join("responder", pr, up, down, change)
}

// the step of the k-th request with a put from the given step on: every step
// carries one request, and with a drain period the tag s-1 of step s names the
// slots without a put
func putStep(every, from, k int) int {
	for s := from; ; s++ {
		if every > 0 && (s-1)%every == every-1 {
			continue
		}
		if k--; k == 0 {
			return s
		}
	}
}

// Hand trace with a round trip of r steps. The initiator puts its message on the
// first m requests with a put; the last of them, on step a, is fetched by the
// request the responder sent on the same step, since the initiator's requests
// reach the mailbox first, so the responder has the message on a+r. Its own m
// records go from there, the last on b, which the initiator's request of step b+1
// takes, back on b+1+r. The first message leaves then, on c, and is read on c+r;
// that confirms the responder, whose message leaves on d and is read on d+1+r.
// With m = 1 and no slots this gives 2+3r and 3+4r, with m = 5 eight steps more
func firstMessages(m, r, every int) (byResponder, byInitiator int) {
	a := putStep(every, 1, m)
	b := putStep(every, a+r, m)
	c := putStep(every, b+1+r, 1)
	d := putStep(every, c+r, 1)
	return c + r, d + 1 + r
}

func TestTheFirstMessagesComeInTheirTicks(t *testing.T) {
	for _, r := range []int{1, 3, 5, 10} {
		if i, back := firstMessages(1, r, 0); i != 2+3*r || back != 3+4*r {
			t.Fatalf("the trace of the classical handshake at r = %d gives %d and %d", r, i, back)
		}
		if i, back := firstMessages(partCount, r, 0); i != 10+3*r || back != 11+4*r {
			t.Fatalf("the trace of the hybrid handshake at r = %d gives %d and %d", r, i, back)
		}
	}
	for m, p := range map[int]jcrypto.CryptoProvider{1: c25519(t), partCount: hybrid(t)} {
		for _, r := range []int{1, 3, 5, 10} {
			for _, every := range []int{0, 4, 8, 16} {
				t.Run(fmt.Sprintf("%d records/r %d/D %d", m, r, every), func(t *testing.T) {
					n := newNet(t, p, nil)
					ini, resp := n.hybridPair(t, (r+1)/2, r/2, drain(every))
					puts := map[*testPeer]*[]putAt{ini: n.logPuts(ini), resp: n.logPuts(resp)}
					ini.send(t, "there")
					resp.send(t, "back")
					pair(t, ini, resp)
					wantThere, wantBack := firstMessages(m, r, every)
					if got := n.until("there", 200, func() bool { return resp.count("there") == 1 }); got != wantThere {
						t.Errorf("the first message of the initiator after %d ticks, want %d", got, wantThere)
					}
					if got := wantThere + n.until("back", 200, func() bool { return ini.count("back") == 1 }); got != wantBack {
						t.Errorf("the first message of the responder after %d ticks, want %d", got, wantBack)
					}
					if every > 0 {
						return
					}
					// the 01 of the last record comes r steps after its put, and the
					// copies go on until then
					for pr, log := range puts {
						hs := 0
						for _, p := range *log {
							if p.kind != 0x03 {
								hs++
							}
						}
						if hs != m-1+r {
							t.Errorf("%s: %d puts of handshake records, want %d", pr.name, hs, m-1+r)
						}
					}
				})
			}
		}
	}
}

// the part number of a handshake record in a reply to pr, -1 for none
func partIn(reply []byte, kind byte) int {
	rep, err := mailbox.ParseReply(reply)
	if err != nil || rep.Status&mailbox.StatusRecord == 0 || rep.Record[0] != kind {
		return -1
	}
	return int(rep.Record[partNumberAt])
}

// the reply of a mailbox that took the record out of the queue and kept it
func withoutRecord(reply []byte) []byte {
	rep, _ := mailbox.ParseReply(reply)
	empty := mailbox.Reply{Tag: rep.Tag, Status: rep.Status &^ mailbox.StatusRecord}
	return empty.Bytes()
}

// the mailbox takes the given part out of the queue of pr and hands pr nothing
func (n *testNet) losePart(pr *testPeer, kind byte, part int) *bool {
	lost := false
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			reply := next(circuit, payload)
			if f := pr.circ(); !lost && f != nil && circuit == f.id && partIn(reply, kind) == part {
				lost = true
				return withoutRecord(reply)
			}
			return reply
		}
	})
	return &lost
}

// a part lost on its way costs the wait for kk2 and a new handshake, unless the
// mailbox held a second copy; nothing but the initiator's timer brings it back
func TestALostPartCostsOneHandshake(t *testing.T) {
	t.Parallel()
	p := hybrid(t)
	for _, r := range []int{1, 2, 4, 5, 10} {
		worst := 0
		for _, kind := range []byte{0x01, 0x02} {
			for part := range partCount {
				n := newNet(t, p, nil)
				ini, resp := n.hybridPair(t, (r+1)/2, r/2, nil)
				to := resp
				if kind == 0x02 {
					to = ini
				}
				lost := n.losePart(to, kind, part)
				pair(t, ini, resp)
				took := n.until("the session", n.steps(lostPartBound), func() bool { return confirmed(ini, resp) })
				if !*lost {
					t.Fatalf("part %d of kind %d never came", part, kind)
				}
				if r == 1 && ini.c.epoch != 1 {
					t.Errorf("part %d of kind %d: epoch %d, with one copy its loss starts the initiator over once", part, kind, ini.c.epoch)
				}
				worst = max(worst, took)
			}
		}
		t.Logf("r %d: back within %v", r, ticks(worst))
	}
}

// the circuit of either side ends on any tick of the handshake
func TestACircuitThatEndsDuringTheHandshake(t *testing.T) {
	t.Parallel()
	p := hybrid(t)
	step := 1
	if testing.Short() || underRace {
		step = 6
	}
	for _, r := range []int{2, 4, 5, 10, 16} {
		for _, every := range []int{0, 4} {
			worst := 0
			for _, who := range []e2e.Role{e2e.RoleInitiator, e2e.RoleResponder} {
				for at := 1; at <= 45; at += step {
					n := newNet(t, p, nil)
					ini, resp := n.hybridPair(t, (r+1)/2, r/2, drain(every))
					pair(t, ini, resp)
					to := ini
					if who == e2e.RoleResponder {
						to = resp
					}
					n.run(at)
					to.circ().closed = true
					to.c.onEnd()
					worst = max(worst, n.untilBothHear(lostPartBound, ini, resp))
				}
			}
			t.Logf("r %d, D %d: messages both ways within %v", r, every, ticks(worst))
		}
	}
}

// both sides hear each other again. A message sealed under a session the peer
// lost with its restart is gone, so each side goes on sending
func (n *testNet) untilBothHear(limit time.Duration, a, b *testPeer) int {
	n.t.Helper()
	heard := [2]int{len(a.got), len(b.got)}
	from := n.tick
	return n.until("both sides hear each other", n.steps(limit), func() bool {
		if (n.tick-from)%5 == 0 {
			a.send(n.t, "there")
			b.send(n.t, "back")
		}
		return len(a.got) > heard[0] && len(b.got) > heard[1]
	})
}

// either side restarts with its identity after any part of either message, at
// the default bounds
func TestARestartAfterAnyPart(t *testing.T) {
	t.Parallel()
	p := hybrid(t)
	step := 1
	if testing.Short() || underRace {
		step = 4
	}
	for _, who := range []e2e.Role{e2e.RoleInitiator, e2e.RoleResponder} {
		worst := 0
		for at := 1; at <= 25; at += step {
			n := newNet(t, p, nil)
			ini, resp := n.hybridPair(t, 1, 1, nil)
			pair(t, ini, resp)
			n.run(at)
			if who == e2e.RoleInitiator {
				ini = n.restart(ini, resp)
			} else {
				resp = n.restart(resp, ini)
			}
			worst = max(worst, n.untilBothHear(restartBound, ini, resp))
		}
		t.Logf("%v restarted: messages both ways within %v", who, ticks(worst))
	}
}

// 12 foreign records lie ahead, so only four parts of kk1 fit while the
// responder is away, and the last one is stored when the foreign ones expire five
// minutes later. The four are about to expire themselves; put again, the set is
// whole when the responder comes back
func TestASetStoredInTwoHalvesIsPutAgain(t *testing.T) {
	t.Parallel()
	p := hybrid(t)
	for _, r := range []int{1, 2, 3, 5} {
		n := newNet(t, p, nil)
		ini, resp := n.hybridPair(t, (r+1)/2, r/2, nil)
		for range 12 {
			n.putFrom(1<<40, resp, garbage(t, 0x7f))
		}
		resp.paused = true
		pair(t, ini, resp)
		n.run(n.steps(301 * time.Second))
		resp.paused = false
		took := n.until("the session", n.steps(10*time.Second), func() bool { return confirmed(ini, resp) })
		if ini.c.epoch != 0 {
			t.Fatalf("r %d: the initiator started over", r)
		}
		t.Logf("r %d: back in %v", r, ticks(took))
	}
}

// the responder is away for 300 to 1200 s, over every moment of the sweep and of
// the life of kk1
func TestTheResponderComesBackToAHybridHandshake(t *testing.T) {
	t.Parallel()
	step := 7*time.Second + 400*time.Millisecond
	if testing.Short() || underRace {
		step *= 9
	}
	p := hybrid(t)
	for _, way := range [][2]int{{1, 0}, {2, 1}, {5, 5}} {
		for _, ahead := range []int{0, 12} {
			worst := 0
			for away := 300 * time.Second; away <= 1200*time.Second; away += step {
				n := newNet(t, p, nil)
				ini, resp := n.hybridPair(t, way[0], way[1], nil)
				for range ahead {
					n.putFrom(1<<40, resp, garbage(t, 0x7f))
				}
				resp.paused = true
				pair(t, ini, resp)
				n.run(n.steps(away))
				resp.paused = false
				worst = max(worst, n.until("the session", n.steps(20*time.Second), func() bool { return confirmed(ini, resp) }))
			}
			t.Logf("circle %d, %d ahead: back within %v", way[0]+way[1], ahead, ticks(worst))
		}
	}
}

// the responder is away before the first handshake for less than a record lives:
// kk1 waits in its queue
func TestTheResponderPinsButComesLate(t *testing.T) {
	t.Parallel()
	p := hybrid(t)
	worst := 0
	for away := 30 * time.Second; away <= 240*time.Second; away += 15 * time.Second {
		n := newNet(t, p, nil)
		ini, resp := n.hybridPair(t, 1, 1, nil)
		resp.paused = true
		pair(t, ini, resp)
		n.run(n.steps(away))
		resp.paused = false
		worst = max(worst, n.until("the session", n.steps(12*time.Second), func() bool { return confirmed(ini, resp) }))
	}
	t.Logf("back within %v", ticks(worst))
}

// the responder is away from a live session for longer than the stale bound: the
// initiator is on its own handshakes by then, and the one that stands when the
// responder is back, stale by its own count, comes within two waits
func TestTheResponderLeavesALiveSession(t *testing.T) {
	t.Parallel()
	p := hybrid(t)
	step := 2 * time.Minute
	if testing.Short() || underRace {
		step = 6 * time.Minute
	}
	worst := 0
	for away := 2 * time.Minute; away <= 20*time.Minute; away += step {
		n := newNet(t, p, nil)
		ini, resp := n.hybridPair(t, 1, 1, nil)
		n.start(t, ini, resp)
		resp.paused = true
		n.run(n.steps(away))
		resp.paused = false
		worst = max(worst, n.untilBothHear(130*time.Second, ini, resp))
	}
	t.Logf("back within %v", ticks(worst))
}

// a mailbox that hands a live responder four parts of an old kk1 over and over
// and nothing else: every reply is a fetch without a record, so the session goes
// stale in its time
func TestPartsAreFetchesWithoutARecord(t *testing.T) {
	p := hybrid(t)
	n := newNet(t, p, nil)
	ini, resp := n.hybridPair(t, 1, 1, nil)
	n.start(t, ini, resp)
	stranger, err := e2e.NewSession(p, ini.party.id, resp.party.id.Card(), e2e.Options{Now: n.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	var parts [][mailbox.RecordSize]byte
	for range partCount - 1 {
		rec, _ := stranger.Handshake()
		parts = append(parts, [mailbox.RecordSize]byte(rec))
	}
	i := 0
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			reply := next(circuit, payload)
			if f := resp.circ(); f == nil || circuit != f.id {
				return reply
			}
			rep, err := mailbox.ParseReply(reply)
			if err != nil {
				return reply
			}
			rep.Status |= mailbox.StatusRecord
			rep.Record = parts[i%len(parts)]
			i++
			return rep.Bytes()
		}
	})
	n.run(3)
	opened, before := resp.c.lastOpened, resp.session()
	n.until("a stale session", resp.c.opts.StaleFetches+1, func() bool { return resp.state() == e2e.StateStale })
	if !resp.c.lastOpened.Equal(opened) {
		t.Fatal("a part moved the time of the last record")
	}
	after := resp.session()
	if after.Copies == before.Copies || after.Bad != before.Bad || after.Handshakes != before.Handshakes {
		t.Fatalf("before %+v, after %+v", before, after)
	}
}

// an observer of the links has the number of the requests, their size and their
// times; the KEM changes none of them, through a lost part and a restart as well
func TestAnObserverSeesTheSameWithTheKEM(t *testing.T) {
	type sent struct{ tick, size int }
	view := func(p jcrypto.CryptoProvider, cover bool) map[string][]sent {
		n := newNet(t, p, nil)
		ini, resp := n.hybridPair(t, 1, 1, coverPuts(cover))
		out := map[string][]sent{}
		n.wrap(func(next deliverFunc) deliverFunc {
			return func(circuit uint64, payload []byte) []byte {
				name := ini.name
				if f := resp.circ(); f != nil && f.id == circuit {
					name = resp.name
				}
				out[name] = append(out[name], sent{n.tick, len(payload)})
				return next(circuit, payload)
			}
		})
		n.losePart(resp, 0x01, 0)
		ini.send(t, "there")
		pair(t, ini, resp)
		n.run(400)
		return out
	}
	for _, cover := range []bool{true, false} {
		with, without := view(hybrid(t), cover), view(c25519(t), cover)
		for _, name := range []string{"initiator", "responder"} {
			if len(with[name]) != 399 || !slices.Equal(with[name], without[name]) {
				t.Fatalf("cover puts %v, %s: %d requests with the KEM, %d without", cover, name, len(with[name]), len(without[name]))
			}
		}
	}
}

type slowKEM struct {
	jcrypto.CryptoProvider
	clock *testClock
	log   []string
}

func (p *slowKEM) GenerateKEM() (*secmem.Buffer, []byte, error) {
	p.log = append(p.log, "key")
	p.clock.Add(testRate / 3)
	return p.CryptoProvider.GenerateKEM()
}

// the key of the new kk1 is made after the request of the tick left, and the
// next request carries its first part
func TestAHybridRestartComesAfterTheRequest(t *testing.T) {
	p := hybrid(t)
	for _, cover := range []bool{true, false} {
		for _, cause := range []string{"no kk2", "an old kk1", "staleness"} {
			t.Run(fmt.Sprintf("%s, %v", cause, putting{cover: cover}), func(t *testing.T) {
				n := newNet(t, p, nil)
				pi, pr := parties(t, p)
				slow := &slowKEM{CryptoProvider: p, clock: n.clock}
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
				} else if err := ini.c.onPair(resp.party.id.Card()); err != nil {
					t.Fatal(err)
				}
				resp.paused = true
				ini.circ().onSend = func() { slow.log = append(slow.log, "send") }
				epoch := ini.c.epoch
				ini.around = func(tick func()) {
					slow.log = nil
					tick()
				}
				n.until("the restart", 600, func() bool { return ini.c.epoch > epoch })
				if !slices.Equal(slow.log, []string{"send", "key"}) {
					t.Fatalf("on the tick of the restart: %v", slow.log)
				}
				if last := ini.c.pending[len(ini.c.pending)-1]; last.put != nil && last.put.epoch != epoch {
					t.Fatal("the request of the restart carries the new epoch")
				}
				n.step()
				puts := ini.circ().puts()
				last := puts[len(puts)-1]
				if last == nil || last[0] != 0x01 || last[partNumberAt] != 0 || !ini.c.session.Offers(last) || !slices.Equal(slow.log, []string{"send"}) {
					t.Fatalf("the next request does not carry the first part of the new kk1: %v", slow.log)
				}
			})
		}
	}
}

// counts the encapsulations and the decapsulations
type countingKEM struct {
	jcrypto.CryptoProvider
	enc, dec int
}

func (p *countingKEM) Encapsulate(pub []byte) (*secmem.Buffer, []byte, error) {
	p.enc++
	return p.CryptoProvider.Encapsulate(pub)
}

func (p *countingKEM) Decapsulate(priv *secmem.Buffer, ct []byte) (*secmem.Buffer, error) {
	p.dec++
	return p.CryptoProvider.Decapsulate(priv, ct)
}

// the responder pins its contact after the initiator has written several kk1:
// it holds the last 16 records, plays them in one call and answers at most the
// three whole sets among them. The conversation stands no later than the next
// handshake
func TestTheResponderPairsAfterSeveralEpochs(t *testing.T) {
	p := hybrid(t)
	for _, epochs := range []uint64{1, 3, 5} {
		n := newNet(t, p, nil)
		pi, pr := parties(t, p)
		kem := &countingKEM{CryptoProvider: p}
		ini := n.join("initiator", pi, 1, 1, nil)
		resp := n.join("responder", pr, 1, 1, func(c *Config) { c.Provider = kem })
		if err := ini.c.onPair(resp.party.id.Card()); err != nil {
			t.Fatal(err)
		}
		n.until("the epochs", int(epochs)*400, func() bool { return ini.c.epoch == epochs })
		n.run(20)
		// a set is five records and the one copy of its first part put before
		// its 01 came: r = 2 gives six puts
		records := 6 * (int(epochs) + 1)
		if held, dropped := len(resp.c.held), resp.c.Stats().HeldDropped; held != min(records, DefaultHold) || dropped != uint64(records-held) {
			t.Fatalf("%d epochs: %d records held, %d dropped, of %d", epochs, held, dropped, records)
		}
		if err := resp.c.onPair(ini.party.id.Card()); err != nil {
			t.Fatal(err)
		}
		whole := min(int(epochs)+1, DefaultHold/6)
		if kem.enc != whole || kem.enc > 3 || resp.state() != e2e.StateEstablished || resp.c.held != nil {
			t.Fatalf("%d epochs: %d encapsulations, want %d; responder %v", epochs, kem.enc, whole, resp.state())
		}
		ini.send(t, "there")
		n.until("the first message", n.steps(lostPartBound), func() bool { return resp.count("there") > 0 })
	}
}

// the responder restarts after its first kk2 went out and answers the same kk1
// again, so two whole kk2 come to one kk1: the initiator decapsulates once, and
// the parts of the second open nothing
func TestTwoKK2ToOneKK1(t *testing.T) {
	p := hybrid(t)
	n := newNet(t, p, nil)
	pi, pr := parties(t, p)
	kem := &countingKEM{CryptoProvider: p}
	ini := n.join("initiator", pi, 1, 1, func(c *Config) { c.Provider = kem })
	resp := n.join("responder", pr, 1, 1, nil)
	var kk1 [][mailbox.RecordSize]byte
	n.wrap(func(next deliverFunc) deliverFunc {
		return func(circuit uint64, payload []byte) []byte {
			req, err := mailbox.ParseRequest(payload)
			if f := ini.circ(); err == nil && f != nil && f.id == circuit && req.Puts() && req.Record[0] == 0x01 && len(kk1) < partCount {
				kk1 = append(kk1, req.Record)
			}
			return next(circuit, payload)
		}
	})
	pair(t, ini, resp)
	n.until("the first kk2 on its way", 40, func() bool {
		return resp.state() == e2e.StateEstablished && !resp.c.session.Offers(nil)
	})
	resp = n.restart(resp, ini)
	for _, rec := range kk1 {
		if st := n.putFrom(1<<40, resp, rec); st != mailbox.PutStored {
			t.Fatalf("the replay was not stored: %#x", st)
		}
	}
	n.untilBothHear(restartBound, ini, resp)
	st := ini.session()
	if st.Bad < partCount {
		t.Fatalf("%d records refused, the second kk2 has %d", st.Bad, partCount)
	}
	if kem.dec != int(st.Handshakes) {
		t.Fatalf("%d decapsulations for %d handshakes", kem.dec, st.Handshakes)
	}
}

// a refused part stays in the turn and turns stall mode on; an 01 takes out its
// own part alone
func TestTheOutcomeOfAPartIsItsOwn(t *testing.T) {
	n := newNet(t, hybrid(t), func(l *mailbox.Limits) { l.Depth = 3 })
	ini, resp := n.hybridPair(t, 1, 0, nil)
	resp.paused = true
	pair(t, ini, resp)
	n.run(12)
	offered := func() (parts []int) {
		for _, rec := range ini.circ().puts()[:partCount] {
			if ini.c.session.Offers(rec) {
				parts = append(parts, int(rec[partNumberAt]))
			}
		}
		return parts
	}
	if got := offered(); !slices.Equal(got, []int{3, 4}) || !ini.c.stall {
		t.Fatalf("offered %v with room for three, stall %v", got, ini.c.stall)
	}
	// the two that are left go in turn
	var last []int
	for _, rec := range ini.circ().puts()[8:] {
		last = append(last, int(rec[partNumberAt]))
	}
	if !slices.Equal(last, []int{3, 4, 3, 4}) && !slices.Equal(last, []int{4, 3, 4, 3}) {
		t.Fatalf("the last puts carry the parts %v", last)
	}
	resp.paused = false
	n.until("the session", 60, func() bool { return confirmed(ini, resp) })
	if ini.c.epoch != 0 {
		t.Fatal("the initiator started over")
	}
}

// the wait for kk2 against the request period: 40 periods with a KEM, any
// without
func TestTheShortestHandshakeTimeout(t *testing.T) {
	for _, c := range []struct {
		p        jcrypto.CryptoProvider
		timeout  time.Duration
		rate     time.Duration
		accepted bool
	}{
		{hybrid(t), ticks(39), testRate, false},
		{hybrid(t), ticks(40) - 1, testRate, false},
		{hybrid(t), ticks(40), testRate, true},
		{c25519(t), ticks(39), testRate, true},
		{c25519(t), testRate, testRate, true},
		{hybrid(t), 0, 1500 * time.Millisecond, true},
		{hybrid(t), 0, 1500*time.Millisecond + 1, false},
		{hybrid(t), 2 * time.Minute, 3 * time.Second, true},
		{c25519(t), 0, 3 * time.Second, true},
	} {
		n := newNet(t, c.p, nil)
		pt := newParty(t, c.p)
		conv, err := newConversation(Config{
			Provider: c.p, Self: pt.id, Fetch: pt.f, First: n.circuit(1, 1), Rate: c.rate, CoverPuts: true,
			Dial: func(context.Context) (Circuit, error) { return nil, errSmallCircuit }, Session: e2e.Options{HandshakeTimeout: c.timeout},
		})
		if (err == nil) != c.accepted {
			t.Errorf("KEM %v, timeout %v, period %v: %v", pt.id.Card().KEM, c.timeout, c.rate, err)
		}
		if err == nil {
			conv.teardown()
		}
	}
	if got := MinHandshakeTimeout(e2e.KEMMLKEM1024, testRate); got != 8*time.Second {
		t.Errorf("at 200 ms at least %v, want 8 s", got)
	}
}

// the wait for kk2 runs over the fetches and the puts of the peer, so 40 periods
// count at the slower rate of the two: the default 60 s cover a peer of 1.5 s,
// and of 3 s over a short round trip, while the bound on the initiator's own
// rate does not cover a slower peer
func TestTheWaitForKK2AgainstAPeerOfAnotherRate(t *testing.T) {
	t.Parallel()
	const own, slow, slowest = testRate, 1500 * time.Millisecond, 3 * time.Second
	p := hybrid(t)
	for _, c := range []struct {
		initiator, responder, timeout time.Duration
		converges                     bool
	}{
		{own, slow, e2e.DefaultHandshakeTimeout, true},
		{slow, own, e2e.DefaultHandshakeTimeout, true},
		{own, slowest, e2e.DefaultHandshakeTimeout, true},
		{own, time.Second, 40 * time.Second, true},
		{own, slowest, 2 * time.Minute, true},
		{own, time.Second, MinHandshakeTimeout(e2e.KEMMLKEM1024, own), false},
	} {
		for _, foreign := range []int{0, 15} {
			t.Run(fmt.Sprintf("%v and %v/wait %v/%d ahead", c.initiator, c.responder, c.timeout, foreign), func(t *testing.T) {
				n := newNet(t, p, nil)
				n.beat = 100 * time.Millisecond
				at := func(rate, timeout time.Duration) func(*Config) {
					return func(c *Config) { c.Rate, c.Session.HandshakeTimeout = rate, timeout }
				}
				pi, pr := parties(t, p)
				ini := n.join("initiator", pi, 2, 2, at(c.initiator, c.timeout))
				// the responder waits for no kk2, its timeout only has to pass the check
				resp := n.join("responder", pr, 2, 2, at(c.responder, 40*slowest))
				for range foreign {
					n.putFrom(1<<40, ini, garbage(t, 0x02))
					n.putFrom(1<<40, resp, garbage(t, 0x01))
				}
				pair(t, ini, resp)
				for range n.steps(3 * time.Minute) {
					if n.step(); confirmed(ini, resp) {
						break
					}
				}
				if got := confirmed(ini, resp); got != c.converges || c.converges != (ini.c.epoch == 0) {
					t.Fatalf("a session %v after %d restarts", got, ini.c.epoch)
				}
			})
		}
	}
}

// the put of the next circuit is a part of the same kk1, and the turn goes on
func TestThePartsOutliveTheCircuit(t *testing.T) {
	n := newNet(t, hybrid(t), nil)
	ini, resp := n.hybridPair(t, 1, 1, nil)
	pair(t, ini, resp)
	n.run(2)
	first := ini.circ().puts()
	ini.circ().closed = true
	ini.c.onEnd()
	n.until("the rebuild", 10, func() bool { return ini.c.circ != nil })
	n.step()
	puts := ini.circ().puts()
	if len(first) != 2 || len(puts) != 1 || puts[0][partNumberAt] != 2 || !bytes.Equal(puts[0][:partNumberAt], first[0][:partNumberAt]) {
		t.Fatalf("%d puts before, then part %d", len(first), puts[0][partNumberAt])
	}
	n.until("the session", 40, func() bool { return confirmed(ini, resp) })
	if ini.c.epoch != 0 {
		t.Fatal("the initiator started over")
	}
}
