package e2e

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/rand"
	"slices"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/noise"
)

// the parts of a message in any order, with repeats and parts of other attempts,
// of other lengths and past the last number between them, give the message; without
// any one of them it is not whole
func TestPartsOfARenewal(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := livePair(t, p)
		size := pr.resp.renewalSize()
		if want := map[bool]int{true: 1632, false: staticSize[p.Suite()] + 16}[pr.resp.dh != nil]; size != want {
			t.Fatalf("a message of %d bytes, want %d", size, want)
		}
		msg := make([]byte, size)
		rnd := rand.New(rand.NewSource(1))
		rnd.Read(msg)
		chunks := partsOf(msg)
		body := func(attempt uint32, i int) []byte {
			return append(append(u32be(uint64(attempt)), byte(i)), chunks[i]...)
		}
		s := pr.resp
		s.renew.attempt = 6
		for range 200 {
			s.renew.in = incoming{}
			order := rnd.Perm(len(chunks))
			for k, i := range order {
				if s.renew.in.whole() {
					t.Fatalf("whole after %d parts of %d", k, len(chunks))
				}
				s.takeStep(body(6, i))
				s.takeStep(append(body(7, i), 0))
				s.takeStep(body(7, i)[:stepHeader+1])
				s.takeStep(append([]byte{0, 0, 0, 7, byte(len(chunks))}, chunks[i]...))
				s.takeStep(body(7, i))
				again := body(7, i)
				again[len(again)-1] ^= 1
				s.takeStep(again)
			}
			if !s.renew.in.whole() || !bytes.Equal(s.renew.in.msg, msg) {
				t.Fatalf("parts in the order %v do not give the message", order)
			}
		}
		for missing := range chunks {
			s.renew.in = incoming{}
			for i := range chunks {
				if i != missing {
					s.takeStep(body(7, i))
				}
			}
			if s.renew.in.whole() {
				t.Fatalf("whole without part %d", missing)
			}
		}
		// a part of another attempt starts the assembly over
		s.takeStep(body(9, 0))
		if s.renew.in.attempt != 9 || s.renew.in.got != 1 {
			t.Fatalf("attempt %d with parts %b", s.renew.in.attempt, s.renew.in.got)
		}
	})
}

// a record with a part is a dummy to everybody but the renewal, and one with a
// part nobody waits for changes the numbers alone
func TestAPartNobodyWaitsForIsADummy(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := livePair(t, p)
		for _, side := range [][2]*Session{{pr.ini, pr.resp}, {pr.resp, pr.ini}} {
			from, to := side[0], side[1]
			to.renew.attempt = 3
			for _, inner := range [][]byte{
				partInner(3, 0, make([]byte, min(stepChunk, to.renewalSize()))),
				partInner(4, 7, []byte{1}),
				partInner(4, 0, []byte{1}),
			} {
				before := to.view()
				mustReceive(t, to, sealRaw(t, from, inner), EventDummy)
				after := to.view()
				before.RecvN, before.RecvFrom, before.RecvOpened, before.RecvSlots = after.RecvN, after.RecvFrom, after.RecvOpened, after.RecvSlots
				before.Renew.Heard = after.Renew.Heard
				if !viewsEqual(before, after) {
					t.Fatalf("%v changed: %+v, was %+v", to.role, after, before)
				}
			}
		}
	})
}

// the first renewal waits for a record of the responder without the ask, for the
// pause, and for whoever asks for renewals
func TestARenewalStartsAfterTheConfirmation(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{RenewEvery: time.Minute})
		pr.handshake(t)
		started := func() bool { pr.ini.Renew(); return pr.ini.renew.hs != nil }
		mustReceive(t, pr.ini, sealDummy(t, pr.resp), EventDummy)
		pr.clock.Add(2 * time.Minute)
		if started() {
			t.Fatal("a renewal with a responder that still asks")
		}
		pr.confirm(t)
		if started() {
			t.Fatal("a renewal before the responder is known to be confirmed")
		}
		mustReceive(t, pr.ini, sealDummy(t, pr.resp), EventDummy)
		if !started() {
			t.Fatal("no renewal of a confirmed session")
		}

		pr = newPair(t, p, Options{RenewEvery: time.Minute})
		pr.handshake(t)
		pr.confirm(t)
		mustReceive(t, pr.ini, sealDummy(t, pr.resp), EventDummy)
		pr.clock.Add(time.Minute - time.Nanosecond)
		if started() {
			t.Fatal("a renewal before the pause is over")
		}
		pr.clock.Add(time.Nanosecond)
		if !started() {
			t.Fatal("no renewal after the pause")
		}
	})
}

// a pass has every part once ahead of the messages, the next one begins no
// sooner than StepRetry after it, and outside a pass a part takes the place of a
// dummy only
func TestAPassOverTheParts(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := newPair(t, p, Options{RenewEvery: time.Minute})
		pr.handshake(t)
		pr.confirm(t)
		mustReceive(t, pr.ini, sealDummy(t, pr.resp), EventDummy)
		pr.clock.Add(time.Minute)
		if seal, part := pr.ini.Due(); seal || part {
			t.Fatal("something due without a renewal")
		}
		pr.ini.Renew()
		count := stepCount(pr.ini.renewalSize())
		pos := func() int { return pr.ini.renew.out.pos }
		for pass := range 3 {
			for i := range count {
				if seal, part := pr.ini.Due(); !seal || !part || pos() != i {
					t.Fatalf("pass %d: part %d due %v %v, at %d", pass, i, seal, part, pos())
				}
				// a message in between moves nothing, nor does a seal erased
				mustSeal(t, pr.ini, "between")
				if err := pr.ini.Discard(); err != nil || pos() != i {
					t.Fatalf("a discarded seal: %v, at %d", err, pos())
				}
				sealDummy(t, pr.ini)
			}
			pr.clock.Add(StepRetry - time.Nanosecond)
			if seal, part := pr.ini.Due(); seal || part {
				t.Fatal("a pass sooner than the retry")
			}
			if pass == 1 {
				for range count {
					sealDummy(t, pr.ini)
				}
				if pos() != 0 {
					t.Fatalf("dummies outside a pass carried parts up to %d", pos())
				}
			}
			pr.clock.Add(time.Nanosecond)
		}
	})
}

// one record is due after either switch, and any record settles it
func TestASwitchOwesOneRecord(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		r := newRenewRig(t, p, testEvery, 200*time.Millisecond, nil)
		r.start()
		for side, s := range r.s {
			sid := string(s.send.sid)
			// the initiator switches in the work after its seal, the responder as it
			// takes a record
			for {
				r.replies()
				if side == respSide && string(s.send.sid) != sid {
					break
				}
				r.ticks()
				if string(s.send.sid) != sid {
					break
				}
				if s.renew.owed {
					t.Fatalf("side %d owes a record before its switch", side)
				}
			}
			if seal, part := s.Due(); !seal || part || s.NeedsRecord() {
				t.Fatalf("side %d: due %v, part %v, sticky %v", side, seal, part, s.NeedsRecord())
			}
			if side == iniSide {
				r.replies()
			}
			r.ticks()
			if seal, _ := s.Due(); seal {
				t.Fatalf("side %d still owes a record", side)
			}
		}
	})
}

// the heavy work never runs where a record is taken: what arrives moves only the
// parts, and the piece after it is one of the three
func TestReceiveDoesNoHeavyWork(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		ti, tr := track(p), track(p)
		r := newRenewRigOf(t, [2]jcrypto.CryptoProvider{ti, tr}, testEvery, 200*time.Millisecond, nil)
		r.start()
		heavy := func(tp *trackingProvider) (n int) {
			for what, k := range tp.snapshot() {
				if slices.Contains([]string{"ephemeral", "agree", "dh", "seed", "encapsulate", "decapsulate"}, what) {
					n += k
				}
			}
			return n
		}
		pieces := 0
		for r.ini().stats.Renewals < 2 {
			r.clock.Add(r.beat)
			r.tick++
			was := [2]int{heavy(ti), heavy(tr)}
			r.take(iniSide)
			r.take(respSide)
			if now := [2]int{heavy(ti), heavy(tr)}; now != was {
				t.Fatalf("agreements in Receive: %v, before %v", now, was)
			}
			for i, s := range r.s {
				rec, part := r.put(i)
				r.send(1-i, sent{rec: rec, at: r.tick + r.lag, part: part})
				if now := heavy([]*trackingProvider{ti, tr}[i]); now != was[i] {
					t.Fatal("agreements in a seal")
				}
				s.Renew()
				if heavy([]*trackingProvider{ti, tr}[i]) != was[i] {
					pieces++
				}
				s.Prepare()
			}
		}
		if pieces != 6 {
			t.Fatalf("%d pieces of work for two renewals, want a start, an answer and an end each", pieces)
		}
	})
}

// a responder reads a whole message no sooner than StepRetry after the last one
// it read, whatever the last one was
func TestAResponderReadsRarely(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		pr := livePair(t, p)
		give := func(attempt uint32) {
			for i, chunk := range partsOf(make([]byte, pr.resp.renewalSize())) {
				mustReceive(t, pr.resp, sealRaw(t, pr.ini, partInner(attempt, i, chunk)), EventDummy)
			}
		}
		give(1)
		pr.resp.Renew()
		if pr.resp.stats.StepFailures != 1 {
			t.Fatal("the first message waited")
		}
		give(2)
		pr.clock.Add(StepRetry - time.Nanosecond)
		pr.resp.Renew()
		if pr.resp.stats.StepFailures != 1 || !pr.resp.renew.in.whole() {
			t.Fatal("two messages read within the retry")
		}
		pr.clock.Add(time.Nanosecond)
		pr.resp.Renew()
		if pr.resp.stats.StepFailures != 2 || pr.resp.renew.in.msg != nil || pr.resp.renew.attempt != 0 {
			t.Fatalf("after the retry: %+v", pr.resp.stats)
		}
	})
}

// a card with a KEM renews with the KEM and one without renews without it:
// anything else fails before the first part, and no other handshake is tried
func TestARenewalFollowsTheCard(t *testing.T) {
	try := func(t *testing.T, pr *pair, change func(s *Session)) {
		pr.handshake(t)
		pr.confirm(t)
		mustReceive(t, pr.ini, sealDummy(t, pr.resp), EventDummy)
		change(pr.ini)
		for range 3 {
			pr.clock.Add(time.Minute)
			pr.ini.Renew()
		}
		if r := &pr.ini.renew; pr.ini.stats.StepFailures != 3 || r.hs != nil || r.out.msg != nil || r.attempt != 0 {
			t.Fatalf("attempt %d, %d bytes to send, %+v", r.attempt, len(r.out.msg), pr.ini.stats)
		}
		if _, err := pr.ini.newRenewal(1); !errors.Is(err, errRenewKEM) {
			t.Fatalf("%v", err)
		}
	}
	t.Run("a card with a KEM and a classical renewal", func(t *testing.T) {
		try(t, newPair(t, hybrid(t), Options{RenewEvery: time.Minute}), func(s *Session) { s.dh = nil })
	})
	eachClassical(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		try(t, newPair(t, p, Options{RenewEvery: time.Minute}), func(s *Session) { s.dh = s.self.Static().(noise.DHStatic) })
	})
}

// every call of the provider and every buffer refused in turn, in the three
// pieces and in the first record under the next tree: the session goes on, no
// buffer and no handshake is left over, and a renewal completes later
func TestEveryOwnFailureInARenewal(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		step := 1
		if isGOST(p) {
			step = 5
		}
		if testing.Short() || underRace {
			step *= 7
		}
		for _, piece := range []string{"start", "answer", "answer over the next keys", "finish", "first record"} {
			for _, what := range []string{"call", "buffer"} {
				if costly(p) && (what == "call" || piece != "answer over the next keys") {
					continue
				}
				failed := 0
				for nth := 1; ; nth += step {
					fi, fr := &failingNth{CryptoProvider: p}, &failingNth{CryptoProvider: p}
					ti, tr := track(fi), track(fr)
					r := newRenewRigOf(t, [2]jcrypto.CryptoProvider{ti, tr}, testEvery, time.Second, nil)
					r.start()
					side, fp := iniSide, fi
					var ready func() bool
					switch piece {
					case "start":
						ready = func() bool {
							return elapsed(r.clock.Now().Add(r.beat), r.ini().renew.since) >= testEvery
						}
					case "finish":
						ready = func() bool { return r.ini().renew.in.whole() }
					case "first record":
						ready = func() bool { return r.ini().renew.recv.slots != nil }
						side, fp = respSide, fr
					default:
						side, fp = respSide, fr
						ready = func() bool { return r.resp().renew.in.whole() }
					}
					// stops with everything ready and the piece not done yet
					s := r.s[side]
					halt := false
					for !halt {
						r.clock.Add(r.beat)
						r.tick++
						r.take(iniSide)
						r.take(respSide)
						for i, x := range r.s {
							rec, part := r.put(i)
							r.send(1-i, sent{rec: rec, at: r.tick + r.lag, part: part})
							if piece != "start" && ready() && i == side && piece != "first record" {
								halt = true
								continue
							}
							x.Renew()
							x.Prepare()
							if piece == "start" && i == side && ready() || piece == "first record" && ready() {
								halt = true
							}
						}
					}
					if piece == "answer over the next keys" {
						// a second attempt of the initiator over the answer to the first
						s.Renew()
						attempt := r.ini().renew.attempt
						r.ini().renew.hs.Close()
						r.ini().renew = renewal{attempt: attempt, heard: true, pause: 0}
						r.queue = [2][]sent{}
						r.clock.Add(StepRetry)
						r.ini().Renew()
						for range partsOf(r.ini().renew.out.msg) {
							mustReceive(t, s, sealDummy(t, r.ini()), EventDummy)
						}
						if !s.renew.in.whole() || s.renew.recv.slots == nil {
							t.Fatal("no second message over the next keys")
						}
					}
					var act func() error
					fails := s.stats.StepFailures
					switch piece {
					case "start":
						r.clock.Add(r.beat)
						fallthrough
					default:
						act = func() error {
							s.Renew()
							if s.stats.StepFailures > fails {
								return errInjected
							}
							return nil
						}
					case "first record":
						var rec []byte
						for rec == nil || number(rec) < uint32(r.ini().send.n)-1 {
							// the records still on their way are of the old tree
							if len(r.queue[respSide]) > 0 {
								mustReceive(t, s, r.queue[respSide][0].rec, EventDummy)
								r.queue[respSide] = r.queue[respSide][1:]
								continue
							}
							rec = sealDummy(t, r.ini())
						}
						act = func() error { _, err := s.Receive(rec); return err }
					}
					held, trees := []*trackingProvider{ti, tr}[side].heldCount(), r.buffers.live()
					before := s.view()
					if what == "call" {
						fp.left = nth
					} else {
						r.buffers.refuse(nth)
					}
					err := act()
					spent := what == "call" && fp.left == 0 || what == "buffer" && r.buffers.refused == 0
					fp.left = 0
					r.buffers.refuse(0)
					if !spent {
						if err != nil {
							t.Fatalf("%s: nothing refused, yet %v", piece, err)
						}
						break
					}
					failed++
					after := s.view()
					if err == nil || errors.Is(err, ErrBad) || !bytes.Equal(after.SendSlots, before.SendSlots) || !bytes.Equal(after.RecvSlots, before.RecvSlots) {
						t.Fatalf("%s, %s %d: %v, or the live trees changed", piece, what, nth, err)
					}
					if got := []*trackingProvider{ti, tr}[side].heldCount(); got > held || r.buffers.live() > trees {
						t.Fatalf("%s, %s %d: %d keys and %d trees, %d and %d before", piece, what, nth, got, r.buffers.live(), held, trees)
					}
					switch {
					case piece == "first record":
						if !viewsEqual(before, after) {
							t.Fatalf("%s, %s %d: the session changed", piece, what, nth)
						}
					case s.renew.hs != nil || piece == "finish" && !s.renew.idle():
						t.Fatalf("%s, %s %d: something of the attempt is left", piece, what, nth)
					case piece == "answer over the next keys" && (s.renew.recv.slots == nil) != (s.renew.out.msg == nil):
						// the answer goes with the trees it leads to
						t.Fatalf("%s, %s %d: trees %v, an answer %v", piece, what, nth, s.renew.recv.slots != nil, s.renew.out.msg != nil)
					}
					start := r.resp().stats.Renewals
					r.until("a renewal after the failure", 5*time.Minute, func() bool { return r.resp().stats.Renewals > start && r.ini().renew.idle() })
					r.bodies = [2][]string{}
					r.wantTalk("on", time.Minute)
					if r.ini().stats.Handshakes != 1 || r.resp().stats.Handshakes != 1 {
						t.Fatalf("%s, %s %d: a new handshake", piece, what, nth)
					}
				}
				// the first message takes its buffers from the provider alone
				if (failed == 0) != (piece == "start" && what == "buffer") {
					t.Fatalf("%s: %d refusals of a %s", piece, failed, what)
				}
			}
		}
	})
}

// the age counts by the wall clock and by the running time, whichever says more,
// from the making of kk1 at the initiator, and a side without a pause has none
func TestTheAgeOfTheKeysIsCountedOnTwoClocks(t *testing.T) {
	life := time.Minute + RenewDeadline
	for _, c := range []struct {
		name  string
		every time.Duration
		at    func(t *testing.T, from time.Time) time.Time
		want  bool
	}{
		{"a nanosecond short", time.Minute, func(_ *testing.T, f time.Time) time.Time { return f.Add(life - time.Nanosecond) }, false},
		{"to the point", time.Minute, func(_ *testing.T, f time.Time) time.Time { return f.Add(life) }, true},
		{"the host slept", time.Minute, func(t *testing.T, f time.Time) time.Time { return shiftWall(t, f, life) }, true},
		{"the wall clock set back", time.Minute, func(t *testing.T, f time.Time) time.Time { return shiftWall(t, f.Add(life), -time.Hour) }, true},
		{"no renewals", 0, func(_ *testing.T, f time.Time) time.Time { return f.Add(100 * life) }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			now := time.Now()
			pr := newPair(t, hybrid(t), Options{RenewEvery: c.every, Now: func() time.Time { return now }})
			made := now
			now = now.Add(time.Second)
			deliver(t, pr.resp, storeAll(t, pr.ini))
			taken := now
			now = now.Add(time.Second)
			deliver(t, pr.ini, message(t, pr.resp))
			pr.confirm(t)
			for s, from := range map[*Session]time.Time{pr.ini: made, pr.resp: taken} {
				now = c.at(t, from)
				epoch := s.Epoch()
				s.Expire()
				if gone := s.State() == StateHandshaking; gone != c.want || s.stats.Expired != uint64(s.Epoch()-epoch) || gone != (s.Epoch() > epoch) {
					t.Fatalf("%v: %v, %+v", s.role, s.State(), s.stats)
				}
			}
			if n := pr.buffers.live(); c.want && n != 0 {
				t.Fatalf("%d trees left", n)
			}
		})
	}
}

// the three holds of an epoch are not given back by a renewal, or the mailbox
// would have as many again every minute
func TestARenewalGivesNoHoldBack(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		r := newRenewRig(t, p, testEvery, 200*time.Millisecond, nil)
		r.start()
		for range maxHolds {
			other := newSession(t, p, r.ini().self, r.resp().self.Card(), Options{})
			wantErr(t, "a kk1 to a live session", feed(t, r.resp(), message(t, other)), ErrRefusedHandshake)
			r.run(time.Second)
		}
		epoch := r.resp().Epoch()
		r.renewed(2)
		if r.resp().holds != maxHolds || r.resp().Epoch() != epoch {
			t.Fatalf("%d holds, epoch %d, was %d", r.resp().holds, r.resp().Epoch(), epoch)
		}
	})
}

// the numbers go on over a renewal, a jump ahead under the next keys opens, and
// what the bitmap says of the numbers before the switch stays
func TestNumbersGoOnOverARenewal(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		r := newRenewRig(t, p, testEvery, 200*time.Millisecond, nil)
		var seen []sent
		r.wire = func(to int, it sent) []sent {
			if to == respSide && it.rec[0] == kindData {
				seen = append(seen, it)
				if r.ini().renew.recv.slots != nil && r.resp().stats.Renewals == 0 && len(seen)%3 != 0 {
					return nil
				}
			}
			return []sent{it}
		}
		r.start()
		r.renewed(1)
		for i, it := range seen {
			if number(it.rec) != uint32(i) {
				t.Fatalf("record %d has number %d", i, number(it.rec))
			}
		}
		if last := seen[r.resp().recv.n-1]; r.resp().stats.Lost == 0 {
			t.Fatal("no number was skipped at the switch")
		} else {
			wantRefusedAsIs(t, "the record taken last", r.resp(), last.rec, ErrCopy)
		}
		copies := 0
		for _, it := range seen[r.resp().recv.n-50 : r.resp().recv.n] {
			if _, err := r.resp().Receive(it.rec); errors.Is(err, ErrCopy) {
				copies++
			} else {
				wantErr(t, "a record skipped at the switch", err, ErrLate)
			}
		}
		if copies < 40 || copies == 50 {
			t.Fatalf("%d copies of the last 50 numbers", copies)
		}
	})
}

// a tree of a closed session and a handshake under way are released
func TestCloseReleasesARenewal(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		ti, tr := track(p), track(p)
		r := newRenewRigOf(t, [2]jcrypto.CryptoProvider{ti, tr}, testEvery, 200*time.Millisecond, nil)
		r.start()
		r.renewed(1)
		if n := r.buffers.live(); n != 4 {
			t.Fatalf("%d trees after a renewal, want two of each side", n)
		}
		r.until("the next keys", time.Minute, func() bool { return r.resp().renew.recv.slots != nil && r.ini().renew.hs != nil })
		wantHeld(t, "an initiator that waits for the answer", ti, 1+map[bool]int{true: 4, false: 2}[r.ini().dh != nil])
		if n := r.buffers.live(); n != 6 {
			t.Fatalf("%d trees, want two and four", n)
		}
		r.until("the new sending keys", time.Minute, func() bool { return r.ini().renew.recv.slots != nil })
		if n := r.buffers.live(); n != 7 {
			t.Fatalf("%d trees, want three and four", n)
		}
		r.ini().Close()
		r.resp().Close()
		wantHeld(t, "a closed initiator", ti, 1)
		wantHeld(t, "a closed responder", tr, 1)
		if n := r.buffers.live(); n != 0 {
			t.Fatalf("%d trees left", n)
		}
	})
}

// by hand, a renewal costs a side the calls of its handshake: four agreements,
// their mixing, two message keys and Split without a KEM, four agreements and six
// steps of the KDF with one
func TestTheWorkOfARenewal(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		ti, tr := track(p), track(p)
		r := newRenewRigOf(t, [2]jcrypto.CryptoProvider{ti, tr}, testEvery, 200*time.Millisecond, nil)
		r.start()
		tps := []*trackingProvider{ti, tr}
		was := []map[string]int{ti.snapshot(), tr.snapshot()}
		r.renewed(1)
		for i, tp := range tps {
			now := tp.snapshot()
			took := func(what string) int { return now[what] - was[i][what] }
			want := map[string]int{"ephemeral": 1}
			if r.ini().dh != nil {
				want["dh"], want["kdf2"] = 4, 6
				want["seed"], want["decapsulate"], want["encapsulate"] = 1-i, 1-i, i
			} else {
				want["agree"], want["mix"], want["noise/key"], want["noise/split/i2r"], want["noise/split/r2i"] = 4, 3, 2, 1, 1
			}
			for what, n := range want {
				if got := took(what); got != n {
					t.Errorf("side %d: %s %d times, want %d", i, what, got, n)
				}
			}
		}
	})
}

// renewal vectors: the keys and cards of vectors_test.go, SID 20..3f, attempt 1,
// the trees before it from the roots 00..1f (i2r) and 40..5f (r2i) at number 290.
//
//	T of the prologue = T(noise/e2e/kk/renew, 03, card_I, card_R, SID, u32be(1)), or
//	                    T(e2e/kkhfs/renew, the same parts) as it is with a KEM
//	A, B              = the two messages of KK or KKhfs with an empty payload
//	part i            = record 290+i under the trees before, flags 05, the body
//	                    u32be(1) | u8(i) | A or B [363i : 363(i+1)]
//	hello             = record 300 under the new trees, body "hello"
//
// The values come from a Python implementation of the documented protocol (hashlib
// and hmac, X25519 and ChaCha20-Poly1305 of the cryptography package, ML-KEM from
// FIPS 203; Streebog, Kuznyechik, MGM and VKO from the standards), which first
// gave the values of the other two vector files
type renewalVector struct {
	name               string
	hybrid             bool
	suite              jcrypto.Suite
	msgA, msgB         string
	tagA, tagB         string
	sid, i2r, r2i      string
	mkI, mkR           string
	partsA, partsB     []string
	helloI, helloR     string
	transcript, length string
}

var renewalVectors = []renewalVector{
	{
		name: "c25519", hybrid: false, suite: jcrypto.SuiteC25519,
		transcript: "43c356c181e689320c174b7a399ca59d39411361ba8521ded73badd26a3597c8", length: "00000112",
		msgA:   "964b0a05161ffbb048b7ab52d28e8489a5a939d17a13440ff375890df3bf3660",
		msgB:   "9e07e0dc4e185a91969656ada30817858f2ccd152f0de66d529d8ebbcb2c882f",
		tagA:   "9e6ddfaeb21477deed9db3faa87639df",
		tagB:   "c4b62231b608a11f9ce6fe791ee5c71c",
		sid:    "f51305fbcfc3b1fa188d915d16d302ee640f0e4d28ad7caf0edaba10a8f6f67c",
		i2r:    "0df05be720d593f6bc05444fe7d731ae04605c09ef46e0af271e83b030eeef02",
		r2i:    "b54db97cb1bd89c7cf47cdf4c04c21232630230f7c342fbe9da3ea70a70af5bb",
		mkI:    "2dfce0e0c2f1d6a6eee50f026ebbe4c94be0b6c5b866336bfcba862eeb68b7b8",
		mkR:    "ba42ff03c879c14798815988f4c7510e9cb1eb4dbfbbe75a3302e58cd3b06e4e",
		helloI: "84eed2b14efc37549661d980a3004f9d009eb83a93d81a64e84a1099c23012d5",
		helloR: "92d554eca58d10861819aa39b12cf174c53441fe8c92ebb924b478c456f11189",
		partsA: []string{
			"4c580f7e0c6c5aba5e61ee7470d88b71c5dbb3bc0dd1aa2b4fd039d72f7b5cd3",
		},
		partsB: []string{
			"82037a8a1eee3056ae1d6dd1c9a14f3dee9ea934385fece4cdf9559238463a9f",
		},
	},
	{
		name: "gost", hybrid: false, suite: jcrypto.SuiteGOST,
		transcript: "a0eba8120b2ec5d162aa7cce2a8721ee3740066059f0561c1e8a8a0c201accc3", length: "00000150",
		msgA:   "5015cb2bd24e773498b1937d59e0c2c9df56438bc747ded9de3a091a545b602a",
		msgB:   "33d62e74157b9cb9a516a069aef3bba5a83d2aaebfe5fb5e803d733d03798daa",
		tagA:   "252a06ff7a71fc0834f0157a17869052",
		tagB:   "c3461afe03d03280cff9ea552739ad07",
		sid:    "7ed775a56039f561b4edbfb289241ae779b8254d25f5c67a05bfe7bff10f7874",
		i2r:    "89d700ef3b36e4ab5951ff194831818324e14f83412ace3294657a7572943287",
		r2i:    "124e0ae6480b113fa7de5f75341ad67e2d02c18168b6dd954cd6d1257f28d9f4",
		mkI:    "a41b042428cce025356377b3ebf1053e907be3a32e6fc15886607f654d2b897b",
		mkR:    "ef9959f5309c4a77faeb99a15b4c2d77afe154d0e5afea73e3819f8191088162",
		helloI: "d155d49fd2a6d045e486d6beeff88a0c7c00360487edf2a03fdfdc4e555c48a4",
		helloR: "4d182274ac19f1e2ed4076fca5c911547a1c534d0a7fe85e989752a63a43bddc",
		partsA: []string{
			"51184f37e6db3a32acfb55543634b2241e45604db9b7af0908247573006243ba",
		},
		partsB: []string{
			"c71e6da0825577c2e1a10eb14a85e336c285525376fb7e997129e6cbbf769708",
		},
	},
	{
		name: "c25519-mlkem1024", hybrid: true, suite: jcrypto.SuiteC25519,
		transcript: "dae39234574590fd0d8180534eea3b748f899a551671d90b802bde482b60cddf", length: "00000111",
		msgA:   "4f1348320cdf44fad38325b7bc1e350ea752d5b9723b5fc288c52acef062d58b",
		msgB:   "47a15f821ac1350e443733d3082ff2d3e2ceaa1e2096276f8e17f5a7901f52e9",
		tagA:   "7d0ebe0b1c691f0d71d23e5abc1eed3d",
		tagB:   "7dbbc509cafdaad10af991fb0d5b90ed",
		sid:    "51aa4ddc14242773da1b14a62349bd225f18e78c89862b6655e515db3a8afcb9",
		i2r:    "11a81d5d2f906234b483dd07ee4186b8da6c97a0742fb30a745419d8534f4c74",
		r2i:    "a322f29edd5bf4ef77e7dbb556ae4d85a02767bf2d2f4476b13e2db4fd4f20a0",
		mkI:    "ae14c70c482ceb6f60908a9d721ae6e57bd5595511c11a65ababdddd6032687d",
		mkR:    "6f7843698841148fb248a54696f7c6b17ce8e9673c7eadd507fb2875abac004b",
		helloI: "e470035b27cfc2756f152b0dd4fe1eb38e91fd6491dd6624ead55fb0f4b0c862",
		helloR: "3f57c1a62dd76f9ea40a21d56e60525544721a226d3e4b034f31839335735de1",
		partsA: []string{
			"4efe6e6d2f59f0f646aaa5fbd16c7431a3735e04fb7753db0e2ba5ffae200a88",
			"95d5604189e03d0417a9e77e03fabc1085f9542542f83cfefba968c68df0daff",
			"a9ac541b3a49fec23899c02cba6cd96515b106322520edaaf3743cf4f3bcbe67",
			"32cad82a03d03c5fd14dc06ab44f7e099e1f3f0fca38011b018d7a894f083d3c",
			"df3ac73a872d1cd08c9f4dd0054150eeeedfdd9f3ec9379b16af82598e45d820",
		},
		partsB: []string{
			"49cf5d6f9e27494824508f2426d45940038a1da7f1429088dba0adfd4cb37339",
			"982bde57379e020f27600eee1169483626662662b1d4f1c28c91b7f34e97f37e",
			"3d7dcf1596bf1e0eac1134b50e850ef1271bc30fb4fd2df2770b0c7cb9478169",
			"bd7b3364ac7a7800274e29b17b3acc31dc80959f2618f034f24e689e652983b7",
			"81e1052e580f1811fff3202f7e6fb761cafc3b91626bad54f678c7cf011fa5e0",
		},
	},
}

// draws for the check of the contact and the first handshake come from the
// provider, the renewal's own are fixed
func TestRenewalVectors(t *testing.T) {
	for _, v := range renewalVectors {
		t.Run(v.name, func(t *testing.T) {
			var sides [2]*Session
			var tps [2]*trackingProvider
			for i := range sides {
				var vs vectorSide
				if v.hybrid {
					vs = hybridSession(t, loadKEM(t), i == iniSide)
				} else {
					base := e2eVectors[slices.IndexFunc(e2eVectors, func(x e2eVector) bool { return x.suite == v.suite })]
					vs = vectorSession(t, noSigning{CryptoProvider: mustSuite(t, v.suite), t: t}, base, i == iniSide)
				}
				s := vs.s
				s.drop()
				fixed := vs.tp.CryptoProvider.(*fixedEphemeral)
				base := e2eVectors[slices.IndexFunc(e2eVectors, func(x e2eVector) bool { return x.suite == v.suite })]
				fixed.keys = [][2]string{{base.eI, base.EI}}
				if i == respSide {
					fixed.keys = [][2]string{{base.eR, base.ER}}
				}
				trees := [2]chain{}
				for d, first := range []byte{0x00, 0x40} {
					root, err := secmem.NewFrom(seqBytes(first, 32))
					if err != nil {
						t.Fatal(err)
					}
					if trees[d], err = s.newChain(byte(d+1), seqBytes(0x20, 32), root, 290); err != nil {
						t.Fatal(err)
					}
				}
				s.send, s.recv = trees[i], trees[1-i]
				s.established, s.confirmed, s.renew.heard, s.opt.RenewEvery = true, true, true, time.Minute
				sides[i], tps[i] = s, vs.tp
			}
			p := tps[0]
			// n parts of from reach to; the message as they carried it
			carry := func(from, to *Session, want []string) (msg []byte) {
				for i, h := range want {
					rec := sealDummy(t, from)
					if number(rec) != uint32(290+i) {
						t.Fatalf("part %d in record %d", i, number(rec))
					}
					checkHex(t, "a part", p.Hash(rec), h)
					mustReceive(t, to, rec, EventDummy)
				}
				return bytes.Clone(to.renew.in.msg)
			}
			ini, resp := sides[iniSide], sides[respSide]
			ini.Renew()
			a := carry(ini, resp, v.partsA)
			checkHex(t, "Hash(A)", p.Hash(a), v.msgA)
			checkHex(t, "the last tag of A", a[len(a)-16:], v.tagA)
			resp.Renew()
			b := carry(resp, ini, v.partsB)
			checkHex(t, "Hash(B)", p.Hash(b), v.msgB)
			checkHex(t, "the last tag of B", b[len(b)-16:], v.tagB)
			ini.Renew()
			ini.takeNumber(t, 300)
			hello := mustSeal(t, ini, "hello")
			checkHex(t, "Hash(hello i2r)", p.Hash(hello), v.helloI)
			mustReceive(t, resp, hello, EventMessage)
			resp.takeNumber(t, 300)
			hello = mustSeal(t, resp, "hello")
			checkHex(t, "Hash(hello r2i)", p.Hash(hello), v.helloR)
			mustReceive(t, ini, hello, EventMessage)
			for i, s := range sides {
				checkHex(t, "SID of the sending tree", s.send.sid, v.sid)
				checkHex(t, "SID of the receiving tree", s.recv.sid, v.sid)
				if s.stats.Renewals != 1 || s.stats.StepFailures != 0 {
					t.Fatalf("side %d: %+v", i, s.stats)
				}
				for what, k := range map[string]string{"i2r": v.i2r, "r2i": v.r2i, "mk_300 i2r": v.mkI, "mk_300 r2i": v.mkR} {
					if !tps[i].keys[k] {
						t.Errorf("side %d never derived %s", i, what)
					}
				}
				if !v.hybrid && !tps[i].hashes[v.transcript] {
					t.Errorf("side %d: another transcript", i)
				}
			}
			parts := append(slices.Clone(ini.prologue), seqBytes(0x20, 32), u32be(1))
			name := "noise/" + renewName
			if v.hybrid {
				name = exchangeHybridRenew
			}
			raw, err := jcrypto.TranscriptBytes(p.Suite(), name, parts...)
			if err != nil || hex.EncodeToString(p.Hash(raw)) != v.transcript || hex.EncodeToString(u32be(uint64(len(raw)))) != v.length {
				t.Fatalf("%v, a transcript of %d bytes", err, len(raw))
			}
		})
	}
}
