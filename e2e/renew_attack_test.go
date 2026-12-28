package e2e

import (
	"slices"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// what whoever copied the trees, the next trees or a handshake under way does
// with them at the mailbox, without the identity key

func stranger(t testing.TB, p jcrypto.CryptoProvider) *Identity {
	t.Helper()
	return newIdentity(t, p)
}

// the first message of an attempt far ahead, made by a holder of the trees who
// has no identity key: the responder refuses it, keeps the next keys and the
// number of the attempt, and the renewal goes on, at rest and after the initiator
// has switched already
func TestAStrangersRenewalTakesNoPlace(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		forged := func(r *renewRig, attempt uint32) []byte {
			hs, err := r.copyOf(iniSide, time.Time{}).under(t, stranger(t, p)).newRenewal(attempt)
			if err != nil {
				t.Fatal(err)
			}
			defer hs.Close()
			msg, err := hs.WriteMessage(nil)
			if err != nil {
				t.Fatal(err)
			}
			return msg
		}
		t.Run("at rest", func(t *testing.T) {
			r := newRenewRig(t, p, time.Minute, 200*time.Millisecond, nil)
			r.start()
			r.renewed(1)
			r.run(StepRetry)
			attempt, start := r.resp().renew.attempt, r.resp().stats.Renewals
			for i, chunk := range partsOf(forged(r, attempt+6)) {
				r.swap(iniSide, partInner(attempt+6, i, chunk))
			}
			r.run(time.Second)
			if st := r.resp().stats; st.StepFailures != 1 || r.resp().renew.attempt != attempt || !r.resp().renew.idle() {
				t.Fatalf("attempt %d, was %d; %+v", r.resp().renew.attempt, attempt, st)
			}
			r.renewed(start + 1)
			r.wantTalk("on", time.Minute)
			if i, q := r.ini().stats, r.resp().stats; i.Handshakes+q.Handshakes != 2 || i.StepFailures != 0 || q.StepFailures != 1 {
				t.Fatalf("%+v %+v", i, q)
			}
		})
		t.Run("after the switch of the initiator", func(t *testing.T) {
			r := newRenewRig(t, p, time.Minute, 200*time.Millisecond, nil)
			r.start()
			var twin *Session
			for r.ini().renew.recv.slots == nil {
				if r.resp().renew.recv.slots != nil {
					twin = r.copyOf(iniSide, time.Time{})
				}
				r.round()
			}
			// the last record of the initiator under the old tree had the number of the
			// copy; the ones after it stay with the mailbox for a while
			attempt, next := r.resp().renew.attempt, string(r.resp().renew.recv.sid)
			msg := forged(r, attempt+6)
			twin.takeNumber(t, twin.send.n+1)
			for i, chunk := range partsOf(msg) {
				r.queue[respSide] = append(r.queue[respSide], sent{rec: sealRaw(t, twin, partInner(attempt+6, i, chunk)), at: r.tick + 1})
			}
			var kept []sent
			r.wire = func(to int, it sent) []sent {
				if to == iniSide {
					return []sent{it}
				}
				kept = append(kept, it)
				return nil
			}
			r.run(StepRetry + time.Second)
			if q := &r.resp().renew; r.resp().stats.StepFailures != 1 || q.attempt != attempt || string(q.recv.sid) != next || q.send.slots == nil || q.out.msg == nil {
				t.Fatalf("attempt %d, was %d; %+v", q.attempt, attempt, r.resp().stats)
			}
			r.wire = nil
			r.queue[respSide] = append(r.queue[respSide], kept[len(kept)-1])
			r.renewed(1)
			r.wantTalk("on", time.Minute)
			if i, q := r.ini().stats, r.resp().stats; i.Handshakes+q.Handshakes != 2 || i.StepFailures != 0 || q.StepFailures != 1 {
				t.Fatalf("%+v %+v", i, q)
			}
		})
	})
}

// an answer that does not open closes the handshake of the initiator: the next
// attempt has another number and another message, and comes no sooner than the
// retry. The session goes on under the keys it had
func TestAForgedAnswerCostsOneAttempt(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		r := newRenewRig(t, p, time.Minute, 200*time.Millisecond, nil)
		r.start()
		r.until("an answer", 2*time.Minute, func() bool { return r.resp().renew.out.msg != nil })
		attempt, sid := r.ini().renew.attempt, string(r.ini().send.sid)
		count := stepCount(r.ini().renewalSize())
		garbage := seqBytes(1, r.ini().renewalSize())
		for i, chunk := range partsOf(garbage) {
			r.swap(respSide, partInner(attempt, i, chunk))
		}
		r.until("the answer read", 10*time.Second, func() bool { return r.ini().stats.StepFailures == 1 })
		failed := r.clock.Now()
		if r.ini().renew.hs != nil || r.ini().renew.recv.slots != nil || string(r.ini().send.sid) != sid || r.ini().epoch != 0 {
			t.Fatalf("%d parts: something of the attempt is left", count)
		}
		r.until("another attempt", time.Minute, func() bool { return r.ini().renew.hs != nil })
		if took := r.clock.Now().Sub(failed); took < StepRetry || r.ini().renew.attempt != attempt+1 {
			t.Fatalf("attempt %d %v after attempt %d failed", r.ini().renew.attempt, took, attempt)
		}
		r.renewed(1)
		r.wantTalk("on", time.Minute)
		if i, q := r.ini().stats, r.resp().stats; i.Handshakes+q.Handshakes != 2 || i.StepFailures != 1 || q.StepFailures != 0 {
			t.Fatalf("%+v %+v", i, q)
		}
	})
}

// the copy holds the handshake of the initiator, so it answers as the responder.
// The initiator goes over to its keys, but the next renewal needs s_R, so the
// conversation ends with the age of those keys and a handshake with the real
// responder follows
func TestAStolenHandshakeEndsWithItsKeys(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		skipCostly(t, p)
		r := newRenewRig(t, p, time.Minute, time.Second, nil)
		r.start()
		r.renewed(1)
		r.until("an attempt", 2*time.Minute, func() bool { return r.ini().renew.hs != nil })
		stolen := r.clock.Now()
		// what the copy has of the handshake, ck after es and ss and h, is what the
		// responder has once it read the message
		fake := r.copyOf(respSide, time.Time{})
		msg := r.ini().renew.out.msg
		fake.renew.in = incoming{}
		for i, chunk := range partsOf(msg) {
			fake.renew.in.add(r.ini().renew.attempt, i, len(msg), chunk)
		}
		fake.renew.readAt = time.Time{}
		fake.Renew()
		if fake.renew.recv.slots == nil {
			t.Fatal("no answer from the stolen handshake")
		}
		fake.under(t, stranger(t, p))
		real := r.s[respSide]
		r.s[respSide] = fake
		life := time.Minute + RenewDeadline
		r.until("the end of the keys", life+time.Minute, func() bool { return r.ini().stats.Expired == 1 })
		if took := r.clock.Now().Sub(stolen); took > life+r.beat || r.ini().stats.Renewals != 2 || r.ini().stats.Stale != 0 {
			t.Fatalf("%v after the copy: %+v", took, r.ini().stats)
		}
		r.s[respSide] = real
		r.queue = [2][]sent{}
		r.wantTalk("back", 3*time.Minute)
	})
}

// the copy holds the next keys of the responder and sends the first record under
// them: the responder goes over to it, but the next first message needs s_I
func TestStolenNextKeysEndWithTheirAge(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		skipCostly(t, p)
		r := newRenewRig(t, p, time.Minute, time.Second, nil)
		r.start()
		r.renewed(1)
		r.until("the next keys", 2*time.Minute, func() bool { return r.resp().renew.recv.slots != nil })
		stolen := r.clock.Now()
		loot := r.copyOf(respSide, time.Time{})
		fake := r.copyOf(iniSide, time.Time{}).under(t, stranger(t, p))
		fake.send.release()
		fake.recv.release()
		fake.renew.release()
		fake.send, fake.recv = loot.renew.recv.copy(t), loot.renew.send.copy(t)
		fake.send.n, fake.recv.n = r.resp().recv.n+uint64(len(r.queue[respSide]))+1, fake.recv.from
		fake.renew = renewal{attempt: r.resp().renew.attempt, heard: true, since: r.clock.Now(), pause: time.Minute}
		// the draws of the real initiator are of no use to it
		fake.p = p
		real := r.s[iniSide]
		r.s[iniSide] = fake
		life := time.Minute + RenewDeadline
		r.until("the responder over to the copy", time.Minute, func() bool { return r.resp().stats.Renewals == 2 })
		r.until("the end of the keys", life+time.Minute, func() bool { return r.resp().stats.Expired == 1 })
		if took := r.clock.Now().Sub(stolen); took > life+r.beat || r.resp().stats.Renewals != 2 || r.resp().stats.StepFailures == 0 {
			t.Fatalf("%v after the copy: %+v", took, r.resp().stats)
		}
		r.s[iniSide] = real
		r.queue = [2][]sent{}
		r.wantTalk("back", 4*time.Minute)
	})
}

// a holder of the trees who can put into the queues makes every renewal fail: a
// false first part ahead of the real one, a part of an attempt far ahead, or a
// record far ahead by its number, which makes the initiator's own late once it
// has switched. The stolen keys end with their age all the same, the old
// receiving tree of an initiator that waits for the switch among them
func TestRenewalsThatNeverCompleteDoNotProlongTheKeys(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		skipCostly(t, p)
		for _, how := range []string{"false parts", "an attempt far ahead", "numbers far ahead"} {
			t.Run(how, func(t *testing.T) {
				r := newRenewRig(t, p, time.Minute, time.Second, nil)
				r.start()
				r.renewed(1)
				twin := r.copyOf(iniSide, time.Time{})
				stolen := string(r.ini().send.sid)
				born := [2]time.Time{r.ini().bornAt, r.resp().bornAt}
				seal := func(n uint64, inner []byte) []byte {
					twin.takeNumber(t, n)
					return sealRaw(t, twin, inner)
				}
				count := stepCount(r.ini().renewalSize())
				ahead := uint64(0)
				attack := true
				r.wire = func(to int, it sent) []sent {
					if to != respSide || !attack || it.rec[0] != kindData {
						return []sent{it}
					}
					n, first := uint64(number(it.rec)), it.part && r.ini().renew.out.pos == 1%count
					switch {
					case how == "false parts" && first:
						it.rec = seal(n, partInner(r.ini().renew.attempt, 0, seqBytes(9, min(stepChunk, r.ini().renewalSize()))))
					case how == "an attempt far ahead" && first:
						it.rec = seal(n, partInner(1<<20+r.ini().renew.attempt, 0, seqBytes(9, min(stepChunk, r.ini().renewalSize()))))
					case how == "numbers far ahead" && r.ini().renew.recv.slots != nil:
						// one a minute, so the responder hears of the initiator
						if r.tick%60 == 0 || ahead == 0 {
							ahead = max(ahead, r.resp().recv.n) + 2000
							return []sent{{rec: seal(ahead, rawInner(flagDummy, 0, nil, 0)), at: it.at}, it}
						}
					}
					return []sent{it}
				}
				life := time.Minute + RenewDeadline
				waited := false
				for r.ini().sids()[stolen] || r.resp().sids()[stolen] {
					r.round()
					waited = waited || r.ini().renew.recv.slots != nil
					for i, s := range r.s {
						if age := r.clock.Now().Sub(born[i]); age >= life && s.sids()[stolen] {
							t.Fatalf("side %d holds the stolen keys %v after they were made; %+v", i, age, s.stats)
						}
					}
				}
				if r.ini().stats.Renewals != 1 || r.ini().stats.Expired != 1 || waited != (how == "numbers far ahead") {
					t.Fatalf("switched %v, %+v", waited, r.ini().stats)
				}
				if how == "false parts" && r.resp().stats.StepFailures == 0 {
					t.Fatalf("%+v", r.resp().stats)
				}
				attack = false
				r.wantTalk("after", 4*time.Minute)
			})
		}
	})
}

// a kk1 the mailbox never handed out is in no ring. A responder whose keys are
// halfway to their end takes it, though the copy knows that handshake and s_I:
// no message is sealed until the initiator shows it holds the session
func TestAWithheldKK1ReadsNoMessage(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		skipCostly(t, p)
		for _, late := range []bool{false, true} {
			t.Run(map[bool]string{false: "to young keys", true: "to old keys"}[late], func(t *testing.T) {
				r := newRenewRig(t, p, time.Minute, time.Second, nil)
				withheld := message(t, newSession(t, p, r.ini().self, r.resp().self.Card(), Options{Now: r.clock.Now}))
				r.start()
				r.wire = func(to int, it sent) []sent {
					if it.part {
						return nil
					}
					return []sent{it}
				}
				half := time.Minute + RenewDeadline/2
				for age := time.Duration(0); ; age = r.clock.Now().Sub(r.resp().bornAt) {
					if !late && age >= half-10*time.Second || late && age >= half {
						break
					}
					if r.tick%20 == 0 {
						r.say(iniSide, "i", 1)
						r.say(respSide, "r", 1)
					}
					r.round()
				}
				err := feed(t, r.resp(), withheld)
				if !late {
					wantErr(t, "a kk1 to keys not yet halfway", err, ErrRefusedHandshake)
					return
				}
				if err != nil || r.resp().stats.Handshakes != 2 || r.resp().epoch != 2 || r.resp().CanSealReal() {
					t.Fatalf("%v, %+v", err, r.resp().stats)
				}
				r.wire = nil
				said := r.say(respSide, "secret", 5)
				for r.ini().stats.Handshakes == 1 {
					r.round()
					if len(r.bodies[respSide]) < len(said) {
						t.Fatal("a message sealed before a record of the initiator opened")
					}
					if r.tick > 2000 {
						t.Fatal("the initiator never started over")
					}
				}
				r.until("the messages", 3*time.Minute, func() bool { return r.heard(iniSide, said) })
			})
		}
	})
}

// the initiator erases its keys first and its new kk1 must not wait for the end
// of the responder's: past half the deadline it is taken at once, before that
// after the responder has gone stale
func TestTheHandshakeAfterTheEndOfTheKeys(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		skipCostly(t, p)
		for _, c := range []struct {
			// how long the first message is held back, so the responder's next keys are
			// younger; 50 ticks are 10 s at the default period
			hold, limit time.Duration
		}{{0, 50 * time.Second}, {9 * time.Minute, 160 * time.Second}} {
			r := newRenewRig(t, p, time.Minute, time.Second, nil)
			r.start()
			r.renewed(1)
			r.until("an attempt", 2*time.Minute, func() bool { return r.ini().renew.hs != nil })
			// a part of every pass is dropped both ways, first until the hold is over and
			// then the answer for good
			began := r.clock.Now()
			r.wire = func(to int, it sent) []sent {
				if it.part && (to == iniSide || c.hold == 0 || r.clock.Now().Sub(began) < c.hold) {
					return nil
				}
				return []sent{it}
			}
			for r.ini().stats.Expired == 0 {
				if r.tick%20 == 0 {
					r.say(iniSide, "i", 1)
					r.say(respSide, "r", 1)
				}
				r.round()
			}
			if built := r.resp().renew.recv.slots != nil; built != (c.hold > 0) {
				t.Fatalf("held %v: next keys at the responder %v", c.hold, built)
			}
			r.bodies = [2][]string{}
			r.until("a session both hold", c.limit, func() bool {
				return r.ini().State() == StateEstablished && r.resp().State() == StateConfirmed && r.resp().stats.Handshakes == 2
			})
			r.wantTalk("after", time.Minute)
		}
	})
}

// a KEM key past the modulus of FIPS 203 opens and has no answer: the attempt is
// spent, or the responder would read it again on every pass
func TestABadKEMKeySpendsTheAttempt(t *testing.T) {
	r := newRenewRigOf(t, [2]jcrypto.CryptoProvider{&badKEMKey{CryptoProvider: hybrid(t), from: 2}, hybrid(t)}, time.Minute, 200*time.Millisecond, nil)
	r.start()
	r.until("the attempt read", 2*time.Minute, func() bool { return r.resp().stats.StepFailures == 1 })
	if q := &r.resp().renew; q.attempt != 1 || !q.idle() {
		t.Fatalf("attempt %d, idle %v", q.attempt, q.idle())
	}
	r.run(time.Minute)
	if st := r.resp().stats; st.StepFailures != 1 || st.Renewals != 0 || st.Handshakes != 1 {
		t.Fatalf("%+v", st)
	}
	r.wantTalk("on", time.Minute)
}

// every KEM key from the given one on has a coefficient of 4095
type badKEMKey struct {
	jcrypto.CryptoProvider
	from, made int
}

func (p *badKEMKey) GenerateKEM() (*secmem.Buffer, []byte, error) {
	seed, pub, err := p.CryptoProvider.GenerateKEM()
	if p.made++; err == nil && p.made >= p.from {
		pub = slices.Clone(pub)
		pub[0], pub[1] = 0xff, 0xff
	}
	return seed, pub, err
}
