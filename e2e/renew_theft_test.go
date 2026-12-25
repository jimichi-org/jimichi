package e2e

import (
	"fmt"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

// what a copy of the memory of a client is good for once access to it is lost.
// The classes and the bounds are those of docs/en/CRYPTO.md, "Renewal of the keys"

const testEvery = 10 * time.Second

// GOST costs tens of times c25519, and the race detector tens of times more. The
// session is the same code on both, so the longest matrices are smaller or left
// out there. The run without the detector, a step of its own in CI, has them whole
func isGOST(p jcrypto.CryptoProvider) bool { return p.Suite() == jcrypto.SuiteGOST }
func costly(p jcrypto.CryptoProvider) bool { return underRace && isGOST(p) }

func skipCostly(t *testing.T, p jcrypto.CryptoProvider) {
	t.Helper()
	if costly(p) {
		t.Skip("a long run of GOST under the race detector")
	}
}

// ticks of one renewal in this rig, from its start to the switch of the
// initiator's receiving side. By hand, k parts a message and a record that comes L
// ticks after it was sealed: started on tick 0 after the seal, the parts go on
// ticks 1 to k, the last comes on k+L and is answered there; the answer goes on
// k+L+1 to 2k+L and is whole on 2k+2L; the first record under the new keys goes on
// 2k+2L+1, comes on 2k+3L+1, and the one of the responder sealed right then comes
// on 2k+4L+1
func renewalTicks(s *Session, lag int) int {
	return 2*stepCount(s.renewalSize()) + 4*lag + 1
}

// copies of either side at every tick of a renewal and at some between two. The
// copy holds the identity key as well. It reads until the next renewal ends, or
// the one after if one was under way, and nothing later
func TestACopyOfTheMemoryIsOutrun(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		skipCostly(t, p)
		lags, drains, inside, outside := []int{1, 3, 5, 10}, []int{0, 4}, 1, 5
		switch {
		case testing.Short() && isGOST(p):
			lags, drains, inside, outside = []int{2}, []int{0}, 6, 40
		case testing.Short() || underRace:
			lags, outside = []int{1, 5}, 40
		case isGOST(p):
			lags, inside, outside = []int{1, 5}, 5, 25
		}
		for _, lag := range lags {
			for _, drain := range drains {
				t.Run(fmt.Sprintf("lag %d, drain %d", lag, drain), func(t *testing.T) {
					r := newRenewRig(t, p, testEvery, 200*time.Millisecond, nil)
					r.lag, r.drain = lag, drain
					r.start()
					r.renewed(1)
					want := time.Duration(renewalTicks(r.ini(), lag)) * r.beat
					if got := r.ini().Stats().RenewalWorst; drain == 0 && got != want {
						t.Fatalf("a renewal took %v, want %v", got, want)
					}
					start, _ := r.renewals()
					for i := 0; ; i++ {
						n, _ := r.renewals()
						rest := r.ini().renew.idle() && r.resp().renew.idle()
						if n > start && rest {
							break
						}
						if step := map[bool]int{false: inside, true: outside}[rest]; i%step == 0 {
							r.steal(iniSide, r.clock.Now())
							r.steal(respSide, r.clock.Now())
						}
						r.round()
					}
					r.renewed(start + 4)
					worst := r.ini().Stats().RenewalWorst
					rest, middle := 0, 0
					for _, th := range r.thieves {
						bound := testEvery + worst
						if th.middle {
							bound += worst
							middle++
						} else {
							rest++
						}
						if th.read == 0 {
							t.Fatalf("side %d, tick %d: the copy read nothing, so it shows nothing", th.side, th.from)
						}
						if th.span() > bound {
							t.Fatalf("side %d, in the middle %v: read a record sealed %v after the copy, want at most %v", th.side, th.middle, th.span(), bound)
						}
					}
					if middle < 4 || rest < 2 {
						t.Fatalf("%d copies between renewals and %d within one", rest, middle)
					}
					for i, s := range r.s {
						if st := s.Stats(); st.Handshakes != 1 || st.StepFailures+st.Lost+st.Late+st.Bad+st.Stale+st.Expired != 0 {
							t.Fatalf("side %d: %+v", i, st)
						}
					}
				})
			}
		}
	})
}

// the control: without renewals the same copy reads every record to the end
func TestACopyReadsOnWithoutRenewals(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		r := newRenewRig(t, p, 0, 200*time.Millisecond, nil)
		r.start()
		a, b := r.steal(iniSide, r.clock.Now()), r.steal(respSide, r.clock.Now())
		r.run(30 * time.Second)
		if want := r.tick; a.last != want || b.last != want || a.missed+b.missed != 0 {
			t.Fatalf("the copies read up to ticks %d and %d of %d", a.last, b.last, want)
		}
		if i, q := r.renewals(); i+q != 0 {
			t.Fatal("a renewal nobody asked for")
		}
	})
}

// what the operating system's generator holds may tell a copy the draws of the
// next minute. The first renewal whose draws come later ends it: with a pause of
// 10 s that is not the second one
func TestTheDrawsOfTheNextMinuteAreKnown(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		skipCostly(t, p)
		for _, every := range []time.Duration{time.Minute, testEvery} {
			for side := range 2 {
				t.Run(fmt.Sprintf("%v, side %d", every, side), func(t *testing.T) {
					beat := 200 * time.Millisecond
					if isGOST(p) && every == time.Minute {
						beat = time.Second
					}
					r := newRenewRig(t, p, every, beat, nil)
					r.start()
					r.renewed(1)
					known := r.clock.Now().Add(time.Minute)
					th := r.steal(side, known)
					start, _ := r.renewals()
					var first uint64
					r.until("a renewal with draws the copy does not know", 5*time.Minute, func() bool {
						n, _ := r.renewals()
						first = n - start
						return r.ini().renew.idle() && r.ini().bornAt.After(known)
					})
					r.renewed(start + first + 2)
					bound := time.Minute + every + 2*r.ini().Stats().RenewalWorst
					if th.span() > bound || first < 2 || every == testEvery && (first < 4 || th.span() < time.Minute) {
						t.Fatalf("read a record sealed %v after the copy, want at most %v; renewal %d ended it", th.span(), bound, first)
					}
				})
			}
		}
	})
}

// the mailbox keeps the responder's records under the old keys and hands the
// initiator one in 80 s, then the switch right before the initiator's keys end:
// the initiator seals under the keys copied at the responder as long as it can.
// Their age runs from the message they came from, not from the switch
func TestAnyDelayEndsWithTheAgeOfTheKeys(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		skipCostly(t, p)
		for _, middle := range []bool{false, true} {
			t.Run(map[bool]string{false: "after the switch", true: "with the next keys built"}[middle], func(t *testing.T) {
				r := newRenewRig(t, p, time.Minute, time.Second, nil)
				r.start()
				life := time.Minute + RenewDeadline
				var old, fresh []sent
				hold := false
				r.wire = func(to int, it sent) []sent {
					switch {
					case !hold:
						return []sent{it}
					case to == respSide && r.resp().stats.Renewals == 0 && len(old) < 14:
						// the responder stays under the old keys for that long
						return nil
					case to == respSide:
						return []sent{it}
					case r.resp().stats.Renewals == 0:
						old = append(old, it)
					default:
						fresh = append(fresh, it)
					}
					return nil
				}
				r.until("the next keys at the responder", 5*time.Minute, func() bool { return r.resp().renew.recv.slots != nil })
				var th *thief
				if middle {
					th = r.steal(respSide, r.clock.Now())
				}
				r.until("the switch of the initiator", 5*time.Minute, func() bool { return r.ini().renew.recv.slots != nil })
				hold = true
				r.until("the switch of the responder", 5*time.Minute, func() bool { return r.resp().stats.Renewals == 1 })
				if th == nil {
					th = r.steal(respSide, r.clock.Now())
				}
				stolen := string(r.resp().recv.sid)
				first := r.ini().bornAt
				made := r.ini().renew.madeAt
				switched := false
				for r.ini().epoch == 0 && r.clock.Now().Sub(first) < 3*life {
					age := r.clock.Now().Sub(first)
					switch {
					case !switched && age > life-5*time.Second:
						r.queue[iniSide] = append(r.queue[iniSide], fresh[0])
						fresh, switched = fresh[1:], true
					case r.ini().fetches >= 80 && len(r.queue[iniSide]) == 0 && !switched && len(old) > 0:
						r.queue[iniSide] = append(r.queue[iniSide], old[0])
						old = old[1:]
					case r.ini().fetches >= 80 && len(r.queue[iniSide]) == 0 && switched:
						r.queue[iniSide] = append(r.queue[iniSide], fresh[0])
						fresh = fresh[1:]
					}
					if r.ini().sids()[stolen] && r.clock.Now().Sub(made) > life {
						t.Fatal("keys past their age")
					}
					r.round()
				}
				if !switched || r.ini().stats.Renewals != 1 || r.ini().stats.Expired != 1 || r.ini().stats.Stale != 0 {
					t.Fatalf("switched %v, %+v", switched, r.ini().stats)
				}
				if th.span() > life || th.span() < life-2*time.Minute {
					t.Fatalf("read a record sealed %v after the copy, want at most %v and about as much; %+v %+v", th.span(), life, r.ini().stats, r.resp().stats)
				}
			})
		}
	})
}

// a copy of the initiator with its handshake under way: the mailbox holds the
// first message back until just before the initiator's keys end, and the responder
// builds keys from it that live as long again
func TestADelayedRenewalEndsAfterTwoLives(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		skipCostly(t, p)
		r := newRenewRig(t, p, time.Minute, time.Second, nil)
		r.start()
		r.renewed(1)
		life := time.Minute + RenewDeadline
		blocked := false
		var kept []sent
		r.wire = func(to int, it sent) []sent {
			switch {
			case to != respSide:
				return []sent{it}
			case it.rec[0] != kindData, blocked && it.part:
				return nil
			case r.resp().stats.Renewals > 1:
				kept = append(kept, it)
				return nil
			}
			return []sent{it}
		}
		blocked = true
		r.until("an attempt", 2*time.Minute, func() bool { return r.ini().renew.hs != nil })
		th := r.steal(iniSide, r.clock.Now())
		// messages keep the responder from going stale while the parts are held back
		for r.resp().stats.Renewals < 2 {
			if r.tick%20 == 0 {
				r.say(iniSide, "m", 1)
			}
			blocked = r.clock.Now().Sub(r.ini().bornAt) < life-40*time.Second
			r.round()
			if r.ini().epoch != 0 {
				t.Fatal("the initiator started over before its renewal")
			}
		}
		blocked = true
		built := r.resp().bornAt
		for r.resp().stats.Expired == 0 {
			if r.tick%80 == 0 && len(kept) > 0 {
				r.queue[respSide] = append(r.queue[respSide], kept[0])
				kept = kept[1:]
			}
			if r.tick%20 == 0 {
				r.say(iniSide, "m", 1)
			}
			r.round()
			if r.clock.Now().Sub(built) > life+time.Minute || r.resp().stats.Stale != 0 {
				t.Fatalf("the responder %v after its keys were made: %+v", r.clock.Now().Sub(built), r.resp().stats)
			}
		}
		if th.span() > 2*life || th.span() < life+10*time.Minute {
			t.Fatalf("read a record sealed %v after the copy, want at most %v and more than one life", th.span(), 2*life)
		}
	})
}

// a mailbox that drops one part of every pass, with messages on every tick, and
// one that goes silent: neither keeps the keys past their age, and a handshake
// follows as soon as records come through
func TestNoRenewalEndsTheKeys(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		skipCostly(t, p)
		for _, silent := range []bool{false, true} {
			t.Run(map[bool]string{false: "a part dropped", true: "silence"}[silent], func(t *testing.T) {
				beat := time.Second
				// silence longer than the stale bound restarts the handshake before the age
				// does, unless the bound is out of the way
				r := newRenewRig(t, p, time.Minute, beat, func(o *Options) {
					if silent {
						o.StaleFetches = 1 << 20
					}
				})
				r.start()
				r.renewed(1)
				drop, dropped := true, 0
				r.wire = func(to int, it sent) []sent {
					if drop && (silent || it.part && to == respSide && r.ini().renew.out.pos == 1%stepCount(r.ini().renewalSize())) {
						dropped++
						return nil
					}
					return []sent{it}
				}
				var old [2]string
				at := [2]time.Time{r.ini().bornAt, r.resp().bornAt}
				for i, s := range r.s {
					old[i] = string(s.recv.sid)
				}
				life := time.Minute + RenewDeadline
				// the responder takes a new handshake when its keys are close to their end,
				// so either may end them
				for r.ini().stats.Expired == 0 || r.resp().sids()[old[respSide]] {
					if !silent {
						r.say(r.tick%2, "x", 1)
						for i := range r.bodies {
							r.bodies[i] = r.bodies[i][max(0, len(r.bodies[i])-3):]
						}
					}
					r.round()
					for i, s := range r.s {
						if age := r.clock.Now().Sub(at[i]); age >= life && s.sids()[old[i]] {
							t.Fatalf("side %d holds keys made %v ago", i, age)
						}
						if s.sids()[old[i]] && s.stats.Handshakes != 1 {
							t.Fatalf("side %d: %+v", i, s.stats)
						}
					}
					if r.tick > 3000 {
						t.Fatal("the keys never ended")
					}
				}
				if n, _ := r.renewals(); n != 1 || dropped < 10 {
					t.Fatalf("%d renewals, %d records dropped", n, dropped)
				}
				drop = false
				r.bodies = [2][]string{}
				r.wantTalk("after", 3*time.Minute)
			})
		}
	})
}

// whoever holds the identity key as well and substitutes records stays in the
// conversation through every renewal: the bound of the claim, #160
func TestAnActiveHolderOfTheIdentityStays(t *testing.T) {
	eachSuite(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		r := newRenewRig(t, p, testEvery, 200*time.Millisecond, nil)
		r.start()
		r.renewed(1)
		// the copy takes the place of the initiator on the wire
		stand := r.copyOf(iniSide, r.clock.Now())
		out := r.s[iniSide]
		r.s[iniSide] = stand
		start := r.resp().stats.Renewals
		r.until("renewals with the copy", 5*time.Minute, func() bool { return r.resp().stats.Renewals >= start+3 })
		r.wantTalk("stand", time.Minute)
		if r.resp().stats.Handshakes != 1 || r.resp().stats.Bad != 0 {
			t.Fatalf("%+v", r.resp().stats)
		}
		r.s[iniSide] = out
	})
}
