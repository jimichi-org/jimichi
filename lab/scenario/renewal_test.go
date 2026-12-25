package scenario

import (
	"errors"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
)

// a second a tick, so a minute is 60 records of each side
func copyConfig(kem e2e.KEM, role e2e.Role, phase Phase) CopyConfig {
	return CopyConfig{KEM: kem, Role: role, Phase: phase, Identity: true, RenewEvery: time.Minute, Period: time.Second, Delay: 2, Window: 200 * time.Second, Seed: 7}
}

func eachKEM(t *testing.T, run func(t *testing.T, p jcrypto.CryptoProvider, kem e2e.KEM, parts int)) {
	t.Helper()
	for _, c := range []struct {
		suite jcrypto.Suite
		kem   e2e.KEM
		parts int
	}{{jcrypto.SuiteC25519, e2e.KEMNone, 1}, {jcrypto.SuiteC25519, e2e.KEMMLKEM1024, 5}, {jcrypto.SuiteGOST, e2e.KEMNone, 1}} {
		p, err := suite.New(c.suite)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(c.suite.String()+"/"+c.kem.String(), func(t *testing.T) { run(t, p, c.kem, c.parts) })
	}
}

func mustCopy(t *testing.T, p jcrypto.CryptoProvider, c CopyConfig) CopyRun {
	t.Helper()
	got, err := CopyState(p, c)
	if err != nil {
		t.Fatalf("%v, %v: %v", c.Role, c.Phase, err)
	}
	return got
}

// by hand, k parts a message, L ticks to the peer, no messages. The attempt starts
// on tick 0 after the seal, its parts go on ticks 1 to k and are answered on k+L; the
// answer is whole on 2k+2L, after the seal of that tick; the first record under the
// new keys goes on 2k+2L+1 and comes on 2k+3L+1, where the responder switches before
// it seals; its record comes on 2k+4L+1 and ends the renewal, S = 2k+4L+1 ticks.
// So the last record under the old keys is the initiator's of tick 2k+2L and the
// responder's of 2k+3L, and the next renewal starts P after the end of this one.
//
// A copy of the initiator n ticks into its attempt, with the identity key, holds the
// next keys as well: its last own record is that of the next renewal, S+P+2k+2L-n.
// Without the identity key it is 2k+2L-n. The other side seals L ticks longer
func TestCopyKnownAnswers(t *testing.T) {
	const lag, pause = 2, 60
	eachKEM(t, func(t *testing.T, p jcrypto.CryptoProvider, kem e2e.KEM, k int) {
		s := 2*k + 4*lag + 1
		sec := func(n int) time.Duration { return time.Duration(n) * time.Second }
		c := copyConfig(kem, e2e.RoleInitiator, PhaseHandshake)
		with := mustCopy(t, p, c)
		c.Identity = false
		without := mustCopy(t, p, c)
		n := sec(2*k+2*lag) - without.Sent.Last
		if with.CopiedAt != without.CopiedAt || n < 0 || n >= sec(2*k+2*lag) {
			t.Fatalf("copies at %v and %v, the last own record without the identity key %v later", with.CopiedAt, without.CopiedAt, without.Sent.Last)
		}
		for _, x := range []struct {
			what string
			got  CopyRun
			last int
		}{{"with the identity key", with, s + pause + 2*k + 2*lag}, {"without it", without, 2*k + 2*lag}} {
			if x.got.RenewalWorst != sec(s) || x.got.Bound != sec(pause+2*s) || !x.got.WithinBound() {
				t.Errorf("%s: a renewal of %v, a bound of %v, want %v and %v; last %v", x.what, x.got.RenewalWorst, x.got.Bound, sec(s), sec(pause+2*s), x.got.Last())
			}
			if own, peer := sec(x.last)-n, sec(x.last+lag)-n; x.got.Sent.Last != own || x.got.Received.Last != peer {
				t.Errorf("%s: the last records %v and %v after the copy, want %v and %v", x.what, x.got.Sent.Last, x.got.Received.Last, own, peer)
			}
			// a record a second, each opened up to the last
			for _, r := range []CopyReach{x.got.Sent, x.got.Received} {
				if r.Records != 200 || r.LastRecords != int(r.Last/time.Second) || r.Opened != r.LastRecords {
					t.Errorf("%s: %+v", x.what, r)
				}
			}
		}
	})
}

// every cell of the set, messages included, and the control, which must open all
func TestCopyIsOutrun(t *testing.T) {
	eachKEM(t, func(t *testing.T, p jcrypto.CryptoProvider, kem e2e.KEM, _ int) {
		cells := []CopyConfig{
			copyConfig(kem, e2e.RoleInitiator, PhaseHandshake), copyConfig(kem, e2e.RoleResponder, PhaseNext),
			copyConfig(kem, e2e.RoleInitiator, PhaseRest), copyConfig(kem, e2e.RoleInitiator, PhaseNext), copyConfig(kem, e2e.RoleResponder, PhaseRest),
		}
		identities, controls := []bool{true, false}, []e2e.Role{e2e.RoleInitiator, e2e.RoleResponder}
		// the session is the same code on both suites, GOST costs tens of times more and
		// the race detector tens of times more again: there the known answers stand for it
		switch gost := p.Suite() == jcrypto.SuiteGOST; {
		case gost && underRace:
			t.Skip("GOST under the race detector")
		case gost && testing.Short():
			cells, identities, controls = cells[:2], identities[:1], controls[:1]
		}
		for _, c := range cells {
			c.MessageEvery = 3
			for _, identity := range identities {
				c.Identity = identity
				got := mustCopy(t, p, c)
				if !got.WithinBound() || got.Last() == 0 || got.OpenedAll() || got.Renewals < 2 {
					t.Errorf("%v, %v, identity key %v: %+v", c.Role, c.Phase, identity, got)
				}
				// only a copy with the next keys reaches past the renewal under way
				if past := got.Last() > c.RenewEvery+got.RenewalWorst/2; c.Phase == PhaseNext && !past {
					t.Errorf("%v, %v, identity key %v: the next keys are not in the copy: %+v", c.Role, c.Phase, identity, got)
				}
			}
		}
		for _, role := range controls {
			c := copyConfig(kem, role, PhaseRest)
			c.RenewEvery, c.MessageEvery = 0, 3
			got := mustCopy(t, p, c)
			if !got.OpenedAll() || got.Sent.Records != 200 || got.Received.Records != 200 || got.Renewals != 0 || got.Bound != 0 || got.WithinBound() {
				t.Errorf("the control, %v: %+v", role, got)
			}
		}
	})
}

// the keys are drawn anew in every run, the times follow the seed alone
func TestCopyRepeatsBySeed(t *testing.T) {
	p := c25519(t)
	c := copyConfig(e2e.KEMNone, e2e.RoleResponder, PhaseRest)
	a, b := mustCopy(t, p, c), mustCopy(t, p, c)
	if a != b {
		t.Fatalf("one seed gave %+v and %+v", a, b)
	}
	moments := map[time.Duration]bool{}
	for c.Seed = range 8 {
		got := mustCopy(t, p, c)
		moments[got.CopiedAt] = true
		// the old keys end when they end, whenever they were copied
		if end := got.CopiedAt + got.Sent.Last; end != a.CopiedAt+a.Sent.Last {
			t.Errorf("seed %d: the keys copied end at %v, those of another seed at %v", c.Seed, end, a.CopiedAt+a.Sent.Last)
		}
	}
	if len(moments) < 4 {
		t.Fatalf("8 seeds gave %d moments", len(moments))
	}
}

func copyRigOf(t *testing.T, c CopyConfig) *copyRig {
	t.Helper()
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	r, err := newCopyRig(c25519(t), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.close)
	return r
}

// it is the fresh draws that end the copy: a reader that is told them opens every
// record through the same renewals, so the reader would see a renewal that adds
// nothing
func TestCopyWithTheDrawsReadsOn(t *testing.T) {
	for _, kem := range []e2e.KEM{e2e.KEMNone, e2e.KEMMLKEM1024} {
		for _, role := range []e2e.Role{e2e.RoleInitiator, e2e.RoleResponder} {
			r := copyRigOf(t, copyConfig(kem, role, PhaseRest))
			r.reader.told = true
			got, err := r.run()
			if err != nil {
				t.Fatal(err)
			}
			if !got.OpenedAll() || got.WithinBound() || got.Renewals < 2 {
				t.Errorf("%v, %v: %+v", kem, role, got)
			}
		}
	}
}

// a reader whose state is not that of the side ends the run before the copy
func TestCopyRefusesAnotherState(t *testing.T) {
	r := copyRigOf(t, copyConfig(e2e.KEMNone, e2e.RoleInitiator, PhaseRest))
	for range 20 {
		if err := r.round(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.reader.s.SealDummy(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.run(); !errors.Is(err, ErrCopyRun) {
		t.Fatalf("a reader one record ahead: %v", err)
	}
}

func TestCopyConfigRefusals(t *testing.T) {
	good := copyConfig(e2e.KEMMLKEM1024, e2e.RoleInitiator, PhaseRest)
	for name, change := range map[string]func(*CopyConfig){
		"no role":                       func(c *CopyConfig) { c.Role = 0 },
		"no phase":                      func(c *CopyConfig) { c.Phase = 0 },
		"a responder in a handshake":    func(c *CopyConfig) { c.Role, c.Phase = e2e.RoleResponder, PhaseHandshake },
		"the next keys, no renewal":     func(c *CopyConfig) { c.Phase, c.RenewEvery = PhaseNext, 0 },
		"no period":                     func(c *CopyConfig) { c.Period = 0 },
		"no delay":                      func(c *CopyConfig) { c.Delay = 0 },
		"messages at a negative step":   func(c *CopyConfig) { c.MessageEvery = -1 },
		"a pause of less than 40 ticks": func(c *CopyConfig) { c.RenewEvery = 39 * time.Second },
		"a negative pause":              func(c *CopyConfig) { c.RenewEvery = -time.Minute },
		"no window":                     func(c *CopyConfig) { c.Window = 0 },
	} {
		c := good
		change(&c)
		if _, err := CopyState(c25519(t), c); !errors.Is(err, ErrCopyConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// 2(P + S) with S = 2 x 5 + 4 x 2 + 1 = 19 ticks is 158 s
	short := good
	short.Window = 158*time.Second - 1
	if _, err := CopyState(c25519(t), short); !errors.Is(err, ErrCopyRun) {
		t.Errorf("a window below twice the pause and a renewal: %v", err)
	}
	short.Window = 158 * time.Second
	if _, err := CopyState(c25519(t), short); err != nil {
		t.Errorf("a window of twice the pause and a renewal: %v", err)
	}
	if _, err := CopyState(nil, good); err == nil {
		t.Error("no provider was taken")
	}
}
