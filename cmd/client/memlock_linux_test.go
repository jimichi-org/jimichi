//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jimichi-org/jimichi/conversation"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/vault"
	"github.com/jimichi-org/jimichi/vault/profile"
)

// a client process started by the tests below runs main under the soft limit
// this names; it is set before main starts, as a pod's limit would be
const asBoundClient = "JIMICHI_TEST_MEMLOCK"

func init() {
	v := os.Getenv(asBoundClient)
	if v == "" {
		return
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		panic(err)
	}
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		panic(err)
	}
	lim.Cur = min(n, lim.Max)
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		panic(err)
	}
}

// a process that may lock without the bound, with CAP_IPC_LOCK, has nothing
// to measure: one page under a soft limit of one page must not lock twice
func lockingIsBounded(t *testing.T) bool {
	t.Helper()
	var was unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &was); err != nil {
		t.Fatal(err)
	}
	if was.Max < minPeerMemlock {
		t.Skipf("RLIMIT_MEMLOCK hard limit %d is below the minimum %d", was.Max, minPeerMemlock)
	}
	before := secmem.CurrentPolicy()
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = secmem.SetPolicy(before) }()
	page := uint64(os.Getpagesize())
	lim := unix.Rlimit{Cur: page, Max: was.Max}
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &was); err != nil {
			t.Errorf("RLIMIT_MEMLOCK not restored: %v", err)
		}
	}()
	var taken []*secmem.Buffer
	defer func() {
		for _, b := range taken {
			b.Release()
		}
	}()
	for range 3 {
		b, err := secmem.New(1)
		if err != nil {
			return true
		}
		taken = append(taken, b)
	}
	return false
}

// the least number of pages beyond the ones already locked with which op runs:
// each try gets a fresh scenario and one page more
func pagesToRun(t *testing.T, scenario func() (op func() error)) int {
	t.Helper()
	var was unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &was); err != nil {
		t.Fatal(err)
	}
	page := os.Getpagesize()
	for k := range 12 {
		op := scenario()
		lim := unix.Rlimit{Cur: uint64(lockedPages(t)+k) * uint64(page), Max: was.Max}
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
			t.Fatal(err)
		}
		err := op()
		if back := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &was); back != nil {
			t.Fatal(back)
		}
		if err == nil {
			return k
		}
		if !errors.Is(err, secmem.ErrNotLocked) {
			t.Fatal(err)
		}
	}
	t.Fatal("no peak within 12 pages")
	return 0
}

func lockedPages(t *testing.T) int {
	t.Helper()
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if rest, ok := strings.CutPrefix(line, "VmLck:"); ok {
			kb, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "kB")))
			if err != nil {
				t.Fatal(err)
			}
			return kb << 10 / os.Getpagesize()
		}
	}
	t.Fatal("no VmLck")
	return 0
}

// an agreement of the initiator that fails once on demand, so its renewal starts
// over
type balky struct {
	jcrypto.CryptoProvider
	refuse bool
}

func (p *balky) refused() bool { was := p.refuse; p.refuse = false; return was }

func (p *balky) Agree(priv *secmem.Buffer, pub []byte, ctx jcrypto.Context) (*secmem.Buffer, error) {
	if p.refused() {
		return nil, errEntryRefuses
	}
	return p.CryptoProvider.Agree(priv, pub, ctx)
}

func (p *balky) NoiseDH(priv *secmem.Buffer, pub []byte) (*secmem.Buffer, error) {
	if p.refused() {
		return nil, errEntryRefuses
	}
	return p.CryptoProvider.NoiseDH(priv, pub)
}

// the share of a session in minPeerMemlock, the identity apart: the two trees it
// holds and 5 of the handshake that replaces it, 6 on GOST and 8 in the hybrid
// one. The initiator of that one takes 9, but has no trees by then. In a hybrid
// renewal it has them, so there the end of one is the peak. A descent adds 3 to the
// trees, so it is never one
func TestSessionPeakOfLockedPages(t *testing.T) {
	if !lockingIsBounded(t) {
		t.Skip("locked memory is not bounded by RLIMIT_MEMLOCK here")
	}
	before := secmem.CurrentPolicy()
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		suite jcrypto.Suite
		kem   e2e.KEM
		// what the initiator holds while it waits for kk2: e_I and ck, with a KEM
		// a message key and the seed as well
		waiting, want int
	}{
		{jcrypto.SuiteC25519, e2e.KEMNone, 2, 7},
		{jcrypto.SuiteC25519, e2e.KEMMLKEM1024, 4, 11},
		{jcrypto.SuiteGOST, e2e.KEMNone, 2, 8},
	} {
		t.Run(c.suite.String()+"/"+c.kem.String(), func(t *testing.T) {
			p := provider(t, c.suite)
			own := &balky{CryptoProvider: p}
			now := time.Now()
			a, b := newPeerIDOf(t, p, c.kem, testMailbox), newPeerIDOf(t, p, c.kem, testMailbox)
			if bytes.Compare(a.card.Static, b.card.Static) > 0 {
				a, b = b, a
			}
			var open []*e2e.Session
			session := func(self, peer peerID) (*e2e.Session, error) {
				s, err := e2e.NewSession(own, self.id, peer.card, e2e.Options{StaleFetches: 1, RenewEvery: time.Minute, Now: func() time.Time { return now }})
				if err == nil {
					open = append(open, s)
				}
				return s, err
			}
			fresh := func() (ini, resp *e2e.Session) {
				for _, s := range open {
					s.Close()
				}
				open = nil
				ini, err := session(a, b)
				must(err)
				resp, err = session(b, a)
				must(err)
				return ini, resp
			}
			// the message of from goes to the other side up to its last record
			message := func(from, to *e2e.Session) (last []byte) {
				records := 1
				if c.kem != e2e.KEMNone {
					records = 5
				}
				for i := range records {
					rec, _ := from.Handshake()
					if last = rec; i < records-1 {
						_, err := to.Receive(rec)
						must(err)
					}
				}
				return last
			}
			shake := func(ini, resp *e2e.Session) {
				_, err := resp.Receive(message(ini, resp))
				must(err)
				_, err = ini.Receive(message(resp, ini))
				must(err)
			}
			receive := func(s *e2e.Session, rec []byte) func() error {
				return func() error { _, err := s.Receive(rec); return err }
			}
			seal := func(s *e2e.Session) []byte {
				rec, err := s.SealDummy()
				must(err)
				return rec
			}
			// a piece of a renewal fails without an error of its own
			piece := func(s *e2e.Session) func() error {
				return func() error {
					failed := s.Stats().StepFailures
					if s.Renew(); s.Stats().StepFailures > failed {
						return secmem.ErrNotLocked
					}
					return nil
				}
			}
			// the initiator is about to start a renewal
			due := func() (ini, resp *e2e.Session) {
				ini, resp = fresh()
				shake(ini, resp)
				must(receive(resp, seal(ini))())
				must(receive(ini, seal(resp))())
				now = now.Add(time.Minute)
				return ini, resp
			}
			// starts one and hands the whole message to the other side
			parts := func(from, to *e2e.Session) {
				from.Renew()
				for _, part := from.Due(); part; _, part = from.Due() {
					must(receive(to, seal(from))())
				}
			}
			answered := func() (ini, resp *e2e.Session) {
				ini, resp = due()
				parts(ini, resp)
				parts(resp, ini)
				return ini, resp
			}
			// held is what the side holds of the session when the step begins
			peak := 0
			for _, step := range []struct {
				name     string
				held     int
				scenario func() func() error
			}{
				{"kk1 written", 0, func() func() error {
					fresh()
					return func() error { _, err := session(a, b); return err }
				}},
				{"kk1 taken", 0, func() func() error {
					ini, resp := fresh()
					return receive(resp, message(ini, resp))
				}},
				{"kk1 taken over a stale session", 2, func() func() error {
					ini, resp := fresh()
					shake(ini, resp)
					resp.Fetched()
					again, err := session(a, b)
					must(err)
					return receive(resp, message(again, resp))
				}},
				{"kk2 taken", c.waiting, func() func() error {
					ini, resp := fresh()
					_, err := resp.Receive(message(ini, resp))
					must(err)
					return receive(ini, message(resp, ini))
				}},
				{"the first seal, its leaf not prepared", 2, func() func() error {
					ini, resp := fresh()
					shake(ini, resp)
					return func() error { _, err := ini.SealDummy(); return err }
				}},
				{"the first record taken, after a gap", 2, func() func() error {
					ini, resp := fresh()
					shake(ini, resp)
					for range 5 {
						seal(ini)
					}
					return receive(resp, seal(ini))
				}},
				{"a renewal started", 2, func() func() error {
					ini, _ := due()
					return piece(ini)
				}},
				{"a renewal answered", 2, func() func() error {
					ini, resp := due()
					parts(ini, resp)
					return piece(resp)
				}},
				{"a renewal finished", 2 + c.waiting, func() func() error {
					ini, _ := answered()
					return piece(ini)
				}},
				{"the next attempt answered over the next trees", 4, func() func() error {
					ini, resp := answered()
					own.refuse = true
					ini.Renew()
					now = now.Add(e2e.StepRetry)
					parts(ini, resp)
					return piece(resp)
				}},
				{"kk1 taken over the next trees", 4, func() func() error {
					_, resp := answered()
					resp.Fetched()
					again, err := session(a, b)
					must(err)
					return receive(resp, message(again, resp))
				}},
				{"the first record under the next trees", 4, func() func() error {
					ini, resp := answered()
					ini.Renew()
					return receive(resp, seal(ini))
				}},
			} {
				k := pagesToRun(t, step.scenario)
				t.Logf("%s: %d pages held and %d more", step.name, step.held, k)
				peak = max(peak, step.held+k)
			}
			for _, s := range open {
				s.Close()
			}
			if peak != c.want {
				t.Fatalf("a session peaks at %d pages, want %d", peak, c.want)
			}
		})
	}
}

// a conversation locks 23 pages for its outbox when it starts and none after
// that, however full the outbox is; one page short of them it does not start
func TestTheOutboxLocksItsPagesAtTheStart(t *testing.T) {
	if !lockingIsBounded(t) {
		t.Skip("locked memory is not bounded by RLIMIT_MEMLOCK here")
	}
	const pages = 23
	before := secmem.CurrentPolicy()
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	p := provider(t, jcrypto.SuiteC25519)
	own := newPeerID(t, p, testMailbox)
	start := func() (*conversation.Conversation, error) {
		return conversation.Start(conversation.Config{
			Provider: p, Self: own.id, Fetch: own.f,
			First: &fakeCircuit{replies: make(chan []byte)},
			Dial:  func(context.Context) (conversation.Circuit, error) { return nil, errEntryRefuses },
			Rate:  time.Second,
		})
	}
	held := lockedPages(t)
	conv, err := start()
	if err != nil {
		t.Fatal(err)
	}
	if got := lockedPages(t) - held; got != pages {
		t.Fatalf("an empty outbox locks %d pages, want %d", got, pages)
	}
	for range conversation.DefaultOutbox + 1 {
		if err := conv.Send(make([]byte, e2e.MaxBody)); err != nil {
			t.Fatal(err)
		}
	}
	if got := conv.Stats().OutboxDropped; got != 1 {
		t.Fatalf("%d messages dropped of one past the depth", got)
	}
	if got := lockedPages(t) - held; got != pages {
		t.Fatalf("a full outbox locks %d pages, want %d", got, pages)
	}
	conv.Close()
	if got := lockedPages(t); got != held {
		t.Fatalf("%d pages locked after the end, %d before the start", got, held)
	}

	var was unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &was); err != nil {
		t.Fatal(err)
	}
	for _, room := range []int{pages - 1, pages} {
		lim := unix.Rlimit{Cur: uint64((held + room) * os.Getpagesize()), Max: was.Max}
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
			t.Fatal(err)
		}
		conv, err := start()
		if back := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &was); back != nil {
			t.Fatal(back)
		}
		if conv != nil {
			conv.Close()
		}
		if (err == nil) != (room == pages) || err != nil && !errors.Is(err, secmem.ErrNotLocked) {
			t.Fatalf("with room for %d pages: %v", room, err)
		}
	}
}

// two clients at the minimum of the binary, each in a process of its own with
// every key memory measure on: both start, are introduced, hold a handshake,
// talk and renew their keys without a page they could not lock
func TestPeersTalkAtTheMemlockMinimum(t *testing.T) {
	if !lockingIsBounded(t) {
		t.Skip("locked memory is not bounded by RLIMIT_MEMLOCK here")
	}
	suites := []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST}
	if testing.Short() {
		suites = suites[:1]
	}
	for _, s := range suites {
		t.Run(s.String(), func(t *testing.T) {
			bed := newPeerBed(t, s)
			env := []string{asBoundClient + "=" + strconv.Itoa(minPeerMemlock), reportEveryVar + "=" + bed.reportEvery().String()}
			interval := (messageTicks * bed.rate).String()
			every := max(minRenewEvery, 40*bed.rate)
			talk := []string{"-interval", interval, "-count", "3", "-respond", "-renew-every", every.String()}
			a, b := bed.start(t, "a", env, talk...), bed.start(t, "b", env, talk...)
			bed.introduce(t, a, b)
			bed.wait(t, "three round trips each", bed.legs(handshakeLegs+2)+3*messageTicks, func() bool {
				return roundTrips(a.out.String()) >= 3 && roundTrips(b.out.String()) >= 3
			})
			renewed := regexp.MustCompile(` renewals=[1-9]\d* step_failures=0 expired=0 `)
			bed.wait(t, "a renewal", bed.legs(8)+ticksOf(every, bed.rate), func() bool {
				return renewed.MatchString(a.out.String()) && renewed.MatchString(b.out.String())
			})
			time.Sleep(200 * time.Millisecond)
			for _, pr := range []*peerProc{a, b} {
				out := pr.out.String()
				if pr.exited() || strings.Contains(out, "secmem: ") || strings.Contains(out, "not locked") {
					t.Fatalf("%s ran short of locked memory:\n%s", pr.name, out)
				}
			}
		})
	}
}

// the same with the outbox of one client full: both lose their circuit, build
// new ones and go on talking
func TestPeersWithAFullOutboxTalkAtTheMemlockMinimum(t *testing.T) {
	if !lockingIsBounded(t) {
		t.Skip("locked memory is not bounded by RLIMIT_MEMLOCK here")
	}
	suites := []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST}
	if testing.Short() {
		suites = suites[:1]
	}
	full := regexp.MustCompile(` outbox_dropped=[1-9]`)
	for _, s := range suites {
		t.Run(s.String(), func(t *testing.T) {
			bed := newPeerBed(t, s)
			env := []string{asBoundClient + "=" + strconv.Itoa(minPeerMemlock), reportEveryVar + "=" + bed.reportEvery().String()}
			// sixteen messages a tick against the one a tick carries: 256 are
			// waiting after some 17 ticks
			a := bed.start(t, "a", env, "-interval", (bed.rate / 16).String(), "-count", "320", "-respond")
			b := bed.start(t, "b", env, "-interval", "0", "-respond")
			bed.introduce(t, a, b)
			bed.wait(t, "a full outbox", bed.legs(handshakeLegs)+20, func() bool { return full.MatchString(a.out.String()) })
			for _, g := range bed.gates {
				g.cut()
			}
			bed.wait(t, "both circuits ended", 10, func() bool {
				return strings.Contains(a.out.String(), " circuit closed") && strings.Contains(b.out.String(), " circuit closed")
			})
			for _, g := range bed.gates {
				g.open()
			}
			seen := roundTrips(a.out.String())
			bed.wait(t, "round trips over new circuits", bed.legs(4)+ticksOf(3*time.Second, bed.rate), func() bool {
				return roundTrips(a.out.String()) >= seen+3 && strings.Contains(b.out.String(), " circuit rebuilt ")
			})
			for _, pr := range []*peerProc{a, b} {
				out := pr.out.String()
				if pr.exited() || strings.Contains(out, "secmem: ") || strings.Contains(out, "not locked") {
					t.Fatalf("%s ran short of locked memory:\n%s", pr.name, out)
				}
			}
		})
	}
}

// a limit one byte under the minimum is refused by the check, before the
// identity and before any request
func TestPeerUnderTheMemlockMinimumNamesTheLimit(t *testing.T) {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	if lim.Max < minPeerMemlock {
		t.Skipf("RLIMIT_MEMLOCK hard limit %d is below the minimum %d", lim.Max, minPeerMemlock)
	}
	bed := newPeerBed(t, jcrypto.SuiteC25519)
	pr := bed.start(t, "under", []string{asBoundClient + "=" + strconv.Itoa(minPeerMemlock-1)})
	select {
	case <-pr.done:
	case <-time.After(30 * time.Second):
		t.Fatal("the client did not exit")
	}
	out := pr.out.String()
	if code := pr.cmd.ProcessState.ExitCode(); code != 1 || !strings.Contains(out, "RLIMIT_MEMLOCK is "+strconv.Itoa(minPeerMemlock-1)+" bytes") {
		t.Fatalf("exit code %d:\n%s", code, out)
	}
	if strings.Contains(out, "card_hash=") || bed.info.requests.Load() != 0 {
		t.Fatalf("an identity or a request before the check:\n%s", out)
	}
}

// a -vault client at the minimum with every key memory measure on: an init
// of two volumes whose second checks its contact as the initiator, a first
// write that fails before the link so that its repeat runs while the
// handshake does, talk, a restart, the unlock and talk again, without a page
// it could not lock. In the second case the circuit is gone by then as well,
// and the repeat runs while the client waits for the answer of a new link
func TestVaultPeerTalksAtTheMemlockMinimum(t *testing.T) {
	if !lockingIsBounded(t) {
		t.Skip("locked memory is not bounded by RLIMIT_MEMLOCK here")
	}
	suites := []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST}
	if testing.Short() {
		suites = suites[:1]
	}
	for _, s := range suites {
		for _, rebuilding := range []bool{false, true} {
			t.Run(s.String()+map[bool]string{false: "/a standing circuit", true: "/a circuit being rebuilt"}[rebuilding], func(t *testing.T) {
				for attempt := 1; !vaultAtTheMinimum(t, s, rebuilding); attempt++ {
					if attempt == 3 {
						t.Fatal("three vaults in a row drew no initiator's side")
					}
				}
			})
		}
	}
}

// false when the vault drew no initiator's side: no fresh client landed above
// its key (u^24 at key position u, 1/25 over u), or the second volume took the
// responder's side of its check (about 2^-9 with a decoy key starting 0xff);
// three fresh vaults all miss with about 0.042^3 = 7e-5
func vaultAtTheMinimum(t *testing.T, s jcrypto.Suite, rebuilding bool) bool {
	bed := newPeerBed(t, s)
	// a restart recovers in about 4 min at the default stale bound
	stale := max(3*time.Second, 40*bed.rate)
	env := []string{asBoundClient + "=" + strconv.Itoa(minPeerMemlock), staleAfterVar + "=" + stale.String()}
	vaultEnv := append([]string{cheapStretchVar + "=1", failFirstWriteVar + "=1"}, env...)
	talk := []string{"-interval", (messageTicks * bed.rate).String(), "-count", "0", "-respond", "-handshake-timeout", stale.String()}
	path := vaultPath(t)
	decoy := highCard(t, bed.p, bed.addrs[2])
	const decoyPassword = "another password"
	vaultArgs := append([]string{"-vault", path}, talk...)

	a := bed.start(t, "a", vaultEnv, vaultArgs...)
	adminA := a.locked(t)
	mustCall(t, http.MethodPut, adminA+"/vault/init", vaultPassword+"\n\n"+decoyPassword+"\n"+decoy.String()+"\n", http.StatusNoContent)
	cardA := vaultCard(t, adminA)
	b, textB, ok := peerAbove(t, bed, cardA, env, talk)
	if !ok {
		a.terminate(t)
		return false
	}
	if code, text := httpCall(t, http.MethodPut, adminA+"/contact", textB); code != http.StatusInternalServerError || text != notWritten+"write\n" {
		t.Fatalf("the first write: %d %q", code, text)
	}
	// the initiator's handshake starts at the pin and waits for kk2, which b
	// cannot send before its own pin, so the write repeats over a handshake. A
	// repeat during a renewal takes more and is only a sum, see minPeerMemlock
	if st := vaultStatus(t, adminA); st.State != "handshaking" {
		t.Fatalf("the write repeats in the state %s", st.State)
	}
	if rebuilding {
		for _, g := range bed.gates {
			g.cut()
		}
		// both clients had a circuit and dial a new entry link each
		for limit := time.Now().Add(maxWait); ; time.Sleep(5 * time.Millisecond) {
			waiting := 0
			for _, g := range bed.gates {
				waiting += g.waiting()
			}
			if waiting >= 2 {
				break
			}
			if time.Now().After(limit) {
				t.Fatalf("%d links wait for an answer, want one of each client:\n%s", waiting, a.out.String())
			}
		}
	}
	mustCall(t, http.MethodPut, adminA+"/contact", textB, http.StatusNoContent)
	if rebuilding {
		for _, g := range bed.gates {
			g.open()
		}
	}
	if st := vaultStatus(t, adminA); st.State != "handshaking" || st.Container != containerWritten {
		t.Fatalf("after the repeat: %+v", st)
	}
	if n := strings.Count(a.out.String(), " vault written\n"); n != 1 {
		t.Fatalf("%d writes:\n%s", n, a.out.String())
	}
	mustCall(t, http.MethodPut, "http://"+b.admin(t)+"/contact", cardA.String(), http.StatusNoContent)
	if !secondChecksAsInitiator(t, bed.p, path, decoyPassword, decoy) {
		a.terminate(t)
		b.terminate(t)
		return false
	}

	short := func(pr *peerProc) {
		t.Helper()
		out := pr.out.String()
		if pr.exited() || strings.Contains(out, "secmem: ") || strings.Contains(out, "not locked") || strings.Contains(out, "memory") {
			t.Fatalf("%s ran short of locked memory:\n%s", pr.name, out)
		}
	}
	talked := func(admin string, from int, wait time.Duration) {
		t.Helper()
		for limit := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
			if vaultStatus(t, admin).RoundTrips >= 3 && roundTrips(b.out.String()) >= from+3 {
				return
			}
			short(a)
			if time.Now().After(limit) {
				t.Fatal("no three round trips each")
			}
		}
	}
	talked(adminA, 0, maxWait)
	short(a)
	short(b)
	a.terminate(t)

	a = bed.start(t, "a again", vaultEnv, vaultArgs...)
	adminA = a.locked(t)
	mustCall(t, http.MethodPut, adminA+"/vault/unlock", vaultPassword+"\n", http.StatusNoContent)
	// the other side refuses the fresh kk1 while its confirmed session lasts,
	// so the recovery takes up to its stale timeout plus a handshake
	talked(adminA, roundTrips(b.out.String()), stale+maxWait)
	time.Sleep(200 * time.Millisecond)
	short(a)
	short(b)
	return true
}

// a client b whose key is above the one of own, so that own takes the
// initiator's side; false when 24 fresh keys all land below own
func peerAbove(t *testing.T, bed *peerBed, own e2e.Card, env, args []string) (*peerProc, string, bool) {
	t.Helper()
	for range 24 {
		b := bed.start(t, "b", env, args...)
		text, _ := b.card(t, bed.p)
		card, err := e2e.ParseCard(text)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Compare(own.Static, card.Static) < 0 {
			return b, text, true
		}
		b.terminate(t)
	}
	return nil, "", false
}

// a card whose key starts with 0xff, so that a volume holding it as its
// contact almost surely checks it as the initiator
func highCard(t *testing.T, p jcrypto.CryptoProvider, mailboxAddr string) e2e.Card {
	t.Helper()
	for range 1 << 13 {
		priv, pub, err := p.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		priv.Release()
		if pub[0] != 0xff {
			continue
		}
		c := newPeerID(t, p, mailboxAddr).card
		c.Static = pub
		return c
	}
	t.Fatal("no key that starts with 0xff")
	return e2e.Card{}
}

// the role of the second volume in the check of its contact, by the order of
// the keys: the initiator's key is the lower
func secondChecksAsInitiator(t *testing.T, p jcrypto.CryptoProvider, path, password string, contact e2e.Card) bool {
	t.Helper()
	pw, err := secmem.NewFrom([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	defer pw.Release()
	v, err := vault.Open(cheapStretch{CryptoProvider: p}, path, pw)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	pr, err := profile.Parse(p, v)
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	if !bytes.Equal(pr.Contact.Bytes(), contact.Bytes()) {
		t.Fatal("the second volume holds another contact")
	}
	return bytes.Compare(pr.Card.Static, contact.Static) < 0
}
