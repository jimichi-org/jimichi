package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/exec"
	"runtime/metrics"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/mailbox"
)

// serveNode under the policy keymem until the start line is out and during has
// returned; gives the log
func serveUnder(t *testing.T, keymem string, every time.Duration, during func()) string {
	t.Helper()
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := secmem.ParsePolicy(keymem)
	if err != nil {
		t.Fatal(err)
	}
	was := secmem.CurrentPolicy()
	defer func() { _ = secmem.SetPolicy(was) }()
	if err := secmem.SetPolicy(policy); err != nil {
		t.Fatal(err)
	}
	cfg := config{listen: "127.0.0.1:0", info: "127.0.0.1:0", stats: "127.0.0.1:0", exit: exitMailbox, mailbox: mailbox.DefaultLimits(), descriptorTTL: time.Hour,
		keymem: keymem, secret: policy.Secret, sweepEvery: every}
	var out logBuffer
	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- serveNode(p, cfg, log.New(&out, "", 0), stop) }()
	for limit := time.Now().Add(5 * time.Second); !strings.Contains(out.String(), "relay listening"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(limit) {
			t.Fatalf("the node did not start: %q", out.String())
		}
	}
	during()
	stop <- os.Interrupt
	if err := <-done; err != nil {
		t.Fatalf("serveNode = %v", err)
	}
	return out.String()
}

// the start line says whether the operations with keys run under Secret and how
// often the node sweeps, which is never without secret and zero together or on
// a build that cannot erase
func TestRelaySaysSecretAndSweep(t *testing.T) {
	erases := "0s"
	if secmem.SecretAvailable() {
		erases = "10s"
	}
	for _, c := range []struct {
		keymem string
		every  time.Duration
		want   string
	}{
		{"all", 10 * time.Second, "secret=on, sweep_every=" + erases + ","},
		{"all", 0, "secret=on, sweep_every=0s,"},
		{"offheap,dontdump,zero", 10 * time.Second, "secret=off, sweep_every=0s,"},
		{"offheap,dontdump,secret", 10 * time.Second, "secret=on, sweep_every=0s,"},
	} {
		out := serveUnder(t, c.keymem, c.every, func() {})
		if want := "keymem=" + c.keymem + ", lockall=off, " + c.want; !strings.Contains(out, want) {
			t.Errorf("no %q in the start line: %q", want, out)
		}
	}
}

// a node without a single circuit sweeps by its clock, and one with the period
// at zero does not
func TestNodeSweepsByTheClock(t *testing.T) {
	serveUnder(t, "all", 5*time.Millisecond, func() {
		before := forcedCollections()
		if !secmem.SecretAvailable() {
			time.Sleep(100 * time.Millisecond)
			if got := forcedCollections() - before; got != 0 {
				t.Errorf("%d collections on a build that cannot erase", got)
			}
			return
		}
		for limit := time.Now().Add(10 * time.Second); forcedCollections() < before+3; time.Sleep(time.Millisecond) {
			if time.Now().After(limit) {
				t.Fatalf("%d sweeps in 10 s at a period of 5 ms", forcedCollections()-before)
			}
		}
	})
	serveUnder(t, "all", 0, func() {
		before := forcedCollections()
		time.Sleep(100 * time.Millisecond)
		if got := forcedCollections() - before; got != 0 {
			t.Errorf("%d collections with the sweep off", got)
		}
	})
}

// on a build without runtime/secret the relay refuses the measure before it
// makes a key or opens a port, in one line that names the experiment and the
// list to pass instead; for the default of the relay that list keeps lockall
func TestRelayRefusesSecretWithoutTheExperiment(t *testing.T) {
	if secmem.SecretAvailable() {
		t.Skip("the build has runtime/secret")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], relayArgs("-harden=false", "-keymem", "zero,secret")...)
	cmd.Env = append(os.Environ(), asRelay+"=1")
	raw, _ := cmd.CombinedOutput()
	out := string(raw)
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || strings.Count(out, "\n") != 1 ||
		!strings.Contains(out, "GOEXPERIMENT=runtimesecret") || !strings.HasSuffix(out, "pass -keymem zero\n") {
		t.Fatalf("%v, want code 1 and the one line of secret:\n%s", cmd.ProcessState, out)
	}

	var cfg config
	registerFlags(flag.NewFlagSet("relay", flag.ContinueOnError), &cfg)
	policy, err := secmem.ParsePolicy(cfg.keymem)
	if err != nil {
		t.Fatal(err)
	}
	if err := secmem.RequireSecret(policy); err == nil || !strings.HasSuffix(err.Error(), "pass -keymem offheap,lock,dontdump,zero,lockall") {
		t.Fatalf("the default %s: %v, want a list with lockall", cfg.keymem, err)
	}
}

func forcedCollections() uint64 {
	s := []metrics.Sample{{Name: "/gc/cycles/forced:gc-cycles"}}
	metrics.Read(s)
	return s[0].Value.Uint64()
}

// one sweep when a replaced onion key is released and one when the ring closes,
// none for a rotation that releases nothing, and none at all with the sweep off
// or on a build that cannot erase
func TestReleasedOnionKeyIsSwept(t *testing.T) {
	policy := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(policy) })
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{true, false} {
		want := uint64(0)
		if on && secmem.SecretAvailable() {
			want = 1
		}
		f := newFixture(t, jcrypto.SuiteC25519)
		f.rotating(t, 3*time.Hour)
		if on {
			f.n.sweep = secmem.Sweep
		}
		step := func(what string, do func(), want uint64) {
			t.Helper()
			before := forcedCollections()
			do()
			if got := forcedCollections() - before; got != want {
				t.Fatalf("sweep %v: %s forced %d collections, want %d", on, what, got, want)
			}
		}
		step("a node with nothing due", f.n.rotateIfDue, 0)
		f.clock.advance(3 * time.Hour)
		step("a rotation", f.n.rotateIfDue, 0)
		if f.n.onionEpoch() != 1 {
			t.Fatal("the node did not rotate")
		}
		f.clock.advance(f.n.onion.grace)
		step("the release of the replaced key", f.n.rotateIfDue, want)
		step("the end of the node", f.n.closeOnion, want)
	}
}

// the sweep comes once the pages of the released key are gone, so what is left
// of it on the heap is garbage by then, and with mu free
func TestSweepComesAfterTheRelease(t *testing.T) {
	for _, how := range []string{"the replaced key", "the end of the node"} {
		f := newFixture(t, jcrypto.SuiteC25519)
		priv, pub, err := f.p.GenerateEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		f.rotatingFrom(t, 3*time.Hour, priv, pub)
		sweeps := 0
		f.n.sweep = func() {
			sweeps++
			if priv.Bytes() != nil {
				t.Errorf("%s: swept while the key was held", how)
			}
			if !f.n.mu.TryLock() {
				t.Errorf("%s: swept with the node locked", how)
				return
			}
			f.n.mu.Unlock()
		}
		if how == "the end of the node" {
			f.n.closeOnion()
		} else {
			f.clock.advance(3 * time.Hour)
			f.n.rotateIfDue()
			if priv.Bytes() == nil || sweeps != 0 {
				t.Fatalf("%s: gone or swept %d times at the rotation", how, sweeps)
			}
			f.clock.advance(f.n.onion.grace)
			f.n.rotateIfDue()
		}
		if sweeps != 1 {
			t.Errorf("%s: %d sweeps, want 1", how, sweeps)
		}
		f.n.sweep = nil
	}
}

func TestSweepFlag(t *testing.T) {
	for _, c := range []struct {
		every time.Duration
		ok    bool
	}{{0, true}, {time.Second, true}, {-time.Second, false}} {
		if err := checkSweep(c.every); (err == nil) != c.ok {
			t.Errorf("-sweep-every %v: %v", c.every, err)
		}
	}
}
