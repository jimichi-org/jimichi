package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/pki"
	"github.com/jimichi-org/jimichi/relay"
)

func TestValuesAreValidated(t *testing.T) {
	good := peerFlags{mode: modeImmediate, rate: 200 * time.Millisecond, count: 1, interval: time.Second, missing: 1}
	for _, c := range []struct {
		name   string
		change func(*peerFlags)
		// the flag the refusal starts with, empty when the values pass
		want string
	}{
		{"the defaults", func(*peerFlags) {}, ""},
		{"fixed", func(f *peerFlags) { f.mode = modeFixed }, ""},
		{"fixed at the least rate", func(f *peerFlags) { f.mode, f.rate = modeFixed, 1 }, ""},
		{"immediate reads no rate", func(f *peerFlags) { f.rate = 0 }, ""},
		{"immediate with cover and jitter", func(f *peerFlags) { f.cover, f.jitter = time.Second, time.Millisecond }, ""},
		{"endless without a pause", func(f *peerFlags) { f.count, f.interval, f.missing = 0, 0, 0 }, ""},
		{"no mode", func(f *peerFlags) { f.mode = "" }, "-mode"},
		{"a capital letter", func(f *peerFlags) { f.mode = "Fixed" }, "-mode"},
		{"the name of the library", func(f *peerFlags) { f.mode = "constant" }, "-mode"},
		{"fixed without a rate", func(f *peerFlags) { f.mode, f.rate = modeFixed, 0 }, "-rate"},
		{"fixed with a negative rate", func(f *peerFlags) { f.mode, f.rate = modeFixed, -time.Millisecond }, "-rate"},
		{"fixed with cover of its own", func(f *peerFlags) { f.mode, f.cover = modeFixed, time.Second }, "-cover"},
		{"negative cover", func(f *peerFlags) { f.cover = -1 }, "-cover"},
		{"negative jitter", func(f *peerFlags) { f.jitter = -1 }, "-jitter"},
		{"negative count", func(f *peerFlags) { f.count = -1 }, "-count"},
		{"negative interval", func(f *peerFlags) { f.interval = -1 }, "-interval"},
		{"negative missing", func(f *peerFlags) { f.missing = -1 }, "-missing"},
	} {
		f := good
		c.change(&f)
		err := checkValues(f)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.HasPrefix(err.Error(), c.want+" ")) {
			t.Errorf("%s: %v, want a refusal of %q", c.name, err, c.want)
		}
	}
}

// three hops leave 444 bytes in a cell on either suite, 4 of them for the
// number of the message
func TestMessageHasToFitTheChain(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p := provider(t, s)
		if err := checkMessage(p, 3, strings.Repeat("x", 440)); err != nil {
			t.Errorf("%s: 440 bytes: %v", s, err)
		}
		if err := checkMessage(p, 3, strings.Repeat("x", 441)); err == nil || !strings.HasPrefix(err.Error(), "-message: ") {
			t.Errorf("%s: 441 bytes: %v", s, err)
		}
	}
}

// the process itself, in both modes: status 2, the flag or the place named, no
// argument repeated and no connection to any listed node
func TestBadCommandLineEndsTheClientBeforeTheNetwork(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialled := make(chan string, 64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialled <- c.RemoteAddr().String()
			_ = c.Close()
		}
	}()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	nodes := "127.0.0.1:" + port + ",127.0.0.2:" + port + ",127.0.0.3:" + port
	base := []string{"-nodes", nodes, "-fixed-chain", "-info-port", port, "-auth=false", "-harden=false", "-keymem", "none"}
	const secret = "relay-secret.example:9000"
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"a switch with its value apart", []string{"-consistency", "true", "-mode", "fixed"}, "argument 11 is not a flag"},
		{"a stray address", []string{secret}, "argument 10 is not a flag"},
		{"a stray argument with -peer", []string{"-peer", secret}, "argument 11 is not a flag"},
		{"an unknown mode", []string{"-mode", "Fixed"}, "-mode "},
		{"no rate", []string{"-mode", "fixed", "-rate", "0"}, "-rate "},
		{"negative cover", []string{"-cover=-50ms"}, "-cover "},
		{"cover beside the schedule", []string{"-mode", "fixed", "-cover", "50ms"}, "-cover "},
		{"negative count", []string{"-count=-1"}, "-count "},
		{"a message past the cell", []string{"-message", strings.Repeat("x", 441)}, "-message: "},
		{"more hops than nodes", []string{"-hops", "4"}, "-nodes lists 3 nodes"},
		{"an unknown suite", []string{"-suite", "none"}, ""},
		{"an unknown link KEM", []string{"-link-kem", "x"}, "-link-kem "},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, self, append(append([]string{}, base...), c.args...)...)
			cmd.Env = append(os.Environ(), asClient+"=1")
			out, _ := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != exitFlags || !strings.Contains(string(out), c.want) {
				t.Errorf("status %d, want %d and %q:\n%s", code, exitFlags, c.want, out)
			}
			if strings.Contains(string(out), "secret") {
				t.Errorf("the refusal repeats the argument:\n%s", out)
			}
			// connections are accepted in order, so one of the test's own comes
			// after every one the client made
			last, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer last.Close()
			for {
				select {
				case from := <-dialled:
					if from == last.LocalAddr().String() {
						return
					}
					t.Error("the client reached a node")
				case <-time.After(10 * time.Second):
					t.Fatal("the listener did not take the connection of the test")
				}
			}
		})
	}
}

// the process through three relays: code 0 once an echo exit has answered
// every message, code 1 when the exit answers with cover alone
func TestBoundedRunReportsItsReplies(t *testing.T) {
	p := provider(t, jcrypto.SuiteC25519)
	echo := func(_ uint64, payload []byte) []byte { return payload }
	for _, c := range []struct {
		name    string
		deliver relay.Deliver
		args    []string
		trips   int
		code    int
		line    string
	}{
		{"immediate", echo, []string{"-count", "3"}, 3, 0, ""},
		{"fixed", echo, []string{"-count", "3", "-mode", "fixed", "-rate", "20ms"}, 3, 0, ""},
		{"no echo", nil, []string{"-count", "1"}, 0, 1, " 1 of 1 messages got no reply"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var addrs []string
			var bundles [][]byte
			for i := range 3 {
				priv, pub, err := p.GenerateEphemeral()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(priv.Release)
				cfg := relay.Config{AllowAnonymous: true, Provider: p, StaticPriv: priv, StaticPub: pub}
				if i == 2 {
					cfg.Deliver = c.deliver
				}
				r, err := relay.New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				go func() { _ = r.Serve(ln) }()
				t.Cleanup(func() {
					r.Close()
					_ = ln.Close()
				})
				b, err := pki.Unsigned(p, pub, pub)
				if err != nil {
					t.Fatal(err)
				}
				addrs, bundles = append(addrs, ln.Addr().String()), append(bundles, b)
			}
			info, at := serveInfo(t, nil)
			mirror := mirrorOf(t, addrs, bundles)
			info.mirror.Store(&mirror)
			_, port, err := net.SplitHostPort(at)
			if err != nil {
				t.Fatal(err)
			}
			pr := startClient(t, "client", nil, append([]string{"-nodes", strings.Join(addrs, ","), "-fixed-chain", "-info-port", port,
				"-auth=false", "-harden=false", "-keymem", "none", "-message", "ping", "-interval", "10ms"}, c.args...)...)
			select {
			case <-pr.done:
			case <-time.After(time.Minute):
				t.Fatal("the client did not end")
			}
			out := pr.out.String()
			if code := pr.cmd.ProcessState.ExitCode(); code != c.code || strings.Count(out, " round trip 4 bytes in ") != c.trips || !strings.Contains(out, c.line) {
				t.Fatalf("status %d, want %d, %d round trips and %q:\n%s", code, c.code, c.trips, c.line, out)
			}
		})
	}
}
