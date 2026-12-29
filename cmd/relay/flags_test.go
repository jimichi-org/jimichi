package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

func parsed(t *testing.T, args ...string) (*flag.FlagSet, config) {
	t.Helper()
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cfg config
	registerFlags(fs, &cfg)
	if err := fs.Parse(args); err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return fs, cfg
}

// where a value below zero would leave a measure off without a word; the limits
// of links and circuits keep it as their documented way off
func TestPeriodsAreValidated(t *testing.T) {
	for _, tc := range []struct {
		arg string
		ok  bool
	}{
		{"-period=190ms", true}, {"-period=0", true}, {"-period=-190ms", false},
		{"-delay=33ms", true}, {"-delay=-1ms", false}, {"-delay=400ms", true}, {"-delay=401ms", false},
		{"-log-every=0", true}, {"-log-every=-1s", false},
		{"-queue=0", true}, {"-queue=-1", false}, {"-queue=4097", false},
		{"-setup-cache=0", true}, {"-setup-cache=-1", false},
		{"-source-link-burst=-1", false}, {"-source-setup-burst=-1", false}, {"-source-link-rate=NaN", false}, {"-source-setup-rate=+Inf", false},
		{"-link-frame-burst=-1", false}, {"-link-frame-rate=NaN", false}, {"-link-frame-rate=0.1", true}, {"-link-frame-rate=-1", true}, {"-max-setup-frames=-1", true},
		{"-idle-timeout=-1ns", true}, {"-max-links=-1", true}, {"-max-info-conns=-1", true}, {"-info-idle-timeout=-1s", true},
	} {
		_, cfg := parsed(t, tc.arg)
		err := checkValues(cfg)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v, want ok %v", tc.arg, err, tc.ok)
		}
		if name, _, _ := strings.Cut(tc.arg, "="); err != nil && !strings.HasPrefix(err.Error(), name+" ") {
			t.Errorf("%s: the refusal %q does not start with the flag", tc.arg, err)
		}
	}
	if _, cfg := parsed(t); checkValues(cfg) != nil || cfg.period != 0 || cfg.logEvery != time.Minute {
		t.Error("the defaults do not pass the check")
	}
}

// left out, -max-handshakes is the choice of the suite; named, it is what the
// relay gets, the default of the other suite included
func TestHandshakeLimitsReachTheRelay(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteGOST)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args              []string
		shared, perSource int
	}{
		{nil, 0, 0},
		{[]string{"-max-handshakes=32"}, 32, 0},
		{[]string{"-max-handshakes=8", "-max-handshakes-per-source=2"}, 8, 2},
		{[]string{"-max-handshakes=-1"}, -1, 0},
	} {
		_, cfg := parsed(t, tc.args...)
		rc := relayConfig(p, nil, nil, cfg, &node{}, nil)
		if rc.MaxHandshakes != tc.shared || rc.MaxHandshakesPerSource != tc.perSource {
			t.Errorf("%v: %d and %d, want %d and %d", tc.args, rc.MaxHandshakes, rc.MaxHandshakesPerSource, tc.shared, tc.perSource)
		}
	}
}

// the node is confined unless its operator says otherwise, and a level nobody
// knows is not taken for one
func TestSandboxFlag(t *testing.T) {
	if _, cfg := parsed(t); cfg.sandboxFlag != "strict" {
		t.Errorf("the default is %q, want strict", cfg.sandboxFlag)
	}
	for arg, ok := range map[string]bool{
		"-sandbox=auto": true, "-sandbox=landlock": true, "-sandbox=seccomp": true, "-sandbox=off": true, "-sandbox=": false, "-sandbox=none": false,
	} {
		_, cfg := parsed(t, arg)
		if err := checkValues(cfg); (err == nil) != ok || err != nil && !strings.HasPrefix(err.Error(), "-sandbox ") {
			t.Errorf("%s: %v, want ok %v", arg, err, ok)
		}
	}
}

// a profiler needs timers the sandbox refuses, and a node that ran programs
// would be ended by it
func TestRelayHasNoProfilerAndRunsNothing(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	deps := strings.Fields(string(out))
	if !slices.Contains(deps, "github.com/jimichi-org/jimichi/internal/sandbox") {
		t.Fatalf("go list gave %d packages without internal/sandbox", len(deps))
	}
	for _, pkg := range []string{"net/http/pprof", "runtime/pprof", "runtime/trace", "os/exec"} {
		if slices.Contains(deps, pkg) {
			t.Errorf("the relay depends on %s", pkg)
		}
	}
}

// the binary itself: status 2 and no key, no listener
func TestBadCommandLineEndsTheBinary(t *testing.T) {
	for args, want := range map[string]string{
		"-auth false -period 190ms":  "argument 2 ",
		"-auth=false -period=-190ms": "-period ",
		"-auth=false -sandbox=on":    "-sandbox ",
	} {
		cmd := exec.Command(os.Args[0], strings.Fields(args)...)
		cmd.Env = append(os.Environ(), asRelay+"=1")
		out, _ := cmd.CombinedOutput()
		if code := cmd.ProcessState.ExitCode(); code != 2 || !strings.Contains(string(out), want) || strings.Contains(string(out), "listening") {
			t.Errorf("%s: status %d, %q; want 2 and %q", args, code, out, want)
		}
	}
}

// one frame per 200 ms is 5 per second, and the margin over it 1.25 * 5 = 6.25
func TestFrameRateNearThePeriodIsRefused(t *testing.T) {
	for rate, ok := range map[string]bool{"6.25": true, "5": false, "0": true, "-1": true} {
		_, cfg := parsed(t, "-period=200ms", "-link-frame-rate="+rate)
		err := checkValues(cfg)
		if (err == nil) != ok {
			t.Errorf("-link-frame-rate %s: %v, want ok %v", rate, err, ok)
		}
		if err != nil && !strings.HasPrefix(err.Error(), "-link-frame-rate 5: ") {
			t.Errorf("the refusal %q does not name the flag and its value", err)
		}
	}
}

// the least rate a refusal names has to be accepted when typed in: at 70 ms it
// is 1.25/0.07 = 17.857142..., and any rounding down would be refused again
func TestTheLeastFrameRateNamedIsAccepted(t *testing.T) {
	for ms := 1; ms <= 1000; ms++ {
		period := fmt.Sprintf("-period=%dms", ms)
		_, cfg := parsed(t, period, "-link-frame-rate=0.1")
		err := checkValues(cfg)
		if err == nil {
			t.Fatalf("%s: a rate of 0.1 per second passed", period)
		}
		_, least, _ := strings.Cut(err.Error(), "which is ")
		least, _, _ = strings.Cut(least, " ")
		if _, cfg = parsed(t, period, "-link-frame-rate="+least); checkValues(cfg) != nil {
			t.Fatalf("%s: %q names a rate that is refused: %v", period, err, checkValues(cfg))
		}
	}
}

func TestFrameLimitsReachTheRelay(t *testing.T) {
	_, cfg := parsed(t, "-max-setup-frames=3", "-link-frame-rate=20", "-link-frame-burst=40")
	rc := relayConfig(nil, nil, nil, cfg, &node{}, nil)
	if rc.MaxSetupFrames != 3 || rc.LinkFrameRate != 20 || rc.LinkFrameBurst != 40 {
		t.Fatalf("setup frames %d, rate %v, burst %d; want 3, 20, 40", rc.MaxSetupFrames, rc.LinkFrameRate, rc.LinkFrameBurst)
	}
}
