package main

import (
	"flag"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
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

// parsing stops at the first word that is no flag, so what follows it would be
// silently left at its default. The word is named by its place, not its text
func TestStrayArgumentIsRefused(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"-consistency=true", "-period", "190ms"}, ""},
		{[]string{"-consistency", "true", "-period", "190ms"}, "argument 2 "},
		{[]string{"-period", "190ms", "secret.example:9000"}, "argument 3 "},
		{[]string{"-period", "190ms", "--", "x"}, "argument 4 "},
	} {
		fs, _ := parsed(t, tc.args...)
		err := checkStray(fs, tc.args)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%v: %v, want %q", tc.args, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("the refusal repeats the argument: %v", err)
		}
	}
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

// the binary itself: status 2 and no key, no listener
func TestBadCommandLineEndsTheBinary(t *testing.T) {
	const asRelay = "JIMICHI_TEST_AS_RELAY"
	if args := os.Getenv(asRelay); args != "" {
		os.Args = append([]string{"relay"}, strings.Fields(args)...)
		flag.CommandLine = flag.NewFlagSet("relay", flag.ExitOnError)
		main()
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for args, want := range map[string]string{
		"-auth false -period 190ms":  "argument 2 ",
		"-auth=false -period=-190ms": "-period ",
	} {
		cmd := exec.Command(self, "-test.run=^TestBadCommandLineEndsTheBinary$")
		cmd.Env = append(os.Environ(), asRelay+"="+args)
		out, _ := cmd.CombinedOutput()
		if code := cmd.ProcessState.ExitCode(); code != 2 || !strings.Contains(string(out), want) || strings.Contains(string(out), "listening") {
			t.Errorf("%s: status %d, %q; want 2 and %q", args, code, out, want)
		}
	}
}
