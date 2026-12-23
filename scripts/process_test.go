package scripts

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	probeLimit   = 10 * time.Second
	fixtureLimit = 60 * time.Second
	pipeGrace    = 5 * time.Second
)

var errDeadline = errors.New("did not finish")

// a command that cannot outlive its limit: on the limit the processes it
// started are stopped, and Wait gives up on pipes that orphans still hold
type bounded struct {
	*exec.Cmd
	limit time.Duration
	t     testing.TB
}

func command(limit time.Duration, name string, args ...string) *bounded {
	cmd := exec.Command(name, args...)
	cmd.WaitDelay = pipeGrace
	own(cmd)
	return &bounded{Cmd: cmd, limit: limit}
}

// a fixture that passes its limit fails the test instead of the package
func fixture(t testing.TB, name string, args ...string) *bounded {
	b := command(fixtureLimit, name, args...)
	b.t = t
	return b
}

func (b *bounded) Run() error {
	err := b.run()
	if b.t != nil && errors.Is(err, errDeadline) {
		b.t.Helper()
		b.t.Fatal(err)
	}
	return err
}

func (b *bounded) Output() ([]byte, error) {
	if b.t != nil {
		b.t.Helper()
	}
	var out bytes.Buffer
	b.Stdout = &out
	err := b.Run()
	return out.Bytes(), err
}

func (b *bounded) CombinedOutput() ([]byte, error) {
	if b.t != nil {
		b.t.Helper()
	}
	var out bytes.Buffer
	b.Stdout, b.Stderr = &out, &out
	err := b.Run()
	return out.Bytes(), err
}

func (b *bounded) run() error {
	if err := b.Start(); err != nil {
		return err
	}
	tree, err := adopt(b.Cmd)
	if err != nil {
		_ = b.Process.Kill()
		_ = b.Wait()
		return fmt.Errorf("own the processes of %s: %w", b.Path, err)
	}
	defer tree.release()
	done := make(chan error, 1)
	go func() { done <- b.Wait() }()
	timer := time.NewTimer(b.limit)
	defer timer.Stop()
	select {
	case err := <-done:
		// Wait reports ErrWaitDelay only after a zero exit status, so any error
		// may hide orphans on the pipes; a clean run keeps what it left behind
		// for the tests that check the scripts clean up themselves
		if err != nil {
			_ = tree.stop()
		}
		return err
	case <-timer.C:
		_ = tree.stop()
		<-done
		return fmt.Errorf("%s %s %w within %v; its processes were stopped", b.Path, strings.Join(b.Args[1:], " "), errDeadline, b.limit)
	}
}

const (
	fakeShellEnv = "SCRIPTS_FAKE_SHELL"
	fakeBeatEnv  = "SCRIPTS_FAKE_BEAT"
)

func TestMain(m *testing.M) {
	if spec, ok := os.LookupEnv(fakeShellEnv); ok {
		os.Exit(fakeShell(spec, os.Args[1:]))
	}
	// the Makefile exports these, and a script under test would take the suite or the
	// profile of the cluster being deployed instead of its default
	for _, name := range []string{"SUITE", "LINK_KEM", "CLUSTER", "NAMESPACE", "NET_PROFILE"} {
		os.Unsetenv(name)
	}
	stopOnInterrupt()
	os.Exit(m.Run())
}

// the test binary as a bash: spec maps the probe a script makes, uname or
// cygpath, to its answer or to hang, which leaves a heartbeat grandchild
// writing to the file in SCRIPTS_FAKE_BEAT and never answers
func fakeShell(spec string, args []string) int {
	if spec == "heartbeat" {
		for {
			file, err := os.OpenFile(os.Getenv(fakeBeatEnv), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				return 2
			}
			_, _ = file.WriteString(".")
			_ = file.Close()
			time.Sleep(20 * time.Millisecond)
		}
	}
	if len(args) != 2 || args[0] != "-c" {
		return 2
	}
	for _, rule := range strings.Split(spec, ";") {
		probe, answer, _ := strings.Cut(rule, "=")
		if !strings.Contains(args[1], probe) {
			continue
		}
		if answer != "hang" {
			fmt.Println(answer)
			return 0
		}
		if os.Getenv(fakeBeatEnv) != "" {
			self, err := os.Executable()
			if err != nil {
				return 2
			}
			beat := exec.Command(self)
			beat.Env = append(os.Environ(), fakeShellEnv+"=heartbeat")
			if err := beat.Start(); err != nil {
				return 2
			}
		}
		time.Sleep(time.Hour)
	}
	return 127
}

func fakeBash(t *testing.T, spec string) func(string) (string, error) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeShellEnv, spec)
	return func(string) (string, error) { return self, nil }
}

func TestBashProbesKeepTheirMeaning(t *testing.T) {
	missing := func(string) (string, error) { return "", exec.ErrNotFound }
	if path, skip, err := resolveBash("windows", missing, probeLimit); path != "" || skip != "no bash to run the scripts with" || err != nil {
		t.Errorf("missing bash: %q, %q, %v", path, skip, err)
	}
	if path, skip, err := resolveBash("linux", missing, probeLimit); path != "" || skip == "" || err != nil {
		t.Errorf("missing bash on linux: %q, %q, %v", path, skip, err)
	}
	for _, c := range []struct{ name, spec, want, skip string }{
		{"wsl", "uname=Linux", "", "not Git Bash"},
		{"git bash", `uname=MINGW64_NT-10.0-26200;cygpath=C:\Git\usr\bin\bash.exe`, `C:\Git\usr\bin\bash.exe`, ""},
		{"msys", `uname=MSYS_NT-10.0-26200;cygpath=C:\msys64\usr\bin\bash.exe`, `C:\msys64\usr\bin\bash.exe`, ""},
	} {
		path, skip, err := resolveBash("windows", fakeBash(t, c.spec), probeLimit)
		if path != c.want || !strings.Contains(skip, c.skip) || (c.skip == "") != (skip == "") || err != nil {
			t.Errorf("%s: %q, %q, %v; want %q and a skip with %q", c.name, path, skip, err, c.want, c.skip)
		}
	}
}

// the WSL launcher found as bash on a Windows host may never answer; each
// probe gives up at its limit and stops the processes it started, the
// heartbeat grandchild included
func TestBashProbesGiveUpOnAShellThatHangs(t *testing.T) {
	const limit = 3 * time.Second
	for _, c := range []struct{ name, spec, probe string }{
		{"uname", "uname=hang", "uname"},
		{"cygpath", "uname=MINGW64_NT-10.0-26200;cygpath=hang", "cygpath"},
	} {
		beat := filepath.Join(t.TempDir(), "beat")
		look := fakeBash(t, c.spec)
		t.Setenv(fakeBeatEnv, beat)
		start := time.Now()
		path, skip, err := resolveBash("windows", look, limit)
		if elapsed := time.Since(start); elapsed > limit+pipeGrace+5*time.Second {
			t.Errorf("%s: the probe took %v with a limit of %v", c.name, elapsed, limit)
		}
		if path != "" || err != nil || !strings.Contains(skip, "did not answer "+c.probe) {
			t.Errorf("%s: %q, %q, %v; want a skip naming %s", c.name, path, skip, err, c.probe)
		}
		if stillBeats(t, beat) {
			t.Errorf("%s: the heartbeat grandchild outlived the probe", c.name)
		}
	}
}

func TestFixtureStopsAtItsLimit(t *testing.T) {
	look := fakeBash(t, "uname=hang")
	self, _ := look("bash")
	beat := filepath.Join(t.TempDir(), "beat")
	t.Setenv(fakeBeatEnv, beat)
	const limit = 3 * time.Second
	cmd := command(limit, self, "-c", "uname -s")
	var out bytes.Buffer
	cmd.Stdout = &out
	start := time.Now()
	err := cmd.Run()
	if elapsed := time.Since(start); !errors.Is(err, errDeadline) || elapsed > limit+pipeGrace+5*time.Second {
		t.Fatalf("hung fixture: %v after %v; want the deadline", err, elapsed)
	}
	if stillBeats(t, beat) {
		t.Error("the heartbeat grandchild outlived the fixture")
	}
	if err := command(limit, self, "-c", "unknown").Run(); err == nil || errors.Is(err, errDeadline) {
		t.Fatalf("a fixture that exits with a status: %v", err)
	}
	t.Setenv(fakeBeatEnv, "")
	var owner fatalRecorder
	hung := fixture(&owner, self, "-c", "uname -s")
	hung.limit = time.Second
	if err := hung.Run(); !errors.Is(err, errDeadline) || !errors.Is(owner.fatal, errDeadline) {
		t.Fatalf("a fixture past its limit: %v, and its test was failed with %v", err, owner.fatal)
	}
}

type fatalRecorder struct {
	testing.TB
	fatal error
}

func (*fatalRecorder) Helper() {}

func (r *fatalRecorder) Fatal(args ...any) {
	if len(args) == 1 {
		r.fatal, _ = args[0].(error)
	}
}

// the heartbeat must have started, else nothing shows it was stopped
func stillBeats(t *testing.T, beat string) bool {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	before, err := os.ReadFile(beat)
	if err != nil || len(before) == 0 {
		t.Fatalf("the heartbeat grandchild never wrote: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	after, err := os.ReadFile(beat)
	if err != nil {
		t.Fatal(err)
	}
	return len(after) != len(before)
}

// a probe of the bash that hangs means the host cannot run the scripts
func probed(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, errDeadline) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
}
