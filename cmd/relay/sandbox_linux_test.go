//go:build linux && amd64

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/internal/sandbox"
	"github.com/jimichi-org/jimichi/mailbox"
	"github.com/jimichi-org/jimichi/pki"
)

const (
	asTrappedNode  = "JIMICHI_TEST_AS_TRAPPED_NODE"
	trappedLockAll = "JIMICHI_TEST_TRAPPED_LOCKALL"
	withoutCalls   = "JIMICHI_TEST_WITHOUT_LANDLOCK"
	sandboxedStart = `harden=true, sandbox=strict, landlock=[1-9][0-9]*, seccomp=on, period=`
)

// the relay as the image builds it, whatever this test was built with
func buildRelay(t *testing.T, cgo string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "relay")
	cmd := exec.Command("go", "build", "-o", path, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED="+cgo, "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build with CGO_ENABLED=%s: %v\n%s", cgo, err, out)
	}
	return path
}

// every port on loopback and free; without lockall where a limit forbids it
func nodeArgs(t *testing.T, more ...string) []string {
	args := []string{"-listen", "127.0.0.1:0", "-info", "127.0.0.1:0", "-stats", "127.0.0.1:0"}
	if !mayLockAll(t) {
		args = append(args, "-keymem", "all")
	}
	return append(args, more...)
}

func mayLockAll(t *testing.T) bool {
	t.Helper()
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	return lim.Max == unix.RLIM_INFINITY
}

func threadStatus(t *testing.T, pid int, field string) []string {
	t.Helper()
	files, err := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/status", pid))
	if err != nil || len(files) == 0 {
		t.Fatalf("no threads of %d: %v", pid, err)
	}
	var out []string
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(`(?m)^` + field + `:\s*(\S+)$`).FindSubmatch(raw)
		if m == nil {
			t.Fatalf("no %s in %s", field, file)
		}
		out = append(out, string(m[1]))
	}
	return out
}

func startNode(t *testing.T, cmd *exec.Cmd) *logBuffer {
	t.Helper()
	var out logBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	waitUntil(t, "the relay did not start", 20*time.Second, func() bool { return listening.MatchString(out.String()) }, out.String)
	return &out
}

func stopNode(t *testing.T, cmd *exec.Cmd, out *logBuffer) {
	t.Helper()
	if err := cmd.Process.Signal(unix.SIGTERM); err != nil {
		t.Error(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("the relay after SIGTERM: %v\n%s", err, out.String())
	}
}

// the binary under its default level, seen from outside the process
func TestRelayRunsSandboxed(t *testing.T) {
	cmd := exec.Command(buildRelay(t, "0"), nodeArgs(t, "-auth=false")...)
	out := startNode(t, cmd)
	if !regexp.MustCompile(sandboxedStart).MatchString(out.String()) {
		t.Errorf("no %q in the line of the start:\n%s", sandboxedStart, out.String())
	}
	// what the kernel already holds on this process it holds on the child, so
	// only the difference is the relay's own
	mine, err := strconv.Atoi(threadStatus(t, os.Getpid(), "Seccomp_filters")[0])
	if err != nil {
		t.Fatal(err)
	}
	for field, want := range map[string]string{"NoNewPrivs": "1", "Seccomp": "2", "Seccomp_filters": strconv.Itoa(mine + 1)} {
		for _, got := range threadStatus(t, cmd.Process.Pid, field) {
			if got != want {
				t.Errorf("%s is %s on a thread, want %s", field, got, want)
			}
		}
	}
	stopNode(t, cmd, out)
}

// a container profile without landlock_*, for what this process runs next
func withoutLandlock(t *testing.T) {
	prog := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: unix.SYS_LANDLOCK_CREATE_RULESET},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&fprog))); e != 0 {
		t.Fatal(e)
	}
}

// under strict a relay that cannot hold the measure ends with one line, before
// it has an identity to print and a port; under auto it says so and works
func TestRelayRefusesWhatItCannotHold(t *testing.T) {
	if argv := os.Getenv(withoutCalls); argv != "" {
		withoutLandlock(t)
		t.Fatal(unix.Exec(strings.Fields(argv)[0], strings.Fields(argv), nil))
	}
	bare := func(cmd *exec.Cmd) *exec.Cmd {
		wrapped := exec.Command(os.Args[0], "-test.run=^TestRelayRefusesWhatItCannotHold$")
		wrapped.Env = append(os.Environ(), withoutCalls+"="+strings.Join(cmd.Args, " "))
		return wrapped
	}
	relay := buildRelay(t, "0")
	file, err := os.Create(filepath.Join(t.TempDir(), "relay.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	args := nodeArgs(t, "-name", "relay-1", "-advertise", "127.0.0.1:9000")
	for _, c := range []struct {
		name, want string
		cmd        *exec.Cmd
	}{
		{"output to a file", "sandbox: descriptor 1 writes to a file: ", exec.Command(relay, args...)},
		{"a build with cgo", "sandbox: this build uses cgo: ", exec.Command(buildRelay(t, "1"), args...)},
		{"no Landlock", "sandbox: Landlock is not available (ENOSYS): ", bare(exec.Command(relay, args...))},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out []byte
			if strings.HasPrefix(c.name, "output") {
				c.cmd.Stdout = file
				_ = c.cmd.Run()
				out, _ = os.ReadFile(file.Name())
			} else {
				out, _ = c.cmd.CombinedOutput()
			}
			// the swap of the host may take a line of its own before
			lines := slices.DeleteFunc(strings.Split(strings.TrimSpace(string(out)), "\n"), func(line string) bool { return strings.Contains(line, "swap is on") })
			if c.cmd.ProcessState.ExitCode() != 1 || len(lines) != 1 || !strings.Contains(lines[0], c.want) {
				t.Errorf("%v, want code 1 and one line with %q:\n%s", c.cmd.ProcessState, c.want, out)
			}
		})
	}

	cmd := bare(exec.Command(relay, append(args, "-sandbox", "auto")...))
	out := startNode(t, cmd)
	for _, want := range []string{
		"WARNING: -sandbox auto, landlock is not applied: Landlock is not available (ENOSYS)\n",
		"sandbox=auto, landlock=off, seccomp=on, ",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("auto: no %q in:\n%s", want, out.String())
		}
	}
	stopNode(t, cmd, out)
}

func (b boundAuthNode) trapped(now func() time.Time) config {
	cfg := b.config(now, true)
	// advertised by name, it still listens on an address
	cfg.listen = strings.Replace(b.Cells, "localhost", "127.0.0.1", 1)
	cfg.sandbox = sandbox.Strict
	cfg.exit = exitMailbox
	cfg.mailbox = mailbox.DefaultLimits()
	cfg.period, cfg.delay, cfg.queue = 20*time.Millisecond, 2*time.Millisecond, 64
	cfg.consistency, cfg.consistencyEvery = true, 200*time.Millisecond
	cfg.logEvery = time.Second
	return cfg
}

func runTrappedNode(raw string) {
	fail := func(err error) {
		if err != nil {
			fmt.Println("trapped node:", err)
			os.Exit(1)
		}
	}
	var at boundAuthNode
	fail(json.Unmarshal([]byte(raw), &at))
	s, err := suite.Parse(at.Suite)
	fail(err)
	p, err := suite.New(s)
	fail(err)
	policy := secmem.Protected
	policy.LockAll = os.Getenv(trappedLockAll) != ""
	fail(secmem.SetPolicy(policy))
	fail(secmem.HardenProcess())
	fail(secmem.LockProcess(policy))
	sandbox.TrapUnlisted()

	clk := &clock{now: time.Now()}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, unix.SIGTERM)
	go func() {
		in := bufio.NewScanner(os.Stdin)
		for in.Scan() {
			switch in.Text() {
			case "rotate":
				clk.advance(30 * time.Minute)
				continue
			case "heap":
				ballast := make([][]byte, 64)
				for i := range ballast {
					ballast[i] = make([]byte, 1<<20)
					for j := 0; j < len(ballast[i]); j += 4096 {
						ballast[i][j] = 1
					}
				}
				runtime.KeepAlive(ballast)
				ballast = nil
				debug.FreeOSMemory()
			case "threads":
				done := make(chan bool)
				for range 20 {
					// a thread that is not unlocked ends with its goroutine
					go func() { runtime.LockOSThread(); time.Sleep(10 * time.Millisecond); done <- true }()
				}
				for range 20 {
					<-done
				}
			}
			fmt.Println("done", in.Text())
		}
	}()
	fail(serveNode(p, at.trapped(clk.Now), log.New(os.Stdout, "", 0), stop))
	os.Exit(0)
}

// three nodes carry circuits while a call outside the list, or a listed one
// with other arguments, ends the process: without the trap the runtime would
// swallow some of those errors, and a new version of Go could bring one.
// TestTrapUnlisted of internal/sandbox shows that the trap works
func TestNoCallOutsideTheList(t *testing.T) {
	if raw := os.Getenv(asTrappedNode); raw != "" {
		runTrappedNode(raw)
	}
	if err := sandbox.Check(sandbox.Strict); err != nil && strings.Contains(err.Error(), "cgo") {
		t.Skip("the measure needs CGO_ENABLED=0")
	} else if err != nil {
		t.Fatal(err)
	}
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) { trappedChain(t, s) })
	}
	// under lockall the runtime cannot give pages back by madvise and maps
	// them anew instead
	t.Run("lockall", func(t *testing.T) {
		if !mayLockAll(t) {
			t.Skip("needs an unlimited RLIMIT_MEMLOCK")
		}
		trappedChain(t, jcrypto.SuiteC25519, trappedLockAll+"=yes")
	})
}

func trappedChain(t *testing.T, s jcrypto.Suite, env ...string) {
	p := newSuite(t, s)
	infoPort := freePort(t, "0.0.0.0")
	type running struct {
		boundAuthNode
		cmd *exec.Cmd
		in  io.Writer
		out *logBuffer
	}
	var nodes []*running
	logs := func() string {
		var b strings.Builder
		for _, n := range nodes {
			fmt.Fprintf(&b, "%s:\n%s\n", n.Name, n.out.String())
		}
		return b.String()
	}
	// no server knows .invalid, so its lookup goes through the DNS client of Go
	roster := pki.Roster{Nodes: []pki.RosterNode{{Name: "ghost", Addr: "ghost.invalid:9000"}}}
	for i, host := range []string{"127.0.0.2", "127.0.0.1", "127.0.0.3"} {
		n := &running{boundAuthNode: boundAuthNode{Suite: s.String(), Name: fmt.Sprintf("relay-%d", i+1), InfoPort: infoPort,
			Info: net.JoinHostPort(host, infoPort), Cells: net.JoinHostPort(host, freePort(t, host)), Stats: net.JoinHostPort("127.0.0.1", freePort(t, "127.0.0.1"))}}
		if host == "127.0.0.1" {
			n.Cells = strings.Replace(n.Cells, host, "localhost", 1)
		}
		raw, err := json.Marshal(n.boundAuthNode)
		if err != nil {
			t.Fatal(err)
		}
		n.cmd = exec.Command(os.Args[0], "-test.run=^TestNoCallOutsideTheList$")
		n.cmd.Env = append(append(os.Environ(), asTrappedNode+"="+string(raw)), env...)
		if n.in, err = n.cmd.StdinPipe(); err != nil {
			t.Fatal(err)
		}
		n.out = startNode(t, n.cmd)
		nodes = append(nodes, n)
		roster.Nodes = append(roster.Nodes, pki.RosterNode{Name: n.Name, Addr: n.Cells})
	}
	ca := newCA(t, p)
	roster.Anchor = ca.Anchor()
	for _, n := range nodes {
		enrollAt(t, p, ca, n.boundAuthNode, roster.Marshal())
	}
	every := func(what string, done func(n *running) bool) {
		t.Helper()
		waitUntil(t, what, 30*time.Second, func() bool {
			for _, n := range nodes {
				if !done(n) {
					return false
				}
			}
			return true
		}, logs)
	}
	every("the nodes do not hold each other", func(n *running) bool {
		_, stats := call(t, http.MethodGet, "http://"+n.Stats+"/stats", nil)
		return strings.Contains(string(stats), `"peers":2`)
	})
	// a slow server of names runs into the limit of the fetch, "no answer"
	every("no word about the name nobody knows", func(n *running) bool {
		return strings.Contains(n.out.String(), "peer ghost.invalid:9000: descriptor: ")
	})

	circuit := func(epoch uint64) {
		t.Helper()
		var chain []client.Node
		for _, n := range nodes {
			var v *pki.Verified
			waitUntil(t, "no descriptor of the epoch", 10*time.Second, func() bool {
				code, bundle := call(t, http.MethodGet, "http://"+n.Info+"/descriptor", nil)
				if code != http.StatusOK {
					return false
				}
				var err error
				if v, err = pki.VerifyStatement(p, pki.Policy{Anchor: ca.Anchor(), Skew: pki.Skew}, n.Cells, bundle); err != nil {
					t.Fatal(err)
				}
				return uint64(v.Epoch) == epoch
			}, logs)
			chain = append(chain, client.Node{Addr: n.Cells, StaticPub: v.OnionPub, LinkPub: v.LinkPub, Identity: v.Identity})
		}
		cl, err := client.Dial(client.Config{Provider: p, Chain: chain})
		if err != nil {
			t.Fatalf("no circuit: %v\n%s", err, logs())
		}
		defer cl.Close()
		for range 5 {
			if err := cl.Send([]byte("no request")); err != nil {
				t.Fatalf("send: %v\n%s", err, logs())
			}
		}
		select {
		case _, open := <-cl.Replies():
			if !open {
				t.Fatalf("the circuit ended without a reply\n%s", logs())
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no reply from the mailbox\n%s", logs())
		}
	}
	tell := func(line, answer string) {
		t.Helper()
		for _, n := range nodes {
			if _, err := io.WriteString(n.in, line+"\n"); err != nil {
				t.Fatalf("%s: %v\n%s", line, err, logs())
			}
		}
		every("no answer to "+line, func(n *running) bool { return strings.Contains(n.out.String(), answer) })
	}

	circuit(0)
	tell("rotate", "onion key rotated epoch=1\n")
	circuit(1)
	tell("heap", "done heap\n")
	tell("threads", "done threads\n")
	// the kernel goes on with the sleeps it broke off by restart_syscall
	for range 3 {
		for _, sig := range []unix.Signal{unix.SIGSTOP, unix.SIGCONT} {
			for _, n := range nodes {
				if err := n.cmd.Process.Signal(sig); err != nil {
					t.Fatalf("%v: %v\n%s", sig, err, logs())
				}
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	circuit(1)
	for _, n := range nodes {
		stopNode(t, n.cmd, n.out)
		if strings.Contains(n.out.String(), "SIGSYS") || !strings.Contains(n.out.String(), "seccomp=on") {
			t.Errorf("%s:\n%s", n.Name, n.out.String())
		}
	}
}
