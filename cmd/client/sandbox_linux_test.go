//go:build linux && amd64

package main

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/internal/sandbox"
	"github.com/jimichi-org/jimichi/internal/sandboxtest"
)

// a client process of these tests ends by SIGSYS at a call outside the list
const trapCallsVar = "JIMICHI_TEST_TRAP_CALLS"

func init() {
	if os.Getenv(trapCallsVar) != "" {
		sandbox.TrapUnlisted()
	}
}

var strictLine = regexp.MustCompile(`(?m) sandbox=strict, landlock=[1-9][0-9]*, seccomp=on$`)

// every measure the build and the limits of this process let a client take
func fullKeymem(t *testing.T) string {
	t.Helper()
	keymem := "offheap,lock,dontdump,zero"
	if secmem.SecretAvailable() {
		keymem += ",secret"
	}
	if sandboxtest.MayLockAll(t) {
		keymem += ",lockall"
	}
	return keymem
}

func (bed *peerBed) startBuilt(t *testing.T, app, name string, extra ...string) *peerProc {
	t.Helper()
	return startProc(t, name, exec.Command(app, bed.args(append([]string{"-keymem", fullKeymem(t), "-respond"}, extra...)...)...))
}

func awaitTrip(t *testing.T, admin string, more uint64) {
	t.Helper()
	from := vaultStatus(t, admin).RoundTrips
	for limit := time.Now().Add(maxWait); vaultStatus(t, admin).RoundTrips < from+more; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(limit) {
			t.Fatal("no round trip")
		}
	}
}

// the binary under its default level, seen from outside the process: one
// filter of its own before it reaches the network, and a second one, which
// takes the files of the vault away, once the container is read or written
func TestClientRunsSandboxed(t *testing.T) {
	bed := newPeerBed(t, jcrypto.SuiteC25519)
	app := sandboxtest.Build(t, "0")
	dir := t.TempDir()
	path := filepath.Join(dir, "client.vault")
	often := []string{"-count", "0", "-interval", (messageTicks * bed.rate).String()}
	inVault := append([]string{"-vault", path}, often...)

	b := bed.startBuilt(t, app, "b", often...)
	cardB, _ := b.card(t, bed.p)
	a := bed.startBuilt(t, app, "a", inVault...)
	admin := a.locked(t)
	for _, pr := range []*peerProc{a, b} {
		if out := pr.out.String(); !strictLine.MatchString(out) {
			t.Errorf("%s: no line of the sandbox:\n%s", pr.name, out)
		}
		sandboxtest.CheckFilters(t, pr.cmd.Process.Pid, 1)
	}
	// without a card the container waits for the contact, and so does Drop
	mustCall(t, http.MethodPut, admin+"/vault/init", vaultPassword+"\n\n", http.StatusNoContent)
	sandboxtest.CheckFilters(t, a.cmd.Process.Pid, 1)
	cardA := vaultCard(t, admin)
	mustCall(t, http.MethodPut, admin+"/contact", cardB, http.StatusNoContent)
	sandboxtest.CheckFilters(t, a.cmd.Process.Pid, 2)
	mustCall(t, http.MethodPut, "http://"+b.admin(t)+"/contact", cardA.String(), http.StatusNoContent)
	awaitTrip(t, admin, 1)
	a.terminate(t)
	if left, err := os.ReadDir(dir); err != nil || len(left) != 1 {
		t.Errorf("the directory of the vault holds %v, %v", left, err)
	}

	// a client that asked for the directory would not start beside this file
	if err := os.WriteFile(filepath.Join(dir, "notes"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	again := bed.startBuilt(t, app, "a again", inVault...)
	admin = again.locked(t)
	mustCall(t, http.MethodPut, admin+"/vault/unlock", "another password\n", http.StatusForbidden)
	sandboxtest.CheckFilters(t, again.cmd.Process.Pid, 1)
	mustCall(t, http.MethodPut, admin+"/vault/unlock", vaultPassword+"\n", http.StatusNoContent)
	sandboxtest.CheckFilters(t, again.cmd.Process.Pid, 2)
	if got := vaultCard(t, admin); got.String() != cardA.String() {
		t.Errorf("the card after the restart %s, before it %s", got, cardA)
	}
	// b takes a new session no sooner than after 90 s of silence, so what counts
	// is that the circuit still carries requests
	from := vaultStatus(t, admin).Requests
	for limit := time.Now().Add(maxWait); vaultStatus(t, admin).Requests < from+5; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(limit) {
			t.Fatal("no requests after the unlock")
		}
	}
	again.terminate(t)

	// with a card the init writes the container before the first circuit
	whole := bed.startBuilt(t, app, "whole", "-vault", vaultPath(t))
	admin = whole.locked(t)
	mustCall(t, http.MethodPut, admin+"/vault/init", vaultPassword+"\n"+cardB+"\n", http.StatusNoContent)
	sandboxtest.CheckFilters(t, whole.cmd.Process.Pid, 2)
	whole.terminate(t)
	sandboxtest.CheckFilters(t, b.cmd.Process.Pid, 1)
	b.terminate(t)
}

// under strict a client that cannot hold the measure ends with one line,
// before it has an identity to print and before any request; under auto it
// says so and works
func TestClientRefusesWhatItCannotHold(t *testing.T) {
	sandboxtest.BecomeCommand(t)
	bed := newPeerBed(t, jcrypto.SuiteC25519)
	app := sandboxtest.Build(t, "0")
	args := bed.args("-keymem", "none")
	for _, more := range [][]string{nil, {"-vault", filepath.Join(t.TempDir(), "client.vault")}} {
		sandboxtest.CheckRefusals(t, app, append(append([]string{}, args...), more...))
	}
	if n := bed.info.requests.Load(); n != 0 {
		t.Errorf("%d requests before the refusals", n)
	}

	pr := startProc(t, "auto", sandboxtest.WithoutLandlock(t, exec.Command(app, append(args, "-sandbox", "auto")...)))
	pr.admin(t)
	for _, want := range []string{
		" WARNING: -sandbox auto, landlock is not applied: Landlock is not available (ENOSYS)\n",
		" sandbox=auto, landlock=off, seccomp=on\n",
	} {
		if !strings.Contains(pr.out.String(), want) {
			t.Errorf("auto: no %q in:\n%s", want, pr.out.String())
		}
	}
	pr.terminate(t)
}

// a new container in a directory with other files: strict does not start, auto
// warns
func TestClientWantsADirectoryOfItsOwn(t *testing.T) {
	bed := newPeerBed(t, jcrypto.SuiteC25519)
	app := sandboxtest.Build(t, "0")
	path := vaultPath(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "notes"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	pr := bed.startBuilt(t, app, "strict", "-vault", path)
	if code := pr.exit(t, time.Minute); code != 1 || !strings.Contains(pr.out.String(), " "+lineShared+": ") || strings.Contains(pr.out.String(), "admin listening") {
		t.Errorf("strict: exit code %d:\n%s", code, pr.out.String())
	}
	pr = bed.startBuilt(t, app, "auto", "-vault", path, "-sandbox", "auto")
	pr.locked(t)
	if !strings.Contains(pr.out.String(), " WARNING: -sandbox auto, "+lineShared+"\n") {
		t.Errorf("auto:\n%s", pr.out.String())
	}
	pr.terminate(t)
}

// two clients talk, lose every circuit and build new ones, stop and go on, renew
// their keys, and one of them creates its container and opens it again, while a
// call outside the list, or a listed one with other arguments, ends the process:
// without the trap the runtime would swallow some of those errors, and a new
// version of Go could bring one. TestTrapUnlisted of internal/sandbox shows that
// the trap works
func TestNoClientCallOutsideTheList(t *testing.T) {
	if err := sandbox.Check(sandbox.Strict); err != nil && strings.Contains(err.Error(), "cgo") {
		t.Skip("the measure needs CGO_ENABLED=0")
	} else if err != nil {
		t.Fatal(err)
	}
	strict := []string{"-sandbox", "strict", "-harden", "-keymem", fullKeymem(t)}
	clean := func(t *testing.T, prs ...*peerProc) {
		t.Helper()
		for _, pr := range prs {
			pr.terminate(t)
			if out := pr.out.String(); strings.Contains(out, "SIGSYS") || !strictLine.MatchString(out) {
				t.Errorf("%s:\n%s", pr.name, out)
			}
		}
	}
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			bed := newPeerBedAt(t, s, "localhost")
			// a restarted client is taken back once both of these have passed
			stale := max(3*time.Second, 40*bed.rate).String()
			trap := []string{trapCallsVar + "=1", staleAfterVar + "=" + stale}
			every := max(minRenewEvery, 40*bed.rate)
			args := append([]string{"-handshake-timeout", stale, "-renew-every", every.String(), "-count", "0", "-interval", (messageTicks * bed.rate).String(), "-respond"}, strict...)
			path := vaultPath(t)
			a, b := bed.start(t, "a", trap, append([]string{"-vault", path}, args...)...), bed.start(t, "b", trap, args...)
			admin := a.locked(t)
			mustCall(t, http.MethodPut, admin+"/vault/init", vaultPassword+"\n\n", http.StatusNoContent)
			cardB, _ := b.card(t, bed.p)
			mustCall(t, http.MethodPut, "http://"+b.admin(t)+"/contact", vaultCard(t, admin).String(), http.StatusNoContent)
			mustCall(t, http.MethodPut, admin+"/contact", cardB, http.StatusNoContent)
			awaitTrip(t, admin, 1)

			for _, g := range bed.gates {
				g.cut()
			}
			for _, g := range bed.gates {
				g.open()
			}
			b.await(t, "a new circuit", func(out string) bool { return strings.Contains(out, " circuit rebuilt ") })
			// the kernel goes on with the sleeps it broke off by restart_syscall
			for range 3 {
				for _, sig := range []unix.Signal{unix.SIGSTOP, unix.SIGCONT} {
					for _, pr := range []*peerProc{a, b} {
						if err := pr.cmd.Process.Signal(sig); err != nil {
							t.Fatal(err)
						}
					}
					time.Sleep(200 * time.Millisecond)
				}
			}
			awaitTrip(t, admin, 2)
			// the container is written, so a renews its keys under its second filter
			bed.wait(t, "a renewal", bed.legs(8)+ticksOf(every, bed.rate), func() bool { return vaultStatus(t, admin).Renewals > 0 })
			awaitTrip(t, admin, 1)
			clean(t, a)

			again := bed.start(t, "a again", trap, append([]string{"-vault", path}, args...)...)
			admin = again.locked(t)
			mustCall(t, http.MethodPut, admin+"/vault/unlock", "another password\n", http.StatusForbidden)
			mustCall(t, http.MethodPut, admin+"/vault/unlock", vaultPassword+"\n", http.StatusNoContent)
			awaitTrip(t, admin, 1)
			clean(t, again, b)
		})
	}
	// no server knows .invalid, so its lookup goes through the DNS client of Go
	t.Run("a name nobody knows", func(t *testing.T) {
		pr := startClient(t, "ghost", []string{trapCallsVar + "=1"}, append([]string{"-nodes", "ghost.invalid:9000,ghost2.invalid:9000,ghost3.invalid:9000",
			"-mailbox", "ghost3.invalid:9000", "-fixed-chain", "-auth=false", "-admin", "127.0.0.1:0"}, strict...)...)
		pr.await(t, "the sandbox", strictLine.MatchString)
		time.Sleep(3 * time.Second)
		clean(t, pr)
	})
}
