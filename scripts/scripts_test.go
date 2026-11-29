// Package scripts holds the testbed scripts; its tests run them with bash
// against stand-ins for kubectl and go.
package scripts

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// answers the one request the scripts make before they check the number of
// relays, the list of relay deployments, and records every call; the client
// deployments exist as CLIENT_A and CLIENT_B say, and client-a selects the
// label client=CLIENT_A_SELECTOR
const kubectlStandIn = `#!/usr/bin/env bash
echo "$*" >>"$KUBECTL_CALLS"
case "$*" in
  *"get deployment -l app=relay"*)
    for i in $(seq 1 "$RELAY_COUNT"); do echo "relay-$i"; done ;;
  *"get deployment client-a -o jsonpath"*)
    [ -n "${CLIENT_A:-}" ] || exit 1
    printf '%s' "${CLIENT_A_SELECTOR:-}" ;;
  *"get deployment client-a"*)
    [ -n "${CLIENT_A:-}" ] || exit 1 ;;
  *"get deployment client-b"*)
    [ -n "${CLIENT_B:-}" ] || exit 1 ;;
esac
`

// enroll.sh builds cmd/jimichi before it looks at the relays
const goStandIn = `#!/usr/bin/env bash
exit 0
`

var hostBash = sync.OnceValues(func() (resolved, error) {
	path, skip, err := resolveBash(runtime.GOOS, exec.LookPath, probeLimit)
	return resolved{path, skip}, err
})

type resolved struct{ path, skip string }

// probed once per package, so a bash that hangs costs one limit and not one
// per test
func bash(t *testing.T) string {
	t.Helper()
	found, err := hostBash()
	if err != nil {
		t.Fatal(err)
	}
	if found.skip != "" {
		t.Skip(found.skip)
	}
	return found.path
}

func resolveBash(goos string, lookPath func(string) (string, error), limit time.Duration) (path, skip string, err error) {
	path, err = lookPath("bash")
	if err != nil {
		return "", "no bash to run the scripts with", nil
	}
	if goos != "windows" {
		return path, "", nil
	}
	// on a Windows host the bash of WSL shares neither the paths nor the
	// environment of this process, and its launcher may never answer
	kernel, err := command(limit, path, "-c", "uname -s").Output()
	if errors.Is(err, errDeadline) {
		return "", fmt.Sprintf("the bash found at %s did not answer uname within %v, so it is not Git Bash", path, limit), nil
	}
	if err != nil || !strings.HasPrefix(string(kernel), "MINGW") && !strings.HasPrefix(string(kernel), "MSYS") {
		return "", "the bash found is not Git Bash", nil
	}
	// the bin launcher prepends bundled curl and ps ahead of test stand-ins
	out, err := command(limit, path, "-c", `cygpath -w "$(command -v bash)"`).Output()
	if errors.Is(err, errDeadline) {
		return "", fmt.Sprintf("the Git Bash found at %s did not answer cygpath within %v", path, limit), nil
	}
	if err != nil {
		return "", "", fmt.Errorf("cygpath in %s: %w", path, err)
	}
	return strings.TrimSpace(string(out)), "", nil
}

func script(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.ToSlash(filepath.Join(dir, name))
}

// runs bash in an empty directory with the stand-ins first in PATH and the
// testbed holding the given number of relays
func run(t *testing.T, relays int, args ...string) (status int, stderr, calls string) {
	t.Helper()
	return runEnv(t, relays, nil, args...)
}

func runEnv(t *testing.T, relays int, env []string, args ...string) (status int, stderr, calls string) {
	t.Helper()
	shell := bash(t)
	bin, work := t.TempDir(), t.TempDir()
	for name, text := range map[string]string{"kubectl": kubectlStandIn, "go": goStandIn} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	log := filepath.Join(bin, "calls")
	cmd := fixture(t, shell, args...)
	cmd.Dir = work
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"KUBECTL_CALLS="+filepath.ToSlash(log),
		"RELAY_COUNT="+strconv.Itoa(relays),
	)
	cmd.Env = append(cmd.Env, env...)
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	recorded, err := os.ReadFile(log)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), errOut.String(), string(recorded)
}

// relay 100 would be forwarded to the base + 100, which reaches the next port
// base: 19100 + 100 for the counters, 19200 + 100 for enrollment. Places start
// at 1, so that port is not yet one another relay is forwarded to and the
// bound of 99 leaves one port of margin. Both scripts refuse after listing the
// relays and before they forward anything
func TestScriptsRefuseMoreRelaysThanTheirPortsHold(t *testing.T) {
	for _, name := range []string{"stats.sh", "enroll.sh"} {
		status, stderr, calls := run(t, 100, script(t, name))
		if status != 1 || !strings.Contains(stderr, "more than 99 relays") {
			t.Errorf("%s with 100 relays: status %d, stderr %q; want 1 and the refusal", name, status, stderr)
		}
		if !strings.Contains(calls, "get deployment -l app=relay") || strings.Count(calls, "\n") != 1 {
			t.Errorf("%s with 100 relays asked the cluster for more than the list of relays:\n%s", name, calls)
		}
	}
}

func TestWaitForwardHandlesDelayedLogCreation(t *testing.T) {
	check := `. "$1"
log="$2"
polls=0
sleep() {
  polls=$((polls + 1))
  printf 'Forwarding from 127.0.0.1:19101 -> 9000\nForwarding from 127.0.0.1:19102 -> 9001\n' >"$log"
}
wait_forward "$$" "$log" 19101 19102 || exit $?
[ "$polls" -eq 1 ]
`
	log := filepath.ToSlash(filepath.Join(t.TempDir(), "forward.log"))
	cmd := fixture(t, bash(t), "-c", check, "bash", script(t, "lib.sh"), log)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil || stderr.Len() != 0 {
		t.Fatalf("wait_forward: error %v, stderr %q; want success without diagnostics", err, stderr.String())
	}
}

func TestPortsFitUpToNinetyNineRelays(t *testing.T) {
	check := `. "$1"; ports_fit "$(relays)"`
	for _, c := range []struct{ relays, status int }{{1, 0}, {99, 0}, {100, 1}, {250, 1}} {
		status, stderr, _ := run(t, c.relays, "-c", check, "bash", script(t, "lib.sh"))
		if status != c.status || (c.status != 0) != strings.Contains(stderr, "more than 99 relays") {
			t.Errorf("%d relays: status %d, stderr %q; want status %d", c.relays, status, stderr, c.status)
		}
	}
}

// the selector of a deployment cannot change: a client-a that selects only
// app=client is deleted before the manifest of two clients is applied, one
// that selects client=a stays, and the two count as deployed only together
func TestOldClientGoesBeforeTheTwoClients(t *testing.T) {
	check := `. "$1"; drop_old_client; if peers_deployed; then echo deployed >&2; fi`
	for _, c := range []struct {
		name     string
		env      []string
		deleted  bool
		deployed bool
	}{
		{"no clients", nil, false, false},
		{"the old client-a", []string{"CLIENT_A=yes"}, true, false},
		{"the old client-a and a client-b", []string{"CLIENT_A=yes", "CLIENT_B=yes"}, true, false},
		{"the new client-a alone", []string{"CLIENT_A=yes", "CLIENT_A_SELECTOR=a"}, false, false},
		{"both new clients", []string{"CLIENT_A=yes", "CLIENT_A_SELECTOR=a", "CLIENT_B=yes"}, false, true},
	} {
		status, stderr, calls := runEnv(t, 5, c.env, "-c", check, "bash", script(t, "lib.sh"))
		if status != 0 {
			t.Fatalf("%s: status %d, stderr %q", c.name, status, stderr)
		}
		if deleted := strings.Contains(calls, "delete deployment client-a"); deleted != c.deleted {
			t.Errorf("%s: deleted %v, want %v:\n%s", c.name, deleted, c.deleted, calls)
		}
		if deployed := strings.Contains(stderr, "deployed"); deployed != c.deployed {
			t.Errorf("%s: deployed %v, want %v", c.name, deployed, c.deployed)
		}
	}
}
