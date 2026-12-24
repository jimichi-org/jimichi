package scripts

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// keeps the names of the pods that exist in files under $STAND and sends
// SIGNAL to the script at the call HIT names: the first wait for a pod, or its
// creation, which ends a second after the signal. A pod that is waited for has
// failed, as the client with a foreign anchor must
const e2eKubectl = `#!/usr/bin/env bash
echo "$*" >>"$KUBECTL_CALLS"
hit() {
  if [ "${HIT:-}" = "$1" ]; then kill "-$SIGNAL" "$PPID"; sleep 1; fi
}
case "$*" in
  *" run badca "*) hit run; touch "$STAND/badca" ;;
  *"apply -f -"*) cat >/dev/null; hit apply; touch "$STAND/isolation-probe" ;;
  *" wait pod/badca "*) hit badca; [ -z "${RUNS:-}" ] ;;
  *" logs pod/badca"*) echo "${REFUSAL-refusing to build the circuit: the entry: pki: certificate from an unknown CA}" ;;
  *" get pod isolation-probe "*) hit isolation-probe; printf 0 ;;
  *" delete pod "*)
    for word in "$@"; do
      case "$word" in badca|isolation-probe) rm -f "$STAND/$word" ;; esac
    done ;;
esac
`

// the part of e2e.sh between two of its lines, each there once
func between(t *testing.T, text, from, to string) string {
	t.Helper()
	i := strings.Index(text, from)
	j := strings.Index(text, to)
	if strings.Count(text, from) != 1 || strings.Count(text, to) != 1 || j < i {
		t.Fatalf("e2e.sh: no part from %q to %q", from, to)
	}
	return text[i:j]
}

// a pod started by hand stops the next deployment, so e2e.sh takes its own
// away however it ends, keeps its exit code and touches no pod it did not
// start
func TestE2ELeavesNoHandStartedPod(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(script(t, "e2e.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	traps := regexp.MustCompile(`(?m)^\s*trap .*$`).FindAllString(text, -1)
	if len(traps) == 0 {
		t.Fatal("e2e.sh sets no trap")
	}
	for _, trap := range traps {
		if strings.Index(text, trap) > strings.Index(text, "\ndeployment_barrier\n") {
			t.Fatalf("e2e.sh sets %q after the deployment has begun", trap)
		}
	}
	head := "set -euo pipefail\n. \"$1/lib.sh\"\n. \"$1/checks.sh\"\n" +
		"relay_list=relay-1 relay_count=1 nodes=n mailbox=m foreign=f SUITE=c25519 LINK_KEM=suite CLUSTER=jimichi\n" +
		"PROBE_IMAGE=busybox PROBE_DIGEST=d REQUIRE_ISOLATION=true\ndocker() { :; }\nkind() { :; }\n" +
		// a second signal, once the cleanup has begun and before the deletion
		"if [ -n \"${AGAIN:-}\" ]; then stop_forwards() { kill -TERM $$; }; fi\n" + strings.Join(traps, "\n") + "\n"
	badca := between(t, text, "# the pod runs under the same restrictions", "# the refused client ran once")
	isolation := between(t, text, "isolation() {", "\nisolation\n") + "\nisolation\n"

	for _, c := range []struct {
		name, part string
		env        []string
		status     int
		foreign    bool
	}{
		{"badca, to the end", badca, nil, 0, false},
		{"badca, TERM", badca, []string{"HIT=badca", "SIGNAL=TERM"}, 143, false},
		{"badca, a closed terminal", badca, []string{"HIT=badca", "SIGNAL=HUP"}, 129, false},
		{"badca, TERM while it is created", badca, []string{"HIT=run", "SIGNAL=TERM"}, 143, false},
		{"badca, INT while it is created", badca, []string{"HIT=run", "SIGNAL=INT"}, 130, false},
		{"badca, a closed terminal while it is created", badca, []string{"HIT=run", "SIGNAL=HUP"}, 129, false},
		{"badca, TERM twice", badca, []string{"HIT=badca", "SIGNAL=TERM", "AGAIN=yes"}, 143, false},
		{"badca, no failure", badca, []string{"RUNS=yes"}, 1, false},
		{"badca, no refusal", badca, []string{"REFUSAL="}, 1, false},
		{"the probe, to the end", isolation, nil, 0, false},
		{"the probe, TERM", isolation, []string{"HIT=isolation-probe", "SIGNAL=TERM"}, 143, false},
		{"the probe, TERM while it is created", isolation, []string{"HIT=apply", "SIGNAL=TERM"}, 143, false},
		{"stopped before any pod", "exit 7", nil, 7, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			shell, bin, stand := bash(t), t.TempDir(), t.TempDir()
			for name, body := range map[string]string{filepath.Join(bin, "kubectl"): e2eKubectl, filepath.Join(bin, "part.sh"): head + c.part} {
				if err := os.WriteFile(name, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if c.foreign {
				if err := os.WriteFile(filepath.Join(stand, "badca"), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			calls := filepath.Join(stand, "calls")
			// a signal ends the script inside a shell, which reports it as a
			// status on every host
			cmd := fixture(t, shell, "-c", `bash "$1" "$2"; exit $?`, "bash", filepath.ToSlash(filepath.Join(bin, "part.sh")), filepath.ToSlash(filepath.Dir(script(t, "e2e.sh"))))
			cmd.Env = append(append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"KUBECTL_CALLS="+filepath.ToSlash(calls), "STAND="+filepath.ToSlash(stand)), c.env...)
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			err := cmd.Run()
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				t.Fatal(err)
			}
			recorded, _ := os.ReadFile(calls)
			if got := cmd.ProcessState.ExitCode(); got != c.status {
				t.Errorf("status %d, want %d:\n%s\ncalls:\n%s", got, c.status, out.String(), recorded)
			}
			for _, pod := range []string{"badca", "isolation-probe"} {
				_, err := os.Stat(filepath.Join(stand, pod))
				if exists := err == nil; exists != (c.foreign && pod == "badca") {
					t.Errorf("the pod %s exists: %v:\n%s", pod, exists, recorded)
				}
			}
			if !c.foreign && !strings.Contains(string(recorded), "delete pod") {
				t.Errorf("no pod was started and deleted:\n%s", recorded)
			}
		})
	}
}
