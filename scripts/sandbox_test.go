package scripts

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type seccompProfile struct {
	DefaultAction   string
	DefaultErrnoRet int
	Architectures   []string
	Syscalls        []struct {
		Names  []string
		Action string
		Args   []struct {
			Index, Value, ValueTwo int
			Op                     string
		}
	}
}

// a profile is a list of what a relay or a client may call, and what would undo
// the measure of the process or go around it is not on it. A client creates the
// container of its vault, a relay no file
func TestSeccompProfiles(t *testing.T) {
	for name, files := range map[string]bool{"relay.json": false, "client.json": true} {
		t.Run(name, func(t *testing.T) { checkProfile(t, name, files) })
	}
}

func checkProfile(t *testing.T, file string, files bool) {
	raw, err := os.ReadFile(filepath.Join("..", "deploy", "seccomp", file))
	if err != nil {
		t.Fatal(err)
	}
	var p seccompProfile
	in := json.NewDecoder(bytes.NewReader(raw))
	in.DisallowUnknownFields()
	if err := in.Decode(&p); err != nil {
		t.Fatal(err)
	}
	if p.DefaultAction != "SCMP_ACT_ERRNO" || p.DefaultErrnoRet != 38 || len(p.Architectures) != 1 || p.Architectures[0] != "SCMP_ARCH_X86_64" {
		t.Errorf("default %s %d for %v, want ENOSYS for x86_64 alone", p.DefaultAction, p.DefaultErrnoRet, p.Architectures)
	}
	// CLONE_NEWNS, NEWCGROUP, NEWUTS, NEWIPC, NEWUSER, NEWPID and NEWNET, which
	// the default profile of the runtime refuses as well
	const newNamespace = 0x00020000 | 0x02000000 | 0x04000000 | 0x08000000 | 0x10000000 | 0x20000000 | 0x40000000
	allowed, families := map[string]bool{}, map[int]bool{}
	for _, s := range p.Syscalls {
		if s.Action != "SCMP_ACT_ALLOW" {
			t.Errorf("%v: action %s", s.Names, s.Action)
		}
		for _, name := range s.Names {
			if allowed[name] && name != "socket" {
				t.Errorf("%s stands twice", name)
			}
			allowed[name] = true
			switch {
			case name == "clone":
				if len(s.Args) != 1 || s.Args[0].Index != 0 || s.Args[0].Value != newNamespace || s.Args[0].ValueTwo != 0 || s.Args[0].Op != "SCMP_CMP_MASKED_EQ" {
					t.Errorf("clone is let through for %+v, want no flag of a new namespace", s)
				}
			case name == "socket":
				if len(s.Names) != 1 || len(s.Args) != 1 || s.Args[0].Index != 0 || s.Args[0].Op != "SCMP_CMP_EQ" {
					t.Fatalf("socket is let through for %+v", s)
				}
				families[s.Args[0].Value] = true
			case len(s.Args) != 0:
				t.Errorf("%s has a condition this test does not know", name)
			}
		}
	}
	if len(families) != 2 || !families[2] || !families[10] {
		t.Errorf("sockets of the families %v, want AF_INET 2 and AF_INET6 10", families)
	}
	for _, name := range []string{
		"ptrace", "process_vm_readv", "process_vm_writev", "memfd_create", "execveat", "fork", "vfork", "clone3", "unshare", "setns",
		"mount", "bpf", "io_uring_setup", "io_uring_enter", "io_uring_register", "open", "creat", "rename", "renameat", "renameat2", "link", "unlink",
		"mkdir", "mkdirat", "truncate", "ftruncate", "pwrite64", "munlockall", "userfaultfd", "perf_event_open", "pidfd_getfd",
	} {
		if allowed[name] {
			t.Errorf("the profile lets %s through", name)
		}
	}
	for _, name := range []string{"fsync", "linkat", "unlinkat"} {
		if allowed[name] != files {
			t.Errorf("%s let through: %v, want %v", name, allowed[name], files)
		}
	}
}

func TestRelaysAndClientsRunConfined(t *testing.T) {
	for _, c := range []struct {
		dir, file, profile string
		count              int
	}{{"base", "relay.yaml", "relay.json", 5}, {"base", "client.yaml", "client.json", 2}, {"vault", "client.yaml", "client.json", 2}} {
		own := "seccompProfile: {type: Localhost, localhostProfile: jimichi/" + c.profile + "}"
		seen := 0
		for _, m := range manifestsIn(t, c.dir, c.file) {
			if m.kind != "Deployment" {
				continue
			}
			seen++
			if strings.Count(m.text, own) != 1 || strings.Count(m.text, "seccompProfile:") != 1 {
				t.Errorf("%s of deploy/%s: want %s", m.name, c.dir, own)
			}
		}
		if seen != c.count {
			t.Errorf("deploy/%s/%s: %d deployments, want %d", c.dir, c.file, seen, c.count)
		}
	}
	// the level is stated in every command line, the pod of a foreign anchor
	// included
	for name, args := range clientRuns(t, standFiles(t)) {
		if got := flagValue(args, "-sandbox"); got != "strict" {
			t.Errorf("%s: -sandbox %q, want strict", name, got)
		}
	}
	for _, m := range manifests(t, "relay.yaml") {
		if m.kind != "Deployment" {
			continue
		}
		if got := flagValue(argsOf(t, m), "-sandbox"); got != "strict" {
			t.Errorf("%s: -sandbox %q, want strict", m.name, got)
		}
	}
	raw, err := os.ReadFile(script(t, "e2e.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `"seccompProfile": {"type": "Localhost", "localhostProfile": "jimichi/client.json"}`); n != 1 {
		t.Errorf("the pod of a foreign anchor has the profile of a client %d times, want once", n)
	}
}

func runDeployLines(t *testing.T, docker string, env []string, lines string) (int, string, string) {
	t.Helper()
	bin, stand := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(docker), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := fixture(t, bash(t), "-c", ". \"$1\"; . \"$2\"\n"+lines, "bash", script(t, "lib.sh"), script(t, "deploy.sh"))
	cmd.Env = append(append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "STAND="+filepath.ToSlash(stand)), env...)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out), stand
}

// every node gets the file as the repository has it, and one node that does
// not take it stops the deployment
func TestSeccompProfileGoesToEveryNode(t *testing.T) {
	const docker = `#!/usr/bin/env bash
[ "$1 $2" = "exec -i" ] || exit 2
case "$*" in *'/var/lib/kubelet/seccomp/jimichi'*'mv "$dir/$1.new" "$dir/$1"'*) ;; *) exit 2 ;; esac
[ "$3 ${!#}" != "${BROKEN:-}" ] || exit 1
cat >"$STAND/$3.${!#}"
`
	const nodes = "JIMICHI_HEALTHY_NODES=jimichi-control-plane\njimichi-worker\njimichi-worker2"
	status, out, stand := runDeployLines(t, docker, []string{nodes}, "install_seccomp")
	if status != 0 {
		t.Fatalf("status %d: %s", status, out)
	}
	for _, profile := range []string{"relay.json", "client.json"} {
		want, err := os.ReadFile(filepath.Join("..", "deploy", "seccomp", profile))
		if err != nil {
			t.Fatal(err)
		}
		for _, node := range []string{"jimichi-control-plane", "jimichi-worker", "jimichi-worker2"} {
			if got, err := os.ReadFile(filepath.Join(stand, node+"."+profile)); err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s: %v, %d bytes, want the %d of %s", node, err, len(got), len(want), profile)
			}
		}
	}
	for name, c := range map[string]struct {
		env []string
		why string
	}{
		"a node that fails":               {[]string{nodes, "BROKEN=jimichi-worker relay.json"}, "relay.json could not be put on jimichi-worker"},
		"a node that fails on the second": {[]string{nodes, "BROKEN=jimichi-worker client.json"}, "client.json could not be put on jimichi-worker"},
		"no nodes":                        {[]string{"JIMICHI_HEALTHY_NODES="}, "no nodes"},
	} {
		if status, out, _ := runDeployLines(t, docker, c.env, "install_seccomp"); status == 0 || !strings.Contains(out, c.why) {
			t.Errorf("%s: status %d, want a failure with %q: %s", name, status, c.why, out)
		}
	}

	raw, err := os.ReadFile(script(t, "e2e.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	barrier, install, apply := strings.Index(text, "\ndeployment_barrier\n"), strings.Index(text, "\ninstall_seccomp || exit 1\n"), strings.Index(text, "\nkubectl apply -f deploy/base/relay.yaml")
	if barrier < 0 || install < barrier || apply < install {
		t.Error("e2e.sh does not put the profile on the nodes between the barrier and the relays")
	}
}

// a pod of the stand on a node of kind: kubectl names the node and the
// container after the pod, docker answers with the facts kept for it, which a
// case changes by the environment
const confinedKubectl = `#!/usr/bin/env bash
echo "$*" >>"$KUBECTL_CALLS"
case "$*" in
  *"get deployment relay-"*) set -- $*; for w in "$@"; do case "$w" in relay-*) printf 'hop=%s,' "${w#relay-}" ;; esac; done ;;
  *"get deployment client-"*) set -- $*; for w in "$@"; do case "$w" in client-*) printf 'client=%s,' "${w#client-}" ;; esac; done ;;
  *" get pods "*client=*) printf '%s-pod\n' "$(printf '%s\n' "$*" | sed -n 's/.*client=\([ab]\).*/client-\1/p')" ;;
  *startedAt*) printf 2026-12-24T12:00:00Z ;;
  *"logs pod/client-"*) echo "2026/12/24 12:00:00 sandbox=${CLIENT_SANDBOX:-strict, landlock=1, seccomp=on}" ;;
  *" get rs "*) printf '1 hash\n' ;;
  *" get pods "*) printf '%s-pod\n' "$(printf '%s\n' "$*" | sed -n 's/.*hop=\([0-9]\).*/relay-\1/p')" ;;
  *lastState*) printf '%s' "${EXIT_CODE:-}" ;;
  *restartCount*)
    case "$*" in
      *relay-3*) printf '%s' "${RESTARTS:-0}" ;;
      # once before it was introduced, and once more for a case
      *client-a*) echo x >>"$STAND/client-a"; [ "$(grep -c x "$STAND/client-a")" = 1 ] && printf 1 || printf '%s' "${CLIENT_RESTARTS:-1}" ;;
      *) printf 0 ;;
    esac ;;
  *"get pod "*nodeName*) pod=$(printf '%s\n' "$*" | sed 's/.*get pod \([^ ]*\).*/\1/'); echo "jimichi-worker ${RUNTIME:-containerd}://$pod" ;;
  *"apply -f -"*) cat >"$STAND/control.yaml" ;;
esac
`

const confinedDocker = `#!/usr/bin/env bash
echo "docker $*" >>"$KUBECTL_CALLS"
[ "$1" = exec ] || exit 0
cat >/dev/null
[ "$3" = jimichi-worker ] || exit 2
pod="${!#}"
if [ "$pod" = write-control ]; then
  echo x >>"$STAND/control"
  echo "wrote $((4096 + ${CONTROL-4096} * $(grep -c x "$STAND/control")))"
  echo "thread ${CONTROL_THREAD-1 2 2}"
  exit 0
fi
# the page of the container runtime
wrote=4096 first="1 2 3" thread="1 2 3" log=0 extra=""
if [ "$pod" = client-b-pod ]; then
  first="${FIRST_CLIENT:-1 2 3}" thread="${CLIENT_THREAD:-1 2 3}" extra="${CLIENT_EXTRA:-}"
fi
if [ "$pod" = relay-3-pod ]; then
  echo x >>"$STAND/relay-3"
  [ "$(grep -c x "$STAND/relay-3")" = 1 ] || wrote="${WROTE-4096}"
  first="${FIRST:-1 2 3}" thread="${THREAD:-1 2 3}" log="${LOG:-0}" extra="${EXTRA:-}"
  [ -z "${SILENT:-}" ] || exit 0
fi
cat <<END
wrote $wrote
owner 0 65532
memory 1266736 8420 0
swap 0
core-limit 0 0
core-pattern core
traceback 
thread $first
caps 0 0 0 0 0
thread $thread
caps 0 0 0 0 0
fd 0 0100000 character /dev/null
fd 1 01 fifo pipe:[101]
fd 3 02100000 regular /sys/fs/cgroup/kubelet.slice/cpu.max
fd 4 02000002 weird anon_inode:[eventpoll]
fd 6 02004002 socket socket:[102]
END
[ -z "$extra" ] || echo "$extra"
echo "termination-log $log"
`

func TestConfinedCheckReadsTheKernel(t *testing.T) {
	for _, c := range []struct {
		name, why string
		env       []string
	}{
		{"every process confined", "", nil},
		{"bytes on a disk", "relay-3 wrote to a disk: the count went from 4096 to 8192", []string{"WROTE=8192"}},
		{"a termination log", "its termination log holds 12 bytes", []string{"LOG=12"}},
		{"a thread without a filter", "a thread of relay-3 runs with NoNewPrivs, Seccomp and Seccomp_filters 1 0 0", []string{"THREAD=1 0 0"}},
		{"a thread with the filter of the container alone", "the threads of relay-3 carry 3 and 2 seccomp filters", []string{"THREAD=1 2 2"}},
		{"no filter but that of the container", "relay-3 carries 2 seccomp filters, want the 2 of a pod without a sandbox and one more", []string{"FIRST=1 2 2", "THREAD=1 2 2"}},
		{"a kernel without the count of filters", "a thread of relay-3 runs with NoNewPrivs, Seccomp and Seccomp_filters 1 2, want", []string{"THREAD=1 2"}},
		{"a control without filters to compare", "no count of the seccomp filters of the control pod", []string{"CONTROL_THREAD="}},
		{"a file open to write", "relay-3 holds an open descriptor", []string{"EXTRA=fd 9 0100001 regular /tmp/x"}},
		{"a CPU limit open to write", "relay-3 holds an open descriptor", []string{"EXTRA=fd 9 0100002 regular /sys/fs/cgroup/cpu.max"}},
		{"another file open to read", "relay-3 holds an open descriptor", []string{"EXTRA=fd 9 0100000 regular /etc/passwd"}},
		{"no count", "says too little about the process of relay-3", []string{"WROTE="}},
		{"no facts", "gives no count of the bytes relay-3 wrote", []string{"SILENT=yes"}},
		{"a restart", "relay-3 restarted 1 time(s), last with exit code 159", []string{"RESTARTS=1", "EXIT_CODE=159"}},
		{"a client that restarted since", "client-a restarted 2 time(s), last with exit code unknown, and 1 before", []string{"CLIENT_RESTARTS=2"}},
		{"a client without a filter of its own", "client-b carries", []string{"CLIENT_THREAD=1 2 2", "FIRST_CLIENT=1 2 2"}},
		{"a client with a file open to write", "client-b holds an open descriptor", []string{"CLIENT_EXTRA=fd 9 0100001 regular /tmp/x"}},
		{"a client with one layer", "Pod/client-a-pod startup log does not say sandbox=strict", []string{"CLIENT_SANDBOX=auto, landlock=off, seccomp=on"}},
		{"another runtime", "no container of containerd", []string{"RUNTIME=docker"}},
		{"a blind count", "proves nothing", []string{"CONTROL=0"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			bin, stand := t.TempDir(), t.TempDir()
			for name, text := range map[string]string{"kubectl": confinedKubectl, "docker": confinedDocker, "kind": "#!/usr/bin/env bash\n"} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			calls := filepath.Join(stand, "calls")
			cmd := fixture(t, bash(t), "-c", `set -euo pipefail
. "$1"; . "$2"
relay_list=$(printf 'relay-%s\n' 1 2 3 4 5) PROBE_IMAGE=busybox:1 PROBE_DIGEST=d CLUSTER=jimichi
trap 'stop_hand_started' EXIT
writes_0=$(disk_writes $relay_list) || exit 1
writes_1=$(disk_writes client-a client-b) || exit 1
check_confined "$writes_0"$'\n'"$writes_1" || exit 1`, "bash", script(t, "lib.sh"), script(t, "checks.sh"))
			cmd.Env = append(append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"KUBECTL_CALLS="+filepath.ToSlash(calls), "STAND="+filepath.ToSlash(stand), "CHECK_PAUSE=0", "JIMICHI_CONTEXT="), c.env...)
			out, err := cmd.CombinedOutput()
			if c.why == "" {
				if err != nil || !strings.Contains(string(out), "no byte written to a disk by 7 relays and clients, and 4096 by a pod") {
					t.Fatalf("%v: %s", err, out)
				}
			} else if err == nil || !strings.Contains(string(out), c.why) {
				t.Fatalf("%v, want %q: %s", err, c.why, out)
			}
			recorded, _ := os.ReadFile(calls)
			_, applied := os.Stat(filepath.Join(stand, "control.yaml"))
			if (applied == nil) != strings.Contains(string(recorded), "delete pod write-control") {
				t.Errorf("the control pod was started: %v, and the calls are\n%s", applied == nil, recorded)
			}
		})
	}
}
