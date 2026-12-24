package scripts

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// one running pod per deployment, named after it, and the configuration of the
// kubelet of each node: CONFIG at the node named by AT, the good one elsewhere
const protectionsKubectl = `#!/usr/bin/env bash
args="$*"
echo "$args" >>"$KUBECTL_CALLS"
case "$args" in
  *"get deployment "*) for w in "$@"; do case "$w" in relay-*|client-*) printf 'name=%s,' "$w" ;; esac; done ;;
  *" get rs "*) printf '1 hash\n' ;;
  *" get pods "*) name="${args#*name=}"; echo "${name%%,*}-pod" ;;
  *"get pod "*nodeName*) name="${args#*get pod }"; echo "jimichi-worker containerd://${name%% *}" ;;
  *" port-forward "*)
    port="${args##* }"
    name="${args#*pod/}"
    echo "${name%%-pod *}" >"$STAND/forwarded"
    echo "Forwarding from 127.0.0.1:${port%:9100} -> 9100"
    trap 'exit 0' TERM
    while :; do sleep 0.1; done ;;
  "get --raw /api/v1/nodes/"*"/proxy/configz")
    node="${3#/api/v1/nodes/}"
    if [ "${node%%/*}" = "${AT:-}" ]; then
      [ -n "$CONFIG" ] || exit 1
      printf '%s' "$CONFIG"
    else
      printf '{"kubeletconfig":{"enableServer":true,"featureGates":{"ContainerCheckpoint":false},"failSwapOn":false}}'
    fi ;;
esac
`

// the facts of a process under every measure; at the pod named by AT the lines
// whose first word DROP names are gone and those of FACT stand instead
const protectionsDocker = `#!/usr/bin/env bash
[ "$1 $2 $3" = "exec -i jimichi-worker" ] || exit 2
cat >/dev/null
pod="${!#}"
if [ "$pod" = write-control ]; then
  printf '%s\n' "${CONTROL-owner 65532 65532
memory 0 408 404}"
  exit 0
fi
none=0000000000000000
facts="wrote 4096
owner 0 65532
memory 1266736 8420 0
swap 0
core-limit 0 0
core-pattern ${PATTERN-|/usr/share/apport/apport -p%p}
traceback 
thread 1 2 3
caps $none $none $none $none $none
thread 1 2 3
caps $none $none $none $none $none
fd 0 0100000 character /dev/null
termination-log 0"
if [ "$pod" = "${AT:-}-pod" ]; then
  [ -z "${DROP:-}" ] || facts=$(printf '%s\n' "$facts" | grep -v "^$DROP")
  [ -z "${FACT:-}" ] || facts="$facts
$FACT"
fi
printf '%s\n' "$facts"
`

// the info port of the relay behind the forward: the documented paths answer
// 200 and every other 404, but PATH_AT at the relay named by AT answers CODE
const protectionsCurl = `#!/usr/bin/env bash
url="${!#}"
path="/${url#http://127.0.0.1:*/}"
code=404
case "$path" in /healthz|/descriptor|/descriptors|/descriptors/peer) code=200 ;; esac
read -r relay <"$STAND/forwarded"
if [ "$relay" = "${AT:-}" ] && [ "$path" = "$PATH_AT" ]; then code="$CODE"; fi
echo "$relay $path" >>"$STAND/asked"
printf 'body\n%s' "$code"
`

// two relays are enough for a loop over them, and each costs a dozen processes
func runProtections(t *testing.T, env []string, lines string) (status int, out, stand string) {
	t.Helper()
	bin, stand := t.TempDir(), t.TempDir()
	for name, text := range map[string]string{"kubectl": protectionsKubectl, "docker": protectionsDocker, "curl": protectionsCurl} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := fixture(t, bash(t), "-c", `set -euo pipefail
. "$1"; . "$2"
trap stop_forwards EXIT
relay_list=$'relay-1\nrelay-3'
`+lines, "bash", script(t, "lib.sh"), script(t, "checks.sh"))
	cmd.Env = append(append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"KUBECTL_CALLS="+filepath.ToSlash(filepath.Join(stand, "calls")), "STAND="+filepath.ToSlash(stand), "JIMICHI_CONTEXT="), env...)
	raw, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(raw), stand
}

// each measure missing on its own, judged by one shell for all of them
func TestHardenedFactsNameTheMissingMeasure(t *testing.T) {
	const none = "0000000000000000"
	caps := func(inh, prm, eff, bnd, amb string) string {
		return "caps " + strings.Join([]string{inh, prm, eff, bnd, amb}, " ")
	}
	clean := caps(none, none, none, none, none)
	const ipcLock = "0000000000004000"
	good := []string{"wrote 4096", "owner 0 65532", "memory 1266736 8420 0", "swap 0", "core-limit 0 0", "core-pattern core", "traceback ",
		"thread 1 2 3", clean, "thread 1 2 3", clean, "termination-log 0"}
	const little = "the node says too little about the measures of it"
	cases := []struct {
		name, drop string
		add        []string
		why        string
	}{
		{"every measure on", "", nil, ""},
		{"GOTRACEBACK none", "traceback", []string{"traceback =none"}, ""},
		{"GOTRACEBACK single", "traceback", []string{"traceback =single"}, ""},
		{"no locked memory", "memory", []string{"memory 0 8420 8412"}, "the kernel holds no locked memory of it"},
		{"only the key buffers locked", "memory", []string{"memory 24 8420 8388"}, "it has 8420 kB in memory and 8388 kB of it in regions without a lock"},
		// the address space the runtime reserves is locked, what it grew into is not
		{"no lock on later pages", "memory", []string{"memory 1190068 73912 67864"}, "it has 73912 kB in memory and 67864 kB of it in regions without a lock"},
		{"pages in swap", "swap", []string{"swap 67864"}, "it has 67864 kB in swap"},
		{"no regions", "memory", []string{"memory 1266736 0 0"}, little},
		{"no count of the regions", "memory", []string{"memory 1266736 8420"}, little},
		{"dumpable", "owner", []string{"owner 65532 65532"}, "it is dumpable"},
		{"root", "owner", []string{"owner 0 0"}, "it runs as root"},
		{"a limit of a core file", "core-limit", []string{"core-limit 0 unlimited"}, "it may write a core file: soft and hard limit 0 unlimited"},
		{"new privileges", "", []string{"thread 0 2 3", clean}, "a thread of it runs with NoNewPrivs, Seccomp and Seccomp_filters 0 2 3"},
		{"no filter", "", []string{"thread 1 0 0", clean}, "a thread of it runs with NoNewPrivs, Seccomp and Seccomp_filters 1 0 0"},
		{"an inheritable capability", "", []string{"thread 1 2 3", caps(ipcLock, none, none, none, none)}, "a thread of it holds a capability"},
		{"a permitted capability", "", []string{"thread 1 2 3", caps(none, ipcLock, none, none, none)}, "a thread of it holds a capability"},
		{"an effective capability", "", []string{"thread 1 2 3", caps(none, none, ipcLock, none, none)}, "a thread of it holds a capability"},
		{"a bounding capability", "", []string{"thread 1 2 3", caps(none, none, none, ipcLock, none)}, "a thread of it holds a capability"},
		{"an ambient capability", "", []string{"thread 1 2 3", caps(none, none, none, none, ipcLock)}, "a thread of it holds a capability"},
		{"GOTRACEBACK crash", "traceback", []string{"traceback =crash"}, "it runs with GOTRACEBACK=crash"},
		{"GOTRACEBACK all", "traceback", []string{"traceback =all"}, "it runs with GOTRACEBACK=all"},
		{"a thread without its capabilities", "", []string{"thread 1 2 3"}, little},
		{"no threads", "thread", nil, little},
		{"no capabilities", "caps", nil, little},
		{"no environment", "traceback", nil, little},
		{"no memory", "memory", nil, little},
		{"no swap", "swap", nil, little},
		{"no sum of the swap", "swap", []string{"swap "}, little},
		{"no owner", "owner", nil, little},
		{"no limit", "core-limit", nil, little},
		{"no facts", ".", nil, little},
	}
	dir := t.TempDir()
	for i, c := range cases {
		var facts []string
		for _, line := range good {
			if c.drop != "." && (c.drop == "" || !strings.HasPrefix(line, c.drop+" ")) {
				facts = append(facts, line)
			}
		}
		text := strings.Join(append(facts, c.add...), "\n") + "\n"
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	status, out, _ := runProtections(t, []string{"CASES=" + filepath.ToSlash(dir), "LAST=" + strconv.Itoa(len(cases)-1)}, `for ((i = 0; i <= LAST; i++)); do
  if hardened_facts it "$(<"$CASES/$i")" 2>"$CASES/$i.err"; then echo yes; else echo no; fi
done`)
	verdicts := strings.Fields(out)
	if status != 0 || len(verdicts) != len(cases) {
		t.Fatalf("status %d: %s", status, out)
	}
	for i, c := range cases {
		stderr, err := os.ReadFile(filepath.Join(dir, strconv.Itoa(i)+".err"))
		if err != nil {
			t.Fatal(err)
		}
		if (verdicts[i] == "yes") != (c.why == "") || !strings.HasPrefix(string(stderr), c.why) || (c.why == "" && len(stderr) != 0) {
			t.Errorf("%s: %s, stderr %q, want %q", c.name, verdicts[i], stderr, c.why)
		}
	}
}

// the regions of a process whose unlocked pages have all gone to swap: resident
// 8420 + 4 + 4 = 8428 kB, none of it loose, since 4 kB are the kernel's clock
// code and 4 kB a droppable region, and 67864 + 136 = 68000 kB in swap, a
// locked region counted too
func TestProcessFactsCountTheSwap(t *testing.T) {
	region := func(at, name string, rss, swap int, flags string) string {
		return at + " rw-p 00000000 00:00 0 " + name + "\nRss: " + strconv.Itoa(rss) + " kB\nSwap: " + strconv.Itoa(swap) + " kB\nSwapPss: 9 kB\nVmFlags: " + flags + "\n"
	}
	proc := t.TempDir()
	for name, text := range map[string]string{
		"io":      "write_bytes: 4096\n",
		"environ": "PATH=/\x00",
		"limits":  "Max core file size 0 0 bytes\n",
		"status":  "Uid:\t65532\t65532\t65532\t65532\nVmLck:\t 1190068 kB\n",
		"smaps": region("c000000000-c000400000", "", 8420, 136, "rd wr mr mw me lo ac") +
			region("7f0000000000-7f0004400000", "", 0, 67864, "rd wr mr mw me ac") +
			region("7f0010000000-7f0010001000", "", 4, 0, "rd wr mr mw me nr wf dd dp") +
			region("7ffd00000000-7ffd00001000", "[vdso]", 4, 0, "rd ex mr mw me de"),
	} {
		if err := os.WriteFile(filepath.Join(proc, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bin := t.TempDir()
	for name, text := range map[string]string{
		"kubectl": "#!/usr/bin/env bash\necho \"node containerd://$2\"\n",
		"docker":  "#!/usr/bin/env bash\nshift 3\nexec \"$@\"\n",
		"crictl":  "#!/usr/bin/env bash\necho 2\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := fixture(t, bash(t), "-c", `set -euo pipefail
. "$1"; . <(sed '/^echo "termination-log/d; s|^p=/proc/.*|p="$FAKE_PROC"|' "$2")
process_facts it`, "bash", script(t, "lib.sh"), script(t, "checks.sh"))
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "FAKE_PROC="+filepath.ToSlash(proc), "JIMICHI_CONTEXT=")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "\nmemory 1190068 8428 0\nswap 68000\n") {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestHardenedCheckReadsEveryPodAndTheControl(t *testing.T) {
	at := func(who string, env ...string) []string { return append(env, "AT="+who) }
	for _, c := range []struct {
		name, why string
		env       []string
	}{
		{"every measure on", "", nil},
		{"a core in a file", "", []string{"PATTERN=core"}},
		{"a relay without locked memory", "the kernel holds no locked memory of relay-3", at("relay-3", "DROP=memory", "FACT=memory 0 8420 8412")},
		{"a dumpable client", "client-b is dumpable", at("client-b", "DROP=owner", "FACT=owner 65532 65532")},
		{"no core_pattern", "the node of relay-3 does not say where its kernel sends a core", at("relay-3", "DROP=core-pattern")},
		{"a control that reads as not dumpable", "the reading proves nothing", []string{"CONTROL=owner 0 65532\nmemory 0 408 404"}},
		{"a control that reads as locked", "the reading proves nothing", []string{"CONTROL=owner 65532 65532\nmemory 408 408 0"}},
		{"a control whose regions read as locked", "the reading proves nothing", []string{"CONTROL=owner 65532 65532\nmemory 0 408 0"}},
		{"no facts of the control", "the reading proves nothing: no facts", []string{"CONTROL="}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			status, out, _ := runProtections(t, c.env, `CONTROL_FACTS=$(process_facts write-control)
check_hardened || exit 1`)
			if c.why != "" {
				if status != 1 || !strings.Contains(out, c.why) {
					t.Fatalf("status %d, want 1 and %q: %s", status, c.why, out)
				}
				return
			}
			want := "core_pattern of the nodes is a program, |/usr/share/apport/apport: only the flag checked above keeps a core from it"
			if slices.Contains(c.env, "PATTERN=core") {
				want = "core_pattern of the nodes is a file, core"
			}
			if status != 0 || out != "hardened: 4 processes with every resident page locked, nothing in swap, not dumpable, no core file, no new privileges, no capability\n"+want+"\n" {
				t.Fatalf("status %d: %s", status, out)
			}
		})
	}
	// without a run of check_confined there is no control
	if status, out, _ := runProtections(t, nil, `check_hardened || exit 1`); status != 1 || !strings.Contains(out, "proves nothing: no facts") {
		t.Errorf("status %d without a control: %s", status, out)
	}
}

func TestCheckpointsAreOffAtEveryKubelet(t *testing.T) {
	const nodes = "JIMICHI_HEALTHY_NODES=jimichi-control-plane\njimichi-worker\njimichi-worker2"
	config := func(gates string) []string {
		return []string{nodes, "AT=jimichi-worker", `CONFIG={"kubeletconfig":{"enableServer":true,` + gates + `"failSwapOn":false}}`}
	}
	const on = "the kubelet of jimichi-worker checkpoints containers"
	for _, c := range []struct {
		name, why string
		env       []string
	}{
		{"off at every node", "", []string{nodes}},
		{"off among other gates, in lines", "", config("\"featureGates\": {\n  \"A\": true,\n  \"ContainerCheckpoint\": false,\n  \"B\": true\n},")},
		{"on", on, config(`"featureGates":{"ContainerCheckpoint":true},`)},
		{"the default", on, config("")},
		{"another gate off", on, config(`"featureGates":{"ContainerCheckpointX":false},`)},
		{"off outside the gates", on, config(`"featureGates":{"A":true},"ContainerCheckpoint":false,`)},
		{"no answer", "the kubelet of jimichi-worker does not show its configuration", []string{nodes, "AT=jimichi-worker", "CONFIG="}},
		{"no nodes", "no nodes to ask about checkpoints", []string{"JIMICHI_HEALTHY_NODES="}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			status, out, stand := runProtections(t, c.env, "check_no_checkpoints || exit 1")
			if c.why != "" {
				if status != 1 || !strings.Contains(out, c.why) {
					t.Fatalf("status %d, want 1 and %q: %s", status, c.why, out)
				}
				return
			}
			calls, _ := os.ReadFile(filepath.Join(stand, "calls"))
			if status != 0 || out != "checkpoints: off at the kubelet of every node\n" || strings.Count(string(calls), "/proxy/configz") != 3 {
				t.Fatalf("status %d: %s\n%s", status, out, calls)
			}
		})
	}
}

// read when the cluster is created, so both configurations have to carry it
func TestKindClustersTakeNoCheckpoints(t *testing.T) {
	for _, name := range []string{"cluster.yaml", "ci.yaml"} {
		raw, err := os.ReadFile(filepath.Join("..", "deploy", "kind", name))
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		if !regexp.MustCompile(`(?m)^featureGates:\n  ContainerCheckpoint: false$`).MatchString(text) || strings.Count(text, "featureGates") != 1 {
			t.Errorf("%s: want the gate ContainerCheckpoint false", name)
		}
	}
}

// relays 1, 3 and 5 carry the chains from the first pass to the second, with 7
// frames of padding each; relay-2 carried the 12 cells of a circuit that ended
func TestPacedRelaysSendPadding(t *testing.T) {
	stats := func(pass int, change func(i int, c map[string]int)) string {
		return standStats(func(i int, c map[string]int) {
			maps.Copy(c, map[string]int{"forwarded": 50, "delivered": 0, "padding": 40})
			if pass == 1 {
				switch i {
				case 0, 2:
					maps.Copy(c, map[string]int{"forwarded": 350, "padding": 47})
				case 1:
					c["forwarded"] = 62
				case 4:
					maps.Copy(c, map[string]int{"forwarded": 110, "delivered": 150, "padding": 47})
				}
			}
			if change != nil {
				change(i, c)
			}
		})
	}
	set := func(relay int, key string, value int) func(int, map[string]int) {
		return func(i int, c map[string]int) {
			if i == relay-1 {
				c[key] = value
			}
		}
	}
	for _, c := range []struct {
		name, before, after, out string
		status                   int
	}{
		{"every chain padded", stats(0, nil), stats(1, nil), "paced: each of the 3 relays on the chains sent padding", 0},
		{"a relay without a clock", stats(0, nil), stats(1, set(3, "padding", 40)), "relay-3 carried 300 cells and sent no padding: its circuits have no clock", 1},
		{"the mailbox without a clock", stats(0, nil), stats(1, set(5, "padding", 40)), "relay-5 carried 210 cells and sent no padding: its circuits have no clock", 1},
		{"two relays with cells", stats(0, nil), stats(1, set(1, "forwarded", 149)), "2 relays carried 100 cells, want three with relay-5 among them: nothing shows their clocks", 1},
		{"no cells at the mailbox", stats(0, nil), stats(1, func(i int, c map[string]int) {
			if i == 3 {
				maps.Copy(c, map[string]int{"forwarded": 350, "padding": 47})
			}
			if i == 4 {
				maps.Copy(c, map[string]int{"forwarded": 50, "delivered": 0})
			}
		}), "3 relays carried 100 cells, want three with relay-5 among them: nothing shows their clocks", 1},
		{"no counter", stats(0, nil), stats(1, func(i int, c map[string]int) {
			if i == 1 {
				delete(c, "padding")
			}
		}), "relay-2 shows no padding counter", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			status, stdout, stderr, _, _ := runChecks(t, []string{"STATS_0=" + c.before, "STATS_1=" + c.after}, `check_paced "$STATS_0" "$STATS_1" || exit 1`)
			if got := strings.TrimSpace(stdout + stderr); status != c.status || got != c.out {
				t.Errorf("status %d, output %q; want %d and %q", status, got, c.status, c.out)
			}
		})
	}
}

func TestInfoPortsServeNoAdminPath(t *testing.T) {
	for _, c := range []struct {
		name, path, code, why string
	}{
		{"the documented paths", "", "", ""},
		{"the counters", "/stats", "200", "the info port of relay-3 answers 200 to GET /stats, want 404"},
		{"the enrollment", "/csr", "405", "the info port of relay-1 answers 405 to GET /csr, want 404"},
		{"a handler of every path", "/", "200", "the info port of relay-1 answers 200 to GET /, want 404"},
		{"a profile", "/debug/pprof/", "200", "the info port of relay-1 answers 200 to GET /debug/pprof/, want 404"},
		{"no descriptors", "/descriptors", "503", "the info port of relay-1 answers 503 to GET /descriptors, want 200"},
		{"not serving", "/healthz", "503", "the info port of relay-1 answers 503 to GET /healthz, want 200"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			at := "AT="
			if relay := regexp.MustCompile(`relay-\d`).FindString(c.why); relay != "" {
				at += relay
			}
			status, out, stand := runProtections(t, []string{at, "PATH_AT=" + c.path, "CODE=" + c.code}, "check_info_ports || exit 1")
			if c.why != "" {
				if status != 1 || strings.TrimSpace(out) != c.why {
					t.Fatalf("status %d, want 1 and %q: %s", status, c.why, out)
				}
				return
			}
			asked, _ := os.ReadFile(filepath.Join(stand, "asked"))
			if status != 0 || out != "info ports: the documented paths answer, the admin and debug paths asked give 404\n" || bytes.Count(asked, []byte("\n")) != 2*15 {
				t.Fatalf("status %d: %s\n%s", status, out, asked)
			}
		})
	}
}
