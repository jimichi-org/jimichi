package scripts

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/conversation"
)

// docker of the stand as netem.sh sees it: the holder exists once run -d made
// it, tc answers from files under $STAND, and every call is recorded
const netemDocker = `#!/usr/bin/env bash
args="$*"
echo "${args//$'\n'/; }" >>"$DOCKER_CALLS"
case "$args" in
  "inspect jimichi-netns") [ -f "$STAND/holder" ] ;;
  "inspect -f "*) printf '%s\n' "${KIND_LABEL-jimichi}" ;;
  "run -d --name jimichi-netns "*) touch "$STAND/holder" ;;
  "rm -f jimichi-netns") rm -f "$STAND/holder" ;;
  "exec jimichi-netns tc qdisc add dev lo parent "*)
    if [ -n "${NO_NETEM:-}" ]; then echo "Error: Specified qdisc kind is unknown." >&2; exit 2; fi ;;
  "exec jimichi-netns tc -s qdisc show dev lo") cat "$STAND/stats" 2>/dev/null ;;
  "exec jimichi-netns uname -r") echo 5.15.167.4-microsoft-standard-WSL2+ ;;
  *" jimichi/lab:dev -out "*) exit "${LAB_CODE:-0}" ;;
  "info --format "*) n=$(($(cat "$STAND/info.n" 2>/dev/null || echo 0) + 1)); echo "$n" >"$STAND/info.n"; sed -n "${n}p" "$STAND/systime" ;;
  "run --rm --network container:"*" ip -o route get "*) printf '%s\n' "$ROUTE" ;;
  "run --rm --network container:"*" sh -c "*"date +%s.%N") echo 1764590410.500000000 ;;
  "run --rm --network container:"*" sh -c tc qdisc show"*) cat "$STAND/node-tc" 2>/dev/null ;;
  "run --rm --network container:"*" tc -s qdisc show"*) cat "$STAND/node-stats" 2>/dev/null ;;
esac
`

// the cluster as deployment_context and netem.sh kind ask for it
const netemKubectl = `#!/usr/bin/env bash
echo "$*" >>"$KUBECTL_CALLS"
case "$*" in
  *"config current-context"*) echo kind-jimichi ;;
  *"config view --minify"*) echo https://127.0.0.1:6443 ;;
  *"get nodes"*) printf '%s||True\n' "${NODE:-jimichi-worker}" ;;
  *"get pods -l app in (relay,client)"*) printf '%s\n' "${PODS:-relay-1-abc uid-1 10.244.1.5 jimichi-worker}" ;;
  *"get node "*"podCIDR"*) echo "${CIDR:-10.244.1.0/24}" ;;
esac
`

type netemStand struct {
	dir, bin, work string
	env            []string
}

func newNetemStand(t *testing.T) *netemStand {
	t.Helper()
	s := &netemStand{dir: t.TempDir(), bin: t.TempDir(), work: t.TempDir()}
	for name, text := range map[string]string{"docker": netemDocker, "kubectl": netemKubectl} {
		if err := os.WriteFile(filepath.Join(s.bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func (s *netemStand) file(t *testing.T, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, name), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// runs netem.sh with the stand-ins first in PATH; the calls of both stand-ins
// come back, and every one of them is checked to keep tc, ip and ethtool
// inside a netns of the stand
func (s *netemStand) run(t *testing.T, env []string, args ...string) (status int, stdout, stderr string, docker, kubectl []string) {
	t.Helper()
	shell := bash(t)
	dockerLog, kubectlLog := filepath.Join(s.dir, "docker.calls"), filepath.Join(s.dir, "kubectl.calls")
	_ = os.Remove(dockerLog)
	_ = os.Remove(kubectlLog)
	cmd := fixture(t, shell, append([]string{script(t, "netem.sh")}, args...)...)
	cmd.Dir = s.work
	cmd.Env = append(os.Environ(),
		"PATH="+s.bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"DOCKER_CALLS="+filepath.ToSlash(dockerLog), "KUBECTL_CALLS="+filepath.ToSlash(kubectlLog),
		"STAND="+filepath.ToSlash(s.dir), "NAMESPACE=jimichi", "CLUSTER=jimichi")
	cmd.Env = append(cmd.Env, env...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	lines := func(path string) []string {
		b, _ := os.ReadFile(path)
		if trimmed := strings.TrimSpace(string(b)); trimmed != "" {
			return strings.Split(trimmed, "\n")
		}
		return nil
	}
	docker, kubectl = lines(dockerLog), lines(kubectlLog)
	confinedCalls(t, docker)
	return cmd.ProcessState.ExitCode(), out.String(), errOut.String(), docker, kubectl
}

var networkTool = regexp.MustCompile(`(^|\s)(tc|ip|ethtool)\s`)

const netemConfined = " --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges --read-only --pull never jimichi/netem:dev "

// no tc, ip or ethtool reaches the host: each runs in the holder or in the
// netns of a node of the stand, and every container with NET_ADMIN holds it
// alone, without new privileges, on a read-only root
func confinedCalls(t *testing.T, docker []string) {
	t.Helper()
	for _, c := range docker {
		if strings.Contains(c, "--privileged") || strings.Contains(c, "--network host") {
			t.Errorf("a privileged call: %s", c)
		}
		if strings.Contains(c, "NET_ADMIN") && !strings.Contains(c, netemConfined) {
			t.Errorf("NET_ADMIN without the confinement: %s", c)
		}
		if !networkTool.MatchString(c) {
			continue
		}
		inHolder := strings.HasPrefix(c, "exec jimichi-netns ")
		inNode := strings.HasPrefix(c, "run --rm --network container:") && strings.Contains(c, netemConfined)
		if !inHolder && !inNode {
			t.Errorf("a network command outside a netns of the stand: %s", c)
		}
	}
}

// the probe of sch_netem in CI starts the only NET_ADMIN containers outside
// netem.sh: they hold the same confinement, in a netns of their own
func TestCIConfinesItsNetAdminContainers(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	probes := 0
	for i, line := range strings.Split(string(text), "\n") {
		if strings.Contains(line, "--privileged") || strings.Contains(line, "--network host") {
			t.Errorf("ci.yml:%d: a privileged call: %s", i+1, line)
		}
		if !strings.Contains(line, "NET_ADMIN") {
			continue
		}
		probes++
		if !strings.Contains(line, "--network none"+netemConfined) {
			t.Errorf("ci.yml:%d: NET_ADMIN outside --network none with the confinement: %s", i+1, line)
		}
	}
	if probes == 0 {
		t.Error("ci.yml has no probe of sch_netem")
	}
}

// the netem arguments netem.sh builds from its table; lab/netprofile_test.go
// holds the table equal to lab.Profiles, since the scripts do not import lab
func TestNetemProfilesKnownAnswer(t *testing.T) {
	s := newNetemStand(t)
	status, out, stderr, _, _ := s.run(t, nil, "profiles")
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		got = append(got, strings.TrimSpace(l))
	}
	want := []string{
		"lan 127.0.0.1",
		"wan30 127.0.30.1 limit 100000 delay 30ms 5ms",
		"wan100 127.0.100.1 limit 100000 delay 100ms 20ms loss random 0.5%",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("netem.sh profiles\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// lab-up runs exactly the configuration of the holder in order, prints only
// the stamp and leaves the snapshot under it
func TestLabUpConfiguresTheHolder(t *testing.T) {
	s := newNetemStand(t)
	status, out, stderr, docker, _ := s.run(t, nil, "lab-up")
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	stamp := strings.TrimSpace(out)
	if !regexp.MustCompile(`^\d{8}-\d{6}$`).MatchString(stamp) {
		t.Fatalf("stdout %q, want the stamp alone", out)
	}
	want := []string{
		"inspect jimichi-netns",
		"run -d --name jimichi-netns --network none --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges --read-only --pull never jimichi/netem:dev sleep infinity",
		"exec jimichi-netns ip link set dev lo up",
		"exec jimichi-netns ip link set dev lo mtu 1500",
		"exec jimichi-netns ethtool -K lo tso off gso off",
		"exec jimichi-netns tc qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
		"exec jimichi-netns tc qdisc add dev lo parent 1:2 handle 20: netem limit 100000 delay 30ms 5ms",
		"exec jimichi-netns tc qdisc add dev lo parent 1:3 handle 30: netem limit 100000 delay 100ms 20ms loss random 0.5%",
		"exec jimichi-netns tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip dst 127.0.30.1/32 flowid 1:2",
		"exec jimichi-netns tc filter add dev lo parent 1: protocol ip prio 2 u32 match ip src 127.0.30.1/32 flowid 1:2",
		"exec jimichi-netns tc filter add dev lo parent 1: protocol ip prio 3 u32 match ip dst 127.0.100.1/32 flowid 1:3",
		"exec jimichi-netns tc filter add dev lo parent 1: protocol ip prio 4 u32 match ip src 127.0.100.1/32 flowid 1:3",
	}
	if len(docker) < len(want) || !slices.Equal(docker[:len(want)], want) {
		t.Fatalf("docker calls\n%s\nwant first\n%s", strings.Join(docker, "\n"), strings.Join(want, "\n"))
	}
	for _, c := range docker[len(want):] {
		if strings.Contains(c, " add ") || strings.Contains(c, " set ") || strings.Contains(c, " -K ") {
			t.Errorf("a change after the configuration: %s", c)
		}
	}
	snap, err := os.ReadFile(filepath.Join(s.work, "artifacts", "netns-"+stamp+".txt"))
	if err != nil || !strings.Contains(string(snap), "== tc -j qdisc show dev lo") || !strings.Contains(string(snap), "5.15.167.4") {
		t.Fatalf("snapshot %q: %v", snap, err)
	}

	status, _, stderr, docker, _ = s.run(t, nil, "lab-up")
	if status != 1 || !strings.Contains(stderr, "already up") || len(docker) != 1 {
		t.Fatalf("a second lab-up: status %d, stderr %q, calls %v", status, stderr, docker)
	}
}

func TestLabUpWithoutNetemStops(t *testing.T) {
	s := newNetemStand(t)
	status, out, stderr, docker, _ := s.run(t, []string{"NO_NETEM=1"}, "lab-up")
	if status != 1 || out != "" || !strings.Contains(stderr, "sch_netem is not available in kernel 5.15.167.4-microsoft-standard-WSL2+: profiles cannot run here") {
		t.Fatalf("status %d, stdout %q, stderr %q", status, out, stderr)
	}
	if docker[len(docker)-1] != "rm -f jimichi-netns" {
		t.Fatalf("the holder stayed: %v", docker)
	}
}

// a step after the holder started that fails outside fail(), here the
// artifacts directory under a file, still takes the holder down
func TestLabUpFailureRemovesTheHolder(t *testing.T) {
	s := newNetemStand(t)
	file := filepath.Join(s.work, "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	status, out, _, docker, _ := s.run(t, []string{"ARTIFACTS=" + filepath.ToSlash(filepath.Join(file, "artifacts"))}, "lab-up")
	if status == 0 || out != "" {
		t.Fatalf("status %d, stdout %q", status, out)
	}
	if docker[len(docker)-1] != "rm -f jimichi-netns" {
		t.Fatalf("the holder stayed: %v", docker)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "holder")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("holder: %v", err)
	}
}

func netemStats(sent30, dropped30, sent100, dropped100 int) string {
	return "qdisc prio 1: root refcnt 2 bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n" +
		" Sent 1 bytes " + strconv.Itoa(sent30+sent100) + " pkt (dropped " + strconv.Itoa(dropped30+dropped100) + ", overlimits 0 requeues 0)\n" +
		"qdisc netem 30: parent 1:3 limit 100000 delay 100ms  20ms loss 0.5%\n" +
		" Sent 1 bytes " + strconv.Itoa(sent100) + " pkt (dropped " + strconv.Itoa(dropped100) + ", overlimits 0 requeues 0)\n" +
		"qdisc netem 20: parent 1:2 limit 100000 delay 30ms  5ms\n" +
		" Sent 1 bytes " + strconv.Itoa(sent30) + " pkt (dropped " + strconv.Itoa(dropped30) + ", overlimits 0 requeues 0)\n"
}

// wan30 may drop nothing; wan100 drops 0.5% ± 0.1 points once N = sent +
// dropped reaches 200000: 5000 of 1000000 is 0.5%, inside; 7000 of 1000000 is
// 0.7%, outside; 0 of 1000 is below 200000 and only recorded
func TestLabDownLossVerdictKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		name     string
		stats    string
		status   int
		want     string
		stampEnv bool
	}{
		{"wan30 dropped one", netemStats(1000, 1, 1000, 0), 1, "verdict failed: wan30 sent 1000 dropped 1", false},
		{"wan100 at 0.5%", netemStats(1000, 0, 995000, 5000), 0, "verdict ok", false},
		{"wan100 at 0.7%", netemStats(1000, 0, 993000, 7000), 1, "verdict failed: wan100 sent 993000 dropped 7000", false},
		{"wan100 below 200000", netemStats(1000, 0, 1000, 0), 0, "verdict ok", false},
		{"the stamp from make", netemStats(1000, 0, 1000, 0), 0, "verdict ok", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newNetemStand(t)
			stamp := "20261201-120000"
			if err := os.MkdirAll(filepath.Join(s.work, "artifacts"), 0o755); err != nil {
				t.Fatal(err)
			}
			snap := filepath.Join(s.work, "artifacts", "netns-"+stamp+".txt")
			if err := os.WriteFile(snap, []byte("== lab-up\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			old := time.Now().Add(-time.Minute)
			_ = os.Chtimes(snap, old, old)
			if err := os.WriteFile(filepath.Join(s.work, "artifacts", "summary-main-1.json"), []byte("[]"), 0o644); err != nil {
				t.Fatal(err)
			}
			s.file(t, "holder", "")
			s.file(t, "stats", c.stats)
			args, env := []string{"lab-down", stamp}, []string(nil)
			if c.stampEnv {
				args, env = []string{"lab-down"}, []string{"STAMP=" + stamp}
			}
			status, _, stderr, docker, _ := s.run(t, env, args...)
			if status != c.status || !strings.Contains(stderr, c.want) {
				t.Fatalf("status %d, stderr %q; want %d and %q", status, stderr, c.status, c.want)
			}
			text, _ := os.ReadFile(snap)
			lines := strings.Split(strings.TrimSpace(string(text)), "\n")
			if lines[len(lines)-1] != c.want || !strings.Contains(string(text), "summary-main-1.json") {
				t.Fatalf("snapshot ends %q, want %q and the report:\n%s", lines[len(lines)-1], c.want, text)
			}
			if docker[len(docker)-1] != "rm -f jimichi-netns" {
				t.Fatalf("the holder stayed: %v", docker)
			}
		})
	}
}

func TestKindApplyOnTheVethOfEachPod(t *testing.T) {
	s := newNetemStand(t)
	route := []string{"NET_PROFILE=wan100", "ROUTE=10.244.1.5 dev veth1a2b3c4d src 10.244.1.1 uid 0"}
	status, out, stderr, docker, _ := s.run(t, route, "kind", "apply")
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	var tc []string
	for _, c := range docker {
		if strings.Contains(c, "tc ") {
			tc = append(tc, c)
		}
	}
	want := strings.Join([]string{
		"run --rm --network container:jimichi-worker" + netemConfined + "sh -c set -e",
		"tc qdisc del dev veth1a2b3c4d root 2>/dev/null || true",
		"tc qdisc add dev veth1a2b3c4d root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
		"tc qdisc add dev veth1a2b3c4d parent 1:3 handle 30: netem limit 100000 delay 100ms 20ms loss random 0.5%",
		"tc filter add dev veth1a2b3c4d parent 1: protocol ip prio 1 u32 match ip dport 9000 0xffff flowid 1:3",
		"tc filter add dev veth1a2b3c4d parent 1: protocol ip prio 2 u32 match ip sport 9000 0xffff flowid 1:3",
		"date +%s.%N",
	}, "; ")
	if len(tc) != 1 || tc[0] != want {
		t.Fatalf("tc calls\n%q\nwant\n%q", tc, want)
	}
	if !strings.Contains(out, "netem relay-1-abc node=jimichi-worker dev=veth1a2b3c4d limit 100000 delay 100ms 20ms loss random 0.5%") ||
		!strings.Contains(out, "applied_at=1764590410.500000000") {
		t.Fatalf("stdout %q", out)
	}
	state, err := os.ReadFile(filepath.Join(s.work, "artifacts", "netem-kind-jimichi.txt"))
	if err != nil || strings.TrimSpace(string(state)) != "relay-1-abc uid-1 jimichi-worker veth1a2b3c4d" {
		t.Fatalf("state %q: %v", state, err)
	}
}

func TestKindRefusesWhatIsNotTheStand(t *testing.T) {
	for _, c := range []struct {
		name   string
		env    []string
		status int
		docker func([]string) bool
	}{
		{"a node without the kind label", []string{"KIND_LABEL="}, 1, func(d []string) bool {
			return !slices.ContainsFunc(d, func(c string) bool { return strings.HasPrefix(c, "run ") })
		}},
		{"a node of another cluster", []string{"PODS=relay-1-abc uid-1 10.244.1.5 docker-desktop"}, 1, func(d []string) bool { return len(d) == 0 }},
		{"a route to eth0", []string{"ROUTE=10.244.1.5 dev eth0 src 172.18.0.2 uid 0"}, 3, func(d []string) bool {
			return !slices.ContainsFunc(d, func(c string) bool { return strings.Contains(c, "tc ") })
		}},
		{"an address outside the node's range", []string{"CIDR=10.244.2.0/24"}, 3, func(d []string) bool {
			return !slices.ContainsFunc(d, func(c string) bool { return strings.HasPrefix(c, "run ") })
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newNetemStand(t)
			env := append([]string{"NET_PROFILE=wan30", "ROUTE=10.244.1.5 dev veth1a2b3c4d src 10.244.1.1 uid 0"}, c.env...)
			status, _, stderr, docker, _ := s.run(t, env, "kind", "apply")
			if status != c.status || !c.docker(docker) {
				t.Fatalf("status %d, stderr %q, docker %v; want %d", status, stderr, docker, c.status)
			}
		})
	}
}

const nodeTC = "qdisc prio 1: root refcnt 2 bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n" +
	"qdisc netem 30: parent 1:3 limit 100000 delay 30ms  5ms\n" +
	"filter parent 1: protocol ip pref 1 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 flowid 1:3 not_in_hw\n" +
	"  match 00002328/0000ffff at 20\n" +
	"filter parent 1: protocol ip pref 2 u32 chain 0 fh 801::800 order 2048 key ht 801 bkt 0 flowid 1:3 not_in_hw\n" +
	"  match 23280000/ffff0000 at 20\n"

func TestKindCheckNeedsNetemOnTheSamePods(t *testing.T) {
	route := "ROUTE=10.244.1.5 dev veth1a2b3c4d src 10.244.1.1 uid 0"
	s := newNetemStand(t)
	if status, _, stderr, _, _ := s.run(t, []string{"NET_PROFILE=wan30", route}, "kind", "apply"); status != 0 {
		t.Fatalf("apply: %d %q", status, stderr)
	}
	s.file(t, "node-tc", nodeTC)
	if status, _, stderr, _, _ := s.run(t, []string{"NET_PROFILE=wan30", route}, "kind", "check"); status != 0 {
		t.Fatalf("check of the applied profile: %d %q", status, stderr)
	}
	s.file(t, "node-tc", strings.Replace(nodeTC, "delay 30ms  5ms", "delay 30ms  5ms seed 1234567", 1))
	if status, _, stderr, _, _ := s.run(t, []string{"NET_PROFILE=wan30", route}, "kind", "check"); status != 0 {
		t.Fatalf("check with the seed newer kernels report: %d %q", status, stderr)
	}
	s.file(t, "node-tc", nodeTC)
	if status, _, _, _, _ := s.run(t, []string{"NET_PROFILE=wan100", route}, "kind", "check"); status != 1 {
		t.Error("check took wan30 for wan100")
	}
	if status, _, _, _, _ := s.run(t, []string{"NET_PROFILE=lan", route}, "kind", "check"); status != 1 {
		t.Error("check took netem for lan")
	}
	if status, _, stderr, _, _ := s.run(t, []string{"NET_PROFILE=wan30", route, "PODS=relay-1-xyz uid-2 10.244.1.5 jimichi-worker"}, "kind", "check"); status != 1 || !strings.Contains(stderr, "changed since apply") {
		t.Errorf("a new pod passed: %d %q", status, stderr)
	}
	for _, broken := range []struct{ name, tc string }{
		{"the dport filter to class 1:1", strings.Replace(nodeTC, "ht 800 bkt 0 flowid 1:3", "ht 800 bkt 0 flowid 1:1", 1)},
		{"the sport filter to class 1:1", strings.Replace(nodeTC, "ht 801 bkt 0 flowid 1:3", "ht 801 bkt 0 flowid 1:1", 1)},
		{"no prio at the root", strings.Replace(nodeTC, "qdisc prio 1: root refcnt 2", "qdisc prio 1: parent ffff:fff1", 1)},
	} {
		s.file(t, "node-tc", broken.tc)
		if status, _, _, _, _ := s.run(t, []string{"NET_PROFILE=wan30", route}, "kind", "check"); status != 1 {
			t.Errorf("check passed %s", broken.name)
		}
	}
	s.file(t, "node-tc", "qdisc noqueue 0: root refcnt 2\n")
	if status, _, _, _, _ := s.run(t, []string{"NET_PROFILE=wan30", route}, "kind", "check"); status != 1 {
		t.Error("a veth without netem passed")
	}
}

// W·rate > (2h-1)·period + 2h(d+j) + Ld: under wan100 16·0.2 = 3.2 s against
// 5·0.19 + 6·0.12 + 3·(0.24 + 0.2) = 0.95 + 0.72 + 1.32 = 2.99 s, kept; at a
// rate of 150 ms 16·0.15 = 2.4 s < 2.99 s, refused
func TestKindRuleKnownAnswer(t *testing.T) {
	s := newNetemStand(t)
	status, out, stderr, _, _ := s.run(t, []string{"NET_PROFILE=wan100"}, "kind", "rule")
	if status != 0 || !strings.Contains(out, "W·rate 3200ms") || !strings.Contains(out, "= 2990ms") {
		t.Fatalf("wan100: %d %q %q", status, out, stderr)
	}
	if status, _, _, _, _ := s.run(t, []string{"NET_PROFILE=wan100", "RULE_RATE_MS=150"}, "kind", "rule"); status != 1 {
		t.Fatalf("a rate of 150 ms passed: %d", status)
	}
	text, err := os.ReadFile(script(t, "netem.sh"))
	if err != nil {
		t.Fatal(err)
	}
	constant := func(name string) string {
		m := regexp.MustCompile(`(?m)^` + name + `="?(?:\$\{` + name + `:-)?(\d+)`).FindSubmatch(text)
		if m == nil {
			t.Fatalf("no %s in netem.sh", name)
		}
		return string(m[1])
	}
	client := manifests(t, "client.yaml")
	relays := manifests(t, "relay.yaml")
	for _, m := range client {
		if m.kind != "Deployment" {
			continue
		}
		if got := flagValue(argsOf(t, m), "-rate"); got != constant("RULE_RATE_MS")+"ms" {
			t.Errorf("%s: -rate %s, netem.sh %sms", m.name, got, constant("RULE_RATE_MS"))
		}
		if got := flagValue(argsOf(t, m), "-hops"); got != constant("RULE_HOPS") {
			t.Errorf("%s: -hops %s, netem.sh %s", m.name, got, constant("RULE_HOPS"))
		}
	}
	for _, m := range relays {
		if m.kind != "Deployment" {
			continue
		}
		if got := flagValue(argsOf(t, m), "-period"); got != constant("RULE_PERIOD_MS")+"ms" {
			t.Errorf("%s: -period %s, netem.sh %sms", m.name, got, constant("RULE_PERIOD_MS"))
		}
	}
	if constant("RULE_WINDOW") != strconv.Itoa(conversation.DefaultWindow) {
		t.Errorf("window %s, conversation.DefaultWindow %d", constant("RULE_WINDOW"), conversation.DefaultWindow)
	}
}
