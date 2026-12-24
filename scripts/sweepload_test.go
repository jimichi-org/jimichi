package scripts

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// the stand-ins of the host record: the sampler writes its header and a
// sample, then waits for its stop file; uname names the host; cat gives the
// Windows pid of the shell as WINPID, 4242 when unset; sleep records whole
// seconds and sleeps fractions; date hands out the stamps and the host
// readings of the probe in turn and converts dockerd's time as date does;
// docker records its calls and answers info with dockerd's time
var loadStandIns = map[string]string{
	"cat": `#!/usr/bin/env bash
case "$*" in
  /proc/*/winpid) echo "${WINPID-4242}" ;;
  *) exec "$REAL_CAT" "$@" ;;
esac
`,
	"powershell.exe": `#!/usr/bin/env bash
echo "powershell $*" >>"$DOCKER_CALLS"
while [ $# -gt 0 ]; do
  case "$1" in
    -Out) out=$2; shift ;;
    -Stop) stop=$2; shift ;;
  esac
  shift
done
unix() { cygpath -u "$1" 2>/dev/null || printf '%s' "$1"; }
out=$(unix "$out")
stop=$(unix "$stop")
if [ -z "${NO_SAMPLE:-}" ]; then
  printf '# hostload-v1 os=windows cpus=4 hz=10000000 qpf=10000000 period=2 vmproc=VmmemWSL:1 tool=t\n2026-12-01T12:00:00Z mono=0 busy=0 total=0 vm=0 vmaux=0 vmother=0 self=0 vmpids=1\n' >"$out"
fi
while [ ! -f "$stop" ]; do "$REAL_SLEEP" 0.1; done
echo stopfile >>"$DOCKER_CALLS"
echo '# stop' >>"$out"
`,
	"uname": `#!/usr/bin/env bash
echo "${UNAME:-MINGW64_NT-10.0-26200}"
`,
	"sleep": `#!/usr/bin/env bash
case "$1" in
  *.*) exec "$REAL_SLEEP" "$1" ;;
  *) echo "sleep $*" >>"$DOCKER_CALLS" ;;
esac
`,
	"date": `#!/usr/bin/env bash
if [ "${2:-}" = -d ]; then exec "$REAL_DATE" "$@"; fi
case "$*" in
  *%s.%N*) n=$(($(cat "$STAND/date.n" 2>/dev/null || echo 0) + 1)); echo "$n" >"$STAND/date.n"; sed -n "${n}p" "$STAND/hosttime" ;;
  *) n=$(($(cat "$STAND/stamp.n" 2>/dev/null || echo 0) + 1)); echo "$n" >"$STAND/stamp.n"; printf '20261201-1200%02d\n' "$n" ;;
esac
`,
}

const loadDocker = `#!/usr/bin/env bash
echo "$*" >>"$DOCKER_CALLS"
case "$1" in
  info) n=$(($(cat "$STAND/info.n" 2>/dev/null || echo 0) + 1)); echo "$n" >"$STAND/info.n"; sed -n "${n}p" "$STAND/systime" ;;
  run) exit "${LAB_CODE:-0}" ;;
esac
`

type loadSweep struct {
	status               int
	stdout, stderr, root string
	calls                []string
}

// dockerd's time t seconds after the epoch as docker info prints it
func systemTime(t string) string { return "1970-01-01T00:" + t + "Z" }

// sweep.sh in a committed tree with the stand-ins of the host record first in
// PATH; with profiles the docker of the netem tests stands in, holder and all.
// hosttime and systime are the readings of the probes, one per line
func runLoadSweep(t *testing.T, profiles bool, hosttime, systime []string, env []string, args ...string) loadSweep {
	t.Helper()
	shell := bash(t)
	found, err := fixture(t, shell, "-c", "command -v date && command -v sleep && command -v cat").Output()
	tools := strings.Fields(string(found))
	if err != nil || len(tools) != 3 {
		t.Skipf("no date, sleep or cat for the stand-ins: %v", err)
	}
	gitEnv, root, _ := sweepTree(t)
	stand, bin := t.TempDir(), t.TempDir()
	if profiles {
		s := newNetemStand(t)
		s.file(t, "stats", okStats)
		stand, bin = s.dir, s.bin
	} else if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(loadDocker), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range loadStandIns {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, lines := range map[string][]string{"hosttime": hosttime, "systime": systime} {
		if err := os.WriteFile(filepath.Join(stand, name), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	log := filepath.Join(stand, "calls")
	cmd := fixture(t, shell, append([]string{script(t, "sweep.sh")}, args...)...)
	cmd.Dir = root
	cmd.Env = append(gitEnv, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "DOCKER_CALLS="+filepath.ToSlash(log),
		"STAND="+filepath.ToSlash(stand), "HOSTLOAD_WAIT=5", "REAL_DATE="+tools[0], "REAL_SLEEP="+tools[1], "REAL_CAT="+tools[2])
	cmd.Env = append(cmd.Env, env...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	r := loadSweep{status: cmd.ProcessState.ExitCode(), stdout: out.String(), stderr: errOut.String(), root: root}
	text, _ := os.ReadFile(log)
	if trimmed := strings.TrimSpace(string(text)); trimmed != "" {
		r.calls = strings.Split(trimmed, "\n")
	}
	return r
}

// n probes that each read the host at 100.0 and 100.5 around dockerd at
// 100.2: the offset lies in [100.2 - 100.5, 100.2 - 100.0] = [-0.3, 0.2]
func steadyProbes(n int) (hosttime, systime []string) {
	for range n {
		hosttime = append(hosttime, "100.000000000", "100.500000000")
		systime = append(systime, systemTime("01:40.2"))
	}
	return hosttime, systime
}

func index(calls []string, f func(string) bool) int { return slices.IndexFunc(calls, f) }

func lastLine(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return lines[len(lines)-1]
}

// T16: three probes; the host reads 100.0 and 101.0 around dockerd at 100.7,
// so the offset lies in [100.7 - 101.0, 100.7 - 100.0] = [-0.3, 0.7]; then
// 102.0, 102.4 around 102.3, [-0.1, 0.3]; then 103.0, 103.5 around 103.2,
// [-0.3, 0.2]. Their intersection is [max(-0.3, -0.1, -0.3), min(0.7, 0.3,
// 0.2)] = [-0.1, 0.2]. After the sets three probes at [-0.3, 0.2] meet it,
// so the clock after is ok
func TestSweepClockProbe(t *testing.T) {
	after, afterSys := steadyProbes(3)
	r := runLoadSweep(t, false,
		append([]string{"100.000000000", "101.000000000", "102.000000000", "102.400000000", "103.000000000", "103.500000000"}, after...),
		append([]string{systemTime("01:40.7"), systemTime("01:42.3"), systemTime("01:43.2")}, afterSys...),
		[]string{"SWEEP_CLOCK_PROBES=3", "SWEEP_SETTLE=0"}, "-set", "main", "-flows", "3")
	if r.status != 0 {
		t.Fatalf("status %d, stderr %q\n%s", r.status, r.stderr, strings.Join(r.calls, "\n"))
	}
	run := r.calls[index(r.calls, func(c string) bool { return strings.HasPrefix(c, "run ") })]
	if !strings.Contains(run, " -host-load /out/hostload-20261201-120001.log -host-clock -0.100000,0.200000 -set main -flows 3") {
		t.Fatalf("docker run: %s", run)
	}
	clock, err := os.ReadFile(filepath.Join(r.root, "artifacts", "hostload-20261201-120001.clock"))
	if err != nil || string(clock) != "before [-0.100000, 0.200000]\nafter [-0.300000, 0.200000]\nverdict ok\n" {
		t.Fatalf("clock file %q, %v", clock, err)
	}
	if got := lastLine(r.stdout); got != "clock after: ok [-0.300000, 0.200000]" {
		t.Fatalf("last line %q", got)
	}
}

// T17: the sampler starts first and writes all along: the build, the pause
// after it, five probes, the run with the record and the clock, five probes,
// the stop file, and the verdict of the clock as the last line. A lab run that
// failed keeps its code and still stops the sampler
func TestSweepLoadOrder(t *testing.T) {
	host, sys := steadyProbes(10)
	for _, code := range []string{"0", "3"} {
		r := runLoadSweep(t, false, host, sys, []string{"LAB_CODE=" + code}, "-set", "paced", "-flows", "3")
		if want := map[string]int{"0": 0, "3": 3}[code]; r.status != want {
			t.Fatalf("lab code %s: status %d, stderr %q", code, r.status, r.stderr)
		}
		at := func(prefix string) int {
			return index(r.calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
		}
		sampler, build, settle, firstInfo, run, stop := at("powershell "), at("build "), at("sleep 60"), at("info "), at("run "), at("stopfile")
		infos := 0
		for _, c := range r.calls {
			if strings.HasPrefix(c, "info ") {
				infos++
			}
		}
		if sampler != 0 || !(sampler < build && build < settle && settle < firstInfo && firstInfo < run && run < stop) || infos != 10 || stop != len(r.calls)-1 {
			t.Fatalf("lab code %s: calls\n%s", code, strings.Join(r.calls, "\n"))
		}
		for _, c := range r.calls[firstInfo : firstInfo+5] {
			if c != "info --format {{.SystemTime}}" {
				t.Fatalf("probe %q", c)
			}
		}
		if !strings.Contains(r.calls[run], " -host-load /out/hostload-20261201-120001.log -host-clock -0.300000,0.200000 -set paced -flows 3") ||
			!strings.Contains(r.calls[sampler], "hostload-20261201-120001.log") || !strings.Contains(r.calls[sampler], "-ExecutionPolicy Bypass") ||
			!strings.Contains(r.calls[sampler], " -ParentPid 4242") {
			t.Fatalf("lab code %s: sampler %q, run %q", code, r.calls[sampler], r.calls[run])
		}
		if got := lastLine(r.stdout); got != "clock after: ok [-0.300000, 0.200000]" {
			t.Fatalf("lab code %s: last line %q", code, got)
		}
		record, _ := os.ReadFile(filepath.Join(r.root, "artifacts", "hostload-20261201-120001.log"))
		if !strings.HasSuffix(string(record), "# stop\n") {
			t.Fatalf("record %q", record)
		}
	}
}

// T18: under NET_PROFILES the holder takes the next stamp, 120002; the record
// of the run is the sampler's, 120001
func TestSweepLoadUnderProfiles(t *testing.T) {
	host, sys := steadyProbes(10)
	r := runLoadSweep(t, true, host, sys, []string{"NET_PROFILES=lan", "SWEEP_SETTLE=0"}, "-set", "main", "-flows", "3")
	if r.status != 0 {
		t.Fatalf("status %d, stderr %q\n%s", r.status, r.stderr, strings.Join(r.calls, "\n"))
	}
	run := r.calls[index(r.calls, func(c string) bool { return strings.Contains(c, " jimichi/lab:dev -out ") })]
	sampler := r.calls[index(r.calls, func(c string) bool { return strings.HasPrefix(c, "powershell ") })]
	if !strings.Contains(run, " -net lan -host-load /out/hostload-20261201-120001.log -host-clock ") || !strings.Contains(sampler, "hostload-20261201-120001.log") {
		t.Fatalf("run %q, sampler %q", run, sampler)
	}
	if _, err := os.Stat(filepath.Join(r.root, "artifacts", "netns-20261201-120002.txt")); err != nil || !slices.Contains(r.calls, "rm -f jimichi-netns") {
		t.Fatalf("the snapshot of the holder: %v; calls %v", err, r.calls)
	}
	if got := lastLine(r.stdout); !strings.HasPrefix(got, "clock after: ok") {
		t.Fatalf("last line %q", got)
	}
}

// T19: a set without the mark gets no flags but its record; HOSTLOAD=off
// starts no sampler and probes nothing; a pause that is no whole number, a
// record of the caller, a sampler without a header, a shell without a Windows
// pid for the sampler to watch and a directory outside artifacts stop before
// the run; a host that is not Windows starts no sampler
func TestSweepLoadRefusals(t *testing.T) {
	host, sys := steadyProbes(10)
	has := func(calls []string, prefix string) bool {
		return index(calls, func(c string) bool { return strings.HasPrefix(c, prefix) }) >= 0
	}
	r := runLoadSweep(t, false, host, sys, []string{"SWEEP_SETTLE=0"}, "-set", "perf")
	if run := r.calls[index(r.calls, func(c string) bool { return strings.HasPrefix(c, "run ") })]; r.status != 0 || strings.Contains(run, "-host-") || !has(r.calls, "powershell ") {
		t.Errorf("perf: status %d, calls %v", r.status, r.calls)
	}
	r = runLoadSweep(t, false, host, sys, []string{"SWEEP_SETTLE=0"}, "-set", "trace")
	if run := r.calls[index(r.calls, func(c string) bool { return strings.HasPrefix(c, "run ") })]; r.status != 0 || !strings.Contains(run, " -host-load /out/") {
		t.Errorf("trace: status %d, calls %v", r.status, r.calls)
	}
	r = runLoadSweep(t, false, host, sys, []string{"SWEEP_SETTLE=0", "HOSTLOAD=off"}, "-set", "main")
	if r.status != 0 || has(r.calls, "powershell ") || has(r.calls, "info ") || strings.Contains(r.stdout, "clock after") {
		t.Errorf("HOSTLOAD=off: status %d, calls %v", r.status, r.calls)
	}
	r = runLoadSweep(t, false, host, sys, []string{"SWEEP_SETTLE=0", "UNAME=Linux"}, "-set", "main")
	if r.status != 0 || has(r.calls, "powershell ") || has(r.calls, "info ") {
		t.Errorf("linux: status %d, calls %v", r.status, r.calls)
	}
	for _, c := range []struct {
		env  []string
		args []string
	}{
		{[]string{"SWEEP_SETTLE=x"}, []string{"-set", "main"}},
		{[]string{"SWEEP_SETTLE=0"}, []string{"-host-load", "/out/x.log"}},
		{[]string{"SWEEP_SETTLE=0"}, []string{"-host-clock=0,1"}},
		{[]string{"SWEEP_SETTLE=0", "SWEEP_OUT=/tmp/x"}, []string{"-set", "main"}},
		{[]string{"SWEEP_SETTLE=0", "SWEEP_OUT=artifacts/../x"}, []string{"-set", "main"}},
		{[]string{"SWEEP_SETTLE=0", "WINPID="}, []string{"-set", "main"}},
		{[]string{"SWEEP_SETTLE=0", "WINPID=0"}, []string{"-set", "main"}},
	} {
		r := runLoadSweep(t, false, host, sys, c.env, c.args...)
		if r.status != 2 || len(r.calls) != 0 {
			t.Errorf("%v %v: status %d, calls %v, stderr %q", c.env, c.args, r.status, r.calls, r.stderr)
		}
	}
	r = runLoadSweep(t, false, host, sys, []string{"SWEEP_SETTLE=0", "NO_SAMPLE=1", "HOSTLOAD_WAIT=1"}, "-set", "main")
	if r.status != 2 || has(r.calls, "build ") || !strings.Contains(r.stderr, "host sampler did not start; HOSTLOAD=off runs without it") || !has(r.calls, "stopfile") {
		t.Errorf("no header: status %d, calls %v, stderr %q", r.status, r.calls, r.stderr)
	}
}

// on Linux the container runs as the owner of the reports, with and without the
// holder; elsewhere it keeps the user of the image
func TestSweepWritesReportsAsTheirOwner(t *testing.T) {
	user := regexp.MustCompile(` --user \d+:\d+ -v \S+/artifacts:/out jimichi/lab:dev `)
	for _, c := range []struct {
		uname    string
		profiles bool
		want     bool
	}{
		{"Linux", false, true},
		{"Linux", true, true},
		{"Darwin", false, false},
		{"MINGW64_NT-10.0-26200", false, false},
	} {
		env := []string{"SWEEP_SETTLE=0", "HOSTLOAD=off", "UNAME=" + c.uname}
		if c.profiles {
			env = append(env, "NET_PROFILES=lan")
		}
		r := runLoadSweep(t, c.profiles, nil, nil, env, "-set", "main")
		i := index(r.calls, func(call string) bool { return strings.Contains(call, " jimichi/lab:dev -out ") })
		if r.status != 0 || i < 0 {
			t.Fatalf("%+v: status %d, stderr %q, calls %v", c, r.status, r.stderr, r.calls)
		}
		if run := r.calls[i]; user.MatchString(run) != c.want || strings.Contains(run, "--user") != c.want {
			t.Errorf("%+v: docker run: %s", c, run)
		}
	}
}

// SWEEP_OUT moves the reports and the record into a directory under artifacts
func TestSweepOutUnderArtifacts(t *testing.T) {
	host, sys := steadyProbes(10)
	r := runLoadSweep(t, false, host, sys, []string{"SWEEP_SETTLE=0", "SWEEP_OUT=artifacts/calib-157"}, "-set", "main")
	run := r.calls[index(r.calls, func(c string) bool { return strings.HasPrefix(c, "run ") })]
	if r.status != 0 || !strings.Contains(run, "/artifacts/calib-157:/out ") {
		t.Fatalf("status %d, run %q", r.status, run)
	}
	if _, err := os.Stat(filepath.Join(r.root, "artifacts", "calib-157", "hostload-20261201-120001.log")); err != nil {
		t.Fatal(err)
	}
}
