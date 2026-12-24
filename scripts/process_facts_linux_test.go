package scripts

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

func TestFactsChild(t *testing.T) {
	mode := os.Getenv("FACTS_CHILD")
	if mode == "" {
		return
	}
	if mode != "bare" {
		policy, err := secmem.ParsePolicy("all,lockall")
		if err == nil {
			err = secmem.HardenProcess()
		}
		if err == nil && mode == "hardened" {
			err = secmem.LockProcess(policy)
		}
		if err == nil && mode == "early" {
			err = unix.Mlockall(unix.MCL_CURRENT | unix.MCL_ONFAULT)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	// a mapping made after the lock, which only MCL_FUTURE covers
	later, err := unix.Mmap(-1, 0, 1<<20, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(later); i += os.Getpagesize() {
		later[i] = 1
	}
	os.Stdout.WriteString("ready\n")
	_, _ = os.Stdin.Read(make([]byte, 1))
}

// the script of process_facts against real processes, where the other tests
// only have its output made up: the same program with the measures,
// without them, and with a lock on the memory of its start alone
func TestProcessFactsOfARealProcess(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("reads another user's process, which takes root")
	}
	for _, c := range []struct {
		mode, trace string
		want        []string
		why         string
	}{
		{"hardened", "", []string{`owner 0 65532`, `core-limit 0 0`, `traceback `, `memory [1-9]\d* [1-9]\d* 0`}, ""},
		{"bare", "GOTRACEBACK=crash", []string{`owner 65532 65532`, `traceback =crash`, `memory 0 [1-9]\d* [1-9]\d*`}, "the kernel holds no locked memory of it"},
		{"early", "", []string{`owner 0 65532`, `memory [1-9]\d* [1-9]\d* [1-9]\d{3,}`}, "kB of it in regions without a lock"},
	} {
		t.Run(c.mode, func(t *testing.T) {
			bin := t.TempDir()
			for name, text := range map[string]string{
				"kubectl": "#!/usr/bin/env bash\necho \"node containerd://$2\"\n",
				"docker":  "#!/usr/bin/env bash\nshift 3\nexec \"$@\"\n",
				"crictl":  "#!/usr/bin/env bash\necho \"$CHILD_PID\"\n",
			} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			// by its link in /proc, since the user of the child cannot walk to
			// the directory of the test binary
			child := exec.Command("/proc/self/exe", "-test.run", "^TestFactsChild$")
			child.Dir = "/"
			child.Env = []string{"PATH=/usr/bin", "FACTS_CHILD=" + c.mode}
			if c.trace != "" {
				child.Env = append(child.Env, c.trace)
			}
			child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65532, Gid: 65532}, Pdeathsig: syscall.SIGKILL}
			in, err := child.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, err := child.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = in.Close()
				_ = child.Wait()
			}()
			if line, err := bufio.NewReader(out).ReadString('\n'); line != "ready\n" {
				t.Fatalf("the child says %q: %v", line, err)
			}
			// the file for the termination message exists in a container alone,
			// and so does the set of dropped capabilities
			cmd := fixture(t, bash(t), "-c", `set -euo pipefail
. "$1"; . <(sed '/^echo "termination-log/d' "$2")
facts=$(process_facts it)
printf '%s\n' "$facts"
none=0000000000000000
hardened_facts it "$(printf '%s\n' "$facts" | sed "s/^thread .*/thread 1 2 1/; s/^caps .*/caps $none $none $none $none $none/")"`,
				"bash", script(t, "lib.sh"), script(t, "checks.sh"))
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "CHILD_PID="+strconv.Itoa(child.Process.Pid), "JIMICHI_CONTEXT=")
			raw, err := cmd.CombinedOutput()
			facts := string(raw)
			for _, want := range append(c.want, `wrote \d+`, `core-pattern .+`, `thread [01] [02] \d+`, `caps( [0-9a-f]{16}){5}`, `swap \d+`) {
				if !regexp.MustCompile(`(?m)^` + want + `$`).MatchString(facts) {
					t.Errorf("no line %q in\n%s", want, facts)
				}
			}
			if (err == nil) != (c.why == "") || !strings.Contains(facts, c.why) {
				t.Errorf("%v, want %q:\n%s", err, c.why, facts)
			}
		})
	}
}
