package scripts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// docker of swapcheck.sh: answers for the relay by its -keymem, the argument
// after the name of the shell
const swapDocker = `#!/usr/bin/env bash
case "$*" in
  *" sh all,lockall 256m") echo "${HELD-VmSwap=0 ballast=0}" ;;
  *" sh all 256m") echo "${WITHOUT-VmSwap=8504 ballast=0}" ;;
  *) echo "unexpected docker: $*" >&2; exit 2 ;;
esac
exit "${DOCKER_CODE:-0}"
`

// the check passes only on a relay without lockall that was swapped and one
// with it that was not; a run in which nothing could be swapped is not a pass
func TestSwapcheckVerdict(t *testing.T) {
	for _, c := range []struct {
		name string
		env  []string
		code int
		says string
	}{
		{"held", nil, 0, "-keymem all,lockall, VmSwap 0 kB"},
		{"no swap on the host", []string{"WITHOUT=VmSwap=0 ballast=137"}, 2, "not valid"},
		{"nothing swapped", []string{"WITHOUT=VmSwap=0 ballast=0"}, 2, "not valid"},
		{"the first ballast ended early", []string{"WITHOUT=VmSwap=12 ballast=137"}, 2, "not valid"},
		{"the second ballast ended early", []string{"HELD=VmSwap=0 ballast=137"}, 2, "not valid"},
		{"lockall let a page out", []string{"HELD=VmSwap=4 ballast=0"}, 1, "lockall let the relay into swap"},
		{"no answer", []string{"HELD="}, 1, "no VmSwap of the relay under -keymem all,lockall"},
		{"docker failed", []string{"DOCKER_CODE=125"}, 1, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			bin := t.TempDir()
			for name, text := range map[string]string{"docker": swapDocker, "go": goStandIn} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := fixture(t, bash(t), script(t, "swapcheck.sh"))
			cmd.Dir = t.TempDir()
			cmd.Env = append(append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH")), c.env...)
			out, _ := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != c.code || !strings.Contains(string(out), c.says) {
				t.Fatalf("exit %d, want %d and %q:\n%s", code, c.code, c.says, out)
			}
		})
	}
}
