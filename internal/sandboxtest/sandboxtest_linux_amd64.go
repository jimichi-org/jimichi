package sandboxtest

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Build builds the command in the working directory as its image does,
// whatever the test was built with
func Build(t *testing.T, cgo string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app")
	cmd := exec.Command("go", "build", "-o", path, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED="+cgo, "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build with CGO_ENABLED=%s: %v\n%s", cgo, err, out)
	}
	return path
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

// CheckFilters wants every thread of a child to carry this many seccomp filters
// of its own. What the kernel already holds on this process it holds on the
// child, so only the difference is the child's
func CheckFilters(t *testing.T, pid, own int) {
	t.Helper()
	mine, err := strconv.Atoi(threadStatus(t, os.Getpid(), "Seccomp_filters")[0])
	if err != nil {
		t.Fatal(err)
	}
	for field, want := range map[string]string{"NoNewPrivs": "1", "Seccomp": "2", "Seccomp_filters": strconv.Itoa(mine + own)} {
		for _, got := range threadStatus(t, pid, field) {
			if got != want {
				t.Errorf("%s is %s on a thread, want %s", field, got, want)
			}
		}
	}
}

// MayLockAll says whether -keymem lockall can start here
func MayLockAll(t *testing.T) bool {
	t.Helper()
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	return lim.Max == unix.RLIM_INFINITY
}

const withoutCalls = "JIMICHI_TEST_WITHOUT_LANDLOCK"

// WithoutLandlock wraps cmd so that it runs under a container profile that
// lacks landlock_*: the test binary runs the test of t again, which calls
// BecomeCommand first and so puts the filter on and becomes cmd
func WithoutLandlock(t *testing.T, cmd *exec.Cmd) *exec.Cmd {
	wrapped := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	wrapped.Env = append(os.Environ(), withoutCalls+"="+strings.Join(cmd.Args, " "))
	return wrapped
}

// BecomeCommand does nothing in a process WithoutLandlock did not start
func BecomeCommand(t *testing.T) {
	argv := strings.Fields(os.Getenv(withoutCalls))
	if len(argv) == 0 {
		return
	}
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
	t.Fatal(unix.Exec(argv[0], argv, nil))
}

// CheckRefusals starts a command that cannot hold the measure, once for each
// thing that withholds it, and wants the end with code 1 and one line that
// names the cause
func CheckRefusals(t *testing.T, app string, args []string) {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "app.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	toFile := exec.Command(app, args...)
	toFile.Stdout = file
	for _, c := range []struct {
		name, want string
		cmd        *exec.Cmd
	}{
		{"output to a file", "sandbox: descriptor 1 writes to a file: ", toFile},
		{"a build with cgo", "sandbox: this build uses cgo: ", exec.Command(Build(t, "1"), args...)},
		{"no Landlock", "sandbox: Landlock is not available (ENOSYS): ", WithoutLandlock(t, exec.Command(app, args...))},
	} {
		var out []byte
		if c.cmd == toFile {
			_ = c.cmd.Run()
			out, _ = os.ReadFile(file.Name())
		} else {
			out, _ = c.cmd.CombinedOutput()
		}
		// what the flags or the swap of the host say comes before
		lines := slices.DeleteFunc(strings.Split(strings.TrimSpace(string(out)), "\n"), func(line string) bool {
			return strings.Contains(line, "swap is on") || strings.Contains(line, "WARNING: -auth=false")
		})
		if c.cmd.ProcessState.ExitCode() != 1 || len(lines) != 1 || !strings.Contains(lines[0], c.want) {
			t.Errorf("%s: %v, want code 1 and one line with %q:\n%s", c.name, c.cmd.ProcessState, c.want, out)
		}
	}
}
