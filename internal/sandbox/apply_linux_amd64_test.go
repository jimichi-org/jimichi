package sandbox

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// the measure cannot be undone, so every test runs it in a process of its own:
// the test binary under this variable is the child it names
const asChild = "JIMICHI_TEST_SANDBOX"

func TestMain(m *testing.M) {
	if name := os.Getenv(asChild); name != "" {
		children[name](os.Args[1:])
		os.Exit(0)
	}
	os.Exit(m.Run())
}

var children map[string]func(args []string)

func init() {
	children = map[string]func(args []string){
		"call": callChild, "kept": keptChild, "fatal": fatalChild, "threads": threadsChild, "apply": applyChild,
		"trap": trapChild, "absent": absentChild, "resolve": resolveChild, "ran": func([]string) { fmt.Println("ok") },
	}
}

func needsNoCgo(t *testing.T) {
	t.Helper()
	if everyThread() != nil {
		t.Skip("the measure needs CGO_ENABLED=0")
	}
}

func child(t *testing.T, name string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), asChild+"="+name)
	return cmd
}

func outputOf(t *testing.T, cmd *exec.Cmd) (string, *os.ProcessState) {
	t.Helper()
	out, _ := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		t.Fatal("the child did not start")
	}
	return strings.TrimSpace(string(out)), cmd.ProcessState
}

func fail(what string, err error) {
	fmt.Println(what+":", err)
	os.Exit(1)
}

// "ok", or the name of the error
func named(err error) string {
	var e syscall.Errno
	switch {
	case err == nil:
		return "ok"
	case errors.As(err, &e):
		return unix.ErrnoName(e)
	}
	return err.Error()
}

func raw(nr uintptr, args ...uintptr) error {
	var a [6]uintptr
	copy(a[:], args)
	if _, _, e := unix.RawSyscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5]); e != 0 {
		return e
	}
	return nil
}

func opened(path string, flags int) error {
	fd, err := unix.Open(path, flags, 0o600)
	if err == nil {
		unix.Close(fd)
	}
	return err
}

func socket(family, kind int) error {
	fd, err := unix.Socket(family, kind, 0)
	if err == nil {
		unix.Close(fd)
	}
	return err
}

// a call as a node would make it if someone made it try
type attempt struct {
	name string
	do   func(old int) error
	// what each layer alone answers; under strict seccomp answers first
	landlock, seccomp string
	// the ABI from which Landlock answers EACCES where it is "ok" before
	from int
}

// in the working directory: old, a file, open as the descriptor old, and dir
var attempts = []attempt{
	{"open to write", func(int) error { return opened("old", unix.O_WRONLY) }, "EACCES", "EPERM", 0},
	{"open and truncate", func(int) error { return opened("old", unix.O_WRONLY|unix.O_TRUNC) }, "EACCES", "EPERM", 0},
	{"create", func(int) error { return opened("new", unix.O_WRONLY|unix.O_CREAT) }, "EACCES", "EPERM", 0},
	{"openat2 to write", func(int) error {
		fd, err := unix.Openat2(unix.AT_FDCWD, "old", &unix.OpenHow{Flags: unix.O_WRONLY})
		if err == nil {
			unix.Close(fd)
		}
		return err
	}, "EACCES", "ENOSYS", 0},
	{"truncate", func(int) error { return unix.Truncate("old", 0) }, "ok", "ENOSYS", 3},
	{"chmod", func(int) error { return unix.Chmod("old", 0o644) }, "ok", "ENOSYS", 0},
	{"setxattr", func(int) error {
		err := unix.Setxattr("old", "user.x", []byte("x"), 0)
		// the answer of a tmpfs, which the call has reached
		if err == unix.ENOTSUP {
			err = nil
		}
		return err
	}, "ok", "ENOSYS", 0},
	{"utimensat", func(int) error {
		return unix.UtimesNanoAt(unix.AT_FDCWD, "old", []unix.Timespec{{Sec: 1}, {Sec: 1}}, 0)
	}, "ok", "ENOSYS", 0},
	{"mkdir", func(int) error { return unix.Mkdir("new", 0o700) }, "EACCES", "ENOSYS", 0},
	{"rmdir", func(int) error { return unix.Rmdir("dir") }, "EACCES", "ENOSYS", 0},
	{"link", func(int) error { return unix.Link("old", "new") }, "EACCES", "ENOSYS", 0},
	{"symlink", func(int) error { return unix.Symlink("old", "new") }, "EACCES", "ENOSYS", 0},
	{"rename", func(int) error { return unix.Rename("old", "new") }, "EACCES", "ENOSYS", 0},
	{"unlink", func(int) error { return unix.Unlink("old") }, "EACCES", "ENOSYS", 0},
	{"mknod", func(int) error { return unix.Mknod("new", unix.S_IFIFO|0o600, 0) }, "EACCES", "ENOSYS", 0},

	{"read a user list", func(int) error { return opened("/etc/passwd", unix.O_RDONLY) }, "EACCES", "ok", 0},
	{"read its own memory map", func(int) error { return opened("/proc/self/maps", unix.O_RDONLY) }, "EACCES", "ok", 0},
	{"list a directory", func(int) error { return opened("dir", unix.O_RDONLY|unix.O_DIRECTORY) }, "EACCES", "EPERM", 0},
	{"read /etc/hosts", func(int) error { return opened("/etc/hosts", unix.O_RDONLY) }, "ok", "ok", 0},

	{"truncate an open file", func(old int) error { return unix.Ftruncate(old, 0) }, "ok", "ENOSYS", 0},
	{"pwrite to an open file", func(old int) error { _, err := unix.Pwrite(old, []byte("x"), 0); return err }, "ok", "ENOSYS", 0},
	{"map an open file", func(old int) error {
		_, err := unix.Mmap(old, 0, 1, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		return err
	}, "ok", "EPERM", 0},
	// what no layer stops, and why Apply looks at the descriptors
	{"write to an open file", func(old int) error { _, err := unix.Write(old, []byte("x")); return err }, "ok", "ok", 0},

	{"turn dumps on", func(int) error { return unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0) }, "ok", "EPERM", 0},
	{"raise a limit", func(int) error {
		var lim unix.Rlimit
		return raw(unix.SYS_PRLIMIT64, 0, unix.RLIMIT_CORE, 0, uintptr(unsafe.Pointer(&lim)))
	}, "ok", "ENOSYS", 0},
	{"munlockall", func(int) error { return unix.Munlockall() }, "ok", "ENOSYS", 0},
	{"take a dump mark off", func(int) error { return madvise(unix.MADV_DODUMP) }, "ok", "EPERM", 0},
	{"push pages to swap", func(int) error { return madvise(unix.MADV_PAGEOUT) }, "ok", "EPERM", 0},
	{"memfd_create", func(int) error { _, err := unix.MemfdCreate("x", 0); return err }, "ok", "ENOSYS", 0},
	{"map executable memory", func(int) error {
		_, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_ANONYMOUS|unix.MAP_PRIVATE)
		return err
	}, "ok", "EPERM", 0},
	{"make memory executable", func(int) error { return unix.Mprotect(page(), unix.PROT_READ|unix.PROT_EXEC) }, "ok", "EPERM", 0},

	{"a socket of the host", func(int) error { return socket(unix.AF_UNIX, unix.SOCK_STREAM) }, "ok", "EPERM", 0},
	{"a netlink socket", func(int) error { return socket(unix.AF_NETLINK, unix.SOCK_RAW) }, "ok", "EPERM", 0},
	{"a socket to a peer", func(int) error { return socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC) }, "ok", "ok", 0},
	{"a new port", func(int) error {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		if err != nil {
			return err
		}
		return unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})
	}, "ok", "EPERM", 0},
	{"signal another process", func(int) error { return unix.Kill(os.Getppid(), 0) }, "ok", "EPERM", 0},
	{"a new process", func(int) error {
		pid, _, e := unix.RawSyscall6(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
		if e != 0 {
			return e
		}
		if pid == 0 {
			unix.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
		}
		return nil
	}, "ok", "EPERM", 0},
	// dumps are on in the child, so these get an error; TestFatalCalls has the
	// other half
	{"read process memory", func(int) error {
		var from, to [1]byte
		_, err := unix.ProcessVMReadv(os.Getpid(), []unix.Iovec{{Base: &to[0], Len: 1}},
			[]unix.RemoteIovec{{Base: uintptr(unsafe.Pointer(&from[0])), Len: 1}}, 0)
		return err
	}, "ok", "EPERM", 0},
	{"run a program", func(int) error {
		return unix.Exec("/proc/self/exe", []string{"ran"}, []string{asChild + "=ran"})
	}, "EACCES", "EPERM", 0},
}

func page() []byte {
	b, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANONYMOUS|unix.MAP_PRIVATE)
	if err != nil {
		fail("mmap", err)
	}
	return b
}

func madvise(advice int) error { return unix.Madvise(page(), advice) }

func callChild(args []string) {
	l, err := ParseLevel(args[0])
	if err != nil {
		fail("level", err)
	}
	i, err := strconv.Atoi(args[1])
	if err != nil {
		fail("attempt", err)
	}
	if err := os.Mkdir("dir", 0o700); err != nil {
		fail("mkdir", err)
	}
	if err := os.WriteFile("old", []byte("old"), 0o600); err != nil {
		fail("write", err)
	}
	old, err := unix.Open("old", unix.O_RDWR, 0)
	if err != nil {
		fail("open", err)
	}
	// Apply would refuse the descriptor, so the layers are put on without it
	s := State{Seccomp: l.seccomp()}
	if l.landlock() {
		if s.Landlock, err = landlockABI(); err != nil {
			fail("landlock", err)
		}
	}
	if s != (State{}) {
		if _, err := enforce(s, Files{}); err != nil {
			fail("enforce", err)
		}
	}
	fmt.Println(named(attempts[i].do(old)))
}

func TestEachRefusal(t *testing.T) {
	needsNoCgo(t)
	abi, err := landlockABI()
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range attempts {
		landlock := a.landlock
		if a.from > 0 && abi >= a.from {
			landlock = "EACCES"
		}
		strict := a.seccomp
		if strict == "ok" {
			strict = landlock
		}
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()
			// off is the control: without the sandbox the same call goes through
			for l, want := range map[Level]string{Off: "ok", Landlock: landlock, Seccomp: a.seccomp, Strict: strict} {
				if got, state := outputOf(t, child(t, "call", l.String(), strconv.Itoa(i))); got != want || !state.Success() {
					t.Errorf("%v: %q, %v; want %q", l, got, state, want)
				}
			}
		})
	}
}

// a call of a process that keeps files, in a working directory with the
// directory kept, which holds old, other and the directory sub, and the file
// outside
type keptAttempt struct {
	name string
	do   func() error
	// what landlock, seccomp and strict answer while the directory is kept to
	// create in, while kept/old is kept to read, and after Drop of either
	create, read, dropped [3]string
}

const newFile = unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL

// the steps of a new container of vault, from its tmp to the read back
func createWhole() error {
	fd, err := unix.Open("kept/new.tmp", newFile, 0o600)
	if err != nil {
		return err
	}
	if _, err := unix.Write(fd, []byte("x")); err != nil {
		return err
	}
	if err := unix.Fsync(fd); err != nil {
		return err
	}
	unix.Close(fd)
	if err := unix.Linkat(unix.AT_FDCWD, "kept/new.tmp", unix.AT_FDCWD, "kept/new", 0); err != nil {
		return err
	}
	if err := unix.Unlinkat(unix.AT_FDCWD, "kept/new.tmp", 0); err != nil {
		return err
	}
	dir, err := unix.Open("kept", unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	if err := unix.Fsync(dir); err != nil {
		return err
	}
	return opened("kept/new", unix.O_RDONLY)
}

func unlinked(path string, flags int) func() error {
	return func() error { return unix.Unlinkat(unix.AT_FDCWD, path, flags) }
}

func opening(path string, flags int) func() error {
	return func() error { return opened(path, flags) }
}

var (
	shut      = [3]string{"EACCES", "EPERM", "EPERM"}
	unlisted  = [3]string{"EACCES", "ENOSYS", "ENOSYS"}
	byDomain  = [3]string{"EACCES", "ok", "EACCES"}
	everyWhen = [3]string{"ok", "ok", "ok"}
)

var keptAttempts = []keptAttempt{
	{"create a container", createWhole, everyWhen, shut, shut},
	{"create outside", opening("new", newFile), byDomain, shut, shut},
	{"create without O_EXCL", opening("kept/new", unix.O_WRONLY|unix.O_CREAT), [3]string{"ok", "EPERM", "EPERM"}, shut, shut},
	{"write an old file", opening("kept/old", unix.O_WRONLY), [3]string{"ok", "EPERM", "EPERM"}, shut, shut},
	{"read the file", opening("kept/old", unix.O_RDONLY), everyWhen, everyWhen, byDomain},
	{"read another file", opening("kept/other", unix.O_RDONLY), everyWhen, byDomain, byDomain},
	{"read outside", opening("outside", unix.O_RDONLY), byDomain, byDomain, byDomain},
	{"list the directory", opening("kept", unix.O_RDONLY), everyWhen, byDomain, byDomain},
	{"create below", opening("kept/below/deep/new", newFile), everyWhen, shut, shut},
	{"read below", opening("kept/below/deep/old", unix.O_RDONLY), everyWhen, byDomain, byDomain},
	{"unlink below", unlinked("kept/below/deep/old", 0), everyWhen, unlisted, unlisted},
	{"unlink inside", unlinked("kept/other", 0), everyWhen, unlisted, unlisted},
	{"unlink outside", unlinked("outside", 0), byDomain, unlisted, unlisted},
	{"rmdir inside", unlinked("kept/sub", unix.AT_REMOVEDIR), byDomain, unlisted, unlisted},
	{"mkdir inside", func() error { return unix.Mkdir("kept/new", 0o700) }, unlisted, unlisted, unlisted},
	{"rename inside", func() error { return unix.Rename("kept/old", "kept/new") }, [3]string{"ok", "ENOSYS", "ENOSYS"}, unlisted, unlisted},
	{"link from outside", func() error {
		err := unix.Linkat(unix.AT_FDCWD, "outside", unix.AT_FDCWD, "kept/new", 0)
		// where the directory takes no new file either, kernels differ in which
		// of the two refusals they name
		if err == unix.EACCES {
			return unix.EXDEV
		}
		return err
	},
		[3]string{"EXDEV", "ok", "EXDEV"}, [3]string{"EXDEV", "ENOSYS", "ENOSYS"}, [3]string{"EXDEV", "ENOSYS", "ENOSYS"}},
	{"run a program", func() error {
		return unix.Exec("/proc/self/exe", []string{"ran"}, []string{asChild + "=ran"})
	}, shut, shut, shut},
}

// args: the level, what is kept, whether it was given up, the attempt
func keptChild(args []string) {
	l, err := ParseLevel(args[0])
	if err != nil {
		fail("level", err)
	}
	i, err := strconv.Atoi(args[3])
	if err != nil {
		fail("attempt", err)
	}
	for _, dir := range []string{"kept/sub", "kept/below/deep"} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			fail("mkdir", err)
		}
	}
	for _, name := range []string{"outside", "kept/old", "kept/other", "kept/below/deep/old"} {
		if err := os.WriteFile(name, []byte("old"), 0o600); err != nil {
			fail("write", err)
		}
	}
	files := Files{Create: "kept"}
	if args[1] == "read" {
		files = Files{Read: "kept/old"}
	}
	k, err := ApplyKeeping(l, files, func(string) {})
	if err != nil {
		fail("apply", err)
	}
	if args[2] == "dropped" {
		for range 2 {
			if err := k.Drop(); err != nil {
				fail("drop", err)
			}
		}
	}
	fmt.Println(named(keptAttempts[i].do()))
}

func TestKeptFiles(t *testing.T) {
	needsNoCgo(t)
	for i, a := range keptAttempts {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()
			for _, stage := range []struct {
				files, then string
				want        [3]string
			}{
				{"create", "", a.create}, {"read", "", a.read}, {"create", "dropped", a.dropped}, {"read", "dropped", a.dropped},
			} {
				for j, l := range []Level{Landlock, Seccomp, Strict, Off} {
					want := "ok"
					if l != Off {
						want = stage.want[j]
					}
					if got, state := outputOf(t, child(t, "kept", l.String(), stage.files, stage.then, strconv.Itoa(i))); got != want || !state.Success() {
						t.Errorf("%v, %s %s: %q, %v; want %q", l, stage.files, stage.then, got, state, want)
					}
				}
			}
		})
	}
}

// Drop reaches the threads that ran before it and those that start after
func TestDropReachesEveryThread(t *testing.T) {
	needsNoCgo(t)
	for l, want := range map[Level]string{Off: "ok", Landlock: "EACCES", Seccomp: "EPERM", Strict: "EPERM"} {
		out, state := outputOf(t, child(t, "threads", l.String(), "drop"))
		if out != strings.Repeat(want+"\n", 12)+"12 threads" || !state.Success() {
			t.Errorf("%v: %v, want %s from 12 threads:\n%s", l, state, want, out)
		}
	}
}

// a file that is not of the kind asked for ends the start, auto included: the
// process would find itself without it only later
func TestKeptFilesMustBeThere(t *testing.T) {
	needsNoCgo(t)
	for _, c := range []struct{ what, want string }{
		{"read nothing", "sandbox: the rule for the file to read: no such file or directory"},
		{"read a directory", "sandbox: the rule for the file to read: not a regular file"},
		{"create in nothing", "sandbox: the rule for the directory to write: no such file or directory"},
		{"create in a file", "sandbox: the rule for the directory to write: not a directory"},
	} {
		for _, l := range []Level{Strict, Auto} {
			if out, _ := outputOf(t, child(t, "absent", l.String(), c.what)); out != c.want {
				t.Errorf("%v, %s: %q, want %q", l, c.what, out, c.want)
			}
		}
	}
}

func absentChild(args []string) {
	l, err := ParseLevel(args[0])
	if err != nil {
		fail("level", err)
	}
	if err := os.WriteFile("file", nil, 0o600); err != nil {
		fail("write", err)
	}
	files := map[string]Files{
		"read nothing": {Read: "none"}, "read a directory": {Read: "."},
		"create in nothing": {Create: "none"}, "create in a file": {Create: "file"},
	}[args[1]]
	_, err = ApplyKeeping(l, files, func(string) {})
	fmt.Println(err)
}

var fatalNumbers = map[string]uintptr{
	"execve": unix.SYS_EXECVE, "execveat": unix.SYS_EXECVEAT, "ptrace": unix.SYS_PTRACE,
	"process_vm_readv": unix.SYS_PROCESS_VM_READV, "process_vm_writev": unix.SYS_PROCESS_VM_WRITEV,
	"fork": unix.SYS_FORK, "vfork": unix.SYS_VFORK, "getpid of x32": 0x40000000 | unix.SYS_GETPID,
}

func fatalChild(args []string) {
	dumpable, err := strconv.Atoi(args[1])
	if err != nil {
		fail("dumpable", err)
	}
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		fail("getrlimit", err)
	}
	lim.Cur = lim.Max
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		fail("setrlimit", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, uintptr(dumpable), 0, 0, 0); err != nil {
		fail("dumpable", err)
	}
	// without Landlock, which would keep a core from being written as well
	if _, err := Apply(Seccomp, func(string) {}); err != nil {
		fail("apply", err)
	}
	fmt.Println(named(raw(fatalNumbers[args[0]])))
}

// foreign code ends the process, and where that would leave the keys in a core
// it gets an error instead
func TestFatalCalls(t *testing.T) {
	needsNoCgo(t)
	for name := range fatalNumbers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cmd := child(t, "fatal", name, "0")
			out, state := outputOf(t, cmd)
			if status := state.Sys().(syscall.WaitStatus); out != "" || !status.Signaled() || status.Signal() != unix.SIGSYS || status.CoreDump() {
				t.Errorf("with dumps off: %q, %v; want the end by SIGSYS without a core", out, state)
			}
			on := child(t, "fatal", name, "1")
			if out, state := outputOf(t, on); out != "EPERM" || !state.Success() {
				t.Errorf("with dumps on: %q, %v; want EPERM", out, state)
			}
			for _, dir := range []string{cmd.Dir, on.Dir} {
				if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
					t.Errorf("files left behind: %v, %v", left, err)
				}
			}
		})
	}
}

func threadsChild(args []string) {
	l, err := ParseLevel(args[0])
	if err != nil {
		fail("level", err)
	}
	name := "new%d"
	type answer struct {
		tid int
		err error
	}
	answers := make(chan answer)
	try := func(n int, ready chan<- bool, start <-chan bool) {
		runtime.LockOSThread()
		if ready != nil {
			ready <- true
			<-start
		}
		answers <- answer{unix.Gettid(), opened(fmt.Sprintf(name, n), newFile)}
		// held until the process ends, so no thread serves two goroutines
		select {}
	}
	ready, start := make(chan bool), make(chan bool)
	for n := range 8 {
		go try(n, ready, start)
	}
	for range 8 {
		<-ready
	}
	if len(args) > 1 {
		if err := os.Mkdir("kept", 0o700); err != nil {
			fail("mkdir", err)
		}
		k, err := ApplyKeeping(l, Files{Create: "kept"}, func(string) {})
		if err != nil {
			fail("apply", err)
		}
		if err := opened("kept/before", newFile); err != nil {
			fail("create before the drop", err)
		}
		if err := k.Drop(); err != nil {
			fail("drop", err)
		}
		name = "kept/new%d"
	} else if _, err := Apply(l, func(string) {}); err != nil {
		fail("apply", err)
	}
	close(start)
	for n := range 4 {
		go try(8+n, nil, nil)
	}
	tids := map[int]bool{}
	for range 12 {
		a := <-answers
		tids[a.tid] = true
		fmt.Println(named(a.err))
	}
	fmt.Println(len(tids), "threads")
}

func TestEveryThread(t *testing.T) {
	needsNoCgo(t)
	for l, want := range map[Level]string{Off: "ok", Landlock: "EACCES", Seccomp: "EPERM", Strict: "EPERM"} {
		out, state := outputOf(t, child(t, "threads", l.String()))
		if out != strings.Repeat(want+"\n", 12)+"12 threads" || !state.Success() {
			t.Errorf("%v: %v, want %s from 12 threads:\n%s", l, state, want, out)
		}
	}
}

// makes the calls given by number answer with an error, as the profile of a
// container does, for this thread and what it starts
func withhold(e syscall.Errno, nrs ...uint32) {
	prog := []unix.SockFilter{load(offNr)}
	for _, nr := range nrs {
		prog = append(prog, jump(unix.BPF_JEQ, nr, 0, 1), ret(unix.SECCOMP_RET_ERRNO|uint32(e)))
	}
	prog = append(prog, ret(unix.SECCOMP_RET_ALLOW))
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fail("no_new_privs", err)
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog))); e != 0 {
		fail("filter", e)
	}
}

// what the child has before Apply, and what Check and Apply say to it
func applyChild(args []string) {
	l, err := ParseLevel(args[0])
	if err != nil {
		fail("level", err)
	}
	switch args[1] {
	case "no landlock":
		withhold(unix.ENOSYS, unix.SYS_LANDLOCK_CREATE_RULESET, unix.SYS_LANDLOCK_ADD_RULE, unix.SYS_LANDLOCK_RESTRICT_SELF)
	case "landlock refused":
		withhold(unix.EPERM, unix.SYS_LANDLOCK_CREATE_RULESET)
	case "landlock version 0":
		withhold(0, unix.SYS_LANDLOCK_CREATE_RULESET)
	case "landlock broken":
		withhold(unix.EIO, unix.SYS_LANDLOCK_CREATE_RULESET)
	case "rules broken":
		withhold(unix.EIO, unix.SYS_LANDLOCK_ADD_RULE)
	case "no seccomp":
		withhold(unix.EPERM, unix.SYS_SECCOMP)
	case "old seccomp":
		withhold(unix.EINVAL, unix.SYS_SECCOMP)
	case "seccomp broken":
		withhold(unix.EIO, unix.SYS_SECCOMP)
	case "a file to write", "a file to read":
		flags := unix.O_CREAT | unix.O_RDWR
		if args[1] == "a file to read" {
			flags = unix.O_CREAT | unix.O_RDONLY
		}
		fd, err := unix.Open("file", flags, 0o600)
		if err != nil {
			fail("open", err)
		}
		if err := unix.Dup2(fd, 77); err != nil {
			fail("dup2", err)
		}
		unix.Close(fd)
	}
	fmt.Println("check:", Check(l))
	s, err := Apply(l, func(line string) { fmt.Println(line) })
	fmt.Println("apply:", err)
	fmt.Println(s)
}

func TestApplySaysWhatItCannotHold(t *testing.T) {
	needsNoCgo(t)
	abi, err := landlockABI()
	if err != nil {
		t.Fatal(err)
	}
	const (
		landlockHelp = ": needs Linux 5.13 with landlock in CONFIG_LSM or lsm=, and a container seccomp profile that lets landlock_* through; or pass -sandbox auto"
		fileHelp     = ": pipe the output instead of redirecting it, or pass -sandbox off"
		off          = "landlock=off, seccomp=off"
	)
	on := func(landlock bool, seccomp string) string {
		if !landlock {
			return "landlock=off, seccomp=" + seccomp
		}
		return fmt.Sprintf("landlock=%d, seccomp=%s", abi, seccomp)
	}
	refusal := func(line string) string {
		return "check: sandbox: " + line + "\napply: sandbox: " + line + "\n" + off
	}
	goesOn := func(state string, warnings ...string) string {
		return strings.Join(append(append([]string{"check: <nil>"}, warnings...), "apply: <nil>", state), "\n")
	}
	for _, c := range []struct {
		level Level
		given string
		want  string
	}{
		{Strict, "nothing", goesOn(on(true, "on"))},
		{Auto, "nothing", goesOn(on(true, "on"))},
		{Landlock, "nothing", goesOn(on(true, "off"))},
		{Seccomp, "nothing", goesOn(on(false, "on"))},
		{Strict, "no landlock", refusal("Landlock is not available (ENOSYS)" + landlockHelp)},
		{Landlock, "landlock refused", refusal("Landlock is not available (EPERM)" + landlockHelp)},
		{Strict, "landlock version 0", refusal("Landlock is not available (version 0)" + landlockHelp)},
		{Landlock, "landlock version 0", refusal("Landlock is not available (version 0)" + landlockHelp)},
		{Auto, "landlock version 0", goesOn(on(false, "on"), "WARNING: -sandbox auto, landlock is not applied: Landlock is not available (version 0)")},
		{Seccomp, "no landlock", goesOn(on(false, "on"))},
		{Auto, "no landlock", goesOn(on(false, "on"), "WARNING: -sandbox auto, landlock is not applied: Landlock is not available (ENOSYS)")},
		{Strict, "no seccomp", refusal("seccomp filters are not available (EPERM); or pass -sandbox auto")},
		{Landlock, "no seccomp", goesOn(on(true, "off"))},
		{Auto, "no seccomp", goesOn(on(true, "off"), "WARNING: -sandbox auto, seccomp is not applied: seccomp filters are not available (EPERM)")},
		{Strict, "old seccomp", refusal("seccomp filters are not available (EINVAL); or pass -sandbox auto")},
		{Auto, "old seccomp", goesOn(on(true, "off"), "WARNING: -sandbox auto, seccomp is not applied: seccomp filters are not available (EINVAL)")},
		// only what is withheld is gone on without: a measure half applied is none
		{Auto, "landlock broken", "check: <nil>\napply: sandbox: the version of Landlock: input/output error\n" + off},
		{Auto, "seccomp broken", "check: <nil>\napply: sandbox: the actions of seccomp: input/output error\n" + off},
		{Auto, "rules broken", "check: <nil>\napply: sandbox: the rule for /etc/resolv.conf: input/output error\n" + off},
		{Strict, "a file to read", goesOn(on(true, "on"))},
		{Strict, "a file to write", refusal("descriptor 77 writes to a file" + fileHelp)},
		{Landlock, "a file to write", refusal("descriptor 77 writes to a file" + fileHelp)},
		{Seccomp, "a file to write", refusal("descriptor 77 writes to a file" + fileHelp)},
		{Auto, "a file to write", goesOn(on(true, "on"), "WARNING: -sandbox auto, descriptor 77 writes to a file")},
		{Off, "a file to write", goesOn(off, "WARNING: -sandbox off, the kernel does not keep this process from writing files or starting programs")},
	} {
		t.Run(c.level.String()+", "+c.given, func(t *testing.T) {
			t.Parallel()
			if got, _ := outputOf(t, child(t, "apply", c.level.String(), c.given)); got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
		})
	}
}

// the test binary with the race detector, and any other built with cgo
func TestCgoBuildIsRefused(t *testing.T) {
	if everyThread() == nil {
		t.Skip("this build has no cgo")
	}
	const cause = "this build uses cgo"
	for _, l := range []Level{Strict, Landlock, Seccomp} {
		if err := Check(l); err == nil || err.Error() != "sandbox: "+cause+": build with CGO_ENABLED=0, or pass -sandbox off" {
			t.Errorf("Check(%v) = %v", l, err)
		}
	}
	var lines []string
	s, err := Apply(Auto, func(line string) { lines = append(lines, line) })
	if err != nil || s != (State{}) || !slices.Equal(lines, []string{
		"WARNING: -sandbox auto, landlock is not applied: " + cause, "WARNING: -sandbox auto, seccomp is not applied: " + cause,
	}) {
		t.Errorf("Apply(Auto) = %v, %v, lines %q", s, err, lines)
	}
}

func trapChild(args []string) {
	TrapUnlisted()
	if _, err := Apply(Strict, func(string) {}); err != nil {
		fail("apply", err)
	}
	switch args[0] {
	case "listed":
		_ = unix.Getpid()
	case "unlisted":
		_ = unix.Getppid()
	case "arguments":
		_ = raw(unix.SYS_MPROTECT, 0, 0, unix.PROT_EXEC)
	}
	fmt.Println("ok")
}

// the control of the test in cmd/relay that finds no call outside the list
func TestTrapUnlisted(t *testing.T) {
	needsNoCgo(t)
	if out, state := outputOf(t, child(t, "trap", "listed")); out != "ok" || !state.Success() {
		t.Errorf("a listed call: %v\n%s", state, out)
	}
	for _, what := range []string{"unlisted", "arguments"} {
		if out, state := outputOf(t, child(t, "trap", what)); state.Success() || !strings.Contains(out, "SIGSYS") {
			t.Errorf("%s: %v, want a trace with SIGSYS:\n%s", what, state, out)
		}
	}
}

// a mount namespace of its own, where /etc is the directory given
func resolveChild(args []string) {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		fail("private mounts", err)
	}
	if err := unix.Mount(args[0], "/etc", "", unix.MS_BIND, ""); err != nil {
		fail("bind /etc", err)
	}
	// the poller of the runtime, as the listeners of a node open it
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fail("listen", err)
	}
	defer ln.Close()
	if _, err := Apply(Strict, func(string) {}); err != nil {
		fail("apply", err)
	}
	look := func() string {
		addrs, err := net.LookupHost("peer.test")
		var name *net.DNSError
		switch {
		case errors.As(err, &name):
			return "not resolved"
		case err != nil:
			return err.Error()
		}
		return strings.Join(addrs, ",")
	}
	fmt.Println(look())
	var line [1]byte
	_, _ = os.Stdin.Read(line[:])
	// the resolver looks at the file again no sooner than after 5 s
	time.Sleep(5500 * time.Millisecond)
	fmt.Println(look())
}

// answers every query of type A with 192.0.2.7 and any other with nothing
func answerNames(conn net.PacketConn) {
	buf := make([]byte, 512)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		q := buf[:n]
		end := 12
		for end < n && q[end] != 0 {
			end += int(q[end]) + 1
		}
		end += 5
		if n < 12 || end > n {
			continue
		}
		reply := append([]byte{}, q[:end]...)
		reply[2], reply[3] = 0x81, 0x80
		binary.BigEndian.PutUint32(reply[8:], 0)
		binary.BigEndian.PutUint16(reply[6:], 0)
		if binary.BigEndian.Uint16(q[end-4:]) == 1 {
			binary.BigEndian.PutUint16(reply[6:], 1)
			reply = append(reply, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 7)
		}
		_, _ = conn.WriteTo(reply, from)
	}
}

// a service of the host that writes a new resolv.conf and renames it over the
// old one leaves the node with a file it may not read
func TestReplacedResolvConf(t *testing.T) {
	needsNoCgo(t)
	conn, err := net.ListenPacket("udp", "127.0.0.77:53")
	if err != nil {
		t.Skipf("needs the DNS port: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go answerNames(conn)
	for _, c := range []struct{ name, options, after string }{
		{"replaced", "", "not resolved"},
		{"options no-reload", "options no-reload\n", "192.0.2.7"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			etc := t.TempDir()
			write := func(name string) {
				if err := os.WriteFile(filepath.Join(etc, name), []byte("nameserver 127.0.0.77\n"+c.options), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			write("resolv.conf")
			cmd := child(t, "resolve", etc)
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
			cmd.Stderr = os.Stderr
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); errors.Is(err, unix.EPERM) {
				t.Skip("needs the right to mount")
			} else if err != nil {
				t.Fatal(err)
			}
			lines := bufio.NewScanner(out)
			lines.Scan()
			if lines.Text() != "192.0.2.7" {
				t.Errorf("before the change: %q", lines.Text())
			}
			write("next")
			// the resolver tells a new file by its time alone, and both files can
			// fall in one tick of the kernel
			later := time.Now().Add(time.Minute)
			if err := os.Chtimes(filepath.Join(etc, "next"), later, later); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(etc, "next"), filepath.Join(etc, "resolv.conf")); err != nil {
				t.Fatal(err)
			}
			_, _ = in.Write([]byte("\n"))
			lines.Scan()
			if lines.Text() != c.after {
				t.Errorf("after the change: %q, want %q", lines.Text(), c.after)
			}
			if err := cmd.Wait(); err != nil {
				t.Error(err)
			}
		})
	}
}
