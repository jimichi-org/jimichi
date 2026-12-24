package sandbox

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const devNull = "/dev/null"

var trap bool

// TrapUnlisted makes a call outside the list, or a listed one with refused
// arguments, end the process with SIGSYS and a trace, for the test that keeps
// the list complete; Apply then skips its own check of seccomp
func TrapUnlisted() { trap = true }

func check(l Level) error {
	if err := everyThread(); err != nil {
		return err
	}
	if l.landlock() {
		if _, err := landlockABI(); err != nil {
			return err
		}
	}
	if l.seccomp() {
		if err := seccompAvailable(); err != nil {
			return err
		}
	}
	return checkDescriptors()
}

func apply(l Level, files Files, warn func(string)) (*Kept, error) {
	if err := everyThread(); err != nil {
		if err = tolerate(l, err, warn, "landlock", "seccomp"); err != nil {
			return nil, err
		}
		return &Kept{}, nil
	}
	if err := checkDescriptors(); err != nil {
		if err = tolerate(l, err, warn); err != nil {
			return nil, err
		}
	}
	var s State
	if l.landlock() {
		abi, err := landlockABI()
		if err != nil {
			if err = tolerate(l, err, warn, "landlock"); err != nil {
				return nil, err
			}
		}
		s.Landlock = abi
	}
	if l.seccomp() {
		err := seccompAvailable()
		s.Seccomp = err == nil
		if err != nil {
			if err = tolerate(l, err, warn, "seccomp"); err != nil {
				return nil, err
			}
		}
	}
	if s == (State{}) {
		return &Kept{}, nil
	}
	drop, err := enforce(s, files)
	if err != nil {
		return nil, err
	}
	return &Kept{State: s, drop: drop}, nil
}

// the layers of s that leave the process files, and what takes these away: a
// second domain and a second filter, since the kernel only ever narrows either
func enforce(s State, files Files) (drop func() error, err error) {
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("sandbox: PR_GET_DUMPABLE: %w", err)
	}
	if _, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); e != 0 {
		return nil, fmt.Errorf("sandbox: no_new_privs: %w", e)
	}
	a, keeps, bare := answersFor(dumpable, trap), files != Files{}, -1
	if s.Landlock > 0 {
		// under the filter no ruleset can be made, so the bare one waits open
		if keeps {
			if bare, err = ruleset(s.Landlock, Files{}); err != nil {
				return nil, err
			}
		}
		if err := restrictFiles(s.Landlock, files); err != nil {
			return nil, err
		}
	}
	if s.Seccomp {
		if err := filterCalls(files, a); err != nil {
			return nil, err
		}
	}
	if !keeps {
		return nil, nil
	}
	return func() error {
		if s.Landlock > 0 {
			if err := dropFiles(s.Landlock, bare, files); err != nil {
				return err
			}
		}
		if s.Seccomp {
			return dropCalls(a)
		}
		return nil
	}, nil
}

// the domain of Landlock is a matter of each thread, and with cgo the runtime
// does not reach threads it did not start
func everyThread() error {
	_, _, e := syscall.AllThreadsSyscall(unix.SYS_GETPID, 0, 0, 0)
	switch e {
	case 0:
		return nil
	case unix.ENOTSUP:
		return &unavailable{"this build uses cgo", ": build with CGO_ENABLED=0, or pass -sandbox off"}
	}
	return fmt.Errorf("sandbox: a call on every thread: %w", e)
}

func withheld(e syscall.Errno) bool {
	return e == unix.ENOSYS || e == unix.EOPNOTSUPP || e == unix.EPERM
}

func landlockABI() (int, error) {
	abi, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	// the profile of a container can answer 0 without an error, no kernel does
	if withheld(e) || e == 0 && abi < 1 {
		reason := "version 0"
		if e != 0 {
			reason = unix.ErrnoName(e)
		}
		return 0, &unavailable{fmt.Sprintf("Landlock is not available (%s)", reason),
			": needs Linux 5.13 with landlock in CONFIG_LSM or lsm=, and a container seccomp profile that lets landlock_* through; or pass -sandbox auto"}
	}
	if e != 0 {
		return 0, fmt.Errorf("sandbox: the version of Landlock: %w", e)
	}
	return int(abi), nil
}

func seccompAvailable() error {
	action := uint32(unix.SECCOMP_RET_KILL_PROCESS)
	_, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_ACTION_AVAIL, 0, uintptr(unsafe.Pointer(&action)))
	// EINVAL is a kernel before 4.14, which does not know the question
	if withheld(e) || e == unix.EINVAL {
		return &unavailable{fmt.Sprintf("seccomp filters are not available (%s)", unix.ErrnoName(e)), "; or pass -sandbox auto"}
	}
	if e != 0 {
		return fmt.Errorf("sandbox: the actions of seccomp: %w", e)
	}
	return nil
}

// neither layer stops a write to a file that is already open
func checkDescriptors() error {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		name := "error"
		var e syscall.Errno
		if errors.As(err, &e) {
			name = unix.ErrnoName(e)
		}
		return &unavailable{fmt.Sprintf("cannot list the open descriptors (%s)", name), ": needs /proc, or pass -sandbox off"}
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			return fmt.Errorf("sandbox: the open descriptors: %w", err)
		}
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		var flags int
		if err == nil {
			flags, err = unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		}
		// the listing held a descriptor of its own
		if err == unix.EBADF {
			continue
		}
		if err != nil {
			return fmt.Errorf("sandbox: descriptor %d: %w", fd, err)
		}
		kind := st.Mode & unix.S_IFMT
		if (kind == unix.S_IFREG || kind == unix.S_IFBLK) && flags&unix.O_ACCMODE != unix.O_RDONLY {
			return &unavailable{fmt.Sprintf("descriptor %d writes to a file", fd), ": pipe the output instead of redirecting it, or pass -sandbox off"}
		}
	}
	return nil
}

// every right to files the ABI knows; the ones handled and not granted by a
// rule are refused everywhere
func handledRights(abi int) uint64 {
	rights := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM)
	if abi >= 2 {
		rights |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		rights |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		rights |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	return rights
}

// a refusal in the audit log of the host would name a path the process chose
func restrictFlags(abi int) uintptr {
	if abi >= 7 {
		return unix.LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF
	}
	return 0
}

const (
	readRights   = unix.LANDLOCK_ACCESS_FS_READ_FILE
	createRights = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE
)

var (
	errNotRegular = errors.New("not a regular file")
	errNoDir      = errors.New("not a directory")
)

// an open ruleset that grants the files of the resolver and those given
func ruleset(abi int, files Files) (int, error) {
	rights := handledRights(abi)
	// a kernel of the first ABI takes the first field alone
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&rights)), unsafe.Sizeof(rights), 0)
	if e != 0 {
		return -1, fmt.Errorf("sandbox: the ruleset of Landlock: %w", e)
	}
	rules := int(fd)
	err := func() error {
		for _, path := range readable {
			// one that is not there, or a directory, gets no rule
			err := grant(rules, path, unix.S_IFREG, readRights)
			if err != nil && !errors.Is(err, unix.ENOENT) && err != errNotRegular {
				return fmt.Errorf("sandbox: the rule for %s: %w", path, err)
			}
		}
		// the path of a vault stays out of the log
		if files.Read != "" {
			if err := grant(rules, files.Read, unix.S_IFREG, readRights); err != nil {
				return fmt.Errorf("sandbox: the rule for the file to read: %w", err)
			}
		}
		if files.Create != "" {
			if err := grant(rules, files.Create, unix.S_IFDIR, createRights); err != nil {
				return fmt.Errorf("sandbox: the rule for the directory to write: %w", err)
			}
		}
		return nil
	}()
	if err != nil {
		unix.Close(rules)
		return -1, err
	}
	return rules, nil
}

func grant(rules int, path string, kind uint32, rights uint64) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	// a rule on a directory opens everything under it
	if st.Mode&unix.S_IFMT != kind {
		if kind == unix.S_IFDIR {
			return errNoDir
		}
		return errNotRegular
	}
	rule := unix.LandlockPathBeneathAttr{Allowed_access: rights, Parent_fd: int32(fd)}
	if _, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(rules), unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); e != 0 {
		return e
	}
	return nil
}

func restrictSelf(abi, rules int) error {
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rules), restrictFlags(abi), 0); e != 0 {
		return fmt.Errorf("sandbox: Landlock: %w", e)
	}
	return nil
}

func restrictFiles(abi int, files Files) error {
	rules, err := ruleset(abi, files)
	if err != nil {
		return err
	}
	defer unix.Close(rules)
	// refused before as well, it would say nothing about Landlock
	if err := opens(devNull, unix.O_RDONLY); err != nil {
		return fmt.Errorf("sandbox: %s before Landlock: %w", devNull, err)
	}
	if err := restrictSelf(abi, rules); err != nil {
		return err
	}
	if err := opens(devNull, unix.O_RDONLY); err != unix.EACCES {
		return fmt.Errorf("sandbox: Landlock does not hold: reading %s gives %v, want EACCES", devNull, err)
	}
	return nil
}

func dropFiles(abi, bare int, files Files) error {
	defer unix.Close(bare)
	if err := restrictSelf(abi, bare); err != nil {
		return err
	}
	for _, path := range []string{files.Read, files.Create} {
		// whoever owns the file may have removed it since, so any refusal will do
		if path != "" && opens(path, unix.O_RDONLY) == nil {
			return errors.New("sandbox: Landlock does not hold: the files given up still open")
		}
	}
	return nil
}

// the kernel dumps the memory of a process it kills unless dumps are off, and
// that would write the keys to disk
func answersFor(dumpable int, trap bool) answers {
	a := answers{args: retPerm, unlisted: retMissing, fatal: unix.SECCOMP_RET_KILL_PROCESS}
	if dumpable != 0 {
		a.fatal = retPerm
	}
	if trap {
		a.args, a.unlisted = unix.SECCOMP_RET_TRAP, unix.SECCOMP_RET_TRAP
	}
	return a
}

func installFilter(files Files, a answers) error {
	prog := compile(allowed(uint32(os.Getpid()), files), a)
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	tid, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog)))
	if e != 0 {
		return fmt.Errorf("sandbox: the seccomp filter: %w", e)
	}
	if tid != 0 {
		return fmt.Errorf("sandbox: thread %d did not take the seccomp filter", tid)
	}
	return nil
}

func filterCalls(files Files, a answers) error {
	if err := installFilter(files, a); err != nil {
		return err
	}
	if a.args != retPerm {
		return nil
	}
	// Landlock alone answers EACCES and the profile of a container ENOSYS
	if err := opens(devNull, unix.O_WRONLY); err != unix.EPERM {
		return fmt.Errorf("sandbox: seccomp does not hold: writing %s gives %v, want EPERM", devNull, err)
	}
	return nil
}

func dropCalls(a answers) error {
	if err := installFilter(Files{}, a); err != nil {
		return err
	}
	if a.args != retPerm {
		return nil
	}
	// the first filter answers EPERM to this operation, the second has no seccomp
	if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_ACTION_AVAIL, 0, 0); e != unix.ENOSYS {
		return fmt.Errorf("sandbox: the second seccomp filter does not hold: %v, want ENOSYS", e)
	}
	return nil
}

func opens(path string, mode int) error {
	fd, err := unix.Open(path, mode|unix.O_CLOEXEC, 0)
	if err == nil {
		unix.Close(fd)
	}
	return err
}
