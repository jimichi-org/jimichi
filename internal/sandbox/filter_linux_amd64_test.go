package sandbox

import (
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// the instructions compile emits, run as the kernel runs them
func run(t *testing.T, prog []unix.SockFilter, arch, nr uint32, args [6]uint64) uint32 {
	t.Helper()
	var a uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			switch {
			case in.K == 0:
				a = nr
			case in.K == 4:
				a = arch
			case in.K >= 16 && in.K < 64 && in.K%4 == 0:
				a = uint32(args[(in.K-16)/8] >> (8 * (in.K % 8)))
			default:
				t.Fatalf("load from %d", in.K)
			}
		case unix.BPF_ALU | unix.BPF_AND | unix.BPF_K:
			a &= in.K
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			taken := a == in.K
			if in.Code == unix.BPF_JMP|unix.BPF_JGE|unix.BPF_K {
				taken = a >= in.K
			}
			if taken {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return in.K
		default:
			t.Fatalf("instruction %#x", in.Code)
		}
	}
	t.Fatal("the program ran past its end")
	return 0
}

const testPid = 4242

var testAnswers = answersFor(0, false)

// what the tables say, read without the program
func byTable(calls []rule, nr uint32, args [6]uint64) uint32 {
	for _, r := range calls {
		if r.nr != nr {
			continue
		}
		for _, c := range r.when {
			if !slices.Contains(c.want, uint32(args[c.arg])&c.mask) {
				return retPerm
			}
		}
		return unix.SECCOMP_RET_ALLOW
	}
	has := func(rs []rule) bool { return slices.ContainsFunc(rs, func(r rule) bool { return r.nr == nr }) }
	switch {
	case has(refused):
		return retPerm
	case has(fatal):
		return unix.SECCOMP_RET_KILL_PROCESS
	}
	return retMissing
}

func TestFilterProgram(t *testing.T) {
	for _, files := range []Files{{}, {Read: "file"}, {Create: "dir"}} {
		filterProgram(t, allowed(testPid, files))
	}
}

func filterProgram(t *testing.T, calls []rule) {
	t.Helper()
	prog := compile(calls, testAnswers)
	if len(prog) > 4096 {
		t.Fatalf("%d instructions, the kernel takes 4096", len(prog))
	}
	// a jump reaches 255 instructions, and one cut to a byte would land inside
	// another rule: the walk over every number would see it
	check := func(nr uint32, args [6]uint64) {
		t.Helper()
		if got, want := run(t, prog, unix.AUDIT_ARCH_X86_64, nr, args), byTable(calls, nr, args); got != want {
			t.Errorf("call %d with %x: %#x, want %#x", nr, args, got, want)
		}
	}
	for nr := range uint32(1024) {
		check(nr, [6]uint64{})
		check(nr, [6]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)})
	}
	for _, r := range calls {
		// arguments that pass, then each one a bit away from a value it may have
		var good [6]uint64
		for _, c := range r.when {
			good[c.arg] = uint64(c.want[0])
		}
		check(r.nr, good)
		if got := run(t, prog, unix.AUDIT_ARCH_X86_64, r.nr, good); got != unix.SECCOMP_RET_ALLOW {
			t.Errorf("%s with good arguments: %#x", r.name, got)
		}
		for _, c := range r.when {
			for _, v := range c.want {
				for bit := range 64 {
					args := good
					args[c.arg] = uint64(v) ^ 1<<bit
					check(r.nr, args)
				}
			}
		}
	}
	if got := run(t, prog, 0x40000003, unix.SYS_READ, [6]uint64{}); got != unix.SECCOMP_RET_KILL_PROCESS {
		t.Errorf("a call of i386: %#x", got)
	}
	for _, nr := range []uint32{0x40000000, 0x40000000 | unix.SYS_READ, ^uint32(0)} {
		if got := run(t, prog, unix.AUDIT_ARCH_X86_64, nr, [6]uint64{}); got != unix.SECCOMP_RET_KILL_PROCESS {
			t.Errorf("call %#x of x32: %#x", nr, got)
		}
	}
}

// known answers by hand, so an error in the table itself shows as well
func TestFilterKnownAnswers(t *testing.T) {
	prog := compile(allowed(testPid, Files{}), testAnswers)
	reads, creates := compile(allowed(testPid, Files{Read: "file"}), testAnswers), compile(allowed(testPid, Files{Create: "dir"}), testAnswers)
	const allow, perm, missing, kill = uint32(0x7fff0000), uint32(0x50001), uint32(0x50026), uint32(0x80000000)
	for _, c := range []struct {
		name string
		nr   uint32
		args [6]uint64
		want uint32
	}{
		{"read", 0, [6]uint64{}, allow},
		{"openat O_RDONLY|O_CLOEXEC", 257, [6]uint64{0, 0, 0x80000}, allow},
		{"openat O_WRONLY", 257, [6]uint64{0, 0, 1}, perm},
		{"openat O_RDWR", 257, [6]uint64{0, 0, 2}, perm},
		{"openat O_CREAT", 257, [6]uint64{0, 0, 0x40}, perm},
		{"openat O_TRUNC", 257, [6]uint64{0, 0, 0x200}, perm},
		{"open", 2, [6]uint64{}, missing},
		{"openat2", 437, [6]uint64{}, missing},
		{"a thread of the runtime", 56, [6]uint64{0xd0f00}, allow},
		{"clone SIGCHLD", 56, [6]uint64{17}, perm},
		{"a thread in a user namespace", 56, [6]uint64{0x100d0f00}, perm},
		{"clone3", 435, [6]uint64{}, missing},
		{"socket AF_INET STREAM|NONBLOCK|CLOEXEC", 41, [6]uint64{2, 0x80801}, allow},
		{"socket AF_INET6 DGRAM", 41, [6]uint64{10, 2}, allow},
		{"socket AF_UNIX", 41, [6]uint64{1, 1}, perm},
		{"socket AF_NETLINK", 41, [6]uint64{16, 2}, perm},
		{"socket AF_INET RAW", 41, [6]uint64{2, 3}, perm},
		{"mmap anonymous", 9, [6]uint64{0, 4096, 3, 0x22}, allow},
		{"mmap of a file", 9, [6]uint64{0, 4096, 3, 1}, perm},
		{"mmap executable", 9, [6]uint64{0, 4096, 5, 0x22}, perm},
		{"mprotect executable", 10, [6]uint64{0, 4096, 4}, perm},
		{"madvise DONTDUMP", 28, [6]uint64{0, 4096, 16}, allow},
		{"madvise DODUMP", 28, [6]uint64{0, 4096, 17}, perm},
		{"madvise PAGEOUT", 28, [6]uint64{0, 4096, 21}, perm},
		{"prctl PR_SET_VMA", 157, [6]uint64{0x53564d41}, allow},
		{"prctl PR_SET_DUMPABLE", 157, [6]uint64{4, 1}, perm},
		{"tgkill itself", 234, [6]uint64{testPid}, allow},
		{"tgkill another", 234, [6]uint64{1}, perm},
		{"kill every process", 62, [6]uint64{^uint64(0)}, perm},
		{"bind", 49, [6]uint64{}, perm},
		{"listen", 50, [6]uint64{}, missing},
		{"munlockall", 152, [6]uint64{}, missing},
		{"prlimit64", 302, [6]uint64{}, missing},
		{"io_uring_setup", 425, [6]uint64{}, missing},
		{"memfd_create", 319, [6]uint64{}, missing},
		{"execve", 59, [6]uint64{}, kill},
		{"ptrace", 101, [6]uint64{}, kill},
	} {
		if got := run(t, prog, 0xc000003e, c.nr, c.args); got != c.want {
			t.Errorf("%s: %#x, want %#x", c.name, got, c.want)
		}
	}
	// what a process may do more while it keeps a file to read, or a directory
	// to create in
	for _, c := range []struct {
		name                string
		nr                  uint32
		args                [6]uint64
		bare, read, created uint32
	}{
		{"openat O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC", 257, [6]uint64{0, 0, 0x800c1}, perm, perm, allow},
		{"openat O_WRONLY|O_CREAT", 257, [6]uint64{0, 0, 0x41}, perm, perm, perm},
		{"openat O_WRONLY", 257, [6]uint64{0, 0, 1}, perm, perm, perm},
		{"openat O_RDWR|O_CREAT|O_EXCL", 257, [6]uint64{0, 0, 0xc2}, perm, perm, perm},
		{"openat O_WRONLY|O_CREAT|O_EXCL|O_TRUNC", 257, [6]uint64{0, 0, 0x2c1}, perm, perm, perm},
		{"fsync", 74, [6]uint64{}, missing, missing, allow},
		{"linkat", 265, [6]uint64{}, missing, missing, allow},
		{"linkat AT_EMPTY_PATH", 265, [6]uint64{4: 0x1000}, missing, missing, perm},
		{"unlinkat", 263, [6]uint64{}, missing, missing, allow},
		{"renameat2", 316, [6]uint64{}, missing, missing, missing},
		{"landlock_restrict_self", 446, [6]uint64{}, missing, allow, allow},
		{"landlock_add_rule", 445, [6]uint64{}, missing, missing, missing},
		{"seccomp SET_MODE_FILTER, TSYNC", 317, [6]uint64{1, 1}, missing, allow, allow},
		{"seccomp SET_MODE_FILTER, NEW_LISTENER", 317, [6]uint64{1, 8}, missing, perm, perm},
		{"seccomp GET_ACTION_AVAIL", 317, [6]uint64{2, 0}, missing, perm, perm},
		{"execve", 59, [6]uint64{}, kill, kill, kill},
	} {
		if a, b, d := run(t, prog, 0xc000003e, c.nr, c.args), run(t, reads, 0xc000003e, c.nr, c.args), run(t, creates, 0xc000003e, c.nr, c.args); a != c.bare || b != c.read || d != c.created {
			t.Errorf("%s: %#x, %#x and %#x, want %#x, %#x and %#x", c.name, a, b, d, c.bare, c.read, c.created)
		}
	}
	if a := answersFor(1, false); a.fatal != perm {
		t.Errorf("with dumps on a fatal call gives %#x, want EPERM", a.fatal)
	}
	if a := answersFor(0, true); a.args != 0x30000 || a.unlisted != 0x30000 || a.fatal != kill {
		t.Errorf("the trap gives %+v", a)
	}
}

// docs.kernel.org, userspace-api/landlock: 13 rights in the first ABI, REFER
// from 2, TRUNCATE from 3, IOCTL_DEV from 5, the flags of the log from 7
func TestHandledRights(t *testing.T) {
	for abi, want := range map[int]struct {
		rights uint64
		flags  uintptr
	}{
		1: {0x1fff, 0}, 2: {0x3fff, 0}, 3: {0x7fff, 0}, 4: {0x7fff, 0}, 5: {0xffff, 0},
		6: {0xffff, 0}, 7: {0xffff, 1}, 8: {0xffff, 1}, 9: {0xffff, 1},
	} {
		if got, flags := handledRights(abi), restrictFlags(abi); got != want.rights || flags != want.flags {
			t.Errorf("ABI %d: rights %#x and flags %#x, want %#x and %#x", abi, got, flags, want.rights, want.flags)
		}
	}
}
