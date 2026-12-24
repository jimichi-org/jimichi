package sandbox

import "golang.org/x/sys/unix"

// the low half of argument arg under mask is one of want. The kernel reads the
// low half alone too: these are ints, or flags it cuts to 32 bits
type cond struct {
	arg  int
	mask uint32
	want []uint32
}

type rule struct {
	name string
	nr   uint32
	when []cond
}

const all = ^uint32(0)

// a flag of a new thread that makes it a process, or puts it in a namespace
const processFlags = unix.CLONE_VFORK | unix.CLONE_PTRACE | unix.CLONE_PARENT |
	unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC |
	unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWTIME

const threadFlags = unix.CLONE_VM | unix.CLONE_SIGHAND | unix.CLONE_THREAD

// the calls a running process makes that still needs these files. The runtime
// ignores a refused mprotect, madvise or prctl, so a call missing here shows
// only under TrapUnlisted
func allowed(pid uint32, files Files) []rule {
	self := []cond{{0, all, []uint32{pid}}}
	opens := []uint32{unix.O_RDONLY}
	var more []rule
	if files.Create != "" {
		// both flags or none: a file that is there cannot be opened to write
		opens = append(opens, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL)
		more = append(more,
			rule{"fsync", unix.SYS_FSYNC, nil},
			rule{"linkat", unix.SYS_LINKAT, []cond{{4, all, []uint32{0}}}},
			// with AT_REMOVEDIR too, which os.Remove tries for the text of its
			// error; Landlock refuses to remove a directory
			rule{"unlinkat", unix.SYS_UNLINKAT, nil},
		)
	}
	if files != (Files{}) {
		// for Drop, and either can only narrow
		more = append(more,
			rule{"landlock_restrict_self", unix.SYS_LANDLOCK_RESTRICT_SELF, nil},
			rule{"seccomp", unix.SYS_SECCOMP, []cond{
				{0, all, []uint32{unix.SECCOMP_SET_MODE_FILTER}},
				{1, all, []uint32{unix.SECCOMP_FILTER_FLAG_TSYNC}},
			}},
		)
	}
	return append([]rule{
		{"futex", unix.SYS_FUTEX, nil},
		{"epoll_pwait", unix.SYS_EPOLL_PWAIT, nil},
		{"read", unix.SYS_READ, nil},
		{"write", unix.SYS_WRITE, nil},
		{"nanosleep", unix.SYS_NANOSLEEP, nil},
		{"epoll_ctl", unix.SYS_EPOLL_CTL, nil},
		// the runtime reads the CPU limit of its cgroup again from an open file
		{"pread64", unix.SYS_PREAD64, nil},
		{"close", unix.SYS_CLOSE, nil},
		{"getrandom", unix.SYS_GETRANDOM, nil},
		{"connect", unix.SYS_CONNECT, nil},
		{"accept4", unix.SYS_ACCEPT4, nil},
		{"getsockname", unix.SYS_GETSOCKNAME, nil},
		{"getpeername", unix.SYS_GETPEERNAME, nil},
		{"setsockopt", unix.SYS_SETSOCKOPT, nil},
		{"getsockopt", unix.SYS_GETSOCKOPT, nil},
		{"shutdown", unix.SYS_SHUTDOWN, nil},
		{"munmap", unix.SYS_MUNMAP, nil},
		{"mlock", unix.SYS_MLOCK, nil},
		{"munlock", unix.SYS_MUNLOCK, nil},
		// the kernel makes it by itself when a stopped process goes on
		{"restart_syscall", unix.SYS_RESTART_SYSCALL, nil},
		{"fstat", unix.SYS_FSTAT, nil},
		{"newfstatat", unix.SYS_NEWFSTATAT, nil},
		{"uname", unix.SYS_UNAME, nil},
		{"getpid", unix.SYS_GETPID, nil},
		{"gettid", unix.SYS_GETTID, nil},
		{"sched_yield", unix.SYS_SCHED_YIELD, nil},
		{"sched_getaffinity", unix.SYS_SCHED_GETAFFINITY, nil},
		{"sigaltstack", unix.SYS_SIGALTSTACK, nil},
		{"rt_sigaction", unix.SYS_RT_SIGACTION, nil},
		{"rt_sigprocmask", unix.SYS_RT_SIGPROCMASK, nil},
		{"rt_sigreturn", unix.SYS_RT_SIGRETURN, nil},
		{"clock_gettime", unix.SYS_CLOCK_GETTIME, nil},
		{"exit", unix.SYS_EXIT, nil},
		{"exit_group", unix.SYS_EXIT_GROUP, nil},

		{"openat", unix.SYS_OPENAT, []cond{{2, all &^ (unix.O_CLOEXEC | unix.O_NONBLOCK), opens}}},
		{"socket", unix.SYS_SOCKET, []cond{
			{0, all, []uint32{unix.AF_INET, unix.AF_INET6}},
			{1, all &^ (unix.SOCK_CLOEXEC | unix.SOCK_NONBLOCK), []uint32{unix.SOCK_STREAM, unix.SOCK_DGRAM}},
		}},
		{"mmap", unix.SYS_MMAP, []cond{
			{2, unix.PROT_EXEC, []uint32{0}},
			{3, unix.MAP_ANONYMOUS, []uint32{unix.MAP_ANONYMOUS}},
		}},
		{"mprotect", unix.SYS_MPROTECT, []cond{{2, unix.PROT_EXEC, []uint32{0}}}},
		// not DODUMP, which brings key pages back into a dump, nor PAGEOUT,
		// which pushes pages to swap
		{"madvise", unix.SYS_MADVISE, []cond{{2, all, []uint32{
			unix.MADV_DONTNEED, unix.MADV_FREE, unix.MADV_HUGEPAGE, unix.MADV_NOHUGEPAGE, unix.MADV_DONTDUMP, unix.MADV_COLLAPSE,
		}}}},
		// not one exact value: the runtime does not outlive a refused thread
		{"clone", unix.SYS_CLONE, []cond{{0, threadFlags | processFlags, []uint32{threadFlags}}}},
		{"fcntl", unix.SYS_FCNTL, []cond{{1, all, []uint32{unix.F_GETFL, unix.F_SETFL}}}},
		{"prctl", unix.SYS_PRCTL, []cond{{0, all, []uint32{unix.PR_SET_VMA}}}},
		{"tgkill", unix.SYS_TGKILL, self},
		{"kill", unix.SYS_KILL, self},
	}, more...)
}

// refused with EPERM: for ENOSYS here Go would conclude that the host has no
// IPv6
var refused = []rule{{"bind", unix.SYS_BIND, nil}}

// no path of a relay or a client leads to these, so one of them is foreign code
var fatal = []rule{
	{"execve", unix.SYS_EXECVE, nil},
	{"execveat", unix.SYS_EXECVEAT, nil},
	{"ptrace", unix.SYS_PTRACE, nil},
	{"process_vm_readv", unix.SYS_PROCESS_VM_READV, nil},
	{"process_vm_writev", unix.SYS_PROCESS_VM_WRITEV, nil},
	{"fork", unix.SYS_FORK, nil},
	{"vfork", unix.SYS_VFORK, nil},
}

const (
	retPerm    = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	retMissing = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)

	// calls of the x32 ABI, the same work under other numbers
	x32Bit = 0x40000000

	// struct seccomp_data; the low half of an argument comes first
	offNr   = 0
	offArch = 4
	offArgs = 16
)

// what the filter answers besides letting a call through
type answers struct {
	// a listed call with other arguments, and the refused calls
	args uint32
	// a call outside every list
	unlisted uint32
	fatal    uint32
}

func load(off uint32) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: off}
}

func jump(op uint16, k uint32, jt, jf int) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_JMP | op | unix.BPF_K, Jt: uint8(jt), Jf: uint8(jf), K: k}
}

func ret(k uint32) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: k}
}

func compile(calls []rule, a answers) []unix.SockFilter {
	prog := []unix.SockFilter{
		load(offArch),
		jump(unix.BPF_JEQ, unix.AUDIT_ARCH_X86_64, 1, 0),
		ret(a.fatal),
		load(offNr),
		jump(unix.BPF_JGE, x32Bit, 0, 1),
		ret(a.fatal),
	}
	block := func(r rule, answer uint32) {
		var body []unix.SockFilter
		for _, c := range r.when {
			body = append(body, load(offArgs+8*uint32(c.arg)))
			if c.mask != all {
				body = append(body, unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: c.mask})
			}
			for i, v := range c.want {
				body = append(body, jump(unix.BPF_JEQ, v, len(c.want)-i, 0))
			}
			body = append(body, ret(a.args))
		}
		body = append(body, ret(answer))
		prog = append(append(prog, jump(unix.BPF_JEQ, r.nr, 0, len(body))), body...)
	}
	for _, r := range calls {
		block(r, unix.SECCOMP_RET_ALLOW)
	}
	for _, r := range refused {
		block(r, a.args)
	}
	for _, r := range fatal {
		block(r, a.fatal)
	}
	return append(prog, ret(a.unlisted))
}
