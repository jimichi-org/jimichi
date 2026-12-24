//go:build linux && !race && !asan && !msan

package secmem_test

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// no race, asan or msan build runs these: the shadow memory is part of what
// they count

const asLocked = "JIMICHI_TEST_LOCKALL"

const (
	rssBound = 32 << 10 // KiB
	grown    = 128 << 20
)

// one look of the child at its own memory
type look struct {
	when             string
	regions, without int
	rssKiB           int
}

// the test again in a process of its own, since mlockall has no undo that
// leaves the buffers of secmem locked
func lockedChild(t *testing.T, mode string) []look {
	t.Helper()
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	if lim.Max != unix.RLIM_INFINITY {
		unavailable(t, "RLIMIT_MEMLOCK hard limit is %d bytes, not unlimited", lim.Max)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockedProcess$", "-test.v")
	cmd.Env = append(os.Environ(), asLocked+"="+mode)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the %s process: %v\n%s", mode, err, out)
	}
	var looks []look
	for _, line := range strings.Split(string(out), "\n") {
		var l look
		if n, _ := fmt.Sscanf(line, "look %s regions=%d without=%d rss=%d", &l.when, &l.regions, &l.without, &l.rssKiB); n == 4 {
			looks = append(looks, l)
		}
	}
	if len(looks) != 3 {
		t.Fatalf("the %s process looked %d times, want 3:\n%s", mode, len(looks), out)
	}
	t.Logf("%s: %+v", mode, looks)
	return looks
}

// the child of the tests below
func TestLockedProcess(t *testing.T) {
	mode := os.Getenv(asLocked)
	if mode == "" {
		t.Skip("runs only as a child process")
	}
	p := secmem.Protected
	p.LockAll = mode == "lockall"
	if err := secmem.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	if p.LockAll {
		// room for the process of today, so only the limit read back below
		// tells whether LockProcess raised it
		lim.Cur = 4 << 30
	} else {
		lim.Cur = lim.Max
	}
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	if err := secmem.LockProcess(p); err != nil {
		t.Fatal(err)
	}
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	if lim.Cur != unix.RLIM_INFINITY {
		t.Fatalf("the soft limit is %d bytes in mode %s, want unlimited", lim.Cur, mode)
	}
	if mode == "eager" {
		if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE); err != nil {
			t.Fatal(err)
		}
	}
	lookNow(t, "start")

	b, err := secmem.New(32)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Release()
	heap := make([]byte, grown)
	for i := 0; i < len(heap); i += os.Getpagesize() {
		heap[i] = 1
	}
	// a thread of its own, so its stack and arena are mapped after the call
	ready, end := make(chan struct{}), make(chan struct{})
	go func() {
		runtime.LockOSThread()
		close(ready)
		<-end
	}()
	<-ready
	defer close(end)
	lookNow(t, "grown")
	runtime.KeepAlive(heap)
	heap = nil
	secmem.ReturnFreed()
	lookNow(t, "returned")
}

func lookNow(t *testing.T, when string) {
	t.Helper()
	regions, without := writableRegions(t)
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	rss := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if _, err := fmt.Sscanf(line, "VmRSS: %d kB", &rss); err == nil {
			break
		}
	}
	if rss == 0 {
		t.Fatal("no VmRSS in /proc/self/status")
	}
	fmt.Printf("\nlook %s regions=%d without=%d rss=%d\n", when, regions, without, rss)
}

// the mappings this process can write, and those of them the kernel does not
// hold locked
func writableRegions(t *testing.T) (all, unlocked int) {
	t.Helper()
	f, err := os.Open("/proc/self/smaps")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	writable := false
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 5 && strings.Contains(fields[0], "-") && len(fields[1]) == 4 {
			writable = strings.HasPrefix(fields[1], "rw")
			continue
		}
		if writable && len(fields) > 0 && fields[0] == "VmFlags:" {
			all++
			if !strings.Contains(sc.Text(), " lo") {
				unlocked++
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return all, unlocked
}

// under lockall the kernel holds every page the process can write, those
// mapped after the call and those the collector gave back included; without it
// the same process has pages it does not hold
func TestLockProcessCoversEveryPage(t *testing.T) {
	for _, l := range lockedChild(t, "lockall") {
		if l.regions == 0 || l.without != 0 {
			t.Errorf("%s: %d of %d writable regions are not locked", l.when, l.without, l.regions)
		}
	}
	for _, l := range lockedChild(t, "all") {
		if l.without == 0 {
			t.Errorf("%s: without lockall every one of %d regions is locked, so the search shows nothing", l.when, l.regions)
		}
	}
}

// lockall keeps the pages the process has touched and brings in no others, and
// memory the collector returns leaves the process; without MCL_ONFAULT the
// same process is past the bound from its start
func TestLockProcessLeavesUntouchedPagesOut(t *testing.T) {
	looks := lockedChild(t, "lockall")
	for _, i := range []int{0, 2} {
		if l := looks[i]; l.rssKiB > rssBound {
			t.Errorf("%s: RSS %d KiB, want at most %d", l.when, l.rssKiB, rssBound)
		}
	}
	if l := looks[1]; l.rssKiB < grown>>10 {
		t.Errorf("%s: RSS %d KiB under a heap of %d, so the return shows nothing", l.when, l.rssKiB, grown>>10)
	}
	if l := lockedChild(t, "eager")[0]; l.rssKiB <= rssBound {
		t.Errorf("without MCL_ONFAULT the RSS is %d KiB, so the bound of %d shows nothing", l.rssKiB, rssBound)
	}
}
