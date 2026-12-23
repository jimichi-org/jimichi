//go:build linux && amd64

package keymem

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"time"
	"unsafe"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"golang.org/x/sys/unix"
)

// what the targets with two views share: the child process and its pipes, the
// snapshot of the child and the views the controller makes of it

const (
	smapsBufferBytes = 8 << 20
	mincorePages     = 1 << 16
	maxRegions       = 1 << 14
)

type viewStatus struct {
	Class       string       `json:"class"`
	Runtime     string       `json:"runtime"`
	Protection  *Protection  `json:"protection"`
	AutomaticGC [3]uint64    `json:"automatic_gc"`
	ForcedGC    [3]uint64    `json:"forced_gc"`
	Export      exportCounts `json:"export"`
	Excluded    uint64       `json:"excluded"`
	// of the e2e child, zero in stretch
	Requests [3]uint64 `json:"requests"`
	Closed   [3]bool   `json:"closed"`
	Lost     bool      `json:"lost"`
	BodyGC   [2]uint64 `json:"body_gc"`
}

// the markers of the controls; package variables, so each is an object of the
// heap and not a slot of a stack frame
var swept, live, dead *[32]byte

// the patterns of one trial in the order of its features, the five of 32
// bytes last: one of the target, then live, dead, swept and negative
type viewPatterns struct {
	bufs    []*secmem.Buffer
	liveAdr uint64
}

// b is cleared, on an error too
func (s *viewPatterns) add(b []byte) error {
	defer clear(b)
	buf, err := secmem.New(len(b))
	if err != nil {
		return err
	}
	copy(buf.Bytes(), b)
	s.bufs = append(s.bufs, buf)
	return nil
}

func (s *viewPatterns) release() {
	for _, b := range s.bufs {
		b.Release()
	}
}

func (s *viewPatterns) bytes() [][]byte {
	out := make([][]byte, len(s.bufs))
	for i, b := range s.bufs {
		out[i] = b.Bytes()
	}
	return out
}

type viewChild struct {
	cmd                                     *exec.Cmd
	command, oracle, resident, heap, status *os.File
	stop                                    chan struct{}
	waited                                  bool
}

// the child of one trial, killed when ctx ends; class names a failure to start
func startViewChild(ctx context.Context, arg string) (c *viewChild, class string) {
	var pipes [5][2]*os.File
	closePipes := func() {
		for _, pair := range pipes {
			for _, f := range pair {
				if f != nil {
					_ = f.Close()
				}
			}
		}
	}
	for i := range pipes {
		r, w, e := os.Pipe()
		if e != nil {
			closePipes()
			return nil, "controller_failed"
		}
		pipes[i] = [2]*os.File{r, w}
	}
	exe, e := os.Executable()
	if e != nil {
		closePipes()
		return nil, "controller_failed"
	}
	cmd := exec.Command(exe, arg)
	cmd.ExtraFiles = []*os.File{pipes[0][0], pipes[1][1], pipes[2][1], pipes[3][1], pipes[4][1]}
	if e = cmd.Start(); e != nil {
		closePipes()
		return nil, "target_start_failed"
	}
	for _, f := range cmd.ExtraFiles {
		_ = f.Close()
	}
	c = &viewChild{cmd: cmd, command: pipes[0][1], oracle: pipes[1][0], resident: pipes[2][0], heap: pipes[3][0], status: pipes[4][0], stop: make(chan struct{})}
	go func() {
		select {
		case <-ctx.Done():
			_ = cmd.Process.Kill()
		case <-c.stop:
		}
	}()
	return c, ""
}

func (c *viewChild) kill() { _ = c.cmd.Process.Kill() }

func (c *viewChild) wait() {
	if !c.waited {
		c.waited = true
		_ = c.cmd.Wait()
	}
}

func (c *viewChild) close() {
	c.wait()
	close(c.stop)
	for _, f := range []*os.File{c.command, c.oracle, c.resident, c.heap, c.status} {
		_ = f.Close()
	}
}

// reads both views and the status to the end and makes the trial of them
func (c *viewChild) settle(t *StretchTrial, pats *viewPatterns, features []string, oracleOK bool, policy string) (st viewStatus) {
	resident := StretchView{View: viewResident, Counts: map[string]uint64{}}
	heap := StretchView{View: view, Counts: map[string]uint64{}}
	if !oracleOK {
		resident.Status, heap.Status = "oracle_invalid", "oracle_invalid"
		_, _ = io.Copy(io.Discard, c.resident)
		_, _ = io.Copy(io.Discard, c.heap)
	} else {
		resident = scanResident(c.resident, pats.bytes(), features)
		_, _ = io.Copy(io.Discard, c.resident)
		heap = scanHeapDump(c.heap, pats, features)
		_, _ = io.Copy(io.Discard, c.heap)
	}

	b, e := readFrame(c.status, maxStatusBytes)
	c.wait()
	if e != nil || decodeStrict(b, &st) != nil {
		t.fail("protocol_invalid")
		return st
	}
	if st.Class != "" {
		t.fail(st.Class)
		return st
	}
	t.Runtime, t.Protection = &st.Runtime, st.Protection
	t.AutomaticGC, t.ForcedGC = &st.AutomaticGC, &st.ForcedGC
	if !supportedRuntime(st.Runtime) || st.Protection == nil || !validProtection(*st.Protection, policy, true) {
		t.fail("protection_unavailable")
		return st
	}
	if resident.Status == "evaluated" && resident.ParsedBytes != st.Export.Bytes {
		resident.Status = "capture_incomplete"
	}
	resident.Excluded, resident.Faults = st.Excluded, st.Export.Faults
	// a dead marker no collection could have freed must be in both
	// representations; after a collection its absence says nothing
	gc := func(i int) uint64 { return st.AutomaticGC[i] + st.ForcedGC[i] }
	if resident.Status == "evaluated" && gc(1) == gc(0) && resident.Counts["dead_marker"] == 0 {
		resident.Status = "control_failed"
	}
	if heap.Status == "evaluated" && gc(2) == gc(0) && heap.Counts["dead_marker"] == 0 {
		heap.Status = "control_failed"
	}
	for _, v := range []*StretchView{&resident, &heap} {
		if v.Status != "evaluated" {
			v.ErrorClass = pointer(v.Status)
			v.Counts = nil
		}
	}
	t.Views = []StretchView{heap, resident}
	t.Status, t.ErrorClass = "evaluated", nil
	return st
}

func scanResident(r io.Reader, patterns [][]byte, features []string) StretchView {
	v := StretchView{View: viewResident, Counts: map[string]uint64{}}
	page := uint64(os.Getpagesize())
	frame, e := secmem.New(int(page) + frameTrailer)
	if e != nil {
		v.Status = "allocation_failed"
		return v
	}
	defer frame.Release()
	m, e := newMultiMatcher(patterns)
	if e != nil {
		v.Status = "parse_invalid"
		return v
	}
	next := func(f []byte) (bool, error) {
		n, e := io.ReadFull(r, f)
		if e == io.EOF && n == 0 {
			return false, nil
		}
		if e != nil {
			return false, errCaptureIncomplete
		}
		return true, nil
	}
	parsed, e := scanFrames(next, frame.Bytes(), page, m)
	v.ParsedBytes = parsed
	switch {
	case errors.Is(e, errCaptureLimit):
		v.Status = "capture_limit"
	case e != nil:
		v.Status = "capture_incomplete"
	default:
		v.Status = "evaluated"
	}
	for i, f := range features {
		v.Counts[f] = m.counts[i]
	}
	if v.Status == "evaluated" && (v.Counts["live_marker"] == 0 || v.Counts["negative"] != 0) {
		v.Status = "control_failed"
	}
	return v
}

// the last five patterns go through the matchers of parseHeap, the live marker
// at its address; the others through the extra matcher
func scanHeapDump(r io.Reader, pats *viewPatterns, features []string) StretchView {
	v := StretchView{View: view, Counts: map[string]uint64{}}
	n := len(pats.bufs)
	last, liveB, deadB, sweptB, neg := pats.bufs[n-5], pats.bufs[n-4], pats.bufs[n-3], pats.bufs[n-2], pats.bufs[n-1]
	extra, e := newMultiMatcher(pats.bytes()[:n-5])
	if e != nil {
		v.Status = "parse_invalid"
		return v
	}
	res, e := parseHeapWith(r, [5]*secmem.Buffer{last, deadB, sweptB, liveB, neg}, pats.liveAdr, extra)
	v.ParsedBytes = res.ObjectBytes
	switch {
	case e == nil:
		v.Status = "evaluated"
	case errors.Is(e, errControlFailed):
		v.Status = "control_failed"
	case errors.Is(e, errCaptureLimit):
		v.Status = "capture_limit"
	case errors.Is(e, errParseInvalid):
		v.Status = "parse_invalid"
	default:
		v.Status = "capture_incomplete"
	}
	for i := range n - 5 {
		v.Counts[features[i]] = extra.counts[i]
	}
	v.Counts[features[n-5]], v.Counts["dead_marker"], v.Counts["swept_marker"] = res.Matches[0], res.Matches[1], res.Matches[2]
	if res.PositiveOK {
		v.Counts["live_marker"] = 1
	}
	v.Counts["negative"] = 0
	return v
}

// the pipes of the child: command, oracle, resident, heap, status
func viewChildFiles() (files [5]*os.File, ok bool) {
	for i, name := range []string{"command", "oracle", "resident", "heap", "status"} {
		files[i] = os.NewFile(uintptr(3+i), name)
	}
	for i, f := range files {
		var st unix.Stat_t
		if f == nil || unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
			return files, false
		}
		mode := unix.O_WRONLY
		if i == 0 {
			mode = unix.O_RDONLY
		}
		if flags, e := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0); e != nil || flags&unix.O_ACCMODE != mode {
			return files, false
		}
	}
	return files, true
}

func closeAll(files [5]*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}

// the policy of the trial, before any key, and the provider of its suite;
// the runtime and the protection in force go into the status
func (st *viewStatus) protect(policyName, suiteName string) (jcrypto.CryptoProvider, string) {
	if !supportedRuntime(runtime.Version()) {
		return nil, "unsupported_runtime"
	}
	policy, class := childPolicy(policyName)
	if class != "" {
		return nil, class
	}
	if secmem.SetPolicy(policy) != nil || secmem.HardenProcess() != nil {
		return nil, "protection_unavailable"
	}
	protection, e := inspectProtection(policyName, true)
	if e != nil {
		return nil, childClass(e, "protection_unavailable")
	}
	s, e := suite.Parse(suiteName)
	if e != nil {
		return nil, "protocol_invalid"
	}
	p, e := suite.New(s)
	if e != nil {
		return nil, "workload_failed"
	}
	st.Runtime, st.Protection = runtime.Version(), &protection
	return p, ""
}

type snapshot struct {
	smaps, vec []byte
	own        []region
	regions    []region
	samples    []metrics.Sample
	// what the workload adds at each moment of count, nil in stretch
	observe func(i int)
}

// the buffers of the snapshot, made before the checkpoint and outside the
// heap; dd keeps them out of the view and apart from other mappings
func newSnapshot() (*snapshot, error) {
	smaps, e := hiddenPages(smapsBufferBytes)
	if e != nil {
		return nil, e
	}
	vec, e := hiddenPages(mincorePages)
	if e != nil {
		_ = unix.Munmap(smaps)
		return nil, e
	}
	return &snapshot{
		smaps: smaps, vec: vec, own: []region{span(smaps), span(vec)}, regions: make([]region, 0, maxRegions),
		samples: []metrics.Sample{{Name: "/gc/cycles/automatic:gc-cycles"}, {Name: "/gc/cycles/forced:gc-cycles"}},
	}, nil
}

func hiddenPages(n int) ([]byte, error) {
	b, e := unix.Mmap(-1, 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if e != nil {
		return nil, e
	}
	if e = unix.Madvise(b, unix.MADV_DONTDUMP); e != nil {
		_ = unix.Munmap(b)
		return nil, e
	}
	return b, nil
}

func (s *snapshot) release() {
	_ = unix.Munmap(s.smaps)
	_ = unix.Munmap(s.vec)
}

// automatic and forced
func (s *snapshot) collections() uint64 {
	metrics.Read(s.samples)
	return s.samples[0].Value.Uint64() + s.samples[1].Value.Uint64()
}

// the collections so far at moment i: the checkpoint, before R2, before R1
func (s *snapshot) count(st *viewStatus, i int) {
	metrics.Read(s.samples)
	st.AutomaticGC[i], st.ForcedGC[i] = s.samples[0].Value.Uint64(), s.samples[1].Value.Uint64()
	if s.observe != nil {
		s.observe(i)
	}
}

// from the checkpoint to the end of both exports; end closes the workload,
// before the exports at the closed points and after them at the first one
func (s *snapshot) take(st *viewStatus, files [5]*os.File, point string, end func()) bool {
	s.count(st, 0)
	_ = files[1].Close()
	after := point != "closed-now" && point != "closed-1s" && point != pointClosedGC
	if !after {
		end()
	}
	switch point {
	case "closed-1s":
		closed := time.Now()
		time.Sleep(time.Until(closed.Add(time.Second)))
	case pointClosedGC:
		runtime.GC()
	}
	s.count(st, 1)
	var e error
	st.Export, st.Excluded, e = s.resident(int(files[2].Fd()))
	_ = files[2].Close()
	if e == nil {
		s.count(st, 2)
		debug.WriteHeapDump(files[3].Fd())
	}
	_ = files[3].Close()
	if after {
		end()
	}
	runtime.KeepAlive(live)
	clear(live[:])
	live = nil
	return e == nil
}

func span(b []byte) region {
	start := uint64(uintptr(unsafe.Pointer(unsafe.SliceData(b))))
	return region{Start: start, End: start + uint64(len(b))}
}

// R2: smaps into its buffer, the regions, then each resident page written
// from its own address; nothing here allocates on the heap
func (s *snapshot) resident(fd int) (exportCounts, uint64, error) {
	smaps, vec := s.smaps, s.vec
	var total exportCounts
	sfd, e := unix.Open("/proc/self/smaps", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if e != nil {
		return total, 0, e
	}
	n := 0
	for {
		if n == len(smaps) {
			_ = unix.Close(sfd)
			return total, 0, errCaptureLimit
		}
		k, e := unix.Read(sfd, smaps[n:])
		if errors.Is(e, unix.EINTR) {
			continue
		}
		if e != nil {
			_ = unix.Close(sfd)
			return total, 0, e
		}
		if k == 0 {
			break
		}
		n += k
	}
	_ = unix.Close(sfd)
	regions, excluded, e := selectRegions(smaps[:n], s.own, s.regions)
	if e != nil {
		return total, excluded, e
	}
	page := uint64(os.Getpagesize())
	vecAddr := uintptr(unsafe.Pointer(unsafe.SliceData(vec)))
	mincore := func(addr, length uint64, v []byte) error {
		if _, _, errno := unix.Syscall(unix.SYS_MINCORE, uintptr(addr), uintptr(length), vecAddr); errno != 0 {
			return errno
		}
		return nil
	}
	write := func(addr uint64) (bool, error) {
		for {
			n, _, errno := unix.Syscall(unix.SYS_WRITE, uintptr(fd), uintptr(addr), uintptr(page))
			switch {
			case errno == unix.EINTR:
				continue
			case errno == unix.EFAULT:
				return true, nil
			case errno != 0:
				return false, errno
			case uint64(n) != page:
				return false, errCaptureIncomplete
			}
			return false, nil
		}
	}
	for i, r := range regions {
		var tr [frameTrailer]byte
		trailer := func(addr uint64) error {
			putTrailer(tr[:], addr, uint64(i))
			for {
				n, e := unix.Write(fd, tr[:])
				if errors.Is(e, unix.EINTR) {
					continue
				}
				if e != nil || n != frameTrailer {
					return errCaptureIncomplete
				}
				return nil
			}
		}
		c, e := exportRegion(r, page, vec, residentLimit-total.Bytes, mincore, write, trailer)
		total.Pages += c.Pages
		total.Bytes += c.Bytes
		total.Skipped += c.Skipped
		total.Faults += c.Faults
		if e != nil {
			return total, excluded, e
		}
	}
	return total, excluded, nil
}
