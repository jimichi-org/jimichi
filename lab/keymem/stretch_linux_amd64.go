//go:build linux && amd64

package keymem

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"time"
	"unsafe"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/vault"
	"golang.org/x/sys/unix"
)

const (
	// swept 32, live 32 and its address 8, dead 32
	stretchOracleBytes = 104
	smapsBufferBytes   = 8 << 20
	mincorePages       = 1 << 16
	maxRegions         = 1 << 14
)

type stretchChildConfig struct {
	Version  int    `json:"version"`
	Nonce    string `json:"nonce"`
	Suite    string `json:"suite"`
	Policy   string `json:"policy"`
	Point    string `json:"point"`
	Path     string `json:"path"`
	Password int    `json:"password"`
}

func (c stretchChildConfig) validate() error {
	okPolicy, okPoint := false, false
	for _, p := range stretchPolicies {
		okPolicy = okPolicy || p == c.Policy
	}
	for _, p := range stretchPoints {
		okPoint = okPoint || p == c.Point
	}
	if c.Version != 1 || !noncePattern.MatchString(c.Nonce) || (c.Suite != "c25519" && c.Suite != "gost") || !okPolicy || !okPoint || !filepath.IsAbs(c.Path) || len(c.Path) > 4096 || c.Password != stretchPassword {
		return errProtocolInvalid
	}
	return nil
}

type stretchStatus struct {
	Class       string       `json:"class"`
	Runtime     string       `json:"runtime"`
	Protection  *Protection  `json:"protection"`
	AutomaticGC [3]uint64    `json:"automatic_gc"`
	ForcedGC    [3]uint64    `json:"forced_gc"`
	Export      exportCounts `json:"export"`
	Excluded    uint64       `json:"excluded"`
}

// the markers of the controls; package variables, so each is an object of the
// heap and not a slot of a stack frame
var swept, live, dead *[32]byte

// a provider that keeps a copy of what PasswordKey gives, for the pattern w
type keptStretch struct {
	jcrypto.CryptoProvider
	w *secmem.Buffer
}

func (k *keptStretch) PasswordKey(pw *secmem.Buffer, ctx jcrypto.Context) (*secmem.Buffer, error) {
	out, err := k.CryptoProvider.PasswordKey(pw, ctx)
	if err == nil && k.w == nil {
		k.w, err = out.Clone()
		if err != nil {
			out.Release()
			return nil, err
		}
	}
	return out, err
}

func RunStretch(ctx context.Context, c Config) (StretchReport, error) {
	if e := c.validate(); e != nil {
		return StretchReport{}, e
	}
	r := newStretchReport(c)
	unavailable := func(class string) (StretchReport, error) {
		for i := range r.Trials {
			r.Trials[i].fail(class)
		}
		_ = r.finish()
		return r, errors.New(class)
	}
	if !supportedRuntime(runtime.Version()) {
		return unavailable("unsupported_runtime")
	}
	if secmem.RequireSecret(secmem.Protected) != nil || secmem.SetPolicy(secmem.Protected) != nil || secmem.HardenProcess() != nil {
		return unavailable("protection_unavailable")
	}
	protection, e := inspectProtection("all", true)
	if e != nil {
		return unavailable(childClass(e, "protection_unavailable"))
	}
	r.Manifest.Controller = &protection
	p, e := suite.New(c.Suite)
	if e != nil {
		return unavailable("controller_failed")
	}
	digest, e := ownDigest(p)
	if e != nil {
		return unavailable("controller_failed")
	}
	r.Manifest.BinaryDigest = &digest
	if b, e := os.ReadFile("/proc/swaps"); e == nil && len(b) <= 4096 {
		r.Manifest.Swaps = string(b)
	}
	base := os.TempDir()
	if info, e := os.Stat("/dev/shm"); e == nil && info.IsDir() {
		base = "/dev/shm"
	}
	dir, e := os.MkdirTemp(base, "keymem-stretch-")
	if e != nil {
		return unavailable("controller_failed")
	}
	defer os.RemoveAll(dir)
	for i := range r.Trials {
		if ctx.Err() != nil {
			continue
		}
		tctx, cancel := context.WithTimeout(ctx, trialTimeout)
		r.Trials[i] = runStretchTrial(tctx, r.Trials[i], p, c.Suite, dir, digest)
		cancel()
	}
	e = r.finish()
	if ctx.Err() != nil {
		return r, errControllerFailed
	}
	return r, e
}

// the patterns of one trial: the password and what the stretch makes of it,
// in the order of stretchFeatures, then the markers the child sends
type stretchPatterns struct {
	bufs    []*secmem.Buffer
	liveAdr uint64
}

func (s *stretchPatterns) add(b []byte) error {
	buf, err := secmem.New(len(b))
	if err != nil {
		return err
	}
	copy(buf.Bytes(), b)
	clear(b)
	s.bufs = append(s.bufs, buf)
	return nil
}

func (s *stretchPatterns) release() {
	for _, b := range s.bufs {
		b.Release()
	}
}

func (s *stretchPatterns) bytes() [][]byte {
	out := make([][]byte, len(s.bufs))
	for i, b := range s.bufs {
		out[i] = b.Bytes()
	}
	return out
}

func runStretchTrial(ctx context.Context, t StretchTrial, p jcrypto.CryptoProvider, s jcrypto.Suite, dir, digest string) StretchTrial {
	pw, e := secmem.New(stretchPassword)
	if e != nil {
		t.fail("allocation_failed")
		return t
	}
	defer pw.Release()
	if stretchPasswordFrom(randomFill, pw.Bytes()) != nil {
		t.fail("controller_failed")
		return t
	}
	path := filepath.Join(dir, strconv.FormatUint(t.ID, 10)+".vault")
	kept := &keptStretch{CryptoProvider: p}
	one := func(_ *vault.Identity, buf []byte) (int, error) { buf[0] = 1; return 1, nil }
	if e = vault.Create(kept, path, vault.Contents{Password: pw, Fill: one}); e != nil || kept.w == nil {
		t.fail("fixture_failed")
		return t
	}
	defer os.Remove(path)
	defer kept.w.Release()

	var pats stretchPatterns
	defer pats.release()
	add := func(b []byte) bool { return pats.add(b) == nil }
	ok := add(append([]byte(nil), pw.Bytes()...))
	if s == jcrypto.SuiteGOST {
		ipad, opad := hmacPads(pw.Bytes())
		ok = ok && add(ipad) && add(opad)
	} else {
		ok = ok && add(blake2bH0(pw.Bytes()))
	}
	ok = ok && add(append([]byte(nil), kept.w.Bytes()...))
	if !ok {
		t.fail("allocation_failed")
		return t
	}

	var nonce [16]byte
	if randomFill(nonce[:]) != nil {
		t.fail("controller_failed")
		return t
	}
	cfg := stretchChildConfig{Version: 1, Nonce: hex.EncodeToString(nonce[:]), Suite: s.String(), Policy: t.Policy, Point: t.Point, Path: path, Password: stretchPassword}
	return runStretchChildProcess(ctx, t, cfg, pw, &pats, s)
}

func runStretchChildProcess(ctx context.Context, t StretchTrial, cfg stretchChildConfig, pw *secmem.Buffer, pats *stretchPatterns, s jcrypto.Suite) StretchTrial {
	var pipes [5][2]*os.File
	defer func() {
		for _, pair := range pipes {
			for _, f := range pair {
				if f != nil {
					_ = f.Close()
				}
			}
		}
	}()
	for i := range pipes {
		r, w, e := os.Pipe()
		if e != nil {
			t.fail("controller_failed")
			return t
		}
		pipes[i] = [2]*os.File{r, w}
	}
	exe, e := os.Executable()
	if e != nil {
		t.fail("controller_failed")
		return t
	}
	cmd := exec.Command(exe, stretchArg)
	cmd.ExtraFiles = []*os.File{pipes[0][0], pipes[1][1], pipes[2][1], pipes[3][1], pipes[4][1]}
	if e = cmd.Start(); e != nil {
		t.fail("target_start_failed")
		return t
	}
	t.Started = true
	for _, f := range cmd.ExtraFiles {
		_ = f.Close()
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = cmd.Process.Kill()
		case <-stop:
		}
	}()
	waited := false
	wait := func() {
		if !waited {
			waited = true
			_ = cmd.Wait()
		}
	}
	defer wait()

	if writeFrame(pipes[0][1], cfg, maxConfigBytes) != nil || writeAll(pipes[0][1], pw.Bytes()) != nil {
		t.fail("protocol_invalid")
		_ = cmd.Process.Kill()
		return t
	}
	_ = pipes[0][1].Close()

	markers, e := secmem.New(stretchOracleBytes)
	if e != nil {
		t.fail("allocation_failed")
		_ = cmd.Process.Kill()
		return t
	}
	defer markers.Release()
	m := markers.Bytes()
	_, oracleErr := io.ReadFull(pipes[1][0], m)
	var negative [32]byte
	if randomFill(negative[:]) != nil {
		t.fail("controller_failed")
		_ = cmd.Process.Kill()
		return t
	}
	// the patterns past the stretch: w, then the markers and the negative
	features := stretchFeatures(s)
	for _, b := range [][]byte{m[32:64], m[72:104], m[0:32], negative[:]} {
		if pats.add(append([]byte(nil), b...)) != nil {
			t.fail("allocation_failed")
			_ = cmd.Process.Kill()
			return t
		}
	}
	pats.liveAdr = binary.LittleEndian.Uint64(m[64:72])
	all := pats.bytes()
	if len(all) != len(features) {
		t.fail("controller_failed")
		_ = cmd.Process.Kill()
		return t
	}

	resident := StretchView{View: viewResident, Counts: map[string]uint64{}}
	heap := StretchView{View: view, Counts: map[string]uint64{}}
	if oracleErr != nil {
		resident.Status, heap.Status = "oracle_invalid", "oracle_invalid"
		_, _ = io.Copy(io.Discard, pipes[2][0])
		_, _ = io.Copy(io.Discard, pipes[3][0])
	} else {
		resident = scanResident(pipes[2][0], all, features)
		_, _ = io.Copy(io.Discard, pipes[2][0])
		heap = scanHeapDump(pipes[3][0], pats, features)
		_, _ = io.Copy(io.Discard, pipes[3][0])
	}

	var st stretchStatus
	b, e := readFrame(pipes[4][0], maxStatusBytes)
	wait()
	if e != nil || decodeStrict(b, &st) != nil {
		t.fail("protocol_invalid")
		return t
	}
	if st.Class != "" {
		t.fail(st.Class)
		return t
	}
	t.Runtime, t.Protection = &st.Runtime, st.Protection
	t.AutomaticGC, t.ForcedGC = &st.AutomaticGC, &st.ForcedGC
	if !supportedRuntime(st.Runtime) || st.Protection == nil || !validProtection(*st.Protection, cfg.Policy, true) {
		t.fail("protection_unavailable")
		return t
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
	return t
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

// the five patterns of 32 bytes go through the matchers of parseHeap, w and
// the markers, the live one at its address; the password and its blocks
// through the extra matcher
func scanHeapDump(r io.Reader, pats *stretchPatterns, features []string) StretchView {
	v := StretchView{View: view, Counts: map[string]uint64{}}
	n := len(pats.bufs)
	// w, live, dead, swept, negative are the last five
	w, liveB, deadB, sweptB, neg := pats.bufs[n-5], pats.bufs[n-4], pats.bufs[n-3], pats.bufs[n-2], pats.bufs[n-1]
	extra, e := newMultiMatcher(pats.bytes()[:n-5])
	if e != nil {
		v.Status = "parse_invalid"
		return v
	}
	res, e := parseHeapWith(r, [5]*secmem.Buffer{w, deadB, sweptB, liveB, neg}, pats.liveAdr, extra)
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
	v.Counts["w"], v.Counts["dead_marker"], v.Counts["swept_marker"] = res.Matches[0], res.Matches[1], res.Matches[2]
	if res.PositiveOK {
		v.Counts["live_marker"] = 1
	}
	v.Counts["negative"] = 0
	return v
}

func runStretchChild() int {
	files := [5]*os.File{os.NewFile(3, "command"), os.NewFile(4, "oracle"), os.NewFile(5, "resident"), os.NewFile(6, "heap"), os.NewFile(7, "status")}
	for i, f := range files {
		var st unix.Stat_t
		if f == nil || unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
			return 2
		}
		mode := unix.O_WRONLY
		if i == 0 {
			mode = unix.O_RDONLY
		}
		if flags, e := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0); e != nil || flags&unix.O_ACCMODE != mode {
			return 2
		}
	}
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	status := files[4]
	fail := func(class string) int {
		_ = writeFrame(status, stretchStatus{Class: class}, maxStatusBytes)
		return 1
	}
	var c stretchChildConfig
	b, e := readFrame(files[0], maxConfigBytes)
	if e != nil || decodeStrict(b, &c) != nil || c.validate() != nil {
		return fail("protocol_invalid")
	}
	if !supportedRuntime(runtime.Version()) {
		return fail("unsupported_runtime")
	}
	policy, class := childPolicy(c.Policy)
	if class != "" {
		return fail(class)
	}
	if secmem.SetPolicy(policy) != nil || secmem.HardenProcess() != nil {
		return fail("protection_unavailable")
	}
	protection, e := inspectProtection(c.Policy, true)
	if e != nil {
		return fail(childClass(e, "protection_unavailable"))
	}
	s, e := suite.Parse(c.Suite)
	if e != nil {
		return fail("protocol_invalid")
	}
	p, e := suite.New(s)
	if e != nil {
		return fail("workload_failed")
	}

	// the buffers of the snapshot, made before the checkpoint and outside the
	// heap; dd keeps them out of the view and apart from other mappings
	smaps, e := unix.Mmap(-1, 0, smapsBufferBytes, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if e != nil {
		return fail("allocation_failed")
	}
	defer unix.Munmap(smaps)
	vec, e := unix.Mmap(-1, 0, mincorePages, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if e != nil {
		return fail("allocation_failed")
	}
	defer unix.Munmap(vec)
	if unix.Madvise(smaps, unix.MADV_DONTDUMP) != nil || unix.Madvise(vec, unix.MADV_DONTDUMP) != nil {
		return fail("allocation_failed")
	}
	own := []region{span(smaps), span(vec)}
	regions := make([]region, 0, maxRegions)
	samples := []metrics.Sample{{Name: "/gc/cycles/automatic:gc-cycles"}, {Name: "/gc/cycles/forced:gc-cycles"}}
	var st stretchStatus
	gcAt := func(i int) {
		metrics.Read(samples)
		st.AutomaticGC[i], st.ForcedGC[i] = samples[0].Value.Uint64(), samples[1].Value.Uint64()
	}

	// the password reaches the child in a buffer of the harness outside the
	// heap, cleared and unmapped under any policy
	harness, e := unix.Mmap(-1, 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if e != nil {
		return fail("allocation_failed")
	}
	pwLen := c.Password
	for got := 0; got < pwLen; {
		n, e := unix.Read(int(files[0].Fd()), harness[got:pwLen])
		if errors.Is(e, unix.EINTR) {
			continue
		}
		if e != nil || n <= 0 {
			clear(harness)
			_ = unix.Munmap(harness)
			return fail("protocol_invalid")
		}
		got += n
	}

	oracle := files[1]
	writeOracle := func(b []byte) bool { return writeAll(oracle, b) == nil }
	swept = new([32]byte)
	live = new([32]byte)
	if randomFill(swept[:]) != nil || randomFill(live[:]) != nil {
		return fail("workload_failed")
	}
	var addr [8]byte
	binary.LittleEndian.PutUint64(addr[:], uint64(uintptr(unsafe.Pointer(live))))
	if !writeOracle(swept[:]) || !writeOracle(live[:]) || !writeOracle(addr[:]) {
		return fail("oracle_invalid")
	}
	// dropped outside Secret before the stretch, without clearing
	swept = nil

	pw, e := secmem.New(pwLen)
	if e != nil {
		clear(harness)
		_ = unix.Munmap(harness)
		return fail(childClass(e, "allocation_failed"))
	}
	copy(pw.Bytes(), harness[:pwLen])
	clear(harness)
	_ = unix.Munmap(harness)
	v, e := vault.Open(p, c.Path, pw)
	pw.Release()
	if e != nil {
		return fail("workload_failed")
	}
	dead = new([32]byte)
	if randomFill(dead[:]) != nil || !writeOracle(dead[:]) {
		v.Close()
		return fail("oracle_invalid")
	}
	dead = nil
	gcAt(0)
	_ = oracle.Close()

	switch c.Point {
	case "closed-now":
		v.Close()
		v = nil
	case "closed-1s":
		v.Close()
		v = nil
		closed := time.Now()
		time.Sleep(time.Until(closed.Add(time.Second)))
	}
	gcAt(1)
	export, excluded, e := snapshotResident(int(files[2].Fd()), smaps, vec, own, regions)
	_ = files[2].Close()
	if e != nil {
		if v != nil {
			v.Close()
		}
		return fail("capture_incomplete")
	}
	gcAt(2)
	debug.WriteHeapDump(files[3].Fd())
	_ = files[3].Close()
	if v != nil {
		v.Close()
	}
	runtime.KeepAlive(live)
	clear(live[:])
	live = nil
	st.Runtime, st.Protection, st.Export, st.Excluded = runtime.Version(), &protection, export, excluded
	if writeFrame(status, st, maxStatusBytes) != nil {
		return 1
	}
	return 0
}

func span(b []byte) region {
	start := uint64(uintptr(unsafe.Pointer(unsafe.SliceData(b))))
	return region{Start: start, End: start + uint64(len(b))}
}

// R2: smaps into its buffer, the regions, then each resident page written
// from its own address; nothing here allocates on the heap
func snapshotResident(fd int, smaps, vec []byte, own, out []region) (exportCounts, uint64, error) {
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
	regions, excluded, e := selectRegions(smaps[:n], own, out)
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
