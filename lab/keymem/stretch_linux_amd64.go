//go:build linux && amd64

package keymem

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"unsafe"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/vault"
	"golang.org/x/sys/unix"
)

// swept 32, live 32 and its address 8, dead 32
const stretchOracleBytes = 104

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
	defer func() {
		if kept.w != nil {
			kept.w.Release()
		}
	}()
	one := func(_ *vault.Identity, buf []byte) (int, error) { buf[0] = 1; return 1, nil }
	if e = vault.Create(kept, path, vault.Contents{Password: pw, Fill: one}); e != nil || kept.w == nil {
		t.fail("fixture_failed")
		return t
	}
	defer os.Remove(path)

	var pats viewPatterns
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

func runStretchChildProcess(ctx context.Context, t StretchTrial, cfg stretchChildConfig, pw *secmem.Buffer, pats *viewPatterns, s jcrypto.Suite) StretchTrial {
	c, class := startViewChild(ctx, stretchArg)
	if class != "" {
		t.fail(class)
		return t
	}
	defer c.close()
	t.Started = true
	if writeFrame(c.command, cfg, maxConfigBytes) != nil || writeAll(c.command, pw.Bytes()) != nil {
		t.fail("protocol_invalid")
		c.kill()
		return t
	}
	_ = c.command.Close()

	markers, e := secmem.New(stretchOracleBytes)
	if e != nil {
		t.fail("allocation_failed")
		c.kill()
		return t
	}
	defer markers.Release()
	m := markers.Bytes()
	_, oracleErr := io.ReadFull(c.oracle, m)
	var negative [32]byte
	if randomFill(negative[:]) != nil {
		t.fail("controller_failed")
		c.kill()
		return t
	}
	// the patterns past the stretch: w, then the markers and the negative
	features := stretchFeatures(s)
	for _, b := range [][]byte{m[32:64], m[72:104], m[0:32], negative[:]} {
		if pats.add(append([]byte(nil), b...)) != nil {
			t.fail("allocation_failed")
			c.kill()
			return t
		}
	}
	pats.liveAdr = binary.LittleEndian.Uint64(m[64:72])
	if len(pats.bufs) != len(features) {
		t.fail("controller_failed")
		c.kill()
		return t
	}

	c.settle(&t, pats, features, oracleErr == nil, cfg.Policy)
	return t
}

func runStretchChild() int {
	files, ok := viewChildFiles()
	if !ok {
		return 2
	}
	defer closeAll(files)
	status := files[4]
	fail := func(class string) int {
		_ = writeFrame(status, viewStatus{Class: class}, maxStatusBytes)
		return 1
	}
	var c stretchChildConfig
	b, e := readFrame(files[0], maxConfigBytes)
	if e != nil || decodeStrict(b, &c) != nil || c.validate() != nil {
		return fail("protocol_invalid")
	}
	var st viewStatus
	p, class := st.protect(c.Policy, c.Suite)
	if class != "" {
		return fail(class)
	}
	snap, e := newSnapshot()
	if e != nil {
		return fail("allocation_failed")
	}
	defer snap.release()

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
	if !snap.take(&st, files, c.Point, func() { v.Close(); v = nil }) {
		return fail("capture_incomplete")
	}
	if writeFrame(status, st, maxStatusBytes) != nil {
		return 1
	}
	return 0
}
