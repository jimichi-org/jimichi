package keymem

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

// P = "jimichi stretch probe 24", 24 bytes. H0 starts with seven LE32: p 4, T
// 32, m 65536 = 00 00 01 00, t 3, v 0x13, y 2, |P| 24 = 0x18, then P: 28 + 24
// = 52 bytes. The key block is P and 40 zeroes: 'j' 0x6a ^ 0x36 = 0x5c,
// ' ' 0x20 ^ 0x36 = 0x16, '2' 0x32 ^ 0x36 = 0x04, the zeroes give 0x36; with
// opad 'j' ^ 0x5c = 0x36, ' ' ^ 0x5c = 0x7c, '4' 0x34 ^ 0x5c = 0x68
func TestStretchPatterns(t *testing.T) {
	pw := []byte("jimichi stretch probe 24")
	if len(pw) != 24 {
		t.Fatalf("|P| = %d", len(pw))
	}
	h0 := blake2bH0(pw)
	if got := hex.EncodeToString(h0[:28]); got != "04000000"+"20000000"+"00000100"+"03000000"+"13000000"+"02000000"+"18000000" || len(h0) != 52 || !bytes.Equal(h0[28:], pw) {
		t.Fatalf("H0 %x", h0)
	}
	ipad, opad := hmacPads(pw)
	if got := hex.EncodeToString(ipad[:24]); got != "5c5f5b5f555e5f164542445342555e164644595453160402" || !bytes.Equal(ipad[24:], bytes.Repeat([]byte{0x36}, 40)) {
		t.Fatalf("ipad %x", ipad)
	}
	if got := hex.EncodeToString(opad[:24]); got != "363531353f34357c2f282e39283f347c2c2e333e397c6e68" || !bytes.Equal(opad[24:], bytes.Repeat([]byte{0x5c}, 40)) {
		t.Fatalf("opad %x", opad)
	}
	if got := stretchFeatures(jcrypto.SuiteC25519); fmt.Sprint(got) != "[password blake2b_h0 w live_marker dead_marker swept_marker negative]" {
		t.Fatalf("c25519 features %v", got)
	}
	if got := stretchFeatures(jcrypto.SuiteGOST); fmt.Sprint(got) != "[password hmac_ipad hmac_opad w live_marker dead_marker swept_marker negative]" {
		t.Fatalf("gost features %v", got)
	}

	// a stream of bytes that are 0x00, CR, LF or past 0x7e only, then "ab"
	src := []byte{0x00, '\r', '\n', 0x7f, 0x80 | 0x0a, 'a', 'b'}
	out := make([]byte, 2)
	read := func(b []byte) error {
		if len(src) == 0 {
			return errors.New("dry")
		}
		b[0], src = src[0], src[1:]
		return nil
	}
	if err := stretchPasswordFrom(read, out); err != nil || string(out) != "ab" {
		t.Fatalf("password %q, %v", out, err)
	}
}

func smapsEntry(lo, hi uint64, perms, flags string) string {
	return fmt.Sprintf("%x-%x %s 00000000 00:00 0\nSize:                  4 kB\nVmFlags: %s\n", lo, hi, perms, flags)
}

// A, 4096 bytes, ends with the first 16 bytes of a 32-byte pattern; B, the
// next 4096, starts with the last 16 and holds the pattern at offset 100; C
// has dd and holds it too. A and B are separate mappings, so the split
// occurrence does not count: 1 match, 8192 bytes parsed, C's 4096 excluded;
// the read-only mapping is neither
func TestResidentRegionsAndFrames(t *testing.T) {
	const page = 4096
	pattern := bytes.Repeat([]byte{0xC3}, 16)
	pattern = append(pattern, bytes.Repeat([]byte{0x3C}, 16)...)
	a, b := make([]byte, page), make([]byte, page)
	copy(a[page-16:], pattern[:16])
	copy(b, pattern[16:])
	copy(b[100:], pattern)

	smaps := smapsEntry(0x10000, 0x11000, "rw-p", "rd wr mr mw me ac") +
		smapsEntry(0x11000, 0x12000, "rw-p", "rd wr mr mw me ac sd") +
		smapsEntry(0x20000, 0x21000, "rw-p", "rd wr mr mw me dd ac") +
		smapsEntry(0x30000, 0x31000, "r--p", "rd mr mw me")
	regions, excluded, err := selectRegions([]byte(smaps), nil, make([]region, 0, 8))
	if err != nil || len(regions) != 2 || excluded != page {
		t.Fatalf("regions %v, excluded %d, %v", regions, excluded, err)
	}
	if regions[0] != (region{0x10000, 0x11000}) || regions[1] != (region{0x11000, 0x12000}) {
		t.Fatalf("regions %v", regions)
	}
	if own, _, _ := selectRegions([]byte(smaps), []region{{0x10800, 0x10900}}, make([]region, 0, 8)); len(own) != 1 {
		t.Fatalf("a region of the snapshot kept: %v", own)
	}

	var frames [][]byte
	for i, mem := range [][]byte{a, b} {
		f := make([]byte, page+frameTrailer)
		copy(f, mem)
		putTrailer(f[page:], regions[i].Start, uint64(i))
		frames = append(frames, f)
	}
	next := func(f []byte) (bool, error) {
		if len(frames) == 0 {
			return false, nil
		}
		copy(f, frames[0])
		frames = frames[1:]
		return true, nil
	}
	m, err := newMultiMatcher([][]byte{pattern})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := scanFrames(next, make([]byte, page+frameTrailer), page, m)
	if err != nil || parsed != 2*page || m.counts[0] != 1 {
		t.Fatalf("parsed %d, matches %d, %v", parsed, m.counts[0], err)
	}
}

// three pages, mincore [1, 0, 1]: two pages written, 8192 bytes, one skipped;
// a write that faults is counted and has no trailer
func TestExportRegionResidentPages(t *testing.T) {
	const page = 4096
	r := region{0x40000, 0x43000}
	mincore := func(addr, length uint64, vec []byte) error {
		if addr != r.Start || length != 3*page || len(vec) != 3 {
			return errors.New("unexpected mincore")
		}
		copy(vec, []byte{1, 0, 1})
		return nil
	}
	var wrote, trailers []uint64
	write := func(addr uint64) (bool, error) { wrote = append(wrote, addr); return false, nil }
	trailer := func(addr uint64) error { trailers = append(trailers, addr); return nil }
	c, err := exportRegion(r, page, make([]byte, 16), math.MaxUint64, mincore, write, trailer)
	if err != nil || c.Pages != 2 || c.Bytes != 2*page || c.Skipped != 1 || c.Faults != 0 {
		t.Fatalf("%+v, %v", c, err)
	}
	if fmt.Sprint(wrote) != fmt.Sprint([]uint64{0x40000, 0x42000}) || fmt.Sprint(trailers) != fmt.Sprint(wrote) {
		t.Fatalf("wrote %x, trailers %x", wrote, trailers)
	}

	faulty := func(addr uint64) (bool, error) { return addr == 0x42000, nil }
	trailers = nil
	c, err = exportRegion(r, page, make([]byte, 16), math.MaxUint64, mincore, faulty, trailer)
	if err != nil || c.Pages != 1 || c.Faults != 1 || len(trailers) != 1 {
		t.Fatalf("with a fault: %+v, %v", c, err)
	}
	if _, err := exportRegion(r, page, make([]byte, 16), page, mincore, write, trailer); !errors.Is(err, errCaptureLimit) {
		t.Fatalf("past the limit: %v", err)
	}
}

// 30 evaluated trials, w in 12: 12 / 30 = 0.4. password in 7, 2 of them only
// inside an occurrence of H0: (7 - 2) / 30 = 0.1667, where counting every
// occurrence would give 7 / 30 = 0.2333. A cell with no evaluated trial has
// a null share
func TestAggregateStretch(t *testing.T) {
	features := stretchFeatures(jcrypto.SuiteC25519)
	var rows []StretchTrial
	for i := range 30 {
		counts := map[string]uint64{}
		for _, f := range features {
			counts[f] = 0
		}
		counts["live_marker"] = 1
		if i < 12 {
			counts["w"] = 1
		}
		if i < 7 {
			counts["password"] = 1
		}
		if i < 2 {
			counts["blake2b_h0"] = 1
		}
		resident := StretchView{View: viewResident, Status: "evaluated", Counts: counts}
		heap := StretchView{View: view, Status: "parse_invalid"}
		rows = append(rows, StretchTrial{Suite: "c25519", Policy: "none", Point: "opened", Status: "evaluated", Views: []StretchView{heap, resident}})
	}
	sum := aggregateStretch(rows, features)
	r2 := sum["c25519/none/opened/"+viewResident]
	if r2.Planned != 30 || r2.Evaluated != 30 || r2.Excluded != 0 {
		t.Fatalf("%+v", r2)
	}
	near := func(p *float64, want float64) bool { return p != nil && math.Abs(*p-want) < 1e-4 }
	if !near(r2.Features["w"].Proportion, 0.4) || r2.Features["w"].TrialsWithMatch != 12 {
		t.Fatalf("w %+v", r2.Features["w"])
	}
	if !near(r2.Features["password"].Proportion, 0.1667) || r2.Features["password"].TrialsWithMatch != 5 {
		t.Fatalf("password %+v", r2.Features["password"])
	}
	if near(r2.Features["password"].Proportion, 0.2333) {
		t.Fatal("password counted inside H0")
	}
	r1 := sum["c25519/none/opened/"+view]
	if r1.Evaluated != 0 || r1.Excluded != 30 || r1.ExcludedByReason["parse_invalid"] != 30 || r1.Features["w"].Proportion != nil {
		t.Fatalf("%+v", r1)
	}
}

// four policies by three points per repeat, each block in its own order
func TestPlanStretch(t *testing.T) {
	cells := planStretch(Config{Suite: jcrypto.SuiteC25519, Repeats: 30, Seed: 1})
	// 4 policies x 3 points x 30 repeats
	if len(cells) != 360 {
		t.Fatalf("%d cells, want 360 per suite", len(cells))
	}
	seen := map[string]int{}
	for i, c := range cells {
		if c.Order != i || c.ID != uint64(i+1) || c.Repeat != i/12 {
			t.Fatalf("cell %d: %+v", i, c)
		}
		seen[c.Policy+"/"+c.Checkpoint]++
	}
	if len(seen) != 12 {
		t.Fatalf("%d conditions", len(seen))
	}
	for k, n := range seen {
		if n != 30 {
			t.Fatalf("%s: %d", k, n)
		}
	}
}
