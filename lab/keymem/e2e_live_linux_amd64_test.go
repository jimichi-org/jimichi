//go:build linux && amd64

package keymem

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
)

// F = 5f x 16, the bodies' markers 1a and 0b, live 44, dead dd, swept 77,
// negative ee, each x 32
func e2eTestPatterns(t *testing.T) *viewPatterns {
	t.Helper()
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	p := &viewPatterns{liveAdr: 0x1000}
	t.Cleanup(p.release)
	for i, v := range []byte{0x5F, 0x1A, 0x0B, 0x44, 0xDD, 0x77, 0xEE} {
		n := 32
		if i == 0 {
			n = 16
		}
		if err := p.add(bytes.Repeat([]byte{v}, n)); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func checkCounts(t *testing.T, v StretchView, status string, want [7]uint64) {
	t.Helper()
	if v.Status != status {
		t.Fatalf("%s: status %s, want %s", v.View, v.Status, status)
	}
	for i, f := range e2eFeatures {
		if v.Counts[f] != want[i] {
			t.Errorf("%s: %s %d, want %d", v.View, f, v.Counts[f], want[i])
		}
	}
}

// objects: the live marker at its address; a request, version, tag, F, a
// queue: fetch 1; a body of 368 with the inbound marker at 168: 1, and the
// first 8 bytes of F at its end; the last 8 bytes of F, which do not join them
// across two objects, then the outbound marker twice, apart: 2; the dead
// marker: 1
func TestE2EScanHeapKnownAnswer(t *testing.T) {
	pats := e2eTestPatterns(t)
	rep := func(v byte, n int) []byte { return bytes.Repeat([]byte{v}, n) }
	request := append(append([]byte{1, 0, 7}, rep(0x5F, 16)...), rep(0x33, 16)...)
	body := make([]byte, 368)
	fillBody(body, rep(0x1A, 32))
	copy(body[360:], rep(0x5F, 8))
	twice := append(append(append(rep(0x5F, 8), rep(0x0B, 32)...), 0), rep(0x0B, 32)...)
	f := heapStart()
	f.object(0x1000, rep(0x44, 32))
	f.object(0x2000, request)
	f.object(0x3000, body)
	f.object(0x4000, twice)
	f.object(0x5000, rep(0xDD, 32))
	f.footer()
	v := scanHeapDump(bytes.NewReader(f), pats, e2eFeatures)
	checkCounts(t, v, "evaluated", [7]uint64{1, 1, 2, 1, 1, 0, 0})
	// 32 + 35 + 368 + 73 + 32
	if v.ParsedBytes != 540 {
		t.Fatalf("parsed %d", v.ParsedBytes)
	}
}

// two pages of one region: the outbound marker across their boundary counts,
// 1; F on the first page and the live marker on the second. With the second
// page in another region the marker is cut and does not count
func TestE2EScanResidentKnownAnswer(t *testing.T) {
	pats := e2eTestPatterns(t)
	page := os.Getpagesize()
	stream := func(second uint64) []byte {
		out := make([]byte, 2*(page+frameTrailer))
		a, b := out[:page+frameTrailer], out[page+frameTrailer:]
		copy(a[100:], bytes.Repeat([]byte{0x5F}, 16))
		copy(a[page-10:page], bytes.Repeat([]byte{0x0B}, 10))
		copy(b, bytes.Repeat([]byte{0x0B}, 22))
		copy(b[200:], bytes.Repeat([]byte{0x44}, 32))
		putTrailer(a[page:], 0x10000, 0)
		putTrailer(b[page:], 0x10000+uint64(page), second)
		return out
	}
	checkCounts(t, scanResident(bytes.NewReader(stream(0)), pats.bytes(), e2eFeatures), "evaluated", [7]uint64{1, 0, 1, 1, 0, 0, 0})
	checkCounts(t, scanResident(bytes.NewReader(stream(1)), pats.bytes(), e2eFeatures), "evaluated", [7]uint64{1, 0, 0, 1, 0, 0, 0})
}

// each failure returns an error and a peer with nothing left open
func TestNewPeerFailure(t *testing.T) {
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		p, err := suite.New(s)
		if err != nil {
			t.Fatal(err)
		}
		f, err := newFixture(t.Context(), p)
		if err != nil {
			t.Fatal(err)
		}
		anchor, relays := f.ca.Anchor().String(), f.public
		live, err := newPeer(p, anchor, relays)
		if err != nil {
			t.Fatal(err)
		}
		if live.closed() {
			t.Fatal("a live peer counts as closed")
		}
		live.conv.Close()
		if live.closed() {
			t.Fatal("closed with the identity and F held")
		}
		live.id.Close()
		if live.closed() {
			t.Fatal("closed with F held")
		}
		live.close()
		if !live.closed() {
			t.Fatal("not closed")
		}
		if err := f.close(); err != nil {
			t.Fatal(err)
		}
		for name, a := range map[string]string{"bad anchor": "x", "entry refuses": anchor} {
			t.Run(s.String()+"/"+name, func(t *testing.T) {
				pr, err := newPeer(p, a, relays)
				if err == nil {
					pr.close()
					t.Fatal("no error")
				}
				if pr == nil || pr.fetch == nil || pr.id == nil || pr.conv != nil || !pr.closed() {
					t.Fatalf("left open: %+v", pr)
				}
			})
		}
	}
}

// the circuit of a live peer ends with its relays: the trial is lost, and the
// close that follows does not hide it
func TestPeerLost(t *testing.T) {
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	f, err := newFixture(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	quiet, err := newPeer(p, f.ca.Anchor().String(), f.public)
	if err != nil {
		t.Fatal(err)
	}
	quiet.close()
	if quiet.lost() {
		t.Error("a peer closed by its owner counts as lost")
	}
	pr, err := newPeer(p, f.ca.Anchor().String(), f.public)
	if err != nil {
		t.Fatal(err)
	}
	defer pr.close()
	if pr.lost() {
		t.Fatal("a live circuit counts as lost")
	}
	if err := f.close(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); !pr.lost(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the end of the circuit was not seen")
		}
	}
	pr.close()
	if !pr.lost() {
		t.Fatal("the close hid it")
	}
}

func e2eLive(t *testing.T, check func(t *testing.T, row E2ETrial)) {
	t.Helper()
	if testing.Short() {
		t.Skip("16 client processes a suite")
	}
	if raceEnabled {
		t.Skip("race instrumentation changes the observed heap")
	}
	if !secmem.SecretAvailable() {
		t.Skip("the e2e target needs GOEXPERIMENT=runtimesecret")
	}
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		report, err := RunE2E(context.Background(), Config{Suite: s, Repeats: 1, Seed: 1, Revision: strings.Repeat("0", 40), Target: "e2e"})
		if len(report.Trials) != len(stretchPolicies)*len(e2ePoints) {
			t.Fatalf("%v: %d trials", s, len(report.Trials))
		}
		for _, row := range report.Trials {
			t.Run(s.String()+"/"+row.Policy+"/"+row.Point, func(t *testing.T) {
				if row.Status != "evaluated" || len(row.Views) != 2 {
					t.Fatalf("status %s, views %d", row.Status, len(row.Views))
				}
				for _, v := range row.Views {
					if v.Status != "evaluated" || v.Counts["live_marker"] == 0 || v.Counts["negative"] != 0 {
						t.Fatalf("%s: %s, %v", v.View, v.Status, v.Counts)
					}
				}
				if row.Protection == nil || !validProtection(*row.Protection, row.Policy, true) {
					t.Fatal("protection not the one planned")
				}
				if row.Role == nil || row.Requests == nil || row.Requests[0] == 0 || row.Requests[1] < row.Requests[0] || row.Requests[2] < row.Requests[1] {
					t.Fatalf("role %v, requests %v", row.Role, row.Requests)
				}
				if row.Closed == nil || !lifecycleOK(row.Point, *row.Closed, *row.Requests) {
					t.Fatalf("closed %v, requests %v", row.Closed, row.Requests)
				}
				if row.BodyGC == nil || row.BodyGC[0] > row.BodyGC[1] || row.BodyGC[1] > row.AutomaticGC[0]+row.ForcedGC[0] {
					t.Fatalf("collections %v by the bodies, %v and %v after", row.BodyGC, row.AutomaticGC, row.ForcedGC)
				}
				forced := [3]uint64{}
				if row.Point == "closed-gc" {
					forced = [3]uint64{0, 1, 1}
				}
				if *row.ForcedGC != forced {
					t.Fatalf("forced collections %v, want %v", *row.ForcedGC, forced)
				}
				check(t, row)
			})
		}
		if err != nil {
			t.Errorf("%v: %v", s, err)
		}
	}
}

// one repeat of the e2e target with the collector as it is. A gate of the code
// path, not a measurement: no share of it is reported. Under none the buffer
// of F is itself on the heap while the conversation lives
func TestKeymemE2ELive(t *testing.T) {
	e2eLive(t, func(t *testing.T, row E2ETrial) {
		if row.Policy != "none" || row.Point != "exchanged" {
			return
		}
		for _, v := range row.Views {
			if v.Counts["fetch"] == 0 {
				t.Errorf("%s: a live F on the heap not found", v.View)
			}
		}
	})
}

// with the collector off nothing on the heap is freed before the forced
// collection of closed-gc, so what a policy does not zero is still there:
// without zero the plaintext buffer of a sealed and of an opened record and the
// frame of a request. With zero no body is left anywhere, by the harness either,
// and no F once the conversation is closed: before that a tick may hold a copy
func TestKeymemE2EFindsWhatIsLeft(t *testing.T) {
	t.Setenv("GOGC", "off")
	e2eLive(t, func(t *testing.T, row E2ETrial) {
		if *row.AutomaticGC != [3]uint64{} || *row.BodyGC != [2]uint64{} {
			t.Fatalf("collections %v, %v by the bodies", row.AutomaticGC, row.BodyGC)
		}
		for _, v := range row.Views {
			if strings.Contains(row.Policy, "zero") || row.Policy == "all" {
				zeroed := e2eFeatures[:3]
				if row.Point == "exchanged" {
					zeroed = e2eFeatures[1:3]
				}
				for _, f := range zeroed {
					if v.Counts[f] != 0 {
						t.Errorf("%s: %s left %d times", v.View, f, v.Counts[f])
					}
				}
				continue
			}
			if row.Point == "closed-gc" {
				continue
			}
			for _, f := range e2eFeatures[:3] {
				if v.Counts[f] == 0 {
					t.Errorf("%s: %s not found", v.View, f)
				}
			}
		}
	})
}
