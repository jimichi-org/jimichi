package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// real output of go test -run '^$' -bench ... -benchmem -benchtime 1x -cpu 1
// on linux: with GOMAXPROCS 1 the names carry no -<procs> suffix
const realCPU1 = `goos: linux
goarch: amd64
pkg: github.com/jimichi-org/jimichi/relay
cpu: AMD Ryzen 9 9950X3D 16-Core Processor
BenchmarkSetupAtNode/c25519/keys=1/keymem=all         	       1	     86065 ns/op	    6968 B/op	      99 allocs/op
BenchmarkSetupAtNode/c25519/keys=1/keymem=nolock      	       1	     91384 ns/op	    6968 B/op	      99 allocs/op
PASS
ok  	github.com/jimichi-org/jimichi/relay	0.100s
goos: linux
goarch: amd64
pkg: github.com/jimichi-org/jimichi/wire
cpu: AMD Ryzen 9 9950X3D 16-Core Processor
BenchmarkSeal/c25519/hops=1  	       1	      4300 ns/op	 119.07 MB/s	    1544 B/op	       5 allocs/op
BenchmarkWrap/c25519/pos=entry         	       1	       920.0 ns/op	 556.52 MB/s	    1064 B/op	       4 allocs/op
PASS
ok  	github.com/jimichi-org/jimichi/wire	0.317s
`

// and with -cpu 8, where the suffix is there
const realCPU8 = `BenchmarkSetupAtNode/c25519/keys=1/keymem=all-8         	       1	    102355 ns/op	    6968 B/op	      99 allocs/op
`

func TestParseBenchReadsRealOutput(t *testing.T) {
	call, err := parseBench(strings.NewReader(realCPU1))
	if err != nil {
		t.Fatal(err)
	}
	if call.goos != "linux" || call.goarch != "amd64" || !strings.HasPrefix(call.cpu, "AMD Ryzen") || call.failed {
		t.Fatalf("headers %q %q %q, failed %v", call.goos, call.goarch, call.cpu, call.failed)
	}
	if !call.ok["github.com/jimichi-org/jimichi/relay"] || !call.ok["github.com/jimichi-org/jimichi/wire"] {
		t.Fatalf("ok lines %v", call.ok)
	}
	if len(call.lines) != 4 {
		t.Fatalf("%d benchmark lines, want 4", len(call.lines))
	}
	first, wrap := call.lines[0], call.lines[3]
	if first.name != "BenchmarkSetupAtNode/c25519/keys=1/keymem=all" || first.procs != 1 || first.pkg != "github.com/jimichi-org/jimichi/relay" ||
		first.metrics["ns/op"] != 86065 || first.metrics["B/op"] != 6968 || first.metrics["allocs/op"] != 99 {
		t.Fatalf("first line %+v", first)
	}
	if wrap.name != "BenchmarkWrap/c25519/pos=entry" || wrap.pkg != "github.com/jimichi-org/jimichi/wire" || wrap.metrics["ns/op"] != 920 || wrap.metrics["MB/s"] != 556.52 {
		t.Fatalf("wrap line %+v", wrap)
	}
	call, err = parseBench(strings.NewReader(realCPU8))
	if err != nil || len(call.lines) != 1 {
		t.Fatalf("%v, %d lines", err, len(call.lines))
	}
	if l := call.lines[0]; l.name != "BenchmarkSetupAtNode/c25519/keys=1/keymem=all" || l.procs != 8 {
		t.Fatalf("suffixed line: name %q, procs %d, want the name without -8 and procs 8", l.name, l.procs)
	}
}

// a synthetic call: both suites of two leaves in relay and one in wire, an
// extra metric, and a change of package in the middle
func syntheticCall(c25519, gost float64, okWire bool, skipLeaf bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "goos: windows\ngoarch: amd64\npkg: github.com/jimichi-org/jimichi/relay\ncpu: test\n")
	fmt.Fprintf(&b, "BenchmarkSetupAtNode/c25519/keys=1/keymem=heap \t 1 \t %v ns/op \t 10 B/op \t 2 allocs/op\n", c25519)
	fmt.Fprintf(&b, "BenchmarkSetupAtNode/gost/keys=1/keymem=heap \t 1 \t %v ns/op \t 30 B/op \t 6 allocs/op\n", gost)
	fmt.Fprintf(&b, "PASS\nok  \tgithub.com/jimichi-org/jimichi/relay\t0.1s\n")
	fmt.Fprintf(&b, "goos: windows\ngoarch: amd64\npkg: github.com/jimichi-org/jimichi/wire\ncpu: test\n")
	fmt.Fprintf(&b, "BenchmarkSeal/c25519/hops=1 \t 1 \t %v ns/op \t 5.5 MB/s \t 1 B/op \t 1 allocs/op\n", c25519/10)
	if !skipLeaf {
		fmt.Fprintf(&b, "BenchmarkSeal/gost/hops=1 \t 1 \t %v ns/op \t 2.5 MB/s \t 1 B/op \t 1 allocs/op\n", gost/10)
	}
	if okWire {
		fmt.Fprintf(&b, "PASS\nok  \tgithub.com/jimichi-org/jimichi/wire\t0.1s\n")
	} else {
		fmt.Fprintf(&b, "signal: killed\n")
	}
	return b.String()
}

func parsedCalls(t *testing.T, texts ...string) map[int]benchCall {
	t.Helper()
	out := map[int]benchCall{}
	for i, s := range texts {
		c, err := parseBench(strings.NewReader(s))
		if err != nil {
			t.Fatal(err)
		}
		out[i+1] = c
	}
	return out
}

func benchRowNamed(t *testing.T, rep benchReport, name string) benchRow {
	t.Helper()
	for _, r := range rep.Rows {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("no row %s", name)
	return benchRow{}
}

// c25519 {100, 110} and gost {300, 330} in calls 1 and 2: the ratio per call is
// {3, 3}, median 3. Call 3 has no ok line for wire and call 4 lacks one leaf:
// both are dropped, and the samples come from calls 1 and 2 alone
func TestBenchPairsCompleteCallsOnly(t *testing.T) {
	calls := parsedCalls(t,
		syntheticCall(100, 300, true, false),
		syntheticCall(110, 330, true, false),
		syntheticCall(999, 1, false, false),
		syntheticCall(999, 1, true, true),
	)
	rep, err := summariseBench(calls, nodePackages(t), 22*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Calls != 2 || rep.DroppedCalls != 2 {
		t.Fatalf("%d calls, %d dropped, want 2 and 2", rep.Calls, rep.DroppedCalls)
	}
	setup := benchRowNamed(t, rep, "BenchmarkSetupAtNode/c25519/keys=1/keymem=heap")
	if !nearAll(setup.SamplesNs, []float64{100, 110}) || *setup.MedianNs != 105 || setup.Suite != "c25519" || setup.Params != "keys=1/keymem=heap" {
		t.Fatalf("setup row %+v", setup)
	}
	seal := benchRowNamed(t, rep, "BenchmarkSeal/gost/hops=1")
	if !nearAll(seal.SamplesNs, []float64{30, 33}) || seal.OtherMedians["MB/s"] != 2.5 || *seal.BytesPerOp != 1 {
		t.Fatalf("seal row %+v", seal)
	}
	var found bool
	for _, r := range rep.SuiteRatio {
		if r.Num == "BenchmarkSetupAtNode/gost/keys=1/keymem=heap" {
			found = true
			if !nearAll(r.values, []float64{3, 3}) || *r.Ratio.Median != 3 || r.Ratio.Low != nil {
				t.Fatalf("suite ratio %+v, want {3, 3}, median 3, no interval at 2 pairs", r)
			}
		}
	}
	if !found {
		t.Fatal("no suite ratio for the setup")
	}
}

// with 10 calls the order interval of the median at 0.95 is x(2)..x(9):
// P(K <= 1) = 11/1024 <= 0.025 < P(K <= 2) = 56/1024
func TestBenchIntervalAtTenCalls(t *testing.T) {
	var texts []string
	for i := 1; i <= 10; i++ {
		texts = append(texts, syntheticCall(100, float64(300+i), true, false))
	}
	rep, err := summariseBench(parsedCalls(t, texts...), nodePackages(t), 22*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.SuiteRatio {
		if r.Num == "BenchmarkSetupAtNode/gost/keys=1/keymem=heap" {
			// ratios 3.01 .. 3.10: x(2) = 3.02, x(9) = 3.09
			if !near(*r.Ratio.Low, 3.02) || !near(*r.Ratio.High, 3.09) {
				t.Fatalf("interval [%v, %v], want [3.02, 3.09]", *r.Ratio.Low, *r.Ratio.High)
			}
			return
		}
	}
	t.Fatal("no suite ratio")
}

// keys=1 100 and keys=2 200 at duty 22/60: 100 + (22/60)*100 = 136.67
func TestBenchExpectedSetup(t *testing.T) {
	text := "goos: linux\npkg: github.com/jimichi-org/jimichi/relay\n" +
		"BenchmarkSetupAtNode/c25519/keys=1/keymem=nolock \t 1 \t 100 ns/op\n" +
		"BenchmarkSetupAtNode/c25519/keys=2/layer=current/keymem=nolock \t 1 \t 190 ns/op\n" +
		"BenchmarkSetupAtNode/c25519/keys=2/layer=previous/keymem=nolock \t 1 \t 210 ns/op\n" +
		"BenchmarkSetupAtNode/c25519/keys=1/keymem=all \t 1 \t 100 ns/op\n" +
		"BenchmarkSetupAtNode/c25519/keys=2/layer=current/keymem=all \t 1 \t 200 ns/op\n" +
		"BenchmarkSetupAtNode/c25519/keys=2/layer=previous/keymem=all \t 1 \t 200 ns/op\n" +
		"ok  \tgithub.com/jimichi-org/jimichi/relay\t0.1s\nok  \tgithub.com/jimichi-org/jimichi/wire\t0.1s\n"
	rep, err := summariseBench(parsedCalls(t, text), nodePackages(t), 22*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Expected) != 2 {
		t.Fatalf("%d expected rows, want 2", len(rep.Expected))
	}
	for _, e := range rep.Expected {
		if !nearEps(*e.ExpectedNs, 136.6667, 1e-3) || !e.ModelUniform {
			t.Fatalf("expected %+v, want 136.67", e)
		}
	}
	if len(rep.MlockRatio) != 3 || len(rep.KeysRatio) != 4 {
		t.Fatalf("%d mlock and %d keys ratios, want 3 and 4", len(rep.MlockRatio), len(rep.KeysRatio))
	}
}

func TestBenchRefusesNolockWithoutAllOnLinux(t *testing.T) {
	text := "goos: linux\npkg: github.com/jimichi-org/jimichi/relay\n" +
		"BenchmarkSetupAtNode/c25519/keys=1/keymem=nolock \t 1 \t 100 ns/op\n" +
		"ok  \tgithub.com/jimichi-org/jimichi/relay\t0.1s\nok  \tgithub.com/jimichi-org/jimichi/wire\t0.1s\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "call-1.txt"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := command([]string{"-set", "bench", "-bench-in", dir, "-rev", strings.Repeat("a", 40), "-out", t.TempDir()}, &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "keymem=all skipped") {
		t.Fatalf("exit %d, stderr %q, want 1 and the skipped level named", code, errOut.String())
	}
}

func TestBenchWritesItsReport(t *testing.T) {
	dir := t.TempDir()
	for k, s := range []string{syntheticCall(100, 300, true, false), syntheticCall(110, 330, true, false)} {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("call-%d.txt", k+1)), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := command([]string{"-set", "bench", "-bench-in", dir, "-rev", strings.Repeat("b", 40), "-out", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
	if files, _ := filepath.Glob(filepath.Join(out, "bench-*.json")); len(files) != 1 {
		t.Fatalf("%d bench reports, want 1", len(files))
	}
}

func near(a, b float64) bool { return nearEps(a, b, 1e-9) }

func nearEps(a, b, eps float64) bool {
	d := a - b
	return d < eps && d > -eps
}

func nearAll(a, b []float64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !near(a[i], b[i]) {
			return false
		}
	}
	return true
}

func nodePackages(t *testing.T) []string {
	t.Helper()
	p, err := benchPackages(defaultBenchPackages)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func handshakeCall(none, hybrid float64, okLink bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "goos: linux\npkg: github.com/jimichi-org/jimichi/link\n")
	for _, level := range []string{"all", "nolock"} {
		fmt.Fprintf(&b, "BenchmarkHandshake/c25519/nn/kem=none/side=initiator/keymem=%s \t 1 \t %v ns/op\n", level, none)
		fmt.Fprintf(&b, "BenchmarkHandshake/c25519/nn/kem=mlkem1024/side=initiator/keymem=%s \t 1 \t %v ns/op\n", level, hybrid)
		fmt.Fprintf(&b, "BenchmarkHandshake/gost/nn/kem=none/side=initiator/keymem=%s \t 1 \t %v ns/op\n", level, 5*none)
	}
	if okLink {
		b.WriteString("ok  \tgithub.com/jimichi-org/jimichi/link\t0.1s\n")
	}
	b.WriteString("pkg: github.com/jimichi-org/jimichi/crypto/suite\nBenchmarkKEM/c25519/generate \t 1 \t 40 ns/op\nok  \tgithub.com/jimichi-org/jimichi/crypto/suite\t0.1s\n")
	return b.String()
}

// none {100, 110} and mlkem1024 {300, 330} in calls 1 and 2: ratios {3, 3},
// differences {200, 220}, median 210, no interval at two calls. GOST pairs with
// c25519 over none alone, 500/100 = 550/110 = 5. Call 3 has no ok line for link
func TestBenchPairsTheKEMs(t *testing.T) {
	packages, err := benchPackages("link,crypto/suite")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := summariseBench(parsedCalls(t, handshakeCall(100, 300, true), handshakeCall(110, 330, true), handshakeCall(1, 1, false)), packages, 22*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Calls != 2 || rep.DroppedCalls != 1 || !slices.Equal(rep.Packages, packages) || len(rep.Rows) != 7 {
		t.Fatalf("%d calls, %d dropped, packages %v, %d rows", rep.Calls, rep.DroppedCalls, rep.Packages, len(rep.Rows))
	}
	if len(rep.KEMRatio) != 2 || len(rep.SuiteRatio) != 2 || len(rep.MlockRatio) != 3 {
		t.Fatalf("%d KEM, %d suite and %d mlock ratios, want 2, 2 and 3", len(rep.KEMRatio), len(rep.SuiteRatio), len(rep.MlockRatio))
	}
	for _, r := range rep.KEMRatio {
		if r.Den != strings.Replace(r.Num, "mlkem1024", "none", 1) || r.Pairs != 2 || *r.Ratio.Median != 3 || *r.DifferenceNs.Median != 210 || r.Ratio.Low != nil || r.DifferenceNs.High != nil {
			t.Errorf("%s", encode(t, r))
		}
	}
	for _, r := range rep.SuiteRatio {
		if !strings.Contains(r.Den, "c25519/nn/kem=none/") || *r.Ratio.Median != 5 {
			t.Errorf("%s", encode(t, r))
		}
	}
}

// none all 100 and the hybrid 130, 110, 150, 120, 160, 140 on six calls:
// differences 30, 10, 50, 20, 60, 40, median (30 + 40)/2 = 35, and at n = 6
// P(B <= 0) = 1/64 <= 0.025 < P(B <= 1) = 7/64, so the interval is [x(1), x(6)]
// = [10, 60]; the ratios have median 1.35 in [1.1, 1.6]
func TestBenchKEMIntervalKnownAnswer(t *testing.T) {
	packages, err := benchPackages("link,crypto/suite")
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, v := range []float64{130, 110, 150, 120, 160, 140} {
		texts = append(texts, handshakeCall(100, v, true))
	}
	rep, err := summariseBench(parsedCalls(t, texts...), packages, 22*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.KEMRatio {
		if !near(*r.Ratio.Median, 1.35) || !near(*r.Ratio.Low, 1.1) || !near(*r.Ratio.High, 1.6) ||
			!near(*r.DifferenceNs.Median, 35) || !near(*r.DifferenceNs.Low, 10) || !near(*r.DifferenceNs.High, 60) {
			t.Errorf("%s", encode(t, r))
		}
	}
	if len(rep.KEMRatio) != 2 {
		t.Fatalf("%d ratios, want one a memory level", len(rep.KEMRatio))
	}
}

// BenchmarkKK as e2e names it: the suites pair at none, 800/200 = 4, and the
// KEMs on c25519, 500/200 = 2.5 with 300 ns more; a part has no pair
func TestBenchPairsTheEndToEndHandshakes(t *testing.T) {
	packages, err := benchPackages("e2e")
	if err != nil {
		t.Fatal(err)
	}
	const pkg = "github.com/jimichi-org/jimichi/e2e"
	text := "goos: linux\npkg: " + pkg + "\n" +
		"BenchmarkKK/c25519/kem=none \t 1 \t 200 ns/op\n" +
		"BenchmarkKK/c25519/kem=mlkem1024 \t 1 \t 500 ns/op\n" +
		"BenchmarkKK/gost/kem=none \t 1 \t 800 ns/op\n" +
		"BenchmarkPart/c25519/last \t 1 \t 90 ns/op\n" +
		"ok  \t" + pkg + "\t0.1s\n"
	rep, err := summariseBench(parsedCalls(t, text), packages, 22*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.SuiteRatio) != 1 || len(rep.KEMRatio) != 1 {
		t.Fatalf("%d suite and %d KEM ratios, want one of each", len(rep.SuiteRatio), len(rep.KEMRatio))
	}
	if r := rep.SuiteRatio[0]; r.Num != "BenchmarkKK/gost/kem=none" || r.Den != "BenchmarkKK/c25519/kem=none" || *r.Ratio.Median != 4 {
		t.Errorf("%s", encode(t, r))
	}
	if r := rep.KEMRatio[0]; r.Den != "BenchmarkKK/c25519/kem=none" || *r.Ratio.Median != 2.5 || *r.DifferenceNs.Median != 300 {
		t.Errorf("%s", encode(t, r))
	}
	for _, row := range rep.Rows {
		if row.Suite != "c25519" && row.Suite != "gost" {
			t.Errorf("%s has suite %q", row.Name, row.Suite)
		}
	}
}

// BenchmarkVKO as crypto/gost names it: the samples stay by call, the deviations
// 7, 9, 8 have the median 8, and a suite alone has no pair
func TestBenchKeepsTheSpreadOfTheAgreement(t *testing.T) {
	packages, err := benchPackages("crypto/gost")
	if err != nil {
		t.Fatal(err)
	}
	const pkg, leaf = "github.com/jimichi-org/jimichi/crypto/gost", "BenchmarkVKO/gost/scalar=randomised/key=dense"
	call := func(ns, sd string) string {
		return "goos: linux\npkg: " + pkg + "\n" + leaf + " \t 5 \t " + ns + " ns/op \t " + sd + " sd-ns/op \t 64 B/op \t 2 allocs/op\nok  \t" + pkg + "\t0.1s\n"
	}
	rep, err := summariseBench(parsedCalls(t, call("300", "7"), call("100", "9"), call("200", "8")), packages, 22*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Rows) != 1 || len(rep.SuiteRatio)+len(rep.KEMRatio)+len(rep.MlockRatio)+len(rep.KeysRatio) != 0 {
		t.Fatalf("%s", encode(t, rep))
	}
	row := rep.Rows[0]
	if row.Name != leaf || row.Suite != "gost" || !slices.Equal(row.SamplesNs, []float64{300, 100, 200}) || row.OtherMedians["sd-ns/op"] != 8 {
		t.Fatalf("%s", encode(t, row))
	}
}

func TestBenchPackagesFlag(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "call-1.txt"), []byte(handshakeCall(100, 300, true)), 0o644); err != nil {
		t.Fatal(err)
	}
	for list, want := range map[string]int{"link,crypto/suite": 0, "crypto/gost": 1, "link,mailbox": 2, "link,link": 2, "": 2, "relay,wire": 1} {
		var out, errOut bytes.Buffer
		if code := command([]string{"-set", "bench", "-bench-in", dir, "-bench-packages", list, "-rev", testRev, "-out", t.TempDir()}, &out, &errOut); code != want {
			t.Errorf("%q: exit %d, want %d; stderr %q", list, code, want, errOut.String())
		}
	}
}
