//go:build linux && amd64 && goexperiment.runtimesecret && !race && !asan && !msan

package secmem_test

import (
	"os"
	"runtime"
	"runtime/debug"
	"testing"
	"unsafe"
	"weak"

	"golang.org/x/sys/unix"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// these tests read freed memory, so no race, asan or msan build runs them

const marker = 0xA5A5A5A55A5A5A5A

type noscan [8]uint64

// a pointer field puts it in a scan span; 72 bytes, size class 80
type scan struct {
	p *byte
	m [8]uint64
}

var sink []any

//go:noinline
func newNoscan() *noscan {
	o := new(noscan)
	for i := range o {
		o[i] = marker
	}
	return o
}

//go:noinline
func newScan() *scan {
	o := new(scan)
	for i := range o.m {
		o.m[i] = marker
	}
	return o
}

func at(addr uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&addr)) }

func markers(addr uintptr, words int) (found, other int) {
	for i := range words {
		switch v := *(*uint64)(at(addr + uintptr(i)*8)); v {
		case marker:
			found++
		case 0:
		default:
			other++
		}
	}
	return found, other
}

func resident(t *testing.T, addr uintptr) bool {
	t.Helper()
	page := uintptr(os.Getpagesize())
	base := addr &^ (page - 1)
	var vec [1]byte
	if _, _, e := unix.Syscall(unix.SYS_MINCORE, base, page, uintptr(unsafe.Pointer(&vec[0]))); e != 0 {
		t.Fatalf("mincore: %v", e)
	}
	return vec[0]&1 == 1
}

func waitCollected[T any](t *testing.T, w weak.Pointer[T]) {
	t.Helper()
	for i := 0; w.Value() != nil; i++ {
		if i > 20 {
			t.Fatal("the object was never collected")
		}
		runtime.GC()
	}
	// the weak pointer clears in the cycle that finds the object dead, the
	// slot is freed when its span is swept
	runtime.GC()
}

// one attempt: the object made under Secret, live neighbours of the same span
// on both sides, then the count of markers left in its slot once freed. An
// attempt whose slot holds bytes other than the marker or zero was reused
// and says nothing
func heapAttempt[T any](t *testing.T, make func() *T, words int, offset uintptr) (found int, valid bool) {
	t.Helper()
	before := make()
	var addr uintptr
	var w weak.Pointer[T]
	secmem.Secret(func() {
		o := make()
		addr = uintptr(unsafe.Pointer(o)) + offset
		w = weak.Make(o)
	})
	after := make()
	sink = append(sink, before, after)
	waitCollected(t, w)
	if !resident(t, addr) {
		return 0, false
	}
	found, other := markers(addr, words)
	return found, other == 0
}

func withSecret(t *testing.T, on bool) {
	t.Helper()
	before := secmem.CurrentPolicy()
	t.Cleanup(func() { _ = secmem.SetPolicy(before) })
	p := secmem.Protected
	p.Secret = on
	if err := secmem.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
}

// under Protected the collector erases the 64 marker bytes of a freed object
// Secret allocated, noscan and scan alike; with Secret off the same slot
// keeps all 8 markers, the control that shows the count can fail
func TestSecretErasesFreedHeap(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	t.Cleanup(func() { sink = nil })
	for _, tc := range []struct {
		on   bool
		want int
	}{{true, 0}, {false, 8}} {
		withSecret(t, tc.on)
		for _, kind := range []string{"noscan", "scan"} {
			done := false
			for range 8 {
				var found int
				var valid bool
				if kind == "noscan" {
					found, valid = heapAttempt(t, newNoscan, 8, 0)
				} else {
					found, valid = heapAttempt(t, newScan, 8, unsafe.Offsetof(scan{}.m))
				}
				if !valid {
					continue
				}
				if found != tc.want {
					t.Fatalf("secret %v, %s: %d markers left, want %d", tc.on, kind, found, tc.want)
				}
				done = true
				break
			}
			if !done {
				t.Fatalf("secret %v, %s: every attempt found its slot reused or paged out", tc.on, kind)
			}
		}
	}
}

//go:noinline
func writeStack() uintptr {
	var a [32]uint64
	for i := range a {
		a[i] = marker
	}
	keep(&a)
	return uintptr(unsafe.Pointer(&a))
}

//go:noinline
func keep(*[32]uint64) {}

//go:noinline
func growStack() byte {
	var big [64 << 10]byte
	big[len(big)-1] = 1
	return big[0] + big[len(big)-1]
}

// the 256 bytes of a frame below Secret: 32 markers with Secret off, none
// once Secret returned. A goroutine of its own with a grown stack, so the
// frame stays where its address points
func TestSecretErasesStack(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	for _, tc := range []struct {
		on   bool
		want int
	}{{true, 0}, {false, 32}} {
		withSecret(t, tc.on)
		got := make(chan int)
		go func() {
			growStack()
			var addr uintptr
			secmem.Secret(func() { addr = writeStack() })
			n := 0
			for i := range 32 {
				if *(*uint64)(at(addr + uintptr(i)*8)) == marker {
					n++
				}
			}
			got <- n
		}()
		if n := <-got; n != tc.want {
			t.Fatalf("secret %v: %d markers left on the stack, want %d", tc.on, n, tc.want)
		}
	}
}
