package keymem

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

func TestSupportedRuntime(t *testing.T) {
	for v, want := range map[string]bool{
		"go1.27.4": true, "go1.27.4-X:runtimesecret": true,
		"go1.27.3": false, "go1.27.4-X:other": false, "go1.27.4-X:runtimesecret,foo": false, "": false,
	} {
		if supportedRuntime(v) != want {
			t.Fatalf("supportedRuntime(%q) = %v", v, !want)
		}
	}
}

// the heap dump of a build with runtime/secret names the runtime with the
// suffix: the same stream parses, and the suffix adds 16 unscored bytes to
// the 5 + 8 of the plain header; another experiment of any length is refused
func TestHeapRuntimeWithSecret(t *testing.T) {
	head := func(runtime string) heapFixture {
		f := heapFixture(heapHeader)
		f.u(6, 0, 8, 0, math.MaxUint64)
		f.text("amd64")
		f.text(runtime)
		f.u(1)
		f.object(4096, bytes.Repeat([]byte{0x44}, 32))
		f.footer()
		return f
	}
	f := head("go1.27.4-X:runtimesecret")
	r, err := parseHeap(bytes.NewReader(f), testPatterns(t), 4096)
	if err != nil || !r.Complete || r.UnscoredBlobBytes != 5+24 {
		t.Fatalf("the suffixed runtime: %+v, %v", r, err)
	}
	for _, v := range []string{"go1.27.4-X:other", "go1.27.4-X:runtimesecreu", "go1.27.3"} {
		if _, err := parseHeap(bytes.NewReader(head(v)), testPatterns(t), 4096); !errors.Is(err, errParseInvalid) {
			t.Fatalf("runtime %q: %v", v, err)
		}
	}
}
