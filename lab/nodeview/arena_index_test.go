package nodeview

import (
	"bytes"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

func arenaSpans(a *lockedArena) []freeSpan {
	var out []freeSpan
	for _, s := range a.spans {
		if s.size != 0 {
			out = append(out, s)
		}
	}
	return out
}

func resetArenaSpans(a *lockedArena) {
	clear(a.spans[:cap(a.spans)])
	clear(a.widest)
	clear(a.starts)
	clear(a.ends)
	a.spans, a.free = a.spans[:0], 0
}

func checkArenaIndex(t *testing.T, a *lockedArena) {
	t.Helper()
	leaves := len(a.widest) / 2
	if len(a.spans) > leaves || cap(a.spans) < leaves || len(a.starts) != a.free || len(a.ends) != a.free || len(arenaSpans(a)) != a.free {
		t.Fatalf("free index sizes: spans %d/%d leaves %d starts %d ends %d free %d", len(a.spans), cap(a.spans), leaves, len(a.starts), len(a.ends), a.free)
	}
	for i := range leaves {
		size := 0
		if i < len(a.spans) {
			size = a.spans[i].size
		}
		if a.widest[leaves+i] != size {
			t.Fatalf("leaf %d holds %d, span %d", i, a.widest[leaves+i], size)
		}
	}
	for n := leaves - 1; n >= 1; n-- {
		if a.widest[n] != max(a.widest[2*n], a.widest[2*n+1]) {
			t.Fatalf("node %d is not the maximum of its children", n)
		}
	}
	for i, s := range a.spans {
		if s.size != 0 && (a.starts[s.offset] != i || a.ends[s.offset+s.size] != i) {
			t.Fatalf("span %d %+v is not indexed by its ends", i, s)
		}
	}
}

func TestArenaFirstFitFollowsCreationOrder(t *testing.T) {
	buffer, e := secmem.New(64)
	if e != nil {
		t.Fatal(e)
	}
	a := &lockedArena{buffer: buffer, spans: make([]freeSpan, 0, 1024)}
	t.Cleanup(a.close)
	var r [5]arenaRef
	for i := range r {
		r[i], _ = a.copy(bytes.Repeat([]byte{byte(i + 1)}, 8))
	}
	a.erase(&r[3])
	a.erase(&r[0])
	if !slices.Equal(arenaSpans(a), []freeSpan{{24, 8}, {0, 8}}) {
		t.Fatalf("spans %v", arenaSpans(a))
	}
	// the span freed first is reused although a lower offset is free
	if x, _ := a.copy(make([]byte, 8)); x.offset != 24 || !slices.Equal(arenaSpans(a), []freeSpan{{0, 8}}) {
		t.Fatalf("reused %d, spans %v", x.offset, arenaSpans(a))
	}
	a.erase(&r[2])
	if !slices.Equal(arenaSpans(a), []freeSpan{{0, 8}, {16, 8}}) {
		t.Fatalf("spans %v", arenaSpans(a))
	}
	// 8..16 joins the span on its left, then the one on its right, and the union moves to the end
	a.erase(&r[1])
	if !slices.Equal(arenaSpans(a), []freeSpan{{0, 24}}) || a.free != 1 || a.freeHigh != 2 || a.live != 16 || a.used != 40 {
		t.Fatalf("spans %v free %d high %d live %d", arenaSpans(a), a.free, a.freeHigh, a.live)
	}
	checkArenaIndex(t, a)
}

func TestArenaMergeRestartJoinsAdjacentPadding(t *testing.T) {
	a := logicalChunkArena(t, 64, 32, 64, &memoryBudget{limit: 64, used: 64})
	first, _ := a.copy(make([]byte, 16))
	second, _ := a.copy(make([]byte, 8))
	a.erase(&second)
	third, ok := a.copy(make([]byte, 16))
	// the 16..24 span is too small and the chunk tail 24..32 becomes padding next to it
	if !ok || third.offset != 32 || !slices.Equal(arenaSpans(a), []freeSpan{{16, 8}, {24, 8}}) {
		t.Fatalf("third %d spans %v", third.offset, arenaSpans(a))
	}
	a.erase(&first)
	if !slices.Equal(arenaSpans(a), []freeSpan{{0, 32}}) || a.free != 1 || a.freeHigh != 2 {
		t.Fatalf("spans %v", arenaSpans(a))
	}
	a.erase(&third)
	if !slices.Equal(arenaSpans(a), []freeSpan{{0, 32}, {32, 16}}) {
		t.Fatalf("spans crossed a chunk: %v", arenaSpans(a))
	}
	checkArenaIndex(t, a)
}

func newLinearArena(t *testing.T, maximum, chunk, allocated int, budget *memoryBudget) *linearArena {
	t.Helper()
	l := &linearArena{lockedArena: lockedArena{maximum: maximum, chunk: chunk, allocated: allocated, budget: budget}}
	for i := 0; i < allocated; i += chunk {
		b, err := secmem.New(min(chunk, allocated-i))
		if err != nil {
			t.Fatal(err)
		}
		l.chunks[i/chunk] = b
	}
	l.buffer = l.chunks[0]
	t.Cleanup(l.lockedArena.close)
	return l
}

func TestArenaIndexMatchesLinearReference(t *testing.T) {
	cases := []struct {
		name                       string
		maximum, chunk, allocated  int
		ops, size, wantHigh, seeds int
	}{
		{"single", 0, 0, 1 << 20, 60000, 48, 1024, 2},
		{"chunks", 8192, 1024, 8192, 30000, 300, 16, 4},
		{"growth", 8192, 1024, 1024, 30000, 300, 4, 4},
	}
	probe, e := secmem.New(1024)
	if e != nil {
		t.Fatal(e)
	}
	// growth maps a locked chunk, which a host without lock rights refuses with the same error on both sides
	locks := probe.Locked()
	probe.Release()
	for _, x := range cases {
		t.Run(x.name, func(t *testing.T) {
			for seed := range uint64(x.seeds) {
				r := rand.New(rand.NewPCG(seed, 9))
				var a *lockedArena
				var l *linearArena
				if x.maximum == 0 {
					one, e := secmem.New(x.allocated)
					if e != nil {
						t.Fatal(e)
					}
					two, e := secmem.New(x.allocated)
					if e != nil {
						t.Fatal(e)
					}
					a = &lockedArena{buffer: one, spans: make([]freeSpan, 0, 1024)}
					l = &linearArena{lockedArena: lockedArena{buffer: two}, free: make([]freeSpan, 0, 1024)}
					t.Cleanup(a.close)
					t.Cleanup(l.lockedArena.close)
				} else {
					a = logicalChunkArena(t, x.maximum, x.chunk, x.allocated, &memoryBudget{limit: 1 << 20, used: uint64(x.allocated)})
					l = newLinearArena(t, x.maximum, x.chunk, x.allocated, &memoryBudget{limit: 1 << 20, used: uint64(x.allocated)})
				}
				var refs, lrefs [][2]arenaRef
				var data [][]byte
				failures := 0
				for op := range x.ops {
					if len(refs) == 0 || r.IntN(20) < 11 {
						b := make([]byte, 1+r.IntN(x.size))
						for i := range b {
							b[i] = byte(r.Uint32())
						}
						got, ge := a.copyChecked(b)
						want, we := l.copyChecked(b)
						if got != want || !reflect.DeepEqual(ge, we) {
							t.Fatalf("seed %d op %d: copy %v/%v err %v/%v", seed, op, got, want, ge, we)
						}
						if ge != nil {
							failures++
						} else {
							refs = append(refs, [2]arenaRef{got})
							lrefs = append(lrefs, [2]arenaRef{want})
							data = append(data, b)
						}
					} else {
						i := r.IntN(len(refs))
						a.erase(&refs[i][0])
						l.erase(&lrefs[i][0])
						refs[i], lrefs[i], data[i] = refs[len(refs)-1], lrefs[len(lrefs)-1], data[len(data)-1]
						refs, lrefs, data = refs[:len(refs)-1], lrefs[:len(lrefs)-1], data[:len(data)-1]
					}
					if a.used != l.used || a.live != l.live || a.high != l.high || a.freeHigh != l.freeHigh || a.allocated != l.allocated || a.free != len(l.free) || !slices.Equal(arenaSpans(a), l.free) {
						t.Fatalf("seed %d op %d: arena state differs", seed, op)
					}
					if op%997 == 0 {
						checkArenaIndex(t, a)
						for i, ref := range refs {
							if !bytes.Equal(a.bytes(ref[0]), data[i]) || !bytes.Equal(l.bytes(lrefs[i][0]), data[i]) {
								t.Fatalf("seed %d op %d: live bytes moved", seed, op)
							}
						}
					}
				}
				checkArenaIndex(t, a)
				if a.freeHigh < x.wantHigh || x.maximum != 0 && (failures == 0 || locks && a.allocated != x.maximum) {
					t.Fatalf("seed %d: coverage freeHigh %d failures %d allocated %d", seed, a.freeHigh, failures, a.allocated)
				}
			}
		})
	}
}

func TestArenaCloseClearsFreeIndex(t *testing.T) {
	buffer, e := secmem.New(4096)
	if e != nil {
		t.Fatal(e)
	}
	a := &lockedArena{buffer: buffer, spans: make([]freeSpan, 0, 1024)}
	var refs []arenaRef
	for range 3000 {
		r, ok := a.copy([]byte{1})
		if !ok {
			t.Fatal("copy failed")
		}
		refs = append(refs, r)
	}
	for i := 0; i < len(refs); i += 2 {
		a.erase(&refs[i])
	}
	spans, widest := a.spans[:cap(a.spans)], a.widest
	if a.free != 1500 || len(widest) != 8192 {
		t.Fatalf("free %d leaves %d", a.free, len(widest)/2)
	}
	a.close()
	for _, s := range spans {
		if s != (freeSpan{}) {
			t.Fatal("close kept a free span")
		}
	}
	for _, v := range widest {
		if v != 0 {
			t.Fatal("close kept the fit index")
		}
	}
	if a.spans != nil || a.widest != nil || a.starts != nil || a.ends != nil || a.free != 0 {
		t.Fatal("close kept free-span ownership")
	}
}
