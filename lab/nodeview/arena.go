package nodeview

import "github.com/jimichi-org/jimichi/crypto/secmem"

type arenaRef struct{ offset, size int }
type freeSpan struct{ offset, size int }

type lockedArena struct {
	buffer           *secmem.Buffer
	used, live, high int
	// creation order decides first fit; a removed span stays as a zero slot until compaction
	spans          []freeSpan
	free, freeHigh int
	widest         []int
	starts, ends   map[int]int
	chunks         [8]*secmem.Buffer
	maximum, chunk int
	allocated      int
	budget         *memoryBudget
}

func newArena(size int) (*lockedArena, error) {
	b, err := secmem.New(size)
	if err != nil {
		return nil, fail(ReasonUnsupported)
	}
	if !b.Locked() {
		b.Release()
		return nil, fail(ReasonUnsupported)
	}
	return &lockedArena{buffer: b, spans: make([]freeSpan, 0, 1024)}, nil
}

func newBudgetedArena(maximum, chunk int, budget *memoryBudget) (*lockedArena, error) {
	if maximum <= 0 || chunk <= 0 || chunk > maximum || (maximum-1)/chunk >= 8 || budget == nil {
		return nil, ErrInvalid
	}
	a := &lockedArena{maximum: maximum, chunk: chunk, budget: budget, spans: make([]freeSpan, 0, 1024)}
	if err := a.grow(); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *lockedArena) grow() error {
	if a.maximum == 0 || a.allocated >= a.maximum {
		return attachBound(fail(ReasonLimit), boundDetail{boundArenaGrowth, boundBytes, uint64(a.allocated), uint64(a.chunk), uint64(a.maximum), uint64(a.allocated)})
	}
	size := min(a.chunk, a.maximum-a.allocated)
	if err := a.budget.reserve(uint64(size)); err != nil {
		return err
	}
	if err := a.budget.checkAllocation(uint64(size)); err != nil {
		a.budget.release(uint64(size))
		return err
	}
	b, err := secmem.New(size)
	if err != nil || !b.Locked() {
		if b != nil {
			b.Release()
		}
		a.budget.release(uint64(size))
		return attachBound(fail(ReasonUnsupported), boundDetail{boundArenaGrowth, boundBytes, uint64(a.allocated), uint64(size), uint64(a.maximum), uint64(a.allocated)})
	}
	a.chunks[a.allocated/a.chunk] = b
	a.allocated += size
	if a.buffer == nil {
		a.buffer = b
	}
	return nil
}

func (a *lockedArena) copy(b []byte) (arenaRef, bool) {
	r, e := a.copyChecked(b)
	return r, e == nil
}

func (a *lockedArena) copyChecked(b []byte) (arenaRef, error) {
	if len(b) == 0 {
		return arenaRef{}, nil
	}
	if a.buffer == nil {
		return arenaRef{}, attachBound(fail(ReasonLimit), boundDetail{origin: boundArenaUnavailable, unit: boundBytes, need: uint64(len(b))})
	}
	if i := a.firstFit(len(b)); i >= 0 {
		r := arenaRef{a.spans[i].offset, len(b)}
		a.takeSpan(i, len(b))
		copy(a.bytes(r), b)
		a.live += len(b)
		a.high = max(a.high, a.used)
		return r, nil
	}
	offset := a.used
	if a.maximum == 0 {
		if len(b) > a.buffer.Len()-offset {
			return arenaRef{}, attachBound(fail(ReasonLimit), boundDetail{boundArenaSpace, boundBytes, uint64(a.used), uint64(len(b)), uint64(a.buffer.Len()), uint64(a.high)})
		}
	} else {
		if len(b) > a.chunk {
			return arenaRef{}, attachBound(fail(ReasonLimit), boundDetail{origin: boundArenaRecord, unit: boundBytes, need: uint64(len(b)), limit: uint64(a.chunk)})
		}
		if offset > a.maximum-len(b) {
			return arenaRef{}, attachBound(fail(ReasonLimit), boundDetail{boundArenaSpace, boundBytes, uint64(a.used), uint64(len(b)), uint64(a.maximum), uint64(a.high)})
		}
		remaining := a.chunk - offset%a.chunk
		if len(b) > remaining {
			offset += remaining
		}
		if offset > a.maximum-len(b) {
			return arenaRef{}, attachBound(fail(ReasonLimit), boundDetail{boundArenaSpace, boundBytes, uint64(a.used), uint64(offset - a.used + len(b)), uint64(a.maximum), uint64(a.high)})
		}
		if offset+len(b) > a.allocated {
			if err := a.grow(); err != nil {
				return arenaRef{}, attachBound(err, boundDetail{boundArenaGrowth, boundBytes, uint64(a.allocated), uint64(min(a.chunk, a.maximum-a.allocated)), uint64(a.maximum), uint64(a.allocated)})
			}
		}
		if offset > a.used {
			a.pushSpan(freeSpan{a.used, offset - a.used})
		}
	}
	r := arenaRef{offset, len(b)}
	a.used = offset + len(b)
	a.live += len(b)
	a.high = max(a.high, a.used)
	copy(a.bytes(r), b)
	return r, nil
}

func (a *lockedArena) valid(r arenaRef) bool {
	if a == nil || a.buffer == nil || r.offset < 0 || r.size <= 0 || r.offset > a.used || r.size > a.used-r.offset {
		return false
	}
	if a.maximum == 0 {
		return a.used <= a.buffer.Len()
	}
	i, offset := r.offset/a.chunk, r.offset%a.chunk
	if i >= len(a.chunks) || a.chunks[i] == nil || a.used > a.maximum {
		return false
	}
	return offset <= a.chunks[i].Len() && r.size <= a.chunks[i].Len()-offset
}

func (a *lockedArena) bytes(r arenaRef) []byte {
	if r.size == 0 {
		return nil
	}
	if !a.valid(r) {
		panic(ErrInvalid)
	}
	if a.maximum == 0 {
		return a.buffer.Bytes()[r.offset : r.offset+r.size]
	}
	offset := r.offset % a.chunk
	return a.chunks[r.offset/a.chunk].Bytes()[offset : offset+r.size]
}

func (a *lockedArena) erase(r *arenaRef) {
	if r.size == 0 {
		return
	}
	secmem.Zero(a.bytes(*r))
	a.live -= r.size
	span := freeSpan{r.offset, r.size}
	for {
		if i, ok := a.ends[span.offset]; ok && a.sameChunk(a.spans[i].offset, span.offset) {
			span = freeSpan{a.spans[i].offset, a.spans[i].size + span.size}
			a.dropSpan(i)
		} else if i, ok := a.starts[span.offset+span.size]; ok && a.sameChunk(a.spans[i].offset, span.offset) {
			span.size += a.spans[i].size
			a.dropSpan(i)
		} else {
			break
		}
	}
	a.pushSpan(span)
	*r = arenaRef{}
}

func (a *lockedArena) sameChunk(x, y int) bool { return a.maximum == 0 || x/a.chunk == y/a.chunk }

func (a *lockedArena) firstFit(n int) int {
	if a.free == 0 || a.widest[1] < n {
		return -1
	}
	leaves := len(a.widest) / 2
	i := 1
	for i < leaves {
		i *= 2
		if a.widest[i] < n {
			i++
		}
	}
	return i - leaves
}

func (a *lockedArena) setSpan(i int, s freeSpan) {
	a.spans[i] = s
	n := len(a.widest)/2 + i
	a.widest[n] = s.size
	for n > 1 {
		n /= 2
		a.widest[n] = max(a.widest[2*n], a.widest[2*n+1])
	}
}

func (a *lockedArena) pushSpan(s freeSpan) {
	if len(a.spans) == len(a.widest)/2 {
		a.compactSpans()
	}
	i := len(a.spans)
	a.spans = a.spans[:i+1]
	a.setSpan(i, s)
	a.starts[s.offset] = i
	a.ends[s.offset+s.size] = i
	a.free++
	a.freeHigh = max(a.freeHigh, a.free)
}

func (a *lockedArena) dropSpan(i int) {
	s := a.spans[i]
	delete(a.starts, s.offset)
	delete(a.ends, s.offset+s.size)
	a.setSpan(i, freeSpan{})
	a.free--
}

func (a *lockedArena) takeSpan(i, n int) {
	s := a.spans[i]
	if s.size == n {
		a.dropSpan(i)
		return
	}
	delete(a.starts, s.offset)
	a.starts[s.offset+n] = i
	a.setSpan(i, freeSpan{s.offset + n, s.size - n})
}

// at least half of the slots are free after compaction, so pushes stay amortized constant
func (a *lockedArena) compactSpans() {
	leaves := max(1024, len(a.widest)/2)
	for leaves < 2*a.free+1 {
		leaves *= 2
	}
	spans := a.spans[:0]
	if cap(a.spans) < leaves {
		spans = make([]freeSpan, 0, leaves)
	}
	for _, s := range a.spans {
		if s.size != 0 {
			spans = append(spans, s)
		}
	}
	if cap(a.spans) < leaves {
		clear(a.spans[:cap(a.spans)])
	} else {
		clear(a.spans[len(spans):])
	}
	a.spans = spans
	if len(a.widest) != 2*leaves {
		clear(a.widest)
		a.widest = make([]int, 2*leaves)
	} else {
		clear(a.widest)
	}
	if a.starts == nil {
		a.starts, a.ends = make(map[int]int), make(map[int]int)
	}
	clear(a.starts)
	clear(a.ends)
	for i, s := range spans {
		a.widest[leaves+i] = s.size
		a.starts[s.offset] = i
		a.ends[s.offset+s.size] = i
	}
	for n := leaves - 1; n >= 1; n-- {
		a.widest[n] = max(a.widest[2*n], a.widest[2*n+1])
	}
}

func (a *lockedArena) close() {
	if a.maximum == 0 {
		if a.buffer != nil {
			a.buffer.Release()
		}
	} else {
		for i, b := range a.chunks {
			if b != nil {
				b.Release()
				a.chunks[i] = nil
			}
		}
		a.budget.release(uint64(a.allocated))
		a.allocated = 0
	}
	a.buffer = nil
	clear(a.spans[:cap(a.spans)])
	clear(a.widest)
	clear(a.starts)
	clear(a.ends)
	a.spans, a.widest, a.starts, a.ends, a.free = nil, nil, nil, nil, 0
}
