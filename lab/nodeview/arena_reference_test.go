package nodeview

import "github.com/jimichi-org/jimichi/crypto/secmem"

// the linear first-fit arena of 5f3775c, kept for the differential tests

type linearArena struct {
	lockedArena
	free []freeSpan
}

func (a *linearArena) copyChecked(b []byte) (arenaRef, error) {
	if len(b) == 0 {
		return arenaRef{}, nil
	}
	if a.buffer == nil {
		return arenaRef{}, attachBound(fail(ReasonLimit), boundDetail{origin: boundArenaUnavailable, unit: boundBytes, need: uint64(len(b))})
	}
	for i, s := range a.free {
		if s.size >= len(b) {
			r := arenaRef{s.offset, len(b)}
			a.free[i].offset += len(b)
			a.free[i].size -= len(b)
			if a.free[i].size == 0 {
				a.free = append(a.free[:i], a.free[i+1:]...)
			}
			copy(a.bytes(r), b)
			a.live += len(b)
			a.high = max(a.high, a.used)
			return r, nil
		}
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
			a.free = append(a.free, freeSpan{a.used, offset - a.used})
			a.freeHigh = max(a.freeHigh, len(a.free))
		}
	}
	r := arenaRef{offset, len(b)}
	a.used = offset + len(b)
	a.live += len(b)
	a.high = max(a.high, a.used)
	copy(a.bytes(r), b)
	return r, nil
}

func (a *linearArena) erase(r *arenaRef) {
	if r.size == 0 {
		return
	}
	secmem.Zero(a.bytes(*r))
	a.live -= r.size
	span := freeSpan{r.offset, r.size}
	for i := 0; i < len(a.free); {
		other := a.free[i]
		if a.maximum != 0 && other.offset/a.chunk != span.offset/a.chunk {
			i++
			continue
		}
		if other.offset+other.size == span.offset {
			span.offset = other.offset
			span.size += other.size
		} else if span.offset+span.size == other.offset {
			span.size += other.size
		} else {
			i++
			continue
		}
		a.free = append(a.free[:i], a.free[i+1:]...)
		i = 0
	}
	a.free = append(a.free, span)
	a.freeHigh = max(a.freeHigh, len(a.free))
	*r = arenaRef{}
}
