//go:build linux && !race && !asan && !msan

package memscan

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const Available = true

const window = 1 << 20

// Count returns how many pieces of the secret the writable memory of the
// process holds, live, freed and dead stack alike. The window it reads through
// is a mapping of its own and is left out
func (s *Secret) Count() (int, error) {
	found, _, err := s.Scan()
	return found, err
}

// Scan is Count that also returns how many pages it stepped over as guard
// regions, which hold no data
func (s *Secret) Scan() (found, guards int, err error) {
	buf, err := unix.Mmap(-1, 0, window+piece, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON|unix.MAP_POPULATE)
	if err != nil {
		return 0, 0, fmt.Errorf("memscan: map the window: %w", err)
	}
	defer unix.Munmap(buf)
	var first [1 << 16][]needle
	for _, n := range s.needles() {
		k := uint16(n.masked ^ n.mask)
		first[k] = append(first[k], n)
	}
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		return 0, 0, err
	}
	defer mem.Close()
	pagemap, err := os.Open("/proc/self/pagemap")
	if err != nil {
		return 0, 0, err
	}
	defer pagemap.Close()
	regions, err := writable(buf)
	if err != nil {
		return 0, 0, err
	}
	read := 0
	for _, r := range regions {
		for at := r.from; at < r.to; {
			want := int(min(r.to-at, window+piece-1))
			n, err := mem.ReadAt(buf[:want], int64(at))
			read += n
			for i := 0; i+piece <= n; i++ {
				c := first[binary.LittleEndian.Uint16(buf[i:])]
				if c == nil {
					continue
				}
				for _, p := range c {
					if binary.LittleEndian.Uint64(buf[i:])^p.mask == p.masked {
						found++
					}
				}
			}
			if n == want {
				at += window
				continue
			}
			var guard bool
			if at, guard, err = pastHole(at+uint64(n), buf, pagemap, err); err != nil {
				return 0, 0, err
			}
			if guard {
				guards++
			}
		}
	}
	if read == 0 {
		return 0, 0, errors.New("memscan: read no memory")
	}
	return found, guards, nil
}

var pageSize = uint64(os.Getpagesize())

// bit 58 of an entry of /proc/pid/pagemap, Documentation/admin-guide/mm/pagemap.rst
const guardRegion = 1 << 58

// where to go on after a read that stopped at an address: memory unmapped since
// the list was made holds nothing, and neither does a page the kernel marks as
// a guard region: MADV_GUARD_INSTALL discards what the page held, and newer
// glibc puts one under the stack of every thread it starts. The scan steps
// over that one page; any other address still listed was not searched
func pastHole(at uint64, own []byte, pagemap *os.File, cause error) (next uint64, guard bool, err error) {
	regions, err := writable(own)
	if err != nil {
		return 0, false, err
	}
	next = math.MaxUint64
	for _, r := range regions {
		if r.to > at {
			next = min(next, max(r.from, at))
		}
	}
	if next != at {
		return next, false, nil
	}
	var e [8]byte
	if _, err := pagemap.ReadAt(e[:], int64(at/pageSize*8)); err != nil {
		return 0, false, fmt.Errorf("memscan: mapped memory at %#x cannot be read: %w, and its pagemap entry neither: %w", at, cause, err)
	}
	entry := binary.LittleEndian.Uint64(e[:])
	if entry&guardRegion == 0 {
		return 0, false, fmt.Errorf("memscan: mapped memory at %#x cannot be read: %w (pagemap flags %#x)", at, cause, entry>>55)
	}
	return at + pageSize, true, nil
}

type region struct{ from, to uint64 }

func writable(own []byte) ([]region, error) {
	f, err := os.Open("/proc/self/maps")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	skip := addrOf(own)
	var out []region
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		var r region
		var perm string
		if _, err := fmt.Sscanf(lines.Text(), "%x-%x %s", &r.from, &r.to, &perm); err != nil {
			return nil, fmt.Errorf("memscan: %q: %w", lines.Text(), err)
		}
		if !strings.HasPrefix(perm, "rw") {
			continue
		}
		// the kernel merges neighbouring mappings, so the window can be a part of
		// a region
		end := skip + uint64(len(own))
		if skip >= r.from && skip < r.to {
			out = append(out, region{r.from, skip}, region{min(end, r.to), r.to})
			continue
		}
		out = append(out, r)
	}
	return out, lines.Err()
}

func addrOf(b []byte) uint64 { return uint64(uintptr(unsafe.Pointer(unsafe.SliceData(b)))) }
