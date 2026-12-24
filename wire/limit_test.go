package wire

import (
	"errors"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

// one hop key serves both directions, so each gets half of what the suite
// allows and never more than its numbers: 2^28 / 2 = 2^27 on gost, and on
// c25519, where (2^64 - 1) / 2 is above it, 2^60
func TestCellsUnderOneHopKey(t *testing.T) {
	for onGOST, want := range map[bool]uint64{true: 1 << 27, false: 1 << 60} {
		c := fuzzChainOn(onGOST)
		circuit, hop := c.circuit(), c.hop(0)
		defer circuit.Close()
		defer hop.Close()
		if circuit.usage.limit != want || hop.usage.limit != want {
			t.Errorf("gost %v: %d cells each way at the client and %d at a node, want %d", onGOST, circuit.usage.limit, hop.usage.limit, want)
		}
	}
}

// with two cells left, the client and every node take exactly two each way,
// cover or not, and refuse the third with ErrLimit; the other direction goes on
func TestHopKeyStopsAtItsLimitEachWay(t *testing.T) {
	for _, onGOST := range []bool{false, true} {
		for _, spent := range []Direction{Forward, Backward} {
			c := fuzzChainOn(onGOST)
			circuit := c.circuit()
			defer circuit.Close()
			hops := make([]*Hop, fuzzHops)
			usages := []*usage{&circuit.usage}
			for i := range hops {
				hops[i] = c.hop(i)
				defer hops[i].Close()
				usages = append(usages, &hops[i].usage)
			}
			forward := func(n uint64, cover bool) []error {
				cell, err := circuit.seal(n, nil, cover)
				if err != nil {
					// the nodes meet a cell all the same
					circuit.usage.used[Forward]--
					cell, _ = circuit.seal(n, nil, cover)
				}
				errs := []error{err}
				for i, in := range c.forward(cell) {
					if i == fuzzHops-1 {
						_, _, err = hops[i].OpenLast(in)
					} else {
						_, err = hops[i].Peel(in)
					}
					errs = append(errs, err)
				}
				return errs
			}
			backward := func(n uint64, cover bool) []error {
				errs := make([]error, fuzzHops+1)
				last := fuzzHops - 1
				seal := func(h *Hop, in *Cell, i int) (*Cell, error) {
					if i == last {
						return h.sealReply(c.hops[i].Link, n, nil, cover)
					}
					return h.Wrap(in, c.hops[i].Link)
				}
				var cell *Cell
				for i := last; i >= 0; i-- {
					in := cell
					if cell, errs[i+1] = seal(hops[i], in, i); errs[i+1] != nil {
						fresh := c.hop(i)
						cell, _ = seal(fresh, in, i)
						fresh.Close()
					}
				}
				_, _, errs[0] = circuit.OpenExit(cell, Backward)
				return errs
			}
			for _, u := range usages {
				u.used[spent] = u.limit - 2
			}
			for n := range uint64(4) {
				for dir, errs := range [][]error{Forward: forward(n, n%2 == 1), Backward: backward(n, n%2 == 1)} {
					want := Direction(dir) == spent && n >= 2
					for at, err := range errs {
						if errors.Is(err, ErrLimit) != want || errors.Is(err, jcrypto.ErrLimit) != want || (err != nil) != want {
							t.Fatalf("gost %v, limit on direction %d: cell %d in direction %d at %d gave %v", onGOST, spent, n, dir, at, err)
						}
					}
				}
			}
		}
	}
}

// a layer that does not open is an attempt under the key and counts; a payload
// too long is refused before the key is used and does not
func TestWhatCountsTowardsTheLimit(t *testing.T) {
	for _, onGOST := range []bool{false, true} {
		c := fuzzChainOn(onGOST)
		circuit, hop := c.circuit(), c.hop(0)
		defer circuit.Close()
		defer hop.Close()
		cell, err := circuit.Seal(0, nil)
		if err != nil {
			t.Fatal(err)
		}
		cell.Body()[0] ^= 1
		if _, err := hop.Peel(cell); err == nil || hop.usage.used != [2]uint64{1, 0} {
			t.Fatalf("a layer that did not open: %v, counted as %v", err, hop.usage.used)
		}
		if _, err := circuit.Seal(1, make([]byte, BodySize)); !errors.Is(err, ErrPayloadSize) || circuit.usage.used != [2]uint64{1, 0} {
			t.Fatalf("a payload too long: %v, counted as %v", err, circuit.usage.used)
		}
		if _, err := hop.SealReply(1, 0, make([]byte, BodySize)); !errors.Is(err, ErrPayloadSize) || hop.usage.used != [2]uint64{1, 0} {
			t.Fatalf("a reply too long: %v, counted as %v", err, hop.usage.used)
		}
		if _, err := circuit.Seal(cellLimit, nil); !errors.Is(err, ErrLimit) {
			t.Fatalf("a number past the last: %v, want %v", err, ErrLimit)
		}
		if _, err := hop.SealReply(1, cellLimit, nil); !errors.Is(err, ErrLimit) {
			t.Fatalf("a reply number past the last: %v, want %v", err, ErrLimit)
		}
	}
}
