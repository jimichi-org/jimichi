package keymem

import (
	"bytes"
	"testing"

	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// a dump gives the same whatever pieces it is read in, a complete one takes
// exactly its bytes, and a refused one leaves no count of a key
func FuzzHeap(f *testing.F) {
	whole := validHeap()
	fields := heapStart()
	fields.object(4096, bytes.Repeat([]byte{0x44}, 32))
	fields.u(1, 8192)
	fields.blob(bytes.Repeat([]byte{0x11}, 33))
	fields.u(1, 0, 2, 8, 0, 2)
	fields.text("root")
	fields.u(8192, 16, 1, 2, 1)
	fields.text("function")
	fields.text("file")
	fields.u(42, 5, 6)
	fields.footer()
	f.Add([]byte(whole), uint8(0))
	f.Add([]byte(fields), uint8(6))
	f.Add([]byte(whole[:len(whole)-1]), uint8(31))
	f.Add(append(bytes.Clone(whole), 0), uint8(1))
	patterns := testPatterns(f)
	f.Fuzz(func(t *testing.T, raw []byte, piece uint8) {
		if len(raw) > 4096 {
			return
		}
		r, err := parseHeap(bytes.NewReader(raw), patterns, 4096)
		again, againErr := parseHeap(&smallHeapReader{bytes.NewReader(raw), 1 + int(piece)}, patterns, 4096)
		if err != againErr || err == nil && r != again {
			t.Fatalf("%+v and %v at once, %+v and %v in pieces of %d", r, err, again, againErr, 1+int(piece))
		}
		if r.StreamBytes > uint64(len(raw)) || r.ObjectBytes+r.UnscoredBlobBytes > uint64(len(raw)) && err == nil {
			t.Fatalf("%+v out of %d bytes", r, len(raw))
		}
		if err != nil {
			if r.Matches != [3]uint64{} {
				t.Fatalf("refused with %v and %v counted", err, r.Matches)
			}
			return
		}
		if !r.Complete || !r.PositiveOK || !r.NegativeOK || r.StreamBytes != uint64(len(raw)) {
			t.Fatalf("accepted with %+v out of %d bytes", r, len(raw))
		}
		if _, err := parseHeap(bytes.NewReader(raw[:len(raw)-1]), patterns, 4096); err != errCaptureIncomplete {
			t.Fatalf("a dump cut by one byte: %v", err)
		}
	})
}

// the matcher against a plain search of every object: the patterns overlap
// themselves and the objects are made of their beginnings
func FuzzHeapMatches(f *testing.F) {
	secrets := [5][]byte{
		bytes.Repeat([]byte{1}, 32),
		bytes.Repeat([]byte{1, 2}, 16),
		append(bytes.Repeat([]byte{1, 1, 2}, 10), 1, 1),
		append(bytes.Repeat([]byte{2}, 31), 1),
		bytes.Repeat([]byte{5}, 32),
	}
	var patterns [5]*secmem.Buffer
	for i, s := range secrets {
		patterns[i] = testPattern(f, s)
	}
	const split = 0xff
	f.Add([]byte{31 << 2, 31 << 2, split, 31<<2 | 1, 1<<2 | 1, 31<<2 | 1}, uint8(0))
	f.Add([]byte{31<<2 | 2, 31<<2 | 2, 15 << 2, split, 15 << 2}, uint8(12))
	f.Fuzz(func(t *testing.T, steps []byte, piece uint8) {
		if len(steps) > 64 {
			return
		}
		objects := [][]byte{bytes.Clone(secrets[3])}
		for _, b := range steps {
			if b == split {
				objects = append(objects, nil)
				continue
			}
			last := &objects[len(objects)-1]
			*last = append(*last, secrets[b&3][:1+b>>2&31]...)
		}
		dump, want := heapStart(), [3]uint64{}
		for i, o := range objects {
			dump.object(4096*uint64(i+1), o)
			for at := 0; at+32 <= len(o); at++ {
				for j := range want {
					if bytes.Equal(o[at:at+32], secrets[j]) {
						want[j]++
					}
				}
			}
		}
		dump.footer()
		r, err := parseHeap(&smallHeapReader{bytes.NewReader(dump), 1 + int(piece)}, patterns, 4096)
		if err != nil || r.Matches != want || r.ObjectRecords != uint64(len(objects)) {
			t.Fatalf("%v counted in %x, want %v: %v", r.Matches, objects, want, err)
		}
	})
}
