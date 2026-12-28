package e2e

import (
	"encoding/binary"
	"math/bits"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
)

// the GGM tree of record keys: leaf n gives the key of record n, node
// (level, first) covers the numbers first to first+2^level-1, and the root is a
// key of Split. A direction holds one buffer of slots, slot l a node of level l
// if bit l of 2^32-from is set, so the held nodes cover from and up and nothing
// below. Slot 32 holds the root before the first descent and the prepared leaf of
// the next record after it
const (
	treeDepth    = 32
	exchangeTree = "e2e/tree"
	purposeLeft  = "e2e/tree/left"
	purposeRight = "e2e/tree/right"
)

// a variable so an internal test can count the buffers and refuse one
var newBuffer = secmem.New

func slot(b *secmem.Buffer, level, size int) []byte { return b.Bytes()[level*size : (level+1)*size] }

func newSlots(root *secmem.Buffer) (*secmem.Buffer, error) {
	size := root.Len()
	b, err := newBuffer((treeDepth + 1) * size)
	if err != nil {
		return nil, err
	}
	copy(slot(b, treeDepth, size), root.Bytes())
	return b, nil
}

// takes over the root of a tree and leaves of it only what covers n and up, so a
// tree that joins a session between two records gives no key of a number spent
// before it
func (s *Session) newChain(dir byte, sid []byte, root *secmem.Buffer, n uint64) (chain, error) {
	slots, err := newSlots(root)
	root.Release()
	if err != nil {
		return chain{}, err
	}
	c := chain{dir: dir, sid: sid, slots: slots, n: n}
	if n == 0 {
		return c, nil
	}
	leaf, next, err := s.descend(&c, n-1)
	slots.Release()
	if err != nil {
		return chain{}, err
	}
	leaf.Release()
	c.slots, c.from = next, n
	return c, nil
}

// the held node over m, for from <= m < 1<<32
func cover(from, m uint64) (level int, first uint64) {
	first = from
	for free := uint64(1)<<treeDepth - from; ; free &= free - 1 {
		level = bits.TrailingZeros64(free)
		if m < first+1<<level {
			return level, first
		}
		first += 1 << level
	}
}

// leaf m and the slots for m+1; the chain stays as it was. The right nodes beside
// the path go to the new slots, the skipped left ones are never derived, and a
// node of the path is released once its children are
func (s *Session) descend(c *chain, m uint64) (leaf, next *secmem.Buffer, err error) {
	size, held := s.p.KeySize(), c.slots
	level, first := cover(c.from, m)
	if next, err = newBuffer(held.Len()); err != nil {
		return nil, nil, err
	}
	node, err := newBuffer(size)
	if err != nil {
		next.Release()
		return nil, nil, err
	}
	fail := func(err error) (*secmem.Buffer, *secmem.Buffer, error) {
		node.Release()
		next.Release()
		return nil, nil, err
	}
	copy(next.Bytes()[(level+1)*size:], held.Bytes()[(level+1)*size:])
	copy(node.Bytes(), slot(held, level, size))
	for ; level > 0; level-- {
		ctx, err := s.nodeContext(c.sid, c.dir, level, first)
		if err != nil {
			return fail(err)
		}
		path, err := s.p.DeriveKey(node, purposeRight, ctx, size)
		if err != nil {
			return fail(err)
		}
		if half := uint64(1) << (level - 1); m >= first+half {
			first += half
		} else {
			copy(slot(next, level-1, size), path.Bytes())
			path.Release()
			if path, err = s.p.DeriveKey(node, purposeLeft, ctx, size); err != nil {
				return fail(err)
			}
		}
		node.Release()
		node = path
	}
	return node, next, nil
}

func (s *Session) nodeContext(sid []byte, dir byte, level int, first uint64) (jcrypto.Context, error) {
	return jcrypto.NewContext(s.p, exchangeTree, sid, []byte{dir}, []byte{byte(level)}, u32be(first))
}

func (s *Session) recordKey(leaf *secmem.Buffer, sid []byte, dir byte, n uint64) (*secmem.Buffer, error) {
	ctx, err := jcrypto.NewContext(s.p, exchangeStep, sid, []byte{dir}, u32be(n))
	if err != nil {
		return nil, err
	}
	return s.p.DeriveKey(leaf, purposeStepKey, ctx, s.p.KeySize())
}

func u32be(n uint64) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }

// Prepare derives the leaf of the next record to seal, the work that depends
// on its number, so that sealing takes the same calls for every number
func (s *Session) Prepare() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.canSeal(false) != nil {
		return
	}
	// on a failure the seal does the descent itself and reports the error
	secmem.Secret(func() { _ = s.prepare() })
}

func (s *Session) prepare() error {
	c := &s.send
	if c.ready {
		return nil
	}
	leaf, next, err := s.descend(c, c.n)
	if err != nil {
		return err
	}
	copy(slot(next, treeDepth, s.p.KeySize()), leaf.Bytes())
	leaf.Release()
	c.slots.Release()
	c.slots, c.from, c.ready = next, c.n+1, true
	return nil
}

func (s *Session) sealKey(dir byte, n uint64) (*secmem.Buffer, error) {
	if err := s.prepare(); err != nil {
		return nil, err
	}
	size := s.p.KeySize()
	leaf, err := newBuffer(size)
	if err != nil {
		return nil, err
	}
	defer leaf.Release()
	copy(leaf.Bytes(), slot(s.send.slots, treeDepth, size))
	return s.recordKey(leaf, s.send.sid, dir, n)
}

// the key of record n of the peer under the tree of c and the slots for n+1
func (s *Session) openKey(c *chain, n uint64) (mk, next *secmem.Buffer, err error) {
	leaf, next, err := s.descend(c, n)
	if err != nil {
		return nil, nil, err
	}
	defer leaf.Release()
	if mk, err = s.recordKey(leaf, c.sid, c.dir, n); err != nil {
		next.Release()
		return nil, nil, err
	}
	return mk, next, nil
}
