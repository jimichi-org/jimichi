package conversation

import (
	"cmp"
	"slices"

	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
)

// a message from Send until the mailbox stores its record; body is a slot of
// the locked memory below and nil once given up
type item struct {
	seq  uint64
	body []byte
}

// the bodies of one conversation in one buffer: a buffer each would lock a page
// each. All of it is taken at the start, so a full outbox cannot use up the
// locked memory a handshake needs
type outbox struct {
	mem  *secmem.Buffer
	free [][]byte
	// the messages with no record on its way, by the order of Send
	queue []*item
	seq   uint64
}

func newOutbox(size int) (outbox, error) {
	mem, err := secmem.New(size * e2e.MaxBody)
	if err != nil {
		return outbox{}, err
	}
	o := outbox{mem: mem, free: make([][]byte, 0, size)}
	for slot := range slices.Chunk(mem.Bytes(), e2e.MaxBody) {
		o.free = append(o.free, slot)
	}
	return o, nil
}

func (o *outbox) add(body []byte) bool {
	if len(o.free) == 0 {
		return false
	}
	slot := o.free[len(o.free)-1]
	o.free = o.free[:len(o.free)-1]
	o.seq++
	o.queue = append(o.queue, &item{seq: o.seq, body: slot[:copy(slot, body)]})
	return true
}

func (o *outbox) take() *item {
	if len(o.queue) == 0 {
		return nil
	}
	it := o.queue[0]
	o.queue[0] = nil
	o.queue = o.queue[1:]
	return it
}

// a body whose record did not reach the mailbox goes back to its place by the
// order of Send
func (o *outbox) giveBack(it *item) {
	i, _ := slices.BinarySearchFunc(o.queue, it.seq, func(x *item, seq uint64) int { return cmp.Compare(x.seq, seq) })
	o.queue = slices.Insert(o.queue, i, it)
}

func (o *outbox) forget(it *item) {
	if it.body == nil {
		return
	}
	slot := it.body[:e2e.MaxBody]
	it.body = nil
	secmem.Zero(slot)
	o.free = append(o.free, slot)
}

func (o *outbox) release() {
	o.queue, o.free = nil, nil
	o.mem.Release()
}
