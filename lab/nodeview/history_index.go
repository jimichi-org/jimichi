package nodeview

import (
	"bytes"

	"github.com/jimichi-org/jimichi/wire"
)

type indexList struct {
	head  int
	items []int
}

func (l *indexList) live() []int {
	if l == nil {
		return nil
	}
	return l.items[l.head:]
}

func addIndex[K comparable](m *map[K]*indexList, key K, i int) {
	if *m == nil {
		*m = make(map[K]*indexList)
	}
	l := (*m)[key]
	if l == nil {
		l = &indexList{}
		(*m)[key] = l
	}
	l.items = append(l.items, i)
}

func (c *collector) indexSetupHop(g uint32, i int) {
	if c.setupByHop == nil {
		c.setupByHop = make(map[uint32]int)
	}
	if _, ok := c.setupByHop[g]; ok {
		c.fail(ReasonContract)
		return
	}
	c.setupByHop[g] = i
}

func (c *collector) setupForHop(g uint32) *setupView {
	c.visits[visitSetupHop]++
	if i, ok := c.setupByHop[g]; ok {
		return &c.view.setups[i]
	}
	return nil
}

func (c *collector) indexCell(i int) {
	v := &c.view.cells[i]
	if v.dir != 0 {
		return
	}
	addIndex(&c.pairIndex, v.hop, i)
	if !v.cover {
		addIndex(&c.deliverIndex, v.circuit, i)
	}
}

// an erased cell is never reassigned, so no user of the key can match it again
func (c *collector) liveTransports(key transportKey) []int {
	list := c.transportIndex[key]
	c.visits[visitCircuitHistory] += uint64(len(list))
	kept := list[:0]
	for _, ti := range list {
		if c.transports[ti].cell.size != 0 {
			kept = append(kept, ti)
		}
	}
	if len(kept) != len(list) {
		clear(list[len(kept):])
		c.transportIndex[key] = kept
	}
	c.visits[visitCircuitHistory] += uint64(len(kept))
	return kept
}

func (c *collector) outboundSetupTransport(s *setupView) (int, bool) {
	match := -1
	list := c.transportIndex[transportKey{s.nextCircuit, 1, byte(wire.KindControl)}]
	c.visits[visitSetupOut] += uint64(len(list))
	for _, ti := range list {
		t := &c.transports[ti]
		if !t.matched || t.direction != 1 || t.header.Kind != wire.KindControl || t.header.Circuit != s.nextCircuit || t.header.Counter != uint64(s.index)+1 || !c.connectionPort(t.connection, s.nextPort) {
			continue
		}
		b := c.arena.bytes(t.cell)
		inner := c.arena.bytes(s.inner)
		if len(b) >= 18+len(inner) && bytes.Equal(inner, b[18:18+len(inner)]) {
			if match != -1 {
				return match, true
			}
			match = ti
		}
	}
	return match, false
}

func (c *collector) exitRequest(g uint32, cover bool, payload []byte) (int, bool) {
	l := c.pairIndex[g]
	candidates := l.live()
	match, scanned := -1, len(candidates)
	for k, i := range candidates {
		f := &c.view.cells[i]
		if f.hop != g || f.dir != 0 || f.paired {
			continue
		}
		if f.cover && !cover || !f.cover && !f.delivered {
			continue
		}
		if !f.cover && (f.nilReply != cover || !cover && !bytes.Equal(payload, c.arena.bytes(f.reply))) {
			continue
		}
		if match != -1 {
			return match, true
		}
		match, scanned = i, k+1
		break
	}
	c.visits[visitPair] += uint64(scanned)
	if l != nil {
		for l.head < len(l.items) && c.view.cells[l.items[l.head]].paired {
			l.head++
			c.visits[visitPair]++
		}
	}
	return match, false
}

func (c *collector) deliveredRequest(circuit uint64, payload []byte, call int64) (int, uint32, bool) {
	var hop uint32
	cellIndex := -1
	l := c.deliverIndex[circuit]
	candidates := l.live()
	c.visits[visitDeliver] += uint64(len(candidates))
	for _, i := range candidates {
		v := &c.view.cells[i]
		if v.dir == 0 && v.circuit == circuit && v.stages&stageLocal != 0 && !v.cover && !v.delivered && v.localTime <= call {
			actual, cover, ok := framedPayload(c.arena.bytes(v.inner))
			if ok && !cover && bytes.Equal(actual, payload) {
				if cellIndex >= 0 {
					return cellIndex, hop, true
				}
				cellIndex = i
				hop = v.hop
			}
		}
	}
	if l != nil {
		for l.head < len(l.items) && c.view.cells[l.items[l.head]].delivered {
			l.head++
			c.visits[visitDeliver]++
		}
	}
	return cellIndex, hop, false
}
