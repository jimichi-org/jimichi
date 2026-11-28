package nodeview

import (
	"bytes"

	"github.com/jimichi-org/jimichi/wire"
)

// linear references copied from ac3fe31 for the differential tests; only the loop results are
// returned where the original fell through to its caller

func (c *collector) associateLinear() {
	for _, ti := range c.pendingTransports {
		t := &c.transports[ti]
		if t.matched {
			continue
		}
		match := -1
		for _, fi := range c.pendingFrames {
			f := &c.view.frames[fi]
			if f.matched || f.direction != t.direction {
				continue
			}
			if bytes.Equal(c.arena.bytes(f.data), c.arena.bytes(t.frame)) {
				if match != -1 {
					c.fail(ReasonContract)
					return
				}
				match = fi
			}
		}
		if match < 0 {
			continue
		}
		f := &c.view.frames[match]
		binding := uint64(t.aead)<<1 | uint64(t.direction)
		if conn, ok := c.bindings[binding]; ok && conn != f.connection {
			c.fail(ReasonContract)
			return
		}
		c.bindings[binding] = f.connection
		t.connection = f.connection
		t.matched = true
		t.frameIndex = match
		f.matched = true
		for i := range c.view.connections {
			if c.view.connections[i].generation == f.connection {
				c.view.connections[i].authenticated = true
			}
		}
		c.arena.erase(&t.frame)
		c.arena.erase(&f.data)
		if t.header.Kind == wire.KindPadding {
			c.arena.erase(&t.cell)
		}
	}
	for si := range c.view.setups {
		s := &c.view.setups[si]
		if s.connection != 0 {
			continue
		}
		match := -1
		for _, ti := range c.transportIndex[transportKey{s.circuit, 0, byte(wire.KindControl)}] {
			t := &c.transports[ti]
			if !t.matched || t.header.Counter != uint64(s.index) {
				continue
			}
			b := c.arena.bytes(t.cell)
			prefix := c.publicKeySize
			if len(b) >= 18+prefix+s.input.size && bytes.Equal(b[18+prefix:18+prefix+s.input.size], c.arena.bytes(s.input)) {
				if match != -1 {
					c.fail(ReasonContract)
					return
				}
				match = ti
			}
		}
		if match >= 0 {
			s.connection = c.transports[match].connection
			c.arena.erase(&s.input)
			c.arena.erase(&c.transports[match].cell)
		}
	}
	for si := range c.view.setups {
		s := &c.view.setups[si]
		if s.connection == 0 || s.nextPort == 0 || s.outConnection != 0 {
			continue
		}
		match := -1
		for ti := range c.transports {
			t := &c.transports[ti]
			if !t.matched || t.direction != 1 || t.header.Kind != wire.KindControl || t.header.Circuit != s.nextCircuit || t.header.Counter != uint64(s.index)+1 || !c.connectionPort(t.connection, s.nextPort) {
				continue
			}
			b := c.arena.bytes(t.cell)
			inner := c.arena.bytes(s.inner)
			if len(b) >= 18+len(inner) && bytes.Equal(inner, b[18:18+len(inner)]) {
				if match != -1 {
					c.fail(ReasonContract)
					return
				}
				match = ti
			}
		}
		if match >= 0 {
			s.outConnection = c.transports[match].connection
			c.arena.erase(&s.inner)
		}
	}
	for _, vi := range c.pendingCells {
		v := &c.view.cells[vi]
		var s *setupView
		for si := range c.view.setups {
			if c.view.setups[si].hop == v.hop {
				s = &c.view.setups[si]
				break
			}
		}
		if s == nil || s.connection == 0 {
			continue
		}
		if v.stages&stageInput == 0 {
			match := -1
			inCircuit := v.circuit
			if v.dir == 1 {
				inCircuit = s.nextCircuit
			}
			for _, ti := range c.transportIndex[transportKey{inCircuit, 0, byte(wire.KindData)}] {
				t := &c.transports[ti]
				if !t.matched {
					continue
				}
				b := c.arena.bytes(t.cell)
				if len(b) < 18 {
					continue
				}
				if v.dir == 0 {
					if t.connection != s.connection || t.header.Circuit != v.circuit || t.header.Counter != v.counter {
						continue
					}
				} else {
					if s.nextPort == 0 {
						continue
					}
					if t.header.Circuit != s.nextCircuit || !c.connectionPort(t.connection, s.nextPort) {
						continue
					}
				}
				input := c.arena.bytes(v.input)
				if len(input) <= len(b)-18 && bytes.Equal(input, b[18:18+len(input)]) {
					if match != -1 {
						c.fail(ReasonContract)
						return
					}
					match = ti
				}
			}
			if match >= 0 {
				t := &c.transports[match]
				v.connection = t.connection
				v.inputTime = t.time
				v.stages |= stageInput
				if v.dir == 1 {
					v.outputCircuit = v.circuit
					v.outputCounter = v.counter
					v.circuit = t.header.Circuit
					v.counter = t.header.Counter
				}
				c.arena.erase(&v.input)
				c.arena.erase(&t.cell)
			} else if v.dir == 1 && s.nextPort == 0 {
				v.stages |= stageInput
				v.connection = s.connection
			}
		}
		if v.stages&stageInput != 0 && v.stages&stageSealed == 0 {
			match := -1
			outCircuit := s.nextCircuit
			if v.dir == 1 {
				outCircuit = v.outputCircuit
			}
			for _, ti := range c.transportIndex[transportKey{outCircuit, 1, byte(wire.KindData)}] {
				t := &c.transports[ti]
				if t.connection == 0 {
					continue
				}
				b := c.arena.bytes(t.cell)
				if len(b) < 18 {
					continue
				}
				var p []byte
				if v.dir == 0 {
					if s.nextPort == 0 {
						continue
					}
					if t.header.Circuit != s.nextCircuit || !c.connectionPort(t.connection, s.nextPort) {
						continue
					}
					p = c.arena.bytes(v.inner)
				} else {
					if t.connection != s.connection || t.header.Circuit != v.outputCircuit || t.header.Counter != v.outputCounter {
						continue
					}
					p = c.arena.bytes(v.output)
				}
				if len(p) > 0 && len(p) <= len(b)-18 && bytes.Equal(p, b[18:18+len(p)]) {
					if match != -1 {
						c.fail(ReasonContract)
						return
					}
					match = ti
				}
			}
			if match >= 0 {
				t := &c.transports[match]
				v.stages |= stageSealed
				v.outTransport = match
				v.sealTime = t.time
				v.outputCircuit = t.header.Circuit
				v.outputCounter = t.header.Counter
				c.arena.erase(&v.inner)
				c.arena.erase(&v.output)
				c.arena.erase(&t.cell)
			}
		}
		if v.outTransport >= 0 && v.stages&stageSealed != 0 {
			t := &c.transports[v.outTransport]
			if t.partial {
				v.stages |= stagePartial
			}
			if t.failed {
				v.terminal = terminalWriteFailed
			}
			if t.matched {
				v.stages |= stageWritten
				v.writeTime = c.view.frames[t.frameIndex].time
			}
		}
	}
	kept := c.pendingCells[:0]
	for _, i := range c.pendingCells {
		v := c.view.cells[i]
		complete := v.stages&stageWritten != 0
		for _, s := range c.view.setups {
			if s.hop == v.hop && s.nextPort == 0 && v.dir == 0 && v.stages&stageInput != 0 {
				complete = true
			}
		}
		if !complete {
			kept = append(kept, i)
		}
	}
	c.pendingCells = kept
	active := c.pendingTransports[:0]
	for _, i := range c.pendingTransports {
		if !c.transports[i].matched {
			active = append(active, i)
		}
	}
	c.pendingTransports = active
	frames := c.pendingFrames[:0]
	for _, i := range c.pendingFrames {
		if !c.view.frames[i].matched {
			frames = append(frames, i)
		}
	}
	c.pendingFrames = frames
	c.summary.PendingHighWater = max(c.summary.PendingHighWater, uint64(c.pending()))
	if c.pending() > maxPendingFrames {
		c.fail(ReasonLimit)
	}
}

func hopSetupLinear(c *collector, g uint32) *setupView {
	var setup *setupView
	for i := range c.view.setups {
		if c.view.setups[i].hop == g {
			if setup != nil {
				c.fail(ReasonContract)
				return nil
			}
			setup = &c.view.setups[i]
		}
	}
	return setup
}

func outboundSetupTransportLinear(c *collector, s *setupView) int {
	match := -1
	for ti := range c.transports {
		t := &c.transports[ti]
		if !t.matched || t.direction != 1 || t.header.Kind != wire.KindControl || t.header.Circuit != s.nextCircuit || t.header.Counter != uint64(s.index)+1 || !c.connectionPort(t.connection, s.nextPort) {
			continue
		}
		b := c.arena.bytes(t.cell)
		inner := c.arena.bytes(s.inner)
		if len(b) >= 18+len(inner) && bytes.Equal(inner, b[18:18+len(inner)]) {
			if match != -1 {
				c.fail(ReasonContract)
				return match
			}
			match = ti
		}
	}
	return match
}

func exitRequestLinear(c *collector, g uint32, cover bool, payload []byte) int {
	match := -1
	for i := range c.view.cells {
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
			c.fail(ReasonContract)
			return match
		}
		match = i
		break
	}
	return match
}

func deliveredRequestLinear(c *collector, circuit uint64, payload []byte, call int64) (int, uint32) {
	var hop uint32
	var cellIndex = -1
	for i := range c.view.cells {
		v := &c.view.cells[i]
		if v.dir == 0 && v.circuit == circuit && v.stages&stageLocal != 0 && !v.cover && !v.delivered && v.localTime <= call {
			actual, cover, ok := framedPayload(c.arena.bytes(v.inner))
			if ok && !cover && bytes.Equal(actual, payload) {
				if cellIndex >= 0 {
					c.fail(ReasonContract)
					break
				}
				cellIndex = i
				hop = v.hop
			}
		}
	}
	return cellIndex, hop
}
