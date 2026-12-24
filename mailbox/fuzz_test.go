package mailbox

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/crypto/c25519"
)

func FuzzParseRequest(f *testing.F) {
	f.Add(sampleRequest().Bytes())
	f.Add(Request{Tag: 7}.Bytes())
	f.Add(sampleRequest().Bytes()[:RequestSize-1])
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRequest(b)
		if want := len(b) == RequestSize && b[0] == Version; want != (err == nil) {
			t.Fatalf("%d bytes: %v", len(b), err)
		}
		if err == nil && !bytes.Equal(r.Bytes(), b) {
			t.Fatalf("%x encodes again as %x", b, r.Bytes())
		}
	})
}

func FuzzParseReply(f *testing.F) {
	rec := recordOf(9)
	f.Add(replyBytes(3, StatusRecord|PutStored, rec[:]))
	f.Add(replyBytes(3, PutFull, nil))
	f.Add(replyBytes(3, StatusBad, nil))
	f.Add(replyBytes(3, PutNone, rec[:]))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseReply(b)
		if err != nil {
			if r != (Reply{}) {
				t.Fatal("a refused reply leaves its fields")
			}
			return
		}
		if !bytes.Equal(r.Bytes(), b) {
			t.Fatalf("%x encodes again as %x", b, r.Bytes())
		}
		if r.Status&statusReserved != 0 || r.Status&StatusRecord == 0 && r.Record != [RecordSize]byte{} || r.Status&StatusBad != 0 && r.Status != StatusBad {
			t.Fatalf("status %#x is accepted with a record of %x", r.Status, r.Record[:8])
		}
		if r.Answers(&Request{Tag: r.Tag + 1}) == nil {
			t.Fatal("a reply answers a request of another tag")
		}
	})
}

type modelRecord struct {
	mark byte
	at   time.Time
}

type modelQueue struct {
	id      byte
	records []modelRecord
	active  time.Time
}

type modelBinding struct {
	circuit    uint64
	fetch, put byte
	seen       time.Time
}

// the store as plain slices searched from the front: queues in the order of
// their last fetch or creation, bindings in the order they were last seen
type storeModel struct {
	lim      Limits
	queues   []*modelQueue
	bindings []*modelBinding
}

func (m *storeModel) records() (n int) {
	for _, q := range m.queues {
		n += len(q.records)
	}
	return n
}

func (m *storeModel) queue(id byte) int {
	return slices.IndexFunc(m.queues, func(q *modelQueue) bool { return q.id == id })
}

func (m *storeModel) expire(q *modelQueue, now time.Time) {
	for len(q.records) > 0 && !now.Before(q.records[0].at.Add(m.lim.TTL)) {
		q.records = q.records[1:]
	}
}

func (m *storeModel) sweep(now time.Time) {
	for _, q := range m.queues {
		m.expire(q, now)
	}
	m.queues = slices.DeleteFunc(m.queues, func(q *modelQueue) bool {
		return len(q.records) == 0 && !now.Before(q.active.Add(m.lim.TTL))
	})
	m.bindings = slices.DeleteFunc(m.bindings, func(b *modelBinding) bool { return !now.Before(b.seen.Add(m.lim.TTL)) })
}

func (m *storeModel) put(id, mark byte, now time.Time) byte {
	i := m.queue(id)
	if i >= 0 && len(m.queues[i].records) == m.lim.Depth || m.records() == m.lim.Records {
		return PutFull
	}
	if i < 0 {
		if len(m.queues) == m.lim.Queues {
			if now.Before(m.queues[0].active.Add(m.lim.TTL)) {
				return PutRefused
			}
			m.queues = m.queues[1:]
		}
		m.queues = append(m.queues, &modelQueue{id: id, active: now})
		i = len(m.queues) - 1
	}
	m.queues[i].records = append(m.queues[i].records, modelRecord{mark, now})
	return PutStored
}

// zero is no record: no mark is even
func (m *storeModel) fetch(id byte, now time.Time) byte {
	i := m.queue(id)
	if i < 0 {
		return 0
	}
	q := m.queues[i]
	m.queues = append(slices.Delete(m.queues, i, i+1), q)
	q.active = now
	m.expire(q, now)
	if len(q.records) == 0 {
		return 0
	}
	mark := q.records[0].mark
	q.records = q.records[1:]
	return mark
}

func (m *storeModel) deliver(circuit uint64, tag uint16, fetch, put, mark byte, now time.Time) Reply {
	i := slices.IndexFunc(m.bindings, func(b *modelBinding) bool { return b.circuit == circuit })
	b := &modelBinding{circuit: circuit}
	if i >= 0 {
		b = m.bindings[i]
	}
	if fetch > 0 && b.fetch > 0 && b.fetch != fetch || put > 0 && b.put > 0 && b.put != put {
		return Reply{Tag: tag, Status: StatusBad}
	}
	switch {
	case i >= 0:
		m.bindings = slices.Delete(m.bindings, i, i+1)
	case len(m.bindings) == m.lim.Circuits:
		m.bindings = m.bindings[1:]
	}
	m.bindings = append(m.bindings, b)
	b.seen, b.fetch, b.put = now, max(b.fetch, fetch), max(b.put, put)

	r := Reply{Tag: tag}
	if put > 0 {
		r.Status = m.put(put, mark, now)
	}
	if fetch > 0 {
		if got := m.fetch(fetch, now); got != 0 {
			r.Status |= StatusRecord
			r.Record = recordOf(got)
		}
	}
	return r
}

// a sequence of requests under a clock that moves, against the model: every
// payload is answered in one size under its own tag and erased, and the store
// never holds more than its limits. Each limit is below what the steps ask for.
// A step is the circuit with the time that passed and a sweep, the queue to
// fetch, the queue to put into and the record
func FuzzDeliver(f *testing.F) {
	const (
		step  = 4
		sweep = 1 << 2
		tick  = 1 << 5
	)
	f.Add([]byte{1, 0, 1, 7, 2, 1, 0, 0, 2, 1, 0, 0}, []byte("payload"))
	f.Add([]byte{1, 0, 1, 1, 1, 0, 1, 2, 1, 0, 1, 3, 1, 0, 2, 4, 3, 1, 1, 9}, sampleRequest().Bytes())
	// two queues held, a third refused, and let in once an hour has passed
	f.Add([]byte{0, 0, 1, 1, 1, 0, 2, 3, 2, 0, 3, 5, 7 * tick, 0, 3, 7, 2, 3, 0, 0}, []byte{})
	// the records of two queues reach the limit of all of them, and a third
	// queue gets no record
	f.Add([]byte{0, 0, 1, 1, 0, 0, 1, 3, 1, 0, 2, 5, 1, 0, 2, 7, 2, 0, 3, 9}, []byte{})
	// a fourth circuit takes the binding of the first, which may bind anew
	f.Add([]byte{0, 0, 1, 1, 1, 1, 0, 0, 2, 1, 0, 0, 3, 1, 0, 0, 0, 0, 2, 3, 1, 2, 0, 0}, []byte{})
	f.Add([]byte{0, 0, 1, 1, 6 * tick, 1, 0, 0, 1, 0, 2, 3, 6*tick | sweep | 1, 0, 1, 5, 6*tick | sweep | 2, 2, 0, 0}, []byte{})
	f.Fuzz(func(t *testing.T, steps, raw []byte) {
		lim := Limits{TTL: time.Hour, Depth: 2, Queues: 2, Records: 4, Circuits: 3}
		at := time.Unix(1_800_000_000, 0)
		s, err := NewStore(c25519.New(), lim, func() time.Time { return at })
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		var ids [4][IDSize]byte
		for i := 1; i < len(ids); i++ {
			c := capOf(byte(i))
			if ids[i], err = QueueID(s.p, c[:]); err != nil {
				t.Fatal(err)
			}
		}
		m := storeModel{lim: lim}
		for n := 0; len(steps) >= step; n, steps = n+1, steps[step:] {
			circuit, fetch, put, rec := uint64(steps[0]%4), steps[1]%4, steps[2]%4, steps[3]|1
			at = at.Add(time.Duration(steps[0]/tick) * 10 * time.Minute)
			if steps[0]&sweep != 0 {
				s.Sweep(at)
				m.sweep(at)
			}
			req := Request{Tag: uint16(n)}
			if fetch > 0 {
				req.Fetch = capOf(fetch)
			}
			if put > 0 {
				req.Put, req.Record = ids[put], recordOf(rec)
			}
			want := m.deliver(circuit, req.Tag, fetch, put, rec, at)
			payload := req.Bytes()
			out := s.Deliver(circuit, payload)
			if !bytes.Equal(out, want.Bytes()) || !bytes.Equal(payload, make([]byte, RequestSize)) {
				t.Fatalf("request %d on circuit %d: status %#x, want %#x", n, circuit, out[3], want.Status)
			}
			if c := s.Stats(); c.Records != uint64(m.records()) || c.Queues != uint64(len(m.queues)) || c.Bindings != uint64(len(m.bindings)) {
				t.Fatalf("request %d: %+v, want %d records, %d queues, %d bindings", n, c, m.records(), len(m.queues), len(m.bindings))
			}
		}

		// on a circuit of its own, whatever the bytes ask for
		payload := bytes.Clone(raw)
		out := s.Deliver(99, payload)
		if len(out) != ReplySize || !bytes.Equal(payload, make([]byte, len(raw))) {
			t.Fatalf("a payload of %d bytes gives %d and is left as it was", len(raw), len(out))
		}
		r, err := ParseReply(out)
		if err != nil {
			t.Fatalf("the store sends a reply no client takes: %v", err)
		}
		if len(raw) >= 3 && r.Tag != binary.BigEndian.Uint16(raw[1:3]) {
			t.Fatalf("tag %x for %x", r.Tag, raw[1:3])
		}
		req, err := ParseRequest(raw)
		if (err != nil) != (r.Status == StatusBad) || err == nil && r.Answers(&req) != nil {
			t.Fatalf("status %#x for a request that parses with %v", r.Status, err)
		}
		if c := s.Stats(); c.Records > uint64(lim.Records) || c.Queues > uint64(lim.Queues) || c.Bindings > uint64(lim.Circuits) {
			t.Fatalf("over the limits: %+v", c)
		}
	})
}
