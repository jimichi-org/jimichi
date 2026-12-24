//go:build linux && amd64

package nodeview

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"reflect"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/pki"
)

// frames come out as they were written, in their order and under the token of
// the run, and the reader stops within its limit
func FuzzProtocolReader(f *testing.F) {
	token := [16]byte{1, 3, 5, 7}
	const limit = 1 << 12
	var good bytes.Buffer
	w := protocolWriter{w: &good, token: token, limit: limit}
	for i, op := range []byte{opReady, opView, opEnd} {
		if err := w.send(op, encoder{b: bytes.Repeat([]byte{op}, i*9)}); err != nil {
			f.Fatal(err)
		}
	}
	f.Add(good.Bytes())
	f.Add(good.Bytes()[:40])
	f.Add([]byte{0, 1, 0, 0, 1})
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := newProtocolReader(bytes.NewReader(raw), token, limit)
		if err != nil {
			t.Fatal(err)
		}
		defer r.close()
		var again bytes.Buffer
		w := protocolWriter{w: &again, token: token, limit: limit}
		for {
			op, d, err := r.next()
			if err != nil {
				if err == io.EOF && again.Len() != len(raw) {
					t.Fatalf("the end after %d of %d bytes", again.Len(), len(raw))
				}
				break
			}
			if err := w.send(op, encoder{b: bytes.Clone(d.b)}); err != nil {
				t.Fatalf("a frame of opcode %d is read and cannot be written: %v", op, err)
			}
		}
		if !bytes.HasPrefix(raw, again.Bytes()) || r.bytes != uint64(again.Len()) || r.bytes > limit {
			t.Fatalf("%x is read as %x", raw, again.Bytes())
		}
	})
}

const (
	fuzzSettings = iota
	fuzzCounts
	fuzzSummary
	fuzzApplication
	fuzzCell
	fuzzTerminal
	fuzzTraining
	fuzzWorkload
	fuzzBodies
)

// decodes a body and writes what came out. A value the encoder refuses counts
// as refused: the callers of these decoders check it once more
func fuzzRecode(kind uint8, body []byte) ([]byte, error) {
	r := &decoder{b: body}
	w := encoder{}
	var err error
	switch kind {
	case fuzzSettings:
		encodeSettings(&w, decodeSettings(r))
	case fuzzCounts:
		encodeCounts(&w, decodeCounts(r))
	case fuzzSummary:
		var s processSummary
		if s, err = decodeProcessSummary(r); err == nil {
			w = encodeProcessSummary(s)
		}
	case fuzzApplication:
		var c applicationConfig
		if c, err = decodeApplication(r); err == nil {
			w = encodeApplication(c)
		}
	case fuzzCell:
		encodeCell(&w, decodeCell(r))
	case fuzzTerminal:
		var t terminalFrame
		if t, err = decodeTerminal(r, roleClient); err == nil {
			w.u8(t.status)
			w.u8(reasonByte(t.reason))
			w.u64(t.statusFrames)
			w.u64(t.views)
			w.u64(t.truths)
			encodeCounts(&w, t.counts)
			encodeChildWitness(&w, t.witness)
		}
	case fuzzTraining:
		var t MailboxTraining
		if t, err = decodeTraining(r); err == nil {
			w = encodeTraining(t)
		}
	case fuzzWorkload:
		a, aerr := newArena(128 * payloadBytes)
		if aerr != nil {
			return nil, aerr
		}
		defer a.close()
		var p workloadPlan
		if p, err = decodeWorkload(r, a); err == nil {
			w = encodeWorkload(p)
		}
	}
	if err == nil {
		err = r.end()
	}
	if err == nil && (w.bad || w.err != nil) {
		err = fail(ReasonContract)
	}
	return w.b, err
}

// what a decoder of the protocol accepts has one encoding
func FuzzProtocolBody(f *testing.F) {
	settings, counts, cell, terminal := encoder{}, encoder{}, encoder{}, encoder{}
	encodeSettings(&settings, peerSettings(false, 0))
	encodeCounts(&counts, Counts{Planned: 3, Positive: 1})
	encodeCell(&cell, cellView{generation: 1, kind: 1, inputTime: 1, localTime: 1, stages: stageInput | stageLocal, terminal: terminalNoWrite})
	terminal.raw([]byte{0, 0})
	terminal.raw(make([]byte, 24))
	encodeCounts(&terminal, Counts{})
	encodeChildWitness(&terminal, childWitness{role: roleClient})
	application := applicationConfig{suite: jcrypto.SuiteC25519, topology: 2, auth: true, mailbox: 4, settings: peerSettings(false, 0),
		anchor: pki.Anchor{Suite: jcrypto.SuiteC25519, Pub: bytes.Repeat([]byte{7}, 32)}}
	for i := range 5 {
		application.roster = append(application.roster, publicRelay{port: uint16(9000 + i), bundle: []byte("bundle")})
	}
	scratch, err := acquireFitCertificate(func(uint64) error { return nil })
	if err != nil {
		f.Fatal(err)
	}
	training := encodeTraining(trainMailbox(mailboxTrainingFixture(), MailboxFeatureVersion, true, true, scratch))
	scratch.close()
	a, err := newArena(payloadBytes)
	if err != nil {
		f.Fatal(err)
	}
	defer a.close()
	message, ok := a.copy(bytes.Repeat([]byte{7}, payloadBytes))
	if !ok {
		f.Fatal("no room for a message")
	}
	workload := encodeWorkload(workloadPlan{side: 1, route: [3]uint8{0, 1, 4}, topology: 2, sourceLimit: 1, contact: []byte("card"), bodyArena: a, bodies: []arenaRef{message}})
	bodies := map[uint8][]byte{
		fuzzTraining: training.b, fuzzWorkload: workload.b,
		fuzzSettings: settings.b, fuzzCounts: counts.b, fuzzCell: cell.b, fuzzTerminal: terminal.b,
		fuzzSummary: encodeProcessSummary(processSummary{mask: 7}).b, fuzzApplication: encodeApplication(application).b,
	}
	for kind := range uint8(fuzzBodies) {
		if out, err := fuzzRecode(kind, bodies[kind]); err != nil || !bytes.Equal(out, bodies[kind]) {
			f.Fatalf("the seed of kind %d does not recode: %v", kind, err)
		}
		f.Add(kind, []byte{}, uint16(0))
		f.Add(kind, []byte{}, uint16(1))
		f.Add(kind, append(bytes.Clone(bodies[kind]), 0), uint16(0))
	}
	f.Fuzz(func(t *testing.T, kind uint8, raw []byte, cut uint16) {
		kind %= fuzzBodies
		body := bytes.Clone(bodies[kind])
		copy(body, raw)
		if len(raw) > len(body) {
			body = append(body, raw[len(body):]...)
		}
		body = body[:max(0, len(body)-int(cut))]
		out, err := fuzzRecode(kind, body)
		if err == nil && !bytes.Equal(out, body) {
			t.Fatalf("kind %d: %x is accepted and encodes again as %x", kind, body, out)
		}
	})
}

// a packet of records adds as many as it announces or is refused, and never
// takes more room than its bytes account for
func FuzzReceiveRecords(f *testing.F) {
	for kind := byte(1); kind <= 5; kind++ {
		f.Add(false, boundViewPacket(kind).b)
		f.Add(true, boundTruthPacket(kind).b)
	}
	f.Add(false, []byte{1, 0, 0})
	f.Add(true, []byte{3, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, truth bool, body []byte) {
		a, err := newArena(1 << 16)
		if err != nil {
			t.Fatal(err)
		}
		defer a.close()
		announced, got := -1, 0
		if len(body) >= 3 {
			announced = int(binary.BigEndian.Uint16(body[1:]))
		}
		if truth {
			tr := privateTruth{arena: a}
			defer tr.wipeMetadata()
			err = receiveTruth(&decoder{b: body}, &tr)
			got = len(tr.messages) + len(tr.setups) + len(tr.seals) + len(tr.requests) + len(tr.fragments)
		} else {
			v := nodeView{arena: a}
			defer v.wipe()
			err = receiveView(&decoder{b: body}, &v)
			got = len(v.connections) + len(v.setups) + len(v.cells) + len(v.mailbox) + len(v.releases)
		}
		if err == nil && (got != announced || got == 0) || got > 512 {
			t.Fatalf("%d records out of %d bytes that announce %d: %v", got, len(body), announced, err)
		}
	})
}

type fuzzReport struct {
	Name  string   `json:"name"`
	Count uint32   `json:"count"`
	Rate  *float64 `json:"rate"`
	Pair  [2]int   `json:"pair"`
	Rows  []Counts `json:"rows"`
	Note  string   `json:"note,omitempty"`
}

func FuzzStrictJSON(f *testing.F) {
	rate := 0.5
	good, err := json.Marshal(fuzzReport{Name: "a", Count: 1, Rate: &rate, Rows: []Counts{{Planned: 1}}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte(`{"name":"a","count":1,"rate":null,"pair":[1,2],"rows":null}`))
	f.Add([]byte(`{"name":"a","Name":"b","count":1,"rate":null,"pair":[1,2],"rows":[]}`))
	f.Add([]byte(`{"name":"a","count":1,"rate":null,"pair":[1,2,3],"rows":[]}`))
	f.Add(append(bytes.Clone(good), '0'))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var v, again fuzzReport
		if strictJSON(bytes.NewReader(raw), &v) != nil {
			return
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := strictJSON(bytes.NewReader(b), &again); err != nil || !reflect.DeepEqual(again, v) {
			t.Fatalf("%s reads again as %+v: %v", raw, again, err)
		}
		var members map[string]json.RawMessage
		if json.Unmarshal(raw, &members) != nil {
			t.Fatalf("%s is accepted and is no object", raw)
		}
		for _, name := range []string{"name", "count", "rate", "pair", "rows"} {
			if _, ok := members[name]; !ok {
				t.Fatalf("%s is accepted without %s", raw, name)
			}
		}
	})
}
