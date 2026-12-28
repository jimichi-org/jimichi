package e2e

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/crypto/gost"
	"github.com/jimichi-org/jimichi/crypto/providertest"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func FuzzParseInner(f *testing.F) {
	message := make([]byte, InnerSize)
	message[2] = 2
	copy(message[innerHeader:], "hi")
	dummy, ask, part := make([]byte, InnerSize), make([]byte, InnerSize), make([]byte, InnerSize)
	dummy[0], ask[0] = flagDummy, flagDummy|flagAsk
	copy(part, []byte{flagDummy | flagPart, 0, 6, 0, 0, 0, 1, 4, 9})
	for _, inner := range [][]byte{message, dummy, ask, part} {
		f.Add(inner)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		// over a padded record, so a short input has the size of one
		inner := make([]byte, InnerSize)
		if copy(inner, raw); len(raw) > InnerSize {
			inner = raw
		}
		body, flags, ok := parseInner(inner)
		if !ok {
			if body != nil || flags != 0 {
				t.Fatalf("a refused record gives %02x and %x", flags, body)
			}
			return
		}
		again := make([]byte, InnerSize)
		again[0], again[1], again[2] = flags, byte(len(body)>>8), byte(len(body))
		copy(again[innerHeader:], body)
		part, dummy := flags&flagPart != 0, flags&flagDummy != 0
		if !bytes.Equal(again, inner) || dummy && !part && len(body) > 0 || part && len(body) <= stepHeader ||
			flags != 0 && !dummy || part && flags&flagAsk != 0 || flags > 7 {
			t.Fatalf("% x is accepted as flags %02x and %d bytes", inner[:innerHeader], flags, len(body))
		}
	})
}

const (
	stageKK1 = iota
	stageKK2
	stageFromInitiator
	stageFromResponder
	stages

	// more than the bitmap of opened numbers holds
	fuzzRecords = bitmapSize + 2
)

// a session of each stage and the records the other side has for it. The keys
// are the same in every process, and refused input must leave a session as it
// is, so one serves until it takes a record
type fuzzStage struct {
	s       *Session
	records [][]byte
	// how many of the first records the session has already: a hybrid message
	// lacks its last part
	had   int
	view  view
	close func()
}

func newFuzzStage(p jcrypto.CryptoProvider, stage int) *fuzzStage {
	st := &fuzzStage{}
	exchange := ""
	if kemOf(p) != KEMNone {
		exchange = "../noise/testdata/hybrid.json"
	}
	pi, pr := must(providertest.NewConstant(p, 2, exchange)), must(providertest.NewConstant(p, 3, exchange))
	providertest.FixedRandom(1, func() {
		a, b := must(NewIdentity(p, kemOf(p), testMailbox, [QueueSize]byte{1})), must(NewIdentity(p, kemOf(p), testMailbox, [QueueSize]byte{2}))
		if bytes.Compare(a.card.Static, b.card.Static) > 0 {
			a, b = b, a
		}
		opt := Options{Now: newClock().Now}
		ini, resp := must(NewSession(pi, a, b.Card(), opt)), must(NewSession(pr, b, a.Card(), opt))
		st.close = func() { ini.Close(); resp.Close(); a.Close(); b.Close() }
		st.s = resp
		if stage%2 == 1 {
			st.s = ini
		}
		// the message of from, all of it to the other side but the last record at
		// its own stage
		handshake := func(from, to *Session, own int) bool {
			var recs [][]byte
			for rec, ok := from.Handshake(); ok; rec, ok = from.Handshake() {
				from.Stored(rec)
				recs = append(recs, rec)
			}
			st.had = len(recs)
			if stage == own {
				st.had--
			}
			for _, rec := range recs[:st.had] {
				must(to.Receive(rec))
			}
			st.records = recs
			return stage == own
		}
		if handshake(ini, resp, stageKK1) || handshake(resp, ini, stageKK2) {
			return
		}
		st.records, st.had = nil, 0
		from := ini
		if stage == stageFromResponder {
			from = resp
		}
		for range fuzzRecords {
			st.records = append(st.records, must(from.SealDummy()))
		}
	})
	st.view = st.s.view()
	return st
}

var fuzzStages struct {
	mu sync.Mutex
	at [3][stages]*fuzzStage
}

// c25519 and gost by the low bit, as the kept inputs have it, and the hybrid
// handshake above them
const fuzzHybrid = 128

// only a record the other side sealed changes a session or gives an event
func FuzzReceive(f *testing.F) {
	for _, suite := range []uint8{0, 1, fuzzHybrid} {
		for stage := range uint8(stages) {
			f.Add(suite, stage, uint8(0), uint16(0), []byte{})
			f.Add(suite, stage, uint8(fuzzRecords-1), uint16(0), []byte{})
			f.Add(suite, stage, uint8(0), uint16(1), []byte{kindData, 0, 0, 0, 1})
			f.Add(suite, stage, uint8(0), uint16(0), []byte{kindData, 0xff, 0xff, 0xff, 0xfe})
			f.Add(suite, stage, uint8(0), uint16(0), []byte{kindData, 0xff, 0xff, 0xff, 0xff})
			f.Add(suite, stage, uint8(partCount-1), uint16(0), []byte{kindKK1, 0xff})
			f.Add(suite, stage, uint8(partCount-1), uint16(0), []byte{kindKK2, 0xff})
		}
	}
	providers := [3]jcrypto.CryptoProvider{withoutKEM{c25519.New()}, gost.New(), c25519.New()}
	f.Fuzz(func(t *testing.T, suite, stage, which uint8, cut uint16, raw []byte) {
		fuzzStages.mu.Lock()
		defer fuzzStages.mu.Unlock()
		mode := int(suite % 2)
		if suite >= fuzzHybrid {
			mode = 2
		}
		slot := &fuzzStages.at[mode][stage%stages]
		if *slot == nil {
			*slot = newFuzzStage(providers[mode], int(stage%stages))
		}
		st := *slot
		number := int(which) % len(st.records)
		rec := bytes.Clone(st.records[number])
		copy(rec, raw)
		rec = rec[:max(0, len(rec)-int(cut))]

		genuine := -1
		for i, r := range st.records {
			if bytes.Equal(rec, r) {
				genuine = i
			}
		}
		ev, err := st.s.Receive(rec)
		if (genuine >= st.had) != (err == nil) {
			t.Fatalf("stage %d: genuine record %d with the first %d taken, Receive says %v", stage%stages, genuine, st.had, err)
		}
		if err != nil {
			if (genuine >= 0) != errors.Is(err, ErrCopy) || genuine < 0 && !errors.Is(err, ErrBad) && !errors.Is(err, ErrWindow) || ev.Kind != EventNone || ev.Body != nil {
				t.Fatalf("stage %d: refused with %v and event %d", stage%stages, err, ev.Kind)
			}
			if !viewsEqual(st.s.view(), st.view) {
				t.Fatalf("stage %d: a refused record changed the session", stage%stages)
			}
			return
		}
		want := EventDummy
		if stage%stages < stageFromInitiator {
			want = EventSession
		}
		if ev.Kind != want {
			t.Fatalf("stage %d: event %d, want %d", stage%stages, ev.Kind, want)
		}
		if want == EventDummy {
			before := st.s.view()
			if _, err := st.s.Receive(rec); !errors.Is(err, ErrCopy) || !viewsEqual(st.s.view(), before) {
				t.Fatalf("a copy of record %d: %v", genuine, err)
			}
		}
		st.close()
		*slot = nil
	})
}
