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
	dummy, ask := make([]byte, InnerSize), make([]byte, InnerSize)
	dummy[0], ask[0] = flagDummy, flagDummy|flagAsk
	for _, inner := range [][]byte{message, dummy, ask} {
		f.Add(inner)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		// over a padded record, so a short input has the size of one
		inner := make([]byte, InnerSize)
		if copy(inner, raw); len(raw) > InnerSize {
			inner = raw
		}
		body, dummy, ask, ok := parseInner(inner)
		if !ok {
			if body != nil {
				t.Fatalf("a refused record gives %x", body)
			}
			return
		}
		again := make([]byte, InnerSize)
		if dummy {
			again[0] |= flagDummy
		}
		if ask {
			again[0] |= flagAsk
		}
		again[1], again[2] = byte(len(body)>>8), byte(len(body))
		copy(again[innerHeader:], body)
		if !bytes.Equal(again, inner) || dummy && len(body) > 0 || ask && !dummy {
			t.Fatalf("% x is accepted as %d bytes, dummy %v, ask %v", inner[:innerHeader], len(body), dummy, ask)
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
	view    view
	close   func()
}

func newFuzzStage(p jcrypto.CryptoProvider, stage int) *fuzzStage {
	st := &fuzzStage{}
	providertest.FixedRandom(1, func() {
		a, b := must(NewIdentity(p, testMailbox, [QueueSize]byte{1})), must(NewIdentity(p, testMailbox, [QueueSize]byte{2}))
		if bytes.Compare(a.card.Static, b.card.Static) > 0 {
			a, b = b, a
		}
		opt := Options{Now: newClock().Now}
		ini, resp := must(NewSession(p, a, b.Card(), opt)), must(NewSession(p, b, a.Card(), opt))
		st.close = func() { ini.Close(); resp.Close(); a.Close(); b.Close() }
		st.s = resp
		if stage%2 == 1 {
			st.s = ini
		}
		kk1, _ := ini.Handshake()
		if stage == stageKK1 {
			st.records = [][]byte{kk1}
			return
		}
		ini.Stored(kk1)
		must(resp.Receive(kk1))
		kk2, _ := resp.Handshake()
		if stage == stageKK2 {
			st.records = [][]byte{kk2}
			return
		}
		must(ini.Receive(kk2))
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
	at [2][stages]*fuzzStage
}

// only a record the other side sealed changes a session or gives an event
func FuzzReceive(f *testing.F) {
	for suite := range uint8(2) {
		for stage := range uint8(stages) {
			f.Add(suite, stage, uint8(0), uint16(0), []byte{})
			f.Add(suite, stage, uint8(fuzzRecords-1), uint16(0), []byte{})
			f.Add(suite, stage, uint8(0), uint16(1), []byte{kindData, 0, 0, 0, 1})
			f.Add(suite, stage, uint8(0), uint16(0), []byte{kindData, 0xff, 0xff, 0xff, 0xfe})
			f.Add(suite, stage, uint8(0), uint16(0), []byte{kindData, 0xff, 0xff, 0xff, 0xff})
		}
	}
	providers := [2]jcrypto.CryptoProvider{c25519.New(), gost.New()}
	f.Fuzz(func(t *testing.T, suite, stage, which uint8, cut uint16, raw []byte) {
		fuzzStages.mu.Lock()
		defer fuzzStages.mu.Unlock()
		slot := &fuzzStages.at[suite%2][stage%stages]
		if *slot == nil {
			*slot = newFuzzStage(providers[suite%2], int(stage%stages))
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
		if (genuine >= 0) != (err == nil) {
			t.Fatalf("stage %d: a genuine record is %v, Receive says %v", stage%stages, genuine >= 0, err)
		}
		if err != nil {
			if !errors.Is(err, ErrBad) && !errors.Is(err, ErrWindow) || ev.Kind != EventNone || ev.Body != nil {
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
