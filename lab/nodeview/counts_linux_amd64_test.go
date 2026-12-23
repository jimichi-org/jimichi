//go:build linux && amd64

package nodeview

import (
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/jimichi-org/jimichi/conversation"
	"github.com/jimichi-org/jimichi/e2e"
)

func TestCountsWireCarriesEveryField(t *testing.T) {
	var counts Counts
	v := reflect.ValueOf(&counts).Elem()
	for i := range v.NumField() {
		v.Field(i).SetUint(uint64(i + 1))
	}
	w := encoder{}
	encodeCounts(&w, counts)
	if len(w.b) != 23*8 {
		t.Fatalf("counts take %d wire bytes, want 184", len(w.b))
	}
	for i := range v.NumField() {
		if got := binary.BigEndian.Uint64(w.b[8*i:]); got != uint64(i+1) {
			t.Fatalf("wire word %d holds %d", i, got)
		}
	}
	r := &decoder{b: w.b}
	if got := decodeCounts(r); r.end() != nil || got != counts {
		t.Fatalf("%+v, want %+v", got, counts)
	}
}

// two responders with 1 and 2 stored asks, two initiators with 1 and 0
// answers to 4 and 3 asks that opened: 3, 1 and 7 in the run
func TestAskCountersSumOverTheClients(t *testing.T) {
	run := Counts{Planned: 4}
	for _, st := range []conversation.Stats{
		{Answers: 1, Session: e2e.Stats{AsksReceived: 4}},
		{Session: e2e.Stats{AsksReceived: 3}},
		{Asks: 1},
		{Asks: 2},
	} {
		sent := Counts{Planned: 1, Attempted: 1}
		sent.setConversation(st)
		w := encoder{}
		encodeCounts(&w, sent)
		mergeCounts(&run, decodeCounts(&decoder{b: w.b}))
	}
	if want := (Counts{Planned: 4, Attempted: 4, Asks: 3, Answers: 1, AsksReceived: 7}); run != want {
		t.Fatalf("%+v, want %+v", run, want)
	}
}
