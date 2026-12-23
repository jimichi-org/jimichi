package nodeview

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/jimichi-org/jimichi/conversation"
	"github.com/jimichi-org/jimichi/e2e"
)

const askCountKeys = `,"asks":3,"answers":1,"asks_received":7`

func countsTestReport() Report {
	r := testNodeviewReport()
	r.Runs = []RunResult{{Configuration: r.Plan.Configurations[0].ID, Phase: Structural, Counts: Counts{Planned: 4, Missing: 4, Released: 9, Asks: 3, Answers: 1, AsksReceived: 7}, Flags: []Reason{ReasonIncomplete}}}
	return r
}

func TestConversationCountersReachTheClientCounts(t *testing.T) {
	counts := Counts{Planned: 1, Attempted: 1}
	counts.setConversation(conversation.Stats{Rebuilds: 2, Asks: 3, Answers: 1, Session: e2e.Stats{AsksReceived: 7}})
	if want := (Counts{Planned: 1, Attempted: 1, Rebuilt: 2, Asks: 3, Answers: 1, AsksReceived: 7}); counts != want {
		t.Fatalf("%+v, want %+v", counts, want)
	}
}

func TestAskCountersReachTheReport(t *testing.T) {
	r := countsTestReport()
	var out bytes.Buffer
	if err := WriteReport(&out, r); err != nil || strings.Count(out.String(), `,"released":9`+askCountKeys+`}`) != 1 {
		t.Fatalf("ask counters are not the tail of the run counts: %v", err)
	}
	row, err := json.Marshal(RunResult{})
	if err != nil || !strings.Contains(string(row), `"asks":0,"answers":0,"asks_received":0`) {
		t.Fatalf("an observed zero left the row: %v", err)
	}
}

func TestReportWithoutAskCountersStaysReadable(t *testing.T) {
	r := countsTestReport()
	current, err := json.Marshal(r)
	if err != nil || bytes.Count(current, []byte(askCountKeys)) != 1 {
		t.Fatalf("report fixture: %v", err)
	}
	earlier := bytes.Replace(current, []byte(askCountKeys), nil, 1)
	d := json.NewDecoder(bytes.NewReader(earlier))
	d.DisallowUnknownFields()
	var got Report
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	want := r.Runs[0].Counts
	want.Asks, want.Answers, want.AsksReceived = 0, 0, 0
	if got.Schema != "jimichi-nodeview-v1" || len(got.Runs) != 1 || got.Runs[0].Counts != want {
		t.Fatalf("earlier report changed on reading: %+v", got.Runs)
	}
	if err := WriteReport(&bytes.Buffer{}, got); err != nil {
		t.Fatalf("earlier report no longer validates: %v", err)
	}
	got.Runs[0].Counts = r.Runs[0].Counts
	again, err := json.Marshal(got)
	if err != nil || !bytes.Equal(again, current) {
		t.Fatalf("earlier report lost a field on reading: %v", err)
	}
}

// 23 fields of 8 bytes; their names have 214 characters in the 20 earlier
// fields and 4+7+13 in asks, answers, asks_received, 238 in all. The bound
// takes 2 quotes, 2 separators and 20 digits a field:
// 2 + 238 + 23*(2+2+20) = 792. The widest object has 22 commas, not 23:
// 2 + 238 + 23*(2+1+20) + 22 = 791
func TestCountsOutputAccountingKnownAnswer(t *testing.T) {
	if unsafe.Sizeof(Counts{}) != 184 {
		t.Fatalf("counts take %d bytes, want 184", unsafe.Sizeof(Counts{}))
	}
	var widest Counts
	v := reflect.ValueOf(&widest).Elem()
	for i := range v.NumField() {
		v.Field(i).SetUint(math.MaxUint64)
	}
	a := &outputArithmetic{}
	planned, actual := plannedOutputType(reflect.TypeFor[Counts](), outputShape{}, a), actualOutputValue(v, a)
	if a.err != nil || planned.backing != 184 || planned.json != 792 || actual.backing != 184 || actual.json != 792 {
		t.Fatalf("planned %+v, actual %+v, err %v; want 184 bytes and 792 of JSON", planned, actual, a.err)
	}
	if body, err := json.Marshal(widest); err != nil || len(body) != 791 {
		t.Fatalf("widest counts encode to %d bytes, want 791: %v", len(body), err)
	}
}
