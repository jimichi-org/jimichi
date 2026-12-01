package main

import (
	"math"
	"slices"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/lab"
)

// two flows over a 400 ms window in bins of 100 ms at h = 3 on the bare
// loopback. Entry A at 50, 60 and 250 ms gives [2,0,1,0], entry B at 150, 350
// and 360 ms gives [0,1,0,2]; each exit is its entry 66.5 ms later, the node
// offset of delay-70ms and of relay-70ms, 2 x 33.25 ms.
// Shifted by 66.5 ms the exit windows equal the entry ones: true r = 1, false
// r = -2.25/2.75 = -0.818, AUC 1.
// Unshifted exit A at 116.5, 126.5 and 316.5 ms gives [0,2,0,1], exit B at
// 216.5 ms gives [0,0,1,0] (416.5 and 426.5 fall outside, metrics.Bin is
// half-open). True A: -2.25/2.75 = -0.818; true B: -0.75/sqrt(2.75 x 0.75) =
// -0.522; false (entry A, exit B): 0.25/1.436 = 0.174; false (entry B, exit A):
// 1.75/2.75 = 0.636. Every true pair below every false one: AUC 0, the auc the
// row keeps, while auc_node_offset is 1
func TestShiftedAUCKnownAnswer(t *testing.T) {
	ms, us := time.Millisecond, time.Microsecond
	start, origin := time.Now(), 100*ms
	at := func(shift time.Duration, events ...time.Duration) *lab.Trace {
		out := make([]time.Duration, len(events))
		for i, e := range events {
			out[i] = origin + shift + e
		}
		return traceAt(start, out...)
	}
	shift := 66500 * us
	run := &lab.Run{
		Config:    lab.Config{Hops: 3, Flows: 2, Duration: 400 * ms, Suite: jcrypto.SuiteC25519, Payload: 128, RelayDelay: 33250 * us},
		Entry:     []*lab.Trace{at(0, 50*ms, 60*ms, 250*ms), at(0, 150*ms, 350*ms, 360*ms)},
		Exit:      []*lab.Trace{at(shift, 50*ms, 60*ms, 250*ms), at(shift, 150*ms, 350*ms, 360*ms)},
		ExitBack:  []*lab.Trace{at(0), at(0)},
		EntryBack: []*lab.Trace{at(0), at(0)},
		Sent:      6,
		Origin:    origin,
	}
	res, d := analyse(run, "delay-70ms", 100*ms)
	if !slices.Equal(d.Entry[0], []float64{2, 0, 1, 0}) || !slices.Equal(d.Entry[1], []float64{0, 1, 0, 2}) ||
		!slices.Equal(d.Exit[0], []float64{0, 2, 0, 1}) || !slices.Equal(d.Exit[1], []float64{0, 0, 1, 0}) {
		t.Fatalf("bins entry %v exit %v", d.Entry, d.Exit)
	}
	for _, c := range []struct {
		entry, exit int
		want        float64
	}{
		{0, 0, -2.25 / 2.75}, {1, 1, -0.75 / math.Sqrt(2.75*0.75)}, {0, 1, 0.25 / math.Sqrt(2.75*0.75)}, {1, 0, 1.75 / 2.75},
	} {
		if got := d.Scores[c.entry][c.exit]; !nearly(got, c.want) {
			t.Errorf("unshifted score of entry %d against exit %d: %v, want %v", c.entry, c.exit, got, c.want)
		}
	}
	if res.AUC != 0 || res.AUCNodeOffset == nil || *res.AUCNodeOffset != 1 || res.RelayDelay != "33.25ms" {
		t.Fatalf("auc %v, auc_node_offset %v, relay_delay %q; want 0, 1 and 33.25ms", res.AUC, res.AUCNodeOffset, res.RelayDelay)
	}
	if got := shiftedAUC(run, d.Entry, 100*ms, shift); got != 1 {
		t.Fatalf("shiftedAUC at 66.5 ms = %v, want 1", got)
	}
	if res.AUCZeroOffset != nil {
		t.Fatalf("the bare loopback has an auc_zero_offset %v", *res.AUCZeroOffset)
	}

	run.Config.RelayDelay, run.Config.RelayPeriod = 0, 66500*us
	if paced, _ := analyse(run, "relay-70ms", 100*ms); paced.AUC != 0 || paced.AUCNodeOffset == nil || *paced.AUCNodeOffset != 1 || paced.RelayDelay != "0s" {
		t.Fatalf("relay-70ms: auc %v, auc_node_offset %v, relay_delay %q", paced.AUC, paced.AUCNodeOffset, paced.RelayDelay)
	}
	run.Config.RelayPeriod = 0
	if none, _ := analyse(run, "none", 100*ms); none.AUCNodeOffset != nil {
		t.Fatalf("a run without node measures has an auc_node_offset %v", *none.AUCNodeOffset)
	}
}

// the median of the node offset AUC over the clean runs, in the line and in
// its unflagged part: 0.6, 0.8 and 1.0 give 0.8; a broken run and a row
// without the field stay out
func TestSummaryCarriesTheNodeOffsetAUC(t *testing.T) {
	row := func(repeat int, node *float64) result {
		r := result{Topology: echoTopology, Traffic: "delay-70ms", Bin: "100ms", Repeat: repeat, Flows: 5, AUC: 0.5, P50: "1ms", AUCNodeOffset: node}
		return r
	}
	v := func(f float64) *float64 { return &f }
	broken := row(3, v(0.1))
	broken.RelayBrokenCircuits = 1
	sum := summarise([]result{row(0, v(0.6)), row(1, v(1.0)), row(2, v(0.8)), broken}, 0.001)
	if len(sum) != 1 || sum[0].AUCNodeOffset == nil || !nearly(*sum[0].AUCNodeOffset, 0.8) ||
		sum[0].Unflagged == nil || sum[0].Unflagged.AUCNodeOffset == nil || !nearly(*sum[0].Unflagged.AUCNodeOffset, 0.8) {
		t.Fatalf("summary %s", encode(t, sum))
	}
	if none := summarise([]result{row(0, nil)}, 0.001); none[0].AUCNodeOffset != nil {
		t.Fatalf("a line without node measures has a median %v", *none[0].AUCNodeOffset)
	}
}
