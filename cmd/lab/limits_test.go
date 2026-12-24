package main

import (
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/relay"
)

// a node run takes the counters of the child, 100 + 200 + 400 + 800 + 1600 +
// 3200 + 6400 = 12700 of them refusals, frames that waited and links without a
// circuit among them; a middle run adds those of the generator around it
func TestPerfRowCountsTheLossesOfTheNode(t *testing.T) {
	k := relay.Counters{Dropped: 1, Broken: 2, TimedOut: 3, Expired: 4,
		RefusedLinks: 100, RefusedBusy: 200, RefusedSource: 400, RefusedRate: 800, RefusedSetups: 1600, RefusedNoCircuit: 3200, SlowedFrames: 6400}
	run := &lab.Run{RelayDropped: 10, RelayBroken: 20, RelayTimedOut: 30, RelayExpired: 40, RelayRefused: 50}
	for part, want := range map[string][5]uint64{
		"node":   {1, 2, 3, 4, 12700},
		"middle": {11, 22, 33, 44, 12750},
	} {
		// a row starts with the counters of the generator, whatever the part
		r := perfRow{Part: part, RelayDroppedCells: 10, RelayBrokenCircuits: 20, RelayTimedOut: 30, RelayExpired: 40, RelayRefused: 50}
		r.countNode(k, run)
		if got := [5]uint64{r.RelayDroppedCells, r.RelayBrokenCircuits, r.RelayTimedOut, r.RelayExpired, r.RelayRefused}; got != want {
			t.Errorf("%s: dropped, broken, timed out, expired, refused %v; want %v", part, got, want)
		}
	}
	for _, k := range []relay.Counters{{SlowedFrames: 1}, {RefusedNoCircuit: 1}} {
		r := perfRow{Part: "node"}
		if r.countNode(k, run); !r.limited() || r.clean() {
			t.Errorf("%+v left the run clean", k)
		}
	}
}

// a run that a node limit touched keeps its counts in the row and stays out of
// the medians like a broken one: of the three runs only the clean one, with
// AUC 0.7, is summarised
func TestLimitedRunsStayOutOfTheMedians(t *testing.T) {
	touched := syntheticRun(0, 0)
	touched.RelayTimedOut, touched.RelayExpired, touched.RelayRefused = 1, 2, 3
	limitedRow, _ := analyse(touched, "x", 100*time.Millisecond)
	if limitedRow.RelayTimedOut != 1 || limitedRow.RelayExpired != 2 || limitedRow.RelayRefused != 3 {
		t.Fatalf("row carries timed out %d, expired %d, refused %d; want 1, 2, 3",
			limitedRow.RelayTimedOut, limitedRow.RelayExpired, limitedRow.RelayRefused)
	}
	limitedRow.AUC = 0.1
	cleanRow, _ := analyse(syntheticRun(0, 0), "x", 100*time.Millisecond)
	cleanRow.AUC = 0.7
	// a write deadline that ran out closes the circuit, so such a run is both
	both := limitedRow
	both.RelayBrokenCircuits = 1

	sum := summarise([]result{limitedRow, cleanRow, both}, 0.001)
	if len(sum) != 1 {
		t.Fatalf("%d summary lines, want 1", len(sum))
	}
	s := sum[0]
	if s.Runs != 3 || s.BrokenRuns != 1 || s.LimitedRuns != 2 || s.CleanRuns != 1 {
		t.Fatalf("runs %d, broken %d, limited %d, clean %d; want 3, 1, 2, 1", s.Runs, s.BrokenRuns, s.LimitedRuns, s.CleanRuns)
	}
	if s.AUC == nil || *s.AUC != 0.7 {
		t.Fatalf("median %s, want the clean run's 0.7", encode(t, s))
	}

	only := summarise([]result{limitedRow}, 0.001)
	if only[0].AUC != nil || only[0].CleanRuns != 0 || only[0].LimitedRuns != 1 || only[0].BrokenRuns != 0 {
		t.Fatalf("a line of limited runs alone was summarised: %s", encode(t, only[0]))
	}
}
