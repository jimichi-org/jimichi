package main

import (
	"bytes"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
)

// the two flows of syntheticRun, their links opened at the given moments, in
// ms; the link of flow 0 into the exit closed at 800 ms, the others at 1300,
// after the run was read at 1200 ms
func arrivedRun(opened [2][3]int) *lab.Run {
	run := syntheticRun(0, 0)
	start, ms := time.Now(), time.Millisecond
	run.Config.Arrivals, run.ReadAt = 10*time.Second, 1200*ms
	for f := range opened {
		var links []*lab.LinkEvents
		for h, at := range opened[f] {
			l := lab.NewLinkEvents(start)
			l.Open(start.Add(time.Duration(at) * ms))
			closed := 1300 * ms
			if f == 0 && h == 2 {
				closed = 800 * ms
			}
			l.Close(start.Add(closed))
			links = append(links, l)
		}
		run.Links = append(run.Links, links)
	}
	return run
}

// cells: both true pairs correlate at 1 and both false ones at -1/6, so the
// AUC is 1, midranks 3.5 and 1.5. The clients' links open at 0 and 100 ms, the
// links into the exit at 103 and 101 ms: lags 103 and 1 ms of the true pairs
// against 101 and 3 ms of the false ones, ranks 1 and 4 against 2 and 3, AUC
// 2/4. Together the rank sums are 4.5 and 7.5 against 3.5 and 4.5: one tie and
// three wins, 3.5/4
func TestConnectionScoresKnownAnswer(t *testing.T) {
	res, _ := analyse(arrivedRun([2][3]int{{0, 1, 103}, {100, 100, 101}}), "none", 100*time.Millisecond)
	if res.AUC != 1 || res.Connections == nil || res.Connections.AUC != 0.5 || res.Both == nil || res.Both.AUC != 0.875 {
		t.Fatalf("cells %v, connections %+v, both %+v; want 1, 0.5 and 0.875", res.AUC, res.Connections, res.Both)
	}
	for _, a := range []*aucOut{res.Connections, res.Both} {
		if !(a.Low <= a.AUC && a.AUC <= a.High) {
			t.Errorf("%+v: the point lies outside its interval", a)
		}
	}
	if res.Arrivals != "10s" || len(res.Links) != 2 {
		t.Fatalf("arrivals %q, %d flows of links", res.Arrivals, len(res.Links))
	}
	for f, want := range [][]int64{{0, 1e6, 103e6}, {100e6, 100e6, 101e6}} {
		for h, l := range res.Links[f] {
			if l.Opened == nil || *l.Opened != want[h] {
				t.Errorf("flow %d: link %d opened at %v, want %d ns", f, h, l.Opened, want[h])
			}
			if last := f == 0 && h == 2; last != (l.Closed != nil) || last && *l.Closed != 800e6 {
				t.Errorf("flow %d: link %d closed at %v, want 800 ms on the exit link of flow 0 alone", f, h, l.Closed)
			}
		}
	}
}

// three clean runs with 0.5, 1 and 0.75 over the links and a broken one with 0:
// median 0.75, range 0.5 to 1; together with the cells 0.9, 1 and 0.8, median
// 0.9, range 0.8 to 1
func TestSummaryOfConnections(t *testing.T) {
	var rows []result
	for i, v := range [][2]float64{{0.5, 0.9}, {1, 1}, {0.75, 0.8}, {0, 0}} {
		r := result{Traffic: "none", Bin: "10ms", Flows: 2, AUC: 0.6,
			arrivalRow: arrivalRow{Arrivals: "10s", Connections: &aucOut{AUC: v[0]}, Both: &aucOut{AUC: v[1]}}}
		if i == 3 {
			r.BrokenFlows = 1
		}
		rows = append(rows, r)
	}
	s := summarise(rows, 0.001)[0]
	if s.Arrivals != "10s" || s.CleanRuns != 3 || s.Connections == nil || s.Both == nil ||
		*s.Connections != (aucSpread{0.75, 0.5, 1}) || *s.Both != (aucSpread{0.9, 0.8, 1}) {
		t.Fatalf("summary %s", encode(t, s))
	}
	if s.Unflagged.Connections == nil || *s.Unflagged.Connections != *s.Connections {
		t.Errorf("unflagged %+v with no flagged run, want the same", s.Unflagged.Connections)
	}
	var out bytes.Buffer
	printSummary(&out, []summary{s}, false)
	if !strings.Contains(out.String(), "connections auc 0.750, with cells 0.900") {
		t.Errorf("printed:\n%s", out.String())
	}
}

// the row and the detail of a run without arrivals, in the bytes the reports
// had before links were recorded, and no new key in the summary either
func TestReportsWithoutArrivalsKeepTheirBytes(t *testing.T) {
	for _, v := range []any{arrivalRow{}, arrivalSummary{}} {
		if b := reportBytes(t, v); string(b) != "{}\n" {
			t.Errorf("%T without arrivals writes %s", v, b)
		}
	}
	res, d := analyse(syntheticRun(0, 0), "none", 100*time.Millisecond)
	row, det, sum := reportBytes(t, []result{res}), reportBytes(t, []detail{d}), reportBytes(t, summarise([]result{res}, 0.001))
	for _, b := range [][]byte{row, det, sum} {
		for _, k := range []string{"arrivals", "links", "auc_connections", "auc_cells_and_connections"} {
			if bytes.Contains(b, []byte(`"`+k+`"`)) {
				t.Errorf("%s in a report of a run without arrivals", k)
			}
		}
	}
	if runtime.GOARCH != "amd64" {
		t.Skip("the bytes are those of amd64")
	}
	for _, c := range []struct {
		name string
		b    []byte
		hash string
		size int
	}{
		{"row", row, "3b52030c14524029d27ca923f6b734cf0737a4b1e84546b8632f452f172beb31", 2520},
		{"row without the timing attacks", timingLines.ReplaceAll(row, nil), "289a273e9bd63f9dc32c6dbdd09821df910ba880baacf5958b7389e38f0944ed", 2324},
		{"detail", det, "692c72340be8d0f643a36df8ac7edd8e11b79e488855565e4d6230dac6d1f4f3", 1149},
	} {
		if got := sha(c.b); got != c.hash || len(c.b) != c.size {
			t.Errorf("%s: %s of %d bytes, want %s of %d", c.name, got, len(c.b), c.hash, c.size)
		}
	}
}

func TestArrivalsFlagRefusals(t *testing.T) {
	for _, c := range []struct {
		want string
		args []string
	}{
		{"-arrivals requires -set main, rates or paced", []string{"-set", "mark", "-arrivals", "10s"}},
		{"-arrivals requires -set main, rates or paced", []string{"-set", "cover", "-arrivals", "10s"}},
		{"-arrivals requires -set main, rates or paced", []string{"-set", "conversation", "-arrivals", "0s"}},
		{"-arrivals -1s outside", []string{"-arrivals", "-1s"}},
		{"-arrivals 1m1s outside", []string{"-arrivals", "61s"}},
	} {
		if status, _, stderr, _ := runCommand(t, c.args...); status != 2 || !strings.Contains(stderr, c.want) {
			t.Errorf("%v: status %d, stderr %q, want %q", c.args, status, stderr, c.want)
		}
	}
}

// the rates set over live chains: every row carries the links of its run, and
// the AUC over them is the one of the lags computed again from the row
func TestArrivalsFromTheCommandLine(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a live chain for every variant of the set")
	}
	status, stdout, stderr, dir := runCommand(t, "-set", "rates", "-arrivals", "200ms", "-flows", "3", "-duration", "300ms", "-send", "30ms", "-seed", "3")
	if status != 0 || stderr != "" {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	rows := readNetReport[[]result](t, dir, "correlation-")
	if len(rows) != 8 {
		t.Fatalf("%d rows, want one per variant", len(rows))
	}
	for i, r := range rows {
		if r.Arrivals != "200ms" || len(r.Links) != 3 || r.Connections == nil || r.Both == nil {
			t.Fatalf("row %d: %s", i, encode(t, r))
		}
		var first, last []time.Duration
		for f, links := range r.Links {
			if len(links) != 3 {
				t.Fatalf("row %d, flow %d: %d links", i, f, len(links))
			}
			for h, l := range links {
				if l.Opened == nil || l.Closed != nil {
					t.Fatalf("row %d, flow %d: link %d opened %v, closed %v in a run without a break", i, f, h, l.Opened, l.Closed)
				}
			}
			first, last = append(first, time.Duration(*links[0].Opened)), append(last, time.Duration(*links[2].Opened))
		}
		if want := metrics.AUC(metrics.SetupLagScores(first, last, map[int]int{0: 0, 1: 1, 2: 2})); r.Connections.AUC != want {
			t.Errorf("row %d: AUC over the links %v, the lags of the row give %v", i, r.Connections.AUC, want)
		}
	}
	for _, s := range readNetReport[[]summary](t, dir, "summary-") {
		if s.Arrivals != "200ms" || s.Connections == nil || s.Both == nil {
			t.Errorf("summary line %s", encode(t, s))
		}
	}
	if n := strings.Count(stdout, "  connections "); n != 16 {
		t.Errorf("the attack on connections is printed %d times, want once per run and per summary line:\n%s", n, stdout)
	}
}

func TestLinkTimesInTheReport(t *testing.T) {
	at := int64(5)
	b, err := json.Marshal([]linkTime{{Opened: &at}, {}})
	if err != nil || string(b) != `[{"opened_ns":5,"closed_ns":null},{"opened_ns":null,"closed_ns":null}]` {
		t.Fatalf("%s, %v", b, err)
	}
}
