package main

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/lab"
)

// two flows, frames in ms from the opening of the window, which is 100 ms on
// the clock of the traces; each trace also has a setup frame before it and one
// frame after the window
func timedRun(duration time.Duration, entry, exit [2][]time.Duration) *lab.Run {
	start, origin := time.Now(), 100*time.Millisecond
	traces := func(frames [2][]time.Duration) []*lab.Trace {
		var out []*lab.Trace
		for _, f := range frames {
			moments := []time.Duration{origin - 10*time.Millisecond}
			for _, x := range f {
				moments = append(moments, origin+x)
			}
			out = append(out, traceAt(start, append(moments, origin+duration+time.Millisecond)...))
		}
		return out
	}
	return &lab.Run{
		Config: lab.Config{Hops: 3, Flows: 2, Duration: duration, Suite: jcrypto.SuiteC25519, Payload: 128},
		Entry:  traces(entry), Exit: traces(exit), EntryBack: traces([2][]time.Duration{}), ExitBack: traces([2][]time.Duration{}),
		Sent: 2, Origin: origin,
	}
}

// one message per flow, at 850 and 350 ms, against 20 ticks of 100 ms of which
// tick 10 of flow 0 and tick 5 of flow 1 are 50 us late
func clockedRun() *lab.Run {
	var exit [2][]time.Duration
	for f, late := range []int{10, 5} {
		for k := range 20 {
			x := time.Duration(100*k) * time.Millisecond
			if k == late {
				x += 50 * time.Microsecond
			}
			exit[f] = append(exit[f], x)
		}
	}
	run := timedRun(2*time.Second, [2][]time.Duration{msDurations(850), msDurations(350)}, exit)
	run.Config.RelayPeriod = 100 * time.Millisecond
	return run
}

func ip(n int) *int { return &n }

func same(got *float64, want *float64) bool {
	return got == nil && want == nil || got != nil && want != nil && nearly(*got, *want)
}

// Forwarding 5 ms after the entry: true lags 5 ms, false medians 105 ms (as in
// TestLagScoresNameTheConstantLag), AUC and top-1 of the lag 1; no clock, so
// no attack on its ticks.
// With clocks: every message is 50 ms before the next tick of either exit, so
// the lag ties all pairs, AUC 0.5 and top-1 0.5. At three nodes the message of
// flow 0 could ride ticks 9 and 10 and that of flow 1 ticks 4 and 5: each true
// pair holds the late tick, r = 0.45/sqrt(0.4275), no false one does, r =
// -0.05/sqrt(0.4275): AUC 1. At two nodes they could ride ticks 9 and 4 alone,
// no pair holds a late tick, all tie: 0.5. Over eight lags message 0 reaches
// ticks 9 to 16 and message 1 ticks 4 to 11: both true pairs and message 1
// against exit 0 see the step of +50 us, 1/sqrt(1.9), message 0 against exit 1
// sees none, 0. Four true-false pairs, two ties and two wins: 3/4
// Half the pairs undefined: entries at 100 and 300, exits at 150 and 200. Flow
// 0 has the lags 50 and 100, flow 1 no exit after its entry: two of the four
// pairs undefined. True 1/1.05 and undefined against false 1/1.1 and undefined:
// two wins, a loss and a tie, 2.5/4; top-1 one hit and one of two tied, 0.75
func TestTimingAttacksKnownAnswer(t *testing.T) {
	forwarded := func(period time.Duration, net lab.Network) *lab.Run {
		run := timedRun(400*time.Millisecond, [2][]time.Duration{msDurations(50, 60, 250), msDurations(150, 350, 360)},
			[2][]time.Duration{msDurations(55, 65, 255), msDurations(155, 355, 365)})
		run.Config.RelayPeriod, run.Config.Net = period, net
		return run
	}
	twoNodes := clockedRun()
	twoNodes.Config.Hops = 2
	for _, c := range []struct {
		name string
		run  *lab.Run
		want timingRow
	}{
		{"forwarded at once", forwarded(0, lab.Network{}), timingRow{fp(1), fp(1), nil, nil, ip(0), nil, nil}},
		// the exit is read from the opening of the window, not a delay later
		{"under a profile", forwarded(0, netProfile(t, "wan30").Network), timingRow{fp(1), fp(1), nil, nil, ip(0), nil, nil}},
		// three ticks show no clock: every pair undefined, no figure
		{"too few ticks", forwarded(time.Second, lab.Network{}), timingRow{fp(1), fp(1), nil, nil, ip(0), ip(4), ip(4)}},
		// no exit frame after an entry frame, no lag
		{"exits before entries", timedRun(400*time.Millisecond, [2][]time.Duration{msDurations(300), msDurations(350)},
			[2][]time.Duration{msDurations(100), msDurations(200)}), timingRow{LagUndefined: ip(4)}},
		{"half the pairs undefined", timedRun(400*time.Millisecond, [2][]time.Duration{msDurations(100), msDurations(300)},
			[2][]time.Duration{msDurations(150), msDurations(200)}), timingRow{fp(0.625), fp(0.75), nil, nil, ip(2), nil, nil}},
		{"clocks", clockedRun(), timingRow{fp(0.5), fp(0.5), fp(1), fp(0.75), ip(0), ip(0), ip(0)}},
		{"clocks of two nodes", twoNodes, timingRow{fp(0.5), fp(0.5), fp(0.5), fp(0.75), ip(0), ip(0), ip(0)}},
	} {
		got := timingOf(c.run)
		if !same(got.AUCLag, c.want.AUCLag) || !same(got.TopOneLag, c.want.TopOneLag) || !same(got.AUCTick, c.want.AUCTick) || !same(got.AUCTickLag, c.want.AUCTickLag) {
			t.Errorf("%s: %s, want %s", c.name, encode(t, got), encode(t, c.want))
		}
		if !reflect.DeepEqual([]*int{got.LagUndefined, got.TickUndefined, got.TickLagUndefined}, []*int{c.want.LagUndefined, c.want.TickUndefined, c.want.TickLagUndefined}) {
			t.Errorf("%s: undefined pairs in %s, want %s", c.name, encode(t, got), encode(t, c.want))
		}
	}
}

// clean runs with 0.6, 1 and 0.8 for the lag, 0.4, 0.5 and 0.7 for the tick
// and 0.3 and 0.5 over eight lags in the two that have it: medians 0.8, 0.5
// and 0.4 over 3, 3 and 2 runs. The broken run with 0 stays out, and the
// flagged one with 1 out of the unflagged part: 0.7, 0.55 and 0.3 over 2, 2
// and 1
func TestSummaryOfTheTimingAttacks(t *testing.T) {
	var rows []result
	for i, v := range []timingRow{
		{AUCLag: fp(0.6), AUCTick: fp(0.4)}, {AUCLag: fp(1), AUCTick: fp(0.5), AUCTickLag: fp(0.5)},
		{AUCLag: fp(0.8), AUCTick: fp(0.7), AUCTickLag: fp(0.3)}, {AUCLag: fp(0), AUCTick: fp(0), AUCTickLag: fp(0)},
	} {
		r := loadRow("relay-70ms", 0.5, i == 1)
		r.Flows, r.timingRow = 2, v
		if i == 3 {
			r.BrokenFlows = 1
		}
		rows = append(rows, r)
	}
	s := summarise(rows, 0.001)[0]
	for _, c := range []struct {
		name      string
		got, want timingSummary
	}{
		{"line", s.timingSummary, timingSummary{fp(0.8), fp(0.5), fp(0.4), 3, 3, 2}},
		{"unflagged", s.Unflagged.timingSummary, timingSummary{fp(0.7), fp(0.55), fp(0.3), 2, 2, 1}},
	} {
		if !same(c.got.AUCLag, c.want.AUCLag) || !same(c.got.AUCTick, c.want.AUCTick) || !same(c.got.AUCTickLag, c.want.AUCTickLag) ||
			c.got.LagRuns != c.want.LagRuns || c.got.TickRuns != c.want.TickRuns || c.got.TickLagRuns != c.want.TickLagRuns {
			t.Errorf("%s: %s, want %s", c.name, encode(t, c.got), encode(t, c.want))
		}
	}
	var out strings.Builder
	printSummary(&out, []summary{s}, false)
	if !strings.Contains(out.String(), "  lag auc 0.800") {
		t.Errorf("printed:\n%s", out.String())
	}
}

func TestTimingFieldNames(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
	}{
		{timingRow{}, "auc_lag top1_lag auc_tick auc_tick_lag lag_undefined_pairs tick_undefined_pairs tick_lag_undefined_pairs"},
		{timingSummary{}, "auc_lag_median auc_tick_median auc_tick_lag_median auc_lag_runs auc_tick_runs auc_tick_lag_runs"},
	} {
		if got := jsonKeys(c.v); !slices.Equal(got, strings.Fields(c.want)) {
			t.Errorf("%T: %v, want %s", c.v, got, c.want)
		}
	}
	// a run that was never set up has no value, and a zero would be one
	failed := string(reportBytes(t, setupFailedResult(lab.Config{Suite: jcrypto.SuiteC25519, RelayPeriod: time.Second}, "relay-70ms", time.Second)))
	for _, k := range jsonKeys(timingRow{}) {
		if !strings.Contains(failed, `"`+k+`": null`) {
			t.Errorf("%s of a run without flows is not null:\n%s", k, failed)
		}
	}
}

// the paced set over the clocked traces: both windows of a run carry the same
// values, those of TestTimingAttacksKnownAnswer, and the two on the ticks
// only at the levels where the nodes have clocks
func TestTimingAttacksThroughTheCommand(t *testing.T) {
	(&standIn{}).install(t)
	execute = func(cfg lab.Config) (*lab.Run, error) {
		run := clockedRun()
		run.Config.RelayPeriod, run.Config.Seed = cfg.RelayPeriod, cfg.Seed
		return run, nil
	}
	status, stdout, stderr, dir := runCommand(t, "-set", "paced", "-flows", "2", "-bins", "10ms,100ms")
	if status != 0 {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	rows := readNetReport[[]result](t, dir, "correlation-")
	lines := readNetReport[[]summary](t, dir, "summary-")
	if len(rows) != 16 || len(lines) != 16 {
		t.Fatalf("%d rows and %d lines, want 8 levels at 2 windows", len(rows), len(lines))
	}
	for i, r := range rows {
		want, ticks := timingRow{fp(0.5), fp(0.5), nil, nil, ip(0), nil, nil}, 0
		if strings.HasPrefix(r.Traffic, "relay-") || strings.HasPrefix(r.Traffic, "both-") {
			want.AUCTick, want.AUCTickLag, want.TickUndefined, want.TickLagUndefined = fp(1), fp(0.75), ip(0), ip(0)
			ticks = 1
		}
		if !reflect.DeepEqual(r.timingRow, want) {
			t.Errorf("%s at %s: %s, want %s", r.Traffic, r.Bin, encode(t, r.timingRow), encode(t, want))
		}
		if s := lines[i].timingSummary; !reflect.DeepEqual(s, timingSummary{want.AUCLag, want.AUCTick, want.AUCTickLag, 1, ticks, ticks}) {
			t.Errorf("summary of %s at %s: %s", r.Traffic, r.Bin, encode(t, s))
		}
	}
	if n := strings.Count(stdout, "  lag auc 0.500"); n != 16 {
		t.Errorf("the lag is printed on %d lines of the summary, want 16:\n%s", n, stdout)
	}
}
