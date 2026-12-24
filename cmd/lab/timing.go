package main

import (
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
)

// the attacks on the frame times themselves. They read no window of -bins, so
// every row of a run carries the same values; the two on the lateness of a
// tick are null when the nodes have no clock, and each is null when no pair has
// a score, which as a 0.5 would read as a measured chance. The pairs without a
// score are counted beside the values, null for an attack that did not run
type timingRow struct {
	AUCLag           *float64 `json:"auc_lag"`
	TopOneLag        *float64 `json:"top1_lag"`
	AUCTick          *float64 `json:"auc_tick"`
	AUCTickLag       *float64 `json:"auc_tick_lag"`
	LagUndefined     *int     `json:"lag_undefined_pairs"`
	TickUndefined    *int     `json:"tick_undefined_pairs"`
	TickLagUndefined *int     `json:"tick_lag_undefined_pairs"`
}

// medians over the clean runs of a line that have a value, and how many do
type timingSummary struct {
	AUCLag      *float64 `json:"auc_lag_median"`
	AUCTick     *float64 `json:"auc_tick_median"`
	AUCTickLag  *float64 `json:"auc_tick_lag_median"`
	LagRuns     int      `json:"auc_lag_runs"`
	TickRuns    int      `json:"auc_tick_runs"`
	TickLagRuns int      `json:"auc_tick_lag_runs"`
}

func timingOf(run *lab.Run) timingRow {
	cfg := run.Config
	entry, exit := sinceOrigin(run.Entry, run.Origin), sinceOrigin(run.Exit, run.Origin)
	truth := make(map[int]int, len(entry))
	for i := range entry {
		truth[i] = i
	}
	scored := func(s []metrics.Score) (*float64, *int) {
		n := metrics.UndefinedPairs(s)
		if n == len(s) {
			return nil, &n
		}
		return opt(metrics.AUC(s)), &n
	}
	lag := metrics.LagScores(entry, exit, cfg.Duration, truth)
	var out timingRow
	if out.AUCLag, out.LagUndefined = scored(lag); out.AUCLag != nil {
		out.TopOneLag = opt(metrics.TopOneAccuracy(lag, len(entry)))
	}
	if cfg.RelayPeriod > 0 {
		out.AUCTick, out.TickUndefined = scored(metrics.TickScores(entry, exit, cfg.Duration, truth, cfg.Hops))
		out.AUCTickLag, out.TickLagUndefined = scored(metrics.TickLagScores(entry, exit, cfg.Duration, truth))
	}
	return out
}

func timingMedians(rows []timingRow) timingSummary {
	median := func(field func(timingRow) *float64) (*float64, int) {
		var v []float64
		for _, r := range rows {
			if x := field(r); x != nil {
				v = append(v, *x)
			}
		}
		return opt(metrics.Median(v)), len(v)
	}
	var s timingSummary
	s.AUCLag, s.LagRuns = median(func(r timingRow) *float64 { return r.AUCLag })
	s.AUCTick, s.TickRuns = median(func(r timingRow) *float64 { return r.AUCTick })
	s.AUCTickLag, s.TickLagRuns = median(func(r timingRow) *float64 { return r.AUCTickLag })
	return s
}
