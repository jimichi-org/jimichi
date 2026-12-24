package main

import (
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
)

var arrivalSets = []string{"main", "rates", "paced"}

// written with -arrivals alone, so every other report keeps its keys: the
// span, when the links of every flow opened and closed, and the attack on
// their openings, alone and together with auc
type arrivalRow struct {
	Arrivals    string       `json:"arrivals,omitempty"`
	Links       [][]linkTime `json:"links,omitempty"`
	Connections *aucOut      `json:"auc_connections,omitempty"`
	Both        *aucOut      `json:"auc_cells_and_connections,omitempty"`
}

// the same over the clean runs of a line
type arrivalSummary struct {
	Arrivals    string     `json:"arrivals,omitempty"`
	Connections *aucSpread `json:"auc_connections,omitempty"`
	Both        *aucSpread `json:"auc_cells_and_connections,omitempty"`
}

// nanoseconds on the clock of the run; a null close is a link the run never
// saw close, whose end is the harness stopping
type linkTime struct {
	Opened *int64 `json:"opened_ns"`
	Closed *int64 `json:"closed_ns"`
}

type aucOut struct {
	AUC  float64 `json:"auc"`
	Low  float64 `json:"ci_low"`
	High float64 `json:"ci_high"`
}

type aucSpread struct {
	Median float64 `json:"median"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
}

func spanOf(cfg lab.Config) string {
	if cfg.Arrivals <= 0 {
		return ""
	}
	return cfg.Arrivals.String()
}

// the openings of the client's link and of the link into the exit are the two
// ends the cells are counted on. Closes are recorded and not scored: a run
// without a break has none before the harness stops it
func (r *result) addConnections(run *lab.Run, cells []metrics.Score, truth map[int]int) {
	r.Arrivals = spanOf(run.Config)
	first, last := make([]time.Duration, len(run.Links)), make([]time.Duration, len(run.Links))
	r.Links = make([][]linkTime, len(run.Links))
	for f, links := range run.Links {
		first[f], last[f] = links[0].Opened(), links[len(links)-1].Opened()
		r.Links[f] = make([]linkTime, len(links))
		for h, l := range links {
			r.Links[f][h].Opened = moment(l.Opened())
			if closed := l.Closed(); closed < run.ReadAt {
				r.Links[f][h].Closed = moment(closed)
			}
		}
	}
	connections := metrics.SetupLagScores(first, last, truth)
	r.Connections = scored(connections, len(first))
	r.Both = scored(metrics.CombineRanks(cells, connections), len(first))
}

func moment(d time.Duration) *int64 {
	if d < 0 {
		return nil
	}
	ns := d.Nanoseconds()
	return &ns
}

func scored(scores []metrics.Score, flows int) *aucOut {
	ci := metrics.BootstrapAUC(scores, flows, 10000, 7)
	if math.IsNaN(ci.Point) || math.IsNaN(ci.Low) || math.IsNaN(ci.High) {
		return nil
	}
	return &aucOut{AUC: ci.Point, Low: ci.Low, High: ci.High}
}

func spreadOf(v []float64) *aucSpread {
	if len(v) == 0 {
		return nil
	}
	return &aucSpread{Median: metrics.Median(v), Min: slices.Min(v), Max: slices.Max(v)}
}

func connectionsNote(r result) string {
	if r.Connections == nil || r.Both == nil {
		return ""
	}
	return fmt.Sprintf("  connections %.3f both %.3f", r.Connections.AUC, r.Both.AUC)
}
