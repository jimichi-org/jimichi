package main

import (
	"errors"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"github.com/jimichi-org/jimichi/relay"
)

// what a node tells about the traffic it carried; the zero mode tells nothing
type counterMode int

const (
	countersOff counterMode = iota
	countersCoarse
	countersExact
)

func (m counterMode) String() string {
	switch m {
	case countersCoarse:
		return "coarse"
	case countersExact:
		return "exact"
	}
	return "off"
}

func (m *counterMode) Set(s string) error {
	for _, known := range []counterMode{countersOff, countersCoarse, countersExact} {
		if s == known.String() {
			*m = known
			return nil
		}
	}
	return errors.New("want off, coarse or exact")
}

const (
	coarsePeriod = 24 * time.Hour
	coarseSample = time.Minute
	// circuits open at one moment, not set up over the period: one client that
	// rebuilds its circuit all day sets up many and holds one
	minCircuits = 128
	// the first bin is all below it, and every next one is binFactor times as wide
	firstBin  = 128
	binFactor = 4
)

func bin(v uint64) string {
	if v < firstBin {
		return fmt.Sprintf("0-%d", firstBin-1)
	}
	low := uint64(firstBin)
	for v/binFactor >= low {
		low *= binFactor
	}
	// the last bin starts at 2^63: there the product wraps to 0 and the bin ends
	// at the largest value
	return fmt.Sprintf("%d-%d", low, low*binFactor-1)
}

type traffic struct {
	// padding and cells in one sum: apart they give the share of real cells
	frames          uint64
	refused, broken uint64
}

func trafficOf(s relay.Counters, refusedInfo uint64) traffic {
	return traffic{
		frames: s.Forwarded + s.Padding,
		refused: s.RefusedLinks + s.RefusedBusy + s.RefusedSource + s.RefusedRate + s.RefusedSetups +
			s.RefusedNoCircuit + s.RefusedExtend + refusedInfo,
		broken: s.Broken,
	}
}

// bins of one whole period; all but circuits are empty when too few were open
// at any sample of it
type coarseReport struct {
	circuits, frames, refused, broken string
}

func (r *coarseReport) fields() map[string]any {
	out := map[string]any{"period": coarsePeriod.String(), "circuits": r.circuits}
	if r.frames != "" {
		out["frames"], out["refused"], out["broken"] = r.frames, r.refused, r.broken
	}
	return out
}

func (r *coarseReport) line() string {
	line := fmt.Sprintf("counters period=%v circuits=%s", coarsePeriod, r.circuits)
	if r.frames != "" {
		line += fmt.Sprintf(" frames=%s refused=%s broken=%s", r.frames, r.refused, r.broken)
	}
	return line
}

type coarseCounters struct {
	since time.Time
	from  traffic
	// the fewest circuits open since then: the sums cover the whole period, so
	// one busy minute must not tell them for the quiet ones. A node starts with
	// none, and its first period never tells more than that
	fewest int
	// /stats serves this and nothing newer: bins of the running period, polled
	// often, would show the moment a sum crosses an edge
	last atomic.Pointer[coarseReport]
}

// the report of a period that has just ended, nil within one
func (c *coarseCounters) sample(now time.Time, open int, total traffic) *coarseReport {
	c.fewest = min(c.fewest, open)
	if now.Sub(c.since) < coarsePeriod {
		return nil
	}
	r := &coarseReport{circuits: bin(uint64(c.fewest))}
	if c.fewest >= minCircuits {
		r.frames = bin(total.frames - c.from.frames)
		r.refused = bin(total.refused - c.from.refused)
		r.broken = bin(total.broken - c.from.broken)
	}
	c.since, c.from, c.fewest = now, total, open
	c.last.Store(r)
	return r
}

func (n *node) keepCoarse(r *relay.Relay, stop <-chan struct{}, logger *log.Logger) {
	t := time.NewTicker(coarseSample)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if ended := n.coarse.sample(time.Now(), r.OpenCircuits(), trafficOf(r.Stats().Snapshot(), n.infoRefused.Load())); ended != nil {
				logger.Print(ended.line())
			}
		case <-stop:
			return
		}
	}
}
