package main

import (
	"fmt"
	"math"
	"time"

	"github.com/jimichi-org/jimichi/internal/sandbox"
	"github.com/jimichi-org/jimichi/relay"
)

// the values below have no meaning under zero. The limits of links, circuits
// and info connections do, which is how each is turned off
func checkValues(cfg config) error {
	for _, d := range []struct {
		name string
		v    time.Duration
		max  time.Duration
	}{
		{"-period", cfg.period, math.MaxInt64},
		{"-delay", cfg.delay, relay.MaxDelay},
		{"-log-every", cfg.logEvery, math.MaxInt64},
	} {
		if d.v < 0 {
			return fmt.Errorf("%s %v: must not be negative; 0 turns it off", d.name, d.v)
		}
		if d.v > d.max {
			return fmt.Errorf("%s %v: must not be above %v", d.name, d.v, d.max)
		}
	}
	for _, n := range []struct {
		name   string
		v, max int
	}{
		{"-queue", cfg.queue, relay.MaxQueueCells},
		{"-setup-cache", cfg.setupCache, relay.MaxSetupCache},
		{"-source-link-burst", cfg.limits.SourceLinkBurst, math.MaxInt},
		{"-source-setup-burst", cfg.limits.SourceSetupBurst, math.MaxInt},
		{"-link-frame-burst", cfg.limits.LinkFrameBurst, math.MaxInt},
	} {
		if n.v < 0 || n.v > n.max {
			return fmt.Errorf("%s %d: want 0, the default, to %d", n.name, n.v, n.max)
		}
	}
	for _, r := range []struct {
		name string
		v    float64
	}{
		{"-source-link-rate", cfg.limits.SourceLinkRate},
		{"-source-setup-rate", cfg.limits.SourceSetupRate},
	} {
		if math.IsNaN(r.v) || math.IsInf(r.v, 0) {
			return fmt.Errorf("%s %v: want a number of events per second", r.name, r.v)
		}
	}
	if err := relay.CheckFrameRate(cfg.limits.LinkFrameRate, cfg.period); err != nil {
		return fmt.Errorf("-link-frame-rate %w", err)
	}
	if _, err := sandbox.ParseLevel(cfg.sandboxFlag); err != nil {
		return fmt.Errorf("-sandbox %w", err)
	}
	return nil
}
