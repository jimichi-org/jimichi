package relay

import (
	"errors"
	"fmt"
	"math"
	"os"
	"time"

	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/wire"
)

const (
	// an honest link opens its circuit with its first frame
	DefaultMaxSetupFrames = 8

	// a neighbour on the clock sends one frame per period, so twice that also
	// drains what a stall left behind
	frameHeadroom = 2
	// the least multiple of that pace a rate set by hand may be: what a stall took
	// from the burst is back in four times the stall, at the pace itself never
	frameMargin = 1.25
	// the stall whose whole backlog a link may deliver at once
	frameStall = 30 * time.Second
	// past the two full queues of a direction, the setup and a cell in the hand
	// of each stage; past the backlog of a stall, the ticks right behind it
	frameSlack = 4
)

var errNoCircuit = errors.New("relay: link opened no circuit within its frames")

// CheckFrameRate refuses a link frame rate too close to the pace of a neighbour
// sending on the clock of this period; zero and negative rates pass, being the
// default and the way off
func CheckFrameRate(rate float64, period time.Duration) error {
	if math.IsNaN(rate) || math.IsInf(rate, 0) {
		return fmt.Errorf("%v: want a number of events per second", rate)
	}
	if least := frameMargin * framePace(period); rate > 0 && rate < least {
		// in full: a least rate rounded down would be refused when typed in
		return fmt.Errorf("%v: below %v frames per period of %v, which is %v per second", rate, frameMargin, period, least)
	}
	return nil
}

func framePace(period time.Duration) float64 {
	if period <= 0 {
		return 0
	}
	return 1 / period.Seconds()
}

// without a period a neighbour forwards as cells come, so no rate follows from
// the configuration and the default is off
func frameLimits(cfg Config) (rate, burst float64) {
	rate = pick(cfg.LinkFrameRate, frameHeadroom*framePace(cfg.Period))
	if cfg.LinkFrameBurst > 0 {
		return rate, float64(cfg.LinkFrameBurst)
	}
	queue := cfg.QueueCells
	if queue <= 0 {
		queue = defaultQueueCells
	}
	pace := max(framePace(cfg.Period), rate/frameHeadroom)
	return rate, max(float64(2*queue), math.Ceil(frameStall.Seconds()*pace)) + frameSlack
}

// counts every frame of one link, padding and cells alike; only the goroutine
// that reads the link uses it
type frameGate struct {
	link   *link.Conn
	closed <-chan struct{}
	stats  *Stats
	tokens bucket
	// frames the link may still send before it carries a circuit; negative once
	// it does or when the limit is off
	bare int
	// when a link without a circuit is given up; zero once it carries one or
	// when the setup deadline is off
	setupBy time.Time
}

func (r *Relay) newFrameGate(lc *link.Conn, bare int) *frameGate {
	if bare <= 0 {
		bare = -1
	}
	g := &frameGate{link: lc, stats: &r.stats, tokens: newBucket(r.lim.frameRate, r.lim.frameBurst, time.Now()), bare: bare}
	if r.ctx != nil {
		g.closed = r.ctx.Done()
	}
	return g
}

func (g *frameGate) carriesCircuit() { g.bare, g.setupBy = -1, time.Time{} }

func (g *frameGate) next(cell *wire.Cell) error {
	for {
		if g.bare == 0 {
			return errNoCircuit
		}
		if err := g.link.ReadFrame(cell); err != nil {
			return err
		}
		if g.bare > 0 {
			g.bare--
		}
		if g.tokens.rate > 0 {
			if wait := g.tokens.spend(time.Now()); wait > 0 {
				g.stats.add(&g.stats.SlowedFrames)
				if err := g.hold(wait); err != nil {
					return err
				}
			}
		}
		if !cell.IsPadding() {
			return nil
		}
	}
}

// a link that closes meanwhile ends the wait, so it holds no key longer. The
// socket is not read during it, so the setup deadline has to end it as well
func (g *frameGate) hold(wait time.Duration) error {
	late := false
	if !g.setupBy.IsZero() {
		if left := time.Until(g.setupBy); left < wait {
			wait, late = left, true
		}
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		if late {
			return os.ErrDeadlineExceeded
		}
	case <-g.link.Closed():
	case <-g.closed:
	}
	return nil
}
