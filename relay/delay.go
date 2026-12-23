package relay

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	"sync"
	"time"

	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/wire"
)

// five stages of this mean still answer within conversation.DefaultReplyTimeout
const MaxDelay = 400 * time.Millisecond

type arrival struct {
	q  queued
	at time.Time
}

// holds every data cell of one circuit and direction for an exponential time,
// never letting it pass the cell ahead
type delayer struct {
	sample func() time.Duration
	queue  chan arrival
	hand   func(queued) error
	out    *link.Conn
	stop   chan struct{}
	done   chan struct{}
	once   sync.Once
	stats  *Stats
	broke  func()
}

func expDelay(mean time.Duration, r uint64) time.Duration {
	// u in (0, 1] keeps the log finite, so no wait exceeds 53 ln 2 means
	u := float64(r>>11+1) / (1 << 53)
	return time.Duration(float64(mean) * -math.Log(u))
}

func nextDue(at, prev time.Time, x time.Duration) (due time.Time, held bool) {
	due = at.Add(x)
	// a cell never leaves before the one ahead: the next relay takes counters only in turn
	if due.Before(prev) {
		return prev, true
	}
	return due, false
}

// unpredictable draws are the measure itself, so a node takes no seed
func drawDelay(mean time.Duration) time.Duration {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return expDelay(mean, binary.BigEndian.Uint64(b[:]))
}

func newDelayer(mean time.Duration, size int, stats *Stats, out *link.Conn, broke func(), hand func(queued) error) *delayer {
	return newDelayerWith(func() time.Duration { return drawDelay(mean) }, size, stats, out, broke, hand)
}

func newDelayerWith(sample func() time.Duration, size int, stats *Stats, out *link.Conn, broke func(), hand func(queued) error) *delayer {
	if size <= 0 {
		size = defaultQueueCells
	}
	d := &delayer{
		sample: sample,
		queue:  make(chan arrival, size),
		hand:   hand,
		out:    out,
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
		stats:  stats,
		broke:  broke,
	}
	go d.run()
	return d
}

// a full queue refuses the cell and the caller closes the circuit, as with a
// full pacer
func (d *delayer) push(cell *wire.Cell, forwarded bool) bool {
	select {
	case <-d.done:
		// a stage stops early only on a failed handoff, after which its link is
		// closed and the circuit counted unless a teardown was under way: a
		// refusal here would count it again
		d.stats.add(&d.stats.Dropped)
		return true
	default:
	}
	select {
	case d.queue <- arrival{q: queued{cell: cell, forwarded: forwarded}, at: time.Now()}:
		return true
	default:
		return false
	}
}

func (d *delayer) run() {
	defer close(d.done)
	var prev time.Time
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		var a arrival
		select {
		case <-d.stop:
			return
		case a = <-d.queue:
		}
		due, held := nextDue(a.at, prev, d.sample())
		prev = due
		if timer == nil {
			timer = time.NewTimer(time.Until(due))
		} else {
			timer.Reset(time.Until(due))
		}
		select {
		case <-d.stop:
			d.stats.add(&d.stats.Dropped)
			return
		case <-timer.C:
		}
		if err := d.hand(a.q); err != nil {
			d.stats.timeout(err)
			// a link that this node or the neighbour closed belongs to a teardown
			// under way: the cell is lost as it would be without the stage
			if lostToTeardown(err) {
				d.stats.add(&d.stats.Dropped)
				return
			}
			d.broke()
			_ = d.out.Close()
			return
		}
		d.stats.add(&d.stats.Delayed)
		if held {
			d.stats.add(&d.stats.DelayHeld)
		}
	}
}

// safe on a nil delayer, which is what a circuit without the measure holds
func (d *delayer) close() {
	if d == nil {
		return
	}
	d.once.Do(func() { close(d.stop) })
	<-d.done
	for {
		select {
		case <-d.queue:
			d.stats.add(&d.stats.Dropped)
		default:
			return
		}
	}
}
