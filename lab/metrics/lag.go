package metrics

import (
	"math"
	"slices"
	"time"
)

const (
	// frames a trace needs before its gaps show the clock of a node
	minTicks = 16
	// periods back the attack looks without knowing the number of nodes
	tickLags = 8
	// ticks on each side of one that say where its grid lies
	gridSpan = 7

	lateUnit  = float64(100 * time.Microsecond)
	lateLimit = 5
	stepLimit = float64(2 * time.Millisecond)
)

// LagScores is the attack on nodes that forward at once: the median time from
// an entry frame to the next exit frame, short for the true pair. In this file
// frames count from the opening of the window, in ascending order; those
// outside [0, window) are not read, and an entry frame without an exit frame
// after it has no lag
func LagScores(entry, exit [][]time.Duration, window time.Duration, truth map[int]int) []Score {
	entry, exit = inside(entry, window), inside(exit, window)
	return scoreEach(len(entry), len(exit), truth, func(i, j int) float64 {
		return 1 / (1 + Median(lagsTo(entry[i], exit[j])))
	})
}

// TickScores is the attack on nodes with clocks: Pearson's r of how late a
// tick is against its grid and how many entry frames could have waited for it
// on the hops-1 clocks before the observed link, each wait under one period
func TickScores(entry, exit [][]time.Duration, window time.Duration, truth map[int]int, hops int) []Score {
	return tickScores(entry, exit, window, truth, hops, minTicks)
}

// TickLagScores is the same question without the number of nodes: the largest
// r over the entry frames of each of the eight periods before a tick
func TickLagScores(entry, exit [][]time.Duration, window time.Duration, truth map[int]int) []Score {
	return tickLagScores(entry, exit, window, truth, minTicks)
}

func tickScores(entry, exit [][]time.Duration, window time.Duration, truth map[int]int, hops, least int) []Score {
	entry = inside(entry, window)
	clocks := clocksOf(inside(exit, window), least)
	return scoreEach(len(entry), len(clocks), truth, func(i, j int) float64 {
		c := clocks[j]
		return Pearson(c.arrived(entry[i], hops-1, 0), c.late)
	})
}

func tickLagScores(entry, exit [][]time.Duration, window time.Duration, truth map[int]int, least int) []Score {
	entry = inside(entry, window)
	clocks := clocksOf(inside(exit, window), least)
	return scoreEach(len(entry), len(clocks), truth, func(i, j int) float64 {
		c, best := clocks[j], math.NaN()
		for lag := 1; lag <= tickLags; lag++ {
			if r := Pearson(c.arrived(entry[i], lag, lag-1), c.steps); math.IsNaN(best) || r > best {
				best = r
			}
		}
		return best
	})
}

// ties and undefined pairs as in ScorePairs
func scoreEach(entries, exits int, truth map[int]int, value func(i, j int) float64) []Score {
	scores := make([]Score, 0, entries*exits)
	for i := range entries {
		for j := range exits {
			v := value(i, j)
			if math.IsNaN(v) {
				v = undefined
			}
			scores = append(scores, Score{Entry: i, Exit: j, Value: math.Round(v*1e9) / 1e9, True: partner(truth, i, j)})
		}
	}
	return scores
}

func inside(traces [][]time.Duration, window time.Duration) [][]time.Duration {
	out := make([][]time.Duration, len(traces))
	for i, frames := range traces {
		lo, _ := slices.BinarySearch(frames, 0)
		hi, _ := slices.BinarySearch(frames, window)
		out[i] = frames[lo:max(lo, hi)]
	}
	return out
}

func lagsTo(entry, exit []time.Duration) []float64 {
	lags := make([]float64, 0, len(entry))
	next := 0
	for _, e := range entry {
		for next < len(exit) && exit[next] < e {
			next++
		}
		if next == len(exit) {
			break
		}
		lags = append(lags, (exit[next] - e).Seconds())
	}
	return lags
}

// the clock of the last node as its frames show it, in nanoseconds, which
// float64 holds exactly; without enough frames all of it is empty
type clock struct {
	ticks  []float64
	period float64
	// how far each tick lies from the grid of its neighbours, and how much the
	// gap before it differs from the period
	late, steps []float64
}

func clocksOf(exit [][]time.Duration, least int) []clock {
	out := make([]clock, len(exit))
	for i, frames := range exit {
		if len(frames) >= least {
			out[i] = clockOf(frames)
		}
	}
	return out
}

func clockOf(frames []time.Duration) clock {
	n := len(frames)
	c := clock{ticks: make([]float64, n), late: make([]float64, n), steps: make([]float64, n)}
	for k, x := range frames {
		c.ticks[k] = float64(x)
	}
	gaps := make([]float64, 0, n)
	for k := 1; k < n; k++ {
		gaps = append(gaps, c.ticks[k]-c.ticks[k-1])
	}
	c.period = Median(gaps)

	drift := make([]float64, n)
	for k, x := range c.ticks {
		drift[k] = x - float64(k)*c.period
	}
	for k := range drift {
		// a median of the neighbours, so that a missed tick moves the grid and
		// does not make every later tick late
		grid := Median(drift[max(0, k-gridSpan):min(n, k+gridSpan+1)])
		c.late[k] = clip((drift[k]-grid)/lateUnit, lateLimit)
		if k > 0 {
			c.steps[k] = clip(gaps[k-1]-c.period, stepLimit)
		}
	}
	return c
}

func clip(v, limit float64) float64 { return max(-limit, min(limit, v)) }

// entry frames in [x - from periods, x - to periods) of every tick x
func (c clock) arrived(entry []time.Duration, from, to int) []float64 {
	out := make([]float64, len(c.ticks))
	lo, hi := 0, 0
	for k, x := range c.ticks {
		for lo < len(entry) && float64(entry[lo]) < x-float64(from)*c.period {
			lo++
		}
		for hi < len(entry) && float64(entry[hi]) < x-float64(to)*c.period {
			hi++
		}
		out[k] = float64(hi - lo)
	}
	return out
}
