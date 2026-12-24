package metrics

import (
	"math"
	"math/rand"
	"time"
)

// NameOpening is the detector of openings: the one link that opened soonest
// after the client's within the window, by SetupLagScores, or -1 when none did
// or the soonest is not one
func NameOpening(client time.Duration, opened []time.Duration, window time.Duration) int {
	return named(SetupLagScores([]time.Duration{client}, within(opened, client, window), nil))
}

// NameClosing is the detector of closings: the one link that ended soonest
// after the cut within the window, by CloseLagScores, or -1
func NameClosing(cut time.Duration, closed []time.Duration, window time.Duration) int {
	return named(CloseLagScores([]time.Duration{cut}, within(closed, cut, window), nil))
}

func named(scores []Score) int { return BestMatches(scores, 1, 0)[0] }

// what came before the event or after the window is not its effect
func within(moments []time.Duration, from, window time.Duration) []time.Duration {
	out := make([]time.Duration, len(moments))
	for i, m := range moments {
		out[i] = -1
		if from >= 0 && m >= from && m-from <= window {
			out[i] = m
		}
	}
	return out
}

// EndSeen is the end of a link as its observer reads it at or after from: its
// close, or the moment a silence has lasted longer than limit, whichever comes
// first, and -1 without either up to until. An end before from is not one after
func EndSeen(frames []time.Duration, opened, closed, from, until, limit time.Duration) time.Duration {
	if closed >= 0 && closed < from {
		return -1
	}
	end, last := time.Duration(-1), until
	if closed >= 0 && closed <= until {
		end, last = closed, closed
	}
	quiet := opened + limit
	for _, f := range frames {
		if f >= last {
			break
		}
		if quiet >= from && quiet < f {
			return quiet
		}
		quiet = f + limit
	}
	if quiet >= from && quiet < last {
		return quiet
	}
	return end
}

// WidestGap is the longest stretch of [lo, hi] without a frame inside it, the
// ends counted as frames, so a link that fell silent shows up to hi
func WidestGap(frames []time.Duration, lo, hi time.Duration) time.Duration {
	var widest time.Duration
	last := lo
	for _, f := range frames {
		if f <= lo || f >= hi {
			continue
		}
		widest = max(widest, f-last)
		last = f
	}
	return max(widest, hi-last)
}

// NameWidest is the detector of frames, a forced choice: the link whose widest
// gap grew the most over the event. It takes the first of equal ones, so the
// caller gives the links in a random order; -1 without links
func NameWidest(before, after []time.Duration) int {
	if len(before) != len(after) {
		return -1
	}
	best := -1
	for i := range before {
		if best < 0 || after[i]-before[i] > after[best]-before[best] {
			best = i
		}
	}
	return best
}

// Linger is the model of a delayed close: every recorded close moves by its
// own uniform draw of [0, span), an undefined one stays undefined
func Linger(closed []time.Duration, span time.Duration, seed int64) []time.Duration {
	draws := rand.New(rand.NewSource(seed))
	out := make([]time.Duration, len(closed))
	for i, c := range closed {
		out[i] = c
		if span <= 0 {
			continue
		}
		if at := time.Duration(draws.Int63n(int64(span))); c >= 0 {
			out[i] = c + at
		}
	}
	return out
}

// LingerShare is how often the observer of a delayed close is right when each
// of the other circuits-1 closes in his window with probability q and he
// takes one of the closes at random: the mean of 1/(1+K), K binomial. With q
// the longest linger over the life of a circuit it is also the share of the
// soonest close, whatever his window: the target ends within the linger at a
// uniform moment, so every close up to that moment is as likely to be its own
func LingerShare(circuits int, q float64) float64 {
	switch {
	case circuits < 1 || !(q >= 0 && q <= 1):
		return math.NaN()
	case q == 0:
		return 1
	}
	m := float64(circuits)
	// 1 - (1-q)^m without the loss of a small q
	return -math.Expm1(m*math.Log1p(-q)) / (m * q)
}
