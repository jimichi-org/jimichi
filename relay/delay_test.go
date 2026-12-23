package relay

import (
	"math"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/wire"
)

const levelMean = 33250 * time.Microsecond

// k = r >> 11 and U = (k + 1) / 2^53:
// k = 2^53 - 1 gives U = 1 and -ln U = 0;
// k = 2^52 - 1 gives U = 1/2, 33 250 000 ns x ln 2 = 23 047 143.75, truncated to 23 047 143;
// k = 2^51 - 1 gives U = 1/4, 33 250 000 x 2 ln 2 = 46 094 287.51, truncated to 46 094 287;
// k = 0 gives U = 2^-53, 33 250 000 x 53 ln 2 = 33 250 000 x 36.7368006 = 1 221 498 618.94,
// truncated to 1 221 498 618, the longest wait there is;
// r = 0x7FF has only bits that the shift drops, so it is k = 0 as well
func TestExpDelayKnownValues(t *testing.T) {
	for _, c := range []struct {
		r    uint64
		want time.Duration
	}{
		{(1<<53 - 1) << 11, 0},
		{(1<<52 - 1) << 11, 23047143},
		{(1<<51 - 1) << 11, 46094287},
		{0, 1221498618},
		{0x7FF, 1221498618},
	} {
		if got := expDelay(levelMean, c.r); got != c.want {
			t.Errorf("expDelay(%v, %#x) = %d ns, want %d", levelMean, c.r, got, c.want)
		}
	}
}

func draws(n int, next func() uint64) []float64 {
	out := make([]float64, n)
	for i := range out {
		out[i] = float64(expDelay(levelMean, next())) / float64(levelMean)
	}
	slices.Sort(out)
	return out
}

// largest distance between the empirical distribution of sorted x and 1 - e^-x
func ksExp(x []float64) float64 {
	n := float64(len(x))
	d := 0.0
	for i, v := range x {
		f := 1 - math.Exp(-v)
		d = max(d, f-float64(i)/n, float64(i+1)/n-f)
	}
	return d
}

// largest distance between the empirical distributions of two sorted samples
func ksTwo(a, b []float64) float64 {
	i, j, d := 0, 0, 0.0
	for i < len(a) && j < len(b) {
		v := min(a[i], b[j])
		for i < len(a) && a[i] == v {
			i++
		}
		for j < len(b) && b[j] == v {
			j++
		}
		d = max(d, math.Abs(float64(i)/float64(len(a))-float64(j)/float64(len(b))))
	}
	return d
}

// n = 100 000 draws per source, in units of the mean:
// the mean of Exp(1) is 1 with sd 1, so |mean - 1| <= 5/sqrt(n) = 0.0158;
// P(X > 3) = e^-3 = 0.049787, so |share - e^-3| <= 5 sqrt(0.049787 x 0.950213 / n) = 0.00344;
// KS to Exp(1) at a false alarm of 10^-6 (DKW): sqrt(ln(2/10^-6) / (2n)) = 0.00852;
// KS between two sources at 10^-6: sqrt(ln(2/10^-6) / 2) x sqrt(2/n) = 0.01205.
// the seeded streams are fixed, crypto/rand fails a bound about 10^-6 per check, a few in 10^6 runs
func TestExpDelayDistribution(t *testing.T) {
	const n = 100000
	samples := map[string][]float64{}
	for _, seed := range []byte{1, 2, 3} {
		rng := rand.NewChaCha8([32]byte{seed})
		samples["chacha8-"+strconv.Itoa(int(seed))] = draws(n, rng.Uint64)
	}
	samples["crypto/rand"] = make([]float64, n)
	for i := range samples["crypto/rand"] {
		samples["crypto/rand"][i] = float64(drawDelay(levelMean)) / float64(levelMean)
	}
	slices.Sort(samples["crypto/rand"])

	meanBound := 5 / math.Sqrt(n)
	tail := math.Exp(-3)
	tailBound := 5 * math.Sqrt(tail*(1-tail)/n)
	ksBound := math.Sqrt(math.Log(2/1e-6) / (2 * n))
	pairBound := math.Sqrt(math.Log(2/1e-6)/2) * math.Sqrt(2.0/n)
	names := make([]string, 0, len(samples))
	for name, x := range samples {
		names = append(names, name)
		sum, over := 0.0, 0
		for _, v := range x {
			sum += v
			if v > 3 {
				over++
			}
		}
		if m := sum / n; math.Abs(m-1) > meanBound {
			t.Errorf("%s: mean %.5f of the mean, want within %.4f of 1", name, m, meanBound)
		}
		if s := float64(over) / n; math.Abs(s-tail) > tailBound {
			t.Errorf("%s: share above 3 means %.5f, want within %.5f of %.6f", name, s, tailBound, tail)
		}
		if d := ksExp(x); d > ksBound {
			t.Errorf("%s: KS distance %.5f to the exponential, want at most %.5f", name, d, ksBound)
		}
	}
	slices.Sort(names)
	for i := range names {
		for j := i + 1; j < len(names); j++ {
			if d := ksTwo(samples[names[i]], samples[names[j]]); d > pairBound {
				t.Errorf("KS distance %.5f between %s and %s, want at most %.5f", d, names[i], names[j], pairBound)
			}
		}
	}
}

// arrivals a = 0, 10, 20, 100 ms and draws X = 50, 5, 40, 1 ms:
// due = 50; max(15, 50) = 50, held; max(60, 50) = 60; max(101, 60) = 101.
// waits 50, 40, 40, 1 and one cell held. A FIFO with a pause before each cell
// would give 50, 55, 95, 101, independent waits 50, 15, 60, 101 with the first
// two cells swapped
func TestNextDueKnownSchedule(t *testing.T) {
	base := time.Unix(0, 0)
	ms := time.Millisecond
	at := []time.Duration{0, 10 * ms, 20 * ms, 100 * ms}
	x := []time.Duration{50 * ms, 5 * ms, 40 * ms, ms}
	wantDue := []time.Duration{50 * ms, 50 * ms, 60 * ms, 101 * ms}
	wantHeld := []bool{false, true, false, false}
	var prev time.Time
	for i := range at {
		due, held := nextDue(base.Add(at[i]), prev, x[i])
		if due.Sub(base) != wantDue[i] || held != wantHeld[i] {
			t.Errorf("cell %d: due %v held %v, want %v and %v", i, due.Sub(base), held, wantDue[i], wantHeld[i])
		}
		prev = due
	}
}

func dataCell(t *testing.T, counter uint64) *wire.Cell {
	t.Helper()
	cell, err := wire.NewCell(wire.Header{Kind: wire.KindData, Counter: counter}, make([]byte, wire.BodySize))
	if err != nil {
		t.Fatal(err)
	}
	return cell
}

func scripted(xs ...time.Duration) func() time.Duration {
	i := 0
	return func() time.Duration {
		x := xs[i]
		i++
		return x
	}
}

// the schedule of TestNextDueKnownSchedule on the stage itself: pushes at 0,
// 10, 20 and 100 ms with draws 50, 5, 40 and 1 ms are handed on at 50, 50, 60
// and 101 ms in their order, four cells passed on and one of them held
func TestDelayerScheduleOnFakeClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		start := time.Now()
		var at []time.Duration
		var order []uint64
		stats := &Stats{}
		d := newDelayerWith(scripted(50*ms, 5*ms, 40*ms, ms), 0, stats, nil, countBroken(stats), func(q queued) error {
			h, _ := q.cell.Header()
			at, order = append(at, time.Since(start)), append(order, h.Counter)
			return nil
		})
		for i, gap := range []time.Duration{10 * ms, 10 * ms, 80 * ms, 100 * ms} {
			if !d.push(dataCell(t, uint64(i)), true) {
				t.Fatalf("cell %d refused", i)
			}
			time.Sleep(gap)
		}
		d.close()
		if want := []time.Duration{50 * ms, 50 * ms, 60 * ms, 101 * ms}; !slices.Equal(at, want) {
			t.Errorf("handed on at %v, want %v", at, want)
		}
		if want := []uint64{0, 1, 2, 3}; !slices.Equal(order, want) {
			t.Errorf("handed on in order %v, want %v", order, want)
		}
		if s := stats.Snapshot(); s.Delayed != 4 || s.DelayHeld != 1 || s.Dropped != 0 {
			t.Errorf("delayed %d, held %d, dropped %d; want 4, 1 and 0", s.Delayed, s.DelayHeld, s.Dropped)
		}
	})
}

// a cell waits longer than t if one of the cells ahead still waits then: with
// Poisson arrivals of rate lambda and rho = lambda mu, the count of such cells
// is Poisson with mean rho e^{-t/mu}, so
// P(D <= t) = (1 - e^{-t/mu}) exp(-rho e^{-t/mu}),
// P(held) = 1 - (1 - e^{-rho})/rho,
// E[D]/mu = Ein(rho) + (1 - e^{-rho})/rho with Ein(rho) = sum_{k>=1} (-1)^{k+1} rho^k/(k k!).
// rho = 1: held 1 - (1 - 0.367879) = 0.367879; Ein(1) = 0.796599, E[D]/mu = 0.796599 + 0.632121 = 1.428720;
// P(D > 3mu) = 1 - 0.950213 x exp(-0.049787) = 0.095937.
// rho = 0.16625: held 1 - 0.921296 = 0.078704; Ein = 0.159588, E[D]/mu = 0.159588 + 0.921296 = 1.080884;
// P(D > 3mu) = 1 - 0.950213 x exp(-0.008277) = 0.057620.
// held cells make neighbours dependent, so 10^6 cells are held to 0.005
func TestHeldShareMatchesModel(t *testing.T) {
	const n = 1000000
	for _, c := range []struct {
		rho                   float64
		held, meanWait, over3 float64
	}{
		{1, 0.367879, 1.428720, 0.095937},
		{0.16625, 0.078704, 1.080884, 0.057620},
	} {
		rng := rand.NewChaCha8([32]byte{7})
		gap := time.Duration(float64(levelMean) / c.rho)
		base := time.Unix(0, 0)
		var a time.Duration
		var prev time.Time
		held, over := 0, 0
		sum := 0.0
		for i := 0; i < n; i++ {
			a += expDelay(gap, rng.Uint64())
			at := base.Add(a)
			due, h := nextDue(at, prev, expDelay(levelMean, rng.Uint64()))
			prev = due
			w := float64(due.Sub(at)) / float64(levelMean)
			sum += w
			if h {
				held++
			}
			if w > 3 {
				over++
			}
		}
		for _, got := range []struct {
			name      string
			got, want float64
		}{
			{"held share", float64(held) / n, c.held},
			{"mean wait", sum / n, c.meanWait},
			{"share above 3 means", float64(over) / n, c.over3},
		} {
			if math.Abs(got.got-got.want) > 0.005 {
				t.Errorf("rho %v: %s %.6f, want %.6f within 0.005", c.rho, got.name, got.got, got.want)
			}
		}
	}
}

// the second of three cells fails its write on a link this node closed: one
// cell passed on, the one in the write lost with the teardown and the third
// lost when the stage closes, two in all, and no circuit counted as broken
func TestDelayerTeardownWriteCountsDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		stats := &Stats{}
		calls := 0
		d := newDelayerWith(scripted(10*ms, 10*ms, 10*ms), 0, stats, nil, countBroken(stats), func(queued) error {
			calls++
			if calls == 2 {
				return net.ErrClosed
			}
			return nil
		})
		for i := 0; i < 3; i++ {
			if !d.push(dataCell(t, uint64(i)), true) {
				t.Fatalf("cell %d refused", i)
			}
		}
		time.Sleep(50 * ms)
		d.close()
		if s := stats.Snapshot(); s.Delayed != 1 || s.Dropped != 2 || s.Broken != 0 || calls != 2 {
			t.Errorf("delayed %d, dropped %d, broken %d after %d writes; want 1, 2, 0 and 2", s.Delayed, s.Dropped, s.Broken, calls)
		}
	})
}

func TestNewRefusesDelayOutOfRange(t *testing.T) {
	p := c25519.New()
	priv, pub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Release()
	for _, c := range []struct {
		delay time.Duration
		ok    bool
	}{
		{-time.Nanosecond, false},
		{0, true},
		{MaxDelay, true},
		{MaxDelay + time.Nanosecond, false},
	} {
		r, err := New(Config{Provider: p, StaticPriv: priv, StaticPub: pub, Delay: c.delay})
		if (err == nil) != c.ok {
			t.Errorf("New with a delay of %v: %v", c.delay, err)
		}
		if r != nil {
			r.Close()
		}
	}
}

// without the measure there is no stage on any circuit, paced or not, and
// nothing is counted as delayed
func TestZeroDelayBuildsNoStage(t *testing.T) {
	for _, period := range []time.Duration{0, 20 * time.Millisecond} {
		exit := serveRelay(t, Config{Period: period, Deliver: echo})
		middle := serveRelay(t, Config{Period: period})
		entry := serveRelay(t, Config{Period: period})
		cl := dialChain(t, []*served{entry, middle, exit}, client.Config{})
		roundTrip(t, cl)
		for name, s := range map[string]*served{"entry": entry, "middle": middle, "exit": exit} {
			s.r.mu.Lock()
			n := len(s.r.circuits)
			for _, c := range s.r.circuits {
				if c.fwdDelay != nil || c.bwdDelay != nil {
					t.Errorf("period %v: %s built a delay stage without a delay", period, name)
				}
			}
			s.r.mu.Unlock()
			if n != 1 {
				t.Errorf("period %v: %s holds %d circuits, want 1", period, name, n)
			}
			if d := s.r.stats.Snapshot().Delayed; d != 0 {
				t.Errorf("period %v: %s delayed %d cells", period, name, d)
			}
		}
	}
}

func BenchmarkDelayDraw(b *testing.B) {
	for b.Loop() {
		_ = drawDelay(levelMean)
	}
}

// a handoff that fails for any reason but a teardown closes the stage's link
// and counts the circuit once; cells pushed after that are lost to the teardown
// that follows, so the stage takes them as dropped instead of refusing them
// into a second break
func TestDelayerFailedHandoffCountsTheCircuitOnce(t *testing.T) {
	p, _, _ := pacedPipe(t, time.Hour, 2)
	stats := &Stats{}
	d := newDelayerWith(func() time.Duration { return 0 }, 2, stats, p.out, countBroken(stats), func(queued) error { return errQueueFull })
	if !d.push(dataCell(t, 0), true) {
		t.Fatal("the stage refused its first cell")
	}
	select {
	case <-d.done:
	case <-time.After(3 * time.Second):
		t.Fatal("the stage kept running after a failed handoff")
	}
	const after = 5
	for i := 1; i <= after; i++ {
		if !d.push(dataCell(t, uint64(i)), true) {
			t.Fatalf("cell %d refused after the stage stopped", i)
		}
	}
	d.close()
	if s := stats.Snapshot(); s.Broken != 1 || s.Dropped != after || s.Delayed != 0 {
		t.Errorf("broken %d, dropped %d, delayed %d; want 1, %d and 0", s.Broken, s.Dropped, s.Delayed, after)
	}
}
