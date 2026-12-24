package metrics_test

import (
	"math"
	"math/rand"
	"slices"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

// clients open at 0, 10 and 20 s and the links into the exit 4 ms after each.
// Within 5 s of a client only its own link opened: the next one is 10 s away
// and the one before is earlier than the client. Without openings no client
// gets an answer
func TestNameOpeningKnownAnswer(t *testing.T) {
	clients, exits := ms(0, 10000, 20000), ms(4, 10004, 20004)
	for i, c := range clients {
		if got := metrics.NameOpening(c, exits, 5*time.Second); got != i {
			t.Errorf("client %d named link %d", i, got)
		}
		if got := metrics.NameOpening(c, nil, 5*time.Second); got != -1 {
			t.Errorf("client %d named link %d without openings", i, got)
		}
		if got := metrics.NameOpening(c, ms(-1, -1, -1), 5*time.Second); got != -1 {
			t.Errorf("client %d named link %d that never opened", i, got)
		}
	}
}

func TestNameOpeningBounds(t *testing.T) {
	for _, c := range []struct {
		name   string
		client int
		exits  []time.Duration
		want   int
	}{
		// 1/(1 + 5) on the edge, one step past it nothing
		{"on the edge", 1000, ms(6000), 0},
		{"past the edge", 1000, ms(6001), -1},
		// a link open before the client is not its own, however close
		{"earlier", 1000, ms(999, 1500), 1},
		{"only earlier", 1000, ms(999), -1},
		// 1/1.002 twice
		{"tied", 1000, ms(1002, 1002), -1},
		// the tie is below the best, 1/1.001
		{"tied below", 1000, ms(1002, 1002, 1001), 2},
		{"no client", -1, ms(0, 1), -1},
	} {
		if got := metrics.NameOpening(ms(c.client)[0], c.exits, 5*time.Second); got != c.want {
			t.Errorf("%s: named %d, want %d", c.name, got, c.want)
		}
	}
}

// the cut at 10.000 s. A close at 10.003 has the lag 0.003 and the score
// 1/1.003 = 0.997, one at 14.000 the lag 4 and 1/5: the first link is named.
// Two closes at 10.003 tie, and a tie names nobody
func TestNameClosingKnownAnswer(t *testing.T) {
	cut := 10 * time.Second
	closed := []time.Duration{10003 * time.Millisecond, -1, 14 * time.Second}
	scores := metrics.CloseLagScores([]time.Duration{cut}, closed, nil)
	if math.Abs(scores[0].Value-1/1.003) > 1e-15 || scores[1].Value != -2 || scores[2].Value != 0.2 {
		t.Errorf("scores %v, want 1/1.003, undefined and 1/5", scores)
	}
	for _, c := range []struct {
		name   string
		closed []time.Duration
		want   int
	}{
		{"first", closed, 0},
		{"tie", ms(10003, 10003), -1},
		{"nothing closed", ms(-1, -1), -1},
		// 2 ms before the cut is nearer than 3 ms after it and not its effect
		{"before the cut", ms(9998, 10003), 1},
		{"past the window", ms(15001), -1},
	} {
		if got := metrics.NameClosing(cut, c.closed, 5*time.Second); got != c.want {
			t.Errorf("%s: named %d, want %d", c.name, got, c.want)
		}
	}
}

// a link open at 0 with a frame every 100 ms up to 1000, a silence limit of
// 300 ms, the event at 1050 and the record read up to 2000
func TestEndSeenKnownAnswer(t *testing.T) {
	steady := func(to int) []time.Duration {
		var out []time.Duration
		for v := 100; v <= to; v += 100 {
			out = append(out, ms(v)...)
		}
		return out
	}
	for _, c := range []struct {
		name          string
		frames        []time.Duration
		closed, until int
		want          int
	}{
		{"goes on", steady(2000), -1, 2000, -1},
		// last frame at 1000, quiet for longer than 300 from 1300 on
		{"falls silent", steady(1000), -1, 2000, 1300},
		// 1000 + 300 is the end of the record: not yet longer than the limit
		{"silence not run out", steady(1000), -1, 1300, -1},
		{"closed", steady(1000), 1053, 2000, 1053},
		// the silence runs out at 1300, before the close at 1500
		{"silent, then closed", steady(1000), 1500, 2000, 1300},
		{"closed after the record", steady(2000), 2500, 2000, -1},
		{"closed before the event", steady(1000), 1049, 2000, -1},
		// silent from 500: the limit ran out at 800, before the event
		{"silent before the event", steady(500), -1, 2000, -1},
		// the pause from 1000 to 1301 is longer than 300, the one to 1300 is not
		{"pause of 301", append(steady(1000), ms(1301, 1400, 1700, 2000)...), -1, 2000, 1300},
		{"pause of 300", append(steady(1000), ms(1300, 1400, 1700, 2000)...), -1, 2000, -1},
		// no frame at all since the opening at 0: ran out at 300
		{"never sent", nil, -1, 2000, -1},
	} {
		got := metrics.EndSeen(c.frames, 0, ms(c.closed)[0], ms(1050)[0], ms(c.until)[0], ms(300)[0])
		if c.want < 0 && got != -1 || c.want >= 0 && got != ms(c.want)[0] {
			t.Errorf("%s: %v, want %v", c.name, got, ms(c.want)[0])
		}
	}
	if got := metrics.EndSeen(nil, ms(1000)[0], -1, ms(1050)[0], ms(2000)[0], ms(300)[0]); got != ms(1300)[0] {
		t.Errorf("opened at 1000 and never sent: %v, want 1.3s", got)
	}
}

// in [1000, 2000]: frames at 1200, 1300 and 1900 leave 200, 100, 600 and 100;
// a link silent after 1200 leaves 200 and 800; one without frames the whole
// second; frames outside and on the ends change nothing
func TestWidestGapKnownAnswer(t *testing.T) {
	lo, hi := ms(1000)[0], ms(2000)[0]
	for _, c := range []struct {
		frames []time.Duration
		want   int
	}{
		{ms(1200, 1300, 1900), 600},
		{ms(1200), 800},
		{nil, 1000},
		{ms(10, 1000, 1200, 1300, 1900, 2000, 5000), 600},
	} {
		if got := metrics.WidestGap(c.frames, lo, hi); got != ms(c.want)[0] {
			t.Errorf("%v: %v, want %d ms", c.frames, got, c.want)
		}
	}
}

// widest gaps before 200, 390, 210 and after 230, 400, 700 ms: they grew by
// 30, 10 and 490, so the third is named although the second had the widest gap
// before; of the equal growths 20, 50, 50 the first is taken; when all shrink
// by 5, 1 and 9 the choice is still forced, the second
func TestNameWidestKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		before, after []time.Duration
		want          int
	}{
		{ms(200, 390, 210), ms(230, 400, 700), 2},
		{ms(100, 100, 200), ms(120, 150, 250), 1},
		{ms(10, 10, 10), ms(5, 9, 1), 1},
		{nil, nil, -1},
		{ms(1, 2), ms(1), -1},
	} {
		if got := metrics.NameWidest(c.before, c.after); got != c.want {
			t.Errorf("%v to %v: named %d, want %d", c.before, c.after, got, c.want)
		}
	}
}

// two circuits, q = 1/2: the other closes in the window half the time, and the
// observer is then right half the time: 1/2 + 1/2 x 1/2 = 3/4. Three: 0, 1 or
// 2 others with 1/4, 1/2, 1/4: 1/4 + 1/2 x 1/2 + 1/4 x 1/3 = 7/12. One circuit
// or no other closing: always. All close: 1/m. A hundred circuits that live a
// day and a window of a minute, q = 1/1440: the series 1 - 99/2 q + 99x98/6 q^2 -
// 99x98x97/24 q^3 + ... = 1 - 0.0343750 + 0.0007798 - 0.0000131 + 0.0000002 =
// 0.966392, so a lone close is still right in 97 cases of 100
func TestLingerShareKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		m    int
		q    float64
		want float64
	}{
		{2, 0.5, 3.0 / 4}, {3, 0.5, 7.0 / 12}, {1, 0.7, 1}, {50, 0, 1}, {4, 1, 1.0 / 4}, {100, 1.0 / 1440, 0.966392},
	} {
		if got := metrics.LingerShare(c.m, c.q); math.Abs(got-c.want) > 1e-6 {
			t.Errorf("%d circuits, q %v: %v, want %v", c.m, c.q, got, c.want)
		}
	}
	for _, c := range []struct {
		m int
		q float64
	}{{100, 1.0 / 1440}, {7, 0.3}, {40, 0.9}} {
		// the definition, summed term by term
		pk, want := math.Pow(1-c.q, float64(c.m-1)), 0.0
		for k := 0; k < c.m; k++ {
			want += pk / float64(k+1)
			pk *= float64(c.m-1-k) / float64(k+1) * c.q / (1 - c.q)
		}
		if got := metrics.LingerShare(c.m, c.q); math.Abs(got-want) > 1e-12 {
			t.Errorf("%d circuits, q %v: %v, summed %v", c.m, c.q, got, want)
		}
	}
	for _, c := range []struct {
		m int
		q float64
	}{{0, 0.5}, {2, -0.1}, {2, 1.1}, {2, math.NaN()}} {
		if got := metrics.LingerShare(c.m, c.q); !math.IsNaN(got) {
			t.Errorf("%d circuits, q %v: %v, want NaN", c.m, c.q, got)
		}
	}
}

func TestLingerMovesEveryCloseByItsOwnDraw(t *testing.T) {
	closed := []time.Duration{100, -1, 100, 7 * time.Second}
	span := 10 * time.Second
	got := metrics.Linger(closed, span, 3)
	if got[1] != -1 || got[0] == got[2] {
		t.Errorf("%v: the undefined close moved or two draws are one", got)
	}
	for i, g := range got {
		if closed[i] >= 0 && (g < closed[i] || g >= closed[i]+span) {
			t.Errorf("close %d moved from %v to %v, outside [0, %v)", i, closed[i], g, span)
		}
	}
	if !slices.Equal(got, metrics.Linger(closed, span, 3)) || slices.Equal(got, metrics.Linger(closed, span, 4)) {
		t.Error("the draws do not follow the seed")
	}
	if none := metrics.Linger(closed, 0, 3); !slices.Equal(none, closed) {
		t.Errorf("no linger moved %v to %v", closed, none)
	}
}

// the soonest close against circuits that end at unrelated moments of a life
// of 20 s, a linger up to 10 s and so q = 1/2, three circuits: the target ends
// x after the cut, uniform in 10 s, and is the soonest when both others miss
// [0, x), (1 - x/20)^2; the mean over x is (1 - (1/2)^3)/(3/2) = 7/12. The
// window of 15 s adds later closes and changes nothing, where a random pick
// among them would have q = 3/4 and (1 - (1/4)^3)/(9/4) = 7/16. 20000 rounds
// within four standard errors, 4 sqrt(7/12 x 5/12/20000) = 0.0139
func TestSoonestCloseMeetsTheClosedForm(t *testing.T) {
	const rounds = 20000
	cut, span, life := time.Minute, 10*time.Second, 20*time.Second
	draws := rand.New(rand.NewSource(12))
	right := 0
	for r := range rounds {
		closed := []time.Duration{cut, 0, 0}
		for i := 1; i < len(closed); i++ {
			closed[i] = cut - span + time.Duration(draws.Int63n(int64(life)))
		}
		if metrics.NameClosing(cut, metrics.Linger(closed, span, int64(r)), span+5*time.Second) == 0 {
			right++
		}
	}
	want := metrics.LingerShare(3, span.Seconds()/life.Seconds())
	if share := float64(right) / rounds; math.Abs(want-7.0/12) > 1e-12 || math.Abs(share-want) > 0.0139 {
		t.Errorf("right in %v of the rounds, closed form %v, want 7/12 within 0.0139", share, want)
	}
}

// the detector over delayed closes agrees with the closed form: the target
// ends at the cut, the other of two circuits with probability 1/2 at the same
// moment, both linger up to 10 s. 3/4 of 20000 rounds within four standard
// errors, 4 sqrt(3/16/20000) = 0.0122
func TestLingerDetectorMeetsTheClosedForm(t *testing.T) {
	const rounds = 20000
	cut, span := time.Second, 10*time.Second
	coin := rand.New(rand.NewSource(11))
	right := 0
	for r := range rounds {
		closed := []time.Duration{cut, -1}
		if coin.Intn(2) == 0 {
			closed[1] = cut
		}
		if metrics.NameClosing(cut, metrics.Linger(closed, span, int64(r)), span) == 0 {
			right++
		}
	}
	if share := float64(right) / rounds; math.Abs(share-metrics.LingerShare(2, 0.5)) > 0.0122 {
		t.Errorf("right in %v of the rounds, want 3/4 within 0.0122", share)
	}
}
