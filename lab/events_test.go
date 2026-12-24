package lab

import (
	"reflect"
	"slices"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
)

func shortEvents(cut Cut) EventsConfig {
	return EventsConfig{Clients: 4, Cut: cut, Seed: 3, Period: 40 * time.Millisecond, Rate: 50 * time.Millisecond,
		Arrivals: 300 * time.Millisecond, Settle: 3 * time.Second, Before: 200 * time.Millisecond, Spread: 100 * time.Millisecond, After: 2500 * time.Millisecond}
}

func linksOf(links []EventLink, flow int) []EventLink {
	var out []EventLink
	for _, l := range links {
		if l.Flow == flow {
			out = append(out, l)
		}
	}
	return out
}

// the cut of either end closes every link of the target's circuit after it and
// none of another client, and the client comes back over links of its own. The
// links of a flow open from the client on, which holds only if the address
// dialled names the flow
func TestEventsCutEndsOneCircuit(t *testing.T) {
	for _, cut := range []Cut{CutClient, CutExit} {
		run, err := ExecuteEvents(shortEvents(cut))
		if err != nil {
			t.Fatal(err)
		}
		if !run.Ready || run.At < 0 || run.Refused != 0 || run.Broken != 0 || len(run.Links) != 3 {
			t.Fatalf("cut %d: ready %v, event %v, refused %d, broken %d, %d hops", cut, run.Ready, run.At, run.Refused, run.Broken, len(run.Links))
		}
		for f := range 4 {
			for hop := range run.Links {
				links := linksOf(run.Links[hop], f)
				if len(links) == 0 {
					t.Fatalf("cut %d: client %d has no link %d", cut, f, hop)
				}
				first := links[0]
				if hop > 0 {
					if before := linksOf(run.Links[hop-1], f)[0]; first.Opened < before.Opened {
						t.Errorf("cut %d: client %d opened link %d at %v, the one before at %v", cut, f, hop, first.Opened, before.Opened)
					}
				}
				if f != run.Target {
					if len(links) != 1 || first.Closed >= 0 {
						t.Errorf("cut %d: client %d, not the target, has %d links into hop %d, the first closed at %v", cut, f, len(links), hop, first.Closed)
					}
					continue
				}
				if first.Closed < run.At || first.Closed > run.At+time.Second {
					t.Errorf("cut %d at %v: link %d of the target closed at %v", cut, run.At, hop, first.Closed)
				}
				if len(links) != 2 || links[1].Closed >= 0 || links[1].Opened <= first.Closed {
					t.Errorf("cut %d: the target did not come back over one new link into hop %d: %d links", cut, hop, len(links))
				}
				if n := len(first.Frames); n == 0 || first.Frames[n-1] > first.Closed {
					t.Errorf("cut %d: link %d of the target has %d frames, the last after its close", cut, hop, n)
				}
			}
		}
		if run.Rebuilds != 1 {
			t.Errorf("cut %d: %d rebuilds, want the target's", cut, run.Rebuilds)
		}
	}
}

func TestEventsShamClosesNothing(t *testing.T) {
	run, err := ExecuteEvents(shortEvents(CutNone))
	if err != nil {
		t.Fatal(err)
	}
	if !run.Ready || run.At < 0 || run.Rebuilds != 0 {
		t.Fatalf("ready %v, event %v, %d rebuilds", run.Ready, run.At, run.Rebuilds)
	}
	for hop, links := range run.Links {
		if len(links) != 4 {
			t.Errorf("%d links into hop %d, want one per client", len(links), hop)
		}
		for _, l := range links {
			if l.Closed >= 0 {
				t.Errorf("client %d: link into hop %d closed at %v", l.Flow, hop, l.Closed)
			}
		}
	}
}

// the runs of a block share arrivals, target and moment whatever their cut,
// and the moment lies in its span: with the defaults 18 to 28 s
func TestEventsPlanLeavesTheCutOut(t *testing.T) {
	targets := map[int]bool{}
	for seed := range int64(40) {
		cfg := EventsConfig{Seed: Derive(1, uint64(seed))}.WithDefaults()
		sham := planEvents(cfg)
		cfg.Cut = CutExit
		cut := planEvents(cfg)
		if sham.target != cut.target || sham.event != cut.event || !slices.Equal(sham.arrivals, cut.arrivals) {
			t.Fatalf("seed %d: %+v without a cut, %+v with one", seed, sham, cut)
		}
		if sham.event < 18*time.Second || sham.event >= 28*time.Second {
			t.Errorf("seed %d: the event at %v", seed, sham.event)
		}
		for _, a := range sham.arrivals {
			if a < 0 || a >= 10*time.Second {
				t.Errorf("seed %d: an arrival at %v", seed, a)
			}
		}
		targets[sham.target] = true
	}
	if len(targets) != 6 {
		t.Errorf("40 seeds took %d of 6 targets", len(targets))
	}
}

// circuits that are not up in time leave a run without an event, not an error
func TestEventsRunThatIsNotReady(t *testing.T) {
	cfg := shortEvents(CutClient)
	cfg.Settle = time.Nanosecond
	cfg.Arrivals = time.Nanosecond
	run, err := ExecuteEvents(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if run.Ready || run.At != -1 {
		t.Errorf("ready %v with the event at %v", run.Ready, run.At)
	}
}

// links that settle past the deadline are late however the checks fall: the
// second case is asked in time and answered yes 20 ms after it
func TestEventsLinksSettledLate(t *testing.T) {
	for _, c := range []struct {
		name    string
		by      time.Duration
		settled func() bool
		want    bool
	}{
		{"in time", time.Minute, func() bool { return true }, true},
		{"late", 20 * time.Millisecond, func() bool { time.Sleep(40 * time.Millisecond); return true }, false},
		{"asked after the deadline", -time.Millisecond, func() bool { return true }, false},
		{"never", 5 * time.Millisecond, func() bool { return false }, false},
	} {
		if got := upInTime(c.settled, time.Now().Add(c.by)); got != c.want {
			t.Errorf("%s: up in time %v, want %v", c.name, got, c.want)
		}
	}
}

// read at 5 s: the link opened at 6 s is not there yet, the one that closed at
// 7 s is still open and its frame at 6 s has not come
func TestEventsSnapshotEndsAtTheRead(t *testing.T) {
	start := time.Now()
	link := func(flow int, opened, closed time.Duration, frames ...time.Duration) *liveLink {
		k := &liveLink{flow: flow, events: NewLinkEvents(start), frames: NewTrace(start)}
		k.events.Open(start.Add(opened))
		if closed >= 0 {
			k.events.Close(start.Add(closed))
		}
		for _, f := range frames {
			k.frames.Mark(start.Add(f))
		}
		return k
	}
	log := &eventLog{start: start, hops: [][]*liveLink{{
		link(0, time.Second, 7*time.Second, 2*time.Second, 6*time.Second),
		link(1, time.Second, 3*time.Second, 2*time.Second),
		link(1, 6*time.Second, -1),
	}}}
	want := []EventLink{
		{Flow: 0, Opened: time.Second, Closed: -1, Frames: []time.Duration{2 * time.Second}},
		{Flow: 1, Opened: time.Second, Closed: 3 * time.Second, Frames: []time.Duration{2 * time.Second}},
	}
	if got := log.snapshot(5 * time.Second); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Errorf("%+v, want %+v", got, want)
	}
}

func TestValidateEventsRefuses(t *testing.T) {
	for name, cfg := range map[string]EventsConfig{
		"one hop":     {Hops: 1},
		"five hops":   {Hops: 5},
		"four gost":   {Hops: 4, Suite: jcrypto.SuiteGOST},
		"odd clients": {Clients: 5},
		"negative":    {Clients: -2},
		"cut":         {Cut: CutExit + 1},
		"span":        {After: -1},
		"rate":        {Rate: time.Millisecond},
	} {
		if err := ValidateEvents(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := ValidateEvents(EventsConfig{}); err != nil {
		t.Errorf("the defaults: %v", err)
	}
}
