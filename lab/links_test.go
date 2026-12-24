package lab

import (
	"errors"
	"io"
	"math/rand"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
)

// a connection whose reads end as told
type endedConn struct {
	net.Conn
	reads []error
	was   bool
}

func (c *endedConn) Read([]byte) (int, error) {
	err := c.reads[0]
	c.reads = c.reads[1:]
	return 0, err
}

func (c *endedConn) Close() error { c.was = true; return nil }

// opened 40 ms and closed 90 ms after the start; a second sign of the end at
// 95 ms changes nothing, and what has not come reads -1
func TestLinkEventsKeepTheFirstClose(t *testing.T) {
	start := time.Now()
	ms := time.Millisecond
	l := NewLinkEvents(start)
	if l.Opened() != -1 || l.Closed() != -1 {
		t.Fatalf("a new record holds %v and %v, want -1 and -1", l.Opened(), l.Closed())
	}
	l.Open(start.Add(40 * ms))
	l.Close(start.Add(90 * ms))
	l.Close(start.Add(95 * ms))
	if l.Opened() != 40*ms || l.Closed() != 90*ms {
		t.Fatalf("opened %v, closed %v; want 40ms and 90ms", l.Opened(), l.Closed())
	}
}

func TestWatchedConnClosesOnTheFirstSign(t *testing.T) {
	for _, c := range []struct {
		name string
		read error
		ends bool
	}{
		{"data", nil, false},
		{"deadline", &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, false},
		{"end of stream", io.EOF, true},
		{"reset", errors.New("connection reset by peer"), true},
	} {
		start := time.Now()
		inner := &endedConn{reads: []error{c.read}}
		events := NewLinkEvents(start)
		conn := &watchedConn{Conn: inner, events: events}
		if _, err := conn.Read(nil); err != c.read {
			t.Errorf("%s: read gave %v", c.name, err)
		}
		at := events.Closed()
		if (at >= 0) != c.ends {
			t.Errorf("%s: closed at %v after the read, want an end %v", c.name, at, c.ends)
		}
		time.Sleep(2 * time.Millisecond)
		if err := conn.Close(); err != nil || !inner.was {
			t.Errorf("%s: Close gave %v, passed on %v", c.name, err, inner.was)
		}
		if after := events.Closed(); after < 0 || c.ends && after != at {
			t.Errorf("%s: closed at %v after Close, %v before", c.name, after, at)
		}
	}
}

// every client arrives within the same millisecond, so the setups cross. In
// immediate mode without cover each cell of the entry link crosses the exit
// link of its flow once, and the flows draw gaps of their own, so a link given
// to a wrong flow shows as a count that differs. The links of a flow open from
// the client on, and those of a run without a break close after it was read
func TestRandomArrivalsKeepTheFlowOfEveryLink(t *testing.T) {
	run, err := Execute(Config{Hops: 3, Flows: 8, Duration: time.Second, SendEvery: 20 * time.Millisecond, Seed: 5, Arrivals: time.Millisecond})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if run.RelayBroken != 0 || run.BrokenFlows != 0 || run.RelayRefused != 0 || run.Unanswered != 0 {
		t.Fatalf("%d circuits and %d flows broken, %d refused, %d unanswered on a quiet run", run.RelayBroken, run.BrokenFlows, run.RelayRefused, run.Unanswered)
	}
	if len(run.Links) != 8 || len(run.Entry) != 8 || len(run.Exit) != 8 {
		t.Fatalf("%d link records, %d entry and %d exit traces for 8 flows", len(run.Links), len(run.Entry), len(run.Exit))
	}
	counts := map[int]bool{}
	for f, links := range run.Links {
		in, out := run.Entry[f].Len(), run.Exit[f].Len()
		if in != out || run.EntryBack[f].Len() != run.ExitBack[f].Len() {
			t.Errorf("flow %d: %d frames at the entry and %d at the exit", f, in, out)
		}
		counts[in] = true
		if len(links) != 3 {
			t.Fatalf("flow %d: %d links over 3 hops", f, len(links))
		}
		for h, l := range links {
			if l.Opened() < 0 || h > 0 && l.Opened() < links[h-1].Opened() || l.Opened() >= run.Origin {
				t.Errorf("flow %d: link %d opened at %v, the one before at %v, the window at %v", f, h, l.Opened(), links[max(h-1, 0)].Opened(), run.Origin)
			}
			if l.Closed() < run.ReadAt {
				t.Errorf("flow %d: link %d closed at %v, the run was read at %v", f, h, l.Closed(), run.ReadAt)
			}
		}
	}
	if len(counts) < 2 {
		t.Error("every flow sent as many frames, so a swapped link would not show")
	}
}

// the load of TestClosedCircuitsReachTheRun, which fills the queues at once: a
// break closes every link of its circuit before the run is read
func TestBrokenCircuitClosesEveryLinkBeforeTheRead(t *testing.T) {
	if testing.Short() {
		t.Skip("overflows a queue")
	}
	run, err := Execute(Config{Hops: 3, Flows: 2, Duration: 2 * time.Second, SendEvery: time.Millisecond, RelayPeriod: 10 * time.Millisecond, Seed: 7, Arrivals: 20 * time.Millisecond})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	for f, c := range run.Closures {
		if !c.Closed {
			t.Errorf("flow %d stayed open", f)
			continue
		}
		for h, l := range run.Links[f] {
			if l.Closed() < 0 || l.Closed() >= run.ReadAt {
				t.Errorf("flow %d: link %d closed at %v, its circuit at %v, the run was read at %v", f, h, l.Closed(), c.At, run.ReadAt)
			}
		}
	}
}

func TestArriveWaitsForTheDrawnMoments(t *testing.T) {
	cfg := Config{Flows: 5, Seed: 9, Arrivals: 60 * time.Millisecond}
	draws := rand.New(rand.NewSource(Derive(9, StreamArrivals)))
	start := time.Now()
	var mu sync.Mutex
	at := make([]time.Duration, 5)
	refused := errors.New("refused")
	err := arrive(cfg, func(flow int) error {
		mu.Lock()
		defer mu.Unlock()
		at[flow] = time.Since(start)
		if flow == 3 {
			return refused
		}
		return nil
	})
	if !errors.Is(err, refused) {
		t.Errorf("arrive gave %v, want the refusal of flow 3", err)
	}
	for f, got := range at {
		if want := time.Duration(draws.Int63n(int64(cfg.Arrivals))); got < want {
			t.Errorf("flow %d dialled at %v, before its moment %v", f, got, want)
		}
	}
}

func TestValidateRefusesArrivalsWithOtherTopologies(t *testing.T) {
	for name, cfg := range map[string]Config{
		"negative":     {Arrivals: -1},
		"above max":    {Arrivals: MaxArrivals + 1},
		"marks":        {Arrivals: time.Second, Mark: &MarkConfig{}},
		"conversation": {Arrivals: time.Second, Conversation: &ConversationConfig{}},
		"exit":         {Arrivals: time.Second, Exit: &client.Node{}},
		"middle":       {Arrivals: time.Second, Middle: &client.Node{}},
		"one hop":      {Arrivals: time.Second, Hops: 1},
	} {
		if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "arrivals") {
			t.Errorf("%s: %v, want the arrivals refused", name, err)
		}
	}
	for _, d := range []time.Duration{0, time.Nanosecond, MaxArrivals} {
		if err := Validate(Config{Arrivals: d}); err != nil {
			t.Errorf("%v: %v", d, err)
		}
	}
}
