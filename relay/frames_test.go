package relay

import (
	"math"
	"math/rand/v2"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/crypto/c25519"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/wire"
)

func frameLimitsOf(t *testing.T, cfg Config) limits {
	t.Helper()
	cfg.Provider = c25519.New()
	l, err := resolveLimits(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// rate = 2 / period, burst = max(2 queue, ceil(30 s * pace)) + 4, where pace is
// one per period or half a rate set by hand, whichever is more:
// 190 ms: 10.526, 30/0.19 = 157.9 -> 158 over 2*64 = 128, 162
// 33.25 ms: 60.150, 30/0.03325 = 902.3 -> 903, 907
// 190 ms at 6.58, just over the lowest rate 1.25/0.19 = 6.579: 30 s of it halved are 98.7, so
// the 158 of the period stay, 162; at 20 per second 30*20/2 = 300, 304
// 1 h, queue 1: 0.000556, 2*1 = 2 over 0.008 -> 1, 6
// no period, 100 per second: 30*100/2 = 1500, 1504
// no period, 2 per second: 30 under 128, 132
func TestFrameLimitsFollowThePeriod(t *testing.T) {
	for _, tc := range []struct {
		name        string
		cfg         Config
		rate, burst float64
		setup       int
	}{
		{"testbed", Config{Period: 190 * time.Millisecond}, 2 / 0.19, 162, 8},
		{"shortest of the experiments", Config{Period: 33250 * time.Microsecond}, 2 / 0.03325, 907, 8},
		{"a rate near the lowest", Config{Period: 190 * time.Millisecond, LinkFrameRate: 6.58}, 6.58, 162, 8},
		{"a high rate set", Config{Period: 190 * time.Millisecond, LinkFrameRate: 20}, 20, 304, 8},
		{"slow clock, short queue", Config{Period: time.Hour, QueueCells: 1}, 2.0 / 3600, 6, 8},
		{"no clock", Config{}, 0, 132, 8},
		{"no clock, a rate set", Config{LinkFrameRate: 100}, 100, 1504, 8},
		{"no clock, a low rate set", Config{LinkFrameRate: 2}, 2, 132, 8},
		{"a burst set", Config{Period: 190 * time.Millisecond, LinkFrameBurst: 5}, 2 / 0.19, 5, 8},
		{"turned off", Config{Period: 190 * time.Millisecond, LinkFrameRate: -1, MaxSetupFrames: -1}, 0, 162, 0},
	} {
		l := frameLimitsOf(t, tc.cfg)
		if math.Abs(l.frameRate-tc.rate) > 1e-9*tc.rate || l.frameBurst != tc.burst || l.setupFrames != tc.setup {
			t.Errorf("%s: rate %v, burst %v, setup frames %d; want %v, %v, %d", tc.name, l.frameRate, l.frameBurst, l.setupFrames, tc.rate, tc.burst, tc.setup)
		}
	}
}

// one frame per 200 ms is 5 per second, and 1.25 times that 6.25
func TestFrameRateMustLeaveRoomForTheClock(t *testing.T) {
	for _, tc := range []struct {
		cfg Config
		ok  bool
	}{
		{Config{Period: 200 * time.Millisecond, LinkFrameRate: 6.25}, true},
		{Config{Period: 200 * time.Millisecond, LinkFrameRate: 6.2}, false},
		{Config{Period: 200 * time.Millisecond, LinkFrameRate: 5}, false},
		{Config{LinkFrameRate: 0.1}, true},
		{Config{LinkFrameRate: math.NaN()}, false},
		{Config{LinkFrameRate: math.Inf(1)}, false},
		{Config{LinkFrameBurst: -1}, false},
	} {
		tc.cfg.Provider = c25519.New()
		if _, err := resolveLimits(tc.cfg); (err == nil) != tc.ok {
			t.Errorf("period %v, rate %v, burst %d: %v, want ok %v", tc.cfg.Period, tc.cfg.LinkFrameRate, tc.cfg.LinkFrameBurst, err, tc.ok)
		}
	}
}

// reads the arrivals through the limits of a link on a clock of its own: how
// many frames waited, and when the last was through
func readAt(l limits, arrivals []time.Duration) (slowed int, last time.Duration) {
	start := time.Unix(0, 0)
	b := newBucket(l.frameRate, l.frameBurst, start)
	for _, at := range arrivals {
		last = max(last, at)
		if wait := b.spend(start.Add(last)); wait > 0 {
			slowed++
			last += wait
		}
	}
	return slowed, last
}

// what an honest neighbour can put on a link: one frame per period, late by a
// random time and never out of order, or on a clock faster than this node's by
// less than twice; the backlog of a stall of up to 30 s at once, and again
// after 30 s without one; or a client that fills both queues of a direction
// right behind its setup. None of it waits, at the shortest period the command
// line takes, the ones the experiments and the testbed use, and an hour. At the
// lowest rate a node accepts, 1.25 per period, 30 s of frames are back in the
// burst after 30/0.25 = 120 s, so the stalls are that far apart and the clocks
// the same
func TestHonestFramesNeverWait(t *testing.T) {
	const (
		queue = 64
		stall = 30 * time.Second
	)
	for _, tc := range []struct {
		period time.Duration
		lowest bool
	}{
		{1, false}, {200 * time.Microsecond, false}, {33250 * time.Microsecond, false}, {190 * time.Millisecond, false}, {time.Hour, false},
		{1, true}, {200 * time.Microsecond, true}, {33250 * time.Microsecond, true}, {190 * time.Millisecond, true}, {time.Hour, true},
	} {
		period, cfg, apart := tc.period, Config{Period: tc.period, QueueCells: queue}, stall
		if tc.lowest {
			cfg.LinkFrameRate, apart = frameMargin*framePace(period), 4*stall
		}
		l := frameLimitsOf(t, cfg)
		rng := rand.New(rand.NewPCG(1, uint64(period)))

		const n = 20000
		steady := make([]time.Duration, n)
		for i := range steady {
			steady[i] = time.Duration(i) * period
		}
		// its clock set to six tenths of this node's period
		faster := make([]time.Duration, n)
		for i := range faster {
			faster[i] = steady[i] * 6 / 10
		}
		jittered := make([]time.Duration, n)
		for i := range jittered {
			jittered[i] = steady[i] + time.Duration(rng.Int64N(int64(min(20*period, stall))))
			if i > 0 {
				jittered[i] = max(jittered[i], jittered[i-1])
			}
		}
		filled := make([]time.Duration, 0, n)
		for range 1 + 2*queue + 2 {
			filled = append(filled, 0)
		}
		for i := range 1000 {
			filled = append(filled, time.Duration(i+1)*period)
		}
		patterns := map[string][]time.Duration{"steady": steady, "faster": faster, "jitter": jittered, "full queues": filled}
		if tc.lowest {
			delete(patterns, "faster")
		}

		// three stalls of 30 s, each behind 30 s of ticks or 120 s; at 1 ns that is
		// more frames than a test can hold, and the same arithmetic
		if period >= 200*time.Microsecond {
			var stalled []time.Duration
			for at := time.Duration(0); at < 3*(apart+stall); at += period {
				if in := at % (apart + stall); in >= apart {
					stalled = append(stalled, at-in+apart+stall)
				} else {
					stalled = append(stalled, at)
				}
			}
			patterns["stalls"] = stalled
		}
		for name, arrivals := range patterns {
			if slowed, _ := readAt(l, arrivals); slowed != 0 {
				t.Errorf("period %v, rate %v, %s: %d of %d honest frames waited", period, l.frameRate, name, slowed, len(arrivals))
			}
		}
	}
}

// 1000 frames at once on a link of the testbed: 162 pass, the other 838 come
// through at 2/0.19 per second, so the last at 838 * 0.095 = 79.61 s. With the
// limit off none waits
func TestAFloodIsReadAtTheRateOfTheLink(t *testing.T) {
	flood := make([]time.Duration, 1000)
	slowed, last := readAt(frameLimitsOf(t, Config{Period: 190 * time.Millisecond}), flood)
	if want := 79610 * time.Millisecond; slowed != 838 || (last-want).Abs() > time.Millisecond {
		t.Errorf("%d frames waited, the last until %v; want 838 and %v", slowed, last, want)
	}
	for _, cfg := range []Config{{}, {Period: 190 * time.Millisecond, LinkFrameRate: -1}} {
		if slowed, last := readAt(frameLimitsOf(t, cfg), flood); slowed != 0 || last != 0 {
			t.Errorf("%d frames waited with the limit off, the last until %v", slowed, last)
		}
	}
}

func TestATinyFrameRateDoesNotOverflowTheWait(t *testing.T) {
	b := newBucket(1e-300, 1, time.Unix(0, 0))
	b.spend(time.Unix(0, 0))
	if wait := b.spend(time.Unix(0, 0)); wait != time.Hour {
		t.Fatalf("wait %v, want the cap of 1h", wait)
	}
}

func openLink(t *testing.T, s *served) *link.Conn {
	t.Helper()
	raw, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	lc, err := link.Dial(raw, c25519.New(), s.pub, nil)
	if err != nil {
		t.Fatalf("link: %v", err)
	}
	t.Cleanup(func() { _ = lc.Close() })
	return lc
}

func sendFrames(t *testing.T, lc *link.Conn, cells ...*wire.Cell) {
	t.Helper()
	for i, cell := range cells {
		if err := lc.WriteCell(cell); err != nil {
			t.Fatalf("frame %d: %v", i+1, err)
		}
	}
}

// a one-hop circuit by hand, so that a test chooses what goes before its setup
func setupByHand(t *testing.T, s *served) (setup *wire.Cell, circuit *wire.Circuit) {
	t.Helper()
	p := c25519.New()
	built, err := wire.BuildSetup(p, []wire.SetupHop{{StaticPub: s.pub, Link: 201}})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range built.CellKeys {
		t.Cleanup(k.Release)
	}
	circuit, err = wire.NewCircuit(p, built.CellKeys, built.Offsets, []uint64{201})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(circuit.Close)
	return built.Cell, circuit
}

// a setup deadline that is off leaves only the count to close the link. The
// limit is 4 frames, and a cell of an unknown circuit between two of padding
// must not start it anew: such cells alone count as well
func TestLinkWithoutACircuitIsClosedAfterItsFrames(t *testing.T) {
	pad, unknown := wire.NewPadding(), dataCell(t, 0)
	for _, tc := range []struct {
		name   string
		frames []*wire.Cell
		// cells that reached the routing, padding never does
		accepted uint64
	}{
		{"padding", []*wire.Cell{pad, pad, pad, pad}, 0},
		{"cells", []*wire.Cell{unknown, unknown, unknown, unknown}, 4},
		{"in turn", []*wire.Cell{pad, unknown, pad, unknown}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := serveRelay(t, Config{SetupTimeout: -1, MaxSetupFrames: 4, Deliver: echo})
			lc := openLink(t, s)
			sendFrames(t, lc, tc.frames...)
			waitUntil(t, "link closed", 3*time.Second, func() bool { return s.r.inboundLinks() == 0 })
			if st := s.r.Stats().Snapshot(); st.RefusedNoCircuit != 1 || st.Accepted != tc.accepted || st.TimedOut != 0 || st.Broken != 0 {
				t.Fatalf("refused %d, accepted %d, timed out %d, broken %d; want 1, %d, 0, 0", st.RefusedNoCircuit, st.Accepted, st.TimedOut, st.Broken, tc.accepted)
			}
		})
	}
}

// the setup may be the last frame of the count, after which no frame counts;
// with the limit off it may come after any number. A node without a setup
// deadline stops counting at the setup as well
func TestSetupWithinTheFramesOpensTheCircuit(t *testing.T) {
	for _, tc := range []struct {
		name          string
		limit, before int
		timeout       time.Duration
	}{
		{"last of 4", 4, 3, 0},
		{"limit off", -1, 100, 0},
		{"no setup deadline", 4, 3, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan string, 1)
			s := serveRelay(t, Config{MaxSetupFrames: tc.limit, SetupTimeout: tc.timeout, Deliver: func(_ uint64, payload []byte) []byte {
				got <- string(payload)
				return nil
			}})
			setup, circuit := setupByHand(t, s)
			lc := openLink(t, s)
			for range tc.before {
				sendFrames(t, lc, wire.NewPadding())
			}
			sendFrames(t, lc, setup)
			for range 20 {
				sendFrames(t, lc, wire.NewPadding())
			}
			cell, err := circuit.Seal(0, []byte("ping"))
			if err != nil {
				t.Fatal(err)
			}
			sendFrames(t, lc, cell)
			select {
			case m := <-got:
				if m != "ping" {
					t.Fatalf("delivered %q", m)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the cell behind the setup was not delivered")
			}
			if st := s.r.Stats().Snapshot(); st.RefusedNoCircuit != 0 || st.SlowedFrames != 0 {
				t.Fatalf("refused %d links, slowed %d frames; want none", st.RefusedNoCircuit, st.SlowedFrames)
			}
		})
	}
}

// one frame at once and then one in 1000 s: the second waits, with the socket
// unread, and the setup deadline still ends the link and is counted once
func TestSetupDeadlineEndsTheWaitForAToken(t *testing.T) {
	s := serveRelay(t, Config{SetupTimeout: 300 * time.Millisecond, LinkFrameRate: 1e-3, LinkFrameBurst: 1, Deliver: echo})
	sendFrames(t, openLink(t, s), wire.NewPadding(), wire.NewPadding())
	waitUntil(t, "frame slowed", 3*time.Second, func() bool { return s.r.Stats().Snapshot().SlowedFrames == 1 })
	waitUntil(t, "link closed", 3*time.Second, func() bool { return s.r.inboundLinks() == 0 })
	if st := s.r.Stats().Snapshot(); st.TimedOut != 1 || st.RefusedNoCircuit != 0 || st.Broken != 0 {
		t.Fatalf("timed out %d, refused %d, broken %d; want 1, 0, 0", st.TimedOut, st.RefusedNoCircuit, st.Broken)
	}
}

// a link with a circuit has no setup deadline left, so a wait outlives it
func TestSetupDeadlineDoesNotEndTheWaitOfACircuit(t *testing.T) {
	const setupTimeout = time.Second
	s := serveRelay(t, Config{SetupTimeout: setupTimeout, LinkFrameRate: 1e-3, LinkFrameBurst: 1, Deliver: echo})
	setup, _ := setupByHand(t, s)
	sendFrames(t, openLink(t, s), setup, wire.NewPadding())
	waitUntil(t, "frame slowed", 3*time.Second, func() bool { return s.r.Stats().Snapshot().SlowedFrames == 1 })
	time.Sleep(setupTimeout + 200*time.Millisecond)
	if st := s.r.Stats().Snapshot(); s.r.inboundLinks() != 1 || st.TimedOut != 0 {
		t.Fatalf("%d links open, timed out %d; want 1 and 0", s.r.inboundLinks(), st.TimedOut)
	}
}

// 3 frames at once and then one in 1000 s: the setup and 2 of padding pass,
// the third padding waits and the cell behind it is not read, with the link
// open. The end of the node or of the link ends the wait
func TestALinkOverItsRateIsSlowedAndStaysOpen(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(s *served)
	}{
		{"the node closes", func(s *served) { s.r.Close() }},
		{"the circuit is given up", func(s *served) { _ = s.r.onlyCircuit().in.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := serveRelay(t, Config{LinkFrameRate: 1e-3, LinkFrameBurst: 3, Deliver: echo})
			setup, circuit := setupByHand(t, s)
			lc := openLink(t, s)
			sendFrames(t, lc, setup, wire.NewPadding(), wire.NewPadding(), wire.NewPadding())
			cell, err := circuit.Seal(0, []byte("ping"))
			if err != nil {
				t.Fatal(err)
			}
			sendFrames(t, lc, cell)
			waitUntil(t, "frame slowed", 3*time.Second, func() bool { return s.r.Stats().Snapshot().SlowedFrames == 1 })
			if st := s.r.Stats().Snapshot(); st.Accepted != 1 || st.Delivered != 0 || s.r.inboundLinks() != 1 {
				t.Fatalf("accepted %d, delivered %d, %d links open; want the setup alone and 1 link", st.Accepted, st.Delivered, s.r.inboundLinks())
			}
			go tc.end(s)
			waitUntil(t, "link released", 3*time.Second, func() bool { return s.r.inboundLinks() == 0 })
		})
	}
}

// the same on the way back: 2 frames of the next node pass, the third waits
func TestTheNextNodeIsHeldToTheRateToo(t *testing.T) {
	p := c25519.New()
	r := &Relay{lim: limits{frameRate: 1e-3, frameBurst: 2}}
	hop, _ := oneHop(t, p, 7)
	next, nextPeer := tcpLinkPair(t, p)
	in, _ := linkPair(t, p)
	c := &circuit{hop: hop, in: in, next: next, inbound: 7, done: make(chan struct{})}
	go r.backward(c)
	sendFrames(t, nextPeer, wire.NewPadding(), wire.NewPadding(), wire.NewPadding(), wire.NewPadding())
	waitUntil(t, "frame slowed", 3*time.Second, func() bool { return r.stats.Snapshot().SlowedFrames == 1 })
	if isClosed(c.done) {
		t.Fatal("the circuit ended over the rate of its link")
	}
	_ = next.Close()
	select {
	case <-c.done:
	case <-time.After(3 * time.Second):
		t.Fatal("backward outlived its link by the wait for a token")
	}
	if b := r.stats.Snapshot().Broken; b != 0 {
		t.Fatalf("%d circuits counted as broken, want 0", b)
	}
}

// a chain on the clock with a client that keeps to it, for about 400 periods
// of padding both ways and 20 answers. The default burst would carry all of
// that alone, so it is set to 100 frames: at the 1 frame per period of a
// neighbour a rate under (400 - 100) / 400 = 0.75 of it would run the burst
// dry
func TestAChainOnTheClockMeetsNoFrameLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			period = 5 * time.Millisecond
			burst  = 100
		)
		mem := NewMemNet()
		exit := serveMem(t, mem, Config{Period: period, LinkFrameBurst: burst, Deliver: echo})
		middle := serveMem(t, mem, Config{Period: period, LinkFrameBurst: burst})
		entry := serveMem(t, mem, Config{Period: period, LinkFrameBurst: burst})
		nodes := []*served{entry, middle, exit}
		cl := dialChain(t, nodes, client.Config{Dial: mem.Dial})
		for range 20 {
			roundTrip(t, cl)
		}
		waitUntil(t, "padding sent", 30*time.Second, func() bool { return entry.r.Stats().Snapshot().Padding >= 800 })
		for i, s := range nodes {
			if st := s.r.Stats().Snapshot(); st.SlowedFrames != 0 || st.RefusedNoCircuit != 0 || st.Broken != 0 {
				t.Errorf("node %d: slowed %d, refused %d, broken %d; want none", i+1, st.SlowedFrames, st.RefusedNoCircuit, st.Broken)
			}
		}
	})
}
