package lab

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/relay"
)

// in immediate mode every cell on the entry link crosses the observed link
// once, so a flow's two traces hold the same number of frames; flows draw
// their own random gaps, so a swapped pair shows up as a count mismatch
func TestExitTracesMatchTheirFlow(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a live chain for seconds")
	}
	run, err := Execute(Config{Flows: 6, Duration: 2 * time.Second, SendEvery: 40 * time.Millisecond, Seed: 3})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(run.Exit) != len(run.Entry) {
		t.Fatalf("%d exit traces for %d flows", len(run.Exit), len(run.Entry))
	}
	if run.RelayTimedOut != 0 || run.RelayExpired != 0 || run.RelayRefused != 0 {
		t.Fatalf("relay limits acted on a plain run: %d timed out, %d expired, %d refused",
			run.RelayTimedOut, run.RelayExpired, run.RelayRefused)
	}
	for i := range run.Entry {
		in, out := run.Entry[i].Len(), run.Exit[i].Len()
		if in != out {
			t.Fatalf("flow %d: %d frames at the entry, %d at the exit", i, in, out)
		}
		// every message is echoed, so the replies cross both links backwards
		back, exitBack := run.EntryBack[i].Len(), run.ExitBack[i].Len()
		if back != exitBack || back == 0 {
			t.Fatalf("flow %d: %d replies at the entry, %d at the exit", i, back, exitBack)
		}
	}
}

// one flow, sent at once and without cover: n messages are n cells out and,
// echoed by the exit, n cells back. Forwards each tap counts n+1 frames after
// initiator's handshake, the setup and the n cells. Backwards it counts n:
// the responder's fixed-size handshake is skipped too, since counting it as
// traffic would add a frame that carried no cell
func TestTapsCountTheCellsOfAFlowWithoutTheHandshake(t *testing.T) {
	run, err := Execute(Config{Flows: 1, Duration: 300 * time.Millisecond, SendEvery: 20 * time.Millisecond, Seed: 11})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	n := run.Sent
	if n == 0 || len(run.Latency) != n || run.Unanswered != 0 {
		t.Fatalf("%d messages sent, %d echoes back, %d unanswered; want every message of a quiet run echoed",
			n, len(run.Latency), run.Unanswered)
	}
	if len(run.Exit) != 1 || len(run.ExitBack) != 1 {
		t.Fatalf("%d and %d exit traces for one flow", len(run.Exit), len(run.ExitBack))
	}
	for _, tc := range []struct {
		name  string
		trace *Trace
		want  int
	}{
		{"entry", run.Entry[0], n + 1},
		{"exit", run.Exit[0], n + 1},
		{"entry back", run.EntryBack[0], n},
		{"exit back", run.ExitBack[0], n},
	} {
		if got := tc.trace.Len(); got != tc.want {
			t.Errorf("%s: %d frames for %d messages, want %d", tc.name, got, n, tc.want)
		}
	}
}

// three flows sent at once and without cover, the none row of a series: before
// the window opens each forward trace holds one frame, the setup of its flow,
// and nothing has come back; from the origin on every frame is a message or
// its echo, so each direction of each tapped link counts exactly the messages
// sent, a multiplier of exactly 1. Every exit link starts its handshake late,
// so a window opened as soon as the links exist lets the setups in every time.
// A client writes its entry frame while Send runs, so no entry frame follows
// the end of the window by more than scheduling slack
func TestWindowOpensAfterEverySetupCrossedTheLastLink(t *testing.T) {
	exitFirstWriteDelay = 30 * time.Millisecond
	t.Cleanup(func() { exitFirstWriteDelay = 0 })
	run, err := Execute(Config{Flows: 3, Duration: 300 * time.Millisecond, SendEvery: 20 * time.Millisecond, Seed: 13})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if run.Sent == 0 || run.Unanswered != 0 || run.Dropped != 0 || run.RelayDropped != 0 {
		t.Fatalf("%d sent, %d unanswered, %d dropped by clients, %d by relays; want every message of a quiet run echoed",
			run.Sent, run.Unanswered, run.Dropped, run.RelayDropped)
	}
	for _, tc := range []struct {
		name   string
		traces []*Trace
		setup  int
	}{
		{"entry", run.Entry, 1},
		{"exit", run.Exit, 1},
		{"entry back", run.EntryBack, 0},
		{"exit back", run.ExitBack, 0},
	} {
		if len(tc.traces) != 3 {
			t.Fatalf("%s: %d traces for 3 flows", tc.name, len(tc.traces))
		}
		inside := 0
		for i, tr := range tc.traces {
			before := 0
			for _, e := range tr.Events() {
				if e < run.Origin {
					before++
				} else {
					inside++
				}
			}
			if before != tc.setup {
				t.Errorf("%s, flow %d: %d frames before the window opened, want %d", tc.name, i, before, tc.setup)
			}
		}
		if inside != run.Sent {
			t.Errorf("%s: %d frames inside the window for %d messages", tc.name, inside, run.Sent)
		}
	}
	end := run.Origin + run.Config.Duration
	for i, tr := range run.Entry {
		for _, e := range tr.Events() {
			if e >= end+time.Millisecond {
				t.Errorf("entry, flow %d: frame at %v, the window closed at %v", i, e, end)
			}
		}
	}
}

// a clock that reads the last setup again, or an earlier moment, keeps the
// window shut until it reads later than that setup
func TestWindowOpensStrictlyAfterTheLastSetup(t *testing.T) {
	for _, c := range []struct {
		readings []time.Duration
		want     time.Duration
	}{
		{[]time.Duration{6}, 6},
		{[]time.Duration{5, 5, 6}, 6},
		{[]time.Duration{4, 5, 7}, 7},
	} {
		i := 0
		now := func() time.Duration {
			r := c.readings[i]
			i++
			return r
		}
		if got := openWindow(now, 5); got != c.want || i != len(c.readings) {
			t.Errorf("readings %v after a setup at 5: origin %v after %d readings, want %v after %d",
				c.readings, got, i, c.want, len(c.readings))
		}
	}
}

// a paced chain keeps both directions of both links busy while flows are quiet
func TestPacedRunFillsBothDirections(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a live chain for seconds")
	}
	period := 20 * time.Millisecond
	run, err := Execute(Config{Flows: 2, Duration: time.Second, SendEvery: 500 * time.Millisecond, RelayPeriod: period, Seed: 5})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	// one second at 20 ms is 50 ticks; the setup frame and timer slack aside,
	// every direction but the client's own should carry at least 40
	for i := range run.Entry {
		for name, tr := range map[string]*Trace{"entry back": run.EntryBack[i], "exit": run.Exit[i], "exit back": run.ExitBack[i]} {
			if n := tr.Len(); n < 40 {
				t.Fatalf("flow %d %s: %d frames in a second of 20 ms ticks", i, name, n)
			}
		}
	}
	if run.RelayDropped != 0 || run.RelayBroken != 0 || run.BrokenFlows != 0 {
		t.Fatalf("relays dropped %d cells and closed %d circuits, %d clients closed theirs on an idle run", run.RelayDropped, run.RelayBroken, run.BrokenFlows)
	}
	if len(run.Closures) != 2 || run.Closures[0].Closed || run.Closures[1].Closed {
		t.Fatalf("closures %+v on an idle run, want two open flows", run.Closures)
	}
}

// relays ticking at 10 ms while a flow sends every millisecond on average fill
// their queues at once: every circuit closes, and each flow's client records
// when, after the flows started
func TestClosedCircuitsReachTheRun(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a live chain for seconds")
	}
	run, err := Execute(Config{Flows: 2, Duration: 2 * time.Second, SendEvery: time.Millisecond, RelayPeriod: 10 * time.Millisecond, Seed: 7})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if run.RelayBroken == 0 {
		t.Fatal("no relay closed a circuit under a load its queues cannot hold")
	}
	if len(run.Closures) != 2 {
		t.Fatalf("%d closures for 2 flows", len(run.Closures))
	}
	for i, c := range run.Closures {
		if !c.Closed || c.At < run.Origin {
			t.Fatalf("flow %d: %+v, want closed after the flows started at %v", i, c, run.Origin)
		}
	}
}

// skip 3, frame 4, reads of 2, 3, 4, 1 and 6 bytes: the first read and one
// byte of the second are handshake, then 2, 6, 3 and 9 bytes pending, which
// completes a frame on the third read and two more on the fifth
func TestCounterSkipsHandshakeAndCountsFrames(t *testing.T) {
	tr := NewTrace(time.Now())
	c := &counter{trace: tr, skip: 3, frame: 4}
	for _, n := range []int{2, 3, 4, 1, 6} {
		c.count(n)
	}
	if got := tr.Len(); got != 3 || c.pending != 1 {
		t.Fatalf("%d frames with %d bytes pending, want 3 and 1", got, c.pending)
	}
}

// two relays with the same counters: dropped 1+1, closed circuits 4+4, timed out
// 2+2, expired 3+3, refused (1+1+1+1+1) and links and frames over
// their limits (2+3), so 10 twice
func TestRelayLimitsReachTheRun(t *testing.T) {
	var run Run
	c := relay.Counters{Dropped: 1, Broken: 4, TimedOut: 2, Expired: 3,
		RefusedLinks: 1, RefusedBusy: 1, RefusedSource: 1, RefusedRate: 1, RefusedSetups: 1, RefusedNoCircuit: 2, SlowedFrames: 3}
	run.addRelay(c)
	run.addRelay(c)
	if run.RelayDropped != 2 || run.RelayBroken != 8 || run.RelayTimedOut != 4 || run.RelayExpired != 6 || run.RelayRefused != 20 {
		t.Fatalf("dropped %d, closed %d, timed out %d, expired %d, refused %d; want 2, 8, 4, 6, 20",
			run.RelayDropped, run.RelayBroken, run.RelayTimedOut, run.RelayExpired, run.RelayRefused)
	}
}

// a one-hop chain whose relay is gone ends the circuit before the flow starts:
// the first send fails, so the flow counts no message and leaves none
// unanswered
func TestFailedSendLeavesNoMessageUnanswered(t *testing.T) {
	provider, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatalf("suite: %v", err)
	}
	n, err := startNode(provider, 0, false, nil)
	if err != nil {
		t.Fatalf("startNode: %v", err)
	}
	defer n.priv.Release()
	c, err := client.Dial(client.Config{Provider: provider, Chain: []client.Node{{Addr: n.addr, StaticPub: n.pub}}, LinkKEM: link.KEMNone})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	clients := []*client.Client{c}
	latency := newLatency(clients, time.Now())
	n.relay.Close()
	_ = n.ln.Close()
	if err := waitFor(func() bool { return latency.closures()[0].Closed }, 5*time.Second); err != nil {
		t.Fatalf("circuit still open after its relay closed: %v", err)
	}
	cfg := Config{Duration: 100 * time.Millisecond, SendEvery: time.Millisecond}.withDefaults()
	if sent := runFlows(cfg, clients, latency, nil, time.Now().Add(cfg.Duration)); sent != 0 {
		t.Fatalf("%d messages sent on an ended circuit", sent)
	}
	if p := latency.pending(); p != 0 {
		t.Fatalf("%d messages left unanswered, want 0", p)
	}
}

// every forward frame after the setup is a data cell the oracle labelled
// before its write, so a flow holds as many labels as data frames, or one more
// when the last write failed as the client closed; a message handed over and
// not dropped by the schedule is sealed once, so the true labels count it
func TestLabelsMatchTheCellsOfEveryFlow(t *testing.T) {
	for _, cfg := range []Config{
		{LabelCells: true, Flows: 2, Duration: 600 * time.Millisecond, SendEvery: 50 * time.Millisecond, CoverEvery: 40 * time.Millisecond, Seed: 17},
		{LabelCells: true, Flows: 2, Duration: 600 * time.Millisecond, Mode: client.ConstantRate, Rate: 30 * time.Millisecond, SendEvery: 60 * time.Millisecond, Seed: 19},
	} {
		run, err := Execute(cfg)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if run.RelayBroken != 0 || run.BrokenFlows != 0 {
			t.Fatalf("seed %d: %d circuits closed by relays, %d broken flows", cfg.Seed, run.RelayBroken, run.BrokenFlows)
		}
		if len(run.Labels) != len(run.Entry) {
			t.Fatalf("seed %d: labels for %d flows of %d", cfg.Seed, len(run.Labels), len(run.Entry))
		}
		payload, cover := 0, 0
		for f, l := range run.Labels {
			cells, ok := l.Cells()
			if !ok {
				t.Fatalf("seed %d flow %d: the oracle saw a seal it cannot account for", cfg.Seed, f)
			}
			frames := run.Entry[f].Len()
			if len(cells) < frames-1 || len(cells) > frames {
				t.Errorf("seed %d flow %d: %d labels for %d forward frames", cfg.Seed, f, len(cells), frames)
			}
			for _, c := range cells {
				if c {
					payload++
				} else {
					cover++
				}
			}
		}
		if want := run.Sent - int(run.Dropped); payload != want {
			t.Errorf("seed %d: %d payload labels, want %d sent less %d dropped", cfg.Seed, payload, run.Sent, run.Dropped)
		}
		if payload == 0 || cover == 0 {
			t.Errorf("seed %d: %d payload and %d cover labels, want both", cfg.Seed, payload, cover)
		}
	}
}

// without relay clocks the exit answers every data cell with one cell and
// nothing else comes back, so the k-th backward frame is the reply to data
// cell k. Cells leave 50 ms apart and a reply takes some tens of µs on
// loopback: an index off by one would put back[k] about 50 ms from data[k].
// The reply to the last tick before Close may be lost
func TestRepliesComeBackInTheOrderOfTheCells(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a live chain for a second")
	}
	run, err := Execute(Config{
		LabelCells: true, Flows: 1, Duration: time.Second, Mode: client.ConstantRate,
		Rate: 50 * time.Millisecond, SendEvery: 100 * time.Millisecond, Seed: 23,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if run.RelayBroken != 0 || run.BrokenFlows != 0 {
		t.Fatalf("%d circuits closed by relays, %d broken flows", run.RelayBroken, run.BrokenFlows)
	}
	data, back := run.Entry[0].Events()[1:], run.EntryBack[0].Events()
	if len(back) > len(data) || len(data)-len(back) > 1 {
		t.Fatalf("%d replies for %d data cells", len(back), len(data))
	}
	for k := range back {
		if d := back[k] - data[k]; d <= -25*time.Millisecond || d >= 25*time.Millisecond {
			t.Errorf("reply %d is %v from its cell", k, d)
		}
	}
}

func TestExecuteWithoutLabelCellsHasNoLabels(t *testing.T) {
	run, err := Execute(Config{Flows: 1, Duration: 200 * time.Millisecond, SendEvery: 20 * time.Millisecond, Seed: 29})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if run.Labels != nil {
		t.Fatalf("labels %v without LabelCells", run.Labels)
	}
}

func TestExecuteOneHop(t *testing.T) {
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			run, err := Execute(Config{Hops: 1, Flows: 2, Duration: 300 * time.Millisecond, SendEvery: 20 * time.Millisecond, Suite: s, Seed: 5})
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if len(run.Latency) == 0 || len(run.Exit) != 0 || run.RelayBroken != 0 || run.LocalRelays != 1 {
				t.Fatalf("%d echoes, %d exit traces, %d broken, %d local relays; want echoes, no exit trace, none broken, one relay",
					len(run.Latency), len(run.Exit), run.RelayBroken, run.LocalRelays)
			}
		})
	}
}

// with a window of 2 no flow has more than 2 messages out, and every message
// sent is either echoed or still out; full cells at three hops of c25519
// carry 494 - 3*16 - 2 = 444 bytes
func TestExecuteWindowBoundsOutstanding(t *testing.T) {
	const flows = 3
	run, err := Execute(Config{Hops: 3, Flows: flows, Duration: 300 * time.Millisecond, Window: 2, FullPayload: true, Seed: 6})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if run.Unanswered > 2*flows || run.Sent != len(run.Latency)+run.Unanswered || run.Sent == 0 {
		t.Fatalf("%d sent, %d echoed, %d unanswered; want at most %d out and every message accounted for", run.Sent, len(run.Latency), run.Unanswered, 2*flows)
	}
	if len(run.Completed) != len(run.Latency) || len(run.EchoFlow) != len(run.Latency) {
		t.Fatalf("%d completions and %d flows for %d echoes", len(run.Completed), len(run.EchoFlow), len(run.Latency))
	}
	for i := 1; i < len(run.Completed); i++ {
		if run.EchoFlow[i] == run.EchoFlow[i-1] && run.Completed[i] < run.Completed[i-1] {
			t.Fatalf("flow %d: completion %v after %v", run.EchoFlow[i], run.Completed[i], run.Completed[i-1])
		}
	}
	if run.Payload != 444 {
		t.Fatalf("payload %d, want 444", run.Payload)
	}
}

func TestExecuteWindowZeroUnchanged(t *testing.T) {
	run, err := Execute(Config{Hops: 2, Flows: 2, Duration: 200 * time.Millisecond, SendEvery: 20 * time.Millisecond, Seed: 7})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if run.Completed != nil || run.EchoFlow != nil {
		t.Fatalf("without a window: %d completions and %d flows, want nil", len(run.Completed), len(run.EchoFlow))
	}
}

func TestExecuteRefusesWindowWithCover(t *testing.T) {
	for name, cfg := range map[string]Config{
		"window 65":     {Window: 65},
		"window -1":     {Window: -1},
		"with cover":    {Window: 2, CoverEvery: 100 * time.Millisecond},
		"constant rate": {Window: 2, Mode: client.ConstantRate, Rate: 50 * time.Millisecond},
		"with labels":   {Window: 2, LabelCells: true},
		"exit and mark": {Exit: &client.Node{}, Mark: &MarkConfig{}},
		"full labels":   {FullPayload: true, LabelCells: true},
	} {
		if _, err := Execute(cfg); err == nil {
			t.Errorf("%s: Execute accepted it", name)
		}
	}
}

func TestExecuteExternalExit(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	exit, err := StartNode(p, 0, link.KEMNone)
	if err != nil {
		t.Fatalf("StartNode: %v", err)
	}
	defer exit.Stop()
	node := exit.Client()
	for _, hops := range []int{1, 2} {
		run, err := Execute(Config{Hops: hops, Flows: 2, Duration: 300 * time.Millisecond, SendEvery: 20 * time.Millisecond, Exit: &node, Seed: 8})
		if err != nil {
			t.Fatalf("hops %d: Execute: %v", hops, err)
		}
		if len(run.Latency) == 0 || run.LocalRelays != hops-1 {
			t.Fatalf("hops %d: %d echoes, %d local relays", hops, len(run.Latency), run.LocalRelays)
		}
		if hops == 1 && run.KeysLocked {
			t.Fatal("no local relay, yet KeysLocked")
		}
	}
	if exit.Counters().Delivered == 0 {
		t.Fatal("the external exit delivered nothing")
	}
}

func TestOnWindowOrder(t *testing.T) {
	var calls []bool
	_, err := Execute(Config{Hops: 1, Flows: 1, Duration: 100 * time.Millisecond, Window: 1, Seed: 9, OnWindow: func(open bool) { calls = append(calls, open) }})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(calls) != 2 || !calls[0] || calls[1] {
		t.Fatalf("OnWindow calls %v, want [true false]", calls)
	}
}

func TestExecuteRestoresKeyMem(t *testing.T) {
	before := secmem.CurrentPolicy()
	nolock := secmem.Policy{OffHeap: true, DontDump: true, Zero: true}
	if _, err := Execute(Config{Hops: 1, Flows: 1, Duration: 100 * time.Millisecond, SendEvery: 20 * time.Millisecond, KeyMem: &nolock, Seed: 10}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if got := secmem.CurrentPolicy(); got != before {
		t.Fatalf("policy after the run %v, want %v", got, before)
	}
}

func TestKeyMemRunsDoNotOverlap(t *testing.T) {
	nolock := secmem.Policy{OffHeap: true, DontDump: true, Zero: true}
	keyMemRun.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := Execute(Config{Hops: 1, Flows: 1, Duration: 100 * time.Millisecond, SendEvery: 20 * time.Millisecond, KeyMem: &nolock, Seed: 11})
		done <- err
	}()
	select {
	case <-done:
		keyMemRun.Unlock()
		t.Fatal("a run with KeyMem went on while another held the policy")
	case <-time.After(300 * time.Millisecond):
	}
	keyMemRun.Unlock()
	if err := <-done; err != nil {
		t.Fatalf("Execute: %v", err)
	}
}

// a profile needs a host of its own inside 127.0.0.0/8, and a relay this
// process does not start never listens there
func TestConfigRefusesNetworksOffTheProfile(t *testing.T) {
	wan30 := Network{Host: "127.0.30.1", Delay: 30 * time.Millisecond, Jitter: 5 * time.Millisecond}
	for name, cfg := range map[string]Config{
		"host off loopback":  {Net: Network{Host: "10.0.0.1"}},
		"host not an ip":     {Net: Network{Host: "localhost"}},
		"host with marks":    {Net: Network{Host: "127.0.30.1"}, Mark: &MarkConfig{}},
		"host with an exit":  {Net: Network{Host: "127.0.30.1"}, Exit: &client.Node{}},
		"delay without host": {Net: Network{Delay: 30 * time.Millisecond}},
		"jitter over delay":  {Net: Network{Host: "127.0.30.1", Delay: 5 * time.Millisecond, Jitter: 6 * time.Millisecond}},
		"negative delay":     {Net: Network{Host: "127.0.30.1", Delay: -time.Millisecond}},
		"loss of one":        {Net: Network{Host: "127.0.30.1", Loss: 1}},
		"negative loss":      {Net: Network{Host: "127.0.30.1", Loss: -0.1}},
	} {
		if err := Validate(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, cfg := range map[string]Config{
		"an exit under lan": {Exit: &client.Node{}, Net: Network{}},
		"wan30":             {Net: wan30},
	} {
		if err := Validate(cfg); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, host := range []string{"10.0.0.1", "0.0.0.0", "::", "localhost"} {
		if _, err := ProbeRTT(Network{Host: host}); err == nil || !strings.Contains(err.Error(), "outside 127.0.0.0/8") {
			t.Errorf("probe on %q: %v", host, err)
		}
	}
}

// the relays listen on the host of the profile, which the bare loopback
// carries like 127.0.0.1
func TestExecuteListensOnTheProfileHost(t *testing.T) {
	run, err := Execute(Config{Hops: 3, Flows: 2, Duration: 300 * time.Millisecond, SendEvery: 20 * time.Millisecond, Seed: 11, Net: Network{Host: "127.0.30.1"}})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(run.Latency) == 0 || len(run.Exit) != 2 || run.RelayBroken != 0 {
		t.Fatalf("%d echoes, %d exit traces, %d broken", len(run.Latency), len(run.Exit), run.RelayBroken)
	}
}

// the client's handshake held back 2.5 s, past the 2 s the entry waits for
// it: the setup fails and says so
func TestFailedSetupIsAFlowSetupError(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out a handshake deadline")
	}
	entryFirstWriteDelay = 2500 * time.Millisecond
	defer func() { entryFirstWriteDelay = 0 }()
	_, err := Execute(Config{Hops: 2, Flows: 2, Duration: 300 * time.Millisecond, SendEvery: 20 * time.Millisecond, Seed: 12})
	if !errors.Is(err, ErrFlowSetup) {
		t.Fatalf("Execute: %v, want a flow setup error", err)
	}
}

// on the bare loopback the echoes are back within moments, so nothing holds
// the drain: under wan30 at h = 3 Execute still returns no earlier than the close of the window plus
// 6·35 + 50 = 260 ms, under lan right after it. start is taken inside Execute
// after t0, so start + origin + duration + tail lies at or after t0 + origin +
// duration + tail
func TestExecuteWaitsTheTailOfTheProfile(t *testing.T) {
	if testing.Short() {
		t.Skip("two runs of a second")
	}
	for _, c := range []struct {
		name string
		net  Network
		tail time.Duration
	}{
		{"wan30", Network{Host: "127.0.30.1", Delay: 30 * time.Millisecond, Jitter: 5 * time.Millisecond}, 260 * time.Millisecond},
		{"lan", Network{}, 0},
	} {
		t0 := time.Now()
		run, err := Execute(Config{Hops: 3, Flows: 2, Duration: 300 * time.Millisecond, SendEvery: 20 * time.Millisecond, Seed: 13, Net: c.net})
		elapsed := time.Since(t0)
		if err != nil {
			t.Fatalf("%s: Execute: %v", c.name, err)
		}
		closeAt := run.Origin + run.Config.Duration
		if elapsed < closeAt+c.tail {
			t.Errorf("%s: returned %v after the start, want at least %v", c.name, elapsed, closeAt+c.tail)
		}
		if c.tail == 0 && elapsed > closeAt+250*time.Millisecond {
			t.Errorf("%s: returned %v after the start, the window closed at %v", c.name, elapsed, closeAt)
		}
	}
}

// h = 3: relay-70ms waits half its 66.5 ms period on each of the 2 hops before
// the last link, 2 x 33.25 = 66.5 ms; delay-70ms the 33.25 ms mean on each,
// 66.5 ms as well; without node measures nothing
func TestNodeOffset(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  Config
		want time.Duration
	}{
		{"relay-70ms", Config{Hops: 3, RelayPeriod: 66500 * time.Microsecond}, 66500 * time.Microsecond},
		{"delay-70ms", Config{Hops: 3, RelayDelay: 33250 * time.Microsecond}, 66500 * time.Microsecond},
		{"none", Config{Hops: 3}, 0},
	} {
		if got := NodeOffset(c.cfg); got != c.want {
			t.Errorf("%s: NodeOffset %v, want %v", c.name, got, c.want)
		}
	}
}

// h = 3: relay-70ms drains for 300 + 4 x 3 x 66.5 = 1098 ms; delay-70ms for
// 300 + 8 x 3 x 33.25 = 1098 ms as well. In means of the delay that is
// 300/33.25 + 24 = 33.02, and the 5 stages of an echo without held cells
// outlast it with P(Gamma(5) > 33.02) = e^-33.02 sum_{k<5} 33.02^k/k! =
// 2.56e-10; at 4 means a hop it would be P(Gamma(5) > 21.02) = 7.36e-6
func TestDrainWithDelay(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  Config
		want time.Duration
	}{
		{"none", Config{Hops: 3}, 300 * time.Millisecond},
		{"relay-70ms", Config{Hops: 3, RelayPeriod: 66500 * time.Microsecond}, 1098 * time.Millisecond},
		{"delay-70ms", Config{Hops: 3, RelayDelay: 33250 * time.Microsecond}, 1098 * time.Millisecond},
	} {
		if got := drainLimit(c.cfg); got != c.want {
			t.Errorf("%s: drain %v, want %v", c.name, got, c.want)
		}
	}
}

// the marked and conversation runs and an external exit run relays without
// the delay, so a row would name a measure that never acted; the conversation
// returns from check before the other cases, so the delay is checked first
func TestValidateRefusesDelayWithOtherTopologies(t *testing.T) {
	d := 33250 * time.Microsecond
	for name, cfg := range map[string]Config{
		"marks":        {RelayDelay: d, Mark: &MarkConfig{}},
		"conversation": {RelayDelay: d, Conversation: &ConversationConfig{}},
		"exit":         {RelayDelay: d, Exit: &client.Node{}},
		"negative":     {RelayDelay: -time.Nanosecond},
		"above max":    {RelayDelay: relay.MaxDelay + time.Nanosecond},
	} {
		if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "relay delay") {
			t.Errorf("%s: %v, want the delay refused", name, err)
		}
	}
	for name, cfg := range map[string]Config{
		"delay-70ms": {RelayDelay: d},
		"max":        {RelayDelay: relay.MaxDelay},
		"with clock": {RelayDelay: d, RelayPeriod: 66500 * time.Microsecond},
	} {
		if err := Validate(cfg); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// every echo passes five stages, so the relays count five delayed cells for
// each, less at most one cell per stage still uncounted after its write when
// the counters are read, and never more than five for each message sent
func TestExecuteWithRelayDelay(t *testing.T) {
	run, err := Execute(Config{Hops: 3, Flows: 2, Duration: 300 * time.Millisecond, SendEvery: 20 * time.Millisecond, Seed: 14, RelayDelay: 5 * time.Millisecond})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	echoes, flows := uint64(len(run.Latency)), uint64(run.Config.Flows)
	if echoes == 0 || run.RelayBroken != 0 || run.BrokenFlows != 0 {
		t.Fatalf("%d echoes, %d broken circuits, %d broken flows", echoes, run.RelayBroken, run.BrokenFlows)
	}
	if run.RelayDelayed+5*flows < 5*echoes || run.RelayDelayed > 5*uint64(run.Sent) {
		t.Fatalf("%d cells delayed for %d echoes of %d messages", run.RelayDelayed, echoes, run.Sent)
	}
}
