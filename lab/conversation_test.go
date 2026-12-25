package lab

import (
	"errors"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
	"github.com/jimichi-org/jimichi/conversation"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/link"
	"github.com/jimichi-org/jimichi/mailbox"
	"github.com/jimichi-org/jimichi/noise"
)

// the request period of a test run follows the round trip of one request on
// this machine, as relayNet.measure in conversation does: GOST in pure Go
// under the race detector is tens of times slower than X25519 without it, and
// a period below the round trip would queue requests in the relays
func probeRate(t *testing.T, s jcrypto.Suite) time.Duration {
	t.Helper()
	p, err := suite.New(s)
	if err != nil {
		t.Fatal(err)
	}
	store, err := mailbox.NewStore(p, mailbox.DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var chain []client.Node
	for i := 2; i >= 0; i-- {
		var n *node
		if i == 2 {
			n, err = startRelay(p, 0, store.Deliver, false, nil)
		} else {
			n, err = startRelay(p, 0, nil, false, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer stopNode(n)
		chain = append([]client.Node{{Addr: n.addr, StaticPub: n.pub}}, chain...)
	}
	cl, err := client.Dial(client.Config{Provider: p, Chain: chain, LinkKEM: link.KEMNone})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	var roundTrip time.Duration
	for i := range 5 {
		req := mailbox.Request{Tag: uint16(i)}
		sent := time.Now()
		if err := cl.Send(req.Bytes()); err != nil {
			t.Fatal(err)
		}
		select {
		case _, ok := <-cl.Replies():
			if !ok {
				t.Fatalf("the probe circuit ended: %v", cl.Refused())
			}
		case <-time.After(time.Minute):
			t.Fatal("no reply to the probe")
		}
		roundTrip = max(roundTrip, time.Since(sent))
	}
	const step = 10 * time.Millisecond
	r := max(50*time.Millisecond, 4*roundTrip)
	// a busy machine may ask for more than a client takes, and the longest period
	// it takes still holds several round trips
	return min((r+step-1)/step*step, conversation.MaxRate(conversation.DefaultStaleAfter))
}

func conversationConfig(rate time.Duration, flows int, duration time.Duration, cv ConversationConfig) Config {
	cv.ARate = rate
	return Config{Flows: flows, Duration: duration, SendEvery: 4 * rate, Seed: 5, Conversation: &cv}
}

func runConversation(t *testing.T, cfg Config) *Run {
	t.Helper()
	run, err := Execute(cfg)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if run.Conversation == nil {
		t.Fatal("no conversation in the run")
	}
	if run.Entry != nil || run.Exit != nil || run.EntryBack != nil || run.ExitBack != nil {
		t.Fatal("a conversation run fills the echo traces")
	}
	return run
}

func inWindow(events []time.Duration, from, to time.Duration) int {
	n := 0
	for _, e := range events {
		if e >= from && e < to {
			n++
		}
	}
	return n
}

func TestConversationCheck(t *testing.T) {
	base := func() Config {
		return Config{Flows: 2, Duration: time.Second, Conversation: &ConversationConfig{ARate: 200 * time.Millisecond}}
	}
	for _, c := range []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{"mark", func(c *Config) { c.Mark = &MarkConfig{} }, "marks"},
		{"labels", func(c *Config) { c.LabelCells = true }, "marks"},
		{"window", func(c *Config) { c.Window = 4 }, "marks"},
		{"full payload", func(c *Config) { c.FullPayload = true }, "marks"},
		{"external exit", func(c *Config) { c.Exit = &client.Node{} }, "marks"},
		{"constant rate", func(c *Config) { c.Mode = client.ConstantRate }, "one request per tick"},
		{"rate", func(c *Config) { c.Rate = time.Second }, "one request per tick"},
		{"cover", func(c *Config) { c.CoverEvery = time.Second }, "one request per tick"},
		{"one hop", func(c *Config) { c.Hops = 1 }, "at least 2"},
		{"five hops", func(c *Config) { c.Hops = 5 }, "fits at most 4"},
		{"four hops of GOST", func(c *Config) { c.Hops, c.Suite = 4, jcrypto.SuiteGOST }, "fits at most 3"},
		{"one conversation", func(c *Config) { c.Flows = 1 }, "false pairs"},
		{"links of the entry", func(c *Config) { c.Flows = 257 }, "at most 512 client links"},
		{"negative duration", func(c *Config) { c.Duration = -time.Second }, "duration"},
		{"negative send gap", func(c *Config) { c.SendEvery = -time.Second }, "send gap"},
		{"negative send gap with cover puts", func(c *Config) {
			c.SendEvery, c.Conversation.CoverPuts = -time.Second, true
		}, "send gap"},
		{"negative ready within", func(c *Config) { c.Conversation.ReadyWithin = -time.Second }, "ready within"},
		{"short period", func(c *Config) { c.Conversation.BRate = 10 * time.Millisecond }, "want at least"},
		{"long period", func(c *Config) { c.Conversation.BRate = 3*time.Second + 1 }, "want at most"},
		{"cover puts at two periods", func(c *Config) {
			c.Conversation.CoverPuts, c.Conversation.BRate = true, 400*time.Millisecond
		}, "periods must be equal"},
		{"load", func(c *Config) { c.SendEvery = 300 * time.Millisecond }, "twice the slower"},
		{"leak over paced relays", func(c *Config) { c.Conversation.Leak, c.RelayPeriod = true, 10*time.Millisecond }, "paced relay"},
		{"relay period", func(c *Config) { c.RelayPeriod = 700 * time.Millisecond }, "too long"},
		{"negative jitter", func(c *Config) { c.Jitter = -1 }, "jitter"},
		{"jitter of a period", func(c *Config) { c.Jitter = 200 * time.Millisecond }, "jitter"},
		{"small payload", func(c *Config) { c.Payload = 10 }, "payload"},
		{"large payload", func(c *Config) { c.Payload = 369 }, "payload"},
		{"long run", func(c *Config) { c.Duration = 5 * time.Minute }, "5 minutes"},
		{"ready within", func(c *Config) { c.Conversation.ReadyWithin = 51 * time.Second }, "handshake"},
	} {
		cfg := base()
		c.change(&cfg)
		started := time.Now()
		_, err := Execute(cfg)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error naming %q", c.name, err, c.want)
		}
		if time.Since(started) > time.Second {
			t.Errorf("%s: refused after %v, past the start of relays", c.name, time.Since(started))
		}
	}

	cfg := base()
	before := *cfg.Conversation
	got := cfg.withDefaults()
	if got.SendEvery != 800*time.Millisecond || got.Conversation.BRate != 200*time.Millisecond {
		t.Errorf("defaults: send %v, B period %v; want 4 x 200ms and the A period", got.SendEvery, got.Conversation.BRate)
	}
	// 10 x (200 + 200 + 0) ms = 4 s, below the floor of 5 s
	if got.Conversation.ReadyWithin != 5*time.Second {
		t.Errorf("ready within %v, want 5s", got.Conversation.ReadyWithin)
	}
	if *cfg.Conversation != before {
		t.Errorf("withDefaults wrote into the caller's configuration: %+v", *cfg.Conversation)
	}
	slow := Config{Flows: 2, Conversation: &ConversationConfig{ARate: 3 * time.Second, BRate: 3 * time.Second}}.withDefaults()
	// 10 x 6 s = 60 s, capped at 50 s; the cap passes check by construction
	if slow.Conversation.ReadyWithin != 50*time.Second || slow.SendEvery != 12*time.Second {
		t.Errorf("slow defaults: ready within %v, send %v", slow.Conversation.ReadyWithin, slow.SendEvery)
	}
	if err := slow.check(); err != nil {
		t.Errorf("slow defaults refused: %v", err)
	}
	if echo := (Config{}).withDefaults(); echo.SendEvery != 200*time.Millisecond || echo.Conversation != nil {
		t.Errorf("echo defaults changed: %+v", echo)
	}
}

// with the leak every Send of A and every delivery at B adds one forward frame
// on top of one request per tick, so the frames of a trace in the window are
// about Duration/R and the leaks of its client in the window
func TestConversationTapsAndTruth(t *testing.T) {
	if testing.Short() {
		t.Skip("runs two conversations over a live chain")
	}
	const duration = 2 * time.Second
	r := probeRate(t, jcrypto.SuiteC25519)
	cfg := conversationConfig(r, 2, duration, ConversationConfig{CoverPuts: true, Leak: true})
	run := runConversation(t, cfg)
	cr := run.Conversation
	if cr.Unready != 0 || cr.Misdelivered != 0 || cr.LeakFailed != 0 {
		t.Fatalf("unready %d, misdelivered %d, leaks failed %d", cr.Unready, cr.Misdelivered, cr.LeakFailed)
	}
	sends := 0
	for _, s := range cr.SendA {
		sends += len(s)
	}
	if sends != cr.SentA || len(cr.SendA) != 2 || len(cr.SendB) != 2 {
		t.Errorf("%d send moments of A for %d sends", sends, cr.SentA)
	}
	if len(cr.LeakA) != cr.SentA || len(cr.LeakB) != len(cr.DeliveryAB) || cr.SentA == 0 {
		t.Errorf("%d leaks of A for %d sends, %d leaks of B for %d deliveries", len(cr.LeakA), cr.SentA, len(cr.LeakB), len(cr.DeliveryAB))
	}
	from, to := run.Origin, run.Origin+duration
	ticks := int(duration / r)
	slack := 2
	if raceEnabled {
		slack = ticks / 2
	}
	for c := range 2 {
		for _, tr := range []*Trace{cr.A[c], cr.ABack[c], cr.B[c], cr.BBack[c]} {
			if inWindow(tr.Events(), from, to) == 0 {
				t.Errorf("conversation %d: a trace without frames in the window", c)
			}
		}
	}
	// sends start after Origin and every leak follows its cause: a leak of A_c
	// follows a Send of A_c, a leak of B_c a delivery of one, so the sends of
	// A_c in the window bound the leak frames of both traces of conversation c
	for side, traces := range [][]*Trace{cr.A, cr.B} {
		for c, tr := range traces {
			extra := inWindow(cr.SendA[c], from, to)
			n := inWindow(tr.Events(), from, to)
			if n < ticks-slack || n > ticks+2+extra {
				t.Errorf("side %d, conversation %d: %d forward frames in the window, want %d to %d", side, c, n, ticks-slack, ticks+2+extra)
			}
		}
	}
	want := rand.New(rand.NewSource(Derive(cfg.Seed, streamConvOrder, 0))).Perm(4)
	if !slices.Equal(cr.DialOrder, want) {
		t.Errorf("dial order %v, want %v", cr.DialOrder, want)
	}
	if want := rand.New(rand.NewSource(Derive(cfg.Seed, streamConvOrder, 1))).Perm(2); !slices.Equal(cr.PairOrder, want) {
		t.Errorf("pair order %v, want %v", cr.PairOrder, want)
	}
	if len(run.Closures) != 4 || len(cr.RebuiltAt) != 4 {
		t.Errorf("%d closures and %d rebuild lists for 4 clients", len(run.Closures), len(cr.RebuiltAt))
	}
}

func TestConversationWindowAfterReady(t *testing.T) {
	if testing.Short() {
		t.Skip("runs two conversations over a live chain")
	}
	r := probeRate(t, jcrypto.SuiteC25519)
	var mu sync.Mutex
	var calls []string
	cfg := conversationConfig(r, 2, time.Second, ConversationConfig{})
	cfg.OnWindow = func(open bool) {
		mu.Lock()
		calls = append(calls, map[bool]string{true: "open", false: "close"}[open])
		mu.Unlock()
	}
	var notReady []int
	afterWindow = func(_ func(int, int) *client.Client, ready func(int) bool) {
		mu.Lock()
		calls = append(calls, "after")
		mu.Unlock()
		for c := range 2 {
			if !ready(c) {
				notReady = append(notReady, c)
			}
		}
	}
	defer func() { afterWindow = nil }()
	run := runConversation(t, cfg)
	cr := run.Conversation
	if cr.Unready != 0 || run.Origin <= cr.ReadyAt {
		t.Fatalf("%d unready, ready at %v, window at %v", cr.Unready, cr.ReadyAt, run.Origin)
	}
	for c := range 2 {
		for _, tr := range []*Trace{cr.A[c], cr.B[c]} {
			if e := tr.Events(); len(e) == 0 || e[0] >= run.Origin {
				t.Errorf("conversation %d: window at %v, first frame %v", c, run.Origin, e)
			}
		}
	}
	if !slices.Equal(calls, []string{"open", "after", "close"}) {
		t.Errorf("calls %v", calls)
	}
	if len(notReady) > 0 {
		t.Errorf("conversations %v not ready when the window opened", notReady)
	}
}

func TestConversationUnready(t *testing.T) {
	if testing.Short() {
		t.Skip("runs two conversations over a live chain")
	}
	r := probeRate(t, jcrypto.SuiteC25519)
	cfg := conversationConfig(r, 2, 500*time.Millisecond, ConversationConfig{ReadyWithin: time.Millisecond})
	run := runConversation(t, cfg)
	if run.Conversation.Unready == 0 {
		t.Fatal("every conversation ready within 1 ms")
	}
}

// the end of a circuit is seen at once; the driver dials again at its first
// tick after a pause of 1 s, through the same tapped entry
func TestConversationRebuildKeepsTrace(t *testing.T) {
	if testing.Short() {
		t.Skip("runs two conversations over a live chain")
	}
	const duration = 4 * time.Second
	r := probeRate(t, jcrypto.SuiteC25519)
	var closer sync.WaitGroup
	afterWindow = func(current func(side, c int) *client.Client, _ func(int) bool) {
		closer.Add(1)
		go func() {
			defer closer.Done()
			time.Sleep(500 * time.Millisecond)
			_ = current(0, 0).Close()
		}()
	}
	defer func() { afterWindow = nil }()
	run := runConversation(t, conversationConfig(r, 2, duration, ConversationConfig{}))
	closer.Wait()
	cr := run.Conversation
	from, to := run.Origin, run.Origin+duration
	if c := run.Closures[0]; !c.Closed || c.At < from || c.At >= to {
		t.Fatalf("closure of A0 %+v, window [%v, %v)", c, from, to)
	}
	if cr.Rebuilds != 1 || len(cr.RebuiltAt[0]) != 1 {
		t.Fatalf("%d rebuilds, A0 rebuilt at %v", cr.Rebuilds, cr.RebuiltAt[0])
	}
	rebuilt := cr.RebuiltAt[0][0]
	if rebuilt < from || rebuilt >= to-r {
		t.Fatalf("A0 rebuilt at %v, window [%v, %v)", rebuilt, from, to)
	}
	if inWindow(cr.A[0].Events(), rebuilt, to) == 0 {
		t.Error("no forward frame of A0 after the rebuild: the tap did not follow the client")
	}
}

func TestConversationReleases(t *testing.T) {
	if testing.Short() {
		t.Skip("runs two conversations over a live chain")
	}
	r := probeRate(t, jcrypto.SuiteC25519)
	var calls, fetch, ids, convs int
	afterRelease = func(f []*secmem.Buffer, id []*e2e.Identity, cs []*conversation.Conversation) {
		calls++
		fetch, ids, convs = len(f), len(id), len(cs)
		assertReleased(t, f, id, cs)
	}
	defer func() { afterRelease = nil }()
	runConversation(t, conversationConfig(r, 2, 500*time.Millisecond, ConversationConfig{}))
	if calls != 1 || fetch != 4 || ids != 4 || convs != 4 {
		t.Fatalf("%d release calls with %d F, %d identities and %d conversations, want one with 4 each", calls, fetch, ids, convs)
	}
}

// an error at any step before the window still releases every F, closes every
// identity built so far and closes every conversation started so far
func TestConversationReleasesOnError(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a live chain")
	}
	r := probeRate(t, jcrypto.SuiteC25519)
	failed := errors.New("injected")
	for _, c := range []struct {
		stage   string
		at      int
		built   int
		started int
	}{
		// sides are built in index order, side 1 is the second of four
		{"side", 1, 2, 0},
		// every side is built before the first dial; positions count the dial order
		{"dial", 0, 4, 0},
		{"dial", 2, 4, 2},
		{"conversation", 0, 4, 1},
		// every conversation starts before the first pairing
		{"pair", 0, 4, 4},
	} {
		var calls, fetch, ids, convs int
		afterRelease = func(f []*secmem.Buffer, id []*e2e.Identity, cs []*conversation.Conversation) {
			calls++
			fetch, ids, convs = len(f), len(id), len(cs)
			assertReleased(t, f, id, cs)
		}
		failAfter = func(stage string, i int) error {
			if stage == c.stage && i == c.at {
				return failed
			}
			return nil
		}
		_, err := Execute(conversationConfig(r, 2, 500*time.Millisecond, ConversationConfig{}))
		afterRelease, failAfter = nil, nil
		if !errors.Is(err, failed) {
			t.Fatalf("%s %d: %v, want the injected error", c.stage, c.at, err)
		}
		if calls != 1 || fetch != c.built || ids != c.built || convs != c.started {
			t.Errorf("%s %d: %d release calls with %d F, %d identities and %d conversations, want one with %d, %d and %d",
				c.stage, c.at, calls, fetch, ids, convs, c.built, c.built, c.started)
		}
	}
}

func assertReleased(t *testing.T, fetch []*secmem.Buffer, ids []*e2e.Identity, convs []*conversation.Conversation) {
	t.Helper()
	for i, c := range convs {
		select {
		case <-c.Done():
		default:
			t.Errorf("conversation %d still runs", i)
		}
	}
	for i, f := range fetch {
		if f.Bytes() != nil {
			t.Errorf("F %d still readable", i)
		}
	}
	for i, id := range ids {
		if _, err := id.Static().Agree(nil, jcrypto.Context{}); !errors.Is(err, noise.ErrClosed) {
			t.Errorf("identity %d still agrees: %v", i, err)
		}
	}
}

func TestConversationBothSuites(t *testing.T) {
	if testing.Short() {
		t.Skip("runs three conversations of GOST over a live chain")
	}
	r := probeRate(t, jcrypto.SuiteGOST)
	// the probe may find a period longer than two seconds, and a message goes on
	// every fourth one on average
	cfg := conversationConfig(r, 3, max(2*time.Second, 12*r), ConversationConfig{CoverPuts: true})
	cfg.Suite, cfg.Hops = jcrypto.SuiteGOST, 3
	run := runConversation(t, cfg)
	if run.Conversation.Unready != 0 || run.Conversation.SentA == 0 {
		t.Fatalf("GOST at %v: %d unready, %d sent", r, run.Conversation.Unready, run.Conversation.SentA)
	}
}

// the behaviour of the echo topology is held by TestExitTracesMatchTheirFlow,
// the sets of cmd/lab and the merge condition of D-034; this checks only that
// the branch left its run as it was
func TestEchoUnchanged(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a live chain")
	}
	cfg := Config{Flows: 3, Duration: time.Second, SendEvery: 50 * time.Millisecond, Seed: 2}
	run, err := Execute(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if run.Conversation != nil {
		t.Fatal("an echo run carries a conversation")
	}
	for name, traces := range map[string][]*Trace{"entry": run.Entry, "exit": run.Exit, "entry back": run.EntryBack, "exit back": run.ExitBack} {
		if len(traces) != cfg.Flows {
			t.Errorf("%d %s traces for %d flows", len(traces), name, cfg.Flows)
		}
	}
	if want := cfg.withDefaults(); !reflect.DeepEqual(run.Config, want) || run.Payload != want.Payload {
		t.Errorf("config %+v, payload %d; want %+v", run.Config, run.Payload, want)
	}
	if run.Sent == 0 || run.BrokenFlows != 0 {
		t.Errorf("%d sent, %d broken flows", run.Sent, run.BrokenFlows)
	}
}

// two responders with 1 and 2 stored asks, two initiators with 1 and 0
// answers to 4 and 3 asks that opened: 3, 1 and 7 in the run
func TestAskCountersSumOverTheClients(t *testing.T) {
	var cr ConversationRun
	for _, st := range []conversation.Stats{
		{Answers: 1, Session: e2e.Stats{AsksReceived: 4}},
		{Session: e2e.Stats{AsksReceived: 3}},
		{Asks: 1},
		{Asks: 2},
	} {
		cr.addClient(st)
	}
	if want := (ConversationRun{Asks: 3, Answers: 1, AsksReceived: 7}); !reflect.DeepEqual(cr, want) {
		t.Fatalf("%+v, want %+v", cr, want)
	}
}
