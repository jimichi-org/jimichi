package main

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/jimichi-org/jimichi/conversation"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/link"
)

const (
	conversationTopology = "conversation"
	roleClaim            = "claim"
	roleControl          = "control"
	leakPrefix           = "leak-"
	// a guide for the span of the lead correlator beyond the waits it adds up
	spanMargin = 50 * time.Millisecond
	// the control detects the leak when the lower bound of its median AUC is
	// above the corridor
	controlThreshold = 0.55

	defaultConversations    = 32
	defaultConversationTime = 30 * time.Second
	defaultConversationBins = "10ms,100ms"
	maxConversationTime     = 4 * time.Minute

	// copy of minPeerMemlock in cmd/client/peer.go, the pages one -peer
	// client locks at its peak, over a hybrid link and with a hybrid end-to-end
	// renewal; an upper bound here, where the handshake is classical and never renewed
	peerMemlock = 216 << 10
	// keys of one circuit on one relay: the link it came in on and the one it
	// leaves by, two cipher keys each, its cell key and a handshake in flight
	relayCircuitPages = 6
)

type conversationFlags struct {
	explicit                     map[string]bool
	flows, hops, repeats, claims int
	duration, send, peerRate     time.Duration
	bins                         string
	corridor, base               float64
	seed                         int64
	suite                        jcrypto.Suite
	kem                          link.KEM
	rev, out                     string
	load                         *loadCtx
}

type conversationLevel struct {
	traffic     string
	fetchFactor time.Duration
	coverPuts   bool
	leak        bool
}

func (l conversationLevel) role() string {
	if l.leak {
		return roleControl
	}
	return roleClaim
}

// each claim is followed by its control, which adds a cover cell at every
// send and delivery on top of the same schedule
func conversationLevels() []conversationLevel {
	var out []conversationLevel
	for _, l := range []conversationLevel{{"cover", 1, true, false}, {"nocover", 1, false, false}, {"nocover-fetch-2x", 2, false, false}} {
		control := l
		control.traffic, control.leak = leakPrefix+l.traffic, true
		out = append(out, l, control)
	}
	return out
}

// the waits a message adds before B sees it: up to a tick of A to leave, up to
// a tick of B to be fetched, a forward pass of each over the relays and the jitter
func leadSpan(bin, aRate, bRate time.Duration, hops int, period, jitter time.Duration) int {
	wait := aRate + bRate + time.Duration(3*hops)*period + 2*jitter + spanMargin
	return int((wait + bin - 1) / bin)
}

func memlockNeed(k, hops int) uint64 {
	clients := uint64(2 * k)
	return clients*peerMemlock + uint64(hops)*clients*relayCircuitPages*uint64(os.Getpagesize())
}

// an error of the budget call means no linux, where nothing is locked to check
func conversationMemlock(k, hops int, budget uint64, budgetErr error) error {
	if budgetErr != nil || budget == ^uint64(0) {
		return nil
	}
	if need := memlockNeed(k, hops); budget < need {
		return fmt.Errorf("conversation: %d conversations need %d bytes of RLIMIT_MEMLOCK, the budget is %d", k, need, budget)
	}
	return nil
}

// under a policy that locks, a page that cannot be locked is an error of the
// call that wanted it, which may come mid-window from the ratchet; so the
// budget is checked before the first run
func conversationPreflight(k, hops int, stderr io.Writer) int {
	budget, budgetErr := secmem.MemlockBudget()
	if budgetErr == nil && secmem.CurrentPolicy().Lock {
		probe, err := secmem.New(32)
		switch {
		case errors.Is(err, secmem.ErrNotLocked):
			fmt.Fprintln(stderr, "conversation: key memory needs mlock: RLIMIT_MEMLOCK")
			return 2
		case err != nil:
			fmt.Fprintf(stderr, "conversation: probe: %v\n", err)
			return 1
		}
		locked := probe.Locked()
		probe.Release()
		if !locked {
			fmt.Fprintln(stderr, "conversation: key memory is not locked: RLIMIT_MEMLOCK")
			return 2
		}
	}
	if err := conversationMemlock(k, hops, budget, budgetErr); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return 0
}

type conversationPlan struct {
	f      conversationFlags
	bins   []time.Duration
	levels []conversationLevel
	cfgs   []lab.Config
}

func planConversation(f conversationFlags, stderr io.Writer) (conversationPlan, int) {
	fail := func(format string, a ...any) (conversationPlan, int) {
		fmt.Fprintf(stderr, "conversation: "+format+"\n", a...)
		return conversationPlan{}, 2
	}
	for _, name := range []string{"nodes", "rogue", "samples", "missing", "leftout", "withhold", "train"} {
		if f.explicit[name] {
			return fail("-%s is not read by the conversation set", name)
		}
	}
	r := f.peerRate
	if least := conversation.MinRate(conversation.DefaultReplyTimeout); r < least {
		return fail("-peer-rate %v: want at least %v", r, least)
	}
	// lab.Validate holds the slower side of a level to the same bound
	if most := conversation.MaxRate(conversation.DefaultStaleAfter); r > most {
		return fail("-peer-rate %v: want at most %v", r, most)
	}
	if !f.explicit["flows"] {
		f.flows = defaultConversations
	}
	if !f.explicit["duration"] {
		f.duration = defaultConversationTime
	}
	if !f.explicit["send"] {
		f.send = 4 * r
	}
	if !f.explicit["bins"] {
		f.bins = defaultConversationBins
	}
	switch {
	case f.flows < 2:
		return fail("-flows %d: the attack needs false pairs, at least 2 conversations", f.flows)
	case f.duration <= 0 || f.duration > maxConversationTime:
		return fail("-duration %v: want above 0 and at most %v, a record of the mailbox lives 5 minutes", f.duration, maxConversationTime)
	case f.send < 4*r:
		return fail("-send %v: want at least 4 x -peer-rate, %v, for the load rule of the level that fetches every %v", f.send, 4*r, 2*r)
	case f.repeats < 1:
		return fail("-repeats %d: want at least 1", f.repeats)
	case !(f.corridor > 0 && f.corridor < 0.5):
		return fail("-corridor %v must lie in (0, 0.5)", f.corridor)
	case f.repeats > 1 && !f.explicit["claims"]:
		return fail("-repeats %d: -claims must be given, the m of the whole series fixed before it", f.repeats)
	case f.claims < 1:
		return fail("-claims %d: want at least 1", f.claims)
	}
	bins, err := parseBins(f.bins)
	if err != nil {
		return fail("-bins: %v", err)
	}
	if !f.explicit["claims"] {
		f.claims = 3 * len(bins)
	}
	levels := conversationLevels()
	for _, bin := range bins {
		if r%bin != 0 {
			return fail("-bins %v: -peer-rate %v is not a multiple of it, the tick would not be removed", bin, r)
		}
		// a short last window would move the mean of its phase and leave a
		// trace of the tick after deseasoning
		if f.duration%bin != 0 {
			return fail("-bins %v: -duration %v is not a multiple of it, the last window would be short", bin, f.duration)
		}
		n := int((f.duration + bin - 1) / bin)
		span := 0
		for _, l := range levels {
			span = max(span, leadSpan(bin, r, l.fetchFactor*r, f.hops, 0, 0))
		}
		if 2*(n-span) < n {
			return fail("-bins %v: %d windows and a span of %d leave fewer than half of them to score", bin, n, span)
		}
	}
	p := conversationPlan{f: f, bins: bins, levels: levels}
	for _, l := range levels {
		cfg := lab.Config{
			Hops: f.hops, Flows: f.flows, Duration: f.duration, SendEvery: f.send, Suite: f.suite, LinkKEM: f.kem,
			Conversation: &lab.ConversationConfig{ARate: r, BRate: l.fetchFactor * r, CoverPuts: l.coverPuts, Leak: l.leak},
		}
		if err := lab.Validate(cfg); err != nil {
			return fail("%s: %v", l.traffic, err)
		}
		p.cfgs = append(p.cfgs, cfg)
	}
	return p, 0
}

// one row per run and window; every float that can be undefined is a pointer,
// since a NaN would lose the whole report
type conversationRow struct {
	Topology    string  `json:"topology"`
	Traffic     string  `json:"traffic"`
	Role        string  `json:"role"`
	Bin         string  `json:"bin"`
	SpanBins    int     `json:"span_bins"`
	Span        string  `json:"span"`
	PeriodBinsA int     `json:"period_bins_a"`
	PeriodBinsB int     `json:"period_bins_b"`
	Repeat      int     `json:"repeat"`
	Position    int     `json:"position"`
	BaseSeed    int64   `json:"base_seed"`
	Seed        int64   `json:"seed"`
	Suite       string  `json:"suite"`
	LinkKEM     string  `json:"link_kem"`
	E2EKEM      string  `json:"e2e_kem"`
	E2ERenew    string  `json:"e2e_renew"`
	Hops        int     `json:"hops"`
	K           int     `json:"conversations"`
	Clients     int     `json:"clients"`
	Duration    string  `json:"duration"`
	Send        string  `json:"send_mean_gap"`
	RateA       string  `json:"rate_a"`
	RateB       string  `json:"rate_b"`
	CoverPuts   bool    `json:"cover_puts"`
	Leak        bool    `json:"leak"`
	RelayPeriod string  `json:"relay_period"`
	Jitter      string  `json:"jitter"`
	Payload     int     `json:"payload_bytes"`
	Claims      int     `json:"claims"`
	Rev         string  `json:"rev"`
	GOOS        string  `json:"goos"`
	NumCPU      int     `json:"num_cpu"`
	GOMAXPROCS  int     `json:"gomaxprocs"`
	LoadBefore  string  `json:"loadavg_before"`
	LoadAfter   string  `json:"loadavg_after"`
	Memlock     *uint64 `json:"memlock_budget"`

	Direction  string `json:"direction"`
	Deseasoned bool   `json:"deseasoned"`

	AUC            *float64  `json:"auc"`
	AUCLow         *float64  `json:"auc_ci_low"`
	AUCHigh        *float64  `json:"auc_ci_high"`
	CIMethod       string    `json:"auc_ci_method"`
	TPR            *float64  `json:"tpr_at_fpr_0.01"`
	TopOne         *float64  `json:"top1_accuracy"`
	Pairs          int       `json:"pairs"`
	UndefinedPairs int       `json:"undefined_pairs"`
	CIDegenerate   bool      `json:"ci_degenerate"`
	TrueRank       *float64  `json:"true_rank"`
	RankCounts     []float64 `json:"rank_counts"`
	NullAUCSD      *float64  `json:"null_auc_sd"`

	SessionsReady bool   `json:"sessions_ready"`
	ReadyAfter    string `json:"ready_after"`
	Unready       int    `json:"unready_conversations"`

	MessagesA     int `json:"messages_a"`
	MessagesB     int `json:"messages_b"`
	DeliveredAB   int `json:"delivered_a2b"`
	DeliveredBA   int `json:"delivered_b2a"`
	UndeliveredAB int `json:"undelivered_a2b"`
	UndeliveredBA int `json:"undelivered_b2a"`
	LeakA         int `json:"leak_a"`
	LeakB         int `json:"leak_b"`
	LeakAWindow   int `json:"leak_a_in_window"`
	LeakBWindow   int `json:"leak_b_in_window"`
	LeakFailed    int `json:"leak_failed"`

	FramesA      int      `json:"frames_a"`
	FramesABack  int      `json:"frames_a_back"`
	FramesB      int      `json:"frames_b"`
	FramesBBack  int      `json:"frames_b_back"`
	MultiplierA  *float64 `json:"entry_multiplier_a"`
	MultiplierB  *float64 `json:"entry_multiplier_b"`
	DeliveryAB50 *string  `json:"delivery_a2b_p50"`
	DeliveryAB95 *string  `json:"delivery_a2b_p95"`
	DeliveryAB99 *string  `json:"delivery_a2b_p99"`
	DeliveryBA50 *string  `json:"delivery_b2a_p50"`
	DeliveryBA95 *string  `json:"delivery_b2a_p95"`
	DeliveryBA99 *string  `json:"delivery_b2a_p99"`

	TickLagA *string `json:"tick_lag_p99_a"`
	TickLagB *string `json:"tick_lag_p99_b"`
	// the offset from the tick grid of the first frame after a Send against
	// the other frames: a tick that seals a record sends after the seal
	MessageLagA *string `json:"tick_lag_p50_message_a"`
	EmptyLagA   *string `json:"tick_lag_p50_empty_a"`
	MessageLagB *string `json:"tick_lag_p50_message_b"`
	EmptyLagB   *string `json:"tick_lag_p50_empty_b"`

	RelayBrokenCircuits uint64   `json:"relay_broken_circuits"`
	RelayDroppedCells   uint64   `json:"relay_dropped_cells"`
	RelayTimedOut       uint64   `json:"relay_timed_out"`
	RelayExpired        uint64   `json:"relay_expired"`
	RelayRefused        uint64   `json:"relay_refused"`
	BrokenFlows         int      `json:"broken_flows"`
	ClientClosed        []bool   `json:"client_closed"`
	ClientClosedAfter   []string `json:"client_closed_after"`
	Rebuilds            uint64   `json:"rebuilds"`
	Refusals            uint64   `json:"refusals"`
	BadReplies          uint64   `json:"bad_replies"`
	ConversationErrors  uint64   `json:"conversation_errors"`
	PutRefused          uint64   `json:"put_refused"`
	WindowFull          uint64   `json:"window_full"`
	OutboxDropped       uint64   `json:"outbox_dropped"`
	HeldDropped         uint64   `json:"held_dropped"`
	InboxDropped        uint64   `json:"inbox_dropped"`
	Stale               uint64   `json:"stale"`
	Asks                uint64   `json:"asks"`
	Answers             uint64   `json:"answers"`
	AsksReceived        uint64   `json:"asks_received"`
	MailboxPutFull      uint64   `json:"mailbox_put_full"`
	MailboxPutRefused   uint64   `json:"mailbox_put_refused"`
	MailboxBad          uint64   `json:"mailbox_bad"`
	MailboxExpired      uint64   `json:"mailbox_expired"`
	MailboxEvicted      uint64   `json:"mailbox_evicted"`
	MailboxRecordsLeft  int      `json:"mailbox_records_left"`
	KeysLocked          bool     `json:"keys_locked"`
	FetchLocked         bool     `json:"fetch_locked"`
	loadMark

	lrun *loadRun
	// read in ms by the summary
	deliveryAB50, deliveryBA50, tickLagA, tickLagB *float64
	scores                                         []metrics.Score
}

// a broken run lost a circuit or the instrument, a limited one lost cells or
// messages to a limit; neither depends on the truth, so leaving them out does
// not move the AUC
func (r conversationRow) broken() bool {
	return r.RelayBrokenCircuits > 0 || r.BrokenFlows > 0 || r.Rebuilds > 0 || r.Refusals > 0 || r.BadReplies > 0 ||
		r.ConversationErrors > 0 || r.MailboxBad > 0 || slices.Contains(r.ClientClosed, true) || r.LeakFailed > 0
}

func (r conversationRow) limited() bool {
	return r.RelayTimedOut > 0 || r.RelayExpired > 0 || r.RelayRefused > 0 || r.PutRefused > 0 || r.OutboxDropped > 0 ||
		r.HeldDropped > 0 || r.InboxDropped > 0 || r.Stale > 0 || r.MailboxPutFull > 0 || r.MailboxPutRefused > 0 ||
		r.MailboxExpired > 0 || r.MailboxEvicted > 0 || r.UndeliveredAB > 0 || r.UndeliveredBA > 0
}

func (r conversationRow) unready() bool { return !r.SessionsReady }

func (r conversationRow) degenerate() bool { return r.UndefinedPairs == r.Pairs }

// neither broken, limited nor unready: what the instrument can be judged on
func (r conversationRow) eligible() bool { return !r.broken() && !r.limited() && !r.unready() }

func (r conversationRow) clean() bool { return r.eligible() && !r.degenerate() }

type conversationDetail struct {
	Topology     string      `json:"topology"`
	Traffic      string      `json:"traffic"`
	Bin          string      `json:"bin"`
	Span         int         `json:"span"`
	A            [][]float64 `json:"a"`
	B            [][]float64 `json:"b"`
	ADeseasoned  [][]float64 `json:"a_deseasoned"`
	BDeseasoned  [][]float64 `json:"b_deseasoned"`
	LeadB        [][]float64 `json:"lead_b"`
	Scores       [][]float64 `json:"scores"`
	PeriodBinsA  int         `json:"period_bins_a"`
	PeriodBinsB  int         `json:"period_bins_b"`
	Conversation int         `json:"conversations"`
}

func optDuration(d time.Duration, ok bool) (*string, *float64) {
	if !ok {
		return nil, nil
	}
	s := d.Round(time.Microsecond).String()
	ms := float64(d) / float64(time.Millisecond)
	return &s, &ms
}

func percentileOf(samples []time.Duration, q float64) (*string, *float64) {
	v, ok := metrics.Percentile(samples, q)
	return optDuration(v, ok)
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

// x mod period folded into [-period/2, period/2)
func foldToTick(x, period time.Duration) time.Duration {
	r := x % period
	switch {
	case r >= (period+1)/2:
		r -= period
	case r < -period/2:
		r += period
	}
	return r
}

// the offset of each forward frame in the window from the tick grid of its
// trace, split by whether a Send of its client came after the frame before it.
// The client ticks on a ticker, so the grid is fixed; it is placed at the
// median offset, where the frames without a message sit, and a late frame
// does not move the frames after it as a gap would
func sealLag(traces, sends [][]time.Duration, window, period time.Duration) (message, empty []time.Duration) {
	for c, t := range traces {
		var in []time.Duration
		for _, e := range t {
			if e < window {
				in = append(in, e)
			}
		}
		if len(in) == 0 || period < 1 {
			continue
		}
		offsets := make([]time.Duration, len(in))
		for i, e := range in {
			offsets[i] = foldToTick(e-in[0], period)
		}
		grid, _ := metrics.Percentile(offsets, 0.5)
		for i, e := range in {
			from := time.Duration(math.MinInt64)
			if i > 0 {
				from = in[i-1]
			}
			carries := false
			if c < len(sends) {
				for _, s := range sends[c] {
					if s > from && s <= e {
						carries = true
						break
					}
				}
			}
			lag := foldToTick(offsets[i]-grid, period)
			if carries {
				message = append(message, lag)
			} else {
				empty = append(empty, lag)
			}
		}
	}
	return message, empty
}

func relativeTo(moments [][]time.Duration, origin time.Duration) [][]time.Duration {
	out := make([][]time.Duration, len(moments))
	for i, m := range moments {
		for _, v := range m {
			out[i] = append(out[i], v-origin)
		}
	}
	return out
}

// the gaps of the forward frames of every trace in the window against the
// tick of its side, pooled
func tickLag(traces [][]time.Duration, window, period time.Duration) (*string, *float64) {
	var gaps []time.Duration
	for _, t := range traces {
		var in []time.Duration
		for _, e := range t {
			if e < window {
				in = append(in, e)
			}
		}
		gaps = append(gaps, metrics.GapDeviation(in, period)...)
	}
	return percentileOf(gaps, 0.99)
}

func analyseConversation(run *lab.Run, level conversationLevel, bin time.Duration) (conversationRow, conversationDetail) {
	cfg, cr := run.Config, run.Conversation
	cv := cfg.Conversation
	window := cfg.Duration
	k := len(cr.A)
	forward := func(traces []*lab.Trace) ([][]time.Duration, [][]float64) {
		events := sinceOrigin(traces, run.Origin)
		binned := make([][]float64, len(events))
		for i, e := range events {
			binned[i] = metrics.Bin(e, window, bin)
		}
		return events, binned
	}
	aEvents, a := forward(cr.A)
	bEvents, b := forward(cr.B)
	pa, pb := int(cv.ARate/bin), int(cv.BRate/bin)
	span := leadSpan(bin, cv.ARate, cv.BRate, cfg.Hops, cfg.RelayPeriod, cfg.Jitter)
	truth := make(map[int]int, k)
	for c := range k {
		truth[c] = c
	}
	scores := metrics.ScoreLead(a, b, truth, span, pa, pb)
	ci := metrics.BootstrapAUC(scores, k, 10000, 7)
	frames := func(traces []*lab.Trace) int {
		return metrics.CellsWithin(sinceOrigin(traces, run.Origin), window)
	}
	var budget *uint64
	if v, err := secmem.MemlockBudget(); err == nil {
		budget = &v
	}

	row := conversationRow{
		Topology: conversationTopology, Traffic: level.traffic, Role: level.role(), Bin: bin.String(),
		SpanBins: span, Span: (time.Duration(span) * bin).String(), PeriodBinsA: pa, PeriodBinsB: pb,
		Seed: cfg.Seed, Suite: cfg.Suite.String(), LinkKEM: cfg.KEM().String(), E2EKEM: lab.E2EKEM.String(), E2ERenew: lab.E2ERenew.String(), Hops: cfg.Hops, K: k, Clients: 2 * k,
		Duration: window.String(), Send: cfg.SendEvery.String(), RateA: cv.ARate.String(), RateB: cv.BRate.String(),
		CoverPuts: cv.CoverPuts, Leak: cv.Leak, RelayPeriod: cfg.RelayPeriod.String(), Jitter: cfg.Jitter.String(),
		Payload: cfg.Payload, GOOS: runtime.GOOS, NumCPU: runtime.NumCPU(), GOMAXPROCS: runtime.GOMAXPROCS(0), Memlock: budget,

		Direction: "a-forward:b-forward", Deseasoned: pa > 0 || pb > 0,

		AUC: opt(ci.Point), AUCLow: opt(ci.Low), AUCHigh: opt(ci.High), CIMethod: ci.Method + "-10000",
		TPR: opt(metrics.TPRAtFPR(scores, 0.01)), TopOne: opt(metrics.TopOneAccuracy(scores, k)),
		Pairs: len(scores), UndefinedPairs: metrics.UndefinedPairs(scores), CIDegenerate: ci.Low == ci.High,
		TrueRank: opt(metrics.TrueRank(scores)), RankCounts: metrics.RankCounts(scores),
		NullAUCSD: opt(metrics.NullAUCSD(k, k*(k-1))),

		SessionsReady: cr.Unready == 0, ReadyAfter: cr.ReadyAt.Round(time.Millisecond).String(), Unready: cr.Unready,

		MessagesA: cr.SentA, MessagesB: cr.SentB, DeliveredAB: len(cr.DeliveryAB), DeliveredBA: len(cr.DeliveryBA),
		UndeliveredAB: cr.UndeliveredAB, UndeliveredBA: cr.UndeliveredBA,
		LeakA: len(cr.LeakA), LeakB: len(cr.LeakB),
		LeakAWindow: inWindow(cr.LeakA, run.Origin, run.Origin+window), LeakBWindow: inWindow(cr.LeakB, run.Origin, run.Origin+window),
		LeakFailed: cr.LeakFailed,

		FramesA: frames(cr.A), FramesABack: frames(cr.ABack), FramesB: frames(cr.B), FramesBBack: frames(cr.BBack),

		RelayBrokenCircuits: run.RelayBroken, RelayDroppedCells: run.RelayDropped, RelayTimedOut: run.RelayTimedOut,
		RelayExpired: run.RelayExpired, RelayRefused: run.RelayRefused, BrokenFlows: run.BrokenFlows,
		ClientClosed: make([]bool, len(cr.Closures)), ClientClosedAfter: make([]string, len(cr.Closures)),
		Rebuilds: cr.Rebuilds, Refusals: cr.Refusals, BadReplies: cr.BadReplies, ConversationErrors: cr.ConversationErrors,
		PutRefused: cr.PutRefused, WindowFull: cr.WindowFull, OutboxDropped: cr.OutboxDropped, HeldDropped: cr.HeldDropped,
		InboxDropped: cr.InboxDropped, Stale: cr.Stale, Asks: cr.Asks, Answers: cr.Answers, AsksReceived: cr.AsksReceived,
		MailboxPutFull: cr.Mailbox.PutFull, MailboxPutRefused: cr.Mailbox.PutRefused, MailboxBad: cr.Mailbox.Bad,
		MailboxExpired: cr.Mailbox.Expired, MailboxEvicted: cr.Mailbox.Evicted, MailboxRecordsLeft: cr.RecordsLeft,
		KeysLocked: run.KeysLocked, FetchLocked: cr.FetchLocked,
		scores: scores,
	}
	row.MultiplierA = opt(metrics.Multiplier(row.FramesA, row.MessagesA))
	row.MultiplierB = opt(metrics.Multiplier(row.FramesB, row.MessagesB))
	row.DeliveryAB50, row.deliveryAB50 = percentileOf(cr.DeliveryAB, 0.5)
	row.DeliveryAB95, _ = percentileOf(cr.DeliveryAB, 0.95)
	row.DeliveryAB99, _ = percentileOf(cr.DeliveryAB, 0.99)
	row.DeliveryBA50, row.deliveryBA50 = percentileOf(cr.DeliveryBA, 0.5)
	row.DeliveryBA95, _ = percentileOf(cr.DeliveryBA, 0.95)
	row.DeliveryBA99, _ = percentileOf(cr.DeliveryBA, 0.99)
	// a leak cell is a frame between two ticks, which is not a late tick
	if !cv.Leak {
		row.TickLagA, row.tickLagA = tickLag(aEvents, window, cv.ARate)
		row.TickLagB, row.tickLagB = tickLag(bEvents, window, cv.BRate)
		message, empty := sealLag(aEvents, relativeTo(cr.SendA, run.Origin), window, cv.ARate)
		row.MessageLagA, _ = percentileOf(message, 0.5)
		row.EmptyLagA, _ = percentileOf(empty, 0.5)
		message, empty = sealLag(bEvents, relativeTo(cr.SendB, run.Origin), window, cv.BRate)
		row.MessageLagB, _ = percentileOf(message, 0.5)
		row.EmptyLagB, _ = percentileOf(empty, 0.5)
	}
	for i, c := range cr.Closures {
		if c.Closed {
			row.ClientClosed[i] = true
			row.ClientClosedAfter[i] = max(c.At-run.Origin, 0).Round(time.Millisecond).String()
		}
	}

	d := conversationDetail{Topology: conversationTopology, Traffic: level.traffic, Bin: bin.String(), Span: span,
		A: a, B: b, PeriodBinsA: pa, PeriodBinsB: pb, Conversation: k, Scores: make([][]float64, k)}
	for c := range k {
		d.ADeseasoned = append(d.ADeseasoned, metrics.Deseason(a[c], pa))
		db := metrics.Deseason(b[c], pb)
		d.BDeseasoned = append(d.BDeseasoned, db)
		d.LeadB = append(d.LeadB, metrics.Lead(db, span))
		d.Scores[c] = make([]float64, k)
	}
	for _, s := range scores {
		d.Scores[s.Entry][s.Exit] = s.Value
	}
	return row, d
}

type conversationLine struct {
	Topology string `json:"topology"`
	Traffic  string `json:"traffic"`
	LinkKEM  string `json:"link_kem"`
	E2EKEM   string `json:"e2e_kem"`
	E2ERenew string `json:"e2e_renew"`
	Role     string `json:"role"`
	Bin      string `json:"bin"`
	Claims   int    `json:"claims"`

	Runs           int `json:"runs"`
	BrokenRuns     int `json:"broken_runs"`
	LimitedRuns    int `json:"limited_runs"`
	UnreadyRuns    int `json:"unready_runs"`
	DegenerateRuns int `json:"degenerate_runs"`
	CleanRuns      int `json:"clean_runs"`

	AUC             interval     `json:"auc_median"`
	AUCMin          *float64     `json:"auc_min"`
	AUCMax          *float64     `json:"auc_max"`
	TopOne          *float64     `json:"top1_median"`
	TrueRank        *float64     `json:"true_rank_median"`
	RankAnonymity   anonymityOut `json:"rank_anonymity"`
	RankCorrected   anonymityOut `json:"rank_anonymity_corrected"`
	PooledTPR       *float64     `json:"pooled_tpr_at_fpr_0.01"`
	PooledNegatives *int         `json:"pooled_negatives"`
	PrecisionAtF    *float64     `json:"precision_at_1_over_f"`
	BaseRate        float64      `json:"base_rate"`
	PrecisionAtBase *float64     `json:"precision_at_base_rate"`
	NullAUCSD       *float64     `json:"null_auc_sd"`
	MultiplierA     *float64     `json:"entry_multiplier_a_median"`
	MultiplierB     *float64     `json:"entry_multiplier_b_median"`
	DeliveryAB      *float64     `json:"delivery_a2b_p50_ms_median"`
	DeliveryBA      *float64     `json:"delivery_b2a_p50_ms_median"`
	TickLagA        *float64     `json:"tick_lag_p99_a_ms_median"`
	TickLagB        *float64     `json:"tick_lag_p99_b_ms_median"`

	// the control: null when the bound does not exist at this n and m
	Detects           *bool    `json:"detects"`
	ControlAUCMedian  *float64 `json:"control_auc_median"`
	ControlAUCMin     *float64 `json:"control_auc_min"`
	ControlShareAbove *float64 `json:"control_share_above_0.55"`
	// the claim: verdict is null unless the corridor rule decided
	CorridorLow   *float64 `json:"auc_corridor_low"`
	CorridorHigh  *float64 `json:"auc_corridor_high"`
	Verdict       *string  `json:"verdict"`
	VerdictReason string   `json:"verdict_reason,omitempty"`

	// over the clean runs; unflagged is the line without the flagged runs
	LoadFlaggedRuns   int               `json:"load_flagged_runs"`
	LoadUncheckedRuns int               `json:"load_unchecked_runs"`
	LoadNativeRuns    int               `json:"load_native_runs"`
	Unflagged         *conversationLine `json:"unflagged,omitempty"`
	LoadNote          string            `json:"load_note"`
	aucs              []float64
	byRepeat          map[int]conversationRow
}

type conversationSummary struct {
	Set           string             `json:"set"`
	Topology      string             `json:"topology"`
	Suite         string             `json:"suite"`
	LinkKEM       string             `json:"link_kem"`
	E2EKEM        string             `json:"e2e_kem"`
	E2ERenew      string             `json:"e2e_renew"`
	Hops          int                `json:"hops"`
	Conversations int                `json:"conversations"`
	CorridorS     float64            `json:"corridor_s"`
	Claims        int                `json:"claims"`
	Lines         []conversationLine `json:"lines"`
	Tests         []coverTest        `json:"tests"`
	Load          *loadSetup         `json:"load"`
}

func medianOf(rows []conversationRow, of func(conversationRow) *float64) *float64 {
	var v []float64
	for _, r := range rows {
		if p := of(r); p != nil {
			v = append(v, *p)
		}
	}
	return opt(metrics.Median(v))
}

func conversationLineOf(g []conversationRow, base float64, claims int) conversationLine {
	l := conversationLine{Topology: g[0].Topology, Traffic: g[0].Traffic, LinkKEM: kemOf(g[0].LinkKEM), E2EKEM: kemOf(g[0].E2EKEM), E2ERenew: renewOf(g[0].E2ERenew), Role: g[0].Role, Bin: g[0].Bin, Claims: claims,
		Runs: len(g), BaseRate: base, byRepeat: map[int]conversationRow{}}
	var clean []conversationRow
	for _, r := range g {
		l.byRepeat[r.Repeat] = r
		if r.broken() {
			l.BrokenRuns++
		}
		if r.limited() {
			l.LimitedRuns++
		}
		if r.unready() {
			l.UnreadyRuns++
		}
		if r.degenerate() {
			l.DegenerateRuns++
		}
		if r.clean() {
			clean = append(clean, r)
		}
	}
	l.CleanRuns = len(clean)
	var counts []float64
	countsDefined := true
	var pooled []metrics.Score
	var ranks []float64
	for _, r := range clean {
		if r.AUC != nil {
			l.aucs = append(l.aucs, *r.AUC)
		}
		if r.TrueRank != nil {
			ranks = append(ranks, *r.TrueRank)
		}
		switch {
		case r.RankCounts == nil || counts != nil && len(r.RankCounts) != len(counts):
			countsDefined = false
		case counts == nil:
			counts = slices.Clone(r.RankCounts)
		default:
			for i, c := range r.RankCounts {
				counts[i] += c
			}
		}
		pooled = append(pooled, r.scores...)
	}
	l.AUC = optInterval(metrics.QuantileInterval(l.aucs, 0.5, 0.95))
	if len(l.aucs) > 0 {
		l.AUCMin, l.AUCMax = opt(slices.Min(l.aucs)), opt(slices.Max(l.aucs))
	}
	l.TopOne = medianOf(clean, func(r conversationRow) *float64 { return r.TopOne })
	l.TrueRank = opt(metrics.Median(ranks))
	if !countsDefined || len(clean) < 2 {
		counts = nil
	}
	plugIn, corrected := metrics.RankAnonymity(counts)
	l.RankAnonymity, l.RankCorrected = optAnonymity(plugIn), optAnonymity(corrected)
	tpr := metrics.TPRAtFPR(pooled, 0.01)
	l.PooledTPR = opt(tpr)
	if len(pooled) > 0 {
		negatives := 0
		for _, s := range pooled {
			if !s.True {
				negatives++
			}
		}
		l.PooledNegatives = &negatives
	}
	k := g[0].K
	l.PrecisionAtF = opt(metrics.PrecisionAtBaseRate(tpr, 0.01, 1/float64(k)))
	l.PrecisionAtBase = opt(metrics.PrecisionAtBaseRate(tpr, 0.01, base))
	l.NullAUCSD = opt(metrics.NullAUCSD(k, k*(k-1)))
	l.MultiplierA = medianOf(clean, func(r conversationRow) *float64 { return r.MultiplierA })
	l.MultiplierB = medianOf(clean, func(r conversationRow) *float64 { return r.MultiplierB })
	l.DeliveryAB = medianOf(clean, func(r conversationRow) *float64 { return r.deliveryAB50 })
	l.DeliveryBA = medianOf(clean, func(r conversationRow) *float64 { return r.deliveryBA50 })
	l.TickLagA = medianOf(clean, func(r conversationRow) *float64 { return r.tickLagA })
	l.TickLagB = medianOf(clean, func(r conversationRow) *float64 { return r.tickLagB })

	eligible, partly := 0, false
	for _, r := range g {
		if r.eligible() {
			eligible++
			if !r.degenerate() && r.UndefinedPairs > 0 {
				partly = true
			}
		}
	}
	if l.Role == roleControl {
		low := metrics.QuantileInterval(l.aucs, 0.5, 1-0.05/float64(claims)).Low
		if p := opt(low); p != nil {
			detects := *p > controlThreshold
			l.Detects = &detects
		}
		l.ControlAUCMedian, l.ControlAUCMin = l.AUC.Median, l.AUCMin
		if len(l.aucs) > 0 {
			above := 0
			for _, v := range l.aucs {
				if v > controlThreshold {
					above++
				}
			}
			l.ControlShareAbove = opt(float64(above) / float64(len(l.aucs)))
		}
		return l
	}
	l.VerdictReason = "few_runs"
	if eligible > 0 && len(clean) == 0 {
		l.VerdictReason = "constant"
	} else if partly {
		l.VerdictReason = "partly_undefined"
	}
	return l
}

// the claim takes the reason of its control at the same window; the first
// matching reason wins
func judge(claim *conversationLine, control *conversationLine, s float64) {
	low, high, verdict := corridor(claim.aucs, s, claim.Claims)
	claim.CorridorLow, claim.CorridorHigh = opt(low), opt(high)
	switch {
	case claim.VerdictReason == "constant" || claim.VerdictReason == "partly_undefined":
	case verdict == "" || control == nil || control.Detects == nil:
		claim.VerdictReason = "few_runs"
	case !*control.Detects:
		claim.VerdictReason = "control_blind"
	default:
		claim.Verdict, claim.VerdictReason = &verdict, verdict
	}
}

// what shares a median: lines over links or handshakes with another KEM or with
// another pause between renewals do not
type conversationKey struct{ traffic, kem, e2eKEM, renew, bin string }

func (r conversationRow) line() conversationKey {
	return conversationKey{r.Traffic, kemOf(r.LinkKEM), kemOf(r.E2EKEM), renewOf(r.E2ERenew), r.Bin}
}

func (l conversationLine) line() conversationKey {
	return conversationKey{l.Traffic, l.LinkKEM, l.E2EKEM, l.E2ERenew, l.Bin}
}

// every line twice: over all rows, and with the flagged runs of the claim and
// of its control left out, judged the same way
func summariseConversation(rows []conversationRow, s float64, claims int, base float64) conversationSummary {
	sum := summariseConversationRows(rows, s, claims, base)
	var kept []conversationRow
	for _, r := range rows {
		if !r.LoadFlagged {
			kept = append(kept, r)
		}
	}
	unflagged := summariseConversationRows(kept, s, claims, base)
	for i := range sum.Lines {
		l := &sum.Lines[i]
		for _, r := range rows {
			if r.line() != l.line() || !r.clean() {
				continue
			}
			if r.LoadFlagged {
				l.LoadFlaggedRuns++
			}
			if !r.LoadChecked {
				l.LoadUncheckedRuns++
			}
			if r.LoadHostStatus == "native" {
				l.LoadNativeRuns++
			}
		}
		u := conversationLine{Topology: l.Topology, Traffic: l.Traffic, LinkKEM: l.LinkKEM, E2EKEM: l.E2EKEM, E2ERenew: l.E2ERenew, Role: l.Role, Bin: l.Bin, Claims: l.Claims, BaseRate: base}
		if l.Role == roleClaim {
			u.VerdictReason = "few_runs"
		}
		for _, v := range unflagged.Lines {
			if v.line() == l.line() {
				u = v
			}
		}
		l.Unflagged = &u
		l.LoadNote = metrics.LoadNote(l.LoadFlaggedRuns, l.CleanRuns, u.CleanRuns, deref(l.Verdict), deref(u.Verdict))
	}
	return sum
}

// G and H_peak against the AUC of the clean rows, pooled over the lines
func conversationOutcome(rows []conversationRow) []loadOutcome {
	var order []conversationKey
	byLine := map[conversationKey]*loadPairs{}
	for _, r := range rows {
		if !r.clean() || r.AUC == nil {
			continue
		}
		k := r.line()
		p, ok := byLine[k]
		if !ok {
			p = &loadPairs{}
			byLine[k] = p
			order = append(order, k)
		}
		p.add(r.loadMark, *r.AUC)
	}
	var lines []loadPairs
	for _, k := range order {
		lines = append(lines, *byLine[k])
	}
	return loadOutcomes("auc", lines)
}

func summariseConversationRows(rows []conversationRow, s float64, claims int, base float64) conversationSummary {
	sum := conversationSummary{Set: conversationTopology, Topology: conversationTopology, CorridorS: s, Claims: claims,
		Lines: []conversationLine{}, Tests: []coverTest{}}
	if len(rows) == 0 {
		return sum
	}
	sum.Suite, sum.LinkKEM, sum.E2EKEM = rows[0].Suite, kemOf(rows[0].LinkKEM), kemOf(rows[0].E2EKEM)
	sum.E2ERenew = renewOf(rows[0].E2ERenew)
	sum.Hops, sum.Conversations = rows[0].Hops, rows[0].K
	rank := map[string]int{}
	for i, l := range conversationLevels() {
		rank[l.traffic] = i
	}
	var bins []string
	groups := map[conversationKey][]conversationRow{}
	for _, r := range rows {
		if !slices.Contains(bins, r.Bin) {
			bins = append(bins, r.Bin)
		}
		groups[r.line()] = append(groups[r.line()], r)
	}
	var keys []conversationKey
	for k := range groups {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b conversationKey) int {
		if a.kem != b.kem {
			return strings.Compare(a.kem, b.kem)
		}
		if a.e2eKEM != b.e2eKEM {
			return strings.Compare(a.e2eKEM, b.e2eKEM)
		}
		if a.renew != b.renew {
			return strings.Compare(a.renew, b.renew)
		}
		if a.traffic != b.traffic {
			return rank[a.traffic] - rank[b.traffic]
		}
		return slices.Index(bins, a.bin) - slices.Index(bins, b.bin)
	})
	lines := map[conversationKey]*conversationLine{}
	for _, k := range keys {
		l := conversationLineOf(groups[k], base, claims)
		sum.Lines = append(sum.Lines, l)
	}
	for i := range sum.Lines {
		l := &sum.Lines[i]
		lines[l.line()] = l
	}
	var names []coverTest
	var tests []metrics.Test
	for i := range sum.Lines {
		l := &sum.Lines[i]
		if l.Role != roleClaim {
			continue
		}
		control := lines[conversationKey{leakPrefix + l.Traffic, l.LinkKEM, l.E2EKEM, l.E2ERenew, l.Bin}]
		judge(l, control, s)
		if control == nil {
			continue
		}
		var repeats []int
		for r := range control.byRepeat {
			if _, ok := l.byRepeat[r]; ok {
				repeats = append(repeats, r)
			}
		}
		slices.Sort(repeats)
		var x, y []float64
		for _, r := range repeats {
			p, q := control.byRepeat[r], l.byRepeat[r]
			if p.clean() && q.clean() && p.AUC != nil && q.AUC != nil {
				x, y = append(x, *p.AUC), append(y, *q.AUC)
			}
		}
		tests = append(tests, metrics.Wilcoxon(x, y))
		names = append(names, coverTest{Family: "leak", Name: control.Traffic + " against " + l.Traffic + kemTag(l.LinkKEM) + e2eKEMTag(l.E2EKEM) + e2eRenewTag(l.E2ERenew) + " at " + l.Bin,
			Pairs: len(x), DroppedPairs: len(repeats) - len(x)})
	}
	sum.Tests = append(sum.Tests, family(names, tests)...)
	return sum
}

func printConversationRow(w io.Writer, r conversationRow) {
	note := ""
	switch {
	case r.broken():
		note = "broken"
	case r.limited():
		note = "limited"
	case r.unready():
		note = "unready"
	case r.degenerate():
		note = "degenerate"
	}
	fmt.Fprintf(w, "%-22s %6s %3d %3d %8s [%6s, %6s] %6s %6d %6d %4d %s\n",
		r.Traffic, r.Bin, r.Repeat, r.SpanBins, dash(r.AUC), dash(r.AUCLow), dash(r.AUCHigh), dash(r.TopOne),
		r.FramesA, r.FramesB, r.UndeliveredAB+r.UndeliveredBA, note)
}

func conversationVerdict(l conversationLine) string {
	if l.Role != roleControl {
		return l.VerdictReason
	}
	if l.Detects == nil {
		return "detects -"
	}
	return fmt.Sprintf("detects %v", *l.Detects)
}

func printConversationSummary(w io.Writer, sum conversationSummary) {
	fmt.Fprintf(w, "\nsuite %s%s, %d conversations over %d hops, corridor s %v, claims %d\n", sum.Suite, kemTag(sum.LinkKEM)+e2eKEMTag(sum.E2EKEM)+e2eRenewTag(sum.E2ERenew), sum.Conversations, sum.Hops, sum.CorridorS, sum.Claims)
	printLoadHeader(w, sum.Load)
	fmt.Fprintf(w, "%-22s %6s %4s %4s %4s %4s %4s %5s %26s %26s %s\n",
		"traffic", "bin", "runs", "brk", "lim", "unr", "deg", "clean", "auc median [95% ci]", "corridor", "verdict")
	for _, l := range sum.Lines {
		u := conversationLine{}
		if l.Unflagged != nil {
			u = *l.Unflagged
		}
		fmt.Fprintf(w, "%-22s %6s %4d %4d %4d %4d %4d %5d %8s [%6s, %6s] [%6s, %6s] %s%s\n",
			l.Traffic, l.Bin, l.Runs, l.BrokenRuns, l.LimitedRuns, l.UnreadyRuns, l.DegenerateRuns, l.CleanRuns,
			dash(l.AUC.Median), dash(l.AUC.Low), dash(l.AUC.High), dash(l.CorridorLow), dash(l.CorridorHigh), conversationVerdict(l)+kemTag(l.LinkKEM)+e2eKEMTag(l.E2EKEM)+e2eRenewTag(l.E2ERenew),
			loadTail(l.LoadFlaggedRuns, l.LoadUncheckedRuns, u.AUC, conversationVerdict(u), l.LoadNote))
	}
	for _, t := range sum.Tests {
		fmt.Fprintf(w, "test %-50s pairs %3d dropped %3d W %8s p %8s effect %6s holm %8s\n",
			t.Name, t.Pairs, t.DroppedPairs, dash(t.Statistic), dash(t.P), dash(t.Effect), dash(t.Holm))
	}
	fmt.Fprintln(w, "brk, lim, unr, deg: broken, limited, unready and degenerate runs; only the clean runs enter a value")
	printLoadFooter(w, sum.Load, "auc unflagged")
}

// every repeat runs the six levels in an order of its own, all on the seed of
// the repeat, so a level and its control share their schedules
func runConversation(f conversationFlags, stdout, stderr io.Writer) int {
	p, code := planConversation(f, stderr)
	if code != 0 {
		return code
	}
	f = p.f
	if code := conversationPreflight(f.flows, f.hops, stderr); code != 0 {
		return code
	}
	if err := f.load.start(); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	var rows []conversationRow
	details := []conversationDetail{}
	fmt.Fprintf(stdout, "%-22s %6s %3s %3s %24s %6s %6s %6s %4s\n", "traffic", "bin", "rep", "L", "auc [95% ci]", "top1", "fr a", "fr b", "und")
	for r := 0; r < f.repeats; r++ {
		order := rand.New(rand.NewSource(lab.Derive(f.seed, lab.StreamConvLevels, uint64(r)))).Perm(len(p.levels))
		for position, i := range order {
			level, cfg := p.levels[i], p.cfgs[i]
			cfg.Seed = lab.Derive(f.seed, uint64(r))
			before := loadavg()
			lr := f.load.before(level.traffic)
			run, err := lab.Execute(cfg)
			if err != nil {
				fmt.Fprintf(stderr, "%s: run failed: %v\n", level.traffic, err)
				return 1
			}
			f.load.after(lr)
			after := loadavg()
			for _, bin := range p.bins {
				row, d := analyseConversation(run, level, bin)
				row.Repeat, row.Position, row.BaseSeed, row.Claims, row.Rev = r, position, f.seed, f.claims, f.rev
				row.LoadBefore, row.LoadAfter, row.lrun = before, after, lr
				rows = append(rows, row)
				if r == 0 {
					details = append(details, d)
				}
				printConversationRow(stdout, row)
			}
		}
	}
	f.load.finish()
	for i := range rows {
		rows[i].loadMark = rows[i].lrun.mark
	}
	if err := write(stdout, f.out, "detail-conversation-"+stamp, details); err != nil {
		fmt.Fprintf(stderr, "detail: %v\n", err)
		return 1
	}
	if err := write(stdout, f.out, "correlation-conversation-"+stamp, rows); err != nil {
		fmt.Fprintf(stderr, "report: %v\n", err)
		return 1
	}
	sum := summariseConversation(rows, f.corridor, f.claims, f.base)
	if setup := f.load.setup(); setup != nil {
		setup.Outcome = conversationOutcome(rows)
		sum.Load = setup
	}
	printConversationSummary(stdout, sum)
	if err := write(stdout, f.out, "summary-conversation-"+stamp, sum); err != nil {
		fmt.Fprintf(stderr, "summary: %v\n", err)
		return 1
	}
	return 0
}
