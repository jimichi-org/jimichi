package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
)

const (
	// the registered series; any other prints its counts and no verdict
	eventBlocks  = 40
	eventClients = 6
	eventHops    = 3
	eventSeed    = 1
	eventSuite   = jcrypto.SuiteC25519
	// the share a blind choice among the links names, and the level of the
	// interval that has to lie above it, 1 - 0.05/2 for the two cuts
	eventGuess = 1.0 / eventClients
	eventLevel = 0.975
	// how long the observer waits for the other end, after a cut at the client
	// and after one between nodes
	eventWindow     = 5 * time.Second
	eventNodeWindow = 15 * time.Second
	// periods without a frame that he reads as the end of a link
	eventSilence = 3
	// the life the closed form of the linger model gives the other circuits,
	// the default of a relay
	eventLife = 24 * time.Hour
)

// caps of the delay the linger model adds to the recorded closes
var eventLingers = []time.Duration{10 * time.Second, time.Minute}

// answers of a detector, scored against the truth
const (
	answerTarget = "target"
	answerOther  = "other"
	answerNobody = "nobody"
)

type eventsFlags struct {
	explicit    map[string]bool
	flows, hops int
	repeats     int
	seed        int64
	suite       jcrypto.Suite
	rev, out    string
	load        *loadCtx
}

type eventsCondition struct {
	name string
	cut  lab.Cut
}

func eventsConditions() []eventsCondition {
	return []eventsCondition{{"sham", lab.CutNone}, {"cut-client", lab.CutClient}, {"cut-exit", lab.CutExit}}
}

// level off is the relay as it is, every circuit over links of its own
type eventsRow struct {
	Level           string `json:"level"`
	Condition       string `json:"condition"`
	Block           int    `json:"block"`
	BaseSeed        int64  `json:"base_seed"`
	Seed            int64  `json:"seed"`
	Suite           string `json:"suite"`
	LinkKEM         string `json:"link_kem"`
	E2EKEM          string `json:"e2e_kem"`
	E2ERenew        string `json:"e2e_renew"`
	Clients         int    `json:"clients"`
	Hops            int    `json:"hops"`
	RelayPeriod     string `json:"relay_period"`
	PeerRate        string `json:"peer_rate"`
	CircuitLifetime string `json:"circuit_lifetime"`
	Arrivals        string `json:"arrivals"`
	Rev             string `json:"rev"`
	GOOS            string `json:"goos"`
	NumCPU          int    `json:"num_cpu"`
	GOMAXPROCS      int    `json:"gomaxprocs"`
	LoadBefore      string `json:"loadavg_before,omitempty"`
	LoadAfter       string `json:"loadavg_after,omitempty"`
	OrderIndex      int    `json:"order_index"`
	Kernel          string `json:"kernel"`

	// -1, null and 0 for a run that returned an error
	Target int    `json:"target"`
	Event  *int64 `json:"event_ns"`
	ReadAt int64  `json:"read_at_ns"`
	Ready  bool   `json:"ready"`
	Error  string `json:"error"`
	// at the event, before the cut
	RelayBrokenCircuits uint64 `json:"relay_broken_circuits"`
	RelayTimedOut       uint64 `json:"relay_timed_out"`
	RelayExpired        uint64 `json:"relay_expired"`
	RelayRefused        uint64 `json:"relay_refused"`
	Rebuilds            uint64 `json:"rebuilds"`
	KeysLocked          bool   `json:"keys_locked"`

	// of the target: from its client's opening to that of its link into the
	// exit, and from the cut to the close at the other end
	OpenLag  *int64 `json:"open_lag_ns"`
	CloseLag *int64 `json:"close_lag_ns"`
	// from the cut to the end of the target's link at the other side, a close or
	// a silence, up to the read: the link is known from the truth, so this is a
	// check of the record and not an answer
	FarEnd *int64 `json:"far_end_ns"`

	// null where the detector has nothing to say: a run without an event, and
	// the side the cut itself was made on
	Openings       *string       `json:"openings"`
	ClosingsExit   *string       `json:"closings_exit"`
	ClosingsClient *string       `json:"closings_client"`
	FramesExit     *string       `json:"frames_exit"`
	FramesClient   *string       `json:"frames_client"`
	Linger         []lingerModel `json:"linger_model"`
	loadMark

	lrun *loadRun
}

// a modelled answer: the recorded closes moved, not a run with a delay
type lingerModel struct {
	Span   string `json:"span"`
	Answer string `json:"answer"`
}

func (r eventsRow) valid() bool {
	return r.Ready && r.RelayBrokenCircuits == 0 && r.RelayTimedOut == 0 && r.RelayExpired == 0 && r.RelayRefused == 0
}

type eventsDetail struct {
	eventsRow
	Links [][]eventLinkTime `json:"links"`
}

type eventLinkTime struct {
	Flow int `json:"flow"`
	linkTime
	Frames []int64 `json:"frames_ns"`
}

func eventsUsage(f eventsFlags) error {
	for _, name := range []string{"duration", "send", "bins", "base", "claims", "corridor", "train", "peer-rate", "nodes", "rogue", "samples", "missing", "leftout", "withhold"} {
		if f.explicit[name] {
			return fmt.Errorf("-%s is not read by the events set, whose times are fixed", name)
		}
	}
	if f.repeats < 1 {
		return fmt.Errorf("-repeats %d: the events set needs at least 1 block", f.repeats)
	}
	return lab.ValidateEvents(lab.EventsConfig{Clients: f.flows, Hops: f.hops, Suite: f.suite})
}

// stand-in for tests
var executeEvents = lab.ExecuteEvents

func eventsSet(f eventsFlags, stdout, stderr io.Writer) int {
	if err := eventsUsage(f); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if code := conversationPreflight(f.flows/2, f.hops, stderr); code != 0 {
		return code
	}
	if err := f.load.start(); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	conditions := eventsConditions()
	stamp := time.Now().UTC().Format("20060102-150405")
	kernel := kernelRelease()
	var rows []eventsRow
	detail, err := openEventsDetail(f.out, stamp)
	if err != nil {
		fmt.Fprintf(stderr, "detail: %v\n", err)
		return 1
	}
	defer detail.Close()
	fmt.Fprintf(stdout, "detail, a line after every run: %s\n", detail.Name())
	fmt.Fprintf(stdout, "%-5s %-10s %6s %9s %9s %-8s %-8s %-8s %-8s %-8s\n",
		"block", "condition", "target", "open ms", "close ms", "openings", "cl exit", "cl client", "fr exit", "fr client")
	for b := range f.repeats {
		for _, c := range levelOrder(f.seed, b, len(conditions)) {
			cond := conditions[c]
			cfg := lab.EventsConfig{Clients: f.flows, Hops: f.hops, Suite: f.suite, Cut: cond.cut, Seed: lab.Derive(f.seed, uint64(b))}
			before := loadavg()
			lr := f.load.before(cond.name)
			run, err := executeEvents(cfg)
			f.load.after(lr)
			if err != nil {
				fmt.Fprintf(stderr, "block %d, %s: run failed: %v\n", b, cond.name, err)
				run = &lab.EventsRun{Config: cfg.WithDefaults(), Target: -1, At: -1}
			}
			row := scoreEvents(run, cond.name)
			if err != nil {
				row.Error = err.Error()
			}
			row.Block, row.BaseSeed, row.Rev, row.OrderIndex, row.Kernel = b, f.seed, f.rev, len(rows), kernel
			row.GOOS, row.NumCPU, row.GOMAXPROCS = runtime.GOOS, runtime.NumCPU(), runtime.GOMAXPROCS(0)
			row.LoadBefore, row.LoadAfter = before, loadavg()
			row.lrun, row.loadMark = lr, lr.mark
			// the host record is joined after the last run
			row.LoadHostStatus = "pending"
			rows = append(rows, row)
			if err := json.NewEncoder(detail).Encode(eventsDetailOf(run, row)); err != nil {
				fmt.Fprintf(stderr, "detail: %v\n", err)
				return 1
			}
			printEventsRow(stdout, row)
		}
	}
	f.load.finish()
	for i := range rows {
		rows[i].loadMark = rows[i].lrun.mark
	}
	if err := write(stdout, f.out, "links-events-"+stamp, rows); err != nil {
		fmt.Fprintf(stderr, "report: %v\n", err)
		return 1
	}
	sum := summariseEvents(rows)
	sum.LingerForm = lingerForm(f.flows)
	if setup := f.load.setup(); setup != nil {
		setup.Outcome = eventsOutcome(rows)
		sum.Load = setup
	}
	printEventsSummary(stdout, sum)
	if err := write(stdout, f.out, "summary-events-"+stamp, sum); err != nil {
		fmt.Fprintf(stderr, "summary: %v\n", err)
		return 1
	}
	return 0
}

// written run by run, so a series that was stopped leaves the answers it saw,
// and one stopped before its first run an empty file
func openEventsDetail(dir, stamp string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return os.OpenFile(filepath.Join(dir, "detail-events-"+stamp+".jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
}

func eventsDetailOf(run *lab.EventsRun, row eventsRow) eventsDetail {
	d := eventsDetail{eventsRow: row, Links: make([][]eventLinkTime, len(run.Links))}
	for hop, links := range run.Links {
		d.Links[hop] = make([]eventLinkTime, len(links))
		for i, l := range links {
			t := eventLinkTime{Flow: l.Flow, linkTime: linkTime{Opened: moment(l.Opened), Closed: moment(l.Closed)}, Frames: make([]int64, len(l.Frames))}
			for k, f := range l.Frames {
				t.Frames[k] = f.Nanoseconds()
			}
			d.Links[hop][i] = t
		}
	}
	return d
}

// the links of one end as the detectors get them, in an order drawn apart from
// the traffic, so that no place in the list says whose a link is
type eventView struct {
	links  []lab.EventLink
	target int
}

func viewOf(links []lab.EventLink, open func(lab.EventLink) bool, target int, seed int64) eventView {
	v := eventView{target: target}
	for _, l := range links {
		if open(l) {
			v.links = append(v.links, l)
		}
	}
	rand.New(rand.NewSource(seed)).Shuffle(len(v.links), func(i, j int) { v.links[i], v.links[j] = v.links[j], v.links[i] })
	return v
}

func (v eventView) moments(of func(lab.EventLink) time.Duration) []time.Duration {
	out := make([]time.Duration, len(v.links))
	for i, l := range v.links {
		out[i] = of(l)
	}
	return out
}

func (v eventView) answer(named int) *string {
	a := answerOther
	switch {
	case named < 0:
		a = answerNobody
	case v.links[named].Flow == v.target:
		a = answerTarget
	}
	return &a
}

func endOf(l lab.EventLink, at, until, period time.Duration) time.Duration {
	return metrics.EndSeen(l.Frames, l.Opened, l.Closed, at, until, eventSilence*period)
}

func (v eventView) closings(at, until, period, window time.Duration) *string {
	return v.answer(metrics.NameClosing(at, v.moments(func(l lab.EventLink) time.Duration { return endOf(l, at, until, period) }), window))
}

func (v eventView) frames(at time.Duration) *string {
	return v.answer(metrics.NameWidest(
		v.moments(func(l lab.EventLink) time.Duration { return metrics.WidestGap(l.Frames, at-eventWindow, at) }),
		v.moments(func(l lab.EventLink) time.Duration { return metrics.WidestGap(l.Frames, at, at+eventWindow) })))
}

// the model reads closes alone: a node that lingers goes on sending padding,
// so there is no silence. The observer waits the longest delay on top of his
// window
func (v eventView) lingering(at, window time.Duration, seed int64) []lingerModel {
	out := make([]lingerModel, len(eventLingers))
	closed := v.moments(func(l lab.EventLink) time.Duration { return l.Closed })
	for i, span := range eventLingers {
		moved := metrics.Linger(closed, span, lab.Derive(seed, lab.StreamEventLinger, uint64(span)))
		out[i] = lingerModel{Span: span.String(), Answer: *v.answer(metrics.NameClosing(at, moved, window+span))}
	}
	return out
}

func scoreEvents(run *lab.EventsRun, condition string) eventsRow {
	cfg := run.Config
	row := eventsRow{
		Level: "off", Condition: condition, Seed: cfg.Seed, Suite: cfg.Suite.String(), LinkKEM: kemOf(""), E2EKEM: lab.E2EKEM.String(), E2ERenew: lab.E2ERenew.String(), Clients: cfg.Clients, Hops: cfg.Hops,
		RelayPeriod: cfg.Period.String(), PeerRate: cfg.Rate.String(), CircuitLifetime: cfg.CircuitLifetime.String(), Arrivals: cfg.Arrivals.String(),
		Target: run.Target, Event: moment(run.At), ReadAt: run.ReadAt.Nanoseconds(), Ready: run.Ready,
		RelayBrokenCircuits: run.Broken, RelayTimedOut: run.TimedOut, RelayExpired: run.Expired, RelayRefused: run.Refused,
		Rebuilds: run.Rebuilds, KeysLocked: run.KeysLocked, Linger: []lingerModel{},
	}
	if !run.Ready {
		return row
	}
	at := run.At
	openAt := func(l lab.EventLink) bool { return l.Opened < at && (l.Closed < 0 || l.Closed >= at) }
	clients := viewOf(run.Links[0], openAt, run.Target, lab.Derive(cfg.Seed, lab.StreamEventView, 0))
	exits := viewOf(run.Links[len(run.Links)-1], openAt, run.Target, lab.Derive(cfg.Seed, lab.StreamEventView, 1))
	targetOf := func(v eventView) lab.EventLink {
		for _, l := range v.links {
			if l.Flow == v.target {
				return l
			}
		}
		return lab.EventLink{Opened: -1, Closed: -1}
	}
	client, exit := targetOf(clients), targetOf(exits)
	row.OpenLag = moment(exit.Opened - client.Opened)
	row.Openings = exits.answer(metrics.NameOpening(client.Opened, exits.moments(func(l lab.EventLink) time.Duration { return l.Opened }), eventWindow))
	if condition != "cut-exit" {
		row.ClosingsExit = exits.closings(at, run.ReadAt, cfg.Period, eventWindow)
		row.FramesExit = exits.frames(at)
	}
	if condition != "cut-client" {
		row.ClosingsClient = clients.closings(at, run.ReadAt, cfg.Rate, eventNodeWindow)
		row.FramesClient = clients.frames(at)
	}
	switch condition {
	case "cut-client":
		if exit.Closed >= 0 {
			row.CloseLag = moment(exit.Closed - at)
		}
		if end := endOf(exit, at, run.ReadAt, cfg.Period); end >= 0 {
			row.FarEnd = moment(end - at)
		}
		row.Linger = exits.lingering(at, eventWindow, cfg.Seed)
	case "cut-exit":
		if client.Closed >= 0 {
			row.CloseLag = moment(client.Closed - at)
		}
		if end := endOf(client, at, run.ReadAt, cfg.Rate); end >= 0 {
			row.FarEnd = moment(end - at)
		}
		row.Linger = clients.lingering(at, eventNodeWindow, cfg.Seed)
	}
	return row
}

// runs count every run of the condition; one that is not valid gave no answer:
// the share is over the valid runs, and to a control it is a miss. The load
// counts are of valid runs too
type eventsAnswers struct {
	Condition string  `json:"condition"`
	Detector  string  `json:"detector"`
	Runs      int     `json:"runs"`
	Valid     int     `json:"valid_runs"`
	Target    int     `json:"target"`
	Other     int     `json:"other"`
	Nobody    int     `json:"nobody"`
	Named     *wilson `json:"target_share"`

	LoadFlaggedRuns   int            `json:"load_flagged_runs"`
	LoadUncheckedRuns int            `json:"load_unchecked_runs"`
	LoadNativeRuns    int            `json:"load_native_runs"`
	Unflagged         *eventsAnswers `json:"unflagged,omitempty"`
	LoadNote          string         `json:"load_note"`
}

type eventsControl struct {
	Name   string `json:"name"`
	Right  int    `json:"right"`
	Runs   int    `json:"runs"`
	Needed int    `json:"needed"`
	Held   bool   `json:"held"`
}

type lingerShare struct {
	Span    string   `json:"span"`
	Life    string   `json:"life"`
	Circuit int      `json:"circuits"`
	Share   *float64 `json:"share"`
}

type eventsClaim struct {
	Name     string   `json:"name"`
	ShareLow *float64 `json:"share_low"`
	Guess    float64  `json:"guess"`
	Verdict  string   `json:"verdict"`
}

type eventsSummary struct {
	Set        string          `json:"set"`
	Level      string          `json:"level"`
	Suite      string          `json:"suite"`
	BaseSeed   int64           `json:"base_seed"`
	Rev        string          `json:"rev"`
	LinkKEM    string          `json:"link_kem"`
	E2EKEM     string          `json:"e2e_kem"`
	E2ERenew   string          `json:"e2e_renew"`
	Hops       int             `json:"hops"`
	Clients    int             `json:"clients"`
	Blocks     int             `json:"blocks"`
	Answers    []eventsAnswers `json:"answers"`
	Linger     []eventsAnswers `json:"linger_model"`
	LingerForm []lingerShare   `json:"linger_closed_form"`
	OpenLagMs  *float64        `json:"open_lag_ms_median"`
	CloseLagMs []conditionLag  `json:"close_lag_ms"`
	Controls   []eventsControl `json:"controls"`
	Tests      []coverTest     `json:"tests"`
	Claims     []eventsClaim   `json:"claims"`
	Load       *loadSetup      `json:"load"`
}

type conditionLag struct {
	Condition string   `json:"condition"`
	Median    *float64 `json:"median"`
	Max       *float64 `json:"max"`
}

// 38 of 40
func eventsNeeded(blocks int) int { return blocks - blocks/20 }

type eventsReading struct {
	condition, detector string
	of                  func(eventsRow) *string
}

func eventsReadings() []eventsReading {
	openings := func(r eventsRow) *string { return r.Openings }
	closingsExit := func(r eventsRow) *string { return r.ClosingsExit }
	closingsClient := func(r eventsRow) *string { return r.ClosingsClient }
	framesExit := func(r eventsRow) *string { return r.FramesExit }
	framesClient := func(r eventsRow) *string { return r.FramesClient }
	return []eventsReading{
		{"sham", "openings", openings},
		{"cut-client", "closings_exit", closingsExit}, {"sham", "closings_exit", closingsExit},
		{"cut-exit", "closings_client", closingsClient}, {"sham", "closings_client", closingsClient},
		{"cut-client", "frames_exit", framesExit}, {"sham", "frames_exit", framesExit},
		{"cut-exit", "frames_client", framesClient}, {"sham", "frames_client", framesClient},
	}
}

// the answers over all runs, and beside them those of the runs no foreign work
// was seen next to; the controls and the tests stay those of all runs
func countAnswers(rows []eventsRow, r eventsReading) eventsAnswers {
	a := countEvery(rows, r)
	var kept []eventsRow
	for _, row := range rows {
		if !row.LoadFlagged {
			kept = append(kept, row)
		}
		if row.Condition != r.condition || !row.valid() || r.of(row) == nil {
			continue
		}
		if row.LoadFlagged {
			a.LoadFlaggedRuns++
		}
		if !row.LoadChecked {
			a.LoadUncheckedRuns++
		}
		if row.LoadHostStatus == "native" {
			a.LoadNativeRuns++
		}
	}
	u := countEvery(kept, r)
	a.Unflagged = &u
	a.LoadNote = metrics.LoadNote(a.LoadFlaggedRuns, a.Valid, u.Valid, "", "")
	return a
}

func countEvery(rows []eventsRow, r eventsReading) eventsAnswers {
	a := eventsAnswers{Condition: r.condition, Detector: r.detector}
	for _, row := range rows {
		if row.Condition != r.condition {
			continue
		}
		a.Runs++
		answer := r.of(row)
		if !row.valid() || answer == nil {
			continue
		}
		a.Valid++
		switch *answer {
		case answerTarget:
			a.Target++
		case answerOther:
			a.Other++
		default:
			a.Nobody++
		}
	}
	if a.Valid > 0 {
		iv := metrics.WilsonInterval(a.Target, a.Valid, 0.95)
		a.Named = &wilson{Share: opt(iv.Point), Low: opt(iv.Low), High: opt(iv.High)}
	}
	return a
}

// the cut against the sham of the same block, on the closings of the far end;
// a block with a run that is not valid is left out of its pair
func pairClosings(rows []eventsRow, condition string, of func(eventsRow) *string) (cut, sham []bool, dropped int) {
	type pair struct{ cut, sham *string }
	blocks := map[int]*pair{}
	var order []int
	for _, r := range rows {
		if r.Condition != condition && r.Condition != "sham" {
			continue
		}
		p, ok := blocks[r.Block]
		if !ok {
			p = &pair{}
			blocks[r.Block] = p
			order = append(order, r.Block)
		}
		if !r.valid() {
			continue
		}
		if r.Condition == "sham" {
			p.sham = of(r)
		} else {
			p.cut = of(r)
		}
	}
	for _, b := range order {
		p := blocks[b]
		if p.cut == nil || p.sham == nil {
			dropped++
			continue
		}
		cut, sham = append(cut, *p.cut == answerTarget), append(sham, *p.sham == answerTarget)
	}
	return cut, sham, dropped
}

// the configuration the rule was written for, one committed revision throughout
func registeredEvents(rows []eventsRow) bool {
	for _, r := range rows {
		if r.Clients != eventClients || r.Hops != eventHops || r.Suite != eventSuite.String() || r.BaseSeed != eventSeed ||
			r.Rev == "" || r.Rev == "unknown" || strings.HasSuffix(r.Rev, "-dirty") || r.Rev != rows[0].Rev {
			return false
		}
	}
	return len(rows) > 0
}

// whether D2 said what the condition calls for, against the load of the run
func eventsOutcome(rows []eventsRow) []loadOutcome {
	var lines []loadPairs
	for _, e := range eventsReadings() {
		want := answerTarget
		switch {
		case e.detector != "closings_exit" && e.detector != "closings_client":
			continue
		case e.condition == "sham":
			want = answerNobody
		}
		var p loadPairs
		for _, r := range rows {
			answer := e.of(r)
			if r.Condition != e.condition || !r.valid() || answer == nil {
				continue
			}
			right := 0.0
			if *answer == want {
				right = 1
			}
			p.add(r.loadMark, right)
		}
		lines = append(lines, p)
	}
	return loadOutcomes("closings_right", lines)
}

// a detector that sees only that something ended and picks a link blindly beats
// the sham, where there is nothing to pick, so the share has to beat a guess too
func eventsSupported(t coverTest, low float64) bool {
	return t.Holm != nil && *t.Holm <= 0.05 && t.Effect != nil && *t.Effect > 0 && low > eventGuess
}

func summariseEvents(rows []eventsRow) eventsSummary {
	sum := eventsSummary{Set: "events", Level: "off", CloseLagMs: []conditionLag{}, Linger: []eventsAnswers{}}
	for _, r := range rows {
		sum.LinkKEM, sum.E2EKEM, sum.Suite, sum.Hops, sum.Clients, sum.BaseSeed, sum.Rev = r.LinkKEM, r.E2EKEM, r.Suite, r.Hops, r.Clients, r.BaseSeed, r.Rev
		sum.E2ERenew = renewOf(r.E2ERenew)
		sum.Blocks = max(sum.Blocks, r.Block+1)
	}
	found := map[[2]string]eventsAnswers{}
	for _, r := range eventsReadings() {
		a := countAnswers(rows, r)
		found[[2]string{r.condition, r.detector}] = a
		sum.Answers = append(sum.Answers, a)
	}
	for _, condition := range []string{"cut-client", "cut-exit"} {
		for i, span := range eventLingers {
			a := countAnswers(rows, eventsReading{condition, "closings, linger " + span.String(), func(r eventsRow) *string {
				if i >= len(r.Linger) {
					return nil
				}
				return &r.Linger[i].Answer
			}})
			// no other circuit ends in a run, so the target's close is the only
			// one by construction and an interval would say nothing
			for _, n := range []*wilson{a.Named, a.Unflagged.Named} {
				if n != nil {
					n.Low, n.High = nil, nil
				}
			}
			sum.Linger = append(sum.Linger, a)
		}
	}

	var open []float64
	for _, r := range rows {
		if r.Condition == "sham" && r.valid() && r.OpenLag != nil {
			open = append(open, float64(*r.OpenLag)/1e6)
		}
	}
	sum.OpenLagMs = opt(metrics.Median(open))
	for _, condition := range []string{"cut-client", "cut-exit"} {
		var lags []float64
		for _, r := range rows {
			if r.Condition == condition && r.valid() && r.CloseLag != nil {
				lags = append(lags, float64(*r.CloseLag)/1e6)
			}
		}
		median, _, high := spread(lags)
		sum.CloseLagMs = append(sum.CloseLagMs, conditionLag{condition, median, high})
	}

	for _, condition := range []string{"cut-client", "cut-exit"} {
		found[[2]string{condition, "far_end"}] = countEvery(rows, eventsReading{condition, "far_end", func(r eventsRow) *string {
			ended := answerNobody
			if r.FarEnd != nil {
				ended = answerTarget
			}
			return &ended
		}})
	}
	held := true
	for _, c := range []struct {
		name, condition, detector string
		right                     func(eventsAnswers) int
	}{
		{"record: cut-client ends the target's link at the exit", "cut-client", "far_end", func(a eventsAnswers) int { return a.Target }},
		{"record: cut-exit ends the target's link at the entry", "cut-exit", "far_end", func(a eventsAnswers) int { return a.Target }},
		{"negative: sham names nobody at the exit", "sham", "closings_exit", func(a eventsAnswers) int { return a.Nobody }},
		{"negative: sham names nobody at the entry", "sham", "closings_client", func(a eventsAnswers) int { return a.Nobody }},
	} {
		a := found[[2]string{c.condition, c.detector}]
		control := eventsControl{Name: c.name, Right: c.right(a), Runs: a.Runs, Needed: eventsNeeded(sum.Blocks)}
		control.Held = a.Runs > 0 && control.Right >= control.Needed
		held = held && control.Held
		sum.Controls = append(sum.Controls, control)
	}

	var names []coverTest
	var tests []metrics.Test
	for _, c := range []struct {
		condition string
		of        func(eventsRow) *string
	}{
		{"cut-client", func(r eventsRow) *string { return r.ClosingsExit }},
		{"cut-exit", func(r eventsRow) *string { return r.ClosingsClient }},
	} {
		cut, sham, dropped := pairClosings(rows, c.condition, c.of)
		tests = append(tests, metrics.McNemar(cut, sham))
		names = append(names, coverTest{Family: "cut", Name: "target named, " + c.condition + " against sham", Pairs: len(cut), DroppedPairs: dropped})
	}
	sum.Tests = family(names, tests)
	for i := range sum.Tests {
		// the thresholds of Magnitude are not for a difference of shares
		sum.Tests[i].Magnitude = ""
	}
	for i, c := range [][2]string{{"cut-client", "closings_exit"}, {"cut-exit", "closings_client"}} {
		low := metrics.WilsonInterval(found[c].Target, found[c].Valid, eventLevel).Low
		verdict := "not supported"
		switch {
		case !registeredEvents(rows):
			verdict = "no verdict: not the registered configuration"
		case sum.Blocks != eventBlocks:
			verdict = "no verdict: not a series of 40 blocks"
		case !held:
			verdict = "no verdict: a control failed"
		case eventsSupported(sum.Tests[i], low):
			verdict = "supported"
		}
		sum.Claims = append(sum.Claims, eventsClaim{c[0] + " names the circuit at its other end", opt(low), eventGuess, verdict})
	}
	return sum
}

// what the recorded closes cannot show, since no other circuit ends in a run:
// circuits that live a day and end at unrelated moments, and D2, which names
// the soonest close. The target ends within the linger, so the window past it
// does not enter and the share is the same for both cuts
func lingerForm(clients int) []lingerShare {
	var out []lingerShare
	for _, m := range []int{clients, 100, 1000} {
		for _, span := range eventLingers {
			out = append(out, lingerShare{Span: span.String(), Life: eventLife.String(), Circuit: m,
				Share: opt(metrics.LingerShare(m, float64(span)/float64(eventLife)))})
		}
	}
	return out
}

func dashAnswer(s *string) string {
	if s == nil {
		return "-"
	}
	return *s
}

func dashMs(ns *int64) string {
	if ns == nil {
		return "-"
	}
	return fmt.Sprintf("%.3f", float64(*ns)/1e6)
}

func printEventsRow(w io.Writer, r eventsRow) {
	note := ""
	if !r.valid() {
		note = "  not valid"
	}
	fmt.Fprintf(w, "%-5d %-10s %6d %9s %9s %-8s %-8s %-8s %-8s %-8s%s\n", r.Block, r.Condition, r.Target, dashMs(r.OpenLag), dashMs(r.CloseLag),
		dashAnswer(r.Openings), dashAnswer(r.ClosingsExit), dashAnswer(r.ClosingsClient), dashAnswer(r.FramesExit), dashAnswer(r.FramesClient), note)
}

func printEventsSummary(w io.Writer, sum eventsSummary) {
	fmt.Fprintf(w, "\nlevel %s, suite %s, seed %d, revision %s, %d blocks, %d clients, %d hops, open lag median %s ms\n",
		sum.Level, sum.Suite, sum.BaseSeed, sum.Rev, sum.Blocks, sum.Clients, sum.Hops, dash(sum.OpenLagMs))
	printLoadHeader(w, sum.Load)
	for _, l := range sum.CloseLagMs {
		fmt.Fprintf(w, "close lag %-10s median %s ms, max %s ms\n", l.Condition, dash(l.Median), dash(l.Max))
	}
	table := func(tag string, answers []eventsAnswers) {
		for _, a := range answers {
			n := wilson{}
			if a.Named != nil {
				n = *a.Named
			}
			bounds := fmt.Sprintf(" [%s, %s]", dash(n.Low), dash(n.High))
			if tag == "model" {
				bounds = " by construction"
			}
			u := eventsAnswers{}
			if a.Unflagged != nil {
				u = *a.Unflagged
			}
			fmt.Fprintf(w, "%-6s %-10s %-24s runs %3d valid %3d target %3d other %3d nobody %3d share of valid %s%s flg %d unc %d unflagged %d of %d%s\n",
				tag, a.Condition, a.Detector, a.Runs, a.Valid, a.Target, a.Other, a.Nobody, dash(n.Share), bounds,
				a.LoadFlaggedRuns, a.LoadUncheckedRuns, u.Target, u.Valid, loadNoteSuffix(a.LoadNote))
		}
	}
	table("answer", sum.Answers)
	table("model", sum.Linger)
	for _, l := range sum.LingerForm {
		fmt.Fprintf(w, "model  %d circuits of %s, linger %s: share %s\n", l.Circuit, l.Life, l.Span, dash(l.Share))
	}
	for _, c := range sum.Controls {
		fmt.Fprintf(w, "control %-54s %d of %d, needs %d: held %v\n", c.Name, c.Right, c.Runs, c.Needed, c.Held)
	}
	for _, t := range sum.Tests {
		fmt.Fprintf(w, "test %-5s %-40s pairs %3d dropped %3d only cut %s p %s holm %s\n", t.Family, t.Name, t.Pairs, t.DroppedPairs, dash(t.Statistic), dash(t.P), dash(t.Holm))
	}
	for _, c := range sum.Claims {
		fmt.Fprintf(w, "claim %s: lower bound of the share %s, a guess %.3f: %s\n", c.Name, dash(c.ShareLow), c.Guess, c.Verdict)
	}
	printLoadFooter(w, sum.Load, "the unflagged count")
}
