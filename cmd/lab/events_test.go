package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/lab"
)

// three clients open at 0, 4 and 8 s, their links into the exit 4 ms later, a
// frame every 200 ms on each up to the read at 40 s; the event at 20 s and the
// target is client 1
func eventsRunOf(cut lab.Cut) *lab.EventsRun {
	cfg := lab.EventsConfig{Hops: 3, Clients: 3, Suite: jcrypto.SuiteC25519, Cut: cut, Seed: 5,
		Period: 200 * time.Millisecond, Rate: 200 * time.Millisecond, CircuitLifetime: time.Hour, Arrivals: 10 * time.Second}
	run := &lab.EventsRun{Config: cfg, Target: 1, At: 20 * time.Second, ReadAt: 40 * time.Second, Ready: true, KeysLocked: true}
	for hop := range 3 {
		var links []lab.EventLink
		for f := range 3 {
			l := lab.EventLink{Flow: f, Opened: time.Duration(f)*4*time.Second + time.Duration(2*hop)*time.Millisecond, Closed: -1}
			for at := l.Opened + 100*time.Millisecond; at < run.ReadAt; at += 200 * time.Millisecond {
				l.Frames = append(l.Frames, at)
			}
			links = append(links, l)
		}
		run.Links = append(run.Links, links)
	}
	return run
}

func closeLink(l *lab.EventLink, at time.Duration) {
	l.Closed = at
	for i, f := range l.Frames {
		if f >= at {
			l.Frames = l.Frames[:i]
			return
		}
	}
}

func said(s *string, want string) bool {
	if want == "" {
		return s == nil
	}
	return s != nil && *s == want
}

// openings: the link 4 ms after client 1 is alone in its 5 s, since client 2
// came 4 s later: 1/1.004 against 1/5.004. Closings: 300 us after the cut,
// alone in the window. Frames: the closed link has no frame from 20 s on and
// its widest gap grows from 200 ms to 5 s. The end of the target's own far link
// is read apart from the answers: 300 us after the cut by its close, and by
// silence 3 periods of its sender after the last frame, the other end being
// given a period of 50 ms that would end every link at once. Client 1 opened at 4.004 s at the exit
// and a frame comes every 200 ms from 4.104 s on, the last before the event at
// 19.904: 20.504 s, 504 ms after the cut
func TestScoreEventsKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		name                                                        string
		cut                                                         lab.Cut
		change                                                      func(*lab.EventsRun)
		openings, closingsExit, closingsClient, framesExit, framesC string
		openLag, closeLag, farEnd                                   int64
	}{
		{"cut-client", lab.CutClient, func(r *lab.EventsRun) {
			closeLink(&r.Links[0][1], r.At)
			closeLink(&r.Links[2][1], r.At+300*time.Microsecond)
			// the rebuilt circuit opened after the event is no candidate
			r.Links[2] = append(r.Links[2], lab.EventLink{Flow: 1, Opened: r.At + time.Second, Closed: r.At + 2*time.Second})
		}, "target", "target", "", "target", "", 4e6, 300e3, 300e3},
		{"cut-exit", lab.CutExit, func(r *lab.EventsRun) {
			closeLink(&r.Links[2][1], r.At)
			closeLink(&r.Links[0][1], r.At+300*time.Microsecond)
		}, "target", "", "target", "", "target", 4e6, 300e3, 300e3},
		// another circuit ends nearer to the cut than the target's: the answer
		// is wrong, and no better than none
		{"cut-client", lab.CutClient, func(r *lab.EventsRun) {
			closeLink(&r.Links[2][1], r.At+300*time.Microsecond)
			closeLink(&r.Links[2][0], r.At+200*time.Microsecond)
		}, "target", "other", "", "", "", 4e6, 300e3, 300e3},
		// the far end goes silent without a close: 3 x 200 ms after its last
		// frame it counts as ended, within 5 s of the cut
		{"cut-client", lab.CutClient, func(r *lab.EventsRun) {
			closeLink(&r.Links[2][1], r.At)
			r.Links[2][1].Closed = -1
			r.Config.Rate = 50 * time.Millisecond
		}, "target", "target", "", "target", "", 4e6, -1, 504e6},
		// at the client end the period is that of the requests: the last frame
		// before the event is at 19.9 s, 3 x 200 ms later is 20.5 s
		{"cut-exit", lab.CutExit, func(r *lab.EventsRun) {
			closeLink(&r.Links[0][1], r.At)
			r.Links[0][1].Closed = -1
			r.Config.Period = 50 * time.Millisecond
		}, "target", "", "target", "", "target", 4e6, -1, 500e6},
		// the windows, 5 s after a cut at the client and 15 s after one between
		// nodes, their ends included; the record is read past them
		{"cut-client", lab.CutClient, func(r *lab.EventsRun) {
			closeLink(&r.Links[2][1], r.At+5*time.Second)
		}, "target", "target", "", "", "", 4e6, 5e9, 5e9},
		{"cut-client", lab.CutClient, func(r *lab.EventsRun) {
			closeLink(&r.Links[2][1], r.At+5*time.Second+1)
		}, "target", "nobody", "", "", "", 4e6, 5e9 + 1, 5e9 + 1},
		{"cut-exit", lab.CutExit, func(r *lab.EventsRun) {
			closeLink(&r.Links[0][1], r.At+15*time.Second)
		}, "target", "", "target", "", "", 4e6, 15e9, 15e9},
		{"cut-exit", lab.CutExit, func(r *lab.EventsRun) {
			closeLink(&r.Links[0][1], r.At+15*time.Second+1)
		}, "target", "", "nobody", "", "", 4e6, 15e9 + 1, 15e9 + 1},
		// a link of client 0 that opened 1 ms after client 1 and was gone long
		// before the event: were it a candidate, the openings would name it
		{"sham", lab.CutNone, func(r *lab.EventsRun) {
			r.Links[2] = append(r.Links[2], lab.EventLink{Flow: 0, Opened: 4001 * time.Millisecond, Closed: 5 * time.Second})
		}, "target", "nobody", "nobody", "", "", 4e6, -1, -1},
		{"sham", lab.CutNone, func(*lab.EventsRun) {}, "target", "nobody", "nobody", "", "", 4e6, -1, -1},
	} {
		run := eventsRunOf(c.cut)
		c.change(run)
		row := scoreEvents(run, c.name)
		if !said(row.Openings, c.openings) || !said(row.ClosingsExit, c.closingsExit) || !said(row.ClosingsClient, c.closingsClient) {
			t.Errorf("%s: %s", c.name, encode(t, row))
		}
		if c.framesExit != "" && !said(row.FramesExit, c.framesExit) || c.framesC != "" && !said(row.FramesClient, c.framesC) {
			t.Errorf("%s: frames %s", c.name, encode(t, row))
		}
		if row.OpenLag == nil || *row.OpenLag != c.openLag || (row.CloseLag == nil) != (c.closeLag < 0) || row.CloseLag != nil && *row.CloseLag != c.closeLag {
			t.Errorf("%s: lags %s", c.name, encode(t, row))
		}
		if (row.FarEnd == nil) != (c.farEnd < 0) || row.FarEnd != nil && *row.FarEnd != c.farEnd {
			t.Errorf("%s: far end %s", c.name, encode(t, row))
		}
		if !row.valid() {
			t.Errorf("%s: not valid", c.name)
		}
	}
}

// the only recorded close stays the only one however long it lingers, so the
// model names the target under both caps
func TestScoreEventsLingerModel(t *testing.T) {
	run := eventsRunOf(lab.CutClient)
	closeLink(&run.Links[2][1], run.At+300*time.Microsecond)
	row := scoreEvents(run, "cut-client")
	if len(row.Linger) != 2 || row.Linger[0] != (lingerModel{"10s", "target"}) || row.Linger[1] != (lingerModel{"1m0s", "target"}) {
		t.Errorf("linger %+v", row.Linger)
	}
	if sham := scoreEvents(eventsRunOf(lab.CutNone), "sham"); len(sham.Linger) != 0 {
		t.Errorf("a sham run has no cut to linger after: %+v", sham.Linger)
	}
}

func TestScoreEventsOfARunThatWasNotReady(t *testing.T) {
	run := eventsRunOf(lab.CutClient)
	run.Ready, run.At = false, -1
	row := scoreEvents(run, "cut-client")
	if row.valid() || row.Event != nil || row.Openings != nil || row.ClosingsExit != nil || row.FramesExit != nil || row.Linger == nil {
		t.Errorf("%s", encode(t, row))
	}
}

func TestEventsReportCarriesThePauseBetweenRenewals(t *testing.T) {
	if row := scoreEvents(eventsRunOf(lab.CutClient), "cut-client"); row.E2ERenew != lab.E2ERenew.String() {
		t.Errorf("the row says %q, the clients ran with %v", row.E2ERenew, lab.E2ERenew)
	}
	for said, want := range map[string]string{"": "0s", "0s": "0s", "1m0s": "1m0s"} {
		rows := eventsSeries(1, 0)
		for i := range rows {
			rows[i].E2ERenew = said
		}
		if sum := summariseEvents(rows); sum.E2ERenew != want {
			t.Errorf("rows with %q: the summary says %q, want %q", said, sum.E2ERenew, want)
		}
	}
}

func eventsRowOf(condition string, block int, exit, client string) eventsRow {
	r := eventsRow{Condition: condition, Block: block, Ready: true, Clients: 6, Hops: 3, Suite: "c25519", BaseSeed: 1, Rev: "abc"}
	r.loadMark = checkedMark(false)
	target, end := answerTarget, int64(300e3)
	if condition == "sham" {
		r.Openings = &target
	} else {
		r.FarEnd = &end
	}
	if exit != "" {
		r.ClosingsExit = &exit
	}
	if client != "" {
		r.ClosingsClient = &client
	}
	return r
}

// the cut at the client is not named in the first misses blocks, though the
// target's link ended at the exit in every one
func eventsSeries(blocks, misses int) []eventsRow {
	var rows []eventsRow
	for b := range blocks {
		answer := answerTarget
		if b < misses {
			answer = answerNobody
		}
		rows = append(rows, eventsRowOf("sham", b, answerNobody, answerNobody),
			eventsRowOf("cut-client", b, answer, ""), eventsRowOf("cut-exit", b, "", answerTarget))
	}
	return rows
}

// 40 blocks, two misses of the cut at the client. The pairs: 38 with the cut alone and 2 where neither named, p = 2/2^38; the
// other cut 40 and 0, p = 2/2^40. Holm: 2 x 2/2^40 = 2^-38, then max(2^-38, 2^-37)
// = 2^-37. Wilson of 38/40 with z^2 = 3.841459: centre (0.95 + 0.0480182)/
// 1.0960365 = 0.9105703, half 1.959964/1.0960365 sqrt(0.95 x 0.05/40 +
// 3.841459/6400) = 1.7882288 x 0.0422815 = 0.0756091: [0.8349612, 0.9861793]
func TestEventsSummaryKnownAnswer(t *testing.T) {
	sum := summariseEvents(eventsSeries(40, 2))
	if sum.Blocks != 40 || len(sum.Controls) != 4 || len(sum.Tests) != 2 || len(sum.Claims) != 2 {
		t.Fatalf("%s", encode(t, sum))
	}
	for i := range sum.Controls {
		if c := sum.Controls[i]; c.Right != 40 || c.Runs != 40 || c.Needed != 38 || !c.Held {
			t.Errorf("control %+v, want 40 right and held", c)
		}
	}
	for i, want := range []struct{ only, p, holm, effect float64 }{
		{38, math.Ldexp(1, -37), math.Ldexp(1, -37), 0.95}, {40, math.Ldexp(1, -39), math.Ldexp(1, -38), 1},
	} {
		got := sum.Tests[i]
		if got.Pairs != 40 || got.DroppedPairs != 0 || *got.Statistic != want.only || *got.P != want.p || *got.Holm != want.holm || *got.Effect != want.effect {
			t.Errorf("test %d: %s", i, encode(t, got))
		}
		if sum.Claims[i].Verdict != "supported" {
			t.Errorf("claim %+v", sum.Claims[i])
		}
	}
	for _, a := range sum.Answers {
		if a.Condition == "cut-client" && a.Detector == "closings_exit" &&
			(a.Target != 38 || a.Nobody != 2 || math.Abs(*a.Named.Low-0.8349612) > 1e-6 || math.Abs(*a.Named.High-0.9861793) > 1e-6) {
			t.Errorf("%s", encode(t, a))
		}
	}
}

// the controls do not read the answers, so a detector that fails is a result.
// The cut at the client named in 5 of 40, never in a sham: p = 2/2^5 = 0.0625,
// Holm after the other cut, whose p is 2/2^40, leaves 0.0625, above 0.05. With
// 6 of 40 it is 2/2^6 = 0.03125, below it, but 0.15 is less than the 1/6 of a
// blind choice, whether the other 34 name nobody or a wrong link. The share has
// to have its lower Wilson bound at level 0.975 above 1/6, z^2 = 5.023886. 11 of
// 40: centre (0.275 + 0.0627986)/1.1255972 = 0.3001062, half 1.9913012 x
// sqrt(0.275 x 0.725/40 + 5.023886/6400) = 1.9913012 x 0.0759563 = 0.1512518,
// low 0.1488544. 12 of 40: 0.3223166 - 1.9913012 x 0.0776851 = 0.1676222, above
// 0.1666667. 30 of 40 would have failed a control on the answer itself
func TestEventsClaimCanFailWithEveryControlHeld(t *testing.T) {
	for _, c := range []struct {
		named   int
		missed  string
		p, low  float64
		verdict string
	}{
		{0, answerNobody, 1, 0, "not supported"},
		{5, answerNobody, 0.0625, -1, "not supported"},
		{6, answerNobody, 0.03125, -1, "not supported"},
		{6, answerOther, 0.03125, -1, "not supported"},
		{11, answerOther, math.Ldexp(1, -10), 0.1488544, "not supported"},
		{12, answerOther, math.Ldexp(1, -11), 0.1676222, "supported"},
		{30, answerNobody, math.Ldexp(1, -29), -1, "supported"},
	} {
		rows := eventsSeries(40, 40-c.named)
		for b := range 40 - c.named {
			rows[3*b+1].ClosingsExit = &c.missed
		}
		sum := summariseEvents(rows)
		for _, control := range sum.Controls {
			if !control.Held {
				t.Errorf("%d named: control %+v", c.named, control)
			}
		}
		if got := *sum.Tests[0].Holm; got != c.p {
			t.Errorf("%d named: holm %v, want %v", c.named, got, c.p)
		}
		if low := sum.Claims[0].ShareLow; c.low >= 0 && (low == nil || math.Abs(*low-c.low) > 1e-6) {
			t.Errorf("%d named: %s", c.named, encode(t, sum.Claims[0]))
		}
		if sum.Claims[0].Verdict != c.verdict || sum.Claims[1].Verdict != "supported" {
			t.Errorf("%d named, the rest %s: %+v", c.named, c.missed, sum.Claims)
		}
	}
}

// the sham names the target in 40 blocks and the cut in 12: the difference is
// significant, 28 pairs one way, and it points the wrong way. In a series the
// control of the sham fails first; without that control the claim still falls
func TestEventsClaimNeedsTheCutToNameMore(t *testing.T) {
	rows := eventsSeries(40, 28)
	named := answerTarget
	for b := range 40 {
		rows[3*b].ClosingsExit = &named
	}
	sum := summariseEvents(rows)
	if sum.Claims[0].Verdict != "no verdict: a control failed" || *sum.Tests[0].Effect != -0.7 || *sum.Tests[0].Holm > 0.05 {
		t.Errorf("%s", encode(t, sum))
	}
	if eventsSupported(sum.Tests[0], *sum.Claims[0].ShareLow) {
		t.Error("a target named less often with the cut supports the claim")
	}
	// two names in the sham are within its control: p = 2/2^2 = 0.5
	rows = eventsSeries(40, 40)
	for b := range 2 {
		rows[3*b].ClosingsExit = &named
	}
	if got := eventsVerdicts(rows); got != [2]string{"not supported", "supported"} {
		t.Errorf("%q", got)
	}
}

func eventsVerdicts(rows []eventsRow) [2]string {
	sum := summariseEvents(rows)
	return [2]string{sum.Claims[0].Verdict, sum.Claims[1].Verdict}
}

// the target's link without an end in 3 runs of 40 fails its control, and then
// neither cut gets a verdict; a run that is not valid counts against its
// control and takes its block out of the pairs; a series of another length has
// none
func TestEventsVerdictNeedsItsControls(t *testing.T) {
	failed, short := "no verdict: a control failed", "no verdict: not a series of 40 blocks"
	rows := eventsSeries(40, 0)
	for b := range 3 {
		if got := eventsVerdicts(rows); got != [2]string{"supported", "supported"} {
			t.Errorf("%d of 40 without an end: %q", b, got)
		}
		rows[3*b+1].FarEnd = nil
	}
	if got := eventsVerdicts(rows); got != [2]string{failed, failed} {
		t.Errorf("37 of 40 with an end: %q", got)
	}
	rows = eventsSeries(40, 2)
	// the sham run of block 5
	rows[15].RelayTimedOut = 1
	sum := summariseEvents(rows)
	if c := sum.Controls[2]; c.Right != 39 || c.Runs != 40 || !c.Held {
		t.Errorf("control %+v, want 39 of 40", c)
	}
	for _, tt := range sum.Tests {
		if tt.Pairs != 39 || tt.DroppedPairs != 1 {
			t.Errorf("%s: %d pairs, %d dropped", tt.Name, tt.Pairs, tt.DroppedPairs)
		}
	}
	// three runs of the cut at the client broken before their event
	for b := 10; b < 13; b++ {
		rows[3*b+1].RelayBrokenCircuits = 1
	}
	if got := eventsVerdicts(rows); got[0] != failed {
		t.Errorf("three broken runs: %q", got)
	}
	if got := eventsVerdicts(eventsSeries(3, 0)); got != [2]string{short, short} {
		t.Errorf("three blocks: %q", got)
	}
}

func TestEventsVerdictNeedsItsConfiguration(t *testing.T) {
	const none = "no verdict: not the registered configuration"
	for name, change := range map[string]func(*eventsRow){
		"two clients": func(r *eventsRow) { r.Clients = 2 },
		"two hops":    func(r *eventsRow) { r.Hops = 2 },
		"gost":        func(r *eventsRow) { r.Suite = "gost" },
		"seed 77":     func(r *eventsRow) { r.BaseSeed = 77 },
		"no revision": func(r *eventsRow) { r.Rev = "unknown" },
		"dirty tree":  func(r *eventsRow) { r.Rev = "80e22d0-dirty" },
		"two revisions": func(r *eventsRow) {
			if r.Block == 39 {
				r.Rev = "def"
			}
		},
	} {
		rows := eventsSeries(40, 0)
		for i := range rows {
			change(&rows[i])
		}
		if got := eventsVerdicts(rows); got != [2]string{none, none} {
			t.Errorf("%s: %q", name, got)
		}
	}
	sum := summariseEvents(eventsSeries(40, 0))
	if sum.BaseSeed != 1 || sum.Rev != "abc" || sum.Suite != "c25519" || sum.Hops != 3 || sum.Clients != 6 {
		t.Errorf("%s", encode(t, sum))
	}
}

// both misses of the cut at the client fell on runs next to foreign work: 38
// of 40 over all runs and 38 of 38 without them, and no verdict or control
// moves. G is 0.4 in those two and 0.1 in the other 38 of their condition: the
// rank correlation of G with a right answer is -1, over 4 x 40 answers
func TestEventsAnswersWithoutTheFlaggedRuns(t *testing.T) {
	rows := eventsSeries(40, 2)
	for i := range rows {
		g := 0.1
		if rows[i].Condition == "cut-client" && rows[i].Block < 2 {
			g = 0.4
			rows[i].loadMark = checkedMark(true)
		}
		rows[i].LoadGuest = &g
	}
	sum := summariseEvents(rows)
	for _, a := range sum.Answers {
		flagged, target := 0, a.Target
		if a.Condition == "cut-client" && a.Detector == "closings_exit" {
			flagged, target = 2, 38
			if a.Target != 38 || a.Valid != 40 || a.Unflagged.Valid != 38 || *a.Unflagged.Named.Share != 1 {
				t.Errorf("%s", encode(t, a))
			}
		}
		if a.LoadFlaggedRuns != flagged || a.Unflagged.Target != target || a.LoadUncheckedRuns != 0 || a.LoadNote != "" {
			t.Errorf("%s", encode(t, a))
		}
	}
	if sum.Controls[0].Runs != 40 || sum.Claims[0].Verdict != "supported" {
		t.Errorf("%s", encode(t, sum))
	}
	if out := eventsOutcome(rows); out[0].Measure != "guest" || out[0].Rows != 160 || out[0].Rho == nil || math.Abs(*out[0].Rho+1) > 1e-12 {
		t.Errorf("%s", encode(t, out))
	}
}

// a share that is one by construction has no interval
func TestEventsLingerSharesHaveNoInterval(t *testing.T) {
	rows := eventsSeries(40, 0)
	for i := range rows {
		if rows[i].Condition != "sham" {
			rows[i].Linger = []lingerModel{{"10s", answerTarget}, {"1m0s", answerTarget}}
		}
	}
	sum := summariseEvents(rows)
	if len(sum.Linger) != 4 {
		t.Fatalf("%s", encode(t, sum.Linger))
	}
	for _, a := range sum.Linger {
		if a.Valid != 40 || *a.Named.Share != 1 || a.Named.Low != nil || a.Named.High != nil || a.Unflagged.Named.Low != nil {
			t.Errorf("%s", encode(t, a))
		}
	}
}

// (1 - (1-q)^m)/(m q) with q = 60/86400 = 1/1440, the linger alone: for 100
// circuits 0.966392 by the series of the metrics test; for 1000 (1-q)^1000 =
// exp(-1000 (q + q^2/2 + ...)) = exp(-0.6946856) = 0.4992314, and 0.5007686 x
// 1.44 = 0.721107
func TestLingerFormOfTheDefaultLife(t *testing.T) {
	form := lingerForm(6)
	if len(form) != 6 || form[3].Circuit != 100 || form[3].Span != "1m0s" || math.Abs(*form[3].Share-0.966392) > 1e-6 ||
		form[5].Circuit != 1000 || form[5].Span != "1m0s" || math.Abs(*form[5].Share-0.721107) > 1e-6 {
		t.Errorf("%s", encode(t, form))
	}
}

func TestEventsRefusesFlags(t *testing.T) {
	for _, c := range []struct {
		want string
		args []string
	}{
		{"-duration is not read", []string{"-duration", "5s"}},
		{"-send is not read", []string{"-send", "1s"}},
		{"-repeats 0", []string{"-repeats", "0"}},
		{"even number", []string{"-flows", "5"}},
		{"hops", []string{"-hops", "5"}},
		{"-arrivals requires", []string{"-arrivals", "5s"}},
		{"-link-kem requires", []string{"-link-kem", "mlkem1024"}},
		{"-net requires", []string{"-net", "wan30"}},
	} {
		dir := t.TempDir()
		var out, errOut bytes.Buffer
		status := command(append([]string{"-set", "events", "-rev", "abc", "-out", dir}, c.args...), &out, &errOut)
		if status != 2 || !strings.Contains(errOut.String(), c.want) {
			t.Errorf("%v: status %d, stderr %q; want 2 with %q", c.args, status, errOut.String(), c.want)
		}
		empty(t, dir)
	}
}

// every condition once a block, all three of a block on one seed, and the
// three reports on disk, the detail a line per run
func TestEventsSetRunsItsBlocks(t *testing.T) {
	defer func(old func(lab.EventsConfig) (*lab.EventsRun, error)) { executeEvents = old }(executeEvents)
	seeds := map[int64]map[lab.Cut]int{}
	var calls []lab.Cut
	executeEvents = func(cfg lab.EventsConfig) (*lab.EventsRun, error) {
		if seeds[cfg.Seed] == nil {
			seeds[cfg.Seed] = map[lab.Cut]int{}
		}
		seeds[cfg.Seed][cfg.Cut]++
		calls = append(calls, cfg.Cut)
		run := eventsRunOf(cfg.Cut)
		run.Config.Seed = cfg.Seed
		return run, nil
	}
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	if status := command([]string{"-set", "events", "-repeats", "6", "-rev", "abc", "-out", dir, "-load-quiet", "0"}, &out, &errOut); status != 0 {
		t.Fatalf("status %d, %s", status, errOut.String())
	}
	if len(seeds) != 6 || len(calls) != 18 {
		t.Fatalf("%d seeds over %d runs, want 6 over 18", len(seeds), len(calls))
	}
	orders := map[[3]lab.Cut]bool{}
	for b := range 6 {
		orders[[3]lab.Cut(calls[3*b:3*b+3])] = true
	}
	if len(orders) < 2 {
		t.Error("every block ran its conditions in one order")
	}
	for seed, cuts := range seeds {
		if cuts[lab.CutNone] != 1 || cuts[lab.CutClient] != 1 || cuts[lab.CutExit] != 1 {
			t.Errorf("seed %d ran %v", seed, cuts)
		}
	}
	if rows := readNetReport[[]eventsRow](t, dir, "links-events-"); len(rows) != 18 || rows[0].StartedAt == "" || rows[0].LoadHostStatus == "pending" {
		t.Errorf("%d rows, the first %s", len(rows), encode(t, rows[0]))
	}
	if sum := readNetReport[eventsSummary](t, dir, "summary-events-"); sum.Blocks != 6 || sum.Rev != "abc" || sum.BaseSeed != 1 || sum.Load == nil || len(sum.Load.Outcome) != 2 {
		t.Errorf("%s", encode(t, sum))
	}
	if lines := readEventsDetail(t, dir); len(lines) != 18 || len(lines[17].Links) != 3 || lines[17].OrderIndex != 17 {
		t.Errorf("%d detail lines", len(lines))
	}
}

func readEventsDetail(t *testing.T, dir string) []eventsDetail {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(dir, "detail-events-*.jsonl"))
	if err != nil || len(found) != 1 {
		t.Fatalf("detail %v, %v", found, err)
	}
	raw, err := os.ReadFile(found[0])
	if err != nil {
		t.Fatal(err)
	}
	var out []eventsDetail
	for line := range bytes.Lines(raw) {
		var d eventsDetail
		if err := json.Unmarshal(line, &d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// a run that returned an error is a row that is not valid, and the series goes
// on; what a run saw is on disk before the next one starts
func TestEventsSetKeepsAFailedRunAndGoesOn(t *testing.T) {
	defer func(old func(lab.EventsConfig) (*lab.EventsRun, error)) { executeEvents = old }(executeEvents)
	dir := t.TempDir()
	calls := 0
	executeEvents = func(cfg lab.EventsConfig) (*lab.EventsRun, error) {
		if lines := readEventsDetail(t, dir); len(lines) != calls {
			t.Errorf("%d lines on disk before run %d", len(lines), calls)
		}
		calls++
		if calls == 5 {
			return nil, errors.New("no port left")
		}
		return eventsRunOf(cfg.Cut), nil
	}
	var out, errOut bytes.Buffer
	if status := command([]string{"-set", "events", "-repeats", "3", "-rev", "abc", "-out", dir, "-load-quiet", "0"}, &out, &errOut); status != 0 {
		t.Fatalf("status %d, %s", status, errOut.String())
	}
	if calls != 9 || !strings.Contains(errOut.String(), "no port left") {
		t.Errorf("%d runs, stderr %q", calls, errOut.String())
	}
	rows := readNetReport[[]eventsRow](t, dir, "links-events-")
	if len(rows) != 9 {
		t.Fatalf("%d rows, want 9", len(rows))
	}
	failed := rows[4]
	if failed.valid() || failed.Error != "no port left" || failed.Target != -1 || failed.Event != nil || failed.Clients != 6 || failed.Hops != 3 || failed.RelayPeriod != "190ms" || failed.BaseSeed != 1 {
		t.Errorf("the failed run: %s", encode(t, failed))
	}
	for _, a := range readNetReport[eventsSummary](t, dir, "summary-events-").Answers {
		want := 3
		if a.Condition == failed.Condition {
			want = 2
		}
		if a.Runs != 3 || a.Valid != want {
			t.Errorf("%s %s: %d of %d runs valid, want %d of 3", a.Condition, a.Detector, a.Valid, a.Runs, want)
		}
	}
}
