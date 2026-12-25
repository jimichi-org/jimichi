package main

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/lab"
	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/lab/scenario"
)

const renewalMethod = "session-replay-v1"

var renewalLimits = []string{
	"the copy is a session repeated step by step with the draws of the copied side: no memory of a process is read, and whether a real copy would hold the state is not measured",
	"the holder of the copy only reads; one who also changes records is outside the set",
	"the copy holds no state of the random generator, which could tell it the draws of the next minute",
	"the holder runs the code of the session, so a time says what that code opens and is no proof about another reader",
	"the clock is a model: every request goes on its tick, no record is lost, and a record comes a fixed number of ticks after its seal",
}

type renewalFlags struct {
	explicit            map[string]bool
	positional          int
	suite, rev, out     string
	copies              int
	seed                int64
	every, period       time.Duration
	delay, messageEvery int
	window              time.Duration
}

// a copy without renewals must open every record of the window, or the reader is
// at fault and the other rows say nothing
type renewalCell struct {
	kem     e2e.KEM
	role    e2e.Role
	phase   scenario.Phase
	key     bool
	control bool
}

// the control first. The place of a cell enters the seeds of its copies
func renewalCells(s jcrypto.Suite) []renewalCell {
	var out []renewalCell
	for _, kem := range denyKEMs(s) {
		for _, role := range []e2e.Role{e2e.RoleInitiator, e2e.RoleResponder} {
			out = append(out, renewalCell{kem, role, scenario.PhaseRest, true, true})
		}
		for _, key := range []bool{true, false} {
			for _, c := range []struct {
				role  e2e.Role
				phase scenario.Phase
			}{
				{e2e.RoleInitiator, scenario.PhaseRest}, {e2e.RoleInitiator, scenario.PhaseHandshake}, {e2e.RoleInitiator, scenario.PhaseNext},
				{e2e.RoleResponder, scenario.PhaseRest}, {e2e.RoleResponder, scenario.PhaseNext},
			} {
				out = append(out, renewalCell{kem, c.role, c.phase, key, false})
			}
		}
	}
	return out
}

type renewalReach struct {
	Records     int     `json:"records"`
	Opened      int     `json:"opened"`
	LastMs      float64 `json:"last_opened_ms"`
	LastRecords int     `json:"records_to_last_opened"`
}

// one copy
type renewalRow struct {
	Cell        int     `json:"cell"`
	E2EKEM      string  `json:"e2e_kem"`
	E2ERenew    string  `json:"e2e_renew"`
	Side        string  `json:"side"`
	Phase       string  `json:"phase"`
	IdentityKey bool    `json:"identity_key"`
	Copy        int     `json:"copy"`
	Seed        int64   `json:"seed"`
	CopiedAtMs  float64 `json:"copied_at_ms"`
	// finished by the copied side in the window
	Renewals       uint64       `json:"renewals"`
	RenewalWorstMs float64      `json:"renewal_worst_ms"`
	Sent           renewalReach `json:"sent"`
	Received       renewalReach `json:"received"`
	LastMs         float64      `json:"last_opened_ms"`
	// null in the control, which has none
	BoundMs     *float64 `json:"bound_ms"`
	WithinBound *bool    `json:"within_bound"`
	OpenedAll   bool     `json:"opened_all"`
}

func (r renewalRow) holds() error {
	switch {
	case r.WithinBound == nil && !r.OpenedAll:
		return errors.New("the copy missed records without a renewal")
	case r.WithinBound != nil && !*r.WithinBound:
		return errors.New("the copy opened a record past the bound")
	}
	return nil
}

type renewalLine struct {
	Cell        int    `json:"cell"`
	E2EKEM      string `json:"e2e_kem"`
	E2ERenew    string `json:"e2e_renew"`
	Side        string `json:"side"`
	Phase       string `json:"phase"`
	IdentityKey bool   `json:"identity_key"`
	Copies      int    `json:"copies"`
	WithinBound *int   `json:"within_bound"`
	OpenedAll   int    `json:"opened_all"`
	// over the copies, the later of the two directions
	LastMedianMs *float64 `json:"last_opened_median_ms"`
	LastMaxMs    *float64 `json:"last_opened_max_ms"`
	// the direction with more records up to the last opened one
	RecordsMedian *float64 `json:"records_to_last_opened_median"`
	RecordsMax    *float64 `json:"records_to_last_opened_max"`
	BoundMaxMs    *float64 `json:"bound_max_ms"`
}

type renewalReport struct {
	Set          string        `json:"set"`
	Suite        string        `json:"suite"`
	Rev          string        `json:"rev"`
	Method       string        `json:"method"`
	Clock        string        `json:"clock"`
	Generator    bool          `json:"generator_in_copy"`
	BaseSeed     int64         `json:"base_seed"`
	Copies       int           `json:"copies_per_cell"`
	E2ERenew     string        `json:"e2e_renew"`
	Deadline     string        `json:"renew_deadline"`
	Period       string        `json:"request_period"`
	Delay        int           `json:"delay_ticks"`
	MessageEvery int           `json:"message_every_ticks"`
	Window       string        `json:"window"`
	Limitations  []string      `json:"limitations"`
	Cells        []renewalLine `json:"cells"`
	Rows         []renewalRow  `json:"rows"`
}

func renewalCommand(f renewalFlags, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "renewal: "+format+"\n", a...)
		return 2
	}
	for name := range f.explicit {
		if !slices.Contains([]string{"set", "suite", "repeats", "seed", "rev", "out", "renew-every", "renew-period", "renew-delay", "renew-messages", "renew-window"}, name) {
			return fail("-%s is not read by the renewal set", name)
		}
	}
	switch {
	case f.positional != 0:
		return fail("no arguments are read")
	case f.copies < 1:
		return fail("-repeats %d: want at least 1", f.copies)
	case f.every <= 0:
		return fail("-renew-every %v: want above 0, the control without renewals is in every run", f.every)
	}
	chosen, err := suite.Parse(f.suite)
	if err != nil {
		return fail("%v", err)
	}
	p, err := suite.New(chosen)
	if err != nil {
		return fail("%v", err)
	}
	if f.rev == "unknown" {
		fmt.Fprintln(stderr, "warning: no -rev given, rows cannot be traced to a revision")
	}
	rep, err := runRenewal(scenario.CopyState, p, f)
	switch {
	case errors.Is(err, scenario.ErrCopyConfig):
		return fail("%v", err)
	case err != nil:
		fmt.Fprintf(stderr, "renewal: %v\n", err)
		return 1
	}
	printRenewal(stdout, rep)
	if err := write(stdout, f.out, "renewal-"+rep.Suite+"-"+time.Now().UTC().Format("20060102-150405"), rep); err != nil {
		fmt.Fprintf(stderr, "report: %v\n", err)
		return 1
	}
	status := 0
	for _, r := range rep.Rows {
		if err := r.holds(); err != nil {
			fmt.Fprintf(stderr, "renewal: e2e_kem %s, e2e_renew %s, %s, %s, copy %d: %v\n", r.E2EKEM, r.E2ERenew, r.Side, r.Phase, r.Copy, err)
			status = 1
		}
	}
	return status
}

type copyState func(jcrypto.CryptoProvider, scenario.CopyConfig) (scenario.CopyRun, error)

func runRenewal(run copyState, p jcrypto.CryptoProvider, f renewalFlags) (renewalReport, error) {
	rep := renewalReport{
		Set: "renewal", Suite: p.Suite().String(), Rev: f.rev, Method: renewalMethod, Clock: "model", BaseSeed: f.seed, Copies: f.copies,
		E2ERenew: f.every.String(), Deadline: e2e.RenewDeadline.String(), Period: f.period.String(), Delay: f.delay, MessageEvery: f.messageEvery,
		Window: f.window.String(), Limitations: renewalLimits,
	}
	for i, c := range renewalCells(p.Suite()) {
		cfg := scenario.CopyConfig{KEM: c.kem, Role: c.role, Phase: c.phase, Identity: c.key, RenewEvery: f.every,
			Period: f.period, Delay: f.delay, MessageEvery: f.messageEvery, Window: f.window}
		if c.control {
			cfg.RenewEvery = 0
		}
		var rows []renewalRow
		for k := range f.copies {
			seed := lab.Derive(f.seed, lab.StreamStateCopies, uint64(i), uint64(k))
			cfg.Seed = uint64(seed)
			got, err := run(p, cfg)
			if err != nil {
				return rep, fmt.Errorf("e2e_kem %v, %v, %v, copy %d: %w", c.kem, c.role, c.phase, k, err)
			}
			rows = append(rows, renewalRowOf(i, c, cfg, k, seed, got))
		}
		rep.Rows = append(rep.Rows, rows...)
		rep.Cells = append(rep.Cells, renewalLineOf(rows))
	}
	return rep, nil
}

func inMs(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func renewalRowOf(cell int, c renewalCell, cfg scenario.CopyConfig, k int, seed int64, got scenario.CopyRun) renewalRow {
	reach := func(r scenario.CopyReach) renewalReach {
		return renewalReach{Records: r.Records, Opened: r.Opened, LastMs: inMs(r.Last), LastRecords: r.LastRecords}
	}
	row := renewalRow{Cell: cell, E2EKEM: c.kem.String(), E2ERenew: cfg.RenewEvery.String(), Side: c.role.String(), Phase: c.phase.String(),
		IdentityKey: c.key, Copy: k, Seed: seed, CopiedAtMs: inMs(got.CopiedAt), Renewals: got.Renewals, RenewalWorstMs: inMs(got.RenewalWorst),
		Sent: reach(got.Sent), Received: reach(got.Received), LastMs: inMs(got.Last()), OpenedAll: got.OpenedAll()}
	if !c.control {
		bound, within := inMs(got.Bound), got.WithinBound()
		row.BoundMs, row.WithinBound = &bound, &within
	}
	return row
}

func renewalLineOf(rows []renewalRow) renewalLine {
	r := rows[0]
	l := renewalLine{Cell: r.Cell, E2EKEM: r.E2EKEM, E2ERenew: r.E2ERenew, Side: r.Side, Phase: r.Phase, IdentityKey: r.IdentityKey, Copies: len(rows)}
	var last, records, bounds []float64
	within := 0
	for _, r := range rows {
		last = append(last, r.LastMs)
		records = append(records, float64(max(r.Sent.LastRecords, r.Received.LastRecords)))
		if r.OpenedAll {
			l.OpenedAll++
		}
		if r.BoundMs != nil {
			bounds = append(bounds, *r.BoundMs)
			if *r.WithinBound {
				within++
			}
		}
	}
	l.LastMedianMs, l.LastMaxMs = opt(metrics.Median(last)), opt(slices.Max(last))
	l.RecordsMedian, l.RecordsMax = opt(metrics.Median(records)), opt(slices.Max(records))
	if len(bounds) > 0 {
		l.BoundMaxMs, l.WithinBound = opt(slices.Max(bounds)), &within
	}
	return l
}

func printRenewal(w io.Writer, rep renewalReport) {
	fmt.Fprintf(w, "renewal: suite %s, rev %s, %d copies a cell, renewals every %s, a request every %s, %d ticks to the peer, window %s of model time\n",
		rep.Suite, rep.Rev, rep.Copies, rep.E2ERenew, rep.Period, rep.Delay, rep.Window)
	fmt.Fprintf(w, "%-10s %-6s %-10s %-10s %-8s %12s %12s %10s %8s %10s\n", "e2e_kem", "renew", "side", "phase", "identity", "last median", "last max", "bound max", "within", "opened all")
	seconds := func(ms *float64) string {
		if ms == nil {
			return "-"
		}
		return fmt.Sprintf("%.1fs", *ms/1000)
	}
	for _, l := range rep.Cells {
		key, within := "no", "-"
		if l.IdentityKey {
			key = "yes"
		}
		if l.WithinBound != nil {
			within = fmt.Sprintf("%d/%d", *l.WithinBound, l.Copies)
		}
		fmt.Fprintf(w, "%-10s %-6s %-10s %-10s %-8s %12s %12s %10s %8s %10s\n", l.E2EKEM, l.E2ERenew, l.Side, l.Phase, key,
			seconds(l.LastMedianMs), seconds(l.LastMaxMs), seconds(l.BoundMaxMs), within, fmt.Sprintf("%d/%d", l.OpenedAll, l.Copies))
	}
	fmt.Fprintln(w, "last: from the copy to the seal of the last record it opens; the rows of e2e_renew 0s are the control")
}
