package main

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jimichi-org/jimichi/lab"
)

const (
	flowSet = "flow"

	flowFitSchema    = "flow-fit-v1"
	flowBlindSchema  = "flow-blind-v1"
	flowTruthSchema  = "flow-truth-v1"
	flowFrozenSchema = "flow-frozen-v1"

	variantReal = "real"
)

// a run as the attacker trains on it: the exits stand in an order of their
// own, and truth[i] is the place of the exit of entry i
type flowFitRow struct {
	flowBlindRow
	Truth []int `json:"truth"`
}

// a run as the attacker is tested on it. The name says nothing of the repeat,
// the seed or the moment of the run
type flowBlindRow struct {
	Schema  string    `json:"schema"`
	Run     string    `json:"run"`
	Level   string    `json:"level"`
	Variant string    `json:"variant"`
	Entry   [][]int64 `json:"entry"`
	Exit    [][]int64 `json:"exit"`
}

// what the names stand for and what the export read; never in shared/
type flowTruth struct {
	Schema string `json:"schema"`
	Phase  string `json:"phase"`
	Rev    string `json:"rev"`
	// SHA-256 of the plan
	Plan   string       `json:"plan_sha256"`
	Traces []flowSource `json:"traces"`
	// runs recorded more than once, of which the first was taken
	Repeated []flowRepeated `json:"repeated"`
	// runs of the plan that were not clean, which no file of shared/ has
	Unclean []flowUnclean  `json:"unclean"`
	Runs    []flowTruthRow `json:"runs"`
}

type flowSource struct {
	SHA256 string `json:"sha256"`
	Runs   int    `json:"runs"`
	Tail   int64  `json:"tail_bytes"`
	// whether the recording lived to write the index with the load marks
	Index bool `json:"index"`
}

type flowRepeated struct {
	Level    string `json:"level"`
	BaseSeed int64  `json:"base_seed"`
	Repeat   int    `json:"repeat"`
	Records  int    `json:"records"`
}

type flowUnclean struct {
	Level    string   `json:"level"`
	BaseSeed int64    `json:"base_seed"`
	Repeat   int      `json:"repeat"`
	Reasons  []string `json:"reasons"`
}

type flowTruthRow struct {
	Run       string    `json:"run"`
	Part      string    `json:"part"`
	Level     string    `json:"level"`
	Variant   string    `json:"variant"`
	Repeat    int       `json:"repeat"`
	BaseSeed  int64     `json:"base_seed"`
	Seed      int64     `json:"seed"`
	StartedAt string    `json:"started_at"`
	Truth     []int     `json:"truth"`
	Load      *loadMark `json:"load"`
}

// written by whoever trains, after the model is chosen
type flowFrozen struct {
	Schema  string              `json:"schema"`
	Plan    string              `json:"plan_sha256"`
	Fit     string              `json:"fit_sha256"`
	Choose  string              `json:"choose_sha256"`
	Weights map[string]string   `json:"weights_sha256"`
	Losses  map[string]*float64 `json:"choose_loss"`
	Chosen  []flowChosen        `json:"chosen"`
	Python  string              `json:"python"`
	Torch   string              `json:"torch"`
	NumPy   string              `json:"numpy"`
	CPU     string              `json:"cpu"`
	Threads int                 `json:"threads"`
	Frozen  string              `json:"frozen_at"`
}

type flowChosen struct {
	Level   string `json:"level"`
	Variant string `json:"variant"`
	Weights string `json:"weights"`
}

type flowFlags struct {
	phase, plan string
	traces      string
	work, rev   string
	revGiven    bool
}

// the two directories of a work directory; only the first goes to the attacker
type flowWork struct{ shared, private string }

func (w flowWork) plan() string    { return filepath.Join(w.shared, "plan.json") }
func (w flowWork) frozen() string  { return filepath.Join(w.shared, "frozen.json") }
func (w flowWork) scores() string  { return filepath.Join(w.shared, "scores.jsonl.gz") }
func (w flowWork) weights() string { return filepath.Join(w.shared, "weights") }
func (w flowWork) part(p string) string {
	return filepath.Join(w.shared, p+".jsonl.gz")
}
func (w flowWork) truth(phase string) string {
	if phase == partTest {
		return filepath.Join(w.private, "truth.json")
	}
	return filepath.Join(w.private, "fit.json")
}

func (f flowFlags) check() (flowWork, []string, error) {
	if f.phase != partFit && f.phase != partTest {
		return flowWork{}, nil, fmt.Errorf("-flow-phase %q: fit or test", f.phase)
	}
	work := path.Clean(filepath.ToSlash(f.work))
	if !strings.HasPrefix(work, "artifacts/") {
		return flowWork{}, nil, fmt.Errorf("-flow-work %q: want a directory under artifacts", f.work)
	}
	// unknown in words is that of a pilot recorded without -rev, which only the
	// plan of a pilot takes
	if f.rev == "" || !f.revGiven {
		return flowWork{}, nil, errors.New("the flow set needs -rev, the revision of the traces")
	}
	var traces []string
	for _, name := range strings.Split(f.traces, ",") {
		if name = strings.TrimSpace(name); name == "" {
			return flowWork{}, nil, errors.New("-flow-traces: want a comma list of files")
		}
		name = filepath.Clean(name)
		if slices.Contains(traces, name) {
			return flowWork{}, nil, fmt.Errorf("-flow-traces: %s given twice", name)
		}
		traces = append(traces, name)
	}
	if f.phase == partFit && f.plan == "" {
		return flowWork{}, nil, errors.New("the fit phase needs -flow-plan, the plan of the series")
	}
	dir := filepath.FromSlash(work)
	return flowWork{shared: filepath.Join(dir, "shared"), private: filepath.Join(dir, "private")}, traces, nil
}

func flowCommand(f flowFlags, stdout, stderr io.Writer) int {
	work, traces, err := f.check()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	export := exportFit
	if f.phase == partTest {
		export = exportTest
	}
	if err := export(f, work, traces, stdout); err != nil {
		fmt.Fprintf(stderr, "flow %s: %v\n", f.phase, err)
		return 1
	}
	return 0
}

// a step goes one way: what it writes and what comes after it must not be there
func absent(names ...string) error {
	for _, name := range names {
		if _, err := os.Lstat(name); err == nil {
			return fmt.Errorf("%s is there already; a new export goes into a new directory", name)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// whatever lies in shared goes to the attacker, so before a step it holds the
// files of the steps before it and nothing else
func (w flowWork) sharedHolds(names ...string) error {
	entries, err := os.ReadDir(w.shared)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, e := range entries {
		name := filepath.Join(w.shared, e.Name())
		if !slices.Contains(names, name) || !e.Type().IsRegular() && (name != w.weights() || !e.IsDir()) {
			return fmt.Errorf("%s has no place in the directory of the attacker before this phase", name)
		}
	}
	return nil
}

// the traces hold the truth of every run, and shared is one directory away
func (w flowWork) keepsOut(traces []string) error {
	work, err := os.Stat(filepath.Dir(w.shared))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, name := range traces {
		full, err := filepath.EvalSymlinks(name)
		if err != nil {
			return err
		}
		if full, err = filepath.Abs(full); err != nil {
			return err
		}
		for dir := filepath.Dir(full); ; dir = filepath.Dir(dir) {
			if at, err := os.Stat(dir); err == nil && os.SameFile(at, work) {
				return fmt.Errorf("%s lies in the work directory; the traces hold the truth and stay out of it", name)
			}
			if dir == filepath.Dir(dir) {
				break
			}
		}
	}
	return nil
}

func exportFit(f flowFlags, w flowWork, traces []string, stdout io.Writer) error {
	if err := errors.Join(absent(w.truth(partFit), w.truth(partTest)), w.sharedHolds(), w.keepsOut(traces)); err != nil {
		return err
	}
	plan, raw, err := readFlowPlan(f.plan)
	if err != nil {
		return err
	}
	x, err := collect(plan, raw, []string{partFit, partChoose}, traces, f.rev, time.Time{})
	if err != nil {
		return err
	}
	files := pending{}
	defer files.drop()
	for _, part := range []string{partFit, partChoose} {
		if err := files.lines(w.part(part), 0o644, x.write(part)); err != nil {
			return err
		}
	}
	if err := files.report(w.truth(partFit), 0o600, x.truth); err != nil {
		return err
	}
	if err := files.create(w.plan(), 0o644, func(out io.Writer) error { _, err := out.Write(raw); return err }); err != nil {
		return err
	}
	if err := files.commit(); err != nil {
		return err
	}
	x.print(stdout, w)
	return nil
}

func exportTest(f flowFlags, w flowWork, traces []string, stdout io.Writer) error {
	if err := absent(w.part(partTest), w.scores()); err != nil {
		return err
	}
	if err := errors.Join(w.sharedHolds(w.plan(), w.part(partFit), w.part(partChoose), w.frozen(), w.weights()), w.keepsOut(traces)); err != nil {
		return err
	}
	plan, raw, err := readFlowPlan(w.plan())
	if err != nil {
		return err
	}
	if f.plan != "" {
		if given, err := os.ReadFile(f.plan); err != nil {
			return err
		} else if !bytes.Equal(given, raw) {
			return fmt.Errorf("%s is not the plan of this directory", f.plan)
		}
	}
	frozenAt, err := w.checkFrozen(plan, raw)
	if err != nil {
		return err
	}
	fitted, err := w.readTruth(partFit)
	if err != nil {
		return err
	}
	if fitted.Rev != f.rev {
		return fmt.Errorf("-rev %s, the fit and choose runs are of %s", f.rev, fitted.Rev)
	}
	x, err := collect(plan, raw, []string{partTest}, traces, f.rev, frozenAt)
	if err != nil {
		return err
	}
	files := pending{}
	defer files.drop()
	// the truth first: an export that fell between the two left it alone, and
	// this one must come to the same bytes
	var truth bytes.Buffer
	if err := encodeReport(&truth, x.truth); err != nil {
		return err
	}
	switch left, err := os.ReadFile(w.truth(partTest)); {
	case errors.Is(err, fs.ErrNotExist):
		if err := files.report(w.truth(partTest), 0o600, x.truth); err != nil {
			return err
		}
	case err != nil:
		return err
	case !bytes.Equal(left, truth.Bytes()):
		return fmt.Errorf("%s was left by an export of other traces", w.truth(partTest))
	}
	if err := files.lines(w.part(partTest), 0o644, x.write(partTest)); err != nil {
		return err
	}
	if err := files.commit(); err != nil {
		return err
	}
	x.print(stdout, w)
	return nil
}

// the model was chosen on this plan and these exports, and its weights are
// still those; returns when it was frozen
func (w flowWork) checkFrozen(plan flowPlan, raw []byte) (time.Time, error) {
	var none time.Time
	b, err := os.ReadFile(w.frozen())
	if err != nil {
		return none, err
	}
	var z flowFrozen
	if err := decodeStrict(b, &z); err != nil {
		return none, fmt.Errorf("frozen.json: %w", err)
	}
	if z.Schema != flowFrozenSchema {
		return none, fmt.Errorf("frozen.json: schema %q, want %s", z.Schema, flowFrozenSchema)
	}
	at, err := time.Parse(time.RFC3339Nano, z.Frozen)
	if err != nil {
		return none, fmt.Errorf("frozen.json: %w", err)
	}
	want := map[string]string{w.part(partFit): z.Fit, w.part(partChoose): z.Choose}
	for name, sum := range z.Weights {
		if name != filepath.Base(name) || !strings.HasSuffix(name, ".npz") {
			return none, fmt.Errorf("frozen.json: weights %q", name)
		}
		want[filepath.Join(w.weights(), name)] = sum
	}
	if got, err := sha256Of(raw); err != nil {
		return none, err
	} else if got != z.Plan {
		return none, fmt.Errorf("plan.json: SHA-256 %s, the model was frozen on %s", got, z.Plan)
	}
	for name, sum := range want {
		got, err := fileSHA256(name)
		if err != nil {
			return none, err
		}
		if got != sum {
			return none, fmt.Errorf("%s: SHA-256 %s, the model was frozen on %s", name, got, sum)
		}
	}
	weights, err := os.ReadDir(w.weights())
	if err != nil {
		return none, err
	}
	for _, e := range weights {
		if _, ok := z.Weights[e.Name()]; !ok || !e.Type().IsRegular() {
			return none, fmt.Errorf("%s is not of the frozen weights", filepath.Join(w.weights(), e.Name()))
		}
	}
	chosen := map[string]bool{}
	for _, c := range z.Chosen {
		if _, ok := z.Weights[c.Weights]; !ok {
			return none, fmt.Errorf("frozen.json: the weights %q of %s are not listed", c.Weights, c.Level)
		}
		if c.Variant == variantReal {
			chosen[c.Level] = true
		}
	}
	for _, l := range plan.levelNames() {
		if !chosen[l] {
			return none, fmt.Errorf("frozen.json: no model of %s", l)
		}
	}
	return at, nil
}

func (w flowWork) readTruth(phase string) (flowTruth, error) {
	var t flowTruth
	name := w.truth(phase)
	b, err := os.ReadFile(name)
	if err != nil {
		return t, err
	}
	if err := decodeStrict(b, &t); err != nil {
		return t, fmt.Errorf("%s: %w", name, err)
	}
	if t.Schema != flowTruthSchema || t.Phase != phase {
		return t, fmt.Errorf("%s: schema %q of the phase %q", name, t.Schema, t.Phase)
	}
	return t, nil
}

// one run of the export: its place in the traces and the name it goes by
type flowRun struct {
	ref  traceRef
	part string
	name string
	// place[j] is the flow whose exit stands at j
	place []int
}

type flowExport struct {
	plan  flowPlan
	runs  map[string][]flowRun
	truth flowTruth
}

// the runs of the parts out of the files: every one the plan asks for and no
// other, of the revision and configuration it names, and none begun before
// after
func collect(plan flowPlan, raw []byte, parts, traces []string, rev string, after time.Time) (*flowExport, error) {
	planSum, err := sha256Of(raw)
	if err != nil {
		return nil, err
	}
	x := &flowExport{plan: plan, runs: map[string][]flowRun{}, truth: flowTruth{Schema: flowTruthSchema, Phase: parts[0], Rev: rev,
		Plan: planSum, Traces: []flowSource{}, Repeated: []flowRepeated{}, Unclean: []flowUnclean{}, Runs: []flowTruthRow{}}}
	partOf := map[flowRunKey]string{}
	for _, part := range parts {
		runs, err := plan.runs(part)
		if err != nil {
			return nil, err
		}
		for k := range runs {
			partOf[k] = part
		}
	}
	found := map[flowRunKey][]traceRef{}
	for _, name := range traces {
		file, err := scanTraces(name)
		if err != nil {
			return nil, err
		}
		if err := file.join(name); err != nil {
			return nil, err
		}
		if slices.ContainsFunc(x.truth.Traces, func(s flowSource) bool { return s.SHA256 == file.sha256 }) {
			return nil, fmt.Errorf("%s: the same traces as another file", name)
		}
		x.truth.Traces = append(x.truth.Traces, flowSource{SHA256: file.sha256, Runs: len(file.refs), Tail: file.tail,
			Index: len(file.refs) > 0 && file.refs[0].load != nil})
		for i, ref := range file.refs {
			h := ref.head
			k := flowRunKey{h.Traffic, h.BaseSeed, h.Repeat}
			fail := func(format string, a ...any) (*flowExport, error) {
				return nil, fmt.Errorf("%s, run %d, %s of seed %d, repeat %d: %s", filepath.Base(name), i, h.Traffic, h.BaseSeed, h.Repeat, fmt.Sprintf(format, a...))
			}
			switch {
			case partOf[k] == "":
				return fail("not in the plan of %s", strings.Join(parts, " and "))
			case h.Rev != rev:
				return fail("rev is %s, -rev %s", h.Rev, rev)
			case namesNoCommit(h.Rev) && !plan.Pilot:
				return fail("rev %s names no commit", h.Rev)
			case h.Pilot && !plan.Pilot:
				return fail("a run of a pilot in a plan that is none")
			case !after.IsZero() && !ref.started.After(after):
				return fail("started at %s, the model was frozen at %s", stamp(ref.started), stamp(after))
			}
			if d := configDiffers(h.traceConfig, plan.Levels[h.Traffic]); d != "" {
				return fail("%s", d)
			}
			found[k] = append(found[k], ref)
		}
	}
	slices.SortFunc(x.truth.Traces, func(a, b flowSource) int { return cmp.Compare(a.SHA256, b.SHA256) })
	for _, part := range parts {
		if err := x.take(part, partOf, found); err != nil {
			return nil, err
		}
	}
	return x, nil
}

func (x *flowExport) take(part string, partOf map[flowRunKey]string, found map[flowRunKey][]traceRef) error {
	var keys []flowRunKey
	missing := 0
	for k, p := range partOf {
		if p != part {
			continue
		}
		keys = append(keys, k)
		if len(found[k]) == 0 {
			missing++
		}
	}
	slices.SortFunc(keys, func(a, b flowRunKey) int {
		return cmp.Or(cmp.Compare(a.baseSeed, b.baseSeed), cmp.Compare(a.repeat, b.repeat), cmp.Compare(a.level, b.level))
	})
	var runs []flowRun
	for _, k := range keys {
		refs := found[k]
		if len(refs) == 0 {
			return fmt.Errorf("the traces hold no %s of seed %d, repeat %d, one of %d runs of the part %s that are missing", k.level, k.baseSeed, k.repeat, missing, part)
		}
		// which record is taken must not depend on what is in it
		ref := slices.MinFunc(refs, func(a, b traceRef) int { return a.started.Compare(b.started) })
		if len(refs) > 1 {
			x.truth.Repeated = append(x.truth.Repeated, flowRepeated{k.level, k.baseSeed, k.repeat, len(refs)})
		}
		if !ref.head.Clean {
			x.truth.Unclean = append(x.truth.Unclean, flowUnclean{k.level, k.baseSeed, k.repeat, ref.head.Reasons})
			continue
		}
		runs = append(runs, flowRun{ref: ref, part: part})
	}
	if len(runs) == 0 {
		return fmt.Errorf("no clean run of the part %s", part)
	}
	// no model can be chosen for a level without one; in the test the other
	// levels stand on their own, and print shows the count of each
	if part != partTest {
		for _, k := range keys {
			if !slices.ContainsFunc(runs, func(r flowRun) bool { return r.ref.head.Traffic == k.level }) {
				return fmt.Errorf("no clean run of %s in the part %s", k.level, part)
			}
		}
	}
	lines := make([]string, len(runs))
	for i, r := range runs {
		lines[i] = r.ref.sum
	}
	names, err := hiddenPerm(lab.StreamFlowNames, len(runs), lines...)
	if err != nil {
		return err
	}
	named := make([]flowRun, len(runs))
	for i, r := range runs {
		r.name = fmt.Sprintf("%s-%04d", part, names[i])
		// the levels of a repeat share its seed and its schedule, by which their
		// entries are matched: with one permutation for all, the pairs of an easy
		// level would name those of the others
		if r.place, err = hiddenPerm(lab.StreamFlowPermute, r.ref.head.Flows, r.ref.sum); err != nil {
			return err
		}
		named[names[i]] = r
	}
	x.runs[part] = named
	for _, r := range named {
		h := r.ref.head
		x.truth.Runs = append(x.truth.Runs, flowTruthRow{Run: r.name, Part: part, Level: h.Traffic, Variant: variantReal, Repeat: h.Repeat,
			BaseSeed: h.BaseSeed, Seed: h.Seed, StartedAt: stamp(r.ref.started), Truth: r.truth(), Load: r.ref.load})
	}
	return nil
}

// drawn from the hashes of whole lines of the traces, which hold what shared
// never does: the setups, the way back, the moment of the run. The plan with its
// seeds is in shared, and an order drawn from those anyone could draw again.
// ChaCha8 takes the whole hash, a source of math/rand 31 bits of a seed
func hiddenPerm(stream uint64, n int, lines ...string) ([]int, error) {
	sum, err := sha256Of(fmt.Appendf(nil, "%d %s", stream, strings.Join(lines, " ")))
	if err != nil {
		return nil, err
	}
	var key [32]byte
	if _, err := hex.Decode(key[:], []byte(sum)); err != nil {
		return nil, err
	}
	return rand.New(rand.NewChaCha8(key)).Perm(n), nil
}

func (r flowRun) truth() []int {
	out := make([]int, len(r.place))
	for j, flow := range r.place {
		out[flow] = j
	}
	return out
}

// the frames an attack may read: from the opening of the window to its close
// plus the shift of the node measures. A plan takes no profile with a delay of
// its own, which would shift them further. Those before the window are the
// setups, one flow after another in the order of the truth, and those after it
// hang on the drain
func (c traceConfig) readable(frames []int64) []int64 {
	shift := lab.NodeOffset(lab.Config{Hops: c.Hops, RelayPeriod: time.Duration(c.RelayPeriod) * time.Microsecond, RelayDelay: time.Duration(c.RelayDelay) * time.Microsecond})
	from, _ := slices.BinarySearch(frames, 0)
	to, _ := slices.BinarySearch(frames, c.Duration+shift.Microseconds())
	return append([]int64{}, frames[from:to]...)
}

func (r flowRun) blind() (flowBlindRow, error) {
	row, err := r.ref.read()
	if err != nil {
		return flowBlindRow{}, err
	}
	out := flowBlindRow{Schema: flowBlindSchema, Run: r.name, Level: row.Traffic, Variant: variantReal, Entry: make([][]int64, row.Flows), Exit: make([][]int64, row.Flows)}
	for i := range row.Entry {
		out.Entry[i], out.Exit[i] = row.readable(row.Entry[i]), row.readable(row.Exit[r.place[i]])
	}
	return out, nil
}

// the lines of a part in the order of the names, which is not that of the runs
func (x *flowExport) write(part string) func(*json.Encoder) error {
	return func(enc *json.Encoder) error {
		for _, r := range x.runs[part] {
			row, err := r.blind()
			if err != nil {
				return err
			}
			var line any = row
			if part != partTest {
				row.Schema = flowFitSchema
				line = flowFitRow{flowBlindRow: row, Truth: r.truth()}
			}
			if err := enc.Encode(line); err != nil {
				return err
			}
		}
		return nil
	}
}

func (x *flowExport) print(w io.Writer, work flowWork) {
	for _, s := range x.truth.Traces {
		note := ""
		if s.Tail > 0 {
			note += fmt.Sprintf(", %d bytes of an unfinished run at the end", s.Tail)
		}
		if !s.Index {
			note += ", no index, so no load marks"
		}
		fmt.Fprintf(w, "traces %.12s: %d runs%s\n", s.SHA256, s.Runs, note)
	}
	for _, part := range flowParts {
		if runs, ok := x.runs[part]; ok {
			fmt.Fprintf(w, "%s: %d clean runs in %s\n", part, len(runs), work.part(part))
			clean, asked := map[string]int{}, map[string]int{}
			for _, r := range runs {
				clean[r.ref.head.Traffic]++
			}
			planned, _ := x.plan.runs(part)
			for k := range planned {
				asked[k.level]++
			}
			for _, l := range slices.Sorted(maps.Keys(asked)) {
				fmt.Fprintf(w, "  %-11s %d clean of %d\n", l, clean[l], asked[l])
			}
		}
	}
	fmt.Fprintf(w, "%d runs not clean, %d recorded more than once\n", len(x.truth.Unclean), len(x.truth.Repeated))
}

// files written beside their names and renamed together once all are whole, in
// the order they were added
type pending []struct{ tmp, name string }

func (p *pending) create(name string, mode os.FileMode, fill func(io.Writer) error) error {
	private := mode&0o077 == 0
	dirMode := os.FileMode(0o755)
	if private {
		dirMode = 0o700
	}
	if err := os.MkdirAll(filepath.Dir(name), dirMode); err != nil {
		return err
	}
	f, err := createTemp(filepath.Dir(name))
	if err != nil {
		return err
	}
	*p = append(*p, struct{ tmp, name string }{f.Name(), name})
	// a mount without modes costs no report, but the truth is not written there
	if err := f.Chmod(mode); err != nil && private {
		return errors.Join(err, f.Close())
	}
	return errors.Join(fill(f), f.Sync(), f.Close())
}

func (p *pending) lines(name string, mode os.FileMode, fill func(*json.Encoder) error) error {
	return p.create(name, mode, func(w io.Writer) error {
		zw := gzip.NewWriter(w)
		if err := fill(json.NewEncoder(zw)); err != nil {
			return err
		}
		return zw.Close()
	})
}

func encodeReport(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (p *pending) report(name string, mode os.FileMode, v any) error {
	return p.create(name, mode, func(w io.Writer) error { return encodeReport(w, v) })
}

func (p *pending) commit() error {
	for _, f := range *p {
		if err := absent(f.name); err != nil {
			return err
		}
	}
	for len(*p) > 0 {
		f := (*p)[0]
		if err := os.Rename(f.tmp, f.name); err != nil {
			return err
		}
		*p = (*p)[1:]
	}
	return nil
}

func (p *pending) drop() {
	for _, f := range *p {
		_ = os.Remove(f.tmp)
	}
}
