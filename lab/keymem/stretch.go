package keymem

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/lab/metrics"
)

const (
	stretchSchema   = "keymem-stretch-v1"
	viewResident    = "self-resident-private-v1"
	stretchArg      = "--keymem-stretch-child-v1"
	stretchPassword = 24
	// what one attempt exports of the resident private pages at most
	residentLimit = 256 << 20
	frameTrailer  = 16
	// closed, then one forced collection, the sweep included
	pointClosedGC = "closed-gc"
)

var (
	stretchPolicies = []string{"none", "offheap,lock,dontdump,zero", "offheap,lock,dontdump,secret", "all"}
	stretchPoints   = []string{"opened", "closed-now", "closed-1s"}
	stretchViews    = []string{view, viewResident}
)

// the features of a suite in the order of their matchers
func stretchFeatures(s jcrypto.Suite) []string {
	tail := []string{"w", "live_marker", "dead_marker", "swept_marker", "negative"}
	if s == jcrypto.SuiteGOST {
		return append([]string{"password", "hmac_ipad", "hmac_opad"}, tail...)
	}
	return append([]string{"password", "blake2b_h0"}, tail...)
}

func planStretch(c Config) []plannedCell { return planViews(c, stretchPoints) }

func planViews(c Config, points []string) []plannedCell {
	rng := rand.New(rand.NewSource(c.Seed))
	n := len(stretchPolicies) * len(points)
	out := make([]plannedCell, 0, c.Repeats*n)
	for repeat := 0; repeat < c.Repeats; repeat++ {
		block := make([]plannedCell, 0, n)
		for _, policy := range stretchPolicies {
			for _, point := range points {
				block = append(block, plannedCell{Repeat: repeat, Policy: policy, Checkpoint: point})
			}
		}
		rng.Shuffle(len(block), func(i, j int) { block[i], block[j] = block[j], block[i] })
		for _, cell := range block {
			cell.ID = uint64(len(out) + 1)
			cell.Order = len(out)
			out = append(out, cell)
		}
	}
	return out
}

// printable ASCII, so no 0x00, CR or LF, drawn by rejection from read
func stretchPasswordFrom(read func([]byte) error, out []byte) error {
	var b [1]byte
	for i := range out {
		for {
			if err := read(b[:]); err != nil {
				return err
			}
			if v := b[0] & 0x7f; v >= 0x20 && v <= 0x7e {
				out[i] = v
				break
			}
		}
	}
	return nil
}

// the first block BLAKE2b hashes in Argon2id initHash, up to the password:
//
//	LE32(p 4) LE32(T 32) LE32(m 65536) LE32(t 3) LE32(v 0x13) LE32(y 2) LE32(|P|) P
//
// the salt follows, 4 + 61 bytes, then two empty fields of 4 bytes, so with
// 101 + |P| <= 128 the whole input lies in one block of 128 bytes: |P| <= 27
func blake2bH0(pw []byte) []byte {
	out := make([]byte, 0, 28+len(pw))
	for _, v := range []uint32{4, 32, 65536, 3, 0x13, 2, uint32(len(pw))} {
		out = binary.LittleEndian.AppendUint32(out, v)
	}
	return append(out, pw...)
}

// the key block of HMAC-Streebog-512 is the password padded with zeroes to 64
// bytes; every state after it holds the block XOR ipad or opad
func hmacPads(pw []byte) (ipad, opad []byte) {
	ipad, opad = make([]byte, 64), make([]byte, 64)
	copy(ipad, pw)
	copy(opad, pw)
	for i := range ipad {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	return ipad, opad
}

// exact occurrences of several patterns of any length in one stream, which
// reset says where it breaks
type multiMatcher struct {
	patterns [][]byte
	prefix   [][]int
	state    []int
	counts   []uint64
}

func newMultiMatcher(patterns [][]byte) (*multiMatcher, error) {
	m := &multiMatcher{patterns: patterns, prefix: make([][]int, len(patterns)), state: make([]int, len(patterns)), counts: make([]uint64, len(patterns))}
	for k, p := range patterns {
		if len(p) == 0 {
			return nil, errParseInvalid
		}
		pre := make([]int, len(p))
		for i, j := 1, 0; i < len(p); i++ {
			for j > 0 && p[i] != p[j] {
				j = pre[j-1]
			}
			if p[i] == p[j] {
				j++
			}
			pre[i] = j
		}
		m.prefix[k] = pre
	}
	return m, nil
}

func (m *multiMatcher) reset() {
	clear(m.state)
}

func (m *multiMatcher) consume(data []byte) {
	for k, p := range m.patterns {
		pre, s := m.prefix[k], m.state[k]
		for _, b := range data {
			for s > 0 && b != p[s] {
				s = pre[s-1]
			}
			if b == p[s] {
				s++
			}
			if s == len(p) {
				m.counts[k]++
				s = pre[s-1]
			}
		}
		m.state[k] = s
	}
}

type region struct {
	Start, End uint64
}

// the private writable mappings of /proc/self/smaps without VmFlags dd, as a
// core dump takes them, less the mappings of the snapshot itself; excluded
// is the size of the private writable mappings left out. It allocates
// nothing: it runs after the checkpoint, into out made before it
func selectRegions(smaps []byte, own []region, out []region) (regions []region, excluded uint64, err error) {
	regions = out[:0]
	var cur region
	open, include := false, false
	flush := func() error {
		if !open {
			return nil
		}
		open = false
		if !include {
			excluded += cur.End - cur.Start
			return nil
		}
		if len(regions) == cap(regions) {
			return errCaptureLimit
		}
		regions = append(regions, cur)
		return nil
	}
	for len(smaps) > 0 {
		line := smaps
		if i := bytes.IndexByte(smaps, '\n'); i >= 0 {
			line, smaps = smaps[:i], smaps[i+1:]
		} else {
			smaps = nil
		}
		first, rest := nextToken(line)
		if len(first) == 0 {
			continue
		}
		if dash := bytes.IndexByte(first, '-'); dash > 0 && first[len(first)-1] != ':' {
			lo, ok1 := hexU64(first[:dash])
			hi, ok2 := hexU64(first[dash+1:])
			if ok1 && ok2 {
				if err := flush(); err != nil {
					return nil, 0, err
				}
				if hi <= lo {
					return nil, 0, errParseInvalid
				}
				perms, _ := nextToken(rest)
				if string(perms) != "rw-p" {
					continue
				}
				cur, open, include = region{Start: lo, End: hi}, true, true
				for _, o := range own {
					if o.Start < hi && lo < o.End {
						include = false
					}
				}
				continue
			}
		}
		if open && string(first) == "VmFlags:" {
			for f, r := nextToken(rest); len(f) > 0; f, r = nextToken(r) {
				if string(f) == "dd" {
					include = false
				}
			}
		}
	}
	if err := flush(); err != nil {
		return nil, 0, err
	}
	return regions, excluded, nil
}

func nextToken(b []byte) (tok, rest []byte) {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	j := i
	for j < len(b) && b[j] != ' ' && b[j] != '\t' {
		j++
	}
	return b[i:j], b[j:]
}

func hexU64(b []byte) (uint64, bool) {
	if len(b) == 0 || len(b) > 16 {
		return 0, false
	}
	var v uint64
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | uint64(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | uint64(c-'a'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

type exportCounts struct {
	Pages   uint64 `json:"pages"`
	Bytes   uint64 `json:"bytes"`
	Skipped uint64 `json:"skipped"`
	Faults  uint64 `json:"faults"`
}

// one region page by page: mincore over vec tells the resident pages, write
// exports each and trailer follows it; a page whose write faults is skipped
// and counted. limit is what the attempt may still export
func exportRegion(r region, page uint64, vec []byte, limit uint64, mincore func(addr, length uint64, vec []byte) error, write func(addr uint64) (fault bool, err error), trailer func(addr uint64) error) (c exportCounts, err error) {
	for addr := r.Start; addr < r.End; {
		n := min((r.End-addr)/page, uint64(len(vec)))
		if n == 0 {
			return c, errParseInvalid
		}
		if err = mincore(addr, n*page, vec[:n]); err != nil {
			return c, err
		}
		for i := uint64(0); i < n; i++ {
			at := addr + i*page
			if vec[i]&1 == 0 {
				c.Skipped++
				continue
			}
			if c.Bytes+page > limit {
				return c, errCaptureLimit
			}
			fault, err := write(at)
			if err != nil {
				return c, err
			}
			if fault {
				c.Faults++
				continue
			}
			if err = trailer(at); err != nil {
				return c, err
			}
			c.Pages++
			c.Bytes += page
		}
		addr += n * page
	}
	return c, nil
}

func putTrailer(b []byte, addr, regionIndex uint64) {
	binary.LittleEndian.PutUint64(b[0:8], addr)
	binary.LittleEndian.PutUint64(b[8:16], regionIndex)
}

// the exported pages as the controller reads them: a page and its trailer,
// with the matchers reset where the next page is not the one after the last
// in the same region, so no occurrence spans two regions or a gap
func scanFrames(next func(frame []byte) (bool, error), frame []byte, page uint64, m *multiMatcher) (parsed uint64, err error) {
	if uint64(len(frame)) != page+frameTrailer {
		return 0, errParseInvalid
	}
	var lastAddr, lastRegion uint64
	first := true
	for {
		ok, err := next(frame)
		if err != nil {
			return parsed, err
		}
		if !ok {
			return parsed, nil
		}
		addr := binary.LittleEndian.Uint64(frame[page : page+8])
		reg := binary.LittleEndian.Uint64(frame[page+8:])
		if addr%page != 0 {
			return parsed, errParseInvalid
		}
		if first || reg != lastRegion || addr != lastAddr+page {
			m.reset()
		}
		first = false
		m.consume(frame[:page])
		lastAddr, lastRegion = addr, reg
		parsed += page
		if parsed > residentLimit {
			return parsed, errCaptureLimit
		}
	}
}

// one representation of one trial
type StretchView struct {
	View        string            `json:"view"`
	Status      string            `json:"status"`
	ErrorClass  *string           `json:"error_class"`
	Counts      map[string]uint64 `json:"counts"`
	ParsedBytes uint64            `json:"parsed_bytes"`
	Excluded    uint64            `json:"excluded_bytes"`
	Faults      uint64            `json:"faults"`
}

type StretchTrial struct {
	Schema       string        `json:"schema"`
	ID           uint64        `json:"id"`
	Repeat       int           `json:"repeat"`
	Order        int           `json:"order"`
	Suite        string        `json:"suite"`
	Policy       string        `json:"policy"`
	Point        string        `json:"point"`
	Status       string        `json:"status"`
	ErrorClass   *string       `json:"error_class"`
	Started      bool          `json:"started"`
	Runtime      *string       `json:"runtime"`
	Protection   *Protection   `json:"protection"`
	AutomaticGC  *[3]uint64    `json:"automatic_gc"`
	ForcedGC     *[3]uint64    `json:"forced_gc"`
	Views        []StretchView `json:"views"`
	CleanupError *string       `json:"cleanup_error"`
}

func (t *StretchTrial) fail(class string) {
	t.Status = class
	t.ErrorClass = pointer(class)
}

// the feature counts as matches: a password inside an occurrence of
// blake2b_h0 is the copy H0 holds, so the password matches only past them
func featureMatches(counts map[string]uint64) map[string]bool {
	out := make(map[string]bool, len(counts))
	for f, n := range counts {
		out[f] = n > 0
	}
	if h0, ok := counts["blake2b_h0"]; ok {
		out["password"] = counts["password"] > h0
	}
	return out
}

type FeatureSummary struct {
	TrialsWithMatch uint64   `json:"trials_with_match"`
	Proportion      *float64 `json:"proportion"`
	Low             *float64 `json:"wilson_low"`
	High            *float64 `json:"wilson_high"`
}

type StretchSummary struct {
	Planned          uint64                    `json:"planned"`
	Evaluated        uint64                    `json:"evaluated"`
	Excluded         uint64                    `json:"excluded"`
	ExcludedByReason map[string]uint64         `json:"excluded_by_reason"`
	Features         map[string]FeatureSummary `json:"features"`
}

// per suite, policy, point and representation: the share of evaluated trials
// with a match of each feature and its Wilson interval at level 0.95, null
// where none was evaluated
func aggregateStretch(rows []StretchTrial, features []string) map[string]StretchSummary {
	out := map[string]StretchSummary{}
	for _, t := range rows {
		for _, v := range stretchViews {
			key := t.Suite + "/" + t.Policy + "/" + t.Point + "/" + v
			s, ok := out[key]
			if !ok {
				s = StretchSummary{ExcludedByReason: map[string]uint64{}, Features: map[string]FeatureSummary{}}
				for _, f := range features {
					s.Features[f] = FeatureSummary{}
				}
			}
			s.Planned++
			var got *StretchView
			for i := range t.Views {
				if t.Views[i].View == v {
					got = &t.Views[i]
				}
			}
			switch {
			case got == nil && t.Status != "evaluated":
				s.Excluded++
				s.ExcludedByReason[t.Status]++
			case got == nil:
				s.Excluded++
				s.ExcludedByReason["view_missing"]++
			case got.Status != "evaluated":
				s.Excluded++
				s.ExcludedByReason[got.Status]++
			default:
				s.Evaluated++
				for f, m := range featureMatches(got.Counts) {
					if fs, ok := s.Features[f]; ok && m {
						fs.TrialsWithMatch++
						s.Features[f] = fs
					}
				}
			}
			out[key] = s
		}
	}
	for key, s := range out {
		for f, fs := range s.Features {
			if s.Evaluated > 0 {
				ci := metrics.WilsonInterval(int(fs.TrialsWithMatch), int(s.Evaluated), 0.95)
				fs.Proportion, fs.Low, fs.High = &ci.Point, &ci.Low, &ci.High
			}
			s.Features[f] = fs
		}
		out[key] = s
	}
	return out
}

type StretchManifest struct {
	Schema        string        `json:"schema"`
	Views         []string      `json:"views"`
	Revision      string        `json:"revision"`
	Suite         string        `json:"suite"`
	Seed          int64         `json:"seed"`
	Repeats       int           `json:"repeats"`
	Policies      []string      `json:"policies"`
	Points        []string      `json:"points"`
	Features      []string      `json:"features"`
	PlannedOrder  []plannedCell `json:"planned_order"`
	PasswordBytes int           `json:"password_bytes"`
	GOOS          string        `json:"goos"`
	GOARCH        string        `json:"goarch"`
	Runtime       string        `json:"runtime"`
	RuntimeSecret bool          `json:"runtime_secret"`
	Swaps         string        `json:"swaps"`
	Controller    *Protection   `json:"controller"`
	BinaryDigest  *string       `json:"binary_digest"`
	StartedUTC    string        `json:"started_utc"`
	FinishedUTC   string        `json:"finished_utc"`
	Planned       uint64        `json:"planned"`
	Evaluated     uint64        `json:"evaluated"`
	Completion    string        `json:"completion"`
	Limitations   []string      `json:"limitations"`
}

type StretchReport struct {
	Manifest StretchManifest
	Trials   []StretchTrial
	Summary  map[string]StretchSummary
}

func newStretchReport(c Config) StretchReport {
	cells := planStretch(c)
	r := StretchReport{Manifest: StretchManifest{
		Schema: stretchSchema, Views: stretchViews, Revision: c.Revision, Suite: c.Suite.String(), Seed: c.Seed, Repeats: c.Repeats,
		Policies: stretchPolicies, Points: stretchPoints, Features: stretchFeatures(c.Suite), PlannedOrder: cells, PasswordBytes: stretchPassword,
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Runtime: runtime.Version(), RuntimeSecret: secmem.SecretAvailable(),
		StartedUTC: time.Now().UTC().Format(time.RFC3339Nano), Planned: uint64(len(cells)),
		Limitations: []string{
			"exact copies only: no Argon2id matrix block, PBKDF2 U block or T_1 is searched, a pattern for them needs BLAKE2b or Streebog in the lab",
			"blake2b_h0 describes passwords of at most 27 bytes; the password of the run has 24",
			"under none the caller's secmem copy of the password lies on the heap and Release does not wipe it: password at opened is the libraries or that buffer",
			"under none w at opened is the provider's unzeroed output or vault.open's secmem copy of W, which Release does not wipe, and cannot be told apart from the library",
			"go-exported-object-payloads-v1 dumps objects not yet swept, so a heap erased when it is freed looks the same there as one never erased",
			"self-resident-private-v1 reads resident private writable pages without dd at one moment; swap, hiberfil, kernel buffers and other processes are outside it",
			"contributions are conditional: all - S with secret on, all - Z with zero on; offheap, lock and dontdump are not separated",
		},
	}}
	for _, cell := range cells {
		r.Trials = append(r.Trials, StretchTrial{Schema: stretchSchema, ID: cell.ID, Repeat: cell.Repeat, Order: cell.Order, Suite: c.Suite.String(), Policy: cell.Policy, Point: cell.Checkpoint, Status: "not_started", ErrorClass: pointer("not_started")})
	}
	return r
}

func (r *StretchReport) finish() error {
	r.Manifest.FinishedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	r.Manifest.Evaluated = 0
	for _, t := range r.Trials {
		if t.Status == "evaluated" {
			r.Manifest.Evaluated++
		}
	}
	r.Summary = aggregateStretch(r.Trials, r.Manifest.Features)
	r.Manifest.Completion = "partial"
	if r.Manifest.Evaluated == r.Manifest.Planned {
		r.Manifest.Completion = "complete"
		return nil
	}
	return errControllerFailed
}

func (r StretchReport) Write(out string) (string, error) {
	return writeViews(out, "keymem-stretch-", r.Manifest, r.Trials, r.Summary)
}

func writeViews[T any](out, prefix string, manifest any, trials []T, summary any) (string, error) {
	if err := os.MkdirAll(out, 0700); err != nil {
		return "", errControllerFailed
	}
	dir, err := os.MkdirTemp(out, prefix)
	if err != nil {
		return "", errControllerFailed
	}
	write := func(name string, each func(e *json.Encoder) error) error {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return errControllerFailed
		}
		err = each(json.NewEncoder(f))
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return errControllerFailed
		}
		return nil
	}
	if err = write("manifest.json", func(e *json.Encoder) error { return e.Encode(manifest) }); err != nil {
		return dir, err
	}
	if err = write("trials.jsonl", func(e *json.Encoder) error {
		for _, t := range trials {
			if err := e.Encode(t); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return dir, err
	}
	if err = write("summary.json", func(e *json.Encoder) error { return e.Encode(summary) }); err != nil {
		return dir, err
	}
	return dir, nil
}
