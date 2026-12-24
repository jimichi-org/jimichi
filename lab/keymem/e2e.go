package keymem

import (
	"runtime"
	"time"

	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/e2e"
	"github.com/jimichi-org/jimichi/mailbox"
)

const (
	e2eSchema = "keymem-e2e-v1"
	e2eArg    = "--keymem-e2e-child-v1"

	bodyMarker = 32
	// away from the edges, where a copy is the likeliest to be cut or reused
	bodyMarkerAt = (e2e.MaxBody - bodyMarker) / 2
	// the period of cmd/client -peer
	requestPeriod = 200 * time.Millisecond
)

var (
	e2ePoints = []string{"exchanged", "closed-now", "closed-1s", pointClosedGC}
	// in the order of their matchers, the five of 32 bytes last
	e2eFeatures = []string{"fetch", "body_in", "body_out", "live_marker", "dead_marker", "swept_marker", "negative"}
)

func planE2E(c Config) []plannedCell { return planViews(c, e2ePoints) }

// the longest body a record carries, zeroes around the marker
func fillBody(body, marker []byte) {
	clear(body)
	copy(body[bodyMarkerAt:bodyMarkerAt+bodyMarker], marker)
}

type E2ETrial struct {
	StretchTrial
	LinkKEM string `json:"link_kem"`
	// of the child in the end-to-end handshake
	Role     *string    `json:"role"`
	Requests *[3]uint64 `json:"requests"`
	// the conversation ended, the identity and F gone, by the same moments
	Closed *[3]bool `json:"closed"`
	// collections by the child's Send and by the clearing of the received body
	BodyGC *[2]uint64 `json:"body_gc"`
}

// a trial is of its point only if the child was live or closed when the point
// says so, and a closed one sends nothing
func lifecycleOK(point string, closed [3]bool, requests [3]uint64) bool {
	gone := point != "exchanged"
	return closed == [3]bool{false, gone, gone} && (!gone || requests[1] == requests[2])
}

// why a trial whose views are in does not count, empty if it does; lost: a
// circuit of either side ended
func e2eExclusion(lost bool, point string, closed [3]bool, requests [3]uint64) string {
	switch {
	case lost:
		return "workload_failed"
	case !lifecycleOK(point, closed, requests):
		return "lifecycle_failed"
	}
	return ""
}

// a trial whose views are in but whose workload turned out not to be the one
// planned: the aggregate counts views, so they go
func (t *E2ETrial) exclude(class string) {
	t.fail(class)
	t.Views = nil
}

type E2EManifest struct {
	Schema          string        `json:"schema"`
	Views           []string      `json:"views"`
	Revision        string        `json:"revision"`
	Suite           string        `json:"suite"`
	LinkKEM         string        `json:"link_kem"`
	Seed            int64         `json:"seed"`
	Repeats         int           `json:"repeats"`
	Policies        []string      `json:"policies"`
	Points          []string      `json:"points"`
	Features        []string      `json:"features"`
	PlannedOrder    []plannedCell `json:"planned_order"`
	FetchBytes      int           `json:"fetch_bytes"`
	BodyBytes       int           `json:"body_bytes"`
	MarkerBytes     int           `json:"marker_bytes"`
	MarkerOffset    int           `json:"marker_offset"`
	RequestPeriodNS uint64        `json:"request_period_ns"`
	CoverPuts       bool          `json:"cover_puts"`
	GOOS            string        `json:"goos"`
	GOARCH          string        `json:"goarch"`
	Runtime         string        `json:"runtime"`
	RuntimeSecret   bool          `json:"runtime_secret"`
	Environment     *Environment  `json:"environment"`
	LoadBefore      string        `json:"loadavg_before"`
	LoadAfter       string        `json:"loadavg_after"`
	Swaps           string        `json:"swaps"`
	Controller      *Protection   `json:"controller"`
	BinaryDigest    *string       `json:"binary_digest"`
	StartedUTC      string        `json:"started_utc"`
	FinishedUTC     string        `json:"finished_utc"`
	Planned         uint64        `json:"planned"`
	Evaluated       uint64        `json:"evaluated"`
	Completion      string        `json:"completion"`
	Limitations     []string      `json:"limitations"`
}

type E2EReport struct {
	Manifest E2EManifest
	Trials   []E2ETrial
	Summary  map[string]StretchSummary
}

func newE2EReport(c Config) E2EReport {
	cells := planE2E(c)
	r := E2EReport{Manifest: E2EManifest{
		Schema: e2eSchema, Views: stretchViews, Revision: c.Revision, Suite: c.Suite.String(), LinkKEM: linkKEM.String(), Seed: c.Seed, Repeats: c.Repeats,
		Policies: stretchPolicies, Points: e2ePoints, Features: e2eFeatures, PlannedOrder: cells,
		FetchBytes: mailbox.CapSize, BodyBytes: e2e.MaxBody, MarkerBytes: bodyMarker, MarkerOffset: bodyMarkerAt,
		RequestPeriodNS: uint64(requestPeriod), CoverPuts: true,
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Runtime: runtime.Version(), RuntimeSecret: secmem.SecretAvailable(),
		StartedUTC: time.Now().UTC().Format(time.RFC3339Nano), Planned: uint64(len(cells)),
		Limitations: []string{
			"exact contiguous copies only: a copy cut into cipher blocks or registers is not found, and no key is searched",
			"under none the secmem buffers of F and of the outbox lie on the heap and neither PutStored nor Release wipes them: fetch and body_out are found whatever the libraries leave",
			"the client zeroes these copies under every policy, none included: the QueueID transcript with the copies its hash makes and the payload conversation.send builds, which hold F",
			"where a policy zeroes, body_out after PutStored is what sealing left, not the outbox; the undelivered payload the exit zeroes belongs to the relay, which this target does not scan",
			"link_kem none is not the default of cmd/client on c25519; no key of the link is searched",
			"the end-to-end handshake is the classical one, both cards without a KEM, which is not the default of cmd/client on c25519 either: nothing is said of the ML-KEM seed, the shared secret or the key of the tags of the hybrid one",
			"body_gc: a view whose collection count equals the first had no collection after either body, one past the second by two or more, or a view at closed-gc, had a whole one after both; with none, secret had no chance to erase the heap",
			"the workload is short and normally ends before a collection frees the copies: what secret erases on the heap is tested only by S against none in self-resident-private-v1 at closed-gc, with one forced after the close; all - Z estimates it at no point, since both are predicted zero",
			"the harness holds the closed conversation until both exports end, so a collection frees only what the conversation has let go of",
			"loadavg is of the Linux guest and is no threshold: the shares are not a timing measurement",
			"at exchanged the conversation goes on during the snapshots: a match of fetch may be the request of a tick, requests counts them",
			"go-exported-object-payloads-v1 dumps objects not yet swept, so a heap erased when it is freed looks the same there as one never erased",
			"self-resident-private-v1 reads resident private writable pages without dd at one moment; swap, hiberfil, kernel buffers and other processes are outside it",
			"contributions are conditional: all - S with secret on, all - Z with zero on; offheap, lock and dontdump are not separated",
		},
	}}
	for _, cell := range cells {
		r.Trials = append(r.Trials, E2ETrial{LinkKEM: linkKEM.String(), StretchTrial: StretchTrial{
			Schema: e2eSchema, ID: cell.ID, Repeat: cell.Repeat, Order: cell.Order, Suite: c.Suite.String(), Policy: cell.Policy, Point: cell.Checkpoint,
			Status: "not_started", ErrorClass: pointer("not_started")}})
	}
	return r
}

func (r *E2EReport) finish() error {
	r.Manifest.FinishedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	r.Manifest.Evaluated = 0
	rows := make([]StretchTrial, len(r.Trials))
	for i, t := range r.Trials {
		rows[i] = t.StretchTrial
		if t.Status == "evaluated" {
			r.Manifest.Evaluated++
		}
	}
	r.Summary = aggregateStretch(rows, r.Manifest.Features)
	r.Manifest.Completion = "partial"
	if r.Manifest.Evaluated == r.Manifest.Planned {
		r.Manifest.Completion = "complete"
		return nil
	}
	return errControllerFailed
}

func (r E2EReport) Write(out string) (string, error) {
	return writeViews(out, "keymem-e2e-", r.Manifest, r.Trials, r.Summary)
}
