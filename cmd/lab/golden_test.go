package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// the encoder of write, into memory
func reportBytes(t *testing.T, v any) []byte {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// the json tags of a type and of every struct it holds, depth first, an
// embedded struct in place and a struct already on the path left out
func tagKeys(t reflect.Type, prefix string, seen map[reflect.Type]bool) []string {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Map {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || seen[t] {
		return nil
	}
	seen[t] = true
	defer delete(seen, t)
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		tag, ok := f.Tag.Lookup("json")
		if f.Anonymous && !ok {
			out = append(out, tagKeys(f.Type, prefix, seen)...)
			continue
		}
		if !ok || tag == "-" {
			continue
		}
		out = append(out, prefix+tag)
		name, _, _ := strings.Cut(tag, ",")
		out = append(out, tagKeys(f.Type, prefix+name+".", seen)...)
	}
	return out
}

var linkKEMLine = regexp.MustCompile(`(?m)^ *"link_kem": "none",\n`)

// the attacks on frame times, in a row and in a line of the summary
var timingLines = regexp.MustCompile(`(?m)^ *"(auc_lag|top1_lag|auc_tick|auc_tick_lag|auc_lag_median|auc_tick_median|auc_tick_lag_median|(auc_)?(lag|tick|tick_lag)_(undefined_pairs|runs))": [^\n]*,\n`)

// the summary of the modes plan as a function of its rows, in the bytes of the
// report, for the rows of TestCoverSummaryKnownAnswer. Go may fuse a multiply
// and an add on other architectures, so the bytes are held on amd64 only
func TestModesPlanSummaryBytes(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the bytes are those of amd64")
	}
	sum := summariseCover(coverKnownRows(), 0.2, 1)
	var printed bytes.Buffer
	printCoverSummary(&printed, sum)
	full := reportBytes(t, sum)
	for _, c := range []struct {
		name string
		b    []byte
		hash string
		size int
	}{
		{"json", full, "8c734cfabdcb44e85e4918cfeccdbc067bb41363cb89c857e2bcbaecfeca7968", 10132},
		// the bytes of the report before the field
		{"json without link_kem", linkKEMLine.ReplaceAll(full, nil), "322ff3ab13443e3a9ef537e8259f98f93748629b0c60acff00f47b7bfb67d0ad", 10002},
		{"print", printed.Bytes(), "1ffa985b6bccf8b72e63828b938ca5734a5c5ade5dc3ca26b26ae55a47f5858b", 1725},
	} {
		if got := sha(c.b); got != c.hash || len(c.b) != c.size {
			t.Errorf("%s: %s of %d bytes, want %s of %d", c.name, got, len(c.b), c.hash, c.size)
		}
	}
}

// the tags of the cover reports, and plan, omitted under modes: a tag
// added to a row would change the bytes of every report without a word
var coverKeys = map[string]string{
	"coverRow": `role traffic repeat base_seed seed suite link_kem mode rate cover_every relay_period jitter send_mean_gap
payload_bytes duration flows hops rev goos num_cpu gomaxprocs loadavg_before,omitempty
loadavg_after,omitempty clock_step messages dropped cells bandwidth_multiplier payload_labels
label_mismatch payload_cells cover_cells undefined_cells lda_auc lda_auc_ci_low lda_auc_ci_high
lda_auc_ci_method ci_degenerate feature_auc feature_auc.g_prev feature_auc.g_next feature_auc.dev
feature_auc.r_next feature_auc.r_idx unused_features degenerate ks_distance ks_null ks_permuted tv
tv_null tv_permuted relay_dropped_cells relay_broken_circuits broken_flows flow_closed
flow_closed_after relay_timed_out relay_expired relay_refused order_index kernel net_profile
net_delay net_jitter net_loss net_host net_lo_mtu net_netns net_offsets net_offsets.exit
net_offsets.exit_back net_offsets.entry_back net_explicit net_probe_before net_probe_before.planned
net_probe_before.samples net_probe_before.rtt_p50 net_probe_before.rtt_iqr net_probe_before.rtt_min
net_probe_before.rtt_max net_probe_before.want net_probe_before.tolerance net_probe_before.ok
net_probe_before.reason net_probe_after net_probe_after.planned net_probe_after.samples
net_probe_after.rtt_p50 net_probe_after.rtt_iqr net_probe_after.rtt_min net_probe_after.rtt_max
net_probe_after.want net_probe_after.tolerance net_probe_after.ok net_probe_after.reason
net_mismatch net_mismatch_reason net_setup_failed tcp_out_segs tcp_retrans_segs started_at ended_at
load_guest_status load_guest_pre_cores load_guest_post_cores load_guest_cores load_guest_run_cores
load_guest_busy_cores load_guest_bound_cores load_host_status load_host_peak_cores
load_host_mean_cores load_host_b_cores load_host_max_interval_s load_host_intervals load_flagged
load_flagged_by load_checked`,
	"coverSummary": `set plan,omitempty suite link_kem hops flows clock_step corridor_s claims levels levels.traffic levels.link_kem levels.mode levels.rate
levels.cover_every levels.equivalence_claim levels.training_runs levels.training_runs_used
levels.no_direction levels.unused_features levels.runs levels.broken_runs levels.limited_runs
levels.label_mismatch_runs levels.net_mismatch_runs levels.net_setup_failed_runs levels.clean_runs
levels.degenerate_runs levels.ci_degenerate_runs levels.lda_auc_runs levels.ks_runs levels.lda_auc
levels.lda_auc.median levels.lda_auc.low levels.lda_auc.high levels.lda_auc_min levels.lda_auc_max levels.auc_corridor_low
levels.auc_corridor_high levels.auc_corridor levels.feature_auc_median
levels.feature_auc_median.g_prev levels.feature_auc_median.g_next levels.feature_auc_median.dev
levels.feature_auc_median.r_next levels.feature_auc_median.r_idx levels.feature_auc_runs
levels.feature_auc_runs.g_prev levels.feature_auc_runs.g_next levels.feature_auc_runs.dev
levels.feature_auc_runs.r_next levels.feature_auc_runs.r_idx levels.ks_distance
levels.ks_distance.median levels.ks_distance.low levels.ks_distance.high levels.ks_null
levels.ks_null.median levels.ks_null.low levels.ks_null.high levels.tv levels.tv.median
levels.tv.low levels.tv.high levels.tv_null levels.tv_null.median levels.tv_null.low
levels.tv_null.high levels.payload_cells levels.cover_cells levels.cell_tpr_at_fpr_0.01
levels.cell_negatives levels.cell_base_rate levels.cell_precision levels.bandwidth_multiplier_median
levels.bandwidth_multiplier_runs levels.load_flagged_runs levels.load_unchecked_runs
levels.load_native_runs levels.training_runs_flagged levels.unflagged,omitempty levels.load_note tests tests.family
tests.name tests.pairs tests.dropped_pairs tests.statistic tests.p tests.effect tests.magnitude
tests.method tests.holm_p net_profile net_delay net_jitter net_loss net_host net_lo_mtu net_netns
net_offsets net_offsets.exit net_offsets.exit_back net_offsets.entry_back load load.limits
load.limits.guest load.limits.host load.limits.gap_s load.limits.guest_window
load.limits.host_subtract load.host_file load.host_cpus load.host_period_s load.host_clock_low_s
load.host_clock_high_s load.clock_after load.virtualized load.guest_cpus load.host_bad_lines
load.guest_tail_cores load.first_run_guest_cores load.outcome load.outcome.measure
load.outcome.metric load.outcome.rows load.outcome.rho`,
}

func TestCoverJSONKeys(t *testing.T) {
	for _, c := range []struct {
		name string
		v    any
	}{{"coverRow", coverRow{}}, {"coverSummary", coverSummary{}}} {
		got := tagKeys(reflect.TypeOf(c.v), "", map[reflect.Type]bool{})
		if want := strings.Fields(coverKeys[c.name]); !slices.Equal(got, want) {
			t.Errorf("%s: %d tags\n%s\nwant %d\n%s", c.name, len(got), strings.Join(got, " "), len(want), strings.Join(want, " "))
		}
	}
}

// the plan of the perf set without flags: 2 suites x 2 levels x (3 latency
// hops + 5 chain steps + 3 core counts x 5 circuit steps) = 4 x 23 = 92 cells,
// m = 2 x (1 + 1 + 3) = 10, and the order of every repeat. The orders are
// hashed as fmt.Fprint writes each []int, repeats 0..29 in turn, for the
// default seed 1 and for seed 2
func TestPerfDefaultPlanUnchanged(t *testing.T) {
	var help bytes.Buffer
	if status := command([]string{"-h"}, &bytes.Buffer{}, &help); status != 0 ||
		!strings.Contains(help.String(), `-perf-parts string`) || !strings.Contains(help.String(), `(default "latency,chain,node")`) {
		t.Errorf("-h: status %d, the default of -perf-parts is not latency,chain,node:\n%s", status, help.String())
	}
	p := perfPlan{parts: []string{"latency", "chain", "node"}, levels: []string{"all", "nolock"},
		cores: []int{1, 2, 4}, circuits: []int{1, 2, 4, 8, 16}, ladder: []int{4, 8, 16, 32, 64}}
	if n := len(p.cells()); n != 92 {
		t.Errorf("%d cells, want 92", n)
	}
	if m := perfClaims(p.parts, p.cores); m != 10 {
		t.Errorf("m %d, want 10", m)
	}
	for _, c := range []struct {
		seed int64
		want string
	}{
		{1, "2cf3e9015d3a90ab3a32bf921545826c39dc94a5b531c62629e0df41457218e7"},
		{2, "331e3e5c2a716e203663032da391ff33d8d5c52c94e147272af19deff9d3f5a3"},
	} {
		h := sha256.New()
		for r := 0; r < 30; r++ {
			fmt.Fprint(h, perfOrder(c.seed, r, 92))
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != c.want {
			t.Errorf("seed %d: orders %s, want %s", c.seed, got, c.want)
		}
	}
}
