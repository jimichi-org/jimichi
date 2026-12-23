package main

import (
	"slices"

	"github.com/jimichi-org/jimichi/lab/metrics"
	"github.com/jimichi-org/jimichi/link"
)

// each profile against lan within one invocation, pair by pair of the same
// repeat, where the runs of a pair ran minutes apart and share their seed.
// Descriptive only: five pairs cannot reject anything, and the absence of a
// test is no equality
type comparison struct {
	Traffic string `json:"traffic"`
	Bin     string `json:"bin"`
	Profile string `json:"net_profile"`
	// only over another link than the classical one
	LinkKEM string `json:"link_kem,omitempty"`
	Control string `json:"control"`
	// exact_client_timing: the clients of both runs send at the same moments;
	// shared_draws: their schedules share the draws, but a longer setup shifts
	// the phases they reach. The phases of relay pacers are never seeded
	Pairing      string `json:"pairing"`
	Pairs        int    `json:"pairs"`
	DroppedPairs int    `json:"dropped_pairs"`

	AUCDiffMedian        *float64 `json:"auc_diff_median"`
	AUCDiffMin           *float64 `json:"auc_diff_min"`
	AUCDiffMax           *float64 `json:"auc_diff_max"`
	TopOneDiffMedian     *float64 `json:"top1_diff_median"`
	TopOneDiffMin        *float64 `json:"top1_diff_min"`
	TopOneDiffMax        *float64 `json:"top1_diff_max"`
	MultiplierDiffMedian *float64 `json:"bandwidth_multiplier_diff_median"`
	MultiplierDiffMin    *float64 `json:"bandwidth_multiplier_diff_min"`
	MultiplierDiffMax    *float64 `json:"bandwidth_multiplier_diff_max"`
}

func cleanRow(r result) bool { return !broken(r) && !limited(r) && !r.NetMismatch }

func compare(rows []result) []comparison {
	type line struct{ traffic, bin, kem string }
	type cell struct {
		line
		profile string
	}
	var lines []line
	var profiles []string
	byRepeat := map[cell]map[int]result{}
	for _, r := range rows {
		l := line{r.Traffic, r.Bin, kemOf(r.LinkKEM)}
		if !slices.Contains(lines, l) {
			lines = append(lines, l)
		}
		if !slices.Contains(profiles, r.NetProfile) {
			profiles = append(profiles, r.NetProfile)
		}
		c := cell{l, r.NetProfile}
		if byRepeat[c] == nil {
			byRepeat[c] = map[int]result{}
		}
		byRepeat[c][r.Repeat] = r
	}
	out := []comparison{}
	for _, l := range lines {
		control := byRepeat[cell{l, "lan"}]
		if control == nil {
			continue
		}
		for _, p := range profiles {
			runs := byRepeat[cell{l, p}]
			if p == "lan" || runs == nil {
				continue
			}
			var repeats []int
			for r := range control {
				repeats = append(repeats, r)
			}
			for r := range runs {
				if !slices.Contains(repeats, r) {
					repeats = append(repeats, r)
				}
			}
			slices.Sort(repeats)
			c := comparison{Traffic: l.traffic, Bin: l.bin, Profile: p, Control: "lan", Pairing: "shared_draws"}
			if l.kem != link.KEMNone.String() {
				c.LinkKEM = l.kem
			}
			var auc, top, mult []float64
			for _, r := range repeats {
				a, okA := control[r]
				b, okB := runs[r]
				if okA && a.Rate == "0s" && a.CoverEvery == "0s" {
					c.Pairing = "exact_client_timing"
				}
				if !okA || !okB || !cleanRow(a) || !cleanRow(b) {
					c.DroppedPairs++
					continue
				}
				c.Pairs++
				auc = append(auc, b.AUC-a.AUC)
				top = append(top, b.TopOne-a.TopOne)
				mult = append(mult, b.Multiplier-a.Multiplier)
			}
			c.AUCDiffMedian, c.AUCDiffMin, c.AUCDiffMax = spread(auc)
			c.TopOneDiffMedian, c.TopOneDiffMin, c.TopOneDiffMax = spread(top)
			c.MultiplierDiffMedian, c.MultiplierDiffMin, c.MultiplierDiffMax = spread(mult)
			out = append(out, c)
		}
	}
	return out
}

func spread(v []float64) (median, low, high *float64) {
	if len(v) == 0 {
		return nil, nil, nil
	}
	return opt(metrics.Median(v)), opt(slices.Min(v)), opt(slices.Max(v))
}
