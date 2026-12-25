package metrics_test

import (
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/lab/metrics"
)

// records sealed every 200 ms from 200 ms on. By hand: with the first, second and
// fourth of five open, the last opened one was sealed at 4 x 200 = 800 ms, it is the
// fourth record, and three opened
func TestLastOpenedKnownAnswers(t *testing.T) {
	at := make([]time.Duration, 5)
	for i := range at {
		at[i] = time.Duration(i+1) * 200 * time.Millisecond
	}
	for _, c := range []struct {
		name           string
		at             []time.Duration
		opened         []bool
		last           time.Duration
		records, total int
	}{
		{"a gap before the last", at, []bool{true, true, false, true, false}, 800 * time.Millisecond, 4, 3},
		{"every one", at, []bool{true, true, true, true, true}, time.Second, 5, 5},
		{"none", at, make([]bool, 5), 0, 0, 0},
		{"no records", nil, nil, 0, 0, 0},
		{"lists of two lengths", at, []bool{true}, 0, 0, 0},
	} {
		last, records, total := metrics.LastOpened(c.at, c.opened)
		if last != c.last || records != c.records || total != c.total {
			t.Errorf("%s: %v, %d, %d, want %v, %d, %d", c.name, last, records, total, c.last, c.records, c.total)
		}
	}
}
