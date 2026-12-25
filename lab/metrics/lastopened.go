package metrics

import "time"

// LastOpened reads records in the order they were sealed: when the last one that
// opened was sealed, how many were sealed up to it and how many opened at all.
// All zero when none opened, or when the two lists do not belong together
func LastOpened(at []time.Duration, opened []bool) (last time.Duration, records, total int) {
	if len(at) != len(opened) {
		return 0, 0, 0
	}
	for i, ok := range opened {
		if ok {
			last, records = at[i], i+1
			total++
		}
	}
	return last, records, total
}
