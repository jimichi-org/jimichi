package link

import (
	"errors"
	"sync"
)

const (
	replaysKept = 1 << 17
	replayTag   = 16
)

var errReplayed = errors.New("link: first message already seen")

// Replays remembers the envelopes a listener opened. The answer to a copy would
// take the time of its role, so whoever recorded a first message could send it
// again and again and time what the envelope hides. All listeners under one link
// key share one
type Replays struct {
	mu   sync.Mutex
	kept int
	// the older half goes when the newer one is full. A link key has no epochs,
	// so a set that refused when full would end up refusing everyone
	now, before map[[replayTag]byte]struct{}
}

func NewReplays() *Replays { return newReplays(replaysKept) }

func newReplays(kept int) *Replays {
	return &Replays{kept: kept, now: map[[replayTag]byte]struct{}{}}
}

// first takes the key of an envelope that opened: before that the key is
// anyone's, and noise would push the real ones out
func (r *Replays) first(key []byte) bool {
	if r == nil {
		return true
	}
	tag := [replayTag]byte(key)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.now[tag]; ok {
		return false
	}
	if _, ok := r.before[tag]; ok {
		return false
	}
	if len(r.now) >= r.kept {
		r.now, r.before = map[[replayTag]byte]struct{}{}, r.now
	}
	r.now[tag] = struct{}{}
	return true
}
