package main

import (
	"bytes"
	"log"
	"testing"
	"time"
)

// an answer that comes after a later message went out gives the time of its own
// message. A repeat, a number that nothing waits for, a message of the contact
// under a number that waits and a body with no room for a number count for
// nothing. The messages leave at 0 and 200 ms, the answer to the first comes at
// 500 ms and to the second at 600 ms: 500 ms and 400 ms
func TestALateAnswerCountsForItsOwnMessage(t *testing.T) {
	for _, quiet := range []bool{false, true} {
		var out bytes.Buffer
		clock := t0
		tk := newTalk(nil, peerFlags{message: "ping"}, log.New(&out, "", 0), quiet)
		tk.now = func() time.Time { return clock }
		at := func(ms int) { clock = t0.Add(time.Duration(ms) * time.Millisecond) }

		first := tk.number()
		at(200)
		second := tk.number()
		if first == second {
			t.Fatalf("both messages are number %d", first)
		}
		at(300)
		tk.take(body(kindReply, second+1, []byte("ping")))
		tk.take(body(kindMessage, first, []byte("ping")))
		tk.take(body(kindReply, first, nil)[:bodyHeader-1])
		tk.take(nil)
		if out.Len() != 0 || tk.trips.Load() != 0 {
			t.Fatalf("an answer to nothing counts: %d, %q", tk.trips.Load(), out.String())
		}
		at(500)
		tk.take(body(kindReply, first, []byte("ping")))
		if quiet && (tk.trips.Load() != 1 || tk.lastTook.Load() != int64(500*time.Millisecond)) {
			t.Fatalf("%d round trips, the last in %v, want one in 500 ms", tk.trips.Load(), time.Duration(tk.lastTook.Load()))
		}
		at(550)
		tk.take(body(kindReply, first, []byte("ping")))
		at(600)
		tk.take(body(kindReply, second, []byte("ping")))
		if quiet {
			if out.Len() != 0 || tk.trips.Load() != 2 || tk.lastTook.Load() != int64(400*time.Millisecond) || tk.lastAt.Load() != clock.UnixNano() {
				t.Fatalf("%d round trips, the last in %v, logged %q", tk.trips.Load(), time.Duration(tk.lastTook.Load()), out.String())
			}
			continue
		}
		if want := "e2e round trip in 500ms\ne2e round trip in 400ms\n"; out.String() != want {
			t.Fatalf("logged %q, want %q", out.String(), want)
		}
	}
}

// past maxWaiting the oldest message is given up, and its answer counts for
// nothing
func TestAMessageLongGoneIsForgotten(t *testing.T) {
	var out bytes.Buffer
	tk := newTalk(nil, peerFlags{}, log.New(&out, "", 0), true)
	for range maxWaiting + 1 {
		tk.number()
	}
	tk.take(body(kindReply, 0, nil))
	if tk.trips.Load() != 0 || len(tk.waiting) != maxWaiting {
		t.Fatalf("%d round trips, %d messages waiting", tk.trips.Load(), len(tk.waiting))
	}
	tk.take(body(kindReply, 1, nil))
	if tk.trips.Load() != 1 {
		t.Fatal("the answer to the oldest message kept does not count")
	}
}
