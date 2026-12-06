package lab

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/client"
)

// the values a series of the flow distinguisher and of the clock plan rests
// on: run 0 of base seed 1 has the seed Derive(1, 0), its silent flows at 10
// and 2 are [1 4] and its null partition [4 9]; the level order of repeat r
// comes from Derive(base, StreamLevelOrder, r), [2 0 1] of three levels and
// [1 0] of two at r 0, [0 1 2] and [0 1] at r 1
func TestPickFlowsPinned(t *testing.T) {
	run := Derive(1, 0)
	if run != 2482289063980384216 {
		t.Fatalf("Derive(1, 0) = %d", run)
	}
	for _, c := range []struct {
		name   string
		stream uint64
		want   []int
	}{{"silent", StreamSilent, []int{1, 4}}, {"null", StreamSilentNull, []int{4, 9}}} {
		if got := PickFlows(run, c.stream, 10, 2); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	for _, c := range []struct {
		repeat     uint64
		three, two []int
	}{{0, []int{2, 0, 1}, []int{1, 0}}, {1, []int{0, 1, 2}, []int{0, 1}}} {
		seed := Derive(1, StreamLevelOrder, c.repeat)
		if got := rand.New(rand.NewSource(seed)).Perm(3); !slices.Equal(got, c.three) {
			t.Errorf("repeat %d: Perm(3) %v, want %v", c.repeat, got, c.three)
		}
		if got := rand.New(rand.NewSource(seed)).Perm(2); !slices.Equal(got, c.two) {
			t.Errorf("repeat %d: Perm(2) %v, want %v", c.repeat, got, c.two)
		}
	}
	for seed := int64(0); seed < 200; seed++ {
		got := PickFlows(seed, StreamSilent, 10, 3)
		if len(got) != 3 || !slices.IsSorted(got) || got[0] < 0 || got[2] > 9 || got[0] == got[1] || got[1] == got[2] {
			t.Fatalf("seed %d: %v", seed, got)
		}
	}
}

func TestConfigRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		cfg  Config
		want string
	}{
		"negative":     {Config{Silent: -1}, "silent flows of"},
		"all silent":   {Config{Flows: 5, Silent: 5}, "5 silent flows of 5"},
		"window":       {Config{Flows: 5, Silent: 1, Window: 2}, "silent flows do not combine"},
		"marks":        {Config{Flows: 5, Silent: 1, Mark: &MarkConfig{}}, "silent flows do not combine"},
		"conversation": {Config{Flows: 5, Silent: 1, Conversation: &ConversationConfig{}}, "silent flows do not combine"},
		"exit":         {Config{Flows: 5, Silent: 1, Exit: &client.Node{}}, "silent flows do not combine"},
	} {
		if err := Validate(c.cfg); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if err := Validate(Config{Flows: 5, Silent: 4, CoverEvery: 50 * time.Millisecond}); err != nil {
		t.Errorf("4 silent of 5: %v", err)
	}
}

// a silent flow keeps its circuit and its cover all the window and hands over
// no message: its labels hold no payload cell, while its forward frames are
// there; the payload labels of the others are every message sent less those
// the schedule dropped
func TestSilentFlowsSendNoMessage(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a live chain")
	}
	run, err := Execute(Config{Flows: 3, Silent: 1, CoverEvery: 50 * time.Millisecond, SendEvery: 50 * time.Millisecond,
		LabelCells: true, Duration: time.Second, Seed: 23})
	if err != nil {
		t.Fatal(err)
	}
	want := PickFlows(23, StreamSilent, 3, 1)[0]
	if len(run.Silent) != 3 || countSilent(run.Silent) != 1 || !run.Silent[want] {
		t.Fatalf("silent %v, want flow %d alone", run.Silent, want)
	}
	if run.Sent == 0 || run.RelayBroken != 0 || run.BrokenFlows != 0 {
		t.Fatalf("%d sent, %d circuits closed by relays, %d broken flows", run.Sent, run.RelayBroken, run.BrokenFlows)
	}
	talking := 0
	for f, l := range run.Labels {
		cells, ok := l.Cells()
		if !ok {
			t.Fatalf("flow %d: labels inconsistent", f)
		}
		payload := 0
		for _, c := range cells {
			if c {
				payload++
			}
		}
		if run.Silent[f] {
			if payload != 0 || run.Entry[f].Len() < 2 {
				t.Errorf("silent flow %d: %d payload labels in %d frames, want none in more than the setup", f, payload, run.Entry[f].Len())
			}
			continue
		}
		talking += payload
	}
	if talking != run.Sent-int(run.Dropped) {
		t.Errorf("%d payload labels of the talking flows, want %d sent less %d dropped", talking, run.Sent, run.Dropped)
	}
}

func countSilent(v []bool) int {
	n := 0
	for _, b := range v {
		if b {
			n++
		}
	}
	return n
}
