package main

import (
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jimichi-org/jimichi/relay"
)

// readiness follows the cell listener: a node that stopped accepting must not
// keep its place behind the service
func TestHealthReflectsServing(t *testing.T) {
	var serving atomic.Bool
	n := &node{ttl: time.Hour, now: time.Now, logger: log.New(&logBuffer{}, "", 0), serving: serving.Load}
	info := httptest.NewServer(n.infoMux())
	defer info.Close()

	if code, _ := call(t, http.MethodGet, info.URL+"/healthz", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("/healthz = %d before the node serves, want 503", code)
	}
	serving.Store(true)
	if code, _ := call(t, http.MethodGet, info.URL+"/healthz", nil); code != http.StatusOK {
		t.Fatalf("/healthz = %d while the node serves, want 200", code)
	}
	serving.Store(false)
	if code, _ := call(t, http.MethodGet, info.URL+"/healthz", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("/healthz = %d after the node stopped serving, want 503", code)
	}
}

// a node whose Serve returned, with or without an error, ends with one, so the
// process exits non-zero; a signal ends it cleanly
func TestStoppedServeEndsTheNode(t *testing.T) {
	logger := log.New(&logBuffer{}, "", 0)
	for _, stopped := range []error{errors.New("accept: listener gone"), nil} {
		served := make(chan error, 1)
		served <- stopped
		err := untilStopped(make(chan os.Signal), served, logger)
		if err == nil || !strings.Contains(err.Error(), "serve stopped") {
			t.Fatalf("untilStopped after Serve returned %v = %v, want an error", stopped, err)
		}
	}
	stop := make(chan os.Signal, 1)
	stop <- os.Interrupt
	if err := untilStopped(stop, make(chan error), logger); err != nil {
		t.Fatalf("untilStopped on a signal = %v, want nil", err)
	}
}

// distinct values, so that two counters under each other's names show
func TestCountersLineNamesEveryCounter(t *testing.T) {
	n := &node{ttl: time.Hour, now: time.Now, logger: log.New(&logBuffer{}, "", 0)}
	n.descriptorRequests.Store(22)
	n.mirrorRequests.Store(23)
	n.peerMirrorRequests.Store(24)
	n.infoRefused.Store(25)
	got := countersLine(relay.Counters{Accepted: 1, Forwarded: 2, Delivered: 3, Dropped: 4, Padding: 5, Delayed: 6, DelayHeld: 7, Broken: 8,
		AcceptRetries: 9, RefusedLinks: 10, RefusedBusy: 11, RefusedSource: 12, RefusedRate: 13, RefusedSetups: 14, RefusedNoCircuit: 15,
		SlowedFrames: 16, RefusedExtend: 17, FailedExtend: 18, FailedLocal: 19, TimedOut: 20, Expired: 21}, n)
	want := "counters accepted=1 forwarded=2 delivered=3 dropped=4 padding=5 delayed=6 delay_held=7 broken=8" +
		" accept_retries=9 refused_links=10 refused_busy=11 refused_source=12 refused_rate=13 refused_setups=14 refused_no_circuit=15" +
		" slowed_frames=16 refused_extend=17 failed_extend=18 failed_local=19 timed_out=20 expired=21" +
		" cert=none roster=0 peers=0 descriptor_requests=22 mirror_requests=23 peer_mirror_requests=24 refused_info=25 peers_refused=0" +
		" onion_epoch=0 onion_rotate_failed=0"
	if got != want {
		t.Fatalf("line\n%s\nwant\n%s", got, want)
	}
}

func TestStatsCarryEveryCounter(t *testing.T) {
	n := &node{ttl: time.Hour, now: time.Now, logger: log.New(&logBuffer{}, "", 0), counters: countersExact}
	admin := httptest.NewServer(n.adminMux(func() relay.Counters {
		return relay.Counters{Accepted: 1, Forwarded: 2, Delivered: 3, Dropped: 4, Padding: 5, Broken: 6,
			AcceptRetries: 7, RefusedLinks: 8, RefusedBusy: 9, RefusedSource: 10, RefusedRate: 11,
			RefusedSetups: 12, TimedOut: 13, Expired: 14, RefusedExtend: 15, FailedExtend: 16, Delayed: 17, DelayHeld: 18, FailedLocal: 19, RefusedNoCircuit: 20, SlowedFrames: 21}
	}, nil))
	defer admin.Close()
	_, body := call(t, http.MethodGet, admin.URL+"/stats", nil)
	for _, want := range []string{
		`"accepted":1`, `"forwarded":2`, `"delivered":3`, `"dropped":4`, `"padding":5`, `"broken":6`,
		`"accept_retries":7`, `"refused_links":8`, `"refused_busy":9`, `"refused_source":10`, `"refused_rate":11`,
		`"refused_setups":12`, `"timed_out":13`, `"expired":14`, `"refused_extend":15`, `"failed_extend":16`, `"failed_local":19`, `"refused_info":0`, `"refused_no_circuit":20`, `"slowed_frames":21`, `"delayed":17`, `"delay_held":18`, `"cert":"none"`,
		`"roster":0`, `"peers":0`, `"descriptor_requests":0`, `"mirror_requests":0`, `"onion_epoch":0`, `"onion_rotate_failed":0`,
	} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("/stats %s lacks %s", body, want)
		}
	}
}
