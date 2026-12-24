package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/mailbox"
	"github.com/jimichi-org/jimichi/relay"
)

var stateFields = []string{"cert", "counters", "onion_epoch", "onion_rotate_failed", "peers", "peers_refused", "roster"}

func TestCountersFlag(t *testing.T) {
	if _, cfg := parsed(t); cfg.counters != countersOff {
		t.Fatalf("-counters defaults to %v", cfg.counters)
	}
	for _, m := range []counterMode{countersOff, countersCoarse, countersExact} {
		if _, cfg := parsed(t, "-counters", m.String()); cfg.counters != m {
			t.Errorf("-counters %v gives %v", m, cfg.counters)
		}
	}
	for _, bad := range []string{"", "on", "true", "Exact", "exact ", "none"} {
		fs := flag.NewFlagSet("relay", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		var cfg config
		registerFlags(fs, &cfg)
		if err := fs.Parse([]string{"-counters", bad}); err == nil || !strings.Contains(err.Error(), "want off, coarse or exact") {
			t.Errorf("-counters %q: %v", bad, err)
		}
	}
}

// 128 = 2^7 and every next bin starts 4 times higher, so the starts are 2^7,
// 2^9, ..., 2^63 and the last bin ends at 2^64-1
func TestEveryBinEdge(t *testing.T) {
	for _, tc := range []struct {
		v    uint64
		want string
	}{
		{0, "0-127"}, {1, "0-127"}, {127, "0-127"},
		{128, "128-511"}, {511, "128-511"},
		{512, "512-2047"}, {2047, "512-2047"},
		{2048, "2048-8191"}, {8191, "2048-8191"},
		{8192, "8192-32767"},
		{1<<63 - 1, "2305843009213693952-9223372036854775807"},
		{1 << 63, "9223372036854775808-18446744073709551615"},
		{math.MaxUint64, "9223372036854775808-18446744073709551615"},
	} {
		if got := bin(tc.v); got != tc.want {
			t.Errorf("bin(%d) = %s, want %s", tc.v, got, tc.want)
		}
	}
	for shift := 7; shift <= 63; shift += 2 {
		low := uint64(1) << shift
		if bin(low-1) == bin(low) {
			t.Errorf("%d and %d share the bin %s", low-1, low, bin(low))
		}
		if last := low + (3*low - 1); bin(last) != bin(low) {
			t.Errorf("%d in %s, %d in %s, want one bin", low, bin(low), last, bin(last))
		}
	}
}

// distinct powers of two: a counter left out or taken twice changes the sum
func TestTrafficSums(t *testing.T) {
	got := trafficOf(relay.Counters{
		Forwarded: 1, Padding: 2,
		RefusedLinks: 1, RefusedBusy: 2, RefusedSource: 4, RefusedRate: 8, RefusedSetups: 16, RefusedNoCircuit: 32, RefusedExtend: 64,
		Broken: 3,
		// none of these is told
		Accepted: 1 << 20, Delivered: 1 << 21, Dropped: 1 << 22, Delayed: 1 << 23, DelayHeld: 1 << 24, SlowedFrames: 1 << 25,
		AcceptRetries: 1 << 26, FailedExtend: 1 << 27, FailedLocal: 1 << 28, TimedOut: 1 << 29, Expired: 1 << 30,
	}, 128)
	if want := (traffic{frames: 3, refused: 255, broken: 3}); got != want {
		t.Fatalf("%+v, want %+v", got, want)
	}
}

// one sample below the least number of circuits is enough to leave the sums of
// its period out, and a sample that ends a period counts for the next one too
func TestCoarseSuppression(t *testing.T) {
	c := coarseCounters{since: t0}
	at := func(d time.Duration, open int, total traffic) string {
		if r := c.sample(t0.Add(d), open, total); r != nil {
			return r.line()
		}
		return ""
	}
	const few, day = "counters period=24h0m0s circuits=0-127", coarsePeriod
	for _, s := range []struct {
		at    time.Duration
		open  int
		total traffic
		want  string
	}{
		// many at every sample, but the node started with none
		{time.Minute, 600, traffic{5000, 600, 200}, ""},
		{day - 1, 600, traffic{6000, 600, 200}, ""},
		{day, 600, traffic{7000, 600, 200}, few},
		// never below 128; 2047 frames, 512 refusals and 127 closed circuits since
		{day + time.Minute, 128, traffic{7100, 700, 210}, ""},
		{2*day - 1, 3000, traffic{9000, 1000, 300}, ""},
		{2 * day, 3000, traffic{9047, 1112, 327}, "counters period=24h0m0s circuits=128-511 frames=512-2047 refused=512-2047 broken=0-127"},
		// the few of the period before do not count for this one; 2048 frames, no
		// refusals and 128 closed circuits since
		{3 * day, 512, traffic{11095, 1112, 455}, "counters period=24h0m0s circuits=512-2047 frames=2048-8191 refused=0-127 broken=128-511"},
		// 127 once among many
		{3*day + time.Minute, 127, traffic{12000, 2000, 1000}, ""},
		{4 * day, 3000, traffic{1 << 40, 1 << 30, 1 << 20}, few},
		// few at the sample that ends a period: this one and the next are few
		{5 * day, 127, traffic{1 << 41, 1 << 31, 1 << 21}, few},
		{5*day + time.Minute, 3000, traffic{1 << 41, 1 << 31, 1 << 21}, ""},
		// a host asleep through an end gets one longer period, never a shorter one
		{7*day + time.Hour, 3000, traffic{1 << 42, 1 << 32, 1 << 22}, few},
		{8*day + time.Hour - 1, 3000, traffic{1 << 42, 1 << 32, 1 << 22}, ""},
		{8*day + time.Hour, 3000, traffic{1 << 42, 1 << 32, 1 << 22}, "counters period=24h0m0s circuits=2048-8191 frames=0-127 refused=0-127 broken=0-127"},
	} {
		if got := at(s.at, s.open, s.total); got != s.want {
			t.Errorf("at %v: %q, want %q", s.at, got, s.want)
		}
	}
}

func statsOf(t *testing.T, url string) map[string]any {
	t.Helper()
	code, body := call(t, http.MethodGet, url+"/stats", nil)
	var out map[string]any
	if err := json.Unmarshal(body, &out); code != http.StatusOK || err != nil {
		t.Fatalf("GET /stats = %d %s: %v", code, body, err)
	}
	return out
}

func TestStatsOfEveryMode(t *testing.T) {
	total := relay.Counters{Accepted: 9, Forwarded: 1000, Padding: 2000, Delivered: 7}
	serve := func(m counterMode) (*node, string) {
		n := &node{ttl: time.Hour, now: time.Now, logger: log.New(io.Discard, "", 0), counters: m, coarse: coarseCounters{since: t0}}
		n.mirrorRequests.Store(3)
		srv := httptest.NewServer(n.adminMux(func() relay.Counters { return total }, func() mailbox.Counters { return mailbox.Counters{Queues: 2} }))
		t.Cleanup(srv.Close)
		return n, srv.URL
	}
	keys := func(url string, mode counterMode, want ...string) map[string]any {
		t.Helper()
		got := statsOf(t, url)
		want = slices.Sorted(slices.Values(append(want, stateFields...)))
		if have := slices.Sorted(maps.Keys(got)); !slices.Equal(have, want) || got["counters"] != mode.String() {
			t.Fatalf("/stats under -counters %v: %v, want the fields %v", mode, got, want)
		}
		return got
	}

	_, off := serve(countersOff)
	keys(off, countersOff)

	n, coarse := serve(countersCoarse)
	keys(coarse, countersCoarse)
	n.coarse.sample(t0.Add(time.Minute), 200, trafficOf(total, 0))
	keys(coarse, countersCoarse)
	n.coarse.sample(t0.Add(coarsePeriod), 200, trafficOf(relay.Counters{}, 0))
	if first := keys(coarse, countersCoarse, "period", "circuits"); first["circuits"] != "0-127" {
		t.Fatalf("/stats of the first period: %v", first)
	}
	n.coarse.sample(t0.Add(2*coarsePeriod), 200, trafficOf(total, 0))
	got := keys(coarse, countersCoarse, "period", "circuits", "frames", "refused", "broken")
	if got["circuits"] != "128-511" || got["frames"] != "2048-8191" || got["refused"] != "0-127" || got["broken"] != "0-127" || got["period"] != "24h0m0s" {
		t.Fatalf("/stats of the period: %v", got)
	}
	total.Forwarded = 1 << 40
	n.coarse.sample(t0.Add(2*coarsePeriod+time.Minute), 400, trafficOf(total, 0))
	if again := statsOf(t, coarse); !maps.Equal(again, got) {
		t.Fatalf("/stats changed within a period: %v, was %v", again, got)
	}
	n.coarse.sample(t0.Add(3*coarsePeriod), 1, trafficOf(total, 0))
	if few := keys(coarse, countersCoarse, "period", "circuits"); few["circuits"] != "0-127" {
		t.Fatalf("/stats of a period with one circuit: %v", few)
	}

	_, exact := serve(countersExact)
	if got := statsOf(t, exact); got["counters"] != "exact" || got["forwarded"] != float64(1<<40) || got["mirror_requests"] != 3.0 || got["mailbox_queues"] != 2.0 {
		t.Fatalf("/stats under -counters exact: %v", got)
	}
}

// the node as the binary starts it: the start line names the mode, and only
// the exact one prints counters as often as -log-every says
func TestNodeNamesItsCounters(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []counterMode{countersOff, countersCoarse, countersExact} {
		t.Run(mode.String(), func(t *testing.T) {
			admin := freeAddr(t)
			cfg := config{listen: "127.0.0.1:0", info: "127.0.0.1:0", stats: admin, exit: exitMailbox, mailbox: mailbox.DefaultLimits(),
				descriptorTTL: time.Hour, counters: mode, logEvery: 5 * time.Millisecond}
			var out logBuffer
			stop, done := make(chan os.Signal, 1), make(chan error, 1)
			go func() { done <- serveNode(p, cfg, log.New(&out, "", 0), stop) }()
			waitUntilStarted(t, &out)
			if mode == countersExact {
				for end := time.Now().Add(5 * time.Second); !strings.Contains(out.String(), "counters accepted="); time.Sleep(5 * time.Millisecond) {
					if time.Now().After(end) {
						t.Fatalf("no counters line: %q", out.String())
					}
				}
			} else {
				time.Sleep(100 * time.Millisecond)
			}
			got := statsOf(t, "http://"+admin)
			stop <- os.Interrupt
			if err := <-done; err != nil {
				t.Fatalf("serveNode = %v", err)
			}
			text := out.String()
			if !strings.Contains(text, ", counters="+mode.String()+", exit=") {
				t.Errorf("the start line does not name the mode: %q", text)
			}
			exact := mode == countersExact
			if strings.Contains(text, "\ncounters ") != exact || strings.Contains(text, "WARNING: -counters exact, ") != exact {
				t.Errorf("stdout under -counters %v: %q", mode, text)
			}
			if _, told := got["accepted"]; told != exact || !exact && len(got) != len(stateFields) {
				t.Errorf("/stats under -counters %v: %v", mode, got)
			}
		})
	}
}

// a day of the loop under -counters coarse: silent until the period ends, then
// one line, and /stats takes the report of that line
func TestCoarseLoopReportsOncePerPeriod(t *testing.T) {
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	priv, pub, err := p.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Release()
	r, err := relay.New(relay.Config{Provider: p, StaticPriv: priv, StaticPub: pub, AllowAnonymous: true})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	synctest.Test(t, func(t *testing.T) {
		var out logBuffer
		n := &node{counters: countersCoarse, coarse: coarseCounters{since: time.Now()}}
		stop := make(chan struct{})
		go n.keepCoarse(r, stop, log.New(&out, "", 0))
		time.Sleep(coarsePeriod - time.Second)
		synctest.Wait()
		if out.String() != "" || n.coarse.last.Load() != nil {
			t.Fatalf("told within the first period: %q", out.String())
		}
		const line = "counters period=24h0m0s circuits=0-127\n"
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if last := n.coarse.last.Load(); out.String() != line || last == nil || last.line()+"\n" != line {
			t.Fatalf("at the end of the period: %q, want %q", out.String(), line)
		}
		time.Sleep(coarsePeriod)
		close(stop)
		synctest.Wait()
		if out.String() != line+line {
			t.Fatalf("after two periods: %q", out.String())
		}
	})
}

func waitUntilStarted(t *testing.T, out *logBuffer) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !listening.MatchString(out.String()); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the node did not start: %q", out.String())
		}
	}
}
