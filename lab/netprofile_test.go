package lab

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const ms = time.Millisecond

func profile(t *testing.T, name string) Network {
	t.Helper()
	p, err := ParseProfiles(name)
	if err != nil || len(p) != 1 {
		t.Fatalf("ParseProfiles(%q): %v, %v", name, p, err)
	}
	return p[0].Network
}

// the table of the profiles: lan is the zero network, its host empty, so a
// relay of a run without -net listens where it always did
func TestParseProfilesKnownAnswer(t *testing.T) {
	got, err := ParseProfiles("lan,wan30,wan100")
	if err != nil {
		t.Fatal(err)
	}
	want := []Profile{
		{Name: "lan"},
		{Name: "wan30", Network: Network{Host: "127.0.30.1", Delay: 30 * ms, Jitter: 5 * ms}},
		{Name: "wan100", Network: Network{Host: "127.0.100.1", Delay: 100 * ms, Jitter: 20 * ms, Loss: 0.005}},
	}
	if !slices.Equal(got, want) || !slices.Equal(Profiles, want) {
		t.Fatalf("profiles %+v, want %+v", got, want)
	}
	if got[0].Network != (Network{}) || got[0].Host != "" {
		t.Fatalf("lan %+v, want the zero network", got[0].Network)
	}
	for _, bad := range []string{"", "wan30,wan30", "wan50", "lan,", "WAN30"} {
		if _, err := ParseProfiles(bad); err == nil {
			t.Errorf("ParseProfiles(%q) accepted", bad)
		}
	}
	if p, _ := ParseProfiles("wan100,lan"); p[0].Name != "wan100" || p[1].Name != "lan" {
		t.Errorf("the order of the list is not kept: %+v", p)
	}
}

func TestListenHostAndNetem(t *testing.T) {
	if h := profile(t, "lan").ListenHost(); h != "127.0.0.1" {
		t.Errorf("lan listens on %s", h)
	}
	if h := profile(t, "wan30").ListenHost(); h != "127.0.30.1" {
		t.Errorf("wan30 listens on %s", h)
	}
	if a := profile(t, "lan").Netem(); a != nil {
		t.Errorf("lan netem %q, want none", a)
	}
	for name, want := range map[string]string{
		"wan30":  "limit 100000 delay 30ms 5ms",
		"wan100": "limit 100000 delay 100ms 20ms loss random 0.5%",
	} {
		if got := strings.Join(profile(t, name).Netem(), " "); got != want {
			t.Errorf("%s netem %q, want %q", name, got, want)
		}
	}
}

// h = 3: exit (h-1)d, exit back (h+1)d, entry back 2hd: wan30 2·30, 4·30,
// 6·30 = 60, 120, 180 ms; wan100 200, 400, 600 ms; h = 2 under wan30: 30, 90,
// 120 ms. The floor of an echo 2h(d-j): wan30 6·25 = 150 ms, wan100 6·80 = 480
func TestOffsetsAndEchoFloorKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		name             string
		hops             int
		exit, back, echo time.Duration
		floor            time.Duration
	}{
		{"lan", 3, 0, 0, 0, 0},
		{"wan30", 3, 60 * ms, 120 * ms, 180 * ms, 150 * ms},
		{"wan100", 3, 200 * ms, 400 * ms, 600 * ms, 480 * ms},
		{"wan30", 2, 30 * ms, 90 * ms, 120 * ms, 100 * ms},
	} {
		n := profile(t, c.name)
		exit, back, echo := n.Offsets(c.hops)
		if exit != c.exit || back != c.back || echo != c.echo {
			t.Errorf("%s h=%d: offsets %v %v %v, want %v %v %v", c.name, c.hops, exit, back, echo, c.exit, c.back, c.echo)
		}
		if f := n.EchoFloor(c.hops); f != c.floor {
			t.Errorf("%s h=%d: echo floor %v, want %v", c.name, c.hops, f, c.floor)
		}
	}
}

// wan30, h = 3, d+j = 35 ms: setup 10·35 = 350, drain 6·35 = 210, tail
// 6·35 + 50 = 260. wan100, h = 3, d+j = 120 ms: setup 10·120 + 3000 = 4200,
// drain 6·120 + 3·(240 + 200) = 720 + 1320 = 2040, tail 720 + 50 = 770. wan30
// at h = 2: setup 5·35 = 175. lan and a host without delay: all 0, so
// Execute keeps the 5 s setup wait and the drain of the bare loopback
func TestAllowancesKnownAnswer(t *testing.T) {
	for _, c := range []struct {
		name               string
		n                  Network
		hops               int
		setup, drain, tail time.Duration
	}{
		{"wan30", profile(t, "wan30"), 3, 350 * ms, 210 * ms, 260 * ms},
		{"wan100", profile(t, "wan100"), 3, 4200 * ms, 2040 * ms, 770 * ms},
		{"wan30 h=2", profile(t, "wan30"), 2, 175 * ms, 140 * ms, 190 * ms},
		{"lan", Network{}, 3, 0, 0, 0},
		{"host alone", Network{Host: "127.0.30.1"}, 3, 0, 0, 0},
	} {
		if s, d, tl := c.n.setupExtra(c.hops), c.n.drainExtra(c.hops), c.n.tail(c.hops); s != c.setup || d != c.drain || tl != c.tail {
			t.Errorf("%s: setup %v drain %v tail %v, want %v %v %v", c.name, s, d, tl, c.setup, c.drain, c.tail)
		}
	}
}

// scripts/netem.sh keeps a copy of the table for tc: name, class, handle,
// host, delay and jitter in ms, loss in percent; it must be this one
func TestNetemScriptHoldsTheProfiles(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", "scripts", "netem.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\nPROFILES="([^"]*)"`).FindSubmatch(text)
	if m == nil {
		t.Fatal("no PROFILES table in netem.sh")
	}
	rows := strings.Split(strings.TrimSpace(string(m[1])), "\n")
	if len(rows) != len(Profiles) {
		t.Fatalf("%d rows, %d profiles", len(rows), len(Profiles))
	}
	for i, row := range rows {
		f := strings.Fields(row)
		if len(f) != 7 {
			t.Fatalf("row %q", row)
		}
		d, _ := strconv.Atoi(f[4])
		j, _ := strconv.Atoi(f[5])
		loss, _ := strconv.ParseFloat(f[6], 64)
		p := Profiles[i]
		got := Network{Host: f[3], Delay: time.Duration(d) * time.Millisecond, Jitter: time.Duration(j) * time.Millisecond, Loss: loss / 100}
		want := p.Network
		want.Host = p.ListenHost()
		if f[0] != p.Name || got != want {
			t.Errorf("netem.sh %q, lab %s %+v", row, p.Name, p.Network)
		}
	}
}
