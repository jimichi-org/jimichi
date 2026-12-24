package conversation

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/mailbox"
)

var updateTrace = flag.Bool("update-trace", false, "write testdata/puts.txt from the current code")

const traceFile = "testdata/puts.txt"

// what a peer put on every step, as runs of steps: kk1#i and kk2#i are the
// distinct handshake records by the order of the first put, d<n> is the data
// record of number n, none a request without a put, off a step without a request
type putTrace struct {
	runs  []traceRun
	names map[string]string
	kinds map[byte]int
	circ  *fakeCircuit
	sent  int
}

type traceRun struct {
	from, to int
	what     string
	// the first and the last number of data records that rise by one
	first, last int64
}

func (n *testNet) tracePuts(pr *testPeer) *putTrace {
	tr := &putTrace{names: map[string]string{}, kinds: map[byte]int{}}
	n.after = append(n.after, func() {
		f := pr.circ()
		if f != tr.circ {
			tr.circ, tr.sent = f, 0
		}
		if f == nil || len(f.sent) == tr.sent {
			tr.add(traceRun{from: n.tick, what: "off"})
			return
		}
		tr.sent = len(f.sent)
		req := f.sent[tr.sent-1]
		switch {
		case !req.Puts():
			tr.add(traceRun{from: n.tick, what: "none"})
		case dataRecord(req):
			k := int64(number(req.Record[:]))
			tr.add(traceRun{from: n.tick, what: "d", first: k, last: k})
		default:
			tr.add(traceRun{from: n.tick, what: tr.handshake(req.Record[:])})
		}
	})
	return tr
}

func (tr *putTrace) handshake(rec []byte) string {
	name, ok := tr.names[string(rec)]
	if !ok {
		name = fmt.Sprintf("kk%d#%d", rec[0], tr.kinds[rec[0]])
		tr.kinds[rec[0]]++
		tr.names[string(rec)] = name
	}
	return name
}

func (tr *putTrace) add(r traceRun) {
	r.to = r.from
	if len(tr.runs) > 0 {
		last := &tr.runs[len(tr.runs)-1]
		steps := int64(last.to - last.from)
		copies, rising := last.first == last.last && r.first == last.last, last.last-last.first == steps && r.first == last.last+1
		if last.what == r.what && (copies || rising) {
			last.to, last.last = r.to, r.last
			return
		}
	}
	tr.runs = append(tr.runs, r)
}

func (tr *putTrace) String() string {
	var b strings.Builder
	for i, r := range tr.runs {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%d", r.from)
		if r.to > r.from {
			fmt.Fprintf(&b, "-%d", r.to)
		}
		fmt.Fprintf(&b, ":%s", r.what)
		if r.what == "d" {
			fmt.Fprintf(&b, "%d", r.first)
			if r.last > r.first {
				fmt.Fprintf(&b, "-%d", r.last)
			}
		}
	}
	return b.String()
}

type traceCase struct {
	name     string
	up, down int
	limits   func(*mailbox.Limits)
	change   func(*Config)
	run      func(t *testing.T, n *testNet, ini, resp *testPeer)
}

func (c traceCase) puts(t *testing.T, p jcrypto.CryptoProvider) string {
	n := newNet(t, p, c.limits)
	pi, pr := parties(t, p)
	ini, resp := n.join("initiator", pi, c.up, c.down, c.change), n.join("responder", pr, c.up, c.down, c.change)
	a, b := n.tracePuts(ini), n.tracePuts(resp)
	c.run(t, n, ini, resp)
	return fmt.Sprintf("%s\n  initiator %v\n  responder %v\n", c.name, a, b)
}

func runFor(steps int) func(*testing.T, *testNet, *testPeer, *testPeer) {
	return func(t *testing.T, n *testNet, ini, resp *testPeer) {
		pair(t, ini, resp)
		n.run(steps)
	}
}

// the circuit of pr ends at the start of step at
func (n *testNet) endAt(pr *testPeer, at int) {
	n.before = append(n.before, func() {
		if n.tick == at {
			pr.circ().closed = true
			pr.c.onEnd()
		}
	})
}

func traceCases() []traceCase {
	shallow := func(l *mailbox.Limits) { l.Depth = 2 }
	var cases []traceCase
	for _, way := range [][2]int{{1, 0}, {1, 1}, {2, 2}, {5, 5}} {
		for _, put := range []putting{{cover: true}, {}, {cover: true, every: 4}, {cover: true, every: 16}} {
			cases = append(cases, traceCase{
				name: fmt.Sprintf("start, circle %d, %v", way[0]+way[1], put), up: way[0], down: way[1],
				change: func(c *Config) { c.CoverPuts, c.DrainEvery = put.cover, put.every },
				run:    runFor(60),
			})
		}
	}
	for _, cover := range []bool{true, false} {
		mode := putting{cover: cover}.String()
		cases = append(cases,
			traceCase{name: "messages both ways, " + mode, up: 2, down: 2, change: coverPuts(cover), run: func(t *testing.T, n *testNet, ini, resp *testPeer) {
				pair(t, ini, resp)
				ini.send(t, numbered("i", 3)...)
				resp.send(t, numbered("r", 3)...)
				n.run(40)
				ini.send(t, numbered("j", 20)...)
				n.run(5)
				resp.send(t, "s")
				n.run(200)
			}},
			traceCase{name: "a peer away and back, " + mode, up: 1, down: 1, limits: shallow, change: coverPuts(cover), run: func(t *testing.T, n *testNet, ini, resp *testPeer) {
				n.start(t, ini, resp)
				n.run(5)
				resp.paused = true
				ini.send(t, numbered("m", 8)...)
				n.run(30)
				resp.paused = false
				n.run(60)
			}},
			// nobody fetches from the queue of the responder, so kk1 is refused
			traceCase{name: "kk1 refused by a full queue, " + mode, up: 2, down: 2, limits: shallow, change: coverPuts(cover), run: func(t *testing.T, n *testNet, ini, resp *testPeer) {
				for range 2 {
					n.putFrom(1<<40, resp, garbage(t, 0x7f))
				}
				resp.paused = true
				pair(t, ini, resp)
				n.run(20)
				resp.paused = false
				n.run(60)
			}},
			traceCase{name: "the responder pairs later, " + mode, up: 1, down: 1, change: coverPuts(cover), run: func(t *testing.T, n *testNet, ini, resp *testPeer) {
				if err := ini.c.onPair(resp.party.id.Card()); err != nil {
					t.Fatal(err)
				}
				n.run(30)
				if err := resp.c.onPair(ini.party.id.Card()); err != nil {
					t.Fatal(err)
				}
				n.run(40)
			}},
			traceCase{name: "a silent circuit of the initiator, " + mode, up: 1, down: 1, change: coverPuts(cover), run: func(t *testing.T, n *testNet, ini, resp *testPeer) {
				n.start(t, ini, resp)
				ini.circ().silence(n.tick)
				ini.send(t, "m")
				n.run(120)
			}},
			traceCase{name: "a silent circuit under kk1, " + mode, up: 1, down: 1, change: coverPuts(cover), run: func(t *testing.T, n *testNet, ini, resp *testPeer) {
				ini.circ().silence(n.tick)
				pair(t, ini, resp)
				n.run(120)
			}},
			traceCase{name: "spoiled replies to data, " + mode, up: 2, down: 2, change: coverPuts(cover), run: func(t *testing.T, n *testNet, ini, resp *testPeer) {
				n.start(t, ini, resp)
				on := n.spoilPuts(ini)
				*on = true
				ini.send(t, numbered("m", 5)...)
				n.run(20)
				*on = false
				n.run(40)
			}},
		)
		for at := 1; at <= 12; at++ {
			for _, who := range []side{silentInitiator, silentResponder} {
				cases = append(cases, traceCase{name: fmt.Sprintf("the circuit of the %v ends on step %d, %s", who, at, mode), up: 2, down: 2, change: coverPuts(cover), run: func(t *testing.T, n *testNet, ini, resp *testPeer) {
					n.endAt(map[side]*testPeer{silentInitiator: ini, silentResponder: resp}[who], at)
					runFor(60)(t, n, ini, resp)
				}})
			}
		}
	}
	return cases
}

// the cases in which the initiator starts a handshake over
func restartTraceCases() []traceCase {
	quick := func(c *Config) {
		c.StaleAfter, c.Keepalive = ticks(60), ticks(30)
		c.Session.HandshakeTimeout = ticks(40)
	}
	return []traceCase{
		{name: "the responder never answers", up: 1, down: 1, change: quick, run: func(t *testing.T, n *testNet, ini, resp *testPeer) {
			if err := ini.c.onPair(resp.party.id.Card()); err != nil {
				t.Fatal(err)
			}
			n.run(120)
		}},
		{name: "the initiator restarts", up: 1, down: 1, change: quick, run: func(t *testing.T, n *testNet, ini, resp *testPeer) {
			n.start(t, ini, resp)
			n.lose(resp, 1<<30)
			n.run(150)
		}},
		{name: "the initiator restarts on the default bounds", up: 2, down: 2, run: func(t *testing.T, n *testNet, ini, resp *testPeer) {
			n.start(t, ini, resp)
			lost := n.lose(resp, 1<<30)
			n.run(n.steps(100 * time.Second))
			*lost = 1 << 30
			n.run(n.steps(140 * time.Second))
		}},
	}
}

// the puts of both sides over the states of a conversation, the same on both
// suites and the same as the file, which a change of the order of puts must
// rewrite: go test ./conversation -run TestPutTrace -update-trace
func TestPutTrace(t *testing.T) {
	t.Parallel()
	got := map[string]string{}
	eachSuiteInTurn(t, func(t *testing.T, p jcrypto.CryptoProvider) {
		// the trace is the same on both suites, and GOST under the race detector
		// takes minutes for it
		if costly(p) {
			t.Skip("GOST under the race detector")
		}
		var b strings.Builder
		for _, c := range append(traceCases(), restartTraceCases()...) {
			b.WriteString(c.puts(t, p))
		}
		got[p.Suite().String()] = b.String()
	})
	trace := got[jcrypto.SuiteC25519.String()]
	if !underRace && trace != got[jcrypto.SuiteGOST.String()] {
		t.Fatal("the puts differ between the suites")
	}
	if *updateTrace {
		if err := os.WriteFile(traceFile, []byte(trace), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(traceFile)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Split(string(raw), "\n")
	name := ""
	for i, line := range strings.Split(trace, "\n") {
		if !strings.HasPrefix(line, " ") {
			name = line
		}
		if i >= len(want) || line != want[i] {
			t.Fatalf("%s:\n%s\nwant\n%s", name, line, want[min(i, len(want)-1)])
		}
	}
	if len(want) != strings.Count(trace, "\n")+1 {
		t.Fatalf("%d lines in the file, %d in the trace", len(want), strings.Count(trace, "\n")+1)
	}
}
