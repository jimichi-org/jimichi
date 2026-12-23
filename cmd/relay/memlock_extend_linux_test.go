//go:build linux

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jimichi-org/jimichi/client"
	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/secmem"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/pki"
)

const asBoundAuthNode = "JIMICHI_TEST_AS_BOUND_AUTH_NODE"

// the pages of 4 KiB docs/*/CRYPTO.md gives for one circuit through this node
var documentedPeak = map[jcrypto.Suite]int{jcrypto.SuiteC25519: 17, jcrypto.SuiteGOST: 16}

// the start of the node in its own process; its clock moves and its limit
// changes by lines on standard input
type boundAuthNode struct {
	Suite, Name, Cells, Info, Stats, InfoPort string
}

func (b boundAuthNode) config(now func() time.Time, lock bool) config {
	return config{
		listen: b.Cells, info: b.Info, stats: b.Stats, exit: exitEcho,
		auth: true, name: b.Name, advertise: b.Cells, peerInfoPort: b.InfoPort,
		descriptorTTL: time.Hour, onionRotate: 30 * time.Minute, lock: lock, now: now,
	}
}

func freePort(t *testing.T, host string) string {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

func waitUntil(t *testing.T, what string, limit time.Duration, done func() bool, dump func() string) {
	t.Helper()
	for end := time.Now().Add(limit); !done(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s:\n%s", what, dump())
		}
	}
}

// the binary's minimum carries a rotating node with -auth, both of its onion
// keys alive, through a circuit in both of its roles: the responder of a
// client's NK link and the initiator of the KK link to the next node, which
// runs outside the bound. The limit then goes down a page at a time until a
// setup fails, and the least one that passed is the peak the minimum is set by
func TestExtendingNodeRunsAtTheMemlockMinimum(t *testing.T) {
	if raw := os.Getenv(asBoundAuthNode); raw != "" {
		runBoundAuthNode(t, raw)
		return
	}
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	if lim.Max < minMemlock {
		t.Skipf("RLIMIT_MEMLOCK hard limit %d is below the minimum %d", lim.Max, minMemlock)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []jcrypto.Suite{jcrypto.SuiteC25519, jcrypto.SuiteGOST} {
		t.Run(s.String(), func(t *testing.T) {
			p, err := suite.New(s)
			if err != nil {
				t.Fatal(err)
			}
			// one info port for every node, so the nodes differ by address
			infoPort := freePort(t, "0.0.0.0")
			place := func(name, host string) boundAuthNode {
				return boundAuthNode{Suite: s.String(), Name: name, InfoPort: infoPort, Info: net.JoinHostPort(host, infoPort),
					Cells: net.JoinHostPort(host, freePort(t, host)), Stats: net.JoinHostPort("127.0.0.1", freePort(t, "127.0.0.1"))}
			}
			bound, next := place("bound", "127.0.0.2"), place("next", "127.0.0.3")

			var nextLog logBuffer
			nextStop, nextDone := make(chan os.Signal, 1), make(chan error, 1)
			go func() { nextDone <- serveNode(p, next.config(nil, false), log.New(&nextLog, "", 0), nextStop) }()
			defer func() {
				nextStop <- os.Interrupt
				if err := <-nextDone; err != nil {
					t.Errorf("the next node: %v", err)
				}
			}()

			raw, err := json.Marshal(bound)
			if err != nil {
				t.Fatal(err)
			}
			var out logBuffer
			cmd := exec.Command(self, "-test.run=^TestExtendingNodeRunsAtTheMemlockMinimum$", "-test.v")
			cmd.Env = append(os.Environ(), asBoundAuthNode+"="+string(raw))
			cmd.Stdout, cmd.Stderr = &out, &out
			input, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			exited := make(chan error, 1)
			go func() { exited <- cmd.Wait() }()
			defer func() {
				_ = input.Close()
				select {
				case err := <-exited:
					if err != nil {
						t.Errorf("the node process: %v\n%s", err, out.String())
					}
				case <-time.After(10 * time.Second):
					_ = cmd.Process.Kill()
					t.Errorf("the node process did not stop:\n%s", out.String())
				}
			}()
			logs := func() string { return out.String() + "\nnext:\n" + nextLog.String() }
			waitUntil(t, "the nodes did not start", 10*time.Second, func() bool {
				if strings.Contains(out.String(), "--- SKIP") {
					t.Skipf("the node process skipped:\n%s", out.String())
				}
				return listening.MatchString(out.String()) && listening.MatchString(nextLog.String())
			}, logs)

			ca := newCA(t, p)
			roster := pki.Roster{Anchor: ca.Anchor(), Nodes: []pki.RosterNode{{Name: bound.Name, Addr: bound.Cells}, {Name: next.Name, Addr: next.Cells}}}.Marshal()
			for _, n := range []boundAuthNode{bound, next} {
				enrollAt(t, p, ca, n, roster)
			}
			read := func(n boundAuthNode) *pki.Verified {
				t.Helper()
				code, bundle := call(t, http.MethodGet, "http://"+n.Info+"/descriptor", nil)
				if code != http.StatusOK {
					return nil
				}
				v, err := pki.VerifyStatement(p, pki.Policy{Anchor: ca.Anchor(), Skew: pki.Skew}, n.Cells, bundle)
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			first := read(bound)
			waitUntil(t, "the nodes do not hold each other", 30*time.Second, func() bool {
				for _, n := range []boundAuthNode{bound, next} {
					if _, stats := call(t, http.MethodGet, "http://"+n.Stats+"/stats", nil); !strings.Contains(string(stats), `"peers":1`) {
						return false
					}
				}
				return true
			}, logs)
			if _, err := io.WriteString(input, "rotate\n"); err != nil {
				t.Fatal(err)
			}
			waitUntil(t, "the node did not rotate", 10*time.Second, func() bool {
				return strings.Contains(out.String(), "onion key rotated epoch=1\n")
			}, logs)
			var second *pki.Verified
			waitUntil(t, "the node serves no new epoch", 5*time.Second, func() bool {
				second = read(bound)
				return second != nil && second.Epoch == 1
			}, logs)

			exit := read(next)
			node := func(v *pki.Verified, at boundAuthNode) client.Node {
				return client.Node{Addr: at.Cells, StaticPub: v.OnionPub, LinkPub: v.LinkPub, Identity: v.Identity}
			}
			circuit := func(entry *pki.Verified) bool {
				t.Helper()
				cl, err := client.Dial(client.Config{Provider: p, Chain: []client.Node{node(entry, bound), node(exit, next)}})
				if err != nil {
					return false
				}
				defer cl.Close()
				if cl.Send([]byte("ping")) != nil {
					return false
				}
				select {
				case reply, open := <-cl.Replies():
					return open && string(reply) == "ping"
				case <-time.After(10 * time.Second):
					return false
				}
			}
			for name, v := range map[string]*pki.Verified{"current": second, "replaced": first} {
				if !circuit(v) {
					t.Fatalf("no circuit under the %s onion key at the minimum:\n%s", name, logs())
				}
			}
			if got := out.String(); strings.Contains(got, "secmem: ") || strings.Contains(got, "onion key rotation: ") {
				t.Fatalf("the node ran short of locked memory:\n%s", got)
			}

			page := os.Getpagesize()
			peak := minMemlock / page
			for pages := peak - 1; pages > 0; pages-- {
				if _, err := fmt.Fprintf(input, "%d\n", pages*page); err != nil {
					t.Fatal(err)
				}
				waitUntil(t, "the limit did not change", 5*time.Second, func() bool {
					return strings.Contains(out.String(), fmt.Sprintf("limit %d\n", pages*page))
				}, logs)
				if !circuit(second) || !circuit(first) {
					break
				}
				peak = pages
			}
			t.Logf("%s: the least limit that carried a setup in both roles is %d pages, %d bytes; the minimum is %d", s, peak, peak*page, minMemlock)
			if want := documentedPeak[s]; page == 4096 && peak != want {
				t.Fatalf("the peak is %d pages, CRYPTO and minMemlock say %d", peak, want)
			}
		})
	}
}

func enrollAt(t *testing.T, p jcrypto.CryptoProvider, ca *pki.CA, at boundAuthNode, roster []byte) {
	t.Helper()
	admin := "http://" + at.Stats
	n := nonce(t)
	code, body := call(t, http.MethodPost, admin+"/csr", n[:])
	if code != http.StatusOK {
		t.Fatalf("POST /csr = %d %s", code, body)
	}
	req, err := pki.ParseRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Check(p, n, at.Name, at.Cells); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert, err := ca.Issue(req, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, put := range []struct {
		path string
		body []byte
	}{{"/cert", cert.Marshal()}, {"/roster", roster}} {
		if code, answer := call(t, http.MethodPut, admin+put.path, put.body); code != http.StatusNoContent {
			t.Fatalf("PUT %s = %d %s", put.path, code, answer)
		}
	}
}

func runBoundAuthNode(t *testing.T, raw string) {
	var at boundAuthNode
	if err := json.Unmarshal([]byte(raw), &at); err != nil {
		t.Fatal(err)
	}
	s, err := suite.Parse(at.Suite)
	if err != nil {
		t.Fatal(err)
	}
	p, err := suite.New(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := secmem.SetPolicy(secmem.Protected); err != nil {
		t.Fatal(err)
	}
	limit := func(n uint64) {
		var lim unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
			t.Error(err)
		}
		lim.Cur = n
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
			t.Error(err)
		}
	}
	limit(minMemlock)
	probe, err := secmem.New(minMemlock + 1)
	if err == nil {
		probe.Release()
		t.Skip("locked memory is not bounded by RLIMIT_MEMLOCK here")
	}

	clk := &clock{now: time.Now()}
	stop := make(chan os.Signal, 1)
	go func() {
		in := bufio.NewScanner(os.Stdin)
		for in.Scan() {
			if in.Text() == "rotate" {
				clk.advance(30 * time.Minute)
				continue
			}
			if n, err := strconv.ParseUint(in.Text(), 10, 64); err == nil {
				limit(n)
				fmt.Printf("limit %d\n", n)
			}
		}
		stop <- os.Interrupt
	}()
	if err := serveNode(p, at.config(clk.Now, true), log.New(os.Stdout, "", 0), stop); err != nil {
		t.Fatalf("serveNode: %v", err)
	}
}
