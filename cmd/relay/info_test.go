package main

import (
	"bufio"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/internal/fetch"
	"github.com/jimichi-org/jimichi/mailbox"
)

var infoAt = regexp.MustCompile(`info on ([^,]+),`)

// a node started the way the binary starts it; returns its info address and the
// counters its admin port shows
func startInfo(t *testing.T, lim infoLimits) (addr string, stats func() string) {
	t.Helper()
	p, err := suite.New(jcrypto.SuiteC25519)
	if err != nil {
		t.Fatal(err)
	}
	admin := net.JoinHostPort("127.0.0.1", freePort(t, "127.0.0.1"))
	cfg := config{listen: "127.0.0.1:0", info: "127.0.0.1:0", stats: admin, exit: exitMailbox, mailbox: mailbox.DefaultLimits(), descriptorTTL: time.Hour, infoLimits: lim, counters: countersExact}
	var out logBuffer
	stop, done := make(chan os.Signal, 1), make(chan error, 1)
	go func() { done <- serveNode(p, cfg, log.New(&out, "", 0), stop) }()
	t.Cleanup(func() {
		stop <- os.Interrupt
		if err := <-done; err != nil {
			t.Errorf("serveNode = %v", err)
		}
	})
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if m := infoAt.FindStringSubmatch(out.String()); m != nil {
			return m[1], func() string {
				_, body := call(t, http.MethodGet, "http://"+admin+"/stats", nil)
				return string(body)
			}
		}
		if time.Now().After(end) {
			t.Fatalf("the node did not start: %q", out.String())
		}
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

func dialFrom(t *testing.T, from, addr string) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: 5 * time.Second}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// one request on an open connection; false once the node has closed it
func healthy(conn net.Conn) bool {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "GET /healthz HTTP/1.1\r\nHost: node\r\n\r\n"); err != nil {
		return false
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	return err == nil && resp.StatusCode == http.StatusOK
}

func closedWithin(conn net.Conn, limit time.Duration) (time.Duration, bool) {
	start := time.Now()
	_ = conn.SetReadDeadline(start.Add(limit))
	_, err := io.Copy(io.Discard, conn)
	return time.Since(start), !errors.Is(err, os.ErrDeadlineExceeded)
}

func TestInfoPortClosesAnIdleConnection(t *testing.T) {
	addr, _ := startInfo(t, infoLimits{idle: 200 * time.Millisecond})
	conn := dialFrom(t, "127.0.0.1", addr)
	for range 2 {
		if !healthy(conn) {
			t.Fatal("no answer on a connection in use")
		}
	}
	if took, ok := closedWithin(conn, 4*time.Second); !ok || took < 100*time.Millisecond {
		t.Fatalf("an idle connection closed %v after %v, want closed after 200ms", ok, took)
	}
}

// a request whose header came in full and whose body does not
func TestInfoPortClosesAnUnfinishedRequest(t *testing.T) {
	addr, _ := startInfo(t, infoLimits{timeout: 200 * time.Millisecond, idle: time.Minute})
	conn := dialFrom(t, "127.0.0.1", addr)
	if _, err := io.WriteString(conn, "GET /healthz HTTP/1.1\r\nHost: node\r\nContent-Length: 100\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, ok := closedWithin(conn, 4*time.Second); !ok {
		t.Fatal("a connection with an unfinished request is still open")
	}
}

// a listener over pipes, so a test runs the server on the fake clock
type pipeListener chan net.Conn

func (l pipeListener) Accept() (net.Conn, error) {
	conn, ok := <-l
	if !ok {
		return nil, net.ErrClosed
	}
	return conn, nil
}

func (pipeListener) Close() error   { return nil }
func (pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

// the info server with the request and idle limits off; the far end of a new
// connection to it, open until the test ends
func pipeInfo(t *testing.T) net.Conn {
	t.Helper()
	l := make(pipeListener)
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	go serveInfo(l, h, infoLimits{timeout: -1, idle: -1}, new(atomic.Uint64), log.New(io.Discard, "", 0))
	near, far := net.Pipe()
	l <- near
	t.Cleanup(func() {
		_ = far.Close()
		close(l)
		// net/http holds a refused connection for 500 ms
		time.Sleep(time.Second)
	})
	return far
}

func TestInfoPortClosesAnUnfinishedHeader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := pipeInfo(t)
		start := time.Now()
		if _, err := io.WriteString(conn, "GET /healthz HTTP/1.1\r\nHost: node\r\n"); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(start.Add(time.Minute))
		if _, err := io.Copy(io.Discard, conn); err != nil {
			t.Fatalf("the connection is still open: %v", err)
		}
		if took := time.Since(start); took != 5*time.Second {
			t.Fatalf("closed after %v, want 5s", took)
		}
	})
}

// the limit of 4 KiB and the 4 KiB net/http reads past it: a header of 8192
// bytes is served and one of 8193 is not
func TestInfoPortBoundsTheHeader(t *testing.T) {
	for size, want := range map[int]int{
		8192: http.StatusOK,
		8193: http.StatusRequestHeaderFieldsTooLarge,
	} {
		synctest.Test(t, func(t *testing.T) {
			conn := pipeInfo(t)
			const head, tail = "GET /healthz HTTP/1.1\r\nHost: node\r\nX: ", "\r\n\r\n"
			// the server stops reading at the limit, and a pipe holds the writer until then
			go func() {
				_, _ = io.WriteString(conn, head+strings.Repeat("a", size-len(head)-len(tail))+tail)
			}()
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != want {
				t.Fatalf("a header of %d bytes: status %d, want %d", size, resp.StatusCode, want)
			}
		})
	}
}

// an answer larger than the buffers between the two, to a caller that takes none
// of it: the write runs into the limit and the one place is free again
func TestInfoPortClosesAnAnswerNobodyTakes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	written := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("GET /large", func(w http.ResponseWriter, _ *http.Request) {
		part := make([]byte, 1<<20)
		for range 256 {
			if _, err := w.Write(part); err != nil {
				written <- err
				return
			}
		}
		written <- nil
	})
	var refused atomic.Uint64
	go serveInfo(ln, mux, infoLimits{timeout: 200 * time.Millisecond, conns: 1}, &refused, log.New(io.Discard, "", 0))

	conn := dialFrom(t, "127.0.0.1", ln.Addr().String())
	if _, err := io.WriteString(conn, "GET /large HTTP/1.1\r\nHost: node\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-written:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("the answer ended with %v, want its deadline", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the node still waits for its answer to be taken")
	}
	for end := time.Now().Add(3 * time.Second); !healthy(dialFrom(t, "127.0.0.1", ln.Addr().String())); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the connection kept its place")
		}
	}
}

// two connections open, the first closed twice: one is left in both counts
func TestInfoConnectionGivesItsPlaceBackOnce(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	l := &boundedListener{Listener: inner, lim: infoLimits{}.resolved(), refused: new(atomic.Uint64), open: map[netip.Addr]int{}}
	var held [2]net.Conn
	for i := range held {
		dialFrom(t, "127.0.0.1", inner.Addr().String())
		if held[i], err = l.Accept(); err != nil {
			t.Fatal(err)
		}
		defer held[i].Close()
	}
	for range 2 {
		_ = held[0].Close()
	}
	if src := netip.MustParseAddr("127.0.0.1"); l.total != 1 || l.open[src] != 1 {
		t.Fatalf("%d connections counted, %d from the address, want 1 and 1", l.total, l.open[src])
	}
}

// 3 connections from one address and 5 in all: the fourth of 127.0.0.1 is
// closed, 127.0.0.2 then takes the remaining 2, its third is closed, and a
// connection that ends gives its place back. Refused: 1 + 1 = 2
func TestInfoPortBoundsConnections(t *testing.T) {
	addr, stats := startInfo(t, infoLimits{idle: time.Minute, conns: 5, perSource: 3})
	var held []net.Conn
	open := func(from string, want bool) {
		t.Helper()
		conn := dialFrom(t, from, addr)
		if got := healthy(conn); got != want {
			t.Fatalf("connection %d, from %s: answered %v, want %v", len(held)+1, from, got, want)
		}
		if want {
			held = append(held, conn)
		}
	}
	for range 3 {
		open("127.0.0.1", true)
	}
	open("127.0.0.1", false)
	open("127.0.0.2", true)
	open("127.0.0.2", true)
	open("127.0.0.2", false)
	if s := stats(); !strings.Contains(s, `"refused_info":2`) {
		t.Fatalf("/stats %s, want 2 refused connections", s)
	}
	_ = held[0].Close()
	for end := time.Now().Add(3 * time.Second); !healthy(dialFrom(t, "127.0.0.2", addr)); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a closed connection did not give its place back")
		}
	}
}

// negative values are the baseline without the limits
func TestInfoLimitsTurnOff(t *testing.T) {
	addr, _ := startInfo(t, infoLimits{timeout: -1, idle: -1, conns: -1, perSource: -1})
	conns := make([]net.Conn, defaultInfoConnsPerSource+4)
	for i := range conns {
		if conns[i] = dialFrom(t, "127.0.0.1", addr); !healthy(conns[i]) {
			t.Fatalf("connection %d was refused with the limits off", i+1)
		}
	}
}

// the caller gives a request 5 s and asks a due peer again 5 s after a pass:
// the node waits as long as the caller, and ends an idle connection before the
// next request could be on its way. 58 nodes with two connections each,
// descriptor and mirror, are 57 x 2 = 114 of 256, and 256 connections of about
// 20 KiB take 5 MiB of the 128 MiB of a pod
func TestInfoDefaultsFitTheCallers(t *testing.T) {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	var cfg config
	registerFlags(fs, &cfg)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	want := infoLimits{timeout: 5 * time.Second, idle: 3 * time.Second, conns: 256, perSource: 16}
	if got := cfg.infoLimits.resolved(); got != want || (infoLimits{}).resolved() != want {
		t.Fatalf("limits %+v, want %+v", got, want)
	}
	if want.timeout != fetch.Timeout || want.idle >= peerRetry || want.conns < 2*114 {
		t.Fatalf("limits %+v do not fit a request of %v, a pause of %v and 114 connections of peers", want, fetch.Timeout, peerRetry)
	}
}
