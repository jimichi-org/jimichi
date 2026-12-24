package fetch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jcrypto "github.com/jimichi-org/jimichi/crypto"
	"github.com/jimichi-org/jimichi/crypto/providertest"
	"github.com/jimichi-org/jimichi/crypto/suite"
	"github.com/jimichi-org/jimichi/pki"
)

// a node that answers any request with one script, then repeats its last bytes
// without end or hangs up
type scriptedNode struct {
	script, loop []byte
	at           int
	closed       chan struct{}
	shut         atomic.Bool
	sent         atomic.Int64
	asked        chan struct{}
	told         atomic.Bool
}

func newScriptedNode(script, loop []byte) *scriptedNode {
	return &scriptedNode{script: script, loop: loop, closed: make(chan struct{}), asked: make(chan struct{})}
}

func (s *scriptedNode) Read(b []byte) (int, error) {
	select {
	case <-s.asked:
	case <-s.closed:
	}
	if s.shut.Load() {
		return 0, net.ErrClosed
	}
	n := copy(b, s.script)
	s.script = s.script[n:]
	for n < len(b) && len(s.loop) > 0 {
		m := copy(b[n:], s.loop[s.at:])
		n, s.at = n+m, (s.at+m)%len(s.loop)
	}
	if n == 0 {
		return 0, io.EOF
	}
	s.sent.Add(int64(n))
	return n, nil
}

func (s *scriptedNode) Write(b []byte) (int, error) {
	if s.told.CompareAndSwap(false, true) {
		close(s.asked)
	}
	return len(b), nil
}

func (s *scriptedNode) Close() error {
	if s.shut.CompareAndSwap(false, true) {
		close(s.closed)
	}
	return nil
}

func (s *scriptedNode) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (s *scriptedNode) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (s *scriptedNode) SetDeadline(time.Time) error      { return nil }
func (s *scriptedNode) SetReadDeadline(time.Time) error  { return nil }
func (s *scriptedNode) SetWriteDeadline(time.Time) error { return nil }

func answer(status, header string, body []byte) []byte {
	return append([]byte("HTTP/1.1 "+status+"\r\n"+header+"\r\n"), body...)
}

// whatever a node answers, the caller gets a document in its canonical form or
// an error, after a bounded number of bytes even from a node that never stops
func FuzzAnswer(f *testing.F) {
	var good []byte
	providertest.FixedRandom(1, func() {
		p, err := suite.New(jcrypto.SuiteC25519)
		if err != nil {
			f.Fatal(err)
		}
		priv, pub, err := p.GenerateEphemeral()
		if err != nil {
			f.Fatal(err)
		}
		priv.Release()
		if good, err = pki.Unsigned(p, pub, pub); err != nil {
			f.Fatal(err)
		}
	})
	mirror, err := pki.MarshalMirror([]pki.MirrorEntry{{Addr: testAddr, Bundle: good}})
	if err != nil {
		f.Fatal(err)
	}
	// the name of a suite may be of any length here, so it brings a document in
	// its canonical form to the size wanted
	sized := func(size int, encode func(bundle []byte) []byte) []byte {
		b, err := pki.ParseBundle(good)
		if err != nil {
			f.Fatal(err)
		}
		b.Suite += strings.Repeat("x", size-len(encode(good)))
		out := encode(b.Marshal())
		if len(out) != size {
			f.Fatalf("%d bytes, want %d", len(out), size)
		}
		return out
	}
	asBundle := func(b []byte) []byte { return b }
	inMirror := func(b []byte) []byte {
		m, err := pki.MarshalMirror([]pki.MirrorEntry{{Addr: testAddr, Bundle: b}})
		if err != nil {
			f.Fatal(err)
		}
		return m
	}
	length := func(b []byte) string { return fmt.Sprintf("Content-Length: %d\r\n", len(b)) }
	chunked := []byte(fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(good), good))
	f.Add(answer("200 OK", length(good), good), []byte{}, false)
	f.Add(answer("200 OK", length(mirror), mirror), []byte{}, true)
	f.Add(answer("200 OK", "Transfer-Encoding: chunked\r\n", chunked), []byte{}, false)
	f.Add(answer("200 OK", "", good), []byte{}, false)
	f.Add(answer("200 OK", "", sized(MaxBundle+1, asBundle)), []byte{}, false)
	f.Add(answer("200 OK", "", sized(MaxMirror+1, inMirror)), []byte{}, true)
	f.Add(answer("200 OK", "", nil), []byte("x"), true)
	f.Add(answer("200 OK", "Transfer-Encoding: chunked\r\n", nil), []byte("1\r\nx\r\n"), false)
	f.Add([]byte("HTTP/1.1 200 OK\r\n"), []byte("A: b\r\n"), false)
	f.Add([]byte{}, []byte("HTTP/1.1 100 Continue\r\n\r\n"), false)
	f.Add(answer("302 Found", "Location: http://127.0.0.1:1/\r\nContent-Length: 0\r\n", nil), []byte{}, false)
	f.Add(answer("503 Service Unavailable", "Content-Length: 0\r\n", nil), []byte{}, false)
	f.Fuzz(func(t *testing.T, script, loop []byte, asMirror bool) {
		if len(script) > MaxMirror+MaxHeader {
			return
		}
		node, dials := newScriptedNode(script, loop), 0
		web := NewClient()
		tr := web.Transport.(*http.Transport)
		tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
			if dials++; dials > 1 {
				return nil, errors.New("a second connection")
			}
			return node, nil
		}
		defer tr.CloseIdleConnections()
		defer node.Close()
		var err error
		limit := MaxBundle
		if asMirror {
			limit = MaxMirror
			var entries []pki.MirrorEntry
			if entries, err = Mirror(web, "http://relay-1:9100/descriptors", 1, 0); err == nil {
				b, err := pki.MarshalMirror(entries)
				if err != nil || len(b) > limit || !bytes.Contains(script, b) && len(loop) == 0 && !chunkedAnswer(script) {
					t.Fatalf("a mirror of %d entries the node did not send: %v", len(entries), err)
				}
			}
		} else {
			var body []byte
			if body, err = Bundle(web, "http://relay-1:9100/descriptor", 1, 0); err == nil {
				if _, err := pki.ParseBundle(body); err != nil || len(body) > limit {
					t.Fatalf("%d bytes are taken for a bundle: %v", len(body), err)
				}
			}
		}
		if dials > 1 {
			t.Fatal("an answer makes the client dial again")
		}
		// chunk headers cost the sender more than their data, so the bound on the
		// wire is a multiple of the one on the body
		if sent := node.sent.Load(); sent > int64(len(script))+32*int64(limit)+16*MaxHeader {
			t.Fatalf("%d bytes read: %v", sent, err)
		}
		var status *StatusError
		if errors.As(err, &status) && status.Code == http.StatusOK {
			t.Fatal("200 is reported as a refusal")
		}
	})
}

func chunkedAnswer(script []byte) bool {
	return strings.Contains(strings.ToLower(string(script)), "chunked")
}

// a request goes to the port of the host in the address and to the path asked
// for, or nowhere
func FuzzURL(f *testing.F) {
	f.Add(testAddr, "9100")
	f.Add("[2001:db8::1]:9000", "9100")
	f.Add("relay-1/x?:9000", "9100")
	f.Add("user@relay-1:9000", "9100")
	f.Add("relay-1:9000", "9100/x")
	f.Add("relay-1:9000", "80@other:1")
	f.Fuzz(func(t *testing.T, addr, port string) {
		s, err := URL(addr, port, "/descriptor")
		if err != nil {
			if s != "" {
				t.Fatalf("a refused address gives %q", s)
			}
			return
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(s)
		if err != nil || u.Hostname() != host || u.Port() != port || u.Path != "/descriptor" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !pki.ValidHost(host) {
			t.Fatalf("%q with port %q gives %q: %v", addr, port, s, err)
		}
		if want := "http://" + net.JoinHostPort(host, port) + "/descriptor"; s != want {
			t.Fatalf("%q, want %q", s, want)
		}
	})
}
