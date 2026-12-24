package loopback

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOnlyALoopbackHostWithoutAnOriginIsServed(t *testing.T) {
	served := 0
	h := Guard(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9201}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served++ }))
	for _, c := range []struct {
		host    string
		origins []string
		ok      bool
	}{
		{"127.0.0.1:9201", nil, true},
		// a port-forward listens on a port of its own
		{"127.0.0.1:49152", nil, true},
		{"127.0.0.1", nil, true},
		{"127.8.9.10:80", nil, true},
		{"[::1]:9201", nil, true},
		{"[::1]", nil, true},
		{"localhost:9201", nil, true},
		{"LocalHost", nil, true},
		{"", nil, false},
		{":9201", nil, false},
		{"rebound.example:9201", nil, false},
		{"localhost.example:9201", nil, false},
		{"127.0.0.1.example:9201", nil, false},
		{"admin.localhost:9201", nil, false},
		{"10.0.0.7:9201", nil, false},
		{"0.0.0.0:9201", nil, false},
		{"[::]:9201", nil, false},
		{"[::1%25lo]:9201", nil, false},
		{"127.0.0.1:9201", []string{"http://rebound.example:9201"}, false},
		{"127.0.0.1:9201", []string{"http://127.0.0.1:9201"}, false},
		{"127.0.0.1:9201", []string{"null"}, false},
		{"127.0.0.1:9201", []string{""}, false},
	} {
		for _, method := range []string{http.MethodGet, http.MethodPut} {
			req := httptest.NewRequest(method, "/card", nil)
			req.Host = c.host
			if c.origins != nil {
				req.Header["Origin"] = c.origins
			}
			rec := httptest.NewRecorder()
			before := served
			h.ServeHTTP(rec, req)
			if ok := served == before+1; ok != c.ok || !ok && rec.Code != http.StatusForbidden {
				t.Errorf("%s with host %q and origin %q: %d, served %v, want %v", method, c.host, c.origins, rec.Code, ok, c.ok)
			}
		}
	}
}

// a node without -auth may serve its counters on an address of the network,
// where they are asked for by that address
func TestAListenerOffTheLoopbackIsLeftAlone(t *testing.T) {
	for _, c := range []struct {
		addr  net.Addr
		guard bool
	}{
		{&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}, true},
		{&net.TCPAddr{IP: net.IPv6loopback}, true},
		{&net.TCPAddr{IP: net.IPv4zero}, false},
		{&net.TCPAddr{IP: net.IPv6unspecified}, false},
		{&net.TCPAddr{IP: net.IPv4(10, 0, 0, 7)}, false},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://relay-1:9101/stats", nil)
		rec := httptest.NewRecorder()
		Guard(c.addr, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, req)
		if refused := rec.Code == http.StatusForbidden; refused != c.guard {
			t.Errorf("on %v: %d, want refused %v", c.addr, rec.Code, c.guard)
		}
	}
}
