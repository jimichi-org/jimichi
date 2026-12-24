// Package loopback guards the admin ports, which listen on the loopback of
// the host.
package loopback

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

const refusal = "this port takes requests to a loopback address or localhost, without an Origin header"

// Guard refuses with 403 a request that names another host than the loopback
// or carries an Origin: a browser on the same machine reaches the port too, and
// it sends the name it was given. A listener on another address is left alone
func Guard(listener net.Addr, h http.Handler) http.Handler {
	at, err := netip.ParseAddrPort(listener.String())
	if err != nil || !at.Addr().IsLoopback() {
		return h
	}
	return Only(h)
}

// Only is Guard for a listener known to be on the loopback
func Only(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, fromPage := r.Header["Origin"]; fromPage || !local(r.Host) {
			http.Error(w, refusal, http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func local(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]")
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback() && ip.Zone() == ""
}
