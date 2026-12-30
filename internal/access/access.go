// Package access decides who may use the private parts of the API.
package access

import (
	"crypto/subtle"
	"net"
	"net/http"
	"strings"
)

// ValidKey reports whether r carries the configured X-API-Key. An empty key never matches.
func ValidKey(r *http.Request, key string) bool {
	return key != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-API-Key")), []byte(key)) == 1
}

// DirectLocal reports whether r was sent from this machine without a proxy or tunnel.
// Tunnels also connect from loopback, so the Host and forwarding headers are checked too.
func DirectLocal(r *http.Request) bool {
	for _, h := range []string{"X-Forwarded-For", "X-Real-Ip", "Forwarded", "Cf-Connecting-Ip", "Cf-Ray"} {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	return err == nil && isLoopback(remote) && isLoopback(hostname(r.Host))
}

func hostname(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
