// Package clientaddr works out which network address a request came from, for
// the places that count requests per client.
package clientaddr

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Network returns the key under which requests from the client that sent r are
// counted: its IPv4 address, or the /64 its IPv6 address is in. A single IPv6
// subscriber is routinely given a whole /64, so a limit kept per IPv6 address
// would be reset by changing address.
func Network(r *http.Request) string {
	addr, err := netip.ParseAddr(FromRequest(r))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.Prefix(64)
	if err != nil {
		return ""
	}
	return prefix.String()
}

// FromRequest returns the address of the client that sent r.
func FromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}

	remoteIP := normalize(r.RemoteAddr)
	if !isTrustedProxy(remoteIP) {
		return remoteIP
	}

	// Proxy-supplied headers are authoritative only when the direct peer is on
	// a private or loopback network. This preserves Fly.io client attribution
	// without allowing public clients to choose the address they are counted under.
	for _, candidate := range []string{
		r.Header.Get("Fly-Client-IP"),
		r.Header.Get("X-Forwarded-For"),
		r.Header.Get("X-Real-IP"),
	} {
		clientIP := normalize(candidate)
		if clientIP != "" {
			return clientIP
		}
	}

	return remoteIP
}

func isTrustedProxy(value string) bool {
	ip := net.ParseIP(value)
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback())
}

func normalize(value string) string {
	token := strings.TrimSpace(value)
	if token == "" {
		return ""
	}

	// X-Forwarded-For can be a list; first entry is the original client.
	if strings.Contains(token, ",") {
		token = strings.TrimSpace(strings.Split(token, ",")[0])
	}

	if host, _, err := net.SplitHostPort(token); err == nil {
		token = host
	}

	token = strings.TrimPrefix(token, "[")
	token = strings.TrimSuffix(token, "]")

	parsed := net.ParseIP(token)
	if parsed == nil {
		return ""
	}
	return parsed.String()
}
