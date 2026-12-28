// Package clientaddr works out which client a request came from, for the
// places that count requests per client.
package clientaddr

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ForwardedFor is the header a Resolver reads unless it is given another.
const ForwardedFor = "X-Forwarded-For"

// forwardingHeaders are the headers proxies name a client in. A request that
// carries any of them was forwarded for someone, whichever one this
// deployment reads the client from.
var forwardingHeaders = []string{ForwardedFor, "X-Real-IP", "Fly-Client-IP", "CF-Connecting-IP", "True-Client-IP"}

// Resolver works out which client a request came from in one deployment. The
// zero value and nil read X-Forwarded-For and know no services of the
// deployment's own.
type Resolver struct {
	header string         // the header the proxy in front of this service writes the client's address in
	own    []netip.Prefix // networks the deployment's own services send their requests from
}

// NewResolver returns a Resolver that reads the client's address from header,
// X-Forwarded-For when header is empty, and knows ownNetworks, each an address
// or a CIDR prefix, as the networks of the deployment's own services.
func NewResolver(header string, ownNetworks []string) (*Resolver, error) {
	resolver := &Resolver{header: strings.TrimSpace(header)}
	for _, value := range ownNetworks {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			addr, addrErr := netip.ParseAddr(value)
			if addrErr != nil {
				return nil, fmt.Errorf("%q is not an IP address or a CIDR prefix", value)
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		resolver.own = append(resolver.own, prefix.Masked())
	}
	return resolver, nil
}

// Header returns the header the client's address is read from, as the
// deployment names it.
func (r *Resolver) Header() string {
	if r == nil || r.header == "" {
		return ForwardedFor
	}
	return r.header
}

// readsForwardedFor reports whether the client is read from X-Forwarded-For,
// which is a list, and not from a header that holds one address.
func (r *Resolver) readsForwardedFor() bool {
	return http.CanonicalHeaderKey(r.Header()) == ForwardedFor
}

// Address returns the address of the client that sent req.
//
// A header is believed only when the request arrives from a private or
// loopback address, which is where a deployment's proxy connects from: a
// client that connects directly is its own peer and cannot name another. Only
// the configured header is read, because a proxy passes on the other headers
// a client sends untouched, and a client could name any address in them.
func (r *Resolver) Address(req *http.Request) string {
	if req == nil {
		return ""
	}
	peer := parseAddr(req.RemoteAddr)
	if !peer.IsValid() || !isProxy(peer) {
		return addrString(peer)
	}

	if r.readsForwardedFor() {
		if client := forwardedClient(req.Header.Values(ForwardedFor)); client.IsValid() {
			return client.String()
		}
		return peer.String()
	}
	if client := parseAddr(req.Header.Get(r.Header())); client.IsValid() {
		return client.String()
	}
	return peer.String()
}

// forwardedClient reads the client from X-Forwarded-For. Each proxy appends
// the address it received the request from, so the list is read from the
// right: the proxies' own addresses are passed over, and the first address
// that is not a proxy's is the client. Anything to the left of it was already
// in the request when it reached the first proxy, so the client wrote it. When
// every address is a private one the client is on the proxies' own network,
// and is the leftmost.
func forwardedClient(values []string) netip.Addr {
	var entries []string
	for _, value := range values {
		entries = append(entries, strings.Split(value, ",")...)
	}
	var client netip.Addr
	for i := len(entries) - 1; i >= 0; i-- {
		addr := parseAddr(entries[i])
		if !addr.IsValid() {
			break
		}
		client = addr
		if !isProxy(addr) {
			break
		}
	}
	return client
}

// Forward names the client of in on out, a request one of the deployment's
// services sends another for that client. The receiver counts requests per
// client address, so a request without it would be counted under the sender's
// own address, which every client would then share. It writes X-Forwarded-For
// as a reverse proxy does for the requests it forwards: the addresses in
// already names, then the peer in was received from.
func Forward(out, in *http.Request) {
	peer, _, err := net.SplitHostPort(in.RemoteAddr)
	if err != nil {
		return
	}
	forwarded := append(in.Header.Values(ForwardedFor), peer)
	out.Header.Set(ForwardedFor, strings.Join(forwarded, ", "))
}

// Network returns the key under which requests from the client that sent req
// are counted: its IPv4 address, or the /64 its IPv6 address is in. A single
// IPv6 subscriber is routinely given a whole /64, so a limit kept per IPv6
// address would be reset by changing address.
func (r *Resolver) Network(req *http.Request) string {
	addr, err := netip.ParseAddr(r.Address(req))
	if err != nil {
		return ""
	}
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.Prefix(64)
	if err != nil {
		return ""
	}
	return prefix.String()
}

// SentByThisHost reports whether req was sent by a process on this host for
// itself, and not for a client: the direct peer is a loopback address and no
// proxy header names a client. The frontend runtime fetching what it renders
// is such a request. A request a proxy on this host forwards for a client
// names that client, so it is not.
func (r *Resolver) SentByThisHost(req *http.Request) bool {
	if req == nil {
		return false
	}
	if peer := parseAddr(req.RemoteAddr); !peer.IsValid() || !peer.IsLoopback() {
		return false
	}
	for _, name := range append([]string{r.Header()}, forwardingHeaders...) {
		if len(req.Header.Values(name)) > 0 {
			return false
		}
	}
	return true
}

// SentByOwnService reports whether req came from one of the networks the
// deployment's own services send their requests from.
func (r *Resolver) SentByOwnService(req *http.Request) bool {
	if r == nil || len(r.own) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(r.Address(req))
	if err != nil {
		return false
	}
	for _, prefix := range r.own {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// isProxy reports whether addr is one a deployment's proxy connects from.
func isProxy(addr netip.Addr) bool {
	return addr.IsPrivate() || addr.IsLoopback()
}

// parseAddr reads one address, with or without a port or brackets.
func parseAddr(value string) netip.Addr {
	token := strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(token); err == nil {
		token = host
	}
	token = strings.TrimSuffix(strings.TrimPrefix(token, "["), "]")
	addr, err := netip.ParseAddr(token)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap().WithZone("")
}

func addrString(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}
