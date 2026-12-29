// Package outbound holds the destination rule for a server-side request to a
// URL the service was given: the request connects only to a public address.
package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

// ErrBlockedAddress is returned for a destination the service does not
// connect to. It carries no address, so an error returned to a caller does
// not tell it what an internal name resolves to.
var ErrBlockedAddress = errors.New("resolves to an address this server does not connect to")

// Guard resolves a host and connects to it only at a public address. Its
// zero value uses the system resolver and a plain dialer.
//
// The destination is checked where it is used: DialContext resolves the host
// itself and dials an address that passed IsBlockedAddress, so the address
// checked is the address connected to. Set DialContext on the transport of
// every client that requests a supplied URL; it then covers each connection
// the client makes, including one to a location a response redirects to.
type Guard struct {
	// Lookup resolves a host name. Nil means net.DefaultResolver.
	Lookup func(ctx context.Context, host string) ([]net.IPAddr, error)
	// Dial opens the connection to an address that passed the rule. Nil
	// means a net.Dialer.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// AllowLoopback lets a loopback address pass as well. It is for a
	// deployment that is not production and a host that names the machine
	// the service runs on, such as a wallet under test on localhost.
	AllowLoopback bool
}

// RejectBlockedHost refuses a host any of whose addresses is one the service
// does not connect to. It tells a caller early that a URL is refused; the
// rule itself is enforced by DialContext.
func (g Guard) RejectBlockedHost(ctx context.Context, host string) error {
	addresses, err := g.lookup(ctx, host)
	if err != nil || len(addresses) == 0 {
		return errors.New("host could not be resolved")
	}
	for _, address := range addresses {
		if g.blocked(address.IP) {
			return ErrBlockedAddress
		}
	}
	return nil
}

// DialContext resolves the host of address and connects to the first of its
// addresses that passes the rule and accepts the connection.
func (g Guard) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := g.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	dial := g.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	var lastErr error
	for _, candidate := range addresses {
		if g.blocked(candidate.IP) {
			lastErr = ErrBlockedAddress
			continue
		}
		conn, dialErr := dial(ctx, network, net.JoinHostPort(candidate.IP.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = errors.New("host resolved to no usable addresses")
	}
	return nil, lastErr
}

// lookup returns the addresses of host. An address written in place of a
// name is that address and is not looked up.
func (g Guard) lookup(ctx context.Context, host string) ([]net.IPAddr, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IPAddr{{IP: ip}}, nil
	}
	if g.Lookup != nil {
		return g.Lookup(ctx, host)
	}
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

func (g Guard) blocked(ip net.IP) bool {
	if g.AllowLoopback && ip.IsLoopback() {
		return false
	}
	return IsBlockedAddress(ip)
}

// IsBlockedAddress reports whether ip is anything but a public unicast
// address.
func IsBlockedAddress(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() {
		return true
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// blockedPrefixes are the special-purpose ranges of the IANA IPv4 and IPv6
// Special-Purpose Address Registries that are not public destinations.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}
