package oidc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// outboundFetchTimeout bounds one server-side fetch of a URL the OpenID
// Provider was given.
const outboundFetchTimeout = 5 * time.Second

// errBlockedOutboundAddress is returned for a destination the OpenID Provider
// does not fetch from. It carries no address, so an error returned to a
// client does not tell it what an internal name resolves to.
var errBlockedOutboundAddress = errors.New("resolves to an address this server does not fetch from")

// guardedHTTPSGet fetches a URL that a client supplied (a request_uri or a
// sector_identifier_uri) and returns the body of its 200 response, refusing
// one longer than maxBytes. parameter names the supplying parameter in
// errors.
//
// The URL must be https with a host and no userinfo. The destination is
// checked twice: every address the host resolves to before the request is
// made, and the address that is dialled, so a name that resolves differently
// at connection time still cannot reach a loopback, private, link-local or
// otherwise non-public address. At most maxRedirects redirects are followed,
// each to an https URL whose destination is checked the same way when it is
// dialled.
func guardedHTTPSGet(parameter string, target *url.URL, accept string, maxBytes int64, maxRedirects int) ([]byte, error) {
	if target == nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil {
		return nil, fmt.Errorf("%s must be an https URL without userinfo", parameter)
	}

	ctx, cancel := context.WithTimeout(context.Background(), outboundFetchTimeout)
	defer cancel()

	if err := rejectBlockedOutboundHost(ctx, target.Hostname()); err != nil {
		return nil, fmt.Errorf("%s %w", parameter, err)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableKeepAlives = true
	transport.DialContext = secureOutboundDialContext
	client := &http.Client{
		Timeout:   outboundFetchTimeout,
		Transport: transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("%s redirects are not followed past %d", parameter, maxRedirects)
			}
			if next.URL.Scheme != "https" || next.URL.User != nil {
				return fmt.Errorf("%s redirects must stay on https", parameter)
			}
			return nil
		},
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch %s", parameter)
	}
	if accept != "" {
		request.Header.Set("Accept", accept)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch %s", parameter)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned HTTP %d", parameter, response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read %s", parameter)
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("%s response exceeds %d bytes", parameter, maxBytes)
	}
	return body, nil
}

// rejectBlockedOutboundHost refuses a host any of whose addresses is one the
// OpenID Provider does not fetch from.
func rejectBlockedOutboundHost(ctx context.Context, host string) error {
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return errors.New("host could not be resolved")
	}
	for _, address := range addresses {
		if isBlockedOutboundAddress(address.IP) {
			return errBlockedOutboundAddress
		}
	}
	return nil
}

// secureOutboundDialContext resolves the host itself and connects only to an
// address that passes isBlockedOutboundAddress, so the address checked is the
// address used.
func secureOutboundDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{}
	var lastErr error
	for _, candidate := range addresses {
		if isBlockedOutboundAddress(candidate.IP) {
			lastErr = errBlockedOutboundAddress
			continue
		}
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(candidate.IP.String(), port))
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

// isBlockedOutboundAddress reports whether ip is anything but a public
// unicast address.
func isBlockedOutboundAddress(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() {
		return true
	}
	for _, prefix := range blockedOutboundAddressPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// blockedOutboundAddressPrefixes are the special-purpose ranges of the IANA
// IPv4 and IPv6 Special-Purpose Address Registries that are not public
// destinations.
var blockedOutboundAddressPrefixes = []netip.Prefix{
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
