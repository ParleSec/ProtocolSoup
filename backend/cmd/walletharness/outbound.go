package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/outbound"
)

const (
	maxOutboundRedirects   = 2
	maxRequestObjectBytes  = 1 << 20
	outboundResolveTimeout = 5 * time.Second
)

func (s *walletHarnessServer) newOutboundHTTPClient(timeout time.Duration) *http.Client {
	if s == nil {
		return &http.Client{Timeout: timeout}
	}
	if s.guard.Dial == nil {
		s.guard.Dial = (&net.Dialer{Timeout: timeout}).DialContext
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = s.secureDialContext
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxOutboundRedirects {
				return fmt.Errorf("too many redirects")
			}
			if req == nil || req.URL == nil {
				return fmt.Errorf("redirect URL is required")
			}
			ctx := req.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			if _, err := s.validateOutboundURL(ctx, req.URL.String()); err != nil {
				return fmt.Errorf("redirect URL is not allowed: %w", err)
			}
			return nil
		},
	}
}

func (s *walletHarnessServer) validateExternalURL(raw string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), outboundResolveTimeout)
	defer cancel()
	return s.validateOutboundURL(ctx, raw)
}

// validateOutboundURL enforces the wallet fetch policy for caller-supplied
// URLs (OID4VP request_uri, OID4VCI metadata/token/credential endpoints, and
// redirects). RFC 9101 §5: "The request_uri value MUST be an https URI ...
// unless the contents are pre-registered." Pre-registered here is the
// configured target/issuer origin. Untrusted destinations are resolved and
// rejected when any address is non-public, by the rule of package outbound.
// That rule is enforced on each connection by secureDialContext; the check
// here tells the caller early that a URL is refused.
func (s *walletHarnessServer) validateOutboundURL(ctx context.Context, raw string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normalized := strings.TrimSpace(raw)
	parsed, err := url.ParseRequestURI(normalized)
	if err != nil {
		return "", fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("URL userinfo is not allowed")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("external URL scheme %q is not allowed", parsed.Scheme)
	}
	hostWithPort := strings.ToLower(strings.TrimSpace(parsed.Host))
	if hostWithPort == "" {
		return "", fmt.Errorf("URL host is required")
	}
	if s.isTrustedURLHost(hostWithPort) {
		return parsed.String(), nil
	}
	if s == nil || !s.allowExternal {
		return "", fmt.Errorf("URL host %q is not allowed", hostWithPort)
	}

	hostName := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if hostName == "" {
		return "", fmt.Errorf("URL hostname is required")
	}
	if parsed.Scheme != "https" {
		return "", fmt.Errorf("external URL scheme %q is not allowed", parsed.Scheme)
	}
	if isBlockedExternalHostname(hostName) {
		return "", fmt.Errorf("external URL host %q is not allowed", hostName)
	}
	if err := s.guard.RejectBlockedHost(ctx, hostName); err != nil {
		if errors.Is(err, outbound.ErrBlockedAddress) {
			return "", fmt.Errorf("external URL host %q is not allowed", hostName)
		}
		return "", fmt.Errorf("external URL host %q could not be resolved", hostName)
	}
	return parsed.String(), nil
}

// secureDialContext opens every connection of the wallet's outbound client.
// The configured target and issuer are connected to as they are named: the
// operator chose them, and on a local or Compose run they are on a loopback
// or private address. Every other host is connected to only at a public
// address, checked on the connection that is made, so the rule also covers a
// location a response redirects to.
func (s *walletHarnessServer) secureDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if s.isTrustedDialTarget(host, port) {
		if s.guard.Dial != nil {
			return s.guard.Dial(ctx, network, address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	conn, err := s.guard.DialContext(ctx, network, address)
	if errors.Is(err, outbound.ErrBlockedAddress) {
		return nil, fmt.Errorf("external URL host %q is not allowed", host)
	}
	return conn, err
}

func (s *walletHarnessServer) trustedHostList() []string {
	if s == nil {
		return nil
	}
	hosts := make([]string, 0, 2)
	if host := strings.ToLower(strings.TrimSpace(s.targetHost)); host != "" {
		hosts = append(hosts, host)
	}
	if issuerURL, err := url.Parse(strings.TrimSpace(s.issuerBaseURL)); err == nil {
		if host := strings.ToLower(strings.TrimSpace(issuerURL.Host)); host != "" {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

// isConfiguredHTTPOrigin reports whether hostWithPort is the origin of the
// wallet's configured target or issuer and that origin is http, as it is on
// a local or Compose run.
func (s *walletHarnessServer) isConfiguredHTTPOrigin(hostWithPort string) bool {
	if s == nil {
		return false
	}
	for _, base := range []string{s.targetBaseURL, s.issuerBaseURL} {
		configured, err := url.Parse(strings.TrimSpace(base))
		if err == nil && configured.Scheme == "http" && configured.Host != "" && strings.EqualFold(configured.Host, hostWithPort) {
			return true
		}
	}
	return false
}

func (s *walletHarnessServer) isTrustedURLHost(hostWithPort string) bool {
	hostWithPort = strings.ToLower(strings.TrimSpace(hostWithPort))
	if hostWithPort == "" {
		return false
	}
	for _, trusted := range s.trustedHostList() {
		if trusted != "" && hostWithPort == trusted {
			return true
		}
	}
	return false
}

func (s *walletHarnessServer) isTrustedDialTarget(host, port string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	port = strings.TrimSpace(port)
	if host == "" {
		return false
	}
	hostPort := host
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	}
	for _, trusted := range s.trustedHostList() {
		if trusted == host || trusted == hostPort {
			return true
		}
		trustedHost, trustedPort, err := net.SplitHostPort(trusted)
		if err != nil {
			if strings.EqualFold(trusted, host) && (port == "80" || port == "443") {
				return true
			}
			continue
		}
		if strings.EqualFold(trustedHost, host) && trustedPort == port {
			return true
		}
	}
	return false
}

func isBlockedExternalHostname(hostName string) bool {
	if hostName == "localhost" || strings.HasSuffix(hostName, ".localhost") {
		return true
	}
	if strings.HasSuffix(hostName, ".local") || strings.HasSuffix(hostName, ".internal") {
		return true
	}
	return false
}
