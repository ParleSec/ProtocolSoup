package oidc

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/outbound"
)

// outboundFetchTimeout bounds one server-side fetch of a URL the OpenID
// Provider was given.
const outboundFetchTimeout = 5 * time.Second

// guardedHTTPSGet fetches a URL that a client supplied (a request_uri or a
// sector_identifier_uri) and returns the body of its 200 response, refusing
// one longer than maxBytes. parameter names the supplying parameter in
// errors.
//
// The URL must be https with a host and no userinfo. The destination is
// checked twice by the rule of package outbound: every address the host
// resolves to before the request is made, and the address that is dialled,
// so a name that resolves differently at connection time still cannot reach
// a loopback, private, link-local or otherwise non-public address. At most
// maxRedirects redirects are followed, each to an https URL whose destination
// is checked the same way when it is dialled.
func guardedHTTPSGet(parameter string, target *url.URL, accept string, maxBytes int64, maxRedirects int) ([]byte, error) {
	if target == nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil {
		return nil, fmt.Errorf("%s must be an https URL without userinfo", parameter)
	}

	ctx, cancel := context.WithTimeout(context.Background(), outboundFetchTimeout)
	defer cancel()

	guard := outbound.Guard{}
	if err := guard.RejectBlockedHost(ctx, target.Hostname()); err != nil {
		return nil, fmt.Errorf("%s %w", parameter, err)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableKeepAlives = true
	transport.DialContext = guard.DialContext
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
