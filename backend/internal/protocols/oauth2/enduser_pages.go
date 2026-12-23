package oauth2

import (
	"net/http"
	"net/url"
)

// EndUserPageGuard holds the measures an authorization server takes on the
// pages it shows the End-User and on the form those pages post back.
//
// RFC 6749 Section 10.12: "The authorization server MUST implement CSRF
// protection for its authorization endpoint and ensure that a malicious
// client cannot obtain authorization without the awareness and explicit
// consent of the resource owner." Section 10.13: "For most newer browsers,
// avoidance of iframes can be enforced by the authorization server using the
// (non-standard) "x-frame-options" header."
//
// The zero value is ready to use.
type EndUserPageGuard struct {
	crossOrigin http.CrossOriginProtection
}

// ServedFrom names the origin the pages are served from. A browser that sends
// no Sec-Fetch-Site header is judged by its Origin header against the Host
// header, and behind a reverse proxy the Host is the upstream's, so the
// public origin is named here.
func (g *EndUserPageGuard) ServedFrom(issuer string) {
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return
	}
	origin := url.URL{Scheme: parsed.Scheme, Host: parsed.Host}
	_ = g.crossOrigin.AddTrustedOrigin(origin.String())
}

// WriteHeaders sets the headers of a page shown to the End-User. The page is
// never stored, and no other page may put it in a frame: X-Frame-Options is
// the header RFC 6749 Section 10.13 names, and the frame-ancestors directive
// of Content Security Policy Level 2 is its standardised form.
func (g *EndUserPageGuard) WriteHeaders(w http.ResponseWriter) {
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Content-Security-Policy", "frame-ancestors 'none'")
}

// CheckSubmission returns an error when the browser reports that the form was
// posted from another origin. The pages post to their own origin, so a
// submission a browser marks as cross-origin did not come from them. A request
// that carries neither Sec-Fetch-Site nor Origin did not come from a browser
// form on another site and is allowed.
func (g *EndUserPageGuard) CheckSubmission(r *http.Request) error {
	return g.crossOrigin.Check(r)
}
