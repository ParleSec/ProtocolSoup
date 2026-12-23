package oidc

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/gel"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
)

// oidcSessionCookie names the OP's end-user authentication session. It backs
// prompt and max_age handling (OpenID Connect Core 1.0 Section 3.1.2.1): the OP
// must be able to tell whether an End-User is already authenticated and how
// long ago, without that there is no honest way to answer prompt=none or
// max_age.
const oidcSessionCookie = "ps_oidc_auth"

// acrSingleFactorLogin is the Authentication Context Class Reference for the
// only authentication this OP performs: a single-factor username/password login.
// OIDC Core 1.0 Section 2 permits an absolute URI as the acr value, so this
// custom URI honestly names the real context. It is returned truthfully and is
// never set to a requested assurance level (for example "1" or "2") the OP does
// not actually satisfy, and it is advertised in acr_values_supported.
const acrSingleFactorLogin = "urn:protocolsoup:ac:password"

// amrSingleFactorLogin is the Authentication Methods References list (RFC 8176)
// for the single-factor login the OP performs ("pwd").
var amrSingleFactorLogin = []string{"pwd"}

// authParams holds the authorization request parameters needed to build a
// response. Building is identical whether issuance happens directly (existing
// session or prompt=none) or after an interactive login, so both paths funnel
// through the same struct to avoid divergent behaviour.
type authParams struct {
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	ResponseType        string
	ResponseMode        string // effective mode: "query" or "fragment"
	// Claims is the raw OIDC claims request parameter (OpenID Connect Core 1.0
	// Section 5.5), carried through issuance so individually requested claims are
	// honoured.
	Claims string
	// IDTokenHint is the raw id_token_hint request parameter (Section
	// 3.1.2.1), validated when the request arrived. With Claims it says which
	// End-User the request is for, and issuance checks it.
	IDTokenHint                string
	LoginHint                  string
	CredentialConfigurationIDs []string
	// AuthorizationDetailsUsed is true when the wallet supplied RFC 9396
	// authorization_details (directly or via OID4VCI PAR). Scope-only OID4VCI
	// requests leave this false.
	AuthorizationDetailsUsed bool
	PARRequestURI            string
	DPoPJKT                  string
	IssuerState              string
}

type oid4vciAuthorizationDetail struct {
	Type                      string   `json:"type"`
	CredentialConfigurationID string   `json:"credential_configuration_id"`
	Locations                 []string `json:"locations,omitempty"`
}

// parseOID4VCIAuthorizationDetails validates the OpenID4VCI Final §5.1.1
// authorization_details profile used by the shared authorization endpoint.
func parseOID4VCIAuthorizationDetails(raw string, credentialIssuer string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}

	var details []oid4vciAuthorizationDetail
	if err := json.Unmarshal([]byte(raw), &details); err != nil || len(details) == 0 {
		return nil, fmt.Errorf("authorization_details must be a non-empty JSON array")
	}

	seen := make(map[string]struct{}, len(details))
	configurationIDs := make([]string, 0, len(details))
	for _, detail := range details {
		if detail.Type != "openid_credential" {
			return nil, fmt.Errorf("authorization_details type must be openid_credential")
		}
		configurationID := strings.TrimSpace(detail.CredentialConfigurationID)
		if configurationID == "" {
			return nil, fmt.Errorf("credential_configuration_id is required")
		}
		locationMatched := false
		for _, location := range detail.Locations {
			if strings.TrimSpace(location) == credentialIssuer {
				locationMatched = true
				break
			}
		}
		if !locationMatched {
			return nil, fmt.Errorf("locations must contain the Credential Issuer identifier")
		}
		if _, duplicate := seen[configurationID]; duplicate {
			continue
		}
		seen[configurationID] = struct{}{}
		configurationIDs = append(configurationIDs, configurationID)
	}
	return configurationIDs, nil
}

// parsePushedCredentialConfigurationIDs restores configuration IDs carried from
// an OID4VCI scope-only PAR without synthesizing authorization_details.
func parsePushedCredentialConfigurationIDs(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var configurationIDs []string
	if err := json.Unmarshal([]byte(raw), &configurationIDs); err != nil || len(configurationIDs) == 0 {
		return nil, fmt.Errorf("pushed credential configuration ids are invalid")
	}
	cleaned := make([]string, 0, len(configurationIDs))
	seen := make(map[string]struct{}, len(configurationIDs))
	for _, configurationID := range configurationIDs {
		configurationID = strings.TrimSpace(configurationID)
		if configurationID == "" {
			continue
		}
		if _, duplicate := seen[configurationID]; duplicate {
			continue
		}
		seen[configurationID] = struct{}{}
		cleaned = append(cleaned, configurationID)
	}
	if len(cleaned) == 0 {
		return nil, fmt.Errorf("pushed credential configuration ids are invalid")
	}
	return cleaned, nil
}

// defaultResponseMode returns the default response mode for a response type per
// OAuth 2.0 Multiple Response Type Encoding Practices Section 2.1: the code
// flow defaults to query, every response type that returns a token or id_token
// from the authorization endpoint defaults to fragment.
func defaultResponseMode(responseType string) string {
	if responseType == "code" {
		return "query"
	}
	return "fragment"
}

// resolveResponseMode validates the requested response_mode against the
// response_type and returns the effective mode. It returns an OAuth error code
// and description when the combination is invalid. An empty requested mode
// yields the default for the response type.
//
// query MUST NOT be used for response types that return tokens in the front
// channel: a token in the query string leaks through Referer headers, browser
// history, and server logs (OAuth 2.0 Multiple Response Type Encoding Practices
// Section 2.1, OAuth 2.0 Security BCP Section 4.1).
//
// form_post is valid for every response type: the response parameters are
// delivered in an HTTP POST body rather than a URL, so there is no
// front-channel leakage even when tokens are returned (OAuth 2.0 Form Post
// Response Mode, Section 2).
func resolveResponseMode(responseType, requested string) (mode, errCode, errDesc string) {
	def := defaultResponseMode(responseType)
	if requested == "" {
		return def, "", ""
	}
	switch requested {
	case "query":
		if responseType != "code" {
			return "", "invalid_request", "response_mode=query is not permitted for response types that return tokens in the front channel"
		}
		return "query", "", ""
	case "fragment":
		return "fragment", "", ""
	case "form_post":
		return "form_post", "", ""
	default:
		return "", "invalid_request", "unsupported response_mode (supported: query, fragment, form_post)"
	}
}

// isHTTPRedirectionURI reports whether a registered redirect_uri is one a user
// agent can send an HTTP POST to.
func isHTTPRedirectionURI(redirectURI string) bool {
	parsed, err := url.Parse(redirectURI)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	return scheme == "http" || scheme == "https"
}

// errorResponseModeForMissingType selects the channel for delivering an error
// when response_type is missing or unrecognised, so no per-response-type default
// applies. An explicitly requested form_post or fragment is honoured (both are
// safe for any response type), so a client receives the error in the channel it
// asked for (OAuth 2.0 Form Post Response Mode; OAuth 2.0 Multiple Response Type
// Encoding Section 2). Otherwise the error is delivered in the query, the RFC
// 6749 default, which is safe because an error response carries no token.
func errorResponseModeForMissingType(requested string) string {
	switch requested {
	case "form_post":
		return "form_post"
	case "fragment":
		return "fragment"
	default:
		return "query"
	}
}

// requestObjectResponseHints extracts only the response_mode and state from a
// by-value request object (the JWT passed in the request parameter), WITHOUT
// verifying its signature and without using any other claim. The OP does not
// support request objects and rejects them with request_not_supported, but that
// rejection is an authorization error response that must be returned in the
// client's requested response_mode and must echo state (RFC 6749 Section
// 4.1.2.1, OIDC Core 1.0 Section 6.2). For a by-value request object the
// suite carries these response-delivery values inside the JWT, so they are read
// from it purely to deliver the rejection in the correct channel. Any parse
// failure yields empty strings, so the caller falls back to the top-level
// request values.
func requestObjectResponseHints(raw string) (responseMode, state string) {
	parts := strings.Split(raw, ".")
	if len(parts) < 2 {
		return "", ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return "", ""
	}
	var claims struct {
		ResponseMode string `json:"response_mode"`
		State        string `json:"state"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", ""
	}
	return claims.ResponseMode, claims.State
}

// promptValues splits the space-delimited prompt parameter.
func promptValues(prompt string) []string {
	return strings.Fields(prompt)
}

func containsValue(values []string, target string) bool {
	for _, v := range values {
		if v == target {
			return true
		}
	}
	return false
}

// validatePrompt enforces OpenID Connect Core 1.0 Section 3.1.2.1: if prompt
// contains none it MUST NOT contain any other value. Unknown values are
// ignored per the same section.
func validatePrompt(values []string) (errCode, errDesc string) {
	if containsValue(values, "none") && len(values) > 1 {
		return "invalid_request", "prompt=none must not be combined with any other prompt value (OIDC Core 1.0 Section 3.1.2.1)"
	}
	return "", ""
}

// parseMaxAge parses the optional max_age parameter. It returns (seconds, true,
// "") on a valid non-negative integer, (0, false, "") when absent, or an error
// description when malformed (OIDC Core 1.0 Section 3.1.2.1 defines max_age as
// a non-negative integer number of seconds).
func parseMaxAge(raw string) (seconds int, present bool, errDesc string) {
	if raw == "" {
		return 0, false, ""
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false, "max_age must be a non-negative integer number of seconds"
	}
	return n, true, ""
}

// ignoredScope is a scope value of an Authentication Request the OP does not
// grant, with the reason.
type ignoredScope struct {
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// grantedScope narrows the scope of an OpenID Connect Authentication Request
// to what the OP grants, keeping the request's order, and lists what it
// ignored.
//
// OpenID Connect Core 1.0 Section 3.1.2.1: "Scope values used that are not
// understood by an implementation SHOULD be ignored." The values this OP
// understands are the ones it publishes in scopes_supported.
//
// Section 11, on a scope parameter containing the offline_access value, says
// the Authorization Server "MUST ensure that the prompt parameter contains
// consent unless other conditions for processing the request permitting
// offline access to the requested resources are in place; unless one or both
// of these conditions are fulfilled, then it MUST ignore the offline_access
// request", and "MUST ignore the offline_access request unless the Client is
// using a response_type value that would result in an Authorization Code
// being returned". This OP has no other such conditions, so offline_access
// needs prompt=consent on a request that returns a code.
func grantedScope(scope string, prompts []string, responseType string) (string, []ignoredScope) {
	var granted []string
	var ignored []ignoredScope
	for _, value := range strings.Fields(scope) {
		switch {
		case !containsValue(scopesSupported, value):
			ignored = append(ignored, ignoredScope{Value: value, Reason: "not a scope value this OpenID Provider supports"})
		case value == "offline_access" && !containsValue(strings.Fields(responseType), "code"):
			ignored = append(ignored, ignoredScope{Value: value, Reason: "the response_type does not return an Authorization Code"})
		case value == "offline_access" && !containsValue(prompts, "consent"):
			ignored = append(ignored, ignoredScope{Value: value, Reason: "the prompt parameter does not contain consent"})
		default:
			granted = append(granted, value)
		}
	}
	return strings.Join(granted, " "), ignored
}

// reauthRequired decides whether an existing session must be re-authenticated
// given the prompt and max_age parameters.
func reauthRequired(prompts []string, maxAge int, maxAgePresent bool, authTime time.Time, now time.Time) bool {
	if containsValue(prompts, "login") {
		return true
	}
	if maxAgePresent {
		if now.Sub(authTime) > time.Duration(maxAge)*time.Second {
			return true
		}
	}
	return false
}

// buildErrorRedirect constructs the redirect target for an authorization error
// in the given response mode, preserving any pre-existing query on the
// redirect_uri and always echoing state when present (RFC 6749 Section
// 4.1.2.1). When iss is non-empty it is included per RFC 9207 Section 2.
func buildErrorRedirect(redirectURI, responseMode, state, errorCode, errorDescription, iss string) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	params := url.Values{}
	params.Set("error", errorCode)
	if errorDescription != "" {
		params.Set("error_description", errorDescription)
	}
	if state != "" {
		params.Set("state", state)
	}
	if iss != "" {
		params.Set("iss", iss)
	}
	if responseMode == "fragment" {
		return fragmentResponseLocation(u, params), nil
	}
	existing := u.Query()
	for key := range params {
		existing.Set(key, params.Get(key))
	}
	u.RawQuery = existing.Encode()
	return u.String(), nil
}

// fragmentResponseLocation returns the redirection URI with the response
// parameters in its fragment. OAuth 2.0 Multiple Response Type Encoding
// Practices Section 2.1 has the parameters "encoded in the fragment added to
// the redirect_uri", in the application/x-www-form-urlencoded format RFC 6749
// Section 4.2.2 uses. The encoded parameters are appended as they are:
// assigning them to url.URL.Fragment would percent-encode them a second time,
// and a client that decodes the fragment once would read "iss" and every
// other value still encoded.
func fragmentResponseLocation(redirectURI *url.URL, params url.Values) string {
	target := *redirectURI
	target.Fragment = ""
	target.RawFragment = ""
	return target.String() + "#" + params.Encode()
}

// redirectAuthError delivers an authorization error to the client by
// redirecting to the validated redirect_uri, in the correct response channel,
// echoing state. This is mandatory once client_id and redirect_uri are known to
// be valid (RFC 6749 Section 4.1.2.1, OpenID Connect Core 1.0 Section 3.1.2.6).
// iss is the RFC 9207 authorization response issuer when support is advertised.
func (p *Plugin) redirectAuthError(w http.ResponseWriter, r *http.Request, redirectURI, responseType, responseMode, state, errorCode, errorDescription, iss string) {
	mode := responseMode
	if mode == "" {
		mode = defaultResponseMode(responseType)
	}
	// A form is posted only to an http or https URI, so an error for a
	// redirect_uri with another scheme (a native Client's private-use URI
	// scheme) goes in the channel the response type defaults to.
	if mode == "form_post" && !isHTTPRedirectionURI(redirectURI) {
		mode = defaultResponseMode(responseType)
	}
	// form_post errors are delivered in an HTTP POST body, not a redirect, so
	// the same response mode is honoured for errors as for success (OAuth 2.0
	// Form Post Response Mode, Section 2).
	if mode == "form_post" {
		params := url.Values{}
		params.Set("error", errorCode)
		if errorDescription != "" {
			params.Set("error_description", errorDescription)
		}
		if state != "" {
			params.Set("state", state)
		}
		if iss != "" {
			params.Set("iss", iss)
		}
		p.writeFormPost(w, redirectURI, params)
		return
	}
	target, err := buildErrorRedirect(redirectURI, mode, state, errorCode, errorDescription, iss)
	if err != nil {
		// A malformed redirect_uri should already have been rejected before
		// this point; fail closed without redirecting.
		p.writeAuthorizationErrorPage(w, http.StatusBadRequest, "invalid_request", "Malformed redirect_uri")
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// formPostField is one hidden input in a Form Post response document.
type formPostField struct {
	Name  string
	Value string
}

// formPostResponseTemplate renders the OAuth 2.0 Form Post Response Mode
// document: a self-submitting HTML form that POSTs the authorization response
// parameters to the redirect URI. html/template escapes the action URL and each
// field value in their respective HTML contexts, so a parameter value can never
// break out of the markup (defence in depth; values are OP-generated). The form
// auto-submits on load, with a no-script submit button as a fallback.
var formPostResponseTemplate = template.Must(template.New("form_post").Parse(
	`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">` +
		`<title>Submit This Form</title></head>` +
		`<body onload="document.forms[0].submit()">` +
		`<form method="post" action="{{.Action}}">` +
		`{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}"/>{{end}}` +
		`<noscript><button type="submit">Continue</button></noscript>` +
		`</form></body></html>`))

// writeFormPost delivers authorization response parameters to redirectURI using
// OAuth 2.0 Form Post Response Mode (Section 2): a self-submitting HTML form
// POSTs the parameters as an application/x-www-form-urlencoded body. The
// redirect URI has already been validated against the client's registered set,
// so it is a trusted form action. Parameters are emitted in a stable order, and
// the page is marked non-cacheable because it may carry credentials (RFC 6749
// Section 5.1).
func (p *Plugin) writeFormPost(w http.ResponseWriter, redirectURI string, params url.Values) {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fields := make([]formPostField, 0, len(keys))
	for _, k := range keys {
		fields = append(fields, formPostField{Name: k, Value: params.Get(k)})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = formPostResponseTemplate.Execute(w, struct {
		Action string
		Fields []formPostField
	}{Action: redirectURI, Fields: fields})
}

// writeAuthorizationErrorPage informs the user agent of an authorization error
// WITHOUT redirecting. It is used only for errors in client_id or redirect_uri,
// where redirecting would be unsafe (RFC 6749 Section 4.1.2.1: the OP MUST NOT
// automatically redirect to an unverified URI). The page is shown to the
// End-User, so it takes the headers every such page takes.
func (p *Plugin) writeAuthorizationErrorPage(w http.ResponseWriter, status int, errorCode, description string) {
	p.endUserPages.WriteHeaders(w)
	w.WriteHeader(status)
	_ = authorizationErrorPageTemplate.Execute(w, struct {
		CSS         template.CSS
		Wordmark    template.HTML
		IconDanger  template.HTML
		Error       string
		Description string
	}{CSS: gel.PageCSS(), Wordmark: gel.Wordmark, IconDanger: gel.IconDanger, Error: errorCode, Description: description})
}

// authorizationErrorPageTemplate is the page writeAuthorizationErrorPage
// shows. The error description can repeat a value from the request, and
// html/template escapes it.
var authorizationErrorPageTemplate = template.Must(template.New("authorization_error").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Authorization request rejected - ProtocolSoup</title>
<style>{{.CSS}}</style>
</head>
<body>
<main>
<div class="brand">{{.Wordmark}}</div>
<h1>Authorization request rejected</h1>
<p class="muted">The OpenID Provider cannot continue and will not redirect, because the request did not present a valid client_id and redirect_uri.</p>
<div class="panel">
<p class="status status-danger">{{.IconDanger}}<span>Rejected</span></p>
<dl>
<dt>error</dt><dd>{{.Error}}</dd>
<dt>error_description</dt><dd>{{.Description}}</dd>
</dl>
</div>
</main>
</body>
</html>`))

// currentAuthSession returns the authenticated end-user session if the request
// carries a valid, unexpired session cookie.
func (p *Plugin) currentAuthSession(r *http.Request) (*models.Session, bool) {
	cookie, err := r.Cookie(oidcSessionCookie)
	if err != nil || cookie.Value == "" {
		return nil, false
	}
	return p.mockIdP.GetSession(cookie.Value)
}

// establishAuthSession records a fresh end-user authentication and sets the
// session cookie. The cookie is SameSite=None; Secure so it is sent on the
// cross-site top-level navigations that the OIDC authorization flow relies on,
// and is only transmitted over TLS.
func (p *Plugin) establishAuthSession(w http.ResponseWriter, userID, clientID string) *models.Session {
	session := p.mockIdP.CreateSession(userID, clientID)
	http.SetCookie(w, &http.Cookie{
		Name:     oidcSessionCookie,
		Value:    session.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
	})
	return session
}

// internalParameterPrefix marks the parameters applyPushedAuthorizationRequest
// adds to carry the state of a pushed authorization request to
// handleAuthorize.
const internalParameterPrefix = "_ps_"

// pushedRequestURIPrefix starts every request_uri the pushed authorization
// request endpoint issues (RFC 9126 Section 2.2).
const pushedRequestURIPrefix = "urn:ietf:params:oauth:request_uri:"

// withoutInternalParameters returns params without the members whose name
// carries internalParameterPrefix. Only the server sets those, from a pushed
// authorization request it stored. Sent by a client, in the request or in a
// Request Object, such a name is a parameter this server does not define, and
// RFC 6749 Section 3.1 applies: "The authorization server MUST ignore
// unrecognized request parameters."
func withoutInternalParameters(params url.Values) url.Values {
	out := make(url.Values, len(params))
	for name, values := range params {
		if strings.HasPrefix(name, internalParameterPrefix) {
			continue
		}
		out[name] = append([]string(nil), values...)
	}
	return out
}

// unsupportedResponseModeTemplate is the page for a request whose
// response_mode the OP does not support. It names no Error Response parameter.
var unsupportedResponseModeTemplate = template.Must(template.New("unsupported_response_mode").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Authorization request rejected - ProtocolSoup</title>
<style>{{.CSS}}</style>
</head>
<body>
<main>
<div class="brand">{{.Wordmark}}</div>
<h1>Authorization request rejected</h1>
<p class="muted">The OpenID Provider does not support the response_mode <code>{{.Requested}}</code> and will not redirect: without a Response Mode it understands, it cannot tell how to return a response to the client.</p>
<div class="panel">
<p class="status status-danger">{{.IconDanger}}<span>Rejected</span></p>
<dl>
<dt>response_mode</dt><dd>{{.Requested}}</dd>
<dt>response_modes_supported</dt><dd>{{.Supported}}</dd>
</dl>
</div>
</main>
</body>
</html>`))

// rejectUnsupportedResponseMode answers a request whose response_mode is not
// one of response_modes_supported, and reports whether it did. OpenID Connect
// Core 1.0 Section 3.1.2.6: "If the Response Mode value is not supported, the
// Authorization Server returns an HTTP response code of 400 (Bad Request)
// without Error Response parameters, since understanding the Response Mode is
// necessary to know how to return those parameters."
func (p *Plugin) rejectUnsupportedResponseMode(w http.ResponseWriter, sessionID, requested string) bool {
	if requested == "" || containsValue(responseModesSupported, requested) {
		return false
	}
	p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Unsupported response_mode", map[string]interface{}{
		"response_mode":            requested,
		"response_modes_supported": responseModesSupported,
		"status":                   http.StatusBadRequest,
		"redirected":               false,
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeRFCReference,
		Title:       "No Redirect For An Unsupported Response Mode",
		Description: `"If the Response Mode value is not supported, the Authorization Server returns an HTTP response code of 400 (Bad Request) without Error Response parameters, since understanding the Response Mode is necessary to know how to return those parameters."`,
		Severity:    "warning",
		Reference:   "OpenID Connect Core 1.0 Section 3.1.2.6",
	})
	p.endUserPages.WriteHeaders(w)
	w.WriteHeader(http.StatusBadRequest)
	_ = unsupportedResponseModeTemplate.Execute(w, struct {
		CSS        template.CSS
		Wordmark   template.HTML
		IconDanger template.HTML
		Requested  string
		Supported  string
	}{CSS: gel.PageCSS(), Wordmark: gel.Wordmark, IconDanger: gel.IconDanger, Requested: requested, Supported: strings.Join(responseModesSupported, ", ")})
	return true
}

// idTokenHint is what the OP reads from an id_token_hint: the End-User the ID
// Token identifies, and the Clients it was issued to.
type idTokenHint struct {
	subject  string
	audience []string
}

// parseIDTokenHint validates an id_token_hint. OpenID Connect Core 1.0 Section
// 3.1.2.2: "When an id_token_hint is present, the OP MUST validate that it was
// the issuer of the ID Token. The OP SHOULD accept ID Tokens when the RP
// identified by the ID Token has a current session or had a recent session at
// the OP, even when the exp time has passed." The signature is verified with
// the key the kid names among the OP's current keys and the retired keys it
// still holds, and iss is compared with the Issuer Identifier; exp is not
// checked. A retired key is held for the lifetime of a refresh token
// (crypto.RetiredKeyRetention), which is as long as the session that came with
// an ID Token lasts without the Relying Party receiving a newer one; an ID
// Token signed with a key that has since been dropped cannot be validated and
// is refused. Section 3.1.2.1:
// "The Authorization Server need not be listed as an audience of the ID Token
// when it is used as an id_token_hint value."
//
// The OP signs its JWT access tokens and refresh tokens with the same key. An
// access token says so in its typ header (RFC 9068 Section 2.1) and a refresh
// token has no aud, so neither is taken for an ID Token.
func (p *Plugin) parseIDTokenHint(raw string) (*idTokenHint, error) {
	decoded, err := crypto.DecodeTokenWithoutValidation(raw)
	if err != nil {
		return nil, errors.New("it is not a signed JWT")
	}
	if typ, _ := decoded.Header["typ"].(string); strings.EqualFold(strings.TrimPrefix(strings.ToLower(typ), "application/"), "at+jwt") {
		return nil, errors.New("it is an access token, not an ID Token")
	}
	if alg, _ := decoded.Header["alg"].(string); !containsValue(idTokenSigningAlgValuesSupported, alg) {
		return nil, errors.New("its alg is not one this OpenID Provider signs ID Tokens with")
	}
	kid, _ := decoded.Header["kid"].(string)
	jwk, known := p.keySet.GetJWKByID(kid)
	if !known {
		return nil, errors.New("its kid names no key of this OpenID Provider")
	}
	key, err := jwk.ToPublicKey()
	if err != nil {
		return nil, errors.New("its signing key cannot be read")
	}
	if valid, err := crypto.VerifySignatureWithKey(raw, key); err != nil || !valid {
		return nil, errors.New("its signature does not verify with this OpenID Provider's key")
	}
	if iss, _ := decoded.Payload["iss"].(string); iss != p.mockIdP.GetIssuer() {
		return nil, errors.New("its iss is not this OpenID Provider")
	}
	hint := &idTokenHint{}
	hint.subject, _ = decoded.Payload["sub"].(string)
	switch audience := decoded.Payload["aud"].(type) {
	case string:
		hint.audience = []string{audience}
	case []interface{}:
		for _, member := range audience {
			if value, ok := member.(string); ok {
				hint.audience = append(hint.audience, value)
			}
		}
	}
	if hint.subject == "" || len(hint.audience) == 0 {
		return nil, errors.New("it has no sub or no aud")
	}
	return hint, nil
}

// endUserMismatch says why userID is not the End-User an Authentication
// Request is for, or returns "" when the request names no End-User or names
// this one. OpenID Connect Core 1.0 Section 3.1.2.2: "If the sub (subject)
// Claim is requested with a specific value for the ID Token, the Authorization
// Server MUST only send a positive response if the End-User identified by that
// sub value has an active session with the Authorization Server or has been
// Authenticated as a result of the request. [...] Such a request can be made
// either using an id_token_hint parameter or by requesting a specific Claim
// Value as described in Section 5.5.1, if the claims parameter is supported by
// the implementation." Section 5.5.1: "If the Claim was sub, a mismatch MUST
// cause the authentication to fail, as described in Section 3.1.2.2."
//
// A sub is the Subject Identifier the End-User has at one Client: with
// pairwise identifiers it differs per sector. The hint's sub is therefore
// compared with the identifier userID has at the Clients the hint was issued
// to, and a requested sub with the identifier userID has at this Client.
func (p *Plugin) endUserMismatch(clientID, rawClaims, rawIDTokenHint, userID string) string {
	if rawIDTokenHint != "" {
		hint, err := p.parseIDTokenHint(rawIDTokenHint)
		if err != nil {
			return "the id_token_hint is not an ID Token this OpenID Provider issued"
		}
		identified := false
		for _, audience := range hint.audience {
			if subject, err := p.outwardSubject(audience, userID); err == nil && subject == hint.subject {
				identified = true
				break
			}
		}
		if !identified {
			return "the End-User is not the one the id_token_hint identifies"
		}
	}
	requested, err := parseClaimsParameter(rawClaims)
	if err != nil || requested == nil {
		return ""
	}
	for _, request := range []claimRequest{requested.idToken["sub"], requested.userInfo["sub"]} {
		if len(request.values) == 0 {
			continue
		}
		if subject, err := p.outwardSubject(clientID, userID); err != nil || !request.accepts(subject) {
			return "the End-User is not the one whose sub the claims parameter requests"
		}
	}
	return ""
}

// refuseOtherEndUser returns login_required to the Client when userID is not
// the End-User the request is for, and reports whether it did. Section
// 3.1.2.1, id_token_hint: "If the End-User identified by the ID Token is
// already logged in or is logged in as a result of the request (with the OP
// possibly evaluating other information beyond the ID Token in this
// decision), then the Authorization Server returns a positive response;
// otherwise, it MUST return an error, such as login_required."
func (p *Plugin) refuseOtherEndUser(w http.ResponseWriter, r *http.Request, sessionID string, params authParams, userID string) bool {
	reason := p.endUserMismatch(params.ClientID, params.Claims, params.IDTokenHint, userID)
	if reason == "" {
		return false
	}
	p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Request Is For Another End-User", map[string]interface{}{
		"error":                 "login_required",
		"reason":                reason,
		"client_id":             params.ClientID,
		"id_token_hint":         params.IDTokenHint,
		"id_token_hint_present": params.IDTokenHint != "",
		"claims":                params.Claims,
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeSecurityHint,
		Title:       "No Tokens For A Different User",
		Description: `"The Authorization Server MUST NOT reply with an ID Token or Access Token for a different user, even if they have an active session with the Authorization Server."`,
		Severity:    "warning",
		Reference:   "OpenID Connect Core 1.0 Section 3.1.2.2",
	})
	p.redirectAuthError(w, r, params.RedirectURI, params.ResponseType, params.ResponseMode, params.State,
		"login_required", "The End-User this request identifies is not logged in: "+reason,
		p.authorizationResponseIssuer(params.Scope, params.IssuerState, params.CredentialConfigurationIDs))
	return true
}
