package oidc

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/crypto/keystoretest"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
)

func TestParseOID4VCIAuthorizationDetails(t *testing.T) {
	issuer := "https://issuer.example/oid4vci"
	raw := `[{"type":"openid_credential","credential_configuration_id":"UniversityDegreeCredential","locations":["https://issuer.example/oid4vci"],"extension":"ignored"}]`
	configurationIDs, err := parseOID4VCIAuthorizationDetails(raw, issuer)
	if err != nil {
		t.Fatalf("parse authorization_details: %v", err)
	}
	if len(configurationIDs) != 1 || configurationIDs[0] != "UniversityDegreeCredential" {
		t.Fatalf("configuration IDs = %v", configurationIDs)
	}
}

func TestParseOID4VCIAuthorizationDetailsRejectsMissingIssuerLocation(t *testing.T) {
	raw := `[{"type":"openid_credential","credential_configuration_id":"UniversityDegreeCredential"}]`
	if _, err := parseOID4VCIAuthorizationDetails(raw, "https://issuer.example/oid4vci"); err == nil {
		t.Fatal("expected missing locations to be rejected")
	}
}

// These tests pin the authorization-endpoint enforcement rules to their
// normative sources independently of any external test harness. They are the
// regression net required by the "resilient, spec-compliant fixes only"
// discipline: each rule is exercised across the class of inputs it governs, not
// just the single value a test harness happens to send.

const (
	testConfClient   = "demo-app"   // confidential client
	testPublicClient = "public-app" // public client (PKCE required)
	testRedirectURI  = "http://localhost:3000/callback"
	testUserID       = "alice" // demo subject identifier, not a secret
)

func newTestPlugin(t *testing.T) *Plugin {
	t.Helper()
	ks, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("NewKeySet: %v", err)
	}
	return newTestPluginWithKeySet(ks)
}

// newTestPluginWithKeySet is newTestPlugin for an OpenID Provider that signs
// with ks, for a test that needs a key set loaded from a key store.
func newTestPluginWithKeySet(ks *crypto.KeySet) *Plugin {
	idp := mockidp.NewMockIdP(ks)
	idp.SetIssuer("https://op.example.com")
	return &Plugin{
		mockIdP:         idp,
		keySet:          ks,
		loginRequests:   make(map[string]loginRequestInfo),
		loginRequestsMu: sync.RWMutex{},
		loginRequestTTL: 10 * time.Minute,
	}
}

func doAuthorize(t *testing.T, p *Plugin, params url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/oidc/authorize?"+params.Encode(), nil)
	rr := httptest.NewRecorder()
	p.handleAuthorize(rr, req)
	return rr
}

// locationError extracts error/error_description/state from a redirect Location,
// reading the query for query mode and the fragment for fragment mode.
func locationError(t *testing.T, location string) url.Values {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse Location %q: %v", location, err)
	}
	if u.Fragment != "" {
		// The fragment is application/x-www-form-urlencoded: decode it once,
		// as a client does.
		v, err := url.ParseQuery(u.EscapedFragment())
		if err != nil {
			t.Fatalf("parse fragment %q: %v", u.EscapedFragment(), err)
		}
		return v
	}
	return u.Query()
}

// --- Step 1: client_id / redirect_uri errors must NOT redirect (RFC 6749 4.1.2.1) ---

func TestAuthorizeMissingClientIDIsNotRedirected(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type": {"code"},
		"scope":         {"openid"},
		"redirect_uri":  {testRedirectURI},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
	if loc := rr.Header().Get("Location"); loc != "" {
		t.Fatalf("missing client_id must not redirect, got Location=%q", loc)
	}
}

func TestAuthorizeUnknownClientIsNotRedirected(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type": {"code"},
		"client_id":     {"no-such-client"},
		"scope":         {"openid"},
		"redirect_uri":  {testRedirectURI},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
	if loc := rr.Header().Get("Location"); loc != "" {
		t.Fatalf("unknown client must not redirect, got Location=%q", loc)
	}
}

func TestAuthorizeUnregisteredRedirectURIIsNotRedirected(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type": {"code"},
		"client_id":     {testConfClient},
		"scope":         {"openid"},
		"redirect_uri":  {"https://attacker.example/callback"},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
	if loc := rr.Header().Get("Location"); loc != "" {
		t.Fatalf("unregistered redirect_uri must not redirect, got Location=%q", loc)
	}
}

// --- Step 3: request errors after redirect_uri validation MUST redirect ---

func TestAuthorizeMissingOpenIDScopeRedirectsInvalidScope(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type": {"code"},
		"client_id":     {testConfClient},
		"redirect_uri":  {testRedirectURI},
		"scope":         {"profile"},
		"state":         {"xyz"},
	})
	if rr.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rr.Code)
	}
	got := locationError(t, rr.Header().Get("Location"))
	if got.Get("error") != "invalid_scope" {
		t.Fatalf("error = %q, want invalid_scope", got.Get("error"))
	}
	if got.Get("state") != "xyz" {
		t.Fatalf("state = %q, want xyz (RFC 6749 4.1.2.1 requires state echo)", got.Get("state"))
	}
}

func TestAuthorizeUnsupportedResponseTypeRedirects(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type": {"weird"},
		"client_id":     {testConfClient},
		"redirect_uri":  {testRedirectURI},
		"scope":         {"openid"},
		"state":         {"s1"},
	})
	if rr.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rr.Code)
	}
	got := locationError(t, rr.Header().Get("Location"))
	if got.Get("error") != "unsupported_response_type" {
		t.Fatalf("error = %q, want unsupported_response_type", got.Get("error"))
	}
}

func TestAuthorizeIDTokenWithoutNonceRedirectsInvalidRequest(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type": {"id_token"},
		"client_id":     {testConfClient},
		"redirect_uri":  {testRedirectURI},
		"scope":         {"openid"},
		"state":         {"s1"},
	})
	if rr.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rr.Code)
	}
	loc := rr.Header().Get("Location")
	if !strings.Contains(loc, "#") {
		t.Fatalf("id_token error must be delivered in the fragment, Location=%q", loc)
	}
	got := locationError(t, loc)
	if got.Get("error") != "invalid_request" {
		t.Fatalf("error = %q, want invalid_request (nonce REQUIRED, OIDC Core 3.2.2.1)", got.Get("error"))
	}
}

// --- response_mode validation (OAuth 2.0 Multiple Response Type Encoding §2.1) ---

func TestAuthorizeResponseModeQueryRejectedForFrontChannelToken(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type": {"id_token"},
		"response_mode": {"query"},
		"client_id":     {testConfClient},
		"redirect_uri":  {testRedirectURI},
		"scope":         {"openid"},
		"nonce":         {"n1"},
		"state":         {"s1"},
	})
	if rr.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rr.Code)
	}
	got := locationError(t, rr.Header().Get("Location"))
	if got.Get("error") != "invalid_request" {
		t.Fatalf("error = %q, want invalid_request for response_mode=query with token", got.Get("error"))
	}
}

// OpenID Connect Core 1.0 Section 3.1.2.6: "If the Response Mode value is not
// supported, the Authorization Server returns an HTTP response code of 400
// (Bad Request) without Error Response parameters, since understanding the
// Response Mode is necessary to know how to return those parameters."
func TestUnsupportedResponseModeIsRefusedWithoutARedirect(t *testing.T) {
	p := newTestPlugin(t)
	for _, responseType := range []string{"code", "id_token", "octopus", ""} {
		params := url.Values{
			"response_mode": {"octopus"}, // not in response_modes_supported
			"client_id":     {testConfClient},
			"redirect_uri":  {testRedirectURI},
			"scope":         {"openid"},
			"state":         {"state-not-to-be-returned"},
			"nonce":         {"n-1"},
		}
		if responseType != "" {
			params.Set("response_type", responseType)
		}
		rr := doAuthorize(t, p, params)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("response_type %q: status = %d, want 400", responseType, rr.Code)
		}
		if location := rr.Header().Get("Location"); location != "" {
			t.Fatalf("response_type %q: the response redirects to %s", responseType, location)
		}
		body := rr.Body.String()
		for _, parameter := range []string{"state-not-to-be-returned", "error=", "error_description", `name="error"`, `name="state"`} {
			if strings.Contains(body, parameter) {
				t.Fatalf("response_type %q: the response carries an Error Response parameter (%q): %s", responseType, parameter, body)
			}
		}
	}

	// Every value the configuration lists is accepted for the code flow.
	for _, mode := range responseModesSupported {
		params := authenticationRequest(url.Values{"response_mode": {mode}})
		if rr := doAuthorize(t, p, params); rr.Code != http.StatusOK {
			t.Fatalf("response_mode=%s: status = %d, want the sign-in page", mode, rr.Code)
		}
	}
}

// --- Form Post Response Mode (OAuth 2.0 Form Post Response Mode) ---

// A successful form_post response is not a redirect: the OP returns a 200
// text/html page with a self-submitting form that POSTs the response parameters
// to the redirect URI. The parameters must appear as hidden inputs, never in a
// URL (OAuth 2.0 Form Post Response Mode Section 2).
func TestFormPostSuccessRendersSelfSubmittingForm(t *testing.T) {
	p := newTestPlugin(t)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oidc/authorize", nil)
	p.issueAuthorizationResponse(rr, req, "", authParams{
		ClientID:     testConfClient,
		RedirectURI:  testRedirectURI,
		Scope:        "openid",
		State:        "abc123",
		Nonce:        "n1",
		ResponseType: "code",
		ResponseMode: "form_post",
	}, testUserID, time.Now())

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 for form_post success", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", ct)
	}
	if loc := rr.Header().Get("Location"); loc != "" {
		t.Fatalf("form_post must not redirect, got Location=%q", loc)
	}
	body := rr.Body.String()
	for _, want := range []string{
		`method="post"`,
		`action="` + testRedirectURI + `"`,
		`name="code"`,
		`name="state"`,
		`value="abc123"`,
		`document.forms[0].submit()`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("form_post success body missing %q\nbody: %s", want, body)
		}
	}
	// The code must be delivered in the form body, not appended to a URL.
	if strings.Contains(body, testRedirectURI+"?") {
		t.Fatalf("form_post must not place parameters on the redirect URI: %s", body)
	}
}

// A missing or unrecognised response_type leaves no per-type default channel,
// but an explicitly requested response_mode=form_post must still be honoured for
// the error: the suite (oidcc-response-type-missing under a Form Post plan)
// expects the error in a POST body, not a query redirect.
func TestFormPostMissingResponseTypeDeliversErrorViaFormPost(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		// response_type intentionally omitted
		"response_mode": {"form_post"},
		"client_id":     {testConfClient},
		"redirect_uri":  {testRedirectURI},
		"scope":         {"openid"},
		"state":         {"s1"},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (form_post error), Location=%q", rr.Code, rr.Header().Get("Location"))
	}
	if loc := rr.Header().Get("Location"); loc != "" {
		t.Fatalf("missing response_type with form_post must not redirect, got Location=%q", loc)
	}
	body := rr.Body.String()
	for _, want := range []string{
		`method="post"`,
		`action="` + testRedirectURI + `"`,
		`name="error"`,
		`value="unsupported_response_type"`,
		`name="state"`,
		`value="s1"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("form_post missing-response_type body missing %q\nbody: %s", want, body)
		}
	}
}

// On the rejected-as-unsupported branch, a by-value request object that carries
// response_mode=form_post (the suite places it inside the object, not at top
// level) must still have its request_not_supported error delivered via form_post
// and echo the state from the object. Mirrors
// oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported
// under a Form Post plan.
func TestFormPostRequestObjectRejectionUsesObjectResponseMode(t *testing.T) {
	p := newTestPlugin(t)
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payloadJSON, _ := json.Marshal(map[string]string{
		"response_mode": "form_post",
		"state":         "obj-state",
		"scope":         "openid",
		"nonce":         "n1",
	})
	payload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	requestObject := header + "." + payload + "."

	rr := doAuthorize(t, p, url.Values{
		"response_type": {"code"},
		"client_id":     {testConfClient},
		"redirect_uri":  {testRedirectURI},
		// no top-level response_mode or state; both live inside the object
		"request": {requestObject},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (form_post error); Location=%q", rr.Code, rr.Header().Get("Location"))
	}
	if loc := rr.Header().Get("Location"); loc != "" {
		t.Fatalf("form_post request-object rejection must not redirect, got Location=%q", loc)
	}
	body := rr.Body.String()
	for _, want := range []string{
		`method="post"`,
		`action="` + testRedirectURI + `"`,
		`name="error"`,
		`value="request_not_supported"`,
		`name="state"`,
		`value="obj-state"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("form_post request-object rejection body missing %q\nbody: %s", want, body)
		}
	}
}

// A form_post request that errors after redirect_uri validation must deliver the
// error in the same response mode, i.e. as a self-submitting form, not a
// redirect (OAuth 2.0 Form Post Response Mode Section 2).
func TestFormPostErrorRendersSelfSubmittingForm(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type": {"code"},
		"response_mode": {"form_post"},
		"client_id":     {testConfClient},
		"redirect_uri":  {testRedirectURI},
		"scope":         {"profile"}, // missing openid -> invalid_scope
		"state":         {"s1"},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 for form_post error", rr.Code)
	}
	if loc := rr.Header().Get("Location"); loc != "" {
		t.Fatalf("form_post error must not redirect, got Location=%q", loc)
	}
	body := rr.Body.String()
	for _, want := range []string{
		`action="` + testRedirectURI + `"`,
		`name="error"`,
		`value="invalid_scope"`,
		`name="state"`,
		`value="s1"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("form_post error body missing %q\nbody: %s", want, body)
		}
	}
}

// --- prompt / max_age syntax (OIDC Core 1.0 §3.1.2.1) ---

func TestAuthorizePromptNoneWithoutSessionReturnsLoginRequired(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type": {"code"},
		"client_id":     {testConfClient},
		"redirect_uri":  {testRedirectURI},
		"scope":         {"openid"},
		"prompt":        {"none"},
		"state":         {"s1"},
	})
	if rr.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rr.Code)
	}
	got := locationError(t, rr.Header().Get("Location"))
	if got.Get("error") != "login_required" {
		t.Fatalf("error = %q, want login_required (OIDC Core 3.1.2.6)", got.Get("error"))
	}
}

func TestAuthorizePromptNoneCombinedIsInvalid(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type": {"code"},
		"client_id":     {testConfClient},
		"redirect_uri":  {testRedirectURI},
		"scope":         {"openid"},
		"prompt":        {"none login"},
		"state":         {"s1"},
	})
	if rr.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rr.Code)
	}
	got := locationError(t, rr.Header().Get("Location"))
	if got.Get("error") != "invalid_request" {
		t.Fatalf("error = %q, want invalid_request for prompt=none combined", got.Get("error"))
	}
}

func TestAuthorizeMalformedMaxAgeIsInvalid(t *testing.T) {
	p := newTestPlugin(t)
	for _, bad := range []string{"abc", "-5", "1.5"} {
		rr := doAuthorize(t, p, url.Values{
			"response_type": {"code"},
			"client_id":     {testConfClient},
			"redirect_uri":  {testRedirectURI},
			"scope":         {"openid"},
			"max_age":       {bad},
			"state":         {"s1"},
		})
		if rr.Code != http.StatusFound {
			t.Fatalf("max_age=%q status = %d, want 302", bad, rr.Code)
		}
		got := locationError(t, rr.Header().Get("Location"))
		if got.Get("error") != "invalid_request" {
			t.Fatalf("max_age=%q error = %q, want invalid_request", bad, got.Get("error"))
		}
	}
}

// --- PKCE enforcement for public clients (RFC 7636 §4.4.1) ---

func TestAuthorizePublicClientWithoutPKCERejected(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type": {"code"},
		"client_id":     {testPublicClient},
		"redirect_uri":  {testRedirectURI},
		"scope":         {"openid"},
		"state":         {"s1"},
	})
	if rr.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rr.Code)
	}
	got := locationError(t, rr.Header().Get("Location"))
	if got.Get("error") != "invalid_request" {
		t.Fatalf("error = %q, want invalid_request (public client must use PKCE)", got.Get("error"))
	}
}

func TestAuthorizePublicClientWithPKCEReachesLogin(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type":         {"code"},
		"client_id":             {testPublicClient},
		"redirect_uri":          {testRedirectURI},
		"scope":                 {"openid"},
		"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"},
		"state":                 {"s1"},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (login page); Location=%q", rr.Code, rr.Header().Get("Location"))
	}
	if loc := rr.Header().Get("Location"); loc != "" {
		t.Fatalf("valid public-client request must not redirect with error, got Location=%q", loc)
	}
}

func TestAuthorizeUnsupportedCodeChallengeMethodRejected(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type":         {"code"},
		"client_id":             {testConfClient},
		"redirect_uri":          {testRedirectURI},
		"scope":                 {"openid"},
		"code_challenge":        {"abc"},
		"code_challenge_method": {"S128"}, // invalid
		"state":                 {"s1"},
	})
	if rr.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rr.Code)
	}
	got := locationError(t, rr.Header().Get("Location"))
	if got.Get("error") != "invalid_request" {
		t.Fatalf("error = %q, want invalid_request for unsupported code_challenge_method", got.Get("error"))
	}
}

func TestAuthorizeConfidentialClientReachesLoginWithoutPKCE(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, url.Values{
		"response_type": {"code"},
		"client_id":     {testConfClient},
		"redirect_uri":  {testRedirectURI},
		"scope":         {"openid"},
		"state":         {"s1"},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (login page); Location=%q", rr.Code, rr.Header().Get("Location"))
	}
}

// --- auth_time propagation (OIDC Core 1.0 §2, §12.2) ---

func decodeJWTClaims(t *testing.T, token string) map[string]interface{} {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token does not have 3 segments: %q", token)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	return claims
}

func TestIssueOIDCTokensCarriesAuthorizationCodeAuthTime(t *testing.T) {
	p := newTestPlugin(t)
	authTime := time.Now().Add(-30 * time.Minute).Truncate(time.Second)
	// The subject is derived at runtime; auth_time issuance does not depend on a
	// known user, and this keeps the test free of identifier literals.
	subject := "subject-" + time.Now().Format("150405.000000000")
	authCode := &models.AuthorizationCode{}
	authCode.ClientID = testConfClient
	authCode.UserID = subject
	authCode.Scope = "openid"
	authCode.AuthTime = authTime
	resp, err := p.issueOIDCTokens(authCode)
	if err != nil {
		t.Fatalf("issueOIDCTokens: %v", err)
	}
	if resp.IDToken == "" {
		t.Fatalf("expected an ID token for the openid scope")
	}
	claims := decodeJWTClaims(t, resp.IDToken)
	at, ok := claims["auth_time"].(float64)
	if !ok {
		t.Fatalf("auth_time claim missing or not numeric: %v", claims["auth_time"])
	}
	if int64(at) != authTime.Unix() {
		t.Fatalf("auth_time = %d, want %d (must reflect authentication time, not issuance time)", int64(at), authTime.Unix())
	}
}

func TestStoreRefreshTokenPreservesAuthTime(t *testing.T) {
	p := newTestPlugin(t)
	authTime := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	token := "refresh-" + time.Now().Format("150405.000000000")
	p.mockIdP.StoreRefreshToken(token, testConfClient, testUserID, "openid", authTime, time.Now().Add(24*time.Hour))
	rt, err := p.mockIdP.ValidateRefreshToken(token, testConfClient)
	if err != nil {
		t.Fatalf("ValidateRefreshToken: %v", err)
	}
	if !rt.AuthTime.Equal(authTime) {
		t.Fatalf("refresh token AuthTime = %v, want %v (must persist for refresh-issued ID tokens)", rt.AuthTime, authTime)
	}
}

// --- The End-User a request is for (OIDC Core 1.0 Sections 3.1.2.1, 3.1.2.2, 5.5.1) ---

// signInAs posts the seeded user's credentials for the login request on page.
func signInAs(t *testing.T, p *Plugin, page, userID string) *httptest.ResponseRecorder {
	t.Helper()
	user, ok := p.mockIdP.GetUser(userID)
	if !ok {
		t.Fatalf("seeded user %q not found", userID)
	}
	form := url.Values{
		"email":            {user.Email},
		"password":         {user.Password},
		"login_request_id": {extractLoginRequestID(t, page)},
	}
	req := httptest.NewRequest(http.MethodPost, "/oidc/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	p.handleAuthorizePost(rr, req)
	return rr
}

// sessionOf signs userID in at the OP and returns the session cookies.
func sessionOf(t *testing.T, p *Plugin, userID string) []*http.Cookie {
	t.Helper()
	page := doAuthorize(t, p, authenticationRequest(nil))
	if page.Code != http.StatusOK {
		t.Fatalf("authorize status = %d, want the sign-in page", page.Code)
	}
	cookies := signInAs(t, p, page.Body.String(), userID).Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("signing %s in set no session cookie", userID)
	}
	return cookies
}

// authorizeWithSession sends an Authentication Request carrying cookies.
func authorizeWithSession(t *testing.T, p *Plugin, cookies []*http.Cookie, extra url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/oidc/authorize?"+authenticationRequest(extra).Encode(), nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rr := httptest.NewRecorder()
	p.handleAuthorize(rr, req)
	return rr
}

// idTokenFor has the OP sign an ID Token for userID at the confidential test
// client, valid for the given duration (negative for one that has expired).
func idTokenFor(t *testing.T, p *Plugin, userID string, validFor time.Duration) string {
	t.Helper()
	subject, err := p.outwardSubject(testConfClient, userID)
	if err != nil {
		t.Fatalf("outwardSubject: %v", err)
	}
	token, err := p.mockIdP.JWTService().CreateIDToken(subject, testConfClient, "", time.Now().Add(-2*time.Hour), validFor, nil)
	if err != nil {
		t.Fatalf("CreateIDToken: %v", err)
	}
	return token
}

// OpenID Connect Core 1.0 Section 3.1.2.2: "When an id_token_hint is present,
// the OP MUST validate that it was the issuer of the ID Token. The OP SHOULD
// accept ID Tokens when the RP identified by the ID Token has a current
// session or had a recent session at the OP, even when the exp time has
// passed."
func TestIDTokenHintMustBeAnIDTokenTheProviderIssued(t *testing.T) {
	p := newTestPlugin(t)

	other := newTestPlugin(t) // same Issuer Identifier, different keys
	accessToken, err := p.mockIdP.JWTService().CreateAccessToken(p.accessTokenFor(testUserID, testConfClient, "openid", nil))
	if err != nil {
		t.Fatalf("CreateAccessToken: %v", err)
	}
	refreshToken, err := p.mockIdP.JWTService().CreateRefreshToken(testUserID, testConfClient, "openid", time.Hour)
	if err != nil {
		t.Fatalf("CreateRefreshToken: %v", err)
	}
	// Signed with this OP's key, but its iss names another issuer.
	otherIssuer, err := crypto.NewJWTService(p.keySet, "https://other-op.example.com").
		CreateIDToken(testUserID, testConfClient, "", time.Now(), time.Hour, nil)
	if err != nil {
		t.Fatalf("CreateIDToken: %v", err)
	}

	refused := map[string]string{
		"not a JWT":                  "not-a-jwt",
		"signed by another key":      idTokenFor(t, other, testUserID, time.Hour),
		"an access token of this OP": accessToken,
		"a refresh token of this OP": refreshToken,
		"altered after signing":      idTokenFor(t, p, testUserID, time.Hour) + "A",
		"iss is another issuer":      otherIssuer,
		"unsecured":                  unsecuredRequestObject(t, map[string]interface{}{"iss": "https://op.example.com", "sub": testUserID, "aud": testConfClient}, ""),
	}
	for name, hint := range refused {
		rr := doAuthorize(t, p, authenticationRequest(url.Values{"id_token_hint": {hint}}))
		if rr.Code != http.StatusFound {
			t.Fatalf("%s: status = %d, want a redirect carrying the error", name, rr.Code)
		}
		got := locationError(t, rr.Header().Get("Location"))
		if got.Get("error") != "invalid_request" || got.Get("state") != "st-1" {
			t.Fatalf("%s: error = %q state = %q, want invalid_request with the state", name, got.Get("error"), got.Get("state"))
		}
	}

	// An ID Token the OP issued is accepted after its exp has passed.
	expired := idTokenFor(t, p, testUserID, -time.Hour)
	if exp, _ := decodeJWTClaims(t, expired)["exp"].(float64); int64(exp) >= time.Now().Unix() {
		t.Fatalf("the test ID Token has not expired (exp %d)", int64(exp))
	}
	if rr := doAuthorize(t, p, authenticationRequest(url.Values{"id_token_hint": {expired}})); rr.Code != http.StatusOK {
		t.Fatalf("expired ID Token of this OP: status = %d, want the sign-in page; Location=%s", rr.Code, rr.Header().Get("Location"))
	}

	// So is one signed with a key the OP has since rotated out.
	beforeRotation := idTokenFor(t, p, testUserID, time.Hour)
	if err := p.keySet.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if rr := doAuthorize(t, p, authenticationRequest(url.Values{"id_token_hint": {beforeRotation}})); rr.Code != http.StatusOK {
		t.Fatalf("ID Token signed before a key rotation: status = %d, want the sign-in page; Location=%s", rr.Code, rr.Header().Get("Location"))
	}
}

// OpenID Connect Core 1.0 Section 3.1.2.2: "When an id_token_hint is present,
// the OP MUST validate that it was the issuer of the ID Token. The OP SHOULD
// accept ID Tokens when the RP identified by the ID Token has a current
// session or had a recent session at the OP, even when the exp time has
// passed." The OP validates a hint with the key its kid names. A retired key
// is held for the lifetime of a refresh token, which is as long as the session
// that came with the ID Token can last without the Relying Party receiving a
// newer one. After that the key is gone, the OP can no longer validate that it
// issued the token, and the hint is refused.
func TestIDTokenHintIsAcceptedWhileItsSigningKeyIsHeld(t *testing.T) {
	retention, _ := crypto.RetiredKeyRetention()
	if retention < mockidp.RefreshTokenLifetime {
		t.Fatalf("a retired key is held for %s, less than the %s a refresh token lasts", retention, mockidp.RefreshTokenLifetime)
	}

	dir := t.TempDir()
	ks, err := crypto.LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateKeySet: %v", err)
	}
	hint := idTokenFor(t, newTestPluginWithKeySet(ks), testUserID, -time.Hour)
	if err := ks.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}

	held := newTestPluginWithKeySet(keystoretest.ReloadWithKeysRetired(t, dir, retention-time.Minute))
	if rr := doAuthorize(t, held, authenticationRequest(url.Values{"id_token_hint": {hint}})); rr.Code != http.StatusOK {
		t.Fatalf("signing key retired within the retention period: status = %d, want the sign-in page; Location=%s", rr.Code, rr.Header().Get("Location"))
	}

	dropped := newTestPluginWithKeySet(keystoretest.ReloadWithKeysRetired(t, dir, retention+time.Second))
	rr := doAuthorize(t, dropped, authenticationRequest(url.Values{"id_token_hint": {hint}}))
	if rr.Code != http.StatusFound {
		t.Fatalf("signing key retired before the retention period: status = %d, want a redirect carrying the error", rr.Code)
	}
	if got := locationError(t, rr.Header().Get("Location")); got.Get("error") != "invalid_request" || got.Get("state") != "st-1" {
		t.Fatalf("signing key retired before the retention period: error = %q state = %q, want invalid_request with the state", got.Get("error"), got.Get("state"))
	}
}

// OpenID Connect Core 1.0 Section 3.1.2.1, id_token_hint: "If the End-User
// identified by the ID Token is already logged in or is logged in as a result
// of the request (with the OP possibly evaluating other information beyond the
// ID Token in this decision), then the Authorization Server returns a positive
// response; otherwise, it MUST return an error, such as login_required."
// Section 3.1.2.2: "The Authorization Server MUST NOT reply with an ID Token
// or Access Token for a different user, even if they have an active session
// with the Authorization Server."
func TestIDTokenHintForAnotherEndUserGetsNoTokens(t *testing.T) {
	p := newTestPlugin(t)
	hint := url.Values{"id_token_hint": {idTokenFor(t, p, testUserID, time.Hour)}}
	with := func(extra url.Values) url.Values {
		out := url.Values{}
		for name, values := range hint {
			out[name] = values
		}
		for name, values := range extra {
			out[name] = values
		}
		return out
	}
	bob := sessionOf(t, p, "bob")
	alice := sessionOf(t, p, testUserID)

	// The End-User the hint identifies is logged in: a positive response.
	rr := authorizeWithSession(t, p, alice, with(url.Values{"prompt": {"none"}}))
	if rr.Code != http.StatusFound || redirectParam(t, rr.Header().Get("Location"), "code") == "" {
		t.Fatalf("hint for the logged-in End-User: status = %d Location = %s, want a code", rr.Code, rr.Header().Get("Location"))
	}

	// Another End-User is logged in and no interface may be shown.
	rr = authorizeWithSession(t, p, bob, with(url.Values{"prompt": {"none"}}))
	if rr.Code != http.StatusFound {
		t.Fatalf("hint for another End-User, prompt=none: status = %d, want a redirect", rr.Code)
	}
	if got := locationError(t, rr.Header().Get("Location")); got.Get("error") != "login_required" || got.Get("code") != "" {
		t.Fatalf("hint for another End-User, prompt=none: Location = %s, want login_required and no code", rr.Header().Get("Location"))
	}

	// Without prompt=none the other End-User's session does not complete the
	// request: the sign-in page is shown, where the identified End-User can
	// log in as a result of the request.
	page := authorizeWithSession(t, p, bob, with(url.Values{"max_age": {"3600"}}))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "login_request_id") {
		t.Fatalf("hint for another End-User, max_age: status = %d Location = %s, want the sign-in page", page.Code, page.Header().Get("Location"))
	}
	// The other End-User signing in is not the identified End-User logging in.
	wrong := signInAs(t, p, page.Body.String(), "bob")
	if wrong.Code != http.StatusFound {
		t.Fatalf("another End-User signs in: status = %d, want a redirect", wrong.Code)
	}
	if got := locationError(t, wrong.Header().Get("Location")); got.Get("error") != "login_required" || got.Get("code") != "" || got.Get("state") != "st-1" {
		t.Fatalf("another End-User signs in: Location = %s, want login_required with the state and no code", wrong.Header().Get("Location"))
	}
	if cookies := wrong.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("a failed authentication established a session: %v", cookies)
	}

	// The identified End-User signing in is.
	page = authorizeWithSession(t, p, bob, with(url.Values{"max_age": {"3600"}}))
	right := signInAs(t, p, page.Body.String(), testUserID)
	code := redirectParam(t, right.Header().Get("Location"), "code")
	if right.Code != http.StatusFound || code == "" {
		t.Fatalf("the identified End-User signs in: status = %d Location = %s, want a code", right.Code, right.Header().Get("Location"))
	}
	client, _ := p.mockIdP.GetClient(testConfClient)
	tokens := postTokenForm(t, p, url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {testRedirectURI},
	}, testConfClient, client.Secret)
	if tokens.Code != http.StatusOK {
		t.Fatalf("token status = %d; body=%s", tokens.Code, tokens.Body.String())
	}
	idToken, _ := decodeJSONObject(t, tokens.Body.Bytes())["id_token"].(string)
	if sub := decodeJWTClaims(t, idToken)["sub"]; sub != decodeJWTClaims(t, hint.Get("id_token_hint"))["sub"] {
		t.Fatalf("ID Token sub = %v, want the sub of the id_token_hint", sub)
	}
}

// OpenID Connect Core 1.0 Section 5.5.1: "If the Claim was sub, a mismatch
// MUST cause the authentication to fail, as described in Section 3.1.2.2."
// Section 3.1.2.2: "If the sub (subject) Claim is requested with a specific
// value for the ID Token, the Authorization Server MUST only send a positive
// response if the End-User identified by that sub value has an active session
// with the Authorization Server or has been Authenticated as a result of the
// request."
func TestRequestedSubValueMustBeTheEndUser(t *testing.T) {
	for _, member := range []string{"id_token", "userinfo"} {
		t.Run(member, func(t *testing.T) {
			p := newTestPlugin(t)
			subject, err := p.outwardSubject(testConfClient, testUserID)
			if err != nil {
				t.Fatalf("outwardSubject: %v", err)
			}
			request, err := json.Marshal(map[string]interface{}{member: map[string]interface{}{"sub": map[string]interface{}{"value": subject}}})
			if err != nil {
				t.Fatalf("marshal claims: %v", err)
			}
			claims := url.Values{"claims": {string(request)}}
			bob := sessionOf(t, p, "bob")
			alice := sessionOf(t, p, testUserID)

			rr := authorizeWithSession(t, p, bob, url.Values{"claims": claims["claims"], "prompt": {"none"}})
			if got := locationError(t, rr.Header().Get("Location")); rr.Code != http.StatusFound || got.Get("error") != "login_required" || got.Get("code") != "" {
				t.Fatalf("another End-User's session: status = %d Location = %s, want login_required", rr.Code, rr.Header().Get("Location"))
			}
			rr = authorizeWithSession(t, p, alice, url.Values{"claims": claims["claims"], "prompt": {"none"}})
			if rr.Code != http.StatusFound || redirectParam(t, rr.Header().Get("Location"), "code") == "" {
				t.Fatalf("the requested End-User's session: status = %d Location = %s, want a code", rr.Code, rr.Header().Get("Location"))
			}

			page := doAuthorize(t, p, authenticationRequest(claims))
			wrong := signInAs(t, p, page.Body.String(), "bob")
			if got := locationError(t, wrong.Header().Get("Location")); wrong.Code != http.StatusFound || got.Get("error") != "login_required" || got.Get("code") != "" {
				t.Fatalf("another End-User signs in: status = %d Location = %s, want login_required", wrong.Code, wrong.Header().Get("Location"))
			}
			page = doAuthorize(t, p, authenticationRequest(claims))
			right := signInAs(t, p, page.Body.String(), testUserID)
			if right.Code != http.StatusFound || redirectParam(t, right.Header().Get("Location"), "code") == "" {
				t.Fatalf("the requested End-User signs in: status = %d Location = %s, want a code", right.Code, right.Header().Get("Location"))
			}
		})
	}
}

// OpenID Connect Core 1.0 Section 5.5.1.1: "If this is an Essential Claim and
// the requirement cannot be met, then the Authorization Server MUST treat that
// outcome as a failed authentication attempt." and "If the Claim is not
// Essential and a requested value cannot be provided, the Authorization Server
// SHOULD return the session's current acr as the value of the acr Claim."
func TestEssentialACRThatCannotBeMetFailsTheAuthentication(t *testing.T) {
	p := newTestPlugin(t)

	for name, claims := range map[string]string{
		"values": `{"id_token":{"acr":{"essential":true,"values":["urn:example:acr:hardware-key","urn:example:acr:two-factor"]}}}`,
		"value":  `{"id_token":{"acr":{"essential":true,"value":"urn:example:acr:two-factor"}}}`,
	} {
		rr := doAuthorize(t, p, authenticationRequest(url.Values{"claims": {claims}}))
		if rr.Code != http.StatusFound {
			t.Fatalf("%s: status = %d, want a redirect carrying the error", name, rr.Code)
		}
		got := locationError(t, rr.Header().Get("Location"))
		if got.Get("error") != "access_denied" || got.Get("state") != "st-1" || got.Get("code") != "" {
			t.Fatalf("%s: Location = %s, want access_denied with the state and no code", name, rr.Header().Get("Location"))
		}
	}

	// The Authentication Context Class the OP performs satisfies the request.
	met, err := json.Marshal(map[string]interface{}{"id_token": map[string]interface{}{"acr": map[string]interface{}{
		"essential": true, "values": []string{"urn:example:acr:two-factor", acrSingleFactorLogin},
	}}})
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	tokens := codeFlow(t, p, url.Values{"claims": {string(met)}})
	if acr := decodeJWTClaims(t, tokens["id_token"].(string))["acr"]; acr != acrSingleFactorLogin {
		t.Fatalf("acr = %v, want %s", acr, acrSingleFactorLogin)
	}

	// Requested as a Voluntary Claim, a value the OP cannot provide is no
	// error and the ID Token carries the acr of the authentication performed.
	tokens = codeFlow(t, p, url.Values{"claims": {`{"id_token":{"acr":{"values":["urn:example:acr:two-factor"]}}}`}})
	if acr := decodeJWTClaims(t, tokens["id_token"].(string))["acr"]; acr != acrSingleFactorLogin {
		t.Fatalf("voluntary acr = %v, want %s", acr, acrSingleFactorLogin)
	}
}

// OpenID Connect Core 1.0 Section 5.5.1, value: "When the Claim value does not
// match the requested value, the Claim is not included in the response." and
// "The member values MUST be one of the following": null or a JSON object.
func TestRequestedClaimValueThatDoesNotMatchIsNotReturned(t *testing.T) {
	p := newTestPlugin(t)
	alice, _ := p.mockIdP.GetUser(testUserID)
	request := func(member string, claim map[string]interface{}) string {
		raw, err := json.Marshal(map[string]interface{}{member: map[string]interface{}{"email": claim}})
		if err != nil {
			t.Fatalf("marshal claims: %v", err)
		}
		return string(raw)
	}

	tokens := codeFlow(t, p, url.Values{"claims": {request("id_token", map[string]interface{}{"value": alice.Email})}})
	if email := decodeJWTClaims(t, tokens["id_token"].(string))["email"]; email != alice.Email {
		t.Fatalf("matching value: ID Token email = %v, want %q", email, alice.Email)
	}
	tokens = codeFlow(t, p, url.Values{"claims": {request("id_token", map[string]interface{}{"values": []string{"nobody@example.com", alice.Email}})}})
	if email := decodeJWTClaims(t, tokens["id_token"].(string))["email"]; email != alice.Email {
		t.Fatalf("one of the values matches: ID Token email = %v, want %q", email, alice.Email)
	}
	tokens = codeFlow(t, p, url.Values{"claims": {request("id_token", map[string]interface{}{"essential": true, "value": "nobody@example.com"})}})
	if email, present := decodeJWTClaims(t, tokens["id_token"].(string))["email"]; present {
		t.Fatalf("value does not match: the ID Token carries email %v", email)
	}

	// The same holds for a Claim requested from the UserInfo Endpoint.
	userInfoEmail := func(claims string) (interface{}, bool) {
		tokens := codeFlow(t, p, url.Values{"claims": {claims}})
		req := httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+tokens["access_token"].(string))
		rr := httptest.NewRecorder()
		p.handleUserInfo(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("UserInfo status = %d; body=%s", rr.Code, rr.Body.String())
		}
		email, present := decodeJSONObject(t, rr.Body.Bytes())["email"]
		return email, present
	}
	if email, _ := userInfoEmail(request("userinfo", map[string]interface{}{"value": alice.Email})); email != alice.Email {
		t.Fatalf("matching value: UserInfo email = %v, want %q", email, alice.Email)
	}
	if email, present := userInfoEmail(request("userinfo", map[string]interface{}{"value": "nobody@example.com"})); present {
		t.Fatalf("value does not match: UserInfo returned email %v", email)
	}

	// A member value that is neither null nor a JSON object is malformed.
	rr := doAuthorize(t, p, authenticationRequest(url.Values{"claims": {`{"id_token":{"email":true}}`}}))
	if got := locationError(t, rr.Header().Get("Location")); rr.Code != http.StatusFound || got.Get("error") != "invalid_request" {
		t.Fatalf("member value true: status = %d Location = %s, want invalid_request", rr.Code, rr.Header().Get("Location"))
	}
}

// OpenID Connect Core 1.0 Section 3.1.2.1, prompt=select_account: "The
// Authorization Server SHOULD prompt the End-User to select a user account."
func TestPromptSelectAccountIsNotCompletedFromASessionAlone(t *testing.T) {
	p := newTestPlugin(t)
	cookies := sessionOf(t, p, testUserID)

	// The session alone completes a max_age request, which is what makes the
	// select_account case below a check.
	if rr := authorizeWithSession(t, p, cookies, url.Values{"max_age": {"3600"}}); rr.Code != http.StatusFound {
		t.Fatalf("max_age within the session's age: status = %d, want a redirect with the code", rr.Code)
	}
	rr := authorizeWithSession(t, p, cookies, url.Values{"max_age": {"3600"}, "prompt": {"select_account"}})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "login_request_id") {
		t.Fatalf("prompt=select_account: status = %d, want the sign-in page where the End-User chooses an account", rr.Code)
	}
	// The End-User can choose an account other than the session's.
	other := signInAs(t, p, rr.Body.String(), "bob")
	if other.Code != http.StatusFound || redirectParam(t, other.Header().Get("Location"), "code") == "" {
		t.Fatalf("choosing another account: status = %d Location = %s, want a code", other.Code, other.Header().Get("Location"))
	}
}

// A request_uri the pushed authorization request endpoint issued is the only
// source of the parameters the server uses to carry a pushed request's state.
// Sent by a client they are unrecognized request parameters (RFC 6749 Section
// 3.1: "The authorization server MUST ignore unrecognized request
// parameters."), so they cannot stand in for a pushed request, which RFC 9126
// Section 5 requires of every OID4VCI authorization request here.
func TestClientSentInternalParametersAreIgnored(t *testing.T) {
	p := newTestPlugin(t)
	registerConfClients(t, p)

	rr := doAuthorize(t, p, url.Values{
		"response_type":         {"code"},
		"scope":                 {"vc:university_degree_haip"},
		"client_id":             {confClientA},
		"redirect_uri":          {suiteURI},
		"state":                 {"st-1"},
		"code_challenge":        {"0123456789012345678901234567890123456789012"},
		"code_challenge_method": {"S256"},
		"_ps_par_request_uri":   {"urn:ietf:params:oauth:request_uri:made-up-by-the-client"},
		"_ps_dpop_jkt":          {"made-up-by-the-client"},
		"_ps_issuer_state":      {"made-up-by-the-client"},
	})
	if rr.Code != http.StatusFound {
		t.Fatalf("status = %d, want a redirect carrying the error; body=%s", rr.Code, rr.Body.String())
	}
	got := locationError(t, rr.Header().Get("Location"))
	if got.Get("error") != "invalid_request" || !strings.Contains(got.Get("error_description"), "pushed authorization requests are required") {
		t.Fatalf("Location = %s, want the request refused for not being pushed", rr.Header().Get("Location"))
	}

	// On an OpenID Connect request the same names change nothing: the code is
	// not bound to a DPoP key the client merely named.
	page := doAuthorize(t, p, authenticationRequest(url.Values{"_ps_dpop_jkt": {"made-up-by-the-client"}, "_ps_par_request_uri": {"made-up"}}))
	if page.Code != http.StatusOK {
		t.Fatalf("status = %d, want the sign-in page", page.Code)
	}
	code := redirectParam(t, signIn(t, p, page.Body.String()).Header().Get("Location"), "code")
	stored, ok := p.mockIdP.GetAuthorizationCode(code)
	if !ok {
		t.Fatal("the authorization code is not stored")
	}
	if stored.DPoPJKT != "" {
		t.Fatalf("the authorization code is bound to %q, a value the client sent as a parameter", stored.DPoPJKT)
	}
}
