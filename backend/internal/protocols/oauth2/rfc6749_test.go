package oauth2

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	internalcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
)

// The tests in this file are the evidence for the RFC 6749 rows of the
// requirement registry (backend/internal/conformance/vc-requirements.yaml).
// Each one drives the mounted /oauth2 routes over HTTP.

const (
	rfc6749RedirectURI        = "http://localhost:3000/callback"
	rfc6749ConfidentialClient = "rfc6749-confidential"
	rfc6749ConfidentialSecret = "rfc6749-confidential-secret"
)

// registerConfidentialCodeClient registers a confidential client that uses
// the authorization code and refresh token grants.
func registerConfidentialCodeClient(t *testing.T, server *oauthAssertionTestServer) {
	t.Helper()
	server.idp.RegisterClient(&models.Client{
		ID:           rfc6749ConfidentialClient,
		Secret:       rfc6749ConfidentialSecret,
		Name:         "RFC 6749 confidential client",
		RedirectURIs: []string{rfc6749RedirectURI},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
		Scopes:       []string{"openid", "profile", "email"},
	})
}

// codeRequest is an authorization request for the code grant with the given
// overrides. A nil override removes the parameter.
func codeRequest(clientID string, overrides url.Values) url.Values {
	query := url.Values{
		"response_type": {"code"},
		"client_id":     {clientID},
		"redirect_uri":  {rfc6749RedirectURI},
		"scope":         {"profile"},
		"state":         {"csrf-state"},
	}
	for name, values := range overrides {
		if values == nil {
			delete(query, name)
			continue
		}
		query[name] = values
	}
	return query
}

// signInPageRequestID returns the login_request_id of a sign-in page.
func signInPageRequestID(t *testing.T, page string) string {
	t.Helper()
	const marker = `name="login_request_id" value="`
	start := strings.Index(page, marker)
	if start < 0 {
		t.Fatalf("no sign-in form in: %s", page)
	}
	rest := page[start+len(marker):]
	end := strings.Index(rest, `"`)
	if end <= 0 {
		t.Fatal("login_request_id not terminated")
	}
	return rest[:end]
}

// postSignIn submits the sign-in form and returns the response without
// following a redirect.
func postSignIn(t *testing.T, server *oauthAssertionTestServer, loginRequestID, email, password string) (int, string, string) {
	t.Helper()
	form := url.Values{
		"login_request_id": {loginRequestID},
		"email":            {email},
		"password":         {password},
	}
	request, err := http.NewRequest(http.MethodPost, server.server.URL+"/oauth2/authorize", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := noRedirectClient().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, response.Header.Get("Location"), string(body)
}

// authorizeAs sends the authorization request, signs in as alice, and returns
// the redirection the authorization server answers with.
func authorizeAs(t *testing.T, server *oauthAssertionTestServer, query url.Values) *url.URL {
	t.Helper()
	status, location, page := getAuthorize(t, server.server.URL, query)
	if status != http.StatusOK {
		t.Fatalf("authorize status = %d, Location = %q, body = %s", status, location, page)
	}
	email, password := demoUserCredentials(t, server, "alice")
	status, location, body := postSignIn(t, server, signInPageRequestID(t, page), email, password)
	if status != http.StatusFound {
		t.Fatalf("sign-in status = %d, body = %s", status, body)
	}
	redirect, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	return redirect
}

// authorizationCodeFor runs the authorization request to the end and returns
// the authorization code.
func authorizationCodeFor(t *testing.T, server *oauthAssertionTestServer, query url.Values) string {
	t.Helper()
	redirect := authorizeAs(t, server, query)
	code := redirect.Query().Get("code")
	if code == "" {
		t.Fatalf("no code in %s", redirect)
	}
	return code
}

// tokenRequest posts form to the token endpoint.
func tokenRequest(t *testing.T, server *oauthAssertionTestServer, form url.Values, configure func(*http.Request)) (int, map[string]interface{}, http.Header) {
	t.Helper()
	return postWithClientAuth(t, server.server.URL+"/oauth2/token", form, configure)
}

// codeGrant is the access token request that redeems code.
func codeGrant(clientID, code string) url.Values {
	return url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {rfc6749RedirectURI},
		"client_id":    {clientID},
	}
}

// confidentialTokens redeems an authorization code as the confidential test
// client and returns the token response.
func confidentialTokens(t *testing.T, server *oauthAssertionTestServer, scope string) map[string]interface{} {
	t.Helper()
	code := authorizationCodeFor(t, server, codeRequest(rfc6749ConfidentialClient, url.Values{"scope": {scope}}))
	form := codeGrant(rfc6749ConfidentialClient, code)
	form.Del("client_id")
	status, body, _ := tokenRequest(t, server, form, basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	if status != http.StatusOK {
		t.Fatalf("token status = %d, body = %#v", status, body)
	}
	return body
}

func wantOAuthError(t *testing.T, name string, status int, body map[string]interface{}, wantStatus int, wantError string) {
	t.Helper()
	if status != wantStatus || body["error"] != wantError {
		t.Fatalf("%s: status = %d, body = %#v, want %d %s", name, status, body, wantStatus, wantError)
	}
}

// inErrorSet reports whether every character of value is in the set RFC 6749
// gives for "error" and "error_description": %x20-21 / %x23-5B / %x5D-7E.
func inErrorSet(value string) bool {
	for _, c := range []byte(value) {
		if c < 0x20 || c > 0x7E || c == 0x22 || c == 0x5C {
			return false
		}
	}
	return true
}

// RFC 6749 Section 3.1: "The authorization server MUST support the use of the
// HTTP "GET" method [RFC2616] for the authorization endpoint and MAY support
// the use of the "POST" method as well."
func TestAuthorizationEndpointSupportsGET(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	status, location, page := getAuthorize(t, server.server.URL, codeRequest("public-app", nil))
	if status != http.StatusOK || location != "" {
		t.Fatalf("GET /oauth2/authorize: status = %d, Location = %q", status, location)
	}
	if signInPageRequestID(t, page) == "" {
		t.Fatal("GET did not start the authorization request")
	}
}

// RFC 6749 Section 3.1: "The authorization server MUST first verify the
// identity of the resource owner."
func TestAuthorizationCodeIsIssuedOnlyAfterResourceOwnerAuthentication(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	status, location, page := getAuthorize(t, server.server.URL, codeRequest("public-app", nil))
	if status != http.StatusOK || location != "" {
		t.Fatalf("the authorization request was answered before any sign-in: status = %d, Location = %q", status, location)
	}
	loginRequestID := signInPageRequestID(t, page)
	email, password := demoUserCredentials(t, server, "alice")

	status, location, body := postSignIn(t, server, loginRequestID, email, password+"-wrong")
	if status != http.StatusOK || location != "" || !strings.Contains(body, "Invalid email or password") {
		t.Fatalf("wrong password: status = %d, Location = %q", status, location)
	}
	status, location, _ = postSignIn(t, server, "not-a-login-request", email, password)
	if status == http.StatusFound || location != "" {
		t.Fatalf("a sign-in with no authorization request behind it was redirected to %q", location)
	}

	status, location, _ = postSignIn(t, server, loginRequestID, email, password)
	redirect, err := url.Parse(location)
	if err != nil || status != http.StatusFound || redirect.Query().Get("code") == "" {
		t.Fatalf("correct password: status = %d, Location = %q", status, location)
	}
}

// RFC 6749 Section 3.1: "Parameters sent without a value MUST be treated as
// if they were omitted from the request."
func TestAuthorizationEndpointTreatsEmptyParametersAsOmitted(t *testing.T) {
	server := newOAuthAssertionTestServer(t)

	// state, scope, code_challenge and code_challenge_method sent empty give
	// the response an omitted state gets, the client's default scope, and a
	// code with no code_challenge bound to it.
	redirect := authorizeAs(t, server, codeRequest("public-app", url.Values{
		"state":                 {""},
		"scope":                 {""},
		"code_challenge":        {""},
		"code_challenge_method": {""},
	}))
	if redirect.Query().Has("state") {
		t.Fatalf("an empty state was returned: %s", redirect)
	}
	code := redirect.Query().Get("code")
	stored, ok := server.idp.GetAuthorizationCode(code)
	if !ok || stored.CodeChallenge != "" {
		t.Fatalf("stored code = %#v, want no code_challenge", stored)
	}
	status, body, _ := tokenRequest(t, server, codeGrant("public-app", code), nil)
	if status != http.StatusOK || body["scope"] != "openid profile email" {
		t.Fatalf("token status = %d, body = %#v, want the default scope", status, body)
	}

	// An empty response_type is a missing response_type (Section 3.1.1).
	status, location, _ := getAuthorize(t, server.server.URL, codeRequest("public-app", url.Values{"response_type": {""}}))
	redirect, err := url.Parse(location)
	if err != nil || status != http.StatusFound || redirect.Query().Get("error") != "invalid_request" {
		t.Fatalf("empty response_type: status = %d, Location = %q", status, location)
	}

	// An empty redirect_uri or client_id is a missing one: no redirect.
	for _, name := range []string{"redirect_uri", "client_id"} {
		status, location, _ := getAuthorize(t, server.server.URL, codeRequest("public-app", url.Values{name: {""}}))
		if status != http.StatusBadRequest || location != "" {
			t.Fatalf("empty %s: status = %d, Location = %q", name, status, location)
		}
	}
}

// RFC 6749 Section 3.1: "The authorization server MUST ignore unrecognized
// request parameters."
func TestAuthorizationEndpointIgnoresUnrecognizedParameters(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	redirect := authorizeAs(t, server, codeRequest("public-app", url.Values{
		"not_a_parameter":   {"value"},
		"repeated_unknown":  {"one", "two"},
		"x-vendor-tracking": {""},
	}))
	if redirect.Query().Get("code") == "" || redirect.Query().Get("state") != "csrf-state" {
		t.Fatalf("Location = %s, want a code and the state", redirect)
	}
}

// RFC 6749 Section 3.1: "Request and response parameters MUST NOT be included
// more than once." Section 4.1.2.1 gives invalid_request for a request that
// "includes a parameter more than once".
func TestAuthorizationEndpointRefusesRepeatedParameters(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	for name, values := range map[string][]string{
		"response_type":         {"code", "code"},
		"scope":                 {"profile", "email"},
		"state":                 {"one", "two"},
		"code_challenge":        {challenge, challenge},
		"code_challenge_method": {"S256", "S256"},
	} {
		query := codeRequest("public-app", url.Values{"code_challenge": {challenge}, "code_challenge_method": {"S256"}})
		query[name] = values
		status, location, _ := getAuthorize(t, server.server.URL, query)
		redirect, err := url.Parse(location)
		if err != nil || status != http.StatusFound || !strings.HasPrefix(location, rfc6749RedirectURI+"?") {
			t.Fatalf("repeated %s: status = %d, Location = %q", name, status, location)
		}
		if redirect.Query().Get("error") != "invalid_request" || redirect.Query().Has("code") {
			t.Fatalf("repeated %s: Location = %s, want invalid_request", name, location)
		}
		// With two state values there is no exact value to return.
		if wantState := name != "state"; redirect.Query().Has("state") != wantState {
			t.Fatalf("repeated %s: Location = %s, state present = %t", name, location, !wantState)
		}
	}

	// A repeated client_id or redirect_uri leaves nothing to redirect to.
	for _, name := range []string{"client_id", "redirect_uri"} {
		query := codeRequest("public-app", nil)
		query[name] = append(query[name], query[name][0])
		status, location, body := getAuthorize(t, server.server.URL, query)
		if status != http.StatusBadRequest || location != "" || !strings.Contains(body, "invalid_request") {
			t.Fatalf("repeated %s: status = %d, Location = %q, body = %s", name, status, location, body)
		}
	}

	// The implicit grant reports the same error in the fragment.
	query := codeRequest("public-app", url.Values{"response_type": {"token"}, "scope": {"profile", "email"}})
	_, location, _ := getAuthorize(t, server.server.URL, query)
	if !strings.HasPrefix(location, rfc6749RedirectURI+"#") || !strings.Contains(location, "error=invalid_request") {
		t.Fatalf("repeated scope, implicit: Location = %q", location)
	}

	// Response parameters: each appears once.
	redirect := authorizeAs(t, server, codeRequest("public-app", nil))
	for name, values := range redirect.Query() {
		if len(values) != 1 {
			t.Fatalf("response parameter %s appears %d times in %s", name, len(values), redirect)
		}
	}
}

// RFC 6749 Section 3.1.2.3: "When a redirection URI is included in an
// authorization request, the authorization server MUST compare and match the
// value received against at least one of the registered redirection URIs (or
// URI components) as defined in [RFC3986] Section 6, if any redirection URIs
// were registered. If the client registration included the full redirection
// URI, the authorization server MUST compare the two URIs using simple string
// comparison as defined in [RFC3986] Section 6.2.1."
//
// Section 10.6: "If a redirection URI is provided in the request, the
// authorization server MUST validate it against the registered value."
func TestRedirectURIIsMatchedByExactStringComparison(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	for _, responseType := range []string{"code", "token"} {
		// Each of these is the registered URI under some URI normalization
		// (RFC 3986 Section 6.2.2 and 6.2.3) or a URI it is a prefix of.
		// Simple string comparison matches none of them.
		for _, redirectURI := range []string{
			"http://LOCALHOST:3000/callback",
			"HTTP://localhost:3000/callback",
			"http://localhost:3000/callback/",
			"http://localhost:3000/callback?next=1",
			"http://localhost:3000/callback#fragment",
			"http://localhost:3000/Callback",
			"http://localhost:3000/./callback",
			"http://localhost:3000/%63allback",
			"http://localhost:3000",
			"http://localhost:3000/callback/extra",
			"http://localhost:03000/callback",
		} {
			status, location, _ := getAuthorize(t, server.server.URL, codeRequest("public-app", url.Values{
				"response_type": {responseType},
				"redirect_uri":  {redirectURI},
			}))
			if status != http.StatusBadRequest || location != "" {
				t.Fatalf("%s %s: status = %d, Location = %q, want a refusal with no redirect", responseType, redirectURI, status, location)
			}
		}
		status, location, _ := getAuthorize(t, server.server.URL, codeRequest("public-app", url.Values{"response_type": {responseType}}))
		if status != http.StatusOK || location != "" {
			t.Fatalf("%s, registered redirect_uri: status = %d, Location = %q", responseType, status, location)
		}
	}
}

// RFC 6749 Section 10.6: "The authorization server MUST require public
// clients and SHOULD require confidential clients to register their
// redirection URIs."
func TestClientsWithoutARegisteredRedirectionURIAreNotRedirected(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	server.idp.RegisterClient(&models.Client{
		ID:         "public-no-redirect",
		Public:     true,
		GrantTypes: []string{"authorization_code", "implicit"},
		Scopes:     []string{"profile"},
	})
	server.idp.RegisterClient(&models.Client{
		ID:         "confidential-no-redirect",
		Secret:     "confidential-no-redirect-secret",
		GrantTypes: []string{"authorization_code"},
		Scopes:     []string{"profile"},
	})

	// With nothing registered, no redirect_uri is acceptable: the one in the
	// request is not trusted, and there is none to fall back on.
	for _, clientID := range []string{"public-no-redirect", "confidential-no-redirect"} {
		for _, responseType := range []string{"code", "token"} {
			for name, redirectURI := range map[string][]string{"sent": {rfc6749RedirectURI}, "omitted": nil} {
				status, location, body := getAuthorize(t, server.server.URL, codeRequest(clientID, url.Values{
					"response_type": {responseType},
					"redirect_uri":  redirectURI,
				}))
				if status != http.StatusBadRequest || location != "" || strings.Contains(body, "login_request_id") {
					t.Fatalf("%s, %s, redirect_uri %s: status = %d, Location = %q", clientID, responseType, name, status, location)
				}
			}
		}
	}
}

// RFC 6749 Section 3.1.2.4: "If an authorization request fails validation due
// to a missing, invalid, or mismatching redirection URI, the authorization
// server SHOULD inform the resource owner of the error and MUST NOT
// automatically redirect the user-agent to the invalid redirection URI."
//
// Section 4.1.2.1: "If the request fails due to a missing, invalid, or
// mismatching redirection URI, or if the client identifier is missing or
// invalid, the authorization server SHOULD inform the resource owner of the
// error and MUST NOT automatically redirect the user-agent to the invalid
// redirection URI."
func TestAuthorizationRequestWithBadClientOrRedirectURIIsNotRedirected(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	for name, overrides := range map[string]url.Values{
		"missing redirect_uri":      {"redirect_uri": nil},
		"mismatching redirect_uri":  {"redirect_uri": {"https://attacker.example/callback"}},
		"invalid redirect_uri":      {"redirect_uri": {"not a uri"}},
		"relative redirect_uri":     {"redirect_uri": {"/callback"}},
		"missing client_id":         {"client_id": nil},
		"unknown client_id":         {"client_id": {"no-such-client"}},
		"another client's redirect": {"client_id": {"machine-client"}},
	} {
		request, err := http.NewRequest(http.MethodGet, server.server.URL+"/oauth2/authorize", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.URL.RawQuery = codeRequest("public-app", overrides).Encode()
		response, err := noRedirectClient().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusBadRequest || response.Header.Get("Location") != "" {
			t.Fatalf("%s: status = %d, Location = %q, want no redirect", name, response.StatusCode, response.Header.Get("Location"))
		}
		// The resource owner is told what failed.
		var body map[string]interface{}
		if err := json.Unmarshal(raw, &body); err != nil || body["error"] == nil || body["error_description"] == nil {
			t.Fatalf("%s: body = %s, want the error shown to the resource owner", name, raw)
		}
	}
}

// RFC 6749 Sections 4.1.2 and 4.2.2: "state REQUIRED if the "state" parameter
// was present in the client authorization request. The exact value received
// from the client." Section 4.1.2.1 says the same of the error response.
func TestAuthorizationResponseReturnsTheExactState(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	const state = `a b+c&d=e/%20?#"<é>`

	// Authorization code response.
	redirect := authorizeAs(t, server, codeRequest("public-app", url.Values{"state": {state}}))
	if got := redirect.Query()["state"]; len(got) != 1 || got[0] != state || redirect.Query().Get("code") == "" {
		t.Fatalf("code response state = %q, want %q", got, state)
	}

	// Authorization code error response.
	_, location, _ := getAuthorize(t, server.server.URL, codeRequest("public-app", url.Values{"state": {state}, "scope": {"not-registered"}}))
	redirect, err := url.Parse(location)
	if err != nil || redirect.Query().Get("error") != "invalid_scope" {
		t.Fatalf("error response Location = %q", location)
	}
	if got := redirect.Query()["state"]; len(got) != 1 || got[0] != state {
		t.Fatalf("error response state = %q, want %q", got, state)
	}

	// Implicit grant response, in the fragment.
	redirect = authorizeAs(t, server, codeRequest("public-app", url.Values{"response_type": {"token"}, "state": {state}}))
	fragment, err := url.ParseQuery(redirect.EscapedFragment())
	if err != nil || fragment.Get("access_token") == "" {
		t.Fatalf("implicit response = %s", redirect)
	}
	if got := fragment["state"]; len(got) != 1 || got[0] != state {
		t.Fatalf("implicit response state = %q, want %q", got, state)
	}

	// No state in the request, none in the response.
	redirect = authorizeAs(t, server, codeRequest("public-app", url.Values{"state": nil}))
	if redirect.Query().Has("state") {
		t.Fatalf("state returned without one in the request: %s", redirect)
	}
}

// RFC 6749 Section 4.1.2.1: "Values for the "error" parameter MUST NOT
// include characters outside the set %x20-21 / %x23-5B / %x5D-7E." and
// "Values for the "error_description" parameter MUST NOT include characters
// outside the set %x20-21 / %x23-5B / %x5D-7E."
func TestAuthorizationErrorParametersUseTheAllowedCharacters(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)
	const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	seen := map[string]bool{}
	for name, query := range map[string]url.Values{
		"missing response_type":      codeRequest("public-app", url.Values{"response_type": nil}),
		"unsupported response_type":  codeRequest("public-app", url.Values{"response_type": {`"quoted" \ <type>`}}),
		"repeated parameter":         codeRequest("public-app", url.Values{"scope": {"profile", "email"}}),
		"invalid scope":              codeRequest("public-app", url.Values{"scope": {`"é"`}}),
		"plain code challenge":       codeRequest("public-app", url.Values{"code_challenge": {challenge}, "code_challenge_method": {"plain"}}),
		"absent challenge method":    codeRequest("public-app", url.Values{"code_challenge": {challenge}}),
		"malformed code challenge":   codeRequest("public-app", url.Values{"code_challenge": {`"short"`}, "code_challenge_method": {"S256"}}),
		"unknown resource":           codeRequest("public-app", url.Values{"resource": {`https://other.example/"é"`}}),
		"resource with a fragment":   codeRequest("public-app", url.Values{"resource": {"https://other.example/#f"}}),
		"scope of another resource":  codeRequest("public-app", url.Values{"resource": {server.server.URL}}),
		"implicit, confidential":     codeRequest(rfc6749ConfidentialClient, url.Values{"response_type": {"token"}}),
		"implicit, invalid scope":    codeRequest("public-app", url.Values{"response_type": {"token"}, "scope": {"é"}}),
		"implicit, unknown resource": codeRequest("public-app", url.Values{"response_type": {"token"}, "resource": {"https://other.example/"}}),
	} {
		status, location, body := getAuthorize(t, server.server.URL, query)
		redirect, err := url.Parse(location)
		if err != nil || status != http.StatusFound {
			t.Fatalf("%s: status = %d, Location = %q, body = %s", name, status, location, body)
		}
		parameters := redirect.Query()
		if redirect.Fragment != "" {
			if parameters, err = url.ParseQuery(redirect.EscapedFragment()); err != nil {
				t.Fatal(err)
			}
		}
		errorCode, description := parameters.Get("error"), parameters.Get("error_description")
		if errorCode == "" || description == "" {
			t.Fatalf("%s: no error in %s", name, location)
		}
		if !inErrorSet(errorCode) {
			t.Errorf("%s: error %q has a character outside %%x20-21 / %%x23-5B / %%x5D-7E", name, errorCode)
		}
		if !inErrorSet(description) {
			t.Errorf("%s: error_description %q has a character outside %%x20-21 / %%x23-5B / %%x5D-7E", name, description)
		}
		seen[errorCode] = true
	}
	for _, errorCode := range []string{"invalid_request", "unsupported_response_type", "invalid_scope", "unauthorized_client", "invalid_target"} {
		if !seen[errorCode] {
			t.Errorf("no request produced %s", errorCode)
		}
	}
}

// RFC 6749 Section 10.14: "The authorization server and client MUST sanitize
// (and validate when possible) any value received -- in particular, the value
// of the "state" and "redirect_uri" parameters."
func TestSignInPageEscapesReceivedValues(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	// Every character here is legal in a scope-token (RFC 6749 Section 3.3:
	// %x21 / %x23-5B / %x5D-7E), so a client can register and request it.
	const scope = "<script>alert(1)</script>"
	const name = `<img src=x onerror=alert(1)>"&`
	server.idp.RegisterClient(&models.Client{
		ID:           "markup-client",
		Name:         name,
		Public:       true,
		RedirectURIs: []string{rfc6749RedirectURI},
		GrantTypes:   []string{"authorization_code", "implicit"},
		Scopes:       []string{scope},
	})

	for _, responseType := range []string{"code", "token"} {
		status, _, page := getAuthorize(t, server.server.URL, codeRequest("markup-client", url.Values{
			"response_type": {responseType},
			"scope":         {scope},
			"state":         {`"><script>alert(2)</script>`},
		}))
		if status != http.StatusOK {
			t.Fatalf("%s: status = %d, body = %s", responseType, status, page)
		}
		for _, markup := range []string{scope, "<img src=x", "alert(2)"} {
			if strings.Contains(page, markup) {
				t.Fatalf("%s: the sign-in page contains %q unescaped", responseType, markup)
			}
		}
		if !strings.Contains(page, "&lt;script&gt;alert(1)&lt;/script&gt;") || !strings.Contains(page, "&lt;img src=x onerror=alert(1)&gt;") {
			t.Fatalf("%s: the sign-in page does not show the escaped scope and client name", responseType)
		}
	}

	// A redirect_uri is validated before anything is sent to it, and the
	// state comes back percent-encoded in the Location header.
	redirect := authorizeAs(t, server, codeRequest("markup-client", url.Values{"scope": {scope}, "state": {"<state>\r\nSet-Cookie: x=1"}}))
	if strings.ContainsAny(redirect.String(), "<>\r\n") || redirect.Query().Get("state") != "<state>\r\nSet-Cookie: x=1" {
		t.Fatalf("Location = %q", redirect.String())
	}
}

// RFC 6749 Section 2.3.1, of client_id and client_secret: "The parameters can
// only be transmitted in the request-body and MUST NOT be included in the
// request URI."
func TestTokenEndpointDoesNotReadParametersFromTheRequestURI(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerDPoPClientCredentialsClient(t, server, "uri-client", "uri-client-secret")

	post := func(query, body url.Values) (int, map[string]interface{}) {
		t.Helper()
		status, decoded, _ := postWithClientAuth(t, server.server.URL+"/oauth2/token?"+query.Encode(), body, nil)
		return status, decoded
	}

	// The same credentials in the body authenticate the client.
	status, body := post(nil, url.Values{"grant_type": {"client_credentials"}, "client_id": {"uri-client"}, "client_secret": {"uri-client-secret"}})
	if status != http.StatusOK {
		t.Fatalf("credentials in the body: status = %d, body = %#v", status, body)
	}

	// In the request URI they are not client authentication.
	status, body = post(
		url.Values{"client_id": {"uri-client"}, "client_secret": {"uri-client-secret"}},
		url.Values{"grant_type": {"client_credentials"}},
	)
	wantOAuthError(t, "credentials in the URI", status, body, http.StatusBadRequest, "invalid_client")
	status, body = post(
		url.Values{"client_secret": {"uri-client-secret"}},
		url.Values{"grant_type": {"client_credentials"}, "client_id": {"uri-client"}},
	)
	wantOAuthError(t, "client_secret in the URI", status, body, http.StatusBadRequest, "invalid_client")

	// Nor is anything else in the URI an access token request.
	status, body = post(url.Values{"grant_type": {"client_credentials"}, "client_id": {"uri-client"}, "client_secret": {"uri-client-secret"}}, url.Values{})
	wantOAuthError(t, "whole request in the URI", status, body, http.StatusBadRequest, "invalid_request")
}

// RFC 6749 Section 3.2: "Parameters sent without a value MUST be treated as
// if they were omitted from the request."
func TestTokenEndpointTreatsEmptyParametersAsOmitted(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)

	// An empty client_secret beside HTTP Basic is not a second client
	// authentication method, and an empty scope is an omitted scope.
	tokens := confidentialTokens(t, server, "profile email")
	status, body, _ := tokenRequest(t, server, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokens["refresh_token"].(string)},
		"client_secret": {""},
		"scope":         {""},
	}, basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	if status != http.StatusOK || body["scope"] != "profile email" {
		t.Fatalf("empty client_secret and scope: status = %d, body = %#v", status, body)
	}

	// An empty grant_type, code or refresh_token is a missing one.
	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {""}, "client_id": {"public-app"}}, nil)
	wantOAuthError(t, "empty grant_type", status, body, http.StatusBadRequest, "invalid_request")
	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {"authorization_code"}, "code": {""}, "client_id": {"public-app"}, "redirect_uri": {rfc6749RedirectURI}}, nil)
	wantOAuthError(t, "empty code", status, body, http.StatusBadRequest, "invalid_request")
	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {""}, "client_id": {"public-app"}}, nil)
	wantOAuthError(t, "empty refresh_token", status, body, http.StatusBadRequest, "invalid_request")

	// An empty redirect_uri is an omitted one, which does not match the
	// redirect_uri of the authorization request.
	code := authorizationCodeFor(t, server, codeRequest("public-app", nil))
	form := codeGrant("public-app", code)
	form.Set("redirect_uri", "")
	status, body, _ = tokenRequest(t, server, form, nil)
	wantOAuthError(t, "empty redirect_uri", status, body, http.StatusBadRequest, "invalid_grant")
}

// RFC 6749 Section 3.2: "The authorization server MUST ignore unrecognized
// request parameters."
func TestTokenEndpointIgnoresUnrecognizedParameters(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	code := authorizationCodeFor(t, server, codeRequest("public-app", nil))
	form := codeGrant("public-app", code)
	form["not_a_parameter"] = []string{"value"}
	form["repeated_unknown"] = []string{"one", "two"}
	form["username"] = []string{"alice"}
	status, body, _ := tokenRequest(t, server, form, nil)
	if status != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("status = %d, body = %#v", status, body)
	}
}

// RFC 6749 Section 3.2: "Request and response parameters MUST NOT be included
// more than once." Section 5.2 gives invalid_request for a request that
// "repeats a parameter".
func TestTokenEndpointRefusesRepeatedParameters(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)

	for _, name := range []string{"grant_type", "code", "redirect_uri", "client_id", "code_verifier", "scope"} {
		code := authorizationCodeFor(t, server, codeRequest("public-app", nil))
		form := codeGrant("public-app", code)
		form.Set("code_verifier", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
		form.Set("scope", "profile")
		form[name] = append(form[name], form[name][0])
		status, body, _ := tokenRequest(t, server, form, nil)
		wantOAuthError(t, "repeated "+name, status, body, http.StatusBadRequest, "invalid_request")

		// The refusal did not redeem the code.
		status, body, _ = tokenRequest(t, server, codeGrant("public-app", code), nil)
		if status != http.StatusOK {
			t.Fatalf("after repeated %s: status = %d, body = %#v", name, status, body)
		}
	}

	tokens := confidentialTokens(t, server, "profile")
	for _, name := range []string{"refresh_token", "client_secret"} {
		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {tokens["refresh_token"].(string)},
			"client_id":     {rfc6749ConfidentialClient},
			"client_secret": {rfc6749ConfidentialSecret},
		}
		form[name] = append(form[name], form[name][0])
		status, body, _ := tokenRequest(t, server, form, nil)
		wantOAuthError(t, "repeated "+name, status, body, http.StatusBadRequest, "invalid_request")
	}

	// Response parameters: every member name of the token response appears
	// once.
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokens["refresh_token"].(string)},
	}
	request, err := http.NewRequest(http.MethodPost, server.server.URL+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("refresh status = %d", response.StatusCode)
	}
	decoder := json.NewDecoder(response.Body)
	if _, err := decoder.Token(); err != nil {
		t.Fatal(err)
	}
	names := map[string]int{}
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			t.Fatal(err)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			t.Fatal(err)
		}
		names[name.(string)]++
	}
	for name, count := range names {
		if count != 1 {
			t.Fatalf("response parameter %s appears %d times", name, count)
		}
	}
	if names["access_token"] != 1 {
		t.Fatalf("response members = %#v", names)
	}
}

// RFC 6749 Section 3.3: "If the issued access token scope is different from
// the one requested by the client, the authorization server MUST include the
// "scope" response parameter to inform the client of the actual scope
// granted."
func TestTokenResponseNamesTheScopeWhenItDiffersFromTheRequest(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerDPoPClientCredentialsClient(t, server, "scope-client", "scope-client-secret")

	// Client credentials: one requested value is not registered for the client.
	status, body, _ := tokenRequest(t, server, url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"api:read not-registered"},
	}, basicAuth("scope-client", "scope-client-secret"))
	if status != http.StatusOK || body["scope"] != "api:read" {
		t.Fatalf("client_credentials: status = %d, body = %#v, want scope api:read", status, body)
	}
	_, claims := accessTokenParts(t, body["access_token"].(string))
	if claims["scope"] != "api:read" {
		t.Fatalf("access token scope = %v, want what the response says", claims["scope"])
	}

	// Authorization code: the same, through the authorization request.
	code := authorizationCodeFor(t, server, codeRequest("public-app", url.Values{"scope": {"profile not-registered"}}))
	status, body, _ = tokenRequest(t, server, codeGrant("public-app", code), nil)
	if status != http.StatusOK || body["scope"] != "profile" {
		t.Fatalf("authorization_code: status = %d, body = %#v, want scope profile", status, body)
	}

	// Implicit: the scope parameter is in the fragment.
	redirect := authorizeAs(t, server, codeRequest("public-app", url.Values{"response_type": {"token"}, "scope": {"profile not-registered"}}))
	fragment, err := url.ParseQuery(redirect.EscapedFragment())
	if err != nil || fragment.Get("scope") != "profile" {
		t.Fatalf("implicit: fragment = %#v, want scope profile", fragment)
	}
}

// RFC 6749 Section 3.3: "If the client omits the scope parameter when
// requesting authorization, the authorization server MUST either process the
// request using a pre-defined default value or fail the request indicating an
// invalid scope."
func TestOmittedScopeIsProcessedWithTheClientsRegisteredScope(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	server.idp.RegisterClient(&models.Client{
		ID:         "default-scope-client",
		Secret:     "default-scope-secret",
		GrantTypes: []string{"client_credentials"},
		Scopes:     []string{"api:read", "api:write"},
	})

	code := authorizationCodeFor(t, server, codeRequest("public-app", url.Values{"scope": nil}))
	status, body, _ := tokenRequest(t, server, codeGrant("public-app", code), nil)
	if status != http.StatusOK || body["scope"] != "openid profile email" {
		t.Fatalf("authorization_code: status = %d, body = %#v, want the registered scope", status, body)
	}

	redirect := authorizeAs(t, server, codeRequest("public-app", url.Values{"response_type": {"token"}, "scope": nil}))
	fragment, err := url.ParseQuery(redirect.EscapedFragment())
	if err != nil || fragment.Get("scope") != "openid profile email" {
		t.Fatalf("implicit: fragment = %#v, want the registered scope", fragment)
	}

	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {"client_credentials"}}, basicAuth("default-scope-client", "default-scope-secret"))
	if status != http.StatusOK || body["scope"] != "api:read api:write" {
		t.Fatalf("client_credentials: status = %d, body = %#v, want the registered scope", status, body)
	}

	// A scope that is sent and has no registered value fails as invalid_scope.
	_, location, _ := getAuthorize(t, server.server.URL, codeRequest("public-app", url.Values{"scope": {"api:read"}}))
	if redirect, err := url.Parse(location); err != nil || redirect.Query().Get("error") != "invalid_scope" {
		t.Fatalf("unregistered scope, authorization_code: Location = %q", location)
	}
	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {"client_credentials"}, "scope": {"profile"}}, basicAuth("default-scope-client", "default-scope-secret"))
	wantOAuthError(t, "unregistered scope, client_credentials", status, body, http.StatusBadRequest, "invalid_scope")
}

// RFC 6749 Section 4.1.2: "The authorization code MUST expire shortly after
// it is issued to mitigate the risk of leaks. A maximum authorization code
// lifetime of 10 minutes is RECOMMENDED."
func TestExpiredAuthorizationCodeIsRefused(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	issuedAt := time.Now()
	code := authorizationCodeFor(t, server, codeRequest("public-app", nil))
	stored, ok := server.idp.GetAuthorizationCode(code)
	if !ok {
		t.Fatal("issued code not found")
	}
	lifetime := stored.ExpiresAt.Sub(issuedAt)
	if lifetime <= 0 || lifetime > 10*time.Minute {
		t.Fatalf("authorization code lifetime = %s, want at most 10 minutes", lifetime)
	}

	// Redeeming it after its lifetime fails. The stored code is the server's
	// own record; moving its expiry stands in for waiting.
	expired, err := server.idp.CreateAuthorizationCode("public-app", "alice", rfc6749RedirectURI, "profile", "", "", "", "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	expired.ExpiresAt = time.Now().Add(-time.Second)
	status, body, _ := tokenRequest(t, server, codeGrant("public-app", expired.Code), nil)
	wantOAuthError(t, "expired code", status, body, http.StatusBadRequest, "invalid_grant")
	status, body, _ = tokenRequest(t, server, codeGrant("public-app", code), nil)
	if status != http.StatusOK {
		t.Fatalf("unexpired code: status = %d, body = %#v", status, body)
	}
}

// RFC 6749 Section 4.1.3: "The authorization server MUST: require client
// authentication for confidential clients or for any client that was issued
// client credentials (or with other authentication requirements)".
func TestAuthorizationCodeGrantRequiresConfidentialClientAuthentication(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)
	code := authorizationCodeFor(t, server, codeRequest(rfc6749ConfidentialClient, nil))

	status, body, _ := tokenRequest(t, server, codeGrant(rfc6749ConfidentialClient, code), nil)
	wantOAuthError(t, "no client authentication", status, body, http.StatusBadRequest, "invalid_client")

	form := codeGrant(rfc6749ConfidentialClient, code)
	form.Set("client_secret", "wrong-secret")
	status, body, _ = tokenRequest(t, server, form, nil)
	wantOAuthError(t, "wrong client_secret", status, body, http.StatusBadRequest, "invalid_client")

	status, body, header := tokenRequest(t, server, codeGrant(rfc6749ConfidentialClient, code), basicAuth(rfc6749ConfidentialClient, "wrong-secret"))
	wantOAuthError(t, "wrong Basic password", status, body, http.StatusUnauthorized, "invalid_client")
	if !strings.HasPrefix(header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("WWW-Authenticate = %q", header.Get("WWW-Authenticate"))
	}

	// None of the refusals redeemed the code; the authenticated client can.
	status, body, _ = tokenRequest(t, server, codeGrant(rfc6749ConfidentialClient, code), basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	if status != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("authenticated: status = %d, body = %#v", status, body)
	}
}

// RFC 6749 Section 4.1.3: the authorization server MUST "authenticate the
// client if client authentication is included".
func TestAuthorizationCodeGrantAuthenticatesIncludedClientAuthentication(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)

	// A public client was issued no client password. One it includes is
	// checked, and cannot be right.
	code := authorizationCodeFor(t, server, codeRequest("public-app", nil))
	form := codeGrant("public-app", code)
	form.Set("client_secret", "made-up-secret")
	status, body, _ := tokenRequest(t, server, form, nil)
	wantOAuthError(t, "public client with a client_secret", status, body, http.StatusBadRequest, "invalid_client")
	status, body, header := tokenRequest(t, server, codeGrant("public-app", code), basicAuth("public-app", "made-up-secret"))
	wantOAuthError(t, "public client with a Basic password", status, body, http.StatusUnauthorized, "invalid_client")
	if !strings.HasPrefix(header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("WWW-Authenticate = %q", header.Get("WWW-Authenticate"))
	}
	status, body, _ = tokenRequest(t, server, codeGrant("public-app", code), nil)
	if status != http.StatusOK {
		t.Fatalf("public client, no authentication: status = %d, body = %#v", status, body)
	}

	// HTTP Basic is authenticated when client_id is also in the body
	// (Section 3.2.1 lets any client send it), as long as both name the same
	// client.
	code = authorizationCodeFor(t, server, codeRequest(rfc6749ConfidentialClient, nil))
	form = codeGrant("public-app", code)
	status, body, _ = tokenRequest(t, server, form, basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	wantOAuthError(t, "Basic and client_id name different clients", status, body, http.StatusBadRequest, "invalid_request")
	status, body, _ = tokenRequest(t, server, codeGrant(rfc6749ConfidentialClient, code), basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	if status != http.StatusOK {
		t.Fatalf("Basic with client_id in the body: status = %d, body = %#v", status, body)
	}

	// Both a Basic password and a client_secret: not authenticated at all.
	code = authorizationCodeFor(t, server, codeRequest(rfc6749ConfidentialClient, nil))
	form = codeGrant(rfc6749ConfidentialClient, code)
	form.Set("client_secret", rfc6749ConfidentialSecret)
	status, body, _ = tokenRequest(t, server, form, basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	wantOAuthError(t, "two authentication methods", status, body, http.StatusBadRequest, "invalid_request")
}

// RFC 6749 Section 4.1.3: the authorization server MUST "ensure that the
// authorization code was issued to the authenticated confidential client, or
// if the client is public, ensure that the code was issued to "client_id" in
// the request".
//
// Section 10.5: "If the client can be authenticated, the authorization
// servers MUST authenticate the client and ensure that the authorization code
// was issued to the same client."
func TestAuthorizationCodeIsBoundToTheClientItWasIssuedTo(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)
	server.idp.RegisterClient(&models.Client{
		ID:           "other-public-app",
		Public:       true,
		RedirectURIs: []string{rfc6749RedirectURI},
		GrantTypes:   []string{"authorization_code"},
		Scopes:       []string{"profile"},
	})

	// Issued to a public client: another public client_id, and an
	// authenticated confidential client, are both refused.
	code := authorizationCodeFor(t, server, codeRequest("public-app", nil))
	status, body, _ := tokenRequest(t, server, codeGrant("other-public-app", code), nil)
	wantOAuthError(t, "another public client", status, body, http.StatusBadRequest, "invalid_grant")
	form := codeGrant(rfc6749ConfidentialClient, code)
	form.Del("client_id")
	status, body, _ = tokenRequest(t, server, form, basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	wantOAuthError(t, "an authenticated confidential client", status, body, http.StatusBadRequest, "invalid_grant")
	status, body, _ = tokenRequest(t, server, codeGrant("public-app", code), nil)
	if status != http.StatusOK {
		t.Fatalf("the client it was issued to: status = %d, body = %#v", status, body)
	}

	// Issued to the confidential client: a public client naming itself is
	// refused.
	code = authorizationCodeFor(t, server, codeRequest(rfc6749ConfidentialClient, nil))
	status, body, _ = tokenRequest(t, server, codeGrant("public-app", code), nil)
	wantOAuthError(t, "a public client with the confidential client's code", status, body, http.StatusBadRequest, "invalid_grant")
	status, body, _ = tokenRequest(t, server, form, basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	wantOAuthError(t, "the first code again", status, body, http.StatusBadRequest, "invalid_grant")
	form.Set("code", code)
	status, body, _ = tokenRequest(t, server, form, basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	if status != http.StatusOK {
		t.Fatalf("the confidential client's own code: status = %d, body = %#v", status, body)
	}
}

// RFC 6749 Section 4.1.3: the authorization server MUST "verify that the
// authorization code is valid".
func TestAuthorizationCodeGrantVerifiesTheCode(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	code := authorizationCodeFor(t, server, codeRequest("public-app", nil))

	for name, value := range map[string]string{
		"a made-up code":     "not-an-authorization-code",
		"a truncated code":   code[:len(code)-1],
		"a code with a tail": code + "x",
		"an access token":    publicAppAccessToken(t, server),
	} {
		status, body, _ := tokenRequest(t, server, codeGrant("public-app", value), nil)
		wantOAuthError(t, name, status, body, http.StatusBadRequest, "invalid_grant")
		if body["access_token"] != nil {
			t.Fatalf("%s: tokens issued", name)
		}
	}
	status, body, _ := tokenRequest(t, server, codeGrant("public-app", code), nil)
	if status != http.StatusOK {
		t.Fatalf("the issued code: status = %d, body = %#v", status, body)
	}
}

// RFC 6749 Section 4.1.3: the authorization server MUST "ensure that the
// "redirect_uri" parameter is present if the "redirect_uri" parameter was
// included in the initial authorization request as described in Section
// 4.1.1, and if included ensure that their values are identical."
//
// Section 10.6: "the authorization server MUST ensure that the redirection
// URI used to obtain the authorization code is identical to the redirection
// URI provided when exchanging the authorization code for an access token."
func TestAuthorizationCodeGrantRequiresTheSameRedirectURI(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	code := authorizationCodeFor(t, server, codeRequest("public-app", nil))

	form := codeGrant("public-app", code)
	form.Del("redirect_uri")
	status, body, _ := tokenRequest(t, server, form, nil)
	wantOAuthError(t, "redirect_uri absent", status, body, http.StatusBadRequest, "invalid_grant")

	// Another redirection URI registered for the same client, and the same
	// URI under a normalization, are not identical values.
	for _, redirectURI := range []string{"http://localhost:5173/callback", "http://LOCALHOST:3000/callback", rfc6749RedirectURI + "/"} {
		form.Set("redirect_uri", redirectURI)
		status, body, _ = tokenRequest(t, server, form, nil)
		wantOAuthError(t, "redirect_uri "+redirectURI, status, body, http.StatusBadRequest, "invalid_grant")
	}

	status, body, _ = tokenRequest(t, server, codeGrant("public-app", code), nil)
	if status != http.StatusOK {
		t.Fatalf("identical redirect_uri: status = %d, body = %#v", status, body)
	}
}

// RFC 6749 Section 4.4: "The client credentials grant type MUST only be used
// by confidential clients."
func TestClientCredentialsGrantIsRefusedForPublicClients(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	server.idp.RegisterClient(&models.Client{
		ID:         "public-machine",
		Public:     true,
		GrantTypes: []string{"client_credentials"},
		Scopes:     []string{"api:read"},
	})

	status, body, _ := tokenRequest(t, server, url.Values{"grant_type": {"client_credentials"}, "client_id": {"public-machine"}}, nil)
	wantOAuthError(t, "public client", status, body, http.StatusBadRequest, "invalid_client")
	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {"client_credentials"}}, basicAuth("public-machine", ""))
	wantOAuthError(t, "public client over Basic", status, body, http.StatusUnauthorized, "invalid_client")
	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {"client_credentials"}, "client_id": {"public-app"}}, nil)
	if status == http.StatusOK || body["access_token"] != nil {
		t.Fatalf("seeded public client: status = %d, body = %#v", status, body)
	}
}

// RFC 6749 Section 4.4.2: "The authorization server MUST authenticate the
// client."
func TestClientCredentialsGrantAuthenticatesTheClient(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerDPoPClientCredentialsClient(t, server, "m2m-client", "m2m-client-secret")

	status, body, _ := tokenRequest(t, server, url.Values{"grant_type": {"client_credentials"}}, nil)
	wantOAuthError(t, "no client", status, body, http.StatusBadRequest, "invalid_client")
	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {"client_credentials"}, "client_id": {"m2m-client"}}, nil)
	wantOAuthError(t, "client_id alone", status, body, http.StatusBadRequest, "invalid_client")
	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {"client_credentials"}, "client_id": {"m2m-client"}, "client_secret": {"wrong"}}, nil)
	wantOAuthError(t, "wrong client_secret", status, body, http.StatusBadRequest, "invalid_client")
	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {"client_credentials"}}, basicAuth("m2m-client", "wrong"))
	wantOAuthError(t, "wrong Basic password", status, body, http.StatusUnauthorized, "invalid_client")
	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {"client_credentials"}}, basicAuth("no-such-client", "m2m-client-secret"))
	wantOAuthError(t, "unknown client", status, body, http.StatusUnauthorized, "invalid_client")

	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {"client_credentials"}}, basicAuth("m2m-client", "m2m-client-secret"))
	if status != http.StatusOK {
		t.Fatalf("authenticated: status = %d, body = %#v", status, body)
	}
	_, claims := accessTokenParts(t, body["access_token"].(string))
	if claims["client_id"] != "m2m-client" || claims["sub"] != "m2m-client" {
		t.Fatalf("token issued to %v / %v, want the authenticated client", claims["client_id"], claims["sub"])
	}
}

// RFC 6749 Section 4.4.3: "A refresh token SHOULD NOT be included."
func TestClientCredentialsGrantIssuesNoRefreshToken(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerDPoPClientCredentialsClient(t, server, "m2m-client", "m2m-client-secret")
	status, body, _ := tokenRequest(t, server, url.Values{"grant_type": {"client_credentials"}}, basicAuth("m2m-client", "m2m-client-secret"))
	if status != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("status = %d, body = %#v", status, body)
	}
	if _, present := body["refresh_token"]; present {
		t.Fatalf("the response includes a refresh token: %#v", body)
	}
}

// successfulTokenResponses returns one successful response of each grant the
// token endpoint supports with a client password or none.
func successfulTokenResponses(t *testing.T, server *oauthAssertionTestServer) map[string]struct {
	body   map[string]interface{}
	header http.Header
} {
	t.Helper()
	registerConfidentialCodeClient(t, server)
	registerDPoPClientCredentialsClient(t, server, "m2m-client", "m2m-client-secret")
	responses := map[string]struct {
		body   map[string]interface{}
		header http.Header
	}{}
	record := func(name string, form url.Values, configure func(*http.Request)) map[string]interface{} {
		t.Helper()
		status, body, header := tokenRequest(t, server, form, configure)
		if status != http.StatusOK {
			t.Fatalf("%s: status = %d, body = %#v", name, status, body)
		}
		responses[name] = struct {
			body   map[string]interface{}
			header http.Header
		}{body, header}
		return body
	}

	code := authorizationCodeFor(t, server, codeRequest(rfc6749ConfidentialClient, nil))
	issued := record("authorization_code", codeGrant(rfc6749ConfidentialClient, code), basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	record("refresh_token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {issued["refresh_token"].(string)},
	}, basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	record("client_credentials", url.Values{"grant_type": {"client_credentials"}}, basicAuth("m2m-client", "m2m-client-secret"))
	return responses
}

// RFC 6749 Section 5.1: "access_token REQUIRED. The access token issued by
// the authorization server.", "token_type REQUIRED. The type of the token
// issued as described in Section 7.1. Value is case insensitive." and
// "expires_in RECOMMENDED. The lifetime in seconds of the access token."
func TestSuccessfulTokenResponseCarriesTheTokenItsTypeAndItsLifetime(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	for name, response := range successfulTokenResponses(t, server) {
		if mediaType := response.header.Get("Content-Type"); !strings.HasPrefix(mediaType, "application/json") {
			t.Errorf("%s: Content-Type = %q", name, mediaType)
		}
		accessToken, _ := response.body["access_token"].(string)
		if accessToken == "" {
			t.Fatalf("%s: no access_token in %#v", name, response.body)
		}
		if tokenType, _ := response.body["token_type"].(string); !strings.EqualFold(tokenType, "bearer") {
			t.Errorf("%s: token_type = %v", name, response.body["token_type"])
		}
		// expires_in is the token's lifetime: it agrees with the exp the
		// access token itself carries.
		expiresIn, ok := response.body["expires_in"].(float64)
		if !ok || expiresIn <= 0 {
			t.Fatalf("%s: expires_in = %v", name, response.body["expires_in"])
		}
		_, claims := accessTokenParts(t, accessToken)
		exp, _ := claims["exp"].(float64)
		iat, _ := claims["iat"].(float64)
		if exp-iat != expiresIn {
			t.Errorf("%s: expires_in = %v, access token lives %v seconds", name, expiresIn, exp-iat)
		}
	}
}

// RFC 6749 Section 5.1: "The authorization server MUST include the HTTP
// "Cache-Control" response header field [RFC2616] with a value of "no-store"
// in any response containing tokens, credentials, or other sensitive
// information, as well as the "Pragma" response header field [RFC2616] with a
// value of "no-cache"."
func TestTokenResponsesAreMarkedNoStore(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	for name, response := range successfulTokenResponses(t, server) {
		if response.header.Get("Cache-Control") != "no-store" || response.header.Get("Pragma") != "no-cache" {
			t.Errorf("%s: Cache-Control = %q, Pragma = %q", name, response.header.Get("Cache-Control"), response.header.Get("Pragma"))
		}
	}

	// The implicit grant's response carries a token too.
	email, password := demoUserCredentials(t, server, "alice")
	_, _, page := getAuthorize(t, server.server.URL, codeRequest("public-app", url.Values{"response_type": {"token"}}))
	form := url.Values{"login_request_id": {signInPageRequestID(t, page)}, "email": {email}, "password": {password}}
	request, err := http.NewRequest(http.MethodPost, server.server.URL+"/oauth2/authorize", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := noRedirectClient().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if !strings.Contains(response.Header.Get("Location"), "access_token=") {
		t.Fatalf("implicit Location = %q", response.Header.Get("Location"))
	}
	if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Pragma") != "no-cache" {
		t.Errorf("implicit: Cache-Control = %q, Pragma = %q", response.Header.Get("Cache-Control"), response.Header.Get("Pragma"))
	}
}

// RFC 6749 Section 5.2: "Values for the "error" parameter MUST NOT include
// characters outside the set %x20-21 / %x23-5B / %x5D-7E.", the same for
// "error_description", and "Values for the "error_uri" parameter MUST conform
// to the URI-reference syntax and thus MUST NOT include characters outside
// the set %x21 / %x23-5B / %x5D-7E."
func TestTokenErrorParametersUseTheAllowedCharacters(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)
	registerDPoPClientCredentialsClient(t, server, "m2m-client", "m2m-client-secret")
	tokens := confidentialTokens(t, server, "profile")
	confidential := basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret)
	machine := basicAuth("m2m-client", "m2m-client-secret")
	pkceCode := func() string {
		return authorizationCodeFor(t, server, codeRequest("public-app", url.Values{
			"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
			"code_challenge_method": {"S256"},
		}))
	}

	type request struct {
		form      url.Values
		configure func(*http.Request)
	}
	seen := map[string]bool{}
	for name, tc := range map[string]request{
		"missing grant_type":       {form: url.Values{"client_id": {"public-app"}}},
		"unsupported grant_type":   {form: url.Values{"grant_type": {`"é" \ password`}, "client_id": {"public-app"}}},
		"repeated parameter":       {form: url.Values{"grant_type": {"client_credentials", "client_credentials"}}},
		"unknown client":           {form: url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {`"é"\`}}},
		"unknown client, Basic":    {form: url.Values{"grant_type": {"client_credentials"}}, configure: basicAuth(`"é"\`, "x")},
		"failed authentication":    {form: url.Values{"grant_type": {"client_credentials"}}, configure: basicAuth("m2m-client", `"é"\`)},
		"two methods":              {form: url.Values{"grant_type": {"client_credentials"}, "client_secret": {"x"}}, configure: machine},
		"invalid code":             {form: codeGrant("public-app", `"é"\`)},
		"redirect_uri mismatch":    {form: url.Values{"grant_type": {"authorization_code"}, "code": {pkceCode()}, "client_id": {"public-app"}, "redirect_uri": {`https://x.example/"é"\`}}},
		"missing code_verifier":    {form: codeGrant("public-app", pkceCode())},
		"short code_verifier":      {form: url.Values{"grant_type": {"authorization_code"}, "code": {pkceCode()}, "client_id": {"public-app"}, "redirect_uri": {rfc6749RedirectURI}, "code_verifier": {`"é"\`}}},
		"code_verifier characters": {form: url.Values{"grant_type": {"authorization_code"}, "code": {pkceCode()}, "client_id": {"public-app"}, "redirect_uri": {rfc6749RedirectURI}, "code_verifier": {strings.Repeat(`"`, 50)}}},
		"wrong code_verifier":      {form: url.Values{"grant_type": {"authorization_code"}, "code": {pkceCode()}, "client_id": {"public-app"}, "redirect_uri": {rfc6749RedirectURI}, "code_verifier": {strings.Repeat("a", 50)}}},
		"invalid refresh token":    {form: url.Values{"grant_type": {"refresh_token"}, "refresh_token": {`"é"\`}}, configure: confidential},
		"scope exceeds the grant":  {form: url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}, "scope": {`profile "é"\`}}, configure: confidential},
		"invalid scope":            {form: url.Values{"grant_type": {"client_credentials"}, "scope": {`"é"\`}}, configure: machine},
		"unknown resource":         {form: url.Values{"grant_type": {"client_credentials"}, "resource": {`https://x.example/"é"\`}}, configure: machine},
		"resource is not absolute": {form: url.Values{"grant_type": {"client_credentials"}, "resource": {`"é"\`}}, configure: machine},
		"unauthorized client":      {form: url.Values{"grant_type": {"client_credentials"}}, configure: confidential},
		"invalid device_code":      {form: url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {`"é"\`}, "client_id": {"public-app"}}},
		"invalid DPoP proof":       {form: url.Values{"grant_type": {"client_credentials"}}, configure: func(r *http.Request) { machine(r); r.Header.Set("DPoP", `"é"\`) }},
	} {
		status, body, _ := tokenRequest(t, server, tc.form, tc.configure)
		errorCode, _ := body["error"].(string)
		description, _ := body["error_description"].(string)
		errorURI, _ := body["error_uri"].(string)
		if status < 400 || errorCode == "" || description == "" {
			t.Fatalf("%s: status = %d, body = %#v, want an error response", name, status, body)
		}
		if !inErrorSet(errorCode) {
			t.Errorf("%s: error %q has a character outside %%x20-21 / %%x23-5B / %%x5D-7E", name, errorCode)
		}
		if !inErrorSet(description) {
			t.Errorf("%s: error_description %q has a character outside %%x20-21 / %%x23-5B / %%x5D-7E", name, description)
		}
		if !inErrorSet(errorURI) || strings.Contains(errorURI, " ") {
			t.Errorf("%s: error_uri %q has a character outside %%x21 / %%x23-5B / %%x5D-7E", name, errorURI)
		}
		if errorURI != "" {
			if _, err := url.Parse(errorURI); err != nil {
				t.Errorf("%s: error_uri %q is not a URI-reference: %v", name, errorURI, err)
			}
		}
		seen[errorCode] = true
	}
	for _, errorCode := range []string{"invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope"} {
		if !seen[errorCode] {
			t.Errorf("no request produced %s", errorCode)
		}
	}
}

// RFC 6749 Section 6: "The requested scope MUST NOT include any scope not
// originally granted by the resource owner, and if omitted is treated as
// equal to the scope originally granted by the resource owner."
func TestRefreshCannotWidenTheScope(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)
	confidential := basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret)
	tokens := confidentialTokens(t, server, "profile email")
	refreshToken := tokens["refresh_token"].(string)
	refresh := func(scope []string) (int, map[string]interface{}) {
		t.Helper()
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
		if scope != nil {
			form["scope"] = scope
		}
		status, body, _ := tokenRequest(t, server, form, confidential)
		if next, ok := body["refresh_token"].(string); ok {
			refreshToken = next
		}
		return status, body
	}

	// "openid" is registered for the client, but the resource owner did not
	// grant it. Neither that nor an unregistered value can be added.
	for _, scope := range []string{"profile email openid", "openid", "profile api:write", "PROFILE"} {
		status, body := refresh([]string{scope})
		wantOAuthError(t, "scope "+scope, status, body, http.StatusBadRequest, "invalid_scope")
		if body["access_token"] != nil {
			t.Fatalf("scope %s: tokens issued", scope)
		}
	}

	// The refusals did not consume the refresh token. Omitted scope is the
	// scope originally granted.
	status, body := refresh(nil)
	if status != http.StatusOK || body["scope"] != "profile email" {
		t.Fatalf("omitted scope: status = %d, body = %#v", status, body)
	}
	// A subset, in any order, is granted as requested.
	status, body = refresh([]string{"email"})
	if status != http.StatusOK || body["scope"] != "email" {
		t.Fatalf("narrower scope: status = %d, body = %#v", status, body)
	}
	_, claims := accessTokenParts(t, body["access_token"].(string))
	if claims["scope"] != "email" {
		t.Fatalf("access token scope = %v", claims["scope"])
	}
	status, body = refresh([]string{"email profile"})
	if status != http.StatusOK || body["scope"] != "email profile" {
		t.Fatalf("reordered scope: status = %d, body = %#v", status, body)
	}
}

// RFC 6749 Section 6: "If a new refresh token is issued, the refresh token
// scope MUST be identical to that of the refresh token included by the client
// in the request."
func TestNewRefreshTokenKeepsTheScopeOfTheOneItReplaces(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)
	confidential := basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret)
	tokens := confidentialTokens(t, server, "profile email")
	first := tokens["refresh_token"].(string)
	original, ok := server.idp.GetRefreshToken(first)
	if !ok || original.Scope != "profile email" {
		t.Fatalf("first refresh token = %#v", original)
	}

	// Ask for a narrower access token. The new refresh token keeps the scope.
	status, body, _ := tokenRequest(t, server, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {first},
		"scope":         {"email"},
	}, confidential)
	if status != http.StatusOK || body["scope"] != "email" {
		t.Fatalf("narrowing refresh: status = %d, body = %#v", status, body)
	}
	second, _ := body["refresh_token"].(string)
	if second == "" || second == first {
		t.Fatalf("no new refresh token in %#v", body)
	}
	replacement, ok := server.idp.GetRefreshToken(second)
	if !ok || replacement.Scope != original.Scope {
		t.Fatalf("new refresh token scope = %q, want %q", replacement.Scope, original.Scope)
	}
	_, refreshClaims := accessTokenParts(t, second)
	if refreshClaims["scope"] != original.Scope {
		t.Fatalf("new refresh token carries scope %v, want %q", refreshClaims["scope"], original.Scope)
	}

	// So the next refresh, with scope omitted, gets the full scope back.
	status, body, _ = tokenRequest(t, server, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {second},
	}, confidential)
	if status != http.StatusOK || body["scope"] != "profile email" {
		t.Fatalf("refresh after narrowing: status = %d, body = %#v, want the original scope", status, body)
	}
}

// RFC 6749 Section 6: "The authorization server MUST: require client
// authentication for confidential clients or for any client that was issued
// client credentials (or with other authentication requirements)".
func TestRefreshGrantRequiresConfidentialClientAuthentication(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)
	tokens := confidentialTokens(t, server, "profile")
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokens["refresh_token"].(string)},
		"client_id":     {rfc6749ConfidentialClient},
	}

	status, body, _ := tokenRequest(t, server, form, nil)
	wantOAuthError(t, "no client authentication", status, body, http.StatusBadRequest, "invalid_client")
	status, body, header := tokenRequest(t, server, form, basicAuth(rfc6749ConfidentialClient, "wrong-secret"))
	wantOAuthError(t, "wrong Basic password", status, body, http.StatusUnauthorized, "invalid_client")
	if !strings.HasPrefix(header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("WWW-Authenticate = %q", header.Get("WWW-Authenticate"))
	}

	status, body, _ = tokenRequest(t, server, form, basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	if status != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("authenticated: status = %d, body = %#v", status, body)
	}
}

// RFC 6749 Section 6: the authorization server MUST "authenticate the client
// if client authentication is included and ensure that the refresh token was
// issued to the authenticated client".
//
// Section 10.4: "The authorization server MUST maintain the binding between a
// refresh token and the client to whom it was issued." and "The authorization
// server MUST verify the binding between the refresh token and client
// identity whenever the client identity can be authenticated."
func TestRefreshTokenIsBoundToTheClientItWasIssuedTo(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)
	server.idp.RegisterClient(&models.Client{
		ID:           "other-confidential",
		Secret:       "other-confidential-secret",
		RedirectURIs: []string{rfc6749RedirectURI},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
		Scopes:       []string{"profile"},
	})
	tokens := confidentialTokens(t, server, "profile")
	refreshToken := tokens["refresh_token"].(string)
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}

	// Another authenticated client, and a public client naming itself.
	status, body, _ := tokenRequest(t, server, form, basicAuth("other-confidential", "other-confidential-secret"))
	wantOAuthError(t, "another confidential client", status, body, http.StatusBadRequest, "invalid_grant")
	publicForm := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {"public-app"}}
	status, body, _ = tokenRequest(t, server, publicForm, nil)
	wantOAuthError(t, "a public client", status, body, http.StatusBadRequest, "invalid_grant")

	// Included client authentication is checked for a public client too.
	_, publicRefreshToken := publicAppTokens(t, server)
	publicForm.Set("refresh_token", publicRefreshToken)
	publicForm.Set("client_secret", "made-up-secret")
	status, body, _ = tokenRequest(t, server, publicForm, nil)
	wantOAuthError(t, "public client with a client_secret", status, body, http.StatusBadRequest, "invalid_client")

	// The binding survives the refusals and the rotation: the client the
	// token was issued to redeems it, and the next one is bound to it too.
	status, body, _ = tokenRequest(t, server, form, basicAuth(rfc6749ConfidentialClient, rfc6749ConfidentialSecret))
	if status != http.StatusOK {
		t.Fatalf("the client it was issued to: status = %d, body = %#v", status, body)
	}
	rotated, ok := server.idp.GetRefreshToken(body["refresh_token"].(string))
	if !ok || rotated.ClientID != rfc6749ConfidentialClient {
		t.Fatalf("rotated refresh token = %#v, want it bound to %s", rotated, rfc6749ConfidentialClient)
	}
	form.Set("refresh_token", body["refresh_token"].(string))
	status, body, _ = tokenRequest(t, server, form, basicAuth("other-confidential", "other-confidential-secret"))
	wantOAuthError(t, "another client with the rotated token", status, body, http.StatusBadRequest, "invalid_grant")
}

// withChangedSignature returns the JWT with the first character of its
// signature replaced by another one. That character carries six bits of the
// signature, so the result never verifies. Replacing the last characters
// with a fixed value does not do: a token whose signature already ends in
// that value is returned as it was, and is valid.
func withChangedSignature(t *testing.T, token string) string {
	t.Helper()
	signature := strings.LastIndexByte(token, '.') + 1
	if signature == 0 || signature == len(token) {
		t.Fatalf("token has no signature: %q", token)
	}
	replacement := "A"
	if token[signature] == 'A' {
		replacement = "B"
	}
	return token[:signature] + replacement + token[signature+1:]
}

// RFC 6749 Section 6: the authorization server MUST "validate the refresh
// token."
func TestRefreshGrantValidatesTheRefreshToken(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	accessToken, refreshToken := publicAppTokens(t, server)
	refresh := func(token string) (int, map[string]interface{}) {
		t.Helper()
		status, body, _ := tokenRequest(t, server, url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {token},
			"client_id":     {"public-app"},
		}, nil)
		return status, body
	}

	// A refresh token this server signed but does not hold: the JWT verifies,
	// and the token is still not valid.
	unissued, err := server.idp.JWTService().CreateRefreshToken("alice", "public-app", "profile", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	expired, err := server.idp.JWTService().CreateRefreshToken("alice", "public-app", "profile", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server.idp.StoreRefreshToken(expired, "public-app", "alice", "profile", time.Now(), time.Now().Add(-time.Second))

	for name, token := range map[string]string{
		"a made-up value":                          "not-a-refresh-token",
		"an access token":                          accessToken,
		"a signed token never issued":              unissued,
		"an expired refresh token":                 expired,
		"a refresh token with a changed signature": withChangedSignature(t, refreshToken),
	} {
		status, body := refresh(token)
		wantOAuthError(t, name, status, body, http.StatusBadRequest, "invalid_grant")
		if body["access_token"] != nil {
			t.Fatalf("%s: tokens issued", name)
		}
	}

	// The issued token is valid once; the server replaces it, and the
	// replaced token is no longer valid.
	status, body := refresh(refreshToken)
	if status != http.StatusOK || body["refresh_token"] == nil {
		t.Fatalf("the issued refresh token: status = %d, body = %#v", status, body)
	}
	status, body = refresh(refreshToken)
	wantOAuthError(t, "the replaced refresh token", status, body, http.StatusBadRequest, "invalid_grant")

	// A revoked refresh token is not valid either.
	next := body
	_, revocable := publicAppTokens(t, server)
	revokeStatus, _, _ := postWithClientAuth(t, server.server.URL+"/oauth2/revoke", url.Values{"token": {revocable}, "client_id": {"public-app"}}, nil)
	if revokeStatus != http.StatusOK {
		t.Fatalf("revoke status = %d", revokeStatus)
	}
	status, body = refresh(revocable)
	wantOAuthError(t, "a revoked refresh token", status, body, http.StatusBadRequest, "invalid_grant")
	_ = next
}

// RFC 6749 Section 7: "The resource server MUST validate the access token and
// ensure that it has not expired and that its scope covers the requested
// resource."
func TestProtectedResourceChecksValidityExpiryAndScope(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	mint := func(scope string, lifetime time.Duration) string {
		t.Helper()
		token, err := server.idp.JWTService().CreateAccessToken(internalcrypto.AccessToken{
			Issuer:   server.plugin.issuer(),
			Subject:  "alice",
			Audience: server.plugin.resourceURL(),
			ClientID: "public-app",
			Scope:    scope,
			Lifetime: lifetime,
		})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}

	// Valid, unexpired, and its scope has meaning at this resource.
	status, body, _ := getResourceRequest(t, server, "Bearer "+mint("profile", time.Hour), "")
	if status != http.StatusOK || body["scope"] != "profile" {
		t.Fatalf("valid token: status = %d, body = %#v", status, body)
	}

	// Not valid: the signature no longer matches the content.
	valid := mint("profile", time.Hour)
	status, body, header := getResourceRequest(t, server, "Bearer "+withChangedSignature(t, valid), "")
	if status != http.StatusUnauthorized || body["error"] != "invalid_token" {
		t.Fatalf("altered token: status = %d, body = %#v", status, body)
	}
	if !strings.Contains(header.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("altered token: WWW-Authenticate = %q", header.Get("WWW-Authenticate"))
	}

	// Expired.
	status, body, _ = getResourceRequest(t, server, "Bearer "+mint("profile", -time.Minute), "")
	if status != http.StatusUnauthorized || body["error"] != "invalid_token" {
		t.Fatalf("expired token: status = %d, body = %#v", status, body)
	}

	// Valid and unexpired, but the scope does not cover this resource: no
	// scope at all, and scope values that have meaning only at the SSF
	// Transmitter or the SCIM service provider.
	for _, scope := range []string{"", "ssf.read", "scim.read scim.write"} {
		status, body, header := getResourceRequest(t, server, "Bearer "+mint(scope, time.Hour), "")
		if status != http.StatusForbidden || body["error"] != "insufficient_scope" {
			t.Fatalf("scope %q: status = %d, body = %#v, want 403 insufficient_scope", scope, status, body)
		}
		if !strings.Contains(header.Get("WWW-Authenticate"), `error="insufficient_scope"`) {
			t.Fatalf("scope %q: WWW-Authenticate = %q", scope, header.Get("WWW-Authenticate"))
		}
		if body["data"] != nil {
			t.Fatalf("scope %q: the resource was returned", scope)
		}
	}
}

// RFC 6749 Section 2.3.1: "The client identifier is encoded using the
// "application/x-www-form-urlencoded" encoding algorithm per Appendix B, and
// the encoded value is used as the username; the client password is encoded
// using the same algorithm and used as the password. The authorization server
// MUST support the HTTP Basic authentication scheme for authenticating
// clients that were issued a client password."
func TestHTTPBasicClientAuthenticationUsesFormEncodedCredentials(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	// Every character here is one the encoding changes: a colon would end
	// the Basic username early, "+" decodes to a space, "%" starts an escape,
	// and the last two are outside US-ASCII (the Appendix B example).
	const clientID = "basic client:1+2%&=£"
	const clientSecret = "p w:d+50%&=£€"
	server.idp.RegisterClient(&models.Client{
		ID:           clientID,
		Secret:       clientSecret,
		RedirectURIs: []string{rfc6749RedirectURI},
		GrantTypes:   []string{"client_credentials", "authorization_code", "refresh_token"},
		Scopes:       []string{"profile", "api:read"},
	})
	encoded := func(request *http.Request) { internalcrypto.SetClientBasicAuth(request, clientID, clientSecret) }
	raw := func(request *http.Request) { request.SetBasicAuth(clientID, clientSecret) }
	clientCredentials := url.Values{"grant_type": {"client_credentials"}, "scope": {"api:read"}}

	// The token endpoint, on each grant that takes a client password.
	status, body, _ := tokenRequest(t, server, clientCredentials, encoded)
	if status != http.StatusOK {
		t.Fatalf("client_credentials, form-encoded Basic credentials: status = %d, body = %#v", status, body)
	}
	accessToken, _ := body["access_token"].(string)
	if _, claims := accessTokenParts(t, accessToken); claims["client_id"] != clientID {
		t.Fatalf("token issued to %q, want %q", claims["client_id"], clientID)
	}

	code := authorizationCodeFor(t, server, codeRequest(clientID, nil))
	form := codeGrant(clientID, code)
	form.Del("client_id")
	status, body, _ = tokenRequest(t, server, form, encoded)
	if status != http.StatusOK {
		t.Fatalf("authorization_code, form-encoded Basic credentials: status = %d, body = %#v", status, body)
	}
	refreshToken, _ := body["refresh_token"].(string)
	status, body, _ = tokenRequest(t, server, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}, encoded)
	if status != http.StatusOK {
		t.Fatalf("refresh_token, form-encoded Basic credentials: status = %d, body = %#v", status, body)
	}
	refreshToken, _ = body["refresh_token"].(string)

	// Introspection and revocation authenticate the same way.
	status, body, _ = postWithClientAuth(t, server.server.URL+"/oauth2/introspect", url.Values{"token": {accessToken}}, encoded)
	if status != http.StatusOK || body["active"] != true {
		t.Fatalf("introspection, form-encoded Basic credentials: status = %d, body = %#v", status, body)
	}
	status, body, _ = postWithClientAuth(t, server.server.URL+"/oauth2/revoke", url.Values{"token": {refreshToken}}, encoded)
	if status != http.StatusOK {
		t.Fatalf("revocation, form-encoded Basic credentials: status = %d, body = %#v", status, body)
	}

	// The same credentials sent as they are, without the encoding, are not
	// this client's: the username ends at the first colon.
	for name, endpoint := range map[string]string{"token": "/oauth2/token", "introspection": "/oauth2/introspect", "revocation": "/oauth2/revoke"} {
		form := url.Values{"grant_type": {"client_credentials"}, "token": {accessToken}}
		status, body, header := postWithClientAuth(t, server.server.URL+endpoint, form, raw)
		wantOAuthError(t, name+", credentials not form-encoded", status, body, http.StatusUnauthorized, "invalid_client")
		if !strings.HasPrefix(header.Get("WWW-Authenticate"), "Basic") {
			t.Fatalf("%s: WWW-Authenticate = %q", name, header.Get("WWW-Authenticate"))
		}
	}

	// A password that differs only by what the encoding distinguishes is
	// refused: "+" in the encoded form is a space, not a plus sign.
	status, body, _ = tokenRequest(t, server, clientCredentials, func(request *http.Request) {
		internalcrypto.SetClientBasicAuth(request, clientID, strings.ReplaceAll(clientSecret, "+", " "))
	})
	wantOAuthError(t, "a space where the password has a plus sign", status, body, http.StatusUnauthorized, "invalid_client")
}

// Section 10.12: "The authorization server MUST implement CSRF protection for
// its authorization endpoint and ensure that a malicious client cannot obtain
// authorization without the awareness and explicit consent of the resource
// owner." Section 10.13: "For most newer browsers, avoidance of iframes can be
// enforced by the authorization server using the (non-standard)
// "x-frame-options" header." The sign-in page may not be put in a frame, and
// its form is accepted only from the page itself.
func TestSignInPageIsNotFramedAndItsFormRefusesCrossSiteSubmission(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)

	response, err := noRedirectClient().Get(server.server.URL + "/oauth2/authorize?" + codeRequest(rfc6749ConfidentialClient, nil).Encode())
	if err != nil {
		t.Fatal(err)
	}
	page, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("authorize status = %d, err = %v", response.StatusCode, err)
	}
	wantUnframed := func(grant string, header http.Header) {
		t.Helper()
		if got := header.Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("%s: X-Frame-Options = %q, want DENY", grant, got)
		}
		if got := header.Get("Content-Security-Policy"); got != "frame-ancestors 'none'" {
			t.Errorf("%s: Content-Security-Policy = %q, want frame-ancestors 'none'", grant, got)
		}
		if got := header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", grant, got)
		}
	}
	wantUnframed("authorization code", response.Header)

	// The implicit grant shows the same sign-in page.
	server.idp.RegisterClient(&models.Client{
		ID:           "implicit-page-client",
		Name:         "Implicit Page Client",
		Public:       true,
		RedirectURIs: []string{rfc6749RedirectURI},
		GrantTypes:   []string{"implicit"},
		Scopes:       []string{"profile"},
	})
	implicit, err := noRedirectClient().Get(server.server.URL + "/oauth2/authorize?" + codeRequest("implicit-page-client", url.Values{"response_type": {"token"}}).Encode())
	if err != nil {
		t.Fatal(err)
	}
	implicitPage, err := io.ReadAll(implicit.Body)
	_ = implicit.Body.Close()
	if err != nil || implicit.StatusCode != http.StatusOK || !strings.Contains(string(implicitPage), `name="login_request_id"`) {
		t.Fatalf("implicit authorize status = %d, err = %v, want the sign-in page", implicit.StatusCode, err)
	}
	wantUnframed("implicit", implicit.Header)

	email, password := demoUserCredentials(t, server, "alice")
	form := url.Values{"login_request_id": {signInPageRequestID(t, string(page))}, "email": {email}, "password": {password}}
	post := func(headers map[string]string) *http.Response {
		request, err := http.NewRequest(http.MethodPost, server.server.URL+"/oauth2/authorize", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		response, err := noRedirectClient().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		return response
	}

	for name, headers := range map[string]map[string]string{
		"another site":                    {"Sec-Fetch-Site": "cross-site", "Origin": "https://attacker.example"},
		"another origin of the same site": {"Sec-Fetch-Site": "same-site", "Origin": "https://login.example.com"},
		"an Origin that is not the server's, from a browser that sends no Sec-Fetch-Site": {"Origin": "https://attacker.example"},
	} {
		if got := post(headers); got.StatusCode != http.StatusForbidden || got.Header.Get("Location") != "" {
			t.Errorf("posted from %s: answered %d Location=%q, want 403 and no redirect", name, got.StatusCode, got.Header.Get("Location"))
		}
	}

	// The refused submissions redeemed nothing.
	accepted := post(map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": server.server.URL})
	redirect, err := url.Parse(accepted.Header.Get("Location"))
	if err != nil || accepted.StatusCode != http.StatusFound || redirect.Query().Get("code") == "" {
		t.Fatalf("the page's own submission was answered %d %s, want a code", accepted.StatusCode, accepted.Header.Get("Location"))
	}
}

// A browser that sends no Sec-Fetch-Site header is judged by its Origin header.
// Behind a reverse proxy the Host header is the upstream's, so the origin the
// pages are served from is the one that is accepted.
func TestEndUserPageGuardAcceptsItsOwnOriginBehindAProxy(t *testing.T) {
	var guard EndUserPageGuard
	guard.ServedFrom("https://as.example.com")

	submission := func(origin string) *http.Request {
		request := httptest.NewRequest(http.MethodPost, "http://upstream.internal:8080/oauth2/authorize", nil)
		request.Header.Set("Origin", origin)
		return request
	}
	if err := guard.CheckSubmission(submission("https://as.example.com")); err != nil {
		t.Errorf("the pages' own origin was refused: %v", err)
	}
	if err := guard.CheckSubmission(submission("https://attacker.example")); err == nil {
		t.Error("another origin was accepted")
	}
	// Neither header: not a browser form on another site.
	if err := guard.CheckSubmission(httptest.NewRequest(http.MethodPost, "http://upstream.internal:8080/oauth2/authorize", nil)); err != nil {
		t.Errorf("a request with neither Sec-Fetch-Site nor Origin was refused: %v", err)
	}
}
