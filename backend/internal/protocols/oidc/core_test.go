package oidc

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
)

// These tests hold the OpenID Provider to OpenID Connect Core 1.0
// (incorporating errata set 2), one requirement or one group of requirements
// from the same section each. Every quotation is the published sentence.

// tokenExchange runs the authorization code flow for the seeded confidential
// client and returns the Authorization Response redirect and the Token
// Response as they were sent.
func tokenExchange(t *testing.T, p *Plugin, extra url.Values) (authorization, token *httptest.ResponseRecorder) {
	t.Helper()
	page := doAuthorize(t, p, authenticationRequest(extra))
	if page.Code != http.StatusOK {
		t.Fatalf("authorize status = %d; Location=%s", page.Code, page.Header().Get("Location"))
	}
	authorization = signIn(t, p, page.Body.String())
	client, _ := p.mockIdP.GetClient(testConfClient)
	token = postTokenForm(t, p, url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {redirectParam(t, authorization.Header().Get("Location"), "code")},
		"redirect_uri": {testRedirectURI},
	}, testConfClient, client.Secret)
	if token.Code != http.StatusOK {
		t.Fatalf("token status = %d; body=%s", token.Code, token.Body.String())
	}
	return authorization, token
}

// joseHeader decodes the JOSE Header of a compact JWT.
func joseHeader(t *testing.T, compact string) map[string]interface{} {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.SplitN(compact, ".", 2)[0])
	if err != nil {
		t.Fatalf("decode the JOSE Header: %v", err)
	}
	var header map[string]interface{}
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatalf("parse the JOSE Header: %v", err)
	}
	return header
}

// leftHalfHash is the at_hash and c_hash computation of Section 3.3.2.11: the
// base64url encoding of the left-most half of the SHA-256 hash of the ASCII
// octets of the value, for an ID Token signed with RS256.
func leftHalfHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

// fragmentParameters signs alice in on page and returns the parameters of
// the Authorization Response, which the test expects in the fragment.
func fragmentParameters(t *testing.T, p *Plugin, page *httptest.ResponseRecorder) url.Values {
	t.Helper()
	if page.Code != http.StatusOK {
		t.Fatalf("authorize status = %d; Location=%s", page.Code, page.Header().Get("Location"))
	}
	location := signIn(t, p, page.Body.String()).Header().Get("Location")
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Fragment == "" || parsed.RawQuery != "" {
		t.Fatalf("the Authorization Response is not in the fragment alone: %s", location)
	}
	parameters, err := url.ParseQuery(parsed.EscapedFragment())
	if err != nil {
		t.Fatal(err)
	}
	return parameters
}

// Section 2 defines the Claims every ID Token carries: "iss REQUIRED. Issuer
// Identifier for the Issuer of the response.", "sub REQUIRED. Subject
// Identifier." with "It MUST NOT exceed 255 ASCII [RFC20] characters in
// length.", "aud REQUIRED. Audience(s) that this ID Token is intended for. It
// MUST contain the OAuth 2.0 client_id of the Relying Party as an audience
// value.", "exp REQUIRED. Expiration time on or after which the ID Token MUST
// NOT be accepted by the RP when performing authentication with the OP." and
// "iat REQUIRED. Time at which the JWT was issued." For nonce: "If present in
// the Authentication Request, Authorization Servers MUST include a nonce
// Claim in the ID Token with the Claim Value being the nonce value sent in
// the Authentication Request."
func TestIDTokenCarriesTheClaimsSection2Requires(t *testing.T) {
	p := newTestPlugin(t)
	before := time.Now().Unix()
	_, token := tokenExchange(t, p, url.Values{"nonce": {"n-0S6_WzA2Mj"}})
	claims := decodeJWTClaims(t, decodeJSONObject(t, token.Body.Bytes())["id_token"].(string))

	if claims["iss"] != p.mockIdP.GetIssuer() {
		t.Errorf("iss = %v, want the Issuer Identifier %s", claims["iss"], p.mockIdP.GetIssuer())
	}
	issuer, err := url.Parse(claims["iss"].(string))
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.RawQuery != "" || issuer.Fragment != "" {
		t.Errorf("iss %v is not an https URL without query or fragment components", claims["iss"])
	}
	sub, _ := claims["sub"].(string)
	if sub == "" || len(sub) > 255 {
		t.Errorf("sub = %q: want a non-empty value of at most 255 ASCII characters", sub)
	}
	for _, c := range []byte(sub) {
		if c > 0x7F {
			t.Errorf("sub %q is not ASCII", sub)
			break
		}
	}
	if !crypto.AudienceContains(claims["aud"], testConfClient) {
		t.Errorf("aud = %v does not contain the client_id %s", claims["aud"], testConfClient)
	}
	iat, iatOK := claims["iat"].(float64)
	exp, expOK := claims["exp"].(float64)
	if !iatOK || !expOK {
		t.Fatalf("iat = %v, exp = %v: both are JSON numbers", claims["iat"], claims["exp"])
	}
	if int64(iat) < before || int64(iat) > time.Now().Unix() {
		t.Errorf("iat = %d is not the time the ID Token was issued", int64(iat))
	}
	if exp <= iat {
		t.Errorf("exp = %d is not after iat = %d", int64(exp), int64(iat))
	}
	if claims["nonce"] != "n-0S6_WzA2Mj" {
		t.Errorf("nonce = %v, want the value the Authentication Request sent, unmodified", claims["nonce"])
	}
}

// Section 2: "ID Tokens MUST be signed using JWS [JWS] and optionally both
// signed and then encrypted using JWS [JWS] and JWE [JWE] respectively,
// thereby providing authentication, integrity, non-repudiation, and
// optionally, confidentiality, per Section 16.14." and "ID Tokens SHOULD NOT
// use the JWS or JWE x5u, x5c, jku, or jwk Header Parameter fields."
// Section 10.1: "The private key used to sign the content MUST be associated
// with a public key used for signature verification published by the sender
// in its JWK Set document. If there are multiple keys in the referenced JWK
// Set document, a kid value MUST be provided in the JOSE Header."
// Section 15.1: "OPs MUST support signing ID Tokens with the RSA SHA-256
// algorithm (an alg value of RS256), unless the OP only supports returning ID
// Tokens from the Token Endpoint (as is the case for the Authorization Code
// Flow) and only allows Clients to register specifying none as the requested
// ID Token signing algorithm."
func TestIDTokenIsSignedWithRS256UnderAKeyTheJWKSetPublishes(t *testing.T) {
	p := newTestPlugin(t)
	if err := p.keySet.Rotate(); err != nil { // the JWK Set now holds more than one key
		t.Fatalf("Rotate: %v", err)
	}
	_, token := tokenExchange(t, p, nil)
	idToken := decodeJSONObject(t, token.Body.Bytes())["id_token"].(string)

	header := joseHeader(t, idToken)
	if header["alg"] != "RS256" {
		t.Fatalf("alg = %v, want RS256", header["alg"])
	}
	for _, name := range []string{"x5u", "x5c", "jku", "jwk"} {
		if _, present := header[name]; present {
			t.Errorf("the JOSE Header carries %s", name)
		}
	}
	kid, _ := header["kid"].(string)
	if kid == "" {
		t.Fatal("the JOSE Header carries no kid although the JWK Set holds several keys")
	}

	published := httptest.NewRecorder()
	p.handleJWKS(published, httptest.NewRequest(http.MethodGet, "/oidc/.well-known/jwks.json", nil))
	var set crypto.JWKS
	if err := json.Unmarshal(published.Body.Bytes(), &set); err != nil {
		t.Fatalf("parse the JWK Set: %v", err)
	}
	if len(set.Keys) < 2 {
		t.Fatalf("the JWK Set holds %d keys, want the current and the retired one", len(set.Keys))
	}
	var verified bool
	for _, key := range set.Keys {
		if key.Kid != kid {
			continue
		}
		if key.Use != "" && key.Use != "sig" {
			t.Errorf("the key %s is published for use %q, not signing", kid, key.Use)
		}
		public, err := key.ToPublicKey()
		if err != nil {
			t.Fatalf("read the published key %s: %v", kid, err)
		}
		if valid, err := crypto.VerifySignatureWithKey(idToken, public); err != nil || !valid {
			t.Fatalf("the ID Token does not verify under the published key %s: %v", kid, err)
		}
		verified = true
	}
	if !verified {
		t.Fatalf("the JWK Set publishes no key with kid %s", kid)
	}
}

// Section 3.1.2.5: "When using the Authorization Code Flow, the Authorization
// Response MUST return the parameters defined in Section 4.1.2 of OAuth 2.0
// [RFC6749] by adding them as query parameters to the redirect_uri specified
// in the Authorization Request using the application/x-www-form-urlencoded
// format, unless a different Response Mode was specified."
// Section 16.22: "Therefore, HTTP 307 redirects MUST NOT be used when
// redirecting to the Redirection URI."
func TestCodeFlowAuthorizationResponseIsAQueryRedirectThatIsNotA307(t *testing.T) {
	p := newTestPlugin(t)
	authorization, _ := tokenExchange(t, p, url.Values{"state": {"af0ifjsldkj"}})

	if authorization.Code == http.StatusTemporaryRedirect || authorization.Code != http.StatusFound {
		t.Fatalf("the Authorization Response is a %d, want 302", authorization.Code)
	}
	location, err := url.Parse(authorization.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Fragment != "" {
		t.Fatalf("the Authorization Response carries a fragment: %s", location)
	}
	if got := location.Scheme + "://" + location.Host + location.Path; got != testRedirectURI {
		t.Fatalf("the Authorization Response went to %s, not the redirect_uri", got)
	}
	parameters := location.Query()
	if parameters.Get("code") == "" || parameters.Get("state") != "af0ifjsldkj" {
		t.Fatalf("the query carries code %q and state %q", parameters.Get("code"), parameters.Get("state"))
	}
}

// Section 3.1.3.3: "The OAuth 2.0 token_type response parameter value MUST be
// Bearer, as specified in OAuth 2.0 Bearer Token Usage [RFC6750], unless
// another Token Type has been negotiated with the Client.", "In addition to
// the response parameters specified by OAuth 2.0, the following parameters
// MUST be included in the response:" (id_token) and "All Token Responses that
// contain tokens, secrets, or other sensitive information MUST include the
// following HTTP response header fields and values:" (Cache-Control:
// no-store).
func TestTokenResponseCarriesAnIDTokenABearerTokenAndNoStore(t *testing.T) {
	p := newTestPlugin(t)
	_, token := tokenExchange(t, p, nil)

	if got := token.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := token.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	body := decodeJSONObject(t, token.Body.Bytes())
	if tokenType, _ := body["token_type"].(string); !strings.EqualFold(tokenType, "Bearer") {
		t.Errorf("token_type = %v, want Bearer", body["token_type"])
	}
	if idToken, _ := body["id_token"].(string); strings.Count(idToken, ".") != 2 {
		t.Errorf("id_token = %v, want a signed JWT", body["id_token"])
	}
	if accessToken, _ := body["access_token"].(string); accessToken == "" {
		t.Error("the Token Response carries no access_token")
	}
}

// Section 3.1.2.3: "The Authentication Request contains the prompt parameter
// with the value login. In this case, the Authorization Server MUST
// reauthenticate the End-User even if the End-User is already authenticated."
// Section 3.1.2.1, max_age: "If the elapsed time is greater than this value,
// the OP MUST attempt to actively re-authenticate the End-User."
func TestPromptLoginAndAnExceededMaxAgeReauthenticateTheEndUser(t *testing.T) {
	p := newTestPlugin(t)
	cookies := sessionOf(t, p, testUserID)

	// A session that is recent enough for max_age answers the request.
	recent := authorizeWithSession(t, p, cookies, url.Values{"max_age": {"3600"}})
	if recent.Code != http.StatusFound || redirectParam(t, recent.Header().Get("Location"), "code") == "" {
		t.Fatalf("a session inside max_age was answered %d %s, want a code", recent.Code, recent.Header().Get("Location"))
	}

	// max_age is exceeded once a second has passed since the sign-in.
	for stored, ok := p.mockIdP.GetSession(cookies[0].Value); ok && time.Since(stored.CreatedAt) < 1100*time.Millisecond; {
		time.Sleep(50 * time.Millisecond)
	}
	for name, extra := range map[string]url.Values{
		"prompt=login": {"prompt": {"login"}, "max_age": {"3600"}},
		"max_age=0":    {"max_age": {"0"}},
		"max_age=1":    {"max_age": {"1"}},
	} {
		t.Run(name, func(t *testing.T) {
			rr := authorizeWithSession(t, p, cookies, extra)
			if rr.Code != http.StatusOK || rr.Header().Get("Location") != "" {
				t.Fatalf("answered %d %s, want the sign-in page", rr.Code, rr.Header().Get("Location"))
			}
			_ = extractLoginRequestID(t, rr.Body.String())
		})
	}
}

// Section 3.1.2.1, prompt: "none The Authorization Server MUST NOT display
// any authentication or consent user interface pages." With a session the
// Authorization Response follows without a page; without one, Section 3.1.2.3
// applies: "In this case, the Authorization Server MUST return an error if an
// End-User is not already Authenticated or could not be silently
// Authenticated."
func TestPromptNoneNeverShowsAPage(t *testing.T) {
	p := newTestPlugin(t)

	without := doAuthorize(t, p, authenticationRequest(url.Values{"prompt": {"none"}}))
	if without.Code != http.StatusFound || without.Body.Len() > 0 && strings.Contains(without.Body.String(), "login_request_id") {
		t.Fatalf("without a session the request was answered %d with a page", without.Code)
	}
	if got := locationError(t, without.Header().Get("Location")).Get("error"); got != "login_required" {
		t.Fatalf("error = %q, want login_required", got)
	}

	with := authorizeWithSession(t, p, sessionOf(t, p, testUserID), url.Values{"prompt": {"none"}})
	if with.Code != http.StatusFound || redirectParam(t, with.Header().Get("Location"), "code") == "" {
		t.Fatalf("with a session the request was answered %d %s, want a code", with.Code, with.Header().Get("Location"))
	}
}

// Section 3.1.2.1, max_age: "When max_age is used, the ID Token returned MUST
// include an auth_time Claim Value." Section 2, auth_time: "When a max_age
// request is made or when auth_time is requested as an Essential Claim, then
// this Claim is REQUIRED; otherwise, its inclusion is OPTIONAL." Section
// 15.1: "OPs MUST support returning the time at which the End-User
// authenticated via the auth_time Claim, when requested, as defined in
// Section 2."
func TestAuthTimeIsReturnedWhenItIsRequested(t *testing.T) {
	for name, extra := range map[string]url.Values{
		"max_age":         {"max_age": {"3600"}},
		"essential claim": {"claims": {`{"id_token":{"auth_time":{"essential":true}}}`}},
	} {
		t.Run(name, func(t *testing.T) {
			p := newTestPlugin(t)
			before := time.Now().Unix()
			_, token := tokenExchange(t, p, extra)
			claims := decodeJWTClaims(t, decodeJSONObject(t, token.Body.Bytes())["id_token"].(string))
			authTime, ok := claims["auth_time"].(float64)
			if !ok {
				t.Fatalf("auth_time = %v, want a JSON number", claims["auth_time"])
			}
			if int64(authTime) < before || int64(authTime) > time.Now().Unix() {
				t.Fatalf("auth_time = %d is not when the End-User signed in", int64(authTime))
			}
		})
	}
}

// Section 15.1 lists what every OP supports, and for these parameters says
// what support means: "OPs MUST support the display parameter, as defined in
// Section 3.1.2. (Note that the minimum level of support required for this
// parameter is simply that its use must not result in an error.)", "OPs MUST
// support requests for preferred languages and scripts for the user interface
// and for Claims via the ui_locales and claims_locales request parameters, as
// defined in Section 3.1.2." and "OPs MUST support requests for specific
// Authentication Context Class Reference values via the acr_values parameter,
// as defined in Section 3.1.2." Section 3.1.2.1, ui_locales, and Section 5.2,
// claims_locales: "An error SHOULD NOT result if some or all of the requested
// locales are not supported by the OpenID Provider." Section 3.1.2.2: "As
// specified in OAuth 2.0 [RFC6749], Authorization Servers SHOULD ignore
// unrecognized request parameters."
func TestDisplayLocaleACRAndUnrecognizedParametersCauseNoError(t *testing.T) {
	for name, extra := range map[string]url.Values{
		"display=page":           {"display": {"page"}},
		"display=popup":          {"display": {"popup"}},
		"display=touch":          {"display": {"touch"}},
		"display=wap":            {"display": {"wap"}},
		"ui_locales":             {"ui_locales": {"fr-CA fr en"}},
		"claims_locales":         {"claims_locales": {"tlh ja-Kana-JP"}},
		"acr_values":             {"acr_values": {"urn:mace:incommon:iap:silver urn:example:unknown"}},
		"login_hint":             {"login_hint": {"alice@example.com"}},
		"unrecognized parameter": {"not_a_defined_parameter": {"value"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := newTestPlugin(t)
			_, token := tokenExchange(t, p, extra)
			if idToken, _ := decodeJSONObject(t, token.Body.Bytes())["id_token"].(string); idToken == "" {
				t.Fatal("the flow returned no ID Token")
			}
		})
	}
}

// Section 3.2.2.10: "nonce Use of the nonce Claim is REQUIRED for this flow."
// and, for at_hash, "If the ID Token is issued from the Authorization
// Endpoint with an access_token value, which is the case for the
// response_type value id_token token, this is REQUIRED; it MAY NOT be used
// when no Access Token is issued, which is the case for the response_type
// value id_token." Section 3.3.2.11, at_hash: "If the ID Token is issued from
// the Authorization Endpoint with an access_token value, which is the case
// for the response_type value code id_token token, this is REQUIRED;
// otherwise, its inclusion is OPTIONAL." and c_hash: "If the ID Token is
// issued from the Authorization Endpoint with a code, which is the case for
// the response_type values code id_token and code id_token token, this is
// REQUIRED; otherwise, its inclusion is OPTIONAL."
func TestAuthorizationEndpointIDTokenCarriesNonceAndTheHashClaims(t *testing.T) {
	for _, responseType := range []string{"id_token", "id_token token", "code id_token", "code id_token token"} {
		t.Run(responseType, func(t *testing.T) {
			p := newTestPlugin(t)
			request := authenticationRequest(url.Values{
				"client_id":             {testPublicClient},
				"response_type":         {responseType},
				"nonce":                 {"n-0S6_WzA2Mj"},
				"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
				"code_challenge_method": {"S256"},
			})
			if !strings.Contains(responseType, "code") {
				request.Del("code_challenge")
				request.Del("code_challenge_method")
			}
			parameters := fragmentParameters(t, p, doAuthorize(t, p, request))
			claims := decodeJWTClaims(t, parameters.Get("id_token"))

			if claims["nonce"] != "n-0S6_WzA2Mj" {
				t.Errorf("nonce = %v, want the value the Authentication Request sent", claims["nonce"])
			}
			accessToken, code := parameters.Get("access_token"), parameters.Get("code")
			if strings.Contains(responseType, "token ") || strings.HasSuffix(responseType, " token") {
				if accessToken == "" {
					t.Fatal("the response carries no access_token")
				}
				if claims["at_hash"] != leftHalfHash(accessToken) {
					t.Errorf("at_hash = %v, want %s", claims["at_hash"], leftHalfHash(accessToken))
				}
			} else if _, present := claims["at_hash"]; present || accessToken != "" {
				t.Errorf("no Access Token is issued for %s, yet at_hash = %v and access_token = %q", responseType, claims["at_hash"], accessToken)
			}
			if strings.Contains(responseType, "code") {
				if code == "" {
					t.Fatal("the response carries no code")
				}
				if claims["c_hash"] != leftHalfHash(code) {
					t.Errorf("c_hash = %v, want %s", claims["c_hash"], leftHalfHash(code))
				}
			}
		})
	}
}

// Section 3.3.3.6: "If an ID Token is returned from both the Authorization
// Endpoint and from the Token Endpoint, which is the case for the
// response_type values code id_token and code id_token token, the iss and sub
// Claim Values MUST be identical in both ID Tokens. All Claims about the
// Authentication event present in either SHOULD be present in both."
func TestHybridFlowIDTokensAgree(t *testing.T) {
	for _, responseType := range []string{"code id_token", "code id_token token"} {
		t.Run(responseType, func(t *testing.T) {
			p := newTestPlugin(t)
			parameters := fragmentParameters(t, p, doAuthorize(t, p, authenticationRequest(url.Values{"response_type": {responseType}})))
			client, _ := p.mockIdP.GetClient(testConfClient)
			token := postTokenForm(t, p, url.Values{
				"grant_type":   {"authorization_code"},
				"code":         {parameters.Get("code")},
				"redirect_uri": {testRedirectURI},
			}, testConfClient, client.Secret)
			if token.Code != http.StatusOK {
				t.Fatalf("token status = %d; body=%s", token.Code, token.Body.String())
			}
			front := decodeJWTClaims(t, parameters.Get("id_token"))
			back := decodeJWTClaims(t, decodeJSONObject(t, token.Body.Bytes())["id_token"].(string))

			for _, name := range []string{"iss", "sub"} {
				if front[name] == nil || front[name] != back[name] {
					t.Errorf("%s is %v from the Authorization Endpoint and %v from the Token Endpoint", name, front[name], back[name])
				}
			}
			for _, name := range []string{"auth_time", "acr", "amr", "nonce"} {
				_, inFront := front[name]
				_, inBack := back[name]
				if inFront != inBack {
					t.Errorf("%s is present in one ID Token only (Authorization Endpoint: %t, Token Endpoint: %t)", name, inFront, inBack)
					continue
				}
				if inFront && !jsonEqual(front[name], back[name]) {
					t.Errorf("%s is %v from the Authorization Endpoint and %v from the Token Endpoint", name, front[name], back[name])
				}
			}
		})
	}
}

func jsonEqual(a, b interface{}) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return string(left) == string(right)
}

// Section 5.3: "The UserInfo Endpoint MUST support the use of the HTTP GET
// and HTTP POST methods defined in RFC 7231 [RFC7231]." and "The UserInfo
// Endpoint MUST accept Access Tokens as OAuth 2.0 Bearer Token Usage
// [RFC6750]." Section 5.3.2: "The UserInfo Claims MUST be returned as the
// members of a JSON object unless a signed or encrypted response was
// requested during Client Registration.", "If a Claim is not returned, that
// Claim Name SHOULD be omitted from the JSON object representing the Claims;
// it SHOULD NOT be present with a null or empty string value.", "The sub
// (subject) Claim MUST always be returned in the UserInfo Response." and "The
// UserInfo Endpoint MUST return a content-type header to indicate which
// format is being returned. The content-type of the HTTP response MUST be
// application/json if the response body is a text JSON object; the response
// body SHOULD be encoded using UTF-8."
func TestUserInfoResponseIsAJSONObjectOverGETAndPOST(t *testing.T) {
	p := newTestPlugin(t)
	_, token := tokenExchange(t, p, url.Values{"scope": {"openid profile email address phone"}})
	tokens := decodeJSONObject(t, token.Body.Bytes())
	accessToken := tokens["access_token"].(string)
	subject := decodeJWTClaims(t, tokens["id_token"].(string))["sub"]

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/oidc/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+accessToken)
			rr := httptest.NewRecorder()
			p.handleUserInfo(rr, req)

			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d; body=%s", rr.Code, rr.Body.String())
			}
			contentType := rr.Header().Get("Content-Type")
			if !strings.HasPrefix(contentType, "application/json") {
				t.Fatalf("Content-Type = %q, want application/json", contentType)
			}
			if strings.Contains(contentType, "charset") && !strings.Contains(strings.ToLower(contentType), "utf-8") {
				t.Fatalf("Content-Type = %q names an encoding other than UTF-8", contentType)
			}
			claims := decodeJSONObject(t, rr.Body.Bytes())
			if claims["sub"] != subject {
				t.Fatalf("sub = %v, want the ID Token's sub %v", claims["sub"], subject)
			}
			if _, ok := claims["name"]; !ok {
				t.Error("the profile scope returned no name")
			}
			for name, value := range claims {
				if value == nil || value == "" {
					t.Errorf("%s is present with the value %#v", name, value)
				}
			}
		})
	}
}

// Section 5.5: "Other members MAY be present. Any members used that are not
// understood MUST be ignored." Section 5.5.1: "Other members MAY be defined
// to provide additional information about the requested Claims. Any members
// used that are not understood MUST be ignored." and "Note that even if the
// Claims are not available because the End-User did not authorize their
// release or they are not present, the Authorization Server MUST NOT generate
// an error when Claims are not returned, whether they are Essential or
// Voluntary, unless otherwise specified in the description of the specific
// claim."
func TestClaimsRequestToleratesUnknownMembersAndUnavailableClaims(t *testing.T) {
	for name, request := range map[string]string{
		"a top-level member that is not understood": `{"id_token":{"name":null},"registration":{"policy":"none"}}`,
		"a claim member that is not understood":     `{"id_token":{"name":{"essential":true,"purpose":"To greet the End-User"}}}`,
		"an Essential Claim the OP does not hold":   `{"id_token":{"http://example.info/claims/groups":{"essential":true}},"userinfo":{"shoe_size":{"essential":true}}}`,
		"a Voluntary Claim the OP does not hold":    `{"id_token":{"http://example.info/claims/groups":null}}`,
	} {
		t.Run(name, func(t *testing.T) {
			p := newTestPlugin(t)
			_, token := tokenExchange(t, p, url.Values{"claims": {request}})
			tokens := decodeJSONObject(t, token.Body.Bytes())
			claims := decodeJWTClaims(t, tokens["id_token"].(string))
			if strings.Contains(request, `"name"`) && claims["name"] == nil {
				t.Errorf("the requested name Claim is not in the ID Token: %v", keysOf(claims))
			}
			for _, absent := range []string{"http://example.info/claims/groups", "shoe_size", "registration"} {
				if _, present := claims[absent]; present {
					t.Errorf("the ID Token carries %s", absent)
				}
			}
			if status := userInfoStatus(t, p, tokens["access_token"].(string)); status != http.StatusOK {
				t.Errorf("UserInfo status = %d, want 200", status)
			}
		})
	}
}

// Section 5.5.1.1: "If the Claim is not Essential and a requested value
// cannot be provided, the Authorization Server SHOULD return the session's
// current acr as the value of the acr Claim."
func TestVoluntaryACRThatCannotBeProvidedReturnsTheSessionsACR(t *testing.T) {
	for name, extra := range map[string]url.Values{
		"claims parameter": {"claims": {`{"id_token":{"acr":{"values":["urn:mace:incommon:iap:silver"]}}}`}},
		"acr_values":       {"acr_values": {"urn:mace:incommon:iap:silver"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := newTestPlugin(t)
			_, token := tokenExchange(t, p, extra)
			claims := decodeJWTClaims(t, decodeJSONObject(t, token.Body.Bytes())["id_token"].(string))
			if claims["acr"] != acrSingleFactorLogin {
				t.Fatalf("acr = %v, want the session's %s", claims["acr"], acrSingleFactorLogin)
			}
		})
	}
}

// Section 12.1: "The Authorization Server MUST validate the Refresh Token,
// MUST verify that it was issued to the Client, and must verify that the
// Client successfully authenticated it has a Client Authentication method."
func TestRefreshTokenIsRedeemedOnlyByTheAuthenticatedClientItWasIssuedTo(t *testing.T) {
	p := newTestPlugin(t)
	issue := func() string {
		tokens := codeFlow(t, p, url.Values{"scope": {"openid offline_access"}, "prompt": {"consent"}})
		refreshToken, _ := tokens["refresh_token"].(string)
		if refreshToken == "" {
			t.Fatal("the flow returned no refresh_token")
		}
		return refreshToken
	}
	client, _ := p.mockIdP.GetClient(testConfClient)
	refresh := func(form url.Values, id, secret string) *httptest.ResponseRecorder {
		form.Set("grant_type", "refresh_token")
		return postTokenForm(t, p, form, id, secret)
	}

	if rr := refresh(url.Values{"refresh_token": {issue()}}, testConfClient, client.Secret+"x"); rr.Code != http.StatusUnauthorized ||
		decodeJSONObject(t, rr.Body.Bytes())["error"] != "invalid_client" {
		t.Errorf("a wrong client secret was answered %d %s, want 401 invalid_client", rr.Code, rr.Body.String())
	}
	if rr := refresh(url.Values{"refresh_token": {issue()}, "client_id": {testPublicClient}}, "", ""); rr.Code != http.StatusBadRequest ||
		decodeJSONObject(t, rr.Body.Bytes())["error"] != "invalid_grant" {
		t.Errorf("another client redeeming the token was answered %d %s, want 400 invalid_grant", rr.Code, rr.Body.String())
	}
	if rr := refresh(url.Values{"refresh_token": {"not-a-refresh-token"}}, testConfClient, client.Secret); rr.Code != http.StatusBadRequest ||
		decodeJSONObject(t, rr.Body.Bytes())["error"] != "invalid_grant" {
		t.Errorf("an unknown refresh token was answered %d %s, want 400 invalid_grant", rr.Code, rr.Body.String())
	}
	if rr := refresh(url.Values{"refresh_token": {issue()}}, testConfClient, client.Secret); rr.Code != http.StatusOK {
		t.Errorf("the client's own refresh was answered %d %s", rr.Code, rr.Body.String())
	}
}

// Section 12.2: "If an ID Token is returned as a result of a token refresh
// request, the following requirements apply:", among them "its iss Claim
// Value MUST be the same as in the ID Token issued when the original
// authentication occurred,", "its sub Claim Value MUST be the same as in the
// ID Token issued when the original authentication occurred,", "its iat Claim
// MUST represent the time that the new ID Token is issued,", "its aud Claim
// Value MUST be the same as in the ID Token issued when the original
// authentication occurred,", "if the ID Token contains an auth_time Claim,
// its value MUST represent the time of the original authentication - not the
// time that the new ID token is issued," and "it SHOULD NOT have a nonce
// Claim, even when the ID Token issued at the time of the original
// authentication contained nonce; however, if it is present, its value MUST
// be the same as in the ID Token issued at the time of the original
// authentication, and".
func TestRefreshedIDTokenKeepsTheOriginalAuthentication(t *testing.T) {
	p := newTestPlugin(t)
	tokens := codeFlow(t, p, url.Values{"scope": {"openid offline_access"}, "prompt": {"consent"}, "nonce": {"n-0S6_WzA2Mj"}})
	original := decodeJWTClaims(t, tokens["id_token"].(string))
	if original["nonce"] != "n-0S6_WzA2Mj" {
		t.Fatalf("the original ID Token's nonce is %v", original["nonce"])
	}

	time.Sleep(1100 * time.Millisecond) // iat is in whole seconds
	before := time.Now().Unix()
	client, _ := p.mockIdP.GetClient(testConfClient)
	rr := postTokenForm(t, p, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokens["refresh_token"].(string)},
	}, testConfClient, client.Secret)
	if rr.Code != http.StatusOK {
		t.Fatalf("refresh status = %d; body=%s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	refreshed := decodeJWTClaims(t, decodeJSONObject(t, rr.Body.Bytes())["id_token"].(string))

	for _, name := range []string{"iss", "sub", "auth_time"} {
		if refreshed[name] == nil || !jsonEqual(refreshed[name], original[name]) {
			t.Errorf("%s = %v, want the original %v", name, refreshed[name], original[name])
		}
	}
	if !jsonEqual(refreshed["aud"], original["aud"]) {
		t.Errorf("aud = %v, want the original %v", refreshed["aud"], original["aud"])
	}
	iat, _ := refreshed["iat"].(float64)
	if int64(iat) < before || int64(iat) <= int64(original["iat"].(float64)) {
		t.Errorf("iat = %d is not the time of the refresh (original %d)", int64(iat), int64(original["iat"].(float64)))
	}
	if nonce, present := refreshed["nonce"]; present {
		t.Errorf("the refreshed ID Token has a nonce Claim: %v", nonce)
	}
}
