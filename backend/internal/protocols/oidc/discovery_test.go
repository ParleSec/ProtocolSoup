package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ParleSec/ProtocolSoup/pkg/models"
)

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// TestDiscoveryMetadataIsAccurate pins OpenID Connect Discovery 1.0 Section 3:
// advertised metadata MUST reflect actual behaviour. Every advertised value
// here must be one the OP genuinely delivers, and nothing the OP cannot do may
// be advertised.
func TestDiscoveryMetadataIsAccurate(t *testing.T) {
	p := newTestPlugin(t)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	rr := httptest.NewRecorder()
	p.handleDiscovery(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("discovery status = %d, want 200", rr.Code)
	}

	var doc models.DiscoveryDocument
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}

	// Issuer-prefixed endpoints (OIDC Discovery 1.0 Section 4.3).
	issuer := p.mockIdP.GetIssuer()
	if doc.Issuer != issuer {
		t.Errorf("issuer = %q, want %q", doc.Issuer, issuer)
	}
	if !strings.HasPrefix(doc.AuthorizationEndpoint, issuer) {
		t.Errorf("authorization_endpoint %q not prefixed by issuer %q", doc.AuthorizationEndpoint, issuer)
	}
	if !strings.HasPrefix(doc.TokenEndpoint, issuer) {
		t.Errorf("token_endpoint %q not prefixed by issuer %q", doc.TokenEndpoint, issuer)
	}

	// ID Token signing: RS256 only (crypto/jwt.go always signs RS256). ES256 is
	// published in JWKS but never used to sign ID Tokens, so it must not be
	// advertised here (OIDC Core 1.0 Section 3.1.3.7).
	if !contains(doc.IDTokenSigningAlgValuesSupported, "RS256") {
		t.Errorf("id_token_signing_alg_values_supported must include RS256, got %v", doc.IDTokenSigningAlgValuesSupported)
	}
	if contains(doc.IDTokenSigningAlgValuesSupported, "ES256") {
		t.Errorf("ES256 must not be advertised: ID Tokens are RS256-signed, got %v", doc.IDTokenSigningAlgValuesSupported)
	}

	// Grant types: the OIDC token endpoint accepts authorization_code and
	// refresh_token only; client_credentials lives on the OAuth 2.0 endpoint.
	if !contains(doc.GrantTypesSupported, "authorization_code") || !contains(doc.GrantTypesSupported, "refresh_token") {
		t.Errorf("grant_types_supported missing required grants, got %v", doc.GrantTypesSupported)
	}
	if contains(doc.GrantTypesSupported, "client_credentials") {
		t.Errorf("client_credentials must not be advertised on the OIDC token endpoint, got %v", doc.GrantTypesSupported)
	}

	// Claims: at_hash and c_hash are emitted; the full profile-scope set is now
	// populated on the demo users, so each may be advertised (OIDC Core 1.0
	// Section 5.4). Anything advertised here must be genuinely returnable.
	for _, claim := range []string{
		"sub", "iss", "aud", "exp", "iat", "auth_time", "at_hash", "c_hash",
		"acr", "amr",
		"name", "given_name", "family_name", "middle_name", "nickname",
		"preferred_username", "profile", "picture", "website", "gender",
		"birthdate", "zoneinfo", "locale", "updated_at",
		"email", "email_verified", "address", "phone_number", "phone_number_verified",
	} {
		if !contains(doc.ClaimsSupported, claim) {
			t.Errorf("claims_supported missing %q, got %v", claim, doc.ClaimsSupported)
		}
	}

	// Scopes: every advertised scope must return genuine claims. The demo users
	// populate address and phone, so those scopes are advertised alongside the
	// core set (OIDC Core 1.0 Section 5.4).
	for _, scope := range []string{"openid", "profile", "email", "address", "phone"} {
		if !contains(doc.ScopesSupported, scope) {
			t.Errorf("scopes_supported missing %q, got %v", scope, doc.ScopesSupported)
		}
	}

	// The OP performs a single genuine authentication context (single-factor
	// password) and advertises it so acr_values requests can be satisfied
	// truthfully (OIDC Core 1.0 Section 2). No higher assurance level is claimed.
	if !contains(doc.ACRValuesSupported, "urn:protocolsoup:ac:password") {
		t.Errorf("acr_values_supported must advertise the password context, got %v", doc.ACRValuesSupported)
	}

	// Response modes the OP actually implements. form_post is advertised because
	// the authorization endpoint delivers responses in a POST body for it,
	// enabling the Form Post OP profiles (OAuth 2.0 Form Post Response Mode).
	for _, mode := range []string{"query", "fragment", "form_post"} {
		if !contains(doc.ResponseModesSupported, mode) {
			t.Errorf("response_modes_supported must include %q, got %v", mode, doc.ResponseModesSupported)
		}
	}

	// When Dynamic Registration is disabled, request_uri remains unsupported and
	// must be advertised false. request_uri_parameter_supported defaults to true,
	// so emitting false is required for accuracy (OIDC Discovery 1.0 Section 3).
	// When Dynamic Registration is enabled, discovery advertises true and the
	// authorization endpoint fetches signed Request Objects by reference.
	if doc.RequestParameterSupported {
		t.Errorf("request_parameter_supported must be false: the OP rejects the request parameter")
	}
	if doc.RequestURIParameterSupported {
		t.Errorf("request_uri_parameter_supported must be false when Dynamic Registration is disabled, got true")
	}
	// request_uri_parameter_supported defaults to true, so the false value must
	// be present in the emitted document, not merely absent.
	if !strings.Contains(rr.Body.String(), `"request_uri_parameter_supported":false`) {
		t.Errorf("discovery document must emit request_uri_parameter_supported:false explicitly; body=%s", rr.Body.String())
	}

	// The OP honours the claims request parameter (OIDC Core 1.0 Section 5.5).
	// claims_parameter_supported defaults to false, so true must be emitted
	// explicitly to be accurate (OIDC Discovery 1.0 Section 3).
	if !doc.ClaimsParameterSupported {
		t.Errorf("claims_parameter_supported must be true: the OP honours the claims parameter")
	}
	if !strings.Contains(rr.Body.String(), `"claims_parameter_supported":true`) {
		t.Errorf("discovery document must emit claims_parameter_supported:true explicitly; body=%s", rr.Body.String())
	}
	if !doc.AuthorizationResponseIssParameterSupported {
		t.Errorf("authorization_response_iss_parameter_supported must be true (RFC 9207 / FAPI 2.0 SP)")
	}
	if !strings.Contains(rr.Body.String(), `"authorization_response_iss_parameter_supported":true`) {
		t.Errorf("discovery document must emit authorization_response_iss_parameter_supported:true; body=%s", rr.Body.String())
	}
}

// TestOIDCJWKSOmitsOKP pins that the OIDC jwks_uri publishes only RSA/EC keys.
// The KeySet still holds Ed25519 material, but OIDC discovery only advertises
// RS256 for ID Tokens and JWKS consumers that reject OKP/Ed25519 are common.
func TestOIDCJWKSOmitsOKP(t *testing.T) {
	p := newTestPlugin(t)
	if err := p.keySet.Rotate(); err != nil {
		t.Fatalf("rotate: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	rr := httptest.NewRecorder()
	p.handleJWKS(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("jwks status = %d, want 200", rr.Code)
	}

	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &jwks); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	if len(jwks.Keys) == 0 {
		t.Fatal("jwks has no keys")
	}
	for _, key := range jwks.Keys {
		if key.Kty == "OKP" {
			t.Fatalf("OIDC JWKS must not publish OKP keys, found kid=%s", key.Kid)
		}
		if key.Kty != "RSA" && key.Kty != "EC" {
			t.Fatalf("unexpected kty %q for kid %s", key.Kty, key.Kid)
		}
	}
}

// OpenID Connect Discovery 1.0 Section 3 defines the OpenID Provider
// Metadata. Of the members it requires: "issuer REQUIRED. URL using the https
// scheme with no query or fragment components that the OP asserts as its
// Issuer Identifier.", "authorization_endpoint REQUIRED. URL of the OP's
// OAuth 2.0 Authorization Endpoint [OpenID.Core]. This URL MUST use the https
// scheme and MAY contain port, path, and query parameter components.",
// "token_endpoint URL of the OP's OAuth 2.0 Token Endpoint [OpenID.Core]. This
// is REQUIRED unless only the Implicit Flow is used.", "jwks_uri REQUIRED. URL
// of the OP's JWK Set [JWK] document, which MUST use the https scheme.",
// "response_types_supported REQUIRED. JSON array containing a list of the
// OAuth 2.0 response_type values that this OP supports. Dynamic OpenID
// Providers MUST support the code, id_token, and the id_token token Response
// Type values.", "subject_types_supported REQUIRED. JSON array containing a
// list of the Subject Identifier types that this OP supports. Valid types
// include pairwise and public." and "id_token_signing_alg_values_supported
// REQUIRED. JSON array containing a list of the JWS signing algorithms (alg
// values) supported by the OP for the ID Token to encode the Claims in a JWT
// [JWT]. The algorithm RS256 MUST be included." Of the members it recommends:
// "userinfo_endpoint RECOMMENDED. URL of the OP's UserInfo Endpoint
// [OpenID.Core]. This URL MUST use the https scheme and MAY contain port,
// path, and query parameter components.", "scopes_supported RECOMMENDED. JSON
// array containing a list of the OAuth 2.0 [RFC6749] scope values that this
// server supports. The server MUST support the openid scope value." and
// "claims_supported RECOMMENDED. JSON array containing a list of the Claim
// Names of the Claims that the OpenID Provider MAY be able to supply values
// for." For grant_types_supported: "Dynamic OpenID Providers MUST support the
// authorization_code and implicit Grant Type values and MAY support other
// Grant Types." For token_endpoint_auth_signing_alg_values_supported:
// "Servers SHOULD support RS256. The value none MUST NOT be used."
func TestProviderConfigurationCarriesTheMetadataSection3Defines(t *testing.T) {
	p := newTestPlugin(t)
	document := metadataDocument(t, p.handleDiscovery, providerConfigurationWellKnown)
	issuer := p.mockIdP.GetIssuer()

	if document["issuer"] != issuer {
		t.Errorf("issuer = %v, want %s", document["issuer"], issuer)
	}
	if parsed, err := url.Parse(issuer); err != nil || parsed.Scheme != "https" || parsed.RawQuery != "" || parsed.Fragment != "" {
		t.Errorf("issuer %s is not an https URL without query or fragment components", issuer)
	}
	for _, member := range []string{"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"} {
		value, _ := document[member].(string)
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Fragment != "" {
			t.Errorf("%s = %q, want an https URL", member, value)
		}
	}
	list := func(member string) []string {
		raw, _ := document[member].([]interface{})
		values := make([]string, 0, len(raw))
		for _, value := range raw {
			text, ok := value.(string)
			if !ok {
				t.Errorf("%s holds %v, not a string", member, value)
			}
			values = append(values, text)
		}
		if len(values) == 0 {
			t.Errorf("%s is absent or empty", member)
		}
		return values
	}
	for member, required := range map[string][]string{
		"response_types_supported":                         {"code", "id_token", "id_token token"},
		"grant_types_supported":                            {"authorization_code", "implicit"},
		"id_token_signing_alg_values_supported":            {"RS256"},
		"scopes_supported":                                 {"openid"},
		"claims_supported":                                 {"sub"},
		"token_endpoint_auth_signing_alg_values_supported": {"RS256"},
	} {
		values := list(member)
		for _, want := range required {
			if !contains(values, want) {
				t.Errorf("%s = %v does not list %s", member, values, want)
			}
		}
	}
	for _, subjectType := range list("subject_types_supported") {
		if subjectType != "public" && subjectType != "pairwise" {
			t.Errorf("subject_types_supported lists %q, which is neither public nor pairwise", subjectType)
		}
	}
	for _, member := range []string{"id_token_signing_alg_values_supported", "token_endpoint_auth_signing_alg_values_supported"} {
		if contains(list(member), "none") {
			t.Errorf("%s lists none", member)
		}
	}
}

// OpenID Connect Discovery 1.0 Section 4: "openid-configuration MUST point to
// a JSON document compliant with this specification and MUST be returned
// using the application/json content type." Section 4.2: "A successful
// response MUST use the 200 OK HTTP status code and return a JSON object
// using the application/json content type that contains a set of Claims as
// its members that are a subset of the Metadata values defined in Section 3."
// Section 4.3: "This MUST also be identical to the iss Claim value in ID
// Tokens issued from this Issuer."
func TestProviderConfigurationResponseIsAJSONObjectNamingTheIDTokenIssuer(t *testing.T) {
	p := newTestPlugin(t)
	rr := httptest.NewRecorder()
	p.handleDiscovery(rr, httptest.NewRequest(http.MethodGet, providerConfigurationWellKnown, nil))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if got := rr.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	document := decodeJSONObject(t, rr.Body.Bytes())

	_, token := tokenExchange(t, p, nil)
	claims := decodeJWTClaims(t, decodeJSONObject(t, token.Body.Bytes())["id_token"].(string))
	if document["issuer"] != claims["iss"] {
		t.Fatalf("issuer = %v, the ID Token's iss = %v", document["issuer"], claims["iss"])
	}
}
