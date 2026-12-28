package oauth2

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// The tests in this file cover OAuth 2.0 Authorization Server Metadata (RFC
// 8414) for the authorization server at /oauth2, whose issuer identifier is
// {origin}/oauth2.

const rfc8414IssuerOrigin = "https://as.example"

// authorizationServerMetadataAt asks for path of the origin, which the
// server's router answers with the routes the plugin registers there.
func authorizationServerMetadataAt(t *testing.T, server *oauthAssertionTestServer, path string) *httptest.ResponseRecorder {
	t.Helper()
	server.plugin.baseURL = rfc8414IssuerOrigin
	origin := chi.NewRouter()
	server.plugin.RegisterOriginRoutes(origin)
	recorder := httptest.NewRecorder()
	origin.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, rfc8414IssuerOrigin+path, nil))
	return recorder
}

// authorizationServerMetadata returns the document served at the location RFC
// 8414 Section 3 derives from the issuer identifier.
func authorizationServerMetadata(t *testing.T, server *oauthAssertionTestServer) map[string]interface{} {
	t.Helper()
	recorder := authorizationServerMetadataAt(t, server, "/.well-known/oauth-authorization-server/oauth2")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	var metadata map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	return metadata
}

func metadataStrings(t *testing.T, metadata map[string]interface{}, name string) []string {
	t.Helper()
	raw, ok := metadata[name].([]interface{})
	if !ok {
		t.Fatalf("%s = %#v, want a JSON array", name, metadata[name])
	}
	values := make([]string, 0, len(raw))
	for _, item := range raw {
		value, ok := item.(string)
		if !ok {
			t.Fatalf("%s holds %#v, want strings", name, item)
		}
		values = append(values, value)
	}
	return values
}

func hasString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// RFC 8414 Section 2 makes "issuer" and "response_types_supported" REQUIRED,
// "authorization_endpoint" "REQUIRED unless no grant types are supported that
// use the authorization endpoint", "token_endpoint" "REQUIRED unless only the
// implicit grant type is supported", and "scopes_supported" RECOMMENDED. The
// issuer is "a URL that uses the "https" scheme and has no query or fragment
// components".
func TestAuthorizationServerMetadataCarriesTheRequiredMembers(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	metadata := authorizationServerMetadata(t, server)

	issuer, _ := metadata["issuer"].(string)
	parsed, err := url.Parse(issuer)
	if err != nil {
		t.Fatal(err)
	}
	if issuer != rfc8414IssuerOrigin+"/oauth2" {
		t.Fatalf("issuer = %q, want %q", issuer, rfc8414IssuerOrigin+"/oauth2")
	}
	if parsed.Scheme != "https" || parsed.RawQuery != "" || parsed.Fragment != "" || strings.ContainsAny(issuer, "?#") {
		t.Fatalf("issuer %q is not an https URL with no query or fragment component", issuer)
	}

	// This server supports the authorization code and implicit grants, which
	// use the authorization endpoint, and grants other than implicit, which
	// use the token endpoint.
	if got := metadata["authorization_endpoint"]; got != issuer+"/authorize" {
		t.Errorf("authorization_endpoint = %v, want %s", got, issuer+"/authorize")
	}
	if got := metadata["token_endpoint"]; got != issuer+"/token" {
		t.Errorf("token_endpoint = %v, want %s", got, issuer+"/token")
	}

	// response_types_supported lists what the authorization endpoint
	// accepts: code and token, and nothing it refuses.
	responseTypes := metadataStrings(t, metadata, "response_types_supported")
	if len(responseTypes) != 2 || !hasString(responseTypes, "code") || !hasString(responseTypes, "token") {
		t.Errorf("response_types_supported = %v, want [code token]", responseTypes)
	}

	// scopes_supported lists scope values this server grants.
	scopes := metadataStrings(t, metadata, "scopes_supported")
	for _, scope := range []string{"profile", "email", "api:read", "api:write", "ssf.read", "ssf.manage", "scim.read", "scim.write"} {
		if !hasString(scopes, scope) {
			t.Errorf("scopes_supported %v does not list %s", scopes, scope)
		}
	}
}

// RFC 8414 Section 2, jwks_uri: "This URL MUST use the "https" scheme."
func TestAuthorizationServerMetadataJWKSURIUsesHTTPS(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	metadata := authorizationServerMetadata(t, server)
	jwksURI, _ := metadata["jwks_uri"].(string)
	parsed, err := url.Parse(jwksURI)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Scheme != "https" || parsed.Host != "as.example" {
		t.Fatalf("jwks_uri = %q, want an https URL at the issuer's host", jwksURI)
	}
}

// RFC 8414 Section 2, for the token endpoint and again for the revocation
// endpoint: "This metadata entry MUST be present if either of these
// authentication methods are specified in the
// "token_endpoint_auth_methods_supported" entry." "Servers SHOULD support
// "RS256"." "The value "none" MUST NOT be used."
func TestAuthorizationServerMetadataListsClientAssertionAlgorithms(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	metadata := authorizationServerMetadata(t, server)

	for methods, algorithms := range map[string]string{
		"token_endpoint_auth_methods_supported":      "token_endpoint_auth_signing_alg_values_supported",
		"revocation_endpoint_auth_methods_supported": "revocation_endpoint_auth_signing_alg_values_supported",
	} {
		listed := metadataStrings(t, metadata, methods)
		if !hasString(listed, "private_key_jwt") && !hasString(listed, "client_secret_jwt") {
			t.Fatalf("%s = %v lists neither JWT method, so this test checks nothing", methods, listed)
		}
		values := metadataStrings(t, metadata, algorithms)
		if !hasString(values, "RS256") {
			t.Errorf("%s = %v does not list RS256", algorithms, values)
		}
		if hasString(values, "none") {
			t.Errorf("%s = %v lists none", algorithms, values)
		}
	}

	// The introspection endpoint lists neither JWT method, so its signing
	// algorithm entry has nothing to describe and is absent.
	introspection := metadataStrings(t, metadata, "introspection_endpoint_auth_methods_supported")
	if hasString(introspection, "private_key_jwt") || hasString(introspection, "client_secret_jwt") {
		if _, present := metadata["introspection_endpoint_auth_signing_alg_values_supported"]; !present {
			t.Errorf("introspection_endpoint_auth_signing_alg_values_supported is missing while %v lists a JWT method", introspection)
		}
	}
}

// RFC 8414 Section 3: the document is available "at a path formed by
// inserting a well-known URI string into the authorization server's issuer
// identifier between the host component and the path component, if any".
// Section 3.3: "The "issuer" value returned MUST be identical to the
// authorization server's issuer identifier value into which the well-known
// URI string was inserted to create the URL used to retrieve the metadata."
// The bare well-known path is the location of the issuer {origin}, which is
// the OpenID Provider, so this server does not answer there.
func TestAuthorizationServerMetadataIsServedForItsOwnIssuerOnly(t *testing.T) {
	server := newOAuthAssertionTestServer(t)

	inserted := authorizationServerMetadataAt(t, server, "/.well-known/oauth-authorization-server/oauth2")
	if inserted.Code != http.StatusOK {
		t.Fatalf("status at the inserted location = %d", inserted.Code)
	}
	var metadata map[string]interface{}
	if err := json.Unmarshal(inserted.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata["issuer"] != rfc8414IssuerOrigin+"/oauth2" {
		t.Fatalf("issuer = %v, want the identifier the well-known string was inserted into", metadata["issuer"])
	}

	for _, path := range []string{
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/",
		"/.well-known/oauth-authorization-server/oauth2/",
		"/.well-known/oauth-authorization-server/oauth2/extra",
		"/.well-known/oauth-authorization-server/oidc",
		"/oauth2/.well-known/oauth-authorization-server",
	} {
		if got := authorizationServerMetadataAt(t, server, path).Code; got != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404: that is not the location of this issuer identifier", path, got)
		}
	}
}

// RFC 8414 Section 3.2: "A successful response MUST use the 200 OK HTTP
// status code and return a JSON object using the "application/json" content
// type that contains a set of claims as its members that are a subset of the
// metadata values defined in Section 2." and "Claims with zero elements MUST
// be omitted from the response."
func TestAuthorizationServerMetadataResponseIsAJSONObjectWithoutEmptyClaims(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	recorder := authorizationServerMetadataAt(t, server, "/.well-known/oauth-authorization-server/oauth2")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/json" && !strings.HasPrefix(got, "application/json;") {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	var metadata map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &metadata); err != nil {
		t.Fatalf("the response is not a JSON object: %v", err)
	}
	if len(metadata) == 0 {
		t.Fatal("the JSON object has no members")
	}
	for name, value := range metadata {
		if values, isArray := value.([]interface{}); isArray && len(values) == 0 {
			t.Errorf("%s is an empty array; a claim with zero elements is omitted", name)
		}
		if value == nil {
			t.Errorf("%s is null", name)
		}
	}
}
