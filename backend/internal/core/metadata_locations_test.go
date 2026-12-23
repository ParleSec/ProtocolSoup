package core_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ParleSec/ProtocolSoup/internal/core"
	internalcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oauth2"
)

// RFC 8414 Section 3: each authorization server makes its metadata available
// "at a path formed by inserting a well-known URI string into the
// authorization server's issuer identifier between the host component and the
// path component, if any". Section 3.3: "The "issuer" value returned MUST be
// identical to the authorization server's issuer identifier value into which
// the well-known URI string was inserted to create the URL used to retrieve
// the metadata." Three issuers share this origin, and each document is served
// only where its own issuer identifier puts it.
func TestEachIssuerPublishesMetadataOnlyAtItsOwnLocation(t *testing.T) {
	server := newMetadataTestServer(t)

	for path, issuer := range map[string]string{
		"/.well-known/oauth-authorization-server":           "https://as.example",
		"/.well-known/oauth-authorization-server/oauth2":    "https://as.example/oauth2",
		"/.well-known/oauth-authorization-server/agentauth": "https://as.example/agentauth",
	} {
		if got := getJSON(t, server, path)["issuer"]; got != issuer {
			t.Errorf("GET %s: issuer = %v, want %s", path, got, issuer)
		}
	}

	// https://as.example/oidc is not an issuer identifier, so nothing is
	// published where RFC 8414 or OpenID Connect Discovery would look for
	// its authorization server metadata.
	for _, path := range []string{
		"/.well-known/oauth-authorization-server/oidc",
		"/oidc/.well-known/oauth-authorization-server",
	} {
		request := httptest.NewRequest(http.MethodGet, "https://as.example"+path, nil)
		response := httptest.NewRecorder()
		server.Router().ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404; body = %s", path, response.Code, response.Body.String())
		}
	}
}

// OpenID Connect Discovery 1.0 Section 4: "OpenID Providers supporting
// Discovery MUST make a JSON document available at the path formed by
// concatenating the string /.well-known/openid-configuration to the Issuer."
// Section 4.3: "The issuer value returned MUST be identical to the Issuer URL
// that was used as the prefix to /.well-known/openid-configuration to retrieve
// the configuration information." The Issuer is the origin, so the document is
// served there and at no other path.
func TestProviderConfigurationIsPublishedOnlyAtTheIssuersLocation(t *testing.T) {
	server := newMetadataTestServer(t)

	const location = "/.well-known/openid-configuration"
	configuration := getJSON(t, server, location)
	if configuration["issuer"] != "https://as.example" {
		t.Fatalf("issuer = %v, want the URL %s was appended to", configuration["issuer"], location)
	}

	for _, path := range []string{
		"/oidc/.well-known/openid-configuration",
		"/.well-known/openid-configuration/oidc",
	} {
		request := httptest.NewRequest(http.MethodGet, "https://as.example"+path, nil)
		response := httptest.NewRecorder()
		server.Router().ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404; body = %s", path, response.Code, response.Body.String())
		}
	}

	// Section 4.1: "An OpenID Provider's configuration information MUST be
	// retrieved using an HTTP GET request at the previously specified path."
	post := httptest.NewRecorder()
	server.Router().ServeHTTP(post, httptest.NewRequest(http.MethodPost, "https://as.example"+location, nil))
	if post.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST %s = %d, want 405", location, post.Code)
	}
}

// OpenID Connect Discovery 1.0 Section 3: "The use of CORS at the
// Authorization Endpoint is NOT RECOMMENDED as it is redirected to by the
// client and not directly accessed." The endpoints a Client accesses directly
// "SHOULD support the use of Cross-Origin Resource Sharing (CORS)", and
// Section 4 says the same of the openid-configuration endpoint.
func TestAuthorizationEndpointDoesNotUseCORS(t *testing.T) {
	server := newMetadataTestServer(t)
	const origin = "https://client.example" // an allowed origin of the test server

	send := func(method, path string, preflight bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "https://as.example"+path, nil)
		request.Header.Set("Origin", origin)
		if preflight {
			request.Header.Set("Access-Control-Request-Method", http.MethodGet)
		}
		response := httptest.NewRecorder()
		server.Router().ServeHTTP(response, request)
		return response
	}

	for _, path := range []string{
		"/.well-known/openid-configuration",
		"/oidc/.well-known/jwks.json",
		"/oidc/userinfo",
		"/oidc/token",
	} {
		if got := send(http.MethodGet, path, false).Header().Get("Access-Control-Allow-Origin"); got != origin {
			t.Errorf("GET %s: Access-Control-Allow-Origin = %q, want %q", path, got, origin)
		}
		if got := send(http.MethodOptions, path, true).Header().Get("Access-Control-Allow-Origin"); got != origin {
			t.Errorf("preflight %s: Access-Control-Allow-Origin = %q, want %q", path, got, origin)
		}
	}

	authorize := "/oidc/authorize?response_type=code&client_id=demo-app&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid"
	response := send(http.MethodGet, authorize, false)
	if response.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want the sign-in page", authorize, response.Code)
	}
	for _, preflight := range []bool{false, true} {
		method := http.MethodGet
		if preflight {
			method = http.MethodOptions
		}
		headers := send(method, authorize, preflight).Header()
		for name := range headers {
			if strings.HasPrefix(name, "Access-Control-") {
				t.Errorf("%s %s: the Authorization Endpoint answered with %s: %s", method, authorize, name, headers.Get(name))
			}
		}
	}
}

// OpenID Connect Dynamic Client Registration 1.0 Section 3: "The Client
// Registration Endpoint SHOULD support the use of Cross-Origin Resource
// Sharing (CORS) [CORS] and/or other methods as appropriate to enable
// JavaScript Clients and other Browser-Based Clients to access it." Section 4
// says the same of the Client Configuration Endpoint. A browser sends a
// preflight before a JSON POST and before any request that carries an
// Authorization header, so both the preflight and the request are answered
// for the Client's origin.
func TestClientRegistrationAndConfigurationEndpointsSupportCORS(t *testing.T) {
	server := newMetadataTestServer(t)
	const origin = "https://client.example" // an allowed origin of the test server

	send := func(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "https://as.example"+path, strings.NewReader(body))
		request.Header.Set("Origin", origin)
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		response := httptest.NewRecorder()
		server.Router().ServeHTTP(response, request)
		return response
	}
	wantPreflight := func(path, method, requestHeader string) {
		t.Helper()
		headers := send(http.MethodOptions, path, "", map[string]string{
			"Access-Control-Request-Method":  method,
			"Access-Control-Request-Headers": requestHeader,
		}).Header()
		if got := headers.Get("Access-Control-Allow-Origin"); got != origin {
			t.Fatalf("preflight for %s %s: Access-Control-Allow-Origin = %q, want %q", method, path, got, origin)
		}
		if got := headers.Get("Access-Control-Allow-Methods"); !strings.Contains(got, method) {
			t.Fatalf("preflight for %s %s: Access-Control-Allow-Methods = %q", method, path, got)
		}
		if got := strings.ToLower(headers.Get("Access-Control-Allow-Headers")); !strings.Contains(got, requestHeader) {
			t.Fatalf("preflight for %s %s: Access-Control-Allow-Headers = %q, want %s", method, path, got, requestHeader)
		}
	}

	// The Client Registration Endpoint.
	wantPreflight("/oidc/register", http.MethodPost, "content-type")
	registration := send(http.MethodPost, "/oidc/register", `{"redirect_uris":["https://client.example/callback"]}`,
		map[string]string{"Content-Type": "application/json"})
	if registration.Code != http.StatusCreated {
		t.Fatalf("cross-origin registration = %d %s, want 201", registration.Code, registration.Body.String())
	}
	if got := registration.Header().Get("Access-Control-Allow-Origin"); got != origin {
		t.Fatalf("registration response: Access-Control-Allow-Origin = %q, want %q", got, origin)
	}
	var registered struct {
		ClientID                string `json:"client_id"`
		RegistrationAccessToken string `json:"registration_access_token"`
		RegistrationClientURI   string `json:"registration_client_uri"`
	}
	if err := json.Unmarshal(registration.Body.Bytes(), &registered); err != nil {
		t.Fatal(err)
	}
	configuration, err := url.Parse(registered.RegistrationClientURI)
	if err != nil || configuration.Path == "" {
		t.Fatalf("registration_client_uri = %q", registered.RegistrationClientURI)
	}

	// The Client Configuration Endpoint, at the URL the server gave.
	wantPreflight(configuration.Path, http.MethodGet, "authorization")
	read := send(http.MethodGet, configuration.Path, "", map[string]string{"Authorization": "Bearer " + registered.RegistrationAccessToken})
	if read.Code != http.StatusOK {
		t.Fatalf("cross-origin read = %d %s, want 200", read.Code, read.Body.String())
	}
	if got := read.Header().Get("Access-Control-Allow-Origin"); got != origin {
		t.Fatalf("read response: Access-Control-Allow-Origin = %q, want %q", got, origin)
	}

	// A script reads the challenge of a refused read only when the header
	// is exposed to it.
	refused := send(http.MethodGet, configuration.Path, "", map[string]string{"Authorization": "Bearer not-the-token"})
	if refused.Code != http.StatusUnauthorized {
		t.Fatalf("read with another token = %d, want 401", refused.Code)
	}
	if got := refused.Header().Get("Access-Control-Allow-Origin"); got != origin {
		t.Fatalf("refused read: Access-Control-Allow-Origin = %q, want %q", got, origin)
	}
	if got := refused.Header().Get("Access-Control-Expose-Headers"); !strings.Contains(strings.ToLower(got), "www-authenticate") {
		t.Fatalf("refused read: Access-Control-Expose-Headers = %q, want WWW-Authenticate among them", got)
	}
}

// RFC 9068 Section 4: "Authorization servers SHOULD use OAuth 2.0
// Authorization Server Metadata [RFC8414] to advertise to resource servers
// their signing keys via "jwks_uri" and what "iss" claim value to expect via
// the "issuer" metadata value." A resource server that knows only the issuer
// identifier reads the metadata, fetches the JWK Set at jwks_uri and validates
// an access token with nothing else.
func TestAccessTokenValidatesWithThePublishedMetadataAlone(t *testing.T) {
	const origin = "https://as.example"
	keySet, err := internalcrypto.NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	idp := mockidp.NewMockIdP(keySet)
	idp.SetIssuer(origin)
	engine := lookingglass.NewEngine()
	registry := plugin.NewRegistry()
	if err := registry.Register(oauth2.NewPlugin()); err != nil {
		t.Fatal(err)
	}
	if err := registry.InitializeAll(context.Background(), plugin.PluginConfig{
		BaseURL:      origin,
		KeySet:       keySet,
		MockIdP:      idp,
		LookingGlass: engine,
	}); err != nil {
		t.Fatal(err)
	}
	server := core.NewServer(&core.Config{BaseURL: origin, CORSOrigins: []string{"https://client.example"}}, registry, engine, keySet)

	metadata := getJSON(t, server, "/.well-known/oauth-authorization-server/oauth2")
	issuer, _ := metadata["issuer"].(string)
	jwksURI, _ := metadata["jwks_uri"].(string)
	if !strings.HasPrefix(jwksURI, origin+"/") {
		t.Fatalf("jwks_uri = %q, want a URL at %s", jwksURI, origin)
	}
	published, err := json.Marshal(getJSON(t, server, strings.TrimPrefix(jwksURI, origin)))
	if err != nil {
		t.Fatal(err)
	}
	var jwks internalcrypto.JWKS
	if err := json.Unmarshal(published, &jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) == 0 {
		t.Fatalf("the JWK Set at %s has no keys", jwksURI)
	}

	client, ok := idp.GetClient("machine-client")
	if !ok || client == nil || client.Secret == "" {
		t.Fatal("seeded machine-client is missing")
	}
	tokenEndpoint, _ := metadata["token_endpoint"].(string)
	request := httptest.NewRequest(http.MethodPost, tokenEndpoint, strings.NewReader(url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"api:read"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(client.ID, client.Secret)
	response := httptest.NewRecorder()
	server.Router().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("token status = %d, body = %s", response.Code, response.Body.String())
	}
	var tokens map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &tokens); err != nil {
		t.Fatal(err)
	}
	accessToken, _ := tokens["access_token"].(string)

	claims, err := internalcrypto.ValidateAccessTokenWithJWKS(accessToken, &jwks, issuer, origin+"/oauth2/resource")
	if err != nil {
		t.Fatalf("the access token does not validate with the published issuer and JWK Set: %v", err)
	}
	if claims["iss"] != issuer {
		t.Fatalf("iss = %v, want the metadata issuer %s", claims["iss"], issuer)
	}
}
