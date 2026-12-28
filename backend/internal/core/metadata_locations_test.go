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
	"github.com/ParleSec/ProtocolSoup/internal/protocols/agentauth"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/mcp"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oauth2"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oid4vci"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oid4vp"
	"github.com/go-chi/chi/v5"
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

// originDocument is a document a plugin publishes at a path of the origin, and
// the member of it that holds the identifier the path was formed from.
type originDocument struct {
	path       string
	member     string
	identifier string
}

// assertPublishedOnlyAt requests each document at the path its specification
// forms from its identifier and at paths the specification forms from no
// identifier the plugin has. The first are served to GET and HEAD and hold the
// identifier; the second are answered 404 to both.
func assertPublishedOnlyAt(t *testing.T, server *core.Server, published []originDocument, notFormed []string) {
	t.Helper()

	status := func(method, path string) int {
		response := httptest.NewRecorder()
		server.Router().ServeHTTP(response, httptest.NewRequest(method, "https://as.example"+path, nil))
		return response.Code
	}

	for _, document := range published {
		if document.member != "" {
			if got := getJSON(t, server, document.path)[document.member]; got != document.identifier {
				t.Errorf("GET %s: %s = %v, want %s", document.path, document.member, got, document.identifier)
			}
		}
		if got := status(http.MethodGet, document.path); got != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", document.path, got)
		}
		if got := status(http.MethodHead, document.path); got != http.StatusOK {
			t.Errorf("HEAD %s = %d, want 200", document.path, got)
		}
	}
	for _, path := range notFormed {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			if got := status(method, path); got != http.StatusNotFound {
				t.Errorf("%s %s = %d, want 404", method, path, got)
			}
		}
	}
}

// RFC 8414 Section 3: "Authorization servers supporting metadata MUST make a
// JSON document containing metadata as specified in Section 2 available at a
// path formed by inserting a well-known URI string into the authorization
// server's issuer identifier between the host component and the path
// component, if any." Section 3.1: "If the issuer identifier value contains a
// path component, any terminating "/" MUST be removed before inserting
// "/.well-known/" and the well-known URI suffix between the host component and
// the path component." The OAuth 2.0 plugin's issuer is the origin followed by
// /oauth2. The plugin is mounted at /oauth2, and the well-known string
// appended to the issuer is not a path Section 3 forms.
func TestOAuth2MetadataIsServedOnlyAtThePathOfItsIssuer(t *testing.T) {
	assertPublishedOnlyAt(t, newProxyTestServer(t, ""),
		[]originDocument{
			{"/.well-known/oauth-authorization-server/oauth2", "issuer", "https://as.example/oauth2"},
		},
		[]string{
			"/oauth2/.well-known/oauth-authorization-server",
			"/oauth2/.well-known/oauth-authorization-server/oauth2",
			"/.well-known/oauth-authorization-server/oauth2/",
			"/.well-known/oauth-authorization-server/oauth2/other",
		})
}

// The agentic registration server's issuer is the origin followed by
// /agentauth, and RFC 8414 Section 3 places its metadata as it does the OAuth
// 2.0 plugin's above.
func TestAgentAuthMetadataIsServedOnlyAtThePathOfItsIssuer(t *testing.T) {
	assertPublishedOnlyAt(t, newProxyTestServer(t, "", agentauth.NewPlugin()),
		[]originDocument{
			{"/.well-known/oauth-authorization-server/agentauth", "issuer", "https://as.example/agentauth"},
		},
		[]string{
			"/agentauth/.well-known/oauth-authorization-server",
			"/agentauth/.well-known/oauth-authorization-server/",
			"/agentauth/.well-known/oauth-authorization-server/agentauth",
			"/.well-known/oauth-authorization-server/agentauth/",
			"/.well-known/oauth-authorization-server/agentauth/other",
		})
}

// OpenID4VCI 1.0 Section 12.2.2: "Credential Issuers publishing metadata MUST
// make a JSON document available at the path formed by inserting the string
// /.well-known/openid-credential-issuer into the Credential Issuer Identifier
// between the host component and the path component, if any." Section 12.2.4
// has the Wallet obtain the authorization server's metadata "from the
// oauth-authorization-server well-known location as defined in Section 3 of
// [RFC8414]", and SD-JWT VC draft 11 Section 5 places JWT VC Issuer Metadata
// "at the location formed by inserting the well-known string
// /.well-known/jwt-vc-issuer between the host component and the path
// component (if any) of the iss claim value in the JWT." The identifier in all
// three is the origin followed by /oid4vci. The bare well-known paths are
// those of an identifier with no path component, and a path with a terminating
// "/" is that of another Credential Issuer Identifier, compared as Section
// 12.2.4 compares it: "using a simple string comparison with no normalization".
func TestCredentialIssuerDocumentsAreServedOnlyAtThePathsOfItsIdentifier(t *testing.T) {
	assertPublishedOnlyAt(t, newProxyTestServer(t, "", oid4vci.NewPlugin()),
		[]originDocument{
			{"/.well-known/openid-credential-issuer/oid4vci", "credential_issuer", "https://as.example/oid4vci"},
			{"/.well-known/oauth-authorization-server/oid4vci", "issuer", "https://as.example/oid4vci"},
			{"/.well-known/jwt-vc-issuer/oid4vci", "issuer", "https://as.example/oid4vci"},
		},
		[]string{
			"/oid4vci/.well-known/openid-credential-issuer",
			"/oid4vci/.well-known/openid-credential-issuer/",
			"/oid4vci/.well-known/oauth-authorization-server",
			"/oid4vci/.well-known/oauth-authorization-server/",
			"/oid4vci/.well-known/jwt-vc-issuer",
			"/.well-known/openid-credential-issuer",
			"/.well-known/openid-credential-issuer/oid4vci/",
			"/.well-known/openid-credential-issuer/oid4vci/other",
			"/.well-known/oauth-authorization-server/oid4vci/",
			"/.well-known/jwt-vc-issuer",
			"/.well-known/jwt-vc-issuer/oid4vci/",
		})
}

// AI Catalog 0.9, Well-Known URI: "To support automated discovery, hosts MAY
// serve an AI Catalog at the following well-known URI". RFC 8615 Section 3: "A
// well-known URI is a URI [RFC3986] whose path component begins with the
// characters "/.well-known/"". The MCP plugin is mounted at /mcp, and a path
// under it is not that URI.
func TestAICatalogIsServedOnlyAtItsWellKnownURI(t *testing.T) {
	server := newProxyTestServer(t, "", mcp.NewPlugin())
	assertPublishedOnlyAt(t, server,
		[]originDocument{{path: "/.well-known/ai-catalog.json"}},
		[]string{
			"/mcp/.well-known/ai-catalog.json",
			"/.well-known/ai-catalog.json/",
			"/.well-known/ai-catalog.json/mcp",
		})

	response := httptest.NewRecorder()
	server.Router().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://as.example/.well-known/ai-catalog.json", nil))
	if got := response.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/ai-catalog+json") {
		t.Errorf("Content-Type = %q, want application/ai-catalog+json", got)
	}
}

// RFC 9728 Section 3: "Protected resources supporting metadata MUST make a
// JSON document containing metadata as specified in Section 2 available at a
// URL formed by inserting a well-known URI string into the protected
// resource's resource identifier between the host component and the path
// and/or query components, if any." The OpenID Connect plugin publishes the
// metadata of two resource identifiers, the origin and the UserInfo endpoint,
// beside the two documents of its Issuer. It is mounted at /oidc, and no
// identifier it has forms a path under that mount.
func TestOpenIDProviderDocumentsAreServedOnlyAtThePathsOfItsIdentifiers(t *testing.T) {
	assertPublishedOnlyAt(t, newProxyTestServer(t, ""),
		[]originDocument{
			{"/.well-known/openid-configuration", "issuer", "https://as.example"},
			{"/.well-known/oauth-authorization-server", "issuer", "https://as.example"},
			{"/.well-known/oauth-protected-resource", "resource", "https://as.example"},
			{"/.well-known/oauth-protected-resource/oidc/userinfo", "resource", "https://as.example/oidc/userinfo"},
		},
		[]string{
			"/oidc/.well-known/openid-configuration",
			"/oidc/.well-known/oauth-authorization-server",
			"/oidc/.well-known/oauth-protected-resource",
			"/oidc/.well-known/oauth-protected-resource/oidc/userinfo",
			"/.well-known/oauth-protected-resource/oidc",
			"/.well-known/oauth-protected-resource/oidc/userinfo/",
		})
}

// OpenID SSF 1.0 Section 7.2: "Transmitters supporting Discovery MUST make a
// JSON document available at the path formed by inserting the string
// "/.well-known/ssf-configuration" into the Issuer between the host component
// and the path component, if any." The Transmitter's Issuer is the origin.
func TestTransmitterConfigurationIsServedOnlyAtThePathOfItsIssuerByTheServer(t *testing.T) {
	assertPublishedOnlyAt(t, newProxyTestServer(t, "", ssfPlugin(t)),
		[]originDocument{
			{"/.well-known/ssf-configuration", "issuer", "https://as.example"},
		},
		[]string{
			"/ssf/.well-known/ssf-configuration",
			"/.well-known/ssf-configuration/",
			"/.well-known/ssf-configuration/ssf",
		})
}

// RFC 9110 Section 9.1: "All general-purpose servers MUST support the methods
// GET and HEAD." Section 9.3.2: "The HEAD method is identical to GET except
// that the server MUST NOT send content in the response." and "The server
// SHOULD send the same header fields in response to a HEAD request as it would
// have sent if the request method had been GET." Every route of the server and
// of its plugins that is registered for GET is asked for with both methods.
func TestEveryGetRouteAnswersHead(t *testing.T) {
	server := newProxyTestServer(t, "", agentauth.NewPlugin(), oid4vci.NewPlugin(), oid4vp.NewPlugin(), ssfPlugin(t), mcp.NewPlugin())

	send := func(method, path string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "https://as.example"+path, nil)
		// A request this host sends itself is not counted against a client's
		// allowance, which two requests to every route would exhaust.
		request.RemoteAddr = "127.0.0.1:49152"
		response := httptest.NewRecorder()
		server.Router().ServeHTTP(response, request)
		return response
	}

	routes := 0
	err := chi.Walk(server.Router(), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		// A route with a parameter has no one path to ask for, and the
		// WebSocket route answers GET by upgrading the connection.
		if method != http.MethodGet || strings.ContainsAny(route, "{*") || strings.HasPrefix(route, "/ws/") {
			return nil
		}
		routes++
		get, head := send(http.MethodGet, route), send(http.MethodHead, route)
		if head.Code != get.Code {
			t.Errorf("HEAD %s = %d, GET = %d", route, head.Code, get.Code)
		}
		if head.Body.Len() != 0 {
			t.Errorf("HEAD %s sent %d bytes of content", route, head.Body.Len())
		}
		if got, want := head.Header().Get("Content-Type"), get.Header().Get("Content-Type"); got != want {
			t.Errorf("HEAD %s Content-Type = %q, GET sent %q", route, got, want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if routes < 40 {
		t.Fatalf("walked %d GET routes, want the routes of every plugin", routes)
	}

	// Section 15.5.6: "The origin server MUST generate an Allow header field
	// in a 405 response containing a list of the target resource's currently
	// supported methods."
	for _, path := range []string{"/health", "/oidc/jwks", "/.well-known/openid-configuration"} {
		response := send(http.MethodDelete, path)
		allowed := strings.Join(response.Header().Values("Allow"), ", ")
		if response.Code != http.StatusMethodNotAllowed || allowed != "GET, HEAD" {
			t.Errorf("DELETE %s = %d with Allow %q, want 405 with GET, HEAD", path, response.Code, allowed)
		}
	}

	// A cross-origin HEAD is answered with the CORS header fields of a GET.
	request := httptest.NewRequest(http.MethodHead, "https://as.example/oidc/jwks", nil)
	request.Header.Set("Origin", "https://client.example")
	response := httptest.NewRecorder()
	server.Router().ServeHTTP(response, request)
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "https://client.example" {
		t.Errorf("cross-origin HEAD: Access-Control-Allow-Origin = %q, want the allowed origin", got)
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
