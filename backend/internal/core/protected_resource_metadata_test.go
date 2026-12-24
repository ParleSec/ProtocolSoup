package core_test

import (
	"context"
	"encoding/base64"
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
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oauth2"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oidc"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/scim"
)

func TestProtectedResourceMetadataDocuments(t *testing.T) {
	server := newMetadataTestServer(t)

	testCases := []struct {
		path             string
		wantResource     string
		wantAuthServers  []string
		wantScope        string
		wantBearerMethod string
	}{
		{
			path:             "/.well-known/oauth-protected-resource",
			wantResource:     "https://as.example",
			wantAuthServers:  []string{"https://as.example", "https://as.example/oauth2", "https://as.example/agentauth"},
			wantScope:        "openid",
			wantBearerMethod: "header",
		},
		{
			path:             "/.well-known/oauth-protected-resource/oidc/userinfo",
			wantResource:     "https://as.example/oidc/userinfo",
			wantAuthServers:  []string{"https://as.example"},
			wantScope:        "openid",
			wantBearerMethod: "header",
		},
		{
			path:             "/.well-known/oauth-protected-resource/oauth2/resource",
			wantResource:     "https://as.example/oauth2/resource",
			wantAuthServers:  []string{"https://as.example/oauth2"},
			wantScope:        "api:read",
			wantBearerMethod: "header",
		},
		{
			path:             "/.well-known/oauth-protected-resource/scim/v2",
			wantResource:     "https://as.example/scim/v2",
			wantAuthServers:  []string{"https://as.example/oauth2"},
			wantScope:        "scim.read",
			wantBearerMethod: "header",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.path, func(t *testing.T) {
			metadata := getJSON(t, server, testCase.path)

			if metadata["resource"] != testCase.wantResource {
				t.Errorf("resource = %#v, want %q", metadata["resource"], testCase.wantResource)
			}
			if got := stringSlice(metadata["authorization_servers"]); !equalStrings(got, testCase.wantAuthServers) {
				t.Errorf("authorization_servers = %v, want %v", got, testCase.wantAuthServers)
			}
			if got := stringSlice(metadata["scopes_supported"]); !containsString(got, testCase.wantScope) {
				t.Errorf("scopes_supported = %v, want it to contain %q", got, testCase.wantScope)
			}
			if got := stringSlice(metadata["bearer_methods_supported"]); !containsString(got, testCase.wantBearerMethod) {
				t.Errorf("bearer_methods_supported = %v, want it to contain %q", got, testCase.wantBearerMethod)
			}
		})
	}
}

// RFC 9728 Section 4: "lists in the authorization server metadata and
// protected resource metadata should be cross-checked against one another for
// consistency". Every resource an authorization server lists publishes that
// identifier and names the server, and an access token issued for one of its
// scopes has the identifier in "aud" and the server in "iss". It holds for
// whatever identifier SCIM_RESOURCE configures.
func TestAccessTokenNamesThePublishedResourceAndIssuer(t *testing.T) {
	for _, scimResource := range []string{"", "https://as.example/tenants/a%20b/scim", "https://as.example/a%2Fb"} {
		t.Run("SCIM_RESOURCE="+scimResource, func(t *testing.T) {
			server := newMetadataTestServer(t)
			if scimResource != "" {
				server = newMetadataTestServerWith(t, scimResource)
			}

			published := map[string]map[string]interface{}{}
			for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server/oauth2"} {
				authorizationServer := getJSON(t, server, path)
				resources := stringSlice(authorizationServer["protected_resources"])
				if len(resources) == 0 {
					t.Fatalf("%s lists no protected_resources", path)
				}
				for _, resource := range resources {
					metadata := getJSON(t, server, "/.well-known/oauth-protected-resource"+strings.TrimPrefix(resource, "https://as.example"))
					if metadata["resource"] != resource {
						t.Errorf("resource = %v, want %s", metadata["resource"], resource)
					}
					if got := stringSlice(metadata["authorization_servers"]); !equalStrings(got, []string{authorizationServer["issuer"].(string)}) {
						t.Errorf("%s authorization_servers = %v, want %v", resource, got, authorizationServer["issuer"])
					}
					for _, scope := range stringSlice(metadata["scopes_supported"]) {
						if other, taken := published[path+scope]; taken {
							t.Errorf("%s is published by %v and %s", scope, other["resource"], resource)
						}
						published[path+scope] = metadata
					}
				}
			}

			for clientID, scope := range map[string]string{"scim-client": "scim.read", "machine-client": "api:read"} {
				claims := clientCredentialsClaims(t, server, clientID, scope)
				metadata := published["/.well-known/oauth-authorization-server/oauth2"+scope]
				if metadata == nil {
					t.Fatalf("no resource publishes %s", scope)
				}
				audience, _ := claims["aud"].(string)
				if audiences := stringSlice(claims["aud"]); len(audiences) == 1 {
					audience = audiences[0]
				}
				if audience != metadata["resource"] {
					t.Errorf("%s: aud = %v, want %v", scope, claims["aud"], metadata["resource"])
				}
				if got := stringSlice(metadata["authorization_servers"]); !equalStrings(got, []string{claims["iss"].(string)}) {
					t.Errorf("%s: iss = %v, want %v", scope, claims["iss"], got)
				}
			}
			if scimResource != "" {
				request := httptest.NewRequest(http.MethodGet, "https://as.example/.well-known/oauth-protected-resource/scim/v2", nil)
				response := httptest.NewRecorder()
				server.Router().ServeHTTP(response, request)
				if response.Code != http.StatusNotFound {
					t.Errorf("the default identifier's metadata answers %d, want 404", response.Code)
				}
			}
		})
	}
}

// An identifier that no metadata URL can be derived from publishes none.
func TestProtectedResourceMetadataPath(t *testing.T) {
	for resource, want := range map[string]string{
		"https://r.example":           "/.well-known/oauth-protected-resource",
		"https://r.example/":          "/.well-known/oauth-protected-resource",
		"https://r.example/resource1": "/.well-known/oauth-protected-resource/resource1",
		"https://r.example/a?b=c":     "",
		"https://r.example/a#b":       "",
		"https://r.example/{a}":       "",
		"https://r.example/a%20b":     "/.well-known/oauth-protected-resource/a b",
		"https://r.example/a%2Fb":     "/.well-known/oauth-protected-resource/a%2Fb",
		"urn:example:scim":            "",
		"scim":                        "",
	} {
		if got := plugin.ProtectedResourceMetadataPath(resource); got != want {
			t.Errorf("ProtectedResourceMetadataPath(%q) = %q, want %q", resource, got, want)
		}
	}
}

// clientCredentialsClaims requests an access token as a demo client and reads
// its claims.
func clientCredentialsClaims(t *testing.T, server *core.Server, clientID, scope string) map[string]interface{} {
	t.Helper()
	secret := ""
	clients, _ := getJSON(t, server, "/oauth2/demo/clients")["clients"].([]interface{})
	for _, listed := range clients {
		if client, ok := listed.(map[string]interface{}); ok && client["id"] == clientID {
			secret, _ = client["secret"].(string)
		}
	}
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
	request := httptest.NewRequest(http.MethodPost, "https://as.example/oauth2/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(clientID, secret)
	response := httptest.NewRecorder()
	server.Router().ServeHTTP(response, request)
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != http.StatusOK {
		t.Fatalf("token request for %s: %d %s", clientID, response.Code, response.Body.String())
	}
	parts := strings.Split(body.AccessToken, ".")
	if len(parts) != 3 {
		t.Fatalf("access token %q is not a JWT", body.AccessToken)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// RFC 9728 Section 3: the authorization servers advertised by the protected
// resource must actually publish metadata whose issuer matches.
func TestProtectedResourceAdvertisesResolvableAuthorizationServers(t *testing.T) {
	server := newMetadataTestServer(t)

	metadata := getJSON(t, server, "/.well-known/oauth-protected-resource")

	// RFC 8414 Section 3.1 well-known URL for each advertised issuer. An
	// issuer with no path component uses the bare suffix; one with a path
	// component has that component appended to it.
	metadataURLs := map[string]string{
		"https://as.example":           "/.well-known/oauth-authorization-server",
		"https://as.example/oauth2":    "/.well-known/oauth-authorization-server/oauth2",
		"https://as.example/agentauth": "/.well-known/oauth-authorization-server/agentauth",
	}

	for _, issuer := range stringSlice(metadata["authorization_servers"]) {
		metadataPath, known := metadataURLs[issuer]
		if !known {
			t.Fatalf("advertised authorization server %q has no known metadata URL", issuer)
		}
		document := getJSON(t, server, metadataPath)
		if document["issuer"] != issuer {
			t.Errorf("%s issuer = %#v, want %q", metadataPath, document["issuer"], issuer)
		}
	}
}

// OpenID Connect Discovery 1.0 Section 4 keeps the OP configuration at its own
// well-known location. Adding the RFC 8414 document for the same issuer must
// not displace it, and the two must agree on who the issuer is.
func TestOriginIssuerPublishesBothMetadataDocuments(t *testing.T) {
	server := newMetadataTestServer(t)

	oauthMetadata := getJSON(t, server, "/.well-known/oauth-authorization-server")
	openIDMetadata := getJSON(t, server, "/.well-known/openid-configuration")

	if oauthMetadata["issuer"] != "https://as.example" {
		t.Errorf("RFC 8414 issuer = %#v, want %q", oauthMetadata["issuer"], "https://as.example")
	}
	if oauthMetadata["issuer"] != openIDMetadata["issuer"] {
		t.Errorf("issuer mismatch: RFC 8414 has %#v, OpenID Connect Discovery has %#v",
			oauthMetadata["issuer"], openIDMetadata["issuer"])
	}
	if oauthMetadata["token_endpoint"] != openIDMetadata["token_endpoint"] {
		t.Errorf("token_endpoint mismatch: RFC 8414 has %#v, OpenID Connect Discovery has %#v",
			oauthMetadata["token_endpoint"], openIDMetadata["token_endpoint"])
	}
}

// The auth.md discovery skill has an agent read the agent_auth block from
// authorization server metadata, so every endpoint it names has to resolve.
func TestAgentAuthBlockIsPublishedAndResolvable(t *testing.T) {
	server := newMetadataTestServer(t)

	for _, path := range []string{
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/agentauth",
	} {
		metadata := getJSON(t, server, path)

		block, ok := metadata["agent_auth"].(map[string]interface{})
		if !ok {
			t.Fatalf("%s has no agent_auth block", path)
		}

		for _, field := range []string{"skill", "register_uri", "identity_endpoint", "claim_uri", "revocation_uri"} {
			value, _ := block[field].(string)
			if value == "" {
				t.Errorf("%s agent_auth.%s is missing", path, field)
			}
		}

		if got := stringSlice(block["identity_types_supported"]); !containsString(got, "anonymous") {
			t.Errorf("%s agent_auth.identity_types_supported = %v, want it to contain %q", path, got, "anonymous")
		}

		anonymous, ok := block["anonymous"].(map[string]interface{})
		if !ok {
			t.Fatalf("%s agent_auth has no anonymous registration method", path)
		}
		if got := stringSlice(anonymous["credential_types_supported"]); len(got) == 0 {
			t.Errorf("%s agent_auth.anonymous.credential_types_supported is empty", path)
		}
		if claimURI, _ := anonymous["claim_uri"].(string); claimURI == "" {
			t.Errorf("%s agent_auth.anonymous.claim_uri is missing", path)
		}
	}
}

// RFC 9728 Section 5.1: a rejected request points the client at the metadata.
func TestUserInfoChallengeAdvertisesResourceMetadata(t *testing.T) {
	server := newMetadataTestServer(t)

	request := httptest.NewRequest(http.MethodGet, "https://as.example/oidc/userinfo", nil)
	response := httptest.NewRecorder()
	server.Router().ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", response.Code)
	}

	challenge := response.Header().Get("WWW-Authenticate")
	if !strings.HasPrefix(challenge, "Bearer ") {
		t.Fatalf("WWW-Authenticate = %q, want a Bearer challenge", challenge)
	}
	wantParam := `resource_metadata="https://as.example/.well-known/oauth-protected-resource/oidc/userinfo"`
	if !strings.Contains(challenge, wantParam) {
		t.Errorf("WWW-Authenticate = %q, want it to contain %s", challenge, wantParam)
	}
}

func newMetadataTestServer(t *testing.T) *core.Server {
	t.Helper()
	return newMetadataTestServerWith(t, "")
}

// newMetadataTestServerWith configures the SCIM service provider's resource
// identifier, which is its default when scimResource is "".
func newMetadataTestServerWith(t *testing.T, scimResource string) *core.Server {
	t.Helper()
	for _, name := range []string{"SCIM_AS_ISSUER", "SCIM_AS_JWKS_URI", "SCIM_AS_INTROSPECT_URI", "SCIM_AS_INTROSPECT_CLIENT_SECRET", "SSF_RESOURCE"} {
		t.Setenv(name, "")
	}
	t.Setenv("SCIM_RESOURCE", scimResource)
	t.Setenv("SCIM_DATA_DIR", t.TempDir())
	t.Setenv("SCIM_RETENTION", "0")

	keySet, err := internalcrypto.NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	idp := mockidp.NewMockIdP(keySet)
	idp.SetIssuer("https://as.example")
	engine := lookingglass.NewEngine()
	registry := plugin.NewRegistry()
	oauthPlugin := oauth2.NewPlugin()
	if err := registry.Register(oauthPlugin); err != nil {
		t.Fatal(err)
	}
	oidcPlugin := oidc.NewPlugin(oauthPlugin)
	if err := registry.Register(oidcPlugin); err != nil {
		t.Fatal(err)
	}
	agentAuthPlugin := agentauth.NewPlugin()
	if err := registry.Register(agentAuthPlugin); err != nil {
		t.Fatal(err)
	}
	oidcPlugin.SetAgentAuthProvider(agentAuthPlugin)
	scimPlugin := scim.NewPlugin()
	if err := registry.Register(scimPlugin); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := scimPlugin.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if err := registry.InitializeAll(context.Background(), plugin.PluginConfig{
		BaseURL:      "https://as.example",
		KeySet:       keySet,
		MockIdP:      idp,
		LookingGlass: engine,
	}); err != nil {
		t.Fatal(err)
	}

	return core.NewServer(&core.Config{
		BaseURL:     "https://as.example",
		CORSOrigins: []string{"https://client.example"},
	}, registry, engine, keySet)
}

func getJSON(t *testing.T, server *core.Server, path string) map[string]interface{} {
	t.Helper()

	request := httptest.NewRequest(http.MethodGet, "https://as.example"+path, nil)
	response := httptest.NewRecorder()
	server.Router().ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, body = %s", path, response.Code, response.Body.String())
	}
	if contentType := response.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "application/json") {
		t.Fatalf("GET %s Content-Type = %q, want application/json", path, contentType)
	}

	var document map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return document
}

func stringSlice(value interface{}) []string {
	raw, ok := value.([]interface{})
	if !ok {
		return nil
	}
	result := make([]string, 0, len(raw))
	for _, item := range raw {
		if text, ok := item.(string); ok {
			result = append(result, text)
		}
	}
	return result
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
