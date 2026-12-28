package core_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ParleSec/ProtocolSoup/internal/core"
	internalcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/agentauth"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oauth2"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oid4vci"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oidc"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/scim"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/ssf"
)

func TestProtectedResourceMetadataDocuments(t *testing.T) {
	server := newMetadataTestServerWith(t, metadataDeployment{})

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
			wantAuthServers:  []string{"https://as.example/agentauth", "https://as.example/oauth2"},
			wantScope:        "agent:read",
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
		{
			path:             "/.well-known/oauth-protected-resource/oid4vci",
			wantResource:     "https://as.example/oid4vci",
			wantAuthServers:  []string{"https://as.example/oid4vci"},
			wantScope:        "vc:university_degree",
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
// identifier, names the server, and lists only scopes that one of its servers
// grants; and an access token has a published identifier in "aud", one of that
// resource's servers in "iss" and its scopes in "scope". It holds for whatever
// SSF_RESOURCE and SCIM_RESOURCE configure, and in each service's process.
func TestAccessTokenNamesThePublishedResourceAndIssuer(t *testing.T) {
	services := map[string][]string{
		"monolith":              nil,
		"federation service":    {"oauth2", "oidc", "agentauth", "oid4vci"},
		"vc service":            {"oauth2", "oidc", "oid4vci"},
		"without a transmitter": {"oauth2", "oidc", "agentauth"},
	}
	for name, deployment := range map[string]metadataDeployment{
		"defaults":                            {},
		"SCIM_RESOURCE with an escaped space": {scimResource: "https://as.example/tenants/a%20b/scim"},
		"SCIM_RESOURCE with an escaped slash": {scimResource: "https://as.example/a%2Fb"},
		"SSF_RESOURCE is the origin":          {ssfResource: "https://as.example/"},
		"SSF_RESOURCE has a path":             {ssfResource: "https://as.example/ssf"},
		"SSF_RESOURCE names no protocol":      {ssfResource: "https://as.example/streams/{a}*"},
		"SSF_RESOURCE has a query":            {ssfResource: "https://as.example/ssf?tenant=1"},
		"SSF_RESOURCE is another origin":      {ssfResource: "https://ssf.example"},
		"both are one identifier":             {ssfResource: "https://api.example/v1", scimResource: "https://api.example/v1"},
	} {
		for service, plugins := range services {
			t.Run(name+"/"+service, func(t *testing.T) {
				deployment.plugins = plugins
				server := newMetadataTestServerWith(t, deployment)

				grantedScopes := map[string][]string{}
				listedBy := map[string][]string{}
				for issuer, path := range metadataPathByIssuer {
					response := get(server, "https://as.example"+path)
					if response.Code == http.StatusNotFound {
						continue
					}
					authorizationServer := decodeJSON(t, response)
					if authorizationServer["issuer"] != issuer {
						t.Fatalf("%s: issuer = %v, want %s", path, authorizationServer["issuer"], issuer)
					}
					grantedScopes[issuer] = stringSlice(authorizationServer["scopes_supported"])
					listedBy[issuer] = stringSlice(authorizationServer["protected_resources"])
					if len(listedBy[issuer]) == 0 {
						t.Fatalf("%s lists no protected_resources", path)
					}
				}

				published := map[string]map[string]interface{}{}
				for issuer, resources := range listedBy {
					for _, resource := range resources {
						metadata := decodeJSON(t, get(server, metadataURL(t, resource)))
						published[resource] = metadata
						if metadata["resource"] != resource {
							t.Errorf("resource = %v, want %s", metadata["resource"], resource)
						}
						servers := stringSlice(metadata["authorization_servers"])
						if !containsString(servers, issuer) {
							t.Errorf("%s authorization_servers = %v, want it to contain %s", resource, servers, issuer)
						}
						for _, scope := range stringSlice(metadata["scopes_supported"]) {
							if !slices.ContainsFunc(servers, func(server string) bool { return containsString(grantedScopes[server], scope) }) {
								t.Errorf("%s lists the scope %s, which none of %v grants", resource, scope, servers)
							}
						}
						for _, server := range servers {
							if !containsString(listedBy[server], resource) {
								t.Errorf("%s names %s, which does not list it", resource, server)
							}
						}
					}
				}

				tokens := []map[string]interface{}{
					clientCredentialsClaims(t, server, "scim-client", "scim.read"),
					clientCredentialsClaims(t, server, "machine-client", "api:read"),
					clientCredentialsClaims(t, server, mockidp.SSFStreamClientID, "ssf.read ssf.manage"),
				}
				if _, registersAgents := listedBy["https://as.example/agentauth"]; registersAgents {
					tokens = append(tokens, agentClaims(t, server))
				}
				for _, claims := range tokens {
					audience, _ := claims["aud"].(string)
					if audiences := stringSlice(claims["aud"]); len(audiences) == 1 {
						audience = audiences[0]
					}
					metadata := published[audience]
					if metadata == nil {
						t.Errorf("nothing publishes metadata for aud %v of scope %v", claims["aud"], claims["scope"])
						continue
					}
					if got := stringSlice(metadata["authorization_servers"]); !containsString(got, claims["iss"].(string)) {
						t.Errorf("%s: iss = %v, want one of %v", audience, claims["iss"], got)
					}
					for _, scope := range strings.Fields(claims["scope"].(string)) {
						if got := stringSlice(metadata["scopes_supported"]); !containsString(got, scope) {
							t.Errorf("%s: scope %s is not in %v", audience, scope, got)
						}
					}
				}
			})
		}
	}
}

// Metadata is published for the identifiers tokens name and for no others.
// RFC 9728 Section 3.3: "If these values are not identical, the data contained
// in the response MUST NOT be used."
func TestProtectedResourceMetadataIsOnlyForPublishedIdentifiers(t *testing.T) {
	// The vc service runs no agentic registration server, so no access
	// token of this deployment names its origin.
	vc := newMetadataTestServerWith(t, metadataDeployment{
		ssfResource:  "https://as.example/ssf",
		scimResource: "https://as.example/tenant/scim",
		plugins:      []string{"oauth2", "oidc", "oid4vci"},
	})
	for _, location := range []string{
		"https://as.example/.well-known/oauth-protected-resource",
		"https://as.example/.well-known/oauth-protected-resource/",
		"https://as.example/.well-known/oauth-protected-resource/scim/v2",
		"https://as.example/.well-known/oauth-protected-resource/ssf?tenant=1",
		"https://as.example/oidc/.well-known/oauth-protected-resource",
	} {
		if response := get(vc, location); response.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404; body = %s", location, response.Code, response.Body.String())
		}
	}

	// Two identifiers with no path share the well-known path on two hosts.
	server := newMetadataTestServerWith(t, metadataDeployment{ssfResource: "https://ssf.example"})
	for location, want := range map[string]string{
		"https://as.example/.well-known/oauth-protected-resource":  "https://as.example",
		"https://ssf.example/.well-known/oauth-protected-resource": "https://ssf.example",
		// A host that a proxy put there.
		"http://backend:8080/.well-known/oauth-protected-resource": "https://as.example",
	} {
		metadata := decodeJSON(t, get(server, location))
		if metadata["resource"] != want {
			t.Errorf("GET %s: resource = %v, want %s", location, metadata["resource"], want)
		}
		wantServer := map[string]string{"https://as.example": "https://as.example/agentauth", "https://ssf.example": "https://as.example/oauth2"}[want]
		if got := stringSlice(metadata["authorization_servers"]); !equalStrings(got, []string{wantServer}) {
			t.Errorf("%s authorization_servers = %v, want only %s", want, got, wantServer)
		}
	}

	post := httptest.NewRecorder()
	server.Router().ServeHTTP(post, httptest.NewRequest(http.MethodPost, "https://as.example/.well-known/oauth-protected-resource", nil))
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("POST = %d with Allow %q, want 405 with GET, HEAD", post.Code, post.Header().Get("Allow"))
	}
}

// The Transmitter publishes its own metadata where it runs: in a process with
// no authorization server, and in place of the authorization server's
// description of it, since only the Transmitter knows which issuer it accepts.
func TestTransmitterDescribesItself(t *testing.T) {
	alone := newMetadataTestServerWith(t, metadataDeployment{plugins: []string{"ssf"}})
	metadata := decodeJSON(t, get(alone, "https://as.example/.well-known/oauth-protected-resource"))
	if got := stringSlice(metadata["authorization_servers"]); !equalStrings(got, []string{"https://as.example/oauth2"}) {
		t.Errorf("authorization_servers = %v", got)
	}
	if got := stringSlice(metadata["scopes_supported"]); !equalStrings(got, []string{"ssf.read", "ssf.manage"}) {
		t.Errorf("scopes_supported = %v", got)
	}

	external := newMetadataTestServerWith(t, metadataDeployment{
		ssfResource: "https://as.example/ssf",
		ssfIssuer:   "https://login.example",
	})
	metadata = decodeJSON(t, get(external, "https://as.example/.well-known/oauth-protected-resource/ssf"))
	if got := stringSlice(metadata["authorization_servers"]); !equalStrings(got, []string{"https://login.example"}) {
		t.Errorf("authorization_servers = %v, want the issuer the Transmitter accepts", got)
	}
}

// The origin is described the same whether the Transmitter runs in the
// process that runs the agentic registration server or in a service of its
// own, where the authorization server describes it: the same name, issuers
// and scopes, in the same order. How the Transmitter accepts a token is its
// own to publish, so that member is not compared.
func TestOriginMetadataIsTheSameWhereverTheTransmitterRuns(t *testing.T) {
	const path = "/.well-known/oauth-protected-resource"
	oneProcess := getJSON(t, newMetadataTestServerWith(t, metadataDeployment{}), path)
	federation := getJSON(t, newMetadataTestServerWith(t, metadataDeployment{plugins: []string{"oauth2", "oidc", "agentauth", "oid4vci"}}), path)

	for _, member := range []string{"resource", "resource_name", "authorization_servers", "scopes_supported", "resource_documentation"} {
		if oneProcess[member] == nil {
			t.Errorf("one process publishes no %s", member)
		}
		if !reflect.DeepEqual(oneProcess[member], federation[member]) {
			t.Errorf("%s\n one process:        %v\n federation service: %v", member, oneProcess[member], federation[member])
		}
	}
}

// An identifier that no metadata URL can be formed from publishes none, and
// the authorization server does not list it.
func TestProtectedResourceMetadataURL(t *testing.T) {
	const wellKnown = "https://r.example/.well-known/oauth-protected-resource"
	for resource, want := range map[string]string{
		"https://r.example":            wellKnown,
		"https://r.example/":           wellKnown,
		"https://r.example/resource1":  wellKnown + "/resource1",
		"https://r.example/resource1/": wellKnown + "/resource1/",
		"https://r.example/a?b=c":      wellKnown + "/a?b=c",
		"https://r.example?b=c":        wellKnown + "?b=c",
		"https://r.example/a%20b":      wellKnown + "/a%20b",
		"https://r.example/a%2Fb":      wellKnown + "/a%2Fb",
		"https://r.example/a#b":        "",
		"https://r.example/a#":         "",
		"urn:example:ssf":              "",
		"ssf":                          "",
	} {
		got := ""
		if location := plugin.ProtectedResourceMetadataURL(resource); location != nil {
			got = location.String()
		}
		if got != want {
			t.Errorf("ProtectedResourceMetadataURL(%q) = %q, want %q", resource, got, want)
		}
	}

	server := newMetadataTestServerWith(t, metadataDeployment{ssfResource: "urn:example:ssf"})
	listed := stringSlice(getJSON(t, server, "/.well-known/oauth-authorization-server/oauth2")["protected_resources"])
	if !equalStrings(listed, []string{"https://as.example/oauth2/resource", "https://as.example/scim/v2"}) {
		t.Errorf("protected_resources = %v", listed)
	}
}

// metadataPathByIssuer is where RFC 8414 Section 3.1 puts the metadata of each
// authorization server a deployment can run.
var metadataPathByIssuer = map[string]string{
	"https://as.example":           "/.well-known/oauth-authorization-server",
	"https://as.example/oauth2":    "/.well-known/oauth-authorization-server/oauth2",
	"https://as.example/agentauth": "/.well-known/oauth-authorization-server/agentauth",
	"https://as.example/oid4vci":   "/.well-known/oauth-authorization-server/oid4vci",
}

// metadataURL inserts the well-known string the way a client does, from the
// text of the identifier alone.
func metadataURL(t *testing.T, resource string) string {
	t.Helper()
	host, found := strings.CutPrefix(resource, "https://")
	if !found {
		t.Fatalf("resource identifier %q does not use the https scheme", resource)
	}
	end := strings.IndexAny(host, "/?")
	if end < 0 {
		end = len(host)
	}
	return "https://" + host[:end] + "/.well-known/oauth-protected-resource" + host[end:]
}

// agentClaims registers an agent anonymously, redeems its identity assertion
// and reads the access token's claims.
func agentClaims(t *testing.T, server *core.Server) map[string]interface{} {
	t.Helper()
	register := httptest.NewRequest(http.MethodPost, "https://as.example/agentauth/identity", strings.NewReader(`{"type":"anonymous"}`))
	register.Header.Set("Content-Type", "application/json")
	registered := httptest.NewRecorder()
	server.Router().ServeHTTP(registered, register)
	assertion, _ := decodeJSON(t, registered)["identity_assertion"].(string)

	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	request := httptest.NewRequest(http.MethodPost, "https://as.example/agentauth/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return accessTokenClaims(t, server, request)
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
	return accessTokenClaims(t, server, request)
}

// accessTokenClaims sends a token request and reads the access token's claims.
func accessTokenClaims(t *testing.T, server *core.Server, request *http.Request) map[string]interface{} {
	t.Helper()
	response := httptest.NewRecorder()
	server.Router().ServeHTTP(response, request)
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != http.StatusOK {
		t.Fatalf("token request at %s: %d %s", request.URL, response.Code, response.Body.String())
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

	for _, issuer := range stringSlice(metadata["authorization_servers"]) {
		metadataPath, known := metadataPathByIssuer[issuer]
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
	return newMetadataTestServerWith(t, metadataDeployment{plugins: []string{"oauth2", "oidc", "agentauth", "scim"}})
}

// metadataDeployment is what a deployment configures about its protected
// resources: the identifiers, "" for the default, the issuer the Transmitter
// accepts, and the plugins that run in the process, all of them when nil.
type metadataDeployment struct {
	ssfResource  string
	ssfIssuer    string
	scimResource string
	plugins      []string
}

func newMetadataTestServerWith(t *testing.T, deployment metadataDeployment) *core.Server {
	t.Helper()
	for _, name := range []string{"SCIM_AS_ISSUER", "SCIM_AS_JWKS_URI", "SCIM_AS_INTROSPECT_URI", "SCIM_AS_INTROSPECT_CLIENT_SECRET", "SSF_AS_INTROSPECT_URI", "SSF_AS_INTROSPECT_CLIENT_SECRET"} {
		t.Setenv(name, "")
	}
	t.Setenv("SCIM_RESOURCE", deployment.scimResource)
	t.Setenv("SCIM_DATA_DIR", t.TempDir())
	t.Setenv("SCIM_RETENTION", "0")
	t.Setenv("SSF_RESOURCE", deployment.ssfResource)
	t.Setenv("SSF_AS_ISSUER", deployment.ssfIssuer)
	t.Setenv("SSF_AS_JWKS_URI", "https://as.example/api/.well-known/jwks.json")
	t.Setenv("SSF_DATA_DIR", t.TempDir())
	t.Setenv("SSF_RECEIVER_PORT", "0")

	keySet, err := internalcrypto.NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	idp := mockidp.NewMockIdP(keySet)
	idp.SetIssuer("https://as.example")
	engine := lookingglass.NewEngine()

	// In the order cmd/server registers them.
	oauthPlugin := oauth2.NewPlugin()
	oidcPlugin := oidc.NewPlugin(oauthPlugin)
	agentAuthPlugin := agentauth.NewPlugin()
	registry := plugin.NewRegistry()
	for _, p := range []plugin.ProtocolPlugin{oauthPlugin, oidcPlugin, agentAuthPlugin, oid4vci.NewPlugin(), scim.NewPlugin(), ssf.NewPlugin()} {
		if deployment.plugins != nil && !slices.Contains(deployment.plugins, p.Info().ID) {
			continue
		}
		if err := registry.Register(p); err != nil {
			t.Fatal(err)
		}
	}
	if _, registersAgents := registry.Get("agentauth"); registersAgents {
		oidcPlugin.SetAgentAuthProvider(agentAuthPlugin)
	}
	t.Cleanup(func() {
		if err := registry.ShutdownAll(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if err := registry.InitializeAll(context.Background(), plugin.PluginConfig{
		BaseURL:      "https://as.example",
		KeySet:       keySet,
		MockIdP:      idp,
		LookingGlass: engine,
		// Dynamic Client Registration is on in the server's default
		// configuration.
		OIDCDynamicRegistrationEnabled: true,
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
	return decodeJSON(t, get(server, "https://as.example"+path))
}

func get(server *core.Server, location string) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	server.Router().ServeHTTP(response, httptest.NewRequest(http.MethodGet, location, nil))
	return response
}

func decodeJSON(t *testing.T, response *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if contentType := response.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", contentType)
	}

	var document map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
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
