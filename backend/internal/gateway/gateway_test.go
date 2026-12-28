package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newFakeUpstream(t *testing.T, name string, protocolIDs ...string) *httptest.Server {
	t.Helper()
	protocols := make([]ProtocolSummary, 0, len(protocolIDs))
	for _, id := range protocolIDs {
		protocols = append(protocols, ProtocolSummary{ID: id})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/protocols" {
			_ = json.NewEncoder(w).Encode(protocolListResponse{Protocols: protocols})
			return
		}
		w.Header().Set("X-Upstream", name)
		w.Header().Set("X-Upstream-Path", r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	return server
}

// OpenID Connect Discovery 1.0 Section 3: "The use of CORS at the
// Authorization Endpoint is NOT RECOMMENDED as it is redirected to by the
// client and not directly accessed." The gateway adds CORS to what it proxies,
// except the OpenID Provider's Authorization Endpoint.
func TestGatewayDoesNotUseCORSAtTheAuthorizationEndpoint(t *testing.T) {
	federation := newFakeUpstream(t, "federation", "oauth2", "oidc")
	const origin = "https://client.example"
	gw, err := NewGateway(Config{
		Upstreams:   []UpstreamConfig{{Name: "federation", BaseURL: federation.URL}},
		CORSOrigins: []string{origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	router := gw.Router()
	get := func(path string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Origin", origin)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Header().Get("X-Upstream") != "federation" {
			t.Fatalf("GET %s did not reach the federation upstream (status %d)", path, response.Code)
		}
		return response
	}

	if got := get("/oidc/userinfo").Header().Get("Access-Control-Allow-Origin"); got != origin {
		t.Errorf("GET /oidc/userinfo: Access-Control-Allow-Origin = %q, want %q", got, origin)
	}
	headers := get("/oidc/authorize").Header()
	for name := range headers {
		if strings.HasPrefix(name, "Access-Control-") {
			t.Errorf("GET /oidc/authorize: the gateway answered with %s: %s", name, headers.Get(name))
		}
	}
}

func TestWellKnownRoutesReachOwningUpstream(t *testing.T) {
	federation := newFakeUpstream(t, "federation", "oauth2", "oidc", "oid4vci", "oid4vp")
	ssf := newFakeUpstream(t, "ssf", "ssf")
	scim := newFakeUpstream(t, "scim", "scim")

	gw, err := NewGateway(Config{Upstreams: []UpstreamConfig{
		{Name: "federation", BaseURL: federation.URL},
		{Name: "ssf", BaseURL: ssf.URL},
		{Name: "scim", BaseURL: scim.URL},
	}})
	if err != nil {
		t.Fatal(err)
	}
	router := gw.Router()

	tests := []struct {
		path         string
		wantUpstream string
	}{
		{"/.well-known/openid-credential-issuer/oid4vci", "federation"},
		{"/.well-known/openid-credential-issuer/oid4vci/", "federation"},
		{"/.well-known/oauth-authorization-server/oid4vci", "federation"},
		{"/.well-known/oauth-authorization-server/oauth2", "federation"},
		{"/.well-known/oauth-protected-resource/oidc/userinfo", "federation"},
		{"/.well-known/oauth-protected-resource/oauth2/resource", "federation"},
		{"/.well-known/oauth-protected-resource/scim/v2", "scim"},
		{"/.well-known/oauth-protected-resource/oid4vci", "federation"},
		{"/.well-known/oauth-protected-resource/ssf", "ssf"},
		{"/.well-known/oauth-protected-resource/streams/a", "federation"},
		{"/.well-known/openid-configuration", "federation"},
		{"/.well-known/oauth-authorization-server", "federation"},
		{"/.well-known/oauth-protected-resource", "federation"},
		{"/.well-known/ssf-configuration", "ssf"},
		{"/oid4vci/.well-known/openid-credential-issuer", "federation"},
		{"/.well-known/openid-credential-issuer", ""},
		{"/.well-known/openid-credential-issuer/unknown", ""},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, tc.path, nil))

			gotUpstream := response.Header().Get("X-Upstream")
			if tc.wantUpstream == "" {
				if response.Code != http.StatusNotFound || gotUpstream != "" {
					t.Fatalf("status = %d, upstream = %q; want 404 without proxying", response.Code, gotUpstream)
				}
				return
			}
			if gotUpstream != tc.wantUpstream {
				t.Fatalf("status = %d, upstream = %q; want %q", response.Code, gotUpstream, tc.wantUpstream)
			}
			if gotPath := response.Header().Get("X-Upstream-Path"); gotPath != tc.path {
				t.Fatalf("upstream path = %q; want %q unchanged", gotPath, tc.path)
			}
		})
	}

	// The upstream that publishes a well-known path answers every method on
	// it, so the gateway forwards them all and answers none itself.
	for path, upstream := range map[string]string{
		"/.well-known/openid-configuration":                   "federation",
		"/.well-known/oauth-authorization-server":             "federation",
		"/.well-known/oauth-authorization-server/oauth2":      "federation",
		"/.well-known/oauth-protected-resource":               "federation",
		"/.well-known/oauth-protected-resource/oidc/userinfo": "federation",
		"/.well-known/openid-credential-issuer/oid4vci":       "federation",
		"/.well-known/ssf-configuration":                      "ssf",
	} {
		for _, method := range []string{http.MethodHead, http.MethodPost} {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(method, path, nil))
			if got := response.Header().Get("X-Upstream"); got != upstream {
				t.Errorf("%s %s: status = %d, upstream = %q; want %s", method, path, response.Code, got, upstream)
			}
		}
	}
}

// RFC 9110 Section 9.3.2: "The HEAD method is identical to GET except that the
// server MUST NOT send content in the response." The gateway answers HEAD on
// the routes it serves itself, and forwards a HEAD for a protocol route as
// HEAD, so the upstream that answers GET there answers it.
func TestGatewayAnswersHeadWhereItAnswersGet(t *testing.T) {
	var forwarded []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/protocols" {
			_ = json.NewEncoder(w).Encode(protocolListResponse{Protocols: []ProtocolSummary{{ID: "oauth2"}}})
			return
		}
		forwarded = append(forwarded, r.Method+" "+r.URL.Path)
	}))
	t.Cleanup(upstream.Close)

	gw, err := NewGateway(Config{Upstreams: []UpstreamConfig{{Name: "federation", BaseURL: upstream.URL}}})
	if err != nil {
		t.Fatal(err)
	}
	router := gw.Router()

	for _, path := range []string{"/health", "/api", "/api/protocols"} {
		get, head := httptest.NewRecorder(), httptest.NewRecorder()
		router.ServeHTTP(get, httptest.NewRequest(http.MethodGet, path, nil))
		router.ServeHTTP(head, httptest.NewRequest(http.MethodHead, path, nil))
		if get.Code != http.StatusOK || get.Body.Len() == 0 {
			t.Fatalf("GET %s = %d with %d bytes, want 200 with content", path, get.Code, get.Body.Len())
		}
		if head.Code != get.Code || head.Body.Len() != 0 {
			t.Errorf("HEAD %s = %d with %d bytes of content, want %d with none", path, head.Code, head.Body.Len(), get.Code)
		}
		if got, want := head.Header().Get("Content-Type"), get.Header().Get("Content-Type"); got != want {
			t.Errorf("HEAD %s Content-Type = %q, GET sent %q", path, got, want)
		}
	}

	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodHead, "/oauth2/jwks", nil))
	if want := "HEAD /oauth2/jwks"; len(forwarded) != 1 || forwarded[0] != want {
		t.Errorf("the upstream received %v, want %s", forwarded, want)
	}
}

// Each upstream counts requests per client address. Whatever the gateway sends
// an upstream for a client, forwarded or of its own making, names that client:
// counted under the gateway's address, all clients would share one allowance.
func TestGatewayNamesTheClientOnEveryRequestItSendsForOne(t *testing.T) {
	type seen struct{ path, forwardedFor string }
	var requests []seen
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/protocols" && r.Header.Get("X-Forwarded-For") == "" {
			_ = json.NewEncoder(w).Encode(protocolListResponse{Protocols: []ProtocolSummary{{ID: "oauth2"}}})
			return
		}
		requests = append(requests, seen{r.Method + " " + r.URL.Path, r.Header.Get("X-Forwarded-For")})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"session_id":"s1","sessions":[]}`))
	}))
	t.Cleanup(upstream.Close)

	gw, err := NewGateway(Config{Upstreams: []UpstreamConfig{{Name: "federation", BaseURL: upstream.URL}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.RefreshProtocols(t.Context()); err != nil {
		t.Fatal(err)
	}
	router := gw.Router()

	for _, call := range []struct{ method, path string }{
		{http.MethodGet, "/oauth2/authorize"},
		{http.MethodPost, "/api/protocols/oauth2/demo/authorization_code"},
		{http.MethodPost, "/api/lookingglass/decode"},
		{http.MethodGet, "/api/lookingglass/sessions"},
		{http.MethodGet, "/api/lookingglass/sessions/unresolved"},
	} {
		requests = nil
		// Through the frontend runtime, which names the browser.
		request := httptest.NewRequest(call.method, call.path, strings.NewReader("{}"))
		request.RemoteAddr = "172.18.0.5:40000"
		request.Header.Set("X-Forwarded-For", "203.0.113.7")
		router.ServeHTTP(httptest.NewRecorder(), request)
		// From a browser that calls the gateway itself.
		request = httptest.NewRequest(call.method, call.path, strings.NewReader("{}"))
		request.RemoteAddr = "198.51.100.20:40000"
		router.ServeHTTP(httptest.NewRecorder(), request)

		if len(requests) < 2 {
			t.Fatalf("%s %s: the upstream received %d requests, want at least 2", call.method, call.path, len(requests))
		}
		for _, got := range requests {
			if got.forwardedFor != "203.0.113.7, 172.18.0.5" && got.forwardedFor != "198.51.100.20" {
				t.Errorf("%s %s: upstream request %s has X-Forwarded-For %q, want the client named first", call.method, call.path, got.path, got.forwardedFor)
			}
		}
	}
}

// The agent surfaces are served by the service that runs the agentic
// registration and MCP plugins. The gateway sends each of their paths there
// with the method and the path unchanged, including the ones published
// outside the plugins' own prefixes: the AI Catalog and the RFC 8414 metadata
// at the origin's well-known paths, the JWK Set that metadata names, and the
// requirement catalogue the MCP tools read.
func TestAgentSurfacePathsReachTheServiceThatRunsThem(t *testing.T) {
	federation := newFakeUpstream(t, "federation", "oauth2", "oidc", "agentauth", "mcp")
	scim := newFakeUpstream(t, "scim", "scim")

	gw, err := NewGateway(Config{
		Upstreams: []UpstreamConfig{
			{Name: "federation", BaseURL: federation.URL},
			{Name: "scim", BaseURL: scim.URL},
		},
		CORSOrigins: []string{"https://client.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	router := gw.Router()

	for _, call := range []struct{ method, path string }{
		{http.MethodGet, "/.well-known/oauth-authorization-server/agentauth"},
		{http.MethodPost, "/agentauth/identity"},
		{http.MethodPost, "/agentauth/identity/claim"},
		{http.MethodPost, "/agentauth/identity/claim/complete"},
		{http.MethodGet, "/agentauth/claim"},
		{http.MethodPost, "/agentauth/token"},
		{http.MethodPost, "/agentauth/revoke"},
		{http.MethodPost, "/mcp"},
		{http.MethodGet, "/mcp"},
		{http.MethodDelete, "/mcp"},
		{http.MethodGet, "/mcp/server-card"},
		{http.MethodGet, "/.well-known/ai-catalog.json"},
		{http.MethodGet, "/api/.well-known/jwks.json"},
		{http.MethodGet, "/api/conformance/specs"},
		{http.MethodGet, "/api/conformance/examples/dpop-proof"},
		{http.MethodGet, "/api/protocols/agentauth"},
		{http.MethodGet, "/api/protocols/mcp/flows"},
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(call.method, call.path, nil))
		if got := response.Header().Get("X-Upstream"); got != "federation" {
			t.Errorf("%s %s: status = %d, upstream = %q; want federation", call.method, call.path, response.Code, got)
			continue
		}
		if got := response.Header().Get("X-Upstream-Path"); got != call.path {
			t.Errorf("%s %s: upstream path = %q; want it unchanged", call.method, call.path, got)
		}
	}

	// The gateway answers a preflight request itself, so it allows the headers
	// the MCP Streamable HTTP transport requires on every request.
	preflight := httptest.NewRequest(http.MethodOptions, "/mcp", nil)
	preflight.Header.Set("Origin", "https://client.example")
	preflight.Header.Set("Access-Control-Request-Method", http.MethodPost)
	preflight.Header.Set("Access-Control-Request-Headers", "content-type, mcp-protocol-version, mcp-method, mcp-name")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, preflight)
	allowed := strings.ToLower(response.Header().Get("Access-Control-Allow-Headers"))
	for _, header := range []string{"mcp-protocol-version", "mcp-method", "mcp-name"} {
		if !strings.Contains(allowed, header) {
			t.Errorf("preflight for POST /mcp: Access-Control-Allow-Headers = %q, want %s allowed", allowed, header)
		}
	}
}

// A deployment whose services run neither plugin serves none of their paths,
// and the gateway answers for none of them itself.
func TestAgentSurfacePathsAreNotFoundWhenNoServiceRunsThem(t *testing.T) {
	scim := newFakeUpstream(t, "scim", "scim")
	gw, err := NewGateway(Config{Upstreams: []UpstreamConfig{{Name: "scim", BaseURL: scim.URL}}})
	if err != nil {
		t.Fatal(err)
	}
	router := gw.Router()

	for _, path := range []string{
		"/agentauth/claim",
		"/mcp/server-card",
		"/.well-known/ai-catalog.json",
		"/.well-known/oauth-authorization-server/agentauth",
		"/api/.well-known/jwks.json",
		"/api/conformance/specs",
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound || response.Header().Get("X-Upstream") != "" {
			t.Errorf("GET %s: status = %d, upstream = %q; want 404 without proxying", path, response.Code, response.Header().Get("X-Upstream"))
		}
	}
}

// A service answers a cross-origin request itself, with the policy of the
// route: the MCP Server Card may be read from any origin, every other response
// names the allowed origin that asked. The gateway's own CORS handler has
// written its headers by then, and a browser refuses a response that carries
// Access-Control-Allow-Origin twice. A routed response carries the service's
// answer alone, and the gateway's where the service gave none.
func TestRoutedResponseCarriesOneAnswerToACrossOriginRequest(t *testing.T) {
	const origin = "https://client.example"
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/protocols":
			_ = json.NewEncoder(w).Encode(protocolListResponse{Protocols: []ProtocolSummary{{ID: "mcp"}}})
			return
		case "/mcp/server-card":
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Expose-Headers", "ETag")
			w.Header().Add("Vary", "Origin")
		case "/mcp/without-cors":
		case "/mcp/origin-declined":
			w.Header().Add("Vary", "Origin")
		default:
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Add("Vary", "Origin")
		}
		w.Header().Set("X-Upstream", "federation")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(service.Close)

	gw, err := NewGateway(Config{
		Upstreams:   []UpstreamConfig{{Name: "federation", BaseURL: service.URL}},
		CORSOrigins: []string{origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	router := gw.Router()

	for _, call := range []struct {
		method, path string
		allowOrigin  string
		credentials  []string
		exposed      string
	}{
		// Routed by the reverse proxy.
		{http.MethodGet, "/mcp/server-card", "*", nil, "ETag"},
		{http.MethodPost, "/mcp", origin, []string{"true"}, ""},
		{http.MethodGet, "/api/conformance/specs", origin, []string{"true"}, ""},
		// Sent to the service by the gateway's own client.
		{http.MethodPost, "/api/lookingglass/decode", origin, []string{"true"}, ""},
		// The service gave no answer, so the gateway's stands.
		{http.MethodGet, "/mcp/origin-declined", origin, []string{"true"}, "Link, X-Request-Id, Etag, Location, Dpop-Nonce, Www-Authenticate"},
		{http.MethodGet, "/mcp/without-cors", origin, []string{"true"}, "Link, X-Request-Id, Etag, Location, Dpop-Nonce, Www-Authenticate"},
	} {
		request := httptest.NewRequest(call.method, call.path, strings.NewReader("{}"))
		request.Header.Set("Origin", origin)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		headers := response.Header()
		if headers.Get("X-Upstream") != "federation" {
			t.Errorf("%s %s did not reach the service (status %d)", call.method, call.path, response.Code)
			continue
		}
		if got := headers.Values("Access-Control-Allow-Origin"); len(got) != 1 || got[0] != call.allowOrigin {
			t.Errorf("%s %s: Access-Control-Allow-Origin = %q, want %q once", call.method, call.path, got, call.allowOrigin)
		}
		if got := headers.Values("Access-Control-Allow-Credentials"); strings.Join(got, "|") != strings.Join(call.credentials, "|") {
			t.Errorf("%s %s: Access-Control-Allow-Credentials = %q, want %q", call.method, call.path, got, call.credentials)
		}
		if got := strings.Join(headers.Values("Access-Control-Expose-Headers"), "|"); got != call.exposed {
			t.Errorf("%s %s: Access-Control-Expose-Headers = %q, want %q", call.method, call.path, got, call.exposed)
		}
		if got := headers.Values("Vary"); len(got) != 1 || got[0] != "Origin" {
			t.Errorf("%s %s: Vary = %q, want Origin once", call.method, call.path, got)
		}
	}
}

// GET /api lists the paths under /api that a client can call at this origin.
// The JWK Set and the requirement catalogue are served by the services that
// run the OpenID Provider and the MCP server, so the gateway lists them when
// those services are behind it and not otherwise.
func TestAPIIndexListsTheRoutedPathsAServiceRuns(t *testing.T) {
	index := func(upstream *httptest.Server) map[string]string {
		gw, err := NewGateway(Config{Upstreams: []UpstreamConfig{{Name: "service", BaseURL: upstream.URL}}})
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		gw.Router().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api", nil))
		var body apiIndexResponse
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatalf("GET /api: %v: %s", err, response.Body.String())
		}
		return body.Endpoints
	}

	withProvider := index(newFakeUpstream(t, "federation", "oauth2", "oidc", "agentauth", "mcp"))
	if got := withProvider["jwks"]; got != "/api/.well-known/jwks.json" {
		t.Errorf("endpoints.jwks = %q, want /api/.well-known/jwks.json", got)
	}
	if got := withProvider["conformance"]; got != "/api/conformance/specs" {
		t.Errorf("endpoints.conformance = %q, want /api/conformance/specs", got)
	}

	withoutProvider := index(newFakeUpstream(t, "scim", "scim"))
	for _, name := range []string{"jwks", "conformance"} {
		if got, listed := withoutProvider[name]; listed {
			t.Errorf("endpoints.%s = %q with no service that serves it", name, got)
		}
	}
}
