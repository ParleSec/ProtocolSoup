package core_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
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
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oidc"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/ssf"
)

// The agent discovery documents (RFC 9727 api-catalog, agent skills index,
// auth.md) are served by the Next.js runtime, but public ingress terminates on
// this server. Registering protocol well-known routes must not shadow the
// catch-all proxy for sibling well-known paths the backend does not own.
func TestFrontendProxyReceivesUnregisteredWellKnownPaths(t *testing.T) {
	var receivedPath atomic.Value
	frontend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath.Store(r.URL.Path)
		w.Header().Set("X-Served-By", "frontend")
		w.WriteHeader(http.StatusOK)
	}))
	defer frontend.Close()

	server := newProxyTestServer(t, frontend.URL)

	proxiedPaths := []string{
		"/.well-known/api-catalog",
		"/.well-known/agent-skills/index.json",
		"/.well-known/agent-skills/run-protocol-flow/SKILL.md",
		"/auth.md",
		"/robots.txt",
		"/llms.txt",
		"/",
	}

	for _, path := range proxiedPaths {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://as.example"+path, nil)
			response := httptest.NewRecorder()
			server.Router().ServeHTTP(response, request)

			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body = %s)", response.Code, response.Body.String())
			}
			if got := response.Header().Get("X-Served-By"); got != "frontend" {
				t.Fatalf("X-Served-By = %q, want %q: path was not proxied to the frontend", got, "frontend")
			}
			if got, _ := receivedPath.Load().(string); got != path {
				t.Fatalf("frontend received path = %q, want %q", got, path)
			}
		})
	}
}

// The backend owns these well-known paths and must keep answering them itself
// rather than handing them to the frontend.
func TestBackendRetainsProtocolWellKnownPaths(t *testing.T) {
	frontend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Served-By", "frontend")
		w.WriteHeader(http.StatusOK)
	}))
	defer frontend.Close()

	server := newProxyTestServer(t, frontend.URL)

	backendPaths := []string{
		"/.well-known/openid-configuration",
		"/.well-known/oauth-authorization-server/oauth2",
		"/health",
		"/api",
	}

	for _, path := range backendPaths {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://as.example"+path, nil)
			response := httptest.NewRecorder()
			server.Router().ServeHTTP(response, request)

			if got := response.Header().Get("X-Served-By"); got == "frontend" {
				t.Fatalf("path %q was proxied to the frontend but must be served by the backend", path)
			}
		})
	}
}

// The frontend runtime forwards the well-known URIs the plugins publish at the
// origin back to this server, so every request for one must be answered here:
// handed to the frontend it would be sent round again. GET and HEAD are served
// (RFC 9110 Section 9.1: "All general-purpose servers MUST support the methods
// GET and HEAD."), and every other method is answered 405 with the two in
// Allow.
func TestMetadataRequestsAreNeverHandedToTheFrontend(t *testing.T) {
	frontend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Served-By", "frontend")
		w.WriteHeader(http.StatusOK)
	}))
	defer frontend.Close()

	server := newProxyTestServer(t, frontend.URL, agentauth.NewPlugin(), oid4vci.NewPlugin(), ssfPlugin(t), mcp.NewPlugin())

	for _, path := range []string{
		"/.well-known/openid-configuration",
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/oauth2",
		"/.well-known/oauth-authorization-server/agentauth",
		"/.well-known/oauth-authorization-server/oid4vci",
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource/oidc/userinfo",
		"/.well-known/openid-credential-issuer/oid4vci",
		"/.well-known/jwt-vc-issuer/oid4vci",
		"/.well-known/ssf-configuration",
		"/.well-known/ai-catalog.json",
	} {
		t.Run(path, func(t *testing.T) {
			send := func(method string) *httptest.ResponseRecorder {
				request := httptest.NewRequest(method, "https://as.example"+path, nil)
				response := httptest.NewRecorder()
				server.Router().ServeHTTP(response, request)
				if got := response.Header().Get("X-Served-By"); got == "frontend" {
					t.Errorf("%s was proxied to the frontend", method)
				}
				return response
			}

			for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
				response := send(method)
				if response.Code != http.StatusMethodNotAllowed {
					t.Errorf("%s = %d, want 405", method, response.Code)
				}
				allowed := strings.Join(response.Header().Values("Allow"), ", ")
				if !strings.Contains(allowed, http.MethodGet) || !strings.Contains(allowed, http.MethodHead) {
					t.Errorf("%s: Allow = %q, want GET and HEAD", method, allowed)
				}
			}

			// HEAD carries the header fields of the GET response and no content.
			get, head := send(http.MethodGet), send(http.MethodHead)
			if head.Code != http.StatusOK || get.Code != http.StatusOK {
				t.Fatalf("GET = %d, HEAD = %d, want 200 for both", get.Code, head.Code)
			}
			if got, want := head.Header().Get("Content-Type"), get.Header().Get("Content-Type"); got != want || want == "" {
				t.Errorf("HEAD Content-Type = %q, GET Content-Type = %q", got, want)
			}
		})
	}
}

// A page can answer with HTML or markdown depending on Accept, so the proxied
// HTML response must tell caches to key on that header.
func TestFrontendProxyMarksHTMLResponsesVaryingOnAccept(t *testing.T) {
	testCases := []struct {
		name        string
		contentType string
		upstreamary string
		wantAccept  bool
	}{
		{name: "html gains Accept", contentType: "text/html; charset=utf-8", wantAccept: true},
		{
			name:        "html keeps existing fields",
			contentType: "text/html; charset=utf-8",
			upstreamary: "rsc, Accept-Encoding",
			wantAccept:  true,
		},
		{
			name:        "html already varying on Accept is untouched",
			contentType: "text/html; charset=utf-8",
			upstreamary: "Accept",
			wantAccept:  true,
		},
		{name: "json is left alone", contentType: "application/json", wantAccept: false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			frontend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", testCase.contentType)
				if testCase.upstreamary != "" {
					w.Header().Set("Vary", testCase.upstreamary)
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer frontend.Close()

			server := newProxyTestServer(t, frontend.URL)
			request := httptest.NewRequest(http.MethodGet, "https://as.example/protocols", nil)
			response := httptest.NewRecorder()
			server.Router().ServeHTTP(response, request)

			varyFields := strings.Join(response.Header().Values("Vary"), ", ")
			gotAccept := false
			for _, field := range strings.Split(varyFields, ",") {
				if strings.EqualFold(strings.TrimSpace(field), "Accept") {
					gotAccept = true
				}
			}

			if gotAccept != testCase.wantAccept {
				t.Fatalf("Vary = %q, want Accept present = %v", varyFields, testCase.wantAccept)
			}
			// Existing field values must survive.
			if testCase.upstreamary == "rsc, Accept-Encoding" && !strings.Contains(varyFields, "rsc") {
				t.Errorf("Vary = %q, want it to retain the upstream fields", varyFields)
			}
		})
	}
}

// The frontend runtime forwards /wallet-harness to the hosted wallet, which
// sees every such request arrive from this deployment and cannot tell its
// clients apart. This server knows the client, so it counts them here, on an
// allowance separate from the client's API requests.
func TestWalletRequestsThroughThisOriginAreCountedPerClient(t *testing.T) {
	frontend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer frontend.Close()
	router := newProxyTestServer(t, frontend.URL).Router()
	get := func(path, client string) int {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.RemoteAddr = client + ":51000"
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		return recorder.Code
	}

	for i := 0; i < 100; i++ {
		path := "/wallet-harness/api/session"
		if i%2 == 1 {
			path = "/wallet-harness"
		}
		if got := get(path, "203.0.113.9"); got != http.StatusOK {
			t.Fatalf("wallet request %d = %d, want 200", i+1, got)
		}
	}
	for _, path := range []string{"/wallet-harness", "/wallet-harness/api/issue"} {
		if got := get(path, "203.0.113.9"); got != http.StatusTooManyRequests {
			t.Errorf("%s over the limit = %d, want 429", path, got)
		}
	}
	if got := get("/wallet-harness/api/session", "203.0.113.10"); got != http.StatusOK {
		t.Errorf("another client's wallet request = %d, want 200", got)
	}
	for _, path := range []string{"/robots.txt", "/api/protocols"} {
		if got := get(path, "203.0.113.9"); got != http.StatusOK {
			t.Errorf("%s for the client over its wallet allowance = %d, want 200", path, got)
		}
	}
}

// A path under a well-known URI the plugins publish is forwarded back here by
// the frontend runtime whether or not anything is published at it. One that
// nothing is published at is answered here and is not handed to the frontend:
// 404 to GET and HEAD, and 404 or 405 to a method no metadata route takes.
func TestUnpublishedBackendWellKnownPathsAreNotFoundHere(t *testing.T) {
	frontend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Served-By", "frontend")
		w.WriteHeader(http.StatusOK)
	}))
	defer frontend.Close()

	server := newProxyTestServer(t, frontend.URL, agentauth.NewPlugin(), oid4vci.NewPlugin(), ssfPlugin(t), mcp.NewPlugin())

	for _, path := range []string{
		"/.well-known/openid-configuration/oidc",
		"/.well-known/oauth-authorization-server/unpublished",
		"/.well-known/oauth-protected-resource/unpublished",
		"/.well-known/openid-credential-issuer",
		"/.well-known/openid-credential-issuer/unpublished",
		"/.well-known/jwt-vc-issuer",
		"/.well-known/jwt-vc-issuer/unpublished",
		"/.well-known/ssf-configuration/issuer1",
		"/.well-known/ai-catalog.json/unpublished",
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			request := httptest.NewRequest(method, "https://as.example"+path, nil)
			response := httptest.NewRecorder()
			server.Router().ServeHTTP(response, request)
			if got := response.Header().Get("X-Served-By"); got == "frontend" {
				t.Errorf("%s %s was proxied to the frontend", method, path)
			}
			notAllowed := method == http.MethodPost && response.Code == http.StatusMethodNotAllowed
			if response.Code != http.StatusNotFound && !notAllowed {
				t.Errorf("%s %s = %d, want 404", method, path, response.Code)
			}
		}
	}
}

// ssfPlugin returns an SSF plugin whose storage and Receiver port belong to
// this test.
func ssfPlugin(t *testing.T) plugin.ProtocolPlugin {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSF_DATA_DIR", t.TempDir())
	t.Setenv("SSF_RECEIVER_PORT", strconv.Itoa(port))
	t.Setenv("FEDERATION_SERVICE_URL", "http://127.0.0.1:1")

	p := ssf.NewPlugin()
	t.Cleanup(func() { _ = p.Shutdown(context.Background()) })
	return p
}

func newProxyTestServer(t *testing.T, frontendOrigin string, more ...plugin.ProtocolPlugin) *core.Server {
	t.Helper()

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
	if err := registry.Register(oidc.NewPlugin(oauthPlugin)); err != nil {
		t.Fatal(err)
	}
	for _, p := range more {
		if err := registry.Register(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := registry.InitializeAll(context.Background(), plugin.PluginConfig{
		BaseURL:      "https://as.example",
		KeySet:       keySet,
		MockIdP:      idp,
		LookingGlass: engine,
	}); err != nil {
		t.Fatal(err)
	}

	return core.NewServer(&core.Config{
		BaseURL:        "https://as.example",
		CORSOrigins:    []string{"https://client.example"},
		FrontendOrigin: frontendOrigin,
	}, registry, engine, keySet)
}
