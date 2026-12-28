package gateway_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/core"
	internalcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/gateway"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/agentauth"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/mcp"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oauth2"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oidc"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/scim"
)

// The origin both deployments are configured with, as SHOWCASE_BASE_URL.
const origin = "https://sandbox.example"

// The origin of the browser client both deployments allow, as
// SHOWCASE_CORS_ORIGINS, and that every request here is sent from.
const clientOrigin = "https://client.example"

// service is one process of a deployment: the plugins it runs, wired the way
// its cmd/ entry point wires them.
type service struct {
	router http.Handler
	mcp    *mcp.Plugin
}

// newService builds a process that runs the OpenID Provider with the agent
// plugins (as cmd/server and cmd/server-federation do), the SCIM plugin (as
// cmd/server-scim does), or both (as cmd/server does). A SCIM service that
// runs without the provider is told where the provider's JWK Set is, as
// SCIM_AS_JWKS_URI tells it in a deployment.
func newService(t *testing.T, withProvider, withSCIM bool, providerURL string) service {
	t.Helper()

	engine := lookingglass.NewEngine()
	registry := plugin.NewRegistry()
	config := plugin.PluginConfig{BaseURL: origin, CORSOrigins: []string{clientOrigin}, LookingGlass: engine}
	register := func(p plugin.ProtocolPlugin) {
		t.Helper()
		if err := registry.Register(p); err != nil {
			t.Fatal(err)
		}
	}

	var keySet *internalcrypto.KeySet
	var mcpPlugin *mcp.Plugin
	var catalogue *conformance.Catalogue
	if withProvider {
		var err error
		if keySet, err = internalcrypto.NewKeySet(); err != nil {
			t.Fatal(err)
		}
		idp := mockidp.NewMockIdP(keySet)
		idp.SetIssuer(origin)
		config.KeySet = keySet
		config.MockIdP = idp

		oauth2Plugin := oauth2.NewPlugin()
		register(oauth2Plugin)
		oidcPlugin := oidc.NewPlugin(oauth2Plugin)
		register(oidcPlugin)
		agentAuthPlugin := agentauth.NewPlugin()
		register(agentAuthPlugin)
		oidcPlugin.SetAgentAuthProvider(agentAuthPlugin)
	}
	if withSCIM {
		t.Setenv("SCIM_DATA_DIR", t.TempDir())
		if !withProvider {
			t.Setenv("SCIM_AS_JWKS_URI", providerURL+"/api/.well-known/jwks.json")
		}
		register(scim.NewPlugin())
	}
	if withProvider {
		requirements, err := conformance.Embedded()
		if err != nil {
			t.Fatal(err)
		}
		catalogue = conformance.NewCatalogue(requirements, nil, "", nil)
		mcpPlugin = mcp.NewPlugin()
		register(mcpPlugin)
		mcpPlugin.SetRegistry(registry)
		mcpPlugin.SetCatalogue(catalogue)
	}

	if err := registry.InitializeAll(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.ShutdownAll(context.Background()) })

	server := core.NewServer(&core.Config{BaseURL: origin, CORSOrigins: []string{clientOrigin}}, registry, engine, keySet).WithConformance(catalogue)
	return service{router: server.Router(), mcp: mcpPlugin}
}

// answer is what a client is given for one request.
type answer struct {
	status    int
	mediaType string
	allow     string
	// cors is every header that answers the cross-origin request, each with
	// all of its values: a browser reads a header sent twice as one it must
	// refuse.
	cors string
	body string
}

func read(t *testing.T, response *http.Response) answer {
	t.Helper()
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	var cors []string
	for _, name := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Access-Control-Expose-Headers", "Vary"} {
		cors = append(cors, fmt.Sprintf("%s=%q", name, response.Header.Values(name)))
	}
	return answer{
		status:    response.StatusCode,
		mediaType: response.Header.Get("Content-Type"),
		allow:     response.Header.Get("Allow"),
		cors:      strings.Join(cors, " "),
		body:      string(body),
	}
}

// toolCall builds an MCP tools/call request body for revision 2026-07-28.
func toolCall(t *testing.T, name string, arguments map[string]interface{}) string {
	t.Helper()
	body, err := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name":      name,
			"arguments": arguments,
			"_meta": map[string]interface{}{
				"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
				"io.modelcontextprotocol/clientInfo":         map[string]interface{}{"name": "TestClient", "version": "1.0.0"},
				"io.modelcontextprotocol/clientCapabilities": map[string]interface{}{},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// A deployment runs as one process or as split services behind the gateway,
// and serves the same agent surfaces either way: every path of the agentic
// registration and MCP plugins, the documents they publish at the origin, and
// what the MCP tools say about the deployment. The one process and the split
// services here run the same plugins, so every request, sent as a browser
// client at an allowed origin sends it, is answered with the same status,
// media type and CORS headers, and with the same body wherever the body does
// not carry a key or a value drawn at random.
func TestSplitServicesAnswerAgentSurfacesAsOneProcessDoes(t *testing.T) {
	oneProcess := newService(t, true, true, "")

	federation := newService(t, true, false, "")
	federationServer := httptest.NewServer(federation.router)
	t.Cleanup(federationServer.Close)
	scimService := newService(t, false, true, federationServer.URL)
	scimServer := httptest.NewServer(scimService.router)
	t.Cleanup(scimServer.Close)

	gw, err := gateway.NewGateway(gateway.Config{
		BaseURL:     origin,
		CORSOrigins: []string{clientOrigin},
		Upstreams: []gateway.UpstreamConfig{
			{Name: "federation", BaseURL: federationServer.URL},
			{Name: "scim", BaseURL: scimServer.URL},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	gatewayServer := httptest.NewServer(gw.Router())
	t.Cleanup(gatewayServer.Close)
	// GATEWAY_SERVICE_URL of the federation service.
	if err := federation.mcp.SetGateway(gatewayServer.URL); err != nil {
		t.Fatal(err)
	}

	const (
		json = "application/json"
		form = "application/x-www-form-urlencoded"
	)
	toolHeaders := func(name string) map[string]string {
		return map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": name}
	}
	calls := []struct {
		name        string
		method      string
		path        string
		contentType string
		body        string
		headers     map[string]string
		// sameBody is false where the body carries a key or a random value.
		sameBody bool
	}{
		{name: "agentauth metadata at the origin", method: http.MethodGet, path: "/.well-known/oauth-authorization-server/agentauth", sameBody: true},
		{name: "agent registration", method: http.MethodPost, path: "/agentauth/identity", contentType: json, body: `{"type":"anonymous"}`},
		{name: "agent registration refused", method: http.MethodPost, path: "/agentauth/identity", contentType: json, body: `{"type":"identity_assertion"}`, sameBody: true},
		{name: "claim start", method: http.MethodPost, path: "/agentauth/identity/claim", contentType: json, body: `{}`, sameBody: true},
		{name: "claim completion", method: http.MethodPost, path: "/agentauth/identity/claim/complete", contentType: json, body: `{}`, sameBody: true},
		{name: "claim page", method: http.MethodGet, path: "/agentauth/claim", sameBody: true},
		{name: "token endpoint", method: http.MethodPost, path: "/agentauth/token", contentType: form, body: "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=not-a-jwt", sameBody: true},
		{name: "revocation endpoint", method: http.MethodPost, path: "/agentauth/revoke", contentType: form, body: "", sameBody: true},

		{name: "MCP tools/call list_protocols", method: http.MethodPost, path: "/mcp", contentType: json, body: toolCall(t, "list_protocols", map[string]interface{}{}), headers: toolHeaders("list_protocols"), sameBody: true},
		{name: "MCP tools/call list_protocol_flows of another service's protocol", method: http.MethodPost, path: "/mcp", contentType: json, body: toolCall(t, "list_protocol_flows", map[string]interface{}{"protocolId": "scim"}), headers: toolHeaders("list_protocol_flows"), sameBody: true},
		{name: "MCP tools/call describe_protocol_flow of another service's protocol", method: http.MethodPost, path: "/mcp", contentType: json, body: toolCall(t, "describe_protocol_flow", map[string]interface{}{"protocolId": "scim", "flowId": "user-lifecycle"}), headers: toolHeaders("describe_protocol_flow"), sameBody: true},
		{name: "MCP tools/call describe_protocol_flow of an unknown protocol", method: http.MethodPost, path: "/mcp", contentType: json, body: toolCall(t, "describe_protocol_flow", map[string]interface{}{"protocolId": "kerberos", "flowId": "x"}), headers: toolHeaders("describe_protocol_flow"), sameBody: true},
		{name: "MCP tools/call list_requirements", method: http.MethodPost, path: "/mcp", contentType: json, body: toolCall(t, "list_requirements", map[string]interface{}{}), headers: toolHeaders("list_requirements"), sameBody: true},
		{name: "MCP tools/call list_artefacts", method: http.MethodPost, path: "/mcp", contentType: json, body: toolCall(t, "list_artefacts", map[string]interface{}{}), headers: toolHeaders("list_artefacts"), sameBody: true},
		{name: "MCP request without its protocol version header", method: http.MethodPost, path: "/mcp", contentType: json, body: toolCall(t, "list_protocols", map[string]interface{}{}), sameBody: true},
		{name: "MCP GET", method: http.MethodGet, path: "/mcp", sameBody: true},
		{name: "MCP DELETE", method: http.MethodDelete, path: "/mcp", sameBody: true},
		{name: "MCP Server Card", method: http.MethodGet, path: "/mcp/server-card", sameBody: true},
		{name: "AI Catalog", method: http.MethodGet, path: "/.well-known/ai-catalog.json", sameBody: true},

		{name: "Protected Resource Metadata naming the agentauth issuer", method: http.MethodGet, path: "/.well-known/oauth-protected-resource", sameBody: true},
		{name: "origin metadata carrying the agent_auth block", method: http.MethodGet, path: "/.well-known/oauth-authorization-server"},
		{name: "JWK Set the agentauth metadata names", method: http.MethodGet, path: "/api/.well-known/jwks.json"},
		{name: "agentauth in the protocol list", method: http.MethodGet, path: "/api/protocols/agentauth", sameBody: true},
		{name: "MCP flows", method: http.MethodGet, path: "/api/protocols/mcp/flows", sameBody: true},
		{name: "requirement catalogue", method: http.MethodGet, path: "/api/conformance/specs", sameBody: true},
		{name: "requirement catalogue, unknown specification", method: http.MethodGet, path: "/api/conformance/specs/not-a-specification", sameBody: true},
	}

	for _, call := range calls {
		t.Run(call.name, func(t *testing.T) {
			request := func(target string) *http.Request {
				request := httptest.NewRequest(call.method, target, strings.NewReader(call.body))
				request.Header.Set("Origin", clientOrigin)
				if call.contentType != "" {
					request.Header.Set("Content-Type", call.contentType)
				}
				for name, value := range call.headers {
					request.Header.Set(name, value)
				}
				return request
			}

			recorder := httptest.NewRecorder()
			oneProcess.router.ServeHTTP(recorder, request(origin+call.path))
			direct := read(t, recorder.Result())

			throughGateway := request(gatewayServer.URL + call.path)
			throughGateway.RequestURI = ""
			response, err := gatewayServer.Client().Do(throughGateway)
			if err != nil {
				t.Fatal(err)
			}
			split := read(t, response)

			if direct.status == http.StatusNotFound && !strings.Contains(call.name, "unknown") {
				t.Fatalf("the one process does not serve %s %s", call.method, call.path)
			}
			// A tool call is answered 200 whatever the tool returns, so any other
			// status means the server refused the request before running the tool.
			if call.headers != nil && direct.status != http.StatusOK {
				t.Fatalf("the one process answers %s with %d: %s", call.name, direct.status, direct.body)
			}
			if split.status != direct.status || split.mediaType != direct.mediaType || split.allow != direct.allow {
				t.Fatalf("%s %s\n one process:     %d %q Allow=%q\n split services: %d %q Allow=%q\n%s",
					call.method, call.path, direct.status, direct.mediaType, direct.allow, split.status, split.mediaType, split.allow, split.body)
			}
			if split.cors != direct.cors {
				t.Fatalf("%s %s answers the cross-origin request differently\n one process:     %s\n split services: %s", call.method, call.path, direct.cors, split.cors)
			}
			if call.sameBody && split.body != direct.body {
				t.Fatalf("%s %s is answered differently\n one process:     %s\n split services: %s", call.method, call.path, direct.body, split.body)
			}
		})
	}
}
