package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/cors"
)

const testIssuer = "https://sandbox.example"

func newTestPlugin(t *testing.T) *Plugin {
	t.Helper()

	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	idp := mockidp.NewMockIdP(keySet)
	idp.SetIssuer(testIssuer)

	p := NewPlugin()
	p.mockIdP = idp
	p.keySet = keySet
	p.baseURL = testIssuer
	p.allowedOrigins = map[string]bool{
		strings.ToLower(testIssuer): true,
		"https://client.example":    true,
	}

	// The catalog tools read the registry, so give the plugin a registry that
	// contains itself: a real plugin with real flow definitions.
	registry := plugin.NewRegistry()
	if err := registry.Register(p); err != nil {
		t.Fatal(err)
	}
	p.SetRegistry(registry)

	return p
}

// router builds the plugin's routes under its mount and the documents it
// publishes on the origin, as the core server does.
func testRouter(t *testing.T, p *Plugin) chi.Router {
	t.Helper()

	router := chi.NewRouter()
	p.RegisterRoutes(router)
	p.RegisterOriginRoutes(router)
	return router
}

// rpc sends a JSON-RPC message with correctly mirrored headers unless an
// override replaces one. An override with an empty value removes the header.
func rpc(t *testing.T, p *Plugin, method string, params map[string]interface{}, overrides map[string]string) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()

	if params == nil {
		params = map[string]interface{}{}
	}
	params["_meta"] = map[string]interface{}{
		metaProtocolVersion:    protocolVersion,
		metaClientInfo:         map[string]interface{}{"name": "TestClient", "version": "1.0.0"},
		metaClientCapabilities: map[string]interface{}{},
	}

	body, err := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      "req-1",
		"method":  method,
		"params":  params,
	})
	if err != nil {
		t.Fatal(err)
	}

	headers := map[string]string{
		"Content-Type":         "application/json",
		"MCP-Protocol-Version": protocolVersion,
		"Mcp-Method":           method,
	}
	if method == "tools/call" {
		if name, ok := params["name"].(string); ok {
			headers["Mcp-Name"] = name
		}
	}
	for key, value := range overrides {
		if value == "" {
			delete(headers, key)
			continue
		}
		headers[key] = value
	}

	request := httptest.NewRequest(http.MethodPost, testIssuer+"/mcp", strings.NewReader(string(body)))
	for key, value := range headers {
		request.Header.Set(key, value)
	}

	response := httptest.NewRecorder()
	p.handleRPC(response, request)

	document := map[string]interface{}{}
	if response.Body.Len() > 0 {
		if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
			t.Fatalf("response was not JSON: %v (%s)", err, response.Body.String())
		}
	}
	return response, document
}

// post sends a body verbatim, for cases the mirroring helper would not build.
func post(t *testing.T, p *Plugin, body string, headers map[string]string) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()

	request := httptest.NewRequest(http.MethodPost, testIssuer+"/mcp", strings.NewReader(body))
	for key, value := range headers {
		request.Header.Set(key, value)
	}

	response := httptest.NewRecorder()
	p.handleRPC(response, request)

	document := map[string]interface{}{}
	if response.Body.Len() > 0 {
		if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
			t.Fatalf("response was not JSON: %v (%s)", err, response.Body.String())
		}
	}
	return response, document
}

// errorOf returns the JSON-RPC error object, failing if there is none.
func errorOf(t *testing.T, document map[string]interface{}) map[string]interface{} {
	t.Helper()

	raised, ok := document["error"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected a JSON-RPC error, got %v", document)
	}
	return raised
}

func codeOf(t *testing.T, document map[string]interface{}) int {
	t.Helper()

	code, ok := errorOf(t, document)["code"].(float64)
	if !ok {
		t.Fatalf("error carried no numeric code: %v", document)
	}
	return int(code)
}

// The Streamable HTTP binding requires the mirrored headers to agree with the
// body, because intermediaries route on the headers while the body stays the
// source of truth. Every disagreement is a HeaderMismatch.

func TestProtocolVersionHeaderIsRequired(t *testing.T) {
	p := newTestPlugin(t)

	response, document := rpc(t, p, "tools/list", nil, map[string]string{"MCP-Protocol-Version": ""})

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without the version header, got %d", response.Code)
	}
	if code := codeOf(t, document); code != codeHeaderMismatch {
		t.Fatalf("expected HeaderMismatch (%d), got %d", codeHeaderMismatch, code)
	}
}

func TestProtocolVersionHeaderMustMatchBody(t *testing.T) {
	p := newTestPlugin(t)

	response, document := rpc(t, p, "tools/list", nil, map[string]string{
		"MCP-Protocol-Version": "2025-11-25",
	})

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for a version that disagrees with the body, got %d", response.Code)
	}
	if code := codeOf(t, document); code != codeHeaderMismatch {
		t.Fatalf("expected HeaderMismatch (%d), got %d", codeHeaderMismatch, code)
	}
}

func TestUnsupportedVersionListsSupportedVersions(t *testing.T) {
	p := newTestPlugin(t)

	// Header and body agree, so this is a version the server does not speak
	// rather than a mismatch.
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{%q:"1900-01-01"}}}`, metaProtocolVersion)
	request := httptest.NewRequest(http.MethodPost, testIssuer+"/mcp", strings.NewReader(body))
	request.Header.Set("MCP-Protocol-Version", "1900-01-01")
	request.Header.Set("Mcp-Method", "tools/list")

	response := httptest.NewRecorder()
	p.handleRPC(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for an unsupported version, got %d", response.Code)
	}

	var document map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if code := codeOf(t, document); code != codeUnsupportedProtocolVersion {
		t.Fatalf("expected UnsupportedProtocolVersion (%d), got %d", codeUnsupportedProtocolVersion, code)
	}

	// A client cannot fall forward without being told what to retry with.
	data, ok := errorOf(t, document)["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("the error carried no data object: %v", document)
	}
	supported, ok := data["supported"].([]interface{})
	if !ok || len(supported) == 0 {
		t.Fatalf("the error did not list supported versions: %v", data)
	}
	if supported[0] != protocolVersion {
		t.Fatalf("expected %q in the supported list, got %v", protocolVersion, supported)
	}
}

func TestMethodHeaderMustMatchBody(t *testing.T) {
	p := newTestPlugin(t)

	response, document := rpc(t, p, "tools/list", nil, map[string]string{"Mcp-Method": "tools/call"})

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when Mcp-Method disagrees with the body, got %d", response.Code)
	}
	if code := codeOf(t, document); code != codeHeaderMismatch {
		t.Fatalf("expected HeaderMismatch (%d), got %d", codeHeaderMismatch, code)
	}
}

func TestToolNameHeaderMustMatchBody(t *testing.T) {
	p := newTestPlugin(t)

	response, document := rpc(t, p, "tools/call",
		map[string]interface{}{"name": "list_protocols", "arguments": map[string]interface{}{}},
		map[string]string{"Mcp-Name": "decode_jwt"})

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when Mcp-Name disagrees with the body, got %d", response.Code)
	}
	if code := codeOf(t, document); code != codeHeaderMismatch {
		t.Fatalf("expected HeaderMismatch (%d), got %d", codeHeaderMismatch, code)
	}
}

func TestToolNameHeaderIsRequiredOnToolCall(t *testing.T) {
	p := newTestPlugin(t)

	response, document := rpc(t, p, "tools/call",
		map[string]interface{}{"name": "list_protocols", "arguments": map[string]interface{}{}},
		map[string]string{"Mcp-Name": ""})

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without Mcp-Name, got %d", response.Code)
	}
	if code := codeOf(t, document); code != codeHeaderMismatch {
		t.Fatalf("expected HeaderMismatch (%d), got %d", codeHeaderMismatch, code)
	}
}

// A conforming client may send a mirrored value in the Base64 sentinel form.
// A server that compares the raw header against the body would reject it.
func TestBase64SentinelHeaderIsDecodedBeforeComparison(t *testing.T) {
	p := newTestPlugin(t)

	encoded := "=?base64?" + base64.StdEncoding.EncodeToString([]byte("list_protocols")) + "?="
	response, document := rpc(t, p, "tools/call",
		map[string]interface{}{"name": "list_protocols", "arguments": map[string]interface{}{}},
		map[string]string{"Mcp-Name": encoded})

	if response.Code != http.StatusOK {
		t.Fatalf("expected an encoded Mcp-Name to be accepted, got %d (%v)", response.Code, document)
	}
	if _, failed := document["error"]; failed {
		t.Fatalf("expected a result, got %v", document)
	}
}

// A plain header value carrying characters the client was required to encode
// is rejected. Accepting it would admit a value no conforming client could
// have sent unencoded, which is the ambiguity the encoding rule removes.
func TestUnencodedHeaderValueIsRejected(t *testing.T) {
	p := newTestPlugin(t)

	for name, value := range map[string]string{
		"non-ASCII":        "list_protocols\u00e9",
		"control charater": "list\tprotocols",
	} {
		t.Run(name, func(t *testing.T) {
			// Set the header directly: the helper would not build this.
			body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"_meta":{%q:%q,%q:{}}}}`,
				value, metaProtocolVersion, protocolVersion, metaClientCapabilities)
			request := httptest.NewRequest(http.MethodPost, testIssuer+"/mcp", strings.NewReader(body))
			request.Header.Set("MCP-Protocol-Version", protocolVersion)
			request.Header.Set("Mcp-Method", "tools/call")
			request.Header["Mcp-Name"] = []string{value}

			response := httptest.NewRecorder()
			p.handleRPC(response, request)

			if response.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for an unencoded %s, got %d", name, response.Code)
			}
			var document map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
				t.Fatal(err)
			}
			if code := codeOf(t, document); code != codeHeaderMismatch {
				t.Fatalf("expected HeaderMismatch (%d), got %d", codeHeaderMismatch, code)
			}
		})
	}
}

func TestMalformedSentinelIsRejected(t *testing.T) {
	p := newTestPlugin(t)

	_, document := rpc(t, p, "tools/call",
		map[string]interface{}{"name": "list_protocols", "arguments": map[string]interface{}{}},
		map[string]string{"Mcp-Name": "=?base64?not-valid-base64!!?="})

	if code := codeOf(t, document); code != codeHeaderMismatch {
		t.Fatalf("expected HeaderMismatch (%d), got %d", codeHeaderMismatch, code)
	}
}

// Batching was removed from the protocol, so an array is a well-formed
// document carrying an invalid request rather than a parse failure.
func TestBatchedBodyIsAnInvalidRequest(t *testing.T) {
	p := newTestPlugin(t)

	body := fmt.Sprintf(`[{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{%q:%q}}}]`,
		metaProtocolVersion, protocolVersion)
	request := httptest.NewRequest(http.MethodPost, testIssuer+"/mcp", strings.NewReader(body))
	request.Header.Set("MCP-Protocol-Version", protocolVersion)
	request.Header.Set("Mcp-Method", "tools/list")

	response := httptest.NewRecorder()
	p.handleRPC(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for a batched body, got %d", response.Code)
	}
	var document map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if code := codeOf(t, document); code != codeInvalidRequest {
		t.Fatalf("expected InvalidRequest (%d), got %d", codeInvalidRequest, code)
	}
}

// Clients must not send JSON-RPC responses. One carries no method, so it is
// rejected as an invalid request rather than dispatched.
func TestClientSentResponseIsRejected(t *testing.T) {
	p := newTestPlugin(t)

	request := httptest.NewRequest(http.MethodPost, testIssuer+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	request.Header.Set("MCP-Protocol-Version", protocolVersion)

	response := httptest.NewRecorder()
	p.handleRPC(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for a client-sent response, got %d", response.Code)
	}
}

func TestUnknownMethodIsNotFoundWithJSONRPCError(t *testing.T) {
	p := newTestPlugin(t)

	response, document := rpc(t, p, "prompts/list", nil, nil)

	// The 404 and the JSON-RPC body together let a client tell an
	// unimplemented method apart from a server that does not host MCP here.
	if response.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for an unimplemented method, got %d", response.Code)
	}
	if code := codeOf(t, document); code != codeMethodNotFound {
		t.Fatalf("expected MethodNotFound (%d), got %d", codeMethodNotFound, code)
	}
}

func TestNotificationIsAcceptedWithoutBody(t *testing.T) {
	p := newTestPlugin(t)

	body := fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"_meta":{%q:%q}}}`,
		metaProtocolVersion, protocolVersion)
	request := httptest.NewRequest(http.MethodPost, testIssuer+"/mcp", strings.NewReader(body))
	request.Header.Set("MCP-Protocol-Version", protocolVersion)
	request.Header.Set("Mcp-Method", "notifications/progress")

	response := httptest.NewRecorder()
	p.handleRPC(response, request)

	if response.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for a notification, got %d", response.Code)
	}
	if response.Body.Len() != 0 {
		t.Fatalf("expected no body on 202, got %q", response.Body.String())
	}
}

// Revision 2026-07-28 removed the GET stream and the session, so a client from
// an older revision must be turned away rather than left waiting on a stream.
func TestGetAndDeleteAreRejected(t *testing.T) {
	p := newTestPlugin(t)
	router := testRouter(t, p)

	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		request := httptest.NewRequest(method, "/", nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)

		if response.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 for %s on the MCP endpoint, got %d", method, response.Code)
		}
	}
}

// Only an allowlist actually prevents DNS rebinding, so an origin this
// deployment does not serve is refused even though it is well formed.
func TestOriginIsValidatedAgainstAnAllowlist(t *testing.T) {
	p := newTestPlugin(t)

	refused := map[string]string{
		"unknown origin":  "https://attacker.example",
		"malformed":       "not-an-origin",
		"opaque origin":   "null",
		"wrong scheme":    "file://attacker.example",
		"host mismatch":   "https://sandbox.example.attacker.test",
		"port mismatch":   "https://sandbox.example:8443",
		"scheme mismatch": "http://sandbox.example",
	}

	for name, origin := range refused {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, testIssuer+"/mcp", strings.NewReader(`{"jsonrpc":"2.0"}`))
			request.Header.Set("Origin", origin)

			response := httptest.NewRecorder()
			p.handleRPC(response, request)

			if response.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for %s (%q), got %d", name, origin, response.Code)
			}
		})
	}
}

func TestKnownOriginsAndNonBrowserClientsAreAccepted(t *testing.T) {
	p := newTestPlugin(t)

	// A configured browser origin passes the check.
	for _, origin := range []string{testIssuer, "https://client.example"} {
		request := httptest.NewRequest(http.MethodPost, testIssuer+"/mcp", strings.NewReader(`{"jsonrpc":"2.0"}`))
		request.Header.Set("Origin", origin)

		response := httptest.NewRecorder()
		p.handleRPC(response, request)

		if response.Code == http.StatusForbidden {
			t.Fatalf("origin %q is served by this deployment but was refused", origin)
		}
	}

	// A client that is not a browser sends no Origin and has nothing to
	// validate; refusing it would lock out every SDK and command-line caller.
	_, document := rpc(t, p, "tools/list", nil, nil)
	if _, failed := document["error"]; failed {
		t.Fatalf("a request without an Origin was refused: %v", document)
	}
}

func TestWildcardCORSDoesNotDisableOriginValidation(t *testing.T) {
	p := NewPlugin()
	p.baseURL = testIssuer
	if err := p.Initialize(context.Background(), plugin.PluginConfig{
		BaseURL:     testIssuer,
		CORSOrigins: []string{"*"},
	}); err != nil {
		t.Fatal(err)
	}

	if p.allowedOrigins["*"] {
		t.Fatal("a wildcard CORS entry must not become an allowed origin")
	}

	request := httptest.NewRequest(http.MethodPost, testIssuer+"/mcp", strings.NewReader(`{"jsonrpc":"2.0"}`))
	request.Header.Set("Origin", "https://attacker.example")

	response := httptest.NewRecorder()
	p.handleRPC(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("a wildcard CORS configuration silently disabled the check, got %d", response.Code)
	}
}

// server/discover is mandatory: it is the one request that tells a client what
// the server speaks without probing each list method.

func TestDiscoverReportsVersionsCapabilitiesAndIdentity(t *testing.T) {
	p := newTestPlugin(t)

	response, document := rpc(t, p, "server/discover", nil, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%v)", response.Code, document)
	}

	result, ok := document["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected a result, got %v", document)
	}

	supported, ok := result["supportedVersions"].([]interface{})
	if !ok || len(supported) == 0 || supported[0] != protocolVersion {
		t.Fatalf("expected supportedVersions to name %q, got %v", protocolVersion, result["supportedVersions"])
	}

	capabilities, ok := result["capabilities"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected capabilities, got %v", result["capabilities"])
	}
	if _, declared := capabilities["tools"]; !declared {
		t.Fatalf("the server serves tools but did not declare the capability: %v", capabilities)
	}

	meta, ok := result["_meta"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected _meta, got %v", result["_meta"])
	}
	info, ok := meta[metaServerInfo].(map[string]interface{})
	if !ok {
		t.Fatalf("expected %s in _meta, got %v", metaServerInfo, meta)
	}
	if info["name"] != serverName || info["version"] != serverVersion {
		t.Fatalf("serverInfo did not match the server's identity: %v", info)
	}
}

func TestToolsListCarriesSchemasAndFreshness(t *testing.T) {
	p := newTestPlugin(t)

	_, document := rpc(t, p, "tools/list", nil, nil)
	result, ok := document["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected a result, got %v", document)
	}

	listed, ok := result["tools"].([]interface{})
	if !ok || len(listed) == 0 {
		t.Fatalf("expected tools, got %v", result["tools"])
	}
	if len(listed) != len(tools) {
		t.Fatalf("expected %d tools, got %d", len(tools), len(listed))
	}

	for _, entry := range listed {
		tool, ok := entry.(map[string]interface{})
		if !ok {
			t.Fatalf("a tool was not an object: %v", entry)
		}
		for _, field := range []string{"name", "description", "inputSchema"} {
			if _, present := tool[field]; !present {
				t.Fatalf("tool %v is missing %q", tool["name"], field)
			}
		}
		schema, ok := tool["inputSchema"].(map[string]interface{})
		if !ok || schema["type"] != "object" {
			t.Fatalf("tool %v has no object input schema: %v", tool["name"], tool["inputSchema"])
		}
	}

	// Freshness metadata is what lets a client cache the list instead of
	// re-listing on every connection.
	if _, present := result["ttlMs"]; !present {
		t.Fatal("tools/list did not declare ttlMs")
	}
	if result["cacheScope"] != "public" {
		t.Fatalf("expected a public cacheScope, got %v", result["cacheScope"])
	}
}

// The tools must return live state, not a fixture. list_protocols reads the
// same registry that serves the site's own catalog.
func TestListProtocolsReadsTheLiveRegistry(t *testing.T) {
	p := newTestPlugin(t)

	_, document := rpc(t, p, "tools/call",
		map[string]interface{}{"name": "list_protocols", "arguments": map[string]interface{}{}}, nil)

	payload := decodeToolPayload(t, document)
	protocols, ok := payload["protocols"].([]interface{})
	if !ok || len(protocols) == 0 {
		t.Fatalf("expected protocols from the registry, got %v", payload)
	}

	first, ok := protocols[0].(map[string]interface{})
	if !ok || first["id"] != p.Info().ID {
		t.Fatalf("expected the registered plugin to be listed, got %v", protocols)
	}
}

func TestListProtocolsFiltersOnQuery(t *testing.T) {
	p := newTestPlugin(t)

	_, document := rpc(t, p, "tools/call", map[string]interface{}{
		"name":      "list_protocols",
		"arguments": map[string]interface{}{"query": "no-protocol-matches-this"},
	}, nil)

	payload := decodeToolPayload(t, document)
	if count, ok := payload["count"].(float64); !ok || count != 0 {
		t.Fatalf("expected the filter to exclude everything, got %v", payload)
	}
}

func TestDescribeProtocolFlowReturnsOrderedSteps(t *testing.T) {
	p := newTestPlugin(t)

	_, document := rpc(t, p, "tools/call", map[string]interface{}{
		"name": "describe_protocol_flow",
		"arguments": map[string]interface{}{
			"protocolId": p.Info().ID,
			"flowId":     "mcp_tool_call",
		},
	}, nil)

	payload := decodeToolPayload(t, document)
	flow, ok := payload["flow"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected a flow, got %v", payload)
	}
	steps, ok := flow["steps"].([]interface{})
	if !ok || len(steps) == 0 {
		t.Fatalf("expected steps, got %v", flow["steps"])
	}
}

// A tool that fails reports it in the result so the model can react, rather
// than as a protocol error that a client would treat as a transport fault.
func TestToolFailureIsReportedInTheResult(t *testing.T) {
	p := newTestPlugin(t)

	response, document := rpc(t, p, "tools/call", map[string]interface{}{
		"name":      "list_protocol_flows",
		"arguments": map[string]interface{}{"protocolId": "no-such-protocol"},
	}, nil)

	if response.Code != http.StatusOK {
		t.Fatalf("expected 200 for a tool-level failure, got %d", response.Code)
	}
	result, ok := document["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected a result, got %v", document)
	}
	if isError, _ := result["isError"].(bool); !isError {
		t.Fatalf("expected isError on a failed tool call, got %v", result)
	}
}

func TestUnknownToolIsAParameterError(t *testing.T) {
	p := newTestPlugin(t)

	response, document := rpc(t, p, "tools/call",
		map[string]interface{}{"name": "no_such_tool", "arguments": map[string]interface{}{}}, nil)

	// tools/call exists; the tool does not. That is invalid params, not an
	// unimplemented method.
	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for an unknown tool, got %d", response.Code)
	}
	if code := codeOf(t, document); code != codeInvalidParams {
		t.Fatalf("expected InvalidParams (%d), got %d", codeInvalidParams, code)
	}
}

// Capabilities are declared per request rather than negotiated once for a
// connection, so a request that omits them leaves the server with nothing it
// is permitted to assume. That is a malformed request, not a header problem.
func TestRequiredRequestMetadataIsEnforced(t *testing.T) {
	p := newTestPlugin(t)

	for _, missing := range []struct {
		name string
		meta map[string]interface{}
	}{
		{"clientCapabilities", map[string]interface{}{metaProtocolVersion: protocolVersion}},
		{"protocolVersion", map[string]interface{}{metaClientCapabilities: map[string]interface{}{}}},
	} {
		t.Run(missing.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]interface{}{
				"jsonrpc": "2.0", "id": 1, "method": "tools/list",
				"params": map[string]interface{}{"_meta": missing.meta},
			})
			if err != nil {
				t.Fatal(err)
			}

			response, document := post(t, p, string(body), map[string]string{
				"MCP-Protocol-Version": protocolVersion,
				"Mcp-Method":           "tools/list",
			})

			if response.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 without %s, got %d", missing.name, response.Code)
			}
			if code := codeOf(t, document); code != codeInvalidParams {
				t.Fatalf("expected InvalidParams (%d) for a missing required field, got %d",
					codeInvalidParams, code)
			}
		})
	}
}

// A notification omits its id entirely. An explicit null is neither that nor a
// valid request id, so accepting it as a notification would silently swallow a
// malformed message.
func TestExplicitNullIDIsRejected(t *testing.T) {
	p := newTestPlugin(t)

	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":null,"method":"tools/list","params":{"_meta":{%q:%q,%q:{}}}}`,
		metaProtocolVersion, protocolVersion, metaClientCapabilities)

	response, document := post(t, p, body, map[string]string{
		"MCP-Protocol-Version": protocolVersion,
		"Mcp-Method":           "tools/list",
	})

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for a null id, got %d", response.Code)
	}
	if code := codeOf(t, document); code != codeInvalidRequest {
		t.Fatalf("expected InvalidRequest (%d), got %d", codeInvalidRequest, code)
	}
}

// This server pages nothing and mints no cursor, so a cursor it is handed is
// one it cannot have issued. An empty string is a valid cursor, so presence
// rather than emptiness is what decides.
func TestAnUnissuedCursorIsRejected(t *testing.T) {
	p := newTestPlugin(t)

	for _, cursor := range []string{"", "eyJwYWdlIjogMn0="} {
		response, document := rpc(t, p, "tools/list",
			map[string]interface{}{"cursor": cursor}, nil)

		if response.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for cursor %q, got %d", cursor, response.Code)
		}
		if code := codeOf(t, document); code != codeInvalidParams {
			t.Fatalf("expected InvalidParams (%d) for cursor %q, got %d",
				codeInvalidParams, cursor, code)
		}
	}
}

// The tool set is fixed, so a client caching it must see the same order every
// time or its cache is worthless.
func TestToolOrderIsStable(t *testing.T) {
	p := newTestPlugin(t)

	names := func() []string {
		_, document := rpc(t, p, "tools/list", nil, nil)
		result, _ := document["result"].(map[string]interface{})
		listed, _ := result["tools"].([]interface{})

		ordered := make([]string, 0, len(listed))
		for _, entry := range listed {
			tool, _ := entry.(map[string]interface{})
			ordered = append(ordered, fmt.Sprint(tool["name"]))
		}
		return ordered
	}

	first, second := names(), names()
	if len(first) == 0 {
		t.Fatal("expected tools to be listed")
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("tool order changed between calls: %v then %v", first, second)
	}
}

// A client that joins mid-conversation should be able to tell what answered
// it from the response alone.
func TestEveryResultIdentifiesTheServer(t *testing.T) {
	p := newTestPlugin(t)

	for _, call := range []struct {
		method string
		params map[string]interface{}
	}{
		{"server/discover", nil},
		{"tools/list", nil},
		{"tools/call", map[string]interface{}{
			"name": "list_protocols", "arguments": map[string]interface{}{},
		}},
	} {
		t.Run(call.method, func(t *testing.T) {
			_, document := rpc(t, p, call.method, call.params, nil)

			result, _ := document["result"].(map[string]interface{})
			meta, ok := result["_meta"].(map[string]interface{})
			if !ok {
				t.Fatalf("expected _meta on the result, got %v", result)
			}
			if _, ok := meta[metaServerInfo].(map[string]interface{}); !ok {
				t.Fatalf("expected %s in _meta, got %v", metaServerInfo, meta)
			}
		})
	}
}

// Caching hints are only carried on complete results, so a client cannot tell
// a final result from one awaiting further input without resultType.
func TestCompleteResultsAreMarked(t *testing.T) {
	p := newTestPlugin(t)

	for _, call := range []struct {
		name   string
		method string
		params map[string]interface{}
	}{
		{"server/discover", "server/discover", nil},
		{"tools/list", "tools/list", nil},
		{"tools/call", "tools/call", map[string]interface{}{
			"name": "list_protocols", "arguments": map[string]interface{}{},
		}},
	} {
		t.Run(call.name, func(t *testing.T) {
			_, document := rpc(t, p, call.method, call.params, nil)

			result, ok := document["result"].(map[string]interface{})
			if !ok {
				t.Fatalf("expected a result, got %v", document)
			}
			if result["resultType"] != "complete" {
				t.Fatalf("expected resultType complete, got %v", result["resultType"])
			}
		})
	}
}

// A server validates its tool inputs. An argument the schema does not permit
// comes back as a tool error the model can read and correct, not a protocol
// fault, and never reaches the tool.
func TestArgumentsAreValidatedAgainstTheSchema(t *testing.T) {
	p := newTestPlugin(t)

	for _, argument := range []struct {
		name string
		args map[string]interface{}
	}{
		{"undeclared argument", map[string]interface{}{"protocolId": "oauth", "sql": "DROP TABLE"}},
		{"missing required argument", map[string]interface{}{}},
		{"wrong type", map[string]interface{}{"protocolId": 42}},
	} {
		t.Run(argument.name, func(t *testing.T) {
			response, document := rpc(t, p, "tools/call", map[string]interface{}{
				"name": "list_protocol_flows", "arguments": argument.args,
			}, nil)

			if response.Code != http.StatusOK {
				t.Fatalf("expected 200 for a tool-level failure, got %d", response.Code)
			}
			result, ok := document["result"].(map[string]interface{})
			if !ok {
				t.Fatalf("expected a result, got %v", document)
			}
			if isError, _ := result["isError"].(bool); !isError {
				t.Fatalf("expected isError for %s, got %v", argument.name, result)
			}
		})
	}
}

func TestDecodeJWTReportsSignatureStatus(t *testing.T) {
	p := newTestPlugin(t)

	token, err := p.mockIdP.JWTService().CreateAccessToken(crypto.AccessToken{Subject: "agent-1", Audience: "https://rs.example/", ClientID: "test-client", Scope: "openid", Lifetime: 3600000000000})
	if err != nil {
		t.Fatal(err)
	}

	_, document := rpc(t, p, "tools/call", map[string]interface{}{
		"name":      "decode_jwt",
		"arguments": map[string]interface{}{"token": token},
	}, nil)

	payload := decodeToolPayload(t, document)
	signature, ok := payload["signature"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected a signature report, got %v", payload)
	}
	if verified, _ := signature["verified"].(bool); !verified {
		t.Fatalf("a token signed by this key set did not verify: %v", signature)
	}

	header, ok := payload["header"].(map[string]interface{})
	if !ok || header["alg"] == nil {
		t.Fatalf("expected a decoded header, got %v", payload["header"])
	}
}

func TestDecodeJWTStillDecodesAnUnverifiableToken(t *testing.T) {
	p := newTestPlugin(t)

	// Decoding must not depend on the signature: an unverifiable token is
	// exactly the one an engineer most needs to read.
	foreign := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZ2VudCJ9.bm90LWEtcmVhbC1zaWduYXR1cmU"

	_, document := rpc(t, p, "tools/call", map[string]interface{}{
		"name":      "decode_jwt",
		"arguments": map[string]interface{}{"token": foreign},
	}, nil)

	payload := decodeToolPayload(t, document)
	claims, ok := payload["payload"].(map[string]interface{})
	if !ok || claims["sub"] != "agent" {
		t.Fatalf("expected the claims to be decoded anyway, got %v", payload)
	}
	signature, _ := payload["signature"].(map[string]interface{})
	if verified, _ := signature["verified"].(bool); verified {
		t.Fatalf("a foreign token must not report as verified: %v", signature)
	}
}

// The Server Card is a static document read before the client connects. It
// must be schema-shaped, must not enumerate primitives, and must not
// contradict what the live server reports.

func TestServerCardMatchesTheSchemaShape(t *testing.T) {
	p := newTestPlugin(t)
	router := testRouter(t, p)

	request := httptest.NewRequest(http.MethodGet, "/server-card", nil)
	request.Header.Set("Accept", serverCardMediaType)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected 200 from the reserved card location, got %d", response.Code)
	}
	if got := response.Header().Get("Content-Type"); got != serverCardMediaType {
		t.Fatalf("expected the card media type, got %q", got)
	}

	var card map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &card); err != nil {
		t.Fatal(err)
	}

	if card["$schema"] != serverCardSchema {
		t.Fatalf("the card must pin the v1 schema URL, got %v", card["$schema"])
	}

	name, _ := card["name"].(string)
	if !regexp.MustCompile(`^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$`).MatchString(name) {
		t.Fatalf("the name must be reverse-DNS with exactly one slash, got %q", name)
	}

	description, _ := card["description"].(string)
	if description == "" || len(description) > 100 {
		t.Fatalf("the description must be present and at most 100 characters, got %d", len(description))
	}

	if card["version"] != serverVersion {
		t.Fatalf("expected version %q, got %v", serverVersion, card["version"])
	}
}

func TestServerCardAdvertisesTheRealEndpoint(t *testing.T) {
	p := newTestPlugin(t)

	card := p.buildServerCard()
	if len(card.Remotes) != 1 {
		t.Fatalf("expected one remote, got %d", len(card.Remotes))
	}

	only := card.Remotes[0]
	if only.Type != "streamable-http" {
		t.Fatalf("expected the streamable-http transport, got %q", only.Type)
	}
	if only.URL != testIssuer+"/mcp" {
		t.Fatalf("the card must point at the endpoint this plugin serves, got %q", only.URL)
	}

	// The card's claims must not contradict the live connection.
	if len(only.SupportedProtocolVersions) != 1 || only.SupportedProtocolVersions[0] != protocolVersion {
		t.Fatalf("card versions %v disagree with the server's %q", only.SupportedProtocolVersions, protocolVersion)
	}

	discovered, _ := p.discoverResult()["supportedVersions"].([]string)
	if len(discovered) != len(only.SupportedProtocolVersions) || discovered[0] != only.SupportedProtocolVersions[0] {
		t.Fatalf("the card and server/discover disagree: %v vs %v", only.SupportedProtocolVersions, discovered)
	}
}

// Omitting primitives is a safety property, not an oversight: a document read
// before connecting must never become an access-control input.
func TestServerCardOmitsPrimitives(t *testing.T) {
	p := newTestPlugin(t)

	encoded, err := json.Marshal(p.buildServerCard())
	if err != nil {
		t.Fatal(err)
	}
	var card map[string]interface{}
	if err := json.Unmarshal(encoded, &card); err != nil {
		t.Fatal(err)
	}

	for _, forbidden := range []string{"tools", "resources", "prompts", "capabilities"} {
		if _, present := card[forbidden]; present {
			t.Fatalf("the canonical card must not enumerate %q", forbidden)
		}
	}
}

func TestServerCardIsCacheableAndRevalidates(t *testing.T) {
	p := newTestPlugin(t)
	router := testRouter(t, p)

	first := httptest.NewRecorder()
	router.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/server-card", nil))

	etag := first.Header().Get("ETag")
	if etag == "" {
		t.Fatal("the card was served without an entity tag")
	}
	if first.Header().Get("Cache-Control") == "" {
		t.Fatal("the card was served without a freshness lifetime")
	}
	if first.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal("the card must be reachable by browser-based clients")
	}

	second := httptest.NewRequest(http.MethodGet, "/server-card", nil)
	second.Header.Set("If-None-Match", etag)
	revalidated := httptest.NewRecorder()
	router.ServeHTTP(revalidated, second)

	if revalidated.Code != http.StatusNotModified {
		t.Fatalf("expected 304 when the entity tag still matches, got %d", revalidated.Code)
	}
	if revalidated.Body.Len() != 0 {
		t.Fatalf("a 304 must not carry a body, got %q", revalidated.Body.String())
	}
}

// The server answers an allowed origin by name and with credentials allowed.
// The two discovery documents answer every origin instead, and a wildcard
// answer is not one a browser accepts for a request made with credentials,
// so they are sent without the credentials header: to the origin the server
// allows and to any other, the same answer.
func TestDiscoveryDocumentsAnswerEveryOriginWithoutCredentials(t *testing.T) {
	p := newTestPlugin(t)
	router := chi.NewRouter()
	// As the core server and the gateway configure it.
	router.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{"https://client.example"},
		AllowedMethods:   []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowCredentials: true,
	}))
	p.RegisterRoutes(router)
	p.RegisterOriginRoutes(router)

	for _, path := range []string{"/server-card", aiCatalogPath} {
		for _, origin := range []string{"https://client.example", "https://elsewhere.example"} {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("Origin", origin)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)

			if response.Code != http.StatusOK {
				t.Fatalf("GET %s from %s = %d", path, origin, response.Code)
			}
			if got := response.Header().Values("Access-Control-Allow-Origin"); len(got) != 1 || got[0] != "*" {
				t.Errorf("GET %s from %s: Access-Control-Allow-Origin = %q, want * once", path, origin, got)
			}
			if got := response.Header().Values("Access-Control-Allow-Credentials"); len(got) != 0 {
				t.Errorf("GET %s from %s: Access-Control-Allow-Credentials = %q beside a wildcard origin", path, origin, got)
			}
		}
	}
}

func TestAICatalogPointsAtTheCanonicalCard(t *testing.T) {
	p := newTestPlugin(t)
	router := testRouter(t, p)

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/.well-known/ai-catalog.json", nil))

	if response.Code != http.StatusOK {
		t.Fatalf("expected 200 from the catalog, got %d", response.Code)
	}
	if got := response.Header().Get("Content-Type"); got != aiCatalogMediaType {
		t.Fatalf("expected the catalog media type, got %q", got)
	}

	var catalog map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &catalog); err != nil {
		t.Fatal(err)
	}
	if catalog["specVersion"] == nil {
		t.Fatal("the catalog did not declare a specVersion")
	}

	entries, ok := catalog["entries"].([]interface{})
	if !ok || len(entries) != 1 {
		t.Fatalf("expected one entry, got %v", catalog["entries"])
	}
	entry, _ := entries[0].(map[string]interface{})

	if entry["type"] != serverCardMediaType {
		t.Fatalf("the entry must be typed as a server card, got %v", entry["type"])
	}
	if !strings.HasPrefix(fmt.Sprint(entry["identifier"]), "urn:air:") {
		t.Fatalf("expected a domain-anchored URN, got %v", entry["identifier"])
	}

	// The url must resolve, or discovery dead-ends at the catalog.
	url, _ := entry["url"].(string)
	if url != testIssuer+"/mcp/server-card" {
		t.Fatalf("unexpected card url %q", url)
	}

	resolved := httptest.NewRecorder()
	router.ServeHTTP(resolved, httptest.NewRequest(http.MethodGet, strings.TrimPrefix(url, testIssuer+"/mcp"), nil))
	if resolved.Code != http.StatusOK {
		t.Fatalf("the url the catalog advertises returned %d", resolved.Code)
	}
}

// RFC 8615 requires an application minting a well-known URI to register it.
// No specification defines a well-known location for a server card, and the
// MCP discovery document declines to create one, so this deployment must not
// invent it.
func TestNoUnregisteredWellKnownCardIsServed(t *testing.T) {
	p := newTestPlugin(t)
	router := testRouter(t, p)

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/.well-known/mcp/server-card.json", nil))

	if response.Code != http.StatusNotFound {
		t.Fatalf("expected 404 from the unregistered well-known path, got %d", response.Code)
	}
}

// The fetch_artefact tests give the plugin a catalogue the way cmd/server
// does. The captured value here is a test fixture: these tests are about what
// the tool does with a capture, and the product only ever loads one that
// cmd/conformance-capture wrote from real exchanges.
const (
	artefactBuild       = "build-1"
	artefactHeaderJSON  = `{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"eA","y":"eQ"}}`
	artefactPayloadJSON = `{"htu":"https://sandbox.example/resource?a=1&b=2","zeta":1.0,"iat":1795319017}`
	artefactJWKS        = `{"keys":[{"kty":"RSA","kid":"k1","n":"bg","e":"AQAB"}]}`
)

// artefactValue is a compact JWS over the exact header and payload bytes
// above. The signature segment is not a signature; nothing here verifies it.
func artefactValue() string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(artefactHeaderJSON)) + "." + encode([]byte(artefactPayloadJSON)) + "." + encode([]byte("signature"))
}

func artefactRegistry() conformance.Registry {
	field := func(path, section string) conformance.ExampleField {
		return conformance.ExampleField{
			Path:      path,
			Reference: "Alpha Section " + section,
			URL:       "https://spec.example/alpha#section-" + section,
			Statement: "The member MUST be present.",
		}
	}
	requirement := func(id, section, level, statement string, roles ...string) conformance.Requirement {
		return conformance.Requirement{
			ID: id, Specification: "alpha", Section: section, Level: level,
			Title: "Requirement " + id, Question: "What does " + id + " require?",
			Statement: statement, Roles: roles, Applicability: "applicable",
		}
	}
	return conformance.Registry{
		Specifications: []conformance.Specification{{
			ID: "alpha", Title: "Alpha Protocol 1.0", ShortTitle: "Alpha 1.0", Version: "1.0",
			URL: "https://spec.example/alpha", SectionAnchor: "#section-" + conformance.SectionPlaceholder,
		}},
		// Out of section order on purpose: the catalogue orders them.
		Requirements: []conformance.Requirement{
			requirement("AL-003", "5.10", "SHOULD", "The proof SHOULD be sent once.", "client", "server"),
			requirement("AL-001", "5.1", "MUST", "The client MUST sign the proof with the key it names.", "client"),
			requirement("AL-002", "5.2", "MUST", "The server MUST reject a proof it cannot verify.", "server"),
		},
		Examples: artefactExamples(field),
	}
}

func artefactExamples(field func(path, section string) conformance.ExampleField) []conformance.Example {
	return []conformance.Example{{
		ID:       "sample-proof",
		Title:    "Sample proof",
		Question: "What does a sample proof look like?",
		Summary:  "A sample proof is a JWT a client signs.",
		Citation: conformance.ExampleCitation{
			Reference: "Alpha Section 5",
			URL:       "https://spec.example/alpha#section-5",
			Statement: "A sample proof is a signed JWT.",
		},
		Format: conformance.ExampleFormatJWT,
		Fields: []conformance.ExampleField{
			field("header.typ", "5.1"),
			field("header.alg", "5.1"),
			field("header.jwk", "5.1"),
			field("payload.htu", "5.2"),
			field("payload.zeta", "5.2"),
			field("payload.iat", "5.2"),
		},
	}}
}

// artefactSet is a capture of the sample proof from the running build, whose
// signature the capture run verified with the JWK Set its second exchange
// fetched.
func artefactSet(publishAfter time.Time) *conformance.ArtefactSet {
	jwksExchange := 1
	issued := time.Date(2026, 11, 22, 3, 43, 37, 0, time.UTC)
	return &conformance.ArtefactSet{
		SchemaVersion: conformance.ArtefactSchemaVersion,
		Commit:        artefactBuild,
		CapturedAt:    issued.Add(time.Minute),
		PublishAfter:  publishAfter,
		Examples: []conformance.CapturedExample{{
			ID:          "sample-proof",
			Actor:       conformance.ActorConformanceClient,
			Description: "The conformance client presents a proof.",
			Value:       artefactValue(),
			Source:      conformance.ExampleSource{Exchange: 0, Message: conformance.ExampleInRequest, Location: "the DPoP header"},
			Verification: conformance.ExampleVerification{
				Method: conformance.VerifiedByJWKS, Algorithm: "RS256", KeyID: "k1", JWKSExchange: &jwksExchange,
			},
			Exchanges: []lookingglass.CapturedExchange{
				{
					ID:       "resource",
					Request:  lookingglass.CapturedMessage{Method: http.MethodGet, URL: testIssuer + "/oauth2/resource"},
					Response: lookingglass.CapturedMessage{Status: http.StatusOK},
					Timing:   lookingglass.ExchangeTiming{StartUnixMicro: issued.UnixMicro()},
				},
				{
					ID:      "jwks",
					Request: lookingglass.CapturedMessage{Method: http.MethodGet, URL: testIssuer + "/.well-known/jwks.json"},
					Response: lookingglass.CapturedMessage{
						Status: http.StatusOK,
						Body:   lookingglass.EncodePayload([]byte(artefactJWKS), int64(len(artefactJWKS)), false, "application/json"),
					},
				},
			},
		}},
	}
}

// published and pending are publish times on either side of now.
func published() time.Time { return time.Now().Add(-time.Hour) }
func pending() time.Time   { return time.Now().Add(time.Hour) }

// newArtefactPlugin returns a plugin whose catalogue holds the given capture,
// or none when set is nil.
func newArtefactPlugin(t *testing.T, set *conformance.ArtefactSet) *Plugin {
	t.Helper()

	p := newTestPlugin(t)
	catalogue := conformance.NewCatalogue(artefactRegistry(), nil, artefactBuild, nil)
	if set != nil {
		catalogue.SetArtefacts(set)
	}
	p.SetCatalogue(catalogue)
	return p
}

// callFetchArtefact calls the tool and returns its result and text content.
func callFetchArtefact(t *testing.T, p *Plugin, arguments map[string]interface{}) (map[string]interface{}, string) {
	t.Helper()

	response, document := rpc(t, p, "tools/call", map[string]interface{}{
		"name":      "fetch_artefact",
		"arguments": arguments,
	}, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("expected 200 from a tool call, got %d: %v", response.Code, document)
	}
	result, ok := document["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected a result, got %v", document)
	}
	if result["resultType"] != resultTypeComplete {
		t.Fatalf("expected a complete result, got %v", result["resultType"])
	}
	content, ok := result["content"].([]interface{})
	if !ok || len(content) != 1 {
		t.Fatalf("expected one content block, got %v", result["content"])
	}
	block, _ := content[0].(map[string]interface{})
	if block["type"] != "text" {
		t.Fatalf("expected a text block, got %v", block)
	}
	return result, fmt.Sprint(block["text"])
}

// Every tool declares whether it changes anything, and a client caching the
// list relies on the order it was given.
func TestEveryToolIsListedInOrderAndReadOnly(t *testing.T) {
	p := newTestPlugin(t)

	_, document := rpc(t, p, "tools/list", nil, nil)
	result, _ := document["result"].(map[string]interface{})
	listed, _ := result["tools"].([]interface{})

	names := make([]string, 0, len(listed))
	var fetch map[string]interface{}
	for _, entry := range listed {
		tool, _ := entry.(map[string]interface{})
		names = append(names, fmt.Sprint(tool["name"]))
		annotations, ok := tool["annotations"].(map[string]interface{})
		if !ok || annotations["readOnlyHint"] != true {
			t.Fatalf("%v must declare readOnlyHint true, got %v", tool["name"], tool["annotations"])
		}
		if tool["name"] == "fetch_artefact" {
			fetch = tool
		}
	}
	want := []string{"list_protocols", "list_protocol_flows", "describe_protocol_flow", "decode_jwt", "fetch_artefact", "list_artefacts", "list_requirements"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("tools were listed as %v, want %v", names, want)
	}

	schema, _ := fetch["inputSchema"].(map[string]interface{})
	if !reflect.DeepEqual(schema["required"], []interface{}{"messageType"}) || schema["additionalProperties"] != false {
		t.Fatalf("fetch_artefact must require messageType and nothing else, got %v", schema)
	}
}

// The artefact is the capture: the value as the wire carried it, its parts in
// the sender's bytes and member order, when it was issued, the key material
// that verified it then, every field's specification text, and the permalink
// and citation a reader quotes.
func TestFetchArtefactReturnsTheCaptureUnchanged(t *testing.T) {
	p := newArtefactPlugin(t, artefactSet(published()))

	// The lookup is the page's lookup, so it is case-insensitive too.
	result, text := callFetchArtefact(t, p, map[string]interface{}{"messageType": " Sample-Proof "})
	if isError, _ := result["isError"].(bool); isError {
		t.Fatalf("expected the artefact, got the error %s", text)
	}

	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("the tool did not return JSON: %v (%s)", err, text)
	}
	if payload["permalink"] != testIssuer+"/example/sample-proof" {
		t.Fatalf("permalink = %v", payload["permalink"])
	}
	if payload["citation"] != "Alpha Section 5: A sample proof is a signed JWT." {
		t.Fatalf("citation = %v", payload["citation"])
	}
	if _, present := payload["notice"]; present {
		t.Fatalf("a published capture needs no notice: %v", payload["notice"])
	}

	example, ok := payload["example"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected the example document, got %v", payload["example"])
	}
	if example["status"] != string(conformance.ArtefactsPublished) || example["commit"] != artefactBuild {
		t.Fatalf("example = %v", example)
	}
	if example["value"] != artefactValue() {
		t.Fatalf("the value was not returned as captured: %v", example["value"])
	}
	if example["issued_at"] != "2026-11-22T03:43:37Z" {
		t.Fatalf("issued_at = %v, want the start of the exchange that carried the value", example["issued_at"])
	}

	parts, _ := example["parts"].([]interface{})
	if len(parts) != 2 {
		t.Fatalf("expected the header and the payload, got %v", example["parts"])
	}
	header, _ := parts[0].(map[string]interface{})
	claims, _ := parts[1].(map[string]interface{})
	if header["json"] != artefactHeaderJSON || claims["json"] != artefactPayloadJSON {
		t.Fatalf("the decoded parts are not the sender's bytes: %v then %v", header["json"], claims["json"])
	}
	// The result is text a model reads, so nothing in it is rewritten: the
	// number keeps its form, the members keep their order, and the characters
	// JSON escapes for HTML are left alone.
	if !strings.Contains(text, `\"zeta\":1.0,\"iat\":1795319017`) {
		t.Fatalf("the payload's members were re-ordered or re-formatted:\n%s", text)
	}
	if !strings.Contains(text, "resource?a=1&b=2") || strings.Contains(text, `\u0026`) {
		t.Fatalf("the result escaped a character the wire carried as itself:\n%s", text)
	}

	fields, _ := example["fields"].([]interface{})
	if len(fields) != 6 {
		t.Fatalf("expected 6 annotated fields, got %d", len(fields))
	}
	for _, entry := range fields {
		field, _ := entry.(map[string]interface{})
		if field["reference"] == "" || field["statement"] != "The member MUST be present." ||
			!strings.HasPrefix(fmt.Sprint(field["url"]), "https://spec.example/alpha#section-5.") {
			t.Fatalf("a field lost its specification reference: %v", field)
		}
	}
	if first, _ := fields[0].(map[string]interface{}); first["path"] != "header.typ" || first["reference"] != "Alpha Section 5.1" {
		t.Fatalf("fields[0] = %v", fields[0])
	}

	keys, ok := payload["key_material"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected the key material that verified the artefact, got %v", payload["key_material"])
	}
	if keys["exchange"] != float64(1) || keys["request"] != "GET "+testIssuer+"/.well-known/jwks.json" {
		t.Fatalf("key_material = %v", keys)
	}
	if body, _ := keys["body"].(map[string]interface{}); body["data"] != artefactJWKS || body["truncated"] != false {
		t.Fatalf("the JWK Set was not returned as recorded: %v", keys["body"])
	}
	verification, _ := example["verification"].(map[string]interface{})
	if verification["method"] != conformance.VerifiedByJWKS || verification["key_id"] != "k1" {
		t.Fatalf("verification = %v", verification)
	}
}

// Where the key came from depends on how the capture run verified the
// message, and a message with no signature has no key to report.
func TestFetchArtefactReportsTheKeyThatVerifiedIt(t *testing.T) {
	fetch := func(t *testing.T, verification conformance.ExampleVerification) map[string]interface{} {
		t.Helper()
		set := artefactSet(published())
		set.Examples[0].Verification = verification
		result, text := callFetchArtefact(t, newArtefactPlugin(t, set), map[string]interface{}{"messageType": "sample-proof"})
		if isError, _ := result["isError"].(bool); isError {
			t.Fatalf("expected the artefact, got the error %s", text)
		}
		var payload map[string]interface{}
		if err := json.Unmarshal([]byte(text), &payload); err != nil {
			t.Fatal(err)
		}
		return payload
	}

	t.Run("a message that carries its own key", func(t *testing.T) {
		payload := fetch(t, conformance.ExampleVerification{Method: conformance.VerifiedByEmbeddedJWK, Algorithm: "ES256"})
		keys, _ := payload["key_material"].(map[string]interface{})
		if keys["member"] != "header.jwk" || keys["value"] != `{"kty":"EC","crv":"P-256","x":"eA","y":"eQ"}` {
			t.Fatalf("key_material = %v", payload["key_material"])
		}
		if _, present := keys["exchange"]; present {
			t.Fatalf("no exchange fetched this key: %v", keys)
		}
	})

	t.Run("a message with no signature", func(t *testing.T) {
		payload := fetch(t, conformance.ExampleVerification{
			Method: conformance.VerifiedByIssuer, IssuerMember: "issuer", Issuer: testIssuer,
		})
		if _, present := payload["key_material"]; present {
			t.Fatalf("an unsigned message was given key material: %v", payload["key_material"])
		}
		example, _ := payload["example"].(map[string]interface{})
		if verification, _ := example["verification"].(map[string]interface{}); verification["method"] != conformance.VerifiedByIssuer {
			t.Fatalf("verification = %v", example["verification"])
		}
	})
}

// The exchanges are several times the size of the message, so they are left
// out unless asked for. Left out, the result says so; asked for, they come
// whole.
func TestFetchArtefactReturnsExchangesOnRequest(t *testing.T) {
	fetch := func(t *testing.T, arguments map[string]interface{}) (map[string]interface{}, string) {
		t.Helper()
		result, text := callFetchArtefact(t, newArtefactPlugin(t, artefactSet(published())), arguments)
		if isError, _ := result["isError"].(bool); isError {
			t.Fatalf("expected the artefact, got the error %s", text)
		}
		var payload map[string]interface{}
		if err := json.Unmarshal([]byte(text), &payload); err != nil {
			t.Fatal(err)
		}
		return payload, text
	}

	t.Run("left out by default", func(t *testing.T) {
		payload, _ := fetch(t, map[string]interface{}{"messageType": "sample-proof"})
		omitted := fmt.Sprint(payload["exchanges_omitted"])
		if !strings.Contains(omitted, "the HTTP exchanges that carried and verified this message (2)") ||
			!strings.Contains(omitted, "includeExchanges set to true") {
			t.Fatalf("the result does not say what it left out or how to get it: %v", payload["exchanges_omitted"])
		}
		example, _ := payload["example"].(map[string]interface{})
		if _, present := example["exchanges"]; present {
			t.Fatalf("the exchanges were not asked for: %v", example["exchanges"])
		}
		// What the exchanges are needed for stays: where the value sat, how
		// it was verified, and the key that verified it.
		if example["value"] != artefactValue() || example["source"] == nil || example["verification"] == nil {
			t.Fatalf("example = %v", example)
		}
		if keys, _ := payload["key_material"].(map[string]interface{}); keys["exchange"] != float64(1) {
			t.Fatalf("key_material = %v", payload["key_material"])
		}
	})

	t.Run("in full on request", func(t *testing.T) {
		payload, text := fetch(t, map[string]interface{}{"messageType": "sample-proof", "includeExchanges": true})
		if _, present := payload["exchanges_omitted"]; present {
			t.Fatalf("nothing was left out: %v", payload["exchanges_omitted"])
		}
		example, _ := payload["example"].(map[string]interface{})
		exchanges, _ := example["exchanges"].([]interface{})
		if len(exchanges) != 2 {
			t.Fatalf("expected both exchanges, got %v", example["exchanges"])
		}
		second, _ := exchanges[1].(map[string]interface{})
		request, _ := second["request"].(map[string]interface{})
		if request["url"] != testIssuer+"/.well-known/jwks.json" || !strings.Contains(text, `\"kid\":\"k1\"`) {
			t.Fatalf("the key exchange was not returned as recorded: %v", second)
		}
	})

	t.Run("the argument is a boolean", func(t *testing.T) {
		result, text := callFetchArtefact(t, newArtefactPlugin(t, artefactSet(published())),
			map[string]interface{}{"messageType": "sample-proof", "includeExchanges": "yes"})
		if isError, _ := result["isError"].(bool); !isError || !strings.Contains(text, `"includeExchanges" must be a boolean`) {
			t.Fatalf("expected an argument error, got %s", text)
		}
	})
}

// callTool calls a tool and returns its result and its text content.
func callTool(t *testing.T, p *Plugin, name string, arguments map[string]interface{}) (map[string]interface{}, string) {
	t.Helper()

	response, document := rpc(t, p, "tools/call", map[string]interface{}{"name": name, "arguments": arguments}, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("expected 200 from a tool call, got %d: %v", response.Code, document)
	}
	result, ok := document["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected a result, got %v", document)
	}
	content, _ := result["content"].([]interface{})
	if len(content) != 1 {
		t.Fatalf("expected one content block, got %v", result["content"])
	}
	block, _ := content[0].(map[string]interface{})
	return result, fmt.Sprint(block["text"])
}

// toolPayload calls a tool that must succeed and decodes the JSON it returned.
func toolPayload(t *testing.T, p *Plugin, name string, arguments map[string]interface{}) map[string]interface{} {
	t.Helper()

	result, text := callTool(t, p, name, arguments)
	if isError, _ := result["isError"].(bool); isError {
		t.Fatalf("%s failed: %s", name, text)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("%s did not return JSON: %v (%s)", name, err, text)
	}
	return payload
}

// toolError calls a tool that must fail and returns what it said.
func toolError(t *testing.T, p *Plugin, name string, arguments map[string]interface{}) string {
	t.Helper()

	result, text := callTool(t, p, name, arguments)
	if isError, _ := result["isError"].(bool); !isError {
		t.Fatalf("expected %s to fail, got %s", name, text)
	}
	return text
}

// The listing names what fetch_artefact can be asked for and says, for each,
// whether a captured message is there to be fetched. It reads the same
// catalogue, so the two cannot disagree.
func TestListArtefactsNamesWhatCanBeFetched(t *testing.T) {
	listed := func(t *testing.T, set *conformance.ArtefactSet) map[string]interface{} {
		t.Helper()
		p := newArtefactPlugin(t, set)
		result, text := callTool(t, p, "list_artefacts", map[string]interface{}{})
		if isError, _ := result["isError"].(bool); isError {
			t.Fatalf("list_artefacts failed: %s", text)
		}
		if strings.Contains(text, artefactValue()) {
			t.Fatalf("a listing carried a captured value: %s", text)
		}
		payload := toolPayload(t, p, "list_artefacts", map[string]interface{}{})
		artefacts, _ := payload["artefacts"].([]interface{})
		if payload["count"] != float64(1) || len(artefacts) != 1 {
			t.Fatalf("payload = %v", payload)
		}
		entry, _ := artefacts[0].(map[string]interface{})
		if entry["id"] != "sample-proof" || entry["question"] != "What does a sample proof look like?" ||
			entry["summary"] != "A sample proof is a JWT a client signs." || entry["format"] != conformance.ExampleFormatJWT {
			t.Fatalf("entry = %v", entry)
		}
		if entry["permalink"] != testIssuer+"/example/sample-proof" ||
			entry["citation"] != "Alpha Section 5: A sample proof is a signed JWT." {
			t.Fatalf("an entry lost its permalink or citation: %v", entry)
		}
		return entry
	}

	t.Run("a published capture", func(t *testing.T) {
		if entry := listed(t, artefactSet(published())); entry["status"] != string(conformance.ArtefactsPublished) {
			t.Fatalf("status = %v", entry["status"])
		}
	})
	t.Run("a capture not yet published", func(t *testing.T) {
		if entry := listed(t, artefactSet(pending())); entry["status"] != string(conformance.ArtefactsPending) {
			t.Fatalf("status = %v", entry["status"])
		}
	})
	t.Run("no capture", func(t *testing.T) {
		if entry := listed(t, nil); entry["status"] != string(conformance.ArtefactsNotCaptured) {
			t.Fatalf("status = %v", entry["status"])
		}
	})
	t.Run("the id it lists is the id fetch_artefact takes", func(t *testing.T) {
		p := newArtefactPlugin(t, artefactSet(published()))
		artefacts, _ := toolPayload(t, p, "list_artefacts", map[string]interface{}{})["artefacts"].([]interface{})
		entry, _ := artefacts[0].(map[string]interface{})
		fetched := toolPayload(t, p, "fetch_artefact", map[string]interface{}{"messageType": entry["id"]})
		if fetched["permalink"] != entry["permalink"] || fetched["citation"] != entry["citation"] {
			t.Fatalf("the listing and the fetch disagree: %v and %v", entry, fetched)
		}
	})
	t.Run("a server with no catalogue", func(t *testing.T) {
		if text := toolError(t, newTestPlugin(t), "list_artefacts", map[string]interface{}{}); !strings.Contains(text, "no conformance catalogue loaded") {
			t.Fatalf("error = %s", text)
		}
	})
}

// newRequirementPlugin returns a plugin whose catalogue holds the Alpha
// requirements, with a conformance report for the running build when
// evaluated is true.
func newRequirementPlugin(t *testing.T, evaluated bool) *Plugin {
	t.Helper()

	registry := artefactRegistry()
	var report *conformance.Report
	if evaluated {
		report = &conformance.Report{Commit: artefactBuild, GeneratedAt: "2026-11-22T03:00:00Z"}
		for _, requirement := range registry.Requirements {
			verdict := conformance.VerdictPass
			if requirement.ID == "AL-003" {
				verdict = conformance.VerdictDeviation
			}
			report.Requirements = append(report.Requirements, conformance.RequirementResult{Requirement: requirement, Verdict: verdict})
		}
	}
	p := newTestPlugin(t)
	p.SetCatalogue(conformance.NewCatalogue(registry, report, artefactBuild, nil))
	return p
}

// The checklist is the registry: each requirement with the specification's
// own statement, in section order, with the verdict the running build earned.
// What the registry does not hold is reported as not covered, because an
// empty checklist would read as "nothing is required".
func TestListRequirementsIsTheRegistryAsAChecklist(t *testing.T) {
	ids := func(payload map[string]interface{}) []string {
		rows, _ := payload["requirements"].([]interface{})
		listed := make([]string, 0, len(rows))
		for _, entry := range rows {
			row, _ := entry.(map[string]interface{})
			listed = append(listed, fmt.Sprint(row["id"]))
		}
		return listed
	}

	t.Run("the specifications covered", func(t *testing.T) {
		payload := toolPayload(t, newRequirementPlugin(t, true), "list_requirements", map[string]interface{}{})
		specifications, _ := payload["specifications"].([]interface{})
		if payload["count"] != float64(1) || len(specifications) != 1 {
			t.Fatalf("payload = %v", payload)
		}
		spec, _ := specifications[0].(map[string]interface{})
		if spec["id"] != "alpha" || spec["requirement_count"] != float64(3) || spec["permalink"] != testIssuer+"/spec/alpha" {
			t.Fatalf("specification = %v", spec)
		}
		if roles, _ := spec["roles"].(map[string]interface{}); roles["client"] != float64(2) || roles["server"] != float64(2) || len(roles) != 2 {
			t.Fatalf("roles = %v", spec["roles"])
		}
		if !strings.Contains(fmt.Sprint(payload["notice"]), "not covered here, which is not a statement that it requires nothing") {
			t.Fatalf("notice = %v", payload["notice"])
		}
	})

	t.Run("one specification in section order", func(t *testing.T) {
		payload := toolPayload(t, newRequirementPlugin(t, true), "list_requirements", map[string]interface{}{"specification": "Alpha"})
		// 5.10 follows 5.2: sections order by number, not as text.
		if got := ids(payload); !reflect.DeepEqual(got, []string{"AL-001", "AL-002", "AL-003"}) {
			t.Fatalf("requirements = %v", got)
		}
		if payload["specification"] != "alpha" || payload["count"] != float64(3) || payload["permalink"] != testIssuer+"/spec/alpha" {
			t.Fatalf("payload = %v", payload)
		}
		if _, present := payload["notice"]; present {
			t.Fatalf("an evaluated build needs no notice: %v", payload["notice"])
		}
		report, _ := payload["report"].(map[string]interface{})
		if report["valid"] != true || report["commit"] != artefactBuild || report["generated_at"] != "2026-11-22T03:00:00Z" {
			t.Fatalf("report = %v", payload["report"])
		}

		rows, _ := payload["requirements"].([]interface{})
		first, _ := rows[0].(map[string]interface{})
		if first["statement"] != "The client MUST sign the proof with the key it names." || first["level"] != "MUST" || first["section"] != "5.1" {
			t.Fatalf("a requirement lost its statement, level or section: %v", first)
		}
		if first["section_url"] != "https://spec.example/alpha#section-5.1" || first["permalink"] != testIssuer+"/spec/alpha/al-001" {
			t.Fatalf("a requirement lost its links: %v", first)
		}
		if first["verdict"] != string(conformance.VerdictPass) || first["applicability"] != "applicable" {
			t.Fatalf("requirement = %v", first)
		}
		if last, _ := rows[2].(map[string]interface{}); last["verdict"] != string(conformance.VerdictDeviation) || last["level"] != "SHOULD" {
			t.Fatalf("requirement = %v", rows[2])
		}
	})

	t.Run("one role", func(t *testing.T) {
		payload := toolPayload(t, newRequirementPlugin(t, true), "list_requirements",
			map[string]interface{}{"specification": "alpha", "role": " Server "})
		if got := ids(payload); !reflect.DeepEqual(got, []string{"AL-002", "AL-003"}) {
			t.Fatalf("requirements = %v", got)
		}
		if payload["role"] != "server" || payload["count"] != float64(2) {
			t.Fatalf("payload = %v", payload)
		}
	})

	t.Run("a build with no report shows no verdict", func(t *testing.T) {
		payload := toolPayload(t, newRequirementPlugin(t, false), "list_requirements", map[string]interface{}{"specification": "alpha"})
		if !strings.Contains(fmt.Sprint(payload["notice"]), "No verdict is shown") {
			t.Fatalf("notice = %v", payload["notice"])
		}
		if report, _ := payload["report"].(map[string]interface{}); report["valid"] != false || report["commit"] != nil {
			t.Fatalf("report = %v", payload["report"])
		}
		rows, _ := payload["requirements"].([]interface{})
		for _, entry := range rows {
			row, _ := entry.(map[string]interface{})
			if _, present := row["verdict"]; present {
				t.Fatalf("a verdict was shown that no report for this build gave: %v", row)
			}
		}
		if len(rows) != 3 {
			t.Fatalf("the checklist does not depend on a report: %v", rows)
		}
	})

	t.Run("a specification the registry does not hold", func(t *testing.T) {
		text := toolError(t, newRequirementPlugin(t, true), "list_requirements", map[string]interface{}{"specification": "rfc6749"})
		for _, fragment := range []string{`no requirements for specification "rfc6749"`, "which is not a statement that it requires nothing", "The registry covers alpha"} {
			if !strings.Contains(text, fragment) {
				t.Fatalf("the error does not say %q: %s", fragment, text)
			}
		}
	})

	t.Run("a role the registry has nothing for", func(t *testing.T) {
		text := toolError(t, newRequirementPlugin(t, true), "list_requirements",
			map[string]interface{}{"specification": "alpha", "role": "wallet"})
		for _, fragment := range []string{`no Alpha 1.0 requirement for role "wallet"`, "which is not a statement that it requires nothing", "are client, server"} {
			if !strings.Contains(text, fragment) {
				t.Fatalf("the error does not say %q: %s", fragment, text)
			}
		}
	})

	t.Run("a role without a specification", func(t *testing.T) {
		if text := toolError(t, newRequirementPlugin(t, true), "list_requirements", map[string]interface{}{"role": "server"}); !strings.Contains(text, `"role" needs a "specification"`) {
			t.Fatalf("error = %s", text)
		}
	})

	t.Run("a server with no catalogue", func(t *testing.T) {
		if text := toolError(t, newTestPlugin(t), "list_requirements", map[string]interface{}{}); !strings.Contains(text, "no conformance catalogue loaded") {
			t.Fatalf("error = %s", text)
		}
	})
}

// The registry holds what a message is and what each member means whether or
// not a capture exists. Without a published capture the tool returns that
// definition under a notice, and nothing that could be taken for a captured
// value.
func TestFetchArtefactReturnsTheDefinitionWhenThereIsNoCapture(t *testing.T) {
	definition := func(t *testing.T, set *conformance.ArtefactSet, status conformance.ArtefactStatus, want ...string) map[string]interface{} {
		t.Helper()
		result, text := callFetchArtefact(t, newArtefactPlugin(t, set), map[string]interface{}{"messageType": "sample-proof"})
		if isError, _ := result["isError"].(bool); isError {
			t.Fatalf("a defined example without a capture is not an error: %s", text)
		}
		if strings.Contains(text, artefactValue()) || strings.Contains(text, artefactJWKS) {
			t.Fatalf("a result without a published capture carried captured material: %s", text)
		}

		var payload map[string]interface{}
		if err := json.Unmarshal([]byte(text), &payload); err != nil {
			t.Fatalf("the tool did not return JSON: %v (%s)", err, text)
		}
		notice := fmt.Sprint(payload["notice"])
		for _, fragment := range append(want, "It carries no value, and none is substituted.") {
			if !strings.Contains(notice, fragment) {
				t.Fatalf("the notice does not say %q: %s", fragment, notice)
			}
		}
		if payload["permalink"] != testIssuer+"/example/sample-proof" ||
			payload["citation"] != "Alpha Section 5: A sample proof is a signed JWT." {
			t.Fatalf("the definition lost its permalink or citation: %v", payload)
		}
		if _, present := payload["key_material"]; present {
			t.Fatalf("there is no capture, so no key verified one: %v", payload["key_material"])
		}

		example, _ := payload["example"].(map[string]interface{})
		if example["status"] != string(status) || example["summary"] != "A sample proof is a JWT a client signs." {
			t.Fatalf("example = %v", example)
		}
		for _, member := range []string{"value", "issued_at", "parts", "source", "verification", "exchanges"} {
			if _, present := example[member]; present {
				t.Fatalf("a definition carried %q: %v", member, example[member])
			}
		}
		fields, _ := example["fields"].([]interface{})
		if len(fields) != 6 {
			t.Fatalf("expected 6 annotated fields, got %d", len(fields))
		}
		for _, entry := range fields {
			field, _ := entry.(map[string]interface{})
			if field["statement"] != "The member MUST be present." || !strings.HasPrefix(fmt.Sprint(field["reference"]), "Alpha Section 5.") {
				t.Fatalf("a field lost its specification text: %v", field)
			}
		}
		return example
	}

	t.Run("an example with no capture", func(t *testing.T) {
		definition(t, nil, conformance.ArtefactsNotCaptured,
			"No captured sample-proof is available: none has been captured from the build this server is running.")
	})

	t.Run("an example captured from another build", func(t *testing.T) {
		set := artefactSet(published())
		set.Commit = "another-build"
		example := definition(t, set, conformance.ArtefactsNotCaptured,
			"none has been captured from the build this server is running")
		if _, present := example["commit"]; present {
			t.Fatalf("another build's capture was attributed to this one: %v", example["commit"])
		}
	})

	t.Run("an example not yet published", func(t *testing.T) {
		publishAfter := pending()
		definition(t, artefactSet(publishAfter), conformance.ArtefactsPending,
			"No captured sample-proof is available yet",
			"one was captured at 2026-11-22T03:44:37Z",
			"withheld until "+publishAfter.UTC().Format(time.RFC3339))
	})

	t.Run("a value that outlives the rest of its capture", func(t *testing.T) {
		expires := pending()
		set := artefactSet(published())
		set.Examples[0].PublishAfter = expires
		definition(t, set, conformance.ArtefactsPending,
			"withheld until "+expires.UTC().Format(time.RFC3339))
	})
}

// A request the tool cannot answer truthfully is a tool error: an id the
// registry does not define, a missing argument, a server with no catalogue,
// or a capture that contradicts itself.
func TestFetchArtefactRefusesRatherThanSubstitutes(t *testing.T) {
	refused := func(t *testing.T, p *Plugin, arguments map[string]interface{}, want ...string) {
		t.Helper()
		result, text := callFetchArtefact(t, p, arguments)
		if isError, _ := result["isError"].(bool); !isError {
			t.Fatalf("expected a tool error, got %s", text)
		}
		for _, fragment := range want {
			if !strings.Contains(text, fragment) {
				t.Fatalf("the error does not say %q: %s", fragment, text)
			}
		}
		if strings.Contains(text, artefactValue()) || strings.Contains(text, artefactJWKS) {
			t.Fatalf("a refusal carried captured material: %s", text)
		}
	}
	sample := map[string]interface{}{"messageType": "sample-proof"}

	t.Run("an unknown message type", func(t *testing.T) {
		refused(t, newArtefactPlugin(t, artefactSet(published())),
			map[string]interface{}{"messageType": "mdoc-device-response"},
			`no example is defined for message type "mdoc-device-response"`, "the registry defines sample-proof")
	})

	t.Run("a server with no catalogue", func(t *testing.T) {
		refused(t, newTestPlugin(t), sample, "this server has no conformance catalogue loaded")
	})

	t.Run("no message type", func(t *testing.T) {
		refused(t, newArtefactPlugin(t, artefactSet(published())), map[string]interface{}{}, `"messageType" is required`)
		refused(t, newArtefactPlugin(t, artefactSet(published())), map[string]interface{}{"messageType": "  "}, `"messageType" is required`)
	})

	t.Run("a capture whose source exchange does not exist", func(t *testing.T) {
		set := artefactSet(published())
		set.Examples[0].Source.Exchange = 5
		refused(t, newArtefactPlugin(t, set), sample,
			"the captured sample-proof example could not be read", "source exchange 5 is not one of its 2 exchanges")
	})

	t.Run("a capture whose key exchange does not exist", func(t *testing.T) {
		missing := 7
		set := artefactSet(published())
		set.Examples[0].Verification.JWKSExchange = &missing
		refused(t, newArtefactPlugin(t, set), sample,
			"records that exchange 7 fetched its keys, which is not one of its 2 exchanges")
	})

	t.Run("a capture that names a key the value does not carry", func(t *testing.T) {
		set := artefactSet(published())
		set.Examples[0].Verification = conformance.ExampleVerification{Method: conformance.VerifiedByEmbeddedJWK, Algorithm: "ES256"}
		set.Examples[0].Value = base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"dpop+jwt","alg":"ES256"}`)) +
			artefactValue()[strings.Index(artefactValue(), "."):]
		result, text := callFetchArtefact(t, newArtefactPlugin(t, set), sample)
		if isError, _ := result["isError"].(bool); !isError ||
			!strings.Contains(text, "records that its own jwk header parameter verified it, but the value carries none") {
			t.Fatalf("expected a refusal, got %s", text)
		}
	})
}

// decodeToolPayload reads the JSON a tool returned as its text content.
func decodeToolPayload(t *testing.T, document map[string]interface{}) map[string]interface{} {
	t.Helper()

	result, ok := document["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected a result, got %v", document)
	}
	content, ok := result["content"].([]interface{})
	if !ok || len(content) == 0 {
		t.Fatalf("expected content, got %v", result)
	}
	block, ok := content[0].(map[string]interface{})
	if !ok || block["type"] != "text" {
		t.Fatalf("expected a text block, got %v", content[0])
	}

	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(fmt.Sprint(block["text"])), &payload); err != nil {
		t.Fatalf("the tool did not return JSON: %v (%v)", err, block["text"])
	}
	return payload
}

// While the running build's own capture is not published, the tool returns
// the last message an earlier build published, whole, and says under a notice
// which build it came from and where the running build's capture stands.
func TestFetchArtefactNamesTheBuildAnEarlierCaptureCameFrom(t *testing.T) {
	const earlierBuild = "fedcba9876543210fedcba9876543210fedcba98"
	earlier := func() *conformance.PublishedExampleSet {
		set := artefactSet(published())
		example := set.Examples[0]
		example.PublishAfter = set.PublishAfter
		return &conformance.PublishedExampleSet{
			SchemaVersion: conformance.ArtefactSchemaVersion,
			Source:        testIssuer,
			ReadAt:        time.Now().UTC(),
			Examples:      []conformance.PublishedExample{{Commit: earlierBuild, CapturedAt: set.CapturedAt, CapturedExample: example}},
		}
	}
	fetch := func(t *testing.T, own *conformance.ArtefactSet) (map[string]interface{}, string) {
		t.Helper()
		p := newTestPlugin(t)
		catalogue := conformance.NewCatalogue(artefactRegistry(), nil, artefactBuild, nil)
		if own != nil {
			catalogue.SetArtefacts(own)
		}
		if leftOut := catalogue.SetPublishedExamples(earlier()); len(leftOut) != 0 {
			t.Fatalf("left out: %v", leftOut)
		}
		p.SetCatalogue(catalogue)

		result, text := callFetchArtefact(t, p, map[string]interface{}{"messageType": "sample-proof"})
		if isError, _ := result["isError"].(bool); isError {
			t.Fatalf("expected the artefact, got the error %s", text)
		}
		var payload map[string]interface{}
		if err := json.Unmarshal([]byte(text), &payload); err != nil {
			t.Fatalf("the tool did not return JSON: %v (%s)", err, text)
		}
		example, _ := payload["example"].(map[string]interface{})
		if example["status"] != string(conformance.ArtefactsPublished) || example["commit"] != earlierBuild || example["value"] != artefactValue() {
			t.Fatalf("example = %v, want the earlier capture under its own commit", example)
		}
		if _, present := payload["key_material"]; !present {
			t.Fatal("the earlier capture lost the key material that verified it")
		}
		return example, fmt.Sprint(payload["notice"])
	}

	t.Run("while the running build's capture is withheld", func(t *testing.T) {
		publishAfter := pending()
		_, notice := fetch(t, artefactSet(publishAfter))
		for _, fragment := range []string{
			"This sample-proof was captured from commit " + earlierBuild + " at 2026-11-22T03:44:37Z.",
			"A newer capture, from commit " + artefactBuild + ", is withheld until " + publishAfter.UTC().Format(time.RFC3339),
			"Until then this is the last capture published.",
		} {
			if !strings.Contains(notice, fragment) {
				t.Fatalf("the notice does not say %q: %s", fragment, notice)
			}
		}
	})

	t.Run("while the running build has no capture", func(t *testing.T) {
		example, notice := fetch(t, nil)
		for _, fragment := range []string{
			"This sample-proof was captured from commit " + earlierBuild,
			"This server now runs commit " + artefactBuild + ", from which no sample-proof has been captured yet.",
		} {
			if !strings.Contains(notice, fragment) {
				t.Fatalf("the notice does not say %q: %s", fragment, notice)
			}
		}
		build, _ := example["running_build"].(map[string]interface{})
		if build["status"] != string(conformance.ArtefactsNotCaptured) || build["commit"] != artefactBuild {
			t.Fatalf("running_build = %v", build)
		}
	})
}

// A deployment that runs as split services puts a gateway in front of this
// one, and the registry here holds only this service's protocols. The catalog
// tools then answer with the gateway's list, which is what the origin serves
// at GET /api/protocols, and read another service's flows through the gateway.
func TestCatalogToolsReadTheGatewayOfASplitDeployment(t *testing.T) {
	type seen struct{ path, forwardedFor string }
	var requests []seen
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, seen{r.URL.Path, r.Header.Get("X-Forwarded-For")})
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/protocols":
			_, _ = w.Write([]byte(`{"protocols":[` +
				`{"id":"mcp","name":"Model Context Protocol","version":"1.0.0","description":"A remote MCP server","tags":["agents"],"rfcs":["JSON-RPC 2.0"]},` +
				`{"id":"scim","name":"SCIM 2.0","version":"1.0.0","description":"System for Cross-domain Identity Management","tags":["provisioning"],"rfcs":["RFC 7643","RFC 7644"]}]}`))
		case "/api/protocols/scim/flows":
			_, _ = w.Write([]byte(`{"flows":[{"id":"user-lifecycle","name":"User Lifecycle","description":"Create, read, update and delete a User","executable":true,` +
				`"steps":[{"order":1,"name":"Create User","description":"POST /Users","from":"Client","to":"Service Provider","type":"request","parameters":{"method":"POST"}}]}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(gateway.Close)

	p := newTestPlugin(t)
	if err := p.SetGateway(gateway.URL); err != nil {
		t.Fatal(err)
	}

	listed := toolPayload(t, p, "list_protocols", map[string]interface{}{})
	if listed["count"] != float64(2) {
		t.Fatalf("list_protocols = %v, want the two protocols the gateway lists", listed)
	}
	scim, _ := listed["protocols"].([]interface{})[1].(map[string]interface{})
	if scim["id"] != "scim" || !reflect.DeepEqual(scim["rfcs"], []interface{}{"RFC 7643", "RFC 7644"}) {
		t.Fatalf("the protocol of the other service is listed as %v", scim)
	}

	flows := toolPayload(t, p, "list_protocol_flows", map[string]interface{}{"protocolId": "scim"})
	if flows["protocolId"] != "scim" || flows["count"] != float64(1) {
		t.Fatalf("list_protocol_flows = %v", flows)
	}
	described := toolPayload(t, p, "describe_protocol_flow", map[string]interface{}{"protocolId": "scim", "flowId": "user-lifecycle"})
	flow, _ := described["flow"].(map[string]interface{})
	steps, _ := flow["steps"].([]interface{})
	if len(steps) != 1 || steps[0].(map[string]interface{})["name"] != "Create User" {
		t.Fatalf("describe_protocol_flow = %v", described)
	}

	// The services behind the gateway count requests per client, so each
	// request made for a tool call names the client that made the call.
	if len(requests) == 0 {
		t.Fatal("the gateway received no request")
	}
	for _, request := range requests {
		if request.forwardedFor != "192.0.2.1" {
			t.Errorf("GET %s has X-Forwarded-For %q, want the caller's address", request.path, request.forwardedFor)
		}
	}

	// A protocol this process runs is answered from its own registry.
	requests = nil
	if own := toolPayload(t, p, "list_protocol_flows", map[string]interface{}{"protocolId": "mcp"}); own["count"] != float64(1) {
		t.Fatalf("list_protocol_flows for this service's own protocol = %v", own)
	}
	if len(requests) != 0 {
		t.Fatalf("this service's own flows were read from the gateway: %v", requests)
	}

	// Only an id the gateway lists is asked for. What a caller typed is never
	// placed in a request path.
	requests = nil
	if said := toolError(t, p, "list_protocol_flows", map[string]interface{}{"protocolId": "../../health"}); !strings.Contains(said, `unknown protocol "../../health"`) {
		t.Fatalf("an id the gateway does not list was answered with %q", said)
	}
	for _, request := range requests {
		if request.path != "/api/protocols" {
			t.Fatalf("an unlisted id reached the gateway as GET %s", request.path)
		}
	}

	// A gateway that does not answer is a tool failure the model can read,
	// and never a list that silently leaves the other services out.
	gateway.Close()
	if said := toolError(t, p, "list_protocols", map[string]interface{}{}); !strings.Contains(said, "the protocol catalog is not available") {
		t.Fatalf("with no gateway, list_protocols said %q", said)
	}
}

func TestGatewayMustBeAnHTTPURL(t *testing.T) {
	for _, value := range []string{"gateway:8080", "ftp://gateway", "/relative", "http://"} {
		if err := newTestPlugin(t).SetGateway(value); err == nil {
			t.Errorf("SetGateway(%q) was accepted", value)
		}
	}
}
