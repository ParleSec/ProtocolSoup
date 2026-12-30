package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"

	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
)

// responseEndpointStub stands in for a Verifier's Response Endpoint. It keeps
// every request it receives and answers each with the body it was given.
type responseEndpointStub struct {
	server *httptest.Server
	answer string

	mu       sync.Mutex
	received []receivedResponse
}

type receivedResponse struct {
	contentType string
	session     string
	form        url.Values
}

func newResponseEndpointStub(t *testing.T, answer string) *responseEndpointStub {
	t.Helper()
	stub := &responseEndpointStub{answer: answer}
	stub.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		stub.mu.Lock()
		stub.received = append(stub.received, receivedResponse{
			contentType: r.Header.Get("Content-Type"),
			session:     r.Header.Get("X-Looking-Glass-Session"),
			form:        form,
		})
		stub.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, stub.answer)
	}))
	t.Cleanup(stub.server.Close)
	return stub
}

func (stub *responseEndpointStub) responseURI() string {
	return stub.server.URL + "/oid4vp/response"
}

func (stub *responseEndpointStub) requests() []receivedResponse {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	return append([]receivedResponse(nil), stub.received...)
}

// only returns the one request the stub received.
func (stub *responseEndpointStub) only(t *testing.T) receivedResponse {
	t.Helper()
	received := stub.requests()
	if len(received) != 1 {
		t.Fatalf("Response Endpoint received %d requests, want 1: %+v", len(received), received)
	}
	return received[0]
}

// walletFor returns a wallet whose own verifier is the stub, behind the
// routes a decline uses.
func (stub *responseEndpointStub) walletFor(t *testing.T) *httptest.Server {
	t.Helper()
	target, err := url.Parse(stub.server.URL)
	if err != nil {
		t.Fatalf("parse stub URL: %v", err)
	}
	server := &walletHarnessServer{
		httpClient:        stub.server.Client(),
		targetHost:        target.Host,
		targetResponseURI: stub.responseURI(),
		walletSessionTTL:  10 * time.Minute,
		wallets:           make(map[string]*walletMaterial),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/resolve", server.handleAPIResolve)
	mux.HandleFunc("/api/present", server.handleAPIPresent)
	mux.HandleFunc("/api/decline", server.handleAPIDecline)
	mux.HandleFunc(verifierRedirectPath+"{handle}", server.handleVerifierRedirect)
	walletServer := httptest.NewServer(mux)
	t.Cleanup(walletServer.Close)
	return walletServer
}

// parameters returns an unsigned request that names the stub as its Response
// URI (OID4VP 1.0 Section 5.9.3, redirect_uri Client Identifier Prefix).
func (stub *responseEndpointStub) parameters() map[string]string {
	parameters := redirectURIRequestParameters()
	parameters["client_id"] = "redirect_uri:" + stub.responseURI()
	parameters["response_uri"] = stub.responseURI()
	return parameters
}

// callWalletAPI posts body to a wallet route with one wallet session and
// returns the status and the decoded answer.
func callWalletAPI(t *testing.T, wallet *httptest.Server, path string, body map[string]interface{}) (int, map[string]interface{}) {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	request, err := http.NewRequest(http.MethodPost, wallet.URL+path, strings.NewReader(string(encoded)))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Wallet-Session", "authorization-error-test")
	response, err := wallet.Client().Do(request)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer response.Body.Close()
	decoded := map[string]interface{}{}
	if err := json.NewDecoder(response.Body).Decode(&decoded); err != nil {
		t.Fatalf("decode %s answer: %v", path, err)
	}
	return response.StatusCode, decoded
}

// walletEvent returns the Looking Glass event with title in a wallet answer.
func walletEvent(t *testing.T, answer map[string]interface{}, title string) map[string]interface{} {
	t.Helper()
	events, _ := answer["_looking_glass_events"].([]interface{})
	for _, raw := range events {
		event, _ := raw.(map[string]interface{})
		if event["title"] == title {
			data, _ := event["data"].(map[string]interface{})
			return data
		}
	}
	t.Fatalf("wallet answer has no %q event: %v", title, events)
	return nil
}

// errorResponseHop returns the recorded Authorization Error Response hop.
func errorResponseHop(t *testing.T, answer map[string]interface{}) map[string]interface{} {
	t.Helper()
	hops, _ := answer["_protocol_exchanges"].([]interface{})
	for _, raw := range hops {
		hop, _ := raw.(map[string]interface{})
		if hop["step"] == "Authorization Error Response" {
			return hop
		}
	}
	t.Fatalf("wallet answer has no Authorization Error Response hop: %v", hops)
	return nil
}

// inErrorDescriptionCharacters reports whether value holds only the
// characters RFC 6749 Section 4.1.2.1 allows in error_description:
// %x20-21 / %x23-5B / %x5D-7E.
func inErrorDescriptionCharacters(value string) bool {
	for i := 0; i < len(value); i++ {
		if b := value[i]; b < 0x20 || b > 0x7e || b == 0x22 || b == 0x5c {
			return false
		}
	}
	return true
}

// TestDeclineSendsAnAuthorizationErrorResponse covers the End-User who
// declines a request. OID4VP 1.0 Section 8.5 gives access_denied to "The
// End-User did not give consent to share the requested Credentials with the
// Verifier." Section 5.6: "Both successful and error responses SHOULD be
// returned using the supplied Response Mode", so the wallet posts the error
// to the Response URI. Section 8.2: "When this parameter is present the
// Wallet MUST redirect the user agent to this URI", which holds for the
// answer to an error as for the answer to a presentation.
func TestDeclineSendsAnAuthorizationErrorResponse(t *testing.T) {
	const redirectURI = "https://verifier.example/callback#response_code=091535f699ea575c7937fa5f0f454aee"
	stub := newResponseEndpointStub(t, `{"redirect_uri":"`+redirectURI+`"}`)
	wallet := stub.walletFor(t)

	status, declined := callWalletAPI(t, wallet, "/api/decline", map[string]interface{}{
		"openid4vp_uri":            unsignedAuthorizationRequestURI(stub.parameters()),
		"looking_glass_session_id": "lg-decline",
	})
	if status != http.StatusOK || declined["mode"] != "decline" {
		t.Fatalf("decline answered %d %v", status, declined)
	}

	sent := stub.only(t)
	if !strings.HasPrefix(sent.contentType, "application/x-www-form-urlencoded") {
		t.Fatalf("Content-Type = %q, want application/x-www-form-urlencoded", sent.contentType)
	}
	if sent.form.Get("error") != "access_denied" || sent.form.Get("state") != "state-123" || len(sent.form) != 2 {
		t.Fatalf("Authorization Error Response = %v, want only error=access_denied and the request's state", sent.form)
	}
	if sent.session != "lg-decline" {
		t.Fatalf("X-Looking-Glass-Session = %q", sent.session)
	}

	report, _ := declined["authorization_error_response"].(map[string]interface{})
	if report["sent"] != true || report["error"] != "access_denied" || report["state"] != "state-123" ||
		report["response_uri"] != stub.responseURI() || report["response_mode"] != "direct_post" || report["upstream_status"] != float64(http.StatusOK) {
		t.Fatalf("authorization_error_response = %v", report)
	}
	if _, described := report["error_description"]; described {
		t.Fatalf("access_denied must carry no error_description: %v", report)
	}
	event := walletEvent(t, declined, "Authorization Error Response Sent")
	if event["error"] != "access_denied" || event["rfc_reference"] != "OpenID4VP 1.0 Section 8.5" || event["wallet_reason"] != "the End-User declined the request" {
		t.Fatalf("event = %v", event)
	}
	hop := errorResponseHop(t, declined)
	if hop["actor"] != "wallet→verifier" || hop["method"] != http.MethodPost || hop["rfc_reference"] != "OpenID4VP 1.0 Section 8.5" || hop["response_status"] != float64(http.StatusOK) {
		t.Fatalf("hop = %v", hop)
	}

	// The redirect_uri the Response Endpoint returned is followed as after a
	// presentation: held in the session and answered once with 303.
	redirectPath, _ := declined["wallet_redirect_path"].(string)
	if declined["redirect_uri"] != redirectURI || !strings.HasPrefix(redirectPath, verifierRedirectPath) {
		t.Fatalf("redirect_uri = %v, wallet_redirect_path = %q", declined["redirect_uri"], redirectPath)
	}
	walletEvent(t, declined, "Verifier Redirect")
	userAgent := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	redirected, err := userAgent.Get(wallet.URL + redirectPath)
	if err != nil {
		t.Fatalf("request wallet redirect route: %v", err)
	}
	defer redirected.Body.Close()
	if redirected.StatusCode != http.StatusSeeOther || redirected.Header.Get("Location") != redirectURI {
		t.Fatalf("wallet redirect route answered %d Location %q", redirected.StatusCode, redirected.Header.Get("Location"))
	}
}

// TestRequestErrorsAreAnsweredWithAnAuthorizationErrorResponse covers the
// request the wallet refuses after it knows where the request is answered.
// OID4VP 1.0 Section 8.2: "If the redirect_uri Authorization Request
// parameter is present when the Response Mode is direct_post, the Wallet MUST
// return an invalid_request Authorization Response error." Section 8.4: "If
// the Wallet does not support transaction_data parameter, it MUST return an
// error upon receiving a request that includes it." Section 8.5 names the
// codes; Section 15.9: "Error responses SHOULD avoid including sensitive or
// detailed contextual information that could be used to infer the End-User's
// data."
func TestRequestErrorsAreAnsweredWithAnAuthorizationErrorResponse(t *testing.T) {
	transactionData := `["` + base64.RawURLEncoding.EncodeToString([]byte(`{"type":"https://example.com/transaction","credential_ids":["degree"]}`)) + `"]`
	testCases := []struct {
		name        string
		change      func(parameters map[string]string)
		code        string
		description string
	}{
		{
			name:        "redirect_uri beside response_uri",
			change:      func(parameters map[string]string) { parameters["redirect_uri"] = "https://verifier.example/callback" },
			code:        "invalid_request",
			description: "redirect_uri is present and the Response Mode is direct_post",
		},
		{
			name:        "transaction_data",
			change:      func(parameters map[string]string) { parameters["transaction_data"] = transactionData },
			code:        "invalid_transaction_data",
			description: "transaction_data is not supported",
		},
		{
			name: "unknown scope",
			change: func(parameters map[string]string) {
				delete(parameters, "dcql_query")
				parameters["scope"] = "com.example.unknown_presentation"
			},
			code:        "invalid_scope",
			description: "the requested scope value is not known",
		},
		{
			name: "dcql_query and scope",
			change: func(parameters map[string]string) {
				parameters["scope"] = "com.protocolsoup.university_degree_sd_jwt_presentation"
			},
			code:        "invalid_request",
			description: "exactly one of dcql_query and scope must be present",
		},
		{
			name:        "neither dcql_query nor scope",
			change:      func(parameters map[string]string) { delete(parameters, "dcql_query") },
			code:        "invalid_request",
			description: "exactly one of dcql_query and scope must be present",
		},
		{
			name:        "response type other than vp_token",
			change:      func(parameters map[string]string) { parameters["response_type"] = "code" },
			code:        "unsupported_response_type",
			description: "response_type is not vp_token",
		},
		{
			name:        "nonce missing",
			change:      func(parameters map[string]string) { delete(parameters, "nonce") },
			code:        "invalid_request",
			description: "nonce is missing",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			stub := newResponseEndpointStub(t, `{}`)
			wallet := stub.walletFor(t)
			parameters := stub.parameters()
			testCase.change(parameters)

			request := map[string]interface{}{"openid4vp_uri": unsignedAuthorizationRequestURI(parameters)}

			// The wallet refuses the request and holds the error.
			status, refused := callWalletAPI(t, wallet, "/api/resolve", request)
			if status != http.StatusBadRequest || refused["error"] != testCase.code {
				t.Fatalf("resolve answered %d %v, want 400 %s", status, refused, testCase.code)
			}
			if received := stub.requests(); len(received) != 0 {
				t.Fatalf("the Response Endpoint received %v before the End-User declined", received)
			}
			held, _ := refused["authorization_error_response"].(map[string]interface{})
			if held["sent"] != false || held["awaiting_end_user"] != true || held["error"] != testCase.code ||
				held["error_description"] != testCase.description || held["response_uri"] != stub.responseURI() {
				t.Fatalf("authorization_error_response = %v", held)
			}
			if event := walletEvent(t, refused, "Authorization Error Response Held"); event["rfc_reference"] != "OpenID4VP 1.0 Section 15.1" {
				t.Fatalf("event = %v", event)
			}

			// The End-User declines: the wallet returns the error.
			status, declined := callWalletAPI(t, wallet, "/api/decline", request)
			if status != http.StatusOK || declined["mode"] != "decline" {
				t.Fatalf("decline answered %d %v", status, declined)
			}
			sent := stub.only(t)
			if sent.form.Get("error") != testCase.code || sent.form.Get("error_description") != testCase.description ||
				sent.form.Get("state") != "state-123" || len(sent.form) != 3 {
				t.Fatalf("Authorization Error Response = %v, want error=%s, error_description=%q and the request's state", sent.form, testCase.code, testCase.description)
			}
			if !inErrorDescriptionCharacters(sent.form.Get("error_description")) {
				t.Fatalf("error_description %q holds a character RFC 6749 Section 4.1.2.1 does not allow", sent.form.Get("error_description"))
			}
			report, _ := declined["authorization_error_response"].(map[string]interface{})
			if report["sent"] != true || report["error"] != testCase.code || report["error_description"] != testCase.description || asString(report["wallet_reason"]) == "" {
				t.Fatalf("authorization_error_response = %v", report)
			}
			if _, awaiting := report["awaiting_end_user"]; awaiting {
				t.Fatalf("a sent error still awaits the End-User: %v", report)
			}
			walletEvent(t, declined, "Authorization Error Response Sent")
			errorResponseHop(t, declined)
		})
	}
}

// TestErrorIsReturnedOnlyWhenTheEndUserDeclines covers the routes that read
// a request without the End-User deciding anything. OID4VP 1.0 Section 15.1:
// "Wallets SHOULD obtain explicit, informed consent from the End-User before
// releasing any Verifiable Credential or Presentation to a Verifier, or
// returning an error." Resolving a request, and asking to present one the
// wallet refuses, tell the caller which error the wallet holds and send the
// Verifier nothing; the decline sends it.
func TestErrorIsReturnedOnlyWhenTheEndUserDeclines(t *testing.T) {
	stub := newResponseEndpointStub(t, `{}`)
	wallet := stub.walletFor(t)
	parameters := stub.parameters()
	parameters["redirect_uri"] = "https://verifier.example/callback"
	request := map[string]interface{}{"openid4vp_uri": unsignedAuthorizationRequestURI(parameters)}

	for _, route := range []string{"/api/resolve", "/api/present"} {
		status, refused := callWalletAPI(t, wallet, route, request)
		if status != http.StatusBadRequest || refused["error"] != "invalid_request" {
			t.Fatalf("%s answered %d %v, want 400 invalid_request", route, status, refused)
		}
		held, _ := refused["authorization_error_response"].(map[string]interface{})
		if held["sent"] != false || held["awaiting_end_user"] != true || held["not_sent"] != "the End-User has not declined the request" {
			t.Fatalf("%s authorization_error_response = %v", route, held)
		}
		if _, redirected := refused["wallet_redirect_path"]; redirected {
			t.Fatalf("%s offers a redirect for a response that was not sent: %v", route, refused)
		}
	}
	if received := stub.requests(); len(received) != 0 {
		t.Fatalf("the Response Endpoint received %v before the End-User declined", received)
	}

	if status, declined := callWalletAPI(t, wallet, "/api/decline", request); status != http.StatusOK {
		t.Fatalf("decline answered %d %v", status, declined)
	}
	if sent := stub.only(t); sent.form.Get("error") != "invalid_request" {
		t.Fatalf("Authorization Error Response = %v", sent.form)
	}
}

// TestAuthorizationErrorResponseUnderDirectPostJWT covers the encrypted
// Response Mode. OID4VP 1.0 Section 8.3.1 has the response parameter carry
// the JWT, and: "If a Wallet is unable to generate an encrypted response, it
// MAY send an error response without encryption as per Section 8.2."
func TestAuthorizationErrorResponseUnderDirectPostJWT(t *testing.T) {
	encryptionKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate response encryption key: %v", err)
	}
	publicJWK := intcrypto.JWKFromECPublicKey(&encryptionKey.PublicKey, "response-encryption")
	publicJWK.Use = "enc"
	publicJWK.Alg = "ECDH-ES"
	encodedJWK, err := json.Marshal(publicJWK)
	if err != nil {
		t.Fatalf("marshal response encryption key: %v", err)
	}

	t.Run("encrypted to the key in client_metadata", func(t *testing.T) {
		stub := newResponseEndpointStub(t, `{}`)
		wallet := stub.walletFor(t)
		parameters := stub.parameters()
		parameters["response_mode"] = "direct_post.jwt"
		parameters["client_metadata"] = `{"jwks":{"keys":[` + string(encodedJWK) + `]},"encrypted_response_enc_values_supported":["A256GCM"]}`

		status, declined := callWalletAPI(t, wallet, "/api/decline", map[string]interface{}{
			"openid4vp_uri": unsignedAuthorizationRequestURI(parameters),
		})
		if status != http.StatusOK {
			t.Fatalf("decline answered %d %v", status, declined)
		}
		sent := stub.only(t)
		if len(sent.form) != 1 || sent.form.Get("response") == "" {
			t.Fatalf("form = %v, want only the response parameter", sent.form)
		}
		object, err := jose.ParseEncrypted(sent.form.Get("response"), []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A256GCM})
		if err != nil {
			t.Fatalf("parse response JWE: %v", err)
		}
		plaintext, err := object.Decrypt(encryptionKey)
		if err != nil {
			t.Fatalf("decrypt response JWE: %v", err)
		}
		var payload map[string]interface{}
		if err := json.Unmarshal(plaintext, &payload); err != nil {
			t.Fatalf("decode response payload: %v", err)
		}
		if payload["error"] != "access_denied" || payload["state"] != "state-123" || len(payload) != 2 {
			t.Fatalf("response payload = %v, want only error=access_denied and the request's state", payload)
		}
		report, _ := declined["authorization_error_response"].(map[string]interface{})
		if report["sent"] != true || report["encrypted"] != true || report["response_mode"] != "direct_post.jwt" {
			t.Fatalf("authorization_error_response = %v", report)
		}
		// The hop shows the JWE as sent and, beside it, what was encrypted.
		if plaintext, _ := errorResponseHop(t, declined)["request_plaintext"].(string); !strings.Contains(plaintext, `"error":"access_denied"`) {
			t.Fatalf("hop request_plaintext = %q", plaintext)
		}
	})

	// A direct_post.jwt request with no key in client_metadata cannot be
	// answered with a presentation. The wallet refuses it when it resolves
	// it, and tells the Verifier without encryption when the End-User
	// declines it.
	t.Run("not encrypted when the request carries no key", func(t *testing.T) {
		stub := newResponseEndpointStub(t, `{}`)
		wallet := stub.walletFor(t)
		parameters := stub.parameters()
		parameters["response_mode"] = "direct_post.jwt"

		request := map[string]interface{}{"openid4vp_uri": unsignedAuthorizationRequestURI(parameters)}
		status, refused := callWalletAPI(t, wallet, "/api/resolve", request)
		if status != http.StatusBadRequest || refused["error"] != "invalid_request" || len(stub.requests()) != 0 {
			t.Fatalf("resolve answered %d %v and sent %v, want 400 invalid_request and nothing sent", status, refused, stub.requests())
		}
		status, declined := callWalletAPI(t, wallet, "/api/decline", request)
		if status != http.StatusOK {
			t.Fatalf("decline answered %d %v", status, declined)
		}
		sent := stub.only(t)
		if sent.contentType != "application/x-www-form-urlencoded" {
			t.Fatalf("Content-Type = %q", sent.contentType)
		}
		if sent.form.Get("error") != "invalid_request" || sent.form.Get("state") != "state-123" || sent.form.Get("response") != "" {
			t.Fatalf("form = %v, want the error parameters without encryption", sent.form)
		}
		if description := sent.form.Get("error_description"); description == "" || !inErrorDescriptionCharacters(description) {
			t.Fatalf("error_description = %q", description)
		}
		report, _ := declined["authorization_error_response"].(map[string]interface{})
		if report["sent"] != true || report["encrypted"] != false || !strings.Contains(asString(report["not_encrypted"]), "no response encryption key") {
			t.Fatalf("authorization_error_response = %v", report)
		}
	})
}

// TestAuthorizationErrorResponseIsNotSentToAnUnverifiedVerifier covers the
// requests the wallet answers no Verifier for. RFC 6749 Section 4.1.2.1: "If
// the request fails due to a missing, invalid, or mismatching redirection
// URI, or if the client identifier is missing or invalid, the authorization
// server SHOULD inform the resource owner of the error and MUST NOT
// automatically redirect the user-agent to the invalid redirection URI." The
// Response URI of a Request Object the wallet could not validate is not known
// to be the Verifier's, so nothing is posted to it.
func TestAuthorizationErrorResponseIsNotSentToAnUnverifiedVerifier(t *testing.T) {
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate request signing key: %v", err)
	}
	// A Request Object under the redirect_uri prefix: nothing gives the
	// wallet a key to validate it with (OID4VP 1.0 Section 5.9.3).
	requestObject := func(stub *responseEndpointStub, extra jwt.MapClaims) string {
		claims := jwt.MapClaims{
			"jti":           "req-123",
			"state":         "state-123",
			"nonce":         "nonce-123",
			"client_id":     "redirect_uri:" + stub.responseURI(),
			"response_type": "vp_token",
			"response_mode": "direct_post",
			"response_uri":  stub.responseURI(),
			"dcql_query": map[string]interface{}{
				"credentials": []interface{}{map[string]interface{}{"id": "credential-query"}},
			},
		}
		for name, value := range extra {
			claims[name] = value
		}
		return signECDSAJWT(t, signingKey, claims, map[string]interface{}{"typ": "oauth-authz-req+jwt"})
	}

	t.Run("decline of a request object that is not validated", func(t *testing.T) {
		stub := newResponseEndpointStub(t, `{}`)
		wallet := stub.walletFor(t)
		status, declined := callWalletAPI(t, wallet, "/api/decline", map[string]interface{}{"request": requestObject(stub, nil)})
		if status != http.StatusOK {
			t.Fatalf("decline answered %d %v", status, declined)
		}
		if received := stub.requests(); len(received) != 0 {
			t.Fatalf("the Response URI of an unvalidated request object received %v", received)
		}
		report, _ := declined["authorization_error_response"].(map[string]interface{})
		if report["sent"] != false || !strings.Contains(asString(report["not_sent"]), "request object verification failed") {
			t.Fatalf("authorization_error_response = %v", report)
		}
		event := walletEvent(t, declined, "Authorization Error Response Not Sent")
		if event["rfc_reference"] != "RFC 6749 Section 4.1.2.1" || event["error"] != "access_denied" {
			t.Fatalf("event = %v", event)
		}
	})

	t.Run("request error in a request object that is not validated", func(t *testing.T) {
		stub := newResponseEndpointStub(t, `{}`)
		wallet := stub.walletFor(t)
		request := map[string]interface{}{
			"request": requestObject(stub, jwt.MapClaims{"redirect_uri": "https://verifier.example/callback"}),
		}
		status, refused := callWalletAPI(t, wallet, "/api/resolve", request)
		if status != http.StatusBadRequest || refused["error"] != "invalid_request" {
			t.Fatalf("resolve answered %d %v, want 400 invalid_request", status, refused)
		}
		report, _ := refused["authorization_error_response"].(map[string]interface{})
		if _, awaiting := report["awaiting_end_user"]; report["sent"] != false || awaiting {
			t.Fatalf("authorization_error_response = %v", report)
		}
		walletEvent(t, refused, "Authorization Error Response Not Sent")

		status, declined := callWalletAPI(t, wallet, "/api/decline", request)
		if status != http.StatusOK {
			t.Fatalf("decline answered %d %v", status, declined)
		}
		if received := stub.requests(); len(received) != 0 {
			t.Fatalf("the Response URI of an unvalidated request object received %v", received)
		}
		report, _ = declined["authorization_error_response"].(map[string]interface{})
		if report["sent"] != false || report["error"] != "invalid_request" {
			t.Fatalf("authorization_error_response = %v", report)
		}
		walletEvent(t, declined, "Authorization Error Response Not Sent")
	})

	t.Run("response_uri that the Client Identifier does not name", func(t *testing.T) {
		stub := newResponseEndpointStub(t, `{}`)
		wallet := stub.walletFor(t)
		parameters := stub.parameters()
		parameters["client_id"] = "redirect_uri:https://other.example/oid4vp/response"
		parameters["redirect_uri"] = "https://verifier.example/callback"
		status, refused := callWalletAPI(t, wallet, "/api/resolve", map[string]interface{}{
			"openid4vp_uri": unsignedAuthorizationRequestURI(parameters),
		})
		if status != http.StatusBadRequest || refused["error"] != "invalid_request" {
			t.Fatalf("resolve answered %d %v, want 400 invalid_request", status, refused)
		}
		if received := stub.requests(); len(received) != 0 {
			t.Fatalf("a Response URI the Client Identifier does not name received %v", received)
		}
		report, _ := refused["authorization_error_response"].(map[string]interface{})
		if report["sent"] != false || !strings.Contains(asString(report["not_sent"]), "did not name a Response URI") {
			t.Fatalf("authorization_error_response = %v", report)
		}
	})
}
