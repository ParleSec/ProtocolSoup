package oid4vp

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pscrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	jose "github.com/go-jose/go-jose/v4"
)

// Authorization Error Responses at the Response Endpoint (OID4VP 1.0 Sections
// 8.2, 8.3.1 and 8.5; HAIP 1.0 Section 5.1).

// postWalletForm posts form-encoded parameters to the Response Endpoint, as a
// Wallet does (OID4VP 1.0 Section 8.2).
func postWalletForm(t *testing.T, serverURL string, form url.Values, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, serverURL+"/oid4vp/response", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post to the Response Endpoint: %v", err)
	}
	return resp
}

// processedAnswer checks the answer OID4VP 1.0 Section 8.2 requires for a
// processed response, "an HTTP status code of 200 with Content-Type of
// application/json and a JSON object in the response body", and returns the
// object.
func processedAnswer(t *testing.T, resp *http.Response) map[string]interface{} {
	t.Helper()
	assertVPStatus(t, resp, http.StatusOK)
	if contentType := resp.Header.Get("Content-Type"); contentType != "application/json" {
		t.Fatalf("Response Endpoint Content-Type = %q, want application/json", contentType)
	}
	answer := decodeVPJSONMap(t, resp)
	if answer == nil {
		t.Fatal("the Response Endpoint answered with JSON that is not an object")
	}
	return answer
}

// releasedError checks that a result answer releases the Authorization Error
// Response the Wallet sent, parameter for parameter, and no result.
func releasedError(t *testing.T, status int, body map[string]interface{}, sent url.Values) {
	t.Helper()
	if status != http.StatusOK || body["status"] != "authorization_error" {
		t.Fatalf("result answer: %d %v, want 200 authorization_error", status, body)
	}
	if _, released := body["result"]; released {
		t.Fatalf("an Authorization Error Response was released with a verification result: %v", body)
	}
	released, ok := body["authorization_error"].(map[string]interface{})
	if !ok {
		t.Fatalf("result answer carries no authorization_error object: %v", body)
	}
	for _, name := range []string{"error", "error_description", "error_uri"} {
		// An optional parameter the Wallet left out is left out here too.
		if got, _ := released[name].(string); got != sent.Get(name) {
			t.Fatalf("released %s = %q, want %q as the Wallet sent it", name, got, sent.Get(name))
		}
	}
}

// TestResponseEndpointProcessesAnAuthorizationErrorResponse covers OID4VP 1.0
// Section 8.2: "If the Response URI has successfully processed the
// Authorization Response or Authorization Error Response, it MUST respond
// with an HTTP status code of 200 with Content-Type of application/json and a
// JSON object in the response body."
func TestResponseEndpointProcessesAnAuthorizationErrorResponse(t *testing.T) {
	wallet := newHAIPWallet(t)
	engine := lookingglass.NewEngine()
	defer engine.Stop()
	wallet.verifier.lookingGlass = engine
	lookingGlassSession, _, err := engine.CreateSession("oid4vp", "oid4vp-direct-post-jwt")
	if err != nil {
		t.Fatalf("create Looking Glass session: %v", err)
	}
	captured := map[string]string{"X-Looking-Glass-Session": lookingGlassSession.ID}

	created := wallet.createRequest(t, false, captured)
	transactionID := asVPString(created["transaction_id"])
	// OID4VP 1.0 Section 8.3.1: "If a Wallet is unable to generate an
	// encrypted response, it MAY send an error response without encryption as
	// per Section 8.2." The request asks for direct_post.jwt.
	sent := url.Values{
		"error":             {"access_denied"},
		"error_description": {"The End-User did not give consent to share the requested Credentials with the Verifier."},
		"error_uri":         {"https://wallet.example/errors#access_denied"},
		"state":             {asVPString(created["state"])},
	}

	answer := processedAnswer(t, postWalletForm(t, wallet.serverURL, sent, captured))
	if len(answer) != 0 {
		t.Fatalf("a request outside the HAIP profile was answered with %v, want an empty JSON object", answer)
	}

	status, body := resultStatus(t, wallet.serverURL, map[string]interface{}{"transaction_id": transactionID}, captured)
	releasedError(t, status, body, sent)

	// The request is concluded: it takes no second response.
	again := postWalletForm(t, wallet.serverURL, sent, captured)
	assertVPStatus(t, again, http.StatusBadRequest)
	if refused := decodeVPJSONMap(t, again); refused["error"] != "invalid_request" {
		t.Fatalf("a second response to a concluded request was answered %v, want invalid_request", refused)
	}

	recorded, _ := engine.GetSession(lookingGlassSession.ID)
	references := map[string][]string{
		"OID4VP Authorization Error Response Received": {"OpenID4VP 1.0 Section 8.2", "OpenID4VP 1.0 Section 8.5"},
		"OID4VP Authorization Error Response Released": {"OpenID4VP 1.0 Section 14.3.3", "OpenID4VP 1.0 Section 8.2"},
	}
	for title, wanted := range references {
		var event *lookingglass.Event
		for index := range recorded.Events {
			if recorded.Events[index].Title == title {
				event = &recorded.Events[index]
			}
		}
		if event == nil {
			t.Fatalf("no %q event among %d events", title, len(recorded.Events))
		}
		for _, reference := range wanted {
			referenced := false
			for _, annotation := range event.Annotations {
				if annotation.Reference == reference {
					referenced = true
				}
			}
			if !referenced {
				t.Fatalf("%q event carries no %s annotation: %+v", title, reference, event.Annotations)
			}
		}
		// The event shows the error as the Wallet sent it, in full, and does
		// not show the transaction_id.
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatalf("encode event: %v", err)
		}
		for _, name := range []string{"error", "error_description", "error_uri"} {
			quoted, err := json.Marshal(sent.Get(name))
			if err != nil {
				t.Fatalf("encode %s: %v", name, err)
			}
			if !strings.Contains(string(encoded), string(quoted)) {
				t.Fatalf("%q event does not carry %s in full: %s", title, name, encoded)
			}
		}
		if strings.Contains(string(encoded), transactionID) {
			t.Fatalf("%q event carries the transaction_id", title)
		}
	}
}

// TestAuthorizationErrorResponseUnderHAIPIsAnsweredWithRedirectURI covers
// HAIP 1.0 Section 5.1: "Verifiers MUST include redirect_uri in the HTTP
// response to the Wallet's HTTP POST to the response_uri, as defined in
// Section 8.2 of [OIDF.OID4VP]." and OID4VP 1.0 Section 8.2: "The Response
// URI MAY return the redirect_uri parameter in response to successful
// Authorization Responses or for Error Responses." The error is released as
// a result is, only with the Response Code of that redirect_uri.
func TestAuthorizationErrorResponseUnderHAIPIsAnsweredWithRedirectURI(t *testing.T) {
	wallet := newHAIPWallet(t)

	for name, encrypted := range map[string]bool{
		"sent without encryption":            false,
		"sent inside the encrypted response": true,
	} {
		t.Run(name, func(t *testing.T) {
			created := wallet.createRequest(t, true, nil)
			transactionID := asVPString(created["transaction_id"])
			sent := url.Values{
				"error":             {"access_denied"},
				"error_description": {"The Wallet did not have the requested Credentials to satisfy the Authorization Request."},
				"state":             {asVPString(created["state"])},
			}
			form := sent
			if encrypted {
				form = url.Values{"response": {wallet.encryptResponsePayload(t, created, map[string]interface{}{
					"error":             sent.Get("error"),
					"error_description": sent.Get("error_description"),
					"state":             sent.Get("state"),
				})}}
			}

			redirectURI, code := responseCodeOf(t, processedAnswer(t, postWalletForm(t, wallet.serverURL, form, nil)))
			if code == "" {
				t.Fatalf("redirect_uri %q carries no response_code", redirectURI)
			}

			status, body := resultStatus(t, wallet.serverURL, map[string]interface{}{"transaction_id": transactionID}, nil)
			if status != http.StatusOK || body["status"] != "awaiting_redirect" {
				t.Fatalf("without a Response Code: %d %v, want 200 awaiting_redirect", status, body)
			}
			if _, released := body["authorization_error"]; released {
				t.Fatal("the Authorization Error Response was released without the Response Code")
			}

			status, body = resultStatus(t, wallet.serverURL, map[string]interface{}{"transaction_id": transactionID, "response_code": code[:len(code)-1]}, nil)
			if status != http.StatusForbidden || body["error"] != "access_denied" {
				t.Fatalf("with a truncated Response Code: %d %v, want 403 access_denied", status, body)
			}

			status, body = resultStatus(t, wallet.serverURL, map[string]interface{}{"transaction_id": transactionID, "response_code": code}, nil)
			releasedError(t, status, body, sent)
		})
	}
}

// encryptResponsePayload encrypts payload to the response encryption key of
// created, as a Wallet does under direct_post.jwt (OID4VP 1.0 Section 8.3).
func (w *haipWallet) encryptResponsePayload(t *testing.T, created map[string]interface{}, payload map[string]interface{}) string {
	t.Helper()
	w.verifier.mu.RLock()
	session := w.verifier.requests[asVPString(created["request_id"])]
	w.verifier.mu.RUnlock()
	if session == nil || session.ResponseEncryptionJWK == nil {
		t.Fatal("the verifier provisioned no response encryption key for the request")
	}
	encryptionKey := *session.ResponseEncryptionJWK
	encryptionKey.D = "" // the Wallet sees the public half only
	publicKey, err := pscrypto.ParseECPublicKeyFromJWK(encryptionKey)
	if err != nil {
		t.Fatalf("parse response encryption key: %v", err)
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode response payload: %v", err)
	}
	// HAIP 1.0 Section 5: A256GCM is in profile.
	encrypter, err := jose.NewEncrypter(jose.A256GCM,
		jose.Recipient{Algorithm: jose.ECDH_ES, Key: publicKey, KeyID: encryptionKey.Kid},
		(&jose.EncrypterOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatalf("build response encrypter: %v", err)
	}
	object, err := encrypter.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("encrypt response payload: %v", err)
	}
	compactJWE, err := object.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize encrypted response: %v", err)
	}
	return compactJWE
}

// TestAuthorizationErrorResponseThatCannotBeProcessedIsRefused covers the
// other side of OID4VP 1.0 Section 8.2's "successfully processed": a response
// that maps to no request, or that breaks the rules Section 8.5 takes from
// RFC 6749, is answered with an error and concludes nothing. RFC 6749 Section
// 4.1.2.1: "Values for the "error" parameter MUST NOT include characters
// outside the set %x20-21 / %x23-5B / %x5D-7E."
func TestAuthorizationErrorResponseThatCannotBeProcessedIsRefused(t *testing.T) {
	wallet := newHAIPWallet(t)
	created := wallet.createRequest(t, false, nil)
	state := asVPString(created["state"])

	for name, form := range map[string]url.Values{
		"a state the verifier did not issue":      {"error": {"access_denied"}, "state": {"not-a-state-of-this-verifier"}},
		"no state":                                {"error": {"access_denied"}},
		"a quotation mark in error":               {"error": {`access"denied`}, "state": {state}},
		"a backslash in error":                    {"error": {`access\denied`}, "state": {state}},
		"a line break in error_description":       {"error": {"access_denied"}, "error_description": {"declined\nby the End-User"}, "state": {state}},
		"a non-ASCII letter in error_description": {"error": {"access_denied"}, "error_description": {"refusé"}, "state": {state}},
		"a space in error_uri":                    {"error": {"access_denied"}, "error_uri": {"https://wallet.example/access denied"}, "state": {state}},
		"error together with vp_token":            {"error": {"access_denied"}, "vp_token": {`{"mdl":["AAAA"]}`}, "state": {state}},
		"error together with response":            {"error": {"access_denied"}, "response": {"a.b.c.d.e"}, "state": {state}},
	} {
		resp := postWalletForm(t, wallet.serverURL, form, nil)
		assertVPStatus(t, resp, http.StatusBadRequest)
		if refused := decodeVPJSONMap(t, resp); refused["error"] != "invalid_request" {
			t.Fatalf("%s: answered %v, want invalid_request", name, refused)
		}
	}

	status, body := resultStatus(t, wallet.serverURL, map[string]interface{}{"transaction_id": asVPString(created["transaction_id"])}, nil)
	if status != http.StatusOK || body["status"] != "pending" {
		t.Fatalf("after refused responses: %d %v, want 200 pending", status, body)
	}
}

// TestAuthorizationErrorResponseSurvivesRestart checks that the outcome of a
// request the Wallet answered with an error is kept with the request, so the
// session that created it reads the same error after a restart.
func TestAuthorizationErrorResponseSurvivesRestart(t *testing.T) {
	sessionDir := filepath.Join(t.TempDir(), "sessions")
	newVerifier := func() *Plugin {
		verifier := NewPlugin()
		verifier.baseURL = "https://verifier.example"
		if err := verifier.loadRequestSessions(sessionDir); err != nil {
			t.Fatalf("loadRequestSessions: %v", err)
		}
		return verifier
	}

	verifier := newVerifier()
	session := &requestSession{
		ID:            "request-1",
		TransactionID: "transaction-1",
		ResponseURI:   "https://verifier.example/oid4vp/response",
		ExpiresAt:     time.Now().UTC().Add(time.Minute),
		ErrorResponse: &authorizationErrorResponse{Error: "access_denied", ErrorDescription: "declined"},
	}
	verifier.mu.Lock()
	err := verifier.persistRequestSessionLocked(session)
	verifier.mu.Unlock()
	if err != nil {
		t.Fatalf("persistRequestSessionLocked: %v", err)
	}

	restarted := newVerifier()
	restarted.mu.RLock()
	loaded := restarted.requests[restarted.requestsByTransaction["transaction-1"]]
	restarted.mu.RUnlock()
	if loaded == nil || loaded.ErrorResponse == nil ||
		loaded.ErrorResponse.Error != "access_denied" || loaded.ErrorResponse.ErrorDescription != "declined" {
		t.Fatalf("after a restart the request holds %+v", loaded)
	}
}
