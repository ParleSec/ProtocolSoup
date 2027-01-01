package oid4vp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mdoc"
	jose "github.com/go-jose/go-jose/v4"
)

// haipWallet is a Wallet that holds one mDL the verifier under test trusts.
// It answers HAIP direct_post.jwt requests with a presentation the verifier
// allows, so a result that is withheld is withheld from a valid presentation.
type haipWallet struct {
	verifier     *Plugin
	serverURL    string
	deviceKey    *ecdsa.PrivateKey
	issuerSigned mdoc.IssuerSigned
}

func newHAIPWallet(t *testing.T) *haipWallet {
	t.Helper()
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate device key: %v", err)
	}
	issuerSigned, pki := issueMdocForVerifier(t, deviceKey)
	verifier, serverURL := newHAIPMdocVerifierServer(t, pki)
	return &haipWallet{verifier: verifier, serverURL: serverURL, deviceKey: deviceKey, issuerSigned: issuerSigned}
}

// createRequest has the verifier create a request for the mDL, as a HAIP
// request or as one outside the profile, and returns the verifier's answer:
// what the session that created the request holds.
func (w *haipWallet) createRequest(t *testing.T, haip bool, headers map[string]string) map[string]interface{} {
	t.Helper()
	body := map[string]interface{}{
		"response_mode": responseModeDirectPostJWT,
		"response_uri":  w.serverURL + "/oid4vp/response",
		"dcql_query":    json.RawMessage(mdocDCQLQuery),
	}
	if haip {
		body["profile"] = profileHAIP
	}
	resp := postVPJSONWithHeaders(t, w.serverURL+"/oid4vp/request/create", body, headers)
	assertVPStatus(t, resp, http.StatusCreated)
	return decodeVPJSONMap(t, resp)
}

// respond posts the encrypted Authorization Response for created to the
// Response Endpoint and returns the JSON object it answers with.
func (w *haipWallet) respond(t *testing.T, created map[string]interface{}, headers map[string]string) map[string]interface{} {
	t.Helper()
	w.verifier.mu.RLock()
	session := w.verifier.requests[asVPString(created["request_id"])]
	w.verifier.mu.RUnlock()
	if session == nil || session.ResponseEncryptionJWK == nil {
		t.Fatal("the verifier provisioned no response encryption key for the request")
	}
	encryptionKey := *session.ResponseEncryptionJWK
	encryptionKey.D = "" // the Wallet sees the public half only

	thumbprint, err := encryptionKey.ThumbprintBytes()
	if err != nil {
		t.Fatalf("thumbprint of the response encryption key: %v", err)
	}
	handover := realHandover(t, asVPString(created["client_id"]), asVPString(created["nonce"]), asVPString(created["response_uri"]), thumbprint)
	vpToken, err := encodeMdocVPToken("mdl", buildMdocDeviceResponse(t, w.deviceKey, w.issuerSigned, handover))
	if err != nil {
		t.Fatalf("encode vp_token: %v", err)
	}
	// HAIP 1.0 Section 5: A256GCM is in profile.
	compactJWE, err := encryptECDHESResponse(encryptionKey, vpToken, asVPString(created["state"]), jose.A256GCM)
	if err != nil {
		t.Fatalf("encrypt Authorization Response: %v", err)
	}
	resp := postVPJSONWithHeaders(t, w.serverURL+"/oid4vp/response", map[string]interface{}{"response": compactJWE}, headers)
	assertVPStatus(t, resp, http.StatusOK)
	if contentType := resp.Header.Get("Content-Type"); contentType != "application/json" {
		t.Fatalf("Response Endpoint Content-Type = %q, want application/json", contentType)
	}
	return decodeVPJSONMap(t, resp)
}

// responseCodeOf reads the Response Code out of the redirect_uri a Response
// Endpoint returned, as the user agent that follows the redirect receives it.
func responseCodeOf(t *testing.T, reply map[string]interface{}) (*url.URL, string) {
	t.Helper()
	raw, ok := reply["redirect_uri"].(string)
	if !ok || raw == "" {
		t.Fatalf("the Response Endpoint returned no redirect_uri: %v", reply)
	}
	redirectURI, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("redirect_uri %q is not a URI: %v", raw, err)
	}
	if !redirectURI.IsAbs() || redirectURI.Host == "" {
		t.Fatalf("redirect_uri %q is not an absolute URI", raw)
	}
	fragment, err := url.ParseQuery(redirectURI.Fragment)
	if err != nil {
		t.Fatalf("redirect_uri fragment %q: %v", redirectURI.Fragment, err)
	}
	return redirectURI, fragment.Get("response_code")
}

// resultStatus posts to the result interface and returns the status code and
// the decoded body.
func resultStatus(t *testing.T, serverURL string, body map[string]interface{}, headers map[string]string) (int, map[string]interface{}) {
	t.Helper()
	resp := postVPJSONWithHeaders(t, serverURL+"/oid4vp/result", body, headers)
	return resp.StatusCode, decodeVPJSONMap(t, resp)
}

// TestResponseEndpointRedirectURICarriesFreshResponseCode covers OID4VP 1.0
// Section 8.2: "The Verifier MUST include a fresh, cryptographically random
// value in the URL. This value is used to ensure only the receiver of the
// redirect can fetch and process the Authorization Response." and HAIP 1.0
// Section 5.1: "Verifiers MUST include redirect_uri in the HTTP response to
// the Wallet's HTTP POST to the response_uri, as defined in Section 8.2 of
// [OIDF.OID4VP]."
func TestResponseEndpointRedirectURICarriesFreshResponseCode(t *testing.T) {
	wallet := newHAIPWallet(t)

	codes := map[string]bool{}
	for range 2 {
		created := wallet.createRequest(t, true, nil)
		requestID := asVPString(created["request_id"])

		wallet.verifier.mu.RLock()
		beforeResponse := wallet.verifier.requests[requestID].ResponseCode
		wallet.verifier.mu.RUnlock()
		if beforeResponse != "" {
			t.Fatal("the verifier holds a Response Code before the Authorization Response is processed, so it is not fresh")
		}

		redirectURI, code := responseCodeOf(t, wallet.respond(t, created, nil))
		if code == "" {
			t.Fatalf("redirect_uri %q carries no response_code", redirectURI)
		}
		if redirectURI.Path != verifierRedirectPath {
			t.Fatalf("redirect_uri path = %q, want %q", redirectURI.Path, verifierRedirectPath)
		}
		responseURI, err := url.Parse(asVPString(created["response_uri"]))
		if err != nil {
			t.Fatalf("parse response_uri: %v", err)
		}
		if redirectURI.Scheme != responseURI.Scheme || redirectURI.Host != responseURI.Host {
			t.Fatalf("redirect_uri %q is not at the origin of response_uri %q", redirectURI, responseURI)
		}
		if redirectURI.RawQuery != "" {
			t.Fatalf("redirect_uri %q carries a query: the Response Code belongs in the fragment, which reaches no server", redirectURI)
		}

		// "It is RECOMMENDED to use a cryptographic random value of 128 bits
		// or more."
		decoded, err := base64.RawURLEncoding.DecodeString(code)
		if err != nil {
			t.Fatalf("response_code %q is not base64url: %v", code, err)
		}
		if len(decoded) < 16 {
			t.Fatalf("response_code holds %d bits, want 128 or more", len(decoded)*8)
		}
		if codes[code] {
			t.Fatal("two Authorization Responses were answered with the same Response Code")
		}
		codes[code] = true

		// Nothing the session that created the request was given, and nothing
		// in the request the Wallet was sent, is or contains the value.
		held, err := json.Marshal(created)
		if err != nil {
			t.Fatalf("encode create response: %v", err)
		}
		if strings.Contains(string(held), code) {
			t.Fatal("the Response Code is in the create response, so the initiating frontend holds it without the redirect")
		}
		for _, known := range []string{"request_id", "transaction_id", "state", "nonce"} {
			value := asVPString(created[known])
			if value == "" {
				t.Fatalf("create response carries no %s", known)
			}
			if strings.Contains(redirectURI.String(), value) {
				t.Fatalf("redirect_uri %q contains the %s of the request", redirectURI, known)
			}
		}
	}

	// OID4VP 1.0 Section 8.2 makes redirect_uri OPTIONAL. A request outside
	// the HAIP profile can be answered from another device, so it gets none.
	general := wallet.createRequest(t, false, nil)
	if reply := wallet.respond(t, general, nil); len(reply) != 0 {
		t.Fatalf("a request outside the HAIP profile was answered with %v, want an empty JSON object", reply)
	}
}

// TestResultRequiresTheResponseCode covers OID4VP 1.0 Section 14.2: "The
// Verifier's Response URI MUST include a fresh secret (Response Code) into
// the redirect URI returned to the Wallet and the Verifier's Response URI
// MUST require the frontend to pass the respective Response Code when
// fetching the Authorization Response."
func TestResultRequiresTheResponseCode(t *testing.T) {
	wallet := newHAIPWallet(t)
	engine := lookingglass.NewEngine()
	defer engine.Stop()
	wallet.verifier.lookingGlass = engine
	lookingGlassSession, _, err := engine.CreateSession("oid4vp", "oid4vp-direct-post-jwt")
	if err != nil {
		t.Fatalf("create Looking Glass session: %v", err)
	}
	captured := map[string]string{"X-Looking-Glass-Session": lookingGlassSession.ID}

	created := wallet.createRequest(t, true, captured)
	other := wallet.createRequest(t, true, nil)
	transactionID := asVPString(created["transaction_id"])

	status, body := resultStatus(t, wallet.serverURL, map[string]interface{}{"transaction_id": transactionID}, nil)
	if status != http.StatusOK || body["status"] != "pending" {
		t.Fatalf("before the Authorization Response: %d %v, want 200 pending", status, body)
	}

	_, code := responseCodeOf(t, wallet.respond(t, created, captured))
	_, otherCode := responseCodeOf(t, wallet.respond(t, other, nil))

	// The frontend that created the request, without the redirect.
	status, body = resultStatus(t, wallet.serverURL, map[string]interface{}{"transaction_id": transactionID}, captured)
	if status != http.StatusOK || body["status"] != "awaiting_redirect" {
		t.Fatalf("without a Response Code: %d %v, want 200 awaiting_redirect", status, body)
	}
	if _, released := body["result"]; released {
		t.Fatal("the result was released without the Response Code")
	}

	for name, wrong := range map[string]string{
		"a value the frontend already holds":   asVPString(created["request_id"]),
		"the Response Code of another request": otherCode,
		"a truncated Response Code":            code[:len(code)-1],
	} {
		status, body = resultStatus(t, wallet.serverURL, map[string]interface{}{"transaction_id": transactionID, "response_code": wrong}, captured)
		if status != http.StatusForbidden || body["error"] != "access_denied" {
			t.Fatalf("%s: %d %v, want 403 access_denied", name, status, body)
		}
		if _, released := body["result"]; released {
			t.Fatalf("%s released the result", name)
		}
	}

	status, body = resultStatus(t, wallet.serverURL, map[string]interface{}{"transaction_id": transactionID, "response_code": code}, captured)
	if status != http.StatusOK || body["status"] != "completed" {
		t.Fatalf("with the Response Code: %d %v, want 200 completed", status, body)
	}
	assertPolicyAllowed(t, body)

	recorded, _ := engine.GetSession(lookingGlassSession.ID)
	references := map[string][]string{
		"OID4VP redirect_uri Returned":          {"OpenID4VP 1.0 Section 8.2", "HAIP 1.0 Section 5.1"},
		"OID4VP Result Withheld Until Redirect": {"OpenID4VP 1.0 Section 14.2", "HAIP 1.0 Section 5.1"},
		"OID4VP Response Code Rejected":         {"OpenID4VP 1.0 Section 14.2", "HAIP 1.0 Section 5.1"},
		"OID4VP Result Released":                {"OpenID4VP 1.0 Section 14.2", "OpenID4VP 1.0 Section 14.3.3"},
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
		// An event is read by whoever watches the session. Neither secret is
		// in one.
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatalf("encode event: %v", err)
		}
		for name, secret := range map[string]string{"Response Code": code, "transaction_id": transactionID} {
			if strings.Contains(string(encoded), secret) {
				t.Fatalf("%q event carries the %s", title, name)
			}
		}
	}
}

// TestResultIsReleasedOnce covers step 10 of the design in OID4VP 1.0 Section
// 13.3: "The Verifier then consumes the VP Token and invalidates the
// transaction-id, request-id and nonce in the session." A transaction_id and
// Response Code that released a result release nothing a second time, and the
// request's state no longer names a request.
func TestResultIsReleasedOnce(t *testing.T) {
	wallet := newHAIPWallet(t)
	engine := lookingglass.NewEngine()
	defer engine.Stop()
	wallet.verifier.lookingGlass = engine
	lookingGlassSession, _, err := engine.CreateSession("oid4vp", "oid4vp-direct-post-jwt")
	if err != nil {
		t.Fatalf("create Looking Glass session: %v", err)
	}
	captured := map[string]string{"X-Looking-Glass-Session": lookingGlassSession.ID}

	for name, haip := range map[string]bool{"with a Response Code": true, "without a redirect_uri": false} {
		t.Run(name, func(t *testing.T) {
			created := wallet.createRequest(t, haip, captured)
			read := map[string]interface{}{"transaction_id": asVPString(created["transaction_id"])}
			reply := wallet.respond(t, created, captured)
			if haip {
				_, code := responseCodeOf(t, reply)
				// A Response Code that is refused leaves the result where
				// it is.
				refused := map[string]interface{}{"transaction_id": read["transaction_id"], "response_code": code[:len(code)-1]}
				if status, body := resultStatus(t, wallet.serverURL, refused, captured); status != http.StatusForbidden {
					t.Fatalf("with a truncated Response Code: %d %v, want 403", status, body)
				}
				read["response_code"] = code
			}

			status, body := resultStatus(t, wallet.serverURL, read, captured)
			if status != http.StatusOK || body["status"] != "completed" {
				t.Fatalf("first read: %d %v, want 200 completed", status, body)
			}
			assertPolicyAllowed(t, body)

			status, body = resultStatus(t, wallet.serverURL, read, captured)
			if status != http.StatusNotFound || body["error"] != "invalid_request" {
				t.Fatalf("second read: %d %v, want 404 invalid_request", status, body)
			}
			if _, released := body["result"]; released {
				t.Fatal("the result was released a second time")
			}

			wallet.verifier.mu.RLock()
			_, byRequestID := wallet.verifier.requests[asVPString(created["request_id"])]
			_, byState := wallet.verifier.requestsByState[asVPString(created["state"])]
			_, byTransaction := wallet.verifier.requestsByTransaction[asVPString(created["transaction_id"])]
			wallet.verifier.mu.RUnlock()
			if byRequestID || byState || byTransaction {
				t.Fatalf("the verifier still finds the request by request_id=%v, state=%v, transaction_id=%v", byRequestID, byState, byTransaction)
			}

			// The state of a consumed request names no request, so a
			// second Authorization Response is not processed.
			resp := postWalletForm(t, wallet.serverURL, url.Values{"error": {"access_denied"}, "state": {asVPString(created["state"])}}, nil)
			assertVPStatus(t, resp, http.StatusBadRequest)
		})
	}

	recorded, _ := engine.GetSession(lookingGlassSession.ID)
	invalidated := 0
	for _, event := range recorded.Events {
		if event.Title != "OID4VP Result Released" {
			continue
		}
		for _, annotation := range event.Annotations {
			if annotation.Reference == "OpenID4VP 1.0 Section 13.3" {
				invalidated++
			}
		}
	}
	if invalidated != 2 {
		t.Fatalf("%d of 2 \"OID4VP Result Released\" events cite OpenID4VP 1.0 Section 13.3", invalidated)
	}
}

// TestRedirectBackOutsideTheInitiatingSessionReleasesNoPresentation covers
// HAIP 1.0 Section 5.1: "Verifiers MUST reject presentations if Wallets do
// not follow the redirect back or the redirect back arrives in a different
// user session to the one the request was initiated in."
func TestRedirectBackOutsideTheInitiatingSessionReleasesNoPresentation(t *testing.T) {
	wallet := newHAIPWallet(t)

	// One user session starts a request and relays it to a Wallet elsewhere,
	// as in the attack of OID4VP 1.0 Section 14.2. The Wallet's user agent,
	// which is in another user session, receives the redirect.
	initiating := wallet.createRequest(t, true, nil)
	_, code := responseCodeOf(t, wallet.respond(t, initiating, nil))

	t.Run("the Wallet does not follow the redirect back", func(t *testing.T) {
		status, body := resultStatus(t, wallet.serverURL, map[string]interface{}{
			"transaction_id": asVPString(initiating["transaction_id"]),
		}, nil)
		if status != http.StatusOK || body["status"] != "awaiting_redirect" {
			t.Fatalf("%d %v, want 200 awaiting_redirect", status, body)
		}
		if _, released := body["result"]; released {
			t.Fatal("a presentation whose redirect was not followed was released")
		}
	})

	t.Run("the redirect back arrives in a session that started no request", func(t *testing.T) {
		status, body := resultStatus(t, wallet.serverURL, map[string]interface{}{"response_code": code}, nil)
		if status != http.StatusBadRequest || body["error"] != "invalid_request" {
			t.Fatalf("%d %v, want 400 invalid_request", status, body)
		}
		if _, released := body["result"]; released {
			t.Fatal("the Response Code alone released the result")
		}
	})

	t.Run("the redirect back arrives in a session that started another request", func(t *testing.T) {
		receiving := wallet.createRequest(t, true, nil)
		wallet.respond(t, receiving, nil)
		status, body := resultStatus(t, wallet.serverURL, map[string]interface{}{
			"transaction_id": asVPString(receiving["transaction_id"]),
			"response_code":  code,
		}, nil)
		if status != http.StatusForbidden || body["error"] != "access_denied" {
			t.Fatalf("%d %v, want 403 access_denied", status, body)
		}
		if _, released := body["result"]; released {
			t.Fatal("a Response Code released the result of another session's request")
		}
	})

	t.Run("the redirect back arrives in the initiating session", func(t *testing.T) {
		status, body := resultStatus(t, wallet.serverURL, map[string]interface{}{
			"transaction_id": asVPString(initiating["transaction_id"]),
			"response_code":  code,
		}, nil)
		if status != http.StatusOK || body["status"] != "completed" {
			t.Fatalf("%d %v, want 200 completed", status, body)
		}
		assertPolicyAllowed(t, body)
	})
}

// TestResultIsReadByTransactionIDOnly covers OID4VP 1.0 Section 14.3.3:
// "Implementations of this specification MUST have security mechanisms in
// place to prevent inadvertent requests against this internal interface." The
// request_id is in the request_uri and the Request Object, so a Wallet, or
// anyone shown the request, holds it. It reads no result.
func TestResultIsReadByTransactionIDOnly(t *testing.T) {
	wallet := newHAIPWallet(t)
	created := wallet.createRequest(t, false, nil)
	requestID := asVPString(created["request_id"])
	transactionID := asVPString(created["transaction_id"])

	decoded, err := base64.RawURLEncoding.DecodeString(transactionID)
	if err != nil || len(decoded) < 16 {
		t.Fatalf("transaction_id %q is not a base64url value of 128 bits or more (%v)", transactionID, err)
	}
	if second := wallet.createRequest(t, false, nil); asVPString(second["transaction_id"]) == transactionID {
		t.Fatal("two requests were given the same transaction_id")
	}

	// What the Wallet is sent names the request and not the transaction.
	sent := []string{asVPString(created["request_uri"]), asVPString(created["request"])}
	segments := strings.Split(asVPString(created["request"]), ".")
	if len(segments) != 3 {
		t.Fatalf("the Request Object has %d segments, want a signed JWT", len(segments))
	}
	requestObject, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		t.Fatalf("decode Request Object claims: %v", err)
	}
	sent = append(sent, string(requestObject))
	if !strings.Contains(sent[0], requestID) || !strings.Contains(sent[2], requestID) {
		t.Fatal("this test expects the request_id in the request_uri and the Request Object")
	}
	for _, value := range sent {
		if strings.Contains(value, transactionID) {
			t.Fatal("the transaction_id is in the request the Wallet is sent")
		}
	}
	if reply := wallet.respond(t, created, nil); strings.Contains(asVPString(reply["redirect_uri"]), transactionID) {
		t.Fatal("the transaction_id is in the Response Endpoint's reply to the Wallet")
	}

	status, body := resultStatus(t, wallet.serverURL, map[string]interface{}{"transaction_id": requestID}, nil)
	if status != http.StatusNotFound || body["error"] != "invalid_request" {
		t.Fatalf("request_id as transaction_id: %d %v, want 404 invalid_request", status, body)
	}
	status, body = resultStatus(t, wallet.serverURL, map[string]interface{}{}, nil)
	if status != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Fatalf("no transaction_id: %d %v, want 400 invalid_request", status, body)
	}
	byPath, err := http.Get(verifierRouteURL(t, wallet.serverURL, "/oid4vp/result", requestID))
	if err != nil {
		t.Fatalf("GET result by request_id: %v", err)
	}
	_ = byPath.Body.Close()
	if byPath.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /oid4vp/result/{request_id} answered %d, want 404: no route reads a result by request_id", byPath.StatusCode)
	}

	status, body = resultStatus(t, wallet.serverURL, map[string]interface{}{"transaction_id": transactionID}, nil)
	if status != http.StatusOK || body["status"] != "completed" {
		t.Fatalf("transaction_id: %d %v, want 200 completed", status, body)
	}
	assertPolicyAllowed(t, body)
}

// TestTransactionAndResponseCodeSurviveRestart checks that a verifier that
// restarts between the Authorization Response and the redirect still releases
// the result to the session that holds both values, and to no other.
func TestTransactionAndResponseCodeSurviveRestart(t *testing.T) {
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
		ResponseCode:  "code-1",
		ResponseURI:   "https://verifier.example/oid4vp/response",
		Profile:       profileHAIP,
		ExpiresAt:     time.Now().UTC().Add(time.Minute),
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
	if loaded == nil || loaded.ID != "request-1" || loaded.ResponseCode != "code-1" {
		t.Fatalf("after a restart the transaction resolves to %+v", loaded)
	}

	restarted.mu.Lock()
	loaded.ExpiresAt = time.Now().UTC().Add(-requestSessionGrace - time.Minute)
	restarted.mu.Unlock()
	restarted.evictExpiredSessions()
	restarted.mu.RLock()
	_, indexed := restarted.requestsByTransaction["transaction-1"]
	restarted.mu.RUnlock()
	if indexed {
		t.Fatal("an evicted request session left its transaction_id resolvable")
	}
}

// TestRedirectURIFallsBackToTheVerifierOrigin checks the one case in which
// the redirect_uri is not at the origin of the response_uri: a response_uri
// that is not an http or https URL names no origin a user agent can open.
func TestRedirectURIFallsBackToTheVerifierOrigin(t *testing.T) {
	verifier := NewPlugin()
	verifier.baseURL = "https://verifier.example"
	for responseURI, want := range map[string]string{
		"https://frontend.example:8443/oid4vp/response": "https://frontend.example:8443/callback#response_code=abc-_123",
		"http://localhost:3000/oid4vp/response":         "http://localhost:3000/callback#response_code=abc-_123",
		"javascript:alert(1)":                           "https://verifier.example/callback#response_code=abc-_123",
		"app.example://response":                        "https://verifier.example/callback#response_code=abc-_123",
		"":                                              "https://verifier.example/callback#response_code=abc-_123",
	} {
		got, err := verifier.redirectURI(&requestSession{ResponseURI: responseURI}, "abc-_123")
		if err != nil {
			t.Fatalf("redirectURI(%q): %v", responseURI, err)
		}
		if got != want {
			t.Fatalf("redirectURI(%q) = %q, want %q", responseURI, got, want)
		}
	}
}
