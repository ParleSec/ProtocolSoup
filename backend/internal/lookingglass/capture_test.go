package lookingglass

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCaptureMiddlewareNeverPersistsPrivateJWKOrOwnerCapability(t *testing.T) {
	for name, body := range map[string]string{
		"valid private JWKS": `{"keys":[{"kty":"RSA","n":"public","e":"AQAB","d":"private-d","p":"private-p","q":"private-q","dp":"private-dp","dq":"private-dq","qi":"private-qi","oth":[{"r":"private-r"}],"k":"private-k"}]}`,
		"malformed JWKS":     `{"keys":[{"d":"malformed-private-value"}`,
	} {
		t.Run(name, func(t *testing.T) {
			engine := NewEngine()
			session, ownerToken, err := engine.CreateSession("oauth2", "client_credentials")
			if err != nil {
				t.Fatal(err)
			}
			handler := CaptureMiddleware(engine)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusBadRequest)
			}))
			request := httptest.NewRequest(
				http.MethodPost,
				"https://as.example/oauth2/demo/clients/machine-client-pkjwt/jwks",
				strings.NewReader(body),
			)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set(captureSessionHeader, session.ID)
			request.Header.Set(OwnerTokenHeader, ownerToken)
			handler.ServeHTTP(httptest.NewRecorder(), request)

			snapshot, authorized := engine.AuthorizedSessionSnapshot(session.ID, ownerToken)
			if !authorized || len(snapshot.Events) != 1 {
				t.Fatalf("captured events = %#v", snapshot)
			}
			persisted, err := json.Marshal(snapshot.Events)
			if err != nil {
				t.Fatal(err)
			}
			persistedText := string(persisted)
			for _, secret := range []string{
				ownerToken,
				"private-d",
				"private-p",
				"private-q",
				"private-dp",
				"private-dq",
				"private-qi",
				"private-r",
				"private-k",
				"malformed-private-value",
			} {
				if strings.Contains(persistedText, secret) {
					t.Fatalf("capture persisted secret %q: %s", secret, persistedText)
				}
			}
			if !strings.Contains(persistedText, "REDACTED") &&
				!strings.Contains(persistedText, "redacted") {
				t.Fatalf("capture did not explain redaction: %s", persistedText)
			}
		})
	}
}

func TestAttributedCaptureMiddlewareRecordsOnlyAttributedExchanges(t *testing.T) {
	engine := NewEngine()
	session, ownerToken, err := engine.CreateSession("oid4vci", "oid4vci-issuer-initiated")
	if err != nil {
		t.Fatal(err)
	}
	other, otherToken, err := engine.CreateSession("oid4vci", "oid4vci-issuer-initiated")
	if err != nil {
		t.Fatal(err)
	}
	// The handler attributes a request to the session its "grant" names.
	handler := AttributedCaptureMiddleware(engine)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "grant=known") {
			AttributeExchange(r, session.ID)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"request_uri":"urn:example:1"}`))
	}))
	send := func(body, namedSession string) {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "https://issuer.example/oid4vci/par", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if namedSession != "" {
			request.Header.Set(captureSessionHeader, namedSession)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusCreated || recorder.Body.String() != `{"request_uri":"urn:example:1"}` {
			t.Fatalf("response changed by capture: %d %q", recorder.Code, recorder.Body.String())
		}
	}

	send("grant=unknown&code_challenge=abc", "")
	if snapshot, _ := engine.AuthorizedSessionSnapshot(session.ID, ownerToken); len(snapshot.Events) != 0 {
		t.Fatalf("an exchange the handler attributed to no session was recorded: %#v", snapshot.Events)
	}

	// A request that names a session is CaptureMiddleware's to record, so this
	// middleware records nothing for it, in either session.
	send("grant=known&code_challenge=abc", other.ID)
	if snapshot, _ := engine.AuthorizedSessionSnapshot(session.ID, ownerToken); len(snapshot.Events) != 0 {
		t.Fatalf("a request that named another session was recorded here: %#v", snapshot.Events)
	}
	if snapshot, _ := engine.AuthorizedSessionSnapshot(other.ID, otherToken); len(snapshot.Events) != 0 {
		t.Fatalf("a request that named a session was recorded twice over: %#v", snapshot.Events)
	}

	send("grant=known&code_challenge=abc", "")
	snapshot, authorized := engine.AuthorizedSessionSnapshot(session.ID, ownerToken)
	if !authorized || len(snapshot.Events) != 1 {
		t.Fatalf("attributed exchange events = %#v", snapshot.Events)
	}
	event := snapshot.Events[0]
	if event.Type != EventTypeHTTPExchange {
		t.Fatalf("event type = %q", event.Type)
	}
	exchange, ok := event.Data["exchange"].(CapturedExchange)
	if !ok {
		t.Fatalf("event data = %#v", event.Data)
	}
	if exchange.SessionID != session.ID || exchange.Request.Method != http.MethodPost || exchange.Response.Status != http.StatusCreated {
		t.Fatalf("exchange = %#v", exchange)
	}
	if exchange.Request.Body == nil || exchange.Request.Body.Data != "grant=known&code_challenge=abc" || exchange.Request.Body.Truncated {
		t.Fatalf("request body = %#v", exchange.Request.Body)
	}
	if exchange.Response.Body == nil || exchange.Response.Body.Data != `{"request_uri":"urn:example:1"}` {
		t.Fatalf("response body = %#v", exchange.Response.Body)
	}
}
