package ssf

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/crypto/keystoretest"
	"github.com/ParleSec/ProtocolSoup/internal/httphead"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
)

type ssfTestEnv struct {
	plugin *Plugin
	server *httptest.Server
	lg     *lookingglass.Engine
	// owners holds the owner token of each Looking Glass session a test
	// created, by session ID.
	owners map[string]string
}

func startSSFTestEnv(t *testing.T) *ssfTestEnv {
	t.Helper()
	return startSSFTestEnvWithReceiverToken(t, "ssf-test-receiver-token")
}

func startSSFTestEnvWithReceiverToken(t *testing.T, receiverToken string) *ssfTestEnv {
	t.Helper()

	recvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen receiver port: %v", err)
	}
	recvPort := recvLn.Addr().(*net.TCPAddr).Port
	if err := recvLn.Close(); err != nil {
		t.Fatalf("close receiver probe: %v", err)
	}

	t.Setenv("SSF_DATA_DIR", t.TempDir())
	t.Setenv("SSF_RECEIVER_PORT", strconv.Itoa(recvPort))
	t.Setenv("SSF_RECEIVER_TOKEN", receiverToken)
	if os.Getenv("FEDERATION_SERVICE_URL") == "" {
		t.Setenv("FEDERATION_SERVICE_URL", "http://127.0.0.1:1")
	}

	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	lg := lookingglass.NewEngine()
	p := NewPlugin()

	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	if err := p.Initialize(context.Background(), plugin.PluginConfig{
		BaseURL:      srv.URL,
		KeySet:       keySet,
		LookingGlass: lg,
	}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	t.Cleanup(func() {
		_ = p.Shutdown(context.Background())
	})

	router := chi.NewRouter()
	router.Use(lookingglass.CaptureMiddleware(lg))
	router.Use(httphead.AsGet)
	ssfRouter := chi.NewRouter()
	p.RegisterRoutes(ssfRouter)
	router.Mount("/ssf", ssfRouter)
	p.RegisterOriginRoutes(router)
	handler = router

	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", recvPort), 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("receiver did not start on %d: %v", recvPort, err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	return &ssfTestEnv{plugin: p, server: srv, lg: lg, owners: map[string]string{}}
}

func (e *ssfTestEnv) session(t *testing.T) (id, token string) {
	t.Helper()
	sess, token, err := e.lg.CreateSession("ssf", "caep-session-revoked")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	e.owners[sess.ID] = token
	return sess.ID, token
}

// events returns a copy of the Looking Glass events of a session the test
// created. The receiver acts on a SET after it has answered 202 (RFC 8935
// Section 2), so it can still be adding events when the request that
// delivered the SET has returned.
func (e *ssfTestEnv) events(t *testing.T, sessionID string) []lookingglass.Event {
	t.Helper()
	snapshot, ok := e.lg.AuthorizedSessionSnapshot(sessionID, e.owners[sessionID])
	if !ok {
		t.Fatal("looking glass session missing")
	}
	return snapshot.Events
}

func (e *ssfTestEnv) doJSON(t *testing.T, method, path, sessionID string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.server.URL+path, reader)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if sessionID != "" {
		req.Header.Set(lookingGlassSessionHeader, sessionID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func (e *ssfTestEnv) sessionStreamID(t *testing.T, sessionID string) string {
	t.Helper()
	status, body := e.doJSON(t, http.MethodGet, "/ssf/stream", sessionID, nil)
	if status != http.StatusOK {
		t.Fatalf("list streams %d: %s", status, body)
	}
	var streams []Stream
	if err := json.Unmarshal(body, &streams); err != nil {
		t.Fatalf("decode stream list: %v %s", err, body)
	}
	if len(streams) > 0 && streams[0].ID != "" {
		return streams[0].ID
	}
	status, body = e.doJSON(t, http.MethodPost, "/ssf/stream", sessionID, map[string]any{
		"delivery": map[string]string{
			"method":       DeliveryMethodPush,
			"endpoint_url": e.server.URL + "/ssf/receiver/push",
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create stream %d: %s", status, body)
	}
	var created Stream
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode created stream: %v %s", err, body)
	}
	if created.ID == "" {
		t.Fatal("created stream missing stream_id")
	}
	return created.ID
}

func compactSETFromSession(t *testing.T, env *ssfTestEnv, sessionID string) (token string, claims jwt.MapClaims) {
	t.Helper()
	events := env.events(t, sessionID)
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		if ev.Type != lookingglass.EventTypeCryptoOperation && ev.Type != lookingglass.EventTypeTokenIssued {
			continue
		}
		raw, ok := ev.Data["token"].(string)
		if !ok || raw == "" {
			continue
		}
		parsed, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
		if err != nil {
			t.Fatalf("parse SET: %v", err)
		}
		c, ok := parsed.Claims.(jwt.MapClaims)
		if !ok {
			t.Fatal("SET claims type")
		}
		return raw, c
	}
	t.Fatal("SET compact JWT not emitted on Looking Glass bus")
	return "", nil
}

func TestSETClaimsRequired(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)

	status, body := env.doJSON(t, http.MethodPost, "/ssf/actions/session-revoked", sessionID, map[string]string{
		"subject_identifier": "alice@example.com",
	})
	if status != http.StatusOK {
		t.Fatalf("action status %d: %s", status, body)
	}

	token, claims := compactSETFromSession(t, env, sessionID)
	parsed, _, err := jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("parse SET: %v", err)
	}
	if typ, _ := parsed.Header["typ"].(string); typ != "secevent+jwt" {
		t.Fatalf("typ header %q, want secevent+jwt", typ)
	}
	if _, ok := claims["sub"]; ok {
		t.Error("JWT sub MUST NOT be present (SSF §4.1.2)")
	}
	subID, ok := claims["sub_id"].(map[string]interface{})
	if !ok {
		t.Fatal("top-level sub_id MUST be present (SSF §3.1)")
	}
	if fmt.Sprint(subID["format"]) != SubjectFormatEmail {
		t.Errorf("sub_id.format %v", subID["format"])
	}
	for _, required := range []string{"iss", "iat", "jti", "aud", "events"} {
		if _, ok := claims[required]; !ok {
			t.Errorf("missing required SET claim %s", required)
		}
	}
	events, ok := claims["events"].(map[string]interface{})
	if !ok || len(events) == 0 {
		t.Fatal("events claim must be a non-empty object keyed by event URIs")
	}
	payload, ok := events[EventTypeSessionRevoked].(map[string]interface{})
	if !ok {
		t.Fatalf("events claim missing session-revoked URI, got %#v", events)
	}
	for _, forbidden := range []string{"session_id", "id", "event_type"} {
		if _, found := payload[forbidden]; found {
			t.Errorf("event object must not contain %s", forbidden)
		}
	}
	if _, inSET := claims["session_id"]; inSET {
		t.Error("session id must not appear inside the SET")
	}
	if _, nested := payload["subject"]; nested {
		t.Error("event object must not nest subject (SSF §3.1.2)")
	}
}

func TestPushDeliveryAcceptedNotOK(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)

	status, body := env.doJSON(t, http.MethodPost, "/ssf/actions/session-revoked", sessionID, map[string]string{
		"subject_identifier": "alice@example.com",
	})
	if status != http.StatusOK {
		t.Fatalf("action status %d: %s", status, body)
	}

	found202 := false
	found200Push := false
	for _, ev := range env.events(t, sessionID) {
		if ev.Type != lookingglass.EventTypeHTTPExchange {
			continue
		}
		exchange, _ := ev.Data["exchange"].(lookingglass.CapturedExchange)
		if exchange.Request.URL == "" {
			// JSON round-trip through map[string]interface{}
			raw, _ := json.Marshal(ev.Data["exchange"])
			_ = json.Unmarshal(raw, &exchange)
		}
		ct := headerFirst(exchange.Request.Headers, "Content-Type")
		isPush := strings.Contains(strings.ToLower(ct), "secevent+jwt") ||
			strings.Contains(exchange.Request.URL, "/receiver/push") ||
			strings.Contains(exchange.Request.URL, "/ssf/push")
		if !isPush {
			continue
		}
		if exchange.Response.Status == http.StatusAccepted {
			found202 = true
		}
		if exchange.Response.Status == http.StatusOK {
			found200Push = true
		}
	}
	if !found202 {
		t.Fatal("expected push delivery hop with 202 Accepted")
	}
	if found200Push {
		t.Fatal("SET Recipient SHOULD NOT return 200 OK for push delivery")
	}
}

func TestPollSetsAndAcks(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	streamID := env.sessionStreamID(t, sessionID)

	status, body := env.doJSON(t, http.MethodPatch, "/ssf/stream", sessionID, map[string]any{
		"stream_id": streamID,
		"delivery":  map[string]string{"method": DeliveryMethodPoll},
	})
	if status != http.StatusOK {
		t.Fatalf("patch stream %d: %s", status, body)
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/actions/account-disabled", sessionID, map[string]string{
		"subject_identifier": "alice@example.com",
		"reason":             AccountDisabledReasonHijacking,
	})
	if status != http.StatusOK {
		t.Fatalf("action %d: %s", status, body)
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, map[string]any{
		"maxEvents":         10,
		"returnImmediately": true,
	})
	if status != http.StatusOK {
		t.Fatalf("poll %d: %s", status, body)
	}
	var poll PollResponse
	if err := json.Unmarshal(body, &poll); err != nil {
		t.Fatalf("decode poll: %v", err)
	}
	if len(poll.Sets) == 0 {
		t.Fatal("poll response missing sets map")
	}
	acks := make([]string, 0, len(poll.Sets))
	for jti, raw := range poll.Sets {
		if raw == "" || strings.Count(raw, ".") != 2 {
			t.Errorf("set for jti %s is not a compact JWT", jti)
		}
		acks = append(acks, jti)
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, map[string]any{
		"maxEvents":         10,
		"returnImmediately": true,
	})
	if status != http.StatusOK {
		t.Fatalf("retransmit poll %d: %s", status, body)
	}
	var again PollResponse
	if err := json.Unmarshal(body, &again); err != nil {
		t.Fatalf("decode retransmit poll: %v", err)
	}
	if len(again.Sets) == 0 {
		t.Fatal("unacknowledged SETs MUST be retransmitted")
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, map[string]any{
		"ack":               acks,
		"maxEvents":         0,
		"returnImmediately": true,
	})
	if status != http.StatusOK {
		t.Fatalf("ack-only poll %d: %s", status, body)
	}
	var ackOnly PollResponse
	if err := json.Unmarshal(body, &ackOnly); err != nil {
		t.Fatalf("decode ack-only: %v", err)
	}
	if len(ackOnly.Sets) != 0 {
		t.Fatalf("maxEvents 0 must not return SETs, got %d", len(ackOnly.Sets))
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, map[string]any{
		"maxEvents":         10,
		"returnImmediately": true,
	})
	if status != http.StatusOK {
		t.Fatalf("post-ack poll %d: %s", status, body)
	}
	var empty PollResponse
	if err := json.Unmarshal(body, &empty); err != nil {
		t.Fatalf("decode post-ack: %v", err)
	}
	if len(empty.Sets) != 0 {
		t.Fatal("acknowledged SETs must not be retransmitted")
	}
}

func TestPollSetErrsStopsRetransmit(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	streamID := env.sessionStreamID(t, sessionID)

	status, body := env.doJSON(t, http.MethodPatch, "/ssf/stream", sessionID, map[string]any{
		"stream_id": streamID,
		"delivery":  map[string]string{"method": DeliveryMethodPoll},
	})
	if status != http.StatusOK {
		t.Fatalf("patch stream %d: %s", status, body)
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/actions/account-disabled", sessionID, map[string]string{
		"subject_identifier": "alice@example.com",
		"reason":             AccountDisabledReasonHijacking,
	})
	if status != http.StatusOK {
		t.Fatalf("action %d: %s", status, body)
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, map[string]any{
		"maxEvents":         10,
		"returnImmediately": true,
	})
	if status != http.StatusOK {
		t.Fatalf("poll %d: %s", status, body)
	}
	var poll PollResponse
	if err := json.Unmarshal(body, &poll); err != nil {
		t.Fatalf("decode poll: %v", err)
	}
	if len(poll.Sets) == 0 {
		t.Fatal("poll response missing sets")
	}
	setErrs := map[string]map[string]string{}
	for jti := range poll.Sets {
		setErrs[jti] = map[string]string{"err": "invalid_key", "description": "test"}
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, map[string]any{
		"setErrs":           setErrs,
		"maxEvents":         0,
		"returnImmediately": true,
	})
	if status != http.StatusOK {
		t.Fatalf("setErrs poll %d: %s", status, body)
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, map[string]any{
		"maxEvents":         10,
		"returnImmediately": true,
	})
	if status != http.StatusOK {
		t.Fatalf("post-setErrs poll %d: %s", status, body)
	}
	var after PollResponse
	if err := json.Unmarshal(body, &after); err != nil {
		t.Fatalf("decode post-setErrs: %v", err)
	}
	if len(after.Sets) != 0 {
		t.Fatal("SETs reported in setErrs must not be retransmitted")
	}
}

// RFC 8936 Section 2.2, maxEvents: "An OPTIONAL integer value indicating the
// maximum number of unacknowledged SETs to be returned. The SET Transmitter
// SHOULD NOT send more SETs than the specified maximum." and "If this
// parameter is omitted, no limit is placed on the number of SETs to be
// returned."
func TestPollReturnsNoMoreSETsThanMaxEventsAndEverySETHeldWithoutIt(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	streamID := sessionPollStream(t, env, sessionID)
	const held = 12
	for i := 0; i < held; i++ {
		if _, err := env.plugin.transmitter.TriggerVerification(t.Context(), streamID, fmt.Sprintf("state-%d", i), sessionID); err != nil {
			t.Fatalf("verification %d: %v", i, err)
		}
	}
	if holds := len(heldEventIDs(t, env, streamID)); holds != held {
		t.Fatalf("the stream holds %d SET(s), want %d", holds, held)
	}

	for _, tc := range []struct {
		name string
		body map[string]any
		sets int
		more bool
	}{
		{"no maxEvents member", map[string]any{}, held, false},
		{"maxEvents 5", map[string]any{"maxEvents": 5}, 5, true},
		{"maxEvents of the number held", map[string]any{"maxEvents": held}, held, false},
		{"maxEvents above the number held", map[string]any{"maxEvents": held + 1}, held, false},
		{"maxEvents below 0, which is no maximum", map[string]any{"maxEvents": -1}, held, false},
		// RFC 8936 Section 2.3, of moreAvailable: "A JSON boolean value that
		// indicates if more unacknowledged SETs are available to be
		// returned." An acknowledge-only request leaves every one of them.
		{"maxEvents 0", map[string]any{"maxEvents": 0}, 0, true},
	} {
		tc.body["returnImmediately"] = true
		status, body := env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, tc.body)
		if status != http.StatusOK {
			t.Fatalf("poll with %s: status %d: %s", tc.name, status, body)
		}
		var response PollResponse
		if err := json.Unmarshal(body, &response); err != nil {
			t.Fatalf("poll with %s: %v", tc.name, err)
		}
		if len(response.Sets) != tc.sets || response.MoreAvailable != tc.more {
			t.Errorf("poll with %s: %d SET(s) and moreAvailable %v, want %d and %v", tc.name, len(response.Sets), response.MoreAvailable, tc.sets, tc.more)
		}
	}

	// No SET is available to be returned over a paused stream, and none is
	// left once every one has been acknowledged.
	ackOnly := func(when string, ack []string) {
		t.Helper()
		status, body := env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, map[string]any{"ack": ack, "maxEvents": 0, "returnImmediately": true})
		var response PollResponse
		if err := json.Unmarshal(body, &response); status != http.StatusOK || err != nil {
			t.Fatalf("acknowledge-only poll %s: status %d, %v: %s", when, status, err, body)
		}
		if len(response.Sets) != 0 || response.MoreAvailable {
			t.Errorf("acknowledge-only poll %s: %d SET(s) and moreAvailable %v, want none and false", when, len(response.Sets), response.MoreAvailable)
		}
	}
	setStatus := func(to string) {
		t.Helper()
		if status, body := env.doJSON(t, http.MethodPost, "/ssf/status", sessionID, map[string]string{"stream_id": streamID, "status": to}); status != http.StatusOK {
			t.Fatalf("set the stream status to %s: status %d: %s", to, status, body)
		}
	}
	setStatus(StreamStatusPaused)
	ackOnly("on a paused stream that holds SETs", nil)
	setStatus(StreamStatusEnabled)
	ackOnly("that acknowledges every SET held", heldEventIDs(t, env, streamID))
}

// OpenID SSF 1.0 Section 3.1.1, of the CAEP and RISC event types that existed
// before the framework: "SSF Transmitters MUST include the top-level sub_id
// claim even for these existing event types." Every event the Transmitter
// can be asked to make is given one, and none carries its subject inside the
// event.
func TestEverySETCarriesATopLevelSubID(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	for _, action := range []string{
		"session-revoked", "credential-change", "device-compliance-change", "assurance-level-change", "token-claims-change",
		"credential-compromise", "account-disabled", "account-enabled", "account-purged", "identifier-changed",
		"identifier-recycled", "account-credential-change-required", "sessions-revoked",
	} {
		status, body := env.doJSON(t, http.MethodPost, "/ssf/actions/"+action, sessionID, map[string]string{
			"subject_identifier": "alice@example.com",
		})
		var fired ActionResponse
		if err := json.Unmarshal(body, &fired); status != http.StatusOK || err != nil || fired.SETToken == "" {
			t.Errorf("%s: status %d, %v, no SET in the response: %s", action, status, err, body)
			continue
		}
		parsed, _, err := jwt.NewParser().ParseUnverified(fired.SETToken, jwt.MapClaims{})
		if err != nil {
			t.Errorf("%s: parse the SET: %v", action, err)
			continue
		}
		claims := parsed.Claims.(jwt.MapClaims)
		if subID, ok := claims["sub_id"].(map[string]interface{}); !ok || fmt.Sprint(subID["format"]) == "" {
			t.Errorf("%s: the SET has the top-level sub_id %v, want a Subject Identifier", action, claims["sub_id"])
		}
		events, _ := claims["events"].(map[string]interface{})
		if len(events) != 1 {
			t.Errorf("%s: the SET has %d events, want 1", action, len(events))
		}
		for uri, raw := range events {
			if payload, _ := raw.(map[string]interface{}); payload["subject"] != nil {
				t.Errorf("%s: the event %s carries its own subject %v", action, uri, payload["subject"])
			}
		}
	}
}

// signSETWithClaims signs a session-revoked SET for alice with the
// Transmitter's key, as the Transmitter addresses one to the built-in
// receiver. The claims of with replace or add to it, and a claim whose value
// there is nil is left out of the SET.
func signSETWithClaims(t *testing.T, env *ssfTestEnv, jti string, with jwt.MapClaims) string {
	t.Helper()
	key, kid := env.plugin.keySet.RSASigningKey()
	claims := jwt.MapClaims{
		"iss": env.plugin.baseURL,
		"aud": []string{env.plugin.baseURL + "/receiver"},
		"iat": time.Now().Unix(),
		"jti": jti,
		"sub_id": map[string]string{
			"format": SubjectFormatEmail,
			"email":  "alice@example.com",
		},
		"events": map[string]interface{}{
			EventTypeSessionRevoked: map[string]interface{}{"event_timestamp": time.Now().Unix()},
		},
	}
	for name, value := range with {
		if value == nil {
			delete(claims, name)
			continue
		}
		claims[name] = value
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	token.Header["typ"] = "secevent+jwt"
	set, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// responseActionsFor counts the response actions the built-in receiver
// recorded for the SET with this jti.
func responseActionsFor(env *ssfTestEnv, jti string) int {
	count := 0
	for _, action := range env.plugin.receiverService.GetResponseActions() {
		if action.EventID == jti {
			count++
		}
	}
	return count
}

// RFC 8935 Section 2: "The SET Transmitter MAY transmit the same SET to the
// SET Recipient multiple times, regardless of the response from the SET
// Recipient. The SET Recipient MUST respond as it would if the SET had not
// been previously received by the SET Recipient." A SET the built-in receiver
// has processed is answered 202 again, and the receiver does not act on it a
// second time. A SET it refused is refused again with the same code.
func TestRetransmittedSETIsAnsweredAsItsFirstDeliveryWas(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)
	const repeated = "RFC 8935 Section 2"
	const repeatedTitle = "Receiver: SET received again, answered as its first delivery was"

	set := signSETWithClaims(t, env, "retransmitted-set", nil)
	if status, code := pushSET(t, env, sessionID, set); status != http.StatusAccepted {
		t.Fatalf("first delivery: status %d, err %q; want 202", status, code)
	}
	acted := responseActionsFor(env, "retransmitted-set")
	if acted == 0 {
		t.Fatal("the receiver recorded no response action for the SET it accepted")
	}
	received := len(env.plugin.receiverService.GetReceivedEvents())

	for attempt := 2; attempt <= 3; attempt++ {
		if status, code := pushSET(t, env, sessionID, set); status != http.StatusAccepted || code != "" {
			t.Errorf("delivery %d of the same SET: status %d, err %q; want 202 as for the first", attempt, status, code)
		}
	}
	if again := responseActionsFor(env, "retransmitted-set"); again != acted {
		t.Errorf("the receiver recorded %d response actions for the SET after its retransmissions, and %d after its first delivery", again, acted)
	}
	if now := len(env.plugin.receiverService.GetReceivedEvents()); now != received {
		t.Errorf("the receiver's log holds %d received SETs after the retransmissions, and held %d before them", now, received)
	}

	shown := 0
	for _, ev := range env.events(t, sessionID) {
		if ev.Title != repeatedTitle || ev.Type != lookingglass.EventTypeSecurityInfo {
			continue
		}
		shown++
		first, _ := ev.Data["first_received_at"].(string)
		if at, err := time.Parse(time.RFC3339, first); ev.Data["jti"] != "retransmitted-set" || err != nil || at.After(time.Now()) {
			t.Errorf("the event for the retransmitted SET carries %v, want its jti and when it was first received", ev.Data)
		}
		if len(ev.Annotations) == 0 || ev.Annotations[0].Reference != repeated {
			t.Errorf("the event for the retransmitted SET is not annotated with %s: %v", repeated, ev.Annotations)
		}
	}
	if shown != 2 {
		t.Errorf("the session holds %d events for the two retransmissions, want 2", shown)
	}

	// A retransmitted SET is validated like any other: one that fails a
	// check is refused on every delivery.
	other := signSETWithClaims(t, env, "retransmitted-for-another", jwt.MapClaims{"aud": []string{"https://other.example.com/receiver"}})
	for attempt := 1; attempt <= 2; attempt++ {
		if status, code := pushSET(t, env, sessionID, other); status != http.StatusBadRequest || code != "invalid_audience" {
			t.Errorf("delivery %d of a SET for another audience: status %d, err %q; want 400 invalid_audience", attempt, status, code)
		}
	}
	// The jti is remembered only for a SET that was processed, so the jti of
	// a refused SET does not make a later valid SET a retransmission.
	valid := signSETWithClaims(t, env, "retransmitted-for-another", nil)
	if status, code := pushSET(t, env, sessionID, valid); status != http.StatusAccepted {
		t.Fatalf("valid SET with the jti of a refused one: status %d, err %q; want 202", status, code)
	}
	if responseActionsFor(env, "retransmitted-for-another") == 0 {
		t.Error("the receiver did not act on a valid SET whose jti a refused SET had carried")
	}
}

// RFC 8935 Section 2: "Once the SET has been validated and persisted, the SET
// Recipient SHOULD immediately return a response indicating that the SET was
// successfully delivered. The SET Recipient SHOULD NOT perform further
// processing of the SET beyond the required validation steps prior to sending
// this response. Any additional steps SHOULD be executed asynchronously from
// delivery to minimize the time the SET Transmitter is waiting for a
// response." The built-in receiver stores the SET, answers 202, and acts on
// the SET afterwards.
func TestReceiverAnswersForASETBeforeItActsOnIt(t *testing.T) {
	acting, release := make(chan struct{}), make(chan struct{})
	var startActing, stopHolding sync.Once
	fed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startActing.Do(func() { close(acting) })
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(fed.Close)
	t.Cleanup(func() { stopHolding.Do(func() { close(release) }) })
	t.Setenv("FEDERATION_SERVICE_URL", fed.URL)

	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)
	ctx := t.Context()

	// The receiver's action for a session-revoked SET includes a request to
	// the federation service, which is held open here.
	if status, code := pushSET(t, env, sessionID, signSETWithClaims(t, env, "answered-first", nil)); status != http.StatusAccepted {
		t.Fatalf("pushed SET: status %d, err %q; want 202", status, code)
	}
	select {
	case <-acting:
	case <-time.After(5 * time.Second):
		t.Fatal("the receiver did not act on the SET it answered 202 for")
	}
	if _, processed := lookingGlassEvent(t, env, sessionID, "Receiver: SET processed"); processed {
		t.Fatal("the receiver had finished acting on the SET when it answered for it")
	}
	if _, stored := lookingGlassEvent(t, env, sessionID, "Receiver: SET validated and stored"); !stored {
		t.Error("the session was not shown that the receiver stored the SET before answering")
	}
	pending, err := env.plugin.storage.ReceivedSETsNotActedOn(ctx)
	if err != nil || len(pending) != 1 || pending[0].JTI != "answered-first" || pending[0].SessionID != sessionID || pending[0].DeliveryMethod != DeliveryMethodPush {
		t.Fatalf("the SETs stored and not acted on are %+v (err %v), want the SET just answered for", pending, err)
	}

	// The SET is transmitted again while the receiver is still acting on it.
	if status, code := pushSET(t, env, sessionID, pending[0].Token); status != http.StatusAccepted {
		t.Errorf("retransmission while the receiver acts: status %d, err %q; want 202", status, code)
	}

	stopHolding.Do(func() { close(release) })
	if acted := responseActionsFor(env, "answered-first"); acted == 0 {
		t.Error("the receiver recorded no response action for the SET")
	}
	if pending, err := env.plugin.storage.ReceivedSETsNotActedOn(ctx); err != nil || len(pending) != 0 {
		t.Errorf("after acting, the SETs stored and not acted on are %+v (err %v)", pending, err)
	}
	if processed := lookingGlassEventIDs(t, env, sessionID, "Receiver: SET processed", "answered-first"); len(processed) != 1 {
		t.Errorf("the receiver processed the SET %d times, want 1", len(processed))
	}
}

// RFC 8935 Section 2 has the SET Recipient validate that "The SET Recipient
// persists the SET in a way that is sufficient to meet the SET Recipient's own
// reliability requirements." before it answers that the SET was delivered. A
// valid SET the built-in receiver cannot store is answered 503 with no SET
// error code (Section 2.3: "In the event of a general HTTP error condition,
// the SET Recipient responds with the applicable HTTP Status Code, as defined
// in Section 6 of [RFC7231]."), is not acted on, and is taken when it is
// transmitted again and the store accepts it.
func TestReceiverAnswers503ForASETItCouldNotStore(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)
	db := env.plugin.storage.db

	// The store refuses every SET it is given to keep. Everything else it
	// does goes on.
	if _, err := db.ExecContext(t.Context(), `CREATE TRIGGER refuse_received_sets BEFORE INSERT ON receiver_sets BEGIN SELECT RAISE(ABORT, 'refused by the test'); END`); err != nil {
		t.Fatal(err)
	}
	set := signSETWithClaims(t, env, "not-stored", nil)
	if status, code := pushSET(t, env, sessionID, set); status != http.StatusServiceUnavailable || code != "" {
		t.Fatalf("valid SET the receiver could not store: status %d, err %q; want 503 and no err", status, code)
	}
	if verified := lookingGlassEventIDs(t, env, sessionID, "Receiver: SET verified", "not-stored"); len(verified) != 1 {
		t.Errorf("the session holds %d events for the validation of the SET, want 1: the 503 is for a SET that passed every check", len(verified))
	}
	if _, stored := lookingGlassEvent(t, env, sessionID, "Receiver: SET validated and stored"); stored {
		t.Error("the session was shown the SET as stored")
	}
	notStored, shown := lookingGlassEvent(t, env, sessionID, "Receiver: SET validated and not stored")
	if !shown || notStored.Data["jti"] != "not-stored" {
		t.Errorf("the session was not shown that the receiver could not store the SET: %v", notStored.Data)
	}
	if acted := responseActionsFor(env, "not-stored"); acted != 0 {
		t.Errorf("the receiver recorded %d response action(s) for a SET it does not hold", acted)
	}

	if _, err := db.ExecContext(t.Context(), `DROP TRIGGER refuse_received_sets`); err != nil {
		t.Fatal(err)
	}
	if status, code := pushSET(t, env, sessionID, set); status != http.StatusAccepted {
		t.Fatalf("the same SET transmitted again once the store takes it: status %d, err %q; want 202", status, code)
	}
	if acted := responseActionsFor(env, "not-stored"); acted == 0 {
		t.Error("the receiver recorded no response action for the SET once it had stored it")
	}
}

// A receiver that stopped after it answered for a SET and before it acted on
// it acts on the SET when it starts again, once.
func TestReceiverActsOnTheSETsItStoredAndHadNotActedOn(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)
	ctx := t.Context()
	storage := env.plugin.storage
	_, kid := env.plugin.keySet.RSASigningKey()

	set := signSETWithClaims(t, env, "stored-not-acted-on", nil)
	if _, repeated, err := storage.PersistReceivedSET(ctx, ReceivedSET{
		JTI: "stored-not-acted-on", KeyID: kid, Token: set, SessionID: sessionID,
		DeliveryMethod: DeliveryMethodPush, ReceivedAt: time.Now(),
	}); err != nil || repeated {
		t.Fatalf("store the SET: repeated %v, err %v", repeated, err)
	}

	restarted := NewReceiverService(0, env.plugin.baseURL, env.plugin.receiverToken, env.plugin.actionExecutor, storage)
	restarted.ActOnStoredSETs(ctx)
	acted := len(restarted.GetResponseActions())
	if acted == 0 {
		t.Fatal("the receiver did not act on the SET it had stored and not acted on")
	}
	if pending, err := storage.ReceivedSETsNotActedOn(ctx); err != nil || len(pending) != 0 {
		t.Errorf("after acting, the SETs stored and not acted on are %+v (err %v)", pending, err)
	}
	restarted.ActOnStoredSETs(ctx)
	if again := len(restarted.GetResponseActions()); again != acted {
		t.Errorf("the receiver acted a second time on a stored SET: %d actions, then %d", acted, again)
	}

	// The SET is transmitted again: answered, and not acted on again.
	status, accepted := restarted.acceptSET(ctx, set, sessionID, DeliveryMethodPush)
	if status.Status != "success" || accepted != nil {
		t.Errorf("retransmission of a SET the store holds: status %+v, to act on %v; want success and nothing to act on", status, accepted != nil)
	}
}

// The built-in receiver keeps a SET it has acted on while the Transmitter's
// JWK Set holds the key that signed it: after that a retransmission can no
// longer be accepted (invalid_key), and the SET is forgotten when the receiver
// next retrieves the JWK Set. Clearing the receiver's logs does not forget it.
func TestReceiverKeepsASETWhileItsKeyIsPublished(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)
	ctx := t.Context()
	storage := env.plugin.storage
	_, kid := env.plugin.keySet.RSASigningKey()
	held := func(jti string) bool {
		t.Helper()
		_, repeated, err := storage.PersistReceivedSET(ctx, ReceivedSET{JTI: jti, KeyID: "probe", Token: "probe", DeliveryMethod: DeliveryMethodPush, ReceivedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		if !repeated {
			// The probe stored a row: remove it again.
			if err := storage.MarkReceivedSETActedOn(ctx, jti, time.Now()); err != nil {
				t.Fatal(err)
			}
			if _, err := storage.ForgetReceivedSETsSignedByOtherKeys(ctx, []string{kid, "retired-key"}); err != nil {
				t.Fatal(err)
			}
		}
		return repeated
	}
	store := func(jti, signedBy string, actedOn bool) {
		t.Helper()
		if _, _, err := storage.PersistReceivedSET(ctx, ReceivedSET{JTI: jti, KeyID: signedBy, Token: "set", DeliveryMethod: DeliveryMethodPush, ReceivedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if actedOn {
			if err := storage.MarkReceivedSETActedOn(ctx, jti, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}

	set := signSETWithClaims(t, env, "kept-set", nil)
	if status, code := pushSET(t, env, sessionID, set); status != http.StatusAccepted {
		t.Fatalf("first delivery: status %d, err %q", status, code)
	}
	env.plugin.receiverService.AwaitActions()
	if !held("kept-set") {
		t.Fatal("the store does not hold the SET the receiver accepted")
	}
	if held("never-delivered") {
		t.Error("the store holds a SET that was never delivered")
	}

	// Clearing the logs is not forgetting the SET.
	env.plugin.receiverService.ClearLogs()
	if status, code := pushSET(t, env, sessionID, set); status != http.StatusAccepted || code != "" {
		t.Errorf("retransmission after the logs were cleared: status %d, err %q; want 202", status, code)
	}
	if acted := responseActionsFor(env, "kept-set"); acted != 0 {
		t.Errorf("the receiver acted %d times on a retransmitted SET after its logs were cleared", acted)
	}

	// Forgotten: acted on, and signed by a key that is not published. Kept:
	// signed by a published key, or not acted on yet.
	store("acted-on-retired-key", "retired-key", true)
	store("not-acted-on-retired-key", "retired-key", false)
	if forgotten, err := storage.ForgetReceivedSETsSignedByOtherKeys(ctx, []string{"unrelated-key", kid}); err != nil || forgotten != 1 {
		t.Fatalf("forgot %d SETs (err %v), want the 1 acted on and signed by a key that is not published", forgotten, err)
	}
	if held("acted-on-retired-key") {
		t.Error("a SET acted on and signed by a key that is not published was kept")
	}
	if !held("not-acted-on-retired-key") {
		t.Error("a SET the receiver has yet to act on was forgotten")
	}
	if !held("kept-set") {
		t.Error("a SET signed by a published key was forgotten")
	}

	// The receiver forgets them itself when it replaces its copy of the
	// JWK Set, which it does for a SET whose kid it holds no key for.
	store("acted-on-retired-key", "retired-key", true)
	unknown := signSETWithKid(t, env, "signed-by-an-unpublished-key", "unpublished-key")
	if status, code := pushSET(t, env, sessionID, unknown); status != http.StatusBadRequest || code != "invalid_key" {
		t.Fatalf("SET naming a key the JWK Set does not hold: status %d, err %q; want 400 invalid_key", status, code)
	}
	if held("acted-on-retired-key") {
		t.Error("the receiver retrieved the JWK Set and kept a SET signed by a key that is not in it")
	}
	if !held("kept-set") {
		t.Error("the receiver retrieved the JWK Set and forgot a SET signed by a key that is in it")
	}

	// With no key published, no SET can be accepted again: only those not
	// acted on are kept.
	if _, err := storage.ForgetReceivedSETsSignedByOtherKeys(ctx, nil); err != nil {
		t.Fatal(err)
	}
	pending, err := storage.ReceivedSETsNotActedOn(ctx)
	if err != nil || len(pending) != 1 || pending[0].JTI != "not-acted-on-retired-key" {
		t.Errorf("with no key published the SETs not acted on are %+v (err %v), want the one stored above", pending, err)
	}
	if held("kept-set") {
		t.Error("with no key published, a SET the receiver had acted on was kept")
	}
}

// A refusal is shown to the Looking Glass session of the delivery, with the
// error code the receiver answered with.
func TestReceiverShowsTheSessionEverySETItRefuses(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)

	for name, refusal := range map[string]struct {
		set  string
		code string
	}{
		"another audience":   {signSETWithClaims(t, env, "refused-audience", jwt.MapClaims{"aud": "https://other.example/receiver"}), "invalid_audience"},
		"no events":          {signSETWithClaims(t, env, "refused-events", jwt.MapClaims{"events": nil}), "invalid_request"},
		"an unpublished key": {signSETWithKid(t, env, "refused-key", "unpublished-key"), "invalid_key"},
	} {
		if status, code := pushSET(t, env, sessionID, refusal.set); status != http.StatusBadRequest || code != refusal.code {
			t.Fatalf("SET with %s: status %d, err %q; want 400 %s", name, status, code, refusal.code)
		}
		shown, ok := lookingGlassEvent(t, env, sessionID, "Receiver: SET refused")
		if !ok {
			t.Fatalf("SET with %s: the session was shown no refusal", name)
		}
		if shown.Data["err"] != refusal.code || fmt.Sprint(shown.Data["description"]) == "" || shown.Data["delivery_method"] != DeliveryMethodPush {
			t.Errorf("SET with %s: the session was shown %v", name, shown.Data)
		}
	}
	for _, received := range env.plugin.receiverService.GetReceivedEvents() {
		if received.Verified || received.VerifyError == "" {
			t.Errorf("the receiver's log holds %+v for a refused SET", received)
		}
	}
}

// signSETWithKid signs a session-revoked SET with the Transmitter's key and
// names kid as the key in its header.
func signSETWithKid(t *testing.T, env *ssfTestEnv, jti, kid string) string {
	t.Helper()
	key, _ := env.plugin.keySet.RSASigningKey()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": env.plugin.baseURL,
		"aud": []string{env.plugin.baseURL + "/receiver"},
		"iat": time.Now().Unix(),
		"jti": jti,
		"events": map[string]interface{}{
			EventTypeSessionRevoked: map[string]interface{}{"event_timestamp": time.Now().Unix()},
		},
	})
	token.Header["kid"] = kid
	token.Header["typ"] = "secevent+jwt"
	set, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// RFC 8417 has jti and events in every SET: Section 2.2 has jti REQUIRED, and
// Section 2 has "The "events" claim value MUST be a JSON object that contains
// at least one member." A JWT without them does not parse as a SET (RFC 8935
// Section 2), so the built-in receiver refuses it with invalid_request and
// does not act on it.
func TestPushedJWTWithoutTheClaimsOfASETIsRefused(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)
	payload := map[string]interface{}{"event_timestamp": time.Now().Unix()}
	actions := len(env.plugin.receiverService.GetResponseActions())

	for name, with := range map[string]jwt.MapClaims{
		"no jti":                               {"jti": nil},
		"an empty jti":                         {"jti": ""},
		"a jti that is a number":               {"jti": 7},
		"a jti that is an array":               {"jti": []string{"a"}},
		"no events":                            {"events": nil},
		"events with no member":                {"events": map[string]interface{}{}},
		"events that is an array":              {"events": []interface{}{payload}},
		"events that is a string":              {"events": EventTypeSessionRevoked},
		"an event identifier that is no URI":   {"events": map[string]interface{}{"session-revoked": payload}},
		"an event payload that is a string":    {"events": map[string]interface{}{EventTypeSessionRevoked: "revoked"}},
		"an event payload that is an array":    {"events": map[string]interface{}{EventTypeSessionRevoked: []interface{}{}}},
		"one event payload that is not object": {"events": map[string]interface{}{EventTypeSessionRevoked: payload, EventTypeCredentialChange: 1}},
	} {
		set := signSETWithClaims(t, env, "required "+name, with)
		if status, code := pushSET(t, env, sessionID, set); status != http.StatusBadRequest || code != "invalid_request" {
			t.Errorf("JWT with %s: status %d, err %q; want 400 invalid_request", name, status, code)
		}
	}
	if now := len(env.plugin.receiverService.GetResponseActions()); now != actions {
		t.Errorf("the receiver recorded %d response actions for JWTs that are not SETs", now-actions)
	}

	// RFC 8417 Section 2.2: "The JSON object MAY be an empty object". An
	// event identifier is any URI, a URN included.
	for name, events := range map[string]interface{}{
		"an empty event payload":        map[string]interface{}{EventTypeSessionRevoked: map[string]interface{}{}},
		"a URN as the event identifier": map[string]interface{}{"urn:example:event:unknown": map[string]interface{}{}},
	} {
		set := signSETWithClaims(t, env, "required "+name, jwt.MapClaims{"events": events})
		if status, code := pushSET(t, env, sessionID, set); status != http.StatusAccepted {
			t.Errorf("SET with %s: status %d, err %q; want 202", name, status, code)
		}
	}
}

// RFC 8936 Section 2.4: "SET Recipients SHOULD acknowledge receipt before
// taking any local actions based on the SETs to avoid unnecessary delay in
// acknowledgement, where possible." The state of a session's RP is kept by
// the built-in receiver, which acts on a polled SET once the Receiver that
// polls has acknowledged it, and never on one it reported in "setErrs".
func TestPolledSETIsActedOnOnceItIsAcknowledged(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	// Listing the subjects gives the session its demo subjects and their
	// state, as the lab does before it fires an event.
	if status, body := env.doJSON(t, http.MethodGet, "/ssf/subjects", sessionID, nil); status != http.StatusOK {
		t.Fatalf("subjects %d: %s", status, body)
	}
	streamID := pollStreamWithHeldSET(t, env, sessionID)
	enabled := func() bool {
		t.Helper()
		status, body := env.doJSON(t, http.MethodGet, "/ssf/security-state/alice@example.com", sessionID, nil)
		var state UserSecurityState
		if err := json.Unmarshal(body, &state); status != http.StatusOK || err != nil {
			t.Fatalf("security state %d: %s (%v)", status, body, err)
		}
		return state.AccountEnabled
	}
	// The event is also transmitted over the default stream, which is no
	// session's: what the receiver does with that SET is not this session's.
	sessionActions := func(jti string) (count int) {
		for _, action := range env.plugin.receiverService.GetResponseActions() {
			if action.SessionID == sessionID && (jti == "" || action.EventID == jti) {
				count++
			}
		}
		return count
	}
	poll := func(body map[string]any) {
		t.Helper()
		if status, response := env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, body); status != http.StatusOK {
			t.Fatalf("poll %d: %s", status, response)
		}
	}

	var refused string
	for jti := range pollSETs(t, env, sessionID, streamID) {
		refused = jti
	}
	if refused == "" {
		t.Fatal("the poll returned no SET")
	}
	if !enabled() || sessionActions("") != 0 {
		t.Fatal("the receiver acted on a polled SET that has not been acknowledged")
	}
	if _, received := lookingGlassEvent(t, env, sessionID, "Receiver: SET received"); received {
		t.Error("the built-in receiver was given a polled SET before its acknowledgement")
	}

	// The Receiver reports an error for the SET: it is never acted on.
	poll(map[string]any{
		"maxEvents": 0, "returnImmediately": true,
		"setErrs": map[string]any{refused: map[string]string{"err": "invalid_key", "description": "refused by the test"}},
	})
	if !enabled() || sessionActions("") != 0 {
		t.Fatal("the receiver acted on a SET the Receiver reported in setErrs")
	}

	// A second SET is acknowledged: it is acted on, by poll.
	acknowledged := fireAccountDisabled(t, env, sessionID)
	if sets := pollSETs(t, env, sessionID, streamID); sets[acknowledged] == "" {
		t.Fatalf("the poll did not return the SET %s: %v", acknowledged, sets)
	}
	if !enabled() {
		t.Fatal("the receiver acted on the second SET before its acknowledgement")
	}
	poll(map[string]any{"maxEvents": 0, "returnImmediately": true, "ack": []string{acknowledged}})
	if enabled() || sessionActions(acknowledged) == 0 {
		t.Fatal("the receiver did not act on the SET the Receiver acknowledged")
	}
	if sessionActions(refused) != 0 {
		t.Error("the receiver acted on the SET reported in setErrs")
	}

	// Acknowledging it again changes nothing: the Transmitter no longer
	// holds the SET.
	actions := sessionActions("")
	poll(map[string]any{"maxEvents": 0, "returnImmediately": true, "ack": []string{acknowledged}})
	if now := sessionActions(""); now != actions {
		t.Errorf("a second acknowledgement of the SET was acted on: %d actions, then %d", actions, now)
	}

	methods := map[string]string{}
	for _, received := range env.plugin.receiverService.GetReceivedEvents() {
		methods[received.ID] = received.DeliveryMethod
	}
	if methods[acknowledged] != DeliveryMethodPoll {
		t.Errorf("the receiver recorded the delivery methods %v, want %s for the polled SET", methods, DeliveryMethodPoll)
	}
	for title, reference := range map[string]string{
		"Receiver: SET received":             "RFC 8936 Section 2",
		"Receiver: SET validated and stored": "RFC 8936 Section 2",
		"Receiver: SET processed":            "RFC 8936 Section 2.4",
	} {
		shown, ok := lookingGlassEvent(t, env, sessionID, title)
		if !ok || shown.Data["delivery_method"] != DeliveryMethodPoll || len(shown.Annotations) == 0 || shown.Annotations[0].Reference != reference {
			t.Errorf("%q for the polled SET: shown %v, data %v, annotations %+v; want reference %s", title, ok, shown.Data, shown.Annotations, reference)
		}
	}
}

// The built-in receiver records that a pushed SET arrived by
// "urn:ietf:rfc:8935", in its log and in what it shows the session.
func TestReceiverRecordsThatASETWasPushed(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)

	if status, code := pushSET(t, env, sessionID, signSETWithClaims(t, env, "delivered-by-push", nil)); status != http.StatusAccepted {
		t.Fatalf("pushed SET: status %d, err %q", status, code)
	}
	for _, received := range env.plugin.receiverService.GetReceivedEvents() {
		if received.ID == "delivered-by-push" && received.DeliveryMethod != DeliveryMethodPush {
			t.Errorf("the receiver recorded the delivery method %q for a pushed SET", received.DeliveryMethod)
		}
	}
	for title, reference := range map[string]string{
		"Receiver: SET received":             "RFC 8935 Section 2",
		"Receiver: SET validated and stored": "RFC 8935 Section 2",
		"Receiver: SET processed":            "RFC 8935 Section 2",
	} {
		shown, ok := lookingGlassEvent(t, env, sessionID, title)
		if !ok || shown.Data["delivery_method"] != DeliveryMethodPush || len(shown.Annotations) == 0 || shown.Annotations[0].Reference != reference {
			t.Errorf("%q for the pushed SET: shown %v, data %v, annotations %+v; want reference %s", title, ok, shown.Data, shown.Annotations, reference)
		}
	}
}

// RFC 8417 Section 2.2 has iat in every SET ("This claim is REQUIRED."), and
// RFC 7519 Section 4.1.6 has it a number. Neither gives a SET an age after
// which it is not accepted: a SET held for a paused stream (OpenID SSF 1.0
// Section 8.1.2.1) or retransmitted (RFC 8935 Section 2) arrives long after
// it was issued, and the built-in receiver accepts it and acts on it.
func TestSETIssuedAtIsRequiredAndItsAgeIsNotLimited(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)

	for i, age := range []time.Duration{0, 6 * time.Minute, 26 * time.Hour, 400 * 24 * time.Hour} {
		jti := fmt.Sprintf("issued-%d", i)
		set := signSETWithClaims(t, env, jti, jwt.MapClaims{"iat": time.Now().Add(-age).Unix()})
		if status, code := pushSET(t, env, sessionID, set); status != http.StatusAccepted {
			t.Errorf("SET issued %s ago: status %d, err %q; want 202", age, status, code)
			continue
		}
		if responseActionsFor(env, jti) == 0 {
			t.Errorf("SET issued %s ago: the receiver accepted it and recorded no response action", age)
		}
	}

	for name, iat := range map[string]interface{}{
		"no iat":                  nil,
		"an iat that is a string": "2026-12-24T00:00:00Z",
		"an iat in a string":      fmt.Sprint(time.Now().Unix()),
		"an iat that is true":     true,
		"an iat that is an array": []int64{time.Now().Unix()},
	} {
		jti := "issued-at " + name
		set := signSETWithClaims(t, env, jti, jwt.MapClaims{"iat": iat})
		if status, code := pushSET(t, env, sessionID, set); status != http.StatusBadRequest || code != "invalid_request" {
			t.Errorf("SET with %s: status %d, err %q; want 400 invalid_request", name, status, code)
		}
		if responseActionsFor(env, jti) != 0 {
			t.Errorf("SET with %s: the receiver acted on it", name)
		}
	}
}

// pushSignedSET signs a SET with the Transmitter's key, naming issuer and
// audience, and pushes it to the built-in receiver. It returns the status and
// the err member of the response.
func pushSignedSET(t *testing.T, env *ssfTestEnv, sessionID, issuer string, audience []string, jti string) (int, string) {
	t.Helper()
	set, err := NewSETEncoder(issuer, env.plugin.keySet).Encode(SecurityEvent{
		EventType:      EventTypeSessionRevoked,
		Subject:        SubjectIdentifier{Format: SubjectFormatEmail, Email: "alice@example.com"},
		EventTimestamp: time.Now(),
	}, audience, jti)
	if err != nil {
		t.Fatal(err)
	}
	return pushSET(t, env, sessionID, set)
}

// pushSET pushes set to the built-in receiver and returns the status and the
// err member of the response.
func pushSET(t *testing.T, env *ssfTestEnv, sessionID, set string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, env.server.URL+"/ssf/receiver/push", strings.NewReader(set))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/secevent+jwt")
	req.Header.Set("Authorization", "Bearer "+env.plugin.receiverToken)
	req.Header.Set(lookingGlassSessionHeader, sessionID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var refused struct {
		Err string `json:"err"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&refused)
	return resp.StatusCode, refused.Err
}

// RFC 8935 Section 2.3: "The response MUST include a "Content-Language" header
// field whose value indicates the language of the error descriptions included
// in the response body."
func TestRefusedPushStatesTheLanguageOfItsDescription(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)

	push := func(authorization, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, env.server.URL+"/ssf/receiver/push", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/secevent+jwt")
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		req.Header.Set(lookingGlassSessionHeader, sessionID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	token := "Bearer " + env.plugin.receiverToken
	for _, tc := range []struct {
		name    string
		resp    *http.Response
		wantErr string
	}{
		{"a JWT that is not a SET", push(token, signSETWithClaims(t, env, "no-events", map[string]interface{}{"events": nil})), "invalid_request"},
		{"a body that is not a JWT", push(token, "not-a-jwt"), "invalid_request"},
		{"a push with another token", push(token+"x", signSETWithClaims(t, env, "another-token", nil)), "authentication_failed"},
		{"a push with a token prefix", push(token[:len(token)-1], signSETWithClaims(t, env, "token-prefix", nil)), "authentication_failed"},
		{"a push with no token", push("", signSETWithClaims(t, env, "no-token", nil)), "authentication_failed"},
	} {
		name, resp := tc.name, tc.resp
		var refused struct {
			Err         string `json:"err"`
			Description string `json:"description"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&refused); err != nil || refused.Err != tc.wantErr || refused.Description == "" {
			t.Errorf("%s: status %d with err %q and description %q (%v), want a SET error response with err %q", name, resp.StatusCode, refused.Err, refused.Description, err, tc.wantErr)
		}
		// RFC 8935 Section 2.3 has an error "parsing, validating, or
		// authenticating a SET" answered with 400.
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s was answered %d, want 400", name, resp.StatusCode)
		}
		if language := resp.Header.Get("Content-Language"); language != "en" {
			t.Errorf("%s: Content-Language is %q, want en", name, language)
		}
		if contentType := resp.Header.Get("Content-Type"); contentType != "application/json" {
			t.Errorf("%s: Content-Type is %q, want application/json", name, contentType)
		}
	}
}

// The built-in receiver takes a SET only from its Transmitter. OpenID SSF 1.0
// Section 7.2.4 has the issuer in the Transmitter Configuration Metadata
// identical to the iss of that Transmitter's SETs, so a SET the Transmitter's
// key signed that names any other issuer is refused with invalid_issuer (RFC
// 8935 Section 2.4), and one that names the Transmitter is accepted.
func TestPushedSETNamingAnotherIssuerIsRefused(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)
	audience := []string{env.plugin.baseURL + "/receiver"}

	for i, issuer := range []string{
		"https://other.example.com",
		env.plugin.baseURL + "/",
		env.plugin.baseURL + "/ssf",
		strings.ToUpper(env.plugin.baseURL),
	} {
		status, code := pushSignedSET(t, env, sessionID, issuer, audience, fmt.Sprintf("another-issuer-%d", i))
		if status != http.StatusBadRequest || code != "invalid_issuer" {
			t.Errorf("SET with iss %q: status %d, err %q; want 400 invalid_issuer", issuer, status, code)
		}
	}

	if status, code := pushSignedSET(t, env, sessionID, env.plugin.baseURL, audience, "the-transmitters-issuer"); status != http.StatusAccepted {
		t.Errorf("SET with the Transmitter's iss: status %d, err %q; want 202", status, code)
	}
}

// RFC 8935 Section 2 has the SET Recipient validate that "The SET Recipient
// is identified as an intended audience of the SET." The built-in receiver is
// identified by the Transmitter's Issuer followed by /receiver, so a SET for
// any other audience is refused with invalid_audience (RFC 8935 Section 2.4),
// and one whose aud holds the identifier among others is accepted.
func TestPushedSETForAnotherAudienceIsRefused(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)
	receiver := env.plugin.baseURL + "/receiver"

	for i, audience := range [][]string{
		{"https://other.example.com/receiver"},
		{env.plugin.baseURL},
		{receiver + "/"},
		{strings.ToUpper(receiver)},
		{"https://one.example.com", "https://two.example.com"},
	} {
		status, code := pushSignedSET(t, env, sessionID, env.plugin.baseURL, audience, fmt.Sprintf("another-audience-%d", i))
		if status != http.StatusBadRequest || code != "invalid_audience" {
			t.Errorf("SET with aud %q: status %d, err %q; want 400 invalid_audience", audience, status, code)
		}
	}

	for i, audience := range [][]string{
		{receiver},
		{"https://other.example.com/receiver", receiver},
	} {
		status, code := pushSignedSET(t, env, sessionID, env.plugin.baseURL, audience, fmt.Sprintf("this-audience-%d", i))
		if status != http.StatusAccepted {
			t.Errorf("SET with aud %q: status %d, err %q; want 202", audience, status, code)
		}
	}
}

// transmitterStub serves what a Transmitter gives a Receiver, so a test can
// hand the built-in receiver a Transmitter that answers as the test says.
type transmitterStub struct {
	t        *testing.T
	server   *httptest.Server
	issuer   string
	keySet   *crypto.KeySet
	metadata func() (int, interface{})
	streams  func() (int, interface{})
	// requests holds "path session" for each request, in the order received,
	// and methods the method of each.
	requests []string
	methods  []string
}

// startTransmitterStub starts a stub whose Issuer is its origin followed by
// issuerPath. Its metadata names the JWK Set at /keys/set.json and the
// Configuration Endpoint at /streams, and it lists one stream of the built-in
// receiver, until the test replaces metadata or streams.
func startTransmitterStub(t *testing.T, issuerPath string) *transmitterStub {
	t.Helper()
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	stub := &transmitterStub{t: t, keySet: keySet}
	stub.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stub.requests = append(stub.requests, strings.TrimSpace(r.URL.Path+" "+r.Header.Get(lookingGlassSessionHeader)))
		stub.methods = append(stub.methods, r.Method)
		status, document := http.StatusNotFound, interface{}(map[string]string{"error": "not found"})
		switch r.URL.Path {
		case "/.well-known/ssf-configuration" + issuerPath:
			status, document = stub.metadata()
		case "/keys/set.json":
			status, document = http.StatusOK, keySet.PublicJWKS()
		case "/streams":
			status, document = stub.streams()
		case "/moved":
			w.Header().Set("Location", stub.server.URL+"/.well-known/ssf-configuration"+issuerPath)
			w.WriteHeader(http.StatusFound)
			return
		}
		writeJSON(w, status, document)
	}))
	t.Cleanup(stub.server.Close)
	stub.issuer = stub.server.URL + issuerPath
	stub.metadata = func() (int, interface{}) {
		return http.StatusOK, map[string]interface{}{
			"issuer":                 stub.issuer,
			"jwks_uri":               stub.server.URL + "/keys/set.json",
			"configuration_endpoint": stub.server.URL + "/streams",
		}
	}
	stub.streams = func() (int, interface{}) {
		return http.StatusOK, []map[string]interface{}{{
			"stream_id": "stream-1",
			"iss":       stub.issuer,
			"aud":       []string{stub.issuer + "/receiver"},
		}}
	}
	return stub
}

// push signs a SET with the stub's key, naming issuer and audience, and gives
// it to a new built-in receiver whose Transmitter is the stub. It returns the
// status, the err member of the response, and the response body.
func (s *transmitterStub) push(sessionID, issuer string, audience []string) (int, string, string) {
	s.t.Helper()
	set, err := NewSETEncoder(issuer, s.keySet).Encode(SecurityEvent{
		EventType:      EventTypeSessionRevoked,
		Subject:        SubjectIdentifier{Format: SubjectFormatEmail, Email: "alice@example.com"},
		EventTimestamp: time.Now(),
	}, audience, fmt.Sprintf("stub-set-%d", len(s.requests)))
	if err != nil {
		s.t.Fatal(err)
	}
	processed, err := NewStorage(s.t.TempDir())
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { _ = processed.Close() })
	receiver := NewReceiverService(0, s.issuer, "stub-receiver-token", nil, processed)
	req := httptest.NewRequest(http.MethodPost, "/ssf/push", strings.NewReader(set))
	req.Header.Set("Content-Type", "application/secevent+jwt")
	req.Header.Set("Authorization", "Bearer stub-receiver-token")
	if sessionID != "" {
		req.Header.Set(lookingGlassSessionHeader, sessionID)
	}
	recorder := httptest.NewRecorder()
	receiver.handlePush(recorder, req)
	body := recorder.Body.String()
	var refused struct {
		Err string `json:"err"`
	}
	_ = json.Unmarshal([]byte(body), &refused)
	return recorder.Code, refused.Err, body
}

// OpenID SSF 1.0 Section 7.2 has a Receiver retrieve the Transmitter
// Configuration Metadata from the Issuer, at the path formed by inserting
// "/.well-known/ssf-configuration" between the host and the path, and Section
// 4.1.4 has it obtain the signature key through the metadata's jwks_uri.
// Section 7.2.1: "A Transmitter Configuration Document MUST be queried using
// an HTTP "GET" request at the previously specified path." The built-in
// receiver requests that path with GET, takes the JWK Set and the
// Configuration Endpoint from the metadata, and reads its streams as the
// Looking Glass session the delivery names.
func TestReceiverUsesTheTransmitterConfigurationMetadata(t *testing.T) {
	for _, issuerPath := range []string{"", "/tenant"} {
		stub := startTransmitterStub(t, issuerPath)
		// A SET for another audience is refused only after its issuer, its
		// signature and the receiver's streams have been validated.
		status, code, body := stub.push("session-1", stub.issuer, []string{"https://other.example.com/receiver"})
		if status != http.StatusBadRequest || code != "invalid_audience" {
			t.Errorf("Issuer path %q: status %d, err %q, body %s; want 400 invalid_audience", issuerPath, status, code, body)
		}
		want := []string{"/.well-known/ssf-configuration" + issuerPath, "/keys/set.json", "/streams session-1"}
		if strings.Join(stub.requests, ", ") != strings.Join(want, ", ") {
			t.Errorf("Issuer path %q: the receiver requested %q, want %q", issuerPath, stub.requests, want)
		}
		if len(stub.methods) == 0 || stub.methods[0] != http.MethodGet {
			t.Errorf("Issuer path %q: the receiver queried the Transmitter Configuration Document with %q, want one GET", issuerPath, stub.methods)
		}
	}

	// A delivery that names no session is read for with no session named.
	stub := startTransmitterStub(t, "")
	stub.push("", stub.issuer, []string{"https://other.example.com/receiver"})
	if last := stub.requests[len(stub.requests)-1]; last != "/streams" {
		t.Errorf("without a session the receiver's last request was %q, want /streams", last)
	}
}

// The built-in receiver validates a SET against data it obtained from its
// Transmitter and validated: the metadata (OpenID SSF 1.0 Section 7.2.4) and
// the Stream Configuration data (Section 8.1.1.2). When it cannot obtain
// them, it aborts, uses none of what failed, and answers the push with 503
// and no SET error code (RFC 8935 Section 2.3), since it found nothing wrong
// with the SET.
func TestReceiverDoesNotValidateASETWithoutValidatedTransmitterData(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the receiver sent a request to an origin other than its Issuer's")
	}))
	t.Cleanup(elsewhere.Close)

	cases := []struct {
		name string
		// arrange changes what the stub answers.
		arrange func(stub *transmitterStub)
		// requests is what the receiver may request before it aborts.
		requests []string
	}{
		{"the metadata names another issuer", func(stub *transmitterStub) {
			stub.metadata = func() (int, interface{}) {
				return http.StatusOK, map[string]interface{}{"issuer": "https://other.example.com", "jwks_uri": stub.server.URL + "/keys/set.json", "configuration_endpoint": stub.server.URL + "/streams"}
			}
		}, []string{"/.well-known/ssf-configuration"}},
		{"the metadata names the Issuer with a trailing slash", func(stub *transmitterStub) {
			stub.metadata = func() (int, interface{}) {
				return http.StatusOK, map[string]interface{}{"issuer": stub.issuer + "/", "jwks_uri": stub.server.URL + "/keys/set.json", "configuration_endpoint": stub.server.URL + "/streams"}
			}
		}, []string{"/.well-known/ssf-configuration"}},
		{"the metadata names no issuer", func(stub *transmitterStub) {
			stub.metadata = func() (int, interface{}) {
				return http.StatusOK, map[string]interface{}{"jwks_uri": stub.server.URL + "/keys/set.json", "configuration_endpoint": stub.server.URL + "/streams"}
			}
		}, []string{"/.well-known/ssf-configuration"}},
		{"the metadata is not a JSON object", func(stub *transmitterStub) {
			stub.metadata = func() (int, interface{}) { return http.StatusOK, []string{stub.issuer} }
		}, []string{"/.well-known/ssf-configuration"}},
		{"the metadata request is answered 404", func(stub *transmitterStub) {
			stub.metadata = func() (int, interface{}) { return http.StatusNotFound, map[string]string{"error": "not found"} }
		}, []string{"/.well-known/ssf-configuration"}},
		{"the metadata names no jwks_uri", func(stub *transmitterStub) {
			stub.metadata = func() (int, interface{}) {
				return http.StatusOK, map[string]interface{}{"issuer": stub.issuer, "configuration_endpoint": stub.server.URL + "/streams"}
			}
		}, []string{"/.well-known/ssf-configuration"}},
		{"the metadata names a jwks_uri on another origin", func(stub *transmitterStub) {
			stub.metadata = func() (int, interface{}) {
				return http.StatusOK, map[string]interface{}{"issuer": stub.issuer, "jwks_uri": elsewhere.URL + "/keys/set.json", "configuration_endpoint": stub.server.URL + "/streams"}
			}
		}, []string{"/.well-known/ssf-configuration"}},
		{"the jwks_uri redirects", func(stub *transmitterStub) {
			stub.metadata = func() (int, interface{}) {
				return http.StatusOK, map[string]interface{}{"issuer": stub.issuer, "jwks_uri": stub.server.URL + "/moved", "configuration_endpoint": stub.server.URL + "/streams"}
			}
		}, []string{"/.well-known/ssf-configuration", "/moved"}},
		{"the metadata names no configuration_endpoint", func(stub *transmitterStub) {
			stub.metadata = func() (int, interface{}) {
				return http.StatusOK, map[string]interface{}{"issuer": stub.issuer, "jwks_uri": stub.server.URL + "/keys/set.json"}
			}
		}, []string{"/.well-known/ssf-configuration", "/keys/set.json"}},
		{"the metadata names a configuration_endpoint on another origin", func(stub *transmitterStub) {
			stub.metadata = func() (int, interface{}) {
				return http.StatusOK, map[string]interface{}{"issuer": stub.issuer, "jwks_uri": stub.server.URL + "/keys/set.json", "configuration_endpoint": elsewhere.URL + "/streams"}
			}
		}, []string{"/.well-known/ssf-configuration", "/keys/set.json"}},
		{"the stream configurations are refused with 401", func(stub *transmitterStub) {
			stub.streams = func() (int, interface{}) { return http.StatusUnauthorized, map[string]string{"error": "invalid_token"} }
		}, []string{"/.well-known/ssf-configuration", "/keys/set.json", "/streams session-1"}},
		{"the response is not a list of stream configurations", func(stub *transmitterStub) {
			stub.streams = func() (int, interface{}) { return http.StatusOK, map[string]string{"stream_id": "stream-1"} }
		}, []string{"/.well-known/ssf-configuration", "/keys/set.json", "/streams session-1"}},
		{"a stream configuration names another iss", func(stub *transmitterStub) {
			stub.streams = func() (int, interface{}) {
				return http.StatusOK, []map[string]interface{}{
					{"stream_id": "stream-1", "iss": stub.issuer, "aud": stub.issuer + "/receiver"},
					{"stream_id": "stream-2", "iss": "https://other.example.com", "aud": stub.issuer + "/receiver"},
				}
			}
		}, []string{"/.well-known/ssf-configuration", "/keys/set.json", "/streams session-1"}},
		{"a stream configuration names no iss", func(stub *transmitterStub) {
			stub.streams = func() (int, interface{}) {
				return http.StatusOK, []map[string]interface{}{{"stream_id": "stream-1", "aud": stub.issuer + "/receiver"}}
			}
		}, []string{"/.well-known/ssf-configuration", "/keys/set.json", "/streams session-1"}},
	}
	for _, tc := range cases {
		stub := startTransmitterStub(t, "")
		tc.arrange(stub)
		status, code, body := stub.push("session-1", stub.issuer, []string{stub.issuer + "/receiver"})
		if status != http.StatusServiceUnavailable || code != "" {
			t.Errorf("%s: status %d, err %q, body %s; want 503 and no err", tc.name, status, code, body)
		}
		if strings.Join(stub.requests, ", ") != strings.Join(tc.requests, ", ") {
			t.Errorf("%s: the receiver requested %q, want %q", tc.name, stub.requests, tc.requests)
		}
	}
}

// OpenID SSF 1.0 Section 4.1.6: "Receivers MUST validate that this claim
// matches the "iss" in the Stream Configuration data, as well as the Issuer
// from which the Receiver requested the Transmitter Configuration data." The
// built-in receiver refuses a SET with invalid_issuer when its iss is not the
// Issuer, before it reads its streams, and with access_denied when the
// Transmitter lists no stream of the receiver that the SET could have been
// sent on (RFC 8935 Section 2.4).
func TestReceiverComparesTheSETIssuerWithItsStreamConfiguration(t *testing.T) {
	stub := startTransmitterStub(t, "")
	status, code, body := stub.push("session-1", "https://other.example.com", []string{stub.issuer + "/receiver"})
	if status != http.StatusBadRequest || code != "invalid_issuer" {
		t.Errorf("SET naming another issuer: status %d, err %q, body %s; want 400 invalid_issuer", status, code, body)
	}
	if want := "/.well-known/ssf-configuration, /keys/set.json"; strings.Join(stub.requests, ", ") != want {
		t.Errorf("for a SET naming another issuer the receiver requested %q, want %q", stub.requests, want)
	}

	for name, streams := range map[string]interface{}{
		"no stream": []map[string]interface{}{},
		"a stream of another Receiver": []map[string]interface{}{
			{"stream_id": "stream-9", "iss": "", "aud": []string{"https://other.example.com/receiver"}},
		},
	} {
		stub := startTransmitterStub(t, "")
		listed := streams
		if name == "a stream of another Receiver" {
			listed.([]map[string]interface{})[0]["iss"] = stub.issuer
		}
		stub.streams = func() (int, interface{}) { return http.StatusOK, listed }
		status, code, body := stub.push("session-1", stub.issuer, []string{stub.issuer + "/receiver"})
		if status != http.StatusBadRequest || code != "access_denied" {
			t.Errorf("%s listed: status %d, err %q, body %s; want 400 access_denied", name, status, code, body)
		}
	}

	// The comparison itself, with Stream Configuration data that names another
	// iss than the Issuer. validateStreamConfigurations returns no such data,
	// so only the function can be given it.
	issuer := "https://transmitter.example.com"
	matching := []streamConfiguration{{StreamID: "stream-1", Issuer: issuer}}
	differing := []streamConfiguration{{StreamID: "stream-1", Issuer: issuer}, {StreamID: "stream-2", Issuer: issuer + "/"}}
	for _, tc := range []struct {
		name    string
		iss     interface{}
		streams []streamConfiguration
		code    string
	}{
		{"the Issuer and the iss of each stream", issuer, matching, ""},
		{"the Issuer, before the streams are read", issuer, nil, ""},
		{"another issuer", "https://other.example.com", matching, "invalid_issuer"},
		{"the Issuer in another case", strings.ToUpper(issuer), matching, "invalid_issuer"},
		{"an iss that one stream's configuration does not have", issuer, differing, "invalid_issuer"},
		{"no iss", nil, matching, "invalid_issuer"},
		{"an iss that is not a string", []interface{}{issuer}, matching, "invalid_issuer"},
	} {
		code, violation := setIssuerViolation(tc.iss, issuer, tc.streams)
		if code != tc.code || (violation == "") != (tc.code == "") {
			t.Errorf("SET with %s: err %q, violation %q; want err %q", tc.name, code, violation, tc.code)
		}
	}
}

// OpenID SSF 1.0 Section 7.2.1: "If the Issuer value contains a path
// component, any terminating "/" MUST be removed before inserting
// "/.well-known/ssf-configuration" between the host component and the path
// component."
func TestTransmitterConfigurationURL(t *testing.T) {
	for issuer, want := range map[string]string{
		"https://tr.example.com":             "https://tr.example.com/.well-known/ssf-configuration",
		"https://tr.example.com/":            "https://tr.example.com/.well-known/ssf-configuration",
		"https://tr.example.com/issuer1":     "https://tr.example.com/.well-known/ssf-configuration/issuer1",
		"https://tr.example.com/issuer1/":    "https://tr.example.com/.well-known/ssf-configuration/issuer1",
		"https://tr.example.com/issuer1//":   "https://tr.example.com/.well-known/ssf-configuration/issuer1",
		"https://tr.example.com//":           "https://tr.example.com/.well-known/ssf-configuration",
		"https://tr.example.com/a//b/":       "https://tr.example.com/.well-known/ssf-configuration/a//b",
		"https://tr.example.com/a/b":         "https://tr.example.com/.well-known/ssf-configuration/a/b",
		"http://localhost:8080":              "http://localhost:8080/.well-known/ssf-configuration",
		"https://TR.example.com:8443/Tenant": "https://TR.example.com:8443/.well-known/ssf-configuration/Tenant",
	} {
		if got, err := transmitterConfigurationURL(issuer); err != nil || got != want {
			t.Errorf("Issuer %q: %q, %v; want %q", issuer, got, err, want)
		}
	}
	for _, issuer := range []string{
		"", "tr.example.com", "/issuer1", "ftp://tr.example.com", "https://", "https://tr.example.com?tenant=1",
		"https://tr.example.com/issuer1#fragment", "https://user@tr.example.com",
	} {
		if got, err := transmitterConfigurationURL(issuer); err == nil {
			t.Errorf("%q is not an Issuer, and the URL %q was formed from it", issuer, got)
		}
	}
}

// A Looking Glass session whose Receiver has no stream with the Transmitter
// is sent no SET by it, so the built-in receiver refuses one pushed for that
// session with access_denied, and takes it once the session has a stream. The
// session sees each request the receiver made and what it validated.
func TestReceiverReadsTheStreamsOfTheSessionADeliveryNames(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	audience := []string{env.plugin.baseURL + "/receiver"}

	if status, code := pushSignedSET(t, env, sessionID, env.plugin.baseURL, audience, "before-the-stream"); status != http.StatusBadRequest || code != "access_denied" {
		t.Errorf("SET for a session with no stream: status %d, err %q; want 400 access_denied", status, code)
	}
	env.sessionStreamID(t, sessionID)
	if status, code := pushSignedSET(t, env, sessionID, env.plugin.baseURL, audience, "after-the-stream"); status != http.StatusAccepted {
		t.Errorf("SET for a session with a stream: status %d, err %q; want 202", status, code)
	}

	events := env.events(t, sessionID)
	titles := map[string]bool{}
	for _, ev := range events {
		titles[ev.Title] = true
	}
	for _, title := range []string{
		"Receiver: Transmitter Configuration Metadata validated",
		"Receiver: SET iss matches the Stream Configuration data and the Issuer",
	} {
		if !titles[title] {
			t.Errorf("the session has no %q event", title)
		}
	}
	requested := map[string]bool{}
	for _, ev := range events {
		if exchange, ok := ev.Data["exchange"].(lookingglass.CapturedExchange); ok {
			requested[exchange.Request.URL] = true
		}
	}
	for _, target := range []string{
		env.plugin.baseURL + "/.well-known/ssf-configuration",
		env.plugin.baseURL + "/ssf/jwks",
		env.plugin.baseURL + "/ssf/stream",
	} {
		if !requested[target] {
			t.Errorf("the session has no exchange for the receiver's request to %s; it has %v", target, requested)
		}
	}
}

// OpenID SSF 1.0 Section 4.1.3 lists what keeps a SET from being taken for
// another kind of JWT: explicit typing, no sub and no exp. The built-in
// receiver refuses a JWT that the Transmitter's key signed and that breaks one
// of them with invalid_request (RFC 8935 Section 2.4), and it refuses a SET
// whose nbf is still ahead (RFC 7519 Section 4.1.5). A typ that names the
// application/secevent+jwt media type in another spelling is the same type
// (RFC 7515 Section 4.1.9).
func TestPushedJWTOutsideTheSETProfileIsRefused(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)
	key, kid := env.plugin.keySet.RSASigningKey()
	serial := 0

	// sign makes a JWT with the claims the Transmitter gives a session-revoked
	// SET, the typ given (none when typ is nil) and the claims of extra.
	sign := func(typ interface{}, extra jwt.MapClaims) string {
		serial++
		claims := jwt.MapClaims{
			"iss": env.plugin.baseURL,
			"aud": []string{env.plugin.baseURL + "/receiver"},
			"iat": time.Now().Unix(),
			"jti": fmt.Sprintf("set-profile-%d", serial),
			"sub_id": map[string]string{
				"format": SubjectFormatEmail,
				"email":  "alice@example.com",
			},
			"events": map[string]interface{}{
				EventTypeSessionRevoked: map[string]interface{}{"event_timestamp": time.Now().Unix()},
			},
		}
		for name, value := range extra {
			claims[name] = value
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = kid
		if typ == nil {
			delete(token.Header, "typ")
		} else {
			token.Header["typ"] = typ
		}
		set, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return set
	}

	ahead := time.Now().Add(time.Hour).Unix()
	behind := time.Now().Add(-time.Hour).Unix()

	for _, refused := range []struct {
		name  string
		typ   interface{}
		extra jwt.MapClaims
	}{
		{"typ JWT", "JWT", nil},
		{"no typ", nil, nil},
		{"typ that is not a string", 7, nil},
		{"typ secevent", "secevent", nil},
		{"typ of another media type tree", "text/secevent+jwt", nil},
		{"typ with a parameter", "secevent+jwt;v=1", nil},
		{"exp ahead", "secevent+jwt", jwt.MapClaims{"exp": ahead}},
		{"exp behind", "secevent+jwt", jwt.MapClaims{"exp": behind}},
		{"sub", "secevent+jwt", jwt.MapClaims{"sub": "alice@example.com"}},
		{"nbf ahead", "secevent+jwt", jwt.MapClaims{"nbf": ahead}},
		{"nbf that is not a number", "secevent+jwt", jwt.MapClaims{"nbf": "soon"}},
	} {
		status, code := pushSET(t, env, sessionID, sign(refused.typ, refused.extra))
		if status != http.StatusBadRequest || code != "invalid_request" {
			t.Errorf("JWT with %s: status %d, err %q; want 400 invalid_request", refused.name, status, code)
		}
	}

	for _, accepted := range []struct {
		name  string
		typ   interface{}
		extra jwt.MapClaims
	}{
		{"typ secevent+jwt", "secevent+jwt", nil},
		{"typ application/secevent+jwt", "application/secevent+jwt", nil},
		{"typ SECEVENT+JWT", "SECEVENT+JWT", nil},
		{"nbf behind", "secevent+jwt", jwt.MapClaims{"nbf": behind}},
	} {
		status, code := pushSET(t, env, sessionID, sign(accepted.typ, accepted.extra))
		if status != http.StatusAccepted {
			t.Errorf("SET with %s: status %d, err %q; want 202", accepted.name, status, code)
		}
	}
}

func TestStreamCRUD(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	streamID := env.sessionStreamID(t, sessionID)

	status, body := env.doJSON(t, http.MethodGet, "/ssf/stream?stream_id="+streamID, sessionID, nil)
	if status != http.StatusOK {
		t.Fatalf("get stream %d: %s", status, body)
	}
	var stream Stream
	if err := json.Unmarshal(body, &stream); err != nil {
		t.Fatalf("decode stream: %v", err)
	}
	if stream.ID == "" || stream.Issuer == "" {
		t.Fatal("stream missing id or iss")
	}
	if stream.DeliveryMethod == "" {
		t.Fatal("nested delivery.method missing")
	}
	if len(stream.EventsSupported) == 0 {
		t.Fatal("events_supported missing")
	}
	var wire map[string]interface{}
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatal(err)
	}
	if _, ok := wire["delivery_method"]; ok {
		t.Fatal("flat delivery_method must not appear on the stream")
	}
	delivery, _ := wire["delivery"].(map[string]interface{})
	if delivery["method"] == nil {
		t.Fatal("delivery.method required")
	}
	if _, ok := wire["events_delivered"]; !ok {
		t.Fatal("events_delivered required")
	}

	status, body = env.doJSON(t, http.MethodPatch, "/ssf/stream", sessionID, map[string]any{
		"stream_id": streamID,
		"delivery":  map[string]string{"method": DeliveryMethodPoll},
	})
	if status != http.StatusOK {
		t.Fatalf("patch %d: %s", status, body)
	}
	if err := json.Unmarshal(body, &stream); err != nil {
		t.Fatalf("decode patched stream: %v", err)
	}
	if stream.DeliveryMethod != DeliveryMethodPoll {
		t.Fatalf("delivery method %s", stream.DeliveryMethod)
	}

	// OpenID SSF 1.0 Section 8.1.1.3: "Any Receiver-Supplied property present
	// in the request MUST be updated by the Transmitter. Any properties
	// missing in the request MUST NOT be changed by the Transmitter." A
	// property present with an empty value is present.
	patch := func(property string, value any) map[string]interface{} {
		t.Helper()
		status, body := env.doJSON(t, http.MethodPatch, "/ssf/stream", sessionID, map[string]any{"stream_id": streamID, property: value})
		if status != http.StatusOK {
			t.Fatalf("PATCH of %s: status %d: %s", property, status, body)
		}
		var updated map[string]interface{}
		if err := json.Unmarshal(body, &updated); err != nil {
			t.Fatalf("decode the stream configuration after a PATCH of %s: %v", property, err)
		}
		if method := updated["delivery"].(map[string]interface{})["method"]; method != DeliveryMethodPoll {
			t.Errorf("PATCH of %s changed delivery.method to %v", property, method)
		}
		return updated
	}
	if updated := patch("description", "first description"); updated["description"] != "first description" {
		t.Errorf("description after a PATCH that states one = %v", updated["description"])
	}
	updated := patch("events_requested", []string{EventTypeSessionRevoked})
	if requested := fmt.Sprint(updated["events_requested"]); requested != fmt.Sprint([]string{EventTypeSessionRevoked}) {
		t.Errorf("events_requested after a PATCH that states it = %s", requested)
	}
	if updated["description"] != "first description" {
		t.Errorf("a PATCH with no description changed it to %v", updated["description"])
	}
	updated = patch("description", "")
	if description, has := updated["description"]; has {
		t.Errorf("description after a PATCH that states an empty one = %v, want none", description)
	}
	if requested := fmt.Sprint(updated["events_requested"]); requested != fmt.Sprint([]string{EventTypeSessionRevoked}) {
		t.Errorf("a PATCH with no events_requested changed it to %s", requested)
	}

	status, body = env.doJSON(t, http.MethodPatch, "/ssf/stream", sessionID, map[string]any{
		"delivery": map[string]string{"method": DeliveryMethodPush},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("PATCH without stream_id status %d: %s", status, body)
	}

	status, _ = env.doJSON(t, http.MethodDelete, "/ssf/stream?stream_id="+streamID, sessionID, nil)
	if status != http.StatusNoContent && status != http.StatusOK {
		t.Fatalf("delete stream %d", status)
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/stream", sessionID, map[string]any{
		"delivery": map[string]string{"method": DeliveryMethodPoll},
		"events_requested": []string{
			EventTypeSessionRevoked,
		},
	})
	if status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("create stream %d: %s", status, body)
	}
}

func TestLookingGlassSessionIsolation(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionA, _ := env.session(t)
	sessionB, _ := env.session(t)
	_ = env.sessionStreamID(t, sessionA)
	streamB := env.sessionStreamID(t, sessionB)
	eventsBeforeB := len(env.events(t, sessionB))

	status, body := env.doJSON(t, http.MethodPost, "/ssf/actions/session-revoked", sessionA, map[string]string{
		"subject_identifier": "alice@example.com",
	})
	if status != http.StatusOK {
		t.Fatalf("action %d: %s", status, body)
	}

	if len(env.events(t, sessionA)) == 0 {
		t.Fatal("session A should receive transmitter/receiver events")
	}
	if eventsB := len(env.events(t, sessionB)); eventsB != eventsBeforeB {
		t.Fatalf("session B leaked %d events from session A", eventsB-eventsBeforeB)
	}
	pendingB, err := env.plugin.storage.GetPendingEvents(t.Context(), streamB, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(pendingB) != 0 {
		t.Fatalf("session B stream queued %d events from session A fire", len(pendingB))
	}
}

// OpenID SSF 1.0 Section 7.2 puts the Transmitter Configuration Metadata at
// one path, formed from the Issuer. The plugin's routes are also mounted
// under /ssf, and the document is not served from there.
// lockedBuffer collects log output that several goroutines write.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// The bearer token of the push endpoint is a secret of the deployment. The
// plugin starts with one of any length and writes no part of it to its log.
func TestReceiverTokenIsNotWrittenToTheLog(t *testing.T) {
	logged := &lockedBuffer{}
	previous := log.Writer()
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(previous) })

	const receiverToken = "tk-7Qz"
	startSSFTestEnvWithReceiverToken(t, receiverToken)

	output := logged.String()
	if !strings.Contains(output, "[SSF] Plugin initialized") {
		t.Fatalf("the plugin's startup lines were not captured:\n%s", output)
	}
	for length := 4; length <= len(receiverToken); length++ {
		if strings.Contains(output, receiverToken[:length]) {
			t.Fatalf("the log holds %q of the receiver token:\n%s", receiverToken[:length], output)
		}
	}
}

func TestTransmitterConfigurationIsServedOnlyAtThePathOfItsIssuer(t *testing.T) {
	env := startSSFTestEnv(t)
	for path, want := range map[string]int{
		"/.well-known/ssf-configuration":     http.StatusOK,
		"/ssf/.well-known/ssf-configuration": http.StatusNotFound,
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			req, err := http.NewRequest(method, env.server.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("%s %s: status %d, want %d", method, path, resp.StatusCode, want)
			}
		}
	}
}

func TestWellKnownSpecVersionAndIssuer(t *testing.T) {
	env := startSSFTestEnv(t)
	status, body := env.doJSON(t, http.MethodGet, "/.well-known/ssf-configuration", "", nil)
	if status != http.StatusOK {
		t.Fatalf("well-known %d: %s", status, body)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(body, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["spec_version"] != "1_0" {
		t.Fatalf("spec_version %v", cfg["spec_version"])
	}
	if cfg["issuer"] != env.server.URL {
		t.Fatalf("issuer %v want %s", cfg["issuer"], env.server.URL)
	}
	if _, ok := cfg["events_supported"]; ok {
		t.Fatal("events_supported belongs on the stream, not transmitter metadata")
	}
	members, _ := cfg["critical_subject_members"].([]interface{})
	joined := fmt.Sprint(members)
	if !strings.Contains(joined, "user") || !strings.Contains(joined, "session") {
		t.Fatalf("critical_subject_members %v", members)
	}
}

func TestVerifyNoContentRequiresStreamID(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	streamID := env.sessionStreamID(t, sessionID)

	status, body := env.doJSON(t, http.MethodPost, "/ssf/verify", sessionID, map[string]string{
		"state": "abc",
	})
	if status != http.StatusBadRequest {
		t.Fatalf("verify without stream_id %d: %s", status, body)
	}
	// OpenID SSF 1.0 Section 8.1.4.2 lists stream_id among the properties of
	// the request's JSON object. One in the query is not the request's.
	status, body = env.doJSON(t, http.MethodPost, "/ssf/verify?stream_id="+streamID, sessionID, map[string]string{
		"state": "abc",
	})
	if status != http.StatusBadRequest {
		t.Fatalf("verify with stream_id in the query and none in the body %d: %s", status, body)
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/verify", sessionID, map[string]string{
		"stream_id": streamID,
		"state":     "abc",
	})
	if status != http.StatusNoContent {
		t.Fatalf("verify %d: %s", status, body)
	}
	if len(body) != 0 {
		t.Fatalf("verify 204 must have empty body, got %s", body)
	}

	_, claims := compactSETFromSession(t, env, sessionID)
	events, _ := claims["events"].(map[string]interface{})
	payload, ok := events[EventTypeVerification].(map[string]interface{})
	if !ok {
		t.Fatalf("verification SET missing, events %#v", events)
	}
	if payload["state"] != "abc" {
		t.Fatalf("state %v", payload["state"])
	}
	subID, _ := claims["sub_id"].(map[string]interface{})
	if fmt.Sprint(subID["format"]) != SubjectFormatOpaque || fmt.Sprint(subID["id"]) != streamID {
		t.Fatalf("verification sub_id %#v", subID)
	}
}

// A Stream Management request names its stream where its section of OpenID
// SSF 1.0 puts stream_id. For PATCH that is the body (Section 8.1.1.3: "The
// PATCH body contains a JSON [RFC7159] representation of the stream
// configuration properties to change." and "The stream_id property MUST be
// present in the request."), as it is for PUT (Section 8.1.1.4: "The stream_id
// and the full set of Receiver-Supplied properties MUST be present in the PUT
// body, not only those specifically intended to be changed."), a status
// update, a subject and a verification request (Section 8.1.4.2: "stream_id
// REQUIRED. A string identifying the stream that the Verification Event is
// being requested on."). For DELETE it is the query (Section 8.1.1.5: "The
// DELETE request MUST include the "stream_id" as a query parameter in order to
// identify the correct Event Stream."). A stream_id anywhere else is not the
// request's, and the Transmitter answers 400 and changes nothing.
func TestStreamManagementRequestNamesItsStreamWhereItsSectionPutsStreamID(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	streamID := sessionPollStream(t, env, sessionID)
	query := "?stream_id=" + streamID
	subject := map[string]string{"format": "email", "email": "alice@example.com"}
	poll := map[string]string{"method": DeliveryMethodPoll}

	for _, misplaced := range []struct {
		name   string
		method string
		path   string
		body   map[string]any
	}{
		{"a PATCH (Section 8.1.1.3) with stream_id in the query", http.MethodPatch, "/ssf/stream" + query, map[string]any{"description": "misplaced"}},
		{"a PUT (Section 8.1.1.4) with stream_id in the query", http.MethodPut, "/ssf/stream" + query, map[string]any{"delivery": poll, "description": "misplaced"}},
		{"a status update (Section 8.1.2.2) with stream_id in the query", http.MethodPost, "/ssf/status" + query, map[string]any{"status": StreamStatusPaused}},
		{"an added subject (Section 8.1.3.2) with stream_id in the query", http.MethodPost, "/ssf/subjects/add" + query, map[string]any{"subject": subject}},
		{"a removed subject (Section 8.1.3.3) with stream_id in the query", http.MethodPost, "/ssf/subjects/remove" + query, map[string]any{"subject": subject}},
		{"a verification request (Section 8.1.4.2) with stream_id in the query", http.MethodPost, "/ssf/verify" + query, map[string]any{"state": "misplaced"}},
		{"a DELETE (Section 8.1.1.5) with stream_id in a body", http.MethodDelete, "/ssf/stream", map[string]any{"stream_id": streamID}},
	} {
		status, body := env.doJSON(t, misplaced.method, misplaced.path, sessionID, misplaced.body)
		if status != http.StatusBadRequest || !strings.Contains(string(body), "stream_id") {
			t.Errorf("%s: status %d, want 400 naming stream_id: %s", misplaced.name, status, body)
		}
	}

	// None of them reached the stream.
	status, body := env.doJSON(t, http.MethodGet, "/ssf/stream"+query, sessionID, nil)
	var configuration map[string]interface{}
	if err := json.Unmarshal(body, &configuration); status != http.StatusOK || err != nil {
		t.Fatalf("read stream %d: %v %s", status, err, body)
	}
	if configuration["description"] == "misplaced" {
		t.Error("a request with its stream_id in the query changed the stream's description")
	}
	status, body = env.doJSON(t, http.MethodGet, "/ssf/status"+query, sessionID, nil)
	var current map[string]string
	if err := json.Unmarshal(body, &current); status != http.StatusOK || err != nil || current["status"] != StreamStatusEnabled {
		t.Errorf("stream status after the refused requests: %d %v %s, want %s", status, err, body, StreamStatusEnabled)
	}
	if held := heldEventIDs(t, env, streamID); len(held) != 0 {
		t.Errorf("the stream holds %v after a refused verification request", held)
	}

	// A request is for the stream its body names, whatever its query says.
	status, body = env.doJSON(t, http.MethodPost, "/ssf/stream", sessionID, map[string]any{"delivery": poll, "description": "the other stream"})
	var other Stream
	if err := json.Unmarshal(body, &other); status != http.StatusCreated || err != nil || other.ID == "" || other.ID == streamID {
		t.Fatalf("create a second stream %d: %v %s", status, err, body)
	}
	status, body = env.doJSON(t, http.MethodPatch, "/ssf/stream?stream_id="+other.ID, sessionID, map[string]any{
		"stream_id":   streamID,
		"description": "named in the body",
	})
	var patched Stream
	if err := json.Unmarshal(body, &patched); status != http.StatusOK || err != nil || patched.ID != streamID || patched.Description != "named in the body" {
		t.Errorf("PATCH whose body names one stream and whose query names another: %d %v %s, want the stream of the body updated", status, err, body)
	}
	status, body = env.doJSON(t, http.MethodGet, "/ssf/stream?stream_id="+other.ID, sessionID, nil)
	var untouched Stream
	if err := json.Unmarshal(body, &untouched); status != http.StatusOK || err != nil || untouched.Description != "the other stream" {
		t.Errorf("the stream the query named after that PATCH: %d %v %s, want it unchanged", status, err, body)
	}
}

func TestCAEPRISCRequiredMembers(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)

	status, body := env.doJSON(t, http.MethodPost, "/ssf/actions/assurance-level-change", sessionID, map[string]string{
		"subject_identifier": "alice@example.com",
	})
	if status != http.StatusOK {
		t.Fatalf("assurance %d: %s", status, body)
	}
	_, claims := compactSETFromSession(t, env, sessionID)
	events, _ := claims["events"].(map[string]interface{})
	payload, _ := events[EventTypeAssuranceLevelChange].(map[string]interface{})
	if payload["namespace"] != AssuranceNamespaceNIST {
		t.Fatalf("namespace %v", payload["namespace"])
	}
	if payload["current_level"] == nil {
		t.Fatal("current_level required")
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/actions/credential-compromise", sessionID, map[string]string{
		"subject_identifier": "alice@example.com",
	})
	if status != http.StatusOK {
		t.Fatalf("compromise %d: %s", status, body)
	}
	_, claims = compactSETFromSession(t, env, sessionID)
	events, _ = claims["events"].(map[string]interface{})
	payload, _ = events[EventTypeCredentialCompromise].(map[string]interface{})
	if payload["credential_type"] != CredentialTypePassword {
		t.Fatalf("credential_type %v", payload["credential_type"])
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/actions/device-compliance-change", sessionID, map[string]string{
		"subject_identifier": "alice@example.com",
	})
	if status != http.StatusOK {
		t.Fatalf("compliance %d: %s", status, body)
	}
	_, claims = compactSETFromSession(t, env, sessionID)
	events, _ = claims["events"].(map[string]interface{})
	payload, _ = events[EventTypeDeviceComplianceChange].(map[string]interface{})
	if payload["current_status"] != ComplianceStatusNonCompliant {
		t.Fatalf("current_status %v want not-compliant", payload["current_status"])
	}
	if payload["previous_status"] != ComplianceStatusCompliant {
		t.Fatalf("previous_status %v", payload["previous_status"])
	}
	if _, ok := payload["reason_admin"]; !ok {
		t.Fatal("CAEP Interop Device Compliance: reason_admin MUST be a non-empty object")
	}
	subID, _ := claims["sub_id"].(map[string]interface{})
	if fmt.Sprint(subID["format"]) != SubjectFormatComplex {
		t.Fatalf("device-compliance sub_id format %v want complex [SSF §3 / CAEP §3.5]", subID["format"])
	}
	device, _ := subID["device"].(map[string]interface{})
	if fmt.Sprint(device["format"]) != SubjectFormatIssuerSub || fmt.Sprint(device["sub"]) == "" {
		t.Fatalf("device member %#v [CAEP §3.5 example]", device)
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/actions/sessions-revoked", sessionID, map[string]string{
		"subject_identifier": "alice@example.com",
	})
	if status != http.StatusOK {
		t.Fatalf("sessions-revoked %d: %s", status, body)
	}
	_, claims = compactSETFromSession(t, env, sessionID)
	events, _ = claims["events"].(map[string]interface{})
	if _, ok := events[EventTypeSessionRevoked]; !ok {
		t.Fatalf("lab sessions-revoked must emit CAEP session-revoked, got %#v", events)
	}

	status, body = env.doJSON(t, http.MethodPost, "/ssf/actions/account-disabled", sessionID, map[string]string{
		"subject_identifier": "alice@example.com",
		"reason":             "admin prose must not be the RISC reason",
	})
	if status != http.StatusOK {
		t.Fatalf("account-disabled %d: %s", status, body)
	}
	_, claims = compactSETFromSession(t, env, sessionID)
	events, _ = claims["events"].(map[string]interface{})
	payload, _ = events[EventTypeAccountDisabled].(map[string]interface{})
	if _, ok := payload["reason"]; ok {
		t.Fatalf("RISC reason must be hijacking|bulk-account or omitted, got %#v", payload["reason"])
	}
}

func TestFederationCAEPHopAfterSessionRevoked(t *testing.T) {
	var gotAuth, gotEmail string
	fed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth2/demo/caep/revoke-subject" {
			http.NotFound(w, r)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		var body struct {
			Email string `json:"email"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotEmail = body.Email
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{
			"sessions_deleted":       1,
			"refresh_tokens_revoked": 1,
			"access_tokens_revoked":  1,
		})
	}))
	t.Cleanup(fed.Close)

	t.Setenv("FEDERATION_SERVICE_URL", fed.URL)
	t.Setenv("SSF_TO_FEDERATION_TOKEN", "ssf-federation-caep-lab")

	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	status, body := env.doJSON(t, http.MethodPost, "/ssf/actions/session-revoked", sessionID, map[string]string{
		"subject_identifier": "alice@example.com",
	})
	if status != http.StatusOK {
		t.Fatalf("action %d: %s", status, body)
	}
	// The receiver acts on the SET after it has answered the push.
	env.plugin.receiverService.AwaitActions()
	if gotEmail != "alice@example.com" {
		t.Fatalf("federation email %q", gotEmail)
	}
	if gotAuth != "Bearer ssf-federation-caep-lab" {
		t.Fatalf("federation auth %q", gotAuth)
	}

	// The hop is shown with its bearer token withheld: the token is a secret
	// of the two services, and RFC 6750 Section 5.3 has a client keep a bearer
	// token from unintended parties.
	foundHop := false
	for _, ev := range env.events(t, sessionID) {
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), "ssf-federation-caep-lab") {
			t.Fatalf("the Looking Glass event %q holds the federation bearer token: %s", ev.Title, raw)
		}
		if ev.Type != lookingglass.EventTypeHTTPExchange || !strings.Contains(string(raw), "/oauth2/demo/caep/revoke-subject") {
			continue
		}
		foundHop = true
		if !strings.Contains(string(raw), "Bearer [REDACTED]") {
			t.Fatalf("the federation hop does not show that it carried a bearer token: %s", raw)
		}
	}
	if !foundHop {
		t.Fatal("Looking Glass bus missing federation CAEP HTTP hop")
	}
}

func headerFirst(h map[string][]string, key string) string {
	if h == nil {
		return ""
	}
	if vals := h[key]; len(vals) > 0 {
		return vals[0]
	}
	for k, vals := range h {
		if strings.EqualFold(k, key) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

// pollStreamWithHeldSET gives the session a poll stream that holds one SET the
// Receiver has not acknowledged, and returns the stream's ID.
func pollStreamWithHeldSET(t *testing.T, env *ssfTestEnv, sessionID string) string {
	t.Helper()
	streamID := sessionPollStream(t, env, sessionID)
	fireAccountDisabled(t, env, sessionID)
	return streamID
}

// sessionPollStream sets the session's stream to poll delivery and returns the
// stream's ID.
func sessionPollStream(t *testing.T, env *ssfTestEnv, sessionID string) string {
	t.Helper()
	streamID := env.sessionStreamID(t, sessionID)
	status, body := env.doJSON(t, http.MethodPatch, "/ssf/stream", sessionID, map[string]any{
		"stream_id": streamID,
		"delivery":  map[string]string{"method": DeliveryMethodPoll},
	})
	if status != http.StatusOK {
		t.Fatalf("patch stream %d: %s", status, body)
	}
	return streamID
}

// timedPoll sends a poll request and returns the SETs of the response, and
// how long the Transmitter took to answer.
func timedPoll(t *testing.T, env *ssfTestEnv, sessionID, streamID string, body map[string]any) (map[string]string, time.Duration) {
	t.Helper()
	start := time.Now()
	status, response := env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, body)
	took := time.Since(start)
	if status != http.StatusOK {
		t.Fatalf("poll %d: %s", status, response)
	}
	return pollSetsObject(t, response), took
}

// fireAccountDisabled fires a RISC account-disabled event in the session and
// returns the jti of the SET made for the session's stream, if one was.
func fireAccountDisabled(t *testing.T, env *ssfTestEnv, sessionID string) string {
	t.Helper()
	status, body := env.doJSON(t, http.MethodPost, "/ssf/actions/account-disabled", sessionID, map[string]string{
		"subject_identifier": "alice@example.com",
		"reason":             AccountDisabledReasonHijacking,
	})
	if status != http.StatusOK {
		t.Fatalf("action %d: %s", status, body)
	}
	var fired ActionResponse
	if err := json.Unmarshal(body, &fired); err != nil {
		t.Fatalf("decode action response: %v", err)
	}
	return fired.EventID
}

// setStreamStatus has the session's Receiver update the status of its stream.
func setStreamStatus(t *testing.T, env *ssfTestEnv, sessionID, streamID, streamStatus string) {
	t.Helper()
	status, body := env.doJSON(t, http.MethodPost, "/ssf/status", sessionID, map[string]string{
		"stream_id": streamID,
		"status":    streamStatus,
	})
	if status != http.StatusOK {
		t.Fatalf("set status %s: %d: %s", streamStatus, status, body)
	}
}

// heldEventIDs returns the IDs of the SETs held for the stream, oldest first.
func heldEventIDs(t *testing.T, env *ssfTestEnv, streamID string) []string {
	t.Helper()
	events, err := env.plugin.storage.GetPendingEvents(t.Context(), streamID, 50)
	if err != nil {
		t.Fatalf("held events: %v", err)
	}
	ids := make([]string, 0, len(events))
	for _, event := range events {
		ids = append(ids, event.ID)
	}
	return ids
}

// heldSETCount returns how many SETs the Transmitter holds over all streams.
func heldSETCount(t *testing.T, env *ssfTestEnv) int {
	t.Helper()
	var count int
	if err := env.plugin.storage.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM events`).Scan(&count); err != nil {
		t.Fatalf("count held SETs: %v", err)
	}
	return count
}

// lookingGlassEventIDs returns which of the named SETs the events of the
// session with the title are about, oldest event first. A session also sees
// the SETs its events put on the Transmitter's own stream; naming the SETs
// leaves those out.
func lookingGlassEventIDs(t *testing.T, env *ssfTestEnv, sessionID, title string, of ...string) []string {
	t.Helper()
	var ids []string
	for _, event := range env.events(t, sessionID) {
		id := fmt.Sprint(event.Data["event_id"])
		if event.Title == title && strings.Contains(" "+strings.Join(of, " ")+" ", " "+id+" ") {
			ids = append(ids, id)
		}
	}
	return ids
}

// pollSETs polls the stream without acknowledging anything and returns the
// SETs of the response, keyed by jti.
func pollSETs(t *testing.T, env *ssfTestEnv, sessionID, streamID string) map[string]string {
	t.Helper()
	status, body := env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, map[string]any{
		"maxEvents":         10,
		"returnImmediately": true,
	})
	if status != http.StatusOK {
		t.Fatalf("poll %d: %s", status, body)
	}
	var poll PollResponse
	if err := json.Unmarshal(body, &poll); err != nil {
		t.Fatalf("decode poll: %v", err)
	}
	return poll.Sets
}

// lookingGlassEvent returns the newest event of the session with the title.
func lookingGlassEvent(t *testing.T, env *ssfTestEnv, sessionID, title string) (lookingglass.Event, bool) {
	t.Helper()
	events := env.events(t, sessionID)
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Title == title {
			return events[i], true
		}
	}
	return lookingglass.Event{}, false
}

// OpenID SSF 1.0 Section 8.1.1, inactivity_timeout: "Transmitter-Supplied,
// OPTIONAL. The refreshable inactivity timeout of the stream in seconds."
// Sections 8.1.1.3 and 8.1.1.4: "Transmitter-Supplied properties besides the
// stream_id MAY be present, but they MUST match the expected value."
func TestStreamConfigurationCarriesItsTransmitterSuppliedProperties(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	want := float64(StreamInactivityTimeout / time.Second)
	wantInterval := float64(MinVerificationInterval / time.Second)

	status, body := env.doJSON(t, http.MethodPost, "/ssf/stream", sessionID, map[string]any{
		"delivery": map[string]string{"method": DeliveryMethodPoll},
	})
	if status != http.StatusCreated {
		t.Fatalf("create stream %d: %s", status, body)
	}
	var created map[string]interface{}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode created stream: %v", err)
	}
	if created["inactivity_timeout"] != want {
		t.Fatalf("created stream inactivity_timeout = %v, want %v; body = %s", created["inactivity_timeout"], want, body)
	}
	if created["min_verification_interval"] != wantInterval {
		t.Fatalf("created stream min_verification_interval = %v, want %v; body = %s", created["min_verification_interval"], wantInterval, body)
	}
	streamID, _ := created["stream_id"].(string)

	status, body = env.doJSON(t, http.MethodGet, "/ssf/stream?stream_id="+streamID, sessionID, nil)
	var read map[string]interface{}
	if err := json.Unmarshal(body, &read); status != http.StatusOK || err != nil {
		t.Fatalf("read stream %d: %v %s", status, err, body)
	}
	if read["inactivity_timeout"] != want {
		t.Errorf("read stream inactivity_timeout = %v, want %v", read["inactivity_timeout"], want)
	}
	if read["min_verification_interval"] != wantInterval {
		t.Errorf("read stream min_verification_interval = %v, want %v", read["min_verification_interval"], wantInterval)
	}

	status, body = env.doJSON(t, http.MethodGet, "/ssf/stream", sessionID, nil)
	var listed []map[string]interface{}
	if err := json.Unmarshal(body, &listed); status != http.StatusOK || err != nil || len(listed) == 0 {
		t.Fatalf("list streams %d: %v %s", status, err, body)
	}
	for _, stream := range listed {
		if stream["inactivity_timeout"] != want {
			t.Errorf("listed stream %v inactivity_timeout = %v, want %v", stream["stream_id"], stream["inactivity_timeout"], want)
		}
		if stream["min_verification_interval"] != wantInterval {
			t.Errorf("listed stream %v min_verification_interval = %v, want %v", stream["stream_id"], stream["min_verification_interval"], wantInterval)
		}
	}

	for _, method := range []string{http.MethodPatch, http.MethodPut} {
		status, body = env.doJSON(t, method, "/ssf/stream", sessionID, map[string]any{
			"stream_id":          streamID,
			"delivery":           map[string]string{"method": DeliveryMethodPoll},
			"inactivity_timeout": want,
		})
		if status != http.StatusOK {
			t.Errorf("%s with the Transmitter's inactivity_timeout: status %d, want 200: %s", method, status, body)
		}
		status, body = env.doJSON(t, method, "/ssf/stream", sessionID, map[string]any{
			"stream_id":          streamID,
			"delivery":           map[string]string{"method": DeliveryMethodPoll},
			"inactivity_timeout": want + 1,
		})
		if status != http.StatusBadRequest || !strings.Contains(string(body), "inactivity_timeout") {
			t.Errorf("%s with another inactivity_timeout: status %d, want 400 naming the property: %s", method, status, body)
		}
	}

	// The same sentence covers every Transmitter-Supplied property besides
	// stream_id: the value the Transmitter gave is accepted, another is not.
	// The PUT requests above left the stream with no events_requested, so the
	// configuration is read again: events_delivered "MUST match the
	// Transmitter's expected value before any updates are applied".
	status, body = env.doJSON(t, http.MethodGet, "/ssf/stream?stream_id="+streamID, sessionID, nil)
	var current map[string]interface{}
	if err := json.Unmarshal(body, &current); status != http.StatusOK || err != nil {
		t.Fatalf("read stream %d: %v %s", status, err, body)
	}
	aud, _ := current["aud"].([]interface{})
	if len(aud) != 1 {
		t.Fatalf("stream aud = %v, want one value", current["aud"])
	}
	for _, c := range []struct {
		property string
		other    any
	}{
		{"iss", "https://another-transmitter.example"},
		{"aud", []string{"https://another-receiver.example"}},
		{"events_supported", []string{"https://schemas.example/not-supported"}},
		{"events_delivered", []string{"https://schemas.example/not-delivered"}},
		{"min_verification_interval", wantInterval + 1},
		{"inactivity_timeout", want + 1},
	} {
		for _, method := range []string{http.MethodPatch, http.MethodPut} {
			request := func(value any) (int, []byte) {
				return env.doJSON(t, method, "/ssf/stream", sessionID, map[string]any{
					"stream_id":        streamID,
					"delivery":         map[string]string{"method": DeliveryMethodPoll},
					"events_requested": current["events_requested"],
					c.property:         value,
				})
			}
			if status, body := request(current[c.property]); status != http.StatusOK {
				t.Errorf("%s with the Transmitter's %s: status %d, want 200: %s", method, c.property, status, body)
			}
			if status, body := request(c.other); status != http.StatusBadRequest || !strings.Contains(string(body), c.property) {
				t.Errorf("%s with another %s: status %d, want 400 naming the property: %s", method, c.property, status, body)
			}
		}
	}
	// aud is "A string or an array of strings".
	if status, body := env.doJSON(t, http.MethodPatch, "/ssf/stream", sessionID, map[string]any{
		"stream_id": streamID,
		"aud":       aud[0],
	}); status != http.StatusOK {
		t.Errorf("PATCH with the Transmitter's aud as a string: status %d, want 200: %s", status, body)
	}

	// The interval every stream configuration states is the one enforced.
	if status, body := env.doJSON(t, http.MethodPost, "/ssf/verify", sessionID, map[string]string{"stream_id": streamID}); status != http.StatusNoContent {
		t.Fatalf("first verification request: status %d, want 204: %s", status, body)
	}
	if status, body := env.doJSON(t, http.MethodPost, "/ssf/verify", sessionID, map[string]string{"stream_id": streamID}); status != http.StatusTooManyRequests {
		t.Errorf("second verification request inside min_verification_interval: status %d, want 429: %s", status, body)
	}
	// OpenID SSF 1.0 Section 8.1.1: "An Event Transmitter SHOULD NOT respond
	// with a 429 status code if an Event Receiver is not exceeding this
	// frequency." The last request the Transmitter took is put the interval
	// back, and the next one is taken.
	if err := env.plugin.storage.RecordVerification(t.Context(), streamID, time.Now().Add(-MinVerificationInterval)); err != nil {
		t.Fatal(err)
	}
	if status, body := env.doJSON(t, http.MethodPost, "/ssf/verify", sessionID, map[string]string{"stream_id": streamID}); status != http.StatusNoContent {
		t.Errorf("verification request once min_verification_interval has passed: status %d, want 204: %s", status, body)
	}

	// The Transmitter's own stream to its built-in Receiver has no Receiver
	// whose activity could be timed, and declares no timeout.
	own, err := env.plugin.storage.GetDefaultStream(t.Context(), env.plugin.baseURL)
	if err != nil {
		t.Fatalf("default stream: %v", err)
	}
	raw, err := json.Marshal(own)
	if err != nil {
		t.Fatalf("encode default stream: %v", err)
	}
	if strings.Contains(string(raw), "inactivity_timeout") {
		t.Errorf("the Transmitter's own stream declares an inactivity_timeout: %s", raw)
	}
}

// OpenID SSF 1.0 Section 8.1.1: "After the timeout duration passes with no
// eligible activity from the Receiver, as defined below, the Transmitter MAY
// either pause, disable, or delete the stream." and "If the Transmitter
// observes any of these activities from the Receiver, it MUST restart the
// inactivity timeout counter." The activities for a poll stream: "The Receiver
// polls the Transmitter for events in the stream." and "The Receiver calls any
// endpoint in the Event Stream Management API that references the stream
// (Section 8)."
func TestStreamIsDeletedAfterItsInactivityTimeout(t *testing.T) {
	env := startSSFTestEnv(t)
	ctx := t.Context()
	sessionID, _ := env.session(t)
	streamID := pollStreamWithHeldSET(t, env, sessionID)
	storage := env.plugin.storage

	// nearlyTimedOut puts the Receiver's last activity on the stream one
	// minute short of the timeout.
	nearlyTimedOut := func() {
		t.Helper()
		if err := storage.RecordReceiverActivity(ctx, streamID, time.Now().Add(time.Minute-StreamInactivityTimeout)); err != nil {
			t.Fatalf("date the Receiver's last activity: %v", err)
		}
	}
	// twoMinutesOn deletes what has timed out two minutes from now: the
	// stream as nearlyTimedOut leaves it, and not a stream whose counter has
	// restarted since.
	twoMinutesOn := func() int {
		return env.plugin.deleteInactiveStreams(ctx, time.Now().Add(2*time.Minute))
	}

	nearlyTimedOut()
	if deleted := env.plugin.deleteInactiveStreams(ctx, time.Now()); deleted != 0 {
		t.Fatalf("%d stream(s) deleted a minute before the timeout passed", deleted)
	}

	activities := []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"a poll", http.MethodPost, "/ssf/poll/" + streamID, map[string]any{"maxEvents": 0, "returnImmediately": true}},
		{"reading the stream configuration", http.MethodGet, "/ssf/stream?stream_id=" + streamID, nil},
		{"listing the Receiver's streams", http.MethodGet, "/ssf/stream", nil},
		{"reading the stream status", http.MethodGet, "/ssf/status?stream_id=" + streamID, nil},
		{"updating the stream configuration", http.MethodPatch, "/ssf/stream",
			map[string]any{"stream_id": streamID, "description": "still in use"}},
		{"adding a subject", http.MethodPost, "/ssf/subjects/add",
			map[string]any{"stream_id": streamID, "subject": map[string]string{"format": "email", "email": "alice@example.com"}}},
	}
	for _, activity := range activities {
		nearlyTimedOut()
		if status, body := env.doJSON(t, activity.method, activity.path, sessionID, activity.body); status >= 300 {
			t.Fatalf("%s: status %d: %s", activity.name, status, body)
		}
		if deleted := twoMinutesOn(); deleted != 0 {
			t.Errorf("%s did not restart the inactivity timeout: the stream was deleted", activity.name)
		}
	}

	nearlyTimedOut()
	if deleted := twoMinutesOn(); deleted != 1 {
		t.Fatalf("%d stream(s) deleted after the timeout passed with no Receiver activity, want 1", deleted)
	}
	if status, body := env.doJSON(t, http.MethodGet, "/ssf/stream?stream_id="+streamID, sessionID, nil); status != http.StatusNotFound {
		t.Errorf("read of the deleted stream: status %d, want 404: %s", status, body)
	}
	held, err := storage.GetPendingEvents(ctx, streamID, 10)
	if err != nil {
		t.Fatalf("pending events: %v", err)
	}
	if len(held) != 0 {
		t.Errorf("%d SET(s) still held for the deleted stream", len(held))
	}
	event, emitted := lookingGlassEvent(t, env, sessionID, "Transmitter: stream deleted after its inactivity_timeout")
	if !emitted {
		t.Fatal("the deletion was not reported to the stream's Looking Glass session")
	}
	if event.Data["stream_id"] != streamID {
		t.Errorf("deletion event stream_id = %v, want %s", event.Data["stream_id"], streamID)
	}

	env.plugin.deleteInactiveStreams(ctx, time.Now().Add(10*StreamInactivityTimeout))
	if _, err := storage.GetStream(ctx, defaultStreamID); err != nil {
		t.Errorf("the Transmitter's own stream was deleted for inactivity: %v", err)
	}
}

// A SET held for polling is transmitted for as long as a Receiver can get the
// key that signed it (OpenID SSF 1.0 Section 4.1.4: "The signature key can be
// obtained through "jwks_uri", see Section 7."), and discarded once that key
// has left the JWK Set (RFC 8936 Section 2: "Transmitters may also discard
// undelivered SETs under deployment-specific conditions, such as if they have
// not been polled for over too long a period of time or if an excessive amount
// of storage is needed to retain them.").
func TestHeldSETIsDiscardedOnceItsSigningKeyLeavesTheJWKSet(t *testing.T) {
	retention, _ := crypto.RetiredKeyRetention()
	if retention < StreamInactivityTimeout {
		t.Fatalf("a retired key is held for %s, less than the %s a stream with a quiet Receiver is kept", retention, StreamInactivityTimeout)
	}

	env := startSSFTestEnv(t)
	dir := t.TempDir()
	// useKeySet gives the Transmitter and its JWK Set endpoint a key set.
	useKeySet := func(keySet *crypto.KeySet) {
		env.plugin.keySet = keySet
		env.plugin.transmitter.encoder.keySet = keySet
	}
	keySet, err := crypto.LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateKeySet: %v", err)
	}
	useKeySet(keySet)

	sessionID, _ := env.session(t)
	streamID := pollStreamWithHeldSET(t, env, sessionID)
	signedWith := keySet.RSAKeyID()
	sets := pollSETs(t, env, sessionID, streamID)
	if len(sets) != 1 {
		t.Fatalf("%d SET(s) held before the rotation, want 1", len(sets))
	}
	var jti, heldSET string
	for jti, heldSET = range sets {
	}

	if err := keySet.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if sets = pollSETs(t, env, sessionID, streamID); sets[jti] != heldSET {
		t.Fatal("the SET signed before the rotation is not retransmitted while its key is in the JWK Set")
	}

	// The key set a restart finds a minute before the retired key leaves it.
	useKeySet(keystoretest.ReloadWithKeysRetired(t, dir, retention-time.Minute))
	if sets = pollSETs(t, env, sessionID, streamID); sets[jti] != heldSET {
		t.Fatal("the SET is not retransmitted a minute before its key leaves the JWK Set")
	}

	// And the one it finds once the key has left.
	current := keystoretest.ReloadWithKeysRetired(t, dir, retention+time.Second)
	useKeySet(current)
	if _, published := current.GetJWKByID(signedWith); published {
		t.Fatal("the retired key is still in the JWK Set after the retention period")
	}
	if sets = pollSETs(t, env, sessionID, streamID); len(sets) != 0 {
		t.Fatalf("the Transmitter transmitted %d SET(s) whose key is not in its JWK Set", len(sets))
	}
	if held := heldEventIDs(t, env, streamID); len(held) != 0 {
		t.Errorf("the Transmitter still holds %v after discarding the SET %s", held, jti)
	}
	event, emitted := lookingGlassEvent(t, env, sessionID, "Transmitter: undelivered SET discarded")
	if !emitted {
		t.Fatal("the discard was not reported to the Looking Glass session")
	}
	if event.Data["kid"] != signedWith || event.Data["token"] != heldSET {
		t.Errorf("discard event names kid %v and token %v, want kid %s and the SET as it was held", event.Data["kid"], event.Data["token"], signedWith)
	}

	// A SET signed now carries the current key and is held as usual.
	fireAccountDisabled(t, env, sessionID)
	if sets = pollSETs(t, env, sessionID, streamID); len(sets) != 1 {
		t.Fatalf("%d SET(s) held after a new event, want 1", len(sets))
	}
}

// OpenID SSF 1.0 Section 8.1.2.1, paused: "The Transmitter MUST NOT transmit
// events over the stream. The Transmitter SHOULD hold any events it would have
// transmitted while paused, and SHOULD transmit them when the stream's status
// becomes "enabled"."
func TestPausedPollStreamTransmitsNothingAndHoldsItsEvents(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	streamID := pollStreamWithHeldSET(t, env, sessionID)
	before := pollSETs(t, env, sessionID, streamID)
	if len(before) != 1 {
		t.Fatalf("%d SET(s) held before the pause, want 1", len(before))
	}
	var heldBefore string
	for heldBefore = range before {
	}

	setStreamStatus(t, env, sessionID, streamID, StreamStatusPaused)
	if sets := pollSETs(t, env, sessionID, streamID); len(sets) != 0 {
		t.Fatalf("a poll on the paused stream returned %d SET(s)", len(sets))
	}
	if _, emitted := lookingGlassEvent(t, env, sessionID, "Transmitter: no SET transmitted, the stream is paused"); !emitted {
		t.Error("the empty poll response was not explained to the Looking Glass session")
	}

	// An event fired and a Verification Event requested while paused are held.
	heldEvent := fireAccountDisabled(t, env, sessionID)
	if _, emitted := lookingGlassEvent(t, env, sessionID, "Transmitter: SET held while the stream is paused"); !emitted {
		t.Error("the held SET was not reported to the Looking Glass session")
	}
	status, body := env.doJSON(t, http.MethodPost, "/ssf/verify", sessionID, map[string]string{
		"stream_id": streamID,
		"state":     "held-while-paused",
	})
	if status != http.StatusNoContent {
		t.Fatalf("verification request on the paused stream: status %d, want 204: %s", status, body)
	}
	if pending := heldEventIDs(t, env, streamID); len(pending) != 3 {
		t.Fatalf("%d SET(s) held while paused, want 3", len(pending))
	}

	// An acknowledgement is not an event the Transmitter transmits: it is
	// still recorded, and the response still carries no SET.
	status, body = env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, map[string]any{
		"ack":               []string{heldBefore},
		"maxEvents":         10,
		"returnImmediately": true,
	})
	var acked PollResponse
	if err := json.Unmarshal(body, &acked); status != http.StatusOK || err != nil {
		t.Fatalf("poll with ack on the paused stream %d: %v %s", status, err, body)
	}
	if len(acked.Sets) != 0 {
		t.Fatalf("a poll with ack on the paused stream returned %d SET(s)", len(acked.Sets))
	}

	setStreamStatus(t, env, sessionID, streamID, StreamStatusEnabled)
	sets := pollSETs(t, env, sessionID, streamID)
	if len(sets) != 2 {
		t.Fatalf("%d SET(s) transmitted once the stream was enabled, want the 2 held while paused", len(sets))
	}
	if _, ok := sets[heldEvent]; !ok {
		t.Errorf("the event fired while paused was not transmitted once the stream was enabled")
	}
	if _, ok := sets[heldBefore]; ok {
		t.Errorf("the SET acknowledged while paused was transmitted again")
	}
}

// OpenID SSF 1.0 Section 8.1.2.1, paused: "If a Transmitter holds successive
// events that affect the same Subject Principal, then the Transmitter MUST
// make sure that those events are transmitted in the order of time that they
// were generated OR the Transmitter MUST send only the last events that do not
// require the previous events affecting the same Subject Principal to be
// processed by the Receiver, because the previous events are either cancelled
// by the later events or the previous events are outdated."
func TestPausedPushStreamIsSentItsHeldEventsInOrderOnceEnabled(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	streamID := env.sessionStreamID(t, sessionID)

	// attempts returns the SETs the Transmitter has pushed over the stream,
	// in the order it pushed them.
	var generated []string
	attempts := func() []string {
		t.Helper()
		return lookingGlassEventIDs(t, env, sessionID, "Transmitter: push delivery started", generated...)
	}

	setStreamStatus(t, env, sessionID, streamID, StreamStatusPaused)
	generated = []string{
		fireAccountDisabled(t, env, sessionID),
		fireAccountDisabled(t, env, sessionID),
		fireAccountDisabled(t, env, sessionID),
	}
	if pushed := attempts(); len(pushed) != 0 {
		t.Fatalf("%d SET(s) pushed over the paused stream", len(pushed))
	}
	if pending := heldEventIDs(t, env, streamID); len(pending) != len(generated) {
		t.Fatalf("%d SET(s) held while paused, want %d", len(pending), len(generated))
	}

	setStreamStatus(t, env, sessionID, streamID, StreamStatusEnabled)
	pushed := attempts()
	if strings.Join(pushed, " ") != strings.Join(generated, " ") {
		t.Fatalf("SETs pushed once enabled = %v, want the held SETs in the order they were generated, %v", pushed, generated)
	}
	if accepted := lookingGlassEventIDs(t, env, sessionID, "Transmitter: push delivery succeeded", generated...); len(accepted) != len(generated) {
		t.Errorf("%d of the %d held SETs were accepted by the Receiver", len(accepted), len(generated))
	}
	if held := heldEventIDs(t, env, streamID); len(held) != 0 {
		t.Errorf("the Transmitter still holds %v after the Receiver accepted them", held)
	}
}

// OpenID SSF 1.0 Section 8.1.2.1, disabled: "The Transmitter MUST NOT transmit
// events over the stream and will not hold any events for later transmission."
func TestDisabledStreamTransmitsNothingAndHoldsNoEvents(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	streamID := pollStreamWithHeldSET(t, env, sessionID)
	held := heldEventIDs(t, env, streamID)
	if len(held) != 1 {
		t.Fatalf("%d SET(s) held before the stream was disabled, want 1", len(held))
	}

	setStreamStatus(t, env, sessionID, streamID, StreamStatusDisabled)
	if still := heldEventIDs(t, env, streamID); len(still) != 0 {
		t.Fatalf("the Transmitter still holds %v for the disabled stream", still)
	}
	if _, emitted := lookingGlassEvent(t, env, sessionID, "Transmitter: held SET dropped, the stream is disabled"); !emitted {
		t.Error("the dropped SET was not reported to the Looking Glass session")
	}
	if sets := pollSETs(t, env, sessionID, streamID); len(sets) != 0 {
		t.Fatalf("a poll on the disabled stream returned %d SET(s)", len(sets))
	}

	// Nothing is made or held for the stream while it is disabled.
	fireAccountDisabled(t, env, sessionID)
	if pending := heldEventIDs(t, env, streamID); len(pending) != 0 {
		t.Fatalf("%d SET(s) held for the disabled stream", len(pending))
	}
	status, body := env.doJSON(t, http.MethodPost, "/ssf/verify", sessionID, map[string]string{"stream_id": streamID})
	if status != http.StatusBadRequest {
		t.Errorf("verification request on the disabled stream: status %d, want 400: %s", status, body)
	}

	// The status is not a member of the stream configuration (Section 8.1.1):
	// a PATCH of the configuration does not change it.
	status, body = env.doJSON(t, http.MethodPatch, "/ssf/stream", sessionID, map[string]string{
		"stream_id": streamID,
		"status":    StreamStatusEnabled,
	})
	if status != http.StatusOK {
		t.Fatalf("patch %d: %s", status, body)
	}
	var configuration map[string]json.RawMessage
	if err := json.Unmarshal(body, &configuration); err != nil || configuration["stream_id"] == nil {
		t.Fatalf("the PATCH response is not a stream configuration: %v %s", err, body)
	}
	if _, has := configuration["status"]; has {
		t.Fatalf("the stream configuration carries a status member, which Section 8.1.1 does not list: %s", body)
	}
	status, body = env.doJSON(t, http.MethodGet, "/ssf/status?stream_id="+streamID, sessionID, nil)
	var current map[string]string
	if err := json.Unmarshal(body, &current); status != http.StatusOK || err != nil {
		t.Fatalf("read status %d: %v %s", status, err, body)
	}
	if current["status"] != StreamStatusDisabled {
		t.Errorf("status after a configuration PATCH = %q, want %q", current["status"], StreamStatusDisabled)
	}

	setStreamStatus(t, env, sessionID, streamID, StreamStatusEnabled)
	if sets := pollSETs(t, env, sessionID, streamID); len(sets) != 0 {
		t.Fatalf("%d SET(s) transmitted once the stream was enabled again, want none: nothing was held", len(sets))
	}
	fired := fireAccountDisabled(t, env, sessionID)
	if sets := pollSETs(t, env, sessionID, streamID); len(sets) != 1 || sets[fired] == "" {
		t.Fatalf("SETs after an event on the enabled stream = %d, want the one just fired", len(sets))
	}
}

// RFC 8935 Section 2: "The SET Recipient MUST NOT expect or depend on a SET
// Transmitter to retransmit a SET or otherwise make a SET available to the SET
// Recipient once the SET Recipient acknowledges that it was received
// successfully."
func TestPushedSETIsNotKeptOnceTheRecipientAcceptsIt(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	env.sessionStreamID(t, sessionID)

	// The event goes to the session's stream and to the Transmitter's own.
	jti := fireAccountDisabled(t, env, sessionID)
	if accepted := lookingGlassEventIDs(t, env, sessionID, "Transmitter: push delivery succeeded", jti); len(accepted) != 1 {
		t.Fatalf("the Receiver accepted the SET %s %d time(s), want 1", jti, len(accepted))
	}
	if held := heldSETCount(t, env); held != 0 {
		t.Fatalf("the Transmitter holds %d SET(s) after every push was accepted", held)
	}
}

// RFC 8935 Section 2.2: "If the SET is determined to be valid, the SET
// Recipient SHALL acknowledge successful transmission by responding with HTTP
// Response Status Code 202 (Accepted) (see Section 6.3.3 of [RFC7231])."
//
// RFC 8935 Section 2: "The SET Transmitter should not retransmit a SET unless
// the SET Transmitter suspects that previous transmissions may have failed due
// to potentially recoverable errors (such as network outage or temporary
// service interruption at either the SET Transmitter or SET Recipient). In all
// other cases, the SET Transmitter SHOULD NOT retransmit a SET."
func TestPushedSETIsAcknowledgedBy202AndRetransmittedOnlyAfterARecoverableError(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      string
		pushes    int32
		exhausted bool
		reference string
		quoted    string
	}{
		{"a 400 reports the SET in error", http.StatusBadRequest, `{"err":"invalid_request","description":"refused by the test"}`, 1, false, "RFC 8935 Section 2.3", "400 (Bad Request)"},
		{"a 200 acknowledges nothing", http.StatusOK, "", 1, false, "RFC 8935 Section 2.2", "202 (Accepted)"},
		{"a 204 acknowledges nothing", http.StatusNoContent, "", 1, false, "RFC 8935 Section 2.2", "202 (Accepted)"},
		{"a 403 is not answered differently a second time", http.StatusForbidden, "", 1, false, "RFC 8935 Section 2.3", "general HTTP error condition"},
		{"a 503 is a temporary service interruption", http.StatusServiceUnavailable, "", maxDeliveryRetries, true, "RFC 8935 Section 2.3", "general HTTP error condition"},
		{"a 408 is a request the Recipient gave up waiting for", http.StatusRequestTimeout, "", maxDeliveryRetries, true, "RFC 8935 Section 2.3", "general HTTP error condition"},
		{"a 429 is a Recipient that asks for fewer requests", http.StatusTooManyRequests, "", maxDeliveryRetries, true, "RFC 8935 Section 2.3", "general HTTP error condition"},
		// status 0: the Recipient closes the connection and sends no response.
		{"no response may be a network outage", 0, "", maxDeliveryRetries, true, "RFC 8935 Section 2", "regardless of the response from the SET Recipient"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := startSSFTestEnv(t)
			sessionID, _ := env.session(t)
			streamID := env.sessionStreamID(t, sessionID)

			var pushes atomic.Int32
			recipient := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				pushes.Add(1)
				if tc.status == 0 {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Errorf("take over the connection: %v", err)
						return
					}
					_ = conn.Close()
					return
				}
				if tc.body != "" {
					w.Header().Set("Content-Type", "application/json")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(recipient.Close)
			stream, err := env.plugin.storage.GetStream(t.Context(), streamID)
			if err != nil {
				t.Fatal(err)
			}
			stream.DeliveryEndpoint = recipient.URL
			if err := env.plugin.storage.UpdateStream(t.Context(), *stream); err != nil {
				t.Fatal(err)
			}

			jti := fireAccountDisabled(t, env, sessionID)
			if got := pushes.Load(); got != tc.pushes {
				t.Fatalf("the SET was pushed %d time(s) to a Recipient answering %d, want %d", got, tc.status, tc.pushes)
			}
			if accepted := lookingGlassEventIDs(t, env, sessionID, "Transmitter: push delivery succeeded", jti); len(accepted) != 0 {
				t.Fatalf("a %d response was taken as the acknowledgement of %s", tc.status, jti)
			}
			failed, emitted := lookingGlassEvent(t, env, sessionID, "Transmitter: push delivery failed")
			if !emitted || failed.Data["event_id"] != jti || failed.Data["retries_exhausted"] != tc.exhausted {
				t.Fatalf("final push failure for %s not reported with retries_exhausted=%v: %+v", jti, tc.exhausted, failed.Data)
			}
			annotated := false
			for _, event := range env.events(t, sessionID) {
				if event.Title != "Transmitter: push delivery failed" || len(event.Annotations) == 0 {
					continue
				}
				annotated = true
				if got := event.Annotations[0]; got.Reference != tc.reference || !strings.Contains(got.Description, tc.quoted) {
					t.Fatalf("a %d response is shown with %s %q, want %s quoting %q", tc.status, got.Reference, got.Description, tc.reference, tc.quoted)
				}
			}
			if !annotated {
				t.Fatal("the failed push is shown with no statement of the specification")
			}
			if held := heldEventIDs(t, env, streamID); len(held) != 0 {
				t.Fatalf("the Transmitter still holds %v after it stopped transmitting the SET", held)
			}
		})
	}
}

// RFC 8936 Section 2.2, "ack": "Once a SET has been acknowledged, the SET
// Transmitter is released from any obligation to retain the SET." Section 2.3,
// "sets": "Note that both SETs being transmitted for the first time and SETs
// that are being retransmitted after not having been acknowledged are
// communicated here."
func TestPolledSETIsHeldUntilItsRecipientSettlesIt(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	streamID := pollStreamWithHeldSET(t, env, sessionID)
	held := heldEventIDs(t, env, streamID)
	if len(held) != 1 {
		t.Fatalf("%d SET(s) held for the poll stream, want 1", len(held))
	}
	jti := held[0]

	// Transmitting it does not settle it.
	if sets := pollSETs(t, env, sessionID, streamID); sets[jti] == "" {
		t.Fatalf("the poll did not return the held SET %s", jti)
	}
	if sets := pollSETs(t, env, sessionID, streamID); sets[jti] == "" {
		t.Fatalf("the unacknowledged SET %s was not retransmitted", jti)
	}

	// Another stream's Receiver cannot settle it.
	otherSession, _ := env.session(t)
	otherStream := pollStreamWithHeldSET(t, env, otherSession)
	status, body := env.doJSON(t, http.MethodPost, "/ssf/poll/"+otherStream, otherSession, map[string]any{
		"ack":               []string{jti},
		"maxEvents":         0,
		"returnImmediately": true,
	})
	if status != http.StatusOK {
		t.Fatalf("poll on the other stream %d: %s", status, body)
	}
	if still := heldEventIDs(t, env, streamID); len(still) != 1 || still[0] != jti {
		t.Fatalf("an acknowledgement on another stream changed the SETs held: %v", still)
	}

	// Its own Receiver acknowledges it.
	status, body = env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, map[string]any{
		"ack":               []string{jti},
		"maxEvents":         0,
		"returnImmediately": true,
	})
	if status != http.StatusOK {
		t.Fatalf("acknowledge %d: %s", status, body)
	}
	if still := heldEventIDs(t, env, streamID); len(still) != 0 {
		t.Fatalf("the Transmitter still holds %v after the acknowledgement", still)
	}
	if acknowledged := lookingGlassEventIDs(t, env, sessionID, "Transmitter: acknowledged SET no longer held", jti); len(acknowledged) != 1 {
		t.Errorf("the acknowledgement of %s was reported to the Looking Glass session %d time(s), want 1", jti, len(acknowledged))
	}

	// A SET the Recipient reports an error for is not transmitted again.
	refused := fireAccountDisabled(t, env, sessionID)
	status, body = env.doJSON(t, http.MethodPost, "/ssf/poll/"+streamID, sessionID, map[string]any{
		"setErrs":           map[string]SETError{refused: {Err: "invalid_key", Description: "refused by the test"}},
		"maxEvents":         0,
		"returnImmediately": true,
	})
	if status != http.StatusOK {
		t.Fatalf("setErrs %d: %s", status, body)
	}
	if still := heldEventIDs(t, env, streamID); len(still) != 0 {
		t.Fatalf("the Transmitter still holds %v after the Recipient's setErrs", still)
	}
	reported, emitted := lookingGlassEvent(t, env, sessionID, "Transmitter: SET no longer held, the Receiver reported an error for it")
	if !emitted || reported.Data["event_id"] != refused || reported.Data["err"] != "invalid_key" {
		t.Errorf("setErrs for %s not reported to the Looking Glass session: %+v", refused, reported.Data)
	}
	if sets := pollSETs(t, env, sessionID, streamID); len(sets) != 0 {
		t.Errorf("a poll returned %d SET(s) after every held SET was settled", len(sets))
	}
}

// A SET still held on an enabled push stream is one whose push was cut off.
// RFC 8935 Section 2 keeps retransmission for that case; see
// Transmitter.RetransmitInterruptedPushes.
func TestInterruptedPushIsRetransmittedAndSettled(t *testing.T) {
	env := startSSFTestEnv(t)
	sessionID, _ := env.session(t)
	streamID := env.sessionStreamID(t, sessionID)

	// Leave a SET held on the stream and then write the stream as enabled,
	// which is the state a push cut off by the process stopping leaves behind.
	setStreamStatus(t, env, sessionID, streamID, StreamStatusPaused)
	jti := fireAccountDisabled(t, env, sessionID)
	stream, err := env.plugin.storage.GetStream(t.Context(), streamID)
	if err != nil {
		t.Fatal(err)
	}
	stream.Status = StreamStatusEnabled
	if err := env.plugin.storage.UpdateStream(t.Context(), *stream); err != nil {
		t.Fatal(err)
	}
	if held := heldEventIDs(t, env, streamID); len(held) != 1 || held[0] != jti {
		t.Fatalf("SETs held before retransmission = %v, want %s", held, jti)
	}

	env.plugin.transmitter.RetransmitInterruptedPushes(t.Context())
	if accepted := lookingGlassEventIDs(t, env, sessionID, "Transmitter: push delivery succeeded", jti); len(accepted) != 1 {
		t.Fatalf("the Receiver accepted the SET %s %d time(s), want 1", jti, len(accepted))
	}
	if held := heldSETCount(t, env); held != 0 {
		t.Fatalf("the Transmitter holds %d SET(s) after the retransmission", held)
	}
}

// A database written before the Transmitter stopped keeping settled SETs is
// brought to the same state when it is opened.
func TestStorageDropsTheSettledSETsOfAnEarlierDatabase(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "ssf.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
		CREATE TABLE events (
			id TEXT PRIMARY KEY,
			stream_id TEXT NOT NULL,
			subject_id TEXT,
			event_type TEXT NOT NULL,
			event_data TEXT NOT NULL,
			set_token TEXT,
			session_id TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			delivered_at DATETIME,
			acknowledged_at DATETIME
		);
		CREATE TABLE delivery_attempts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			event_id TEXT NOT NULL,
			attempt_number INTEGER NOT NULL,
			status TEXT NOT NULL,
			response_code INTEGER,
			response_body TEXT,
			error_message TEXT,
			attempted_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);
		INSERT INTO events (id, stream_id, event_type, event_data, set_token, status, delivered_at) VALUES
			('delivered-1', 'default', 'e', '{}', 'set', 'delivered', CURRENT_TIMESTAMP),
			('acknowledged-1', 'default', 'e', '{}', 'set', 'acknowledged', NULL),
			('failed-1', 'default', 'e', '{}', 'set', 'failed', NULL),
			('discarded-1', 'default', 'e', '{}', 'set', 'discarded', NULL),
			('pending-1', 'default', 'e', '{}', 'set', 'pending', NULL),
			('delivering-1', 'default', 'e', '{}', 'set', 'delivering', NULL);
		INSERT INTO delivery_attempts (event_id, attempt_number, status) VALUES ('delivered-1', 1, '202');`)
	if err != nil {
		t.Fatalf("write the earlier database: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	storage, err := NewStorage(dir)
	if err != nil {
		t.Fatalf("open the earlier database: %v", err)
	}
	t.Cleanup(func() { _ = storage.Close() })

	held, err := storage.GetPendingEvents(t.Context(), defaultStreamID, 50)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, event := range held {
		ids = append(ids, event.ID)
	}
	if strings.Join(ids, " ") != "pending-1 delivering-1" {
		t.Errorf("SETs kept = %v, want the two whose delivery was not settled", ids)
	}
	var total int
	if err := storage.db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&total); err != nil || total != 2 {
		t.Errorf("%d event rows kept (%v), want 2", total, err)
	}
	var leftover int
	err = storage.db.QueryRow(`
		SELECT (SELECT COUNT(*) FROM sqlite_master WHERE name = 'delivery_attempts')
			+ (SELECT COUNT(*) FROM pragma_table_info('events') WHERE name IN ('delivered_at', 'acknowledged_at'))`).Scan(&leftover)
	if err != nil || leftover != 0 {
		t.Errorf("%d superseded table(s) or column(s) left (%v), want none", leftover, err)
	}
}

// RFC 8936 Section 2.2, of returnImmediately: "The default value is "false",
// which indicates the request is to be treated as an HTTP long poll, per
// Section 2 of [RFC6202]." Section 2.5: "If no SETs are available at the time
// of the request, the SET Transmitter SHALL delay responding until a SET is
// available or the timeout interval has elapsed unless the poll request
// parameter "returnImmediately" is present with the value "true"." Section
// 2.4.2, of a request that only acknowledges: "If it is "false", then a long
// poll will still occur until an event is ready to be returned, even though
// no events will be returned."
func TestPollWithoutReturnImmediatelyTrueWaitsForTheTimeoutInterval(t *testing.T) {
	env := startSSFTestEnv(t)
	const timeout = 300 * time.Millisecond
	env.plugin.pollTimeout = timeout
	sessionID, _ := env.session(t)
	streamID := sessionPollStream(t, env, sessionID)

	waits := func(t *testing.T, body map[string]any) {
		t.Helper()
		sets, took := timedPoll(t, env, sessionID, streamID, body)
		if len(sets) != 0 {
			t.Fatalf("the poll returned %d SET(s), want none", len(sets))
		}
		if took < timeout {
			t.Errorf("the Transmitter answered after %s, before the timeout interval of %s had elapsed", took, timeout)
		}
		shown, emitted := lookingGlassEvent(t, env, sessionID, "Transmitter: long poll answered, the timeout interval has elapsed")
		if !emitted || shown.Data["timed_out"] != true {
			t.Errorf("the wait was not reported to the Looking Glass session: %+v", shown.Data)
		}
	}
	for name, body := range map[string]map[string]any{
		"no returnImmediately member":       {},
		"returnImmediately false":           {"returnImmediately": false},
		"maxEvents 0, no returnImmediately": {"maxEvents": 0},
	} {
		t.Run(name, func(t *testing.T) { waits(t, body) })
	}

	// OpenID SSF 1.0 Section 8.1.2.1, of a paused stream: "The Transmitter
	// MUST NOT transmit events over the stream." The SET it holds is not one
	// that is available, so the long poll runs to the timeout interval.
	t.Run("a paused stream that holds a SET", func(t *testing.T) {
		setStreamStatus(t, env, sessionID, streamID, StreamStatusPaused)
		if held := fireAccountDisabled(t, env, sessionID); held == "" {
			t.Fatal("no SET was held for the paused stream")
		}
		waits(t, map[string]any{})
	})
}

// RFC 8936 Section 2.5: "If no SETs are available at the time of the request,
// the SET Transmitter SHALL delay responding until a SET is available or the
// timeout interval has elapsed unless the poll request parameter
// "returnImmediately" is present with the value "true"."
func TestLongPollIsAnsweredOnceASETIsAvailable(t *testing.T) {
	env := startSSFTestEnv(t)
	// Longer than the test may run: only a SET, or returnImmediately, ends a
	// poll here.
	env.plugin.pollTimeout = time.Hour
	sessionID, _ := env.session(t)
	streamID := sessionPollStream(t, env, sessionID)

	// later runs act once the poll request that follows it is waiting.
	later := func(act func() error) <-chan error {
		done := make(chan error, 1)
		time.AfterFunc(200*time.Millisecond, func() { done <- act() })
		return done
	}
	verification := func(state string) func() error {
		return func() error {
			_, err := env.plugin.transmitter.TriggerVerification(context.Background(), streamID, state, sessionID)
			return err
		}
	}
	acknowledge := func(t *testing.T, jtis ...string) {
		t.Helper()
		timedPoll(t, env, sessionID, streamID, map[string]any{"ack": jtis, "maxEvents": 0, "returnImmediately": true})
		if held := heldEventIDs(t, env, streamID); len(held) != 0 {
			t.Fatalf("the stream still holds %v", held)
		}
	}

	// RFC 8936 Section 2.2, returnImmediately: "An OPTIONAL JSON boolean value
	// that indicates the SET Transmitter SHOULD return an immediate response
	// even if no results are available (short polling)." The timeout interval
	// here is an hour, so an answer within seconds is one that did not wait
	// for it.
	t.Run("returnImmediately true with no SET", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, env.server.URL+"/ssf/poll/"+streamID, strings.NewReader(`{"returnImmediately":true}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(lookingGlassSessionHeader, sessionID)
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("the Transmitter did not answer a poll with returnImmediately true and no SET to return at once: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("poll %d: %v %s", resp.StatusCode, err, body)
		}
		if sets := pollSetsObject(t, body); len(sets) != 0 {
			t.Fatalf("the poll returned %d SET(s), want none", len(sets))
		}
	})

	t.Run("a SET made during the wait", func(t *testing.T) {
		made := later(verification("during-the-wait"))
		sets, _ := timedPoll(t, env, sessionID, streamID, map[string]any{})
		if err := <-made; err != nil {
			t.Fatalf("verification: %v", err)
		}
		if len(sets) != 1 {
			t.Fatalf("the long poll returned %d SET(s), want the one made while it waited", len(sets))
		}
		shown, emitted := lookingGlassEvent(t, env, sessionID, "Transmitter: long poll answered, a SET is available")
		if !emitted || shown.Data["timed_out"] != false {
			t.Errorf("the wait was not reported to the Looking Glass session: %+v", shown.Data)
		}
		if len(shown.Annotations) == 0 {
			t.Error("the wait is shown with no statement of the specification")
		}
		for jti := range sets {
			acknowledge(t, jti)
		}
	})

	// Section 2.4.2: "If it is "false", then a long poll will still occur
	// until an event is ready to be returned, even though no events will be
	// returned."
	t.Run("maxEvents 0", func(t *testing.T) {
		made := later(verification("acknowledge-only"))
		sets, _ := timedPoll(t, env, sessionID, streamID, map[string]any{"maxEvents": 0})
		if err := <-made; err != nil {
			t.Fatalf("verification: %v", err)
		}
		if len(sets) != 0 {
			t.Fatalf("the poll with maxEvents 0 returned %d SET(s)", len(sets))
		}
		held := heldEventIDs(t, env, streamID)
		if len(held) != 1 {
			t.Fatalf("the stream holds %d SET(s) after the poll, want the one that ended the wait", len(held))
		}
		acknowledge(t, held...)
	})

	// OpenID SSF 1.0 Section 8.1.2.1: "The Transmitter SHOULD hold any events
	// it would have transmitted while paused, and SHOULD transmit them when
	// the stream's status becomes "enabled"."
	t.Run("a held SET of a stream enabled during the wait", func(t *testing.T) {
		setStreamStatus(t, env, sessionID, streamID, StreamStatusPaused)
		held := fireAccountDisabled(t, env, sessionID)
		if held == "" {
			t.Fatal("no SET was held for the paused stream")
		}
		enabled := later(func() error {
			stream, err := env.plugin.storage.GetStreamByID(context.Background(), streamID)
			if err != nil {
				return err
			}
			return env.plugin.transmitter.SetStreamStatus(context.Background(), stream, StreamStatusEnabled)
		})
		sets, _ := timedPoll(t, env, sessionID, streamID, map[string]any{})
		if err := <-enabled; err != nil {
			t.Fatalf("enable: %v", err)
		}
		if sets[held] == "" {
			t.Fatalf("the long poll did not return the held SET %s once the stream was enabled: %v", held, sets)
		}
	})
}
