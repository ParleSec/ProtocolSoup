package capture

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/clientaddr"
	"github.com/ParleSec/ProtocolSoup/internal/ratelimit"
)

// behindTheRequestLimiter serves handler behind the apps' own request
// limiter, which admits limit requests a second from the test's one client.
func behindTheRequestLimiter(t *testing.T, limit int, handler http.Handler) *httptest.Server {
	t.Helper()
	clients, err := clientaddr.NewResolver("Fly-Client-IP", nil)
	if err != nil {
		t.Fatal(err)
	}
	limited := ratelimit.New(limit, time.Second, clients).Limit(handler)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The test connects from this host, as a deployment's proxy does. The
		// proxy names the client it forwards for, and the request is counted
		// under that client.
		r.Header.Set("Fly-Client-IP", "203.0.113.9")
		limited.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server
}

// Two runs that leave from one network address share one client's allowance,
// so the request limiter refuses some of what each sends. A refused request
// did not reach its route: the client waits as long as the refusal says and
// sends the same request again, and the artefact keeps both attempts.
func TestARequestTheRequestLimiterRefusesIsSentAgain(t *testing.T) {
	var received []string
	answers := 0
	server := behindTheRequestLimiter(t, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received = append(received, string(body))
		// The route numbers its answers, so an answer says how many requests
		// reached the route before it.
		answers++
		_, _ = w.Write([]byte("answer " + strconv.Itoa(answers)))
	}))
	recorder := NewRecorder(nil)
	env := NewEnv(server.URL, "", "", recorder, 6000)
	posted := 0
	post := func(send func(context.Context, *http.Request) (*Response, error), body string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, server.URL+"/route", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := send(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		posted++
		if want := "answer " + strconv.Itoa(posted); resp.Status != http.StatusOK || string(resp.Body) != want {
			t.Fatalf("request %q was answered %d %q, want %q: the scenario is given the route's answer, not the refusal", body, resp.Status, resp.Body, want)
		}
	}

	// Preparation is refused and sent again like any request, and is not recorded.
	post(env.Setup, "a")
	post(env.Setup, "b")
	post(env.Setup, "c")
	if env.Refusals() != 1 || len(recorder.Resent()) != 0 || len(recorder.Take()) != 0 {
		t.Fatalf("after preparation: %d refusals, %v resent; want one refusal and nothing recorded", env.Refusals(), recorder.Resent())
	}

	post(env.Do, "d")
	post(env.Do, "e")
	if got := strings.Join(received, ""); got != "abcde" {
		t.Fatalf("the route received %q; each request reaches it once, with its body, in order", got)
	}
	if env.Refusals() != 2 {
		t.Fatalf("refusals = %d, want 2", env.Refusals())
	}
	resent := recorder.Resent()
	exchanges := recorder.Take()
	if len(exchanges) != 3 || len(resent) != 1 || resent[0] != 1 {
		t.Fatalf("recorded %d exchanges with %v resent; want d, then e refused at position 1, then e answered", len(exchanges), resent)
	}
	refused, answered := exchanges[1], exchanges[2]
	if refused.Response.Status != http.StatusTooManyRequests || refused.Response.Headers["Retry-After"][0] != "1" ||
		!strings.HasPrefix(refused.Response.Body.Data, requestLimitRefusal) {
		t.Fatalf("the refused attempt was recorded as %d %+v", refused.Response.Status, refused.Response.Body)
	}
	if answered.Response.Status != http.StatusOK || refused.Request.Body.Data != "e" || answered.Request.Body.Data != "e" {
		t.Fatalf("the attempts carried %q and %q, answered %d; want the same request twice",
			refused.Request.Body.Data, answered.Request.Body.Data, answered.Response.Status)
	}
	if len(recorder.Resent()) != 0 {
		t.Fatal("taking the exchanges clears which of them were sent again")
	}
}

// A route can answer 429 for a reason of its own. That is the route's answer
// to the scenario's request, so the scenario is given it.
func TestARoutesOwn429IsItsAnswer(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Retry-After", "1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"slow_down"}`))
	}))
	defer server.Close()
	recorder := NewRecorder(nil)
	env := NewEnv(server.URL, "", "", recorder, 6000)
	req, err := http.NewRequest(http.MethodGet, server.URL+"/route", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := env.Do(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusTooManyRequests || calls != 1 || env.Refusals() != 0 || len(recorder.Resent()) != 0 {
		t.Fatalf("status %d after %d calls and %d refusals; want the route's 429, asked for once", resp.Status, calls, env.Refusals())
	}
}

// TestRecorderKeepsWholeBodies checks the recorder stores what crossed the
// wire in full, including bodies far beyond the Looking Glass capture limit.
func TestRecorderKeepsWholeBodies(t *testing.T) {
	large := strings.Repeat("y", 300*1024)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Echo-Length", r.Header.Get("Content-Length"))
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write(append(body, large...))
	}))
	defer server.Close()

	recorder := NewRecorder(nil)
	client := &http.Client{Transport: recorder}
	req, err := http.NewRequest(http.MethodPost, server.URL+"/echo?x=1", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/plain")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	received, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if len(received) != len("hello")+len(large) {
		t.Fatalf("caller received %d bytes; the recorder must hand the body on intact", len(received))
	}

	exchanges := recorder.Take()
	if len(exchanges) != 1 {
		t.Fatalf("recorded %d exchanges, want 1", len(exchanges))
	}
	exchange := exchanges[0]
	if exchange.Request.Body == nil || exchange.Request.Body.Data != "hello" {
		t.Fatalf("request body = %+v", exchange.Request.Body)
	}
	if got := exchange.Request.Headers["User-Agent"]; len(got) != 1 || got[0] != UserAgent {
		t.Fatalf("User-Agent = %v", got)
	}
	if got := exchange.Request.Headers["Host"]; len(got) != 1 || got[0] == "" {
		t.Fatalf("Host = %v", got)
	}
	if exchange.Response.Status != http.StatusTeapot || exchange.Response.Body == nil {
		t.Fatalf("response = %+v", exchange.Response)
	}
	if body := exchange.Response.Body; body.Truncated || len(body.Data) != len("hello")+len(large) || body.Size != int64(len(body.Data)) {
		t.Fatalf("response body truncated=%t len=%d size=%d", body.Truncated, len(body.Data), body.Size)
	}
	if exchange.Request.Raw == nil || !strings.HasPrefix(exchange.Request.Raw.Data, "POST /echo?x=1 HTTP/1.1\r\n") {
		t.Fatalf("raw request = %+v", exchange.Request.Raw)
	}
	if exchange.Meta.CaptureSource != "conformance_client" || exchange.Meta.BodyLimitBytes != 0 {
		t.Fatalf("meta = %+v", exchange.Meta)
	}
	if len(recorder.Take()) != 0 {
		t.Fatal("Take must clear the recorded exchanges")
	}
}
