package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultRequestsPerMinute keeps the client well under the 100 requests per
// minute that production accepts from one client network on its protocol
// routes.
const DefaultRequestsPerMinute = 60

// requestLimitRefusal is how the apps' request limiter (internal/ratelimit)
// begins the body of the 429 (Too Many Requests) it refuses a request with.
// Other routes answer 429 for reasons of their own, and a scenario that
// provokes one is given it.
const requestLimitRefusal = "Rate limit exceeded: this network has sent "

// requestLimitPatience is the longest one request waits on the request
// limiter before the scenario is given the refusal itself.
const requestLimitPatience = 2 * time.Minute

// Env is what a scenario uses to talk to the deployed servers.
type Env struct {
	// BaseURL is the main app, e.g. https://protocolsoup.com.
	BaseURL string
	// WalletURL is the hosted wallet, e.g. https://wallet.protocolsoup.com.
	WalletURL string
	// CounterpartyURL is the deliberately broken counterparty, when deployed.
	CounterpartyURL string

	recorded   *http.Client
	unrecorded *http.Client
	recorder   *Recorder
	pace       <-chan time.Time
	slots      atomic.Int64
	refusals   atomic.Int64
	// shardWithoutWallet names the shard this run is, when it is one that
	// must not call the hosted wallet.
	shardWithoutWallet string

	mu        sync.Mutex
	expiresAt time.Time
	// transactions holds, by request_id, the transaction_id the verifier
	// returned to this client when it created the request.
	transactions map[string]string
}

// NewEnv builds an Env whose recorded requests go through recorder. Both
// clients return redirects instead of following them, so each hop is an
// explicit, recorded request.
func NewEnv(baseURL, walletURL, counterpartyURL string, recorder *Recorder, requestsPerMinute int) *Env {
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if requestsPerMinute <= 0 {
		requestsPerMinute = DefaultRequestsPerMinute
	}
	return &Env{
		BaseURL:         strings.TrimRight(baseURL, "/"),
		WalletURL:       strings.TrimRight(walletURL, "/"),
		CounterpartyURL: strings.TrimRight(counterpartyURL, "/"),
		recorded:        &http.Client{Transport: recorder, CheckRedirect: noRedirect, Timeout: 30 * time.Second},
		unrecorded:      &http.Client{Transport: NewTransport(), CheckRedirect: noRedirect, Timeout: 30 * time.Second},
		recorder:        recorder,
		pace:            time.Tick(time.Minute / time.Duration(requestsPerMinute)),
	}
}

// Response is a fully read HTTP response.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// JSON decodes the body as a JSON object.
func (r *Response) JSON() (map[string]any, error) {
	var out map[string]any
	if err := json.Unmarshal(r.Body, &out); err != nil {
		return nil, fmt.Errorf("decode %d response: %w: %s", r.Status, err, Truncate(r.Body))
	}
	return out, nil
}

// Error returns the OAuth-style "error" member of a JSON body, or "".
func (r *Response) Error() string {
	body, err := r.JSON()
	if err != nil {
		return ""
	}
	value, _ := body["error"].(string)
	return value
}

// Do sends req and records the exchange as part of the current artefact.
func (e *Env) Do(ctx context.Context, req *http.Request) (*Response, error) {
	return e.send(ctx, e.recorded, req)
}

// Setup sends req without recording it. Scenarios use it for preparation
// the artefact is not about, such as creating the offer whose token
// exchange is the subject; it is still a real request to the same server.
func (e *Env) Setup(ctx context.Context, req *http.Request) (*Response, error) {
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", UserAgent)
	}
	return e.send(ctx, e.unrecorded, req)
}

// Pace waits for n of the run's request slots without sending anything, so a
// request that makes another party send several requests of its own on the
// client's behalf, such as a call that has the hosted wallet run an issuance
// against the main app, stays within the main app's rate limit as well.
func (e *Env) Pace(ctx context.Context, n int) error {
	for ; n > 0; n-- {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-e.pace:
			e.slots.Add(1)
		}
	}
	return nil
}

// Slots is how many request slots the run has used so far. At the paced rate
// a slot is a fixed length of time, so the count says how long a requirement
// takes whatever rate the run was given.
func (e *Env) Slots() int64 {
	return e.slots.Load()
}

// Refusals is how many requests the request limiter has refused so far. The
// run keeps to one client's allowance, so a refusal means another client is
// sending from the same network address.
func (e *Env) Refusals() int64 {
	return e.refusals.Load()
}

// send sends req in the run's next request slot. A request the request
// limiter refuses was not seen by the route it was for, so it is sent again,
// unchanged, after the wait the refusal names (RFC 6585 Section 4, RFC 9110
// Section 10.2.3). The refused attempt of a recorded request stays in the
// artefact, before the attempt that was answered.
func (e *Env) send(ctx context.Context, client *http.Client, req *http.Request) (*Response, error) {
	if err := e.Pace(ctx, 1); err != nil {
		return nil, err
	}
	var waited time.Duration
	for {
		resp, err := client.Do(req.WithContext(ctx))
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		response := &Response{Status: resp.StatusCode, Header: resp.Header, Body: body}

		wait, refused := requestLimitWait(response)
		if !refused || waited+wait > requestLimitPatience {
			return response, nil
		}
		again := req.Clone(ctx)
		if req.GetBody != nil {
			if again.Body, err = req.GetBody(); err != nil {
				return nil, err
			}
		} else if req.Body != nil && req.Body != http.NoBody {
			// The body was read once and cannot be read again.
			return response, nil
		}
		e.refusals.Add(1)
		if client == e.recorded {
			e.recorder.MarkResent()
		}
		waited += wait
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		req = again
	}
}

// requestLimitWait reports whether response is the request limiter refusing
// a request, and the wait its Retry-After names.
func requestLimitWait(response *Response) (time.Duration, bool) {
	if response.Status != http.StatusTooManyRequests || !bytes.HasPrefix(response.Body, []byte(requestLimitRefusal)) {
		return 0, false
	}
	seconds, err := strconv.Atoi(strings.TrimSpace(response.Header.Get("Retry-After")))
	if err != nil || seconds <= 0 {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true
}

// NoteExpiry records that something the run obtained (a token, a code, a
// request session) stays usable for lifetime from now. The artefact set is
// withheld until the latest such moment has passed.
func (e *Env) NoteExpiry(lifetime time.Duration) {
	at := time.Now().Add(lifetime)
	e.mu.Lock()
	if at.After(e.expiresAt) {
		e.expiresAt = at
	}
	e.mu.Unlock()
}

// PublishAfter is the latest expiry noted so far.
func (e *Env) PublishAfter() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.expiresAt
}

// noteTransaction keeps the transaction_id of a request the verifier created
// for this client, as the frontend of a Verifier keeps it in its session.
func (e *Env) noteTransaction(created map[string]any) {
	requestID, _ := created["request_id"].(string)
	transactionID, _ := created["transaction_id"].(string)
	if requestID == "" || transactionID == "" {
		return
	}
	e.mu.Lock()
	if e.transactions == nil {
		e.transactions = map[string]string{}
	}
	e.transactions[requestID] = transactionID
	e.mu.Unlock()
}

// TransactionID is the transaction_id the verifier returned for requestID.
func (e *Env) TransactionID(requestID string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	transactionID := e.transactions[requestID]
	if transactionID == "" {
		return "", fmt.Errorf("request creation returned no transaction_id for request %s", requestID)
	}
	return transactionID, nil
}

// NewForm builds a form-encoded POST.
func NewForm(target string, form url.Values) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req, nil
}

// NewJSON builds a JSON POST.
func NewJSON(target string, body any) (*http.Request, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(string(data)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

func Truncate(body []byte) string {
	const limit = 300
	if len(body) > limit {
		return string(body[:limit]) + "..."
	}
	return string(body)
}
