package ssf

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
)

type outcome = conformance.ArtefactOutcome

const (
	accepted = conformance.OutcomeAccepted
	rejected = conformance.OutcomeRejected
)

// streamClientID is the Mock IdP's seeded Event Receiver client.
const streamClientID = "ssf-stream-client"

// verificationEvent is the event type of a Verification Event (OpenID Shared
// Signals Framework 1.0 Section 8.1.4.1).
const verificationEvent = "https://schemas.openid.net/secevent/ssf/event-type/verification"

// pollDelivery is the delivery method of RFC 8936.
const pollDelivery = "urn:ietf:rfc:8936"

// receiver is the conformance client acting as an Event Receiver: the
// Transmitter Configuration Metadata it read and an access token for the
// seeded stream client. A Transmitter accepts Bearer tokens only when it is
// configured with its authorization server's JWK Set location
// (SSF_AS_JWKS_URI), as the deployed app is; a local server needs it set.
type receiver struct {
	ctx      context.Context
	env      *capture.Env
	metadata map[string]any
	// The endpoints the metadata names, each on the app under capture.
	configuration, status, verification, jwks string

	secret, token string
	lifetime      time.Duration
	streams       []string
}

// stream is a stream configuration the Transmitter returned.
type stream struct {
	id            string
	pollEndpoint  string
	configuration map[string]any
}

// deliveredSET is the Security Event Token of a Verification Event, as a poll
// response delivered it.
type deliveredSET struct {
	stream         *stream
	state          string
	jti, compact   string
	header, claims map[string]any
}

// transmitterConfiguration reads the Transmitter Configuration Metadata from
// the path OpenID Shared Signals Framework 1.0 Section 7.2 forms from the
// Issuer, which here has no path component.
func transmitterConfiguration(ctx context.Context, env *capture.Env, record bool) (map[string]any, error) {
	target := env.BaseURL + "/.well-known/ssf-configuration"
	var resp *capture.Response
	var err error
	if record {
		resp, err = capture.FetchMetadata(ctx, env, target)
	} else {
		var req *http.Request
		if req, err = http.NewRequest(http.MethodGet, target, nil); err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		if resp, err = env.Setup(ctx, req); err == nil && resp.Status != http.StatusOK {
			err = fmt.Errorf("%s was answered %d %s", target, resp.Status, capture.Truncate(resp.Body))
		}
	}
	if err != nil {
		return nil, err
	}
	return resp.JSON()
}

// openReceiver reads the metadata, recorded or not, and obtains the access
// token, which is never recorded. The caller closes the receiver.
func openReceiver(ctx context.Context, env *capture.Env, recordMetadata bool) (*receiver, error) {
	metadata, err := transmitterConfiguration(ctx, env, recordMetadata)
	if err != nil {
		return nil, err
	}
	if metadata["issuer"] != env.BaseURL {
		return nil, fmt.Errorf("the Transmitter's issuer %v is not %q", metadata["issuer"], env.BaseURL)
	}
	r := &receiver{ctx: ctx, env: env, metadata: metadata}
	for name, endpoint := range map[string]*string{
		"configuration_endpoint": &r.configuration,
		"status_endpoint":        &r.status,
		"verification_endpoint":  &r.verification,
		"jwks_uri":               &r.jwks,
	} {
		value, _ := metadata[name].(string)
		if err := onTheApp(env, name, value); err != nil {
			return nil, err
		}
		*endpoint = value
	}

	secret, tokenEndpoint, err := capture.DemoClient(ctx, env, streamClientID)
	if err != nil {
		return nil, err
	}
	tokenRequest, err := capture.NewForm(tokenEndpoint, url.Values{"grant_type": {"client_credentials"}, "scope": {"ssf.manage ssf.read"}})
	if err != nil {
		return nil, err
	}
	crypto.SetClientBasicAuth(tokenRequest, streamClientID, secret)
	tokenResponse, err := env.Setup(ctx, tokenRequest)
	if err != nil {
		return nil, err
	}
	tokens, err := tokenResponse.JSON()
	if err != nil {
		return nil, err
	}
	accessToken, _ := tokens["access_token"].(string)
	if tokenResponse.Status != http.StatusOK || accessToken == "" {
		return nil, fmt.Errorf("the token endpoint answered %d %s", tokenResponse.Status, capture.Truncate(tokenResponse.Body))
	}
	r.secret, r.token, r.lifetime = secret, accessToken, capture.AccessTokenLifetime(tokens)
	return r, nil
}

// close deletes the streams the receiver created and revokes its access
// token. The token is in the recorded requests: one that cannot be revoked
// must expire before the artefact is published.
func (r *receiver) close() {
	for _, id := range r.streams {
		_, _ = r.send(http.MethodDelete, r.streamURL(id), nil, false)
	}
	if err := capture.RevokeAccessToken(r.ctx, r.env, streamClientID, r.secret, r.token); err != nil {
		r.env.NoteExpiry(r.lifetime)
	}
}

// streamURL is the Configuration Endpoint with a stream_id query parameter.
func (r *receiver) streamURL(id string) string {
	return r.configuration + "?stream_id=" + url.QueryEscape(id)
}

// request builds a request with a JSON body, or none when body is nil.
func request(method, target string, body any) (*http.Request, error) {
	if body == nil {
		return http.NewRequest(method, target, nil)
	}
	req, err := capture.NewJSON(target, body)
	if err != nil {
		return nil, err
	}
	req.Method = method
	return req, nil
}

// send sends a request with the receiver's access token.
func (r *receiver) send(method, target string, body any, record bool) (*capture.Response, error) {
	req, err := request(method, target, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	if record {
		return r.env.Do(r.ctx, req)
	}
	return r.env.Setup(r.ctx, req)
}

// sessionRevokedEvent and credentialChangeEvent are CAEP event types this
// Transmitter lists in events_supported.
const (
	sessionRevokedEvent   = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	credentialChangeEvent = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
)

// pollStream is a request for a stream that uses poll delivery and carries
// Verification Events only. The Verification Event type is not one a
// Receiver subscribes to: the Transmitter sends it on every stream and does
// not list it in events_supported, so the stream's events_delivered is empty
// and no event another visitor triggers reaches it.
func pollStream() map[string]any {
	return streamRequest(verificationEvent)
}

// eventStream is a request for a poll stream that delivers the CAEP
// session-revoked event type. A scenario that creates one does not poll it.
func eventStream() map[string]any {
	return streamRequest(sessionRevokedEvent)
}

func streamRequest(events ...string) map[string]any {
	return map[string]any{
		"delivery":         map[string]any{"method": pollDelivery},
		"events_requested": events,
		"description":      "ProtocolSoup conformance capture",
	}
}

// createStream creates a stream and has close delete it.
func (r *receiver) createStream(body map[string]any, record bool) (*stream, error) {
	created, err := r.send(http.MethodPost, r.configuration, body, record)
	if err != nil {
		return nil, err
	}
	configuration, err := created.JSON()
	if err != nil {
		return nil, err
	}
	s := &stream{configuration: configuration}
	s.id, _ = configuration["stream_id"].(string)
	if created.Status != http.StatusCreated || s.id == "" {
		return nil, fmt.Errorf("creating the stream was answered %d %s", created.Status, capture.Truncate(created.Body))
	}
	r.streams = append(r.streams, s.id)
	delivery, _ := configuration["delivery"].(map[string]any)
	s.pollEndpoint, _ = delivery["endpoint_url"].(string)
	if err := onTheApp(r.env, "the stream's poll endpoint_url", s.pollEndpoint); err != nil {
		return nil, err
	}
	return s, nil
}

// verify asks for a Verification Event and requires the 204 that says the
// Transmitter will send one.
func (r *receiver) verify(s *stream, state string, record bool) error {
	resp, err := r.send(http.MethodPost, r.verification, map[string]any{"stream_id": s.id, "state": state}, record)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusNoContent {
		return fmt.Errorf("the verification request was answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
	return nil
}

// setStatus updates the stream's status at the Status Endpoint.
func (r *receiver) setStatus(s *stream, status string) error {
	resp, err := r.send(http.MethodPost, r.status, map[string]any{"stream_id": s.id, "status": status}, true)
	if err != nil {
		return err
	}
	body, err := resp.JSON()
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK || body["status"] != status {
		return fmt.Errorf("the status update to %s was answered %d %s", status, resp.Status, capture.Truncate(resp.Body))
	}
	return nil
}

// poll sends a poll request and returns the SETs of the response by jti.
func (r *receiver) poll(s *stream, body map[string]any, record bool) (map[string]string, error) {
	resp, err := r.send(http.MethodPost, s.pollEndpoint, body, record)
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, fmt.Errorf("the poll was answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
	var document struct {
		Sets map[string]string `json:"sets"`
	}
	if err := json.Unmarshal(resp.Body, &document); err != nil {
		return nil, fmt.Errorf("the poll response is not a JSON object with a sets object: %s", capture.Truncate(resp.Body))
	}
	if document.Sets == nil {
		return nil, fmt.Errorf("the poll response carries no sets object: %s", capture.Truncate(resp.Body))
	}
	return document.Sets, nil
}

// pollEmpty records a poll and requires that it delivers no SET.
func (r *receiver) pollEmpty(s *stream, body map[string]any) error {
	sets, err := r.poll(s, body, true)
	if err != nil {
		return err
	}
	if len(sets) != 0 {
		return fmt.Errorf("the poll delivered %d SETs, want none", len(sets))
	}
	return nil
}

// pollOne records a poll that delivers the one SET the stream holds, decodes
// it, and acknowledges it in a request that is not recorded (RFC 8936 Section
// 2.4).
func (r *receiver) pollOne(s *stream, state string) (*deliveredSET, error) {
	sets, err := r.poll(s, map[string]any{"returnImmediately": true}, true)
	if err != nil {
		return nil, err
	}
	return r.delivered(s, state, sets)
}

// delivered decodes the one SET of a poll response and acknowledges it in a
// request that is not recorded.
func (r *receiver) delivered(s *stream, state string, sets map[string]string) (*deliveredSET, error) {
	if len(sets) != 1 {
		return nil, fmt.Errorf("the poll delivered %d SETs, want 1", len(sets))
	}
	var err error
	d := &deliveredSET{stream: s, state: state}
	for jti, compact := range sets {
		d.jti, d.compact = jti, compact
	}
	if _, err := r.poll(s, map[string]any{"ack": []string{d.jti}, "returnImmediately": true}, false); err != nil {
		return nil, err
	}
	if d.header, d.claims, err = capture.JWTParts(d.compact); err != nil {
		return nil, err
	}
	return d, nil
}

// verificationSET creates a poll stream, asks the Transmitter to verify it
// with a state value chosen for the run, and polls for the SET. The
// verification request and the poll are recorded.
func (r *receiver) verificationSET(recordCreate bool) (*deliveredSET, error) {
	s, err := r.createStream(pollStream(), recordCreate)
	if err != nil {
		return nil, err
	}
	state, err := randomValue()
	if err != nil {
		return nil, err
	}
	if err := r.verify(s, state, true); err != nil {
		return nil, err
	}
	return r.pollOne(s, state)
}

// issuedSET has the Transmitter issue a Verification Event for a poll stream
// the receiver creates, and returns its SET. No request is recorded.
func (r *receiver) issuedSET() (*deliveredSET, error) {
	s, err := r.createStream(pollStream(), false)
	if err != nil {
		return nil, err
	}
	state, err := randomValue()
	if err != nil {
		return nil, err
	}
	if err := r.verify(s, state, false); err != nil {
		return nil, err
	}
	sets, err := r.poll(s, map[string]any{"returnImmediately": true}, false)
	if err != nil {
		return nil, err
	}
	return r.delivered(s, state, sets)
}

// events returns the members of the SET's events claim.
func (d *deliveredSET) events() map[string]any {
	events, _ := d.claims["events"].(map[string]any)
	return events
}

// asReceiver is a scenario the conformance client runs as an Event Receiver.
func asReceiver(name, description string, expected outcome, recordMetadata bool, run func(r *receiver) (outcome, error)) *capture.Scenario {
	return &capture.Scenario{
		Name:        name,
		Description: description,
		Actor:       conformance.ActorConformanceClient,
		Expected:    expected,
		Run: func(ctx context.Context, env *capture.Env) (outcome, error) {
			r, err := openReceiver(ctx, env, recordMetadata)
			if err != nil {
				return "", err
			}
			defer r.close()
			return run(r)
		},
	}
}

// answered maps the status of a response to an outcome: success is the
// status of the conformant exchange, refusal the status of the refusal.
func answered(resp *capture.Response, success, refusal int) (outcome, error) {
	switch resp.Status {
	case success:
		return accepted, nil
	case refusal:
		return rejected, nil
	}
	return "", fmt.Errorf("the request was answered %d %s", resp.Status, capture.Truncate(resp.Body))
}
