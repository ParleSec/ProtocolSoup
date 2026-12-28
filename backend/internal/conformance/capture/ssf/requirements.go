package ssf

import (
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

// longPollLead is how long the conformance client leaves a long poll open
// before it asks for the SET that poll waits for.
const longPollLead = 2 * time.Second

func init() {
	registerFramework()
	registerSET()
	registerPushDelivery()
	registerPollDelivery()
}

// What the scenarios have in common.
const (
	actsAsReceiver = "The conformance client acts as an Event Receiver with an access token for the seeded stream client."
	// What a scenario leaves out of the record.
	tokenNote = " The token request and the request that deletes the stream are not recorded. The access token is revoked afterwards."
	setupNote = " The token request and the requests that create and delete the stream are not recorded. The access token is revoked afterwards."
	ackNote   = " The token request, the requests that create and delete the stream, and the request that acknowledges the SET are not recorded. The access token is revoked afterwards."

	verificationExchange = actsAsReceiver + " It asks the Transmitter to verify a poll stream it created, with a state value it chose, and polls. The poll response carries the Verification Event as a Security Event Token."
)

// Why a kind of exchange cannot be captured for a requirement.
const (
	transmitterSends = "The requirement says what the Transmitter sends. No request a Receiver sends is refused under it."
	noRefusal        = "The requirement says what the Transmitter accepts or does. No request a Receiver sends is refused under it."
	errorResponse    = "The requirement constrains the response to a push the receiver refuses, so every exchange that shows it is a refusal. The failing exchange is that response."
)

// pushedToReceiver is the reason for an exchange in which the built-in
// receiver is sent a SET.
func pushedToReceiver(shows string) string {
	return "The exchange is a SET pushed to the built-in receiver. Its endpoint takes a request only with the deployment's bearer token, and a SET it validates is signed with the Transmitter's key. A capture holds neither. The self-test " + shows
}

// pushedByTransmitter is the reason for an exchange in which the Transmitter
// pushes a SET.
func pushedByTransmitter(shows string) string {
	return "The exchange is a push from the Transmitter to a Receiver's endpoint_url. A capture reaches only ProtocolSoup's own apps and serves no endpoint for the Transmitter to push to. The self-test " + shows
}

// receiverReads is the reason for an exchange the built-in receiver starts.
func receiverReads(shows string) string {
	return "The requirement binds the Receiver. The built-in receiver reads the Transmitter Configuration Metadata and its stream configurations when a SET is pushed to it, and its endpoint takes a request only with the deployment's bearer token, which a capture does not hold. The self-test " + shows
}

// changesDemoState is the reason for an exchange that delivers a CAEP or RISC
// event.
func changesDemoState(shows string) string {
	return "The exchange delivers a CAEP or RISC event. Triggering one changes the state of a demo user for every visitor of the deployed app, so a capture asks for Verification Events only. The self-test " + shows
}

func entry(passing *capture.Scenario, failing ...*capture.Scenario) capture.Entry {
	return capture.Entry{Passing: passing, Failing: failing}
}

func passingOnly(passing *capture.Scenario, reason string) capture.Entry {
	return capture.Entry{Passing: passing, Unavailable: map[conformance.ArtefactKind]string{conformance.KindFailing: reason}}
}

func failingOnly(reason string, failing ...*capture.Scenario) capture.Entry {
	return capture.Entry{Failing: failing, Unavailable: map[conformance.ArtefactKind]string{conformance.KindPassing: reason}}
}

func neither(reason string) capture.Entry {
	return capture.Entry{Unavailable: map[conformance.ArtefactKind]string{
		conformance.KindPassing: reason,
		conformance.KindFailing: reason,
	}}
}

// metadataScenario is a passing scenario: check inspects the Transmitter
// Configuration Metadata, which is the one recorded exchange.
func metadataScenario(name, shows string, check func(env *capture.Env, metadata map[string]any) error) *capture.Scenario {
	return &capture.Scenario{
		Name:        name,
		Description: "The conformance client fetches the Transmitter Configuration Metadata from /.well-known/ssf-configuration. " + shows,
		Actor:       conformance.ActorConformanceClient,
		Expected:    accepted,
		Run: func(ctx context.Context, env *capture.Env) (outcome, error) {
			metadata, err := transmitterConfiguration(ctx, env, true)
			if err != nil {
				return "", err
			}
			if err := check(env, metadata); err != nil {
				return "", err
			}
			return accepted, nil
		},
	}
}

// streamScenario is a passing scenario: check inspects the stream
// configuration the Transmitter returns for the creation request, which is
// the one recorded exchange.
func streamScenario(name, shows string, body map[string]any, check func(r *receiver, s *stream) error) *capture.Scenario {
	return asReceiver(name, actsAsReceiver+" It creates a stream at the Configuration Endpoint. "+shows+tokenNote, accepted, false,
		func(r *receiver) (outcome, error) {
			s, err := r.createStream(body, true)
			if err != nil {
				return "", err
			}
			if err := check(r, s); err != nil {
				return "", err
			}
			return accepted, nil
		})
}

// setScenario is a passing scenario: check inspects the SET of a
// Verification Event. The verification request and the poll that delivers
// the SET are recorded.
func setScenario(name, shows string, check func(d *deliveredSET) error) *capture.Scenario {
	return asReceiver(name, verificationExchange+" "+shows+ackNote, accepted, false,
		func(r *receiver) (outcome, error) {
			d, err := r.verificationSET(false)
			if err != nil {
				return "", err
			}
			if err := check(d); err != nil {
				return "", err
			}
			return accepted, nil
		})
}

// configurationChange is a scenario that sends one PATCH or PUT for a stream
// the client created for the CAEP session-revoked event type, which is the
// one recorded exchange. A 200 is the Transmitter accepting it, whose stream
// configuration check then inspects; a 400 is the refusal.
func configurationChange(name, description string, expected outcome, method string, body func(s *stream) map[string]any, check func(s *stream, updated map[string]any) error) *capture.Scenario {
	return asReceiver(name, actsAsReceiver+" "+description+setupNote, expected, false,
		func(r *receiver) (outcome, error) {
			s, err := r.createStream(eventStream(), false)
			if err != nil {
				return "", err
			}
			resp, err := r.send(method, r.configuration, body(s), true)
			if err != nil {
				return "", err
			}
			result, err := answered(resp, http.StatusOK, http.StatusBadRequest)
			if err != nil || result == rejected || check == nil {
				return result, err
			}
			updated, err := resp.JSON()
			if err != nil {
				return "", err
			}
			if err := check(s, updated); err != nil {
				return "", err
			}
			return accepted, nil
		})
}

// replacement is the PUT body that states every Receiver-Supplied property
// of a stream as eventStream created it, with extra members added.
func replacement(s *stream, extra map[string]any) map[string]any {
	body := eventStream()
	body["stream_id"] = s.id
	for name, value := range extra {
		body[name] = value
	}
	return body
}

// verificationRequest is a scenario whose last recorded exchange is a
// verification request with body: 204 is the Transmitter accepting it,
// refusal the status of a refusal. With first set, a conformant verification
// request is recorded before it.
func verificationRequest(name, description string, expected outcome, first bool, refusal int, body func(s *stream, state string) map[string]any) *capture.Scenario {
	return asReceiver(name, actsAsReceiver+" "+description+setupNote, expected, false,
		func(r *receiver) (outcome, error) {
			s, err := r.createStream(pollStream(), false)
			if err != nil {
				return "", err
			}
			state, err := randomValue()
			if err != nil {
				return "", err
			}
			if first {
				if err := r.verify(s, state, true); err != nil {
					return "", err
				}
			}
			resp, err := r.send(http.MethodPost, r.verification, body(s, state), true)
			if err != nil {
				return "", err
			}
			return answered(resp, http.StatusNoContent, refusal)
		})
}

// streamRead is a scenario whose one recorded exchange is a GET at the
// Configuration Endpoint, built by read for a stream the client created.
func streamRead(name, description string, expected outcome, refusal int, read func(r *receiver, s *stream) (*capture.Response, error), check func(s *stream, resp *capture.Response) error) *capture.Scenario {
	return asReceiver(name, actsAsReceiver+" "+description+setupNote, expected, false,
		func(r *receiver) (outcome, error) {
			s, err := r.createStream(pollStream(), false)
			if err != nil {
				return "", err
			}
			resp, err := read(r, s)
			if err != nil {
				return "", err
			}
			result, err := answered(resp, http.StatusOK, refusal)
			if err != nil {
				return "", err
			}
			if check != nil {
				if err := check(s, resp); err != nil {
					return "", err
				}
			}
			return result, nil
		})
}

// statusScenario is a passing scenario over a poll stream the client
// created: run changes its status and polls, and every request it sends is
// recorded.
func statusScenario(name, description string, run func(r *receiver, s *stream, state string) error) *capture.Scenario {
	return asReceiver(name, actsAsReceiver+" "+description+setupNote, accepted, false,
		func(r *receiver) (outcome, error) {
			s, err := r.createStream(pollStream(), false)
			if err != nil {
				return "", err
			}
			state, err := randomValue()
			if err != nil {
				return "", err
			}
			if err := run(r, s, state); err != nil {
				return "", err
			}
			return accepted, nil
		})
}

func overHTTPS(env *capture.Env) bool { return strings.HasPrefix(env.BaseURL, "https://") }

// issuerIdentifier requires value to be the Transmitter's Issuer: the origin
// under capture, with no query or fragment component. On the deployed app it
// uses the https scheme; a local run reaches the app over loopback http.
func issuerIdentifier(env *capture.Env, name string, value any) error {
	issuer, _ := value.(string)
	parsed, err := url.Parse(issuer)
	if err != nil || issuer != env.BaseURL || strings.ContainsAny(issuer, "?#") {
		return fmt.Errorf("%s is %v, want %q", name, value, env.BaseURL)
	}
	if overHTTPS(env) && parsed.Scheme != "https" {
		return fmt.Errorf("%s %q does not use the https scheme", name, issuer)
	}
	return nil
}

// stringList reads a JSON array of strings.
func stringList(value any) ([]string, bool) {
	items, isArray := value.([]any)
	if !isArray {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, isString := item.(string)
		if !isString {
			return nil, false
		}
		out = append(out, text)
	}
	return out, true
}

func lists(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// namesStreamClient reports whether an aud value, a string or an array of
// strings, names the stream client.
func namesStreamClient(aud any) bool {
	if one, isString := aud.(string); isString {
		return one == streamClientID
	}
	audiences, isList := stringList(aud)
	return isList && lists(audiences, streamClientID)
}

// subjectIdentifier returns the top-level sub_id of the SET.
func (d *deliveredSET) subjectIdentifier() (map[string]any, error) {
	subject, isObject := d.claims["sub_id"].(map[string]any)
	if !isObject {
		return nil, fmt.Errorf("the SET's sub_id is %v, not a JSON object", d.claims["sub_id"])
	}
	return subject, nil
}

func (d *deliveredSET) lacks(claim string) error {
	if value, present := d.claims[claim]; present {
		return fmt.Errorf("the SET carries %s: %v", claim, value)
	}
	return nil
}

func (d *deliveredSET) explicitlyTyped() error {
	if d.header["typ"] != "secevent+jwt" {
		return fmt.Errorf("the SET's typ is %v", d.header["typ"])
	}
	return nil
}

func registerFramework() {
	capture.Register("SSF-001", passingOnly(
		setScenario("top-level-sub-id", "Its claims carry a top-level sub_id, a JSON object that names the stream.",
			func(d *deliveredSET) error {
				_, err := d.subjectIdentifier()
				return err
			}),
		transmitterSends))

	capture.Register("SSF-002", neither(changesDemoState("shows the top-level sub_id of the SET of each CAEP and RISC event type the Transmitter sends.")))

	capture.Register("SSF-003", passingOnly(
		setScenario("explicit-typing", "Its JOSE header carries typ with the value secevent+jwt.", (*deliveredSET).explicitlyTyped),
		pushedToReceiver("shows the invalid_request refusal of a JWT with no typ, and of one with another typ.")))

	capture.Register("SSF-004", passingOnly(
		setScenario("no-sub-claim", "Its claims carry sub_id and no sub.", func(d *deliveredSET) error { return d.lacks("sub") }),
		pushedToReceiver("shows the invalid_request refusal of a SET that carries sub.")))

	capture.Register("SSF-005", passingOnly(
		setScenario("no-exp-claim", "Its claims carry no exp.", func(d *deliveredSET) error { return d.lacks("exp") }),
		pushedToReceiver("shows the invalid_request refusal of a SET that carries exp.")))

	capture.Register("SSF-006", passingOnly(
		asReceiver("set-iss-is-stream-iss",
			actsAsReceiver+" It creates a stream that uses poll delivery, asks the Transmitter to verify it and polls. The iss claim of the Security Event Token in the poll response is the iss of the stream configuration the creation returned."+
				" The token request, the request that deletes the stream, and the request that acknowledges the SET are not recorded. The access token is revoked afterwards.",
			accepted, false, func(r *receiver) (outcome, error) {
				d, err := r.verificationSET(true)
				if err != nil {
					return "", err
				}
				if iss, _ := d.claims["iss"].(string); iss == "" || iss != d.stream.configuration["iss"] {
					return "", fmt.Errorf("the SET's iss %v is not the stream's iss %v", d.claims["iss"], d.stream.configuration["iss"])
				}
				return accepted, nil
			}),
		transmitterSends))

	capture.Register("SSF-007", neither(pushedToReceiver("shows the invalid_issuer refusal of a SET whose iss is not the iss of the receiver's stream configuration.")))

	capture.Register("SSF-008", passingOnly(
		setScenario("txn-claim", "Its claims carry txn, a string.",
			func(d *deliveredSET) error {
				if txn, _ := d.claims["txn"].(string); txn == "" {
					return fmt.Errorf("the SET's txn is %v", d.claims["txn"])
				}
				return nil
			}),
		transmitterSends))

	capture.Register("SSF-009", passingOnly(
		setScenario("one-event", "Its events claim has one member, the Verification Event.",
			func(d *deliveredSET) error {
				if _, verification := d.events()[verificationEvent]; len(d.events()) != 1 || !verification {
					return fmt.Errorf("the SET's events claim is %v", d.claims["events"])
				}
				return nil
			}),
		transmitterSends))

	capture.Register("SSF-010", neither(pushedByTransmitter("runs a Receiver endpoint and shows the stream's authorization_header value in the Authorization header of the push request.")))

	capture.Register("SSF-011", passingOnly(
		asReceiver("poll-endpoint-per-stream",
			actsAsReceiver+" It creates two streams that use poll delivery. The two stream configurations carry different delivery.endpoint_url values, each on the Transmitter."+
				" The token request and the requests that delete the streams are not recorded. The access token is revoked afterwards.",
			accepted, false, func(r *receiver) (outcome, error) {
				first, err := r.createStream(pollStream(), true)
				if err != nil {
					return "", err
				}
				second, err := r.createStream(pollStream(), true)
				if err != nil {
					return "", err
				}
				if first.pollEndpoint == second.pollEndpoint {
					return "", fmt.Errorf("both streams have the endpoint_url %q", first.pollEndpoint)
				}
				return accepted, nil
			}),
		transmitterSends))

	capture.Register("SSF-012", passingOnly(
		metadataScenario("spec-version-member", "The document carries spec_version with the value 1_0, which Section 7.1 gives for the final specification.",
			func(_ *capture.Env, metadata map[string]any) error {
				if metadata["spec_version"] != "1_0" {
					return fmt.Errorf("spec_version is %v", metadata["spec_version"])
				}
				return nil
			}),
		transmitterSends))

	capture.Register("SSF-013", passingOnly(
		metadataScenario("issuer-member", "The document carries issuer, a URL with no query or fragment component, and it is the Issuer the metadata location was formed from. On the deployed app the URL uses the https scheme; a local run reaches the app over loopback http.",
			func(env *capture.Env, metadata map[string]any) error {
				return issuerIdentifier(env, "issuer", metadata["issuer"])
			}),
		transmitterSends))

	capture.Register("SSF-014", passingOnly(
		metadataScenario("jwks-uri-member", "This Transmitter signs every SET it issues, and the document carries jwks_uri, a URL on the Transmitter.",
			func(env *capture.Env, metadata map[string]any) error {
				jwksURI, _ := metadata["jwks_uri"].(string)
				if overHTTPS(env) && !strings.HasPrefix(jwksURI, "https://") {
					return fmt.Errorf("jwks_uri %q does not use the https scheme", jwksURI)
				}
				return onTheApp(env, "jwks_uri", jwksURI)
			}),
		transmitterSends))

	capture.Register("SSF-015", passingOnly(
		metadataScenario("delivery-methods-supported-member", "The document carries delivery_methods_supported, which lists the delivery method URIs of RFC 8935 and RFC 8936.",
			func(_ *capture.Env, metadata map[string]any) error {
				methods, _ := stringList(metadata["delivery_methods_supported"])
				if !lists(methods, "urn:ietf:rfc:8935") || !lists(methods, pollDelivery) {
					return fmt.Errorf("delivery_methods_supported is %v", metadata["delivery_methods_supported"])
				}
				return nil
			}),
		transmitterSends))

	capture.Register("SSF-016", passingOnly(
		metadataScenario("default-subjects-member", "The document carries default_subjects, whose value is ALL or NONE.",
			func(_ *capture.Env, metadata map[string]any) error {
				if value := metadata["default_subjects"]; value != "ALL" && value != "NONE" {
					return fmt.Errorf("default_subjects is %v", value)
				}
				return nil
			}),
		transmitterSends))

	capture.Register("SSF-017", passingOnly(
		metadataScenario("well-known-path", "The Issuer has no path component, so the path is the well-known string alone. The response is a JSON document whose issuer is that Issuer.",
			func(env *capture.Env, metadata map[string]any) error {
				return issuerIdentifier(env, "issuer", metadata["issuer"])
			}),
		transmitterSends))

	capture.Register("SSF-018", neither(receiverReads("shows the receiver's GET request for the Transmitter Configuration Metadata.")))

	capture.Register("SSF-019", neither("The requirement is about an Issuer with a path component. This Transmitter's Issuer is an origin with no path, so no exchange with it shows the case. The self-test forms the metadata location of Issuers whose path ends in a slash."))

	capture.Register("SSF-020", passingOnly(
		metadataScenario("no-empty-claims", "No member of the document is an empty array.",
			func(_ *capture.Env, metadata map[string]any) error {
				for name, value := range metadata {
					if items, isArray := value.([]any); isArray && len(items) == 0 {
						return fmt.Errorf("%s has zero elements", name)
					}
				}
				return nil
			}),
		transmitterSends))

	capture.Register("SSF-021", neither(receiverReads("serves the receiver metadata that fails validation and shows that it validates no SET with it.")))
	capture.Register("SSF-022", neither(receiverReads("shows the receiver rejecting metadata whose issuer is not the Issuer it requested the metadata from.")))

	capture.Register("SSF-023", passingOnly(
		asReceiver("metadata-issuer-is-set-iss",
			"The conformance client fetches the Transmitter Configuration Metadata. Then, as an Event Receiver with an access token for the seeded stream client, it asks the Transmitter to verify a poll stream it created, and polls. The iss claim of the Security Event Token in the poll response is the issuer of the metadata."+ackNote,
			accepted, true, func(r *receiver) (outcome, error) {
				d, err := r.verificationSET(false)
				if err != nil {
					return "", err
				}
				if iss, _ := d.claims["iss"].(string); iss == "" || iss != r.metadata["issuer"] {
					return "", fmt.Errorf("the SET's iss %v is not the metadata's issuer %v", d.claims["iss"], r.metadata["issuer"])
				}
				return accepted, nil
			}),
		pushedToReceiver("shows the invalid_issuer refusal of a SET that names another issuer.")))

	registerStreamManagement()
	registerStreamConfiguration()
	registerStreamUpdates()
	registerStreamStatus()
	registerVerification()
}

// registerStreamManagement covers how the Stream Management API is
// protected (Section 8).
func registerStreamManagement() {
	ownStream := func(r *receiver, s *stream) (*capture.Response, error) {
		return r.send(http.MethodGet, r.streamURL(s.id), nil, true)
	}
	isOwnStream := func(s *stream, resp *capture.Response) error {
		configuration, err := resp.JSON()
		if err != nil {
			return err
		}
		if configuration["stream_id"] != s.id {
			return fmt.Errorf("the response is the configuration of stream %v, not %q", configuration["stream_id"], s.id)
		}
		return nil
	}

	capture.Register("SSF-024", entry(
		streamRead("bearer-token-accepted", "It reads the configuration of a stream it created, with the access token as a Bearer token in the Authorization header. The Transmitter answers 200 with the stream configuration.",
			accepted, http.StatusUnauthorized, ownStream, isOwnStream),
		streamRead("no-authorization-refused", "It sends the request for the configuration of a stream it created with no Authorization header. The Transmitter answers 401 with a Bearer challenge (RFC 6750 Section 3).",
			rejected, http.StatusUnauthorized,
			func(r *receiver, s *stream) (*capture.Response, error) {
				req, err := request(http.MethodGet, r.streamURL(s.id), nil)
				if err != nil {
					return nil, err
				}
				return r.env.Do(r.ctx, req)
			},
			func(_ *stream, resp *capture.Response) error {
				if challenge := resp.Header.Get("WWW-Authenticate"); !strings.HasPrefix(challenge, "Bearer") {
					return fmt.Errorf("the WWW-Authenticate header is %q", challenge)
				}
				return nil
			})))

	capture.Register("SSF-025", entry(
		streamRead("own-stream-read", "It reads the configuration of a stream it created. The access token names the stream client, the Receiver the stream belongs to, and the Transmitter answers 200 with the stream configuration, whose aud is that client.",
			accepted, http.StatusForbidden, ownStream,
			func(s *stream, resp *capture.Response) error {
				if err := isOwnStream(s, resp); err != nil {
					return err
				}
				configuration, err := resp.JSON()
				if err != nil {
					return err
				}
				if !namesStreamClient(configuration["aud"]) {
					return fmt.Errorf("the stream configuration's aud is %v, which does not name the stream client %q", configuration["aud"], streamClientID)
				}
				return nil
			}),
		streamRead("other-receivers-stream-refused", "It asks for the configuration of the stream with the stream_id default, which the Transmitter configures for its built-in receiver and which belongs to another Receiver. The Transmitter answers 403 insufficient_scope.",
			rejected, http.StatusForbidden,
			func(r *receiver, _ *stream) (*capture.Response, error) {
				return r.send(http.MethodGet, r.streamURL("default"), nil, true)
			}, nil)))
}

// registerStreamConfiguration covers the stream configuration a creation
// request returns, and reading it (Sections 8.1.1 to 8.1.1.2).
func registerStreamConfiguration() {
	created := func(name, shows string, check func(r *receiver, s *stream) error) capture.Entry {
		return passingOnly(streamScenario(name, "The request names poll delivery. "+shows, pollStream(), check), transmitterSends)
	}

	capture.Register("SSF-026", created("stream-id-member", "The stream configuration in the 201 response carries stream_id, a string the Transmitter chose.",
		func(_ *receiver, s *stream) error { return nil }))

	capture.Register("SSF-027", created("iss-member", "The stream configuration carries iss, the Transmitter's Issuer. On the deployed app the URL uses the https scheme; a local run reaches the app over loopback http.",
		func(r *receiver, s *stream) error { return issuerIdentifier(r.env, "iss", s.configuration["iss"]) }))

	capture.Register("SSF-028", created("aud-member", "The stream configuration carries aud, which names the stream client the access token was issued to.",
		func(_ *receiver, s *stream) error {
			if !namesStreamClient(s.configuration["aud"]) {
				return fmt.Errorf("aud is %v", s.configuration["aud"])
			}
			return nil
		}))

	deliversSessionRevoked := func(_ *receiver, s *stream) error {
		delivered, isList := stringList(s.configuration["events_delivered"])
		if !isList || len(delivered) != 1 || delivered[0] != sessionRevokedEvent {
			return fmt.Errorf("events_delivered is %v", s.configuration["events_delivered"])
		}
		return nil
	}
	capture.Register("SSF-029", passingOnly(
		streamScenario("events-delivered-member", "The request names poll delivery and asks for the CAEP session-revoked event type. The stream configuration in the 201 response carries events_delivered, an array that holds that URI.",
			eventStream(), deliversSessionRevoked),
		transmitterSends))

	capture.Register("SSF-030", created("delivery-member", "The stream configuration carries delivery, a JSON object whose method is the URI of RFC 8936.",
		func(_ *receiver, s *stream) error {
			delivery, _ := s.configuration["delivery"].(map[string]any)
			if delivery["method"] != pollDelivery {
				return fmt.Errorf("delivery is %v", s.configuration["delivery"])
			}
			return nil
		}))

	const unknownEvent = "urn:example:secevent:event-type:unknown"
	capture.Register("SSF-031", passingOnly(
		streamScenario("unknown-event-ignored", "The request's events_requested holds the URI of the CAEP session-revoked event type and "+unknownEvent+", which the Transmitter does not understand. The Transmitter answers 201, and events_delivered holds the session-revoked URI alone.",
			streamRequest(sessionRevokedEvent, unknownEvent), deliversSessionRevoked),
		noRefusal))

	positiveInteger := func(name string) func(_ *receiver, s *stream) error {
		return func(_ *receiver, s *stream) error {
			if seconds, isNumber := s.configuration[name].(float64); !isNumber || seconds <= 0 || seconds != float64(int64(seconds)) {
				return fmt.Errorf("%s is %v", name, s.configuration[name])
			}
			return nil
		}
	}
	capture.Register("SSF-032", created("min-verification-interval-member", "The stream configuration carries min_verification_interval, a number of seconds.",
		positiveInteger("min_verification_interval")))

	firstRequest := "It sends one verification request for a stream it created. No verification request came before it, and the Transmitter answers 204."
	withState := func(s *stream, state string) map[string]any { return map[string]any{"stream_id": s.id, "state": state} }
	capture.Register("SSF-033", entry(
		verificationRequest("verification-outside-interval", firstRequest, accepted, false, http.StatusTooManyRequests, withState),
		verificationRequest("verification-inside-interval", "It sends two verification requests for a stream it created, one straight after the other. The stream's min_verification_interval is 10 seconds: the Transmitter answers the first 204 and the second 429.",
			rejected, true, http.StatusTooManyRequests, withState)))

	capture.Register("SSF-034", passingOnly(
		verificationRequest("first-verification-not-limited", firstRequest, accepted, false, http.StatusTooManyRequests, withState),
		noRefusal))

	capture.Register("SSF-035", created("inactivity-timeout-member", "The stream configuration carries inactivity_timeout, a number of seconds.",
		positiveInteger("inactivity_timeout")))

	const inactivity = "A stream's inactivity_timeout is 24 hours, longer than a capture runs. The self-test moves the time of the Receiver's last activity back and shows "
	capture.Register("SSF-036", neither(inactivity+"the Transmitter deleting the stream."))
	capture.Register("SSF-037", neither(inactivity+"that a poll or a Stream Management request restarts the count, so the stream is kept."))

	withoutDelivery := pollStream()
	delete(withoutDelivery, "delivery")
	capture.Register("SSF-038", passingOnly(
		streamScenario("poll-assumed-without-delivery", "The request carries events_requested and no delivery property. The Transmitter answers 201, and the stream configuration's delivery.method is the URI of RFC 8936.",
			withoutDelivery,
			func(_ *receiver, s *stream) error {
				delivery, _ := s.configuration["delivery"].(map[string]any)
				if delivery["method"] != pollDelivery {
					return fmt.Errorf("delivery is %v", s.configuration["delivery"])
				}
				return nil
			}),
		noRefusal))

	capture.Register("SSF-039", created("poll-delivery-in-response", "The stream configuration's delivery carries method, the URI of RFC 8936, and endpoint_url, a URL on the Transmitter.",
		func(_ *receiver, s *stream) error {
			delivery, _ := s.configuration["delivery"].(map[string]any)
			if delivery["method"] != pollDelivery {
				return fmt.Errorf("delivery is %v", s.configuration["delivery"])
			}
			// createStream has required endpoint_url to be on the app.
			return nil
		}))

	capture.Register("SSF-040", neither(receiverReads("shows the receiver rejecting a stream configuration whose iss is not the Issuer it requested the metadata from.")))

	capture.Register("SSF-041", passingOnly(
		streamRead("list-without-stream-id", "It sends a GET to the Configuration Endpoint with no stream_id parameter. The Transmitter answers 200 with a JSON array of stream configurations that holds the stream the client created.",
			accepted, http.StatusBadRequest,
			func(r *receiver, _ *stream) (*capture.Response, error) {
				return r.send(http.MethodGet, r.configuration, nil, true)
			},
			func(s *stream, resp *capture.Response) error {
				var configurations []map[string]any
				if err := json.Unmarshal(resp.Body, &configurations); err != nil {
					return fmt.Errorf("the response is not a JSON array of stream configurations: %s", capture.Truncate(resp.Body))
				}
				for _, configuration := range configurations {
					if configuration["stream_id"] == s.id {
						return nil
					}
				}
				return fmt.Errorf("the list of %d stream configurations does not hold stream %q", len(configurations), s.id)
			}),
		noRefusal))

	capture.Register("SSF-042", neither("The seeded stream client's credentials are public, so anyone may hold streams as that Receiver and a capture cannot tell that it has none. The self-test shows the empty list for a Receiver with no stream."))
}

// registerStreamUpdates covers PATCH and PUT at the Configuration Endpoint
// (Sections 8.1.1.3 and 8.1.1.4).
func registerStreamUpdates() {
	const (
		updatedDescription = "ProtocolSoup conformance capture, updated"
		otherIssuer        = "https://transmitter.example.com"
	)
	describes := func(_ *stream, updated map[string]any) error {
		if updated["description"] != updatedDescription {
			return fmt.Errorf("description is %v", updated["description"])
		}
		return nil
	}

	capture.Register("SSF-043", entry(
		configurationChange("update-names-the-stream", "It sends a PATCH for a stream it created, with stream_id and a new description. The Transmitter answers 200 with the stream configuration.",
			accepted, http.MethodPatch,
			func(s *stream) map[string]any {
				return map[string]any{"stream_id": s.id, "description": updatedDescription}
			}, describes),
		configurationChange("update-without-stream-id", "It sends a PATCH with a new description and no stream_id. The Transmitter answers 400.",
			rejected, http.MethodPatch,
			func(_ *stream) map[string]any { return map[string]any{"description": updatedDescription} }, nil)))

	capture.Register("SSF-044", passingOnly(
		configurationChange("receiver-supplied-property-updated", "It sends a PATCH for a stream it created, with stream_id and a new description, a Receiver-Supplied property. The stream configuration in the 200 response carries the new description, and the other properties are as they were.",
			accepted, http.MethodPatch,
			func(s *stream) map[string]any {
				return map[string]any{"stream_id": s.id, "description": updatedDescription}
			},
			func(s *stream, updated map[string]any) error {
				if fmt.Sprint(updated["events_requested"]) != fmt.Sprint(s.configuration["events_requested"]) {
					return fmt.Errorf("events_requested is %v", updated["events_requested"])
				}
				return describes(s, updated)
			}),
		noRefusal))

	matching := func(method, name string) *capture.Scenario {
		return configurationChange(name, "It sends a "+method+" for a stream it created that states the stream's own iss and aud beside the Receiver-Supplied properties. The Transmitter answers 200 with the stream configuration.",
			accepted, method,
			func(s *stream) map[string]any {
				return replacement(s, map[string]any{"iss": s.configuration["iss"], "aud": s.configuration["aud"], "description": updatedDescription})
			}, describes)
	}
	mismatched := func(method, name string) *capture.Scenario {
		return configurationChange(name, "It sends a "+method+" for a stream it created whose iss is "+otherIssuer+", not the stream's iss. The Transmitter answers 400.",
			rejected, method,
			func(s *stream) map[string]any { return replacement(s, map[string]any{"iss": otherIssuer}) }, nil)
	}
	delivered := func(method, name string) *capture.Scenario {
		return configurationChange(name, "It sends a "+method+" for a stream it created that states the stream's own events_delivered, the CAEP session-revoked event type, beside the Receiver-Supplied properties. The Transmitter answers 200 with the stream configuration.",
			accepted, method,
			func(s *stream) map[string]any {
				return replacement(s, map[string]any{"events_delivered": s.configuration["events_delivered"], "description": updatedDescription})
			}, describes)
	}
	otherDelivered := func(method, name string) *capture.Scenario {
		return configurationChange(name, "It sends a "+method+" for a stream it created whose events_delivered holds the CAEP credential-change event type. The stream delivers session-revoked alone, and the Transmitter answers 400.",
			rejected, method,
			func(s *stream) map[string]any {
				return replacement(s, map[string]any{"events_delivered": []string{credentialChangeEvent}})
			}, nil)
	}

	capture.Register("SSF-045", entry(matching(http.MethodPatch, "update-with-matching-iss-and-aud"), mismatched(http.MethodPatch, "update-with-another-iss")))
	capture.Register("SSF-046", entry(delivered(http.MethodPatch, "update-with-matching-events-delivered"), otherDelivered(http.MethodPatch, "update-with-other-events-delivered")))

	capture.Register("SSF-047", passingOnly(
		configurationChange("missing-property-deleted", "It creates the stream with a description, then sends a PUT with stream_id, delivery and events_requested, and no description. The stream configuration in the 200 response carries no description.",
			accepted, http.MethodPut,
			func(s *stream) map[string]any {
				body := replacement(s, nil)
				delete(body, "description")
				return body
			},
			func(s *stream, updated map[string]any) error {
				if s.configuration["description"] == nil {
					return fmt.Errorf("the stream was created with no description")
				}
				if value, present := updated["description"]; present {
					return fmt.Errorf("description is still %v", value)
				}
				return nil
			}),
		noRefusal))

	capture.Register("SSF-048", entry(matching(http.MethodPut, "replacement-with-matching-iss-and-aud"), mismatched(http.MethodPut, "replacement-with-another-iss")))
	capture.Register("SSF-049", entry(delivered(http.MethodPut, "replacement-with-matching-events-delivered"), otherDelivered(http.MethodPut, "replacement-with-other-events-delivered")))
}

// registerStreamStatus covers what a paused or disabled stream carries
// (Section 8.1.2.1).
func registerStreamStatus() {
	immediately := map[string]any{"returnImmediately": true}

	capture.Register("SSF-050", passingOnly(
		statusScenario("paused-stream-transmits-nothing", "It sets the status of a poll stream it created to paused, asks the Transmitter to verify the stream, which the Transmitter answers 204, and polls. The poll response carries an empty sets object.",
			func(r *receiver, s *stream, state string) error {
				if err := r.setStatus(s, "paused"); err != nil {
					return err
				}
				if err := r.verify(s, state, true); err != nil {
					return err
				}
				return r.pollEmpty(s, immediately)
			}),
		noRefusal))

	capture.Register("SSF-051", passingOnly(
		asReceiver("held-event-sent-once-enabled",
			actsAsReceiver+" It sets the status of a poll stream it created to paused, asks the Transmitter to verify the stream with a state value it chose, and polls: the response carries no SET. It sets the status to enabled and polls again: the response carries the Verification Event the Transmitter held, with that state."+ackNote,
			accepted, false, func(r *receiver) (outcome, error) {
				s, err := r.createStream(pollStream(), false)
				if err != nil {
					return "", err
				}
				state, err := randomValue()
				if err != nil {
					return "", err
				}
				if err := r.setStatus(s, "paused"); err != nil {
					return "", err
				}
				if err := r.verify(s, state, true); err != nil {
					return "", err
				}
				if err := r.pollEmpty(s, immediately); err != nil {
					return "", err
				}
				if err := r.setStatus(s, "enabled"); err != nil {
					return "", err
				}
				d, err := r.pollOne(s, state)
				if err != nil {
					return "", err
				}
				if event, _ := d.events()[verificationEvent].(map[string]any); event["state"] != state {
					return "", fmt.Errorf("the SET delivered once the stream was enabled does not carry the state of the held Verification Event")
				}
				return accepted, nil
			}),
		noRefusal))

	capture.Register("SSF-052", neither("A poll response carries its SETs as the members of a JSON object, which has no order, so the order of held events shows only on a push stream. A capture reaches only ProtocolSoup's own apps and serves no endpoint for the Transmitter to push to. The self-test runs a Receiver endpoint and shows the held SETs arriving in the order they were generated once the stream is enabled."))

	capture.Register("SSF-053", entry(
		statusScenario("disabled-stream-holds-nothing", "It asks the Transmitter to verify a poll stream it created, so the Transmitter holds a SET for it, and sets the stream's status to disabled. A poll returns an empty sets object. It sets the status to enabled and polls again: the sets object is still empty, because the Transmitter kept no event of the disabled stream.",
			func(r *receiver, s *stream, state string) error {
				if err := r.verify(s, state, true); err != nil {
					return err
				}
				if err := r.setStatus(s, "disabled"); err != nil {
					return err
				}
				if err := r.pollEmpty(s, immediately); err != nil {
					return err
				}
				if err := r.setStatus(s, "enabled"); err != nil {
					return err
				}
				return r.pollEmpty(s, immediately)
			}),
		asReceiver("verification-on-disabled-stream-refused",
			actsAsReceiver+" It sets the status of a poll stream it created to disabled and asks the Transmitter to verify the stream. The Transmitter answers 400 invalid_request: it transmits no event over a disabled stream and holds none for later, so there is no Verification Event it could send."+setupNote,
			rejected, false, func(r *receiver) (outcome, error) {
				s, err := r.createStream(pollStream(), false)
				if err != nil {
					return "", err
				}
				state, err := randomValue()
				if err != nil {
					return "", err
				}
				if err := r.setStatus(s, "disabled"); err != nil {
					return "", err
				}
				resp, err := r.send(http.MethodPost, r.verification, map[string]any{"stream_id": s.id, "state": state}, true)
				if err != nil {
					return "", err
				}
				result, err := answered(resp, http.StatusNoContent, http.StatusBadRequest)
				if err != nil || result == accepted {
					return result, err
				}
				refusal, err := resp.JSON()
				if err != nil {
					return "", err
				}
				if refusal["err"] != "invalid_request" {
					return "", fmt.Errorf("the 400 response is %s, want the err invalid_request", capture.Truncate(resp.Body))
				}
				return rejected, nil
			})))

	capture.Register("SSF-054", neither(changesDemoState("adds a subject to a stream and shows that the Transmitter sends the events of that subject and not those of a subject the Receiver removed.")))
}

// registerVerification covers the Verification Event and the request for one
// (Section 8.1.4).
func registerVerification() {
	capture.Register("SSF-055", passingOnly(
		setScenario("opaque-sub-id", "Its top-level sub_id is a simple subject with the format opaque.",
			func(d *deliveredSET) error {
				subject, err := d.subjectIdentifier()
				if err != nil {
					return err
				}
				if subject["format"] != "opaque" {
					return fmt.Errorf("the SET's sub_id is %v", subject)
				}
				return nil
			}),
		transmitterSends))

	capture.Register("SSF-056", passingOnly(
		setScenario("sub-id-names-the-stream", "The id of its top-level sub_id is the stream_id of the stream the request named.",
			func(d *deliveredSET) error {
				subject, err := d.subjectIdentifier()
				if err != nil {
					return err
				}
				if subject["id"] != d.stream.id {
					return fmt.Errorf("the SET's sub_id is %v, and the stream is %q", subject, d.stream.id)
				}
				return nil
			}),
		transmitterSends))

	capture.Register("SSF-057", entry(
		verificationRequest("verification-names-the-stream", "It sends a verification request with the stream_id of a stream it created and a state value. The Transmitter answers 204.",
			accepted, false, http.StatusBadRequest,
			func(s *stream, state string) map[string]any { return map[string]any{"stream_id": s.id, "state": state} }),
		verificationRequest("verification-without-stream-id", "It sends a verification request with a state value and no stream_id. The Transmitter answers 400.",
			rejected, false, http.StatusBadRequest,
			func(_ *stream, state string) map[string]any { return map[string]any{"state": state} })))

	capture.Register("SSF-058", passingOnly(
		setScenario("state-echoed", "The Verification Event's payload carries state with the value the verification request sent.",
			func(d *deliveredSET) error {
				if event, _ := d.events()[verificationEvent].(map[string]any); event["state"] != d.state {
					return fmt.Errorf("the Verification Event is %v, and the request's state was %q", d.events()[verificationEvent], d.state)
				}
				return nil
			}),
		noRefusal))
}

// registerSET covers the claims and header of a Security Event Token (RFC
// 8417), shown on the SET of a Verification Event.
func registerSET() {
	eventsObject := func(d *deliveredSET) error {
		if len(d.events()) == 0 {
			return fmt.Errorf("the SET's events claim is %v", d.claims["events"])
		}
		return nil
	}
	const refusedWithoutSETClaims = "shows the invalid_request refusal of a JWT whose events claim is missing, is empty, has a member name that is not a URI, or has a member that is not a JSON object."

	capture.Register("SET-001", passingOnly(
		setScenario("event-identifier-is-a-uri", "The one member name of its events claim is the URI of the Verification Event.",
			func(d *deliveredSET) error {
				if err := eventsObject(d); err != nil {
					return err
				}
				for name := range d.events() {
					if parsed, err := url.Parse(name); err != nil || !parsed.IsAbs() {
						return fmt.Errorf("the event identifier %q is not a URI", name)
					}
				}
				return nil
			}),
		pushedToReceiver(refusedWithoutSETClaims)))

	capture.Register("SET-002", passingOnly(
		setScenario("events-claim-object", "Its events claim is a JSON object with one member.", eventsObject),
		pushedToReceiver(refusedWithoutSETClaims)))

	capture.Register("SET-003", passingOnly(
		setScenario("iss-claim", "Its claims carry iss, the Transmitter's Issuer.",
			func(d *deliveredSET) error {
				if iss, _ := d.claims["iss"].(string); iss == "" {
					return fmt.Errorf("the SET's iss is %v", d.claims["iss"])
				}
				return nil
			}),
		transmitterSends))

	capture.Register("SET-004", passingOnly(
		setScenario("iat-claim", "Its claims carry iat, a number.",
			func(d *deliveredSET) error {
				if _, isNumber := d.claims["iat"].(float64); !isNumber {
					return fmt.Errorf("the SET's iat is %v", d.claims["iat"])
				}
				return nil
			}),
		pushedToReceiver("shows the invalid_request refusal of a SET with no iat, and of one whose iat is not a number.")))

	capture.Register("SET-005", passingOnly(
		setScenario("jti-claim", "Its claims carry jti, and the SET is the member of sets with that name.",
			func(d *deliveredSET) error {
				if jti, _ := d.claims["jti"].(string); jti == "" || jti != d.jti {
					return fmt.Errorf("the SET's jti is %v, and its name in sets is %q", d.claims["jti"], d.jti)
				}
				return nil
			}),
		pushedToReceiver("shows the invalid_request refusal of a JWT with no jti.")))

	capture.Register("SET-006", passingOnly(
		setScenario("aud-claim", "Its claims carry aud, which names the stream client the stream belongs to.",
			func(d *deliveredSET) error {
				if !namesStreamClient(d.claims["aud"]) {
					return fmt.Errorf("the SET's aud is %v", d.claims["aud"])
				}
				return nil
			}),
		transmitterSends))

	capture.Register("SET-007", passingOnly(
		setScenario("exp-not-used", "Its claims carry no exp.", func(d *deliveredSET) error { return d.lacks("exp") }),
		transmitterSends))

	capture.Register("SET-008", passingOnly(
		setScenario("event-payload-object", "The value of the one member of its events claim is a JSON object, the payload of the Verification Event.",
			func(d *deliveredSET) error {
				if err := eventsObject(d); err != nil {
					return err
				}
				for name, payload := range d.events() {
					if _, isObject := payload.(map[string]any); !isObject {
						return fmt.Errorf("the payload of %s is %v, not a JSON object", name, payload)
					}
				}
				return nil
			}),
		pushedToReceiver(refusedWithoutSETClaims)))

	capture.Register("SET-009", passingOnly(
		setScenario("typ-secevent-jwt", "Its JOSE header carries typ with the value secevent+jwt, with no application/ prefix.", (*deliveredSET).explicitlyTyped),
		transmitterSends))
}

// receiverPushPath is where the app serves the push endpoint of its built-in
// receiver.
const receiverPushPath = "/ssf/receiver/push"

// unauthenticatedPush is a failing scenario: the conformance client sends the
// built-in receiver a SET Transmission Request (RFC 8935 Section 2.1) with no
// Authorization header. The SET is one the Transmitter issued to the client,
// so the missing credential is the request's one fault. check inspects the
// error response, which is the one recorded exchange.
func unauthenticatedPush(name, shows string, check func(resp *capture.Response, body map[string]any) error) *capture.Scenario {
	return asReceiver(name, actsAsReceiver+" It has the Transmitter issue a Verification Event for a poll stream it created, and sends that Security Event Token to the push endpoint of the built-in receiver in a SET Transmission Request with no Authorization header. The receiver answers 400 with the err value authentication_failed. "+shows+" The token request and the requests that create, verify, poll and delete the stream are not recorded. The access token is revoked afterwards.",
		rejected, false,
		func(r *receiver) (outcome, error) {
			d, err := r.issuedSET()
			if err != nil {
				return "", err
			}
			req, err := http.NewRequest(http.MethodPost, r.env.BaseURL+receiverPushPath, strings.NewReader(d.compact))
			if err != nil {
				return "", err
			}
			req.Header.Set("Content-Type", "application/secevent+jwt")
			req.Header.Set("Accept", "application/json")
			resp, err := r.env.Do(r.ctx, req)
			if err != nil {
				return "", err
			}
			result, err := answered(resp, http.StatusAccepted, http.StatusBadRequest)
			if err != nil || result != rejected {
				return result, err
			}
			body, err := resp.JSON()
			if err != nil {
				return "", err
			}
			if body["err"] != "authentication_failed" {
				return "", fmt.Errorf("the push was refused with err %v, want authentication_failed: %s", body["err"], capture.Truncate(resp.Body))
			}
			if check != nil {
				if err := check(resp, body); err != nil {
					return "", err
				}
			}
			return rejected, nil
		})
}

// registerPushDelivery covers RFC 8935. A capture holds neither the bearer
// token of the built-in receiver nor an endpoint for the Transmitter to push
// to, so the one push it makes is the one the receiver refuses for want of
// the token.
func registerPushDelivery() {
	capture.Register("PUSH-001", neither(pushedToReceiver("shows the invalid_request refusal of a JWT that lacks the claims of a SET.")))
	capture.Register("PUSH-002", neither(pushedToReceiver("shows the invalid_audience refusal of a SET whose aud does not name the receiver.")))
	capture.Register("PUSH-003", neither(pushedToReceiver("shows the invalid_issuer refusal of a SET that names another issuer.")))
	capture.Register("PUSH-004", neither(pushedToReceiver("shows the receiver answering 202 once it has stored the SET, and before it acts on it.")))
	capture.Register("PUSH-005", neither(pushedToReceiver("shows that the receiver has not acted on the SET when it answers 202.")))
	capture.Register("PUSH-006", neither(pushedToReceiver("shows the receiver acting on the SET after its 202 response, and on the SETs it had stored and not acted on when it starts again.")))
	capture.Register("PUSH-007", neither(pushedToReceiver("pushes a SET twice and shows the same response both times, 202 for a SET the receiver stored and the same error for one it refused, and that the receiver acts on the SET once.")))
	capture.Register("PUSH-008", neither(pushedToReceiver("shows the receiver acting on a SET from its own store, and the Transmitter deleting a pushed SET once the Recipient has acknowledged it.")))
	capture.Register("PUSH-009", neither(pushedByTransmitter("runs a Receiver endpoint and shows the Transmitter pushing a SET again after no response, a 5xx, a 408 or a 429, and not after any other response.")))
	capture.Register("PUSH-010", neither(pushedByTransmitter("runs a Receiver endpoint and shows that the body of the push request is the SET.")))
	capture.Register("PUSH-011", neither("The exchange is a SET pushed to a SET Recipient. The built-in receiver's endpoint takes a request only with the deployment's bearer token, which a capture does not hold, and a capture serves no endpoint for the Transmitter to push to. The self-test shows the built-in receiver answering 202, and the Transmitter taking 202 and no other 2xx status as the acknowledgement."))
	capture.Register("PUSH-012", failingOnly(errorResponse,
		unauthenticatedPush("unauthenticated-push-answered-400", "The status is the one RFC 8935 Section 2.3 gives for an error authenticating a SET.", nil)))
	capture.Register("PUSH-013", failingOnly(errorResponse,
		unauthenticatedPush("push-error-is-a-json-object", "The response has the Content-Type application/json, and its body is a JSON object with the members err and description.",
			func(resp *capture.Response, body map[string]any) error {
				if mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
					return fmt.Errorf("the Content-Type of the error response is %q", resp.Header.Get("Content-Type"))
				}
				if description, ok := body["description"].(string); !ok || description == "" {
					return fmt.Errorf("the error response carries no description string: %s", capture.Truncate(resp.Body))
				}
				return nil
			})))
	capture.Register("PUSH-014", failingOnly(errorResponse,
		unauthenticatedPush("push-error-states-its-language", "The response carries a Content-Language header that gives the language of the description.",
			func(resp *capture.Response, _ map[string]any) error {
				if resp.Header.Get("Content-Language") == "" {
					return fmt.Errorf("the error response carries no Content-Language header")
				}
				return nil
			})))
}

// registerPollDelivery covers RFC 8936 on a poll stream the client created.
func registerPollDelivery() {
	capture.Register("POLL-001", passingOnly(
		asReceiver("acknowledge-only-poll",
			actsAsReceiver+" It asks the Transmitter to verify a poll stream it created, and polls: the response carries one SET. It polls again with that SET's jti in ack, maxEvents 0 and returnImmediately true, and the response carries an empty sets object. A third poll carries no SET either, because the Transmitter recorded the acknowledgement."+setupNote,
			accepted, false, func(r *receiver) (outcome, error) {
				s, err := r.createStream(pollStream(), false)
				if err != nil {
					return "", err
				}
				state, err := randomValue()
				if err != nil {
					return "", err
				}
				if err := r.verify(s, state, true); err != nil {
					return "", err
				}
				sets, err := r.poll(s, map[string]any{"returnImmediately": true}, true)
				if err != nil {
					return "", err
				}
				if len(sets) != 1 {
					return "", fmt.Errorf("the poll delivered %d SETs, want 1", len(sets))
				}
				var jti string
				for name := range sets {
					jti = name
				}
				if err := r.pollEmpty(s, map[string]any{"ack": []string{jti}, "maxEvents": 0, "returnImmediately": true}); err != nil {
					return "", err
				}
				if err := r.pollEmpty(s, map[string]any{"returnImmediately": true}); err != nil {
					return "", err
				}
				return accepted, nil
			}),
		noRefusal))

	emptyPoll := func(name, shows string) *capture.Scenario {
		return statusScenario(name, "It polls a stream it created, for which the Transmitter holds no SET, with returnImmediately true. "+shows,
			func(r *receiver, s *stream, _ string) error {
				return r.pollEmpty(s, map[string]any{"returnImmediately": true})
			})
	}
	capture.Register("POLL-002", passingOnly(
		emptyPoll("return-immediately", "The Transmitter answers 200 at once, with no SET, and does not hold the request open."),
		noRefusal))
	capture.Register("POLL-003", passingOnly(
		emptyPoll("empty-sets-object", "The response carries sets, an empty JSON object."),
		transmitterSends))

	capture.Register("POLL-004", neither("The requirement binds the SET Recipient. In a capture the conformance client is the Recipient that polls, so the exchange would show the client's own conduct. The self-test shows the built-in receiver, which keeps the state of a Looking Glass session's relying party, acting on a polled SET only once the poll request names it in ack."))

	capture.Register("POLL-005", passingOnly(
		setScenario("sets-member", "The JSON document of the 200 response carries sets, an object with one member: the SET, named by its jti.",
			func(d *deliveredSET) error {
				if d.claims["jti"] != d.jti {
					return fmt.Errorf("the SET's jti is %v, and its name in sets is %q", d.claims["jti"], d.jti)
				}
				return nil
			}),
		transmitterSends))

	capture.Register("POLL-006", passingOnly(
		asReceiver("long-poll-until-a-set-is-available",
			actsAsReceiver+" It polls a stream it created, for which the Transmitter holds no SET, in a request with no returnImmediately member. While that request is open it asks the Transmitter to verify the stream, with a state value it chose then. The Transmitter answers the poll after the verification request, with the Verification Event that carries that state."+ackNote,
			accepted, false, func(r *receiver) (outcome, error) {
				s, err := r.createStream(pollStream(), false)
				if err != nil {
					return "", err
				}
				type answer struct {
					sets map[string]string
					err  error
				}
				polled := make(chan answer, 1)
				go func() {
					sets, err := r.poll(s, map[string]any{}, true)
					polled <- answer{sets, err}
				}()
				// The poll is recorded when it is answered, so the scenario
				// ends only once it has been.
				answered := false
				defer func() {
					if !answered {
						<-polled
					}
				}()

				// The poll request is with the Transmitter before the SET
				// it is to wait for is asked for.
				select {
				case early := <-polled:
					answered = true
					if early.err != nil {
						return "", early.err
					}
					return "", fmt.Errorf("the Transmitter answered the poll with %d SETs before one was available", len(early.sets))
				case <-time.After(longPollLead):
				}
				state, err := randomValue()
				if err != nil {
					return "", err
				}
				if err := r.verify(s, state, true); err != nil {
					return "", err
				}
				late := <-polled
				answered = true
				if late.err != nil {
					return "", late.err
				}
				d, err := r.delivered(s, state, late.sets)
				if err != nil {
					return "", err
				}
				event, _ := d.events()[verificationEvent].(map[string]any)
				if event["state"] != state {
					return "", fmt.Errorf("the SET of the poll response carries state %v, want %q", event["state"], state)
				}
				return accepted, nil
			}),
		noRefusal))

	capture.Register("POLL-007", neither("A maximum shows only on a stream that holds more SETs than it. A capture asks for Verification Events only, and the Transmitter takes one verification request for a stream in each min_verification_interval, so a stream of a capture holds one SET. The self-test holds twelve SETs for a stream and shows a poll with maxEvents 5 returning five of them with moreAvailable true, and a poll that states no maxEvents returning all twelve."))
}
