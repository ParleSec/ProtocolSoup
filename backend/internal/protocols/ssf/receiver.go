package ssf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// ====================
// Shared Types (used by ReceiverService and handlers)
// ====================

// ReceivedEvent represents an event received by the receiver
type ReceivedEvent struct {
	ID             string      `json:"id"`
	ReceivedAt     time.Time   `json:"received_at"`
	DeliveryMethod string      `json:"delivery_method"`
	SET            *DecodedSET `json:"set"`
	Verified       bool        `json:"verified"`
	VerifyError    string      `json:"verify_error,omitempty"`
	Processed      bool        `json:"processed"`
	ProcessedAt    *time.Time  `json:"processed_at,omitempty"`
}

// ResponseAction represents an automated response action taken
type ResponseAction struct {
	ID          string    `json:"id"`
	EventID     string    `json:"event_id"`
	EventType   string    `json:"event_type"`
	Action      string    `json:"action"`
	Description string    `json:"description"`
	Status      string    `json:"status"`
	ExecutedAt  time.Time `json:"executed_at"`
	SessionID   string    `json:"session_id,omitempty"`
}

// Response action status
const (
	ResponseStatusExecuted      = "executed"
	ResponseStatusPending       = "pending"
	ResponseStatusFailed        = "failed"
	ResponseStatusLogged        = "logged"
	ResponseStatusNotApplicable = "not_applicable"
)

// ReceiverEvent represents events in the receiver pipeline
type ReceiverEvent struct {
	Type      string      `json:"type"`
	Timestamp time.Time   `json:"timestamp"`
	EventID   string      `json:"event_id"`
	SessionID string      `json:"session_id,omitempty"`
	Data      interface{} `json:"data"`
}

// Receiver event types
const (
	ReceiverEventReceived       = "event_received"
	ReceiverEventVerified       = "event_verified"
	ReceiverEventProcessing     = "event_processing"
	ReceiverEventProcessed      = "event_processed"
	ReceiverEventResponseAction = "response_action"
	ReceiverEventHTTPExchange   = "http_exchange"

	// The receiver validated the Transmitter Configuration Metadata it
	// retrieved.
	ReceiverEventTransmitterValidated = "transmitter_configuration_validated"
	// The receiver read its Stream Configuration data, and the SET's iss
	// matches it and the Issuer.
	ReceiverEventStreamsValidated = "stream_configuration_validated"
	// The receiver could not obtain validated data from its Transmitter, so
	// it neither accepted the SET nor found it invalid.
	ReceiverEventNotValidated = "event_not_validated"
	// The receiver was given a SET it has already processed.
	ReceiverEventRepeated = "event_repeated"
	// ReceiverEventPersisted: the receiver validated a SET and stored it,
	// which is when it answers for the SET.
	ReceiverEventPersisted = "set_persisted"
	// ReceiverEventNotStored: the receiver validated a SET and could not
	// store it, so it does not answer for the SET.
	ReceiverEventNotStored = "set_not_stored"
	// ReceiverEventRefused: the receiver found a SET invalid.
	ReceiverEventRefused = "set_refused"
)

// SetStatus represents the processing status of a SET
type SetStatus struct {
	Status      string `json:"status"`
	Description string `json:"description,omitempty"`
	Err         string `json:"err,omitempty"` // RFC 8935 §2.4 / RFC 8936 §2.4 err keyword
}

// builtInReceiverAudience is the identifier of the receiver that runs beside
// the Transmitter whose Issuer is issuer. A stream that delivers to it carries
// the identifier as its aud, and the receiver takes only SETs whose aud holds
// it.
func builtInReceiverAudience(issuer string) string {
	return issuer + "/receiver"
}

// isSETType reports whether a typ header parameter value names the
// application/secevent+jwt media type. RFC 7515 Section 4.1.9: "A recipient
// using the media type value MUST treat it as if "application/" were prepended
// to any "typ" value not containing a '/'." The same section has media type
// values compared without regard to case.
func isSETType(typ string) bool {
	if !strings.Contains(typ, "/") {
		typ = "application/" + typ
	}
	return strings.EqualFold(typ, "application/secevent+jwt")
}

// setProfileViolation says how a parsed JWT departs from the Security Event
// Token Profile of OpenID SSF 1.0 Section 4.1, or returns "" when it does not.
// Section 4.1.3 lists what keeps a SET from being taken for another kind of
// JWT: "The "sub" claim MUST NOT be present, as described in Section 4.1.2.",
// "SSF SETs MUST use explicit typing, as described in Section 4.1.1." and
// "The "exp" claim MUST NOT be present, as described in Section 4.1.7." A JWT
// that breaks one of them is not a SET of this profile, and the receiver does
// not process it.
func setProfileViolation(header, claims map[string]interface{}) string {
	if typ, _ := header["typ"].(string); !isSETType(typ) {
		return fmt.Sprintf("The JWT's typ is %q, and a SET is explicitly typed secevent+jwt (OpenID SSF 1.0 Section 4.1.1)", header["typ"])
	}
	if _, present := claims["sub"]; present {
		return "The SET holds a sub claim, which a SET MUST NOT hold (OpenID SSF 1.0 Section 4.1.2)"
	}
	if _, present := claims["exp"]; present {
		return "The SET holds an exp claim, which a SET MUST NOT hold (OpenID SSF 1.0 Section 4.1.7)"
	}
	return ""
}

// eventIdentifier matches a string that begins with a URI scheme (RFC 3986
// Section 3.1), which a relative reference does not.
var eventIdentifier = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.\-]*:`)

// setRequiredClaimViolation says which claim RFC 8417 has in every SET is
// missing from these claims or is not what the RFC has it be, or "" when none
// is. RFC 8935 Section 2 has the recipient validate that "The SET Recipient
// can parse the SET.", and a JWT without these claims does not parse as one.
//
// jti. RFC 8417 Section 2.2: "As defined by Section 4.1.7 of [RFC7519], this
// claim contains a unique identifier for the SET." and "This claim is
// REQUIRED." RFC 7519 Section 4.1.7: "The "jti" value is a case-sensitive
// string." An empty string identifies nothing.
//
// events. RFC 8417 Section 2: "The "events" claim value MUST be a JSON object
// that contains at least one member." Section 1.2 defines the Event
// Identifier, "This member name MUST be a URI.", and Section 2.2 has "For
// each name present, the corresponding value MUST be a JSON object."
//
// iat. RFC 8417 Section 2.2: "As defined by Section 4.1.6 of [RFC7519], this
// claim contains a value representing when the SET was issued. This claim is
// REQUIRED." RFC 7519 Section 4.1.6: "Its value MUST be a number containing a
// NumericDate value."
//
// How long ago that was is not a reason to refuse a SET. No specification
// gives a SET a time after which it is not accepted: RFC 8417 Section 2.2
// says of exp that "In the context of a SET, however, this notion does not
// typically apply, since a SET represents something that has already occurred
// and is historical in nature." A SET can be any age when it arrives: a
// Transmitter holds the SETs of a paused stream (OpenID SSF 1.0 Section
// 8.1.2.1: "The Transmitter SHOULD hold any events it would have transmitted
// while paused, and SHOULD transmit them when the stream's status becomes
// "enabled".") and retransmits one whose delivery may have failed (RFC 8935
// Section 2).
func setRequiredClaimViolation(claims map[string]interface{}) string {
	jti, present := claims["jti"]
	if !present {
		return "The SET has no jti claim, which is REQUIRED in a SET (RFC 8417 Section 2.2)"
	}
	if identifier, isString := jti.(string); !isString || identifier == "" {
		return fmt.Sprintf("The SET's jti is %#v, which is not a string that identifies the SET (RFC 7519 Section 4.1.7)", jti)
	}

	events, present := claims["events"]
	if !present {
		return "The JWT has no events claim, so it is not a SET (RFC 8417 Section 2)"
	}
	statements, isObject := events.(map[string]interface{})
	if !isObject || len(statements) == 0 {
		return "The SET's events claim is not a JSON object that contains at least one member (RFC 8417 Section 2)"
	}
	for identifier, payload := range statements {
		if !eventIdentifier.MatchString(identifier) {
			return fmt.Sprintf("The SET's events claim has the member name %q, which is not a URI (RFC 8417 Section 1.2)", identifier)
		}
		if _, isObject := payload.(map[string]interface{}); !isObject {
			return fmt.Sprintf("The value of %q in the SET's events claim is not a JSON object (RFC 8417 Section 2.2)", identifier)
		}
	}

	iat, present := claims["iat"]
	if !present {
		return "The SET has no iat claim, which is REQUIRED in a SET (RFC 8417 Section 2.2)"
	}
	if _, isNumber := iat.(float64); !isNumber {
		return fmt.Sprintf("The SET's iat is %v, which is not a number (RFC 7519 Section 4.1.6)", iat)
	}
	return ""
}

func failedSET(errCode, description string) SetStatus {
	return SetStatus{Status: "failed", Description: description, Err: errCode}
}

// notValidatedSET is the status of a SET the receiver could not validate
// because it could not obtain validated data from its Transmitter. The SET is
// not accepted, and no Security Event Token Error Code describes it: nothing
// was found wrong with the SET.
func notValidatedSET(description string) SetStatus {
	return SetStatus{Status: "not_validated", Description: description}
}

// transmitterConfigurationURL is the URL a Transmitter publishes its
// Configuration Metadata at, formed from the Issuer the Receiver is configured
// with. OpenID SSF 1.0 Section 7.2 has the document at the path formed by
// inserting "/.well-known/ssf-configuration" into the Issuer between the host
// component and the path component, and Section 7.2.1: "If the Issuer value
// contains a path component, any terminating "/" MUST be removed before
// inserting "/.well-known/ssf-configuration" between the host component and
// the path component." A path that ends in more than one "/" has each of them
// removed, so the path that follows the inserted string ends in none.
//
// The Issuer is taken as it is written, so the string compared with the
// metadata's issuer is the one the URL was formed from. A value with no scheme
// or host, or with a query or fragment component, is not an Issuer (Section
// 7.1), and no URL is formed from it.
func transmitterConfigurationURL(issuer string) (string, error) {
	parsed, err := url.Parse(issuer)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" ||
		parsed.User != nil || strings.ContainsAny(issuer, "?#") {
		return "", fmt.Errorf("%q is not an Issuer: a URL with a scheme and a host and no query or fragment component (OpenID SSF 1.0 Section 7.1)", issuer)
	}
	origin, path := issuer, ""
	authority := strings.Index(issuer, "://") + len("://")
	if slash := strings.Index(issuer[authority:], "/"); slash >= 0 {
		origin, path = issuer[:authority+slash], issuer[authority+slash:]
	}
	return origin + "/.well-known/ssf-configuration" + strings.TrimRight(path, "/"), nil
}

// transmitterConfiguration is what the receiver uses from Transmitter
// Configuration Metadata that passed validateTransmitterConfiguration.
type transmitterConfiguration struct {
	Issuer string
	// jwks_uri and configuration_endpoint, each "" when the metadata does not
	// name it: every endpoint in OpenID SSF 1.0 Section 7.1 is OPTIONAL.
	JWKSURI               string
	ConfigurationEndpoint string
}

// validateTransmitterConfiguration validates metadata retrieved from issuer.
// OpenID SSF 1.0 Section 7.2.4: "The "issuer" value returned MUST be
// identical to the Issuer URL that was directly used to retrieve the
// configuration information." The comparison is of the two strings, with no
// normalization. Metadata that fails is not returned.
func validateTransmitterConfiguration(issuer string, document []byte) (transmitterConfiguration, error) {
	var metadata map[string]interface{}
	if err := json.Unmarshal(document, &metadata); err != nil || metadata == nil {
		return transmitterConfiguration{}, errors.New("the Transmitter Configuration Metadata is not a JSON object (OpenID SSF 1.0 Section 7.2.3)")
	}
	if returned, isString := metadata["issuer"].(string); !isString || returned != issuer {
		return transmitterConfiguration{}, fmt.Errorf("the Transmitter Configuration Metadata names the issuer %#v, which is not the Issuer %q it was retrieved from (OpenID SSF 1.0 Section 7.2.4)", metadata["issuer"], issuer)
	}
	jwksURI, _ := metadata["jwks_uri"].(string)
	configurationEndpoint, _ := metadata["configuration_endpoint"].(string)
	return transmitterConfiguration{Issuer: issuer, JWKSURI: jwksURI, ConfigurationEndpoint: configurationEndpoint}, nil
}

// streamConfiguration is what the receiver uses from the configuration of one
// of its streams (OpenID SSF 1.0 Section 8.1.1).
type streamConfiguration struct {
	StreamID string
	Issuer   string
	Audience []string
}

// validateStreamConfigurations validates the list of stream configurations a
// Transmitter returned to the receiver, and returns those of the streams whose
// aud holds the receiver's identifier. issuer is the Issuer the Transmitter
// Configuration Metadata was retrieved from.
//
// OpenID SSF 1.0 Section 8.1.1.2: "The Receiver MUST check the response and
// confirm that the iss value matches the Issuer from which it received the
// Transmitter Configuration data." A response that holds a configuration with
// another iss fails, and none of it is returned. A stream whose aud does not
// hold the identifier is another Receiver's (Section 8.1.1), and is left out.
func validateStreamConfigurations(issuer, receiver string, document []byte) ([]streamConfiguration, error) {
	var listed []map[string]interface{}
	if err := json.Unmarshal(document, &listed); err != nil {
		return nil, errors.New("the response is not a list of stream configurations (OpenID SSF 1.0 Section 8.1.1.2)")
	}
	streams := make([]streamConfiguration, 0, len(listed))
	for _, entry := range listed {
		streamID, _ := entry["stream_id"].(string)
		iss, isString := entry["iss"].(string)
		if !isString || iss != issuer {
			return nil, fmt.Errorf("the configuration of stream %q names the iss %#v, which is not the Issuer %q the Transmitter Configuration Metadata was retrieved from (OpenID SSF 1.0 Section 8.1.1.2)", streamID, entry["iss"], issuer)
		}
		audience := audienceValues(entry["aud"])
		if !slices.Contains(audience, receiver) {
			continue
		}
		streams = append(streams, streamConfiguration{StreamID: streamID, Issuer: iss, Audience: audience})
	}
	return streams, nil
}

// setIssuerViolation says how the iss of a SET fails OpenID SSF 1.0 Section
// 4.1.6, with the Security Event Token Error Code for it (RFC 8935 Section
// 2.4), or returns "" when it does not: "The "iss" claim MUST match the "iss"
// value in the Stream Configuration data for the stream that the event is
// sent on. Receivers MUST validate that this claim matches the "iss" in the
// Stream Configuration data, as well as the Issuer from which the Receiver
// requested the Transmitter Configuration data."
//
// issuer is that Issuer, and streams holds the configurations of the streams
// the SET could have been sent on. The receiver takes pushes for all of its
// streams at one URL (Section 6.1.1 only recommends a URL for each stream), so
// it cannot tell which of them a SET was sent on, and the SET has to match the
// iss of each. The comparisons are of the strings, with no normalization.
func setIssuerViolation(iss interface{}, issuer string, streams []streamConfiguration) (errCode, violation string) {
	value, isString := iss.(string)
	if !isString {
		return "invalid_issuer", "Missing required 'iss' claim"
	}
	if value != issuer {
		return "invalid_issuer", fmt.Sprintf("Issuer mismatch: the SET's iss is %q, and this receiver requested the Transmitter Configuration data from the Issuer %q (OpenID SSF 1.0 Section 4.1.6)", value, issuer)
	}
	for _, stream := range streams {
		if value != stream.Issuer {
			return "invalid_issuer", fmt.Sprintf("Issuer mismatch: the SET's iss is %q, and the configuration of stream %q has the iss %q (OpenID SSF 1.0 Section 4.1.6)", value, stream.StreamID, stream.Issuer)
		}
	}
	return "", ""
}

// audienceValues returns the strings of an aud, which is a string or an array
// of strings in a SET (OpenID SSF 1.0 Section 4.1.8) and in a stream's
// configuration (Section 8.1.1).
func audienceValues(aud interface{}) []string {
	switch value := aud.(type) {
	case string:
		return []string{value}
	case []interface{}:
		values := make([]string, 0, len(value))
		for _, entry := range value {
			if s, isString := entry.(string); isString {
				values = append(values, s)
			}
		}
		return values
	}
	return nil
}

// onIssuerOrigin reports whether target is a URL on the origin of issuer: the
// same scheme, host and port, with no userinfo.
func onIssuerOrigin(issuer, target string) bool {
	origin, err := url.Parse(issuer)
	if err != nil {
		return false
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.User != nil || parsed.Host == "" {
		return false
	}
	return parsed.Scheme == origin.Scheme && strings.EqualFold(parsed.Host, origin.Host)
}

// PollRequest represents an SSF poll request (RFC 8936 §2).
// maxEvents 0 is acknowledge-only. An omitted maxEvents places no limit on the
// number of SETs returned.
type PollRequest struct {
	Ack               []string            `json:"ack,omitempty"`
	SetErrs           map[string]SETError `json:"setErrs,omitempty"`
	MaxEvents         *int                `json:"maxEvents,omitempty"`
	ReturnImmediately *bool               `json:"returnImmediately,omitempty"`
}

// SETError is an RFC 8936 §2.4 setErrs entry.
type SETError struct {
	Err         string `json:"err"`
	Description string `json:"description,omitempty"`
}

// PollResponse represents an SSF poll response (RFC 8936 §2)
type PollResponse struct {
	Sets          map[string]string `json:"sets"`
	MoreAvailable bool              `json:"moreAvailable"`
}

// ====================
// Shared Event Processing (used by ReceiverService)
// ====================

// ExecuteResponseActions executes security response actions for a decoded event.
// Only actions that mutate RP state are marked executed. Generic strings
// (alert security team, re-evaluate policy) are logged or not_applicable.
func ExecuteResponseActions(executor ActionExecutor, eventID string, event DecodedEvent, subjectEmail, sessionID string, subject *SETSubject) []ResponseAction {
	metadata := event.Metadata
	var actions []ResponseAction

	ctx := context.Background()
	var mutateErr error
	mutated := false
	if executor != nil && subjectEmail != "" {
		switch event.Type {
		case EventTypeSessionRevoked:
			log.Printf("[SSF Receiver] Executing: Revoke sessions for %s (session: %s)", subjectEmail, sessionID)
			mutateErr = executor.RevokeUserSessionsForSession(ctx, sessionID, subjectEmail)
			mutated = true
		case EventTypeAccountDisabled:
			log.Printf("[SSF Receiver] Executing: Disable user %s (session: %s)", subjectEmail, sessionID)
			mutateErr = executor.DisableUserForSession(ctx, sessionID, subjectEmail)
			mutated = true
		case EventTypeAccountEnabled:
			log.Printf("[SSF Receiver] Executing: Enable user %s (session: %s)", subjectEmail, sessionID)
			mutateErr = executor.EnableUserForSession(ctx, sessionID, subjectEmail)
			mutated = true
		case EventTypeCredentialCompromise, EventTypeAccountCredentialChangeRequired:
			log.Printf("[SSF Receiver] Executing: Force password reset for %s (session: %s)", subjectEmail, sessionID)
			mutateErr = executor.ForcePasswordResetForSession(ctx, sessionID, subjectEmail)
			if mutateErr == nil {
				mutateErr = executor.InvalidateTokensForSession(ctx, sessionID, subjectEmail)
			}
			if mutateErr == nil {
				mutateErr = executor.RevokeUserSessionsForSession(ctx, sessionID, subjectEmail)
			}
			mutated = true
		case EventTypeCredentialChange:
			log.Printf("[SSF Receiver] Executing: Invalidate tokens for %s (session: %s)", subjectEmail, sessionID)
			mutateErr = executor.InvalidateTokensForSession(ctx, sessionID, subjectEmail)
			mutated = true
		case EventTypeAccountPurged:
			log.Printf("[SSF Receiver] Executing: Disable and revoke for purged %s (session: %s)", subjectEmail, sessionID)
			mutateErr = executor.DisableUserForSession(ctx, sessionID, subjectEmail)
			mutated = true
		case EventTypeDeviceComplianceChange:
			deviceID := ""
			if subject != nil {
				deviceID = subject.DeviceSubject()
			}
			log.Printf("[SSF Receiver] Executing: Device compliance for %s device=%s (session: %s)", subjectEmail, deviceID, sessionID)
			mutateErr = executor.ApplyDeviceComplianceForSession(ctx, sessionID, subjectEmail, deviceID, event.Payload.CurrentStatus)
			mutated = true
		}
	}

	primaryMarked := false
	for i, actionDesc := range metadata.ResponseActions {
		executedAt := time.Now()
		status := actionStatusForDescription(actionDesc)
		if mutated && isPrimaryMutationAction(actionDesc) && !primaryMarked {
			if mutateErr != nil {
				status = ResponseStatusFailed
			} else {
				status = ResponseStatusExecuted
			}
			primaryMarked = true
		}

		actions = append(actions, ResponseAction{
			ID:          fmt.Sprintf("%s-action-%d", eventID, i),
			EventID:     eventID,
			EventType:   event.Type,
			Action:      actionDesc,
			Description: fmt.Sprintf("Automated response: %s (session: %s)", actionDesc, sessionID),
			Status:      status,
			ExecutedAt:  executedAt,
			SessionID:   sessionID,
		})
	}

	if mutateErr != nil {
		log.Printf("[SSF Receiver] Action failed: %v", mutateErr)
	}

	return actions
}

func isPrimaryMutationAction(desc string) bool {
	lower := strings.ToLower(desc)
	return containsAnyOf(lower, "terminate") ||
		containsAnyOf(lower, "disable") ||
		containsAnyOf(lower, "suspend") ||
		containsAnyOf(lower, "enable", "reactivate") ||
		containsAnyOf(lower, "password") ||
		(containsAnyOf(lower, "revoke") && containsAnyOf(lower, "token")) ||
		(containsAnyOf(lower, "invalidate") && containsAnyOf(lower, "token")) ||
		containsAnyOf(lower, "restrict network")
}

func actionStatusForDescription(desc string) string {
	lower := strings.ToLower(desc)
	if containsAnyOf(lower, "alert", "notify", "mfa", "quarantine", "isolate", "archive", "audit") {
		return ResponseStatusNotApplicable
	}
	return ResponseStatusLogged
}

// containsAnyOf checks if the already-lowered string s contains any of the substrings.
func containsAnyOf(sLower string, substrs ...string) bool {
	for _, sub := range substrs {
		if strings.Contains(sLower, sub) {
			return true
		}
	}
	return false
}

// truncateToken returns a truncated preview of a token
