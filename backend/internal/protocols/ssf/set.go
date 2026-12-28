package ssf

import (
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/golang-jwt/jwt/v5"
)

// SETSubject represents the subject identifier in a SET
type SETSubject struct {
	Format      string      `json:"format"`
	Email       string      `json:"email,omitempty"`
	PhoneNumber string      `json:"phone_number,omitempty"`
	Issuer      string      `json:"iss,omitempty"`
	Subject     string      `json:"sub,omitempty"`
	ID          string      `json:"id,omitempty"`
	URI         string      `json:"uri,omitempty"`
	User        *SETSubject `json:"user,omitempty"`
	Device      *SETSubject `json:"device,omitempty"`
	Session     *SETSubject `json:"session,omitempty"`
	Application *SETSubject `json:"application,omitempty"`
	Tenant      *SETSubject `json:"tenant,omitempty"`
	OrgUnit     *SETSubject `json:"org_unit,omitempty"`
	Group       *SETSubject `json:"group,omitempty"`
}

func (s *SETSubject) EmailAddress() string {
	if s == nil {
		return ""
	}
	if s.Email != "" {
		return s.Email
	}
	return s.User.EmailAddress()
}

func (s *SETSubject) DeviceSubject() string {
	if s == nil {
		return ""
	}
	if s.Device != nil {
		if s.Device.Subject != "" {
			return s.Device.Subject
		}
		return s.Device.ID
	}
	if s.Format == SubjectFormatIssuerSub {
		return s.Subject
	}
	return ""
}

func setSubjectFromMap(raw map[string]interface{}) *SETSubject {
	if raw == nil {
		return nil
	}
	claim, ok := asSubjectClaim(raw)
	if !ok {
		return nil
	}
	return setSubjectFromClaim(claim)
}

// SETClaims extends jwt.RegisteredClaims with SET-specific fields
type SETClaims struct {
	jwt.RegisteredClaims
	Events        map[string]interface{} `json:"events"`
	SubjectID     *SETSubject            `json:"sub_id,omitempty"`
	TransactionID string                 `json:"txn,omitempty"`
}

// EventPayload represents the payload within an event
type EventPayload struct {
	Subject          *SETSubject            `json:"subject,omitempty"`
	EventTimestamp   int64                  `json:"event_timestamp,omitempty"`
	Reason           string                 `json:"reason,omitempty"`
	InitiatingEntity string                 `json:"initiating_entity,omitempty"`
	ReasonAdmin      *ReasonInfo            `json:"reason_admin,omitempty"`
	ReasonUser       *ReasonInfo            `json:"reason_user,omitempty"`
	CredentialType   string                 `json:"credential_type,omitempty"`
	ChangeType       string                 `json:"change_type,omitempty"`    // CAEP §3.3: create | revoke | update | delete
	CurrentStatus    string                 `json:"current_status,omitempty"` // For device compliance change (CAEP §3.5)
	PreviousStatus   string                 `json:"previous_status,omitempty"`
	CurrentLevel     string                 `json:"current_level,omitempty"` // For assurance level change (CAEP §3.4)
	PreviousLevel    string                 `json:"previous_level,omitempty"`
	Namespace        string                 `json:"namespace,omitempty"` // CAEP §3.4 REQUIRED
	NewValue         string                 `json:"new-value,omitempty"`
	OldValue         string                 `json:"old-value,omitempty"`
	Claims           map[string]interface{} `json:"claims,omitempty"` // CAEP §3.2: changed claims
	State            string                 `json:"state,omitempty"`  // SSF §7: verification event state
	StreamStatus     string                 `json:"status,omitempty"` // SSF §8.1.5 stream-updated
}

// A SET has no expiry of its own (OpenID SSF 1.0 Section 4.1.7: "The "exp"
// claim MUST NOT be used in SETs."), so what bounds its use is how long the
// Transmitter holds it for delivery. A stream whose Receiver does nothing is
// kept, with the SETs held for it, for StreamInactivityTimeout, and the key
// that signed those SETs has to stay in the JWK Set at least that long. Past
// that, a held SET is transmitted only while its key is still published
// (Transmitter.transmittablePendingEvents).
func init() {
	crypto.DeclareSignedLifetime("Security Event Token held for a stream until its inactivity_timeout", StreamInactivityTimeout)
}

// SETEncoder handles encoding security events into SET tokens
type SETEncoder struct {
	issuer string
	keySet *crypto.KeySet
}

// NewSETEncoder creates a new SET encoder. Each SET is signed with the RSA key
// that is current in keySet when it is encoded, so a SET generated after a key
// rotation carries the kid of a key the Transmitter's jwks_uri publishes as
// current (SSF 1.0 Section 4.1.4: "The signature key can be obtained through
// "jwks_uri", see Section 7.").
func NewSETEncoder(issuer string, keySet *crypto.KeySet) *SETEncoder {
	return &SETEncoder{
		issuer: issuer,
		keySet: keySet,
	}
}

// Encode creates a signed SET from a SecurityEvent.
// The jti parameter is the unique token identifier (RFC 8417 §2.2) and MUST
// match the event ID used in poll responses so receivers can acknowledge by JTI.
func (e *SETEncoder) Encode(event SecurityEvent, audience []string, jti string) (string, error) {
	now := time.Now()

	subject := subjectIdentifierToSET(event.Subject)

	// SSF §3.1: subject lives in top-level sub_id. SSF §3.1.2: event objects
	// MUST NOT include a nested subject claim. Verification (SSF §8.1.4.1)
	// is only {state} inside the event object plus opaque sub_id = stream_id.
	eventPayload := EventPayload{}
	switch event.EventType {
	case EventTypeVerification:
		eventPayload.State = event.State
	case EventTypeStreamUpdated:
		eventPayload.StreamStatus = event.StreamStatus
		eventPayload.Reason = event.Reason
	default:
		if !event.EventTimestamp.IsZero() {
			eventPayload.EventTimestamp = event.EventTimestamp.Unix()
		}
		eventPayload.InitiatingEntity = event.InitiatingEntity
		if event.EventType == EventTypeAccountDisabled {
			eventPayload.Reason = riscAccountDisabledReason(event.Reason)
		}
		if event.ReasonAdmin != nil {
			eventPayload.ReasonAdmin = event.ReasonAdmin
		}
		if event.ReasonUser != nil {
			eventPayload.ReasonUser = event.ReasonUser
		}
		if event.CredentialType != "" {
			eventPayload.CredentialType = event.CredentialType
		}
		if event.ChangeType != "" {
			eventPayload.ChangeType = event.ChangeType
		}
		if event.CurrentStatus != "" {
			eventPayload.CurrentStatus = event.CurrentStatus
		}
		if event.PreviousStatus != "" {
			eventPayload.PreviousStatus = event.PreviousStatus
		}
		if event.CurrentLevel != "" {
			eventPayload.CurrentLevel = event.CurrentLevel
		}
		if event.PreviousLevel != "" {
			eventPayload.PreviousLevel = event.PreviousLevel
		}
		if event.Namespace != "" {
			eventPayload.Namespace = event.Namespace
		}
		if event.NewValue != "" {
			eventPayload.NewValue = event.NewValue
		}
		if event.OldValue != "" {
			eventPayload.OldValue = event.OldValue
		}
		if len(event.Claims) > 0 {
			eventPayload.Claims = event.Claims
		}
	}

	// Create claims
	claims := SETClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:   e.issuer,
			Audience: audience,
			IssuedAt: jwt.NewNumericDate(now),
			ID:       jti,
		},
		Events: map[string]interface{}{
			event.EventType: eventPayload,
		},
		SubjectID:     subject,
		TransactionID: event.TransactionID,
	}

	// Create and sign token
	if e.keySet == nil {
		return "", fmt.Errorf("failed to sign SET: the Transmitter has no signing key set")
	}
	privateKey, keyID := e.keySet.RSASigningKey()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = keyID
	token.Header["typ"] = "secevent+jwt"

	signedToken, err := token.SignedString(privateKey)
	if err != nil {
		return "", fmt.Errorf("failed to sign SET: %w", err)
	}

	return signedToken, nil
}

// SigningKeyPublished reports whether the key that signed a SET is in the
// Transmitter's JWK Set, with the "kid" the SET names. That is where a Receiver
// gets the key (OpenID SSF 1.0 Section 4.1.4: "The signature key can be
// obtained through "jwks_uri", see Section 7."), so a SET whose key has left
// the JWK Set can no longer be validated by any Receiver.
func (e *SETEncoder) SigningKeyPublished(setToken string) (kid string, published bool) {
	parsed, _, err := jwt.NewParser().ParseUnverified(setToken, jwt.MapClaims{})
	if err != nil {
		return "", false
	}
	kid, _ = parsed.Header["kid"].(string)
	if e.keySet == nil {
		return kid, false
	}
	_, err = e.keySet.VerificationKey(parsed.Header)
	return kid, err == nil
}

// claimsFromCompactSET returns the decoded JWT payload of a compact SET.
// Looking Glass glass-box Data MUST come from these signed claims, not from
// the in-memory SecurityEvent (which can leak session_id and disagree with iss).
func claimsFromCompactSET(tokenString string) map[string]interface{} {
	_, _, claims := peekSET(tokenString)
	return claims
}

// SETDecoder handles decoding and validating SET tokens
type SETDecoder struct {
	publicKey *rsa.PublicKey
	issuer    string
	audience  string
}

// NewSETDecoder creates a new SET decoder
func NewSETDecoder(publicKey *rsa.PublicKey, issuer, audience string) *SETDecoder {
	return &SETDecoder{
		publicKey: publicKey,
		issuer:    issuer,
		audience:  audience,
	}
}

// Decode parses and validates a SET token
func (d *SETDecoder) Decode(tokenString string) (*DecodedSET, error) {
	token, err := jwt.ParseWithClaims(tokenString, &SETClaims{}, func(token *jwt.Token) (interface{}, error) {
		if err := crypto.RejectCriticalHeader(token.Header); err != nil {
			return nil, err
		}
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return d.publicKey, nil
	}, jwt.WithValidMethods([]string{"RS256"}))

	if err != nil {
		return nil, fmt.Errorf("failed to parse SET: %w", err)
	}

	claims, ok := token.Claims.(*SETClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid SET claims")
	}

	// SSF §4.1.2 / §4.1.3: the JWT sub claim MUST NOT be present.
	if claims.Subject != "" {
		return nil, fmt.Errorf("SET MUST NOT contain JWT sub (SSF §4.1.2)")
	}
	// SSF §4.1.7 / §4.1.3: the JWT exp claim MUST NOT be present.
	if claims.ExpiresAt != nil {
		return nil, fmt.Errorf("SET MUST NOT contain JWT exp (SSF §4.1.7)")
	}
	if claims.SubjectID == nil {
		return nil, fmt.Errorf("SET MUST contain top-level sub_id (SSF §3.1)")
	}
	if len(claims.Events) != 1 {
		return nil, fmt.Errorf("SET events claim MUST contain exactly one event")
	}

	// Validate issuer
	if d.issuer != "" && claims.Issuer != d.issuer {
		return nil, fmt.Errorf("invalid issuer: expected %s, got %s", d.issuer, claims.Issuer)
	}

	// Validate audience
	if d.audience != "" {
		found := false
		for _, aud := range claims.Audience {
			if aud == d.audience {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("invalid audience: expected %s", d.audience)
		}
	}

	// Extract event information
	decoded := &DecodedSET{
		JTI:           claims.ID,
		Issuer:        claims.Issuer,
		Audience:      claims.Audience,
		IssuedAt:      claims.IssuedAt.Time,
		Subject:       claims.SubjectID,
		TransactionID: claims.TransactionID,
		Events:        []DecodedEvent{},
		RawToken:      tokenString,
		Header:        token.Header,
	}

	// Parse events
	for eventType, payload := range claims.Events {
		payloadBytes, err := json.Marshal(payload)
		if err != nil {
			continue
		}

		var eventPayload EventPayload
		if err := json.Unmarshal(payloadBytes, &eventPayload); err != nil {
			continue
		}

		metadata := GetEventMetadata(eventType)
		decoded.Events = append(decoded.Events, DecodedEvent{
			Type:       eventType,
			Metadata:   metadata,
			Payload:    eventPayload,
			RawPayload: payload,
		})
	}

	return decoded, nil
}

// DecodeWithoutValidation parses a SET without signature validation (for inspection)
func DecodeWithoutValidation(tokenString string) (*DecodedSET, error) {
	parser := jwt.NewParser()
	token, _, err := parser.ParseUnverified(tokenString, &SETClaims{})
	if err != nil {
		return nil, fmt.Errorf("failed to parse SET: %w", err)
	}

	claims, ok := token.Claims.(*SETClaims)
	if !ok {
		return nil, fmt.Errorf("invalid SET claims")
	}

	decoded := &DecodedSET{
		JTI:           claims.ID,
		Issuer:        claims.Issuer,
		Audience:      claims.Audience,
		Subject:       claims.SubjectID,
		TransactionID: claims.TransactionID,
		Events:        []DecodedEvent{},
		RawToken:      tokenString,
		Header:        token.Header,
	}

	if claims.IssuedAt != nil {
		decoded.IssuedAt = claims.IssuedAt.Time
	}

	// Parse events
	for eventType, payload := range claims.Events {
		payloadBytes, err := json.Marshal(payload)
		if err != nil {
			continue
		}

		var eventPayload EventPayload
		if err := json.Unmarshal(payloadBytes, &eventPayload); err != nil {
			continue
		}

		metadata := GetEventMetadata(eventType)
		decoded.Events = append(decoded.Events, DecodedEvent{
			Type:       eventType,
			Metadata:   metadata,
			Payload:    eventPayload,
			RawPayload: payload,
		})
	}

	return decoded, nil
}

// DecodedSET represents a parsed SET token
type DecodedSET struct {
	JTI           string                 `json:"jti"`
	Issuer        string                 `json:"iss"`
	Audience      []string               `json:"aud"`
	IssuedAt      time.Time              `json:"iat"`
	Subject       *SETSubject            `json:"sub_id"`
	TransactionID string                 `json:"txn,omitempty"`
	Events        []DecodedEvent         `json:"events"`
	RawToken      string                 `json:"raw_token"`
	Header        map[string]interface{} `json:"header"`
}

// DecodedEvent represents a parsed event from a SET
type DecodedEvent struct {
	Type       string        `json:"type"`
	Metadata   EventMetadata `json:"metadata"`
	Payload    EventPayload  `json:"payload"`
	RawPayload interface{}   `json:"raw_payload"`
}
