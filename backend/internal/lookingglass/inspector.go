package lookingglass

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/google/uuid"
)

const (
	defaultSessionIdleTTL = 30 * time.Minute
	defaultSessionMaxTTL  = 4 * time.Hour
	sessionSweepInterval  = 5 * time.Minute
)

// Engine is the main looking glass inspection engine
type Engine struct {
	sessions map[string]*Session
	mu       sync.RWMutex
	idleTTL  time.Duration
	maxTTL   time.Duration
	stop     chan struct{}
	stopOnce sync.Once
}

// NewEngine creates a new looking glass engine
func NewEngine() *Engine {
	engine := &Engine{
		sessions: make(map[string]*Session),
		idleTTL:  durationFromEnv("LOOKINGGLASS_SESSION_IDLE_TTL", defaultSessionIdleTTL),
		maxTTL:   durationFromEnv("LOOKINGGLASS_SESSION_MAX_TTL", defaultSessionMaxTTL),
		stop:     make(chan struct{}),
	}
	go engine.runSessionSweeper()
	return engine
}

// Stop ends the session sweeper. Tests call this so the goroutine cannot outlive them.
func (e *Engine) Stop() {
	if e == nil {
		return
	}
	e.stopOnce.Do(func() {
		close(e.stop)
	})
}

func durationFromEnv(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func (e *Engine) runSessionSweeper() {
	ticker := time.NewTicker(sessionSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-e.stop:
			return
		case now := <-ticker.C:
			e.sweepExpired(now)
		}
	}
}

func (e *Engine) sweepExpired(now time.Time) {
	type eviction struct {
		session *Session
		clients []*Client
	}
	var evictions []eviction

	e.mu.Lock()
	for id, session := range e.sessions {
		session.mu.Lock()
		idleExpired := now.Sub(session.UpdatedAt) >= e.idleTTL
		maxExpired := now.Sub(session.CreatedAt) >= e.maxTTL
		if !idleExpired && !maxExpired {
			session.mu.Unlock()
			continue
		}
		clients := make([]*Client, 0, len(session.clients))
		for client := range session.clients {
			clients = append(clients, client)
		}
		session.clients = make(map[*Client]bool)
		session.mu.Unlock()
		delete(e.sessions, id)
		evictions = append(evictions, eviction{session: session, clients: clients})
	}
	e.mu.Unlock()

	for _, item := range evictions {
		for _, client := range item.clients {
			client.closeForEviction()
		}
	}
}

// Session represents an active looking glass session
type Session struct {
	ID         string       `json:"id"`
	ProtocolID string       `json:"protocol_id"`
	FlowID     string       `json:"flow_id"`
	Events     []Event      `json:"events"`
	State      SessionState `json:"state"`
	CreatedAt  time.Time    `json:"created_at"`
	UpdatedAt  time.Time    `json:"updated_at"`

	// WebSocket connections for this session
	clients                   map[*Client]bool
	ownerTokenHash            [sha256.Size]byte
	privateKeyJWTRegistration bool
	mu                        sync.RWMutex
}

// SessionState represents the state of a looking glass session
type SessionState string

const OwnerTokenHeader = "X-Looking-Glass-Session-Token"

// SkipCaptureHeader tells CaptureMiddleware to skip recording an HTTP exchange.
// Use it when the caller already emits the hop onto the Looking Glass bus
// (for example SSF push delivery with the full SET body).
const SkipCaptureHeader = "X-ProtocolSoup-Skip-Capture"

const (
	SessionStateActive   SessionState = "active"
	SessionStatePaused   SessionState = "paused"
	SessionStateComplete SessionState = "complete"
)

var (
	ErrSessionNotFound                = errors.New("looking glass session not found")
	ErrSessionOwnerUnauthorized       = errors.New("looking glass session owner capability is invalid")
	ErrSessionNotActive               = errors.New("looking glass session is not active")
	ErrPrivateKeyJWTAlreadyRegistered = errors.New("private_key_jwt client is already registered for this session")
)

// SessionSummary is the non-sensitive session metadata returned by list APIs.
type SessionSummary struct {
	ID         string       `json:"id"`
	ProtocolID string       `json:"protocol_id"`
	FlowID     string       `json:"flow_id"`
	State      SessionState `json:"state"`
	CreatedAt  time.Time    `json:"created_at"`
	UpdatedAt  time.Time    `json:"updated_at"`
}

// Event represents a protocol event captured by looking glass
type Event struct {
	ID          string                 `json:"id"`
	Type        EventType              `json:"type"`
	Timestamp   time.Time              `json:"timestamp"`
	Title       string                 `json:"title"`
	Description string                 `json:"description,omitempty"`
	Data        map[string]interface{} `json:"data,omitempty"`
	Annotations []Annotation           `json:"annotations,omitempty"`
}

// EventType categorizes looking glass events
type EventType string

const (
	EventTypeFlowStep         EventType = "flow.step"
	EventTypeTokenIssued      EventType = "token.issued"
	EventTypeTokenValidated   EventType = "token.validated"
	EventTypeRequestSent      EventType = "request.sent"
	EventTypeResponseReceived EventType = "response.received"
	EventTypeHTTPExchange     EventType = "http.exchange"
	EventTypeSecurityWarning  EventType = "security.warning"
	EventTypeSecurityInfo     EventType = "security.info"
	EventTypeCryptoOperation  EventType = "crypto.operation"
)

// CapturedExchange represents a complete HTTP request/response capture
type CapturedExchange struct {
	ID        string          `json:"id"`
	SessionID string          `json:"session_id,omitempty"`
	Request   CapturedMessage `json:"request"`
	Response  CapturedMessage `json:"response"`
	Timing    ExchangeTiming  `json:"timing"`
	TLS       *TLSInfo        `json:"tls,omitempty"`
	Meta      CaptureMeta     `json:"meta"`
}

// CapturedMessage represents one side of an HTTP exchange
type CapturedMessage struct {
	Method  string              `json:"method,omitempty"`
	URL     string              `json:"url,omitempty"`
	Host    string              `json:"host,omitempty"`
	Proto   string              `json:"proto,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    *CapturedPayload    `json:"body,omitempty"`
	Raw     *CapturedPayload    `json:"raw,omitempty"`
	// Plaintext is what the sender encrypted into Body, or the receiver
	// decrypted from it, when Body is a JWE. Only a party that holds the key
	// can record it, so it is set on exchanges the hosted wallet recorded of
	// its own encrypted Credential Requests and Responses; the middleware,
	// which sees only the wire, leaves it empty.
	Plaintext  *CapturedPayload `json:"plaintext,omitempty"`
	Status     int              `json:"status,omitempty"`
	StatusText string           `json:"status_text,omitempty"`
}

// CapturedPayload holds raw or parsed payload data
type CapturedPayload struct {
	Encoding    string `json:"encoding"`
	Data        string `json:"data,omitempty"`
	Size        int64  `json:"size"`
	Truncated   bool   `json:"truncated"`
	ContentType string `json:"content_type,omitempty"`
}

// ExchangeTiming captures high-resolution timing for an exchange
type ExchangeTiming struct {
	StartUnixMicro int64 `json:"start_unix_micro"`
	EndUnixMicro   int64 `json:"end_unix_micro"`
	DurationMicro  int64 `json:"duration_micro"`
}

// CertificateInfo captures parsed certificate metadata
type CertificateInfo struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	SPIFFEID     string    `json:"spiffe_id,omitempty"`
	Thumbprint   string    `json:"thumbprint"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	SerialNumber string    `json:"serial_number"`
}

// TLSInfo captures TLS negotiation details when available
type TLSInfo struct {
	Version             string            `json:"version,omitempty"`
	CipherSuite         string            `json:"cipher_suite,omitempty"`
	ServerName          string            `json:"server_name,omitempty"`
	NegotiatedProtocol  string            `json:"negotiated_protocol,omitempty"`
	PeerCertificates    []string          `json:"peer_cert_subjects,omitempty"`
	ClientCert          *CertificateInfo  `json:"client_cert,omitempty"`
	ServerCert          *CertificateInfo  `json:"server_cert,omitempty"`
	ClientChain         []CertificateInfo `json:"client_chain,omitempty"`
	ServerChain         []CertificateInfo `json:"server_chain,omitempty"`
	MutualTLS           bool              `json:"mutual_tls"`
	VerifiedChainLength int               `json:"verified_chain_length"`
	Source              string            `json:"source,omitempty"`
}

// CaptureMeta describes capture characteristics
type CaptureMeta struct {
	CaptureSource            string `json:"capture_source"`
	HeaderOrderPreserved     bool   `json:"header_order_preserved"`
	BodyLimitBytes           int64  `json:"body_limit_bytes"`
	RequestBodyReadBytes     int64  `json:"request_body_read_bytes"`
	ResponseBodyWrittenBytes int64  `json:"response_body_written_bytes"`
	RawReconstructed         bool   `json:"raw_reconstructed"`
}

// Annotation provides security context for events
type Annotation struct {
	Type        AnnotationType `json:"type"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Severity    string         `json:"severity,omitempty"`  // info, warning, error
	Reference   string         `json:"reference,omitempty"` // RFC or spec reference
}

// AnnotationType categorizes annotations
type AnnotationType string

const (
	AnnotationTypeSecurityHint  AnnotationType = "security_hint"
	AnnotationTypeBestPractice  AnnotationType = "best_practice"
	AnnotationTypeRFCReference  AnnotationType = "rfc_reference"
	AnnotationTypeVulnerability AnnotationType = "vulnerability"
	AnnotationTypeExplanation   AnnotationType = "explanation"
)

// CreateSession creates a session and returns its owner capability exactly once.
func (e *Engine) CreateSession(protocolID, flowID string) (*Session, string, error) {
	ownerTokenBytes := make([]byte, 32)
	if _, err := rand.Read(ownerTokenBytes); err != nil {
		return nil, "", err
	}
	ownerToken := base64.RawURLEncoding.EncodeToString(ownerTokenBytes)
	ownerTokenHash := sha256.Sum256([]byte(ownerToken))

	e.mu.Lock()
	defer e.mu.Unlock()

	session := &Session{
		ID:             uuid.New().String(),
		ProtocolID:     protocolID,
		FlowID:         flowID,
		Events:         make([]Event, 0),
		State:          SessionStateActive,
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
		clients:        make(map[*Client]bool),
		ownerTokenHash: ownerTokenHash,
	}

	e.sessions[session.ID] = session
	return session, ownerToken, nil
}

// GetSession retrieves a session by ID
func (e *Engine) GetSession(id string) (*Session, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	session, exists := e.sessions[id]
	return session, exists
}

// ListSessions returns all active sessions
func (e *Engine) ListSessions() []*Session {
	e.mu.RLock()
	defer e.mu.RUnlock()

	sessions := make([]*Session, 0, len(e.sessions))
	for _, s := range e.sessions {
		sessions = append(sessions, s)
	}
	return sessions
}

// ListSessionSummaries returns session metadata without captured events.
func (e *Engine) ListSessionSummaries() []SessionSummary {
	e.mu.RLock()
	defer e.mu.RUnlock()

	summaries := make([]SessionSummary, 0, len(e.sessions))
	for _, session := range e.sessions {
		session.mu.RLock()
		summaries = append(summaries, SessionSummary{
			ID:         session.ID,
			ProtocolID: session.ProtocolID,
			FlowID:     session.FlowID,
			State:      session.State,
			CreatedAt:  session.CreatedAt,
			UpdatedAt:  session.UpdatedAt,
		})
		session.mu.RUnlock()
	}
	return summaries
}

// AuthorizeOwner verifies an owner capability without exposing its stored hash.
func (e *Engine) AuthorizeOwner(sessionID, ownerToken string) (*Session, bool) {
	session, exists := e.GetSession(sessionID)
	if !exists || ownerToken == "" {
		return nil, false
	}
	providedHash := sha256.Sum256([]byte(ownerToken))
	session.mu.RLock()
	authorized := subtle.ConstantTimeCompare(
		providedHash[:],
		session.ownerTokenHash[:],
	) == 1
	session.mu.RUnlock()
	return session, authorized
}

// AuthorizedSessionSnapshot returns a race-safe copy for owner-only APIs.
func (e *Engine) AuthorizedSessionSnapshot(sessionID, ownerToken string) (*Session, bool) {
	session, authorized := e.AuthorizeOwner(sessionID, ownerToken)
	if !authorized {
		return nil, false
	}
	session.mu.RLock()
	defer session.mu.RUnlock()
	events := append([]Event(nil), session.Events...)
	return &Session{
		ID:         session.ID,
		ProtocolID: session.ProtocolID,
		FlowID:     session.FlowID,
		Events:     events,
		State:      session.State,
		CreatedAt:  session.CreatedAt,
		UpdatedAt:  session.UpdatedAt,
	}, true
}

// ClaimPrivateKeyJWTRegistration atomically authorizes the one registration
// permitted for an active OAuth2 client_credentials session.
func (e *Engine) ClaimPrivateKeyJWTRegistration(sessionID, ownerToken string) error {
	session, exists := e.GetSession(sessionID)
	if !exists {
		return ErrSessionNotFound
	}
	providedHash := sha256.Sum256([]byte(ownerToken))
	session.mu.Lock()
	defer session.mu.Unlock()
	if ownerToken == "" || subtle.ConstantTimeCompare(providedHash[:], session.ownerTokenHash[:]) != 1 {
		return ErrSessionOwnerUnauthorized
	}
	if session.State != SessionStateActive {
		return ErrSessionNotActive
	}
	if session.ProtocolID != "oauth2" ||
		(session.FlowID != "client_credentials" && session.FlowID != "client-credentials") {
		return ErrSessionNotActive
	}
	if session.privateKeyJWTRegistration {
		return ErrPrivateKeyJWTAlreadyRegistered
	}
	session.privateKeyJWTRegistration = true
	return nil
}

// DeleteSession removes a session
func (e *Engine) DeleteSession(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.sessions, id)
}

// AddEvent adds an event to a session and broadcasts to clients
func (e *Engine) AddEvent(sessionID string, event Event) {
	e.mu.RLock()
	session, exists := e.sessions[sessionID]
	e.mu.RUnlock()

	if !exists {
		return
	}

	event.ID = uuid.New().String()
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now()
	}

	session.mu.Lock()
	session.Events = append(session.Events, event)
	session.UpdatedAt = time.Now()
	session.mu.Unlock()

	// Broadcast to connected clients
	session.broadcast(event)
}

// DecodeToken decodes a token for inspection
func (e *Engine) DecodeToken(tokenString string, keySet *crypto.KeySet) (*TokenInspection, error) {
	decoded, err := crypto.DecodeTokenWithoutValidation(tokenString)
	if err != nil {
		return nil, err
	}

	inspection := &TokenInspection{
		Header:      decoded.Header,
		Payload:     decoded.Payload,
		Signature:   decoded.Signature,
		HeaderRaw:   decoded.HeaderRaw,
		PayloadRaw:  decoded.PayloadRaw,
		Annotations: make([]Annotation, 0),
	}

	// Add annotations based on token contents
	inspection.addTokenAnnotations()

	// Verify the signature with the key of the key set's JWK Set that the
	// kid names: a current key, or a retired key the set still holds.
	if keySet != nil {
		inspection.Algorithm, _ = decoded.Header["alg"].(string)
		if publicKey, err := keySet.VerificationKey(decoded.Header); err == nil {
			valid, _ := crypto.VerifySignatureWithKey(tokenString, publicKey)
			inspection.SignatureValid = valid
		}
	}

	return inspection, nil
}

// TokenInspection represents a decoded and annotated token
type TokenInspection struct {
	Header         map[string]interface{} `json:"header"`
	Payload        map[string]interface{} `json:"payload"`
	Signature      string                 `json:"signature"`
	HeaderRaw      string                 `json:"header_raw"`
	PayloadRaw     string                 `json:"payload_raw"`
	SignatureValid bool                   `json:"signature_valid"`
	Algorithm      string                 `json:"algorithm"`
	Annotations    []Annotation           `json:"annotations"`
}

func (ti *TokenInspection) addTokenAnnotations() {
	// Check for standard claims and add explanations
	if iss, ok := ti.Payload["iss"]; ok {
		ti.Annotations = append(ti.Annotations, Annotation{
			Type:        AnnotationTypeExplanation,
			Title:       "Issuer (iss)",
			Description: formatValue("Identifies the principal that issued the JWT", iss),
			Reference:   "RFC 7519 Section 4.1.1",
		})
	}

	if sub, ok := ti.Payload["sub"]; ok {
		ti.Annotations = append(ti.Annotations, Annotation{
			Type:        AnnotationTypeExplanation,
			Title:       "Subject (sub)",
			Description: formatValue("Identifies the subject of the JWT", sub),
			Reference:   "RFC 7519 Section 4.1.2",
		})
	}

	if aud, ok := ti.Payload["aud"]; ok {
		ti.Annotations = append(ti.Annotations, Annotation{
			Type:        AnnotationTypeExplanation,
			Title:       "Audience (aud)",
			Description: formatValue("Identifies the recipients the JWT is intended for", aud),
			Reference:   "RFC 7519 Section 4.1.3",
		})
	}

	if exp, ok := ti.Payload["exp"]; ok {
		expTime := parseUnixTime(exp)
		if expTime.Before(time.Now()) {
			ti.Annotations = append(ti.Annotations, Annotation{
				Type:        AnnotationTypeSecurityHint,
				Title:       "Token Expired",
				Description: "This token has expired and should not be accepted",
				Severity:    "warning",
			})
		}
	}

	// Check algorithm
	if alg, ok := ti.Header["alg"].(string); ok {
		switch alg {
		case "none":
			ti.Annotations = append(ti.Annotations, Annotation{
				Type:        AnnotationTypeVulnerability,
				Title:       "Insecure Algorithm",
				Description: "The 'none' algorithm provides no signature verification - critical security risk!",
				Severity:    "error",
			})
		case "HS256", "HS384", "HS512":
			ti.Annotations = append(ti.Annotations, Annotation{
				Type:        AnnotationTypeBestPractice,
				Title:       "Symmetric Algorithm",
				Description: "HMAC algorithms use symmetric keys. Ensure the secret is kept confidential and is sufficiently strong.",
				Severity:    "info",
			})
		}
	}

	// Check for OIDC specific claims
	if _, ok := ti.Payload["nonce"]; ok {
		ti.Annotations = append(ti.Annotations, Annotation{
			Type:        AnnotationTypeExplanation,
			Title:       "Nonce",
			Description: "OIDC nonce claim - used to mitigate replay attacks",
			Reference:   "OpenID Connect Core 1.0 Section 3.1.2.1",
		})
	}

	if _, ok := ti.Payload["auth_time"]; ok {
		ti.Annotations = append(ti.Annotations, Annotation{
			Type:        AnnotationTypeExplanation,
			Title:       "Authentication Time",
			Description: "Time when the End-User authentication occurred",
			Reference:   "OpenID Connect Core 1.0 Section 2",
		})
	}
}

func formatValue(desc string, value interface{}) string {
	return desc + ": " + formatInterface(value)
}

func formatInterface(v interface{}) string {
	switch val := v.(type) {
	case string:
		return val
	case float64:
		return time.Unix(int64(val), 0).Format(time.RFC3339)
	default:
		return ""
	}
}

func parseUnixTime(v interface{}) time.Time {
	switch val := v.(type) {
	case float64:
		return time.Unix(int64(val), 0)
	case int64:
		return time.Unix(val, 0)
	default:
		return time.Time{}
	}
}
