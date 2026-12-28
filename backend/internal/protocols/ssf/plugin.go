package ssf

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
	"github.com/go-chi/chi/v5"
)

// Plugin implements the SSF protocol plugin
type Plugin struct {
	*plugin.BasePlugin
	storage          *Storage
	transmitter      *Transmitter
	receiverService  *ReceiverService
	actionExecutor   *ReceiverActionExecutor
	lookingGlass     *lookingglass.Engine
	keySet           *crypto.KeySet
	baseURL          string
	receiverPort     int
	receiverToken    string // Bearer token for authenticated push delivery
	pollTimeout      time.Duration
	receiverEndpoint string // Public-facing receiver push URL (baseURL/ssf/receiver/push)

	// Authorization server used to validate Stream Management access tokens.
	// [CAEPINTEROP] §2.7: the AS MAY be a different entity from the Transmitter.
	asIssuer      string
	asJWKSURI     string
	asAudience    string
	jwksFetch     *crypto.JWKSFetcher
	revoker       tokenRevoker
	introspectURL string
	// introspectSecret authenticates this Transmitter to the introspection
	// endpoint as the resource server registration "ssf-transmitter" (RFC
	// 7662 Section 2.1).
	introspectSecret string
}

// clientRegistry is the in-process authorization server, as far as the
// receiver's own registration goes.
type clientRegistry interface {
	GetClient(id string) (*models.Client, bool)
}

// configureReceiverClient makes the built-in receiver an OAuth 2.0 client
// where Stream Management requires an access token (SSF_AS_JWKS_URI is set).
// The receiver then reads the configuration of the default stream as the
// client the authorization server seeds for it, and the default stream
// belongs to that client. Elsewhere the receiver reads with no credentials,
// and the default stream belongs to the Receiver that presents none.
//
// The client secret comes from the in-process authorization server, or from
// SSF_RECEIVER_CLIENT_SECRET on the split SSF image. The token endpoint is
// SSF_AS_TOKEN_URI, or the authorization server's issuer followed by /token.
func (p *Plugin) configureReceiverClient(config plugin.PluginConfig) {
	if p.asJWKSURI == "" {
		return
	}
	p.storage.defaultStreamReceiver = receiverClientID

	secret := strings.TrimSpace(os.Getenv("SSF_RECEIVER_CLIENT_SECRET"))
	if registry, ok := config.MockIdP.(clientRegistry); ok {
		if client, found := registry.GetClient(receiverClientID); found && client != nil {
			secret = client.Secret
		}
	}
	if secret == "" {
		log.Printf("[SSF] WARNING: SSF_AS_JWKS_URI is set and the receiver has no client secret (SSF_RECEIVER_CLIENT_SECRET); it cannot read the configuration of the default stream, so it will accept no SET that names no Looking Glass session")
		return
	}
	tokenEndpoint := strings.TrimSpace(os.Getenv("SSF_AS_TOKEN_URI"))
	if tokenEndpoint == "" {
		tokenEndpoint = p.asIssuer + "/token"
	}
	p.receiverService.SetStreamManagementClient(tokenEndpoint, receiverClientID, secret)
}

// NewPlugin creates a new SSF plugin
func NewPlugin() *Plugin {
	return &Plugin{
		BasePlugin: plugin.NewBasePlugin(plugin.PluginInfo{
			ID:          "ssf",
			Name:        "Shared Signals Framework",
			Version:     "1.0.0",
			Description: "OpenID Shared Signals Framework - Real-time security event sharing with CAEP and RISC",
			Tags:        []string{"security", "signals", "events", "caep", "risc", "zero-trust", "set"},
			RFCs:        []string{"RFC 8417", "OpenID SSF 1.0", "CAEP", "RISC"},
		}),
	}
}

// Initialize initializes the SSF plugin
func (p *Plugin) Initialize(ctx context.Context, config plugin.PluginConfig) error {
	p.SetConfig(config)
	p.baseURL = config.BaseURL
	p.pollTimeout = PollTimeout

	// Configure standalone receiver port and token
	p.receiverPort = 8081
	if port := os.Getenv("SSF_RECEIVER_PORT"); port != "" {
		_, _ = fmt.Sscanf(port, "%d", &p.receiverPort)
	}
	p.receiverToken = os.Getenv("SSF_RECEIVER_TOKEN")
	if p.receiverToken == "" {
		// Generate a default token for local dev
		p.receiverToken = "ssf-receiver-token-" + randomString(16)
	}

	// Set up Looking Glass
	if lg, ok := config.LookingGlass.(*lookingglass.Engine); ok {
		p.lookingGlass = lg
	}

	// Get key set for SET signing
	if ks, ok := config.KeySet.(*crypto.KeySet); ok {
		p.keySet = ks
	}

	// Route push delivery through the receiver proxy on the main server.
	// The transmitter POSTs to baseURL/ssf/receiver/push, which the main server
	// proxies to the standalone receiver on localhost:{receiverPort}. This ensures:
	// 1. Only port 8080 needs to be exposed in production
	// 2. No localhost URLs leak into event data shown to users
	// 3. Real HTTP traffic still flows between transmitter and receiver
	p.receiverEndpoint = strings.TrimRight(p.baseURL, "/") + "/ssf/receiver/push"

	// RFC 9068 Section 4: "The issuer identifier for the authorization server
	// (which is typically obtained during discovery) MUST exactly match the
	// value of the "iss" claim." Stream Management tokens come from the OAuth
	// 2.0 authorization server, whose issuer is {origin}/oauth2. On the
	// monolith that is this origin; a split deployment names it explicitly.
	p.asIssuer = strings.TrimRight(strings.TrimSpace(os.Getenv("SSF_AS_ISSUER")), "/")
	if p.asIssuer == "" {
		p.asIssuer = strings.TrimRight(p.baseURL, "/") + "/oauth2"
	}
	p.asJWKSURI = strings.TrimSpace(os.Getenv("SSF_AS_JWKS_URI"))
	p.asAudience = strings.TrimRight(strings.TrimSpace(os.Getenv("SSF_RESOURCE")), "/")
	if p.asAudience == "" {
		p.asAudience = strings.TrimRight(p.baseURL, "/")
	}
	p.jwksFetch = crypto.NewJWKSFetcher(5 * time.Minute)
	if checker, ok := config.MockIdP.(tokenRevoker); ok {
		p.revoker = checker
	}
	p.introspectURL = strings.TrimSpace(os.Getenv("SSF_AS_INTROSPECT_URI"))
	p.introspectSecret = strings.TrimSpace(os.Getenv("SSF_AS_INTROSPECT_CLIENT_SECRET"))
	if p.introspectURL != "" && p.introspectSecret == "" {
		log.Printf("[SSF] WARNING: SSF_AS_INTROSPECT_URI is set without SSF_AS_INTROSPECT_CLIENT_SECRET; the Transmitter cannot authenticate to the introspection endpoint, so every Stream Management bearer token will be refused")
	}
	if strings.EqualFold(config.Environment, "production") && p.asJWKSURI == "" {
		log.Printf("[SSF] WARNING: SSF_AS_JWKS_URI is unset in production; Stream Management will not require bearer tokens")
	}

	// Initialize SQLite storage
	dataDir := getDataDir()
	storage, err := NewStorage(dataDir)
	if err != nil {
		return err
	}
	p.storage = storage

	// Initialize transmitter
	p.transmitter = NewTransmitter(storage, p.keySet, p.baseURL)
	glass := newGlassBox(p.lookingGlass)
	p.transmitter.SetGlass(glass)

	// Initialize action executor for real RP posture changes on the SSF service
	p.actionExecutor = NewReceiverActionExecutor(storage, p.baseURL, p.receiverEndpoint, p.receiverToken)

	// Initialize standalone receiver service on separate port
	p.receiverService = NewReceiverService(p.receiverPort, p.baseURL, p.receiverToken, p.actionExecutor, storage)
	// The receiver answers for a SET once it has stored it, and acts on it
	// afterwards: act on the SETs it had stored when it last stopped.
	go p.receiverService.ActOnStoredSETs(context.Background())
	p.receiverService.SetGlass(glass)
	p.configureReceiverClient(config)
	p.receiverService.SetFederationCAEP(federationServiceURL(), os.Getenv("SSF_TO_FEDERATION_TOKEN"))

	// Start the standalone receiver in a goroutine
	go func() {
		log.Printf("[SSF] Starting standalone receiver service on port %d", p.receiverPort)
		if err := p.receiverService.Start(); err != nil && err != http.ErrServerClosed {
			log.Printf("[SSF] Receiver service error: %v", err)
		}
	}()

	// Every hour, delete the streams whose inactivity_timeout has passed.
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			p.deleteInactiveStreams(context.Background(), time.Now())
			p.transmitter.RetransmitInterruptedPushes(context.Background())
		}
	}()

	// Seed demo data
	if err := p.storage.SeedDemoData(ctx, p.baseURL); err != nil {
		log.Printf("Warning: failed to seed SSF demo data: %v", err)
	}

	// Update default stream to use standalone receiver endpoint with authentication
	stream, err := p.storage.GetDefaultStream(ctx, p.baseURL)
	if err == nil {
		stream.DeliveryEndpoint = p.receiverEndpoint
		stream.BearerToken = p.receiverToken
		_ = p.storage.UpdateStream(ctx, *stream)
	}

	log.Printf("[SSF] Plugin initialized with storage at %s", dataDir)
	log.Printf("[SSF] Transmitter: %s", p.baseURL+"/ssf")
	log.Printf("[SSF] Standalone Receiver: http://localhost:%d/ssf", p.receiverPort)
	return nil
}

// deleteInactiveStreams deletes the streams whose inactivity_timeout has
// passed at now and returns how many it deleted. OpenID SSF 1.0 Section 8.1.1:
// "After the timeout duration passes with no eligible activity from the
// Receiver, as defined below, the Transmitter MAY either pause, disable, or
// delete the stream." A Stream Updated Event is owed only for the other two:
// "If the Transmitter decides to pause or disable the stream, it MUST send a
// Stream Updated Event to the Receiver as described in Section 8.1.2."
func (p *Plugin) deleteInactiveStreams(ctx context.Context, now time.Time) int {
	deleted, err := p.storage.DeleteInactiveStreams(ctx, now)
	if err != nil {
		log.Printf("[SSF] Failed to delete inactive streams: %v", err)
		return 0
	}
	for _, stream := range deleted {
		p.transmitter.glass.emitStreamDeleted(stream)
	}
	if len(deleted) > 0 {
		log.Printf("[SSF] Deleted %d stream(s) after their inactivity_timeout of %s", len(deleted), StreamInactivityTimeout)
	}
	return len(deleted)
}

// Shutdown cleans up plugin resources
func (p *Plugin) Shutdown(ctx context.Context) error {
	// Stop the standalone receiver service
	if p.receiverService != nil {
		if err := p.receiverService.Stop(ctx); err != nil {
			log.Printf("[SSF] Error stopping receiver service: %v", err)
		}
	}

	if p.storage != nil {
		return p.storage.Close()
	}
	return nil
}

// RegisterOriginRoutes publishes the Transmitter Configuration Metadata.
// OpenID SSF 1.0 Section 7.2: "Transmitters supporting Discovery MUST make a
// JSON document available at the path formed by inserting the string
// "/.well-known/ssf-configuration" into the Issuer between the host component
// and the path component, if any." The Issuer is the deployment's base URL,
// and the document is served at the path formed from it and at no other:
// /ssf/.well-known/ssf-configuration is the path of no Issuer this
// Transmitter has.
func (p *Plugin) RegisterOriginRoutes(router chi.Router) {
	published, err := transmitterConfigurationURL(p.baseURL)
	if err != nil {
		return
	}
	location, err := url.Parse(published)
	if err != nil {
		return
	}
	router.Get(location.Path, p.handleSSFConfiguration)
}

// RegisterRoutes registers SSF HTTP endpoints
func (p *Plugin) RegisterRoutes(router chi.Router) {
	// Plugin info
	router.Get("/info", p.handleInfo)

	router.Get("/jwks", p.handleJWKS)

	// Stream management (SSF §8.1.1)
	router.Post("/stream", p.handleCreateStream)
	router.Get("/stream", p.handleGetStream)
	router.Put("/stream", p.handleReplaceStream)
	router.Patch("/stream", p.handleUpdateStream)
	router.Delete("/stream", p.handleDeleteStream)

	// Stream status
	router.Get("/status", p.handleGetStatus)
	router.Post("/status", p.handleUpdateStatus)

	// Stream verification (SSF §8.1.4)
	router.Post("/verify", p.handleVerification)

	// Subject management (SSF §8.1.3). GET lists Looking Glass demo identities.
	router.Get("/subjects", p.handleListSubjects)
	router.Post("/subjects/add", p.handleAddSubject)
	router.Post("/subjects/remove", p.handleRemoveSubject)

	// Action triggers (interactive sandbox)
	router.Post("/actions/{action}", p.handleTriggerAction)

	// Event delivery (RFC 8936). The poll URL is unique per stream (SSF §6.1.2).
	router.Post("/poll/{streamID}", p.handlePoll)

	// Event history and logs
	router.Get("/events", p.handleGetEvents)
	router.Get("/received", p.handleGetReceivedEvents)
	router.Get("/responses", p.handleGetResponseActions)
	router.Delete("/logs", p.handleClearLogs)

	// Event types info
	router.Get("/event-types", p.handleGetEventTypes)

	// SET inspection
	router.Post("/decode", p.handleDecodeSET)

	// Standalone Receiver endpoints (proxy to the separate service)
	router.Post("/receiver/push", p.handleReceiverPushProxy) // Proxies push delivery to standalone receiver
	router.Get("/receiver/status", p.handleReceiverStatus)
	router.Get("/receiver/events", p.handleReceiverEvents)
	router.Get("/receiver/actions", p.handleReceiverActions)

	// Security state (real state from action executor)
	router.Get("/security-state", p.handleGetSecurityStates)
	router.Get("/security-state/{email}", p.handleGetSecurityState)
	router.Post("/security-state/{email}/reset", p.handleResetSecurityState)
}

// GetInspectors returns SSF inspectors for Looking Glass
func (p *Plugin) GetInspectors() []plugin.Inspector {
	return []plugin.Inspector{
		{
			ID:          "ssf-set",
			Name:        "SET Inspector",
			Description: "Decode and inspect Security Event Tokens (SET)",
			Type:        "token",
		},
		{
			ID:          "ssf-event",
			Name:        "SSF Event Inspector",
			Description: "Visualize SSF events with CAEP/RISC metadata",
			Type:        "flow",
		},
	}
}

// GetFlowDefinitions returns SSF flow definitions for educational display
func (p *Plugin) GetFlowDefinitions() []plugin.FlowDefinition {
	return []plugin.FlowDefinition{
		{
			ID:          "ssf-stream-lab",
			Name:        "SSF in Looking Glass",
			Description: "Pick a subject and CAEP/RISC event, fire a SET, and inspect Transmitter and Receiver hops. Stream discovery is a separate Verify stream action and does not change RP account state.",
			Executable:  true,
			Category:    "stream-lab",
			Steps: []plugin.FlowStep{
				{Order: 1, Name: "Select subject and event", Description: "Looking Glass chrome is the control surface for subject, event type, and push vs poll delivery", From: "Receiver", To: "Transmitter", Type: "internal"},
				{Order: 2, Name: "Fire SET", Description: "Transmitter encodes a RFC 8417 SET and delivers it over RFC 8935 or RFC 8936", From: "Transmitter", To: "Receiver", Type: "request"},
				{Order: 3, Name: "RP posture", Description: "Verified CAEP/RISC events mutate RP security state; stream verify does not", From: "Receiver", To: "Receiver", Type: "internal"},
			},
		},
		{
			ID:          "ssf-stream-configuration",
			Name:        "Stream Configuration",
			Description: "Configure an SSF stream between a Transmitter (IdP) and Receiver (RP). Defines event types, delivery methods, and subject formats.",
			Executable:  true,
			Category:    "stream-management",
			Steps: []plugin.FlowStep{
				{Order: 1, Name: "Fetch Transmitter Configuration", Description: "Receiver discovers the Transmitter's SSF capabilities via the well-known configuration endpoint (SSF §7.2)", From: "Receiver", To: "Transmitter", Type: "request", Parameters: map[string]string{"method": "GET", "endpoint": "/.well-known/ssf-configuration"}},
				{Order: 2, Name: "SSF Configuration Response", Description: "Transmitter returns SSF metadata: supported event types, delivery methods, and management endpoints", From: "Transmitter", To: "Receiver", Type: "response", Parameters: map[string]string{"issuer": "Transmitter identifier URL (REQUIRED)", "jwks_uri": "URL for SET signature verification keys", "configuration_endpoint": "URL to create/manage streams", "status_endpoint": "URL to query stream status", "add_subject_endpoint": "URL to add subjects to stream", "delivery_methods_supported": "['urn:ietf:rfc:8935', 'urn:ietf:rfc:8936']"}},
				{Order: 3, Name: "Create Stream Request", Description: "Receiver creates a new event stream by POSTing to the configuration_endpoint", From: "Receiver", To: "Transmitter", Type: "request", Parameters: map[string]string{"method": "POST to configuration_endpoint", "Authorization": "Bearer {management_token}", "delivery": "{ method: 'urn:ietf:rfc:8935', endpoint_url: '...' }"}},
				{Order: 4, Name: "Stream Created Response", Description: "Transmitter creates the stream and returns its configuration including stream_id", From: "Transmitter", To: "Receiver", Type: "response", Parameters: map[string]string{"stream_id": "Unique stream identifier", "iss": "Transmitter issuer URL", "aud": "Receiver identifier", "events_delivered": "Event types that will be delivered"}},
				{Order: 5, Name: "Fetch JWKS", Description: "Receiver fetches the Transmitter's JSON Web Key Set for SET signature verification", From: "Receiver", To: "Transmitter", Type: "request", Parameters: map[string]string{"method": "GET", "endpoint": "jwks_uri from configuration"}},
				{Order: 6, Name: "JWKS Response", Description: "Transmitter returns its public keys for verifying SET signatures", From: "Transmitter", To: "Receiver", Type: "response", Parameters: map[string]string{"keys": "Array of JWK objects", "kid": "Key ID - matches 'kid' in SET header"}},
			},
		},
		{
			ID:          "ssf-push-delivery",
			Name:        "Push Delivery",
			Description: "Real-time event delivery where the Transmitter POSTs Security Event Tokens (SETs) directly to the Receiver's endpoint (RFC 8935)",
			Executable:  true,
			Category:    "delivery",
			Steps: []plugin.FlowStep{
				{Order: 1, Name: "Security Event Occurs", Description: "A security-relevant event occurs at the Transmitter (IdP)", From: "Transmitter", To: "Transmitter", Type: "internal", Parameters: map[string]string{"event_source": "User action, admin action, policy, or system"}},
				{Order: 2, Name: "Generate SET", Description: "Transmitter creates a Security Event Token (SET) - a signed JWT containing the event data (RFC 8417)", From: "Transmitter", To: "Transmitter", Type: "internal", Parameters: map[string]string{"iss": "Transmitter issuer URL (REQUIRED)", "aud": "Receiver identifier (REQUIRED)", "iat": "Issued-at timestamp (REQUIRED)", "jti": "Unique token identifier (REQUIRED)", "events": "Object with event type URI key and payload value"}},
				{Order: 3, Name: "Push Delivery Request", Description: "Transmitter POSTs the SET to the Receiver's push endpoint (RFC 8935 §2)", From: "Transmitter", To: "Receiver", Type: "request", Parameters: map[string]string{"method": "POST", "Content-Type": "application/secevent+jwt", "Accept": "application/json"}},
				{Order: 4, Name: "Receiver Validates And Stores SET", Description: "Receiver validates the SET and stores it: verify signature, check claims, recognize a SET it already holds (RFC 8935 §2)", From: "Receiver", To: "Receiver", Type: "internal", Parameters: map[string]string{"signature": "Verify using Transmitter's JWKS", "iss": "Must match expected Transmitter", "aud": "Must include this Receiver", "jti": "A SET the Receiver already holds is acknowledged again and acted on once (RFC 8935 §2)"}},
				{Order: 5, Name: "Acknowledgment Response", Description: "Receiver acknowledges the SET once it is validated and stored, before it acts on it (RFC 8935 §2, §2.2)", From: "Receiver", To: "Transmitter", Type: "response", Parameters: map[string]string{"202 Accepted": "SET validated and stored; the body is empty", "400 Bad Request": "SET refused; the body carries err and description, with a Content-Language header (RFC 8935 §2.3)"}},
				{Order: 6, Name: "Process Event", Description: "Receiver acts on the event after the response is sent (RFC 8935 §2)", From: "Receiver", To: "Receiver", Type: "internal", Parameters: map[string]string{"action": "Terminate sessions, invalidate tokens, etc."}},
			},
		},
		{
			ID:          "ssf-poll-delivery",
			Name:        "Poll Delivery",
			Description: "Receiver-initiated event retrieval where the Receiver periodically polls the Transmitter for pending events (RFC 8936)",
			Executable:  true,
			Category:    "delivery",
			Steps: []plugin.FlowStep{
				{Order: 1, Name: "Poll Request", Description: "Receiver sends a poll request to retrieve pending SETs (RFC 8936 §2)", From: "Receiver", To: "Transmitter", Type: "request", Parameters: map[string]string{"method": "POST", "Content-Type": "application/json", "Authorization": "Bearer {access_token}", "maxEvents": "Maximum number of SETs to return; omitted, no limit is placed on the number (optional)", "returnImmediately": "true asks for an answer at once, even with no SET; omitted or false, the request is a long poll (optional)"}},
				{Order: 2, Name: "Poll Response with SETs", Description: "Transmitter returns pending SETs and indicates if more events are available", From: "Transmitter", To: "Receiver", Type: "response", Parameters: map[string]string{"sets": "Object mapping jti to SET (compact JWT string)", "moreAvailable": "true if additional events pending"}},
				{Order: 3, Name: "Validate Each SET", Description: "Receiver validates each SET in the response", From: "Receiver", To: "Receiver", Type: "internal", Parameters: map[string]string{"signature": "Verify using Transmitter's JWKS", "iss": "Must match expected Transmitter", "jti": "Track for acknowledgment"}},
				{Order: 4, Name: "Acknowledge Events", Description: "Receiver acknowledges the SETs it validated in its next poll request, before it acts on them (RFC 8936 §2.4)", From: "Receiver", To: "Transmitter", Type: "request", Parameters: map[string]string{"ack": "Array of the jti values of the SETs received and validated", "setErrs": "Object mapping jti to err and description for each SET that failed validation"}},
				{Order: 5, Name: "Process Events", Description: "Receiver acts on the SETs it acknowledged", From: "Receiver", To: "Receiver", Type: "internal", Parameters: map[string]string{"batch": "May process multiple events in single poll", "idempotency": "A repeated SET is acknowledged again and acted on once"}},
			},
		},
		{
			ID:          "caep-session-revoked",
			Name:        "Session Revoked (CAEP)",
			Description: "Continuous Access Evaluation Profile event indicating a user session has been terminated (CAEP §3.1). Receiving systems must immediately invalidate the affected session.",
			Executable:  true,
			Category:    "caep-events",
			Steps: []plugin.FlowStep{
				{Order: 1, Name: "Session Revocation Trigger", Description: "An event triggers session revocation at the IdP: user logout, admin action, or security policy", From: "Identity Provider", To: "Identity Provider", Type: "internal", Parameters: map[string]string{"triggers": "Logout, admin revoke, policy violation, security incident"}},
				{Order: 2, Name: "Create Session Revoked SET", Description: "IdP creates a Security Event Token for the session-revoked event type (CAEP §3.1)", From: "Identity Provider", To: "Identity Provider", Type: "internal", Parameters: map[string]string{"event_type": "https://schemas.openid.net/secevent/caep/event-type/session-revoked", "subject": "Subject identifier (email, iss_sub, etc.)", "initiating_entity": "admin | user | policy | system", "reason_admin": "Administrative log message (optional)", "reason_user": "User-friendly message (optional)", "event_timestamp": "When the event occurred (optional)"}},
				{Order: 3, Name: "Deliver SET to Receivers", Description: "Transmitter sends the SET to all subscribed Receivers via configured delivery method", From: "Transmitter", To: "All Subscribed Receivers", Type: "request", Parameters: map[string]string{"delivery": "Push (RFC 8935) or Poll (RFC 8936)"}},
				{Order: 4, Name: "Receiver Validates SET", Description: "Receiver validates the SET signature and claims", From: "Receiver (RP)", To: "Receiver (RP)", Type: "internal", Parameters: map[string]string{"signature": "Verify against Transmitter's JWKS", "event_type": "Must be session-revoked"}},
				{Order: 5, Name: "Terminate User Sessions", Description: "Receiver immediately terminates all sessions for the affected subject", From: "Receiver (RP)", To: "Session Store", Type: "internal", Parameters: map[string]string{"action": "Delete/invalidate all sessions for subject", "effect": "User immediately logged out"}},
				{Order: 6, Name: "Revoke Access Tokens", Description: "Receiver invalidates any cached or issued access tokens", From: "Receiver (RP)", To: "Token Store", Type: "internal", Parameters: map[string]string{"access_tokens": "Revoke all active access tokens", "refresh_tokens": "Revoke refresh tokens"}},
			},
		},
		{
			ID:          "caep-credential-change",
			Name:        "Credential Change (CAEP)",
			Description: "Event indicating a user's credentials have changed (CAEP §3.3). Receiving systems should force re-authentication.",
			Executable:  true,
			Category:    "caep-events",
			Steps: []plugin.FlowStep{
				{Order: 1, Name: "Credential Change Occurs", Description: "User or admin changes credentials at the Identity Provider", From: "Identity Provider", To: "Identity Provider", Type: "internal", Parameters: map[string]string{"credential_type": "password | pin | x509 | fido2-platform | fido2-roaming | fido-u2f | verifiable-credential | phone-voice | phone-sms | app", "change_type": "create | revoke | update"}},
				{Order: 2, Name: "Create Credential Change SET", Description: "IdP creates a Security Event Token for the credential-change event type (CAEP §3.3)", From: "Identity Provider", To: "Identity Provider", Type: "internal", Parameters: map[string]string{"event_type": "https://schemas.openid.net/secevent/caep/event-type/credential-change", "credential_type": "Type of credential that changed (REQUIRED)", "change_type": "create | revoke | update | delete (REQUIRED)", "initiating_entity": "admin | user | policy | system (optional)", "reason_admin": "Administrative log message (optional)"}},
				{Order: 3, Name: "Deliver SET to Receivers", Description: "Transmitter sends the credential change event to all subscribed Receivers", From: "Transmitter", To: "All Subscribed Receivers", Type: "request", Parameters: map[string]string{"delivery": "Push (RFC 8935) or Poll (RFC 8936)"}},
				{Order: 4, Name: "Receiver Validates SET", Description: "Receiver validates the SET before processing", From: "Receiver (RP)", To: "Receiver (RP)", Type: "internal", Parameters: map[string]string{"signature": "Verify against Transmitter's JWKS", "credential_type": "Check if relevant to this RP"}},
				{Order: 5, Name: "Invalidate Cached Credentials", Description: "Receiver invalidates any cached credential data and tokens issued with old credentials", From: "Receiver (RP)", To: "Credential Cache", Type: "internal", Parameters: map[string]string{"cached_tokens": "Invalidate tokens from old credentials", "cached_sessions": "May require re-authentication"}},
				{Order: 6, Name: "Force Re-authentication", Description: "Receiver requires the user to re-authenticate with new credentials", From: "Receiver (RP)", To: "User", Type: "redirect", Parameters: map[string]string{"prompt": "login", "max_age": "0 (force fresh authentication)"}},
			},
		},
		{
			ID:          "risc-account-disabled",
			Name:        "Account Disabled (RISC)",
			Description: "Risk Incident Sharing event indicating a user account has been disabled (RISC §2.3). Receiving systems must immediately block access.",
			Executable:  true,
			Category:    "risc-events",
			Steps: []plugin.FlowStep{
				{Order: 1, Name: "Account Disabled", Description: "Administrator or automated system disables a user account due to security concerns", From: "Identity Provider", To: "Identity Provider", Type: "internal", Parameters: map[string]string{"reason": "hijacking | bulk-account (per RISC spec)", "note": "hijacking = account takeover detected, bulk-account = mass compromise"}},
				{Order: 2, Name: "Create Account Disabled SET", Description: "IdP creates a Security Event Token for the account-disabled event type (RISC §2.3)", From: "Identity Provider", To: "Identity Provider", Type: "internal", Parameters: map[string]string{"event_type": "https://schemas.openid.net/secevent/risc/event-type/account-disabled", "reason": "hijacking | bulk-account (optional)", "reason_admin": "Detailed reason for logging (optional)"}},
				{Order: 3, Name: "Deliver SET to Receivers", Description: "Transmitter sends the account-disabled event to all subscribed Receivers", From: "Transmitter", To: "All Subscribed Receivers", Type: "request", Parameters: map[string]string{"delivery": "Push (RFC 8935) or Poll (RFC 8936)", "note": "RISC events are security-critical - process immediately"}},
				{Order: 4, Name: "Receiver Validates SET", Description: "Receiver validates the SET - RISC events require immediate attention", From: "Receiver (RP)", To: "Receiver (RP)", Type: "internal", Parameters: map[string]string{"signature": "Verify against Transmitter's JWKS", "event_type": "Must be account-disabled"}},
				{Order: 5, Name: "Block All Access", Description: "Receiver immediately blocks all access for the disabled account", From: "Receiver (RP)", To: "Access Control", Type: "internal", Parameters: map[string]string{"sessions": "Terminate all active sessions", "tokens": "Revoke all access and refresh tokens", "new_auth": "Block new authentication attempts"}},
				{Order: 6, Name: "Update Local Account State", Description: "Receiver updates local account records to reflect disabled status", From: "Receiver (RP)", To: "User Store", Type: "internal", Parameters: map[string]string{"status": "disabled | suspended", "note": "Account may be re-enabled later via account-enabled event"}},
			},
		},
		{
			ID:          "risc-credential-compromise",
			Name:        "Credential Compromise (RISC)",
			Description: "Security event indicating a user's credentials may have been compromised (RISC §2.7). Requires immediate protective action by all Receivers.",
			Executable:  true,
			Category:    "risc-events",
			Steps: []plugin.FlowStep{
				{Order: 1, Name: "Compromise Detection", Description: "Identity Provider detects potential credential compromise via breach database, anomaly detection, or external report", From: "Identity Provider", To: "Identity Provider", Type: "internal", Parameters: map[string]string{"detection_source": "Breach database, anomaly detection, user report, external notification"}},
				{Order: 2, Name: "Create Credential Compromise SET", Description: "IdP creates a Security Event Token for the credential-compromise event type (RISC §2.7)", From: "Identity Provider", To: "Identity Provider", Type: "internal", Parameters: map[string]string{"event_type": "https://schemas.openid.net/secevent/risc/event-type/credential-compromise", "reason_admin": "Detailed compromise information for logging (optional)", "note": "Do NOT include actual compromised credential values in the SET"}},
				{Order: 3, Name: "Deliver SET to Receivers", Description: "Transmitter sends the credential-compromise event to all subscribed Receivers", From: "Transmitter", To: "All Subscribed Receivers", Type: "request", Parameters: map[string]string{"delivery": "Push (RFC 8935) or Poll (RFC 8936)", "note": "Receivers should prioritize processing RISC events"}},
				{Order: 4, Name: "Receiver Validates SET", Description: "Receiver validates the SET before taking protective action", From: "Receiver (RP)", To: "Receiver (RP)", Type: "internal", Parameters: map[string]string{"signature": "Verify against Transmitter's JWKS", "event_type": "Must be credential-compromise"}},
				{Order: 5, Name: "Terminate All Sessions", Description: "Receiver immediately terminates ALL sessions for the affected user across all devices", From: "Receiver (RP)", To: "Session Store", Type: "internal", Parameters: map[string]string{"scope": "All sessions across all devices", "action": "Immediate termination"}},
				{Order: 6, Name: "Revoke All Tokens and Keys", Description: "Receiver revokes ALL access tokens, refresh tokens, and API keys for the affected user", From: "Receiver (RP)", To: "Token Store", Type: "internal", Parameters: map[string]string{"access_tokens": "Revoke all", "refresh_tokens": "Revoke all", "api_keys": "Revoke all (if applicable)"}},
				{Order: 7, Name: "Force Password Reset", Description: "Receiver flags account for mandatory credential reset on next login", From: "Receiver (RP)", To: "User Store", Type: "internal", Parameters: map[string]string{"action": "Require password reset on next login", "account_state": "Limited access until credentials reset"}},
				{Order: 8, Name: "Log and Alert", Description: "Receiver logs the incident and may trigger security alerts for investigation", From: "Receiver (RP)", To: "Security Operations", Type: "internal", Parameters: map[string]string{"logging": "Preserve audit trail for investigation", "alerting": "Notify security team (implementation-specific)"}},
			},
		},
	}
}

// GetDemoScenarios returns interactive demo scenarios
func (p *Plugin) GetDemoScenarios() []plugin.DemoScenario {
	return []plugin.DemoScenario{
		{
			ID:          "ssf-stream-lab",
			Name:        "SSF in Looking Glass",
			Description: "Fire CAEP and RISC events on a durable Looking Glass session and inspect Transmitter and Receiver traffic",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "View Subjects", Description: "See the test subjects available in the stream", Endpoint: "/ssf/subjects", Method: "GET", Auto: true},
				{Order: 2, Name: "Trigger Event", Description: "Click an action button to trigger a security event", Endpoint: "/ssf/actions/{action}", Method: "POST", Auto: false},
				{Order: 3, Name: "Watch Flow", Description: "Observe the event flow through transmitter to receiver", Auto: true},
				{Order: 4, Name: "See Response", Description: "View the automated response actions taken", Endpoint: "/ssf/responses", Method: "GET", Auto: true},
			},
		},
		{
			ID:          "session-revocation",
			Name:        "Session Revocation Demo",
			Description: "Revoke a user's session and watch the CAEP event propagate",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Select User", Description: "Choose a subject with active sessions", Auto: false},
				{Order: 2, Name: "Revoke Session", Description: "Trigger session-revoked event", Endpoint: "/ssf/actions/session-revoked", Method: "POST", Auto: false},
				{Order: 3, Name: "Observe", Description: "Watch sessions count decrease and event delivered", Auto: true},
			},
		},
		{
			ID:          "credential-compromise",
			Name:        "Credential Compromise Response",
			Description: "Simulate a credential compromise and observe the incident response",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Trigger Compromise", Description: "Flag user credentials as compromised", Endpoint: "/ssf/actions/credential-compromise", Method: "POST", Auto: false},
				{Order: 2, Name: "View Response Chain", Description: "Watch all automated response actions execute", Auto: true},
			},
		},
		{
			ID:          "delivery-comparison",
			Name:        "Push vs Poll Comparison",
			Description: "Compare push and poll delivery methods side by side",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Switch to Poll", Description: "Change stream delivery method to poll", Endpoint: "/ssf/stream", Method: "PATCH", Auto: false},
				{Order: 2, Name: "Trigger Event", Description: "Trigger an event and see it queue", Auto: false},
				{Order: 3, Name: "Manual Poll", Description: "Fetch events from the Transmitter poll URL for this stream", Endpoint: "/ssf/poll/{stream_id}", Method: "POST", Auto: false},
				{Order: 4, Name: "Switch to Push", Description: "Change back to push delivery", Auto: false},
				{Order: 5, Name: "Trigger Event", Description: "Trigger event and see immediate delivery", Auto: false},
			},
		},
	}
}

// getDataDir returns the data directory for SSF storage
func getDataDir() string {
	if dir := os.Getenv("SSF_DATA_DIR"); dir != "" {
		return dir
	}

	cwd, err := os.Getwd()
	if err != nil {
		return "./data"
	}
	return filepath.Join(cwd, "data")
}

func federationServiceURL() string {
	if v := strings.TrimSpace(os.Getenv("FEDERATION_SERVICE_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	addr := strings.TrimSpace(os.Getenv("SHOWCASE_LISTEN_ADDR"))
	if addr == "" {
		addr = ":8080"
	}
	if strings.HasPrefix(addr, ":") {
		return "http://127.0.0.1" + addr
	}
	return "http://" + addr
}
