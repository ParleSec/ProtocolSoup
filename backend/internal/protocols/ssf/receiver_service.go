package ssf

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/golang-jwt/jwt/v5"
)

// ReceiverService is a standalone SSF receiver that runs on a separate port
type ReceiverService struct {
	port int
	// transmitterURL is the Issuer of the receiver's Transmitter. The receiver
	// retrieves the Transmitter Configuration Metadata from it.
	transmitterURL string
	// audience identifies this receiver in the aud of the SETs meant for it
	// and of the streams that deliver to it.
	audience    string
	bearerToken string

	// transmitterHTTP sends the receiver's requests to its Transmitter and to
	// the Transmitter's authorization server.
	transmitterHTTP *http.Client

	// oauth is the receiver as a client of the authorization server its
	// Transmitter takes access tokens from, or nil where Stream Management
	// requires none.
	oauth *streamManagementClient

	// The validated Transmitter Configuration Metadata and when it was
	// retrieved.
	metadata   transmitterConfiguration
	metadataAt time.Time
	metadataMu sync.Mutex

	// JWKS cache
	jwksCache *JWKSCache

	// sets holds the SETs the receiver has accepted, so that it acts on each
	// after it has answered for it, and acts once on a SET that is
	// transmitted again (RFC 8935 Section 2, RFC 8417 Section 2.2).
	sets receivedSETs
	// acting is held shared while the receiver acts on a SET it has
	// accepted. Taking it exclusively waits for those actions to end.
	acting sync.RWMutex

	// Event and action logs
	receivedEvents  []ReceivedEvent
	responseActions []ResponseAction
	eventsMu        sync.RWMutex
	actionsMu       sync.RWMutex

	// Callback to execute real actions
	actionExecutor ActionExecutor
	glass          *glassBox

	federationURL   string
	federationToken string
	federationHTTP  *http.Client

	// Event broadcast channels
	eventListeners []chan<- ReceiverEvent
	listenerMu     sync.RWMutex

	// HTTP server
	server *http.Server
}

// ActionExecutor interface for executing real response actions
type ActionExecutor interface {
	RevokeUserSessions(ctx context.Context, email string) error
	DisableUser(ctx context.Context, email string) error
	EnableUser(ctx context.Context, email string) error
	ForcePasswordReset(ctx context.Context, email string) error
	InvalidateTokens(ctx context.Context, email string) error
	// Session-aware methods for isolated sandbox
	RevokeUserSessionsForSession(ctx context.Context, sessionID, email string) error
	DisableUserForSession(ctx context.Context, sessionID, email string) error
	EnableUserForSession(ctx context.Context, sessionID, email string) error
	ForcePasswordResetForSession(ctx context.Context, sessionID, email string) error
	InvalidateTokensForSession(ctx context.Context, sessionID, email string) error
	ApplyDeviceComplianceForSession(ctx context.Context, sessionID, email, deviceID, status string) error
	InitSessionUserStates(sessionID string)
	GetUserStateForSession(sessionID, email string) (*UserSecurityState, error)
}

// transmitterDataTTL is how long the receiver uses the Transmitter
// Configuration Metadata and the JWK Set it retrieved before it retrieves them
// again.
const transmitterDataTTL = 5 * time.Minute

// JWKSCache keeps the public keys of the JWK Set the receiver last retrieved,
// with the URL it retrieved them from.
type JWKSCache struct {
	keys      map[string]*rsa.PublicKey
	source    string
	fetchedAt time.Time
	ttl       time.Duration
	mu        sync.RWMutex
}

// NewJWKSCache creates a JWKS cache whose keys are used for ttl.
func NewJWKSCache(ttl time.Duration) *JWKSCache {
	return &JWKSCache{
		keys: make(map[string]*rsa.PublicKey),
		ttl:  ttl,
	}
}

// key returns the key with keyID from the JWK Set retrieved from source,
// while that set is still in use.
func (c *JWKSCache) key(source, keyID string) (*rsa.PublicKey, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.source != source || time.Since(c.fetchedAt) >= c.ttl {
		return nil, false
	}
	key, ok := c.keys[keyID]
	return key, ok
}

// keyIDs returns the kid of each key held.
func (c *JWKSCache) keyIDs() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	ids := make([]string, 0, len(c.keys))
	for id := range c.keys {
		ids = append(ids, id)
	}
	return ids
}

// replace keeps the RSA keys of a JWK Set retrieved from source in place of
// the keys held before.
func (c *JWKSCache) replace(source string, document []byte) error {
	var jwks struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(document, &jwks); err != nil {
		return fmt.Errorf("failed to decode JWKS: %w", err)
	}

	newKeys := make(map[string]*rsa.PublicKey)
	for _, keyData := range jwks.Keys {
		var keyInfo struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		}
		if err := json.Unmarshal(keyData, &keyInfo); err != nil {
			continue
		}
		if keyInfo.Kty != "RSA" {
			continue
		}
		key, err := parseRSAPublicKeyFromJWK(keyInfo.N, keyInfo.E)
		if err != nil {
			log.Printf("[SSF Receiver] Failed to parse key %s: %v", keyInfo.Kid, err)
			continue
		}
		newKeys[keyInfo.Kid] = key
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys, c.source, c.fetchedAt = newKeys, source, time.Now()
	log.Printf("[SSF Receiver] JWKS cache refreshed with %d keys", len(newKeys))
	return nil
}

// streamRequester is who the receiver makes a Stream Management request as: a
// Looking Glass session, the holder of an access token, or, with neither, the
// Receiver that presents no credentials.
type streamRequester struct {
	sessionID   string
	accessToken string
}

// transmitterGet sends a GET request to the Transmitter and returns the body
// of its 200 response, with the exchange as it happened. as says who the
// receiver makes the request as, and is the zero value for a request that
// needs no authorization.
//
// The receiver sends requests only to the origin of the Issuer it is
// configured with, and follows no redirect, so nothing a response names can
// direct it, or an access token it presents, to another host.
func (rs *ReceiverService) transmitterGet(ctx context.Context, label, target string, as streamRequester) ([]byte, *CapturedHTTPExchange, error) {
	if !onIssuerOrigin(rs.transmitterURL, target) {
		return nil, nil, fmt.Errorf("%s is not on the origin of the Issuer %s, and this receiver sends requests to no other origin", target, rs.transmitterURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("GET %s: %w", target, err)
	}
	req.Header.Set("Accept", "application/json")
	// The receiver records this hop itself, as the Transmitter records a push.
	req.Header.Set(lookingglass.SkipCaptureHeader, "1")
	if as.sessionID != "" {
		req.Header.Set(lookingGlassSessionHeader, as.sessionID)
	}

	exchange := &CapturedHTTPExchange{
		Label:     label,
		Timestamp: time.Now(),
		Request: HTTPCapture{
			Method:  http.MethodGet,
			URL:     target,
			Headers: make(map[string]string),
		},
		Response: HTTPCapture{
			Headers: make(map[string]string),
		},
	}
	for name := range req.Header {
		exchange.Request.Headers[name] = req.Header.Get(name)
	}
	// RFC 6750 Section 2.1. The token is added after the capture: a request
	// that carries one belongs to no Looking Glass session, so the exchange
	// is shown to nobody, and the receiver keeps no second copy of the token.
	if as.accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+as.accessToken)
	}

	resp, err := rs.transmitterHTTP.Do(req)
	exchange.DurationMs = time.Since(exchange.Timestamp).Milliseconds()
	if err != nil {
		exchange.Response.Body = fmt.Sprintf("error: %v", err)
		return nil, exchange, fmt.Errorf("GET %s: %w", target, err)
	}
	defer resp.Body.Close()

	exchange.Response.StatusCode = resp.StatusCode
	for name := range resp.Header {
		exchange.Response.Headers[name] = resp.Header.Get(name)
	}
	body, err := io.ReadAll(resp.Body)
	exchange.Response.Body = string(body)
	if err != nil {
		return nil, exchange, fmt.Errorf("GET %s: reading the response: %w", target, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, exchange, fmt.Errorf("GET %s answered %d", target, resp.StatusCode)
	}
	return body, exchange, nil
}

// transmitterMetadata returns the validated Transmitter Configuration Metadata
// of the receiver's Transmitter. The receiver retrieves it from the Issuer it
// is configured with (OpenID SSF 1.0 Section 7.2.1: "A Transmitter
// Configuration Document MUST be queried using an HTTP "GET" request at the
// previously specified path.") and uses it for transmitterDataTTL. The
// exchange is returned when a request was sent.
func (rs *ReceiverService) transmitterMetadata(ctx context.Context) (transmitterConfiguration, *CapturedHTTPExchange, error) {
	rs.metadataMu.Lock()
	defer rs.metadataMu.Unlock()
	if !rs.metadataAt.IsZero() && time.Since(rs.metadataAt) < transmitterDataTTL {
		return rs.metadata, nil, nil
	}

	target, err := transmitterConfigurationURL(rs.transmitterURL)
	if err != nil {
		return transmitterConfiguration{}, nil, err
	}
	document, exchange, err := rs.transmitterGet(ctx, "Transmitter Configuration Metadata", target, streamRequester{})
	if err != nil {
		return transmitterConfiguration{}, exchange, err
	}
	metadata, err := validateTransmitterConfiguration(rs.transmitterURL, document)
	if err != nil {
		return transmitterConfiguration{}, exchange, err
	}
	rs.metadata, rs.metadataAt = metadata, time.Now()
	return metadata, exchange, nil
}

// transmitterKey returns the Transmitter's key with keyID, from the JWK Set at
// the jwks_uri of its validated metadata. OpenID SSF 1.0 Section 4.1.4: "The
// signature key can be obtained through "jwks_uri", see Section 7." found is
// false when the JWK Set was retrieved and holds no such key. The exchange is
// returned when a request was sent.
func (rs *ReceiverService) transmitterKey(ctx context.Context, metadata transmitterConfiguration, keyID string) (key *rsa.PublicKey, found bool, exchange *CapturedHTTPExchange, err error) {
	if metadata.JWKSURI == "" {
		return nil, false, nil, errors.New("the Transmitter Configuration Metadata gives no jwks_uri, so this receiver has no URL to retrieve the Transmitter's keys from (OpenID SSF 1.0 Section 7.1)")
	}
	if key, ok := rs.jwksCache.key(metadata.JWKSURI, keyID); ok {
		return key, true, nil, nil
	}
	document, exchange, err := rs.transmitterGet(ctx, "JWKS Fetch", metadata.JWKSURI, streamRequester{})
	if err != nil {
		return nil, false, exchange, err
	}
	if err := rs.jwksCache.replace(metadata.JWKSURI, document); err != nil {
		return nil, false, exchange, err
	}
	// A SET signed by a key this JWK Set does not hold can no longer be
	// accepted, so the receiver no longer needs to know it acted on it.
	if forgotten, err := rs.sets.ForgetReceivedSETsSignedByOtherKeys(ctx, rs.jwksCache.keyIDs()); err != nil {
		log.Printf("[SSF Receiver] Failed to forget the SETs signed by keys the Transmitter no longer publishes: %v", err)
	} else if forgotten > 0 {
		log.Printf("[SSF Receiver] Forgot %d SETs signed by keys the Transmitter no longer publishes", forgotten)
	}
	key, found = rs.jwksCache.key(metadata.JWKSURI, keyID)
	return key, found, exchange, nil
}

// streamConfigurations reads the configurations of the receiver's streams
// from the configuration_endpoint of the validated metadata and validates
// them. The request carries no stream_id (OpenID SSF 1.0 Section 8.1.1.2: "If
// the "stream_id" parameter is missing, then the Transmitter MUST return a
// list of the stream configurations available to this Receiver."). The
// receiver reads as the Receiver the delivery belongs to. A delivery that
// names a Looking Glass session is read for as that session. One that names
// none is the receiver's own: it reads with its access token where Stream
// Management requires one, and with no credentials elsewhere.
func (rs *ReceiverService) streamConfigurations(ctx context.Context, metadata transmitterConfiguration, sessionID string) ([]streamConfiguration, *CapturedHTTPExchange, error) {
	if metadata.ConfigurationEndpoint == "" {
		return nil, nil, errors.New("the Transmitter Configuration Metadata gives no configuration_endpoint, so this receiver has no URL to read its Stream Configuration data from (OpenID SSF 1.0 Section 7.1)")
	}
	requester := streamRequester{sessionID: sessionID}
	if sessionID == "" && rs.oauth != nil {
		token, err := rs.streamManagementToken(ctx)
		if err != nil {
			return nil, nil, err
		}
		requester.accessToken = token
	}
	document, exchange, err := rs.transmitterGet(ctx, "Stream Configuration", metadata.ConfigurationEndpoint, requester)
	if err != nil {
		if requester.accessToken != "" && exchange != nil && exchange.Response.StatusCode == http.StatusUnauthorized {
			rs.discardStreamManagementToken(requester.accessToken)
		}
		return nil, exchange, err
	}
	streams, err := validateStreamConfigurations(metadata.Issuer, rs.audience, document)
	if err != nil {
		return nil, exchange, err
	}
	return streams, exchange, nil
}

// broadcastExchange puts an exchange the receiver had with its Transmitter on
// the Looking Glass session a SET belongs to. exchange is nil when the
// receiver sent no request, and a SET that belongs to no session has no one
// to show it to.
func (rs *ReceiverService) broadcastExchange(exchange *CapturedHTTPExchange, sessionID string) {
	if exchange == nil || sessionID == "" {
		return
	}
	exchange.SessionID = sessionID
	rs.broadcast(ReceiverEvent{
		Type:      ReceiverEventHTTPExchange,
		Timestamp: exchange.Timestamp,
		SessionID: sessionID,
		Data:      exchange,
	})
}

// notValidated records that the receiver could not validate a SET, because it
// could not obtain validated data from its Transmitter, and returns the
// status of the SET. OpenID SSF 1.0 Section 7.2.4: "If any of the validation
// procedures defined in this specification fail, any operations requiring the
// information that failed to correctly validate MUST be aborted and the
// information that failed to validate MUST NOT be used."
func (rs *ReceiverService) notValidated(sessionID, eventID string, cause error) SetStatus {
	description := fmt.Sprintf("This receiver could not obtain validated data from its Transmitter, so the SET is not validated: %v", cause)
	log.Printf("[SSF Receiver] %s", description)
	rs.broadcast(ReceiverEvent{
		Type:      ReceiverEventNotValidated,
		Timestamp: time.Now(),
		EventID:   eventID,
		SessionID: sessionID,
		Data: map[string]interface{}{
			"error": description,
		},
	})
	return notValidatedSET(description)
}

// parseRSAPublicKeyFromJWK parses an RSA public key from JWK components
func parseRSAPublicKeyFromJWK(nBase64, eBase64 string) (*rsa.PublicKey, error) {
	// Decode N (modulus) - base64url encoded
	nBytes, err := base64.RawURLEncoding.DecodeString(nBase64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode N: %w", err)
	}

	// Decode E (exponent) - base64url encoded
	eBytes, err := base64.RawURLEncoding.DecodeString(eBase64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode E: %w", err)
	}

	// Convert exponent bytes to int
	var e int
	for _, b := range eBytes {
		e = e<<8 + int(b)
	}

	// Create public key
	n := new(big.Int).SetBytes(nBytes)

	return &rsa.PublicKey{
		N: n,
		E: e,
	}, nil
}

// receivedSETs is where the receiver keeps the SETs it has accepted.
//
// RFC 8935 Section 2: "The SET Recipient persists the SET in a way that is
// sufficient to meet the SET Recipient's own reliability requirements. The
// level and method of retention of SETs by SET Recipients is out of scope of
// this specification." This receiver's requirements are that it acts on every
// SET it has answered for, and that a SET changes the state it keeps once,
// however often the SET is transmitted. So a SET is stored, in the store
// that keeps that state, before the receiver answers for it, and stays there
// until the receiver has acted on it and for as long after as a
// retransmission of it could be accepted: while the Transmitter's JWK Set
// holds the key that signed it. A SET signed by a key the JWK Set no longer
// holds is refused with invalid_key before this store is consulted, so the
// SETs of such keys are forgotten when the receiver replaces its copy of the
// JWK Set.
type receivedSETs interface {
	PersistReceivedSET(ctx context.Context, set ReceivedSET) (firstReceivedAt time.Time, repeated bool, err error)
	MarkReceivedSETActedOn(ctx context.Context, jti string, at time.Time) error
	ReceivedSETsNotActedOn(ctx context.Context) ([]ReceivedSET, error)
	ForgetReceivedSETsSignedByOtherKeys(ctx context.Context, kids []string) (int64, error)
}

// acceptedSET is a SET the receiver has validated and stored, and has yet to
// act on.
type acceptedSET struct {
	set            *DecodedSET
	sessionID      string
	deliveryMethod string
	receivedAt     time.Time
}

// NewReceiverService creates a new standalone SSF receiver
func NewReceiverService(port int, transmitterURL, bearerToken string, executor ActionExecutor, sets receivedSETs) *ReceiverService {
	return &ReceiverService{
		port:           port,
		transmitterURL: transmitterURL,
		audience:       builtInReceiverAudience(transmitterURL),
		bearerToken:    bearerToken,
		transmitterHTTP: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		jwksCache:       NewJWKSCache(transmitterDataTTL),
		sets:            sets,
		receivedEvents:  make([]ReceivedEvent, 0),
		responseActions: make([]ResponseAction, 0),
		actionExecutor:  executor,
		federationHTTP:  &http.Client{Timeout: 5 * time.Second},
	}
}

// streamManagementClient is the receiver as an OAuth 2.0 client: the
// registration it requests access tokens with, and the access token it holds.
type streamManagementClient struct {
	tokenEndpoint string
	clientID      string
	clientSecret  string

	mu          sync.Mutex
	accessToken string
	expiresAt   time.Time
}

// SetStreamManagementClient makes the receiver read its Stream Configuration
// data with an access token, which it requests at tokenEndpoint with the
// client credentials grant (RFC 6749 Section 4.4). It is for a Transmitter
// whose Stream Management requires an access token.
func (rs *ReceiverService) SetStreamManagementClient(tokenEndpoint, clientID, clientSecret string) {
	rs.oauth = &streamManagementClient{
		tokenEndpoint: tokenEndpoint,
		clientID:      clientID,
		clientSecret:  clientSecret,
	}
}

// streamManagementToken returns an access token for reading the receiver's
// Stream Configuration data. It requests one with the client credentials
// grant, authenticating with HTTP Basic (RFC 6749 Sections 4.4.2 and 2.3.1),
// and uses it until the lifetime the authorization server gave it has passed.
// Neither the client secret nor the access token is logged or put on a
// Looking Glass session.
func (rs *ReceiverService) streamManagementToken(ctx context.Context) (string, error) {
	client := rs.oauth
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.accessToken != "" && time.Now().Before(client.expiresAt) {
		return client.accessToken, nil
	}

	form := url.Values{"grant_type": {"client_credentials"}, "scope": {ScopeSSFRead}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("POST %s: %w", client.tokenEndpoint, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	crypto.SetClientBasicAuth(req, client.clientID, client.clientSecret)

	requestedAt := time.Now()
	resp, err := rs.transmitterHTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("POST %s: %w", client.tokenEndpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("POST %s: reading the response: %w", client.tokenEndpoint, err)
	}
	var granted struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
	}
	_ = json.Unmarshal(body, &granted)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the token endpoint %s answered %d with the error %q for the client %q", client.tokenEndpoint, resp.StatusCode, granted.Error, client.clientID)
	}
	// RFC 6749 Section 5.1 has access_token and token_type REQUIRED, and the
	// receiver can present only a Bearer token (RFC 6750 Section 2.1).
	if granted.AccessToken == "" || !strings.EqualFold(granted.TokenType, "Bearer") {
		return "", fmt.Errorf("the token endpoint %s issued no Bearer access token: its token_type is %q", client.tokenEndpoint, granted.TokenType)
	}
	// expires_in is RECOMMENDED (RFC 6749 Section 5.1). A token issued without
	// it is presented once and not kept.
	client.accessToken = granted.AccessToken
	client.expiresAt = requestedAt.Add(time.Duration(granted.ExpiresIn) * time.Second)
	return granted.AccessToken, nil
}

// discardStreamManagementToken forgets token, so the next request is made
// with a new one. The Transmitter refused it: it has expired or been revoked.
func (rs *ReceiverService) discardStreamManagementToken(token string) {
	rs.oauth.mu.Lock()
	defer rs.oauth.mu.Unlock()
	if rs.oauth.accessToken == token {
		rs.oauth.accessToken = ""
	}
}

// SetGlass attaches the Looking Glass bus used for stream-lab visibility.
func (rs *ReceiverService) SetGlass(g *glassBox) {
	rs.glass = g
}

// SetFederationCAEP configures the cross-service HTTP call made after a
// verified CAEP session-revoked SET. The hop is always attempted so Looking
// Glass can show success or a real transport/HTTP failure.
func (rs *ReceiverService) SetFederationCAEP(baseURL, token string) {
	rs.federationURL = strings.TrimRight(baseURL, "/")
	rs.federationToken = token
}

// AddEventListener adds a listener for receiver pipeline events
func (rs *ReceiverService) AddEventListener(ch chan<- ReceiverEvent) {
	rs.listenerMu.Lock()
	defer rs.listenerMu.Unlock()
	rs.eventListeners = append(rs.eventListeners, ch)
}

// RemoveEventListener removes an event listener
func (rs *ReceiverService) RemoveEventListener(ch chan<- ReceiverEvent) {
	rs.listenerMu.Lock()
	defer rs.listenerMu.Unlock()
	for i, listener := range rs.eventListeners {
		if listener == ch {
			rs.eventListeners = append(rs.eventListeners[:i], rs.eventListeners[i+1:]...)
			return
		}
	}
}

// broadcast sends an event to all listeners
func (rs *ReceiverService) broadcast(event ReceiverEvent) {
	rs.glass.emitReceiver(event)
	rs.listenerMu.RLock()
	defer rs.listenerMu.RUnlock()
	for _, listener := range rs.eventListeners {
		select {
		case listener <- event:
		default:
			log.Printf("[SSF] WARNING: receiver event channel full, dropping %s event for session %s", event.Type, event.SessionID)
		}
	}
}

// Start starts the receiver service on its own port
func (rs *ReceiverService) Start() error {
	router := chi.NewRouter()
	router.Use(middleware.Logger)
	router.Use(middleware.Recoverer)

	// SSF Receiver endpoints
	router.Post("/ssf/push", rs.handlePush)
	router.Get("/ssf/status", rs.handleStatus)
	router.Get("/ssf/events", rs.handleGetEvents)
	router.Get("/ssf/actions", rs.handleGetActions)
	router.Delete("/ssf/logs", rs.handleClearLogs)

	rs.server = &http.Server{
		Addr:    fmt.Sprintf(":%d", rs.port),
		Handler: router,
	}

	log.Printf("[SSF Receiver] Starting on port %d", rs.port)
	log.Printf("[SSF Receiver] Transmitter URL: %s", rs.transmitterURL)
	log.Printf("[SSF Receiver] Push endpoint: http://localhost:%d/ssf/push", rs.port)

	return rs.server.ListenAndServe()
}

// Stop gracefully stops the receiver service
func (rs *ReceiverService) Stop(ctx context.Context) error {
	if rs.server != nil {
		return rs.server.Shutdown(ctx)
	}
	return nil
}

// handlePush handles incoming push delivery requests per RFC 8935 §2.
// The request body is the raw compact-serialized SET.
func (rs *ReceiverService) handlePush(w http.ResponseWriter, r *http.Request) {
	// Authenticate the SET Transmitter. RFC 8935 Section 2.3: "When the SET
	// Recipient detects an error parsing, validating, or authenticating a SET
	// transmitted in a SET Transmission Request, the SET Recipient SHALL
	// respond with an HTTP Response Status Code of 400 (Bad Request)." The
	// error code is authentication_failed (Section 7.1.2): "The SET Recipient
	// could not authenticate the SET Transmitter."
	authHeader := r.Header.Get("Authorization")
	if rs.bearerToken != "" {
		expectedAuth := "Bearer " + rs.bearerToken
		// Compared in constant time: the token is a secret of the deployment.
		if subtle.ConstantTimeCompare([]byte(authHeader), []byte(expectedAuth)) != 1 {
			log.Printf("[SSF Receiver] Authentication failed: invalid bearer token")
			writeReceiverSSFError(w, http.StatusBadRequest, "authentication_failed", "Invalid bearer token")
			return
		}
	}

	// RFC 8935 §2: Validate Content-Type
	ct := r.Header.Get("Content-Type")
	if ct != "application/secevent+jwt" {
		log.Printf("[SSF Receiver] Invalid Content-Type: %q (expected application/secevent+jwt)", ct)
		writeReceiverSSFError(w, http.StatusBadRequest, "invalid_request",
			"Content-Type must be application/secevent+jwt")
		return
	}

	// Read raw SET token from request body (RFC 8935 §2)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		log.Printf("[SSF Receiver] Failed to read request body: %v", err)
		writeReceiverSSFError(w, http.StatusBadRequest, "invalid_request", "Failed to read request body")
		return
	}

	setToken := string(body)
	if setToken == "" {
		writeReceiverSSFError(w, http.StatusBadRequest, "invalid_request", "Empty SET token")
		return
	}

	// Extract session ID from delivery header (not from the SET itself)
	sessionID := r.Header.Get(lookingGlassSessionHeader)

	log.Printf("[SSF Receiver] Received push delivery: %d bytes (session: %s)", len(body), sessionID)

	status, accepted := rs.acceptSET(r.Context(), setToken, sessionID, DeliveryMethodPush)

	if status.Status == "not_validated" {
		// RFC 8935 Section 2.3: "In the event of a general HTTP error
		// condition, the SET Recipient responds with the applicable HTTP
		// Status Code, as defined in Section 6 of [RFC7231]." The receiver
		// found nothing wrong with the SET: it could not obtain what it
		// validates a SET against, or could not store the SET, so it names
		// no SET error code.
		http.Error(w, status.Description, http.StatusServiceUnavailable)
		return
	}

	if status.Status == "failed" {
		errCode := status.Err
		if errCode == "" {
			errCode = "invalid_request"
		}
		writeReceiverSSFError(w, http.StatusBadRequest, errCode, status.Description)
		return
	}

	// RFC 8935 Section 2.2: "If the SET is determined to be valid, the SET
	// Recipient SHALL acknowledge successful transmission by responding with
	// HTTP Response Status Code 202 (Accepted) (see Section 6.3.3 of
	// [RFC7231]). The body of the response MUST be empty."
	//
	// The response is sent before the receiver acts on the SET. RFC 8935
	// Section 2: "Once the SET has been validated and persisted, the SET
	// Recipient SHOULD immediately return a response indicating that the SET
	// was successfully delivered. The SET Recipient SHOULD NOT perform
	// further processing of the SET beyond the required validation steps
	// prior to sending this response. Any additional steps SHOULD be
	// executed asynchronously from delivery to minimize the time the SET
	// Transmitter is waiting for a response."
	if accepted != nil {
		rs.acting.RLock()
		defer rs.acting.RUnlock()
	}
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusAccepted)
	if accepted == nil {
		return
	}
	if err := http.NewResponseController(w).Flush(); err != nil {
		log.Printf("[SSF Receiver] Failed to send the response before acting on SET %s: %v", accepted.set.JTI, err)
	}
	// The request ends with the response; acting on the SET does not.
	rs.actOnSET(context.WithoutCancel(r.Context()), accepted)
}

// ActOnAcknowledgedSETs validates, stores and acts on SETs a Receiver that
// polls has acknowledged. sessionID is the Looking Glass session of the
// stream each was held for, which comes from the stored event and never from
// the SET. RFC 8936 Section 2.4: "SET Recipients SHOULD acknowledge receipt
// before taking any local actions based on the SETs to avoid unnecessary
// delay in acknowledgement, where possible." A SET the Receiver named in
// "setErrs" is not acknowledged, so it is not acted on.
func (rs *ReceiverService) ActOnAcknowledgedSETs(ctx context.Context, acknowledged []StoredEvent) {
	rs.acting.RLock()
	defer rs.acting.RUnlock()
	for _, event := range acknowledged {
		if _, accepted := rs.acceptSET(ctx, event.SETToken, event.SessionID, DeliveryMethodPoll); accepted != nil {
			rs.actOnSET(ctx, accepted)
		}
	}
}

// ActOnStoredSETs acts on the SETs the receiver stored and answered for and
// had not acted on when it stopped.
func (rs *ReceiverService) ActOnStoredSETs(ctx context.Context) {
	rs.acting.RLock()
	defer rs.acting.RUnlock()
	stored, err := rs.sets.ReceivedSETsNotActedOn(ctx)
	if err != nil {
		log.Printf("[SSF Receiver] Failed to read the stored SETs it has yet to act on: %v", err)
		return
	}
	for _, set := range stored {
		// The SET was validated before it was stored.
		token, _, err := new(jwt.Parser).ParseUnverified(set.Token, jwt.MapClaims{})
		if err != nil {
			log.Printf("[SSF Receiver] Stored SET %s does not parse: %v", set.JTI, err)
			continue
		}
		log.Printf("[SSF Receiver] Acting on SET %s, stored at %s and not acted on", set.JTI, set.ReceivedAt.Format(time.RFC3339))
		rs.actOnSET(ctx, &acceptedSET{
			set:            buildDecodedSETFromClaims(token.Claims.(jwt.MapClaims), token.Header, set.Token),
			sessionID:      set.SessionID,
			deliveryMethod: set.DeliveryMethod,
			receivedAt:     set.ReceivedAt,
		})
	}
}

// acceptSET validates one SET and stores it, and reports every refusal to
// the Looking Glass session of the delivery. accepted is the SET to act on:
// it is nil for a SET that was not accepted and for one the receiver already
// holds. deliveryMethod is the delivery method the SET arrived by:
// DeliveryMethodPush or DeliveryMethodPoll. sessionID is the Looking Glass
// session of the delivery, which comes from the delivery header of a push
// and from the stored event of a poll, never from the SET.
func (rs *ReceiverService) acceptSET(ctx context.Context, setToken, sessionID, deliveryMethod string) (SetStatus, *acceptedSET) {
	receivedAt := time.Now()
	status, accepted := rs.validateAndStoreSET(ctx, setToken, sessionID, deliveryMethod, receivedAt)
	if status.Status == "failed" {
		rs.addReceivedEvent(ReceivedEvent{
			ReceivedAt:     receivedAt,
			DeliveryMethod: deliveryMethod,
			Verified:       false,
			VerifyError:    status.Description,
		})
		jti, _, _ := peekSET(setToken)
		rs.broadcast(ReceiverEvent{
			Type:      ReceiverEventRefused,
			Timestamp: time.Now(),
			EventID:   jti,
			SessionID: sessionID,
			Data: map[string]interface{}{
				"delivery_method": deliveryMethod,
				"err":             status.Err,
				"description":     status.Description,
			},
		})
	}
	return status, accepted
}

// validateAndStoreSET is acceptSET without the report of a refusal.
func (rs *ReceiverService) validateAndStoreSET(ctx context.Context, setToken, sessionID, deliveryMethod string, receivedAt time.Time) (SetStatus, *acceptedSET) {
	jtiPeek, eventURIs, claimsPeek := peekSET(setToken)

	// Broadcast: Event Received — carry the SET, not only token_length
	rs.broadcast(ReceiverEvent{
		Type:      ReceiverEventReceived,
		Timestamp: receivedAt,
		EventID:   jtiPeek,
		SessionID: sessionID,
		Data: map[string]interface{}{
			"delivery_method": deliveryMethod,
			"token_length":    len(setToken),
			"set_token":       setToken,
			"jti":             jtiPeek,
			"event_uris":      eventURIs,
			"claims":          claimsPeek,
			"session_in_set":  false,
			"session_header":  lookingGlassSessionHeader,
		},
	})

	// Decode the SET header to get the key ID
	token, _, err := new(jwt.Parser).ParseUnverified(setToken, jwt.MapClaims{})
	if err != nil {
		log.Printf("[SSF Receiver] Failed to parse SET header: %v", err)
		return failedSET("invalid_request", "Invalid SET format"), nil
	}

	// OpenID SSF 1.0 Section 4.1: a JWT outside the Security Event Token
	// Profile is not a SET, whoever signed it.
	if unverified, ok := token.Claims.(jwt.MapClaims); ok {
		if violation := setProfileViolation(token.Header, unverified); violation != "" {
			log.Printf("[SSF Receiver] Not a SET of the SSF profile: %s", violation)
			return failedSET("invalid_request", violation), nil
		}
		// RFC 8417 Sections 2 and 2.2: jti, events and iat are in every SET.
		// The age of the SET is not examined: see setRequiredClaimViolation.
		if violation := setRequiredClaimViolation(unverified); violation != "" {
			log.Printf("[SSF Receiver] Not a SET: %s", violation)
			return failedSET("invalid_request", violation), nil
		}
	}

	keyID, ok := token.Header["kid"].(string)
	if !ok {
		log.Printf("[SSF Receiver] SET missing kid header")
		return failedSET("invalid_key", "Missing key ID"), nil
	}

	// OpenID SSF 1.0 Section 7.2: the receiver has its Transmitter's jwks_uri
	// and configuration_endpoint from the Transmitter Configuration Metadata
	// it retrieves from the Issuer it is configured with.
	metadata, metadataExchange, err := rs.transmitterMetadata(ctx)
	rs.broadcastExchange(metadataExchange, sessionID)
	if err != nil {
		return rs.notValidated(sessionID, jtiPeek, err), nil
	}
	if metadataExchange != nil {
		rs.broadcast(ReceiverEvent{
			Type:      ReceiverEventTransmitterValidated,
			Timestamp: time.Now(),
			EventID:   jtiPeek,
			SessionID: sessionID,
			Data: map[string]interface{}{
				"issuer":                 metadata.Issuer,
				"jwks_uri":               metadata.JWKSURI,
				"configuration_endpoint": metadata.ConfigurationEndpoint,
			},
		})
	}

	publicKey, keyFound, jwksExchange, err := rs.transmitterKey(ctx, metadata, keyID)
	rs.broadcastExchange(jwksExchange, sessionID)
	if err != nil {
		return rs.notValidated(sessionID, jtiPeek, err), nil
	}
	if !keyFound {
		log.Printf("[SSF Receiver] The Transmitter's JWK Set holds no key %s", keyID)
		return failedSET("invalid_key", fmt.Sprintf("The Transmitter's JWK Set holds no RSA key with the kid %q", keyID)), nil
	}

	// Verify the SET signature
	parsedToken, err := jwt.Parse(setToken, func(t *jwt.Token) (interface{}, error) {
		if err := crypto.RejectCriticalHeader(t.Header); err != nil {
			return nil, err
		}
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return publicKey, nil
	})

	if errors.Is(err, jwt.ErrTokenInvalidClaims) {
		// The signature verified, and the SET holds no exp, so what failed is
		// its nbf. RFC 7519 Section 4.1.5: "The processing of the "nbf" claim
		// requires that the current date/time MUST be after or equal to the
		// not-before date/time listed in the "nbf" claim."
		log.Printf("[SSF Receiver] SET not accepted for processing: %v", err)
		return failedSET("invalid_request", fmt.Sprintf("The SET's nbf does not allow it to be processed now (RFC 7519 Section 4.1.5): %v", err)), nil
	}
	if err != nil {
		log.Printf("[SSF Receiver] SET signature verification failed: %v", err)
		return failedSET("invalid_key", fmt.Sprintf("Signature verification failed: %v", err)), nil
	}

	log.Printf("[SSF Receiver] SET signature verified successfully")

	// Build structured DecodedSET directly from the verified token's claims
	// instead of re-parsing via DecodeWithoutValidation (which would be a redundant third parse).
	claims, ok := parsedToken.Claims.(jwt.MapClaims)
	if !ok {
		return failedSET("invalid_request", "Invalid claims format"), nil
	}

	// ── OpenID SSF 1.0 Section 4.1.6: Validate issuer ─────────────────
	// "Receivers MUST validate that this claim matches the "iss" in the
	// Stream Configuration data, as well as the Issuer from which the
	// Receiver requested the Transmitter Configuration data." The comparison
	// with the Issuer comes first, so the receiver reads its Stream
	// Configuration data only for a SET of its Transmitter.
	if errCode, violation := setIssuerViolation(claims["iss"], metadata.Issuer, nil); violation != "" {
		log.Printf("[SSF Receiver] %s", violation)
		return failedSET(errCode, violation), nil
	}
	streams, streamExchange, err := rs.streamConfigurations(ctx, metadata, sessionID)
	rs.broadcastExchange(streamExchange, sessionID)
	if err != nil {
		return rs.notValidated(sessionID, jtiPeek, err), nil
	}
	if len(streams) == 0 {
		log.Printf("[SSF Receiver] No stream of this receiver for the delivery (session: %s)", sessionID)
		return failedSET("access_denied", fmt.Sprintf("The Transmitter lists no stream whose aud holds this receiver's identifier, %q, so there is no stream the SET could have been sent on", rs.audience)), nil
	}
	if errCode, violation := setIssuerViolation(claims["iss"], metadata.Issuer, streams); violation != "" {
		log.Printf("[SSF Receiver] %s", violation)
		return failedSET(errCode, violation), nil
	}
	streamIDs := make([]string, 0, len(streams))
	for _, stream := range streams {
		streamIDs = append(streamIDs, stream.StreamID)
	}
	rs.broadcast(ReceiverEvent{
		Type:      ReceiverEventStreamsValidated,
		Timestamp: time.Now(),
		EventID:   jtiPeek,
		SessionID: sessionID,
		Data: map[string]interface{}{
			"issuer":     metadata.Issuer,
			"receiver":   rs.audience,
			"stream_ids": streamIDs,
			"stream_iss": streams[0].Issuer,
			"set_iss":    claims["iss"],
		},
	})

	// ── RFC 7519 §4.1.3: Validate audience ─────────────────────────────
	// RFC 8935 Section 2 has the recipient validate that "The SET Recipient
	// is identified as an intended audience of the SET." A SET whose aud does
	// not hold this receiver's identifier is for another recipient.
	if !slices.Contains(audienceValues(claims["aud"]), rs.audience) {
		return failedSET("invalid_audience", fmt.Sprintf("The SET's aud does not identify this SET Recipient, %q", rs.audience)), nil
	}

	decoded := buildDecodedSETFromClaims(claims, parsedToken.Header, setToken)

	// Extract JTI from the decoded token
	jti := decoded.JTI
	log.Printf("[SSF Receiver] Processing SET: %s", jti)

	// Broadcast: Event Verified
	rs.broadcast(ReceiverEvent{
		Type:      ReceiverEventVerified,
		Timestamp: time.Now(),
		EventID:   jti,
		SessionID: sessionID,
		Data: map[string]interface{}{
			"issuer":    decoded.Issuer,
			"subject":   decoded.Subject,
			"events":    len(decoded.Events),
			"algorithm": "RS256",
			"key_id":    keyID,
		},
	})

	// Store the SET before answering for it. RFC 8935 Section 2: "The SET
	// Recipient persists the SET in a way that is sufficient to meet the SET
	// Recipient's own reliability requirements."
	firstReceivedAt, repeated, err := rs.sets.PersistReceivedSET(ctx, ReceivedSET{
		JTI:            jti,
		KeyID:          keyID,
		Token:          setToken,
		SessionID:      sessionID,
		DeliveryMethod: deliveryMethod,
		ReceivedAt:     receivedAt,
	})
	if err != nil {
		// The SET is valid and the receiver cannot keep it, so it neither
		// answers for it nor refuses it (RFC 8935 Section 2.3).
		log.Printf("[SSF Receiver] Failed to store SET %s: %v", jti, err)
		description := "The receiver could not store the SET, so it does not answer for it"
		rs.broadcast(ReceiverEvent{
			Type:      ReceiverEventNotStored,
			Timestamp: time.Now(),
			EventID:   jti,
			SessionID: sessionID,
			Data: map[string]interface{}{
				"delivery_method": deliveryMethod,
				"description":     description,
			},
		})
		return notValidatedSET(description), nil
	}

	// RFC 8935 Section 2: "The SET Transmitter MAY transmit the same SET to
	// the SET Recipient multiple times, regardless of the response from the
	// SET Recipient. The SET Recipient MUST respond as it would if the SET
	// had not been previously received by the SET Recipient." RFC 8936
	// Section 2.4 has the same for a polled SET: "The SET Recipient SHOULD
	// accept repeat SETs and acknowledge the SETs regardless of whether the
	// Recipient believes it has already acknowledged the SETs previously."
	// A SET this receiver holds passed every check above again, so it is
	// answered as its first delivery was. The receiver acts on it once.
	if repeated {
		log.Printf("[SSF Receiver] SET %s received again; it was first received at %s", jti, firstReceivedAt.Format(time.RFC3339))
		rs.broadcast(ReceiverEvent{
			Type:      ReceiverEventRepeated,
			Timestamp: time.Now(),
			EventID:   jti,
			SessionID: sessionID,
			Data: map[string]interface{}{
				"jti":               jti,
				"delivery_method":   deliveryMethod,
				"first_received_at": firstReceivedAt.Format(time.RFC3339),
			},
		})
		return SetStatus{Status: "success", Description: "SET received again: the receiver holds it from its first delivery"}, nil
	}

	rs.broadcast(ReceiverEvent{
		Type:      ReceiverEventPersisted,
		Timestamp: time.Now(),
		EventID:   jti,
		SessionID: sessionID,
		Data: map[string]interface{}{
			"jti":             jti,
			"delivery_method": deliveryMethod,
			"key_id":          keyID,
		},
	})
	return SetStatus{Status: "success", Description: "SET validated and stored"}, &acceptedSET{
		set:            decoded,
		sessionID:      sessionID,
		deliveryMethod: deliveryMethod,
		receivedAt:     receivedAt,
	}
}

// actOnSET takes the receiver's response actions for a SET it has accepted
// and records that it has.
func (rs *ReceiverService) actOnSET(ctx context.Context, accepted *acceptedSET) {
	decoded, sessionID, jti := accepted.set, accepted.sessionID, accepted.set.JTI

	rs.broadcast(ReceiverEvent{
		Type:      ReceiverEventProcessing,
		Timestamp: time.Now(),
		EventID:   jti,
		SessionID: sessionID,
		Data: map[string]interface{}{
			"delivery_method": accepted.deliveryMethod,
			"event_count":     len(decoded.Events),
		},
	})

	// Record the received event
	processedAt := time.Now()
	rs.addReceivedEvent(ReceivedEvent{
		ID:             jti,
		ReceivedAt:     accepted.receivedAt,
		DeliveryMethod: accepted.deliveryMethod,
		SET:            decoded,
		Verified:       true,
		Processed:      true,
		ProcessedAt:    &processedAt,
	})

	var subjectEmail string
	if decoded.Subject != nil {
		subjectEmail = decoded.Subject.EmailAddress()
	}

	// Initialize session states if this is a session-scoped event
	if sessionID != "" && rs.actionExecutor != nil {
		rs.actionExecutor.InitSessionUserStates(sessionID)
	}

	for _, event := range decoded.Events {
		log.Printf("[SSF Receiver] Processing event: %s for subject: %s (session: %s)", event.Type, subjectEmail, sessionID)
		rs.executeResponseActions(ctx, jti, event, subjectEmail, sessionID, decoded.Subject)
		if event.Type == EventTypeSessionRevoked && subjectEmail != "" {
			rs.revokeFederationSubject(ctx, sessionID, subjectEmail)
		}
	}

	if err := rs.sets.MarkReceivedSETActedOn(ctx, jti, time.Now()); err != nil {
		log.Printf("[SSF Receiver] Failed to record that SET %s was acted on: %v", jti, err)
	}

	finalAt := time.Now()
	rs.broadcast(ReceiverEvent{
		Type:      ReceiverEventProcessed,
		Timestamp: finalAt,
		EventID:   jti,
		SessionID: sessionID,
		Data: map[string]interface{}{
			"delivery_method":    accepted.deliveryMethod,
			"processing_time_ms": finalAt.Sub(accepted.receivedAt).Milliseconds(),
		},
	})

	log.Printf("[SSF Receiver] SET processed successfully: %s", jti)
}

// executeResponseActions delegates to the shared EventProcessor
func (rs *ReceiverService) executeResponseActions(_ context.Context, eventID string, event DecodedEvent, subjectEmail, sessionID string, subject *SETSubject) {
	var before *UserSecurityState
	if rs.actionExecutor != nil && subjectEmail != "" {
		before, _ = rs.actionExecutor.GetUserStateForSession(sessionID, subjectEmail)
	}

	actions := ExecuteResponseActions(rs.actionExecutor, eventID, event, subjectEmail, sessionID, subject)
	for _, action := range actions {
		rs.addResponseAction(action)
		log.Printf("[SSF Receiver] Action recorded: %s - %s (session: %s)", action.Action, action.Status, sessionID)

		var after *UserSecurityState
		if rs.actionExecutor != nil && subjectEmail != "" {
			after, _ = rs.actionExecutor.GetUserStateForSession(sessionID, subjectEmail)
		}

		rs.broadcast(ReceiverEvent{
			Type:      ReceiverEventResponseAction,
			Timestamp: action.ExecutedAt,
			EventID:   eventID,
			SessionID: sessionID,
			Data: map[string]interface{}{
				"action":      action.Action,
				"description": action.Description,
				"status":      action.Status,
				"event_type":  event.Metadata.Name,
				"event_uri":   event.Type,
				"category":    event.Metadata.Category,
				"zero_trust":  event.Metadata.ZeroTrustImpact,
				"subject":     subjectEmail,
				"before":      before,
				"after":       after,
			},
		})
		before = after
	}
}

// withheldCredential stands in a captured exchange for a credential that is
// sent and not shown. It is the marker the Looking Glass capture uses.
const withheldCredential = "[REDACTED]"

// revokeFederationSubject asks the federation service to end the subject's
// sessions and tokens. No specification defines this request: the bearer token
// it carries is a secret the two services share, and a Looking Glass viewer is
// no party to it. The captured exchange shows that the request carries a
// bearer token and withholds the value. RFC 6750 Section 5.3: "Client
// implementations MUST ensure that bearer tokens are not leaked to unintended
// parties, as they will be able to use them to gain access to protected
// resources."
func (rs *ReceiverService) revokeFederationSubject(ctx context.Context, sessionID, email string) {
	target := rs.federationURL + "/oauth2/demo/caep/revoke-subject"
	payload, _ := json.Marshal(map[string]string{"email": email})

	reqHeaders := map[string]string{
		"Content-Type": "application/json",
		"Accept":       "application/json",
	}
	if rs.federationToken != "" {
		reqHeaders["Authorization"] = "Bearer " + withheldCredential
	}

	exchange := &CapturedHTTPExchange{
		Label:     "CAEP RP revoke-subject (federation)",
		Timestamp: time.Now(),
		SessionID: sessionID,
		Request: HTTPCapture{
			Method:  "POST",
			URL:     target,
			Headers: reqHeaders,
			Body:    string(payload),
		},
		Response: HTTPCapture{
			Headers: make(map[string]string),
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		exchange.Response.Body = fmt.Sprintf("error: %v", err)
		rs.broadcastFederationHop(sessionID, exchange)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if rs.federationToken != "" {
		req.Header.Set("Authorization", "Bearer "+rs.federationToken)
	}

	client := rs.federationHTTP
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	start := time.Now()
	resp, err := client.Do(req)
	exchange.DurationMs = time.Since(start).Milliseconds()
	if err != nil {
		exchange.Response.Body = fmt.Sprintf("error: %v", err)
		rs.broadcastFederationHop(sessionID, exchange)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	exchange.Response.StatusCode = resp.StatusCode
	for k := range resp.Header {
		exchange.Response.Headers[k] = resp.Header.Get(k)
	}
	exchange.Response.Body = string(body)
	rs.broadcastFederationHop(sessionID, exchange)
}

func (rs *ReceiverService) broadcastFederationHop(sessionID string, exchange *CapturedHTTPExchange) {
	rs.broadcast(ReceiverEvent{
		Type:      ReceiverEventHTTPExchange,
		Timestamp: exchange.Timestamp,
		SessionID: sessionID,
		Data:      exchange,
	})
}

// addReceivedEvent adds an event to the received log
func (rs *ReceiverService) addReceivedEvent(event ReceivedEvent) {
	rs.eventsMu.Lock()
	defer rs.eventsMu.Unlock()

	if len(rs.receivedEvents) >= 100 {
		rs.receivedEvents = rs.receivedEvents[1:]
	}
	rs.receivedEvents = append(rs.receivedEvents, event)
}

// addResponseAction adds a response action to the log
func (rs *ReceiverService) addResponseAction(action ResponseAction) {
	rs.actionsMu.Lock()
	defer rs.actionsMu.Unlock()

	if len(rs.responseActions) >= 200 {
		rs.responseActions = rs.responseActions[1:]
	}
	rs.responseActions = append(rs.responseActions, action)
}

// HTTP Handlers

func (rs *ReceiverService) handleStatus(w http.ResponseWriter, r *http.Request) {
	status := map[string]interface{}{
		"status":          "running",
		"port":            rs.port,
		"transmitter_url": rs.transmitterURL,
		"events_received": len(rs.receivedEvents),
		"actions_taken":   len(rs.responseActions),
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}

func (rs *ReceiverService) handleGetEvents(w http.ResponseWriter, r *http.Request) {
	rs.eventsMu.RLock()
	defer rs.eventsMu.RUnlock()

	// Return in reverse order (newest first)
	events := make([]ReceivedEvent, len(rs.receivedEvents))
	for i, e := range rs.receivedEvents {
		events[len(rs.receivedEvents)-1-i] = e
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"events": events,
		"total":  len(events),
	})
}

func (rs *ReceiverService) handleGetActions(w http.ResponseWriter, r *http.Request) {
	rs.actionsMu.RLock()
	defer rs.actionsMu.RUnlock()

	// Return in reverse order (newest first)
	actions := make([]ResponseAction, len(rs.responseActions))
	for i, a := range rs.responseActions {
		actions[len(rs.responseActions)-1-i] = a
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"actions": actions,
		"total":   len(actions),
	})
}

func (rs *ReceiverService) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	rs.ClearLogs()
	w.WriteHeader(http.StatusNoContent)
}

// ClearLogs clears the logs of received events and response actions. The
// record of processed SETs is not a log and is kept: the state those SETs
// changed is kept too.
func (rs *ReceiverService) ClearLogs() {
	rs.eventsMu.Lock()
	rs.receivedEvents = make([]ReceivedEvent, 0)
	rs.eventsMu.Unlock()

	rs.actionsMu.Lock()
	rs.responseActions = make([]ResponseAction, 0)
	rs.actionsMu.Unlock()
}

// writeReceiverSSFError writes an error response per RFC 8935 Section 2.3:
// "The response MUST include a "Content-Language" header field whose value
// indicates the language of the error descriptions included in the response
// body." The receiver has its descriptions in English only, the language the
// same section has a SET Recipient fall back to.
func writeReceiverSSFError(w http.ResponseWriter, status int, errCode, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Language", "en")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{
		"err":         errCode,
		"description": description,
	})
}

// AwaitActions returns once the receiver has acted on every SET it had
// accepted when the call was made.
func (rs *ReceiverService) AwaitActions() {
	rs.acting.Lock()
	//nolint:staticcheck // SA2001: the lock is taken only to wait for its holders.
	rs.acting.Unlock()
}

// GetReceivedEvents returns the SETs the receiver has received, the latest
// first, after it has acted on those it had accepted.
func (rs *ReceiverService) GetReceivedEvents() []ReceivedEvent {
	rs.AwaitActions()
	rs.eventsMu.RLock()
	defer rs.eventsMu.RUnlock()

	result := make([]ReceivedEvent, len(rs.receivedEvents))
	for i, e := range rs.receivedEvents {
		result[len(rs.receivedEvents)-1-i] = e
	}
	return result
}

// buildDecodedSETFromClaims constructs a DecodedSET from already-verified jwt.MapClaims,
// avoiding a redundant re-parse of the raw token string.
func buildDecodedSETFromClaims(claims jwt.MapClaims, header map[string]interface{}, rawToken string) *DecodedSET {
	decoded := &DecodedSET{
		RawToken: rawToken,
		Header:   header,
		Events:   []DecodedEvent{},
	}

	if jti, ok := claims["jti"].(string); ok {
		decoded.JTI = jti
	}
	if iss, ok := claims["iss"].(string); ok {
		decoded.Issuer = iss
	}
	if aud, ok := claims["aud"].([]interface{}); ok {
		for _, a := range aud {
			if s, ok := a.(string); ok {
				decoded.Audience = append(decoded.Audience, s)
			}
		}
	} else if aud, ok := claims["aud"].(string); ok {
		decoded.Audience = []string{aud}
	}
	if iat, ok := claims["iat"].(float64); ok {
		decoded.IssuedAt = time.Unix(int64(iat), 0)
	}
	if txn, ok := claims["txn"].(string); ok {
		decoded.TransactionID = txn
	}

	// Parse sub_id
	if subID, ok := claims["sub_id"].(map[string]interface{}); ok {
		decoded.Subject = setSubjectFromMap(subID)
	}

	// Parse events
	if events, ok := claims["events"].(map[string]interface{}); ok {
		for eventType, payload := range events {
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
	}

	return decoded
}

// GetResponseActions returns the receiver's response actions, the latest
// first, after it has acted on the SETs it had accepted.
func (rs *ReceiverService) GetResponseActions() []ResponseAction {
	rs.AwaitActions()
	rs.actionsMu.RLock()
	defer rs.actionsMu.RUnlock()

	result := make([]ResponseAction, len(rs.responseActions))
	for i, a := range rs.responseActions {
		result[len(rs.responseActions)-1-i] = a
	}
	return result
}
