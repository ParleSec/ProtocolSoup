package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/clientaddr"
	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/dpop"
	"github.com/ParleSec/ProtocolSoup/internal/mdoc"
	"github.com/ParleSec/ProtocolSoup/internal/outbound"
	"github.com/ParleSec/ProtocolSoup/internal/ratelimit"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	"github.com/golang-jwt/jwt/v5"
)

type walletHarnessServer struct {
	requests   *ratelimit.Limiter // per client network, on the routes the wallet acts on
	httpClient *http.Client
	// guard is the destination rule for a URL the wallet was given
	// (outbound.go). Tests replace its resolver and dialer.
	guard       outbound.Guard
	jwksFetcher *intcrypto.JWKSFetcher

	targetBaseURL     string
	targetHost        string
	targetResponseURI string
	issuerBaseURL     string
	allowExternal     bool
	appTitle          string

	walletDIDMethod                   string
	walletDefaultCredentialFormat     string
	trustedVerifierAttestationIssuers map[string]struct{}
	// verifierAttestationRoots are the CAs of the Verifier Attestation issuers
	// in trustedVerifierAttestationIssuers. nil when none is configured.
	verifierAttestationRoots *x509.CertPool
	oid4vciClientID          string
	oid4vciClientSecret      string
	haipClientAttestation    *attestationJWKMaterial
	haipKeyAttestation       *attestationJWKMaterial
	haipAttestedClientID     string
	walletSessionTTL         time.Duration
	strictIsolation          bool
	allowedCORSOrigins       map[string]struct{}

	// deviceKey is the holder device key (EC P-256) used to bind mso_mdoc
	// credentials (ISO/IEC 18013-5 clause 9.1.2 deviceKeyInfo.deviceKey). It is
	// persisted (WALLET_DEVICE_KEY_PATH) so the binding of stored credentials
	// survives restarts; regenerating it would silently invalidate every stored
	// mdoc's device binding. deviceKeyID is the JWK thumbprint used as kid.
	deviceKey   *ecdsa.PrivateKey
	deviceKeyID string
	// verifierX509Roots is the wallet's independent trust store for x509_san_dns
	// and x509_hash request objects. Roots carried in an x5c header are never
	// trusted merely because the sender included them.
	verifierX509Roots *x509.CertPool
	// mdocIssuerRoots anchors the issuer certificate chain of a Credential the
	// wallet is about to store: IssuerAuth of an mso_mdoc and the x5c header of
	// a dc+sd-jwt.
	mdocIssuerRoots *x509.CertPool

	mu                sync.Mutex
	wallets           map[string]*walletMaterial
	oid4vciAuthStates map[string]*pendingOID4VCIAuthState

	// jsonFetchFlights deduplicates concurrent GETs to the same URL so
	// overlapping imports cannot race a single-flight issuer discovery
	// endpoint.
	jsonFetchMu      sync.Mutex
	jsonFetchFlights map[string]*jsonFetchFlight
}

type jsonFetchFlight struct {
	ready   chan struct{}
	payload map[string]interface{}
	err     error
}

type walletMaterial struct {
	ScopeKey                  string
	Subject                   string
	DIDMethod                 string
	KeySet                    *intcrypto.KeySet
	SigningAlgorithm          string
	CredentialJWT             string
	CredentialID              string
	CredentialFormat          string
	CredentialConfigurationID string
	Credentials               map[string]walletCredentialMaterial
	// ProofKeys holds, by JWK Thumbprint, the batch proof keys that stored
	// Credentials are bound to (holder_keys.go).
	ProofKeys map[string]*walletHolderKey
	// AttestedKeyExpiry holds, by JWK Thumbprint, the exp of the latest Key
	// Attestation this wallet session sent for its own key or the mso_mdoc
	// device key (holder_keys.go).
	AttestedKeyExpiry map[string]time.Time
	// Refresh holds, per credential ID, what refreshing that Credential
	// needs when its issuance returned a refresh_token (credential_refresh.go).
	Refresh map[string]*credentialRefresh
	// PendingRedirect is the redirect_uri the latest presentation's Response
	// Endpoint returned, until the user agent asks for it
	// (handleVerifierRedirect).
	PendingRedirect *verifierRedirect
	CreatedAt       time.Time
	LastAccess      time.Time
}

// verifierRedirect is a redirect_uri a Response Endpoint returned (OpenID4VP
// 1.0 Section 8.2), held under the handle the wallet answers it at.
type verifierRedirect struct {
	Handle string
	URI    string
}

type walletCredentialMaterial struct {
	CredentialID              string
	CredentialJWT             string
	Format                    string
	CredentialConfigurationID string
	VCT                       string
	Doctype                   string
	// HolderKeyThumbprint is the JWK Thumbprint (RFC 7638) of the key the
	// Credential is bound to, "" when it names none.
	HolderKeyThumbprint string
	// BatchID is shared by the Credentials of one Credential Response that
	// held more than one, "" otherwise.
	BatchID   string
	IssuedAt  time.Time
	UpdatedAt time.Time
}

type walletRequestMatchSummary struct {
	QueryType               string   `json:"query_type,omitempty"`
	Matched                 bool     `json:"matched"`
	MatchedCredentialIDs    []string `json:"matched_credential_ids,omitempty"`
	MatchedCredentialCount  int      `json:"matched_credential_count"`
	RecommendedCredentialID string   `json:"recommended_credential_id,omitempty"`
	Reasons                 []string `json:"reasons,omitempty"`
}

type walletSubmitRequest struct {
	RequestID             string   `json:"request_id"`
	Request               string   `json:"request,omitempty"`
	OpenID4VP             string   `json:"openid4vp_uri,omitempty"`
	CredentialID          string   `json:"credential_id,omitempty"`
	CredentialIDs         []string `json:"credential_ids,omitempty"`
	CredentialFormat      string   `json:"credential_format,omitempty"`
	CredentialConfigID    string   `json:"credential_configuration_id,omitempty"`
	Mode                  string   `json:"mode,omitempty"`
	Step                  string   `json:"step,omitempty"`
	ApproveExternalTrust  bool     `json:"approve_external_trust,omitempty"`
	VPToken               string   `json:"vp_token,omitempty"`
	DisclosureClaims      []string `json:"disclosure_claims,omitempty"`
	LookingGlassSessionID string   `json:"looking_glass_session_id,omitempty"`
}

type resolvedRequestContext struct {
	RequestID    string
	State        string
	Nonce        string
	ClientID     string
	ResponseMode string
	ResponseURI  string
	Trusted      bool
	// DCQLQuery is the raw DCQL query JSON carried by the request object
	// (OID4VP 1.0 Section 6), when present. The mso_mdoc presentation path uses
	// it to select which namespace/elements to disclose in the DeviceResponse.
	DCQLQuery string
	// ResponseEncryptionJWK is the verifier's ephemeral ECDH-ES response-encryption
	// public key advertised in client_metadata.jwks (OID4VP 1.0 Section 8.3), when
	// present. Its RFC 7638 thumbprint is bound into the mso_mdoc OpenID4VPHandover
	// and it is the recipient key for the encrypted direct_post.jwt response.
	ResponseEncryptionJWK *intcrypto.JWK
	// VPFormatsSupported is the verifier's vp_formats_supported from
	// client_metadata. A W3C Presentation the wallet builds must match it
	// (OID4VP 1.0 Appendix B.1.3.1.3 and B.1.3.2.3).
	VPFormatsSupported map[string]interface{}
	// ResponseEncValues is the verifier's advertised
	// encrypted_response_enc_values_supported list (HAIP 1.0 Section 5 requires
	// A128GCM and A256GCM), used to select the JWE content encryption algorithm.
	ResponseEncValues []string
}

type resolvedRequestEnvelope struct {
	RequestJWT       string
	RequestURI       string
	RequestURIMethod string
	RequestID        string
	URIClientID      string
	DecodedHeader    map[string]interface{}
	DecodedPayload   map[string]interface{}
	RequestURISource string
	// AuthorizationRequestURI is the openid4vp: URI of a request that arrived
	// as Authorization Request parameters. Such a request is not signed:
	// RequestJWT and DecodedHeader are empty and DecodedPayload holds the
	// parameters themselves.
	AuthorizationRequestURI string
}

var errInvalidTransactionData = errors.New("invalid_transaction_data")

// errInvalidRequestObject marks a Request Object whose signature the wallet
// cannot validate. RFC 9101 Section 6.2: "If the key is not associated with
// the client or if signature validation fails, the authorization server MUST
// return an "invalid_request_object" error to the client in response to the
// authorization request."
var errInvalidRequestObject = errors.New("invalid_request_object")

// errInvalidScope marks a request whose scope value this wallet does not
// define. OID4VP 1.0 Section 8.5: "invalid_scope: Requested scope value is
// invalid, unknown, or malformed."
var errInvalidScope = errors.New("invalid_scope")

type apiResolveRequest struct {
	RequestURI       string `json:"request_uri,omitempty"`
	RequestURIMethod string `json:"request_uri_method,omitempty"`
	ClientID         string `json:"client_id,omitempty"`
	OpenID4VP        string `json:"openid4vp_uri,omitempty"`
	RequestJWT       string `json:"request,omitempty"`
	RequestID        string `json:"request_id,omitempty"`
	TrustAccept      bool   `json:"approve_external_trust,omitempty"`
}

type apiWalletRequest struct {
	CredentialID          string   `json:"credential_id,omitempty"`
	CredentialIDs         []string `json:"credential_ids,omitempty"`
	CredentialFormat      string   `json:"credential_format,omitempty"`
	CredentialConfigID    string   `json:"credential_configuration_id,omitempty"`
	DisclosureClaims      []string `json:"disclosure_claims,omitempty"`
	RequestURI            string   `json:"request_uri,omitempty"`
	RequestURIMethod      string   `json:"request_uri_method,omitempty"`
	ClientID              string   `json:"client_id,omitempty"`
	OpenID4VP             string   `json:"openid4vp_uri,omitempty"`
	RequestJWT            string   `json:"request,omitempty"`
	RequestID             string   `json:"request_id,omitempty"`
	ApproveExternalTrust  bool     `json:"approve_external_trust,omitempty"`
	LookingGlassSessionID string   `json:"looking_glass_session_id,omitempty"`
	ForceIssue            bool     `json:"force_issue,omitempty"`
}

type credentialSelectionOptions struct {
	CredentialID          string
	CredentialFormat      string
	CredentialConfigID    string
	LookingGlassSessionID string
}

type issuedWalletCredential struct {
	CredentialJWT      string
	CredentialFormat   string
	CredentialConfigID string
	NotificationID     string
	NotificationURL    string
	AccessToken        string
	TokenType          string
	HAIPDPoPSession    *haipIssuanceSession
}

type didWebResolutionResult struct {
	DidDocumentURL string                 `json:"did_document_url,omitempty"`
	Resolved       bool                   `json:"resolved"`
	DocumentID     string                 `json:"document_id,omitempty"`
	IDMatches      bool                   `json:"id_matches,omitempty"`
	MethodsFound   bool                   `json:"methods_found,omitempty"`
	Error          string                 `json:"error,omitempty"`
	Document       map[string]interface{} `json:"document,omitempty"`
}

type trustEvaluation struct {
	TrustedTarget             bool                             `json:"trusted_target"`
	RequiresExternalAccept    bool                             `json:"requires_external_approval"`
	AllowExternalVerifiers    bool                             `json:"allow_external_verifiers"`
	ClientIDPrefix            string                           `json:"client_id_prefix,omitempty"`
	DidWeb                    *didWebResolutionResult          `json:"did_web,omitempty"`
	RequestObjectVerification *requestObjectVerificationResult `json:"request_object_verification,omitempty"`
}

type requestObjectVerificationResult struct {
	Verified bool   `json:"verified"`
	Error    string `json:"error,omitempty"`
	KeyType  string `json:"key_type,omitempty"`
}

type walletLifecycleEvent struct {
	ID        string                 `json:"id"`
	Type      string                 `json:"type"`
	Title     string                 `json:"title"`
	Timestamp string                 `json:"timestamp"`
	Data      map[string]interface{} `json:"data,omitempty"`
}

func newWalletEvent(eventType, title string, data map[string]interface{}) walletLifecycleEvent {
	return walletLifecycleEvent{
		ID:        randomValue(12),
		Type:      eventType,
		Title:     title,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Data:      data,
	}
}

type credentialSummary struct {
	Subject          string                 `json:"subject,omitempty"`
	ExpiresAt        string                 `json:"expires_at,omitempty"`
	IsSDJWT          bool                   `json:"is_sd_jwt"`
	Format           string                 `json:"format,omitempty"`
	VCT              string                 `json:"vct,omitempty"`
	Doctype          string                 `json:"doctype,omitempty"`
	CredentialTypes  []string               `json:"credential_types,omitempty"`
	DisclosureClaims []string               `json:"disclosure_claims,omitempty"`
	DisclosureCount  int                    `json:"disclosure_count,omitempty"`
	KeyBindingJWT    bool                   `json:"key_binding_jwt,omitempty"`
	Claims           map[string]interface{} `json:"claims,omitempty"`
}

//go:embed all:static
var walletStaticFS embed.FS

// walletRequestsPerMinute is how many requests each client network may send
// to the routes the wallet acts on.
const walletRequestsPerMinute = 100

func main() {
	listenAddr := envOrDefault("WALLET_LISTEN_ADDR", ":8080")
	targetBaseURL := strings.TrimRight(strings.TrimSpace(envOrDefault("WALLET_TARGET_BASE_URL", "https://protocolsoup.com")), "/")
	issuerBaseURL := strings.TrimRight(strings.TrimSpace(envOrDefault("WALLET_ISSUER_BASE_URL", targetBaseURL)), "/")
	appTitle := strings.TrimSpace(envOrDefault("WALLET_APP_TITLE", "ProtocolSoup Wallet"))
	walletDIDMethod, err := resolveWalletDIDMethod(envOrDefault("WALLET_DID_METHOD", "key"))
	if err != nil {
		log.Fatalf("invalid WALLET_DID_METHOD: %v", err)
	}
	walletDefaultCredentialFormat, err := resolveWalletDefaultCredentialFormat(envOrDefault("WALLET_DEFAULT_CREDENTIAL_FORMAT", "mso_mdoc"))
	if err != nil {
		log.Fatalf("invalid WALLET_DEFAULT_CREDENTIAL_FORMAT: %v", err)
	}
	haipClientAttestation, haipKeyAttestation, haipAttestedClientID, err := loadHAIPAttestationConfig()
	if err != nil {
		// Misconfigured attestation secrets must not crash the wallet; HAIP
		// issuance simply stays unavailable until the JWKs are corrected.
		log.Printf("load haip attestation config: %v", err)
		haipClientAttestation = nil
		haipKeyAttestation = nil
		haipAttestedClientID = ""
	}
	defaultOID4VCIClientID := "public-app"
	if haipClientAttestation != nil && haipKeyAttestation != nil {
		defaultOID4VCIClientID = haipAttestedClientID
	}
	oid4vciClientID := strings.TrimSpace(envOrDefault("WALLET_OID4VCI_CLIENT_ID", defaultOID4VCIClientID))
	oid4vciClientSecret := strings.TrimSpace(os.Getenv("WALLET_OID4VCI_CLIENT_SECRET"))
	walletSessionTTL := 20 * time.Minute
	if ttlRaw := strings.TrimSpace(os.Getenv("WALLET_SESSION_TTL")); ttlRaw != "" {
		ttl, err := time.ParseDuration(ttlRaw)
		if err != nil {
			log.Fatalf("invalid WALLET_SESSION_TTL %q: %v", ttlRaw, err)
		}
		walletSessionTTL = ttl
	}
	strictIsolation := parseBoolEnv("WALLET_STRICT_SESSION_ISOLATION", true)
	allowExternal := parseBoolEnv("WALLET_ALLOW_EXTERNAL_VERIFIERS", true)
	allowedCORSOrigins := parseOriginAllowList(envOrDefault("WALLET_ALLOWED_CORS_ORIGINS", "https://protocolsoup.com,https://www.protocolsoup.com,https://protocolsoup.fly.dev"))
	trustedVerifierAttestationIssuers := parseURLAllowList(os.Getenv("WALLET_TRUSTED_VERIFIER_ATTESTATION_ISSUERS"))

	parsedBaseURL, err := url.ParseRequestURI(targetBaseURL)
	if err != nil {
		log.Fatalf("invalid WALLET_TARGET_BASE_URL %q: %v", targetBaseURL, err)
	}
	if parsedBaseURL.Scheme != "http" && parsedBaseURL.Scheme != "https" {
		log.Fatalf("invalid WALLET_TARGET_BASE_URL %q: scheme must be http or https", targetBaseURL)
	}
	targetHost := strings.ToLower(strings.TrimSpace(parsedBaseURL.Host))
	if targetHost == "" {
		log.Fatalf("invalid WALLET_TARGET_BASE_URL %q: host is required", targetBaseURL)
	}
	parsedIssuerURL, err := url.ParseRequestURI(issuerBaseURL)
	if err != nil {
		log.Fatalf("invalid WALLET_ISSUER_BASE_URL %q: %v", issuerBaseURL, err)
	}
	if parsedIssuerURL.Scheme != "http" && parsedIssuerURL.Scheme != "https" {
		log.Fatalf("invalid WALLET_ISSUER_BASE_URL %q: scheme must be http or https", issuerBaseURL)
	}

	clientTimeout := 15 * time.Second
	if timeoutRaw := strings.TrimSpace(os.Getenv("WALLET_HTTP_TIMEOUT")); timeoutRaw != "" {
		timeout, err := time.ParseDuration(timeoutRaw)
		if err != nil {
			log.Fatalf("invalid WALLET_HTTP_TIMEOUT %q: %v", timeoutRaw, err)
		}
		clientTimeout = timeout
	}

	deviceKeyPath := strings.TrimSpace(os.Getenv("WALLET_DEVICE_KEY_PATH"))
	deviceKey, err := intcrypto.LoadOrCreateDeviceKey(deviceKeyPath)
	if err != nil {
		log.Fatalf("load wallet device key: %v", err)
	}
	deviceKeyID := intcrypto.JWKFromECPublicKey(&deviceKey.PublicKey, "").Thumbprint()
	verifierX509Roots, err := systemRootsWithAdditionalPEM(os.Getenv("WALLET_VERIFIER_X509_TRUST_ANCHOR_PEM"))
	if err != nil {
		log.Fatalf("load wallet verifier x509 trust anchors: %v", err)
	}
	verifierAttestationRoots, err := explicitRootsFromPEM("WALLET_VERIFIER_ATTESTATION_TRUST_ANCHOR_PEM", os.Getenv("WALLET_VERIFIER_ATTESTATION_TRUST_ANCHOR_PEM"))
	if err != nil {
		log.Fatalf("load wallet verifier attestation trust anchors: %v", err)
	}
	mdocIssuerRoots, err := explicitRootsFromPEM("WALLET_MDOC_IACA_ROOT_PEM", os.Getenv("WALLET_MDOC_IACA_ROOT_PEM"))
	if err != nil {
		log.Fatalf("load wallet mdoc IACA trust anchors: %v", err)
	}

	// The wallet tells its clients apart by the address its proxy writes in
	// WALLET_CLIENT_ADDRESS_HEADER. WALLET_RATE_LIMIT_EXEMPT_NETWORKS names the
	// deployment's own services that forward clients' requests to it, such as
	// the Looking Glass origin, which counts those clients itself.
	clients, err := clientaddr.NewResolver(
		os.Getenv("WALLET_CLIENT_ADDRESS_HEADER"),
		strings.Split(os.Getenv("WALLET_RATE_LIMIT_EXEMPT_NETWORKS"), ","),
	)
	if err != nil {
		log.Fatalf("invalid WALLET_RATE_LIMIT_EXEMPT_NETWORKS: %v", err)
	}

	server := &walletHarnessServer{
		requests:                          ratelimit.New(walletRequestsPerMinute, time.Minute, clients),
		jwksFetcher:                       intcrypto.NewJWKSFetcher(5 * time.Minute),
		targetBaseURL:                     targetBaseURL,
		targetHost:                        targetHost,
		targetResponseURI:                 targetBaseURL + "/oid4vp/response",
		issuerBaseURL:                     issuerBaseURL,
		allowExternal:                     allowExternal,
		appTitle:                          appTitle,
		walletDIDMethod:                   walletDIDMethod,
		walletDefaultCredentialFormat:     walletDefaultCredentialFormat,
		trustedVerifierAttestationIssuers: trustedVerifierAttestationIssuers,
		verifierAttestationRoots:          verifierAttestationRoots,
		oid4vciClientID:                   oid4vciClientID,
		oid4vciClientSecret:               oid4vciClientSecret,
		haipClientAttestation:             haipClientAttestation,
		haipKeyAttestation:                haipKeyAttestation,
		haipAttestedClientID:              haipAttestedClientID,
		walletSessionTTL:                  walletSessionTTL,
		strictIsolation:                   strictIsolation,
		allowedCORSOrigins:                allowedCORSOrigins,
		deviceKey:                         deviceKey,
		deviceKeyID:                       deviceKeyID,
		verifierX509Roots:                 verifierX509Roots,
		mdocIssuerRoots:                   mdocIssuerRoots,
		wallets:                           make(map[string]*walletMaterial),
		oid4vciAuthStates:                 make(map[string]*pendingOID4VCIAuthState),
	}
	server.httpClient = server.newOutboundHTTPClient(clientTimeout)

	mux := http.NewServeMux()
	server.registerRoutes(mux)

	httpServer := &http.Server{
		Addr:              listenAddr,
		Handler:           withNoStoreHeaders(withCORS(mux, server.allowedCORSOrigins)),
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("wallet harness listening on %s", listenAddr)
	log.Printf("wallet harness target base URL: %s", targetBaseURL)
	log.Printf("wallet harness issuer base URL: %s", issuerBaseURL)
	log.Printf("wallet harness external verifier support: %t", allowExternal)
	log.Printf("wallet harness app title: %s", appTitle)
	log.Printf("wallet harness did method: %s", walletDIDMethod)
	log.Printf("wallet harness default credential format: %s", walletDefaultCredentialFormat)
	log.Printf("wallet harness strict session isolation: %t", strictIsolation)
	log.Printf("wallet harness wallet session ttl: %s", walletSessionTTL)
	log.Printf("wallet harness CORS origins: %d configured", len(allowedCORSOrigins))
	log.Printf("wallet harness client addresses: read from %s when a request arrives from a private or loopback address", clients.Header())
	if deviceKeyPath == "" {
		log.Printf("wallet harness mdoc device key: ephemeral (set WALLET_DEVICE_KEY_PATH to persist)")
	} else {
		log.Printf("wallet harness mdoc device key: persisted at %s", deviceKeyPath)
	}
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("wallet harness server failed: %v", err)
	}
}

func (s *walletHarnessServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	response := map[string]string{"status": "ok"}
	if commit := strings.TrimSpace(os.Getenv("BUILD_COMMIT")); commit != "" {
		response["commit"] = commit
	}
	writeJSON(w, http.StatusOK, response)
}

// handleAuthorize is the wallet's Authorization Endpoint (OID4VP 1.0 Section
// 5). It takes an Authorization Request that references a Request Object by
// request_uri, or an unsigned one sent as Authorization Request parameters,
// then redirects into the wallet SPA consent flow rather than auto-presenting.
func (s *walletHarnessServer) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
	requestURI := strings.TrimSpace(r.URL.Query().Get("request_uri"))
	requestURIMethod := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("request_uri_method")))
	if requestURI == "" {
		// No Request Object is referenced, so the query is the request
		// itself (OID4VP 1.0 Section 5.9.3 shows one under the redirect_uri
		// Client Identifier Prefix). It is handed to the SPA whole and
		// validated when the wallet resolves it.
		if clientID == "" || strings.TrimSpace(r.URL.Query().Get("response_type")) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":             "invalid_request",
				"error_description": "request_uri, or the Authorization Request parameters client_id and response_type, are required",
			})
			return
		}
		authorizationRequest := url.URL{Scheme: "openid4vp", Host: "authorize", RawQuery: r.URL.Query().Encode()}
		redirectValues := url.Values{}
		redirectValues.Set("uri", authorizationRequest.String())
		http.Redirect(w, r, "/?"+redirectValues.Encode(), http.StatusFound)
		return
	}
	if requestURIMethod == "" {
		requestURIMethod = "get"
	}
	if requestURIMethod != "get" && requestURIMethod != "post" {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": fmt.Sprintf("request_uri_method %q is not supported", requestURIMethod),
		})
		return
	}
	if _, err := s.validateExternalURL(requestURI); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": fmt.Sprintf("request_uri is not allowed: %v", err),
		})
		return
	}

	openidValues := url.Values{}
	openidValues.Set("request_uri", requestURI)
	openidValues.Set("request_uri_method", requestURIMethod)
	if clientID != "" {
		openidValues.Set("client_id", clientID)
	}
	redirectValues := url.Values{}
	redirectValues.Set("request_uri", requestURI)
	redirectValues.Set("request_uri_method", requestURIMethod)
	if clientID != "" {
		redirectValues.Set("client_id", clientID)
	}
	authorizationRequest := url.URL{Scheme: "openid4vp", Host: "authorize", RawQuery: openidValues.Encode()}
	redirectValues.Set("uri", authorizationRequest.String())
	http.Redirect(w, r, "/?"+redirectValues.Encode(), http.StatusFound)
}

func (s *walletHarnessServer) handleWalletApp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	staticFS, err := fs.Sub(walletStaticFS, "static")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error":             "server_error",
			"error_description": "wallet static bundle is unavailable",
		})
		return
	}

	cleanPath := path.Clean("/" + strings.TrimSpace(r.URL.Path))
	relativePath := strings.TrimPrefix(cleanPath, "/")
	if relativePath == "." {
		relativePath = ""
	}

	s.setAgentHeaders(w, r)
	if relativePath == "" {
		w.Header().Add("Vary", "Accept")
		if prefersMarkdown(r.Header.Get("Accept")) {
			writePlain(w, http.StatusOK, "text/markdown; charset=utf-8", s.walletSkill(requestBaseURL(r)).body)
			return
		}
	}

	serveIndex := func() {
		indexBytes, readErr := fs.ReadFile(staticFS, "index.html")
		if readErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error":             "server_error",
				"error_description": "wallet index is unavailable",
			})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexBytes)
	}

	if relativePath == "" {
		serveIndex()
		return
	}
	if strings.HasPrefix(relativePath, "api/") || relativePath == "submit" || relativePath == "health" || relativePath == "authorize" {
		http.NotFound(w, r)
		return
	}
	if strings.Contains(path.Base(relativePath), ".") {
		if _, statErr := fs.Stat(staticFS, relativePath); statErr == nil {
			http.FileServer(http.FS(staticFS)).ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
		return
	}
	serveIndex()
}

func (s *walletHarnessServer) handleWalletDIDDocument(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	requestSubject, err := walletDIDSubjectFromDocumentRequest(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	now := time.Now().UTC()
	s.mu.Lock()
	s.pruneExpiredWalletsLocked(now)
	var wallet *walletMaterial
	for _, candidate := range s.wallets {
		if candidate == nil {
			continue
		}
		if strings.TrimSpace(candidate.Subject) == strings.TrimSpace(requestSubject) {
			candidate.LastAccess = now
			wallet = candidate
			break
		}
	}
	s.mu.Unlock()
	if wallet == nil {
		http.NotFound(w, r)
		return
	}

	document, err := buildWalletDIDDocument(wallet)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error":             "server_error",
			"error_description": err.Error(),
		})
		return
	}
	w.Header().Set("Content-Type", "application/did+json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(document)
}

func (s *walletHarnessServer) handleAPIResolve(w http.ResponseWriter, r *http.Request) {
	r, respond := recordProtocolExchanges(w, r)
	if r.Method != http.MethodPost {
		respond(http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	var req apiResolveRequest
	if err := decodeJSONBody(r, &req); err != nil {
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}
	envelope, requestContext, trust, err := s.resolveWalletPresentationContext(r.Context(), apiWalletRequest{
		RequestURI:       req.RequestURI,
		RequestURIMethod: req.RequestURIMethod,
		ClientID:         req.ClientID,
		OpenID4VP:        req.OpenID4VP,
		RequestJWT:       req.RequestJWT,
		RequestID:        req.RequestID,
	})
	if err != nil {
		respond(http.StatusBadRequest, s.refusePresentationRequest(requestContext, trust, err))
		return
	}
	matchSummary := walletRequestMatchSummary{}
	if scopeKey, _, scopeErr := s.resolveAPIScopeKey(w, r); scopeErr == nil {
		if wallet, walletErr := s.getOrCreateWallet(scopeKey, requestBaseURL(r)); walletErr == nil {
			matchSummary = summarizeWalletRequestMatches(wallet, envelope, requestContext)
		}
	}

	var lgEvents []walletLifecycleEvent
	if envelope.RequestJWT == "" {
		lgEvents = append(lgEvents, newWalletEvent("authorization_request_parameters", "Unsigned Authorization Request Received", map[string]interface{}{
			"source":        envelope.RequestURISource,
			"response_mode": requestContext.ResponseMode,
			"client_id":     requestContext.ClientID,
		}))
	} else {
		lgEvents = append(lgEvents, newWalletEvent("request_object_fetch", "Request Object Fetched", map[string]interface{}{
			"source":        envelope.RequestURISource,
			"request_uri":   envelope.RequestURI,
			"response_mode": requestContext.ResponseMode,
			"client_id":     requestContext.ClientID,
		}))
	}
	lgEvents = append(lgEvents, newWalletEvent("trust_evaluation", "Trust Evaluation", map[string]interface{}{
		"client_id_prefix":            trust.ClientIDPrefix,
		"trusted_target":              trust.TrustedTarget,
		"did_web":                     trust.DidWeb,
		"request_object_verification": trust.RequestObjectVerification,
	}))
	if matchSummary.QueryType != "" {
		lgEvents = append(lgEvents, newWalletEvent("credential_matching", "Credential Matching", map[string]interface{}{
			"query_type":                matchSummary.QueryType,
			"matched":                   matchSummary.Matched,
			"matched_credential_count":  matchSummary.MatchedCredentialCount,
			"recommended_credential_id": matchSummary.RecommendedCredentialID,
			"reasons":                   matchSummary.Reasons,
		}))
	}

	resolveResponse := map[string]interface{}{
		"request_id":            requestContext.RequestID,
		"request_uri":           envelope.RequestURI,
		"request":               envelope.RequestJWT,
		"request_uri_source":    envelope.RequestURISource,
		"response_mode":         requestContext.ResponseMode,
		"response_uri":          requestContext.ResponseURI,
		"client_id":             requestContext.ClientID,
		"state":                 requestContext.State,
		"nonce":                 requestContext.Nonce,
		"scope":                 asString(envelope.DecodedPayload["scope"]),
		"dcql_query":            envelope.DecodedPayload["dcql_query"],
		"credential_matches":    matchSummary,
		"request_header":        envelope.DecodedHeader,
		"request_payload":       envelope.DecodedPayload,
		"trust":                 trust,
		"_looking_glass_events": lgEvents,
	}
	if envelope.AuthorizationRequestURI != "" {
		// An unsigned request has no request or request_uri to send back for
		// the next step, so the request is returned as the URI it arrived in.
		resolveResponse["openid4vp_uri"] = envelope.AuthorizationRequestURI
	}
	if inferredFormat, inferredConfigID := s.inferCredentialSelection(r.Context(), envelope, ""); inferredFormat != "" {
		resolveResponse["inferred_credential_format"] = inferredFormat
		resolveResponse["inferred_credential_configuration_id"] = inferredConfigID
	}
	respond(http.StatusOK, resolveResponse)
}

func (s *walletHarnessServer) handleAPISession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	scopeKey, sessionID, err := s.resolveAPIScopeKey(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}
	wallet, err := s.getOrCreateWallet(scopeKey, requestBaseURL(r))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error":             "server_error",
			"error_description": err.Error(),
		})
		return
	}
	var walletKeyID string
	var keyThumbprint string
	if pubJWK, tp, jwkErr := walletActiveJWK(wallet); jwkErr == nil {
		walletKeyID = pubJWK.Kid
		keyThumbprint = tp
	}
	expiresInSeconds := 0
	if s.walletSessionTTL > 0 {
		remaining := int(time.Until(wallet.LastAccess.Add(s.walletSessionTTL)).Seconds())
		if remaining > 0 {
			expiresInSeconds = remaining
		}
	}
	credentialEntries := walletCredentialEntries(wallet)
	activeCredentialSummary := summarizeCredential(wallet.CredentialJWT)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"app_title":                   s.appTitle,
		"wallet_session_id":           sessionID,
		"wallet_subject":              wallet.Subject,
		"wallet_scope":                wallet.ScopeKey,
		"wallet_did_method":           wallet.DIDMethod,
		"wallet_signing_algorithm":    wallet.SigningAlgorithm,
		"wallet_key_id":               walletKeyID,
		"wallet_key_thumbprint":       keyThumbprint,
		"wallet_session_ttl_seconds":  int(s.walletSessionTTL.Seconds()),
		"wallet_session_expires_in":   expiresInSeconds,
		"credential_present":          strings.TrimSpace(wallet.CredentialJWT) != "",
		"credential_id":               strings.TrimSpace(wallet.CredentialID),
		"credential_format":           strings.TrimSpace(wallet.CredentialFormat),
		"credential_configuration_id": strings.TrimSpace(wallet.CredentialConfigurationID),
		"credential_summary":          activeCredentialSummary,
		"credentials":                 credentialEntries,
	})
}

func (s *walletHarnessServer) handleAPIIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	var req apiWalletRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}
	scopeKey, _, err := s.resolveAPIScopeKey(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}
	wallet, err := s.getOrCreateWallet(scopeKey, requestBaseURL(r))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error":             "server_error",
			"error_description": err.Error(),
		})
		return
	}

	options := credentialSelectionOptions{
		CredentialID:          strings.TrimSpace(req.CredentialID),
		CredentialFormat:      strings.TrimSpace(req.CredentialFormat),
		CredentialConfigID:    strings.TrimSpace(req.CredentialConfigID),
		LookingGlassSessionID: strings.TrimSpace(req.LookingGlassSessionID),
	}
	credentialSource := ""
	if req.ForceIssue {
		issuedCredential, issueErr := s.issueCredentialForWallet(r.Context(), wallet, options)
		if issueErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"error":             "wallet_submission_failed",
				"error_description": issueErr.Error(),
			})
			return
		}
		if bindErr := s.bindCredential(wallet, issuedCredential.CredentialJWT, issuedCredential.CredentialConfigID, issuedCredential.CredentialFormat); bindErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"error":             "wallet_submission_failed",
				"error_description": bindErr.Error(),
			})
			return
		}
		if notifyErr := s.notifyCredentialAccepted(r.Context(), issuedCredential, options.LookingGlassSessionID); notifyErr != nil {
			log.Printf("wallet harness: credential notification failed after forced issuance: %v", notifyErr)
		}
		credentialSource = "forced_oid4vci"
	} else {
		credentialSource, err = s.ensureWalletCredential(r.Context(), wallet, options)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"error":             "wallet_submission_failed",
				"error_description": err.Error(),
			})
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"wallet_subject":              wallet.Subject,
		"wallet_scope":                wallet.ScopeKey,
		"credential_source":           credentialSource,
		"credential_id":               wallet.CredentialID,
		"credential_format":           wallet.CredentialFormat,
		"credential_configuration_id": wallet.CredentialConfigurationID,
		"credential_jwt":              wallet.CredentialJWT,
		"credential_summary":          summarizeCredential(wallet.CredentialJWT),
		"credentials":                 walletCredentialEntries(wallet),
	})
}

func (s *walletHarnessServer) handleAPIPreview(w http.ResponseWriter, r *http.Request) {
	r, respond := recordProtocolExchanges(w, r)
	if r.Method != http.MethodPost {
		respond(http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	var req apiWalletRequest
	if err := decodeJSONBody(r, &req); err != nil {
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}
	req.DisclosureClaims = normalizeDisclosureClaims(req.DisclosureClaims)

	scopeKey, _, err := s.resolveAPIScopeKey(w, r)
	if err != nil {
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}
	wallet, err := s.getOrCreateWallet(scopeKey, requestBaseURL(r))
	if err != nil {
		respond(http.StatusInternalServerError, map[string]string{
			"error":             "server_error",
			"error_description": err.Error(),
		})
		return
	}

	envelope, requestContext, trust, err := s.resolveWalletPresentationContext(r.Context(), req)
	if err != nil {
		respond(http.StatusBadRequest, s.refusePresentationRequest(requestContext, trust, err))
		return
	}
	if err := s.ensurePresentationRequestTrust(trust, false, false); err != nil {
		respond(http.StatusBadRequest, presentationRequestError(err))
		return
	}

	credOpts := s.preparePresentationCredentialOptions(r.Context(), credentialSelectionOptions{
		CredentialID:          req.CredentialID,
		CredentialFormat:      req.CredentialFormat,
		CredentialConfigID:    req.CredentialConfigID,
		LookingGlassSessionID: req.LookingGlassSessionID,
	}, wallet, envelope)
	credentialSource, err := s.ensureWalletCredential(r.Context(), wallet, credOpts)
	if err != nil {
		// This is a request/credential-selection failure, not a gateway failure.
		// Returning 502 makes Cloudflare replace the useful JSON error with its
		// generic error page, which the cross-origin Looking Glass client reports
		// only as “Failed to fetch”.
		respond(http.StatusUnprocessableEntity, map[string]string{
			"error":             "wallet_submission_failed",
			"error_description": err.Error(),
		})
		return
	}

	matchSummary, matchedActiveCredential := ensureWalletMatchesPresentationRequest(wallet, envelope, requestContext)
	if matchSummary.QueryType != "" && !matchSummary.Matched {
		respond(http.StatusBadRequest, map[string]interface{}{
			"error":              "invalid_request",
			"error_description":  "wallet does not have a credential that satisfies the presentation request",
			"credential_matches": matchSummary,
		})
		return
	}
	if matchSummary.QueryType != "" && !matchedActiveCredential {
		respond(http.StatusBadRequest, map[string]interface{}{
			"error":              "invalid_request",
			"error_description":  "wallet could not activate a credential that satisfies the presentation request",
			"credential_matches": matchSummary,
		})
		return
	}

	disclosureClaims, exactDisclosureSelection := resolvePresentationDisclosureClaims(req.DisclosureClaims, requestContext.DCQLQuery)
	presentedCredential, disclosureClaims, err := filterSDJWTDisclosures(wallet.CredentialJWT, disclosureClaims, exactDisclosureSelection)
	if err != nil {
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}
	vpToken, vpFormat, err := s.createVPToken(wallet, requestContext, presentedCredential)
	if err != nil {
		respond(http.StatusInternalServerError, map[string]string{
			"error":             "wallet_submission_failed",
			"error_description": fmt.Sprintf("create vp_token: %v", err),
		})
		return
	}
	var lgEvents []walletLifecycleEvent
	lgEvents = append(lgEvents, newWalletEvent("trust_evaluation", "Trust Evaluation", map[string]interface{}{
		"client_id_prefix":            trust.ClientIDPrefix,
		"trusted_target":              trust.TrustedTarget,
		"request_object_verification": trust.RequestObjectVerification,
	}))
	if matchSummary.QueryType != "" {
		lgEvents = append(lgEvents, newWalletEvent("credential_matching", "Credential Matching", map[string]interface{}{
			"query_type":                matchSummary.QueryType,
			"matched":                   matchSummary.Matched,
			"matched_credential_count":  matchSummary.MatchedCredentialCount,
			"recommended_credential_id": matchSummary.RecommendedCredentialID,
			"matched_credential_ids":    matchSummary.MatchedCredentialIDs,
		}))
	}
	if len(disclosureClaims) > 0 {
		lgEvents = append(lgEvents, newWalletEvent("sd_jwt_disclosure", "SD-JWT Disclosure Selection", map[string]interface{}{
			"selected_claims": disclosureClaims,
			"claim_count":     len(disclosureClaims),
		}))
	}
	lgEvents = append(lgEvents, s.vpTokenConstructedEvent(wallet, vpFormat))

	previewResponse := map[string]interface{}{
		"mode":                        "preview",
		"request_id":                  requestContext.RequestID,
		"request_uri":                 envelope.RequestURI,
		"response_mode":               requestContext.ResponseMode,
		"response_uri":                requestContext.ResponseURI,
		"wallet_subject":              wallet.Subject,
		"wallet_scope":                wallet.ScopeKey,
		"credential_source":           credentialSource,
		"credential_matches":          matchSummary,
		"credential_id":               wallet.CredentialID,
		"credential_format":           wallet.CredentialFormat,
		"credential_configuration_id": wallet.CredentialConfigurationID,
		"disclosure_claims":           disclosureClaims,
		"vp_token":                    vpToken,
		"vp_format":                   vpFormat,
		"request_header":              envelope.DecodedHeader,
		"request_payload":             envelope.DecodedPayload,
		"trust":                       trust,
		"_looking_glass_events":       lgEvents,
	}
	if vpFormat == "dc+sd-jwt" {
		if sdEnvelope, parseErr := vc.ParseSDJWTEnvelope(vpToken); parseErr == nil {
			previewResponse["vp_sd_jwt_envelope"] = sdEnvelope
		}
	} else if strings.HasPrefix(strings.TrimSpace(vpToken), "{") {
		var vpDocument map[string]interface{}
		if parseErr := json.Unmarshal([]byte(vpToken), &vpDocument); parseErr == nil {
			vpProof, _ := vpDocument["proof"].(map[string]interface{})
			previewResponse["vp_document"] = vpDocument
			previewResponse["vp_proof"] = vpProof
		}
	} else {
		vpHeader := map[string]interface{}{}
		vpPayload := map[string]interface{}{}
		if decodedVP, decodeErr := intcrypto.DecodeTokenWithoutValidation(vpToken); decodeErr == nil && decodedVP != nil {
			vpHeader = decodedVP.Header
			vpPayload = decodedVP.Payload
		}
		previewResponse["vp_header"] = vpHeader
		previewResponse["vp_payload"] = vpPayload
	}
	respond(http.StatusOK, previewResponse)
}

func (s *walletHarnessServer) handleAPIPresent(w http.ResponseWriter, r *http.Request) {
	r, respond := recordProtocolExchanges(w, r)
	if r.Method != http.MethodPost {
		respond(http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	var req apiWalletRequest
	if err := decodeJSONBody(r, &req); err != nil {
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}
	req.DisclosureClaims = normalizeDisclosureClaims(req.DisclosureClaims)

	scopeKey, _, err := s.resolveAPIScopeKey(w, r)
	if err != nil {
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}
	wallet, err := s.getOrCreateWallet(scopeKey, requestBaseURL(r))
	if err != nil {
		respond(http.StatusInternalServerError, map[string]string{
			"error":             "server_error",
			"error_description": err.Error(),
		})
		return
	}

	envelope, requestContext, trust, err := s.resolveWalletPresentationContext(r.Context(), req)
	if err != nil {
		respond(http.StatusBadRequest, s.refusePresentationRequest(requestContext, trust, err))
		return
	}
	if err := s.ensurePresentationRequestTrust(trust, true, req.ApproveExternalTrust); err != nil {
		respond(http.StatusBadRequest, presentationRequestError(err))
		return
	}

	credOpts := s.preparePresentationCredentialOptions(r.Context(), credentialSelectionOptions{
		CredentialID:          req.CredentialID,
		CredentialFormat:      req.CredentialFormat,
		CredentialConfigID:    req.CredentialConfigID,
		LookingGlassSessionID: req.LookingGlassSessionID,
	}, wallet, envelope)
	credentialSource, err := s.ensureWalletCredential(r.Context(), wallet, credOpts)
	if err != nil {
		// Credential-selection failures are client-actionable. Do not return a
		// 502 here: Cloudflare replaces it with a generic error page, causing the
		// Looking Glass caller to lose the diagnostic as “Failed to fetch”.
		respond(http.StatusUnprocessableEntity, map[string]string{
			"error":             "wallet_submission_failed",
			"error_description": err.Error(),
		})
		return
	}

	matchSummary, matchedActiveCredential := ensureWalletMatchesPresentationRequest(wallet, envelope, requestContext)
	if matchSummary.QueryType != "" && !matchSummary.Matched {
		respond(http.StatusBadRequest, s.refuseForMissingCredential(requestContext, trust, matchSummary))
		return
	}
	if matchSummary.QueryType != "" && !matchedActiveCredential {
		respond(http.StatusBadRequest, map[string]interface{}{
			"error":              "invalid_request",
			"error_description":  "wallet could not activate a credential that satisfies the presentation request",
			"credential_matches": matchSummary,
		})
		return
	}

	disclosureClaims, exactDisclosureSelection := resolvePresentationDisclosureClaims(req.DisclosureClaims, requestContext.DCQLQuery)
	presentedCredential, disclosureClaims, err := filterSDJWTDisclosures(wallet.CredentialJWT, disclosureClaims, exactDisclosureSelection)
	if err != nil {
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}
	vpToken, _, err := s.createVPToken(wallet, requestContext, presentedCredential)
	if err != nil {
		respond(http.StatusInternalServerError, map[string]string{
			"error":             "wallet_submission_failed",
			"error_description": fmt.Sprintf("create vp_token: %v", err),
		})
		return
	}
	var lgEvents []walletLifecycleEvent
	lgEvents = append(lgEvents, newWalletEvent("trust_evaluation", "Trust Evaluation", map[string]interface{}{
		"client_id_prefix":            trust.ClientIDPrefix,
		"trusted_target":              trust.TrustedTarget,
		"request_object_verification": trust.RequestObjectVerification,
	}))
	if matchSummary.QueryType != "" {
		lgEvents = append(lgEvents, newWalletEvent("credential_matching", "Credential Matching", map[string]interface{}{
			"query_type":                matchSummary.QueryType,
			"matched":                   matchSummary.Matched,
			"matched_credential_count":  matchSummary.MatchedCredentialCount,
			"recommended_credential_id": matchSummary.RecommendedCredentialID,
			"matched_credential_ids":    matchSummary.MatchedCredentialIDs,
		}))
	}
	lgEvents = append(lgEvents, s.vpTokenConstructedEvent(wallet, wallet.CredentialFormat))

	upstreamStatus, upstreamBody, instance, err := s.presentToVerifier(r.Context(), wallet, requestContext, vpToken, strings.TrimSpace(req.LookingGlassSessionID))
	if err != nil {
		failure := map[string]interface{}{
			"error":             "wallet_submission_failed",
			"error_description": err.Error(),
		}
		instance.addTo(failure)
		respond(http.StatusBadGateway, failure)
		return
	}
	lgEvents = append(lgEvents, newWalletEvent("submission_result", "Submitted to Verifier", map[string]interface{}{
		"upstream_status": upstreamStatus,
		"response_uri":    requestContext.ResponseURI,
		"response_mode":   requestContext.ResponseMode,
	}))
	lgEvents = append(lgEvents, instance.Events...)

	presentResponse := map[string]interface{}{
		"mode":                        "present",
		"request_id":                  requestContext.RequestID,
		"request_uri":                 envelope.RequestURI,
		"response_mode":               requestContext.ResponseMode,
		"response_uri":                requestContext.ResponseURI,
		"wallet_subject":              wallet.Subject,
		"wallet_scope":                wallet.ScopeKey,
		"credential_source":           credentialSource,
		"credential_matches":          matchSummary,
		"credential_id":               instance.Presented.CredentialID,
		"credential_format":           instance.Presented.Format,
		"credential_configuration_id": instance.Presented.CredentialConfigurationID,
		"disclosure_claims":           disclosureClaims,
		"upstream_status":             upstreamStatus,
		"upstream_body":               upstreamBody,
		"external_trust_approved":     req.ApproveExternalTrust,
		"trust":                       trust,
		"_looking_glass_events":       lgEvents,
	}
	instance.addTo(presentResponse)
	s.addVerifierRedirect(wallet, presentResponse, upstreamBody, lgEvents)
	respond(upstreamStatus, presentResponse)
}

func (s *walletHarnessServer) handleSubmit(w http.ResponseWriter, r *http.Request) {
	r, respond := recordProtocolExchanges(w, r)
	if r.Method != http.MethodPost {
		respond(http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}

	var req walletSubmitRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": fmt.Sprintf("invalid JSON body: %v", err),
		})
		return
	}
	req.RequestID = strings.TrimSpace(req.RequestID)
	req.Request = strings.TrimSpace(req.Request)
	req.OpenID4VP = strings.TrimSpace(req.OpenID4VP)
	req.CredentialID = strings.TrimSpace(req.CredentialID)
	req.CredentialFormat = strings.TrimSpace(req.CredentialFormat)
	req.CredentialConfigID = strings.TrimSpace(req.CredentialConfigID)
	for idx := range req.CredentialIDs {
		req.CredentialIDs[idx] = strings.TrimSpace(req.CredentialIDs[idx])
	}
	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	req.Step = strings.ToLower(strings.TrimSpace(req.Step))
	req.VPToken = strings.TrimSpace(req.VPToken)
	req.LookingGlassSessionID = strings.TrimSpace(req.LookingGlassSessionID)
	req.DisclosureClaims = normalizeDisclosureClaims(req.DisclosureClaims)
	if req.Mode == "" {
		req.Mode = "one_click"
	}

	scopeKey, err := s.resolveWalletScopeKey(req)
	if err != nil {
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}

	wallet, err := s.getOrCreateWallet(scopeKey, requestBaseURL(r))
	if err != nil {
		respond(http.StatusInternalServerError, map[string]string{
			"error":             "server_error",
			"error_description": err.Error(),
		})
		return
	}
	switch req.Mode {
	case "stepwise":
		s.handleStepwiseSubmit(respond, r, req, wallet)
		return
	case "one_click":
		// continue to one-click mode below
	default:
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": fmt.Sprintf("unsupported mode %q", req.Mode),
		})
		return
	}

	if req.RequestID == "" || (req.Request == "" && req.OpenID4VP == "") {
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": "request_id and one of request or openid4vp_uri are required for one_click mode",
		})
		return
	}

	envelope, requestContext, trust, err := s.resolveWalletPresentationContext(r.Context(), apiWalletRequest{
		RequestID:  req.RequestID,
		RequestJWT: req.Request,
		OpenID4VP:  req.OpenID4VP,
	})
	if err != nil {
		respond(http.StatusBadRequest, s.refusePresentationRequest(requestContext, trust, err))
		return
	}
	if err := s.ensurePresentationRequestTrust(trust, true, req.ApproveExternalTrust); err != nil {
		respond(http.StatusBadRequest, presentationRequestError(err))
		return
	}

	credOpts := s.preparePresentationCredentialOptions(r.Context(), credentialSelectionOptions{
		CredentialID:          req.CredentialID,
		CredentialFormat:      req.CredentialFormat,
		CredentialConfigID:    req.CredentialConfigID,
		LookingGlassSessionID: req.LookingGlassSessionID,
	}, wallet, envelope)
	credentialSource, err := s.ensureWalletCredential(r.Context(), wallet, credOpts)
	if err != nil {
		// Credential-selection failures are client-actionable. Do not return a
		// 502 here: Cloudflare replaces it with a generic error page, causing the
		// Looking Glass caller to lose the diagnostic as “Failed to fetch”.
		respond(http.StatusUnprocessableEntity, map[string]string{
			"error":             "wallet_submission_failed",
			"error_description": err.Error(),
		})
		return
	}

	matchSummary, matchedActiveCredential := ensureWalletMatchesPresentationRequest(wallet, envelope, requestContext)
	if matchSummary.QueryType != "" && !matchSummary.Matched {
		respond(http.StatusBadRequest, s.refuseForMissingCredential(requestContext, trust, matchSummary))
		return
	}
	if matchSummary.QueryType != "" && !matchedActiveCredential {
		respond(http.StatusBadRequest, map[string]interface{}{
			"error":              "invalid_request",
			"error_description":  "wallet could not activate a credential that satisfies the presentation request",
			"credential_matches": matchSummary,
		})
		return
	}

	vpToken := req.VPToken
	disclosureClaims := req.DisclosureClaims
	if vpToken == "" {
		selectedClaims, exactDisclosureSelection := resolvePresentationDisclosureClaims(req.DisclosureClaims, requestContext.DCQLQuery)
		presentedCredential, selectedDisclosureClaims, err := filterSDJWTDisclosures(wallet.CredentialJWT, selectedClaims, exactDisclosureSelection)
		if err != nil {
			respond(http.StatusBadRequest, map[string]string{
				"error":             "invalid_request",
				"error_description": err.Error(),
			})
			return
		}
		disclosureClaims = selectedDisclosureClaims
		vpToken, _, err = s.createVPToken(wallet, requestContext, presentedCredential)
		if err != nil {
			respond(http.StatusInternalServerError, map[string]string{
				"error":             "wallet_submission_failed",
				"error_description": fmt.Sprintf("create vp_token: %v", err),
			})
			return
		}
	}

	var lgEvents []walletLifecycleEvent
	lgEvents = append(lgEvents, s.vpTokenConstructedEvent(wallet, wallet.CredentialFormat))

	upstreamStatus, upstreamBody, instance, err := s.presentToVerifier(r.Context(), wallet, requestContext, vpToken, req.LookingGlassSessionID)
	if err != nil {
		failure := map[string]interface{}{
			"error":             "wallet_submission_failed",
			"error_description": err.Error(),
		}
		instance.addTo(failure)
		respond(http.StatusBadGateway, failure)
		return
	}
	lgEvents = append(lgEvents, newWalletEvent("submission_result", "Submitted to Verifier", map[string]interface{}{
		"upstream_status": upstreamStatus,
		"response_uri":    requestContext.ResponseURI,
		"response_mode":   requestContext.ResponseMode,
	}))
	lgEvents = append(lgEvents, instance.Events...)

	presentResponse := map[string]interface{}{
		"mode":                        "one_click",
		"request_id":                  requestContext.RequestID,
		"response_mode":               requestContext.ResponseMode,
		"response_uri":                requestContext.ResponseURI,
		"wallet_subject":              wallet.Subject,
		"wallet_scope":                wallet.ScopeKey,
		"credential_source":           credentialSource,
		"credential_matches":          matchSummary,
		"credential_id":               instance.Presented.CredentialID,
		"credential_format":           instance.Presented.Format,
		"credential_configuration_id": instance.Presented.CredentialConfigurationID,
		"disclosure_claims":           disclosureClaims,
		"upstream_status":             upstreamStatus,
		"upstream_body":               upstreamBody,
		"external_trust_approved":     req.ApproveExternalTrust,
		"trust":                       trust,
		"wallet_stepwise_hint":        "use mode=stepwise for keygen/issuance/presentation ceremony controls",
		"_looking_glass_events":       lgEvents,
	}
	instance.addTo(presentResponse)
	s.addVerifierRedirect(wallet, presentResponse, upstreamBody, lgEvents)
	respond(upstreamStatus, presentResponse)
}

func decodeJSONBody(r *http.Request, target interface{}) error {
	if r == nil || r.Body == nil {
		return fmt.Errorf("request body is required")
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1024*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("request body must contain a single JSON object")
	}
	return nil
}

// presentationRequestError is the 400 body for a presentation request the
// wallet could not resolve: the error code the failure has, and the wallet's
// own account of it.
func presentationRequestError(err error) map[string]interface{} {
	errorCode := "invalid_request"
	var requestErr *authorizationRequestError
	switch {
	case errors.As(err, &requestErr):
		errorCode = requestErr.Code
	case errors.Is(err, errInvalidRequestObject):
		errorCode = "invalid_request_object"
	}
	return map[string]interface{}{
		"error":             errorCode,
		"error_description": err.Error(),
	}
}

func (s *walletHarnessServer) resolveAPIScopeKey(w http.ResponseWriter, r *http.Request) (string, string, error) {
	sessionID := strings.TrimSpace(r.Header.Get("X-Wallet-Session"))
	if sessionID == "" {
		sessionID = strings.TrimSpace(r.URL.Query().Get("wallet_session"))
	}
	if sessionID == "" {
		if cookie, err := r.Cookie("ps_wallet_session"); err == nil {
			sessionID = strings.TrimSpace(cookie.Value)
		}
	}
	if sessionID == "" {
		sessionID = randomValue(24)
	}
	if !isSafeSessionToken(sessionID) {
		return "", "", fmt.Errorf("wallet session id contains unsupported characters")
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "ps_wallet_session",
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(s.walletSessionTTL.Seconds()),
	})
	return "web:" + sessionID, sessionID, nil
}

func isSafeSessionToken(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}
	if len(trimmed) > 128 {
		return false
	}
	for _, ch := range trimmed {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' {
			continue
		}
		return false
	}
	return true
}

func (s *walletHarnessServer) resolveWalletPresentationContext(
	ctx context.Context,
	req apiWalletRequest,
) (*resolvedRequestEnvelope, *resolvedRequestContext, trustEvaluation, error) {
	envelope, err := s.resolveRequestEnvelope(ctx, apiResolveRequest{
		RequestURI:       req.RequestURI,
		RequestURIMethod: req.RequestURIMethod,
		ClientID:         req.ClientID,
		OpenID4VP:        req.OpenID4VP,
		RequestJWT:       req.RequestJWT,
		RequestID:        req.RequestID,
	})
	if err != nil {
		return nil, nil, trustEvaluation{}, err
	}
	// A request that names where it is answered and by whom is evaluated
	// whether or not it is valid, so that the caller knows if the wallet may
	// answer its Verifier with an Authorization Error Response.
	requestContext, requestErr := s.resolveRequestContext(envelope, true)
	if requestContext == nil {
		return nil, nil, trustEvaluation{}, requestErr
	}
	trust := s.evaluateTrust(ctx, requestContext, envelope.DecodedPayload)
	keyType, err := s.verifyRequestObjectSignature(ctx, envelope, requestContext, trust)
	if err != nil {
		trust.RequestObjectVerification = &requestObjectVerificationResult{
			Verified: false,
			Error:    err.Error(),
		}
		log.Printf("request object signature verification: %v", err)
	} else if keyType != "" {
		trust.RequestObjectVerification = &requestObjectVerificationResult{Verified: true, KeyType: keyType}
	}
	return envelope, requestContext, trust, requestErr
}

func (s *walletHarnessServer) ensurePresentationRequestTrust(
	trust trustEvaluation,
	requireExternalApproval bool,
	externalApproval bool,
) error {
	// A Request Object the wallet could not validate is refused whatever the
	// Client Identifier Prefix. RFC 9101 Section 6.2: "The signature MUST be
	// validated using a key associated with the client and the algorithm
	// specified in the "alg" Header Parameter."
	if verification := trust.RequestObjectVerification; verification != nil && !verification.Verified {
		if errDescription := strings.TrimSpace(verification.Error); errDescription != "" {
			return fmt.Errorf("%w: request object verification failed: %s", errInvalidRequestObject, errDescription)
		}
		return fmt.Errorf("%w: request object verification failed for Client Identifier Prefix %q", errInvalidRequestObject, trust.ClientIDPrefix)
	}
	if requiresRequestObjectVerification(trust.ClientIDPrefix) && trust.RequestObjectVerification == nil {
		return fmt.Errorf("request object verification is required for Client Identifier Prefix %q", trust.ClientIDPrefix)
	}
	if !trust.TrustedTarget {
		if !s.allowExternal {
			return fmt.Errorf("external verifier requests are disabled by wallet configuration")
		}
		if requireExternalApproval && trust.RequiresExternalAccept && !externalApproval {
			return fmt.Errorf("external verifier trust approval is required")
		}
	}
	return nil
}

func requiresRequestObjectVerification(clientIDPrefix string) bool {
	switch strings.TrimSpace(clientIDPrefix) {
	case "decentralized_identifier", "verifier_attestation", "x509_san_dns", "x509_hash", "openid_federation":
		return true
	default:
		return false
	}
}

func (s *walletHarnessServer) resolveRequestEnvelope(ctx context.Context, req apiResolveRequest) (*resolvedRequestEnvelope, error) {
	requestURI := strings.TrimSpace(req.RequestURI)
	openID4VPURI := strings.TrimSpace(req.OpenID4VP)
	requestJWT := strings.TrimSpace(req.RequestJWT)
	requestID := strings.TrimSpace(req.RequestID)
	requestURIMethod := strings.ToLower(strings.TrimSpace(req.RequestURIMethod))
	requestSource := ""

	uriClientID := strings.TrimSpace(req.ClientID)
	if openID4VPURI != "" {
		parsed, err := parseOpenID4VPURI(openID4VPURI)
		if err != nil {
			return nil, err
		}
		if requestJWT == "" && requestURI == "" && parsed.Parameters != nil {
			return unsignedRequestEnvelope(openID4VPURI, requestID, parsed.Parameters)
		}
		if uriClientID == "" {
			uriClientID = parsed.ClientID
		}
		if requestURIMethod == "" {
			requestURIMethod = parsed.RequestURIMethod
		}
		if requestURI == "" && parsed.RequestURI != "" {
			requestURI = parsed.RequestURI
			requestSource = "openid4vp_uri"
		}
		if requestJWT == "" && parsed.RequestJWT != "" {
			requestJWT = parsed.RequestJWT
			if requestSource == "" {
				requestSource = "openid4vp_uri"
			}
		}
	}
	if requestURIMethod == "" {
		requestURIMethod = "get"
	}
	if requestURIMethod != "get" && requestURIMethod != "post" {
		return nil, fmt.Errorf("request_uri_method %q is not supported", requestURIMethod)
	}
	if requestJWT == "" && requestURI == "" {
		return nil, fmt.Errorf("openid4vp_uri or request_uri or request is required")
	}
	if requestJWT == "" {
		normalizedRequestURI, err := s.validateExternalURL(requestURI)
		if err != nil {
			return nil, fmt.Errorf("request_uri is not allowed: %w", err)
		}
		requestURI = normalizedRequestURI
		fetchedRequestJWT, fetchedRequestID, err := s.fetchRequestObject(ctx, requestURI, requestURIMethod)
		if err != nil {
			return nil, err
		}
		requestJWT = fetchedRequestJWT
		if requestID == "" {
			requestID = fetchedRequestID
		}
		if requestSource == "" {
			requestSource = "request_uri"
		}
	}
	if requestSource == "" {
		requestSource = "request"
	}

	decodedRequest, err := intcrypto.DecodeTokenWithoutValidation(requestJWT)
	if err != nil {
		return nil, fmt.Errorf("decode request object jwt: %w", err)
	}
	// OID4VP Section 5.9.3/5.10.1: request objects MUST use typ "oauth-authz-req+jwt"
	if typHeader := strings.TrimSpace(asString(decodedRequest.Header["typ"])); typHeader != "oauth-authz-req+jwt" {
		return nil, fmt.Errorf("request object typ header must be oauth-authz-req+jwt, got %q", typHeader)
	}
	if requestID == "" {
		requestID = strings.TrimSpace(asString(decodedRequest.Payload["jti"]))
	}
	if requestID == "" {
		sum := sha256.Sum256([]byte(requestJWT))
		requestID = "ext-" + hex.EncodeToString(sum[:12])
	}
	header := make(map[string]interface{}, len(decodedRequest.Header))
	for key, value := range decodedRequest.Header {
		header[key] = value
	}
	payload := make(map[string]interface{}, len(decodedRequest.Payload))
	for key, value := range decodedRequest.Payload {
		payload[key] = value
	}
	return &resolvedRequestEnvelope{
		RequestJWT:       requestJWT,
		RequestURI:       requestURI,
		RequestURIMethod: requestURIMethod,
		RequestID:        requestID,
		URIClientID:      uriClientID,
		DecodedHeader:    header,
		DecodedPayload:   payload,
		RequestURISource: requestSource,
	}, nil
}

// rejectUnsupportedTransactionData enforces OID4VP 1.0 Final Sections 5.1,
// 8.4, and 8.5. ProtocolSoup implements no transaction-data type, so every
// request containing transaction_data is rejected instead of being ignored.
func rejectUnsupportedTransactionData(payload map[string]interface{}) error {
	rawTransactionData, present := payload["transaction_data"]
	if !present {
		return nil
	}
	transactionData, ok := rawTransactionData.([]interface{})
	if !ok || len(transactionData) == 0 {
		return fmt.Errorf("%w: transaction_data must be a non-empty array of base64url-encoded JSON objects", errInvalidTransactionData)
	}
	encodedEntry, ok := transactionData[0].(string)
	if !ok || strings.TrimSpace(encodedEntry) == "" {
		return fmt.Errorf("%w: transaction_data[0] must be a non-empty base64url-encoded string", errInvalidTransactionData)
	}
	decodedEntry, err := base64.RawURLEncoding.DecodeString(encodedEntry)
	if err != nil {
		return fmt.Errorf("%w: transaction_data[0] is not valid base64url: %v", errInvalidTransactionData, err)
	}
	var transactionObject map[string]interface{}
	if err := json.Unmarshal(decodedEntry, &transactionObject); err != nil || transactionObject == nil {
		return fmt.Errorf("%w: transaction_data[0] is not a JSON object", errInvalidTransactionData)
	}
	transactionType, ok := transactionObject["type"].(string)
	if !ok || strings.TrimSpace(transactionType) == "" {
		return fmt.Errorf("%w: transaction_data[0] is missing a valid type", errInvalidTransactionData)
	}
	return fmt.Errorf("%w: transaction data type %q is not supported", errInvalidTransactionData, transactionType)
}

// unsignedRequestEnvelope builds the envelope of a request that carries no
// Request Object: the Authorization Request parameters are the request
// (OID4VP 1.0 Section 5.9.3 shows one under the redirect_uri Client
// Identifier Prefix).
func unsignedRequestEnvelope(authorizationRequestURI string, requestID string, parameters url.Values) (*resolvedRequestEnvelope, error) {
	payload, err := authorizationRequestParameters(parameters)
	if err != nil {
		return nil, err
	}
	if requestID == "" {
		sum := sha256.Sum256([]byte(parameters.Encode()))
		requestID = "ext-" + hex.EncodeToString(sum[:12])
	}
	return &resolvedRequestEnvelope{
		RequestID:               requestID,
		URIClientID:             strings.TrimSpace(asString(payload["client_id"])),
		DecodedPayload:          payload,
		RequestURISource:        "authorization_request_parameters",
		AuthorizationRequestURI: authorizationRequestURI,
	}, nil
}

// jsonAuthorizationRequestParameters names the Authorization Request
// parameters whose value is a JSON object or array. OID4VP 1.0 Section 5.1:
// "In the context of an authorization request according to [RFC6749],
// parameters containing objects are transferred as JSON-serialized strings
// (using the application/x-www-form-urlencoded format as usual for request
// parameters)."
var jsonAuthorizationRequestParameters = map[string]struct{}{
	"dcql_query":       {},
	"client_metadata":  {},
	"transaction_data": {},
	"verifier_info":    {},
}

// authorizationRequestParameters reads the parameters of an unsigned
// Authorization Request from its query. Following RFC 6749 Section 3.1, a
// parameter sent without a value is treated as omitted and a parameter sent
// more than once is refused.
func authorizationRequestParameters(query url.Values) (map[string]interface{}, error) {
	parameters := make(map[string]interface{}, len(query))
	for name, values := range query {
		if len(values) > 1 {
			return nil, fmt.Errorf("authorization request parameter %s is included more than once", name)
		}
		value := values[0]
		if value == "" {
			continue
		}
		if _, isJSON := jsonAuthorizationRequestParameters[name]; !isJSON {
			parameters[name] = value
			continue
		}
		var decoded interface{}
		if err := json.Unmarshal([]byte(value), &decoded); err != nil {
			return nil, fmt.Errorf("authorization request parameter %s is not JSON-serialized: %w", name, err)
		}
		parameters[name] = decoded
	}
	return parameters, nil
}

// openID4VPRequestURI is an Authorization Request handed to the wallet as an
// openid4vp: URI.
type openID4VPRequestURI struct {
	RequestURI       string
	RequestJWT       string
	ClientID         string
	RequestURIMethod string
	// Parameters is the query of a request that carries neither request nor
	// request_uri, and nil otherwise: such a request is not signed and these
	// Authorization Request parameters are the request.
	Parameters url.Values
}

func parseOpenID4VPURI(raw string) (openID4VPRequestURI, error) {
	none := openID4VPRequestURI{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return none, fmt.Errorf("openid4vp_uri is required")
	}
	parsedURI, parseErr := url.Parse(trimmed)
	if parseErr != nil {
		return none, fmt.Errorf("invalid openid4vp_uri: %w", parseErr)
	}
	if !strings.EqualFold(parsedURI.Scheme, "openid4vp") {
		return none, fmt.Errorf("unsupported URI scheme %q expected openid4vp", parsedURI.Scheme)
	}
	query := parsedURI.Query()
	parsed := openID4VPRequestURI{
		RequestURI:       strings.TrimSpace(query.Get("request_uri")),
		RequestJWT:       strings.TrimSpace(query.Get("request")),
		ClientID:         strings.TrimSpace(query.Get("client_id")),
		RequestURIMethod: strings.ToLower(strings.TrimSpace(query.Get("request_uri_method"))),
	}
	if parsed.RequestURI == "" && parsed.RequestJWT == "" {
		// OID4VP 1.0 Section 5.1: "request_uri_method parameter MUST NOT be
		// present if a request_uri parameter is not present."
		if parsed.RequestURIMethod != "" {
			return none, fmt.Errorf("request_uri_method is present in an authorization request that has no request_uri")
		}
		if parsed.ClientID == "" {
			return none, fmt.Errorf("openid4vp_uri must include request_uri, request, or the authorization request parameters")
		}
		parsed.Parameters = query
		return parsed, nil
	}
	if parsed.RequestURIMethod == "" {
		parsed.RequestURIMethod = "get"
	}
	if parsed.RequestURIMethod != "get" && parsed.RequestURIMethod != "post" {
		return none, fmt.Errorf("request_uri_method %q is not supported", parsed.RequestURIMethod)
	}
	return parsed, nil
}

func (s *walletHarnessServer) fetchRequestObject(ctx context.Context, requestURI string, method string) (string, string, error) {
	normalizedRequestURI, err := s.validateOutboundURL(ctx, requestURI)
	if err != nil {
		return "", "", fmt.Errorf("request_uri is not allowed: %w", err)
	}
	requestURI = normalizedRequestURI
	normalizedMethod := strings.ToLower(strings.TrimSpace(method))
	if normalizedMethod == "" {
		normalizedMethod = "get"
	}

	var (
		req         *http.Request
		walletNonce string
	)
	switch normalizedMethod {
	case "get":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, requestURI, nil)
		if err != nil {
			return "", "", fmt.Errorf("request_uri GET build failed: %w", err)
		}
	case "post":
		// OID4VP 1.0 §5.10.2 / RFC 9101: POST request_uri retrieval includes a
		// wallet_nonce that the verifier binds into the returned request object.
		walletNonce = randomValue(32)
		form := url.Values{}
		form.Set("wallet_nonce", walletNonce)
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, requestURI, strings.NewReader(form.Encode()))
		if err != nil {
			return "", "", fmt.Errorf("request_uri POST build failed: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	default:
		return "", "", fmt.Errorf("request_uri_method %q is not supported", method)
	}
	req.Header.Set("Accept", "application/oauth-authz-req+jwt")
	step := protocolStep{Step: "Fetch Request Object", RFCReference: "RFC 9101 Section 5.2.3", Actor: "wallet→verifier"}
	if normalizedMethod == "post" {
		step.RFCReference = "OpenID4VP 1.0 Section 5.10"
	}
	resp, err := s.doHTTP(withProtocolStep(ctx, step), req)
	if err != nil {
		return "", "", fmt.Errorf("request_uri %s failed: %w", strings.ToUpper(normalizedMethod), err)
	}
	defer resp.Body.Close()
	responseBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRequestObjectBytes+1))
	if readErr != nil {
		return "", "", fmt.Errorf("read request_uri response: %w", readErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("request_uri %s returned %d", strings.ToUpper(normalizedMethod), resp.StatusCode)
	}
	if len(responseBytes) > maxRequestObjectBytes {
		return "", "", fmt.Errorf("request_uri %s body is too large", strings.ToUpper(normalizedMethod))
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
	if contentType != "application/oauth-authz-req+jwt" {
		return "", "", fmt.Errorf("request_uri %s returned unsupported Content-Type %q", strings.ToUpper(normalizedMethod), resp.Header.Get("Content-Type"))
	}
	requestJWT := strings.TrimSpace(string(responseBytes))
	if strings.Count(requestJWT, ".") != 2 {
		return "", "", fmt.Errorf("request_uri %s body is not a compact signed JWT", strings.ToUpper(normalizedMethod))
	}
	if walletNonce != "" {
		// OID4VP 1.0 Section 5.10.1: "if the Wallet passed a wallet_nonce in
		// the POST request, the Wallet MUST validate whether the request object
		// contains the respective nonce value in a wallet_nonce claim. If it
		// does not, the Wallet MUST terminate request processing." The
		// signature is verified afterwards, so a claim that only matches here
		// still fails if the object was not signed by the Verifier.
		if err := requireRequestObjectWalletNonce(requestJWT, walletNonce); err != nil {
			return "", "", err
		}
	}
	return requestJWT, "", nil
}

// requireRequestObjectWalletNonce reports an error unless the request object's
// wallet_nonce claim is exactly the nonce the Wallet sent.
func requireRequestObjectWalletNonce(requestJWT string, walletNonce string) error {
	decoded, err := intcrypto.DecodeTokenWithoutValidation(requestJWT)
	if err != nil {
		return fmt.Errorf("decode request object: %w", err)
	}
	got, _ := decoded.Payload["wallet_nonce"].(string)
	if got != walletNonce {
		return fmt.Errorf("request object does not contain the wallet_nonce sent in the request_uri POST (OID4VP 1.0 Section 5.10.1); terminating")
	}
	return nil
}

func (s *walletHarnessServer) evaluateTrust(ctx context.Context, requestContext *resolvedRequestContext, requestPayload map[string]interface{}) trustEvaluation {
	clientIDPrefix := inferClientIDPrefix(requestContext.ClientID, requestPayload)
	trust := trustEvaluation{
		TrustedTarget:          requestContext.Trusted,
		RequiresExternalAccept: !requestContext.Trusted && s.allowExternal,
		AllowExternalVerifiers: s.allowExternal,
		ClientIDPrefix:         clientIDPrefix,
	}
	didWebID := extractDidWebIdentifier(requestContext.ClientID)
	if didWebID != "" {
		resolution := s.resolveDIDWeb(ctx, didWebID)
		trust.DidWeb = &resolution
	}
	return trust
}

func inferClientIDPrefix(clientID string, _ map[string]interface{}) string {
	normalizedClientID := strings.TrimSpace(clientID)
	switch {
	case strings.HasPrefix(normalizedClientID, "verifier_attestation:"):
		return "verifier_attestation"
	case strings.HasPrefix(normalizedClientID, "x509_san_dns:"):
		return "x509_san_dns"
	case strings.HasPrefix(normalizedClientID, "x509_hash:"):
		return "x509_hash"
	case strings.HasPrefix(normalizedClientID, "openid_federation:"):
		return "openid_federation"
	case strings.HasPrefix(normalizedClientID, "decentralized_identifier:"):
		return "decentralized_identifier"
	case strings.HasPrefix(normalizedClientID, "redirect_uri:"):
		return "redirect_uri"
	case strings.HasPrefix(normalizedClientID, "https://"), strings.HasPrefix(normalizedClientID, "http://"):
		// URL-shaped pre-registered identifiers are legitimate without a Client
		// Identifier Prefix (OID4VP 1.0 §5.9.2).
		return "pre-registered"
	default:
		if _, ok := clientIDPrefixShape(normalizedClientID); ok {
			// Syntactically prefixed but unrecognized schemes must be rejected
			// rather than silently falling through to pre-registered.
			return "unknown"
		}
		return "pre-registered"
	}
}

// clientIDPrefixShape reports whether clientID uses a Client Identifier Prefix
// shape (name:value) rather than a bare pre-registered identifier or URL.
func clientIDPrefixShape(clientID string) (string, bool) {
	idx := strings.Index(clientID, ":")
	if idx <= 0 {
		return "", false
	}
	prefix := clientID[:idx]
	if strings.EqualFold(prefix, "http") || strings.EqualFold(prefix, "https") || strings.EqualFold(prefix, "did") {
		return "", false
	}
	for _, r := range prefix {
		isAlphaNum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
		if !isAlphaNum {
			return "", false
		}
	}
	return prefix, true
}

func extractDidWebIdentifier(clientID string) string {
	normalizedClientID := strings.TrimSpace(clientID)
	if strings.HasPrefix(normalizedClientID, "decentralized_identifier:") {
		normalizedClientID = strings.TrimSpace(strings.TrimPrefix(normalizedClientID, "decentralized_identifier:"))
	}
	if strings.HasPrefix(normalizedClientID, "did:web:") {
		return normalizedClientID
	}
	return ""
}

func didWebDocumentURL(did string) (string, error) {
	normalized := strings.TrimSpace(did)
	if !strings.HasPrefix(normalized, "did:web:") {
		return "", fmt.Errorf("unsupported DID %q expected did:web", did)
	}
	identifier := strings.TrimPrefix(normalized, "did:web:")
	if identifier == "" {
		return "", fmt.Errorf("did:web identifier is empty")
	}
	segments := strings.Split(identifier, ":")
	hostSegment, err := url.PathUnescape(strings.TrimSpace(segments[0]))
	if err != nil {
		return "", fmt.Errorf("decode did:web host: %w", err)
	}
	if hostSegment == "" {
		return "", fmt.Errorf("did:web host is empty")
	}
	pathSegments := make([]string, 0, len(segments)-1)
	for _, segment := range segments[1:] {
		decodedSegment, err := url.PathUnescape(strings.TrimSpace(segment))
		if err != nil {
			return "", fmt.Errorf("decode did:web path segment: %w", err)
		}
		if decodedSegment == "" {
			continue
		}
		pathSegments = append(pathSegments, decodedSegment)
	}
	if len(pathSegments) == 0 {
		return "https://" + hostSegment + "/.well-known/did.json", nil
	}
	return "https://" + hostSegment + "/" + strings.Join(pathSegments, "/") + "/did.json", nil
}

func (s *walletHarnessServer) resolveDIDWeb(ctx context.Context, did string) didWebResolutionResult {
	result := didWebResolutionResult{}
	documentURL, err := didWebDocumentURL(did)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	normalizedDocumentURL, err := s.validateExternalURL(documentURL)
	if err != nil {
		result.Error = fmt.Sprintf("validate did:web document URL: %v", err)
		return result
	}
	result.DidDocumentURL = normalizedDocumentURL

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, normalizedDocumentURL, nil)
	if err != nil {
		result.Error = fmt.Sprintf("build did:web request: %v", err)
		return result
	}
	req.Header.Set("Accept", "application/did+json, application/json")
	resp, err := s.doHTTP(withProtocolStep(ctx, protocolStep{
		Step:         "Resolve Verifier DID Document",
		RFCReference: "OpenID4VP 1.0 Section 5.9.3",
		Actor:        "wallet→verifier",
	}), req)
	if err != nil {
		result.Error = fmt.Sprintf("fetch did:web document: %v", err)
		return result
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("did:web document returned %d", resp.StatusCode)
		return result
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(body, &payload); err != nil {
		result.Error = fmt.Sprintf("decode did:web document: %v", err)
		return result
	}
	result.Resolved = true
	result.Document = payload
	result.DocumentID = strings.TrimSpace(asString(payload["id"]))
	result.IDMatches = result.DocumentID == strings.TrimSpace(did)
	authenticationMethods, hasAuth := payload["authentication"].([]interface{})
	assertionMethods, hasAssertion := payload["assertionMethod"].([]interface{})
	verificationMethods, hasVerification := payload["verificationMethod"].([]interface{})
	result.MethodsFound = (hasAuth && len(authenticationMethods) > 0) || (hasAssertion && len(assertionMethods) > 0) || (hasVerification && len(verificationMethods) > 0)
	return result
}

func (s *walletHarnessServer) verifyRequestObjectSignature(
	ctx context.Context,
	envelope *resolvedRequestEnvelope,
	requestContext *resolvedRequestContext,
	trust trustEvaluation,
) (string, error) {
	switch trust.ClientIDPrefix {
	case "redirect_uri":
		if envelope.RequestJWT == "" {
			return "", nil
		}
		// OID4VP 1.0 Section 5.9.3: "Requests using the redirect_uri Client
		// Identifier Prefix cannot be signed because there is no method for
		// the Wallet to obtain a trusted key for verification." A Request
		// Object under this prefix is therefore one whose signature the
		// wallet cannot validate, and RFC 9101 Section 6.2 has it refused.
		return "", fmt.Errorf("a request using the redirect_uri Client Identifier Prefix cannot be signed: the wallet has no trusted key to validate this request object with")
	case "unknown":
		return "", fmt.Errorf("unsupported Client Identifier Prefix")
	case "x509_san_dns":
		return s.verifyX509SANDNSRequestObjectSignature(envelope, requestContext)
	case "x509_hash":
		return s.verifyX509HashRequestObjectSignature(envelope, requestContext)
	case "verifier_attestation":
		return s.verifyVerifierAttestationRequestObjectSignature(envelope, requestContext)
	case "openid_federation":
		return "", fmt.Errorf("the wallet does not yet support Client Identifier Prefix %q", trust.ClientIDPrefix)
	case "decentralized_identifier":
		// Proceed with DID-based verification below
	default:
		return "", fmt.Errorf("unsupported Client Identifier Prefix %q", trust.ClientIDPrefix)
	}
	if trust.DidWeb == nil || !trust.DidWeb.Resolved || trust.DidWeb.Document == nil {
		return "", fmt.Errorf("verifier DID document could not be resolved for signature verification")
	}
	candidates := extractVerificationKeysFromDIDDocument(trust.DidWeb.Document, envelope.DecodedHeader)
	if len(candidates) == 0 {
		return "", fmt.Errorf("no usable verification keys found in verifier DID document")
	}
	var lastErr error
	for _, candidate := range candidates {
		if err := verifyCompactJWTSignature(envelope.RequestJWT, candidate); err == nil {
			return describePublicKeyType(candidate), nil
		} else {
			lastErr = err
		}
	}
	return "", fmt.Errorf("request object signature verification failed: %w", lastErr)
}

func (s *walletHarnessServer) verifyX509SANDNSRequestObjectSignature(
	envelope *resolvedRequestEnvelope,
	requestContext *resolvedRequestContext,
) (string, error) {
	certificates, err := intcrypto.ParseX5CCertificateChain(envelope.DecodedHeader["x5c"])
	if err != nil {
		return "", fmt.Errorf("parse request object x5c header: %w", err)
	}
	leaf, err := intcrypto.ValidateCertificateChainAgainstRoots(certificates, s.verifierX509Roots, time.Now())
	if err != nil {
		return "", fmt.Errorf("validate request object x5c chain: %w", err)
	}
	clientDNSName := stripClientIDPrefix(requestContext.ClientID, "x509_san_dns")
	if clientDNSName == "" {
		return "", fmt.Errorf("x509_san_dns client_id is invalid")
	}
	if strings.Contains(clientDNSName, "/") || strings.Contains(clientDNSName, ":") {
		return "", fmt.Errorf("x509_san_dns client_id %q must be a DNS name", clientDNSName)
	}
	if parsedIP := net.ParseIP(clientDNSName); parsedIP != nil {
		return "", fmt.Errorf("x509_san_dns client_id %q must be a DNS name", clientDNSName)
	}
	if err := leaf.VerifyHostname(clientDNSName); err != nil {
		return "", fmt.Errorf("leaf certificate SAN does not match x509_san_dns client_id %q: %w", clientDNSName, err)
	}
	parsedResponseURI, err := url.Parse(requestContext.ResponseURI)
	if err != nil {
		return "", fmt.Errorf("parse request object response_uri: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(parsedResponseURI.Hostname()), clientDNSName) {
		return "", fmt.Errorf("response_uri host %q does not match x509_san_dns client_id %q", parsedResponseURI.Hostname(), clientDNSName)
	}
	if err := verifyCompactJWTSignature(envelope.RequestJWT, leaf.PublicKey); err != nil {
		return "", fmt.Errorf("request object signature verification failed: %w", err)
	}
	return describePublicKeyType(leaf.PublicKey), nil
}

// verifyX509HashRequestObjectSignature validates a request object signed under
// the x509_hash Client Identifier Prefix (OID4VP 1.0 Section 5.9.3; HAIP 1.0
// Section 5, which mandates x509_hash for encrypted mso_mdoc presentations). The
// client_id is "x509_hash:" + base64url(SHA-256(DER(leaf))); unlike x509_san_dns
// the binding is the leaf certificate's hash rather than a DNS SAN, so there is
// no hostname/response_uri host check here (response_uri trust is enforced by
// the trusted-callback / external-approval checks elsewhere). The x5c chain is
// validated per RFC 5280 and the JWT signature verified against the leaf key.
func (s *walletHarnessServer) verifyX509HashRequestObjectSignature(
	envelope *resolvedRequestEnvelope,
	requestContext *resolvedRequestContext,
) (string, error) {
	certificates, err := intcrypto.ParseX5CCertificateChain(envelope.DecodedHeader["x5c"])
	if err != nil {
		return "", fmt.Errorf("parse request object x5c header: %w", err)
	}
	leaf, err := intcrypto.ValidateCertificateChainAgainstRoots(certificates, s.verifierX509Roots, time.Now())
	if err != nil {
		return "", fmt.Errorf("validate request object x5c chain: %w", err)
	}
	expectedHash := strings.TrimSpace(stripClientIDPrefix(requestContext.ClientID, "x509_hash"))
	if expectedHash == "" {
		return "", fmt.Errorf("x509_hash client_id is missing the certificate hash")
	}
	digest := sha256.Sum256(leaf.Raw)
	computedHash := base64.RawURLEncoding.EncodeToString(digest[:])
	if expectedHash != computedHash {
		return "", fmt.Errorf("leaf certificate hash does not match x509_hash client_id")
	}
	if err := verifyCompactJWTSignature(envelope.RequestJWT, leaf.PublicKey); err != nil {
		return "", fmt.Errorf("request object signature verification failed: %w", err)
	}
	return describePublicKeyType(leaf.PublicKey), nil
}

func (s *walletHarnessServer) verifyVerifierAttestationRequestObjectSignature(
	envelope *resolvedRequestEnvelope,
	requestContext *resolvedRequestContext,
) (string, error) {
	attestationJWT := strings.TrimSpace(asString(envelope.DecodedHeader["jwt"]))
	if attestationJWT == "" {
		return "", fmt.Errorf("verifier_attestation request objects must include a jwt JOSE header")
	}
	decodedAttestation, err := intcrypto.DecodeTokenWithoutValidation(attestationJWT)
	if err != nil {
		return "", fmt.Errorf("decode verifier attestation jwt: %w", err)
	}
	if strings.TrimSpace(asString(decodedAttestation.Header["typ"])) != "verifier-attestation+jwt" {
		return "", fmt.Errorf("verifier attestation typ must be verifier-attestation+jwt")
	}
	issuer := strings.TrimSpace(asString(decodedAttestation.Payload["iss"]))
	if issuer == "" {
		return "", fmt.Errorf("verifier attestation iss claim is required")
	}
	if !s.isTrustedVerifierAttestationIssuer(issuer) {
		return "", fmt.Errorf("verifier attestation issuer %q is not trusted", issuer)
	}
	// OpenID4VP 1.0 Section 12: "exp: REQUIRED. A number representing the
	// time at which the Verifier Attestation JWT expires using the syntax
	// defined in [RFC7519]. The Wallet MUST reject any Verifier Attestation
	// JWT with an expiration time that has passed, subject to allowable clock
	// skew between systems." And: "nbf: OPTIONAL. A number representing the
	// time before which the token MUST NOT be accepted for processing."
	if _, expPresent := decodedAttestation.Payload["exp"]; !expPresent {
		return "", fmt.Errorf("verifier attestation exp claim is required")
	}
	if err := checkJWTValidityPeriod("verifier attestation", decodedAttestation.Payload, attestationClockSkew); err != nil {
		return "", err
	}
	originalClientID := stripClientIDPrefix(requestContext.ClientID, "verifier_attestation")
	if originalClientID == "" {
		return "", fmt.Errorf("verifier_attestation client_id is invalid")
	}
	if strings.TrimSpace(asString(decodedAttestation.Payload["sub"])) != originalClientID {
		return "", fmt.Errorf("verifier attestation sub %q does not match client_id %q", asString(decodedAttestation.Payload["sub"]), originalClientID)
	}
	if err := s.verifyVerifierAttestationJWT(attestationJWT, decodedAttestation, issuer); err != nil {
		return "", err
	}
	redirectURIs := stringSliceFromValue(decodedAttestation.Payload["redirect_uris"])
	if len(redirectURIs) > 0 && !containsExactString(redirectURIs, requestContext.ResponseURI) {
		return "", fmt.Errorf("request response_uri %q is not authorized by verifier attestation redirect_uris", requestContext.ResponseURI)
	}
	requestPublicKey, err := publicKeyFromConfirmationClaim(decodedAttestation.Payload["cnf"])
	if err != nil {
		return "", fmt.Errorf("resolve verifier attestation cnf key: %w", err)
	}
	if err := verifyCompactJWTSignature(envelope.RequestJWT, requestPublicKey); err != nil {
		return "", fmt.Errorf("request object signature verification failed: %w", err)
	}
	return describePublicKeyType(requestPublicKey), nil
}

// verifyVerifierAttestationJWT validates the signature on a Verifier
// Attestation JWT whose iss is one the wallet trusts. OpenID4VP 1.0 Section
// 5.9.3: "The Wallet MUST validate the signature on the Verifier attestation
// JWT. The iss claim value of the Verifier Attestation JWT MUST identify a
// party the Wallet trusts for issuing Verifier Attestation JWTs. If the Wallet
// cannot establish trust, it MUST refuse the request." Section 12 leaves the
// key open: "How the trust is established between Wallet and Issuer and how
// the public key is obtained for validating the attestation's signature is
// out of scope of this specification."
//
// The key is the one the attestation's x5c header certifies (RFC 7515 Section
// 4.1.6). It is the issuer's when the chain validates to a CA the wallet has
// been given for Verifier Attestation issuers, which is not the system pool
// and not the request-signer roots, and the leaf certificate names the host
// of iss. The wallet makes no request to the issuer, and a key that reaches it
// in any other way is not used.
func (s *walletHarnessServer) verifyVerifierAttestationJWT(
	attestationJWT string,
	decodedAttestation *intcrypto.DecodedToken,
	issuer string,
) error {
	if _, ok := decodedAttestation.Header["x5c"]; !ok {
		return fmt.Errorf("verifier attestation carries no x5c header: the wallet has no key of issuer %q to validate it with", issuer)
	}
	if s.verifierAttestationRoots == nil {
		return fmt.Errorf("the wallet holds no trust anchor for Verifier Attestation issuers")
	}
	certificates, err := intcrypto.ParseX5CCertificateChain(decodedAttestation.Header["x5c"])
	if err != nil {
		return fmt.Errorf("parse verifier attestation x5c header: %w", err)
	}
	leaf, err := intcrypto.ValidateCertificateChainAgainstRoots(certificates, s.verifierAttestationRoots, time.Now())
	if err != nil {
		return fmt.Errorf("verifier attestation certificate chain: %w", err)
	}
	parsedIssuer, err := url.Parse(issuer)
	if err != nil || parsedIssuer.Hostname() == "" {
		return fmt.Errorf("verifier attestation issuer %q is not a URL with a host", issuer)
	}
	if err := leaf.VerifyHostname(parsedIssuer.Hostname()); err != nil {
		return fmt.Errorf("verifier attestation certificate does not name the host of issuer %q: %w", issuer, err)
	}
	if err := verifyCompactJWTSignature(attestationJWT, leaf.PublicKey); err != nil {
		return fmt.Errorf("verifier attestation signature verification failed: %w", err)
	}
	return nil
}

func (s *walletHarnessServer) isTrustedVerifierAttestationIssuer(issuer string) bool {
	normalizedIssuer := strings.TrimSpace(issuer)
	if normalizedIssuer == "" {
		return false
	}
	for candidate := range s.trustedVerifierAttestationIssuers {
		if sameURLIdentifier(candidate, normalizedIssuer) {
			return true
		}
	}
	return false
}

func publicKeyFromConfirmationClaim(raw interface{}) (interface{}, error) {
	confirmation, ok := raw.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("cnf claim is required")
	}
	jwkRaw, ok := confirmation["jwk"]
	if !ok {
		return nil, fmt.Errorf("cnf.jwk is required")
	}
	publicJWK, err := jwkFromValue(jwkRaw)
	if err != nil {
		return nil, err
	}
	publicKey, err := publicJWK.ToPublicKey()
	if err != nil {
		return nil, fmt.Errorf("convert cnf.jwk to public key: %w", err)
	}
	return publicKey, nil
}

func jwkFromValue(raw interface{}) (*intcrypto.JWK, error) {
	jwkBytes, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("marshal jwk: %w", err)
	}
	var publicJWK intcrypto.JWK
	if err := json.Unmarshal(jwkBytes, &publicJWK); err != nil {
		return nil, fmt.Errorf("decode jwk: %w", err)
	}
	if strings.TrimSpace(publicJWK.Kty) == "" {
		return nil, fmt.Errorf("jwk kty is required")
	}
	return &publicJWK, nil
}

// The clock skew the wallet allows when it reads the exp and nbf claims of a
// Request Object and of a Verifier Attestation JWT.
const (
	requestClockSkew     = 60 * time.Second
	attestationClockSkew = 30 * time.Second
)

// checkJWTValidityPeriod reports an error when the exp or nbf claim of a JWT
// puts the present outside its validity period, or is not a number. subject
// names the JWT in the error. RFC 7519 Section 4.1.4: "The "exp" (expiration
// time) claim identifies the expiration time on or after which the JWT MUST
// NOT be accepted for processing." Section 4.1.5: "The "nbf" (not before)
// claim identifies the time before which the JWT MUST NOT be accepted for
// processing." Both sections go on: "Implementers MAY provide for some small
// leeway, usually no more than a few minutes, to account for clock skew. Its
// value MUST be a number containing a NumericDate value." skew is that
// leeway. A claim that is absent is not checked: a caller that requires one
// checks that it is there.
func checkJWTValidityPeriod(subject string, claims map[string]interface{}, skew time.Duration) error {
	now := time.Now()
	if raw, present := claims["exp"]; present {
		exp, ok := raw.(float64)
		if !ok {
			return fmt.Errorf("%s exp claim is not a valid number", subject)
		}
		if !time.Unix(int64(exp), 0).After(now.Add(-skew)) {
			return fmt.Errorf("%s has expired (exp=%d)", subject, int64(exp))
		}
	}
	if raw, present := claims["nbf"]; present {
		nbf, ok := raw.(float64)
		if !ok {
			return fmt.Errorf("%s nbf claim is not a valid number", subject)
		}
		if time.Unix(int64(nbf), 0).After(now.Add(skew)) {
			return fmt.Errorf("%s is not yet valid (nbf=%d)", subject, int64(nbf))
		}
	}
	return nil
}

// verifyCompactJWTSignature validates the signature of a compact JWS with key
// and reads no claim. The wallet checks exp and nbf itself, with the clock
// skew it allows (checkJWTValidityPeriod): the parser's own claim validation
// allows none, and reports an expired JWT as a failed signature check.
func verifyCompactJWTSignature(tokenString string, key interface{}) error {
	_, err := jwt.NewParser(jwt.WithoutClaimsValidation()).Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if err := intcrypto.RejectCriticalHeader(token.Header); err != nil {
			return nil, err
		}
		return key, nil
	})
	return err
}

func describePublicKeyType(key interface{}) string {
	switch key.(type) {
	case *rsa.PublicKey:
		return "RSA"
	case *ecdsa.PublicKey:
		return "EC"
	case ed25519.PublicKey:
		return "OKP"
	default:
		return ""
	}
}

func stripClientIDPrefix(clientID string, name string) string {
	prefix := strings.TrimSpace(name)
	normalizedClientID := strings.TrimSpace(clientID)
	if prefix == "" {
		return normalizedClientID
	}
	if !strings.HasPrefix(normalizedClientID, prefix+":") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(normalizedClientID, prefix+":"))
}

func containsExactString(values []string, target string) bool {
	normalizedTarget := strings.TrimSpace(target)
	for _, value := range values {
		if strings.TrimSpace(value) == normalizedTarget {
			return true
		}
	}
	return false
}

func extractVerificationKeysFromDIDDocument(didDocument map[string]interface{}, jwtHeader map[string]interface{}) []interface{} {
	kid, _ := jwtHeader["kid"].(string)
	kid = strings.TrimSpace(kid)

	var methodRefs []interface{}
	if authMethods, ok := didDocument["authentication"].([]interface{}); ok {
		methodRefs = append(methodRefs, authMethods...)
	}
	if assertionMethods, ok := didDocument["assertionMethod"].([]interface{}); ok {
		methodRefs = append(methodRefs, assertionMethods...)
	}
	if verificationMethods, ok := didDocument["verificationMethod"].([]interface{}); ok {
		methodRefs = append(methodRefs, verificationMethods...)
	}

	var keys []interface{}
	for _, methodRef := range methodRefs {
		methodObj, ok := methodRef.(map[string]interface{})
		if !ok {
			if ref, ok := methodRef.(string); ok {
				methodObj = resolveVerificationMethodByID(didDocument, ref)
				if methodObj == nil {
					continue
				}
			} else {
				continue
			}
		}
		methodID := strings.TrimSpace(asString(methodObj["id"]))
		if kid != "" && methodID != "" && methodID != kid && !strings.HasSuffix(methodID, "#"+kid) {
			continue
		}
		key := extractPublicKeyFromMethod(methodObj)
		if key != nil {
			keys = append(keys, key)
		}
	}
	return keys
}

func resolveVerificationMethodByID(didDocument map[string]interface{}, id string) map[string]interface{} {
	methods, _ := didDocument["verificationMethod"].([]interface{})
	for _, method := range methods {
		methodObj, ok := method.(map[string]interface{})
		if !ok {
			continue
		}
		if strings.TrimSpace(asString(methodObj["id"])) == strings.TrimSpace(id) {
			return methodObj
		}
	}
	return nil
}

func extractPublicKeyFromMethod(method map[string]interface{}) interface{} {
	if jwkRaw, ok := method["publicKeyJwk"]; ok {
		jwkBytes, err := json.Marshal(jwkRaw)
		if err != nil {
			return nil
		}
		var jwk intcrypto.JWK
		if err := json.Unmarshal(jwkBytes, &jwk); err != nil {
			return nil
		}
		key, err := jwk.ToPublicKey()
		if err != nil {
			return nil
		}
		return key
	}
	if multibaseRaw, ok := method["publicKeyMultibase"].(string); ok && strings.TrimSpace(multibaseRaw) != "" {
		key, kty, err := vc.DecodeMultibaseMulticodecKey(strings.TrimSpace(multibaseRaw))
		if err != nil {
			log.Printf("publicKeyMultibase decode: %v", err)
			return nil
		}
		_ = kty
		return key
	}
	return nil
}

func summarizeCredential(rawCredential string) *credentialSummary {
	normalized := strings.TrimSpace(rawCredential)
	if normalized == "" {
		return nil
	}
	// mso_mdoc credentials are base64url CBOR, not JWTs. vc.MSOMdocFormat
	// registers mdoc with the shared registry and ParseAnyCredential now
	// parses it successfully, but mdocCredentialSummary remains the richer,
	// wallet-native summary -- it is also what mdocMatchEvidence and
	// mdocAvailableElements are built against elsewhere in this package -- so
	// mdoc is summarized directly from the IssuerSigned structure rather than
	// through the generic parsed.Claims path below. Trying this first, ahead
	// of the registry parse, is deliberate: gating on a successful registry
	// parse instead would silently fall through to the generic path (and its
	// SD-JWT-shaped DisclosureCount/KeyBindingJWT zero values) for any input
	// mdocCredentialSummary can summarize but the registry's hardened decode
	// rejects, which is exactly the fabrication this function exists to
	// avoid. decodeMdocIssuerSignedB64 fails fast on a non-mdoc input (a
	// compact JWT's '.' is not valid base64url), so this costs nothing for
	// the other four formats.
	if mdocSummary := mdocCredentialSummary(normalized); mdocSummary != nil {
		return mdocSummary
	}
	parsed, err := vc.DefaultCredentialFormatRegistry().ParseAnyCredential(normalized)
	if err != nil {
		summary := &credentialSummary{}
		if envelope, parseErr := vc.ParseSDJWTEnvelope(normalized); parseErr == nil {
			summary.IsSDJWT = true
			summary.Format = "dc+sd-jwt"
			summary.DisclosureCount = len(envelope.Disclosures)
			summary.KeyBindingJWT = strings.TrimSpace(envelope.KeyBindingJWT) != ""
		}
		return summary
	}

	claims := parsed.Claims
	// summarizeCredential is only ever called with a wallet's own stored
	// CredentialJWT (see call sites), never a vp_token, so this is always
	// the issued artifact rather than something the holder presented.
	if evidence, evidenceErr := vc.BuildCredentialEvidence(normalized, vc.LifecycleStageIssued); evidenceErr == nil && evidence != nil && evidence.FullClaims != nil {
		claims = evidence.FullClaims
	}

	summary := &credentialSummary{
		Subject:          parsed.Subject,
		IsSDJWT:          parsed.IsSDJWT,
		Format:           parsed.Format,
		VCT:              parsed.VCT,
		Doctype:          parsed.Doctype,
		CredentialTypes:  append([]string{}, parsed.CredentialTypes...),
		DisclosureClaims: append([]string{}, parsed.DisclosureClaims...),
		DisclosureCount:  parsed.DisclosureCount,
		KeyBindingJWT:    parsed.HasKeyBindingJWT,
		Claims:           claims,
	}
	if !parsed.ExpiresAt.IsZero() {
		summary.ExpiresAt = parsed.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return summary
}

func walletCredentialEntries(wallet *walletMaterial) []map[string]interface{} {
	if wallet == nil {
		return nil
	}
	entries := make([]map[string]interface{}, 0)
	if wallet.Credentials == nil {
		return entries
	}
	credentialIDs := make([]string, 0, len(wallet.Credentials))
	for credentialID := range wallet.Credentials {
		credentialIDs = append(credentialIDs, credentialID)
	}
	sort.Strings(credentialIDs)
	for _, credentialID := range credentialIDs {
		record := wallet.Credentials[credentialID]
		summary := summarizeCredential(record.CredentialJWT)
		entry := map[string]interface{}{
			"credential_id":               record.CredentialID,
			"credential_format":           firstNonEmpty(record.Format, summaryFormat(summary)),
			"credential_configuration_id": record.CredentialConfigurationID,
			"vct":                         firstNonEmpty(record.VCT, summaryVCT(summary)),
			"doctype":                     firstNonEmpty(record.Doctype, summaryDoctype(summary)),
			"issued_at":                   record.IssuedAt.UTC().Format(time.RFC3339),
			"updated_at":                  record.UpdatedAt.UTC().Format(time.RFC3339),
			"is_active":                   strings.TrimSpace(wallet.CredentialID) == strings.TrimSpace(record.CredentialID),
			"credential_summary":          summary,
		}
		if record.HolderKeyThumbprint != "" {
			entry["holder_key_thumbprint"] = record.HolderKeyThumbprint
		}
		if record.BatchID != "" {
			entry["batch_id"] = record.BatchID
		}
		entries = append(entries, entry)
	}
	return entries
}

func walletActiveCredential(wallet *walletMaterial, presentedCredential string) walletCredentialMaterial {
	if wallet == nil || wallet.Credentials == nil {
		return walletCredentialMaterial{}
	}
	normalizedPresentedCredential := strings.TrimSpace(presentedCredential)
	if normalizedPresentedCredential != "" {
		for _, record := range wallet.Credentials {
			if strings.TrimSpace(record.CredentialJWT) == normalizedPresentedCredential {
				return record
			}
		}
	}
	if normalizedCredentialID := strings.TrimSpace(wallet.CredentialID); normalizedCredentialID != "" {
		if record, ok := wallet.Credentials[normalizedCredentialID]; ok {
			return record
		}
	}
	var (
		selected walletCredentialMaterial
		found    bool
	)
	for _, record := range wallet.Credentials {
		if !found || record.UpdatedAt.After(selected.UpdatedAt) {
			selected = record
			found = true
		}
	}
	return selected
}

func summaryFormat(summary *credentialSummary) string {
	if summary == nil {
		return ""
	}
	return strings.TrimSpace(summary.Format)
}

func summaryVCT(summary *credentialSummary) string {
	if summary == nil {
		return ""
	}
	return strings.TrimSpace(summary.VCT)
}

func summaryDoctype(summary *credentialSummary) string {
	if summary == nil {
		return ""
	}
	return strings.TrimSpace(summary.Doctype)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		normalized := strings.TrimSpace(value)
		if normalized != "" {
			return normalized
		}
	}
	return ""
}

func dedupeStringList(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	deduped := make([]string, 0, len(values))
	for _, value := range values {
		normalized := strings.TrimSpace(value)
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		deduped = append(deduped, normalized)
	}
	return deduped
}

func normalizeDisclosureClaims(raw []string) []string {
	unique := make(map[string]struct{}, len(raw))
	claims := make([]string, 0, len(raw))
	for _, item := range raw {
		normalized := strings.TrimSpace(item)
		if normalized == "" {
			continue
		}
		if _, exists := unique[normalized]; exists {
			continue
		}
		unique[normalized] = struct{}{}
		claims = append(claims, normalized)
	}
	sort.Strings(claims)
	return claims
}

func (s *walletHarnessServer) handleStepwiseSubmit(respond func(int, interface{}), r *http.Request, req walletSubmitRequest, wallet *walletMaterial) {
	step := strings.TrimSpace(req.Step)
	if step == "" {
		step = "bootstrap"
	}

	switch step {
	case "bootstrap":
		walletKeyID := ""
		if kid, err := walletActiveKeyID(wallet); err == nil {
			walletKeyID = kid
		}
		respond(http.StatusOK, map[string]interface{}{
			"mode":                        "stepwise",
			"step":                        "bootstrap",
			"wallet_subject":              wallet.Subject,
			"wallet_scope":                wallet.ScopeKey,
			"wallet_key_id":               walletKeyID,
			"credential_cached":           strings.TrimSpace(wallet.CredentialJWT) != "",
			"credential_id":               wallet.CredentialID,
			"credential_format":           wallet.CredentialFormat,
			"credential_configuration_id": wallet.CredentialConfigurationID,
		})
		return

	case "issue_credential":
		credentialSource, err := s.ensureWalletCredential(r.Context(), wallet, s.preparePresentationCredentialOptions(r.Context(), credentialSelectionOptions{
			CredentialID:          req.CredentialID,
			CredentialFormat:      req.CredentialFormat,
			CredentialConfigID:    req.CredentialConfigID,
			LookingGlassSessionID: req.LookingGlassSessionID,
		}, wallet, nil))
		if err != nil {
			respond(http.StatusBadGateway, map[string]string{
				"error":             "wallet_submission_failed",
				"error_description": err.Error(),
			})
			return
		}
		respond(http.StatusOK, map[string]interface{}{
			"mode":                        "stepwise",
			"step":                        "issue_credential",
			"wallet_subject":              wallet.Subject,
			"wallet_scope":                wallet.ScopeKey,
			"credential_source":           credentialSource,
			"credential_cached":           strings.TrimSpace(wallet.CredentialJWT) != "",
			"credential_id":               wallet.CredentialID,
			"credential_format":           wallet.CredentialFormat,
			"credential_configuration_id": wallet.CredentialConfigurationID,
		})
		return

	case "build_presentation":
		if req.RequestID == "" || (req.Request == "" && req.OpenID4VP == "") {
			respond(http.StatusBadRequest, map[string]string{
				"error":             "invalid_request",
				"error_description": "request_id and one of request or openid4vp_uri are required for build_presentation",
			})
			return
		}
		envelope, requestContext, trust, err := s.resolveWalletPresentationContext(r.Context(), apiWalletRequest{
			RequestID:  req.RequestID,
			RequestJWT: req.Request,
			OpenID4VP:  req.OpenID4VP,
		})
		if err != nil {
			respond(http.StatusBadRequest, s.refusePresentationRequest(requestContext, trust, err))
			return
		}
		if err := s.ensurePresentationRequestTrust(trust, false, false); err != nil {
			respond(http.StatusBadRequest, presentationRequestError(err))
			return
		}
		buildCredOpts := s.preparePresentationCredentialOptions(r.Context(), credentialSelectionOptions{
			CredentialID:          req.CredentialID,
			CredentialFormat:      req.CredentialFormat,
			CredentialConfigID:    req.CredentialConfigID,
			LookingGlassSessionID: req.LookingGlassSessionID,
		}, wallet, envelope)
		credentialSource, err := s.ensureWalletCredential(r.Context(), wallet, buildCredOpts)
		if err != nil {
			respond(http.StatusBadGateway, map[string]string{
				"error":             "wallet_submission_failed",
				"error_description": err.Error(),
			})
			return
		}
		matchSummary, matchedActiveCredential := ensureWalletMatchesPresentationRequest(wallet, envelope, requestContext)
		if matchSummary.QueryType != "" && !matchSummary.Matched {
			respond(http.StatusBadRequest, map[string]interface{}{
				"error":              "invalid_request",
				"error_description":  "wallet does not have a credential that satisfies the presentation request",
				"credential_matches": matchSummary,
			})
			return
		}
		if matchSummary.QueryType != "" && !matchedActiveCredential {
			respond(http.StatusBadRequest, map[string]interface{}{
				"error":              "invalid_request",
				"error_description":  "wallet could not activate a credential that satisfies the presentation request",
				"credential_matches": matchSummary,
			})
			return
		}
		disclosureClaims, exactDisclosureSelection := resolvePresentationDisclosureClaims(req.DisclosureClaims, requestContext.DCQLQuery)
		presentedCredential, disclosureClaims, err := filterSDJWTDisclosures(wallet.CredentialJWT, disclosureClaims, exactDisclosureSelection)
		if err != nil {
			respond(http.StatusBadRequest, map[string]string{
				"error":             "invalid_request",
				"error_description": err.Error(),
			})
			return
		}
		vpToken, vpFormat, err := s.createVPToken(wallet, requestContext, presentedCredential)
		if err != nil {
			respond(http.StatusInternalServerError, map[string]string{
				"error":             "wallet_submission_failed",
				"error_description": fmt.Sprintf("create vp_token: %v", err),
			})
			return
		}
		var stepLGEvents []walletLifecycleEvent
		if len(disclosureClaims) > 0 {
			stepLGEvents = append(stepLGEvents, newWalletEvent("sd_jwt_disclosure", "SD-JWT Disclosure Selection", map[string]interface{}{
				"selected_claims": disclosureClaims,
				"claim_count":     len(disclosureClaims),
			}))
		}
		stepLGEvents = append(stepLGEvents, s.vpTokenConstructedEvent(wallet, vpFormat))
		respond(http.StatusOK, map[string]interface{}{
			"mode":                        "stepwise",
			"step":                        "build_presentation",
			"request_id":                  requestContext.RequestID,
			"response_mode":               requestContext.ResponseMode,
			"wallet_subject":              wallet.Subject,
			"wallet_scope":                wallet.ScopeKey,
			"credential_source":           credentialSource,
			"credential_matches":          matchSummary,
			"credential_id":               wallet.CredentialID,
			"credential_format":           wallet.CredentialFormat,
			"credential_configuration_id": wallet.CredentialConfigurationID,
			"disclosure_claims":           disclosureClaims,
			"vp_token":                    vpToken,
			"trust":                       trust,
			"_looking_glass_events":       stepLGEvents,
		})
		return

	case "submit_response":
		if req.RequestID == "" || (req.Request == "" && req.OpenID4VP == "") {
			respond(http.StatusBadRequest, map[string]string{
				"error":             "invalid_request",
				"error_description": "request_id and one of request or openid4vp_uri are required for submit_response",
			})
			return
		}
		envelope, requestContext, trust, err := s.resolveWalletPresentationContext(r.Context(), apiWalletRequest{
			RequestID:  req.RequestID,
			RequestJWT: req.Request,
			OpenID4VP:  req.OpenID4VP,
		})
		if err != nil {
			respond(http.StatusBadRequest, s.refusePresentationRequest(requestContext, trust, err))
			return
		}
		if err := s.ensurePresentationRequestTrust(trust, true, req.ApproveExternalTrust); err != nil {
			respond(http.StatusBadRequest, presentationRequestError(err))
			return
		}
		submitCredOpts := s.preparePresentationCredentialOptions(r.Context(), credentialSelectionOptions{
			CredentialID:          req.CredentialID,
			CredentialFormat:      req.CredentialFormat,
			CredentialConfigID:    req.CredentialConfigID,
			LookingGlassSessionID: req.LookingGlassSessionID,
		}, wallet, envelope)
		credentialSource, err := s.ensureWalletCredential(r.Context(), wallet, submitCredOpts)
		if err != nil {
			respond(http.StatusBadGateway, map[string]string{
				"error":             "wallet_submission_failed",
				"error_description": err.Error(),
			})
			return
		}
		matchSummary, matchedActiveCredential := ensureWalletMatchesPresentationRequest(wallet, envelope, requestContext)
		if matchSummary.QueryType != "" && !matchSummary.Matched {
			respond(http.StatusBadRequest, s.refuseForMissingCredential(requestContext, trust, matchSummary))
			return
		}
		if matchSummary.QueryType != "" && !matchedActiveCredential {
			respond(http.StatusBadRequest, map[string]interface{}{
				"error":              "invalid_request",
				"error_description":  "wallet could not activate a credential that satisfies the presentation request",
				"credential_matches": matchSummary,
			})
			return
		}
		vpToken := strings.TrimSpace(req.VPToken)
		disclosureClaims := req.DisclosureClaims
		if vpToken == "" {
			selectedClaims, exactDisclosureSelection := resolvePresentationDisclosureClaims(req.DisclosureClaims, requestContext.DCQLQuery)
			presentedCredential, selectedClaims, err := filterSDJWTDisclosures(wallet.CredentialJWT, selectedClaims, exactDisclosureSelection)
			if err != nil {
				respond(http.StatusBadRequest, map[string]string{
					"error":             "invalid_request",
					"error_description": err.Error(),
				})
				return
			}
			disclosureClaims = selectedClaims
			vpToken, _, err = s.createVPToken(wallet, requestContext, presentedCredential)
			if err != nil {
				respond(http.StatusInternalServerError, map[string]string{
					"error":             "wallet_submission_failed",
					"error_description": fmt.Sprintf("create vp_token: %v", err),
				})
				return
			}
		}
		var submitLGEvents []walletLifecycleEvent
		upstreamStatus, upstreamBody, instance, err := s.presentToVerifier(r.Context(), wallet, requestContext, vpToken, req.LookingGlassSessionID)
		if err != nil {
			failure := map[string]interface{}{
				"error":             "wallet_submission_failed",
				"error_description": err.Error(),
			}
			instance.addTo(failure)
			respond(http.StatusBadGateway, failure)
			return
		}
		submitLGEvents = append(submitLGEvents, newWalletEvent("submission_result", "Submitted to Verifier", map[string]interface{}{
			"upstream_status": upstreamStatus,
			"response_uri":    requestContext.ResponseURI,
			"response_mode":   requestContext.ResponseMode,
		}))
		submitLGEvents = append(submitLGEvents, instance.Events...)
		presentResponse := map[string]interface{}{
			"mode":                        "stepwise",
			"step":                        "submit_response",
			"request_id":                  requestContext.RequestID,
			"response_mode":               requestContext.ResponseMode,
			"response_uri":                requestContext.ResponseURI,
			"wallet_subject":              wallet.Subject,
			"wallet_scope":                wallet.ScopeKey,
			"credential_source":           credentialSource,
			"credential_matches":          matchSummary,
			"credential_id":               instance.Presented.CredentialID,
			"credential_format":           instance.Presented.Format,
			"credential_configuration_id": instance.Presented.CredentialConfigurationID,
			"disclosure_claims":           disclosureClaims,
			"upstream_status":             upstreamStatus,
			"upstream_body":               upstreamBody,
			"external_trust_approved":     req.ApproveExternalTrust,
			"trust":                       trust,
			"_looking_glass_events":       submitLGEvents,
		}
		instance.addTo(presentResponse)
		s.addVerifierRedirect(wallet, presentResponse, upstreamBody, submitLGEvents)
		respond(upstreamStatus, presentResponse)
		return

	default:
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": fmt.Sprintf("unsupported step %q", step),
		})
		return
	}
}

func (s *walletHarnessServer) ensureWalletCredential(
	ctx context.Context,
	wallet *walletMaterial,
	options credentialSelectionOptions,
) (string, error) {
	if wallet == nil {
		return "", fmt.Errorf("wallet context is required")
	}
	if wallet.Credentials == nil {
		wallet.Credentials = make(map[string]walletCredentialMaterial)
	}

	credentialSource := ""
	if normalizedCredentialID := strings.TrimSpace(options.CredentialID); normalizedCredentialID != "" {
		if selectedCredential, ok := wallet.Credentials[normalizedCredentialID]; ok {
			activateWalletCredential(wallet, selectedCredential)
		}
	}
	// The active credential stays when it already is of the requested
	// configuration and format, so a request does not move the wallet from
	// one copy of a batch to another.
	if strings.TrimSpace(options.CredentialID) == "" && walletCredentialSelectionMismatch(wallet, options.CredentialConfigID, options.CredentialFormat) {
		if selectedCredential, ok := selectWalletCredential(wallet, options.CredentialConfigID, options.CredentialFormat); ok {
			activateWalletCredential(wallet, selectedCredential)
		}
	}

	selectionMismatch := walletCredentialSelectionMismatch(wallet, options.CredentialConfigID, options.CredentialFormat)
	needsCredentialBootstrap := strings.TrimSpace(wallet.CredentialJWT) == "" || selectionMismatch
	needsCredentialRefresh := false
	if !needsCredentialBootstrap {
		refreshRequired, err := credentialRefreshRequired(wallet.CredentialJWT, 90*time.Second)
		if err != nil {
			needsCredentialRefresh = true
			log.Printf("wallet harness: credential pre-check failed for subject %q, refreshing via oid4vci (%v)", wallet.Subject, err)
		} else if refreshRequired {
			needsCredentialRefresh = true
		}
	}

	if needsCredentialBootstrap || needsCredentialRefresh {
		autoIssuedCredential, err := s.issueCredentialForWallet(ctx, wallet, options)
		if err != nil {
			return "", fmt.Errorf("issue credential via oid4vci: %w", err)
		}
		if err := s.bindCredential(wallet, autoIssuedCredential.CredentialJWT, autoIssuedCredential.CredentialConfigID, autoIssuedCredential.CredentialFormat); err != nil {
			return "", fmt.Errorf("bind auto-issued credential: %w", err)
		}
		if err := s.notifyCredentialAccepted(ctx, autoIssuedCredential, options.LookingGlassSessionID); err != nil {
			log.Printf("wallet harness: credential notification failed after issuance for subject %q: %v", wallet.Subject, err)
		}
		if needsCredentialBootstrap {
			credentialSource = "auto_issued_oid4vci"
		} else {
			credentialSource = "auto_refreshed_oid4vci"
		}
	}
	if credentialSource == "" {
		credentialSource = "cached_wallet_store"
	}
	if strings.TrimSpace(wallet.CredentialJWT) == "" {
		return "", fmt.Errorf("wallet credential is unavailable after bootstrap")
	}
	return credentialSource, nil
}

func walletCredentialSelectionMismatch(wallet *walletMaterial, credentialConfigID string, credentialFormat string) bool {
	if wallet == nil {
		return false
	}
	expectedCredentialConfigID := strings.TrimSpace(credentialConfigID)
	expectedCredentialFormat := strings.TrimSpace(credentialFormat)
	if expectedCredentialConfigID == "" && expectedCredentialFormat == "" {
		return false
	}
	activeCredentialJWT := strings.TrimSpace(wallet.CredentialJWT)
	if activeCredentialJWT == "" {
		return true
	}
	activeCredentialConfigID := strings.TrimSpace(wallet.CredentialConfigurationID)
	activeCredentialFormat := strings.TrimSpace(wallet.CredentialFormat)
	if activeCredentialFormat == "" {
		activeCredentialFormat = summaryFormat(summarizeCredential(activeCredentialJWT))
	}
	if expectedCredentialConfigID != "" && activeCredentialConfigID != expectedCredentialConfigID {
		return true
	}
	if expectedCredentialFormat != "" && activeCredentialFormat != expectedCredentialFormat {
		return true
	}
	return false
}

func selectWalletCredential(wallet *walletMaterial, credentialConfigID string, credentialFormat string) (walletCredentialMaterial, bool) {
	if wallet == nil || wallet.Credentials == nil {
		return walletCredentialMaterial{}, false
	}
	normalizedConfigID := strings.TrimSpace(credentialConfigID)
	normalizedFormat := strings.TrimSpace(credentialFormat)
	if normalizedConfigID == "" && normalizedFormat == "" {
		return walletCredentialMaterial{}, false
	}
	var (
		selected walletCredentialMaterial
		found    bool
	)
	for _, record := range wallet.Credentials {
		if normalizedConfigID != "" && strings.TrimSpace(record.CredentialConfigurationID) != normalizedConfigID {
			continue
		}
		if normalizedFormat != "" && strings.TrimSpace(record.Format) != normalizedFormat {
			continue
		}
		// Two records stored in the same clock tick are ordered by id, so the
		// choice never depends on map iteration order.
		if !found || record.UpdatedAt.After(selected.UpdatedAt) ||
			(record.UpdatedAt.Equal(selected.UpdatedAt) && record.CredentialID < selected.CredentialID) {
			selected = record
			found = true
		}
	}
	return selected, found
}

func activateWalletCredential(wallet *walletMaterial, selected walletCredentialMaterial) {
	if wallet == nil {
		return
	}
	wallet.CredentialJWT = strings.TrimSpace(selected.CredentialJWT)
	wallet.CredentialID = strings.TrimSpace(selected.CredentialID)
	wallet.CredentialFormat = strings.TrimSpace(selected.Format)
	wallet.CredentialConfigurationID = strings.TrimSpace(selected.CredentialConfigurationID)
}

func filterSDJWTDisclosures(rawCredential string, requestedClaims []string, exactSelection bool) (string, []string, error) {
	normalized := strings.TrimSpace(rawCredential)
	if normalized == "" {
		return "", nil, fmt.Errorf("wallet credential is required")
	}
	envelope, err := vc.ParseSDJWTEnvelope(normalized)
	if err != nil {
		// Non SD-JWT formats are presented as-is.
		return normalized, nil, nil
	}
	if len(envelope.Disclosures) == 0 {
		return normalized, nil, nil
	}

	selectedDisclosures := make([]string, 0, len(envelope.Disclosures))
	selectedClaims := make([]string, 0, len(envelope.Disclosures))
	requestedSet := make(map[string]struct{}, len(requestedClaims))
	for _, claimName := range normalizeDisclosureClaims(requestedClaims) {
		requestedSet[claimName] = struct{}{}
	}
	// exactSelection (DCQL-driven or explicit UI selection): an empty claim set
	// means disclose no optional claims. Legacy callers without DCQL keep the
	// disclose-all-when-empty behavior.
	if exactSelection && len(requestedSet) == 0 {
		return vc.BuildSDJWTSerialization(envelope.IssuerSignedJWT, nil, envelope.KeyBindingJWT), nil, nil
	}

	for _, disclosure := range envelope.Disclosures {
		decodedDisclosure, err := vc.DecodeSDJWTDisclosure(disclosure)
		if err != nil {
			return "", nil, fmt.Errorf("decode sd-jwt disclosure: %w", err)
		}
		claimName := strings.TrimSpace(decodedDisclosure.ClaimName)
		if len(requestedSet) > 0 {
			if _, ok := requestedSet[claimName]; !ok {
				continue
			}
		}
		selectedDisclosures = append(selectedDisclosures, strings.TrimSpace(disclosure))
		selectedClaims = append(selectedClaims, claimName)
	}
	if len(requestedSet) > 0 && len(selectedDisclosures) == 0 {
		return "", nil, fmt.Errorf("none of the requested disclosure_claims are available in the credential")
	}
	sort.Strings(selectedClaims)
	return vc.BuildSDJWTSerialization(envelope.IssuerSignedJWT, selectedDisclosures, envelope.KeyBindingJWT), selectedClaims, nil
}

// resolvePresentationDisclosureClaims chooses SD-JWT disclosure names for a
// presentation. Explicit request claims win; otherwise DCQL required claim
// paths drive an exact selection (empty claims => disclose none).
func resolvePresentationDisclosureClaims(requested []string, dcqlQuery string) (claims []string, exactSelection bool) {
	normalized := normalizeDisclosureClaims(requested)
	if len(normalized) > 0 {
		return normalized, true
	}
	if strings.TrimSpace(dcqlQuery) == "" {
		return nil, false
	}
	return disclosureClaimsFromDCQL(dcqlQuery), true
}

func disclosureClaimsFromDCQL(dcqlQuery string) []string {
	requirements := vc.ParseDCQLCredentialRequirements(dcqlQuery)
	claims := make([]string, 0)
	for _, requirement := range requirements {
		format := strings.TrimSpace(requirement.Format)
		if format != "" && !strings.EqualFold(format, "dc+sd-jwt") && !strings.EqualFold(format, "vc+sd-jwt") {
			continue
		}
		for _, path := range requirement.RequiredClaimPaths {
			trimmed := strings.TrimSpace(path)
			if trimmed == "" {
				continue
			}
			claims = append(claims, trimmed)
			if parts := strings.Split(trimmed, "."); len(parts) > 1 {
				claims = append(claims, parts[len(parts)-1])
			}
		}
	}
	return normalizeDisclosureClaims(claims)
}

// wrapDCQLKeyedVPToken builds the OID4VP 1.0 DCQL vp_token object keyed by
// credential query id. Only matchedQueryIDs receive the presentation — never
// every same-format Credential Query (OID4VP §8.1 / optional credential_sets:
// an unmatchable optional entry must not appear as a second vp_token key).
func wrapDCQLKeyedVPToken(
	dcqlQuery string,
	presentation string,
	credentialFormat string,
	matchedQueryIDs map[string]bool,
) (string, error) {
	presentation = strings.TrimSpace(presentation)
	if presentation == "" {
		return "", fmt.Errorf("presentation is required")
	}
	requirements := vc.ParseDCQLCredentialRequirements(dcqlQuery)
	if len(requirements) == 0 {
		return "", fmt.Errorf("the request has no Credential Query to key the vp_token by (OpenID4VP 1.0 Section 8.1)")
	}
	// OID4VP 1.0 Section 8.1: "Each Presentation is represented as a string
	// or object, depending on the format as defined in Appendix B." An ldp_vc
	// Presentation is a JSON object; every other format here is a string.
	var entry interface{} = presentation
	if credentialFormat == "ldp_vc" {
		var presentationObject map[string]interface{}
		if err := json.Unmarshal([]byte(presentation), &presentationObject); err != nil {
			return "", fmt.Errorf("ldp_vc presentation is not a JSON object: %w", err)
		}
		entry = json.RawMessage(presentation)
	}
	vpToken := make(map[string][]interface{})
	for _, requirement := range requirements {
		queryID := strings.TrimSpace(requirement.ID)
		if queryID == "" {
			return "", fmt.Errorf("DCQL credential query is missing id")
		}
		if len(matchedQueryIDs) > 0 {
			if !matchedQueryIDs[queryID] {
				continue
			}
		} else {
			// No match set supplied: keep a single format-compatible key only.
			reqFormat := strings.TrimSpace(requirement.Format)
			if reqFormat != "" && credentialFormat != "" && !strings.EqualFold(reqFormat, credentialFormat) {
				continue
			}
			if len(vpToken) > 0 {
				continue
			}
		}
		vpToken[queryID] = []interface{}{entry}
	}
	if len(vpToken) == 0 {
		return "", fmt.Errorf("presentation does not satisfy any DCQL credential query")
	}
	encoded, err := json.Marshal(vpToken)
	if err != nil {
		return "", fmt.Errorf("encode DCQL vp_token: %w", err)
	}
	return string(encoded), nil
}

func extractVerifierRedirectURI(upstreamBody interface{}) string {
	payload, ok := upstreamBody.(map[string]interface{})
	if !ok || payload == nil {
		return ""
	}
	return strings.TrimSpace(asString(payload["redirect_uri"]))
}

// verifierRedirectPath is the wallet route that redirects the user agent to
// a held redirect_uri; the handle follows it.
const verifierRedirectPath = "/api/redirect/"

// addVerifierRedirect acts on the redirect_uri a Response Endpoint returned.
// OpenID4VP 1.0 Section 8.2: "When this parameter is present the Wallet MUST
// redirect the user agent to this URI." The wallet does so with an HTTP
// redirect of its own. It holds the URI in the wallet session and returns
// wallet_redirect_path, which the user agent requests and
// handleVerifierRedirect answers with 303 and the URI in Location. The URI
// is also returned as redirect_uri, as it was received. A value that is not
// an absolute URI is not one a user agent can be redirected to: the response
// names the reason in redirect_uri_not_followed. Either outcome is a Looking
// Glass event.
func (s *walletHarnessServer) addVerifierRedirect(wallet *walletMaterial, response map[string]interface{}, upstreamBody interface{}, events []walletLifecycleEvent) {
	redirectURI := extractVerifierRedirectURI(upstreamBody)
	if redirectURI == "" {
		return
	}
	title := "Verifier Redirect"
	data := map[string]interface{}{
		"redirect_uri":  redirectURI,
		"rfc_reference": "OpenID4VP 1.0 Section 8.2",
	}
	if err := requireAbsoluteURI(redirectURI); err != nil {
		title = "Verifier Redirect Not Followed"
		response["redirect_uri_not_followed"] = err.Error()
		data["not_followed"] = err.Error()
	} else {
		redirectPath := verifierRedirectPath + s.holdVerifierRedirect(wallet, redirectURI)
		response["redirect_uri"] = redirectURI
		response["wallet_redirect_path"] = redirectPath
		data["wallet_redirect_path"] = redirectPath
		data["wallet_redirect_status"] = http.StatusSeeOther
	}
	response["_looking_glass_events"] = append(events, newWalletEvent("verifier_redirect", title, data))
}

// requireAbsoluteURI reports why raw is not a URI a user agent can be
// redirected to. OpenID4VP 1.0 Section 8.2 defines redirect_uri as an
// absolute URI (RFC 3986 Section 4.3) that the Verifier chooses, so the
// wallet refuses only a value that does not parse as a URI or has no scheme.
// It does not judge the scheme, host or userinfo: the user agent opens the
// URI from the End-User's own network and decides what it will open.
func requireAbsoluteURI(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid redirect_uri: %w", err)
	}
	if parsed.Scheme == "" {
		return fmt.Errorf("redirect_uri is not an absolute URI (RFC 3986 Section 4.3)")
	}
	return nil
}

// holdVerifierRedirect keeps uri in the wallet session and returns the
// handle it is answered at. A session holds one: the redirect of its latest
// presentation.
func (s *walletHarnessServer) holdVerifierRedirect(wallet *walletMaterial, uri string) string {
	handle := randomValue(32)
	s.mu.Lock()
	wallet.PendingRedirect = &verifierRedirect{Handle: handle, URI: uri}
	s.mu.Unlock()
	return handle
}

// takeVerifierRedirect returns the URI held under handle and stops holding
// it, so a handle is answered once.
func (s *walletHarnessServer) takeVerifierRedirect(handle string) (string, bool) {
	if handle == "" {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredWalletsLocked(time.Now().UTC())
	for _, wallet := range s.wallets {
		if wallet == nil || wallet.PendingRedirect == nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(wallet.PendingRedirect.Handle), []byte(handle)) == 1 {
			uri := wallet.PendingRedirect.URI
			wallet.PendingRedirect = nil
			return uri, true
		}
	}
	return "", false
}

// handleVerifierRedirect redirects the user agent to the redirect_uri a
// Response Endpoint returned (OpenID4VP 1.0 Section 8.2). It answers 303 See
// Other with the URI in Location, whatever the URI's scheme: the user agent
// decides what it opens, and no script of the wallet's page navigates to a
// URI a Verifier chose. The answer has no body.
func (s *walletHarnessServer) handleVerifierRedirect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	uri, held := s.takeVerifierRedirect(r.PathValue("handle"))
	if !held {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error":             "not_found",
			"error_description": "no verifier redirect is held under this handle; a handle is answered once",
		})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Location", locationFieldValue(uri))
	w.WriteHeader(http.StatusSeeOther)
}

// locationFieldValue is uri as a Location field value: every byte that
// cannot appear in a URI or a field value (a space, a control character, a
// byte outside ASCII) is percent-encoded, and nothing else changes.
func locationFieldValue(uri string) string {
	var value strings.Builder
	for i := 0; i < len(uri); i++ {
		if b := uri[i]; b <= 0x20 || b >= 0x7f {
			fmt.Fprintf(&value, "%%%02X", b)
		} else {
			value.WriteByte(b)
		}
	}
	return value.String()
}

// preparePresentationCredentialOptions decides which Credential a request is
// answered with when the caller named neither a format nor a configuration.
// A Credential the wallet holds comes first: the one the caller named by id,
// otherwise one that satisfies the request's query. Only when the wallet
// holds none is a format and configuration inferred from the VP request, for
// the wallet to obtain from its own issuer. A configuration the caller names
// is the one the wallet asks for, whether or not it can obtain it: missing
// attestation material, or key_storage that does not satisfy
// key_attestations_required, is reported, not answered with another
// configuration.
func (s *walletHarnessServer) preparePresentationCredentialOptions(
	ctx context.Context,
	options credentialSelectionOptions,
	wallet *walletMaterial,
	envelope *resolvedRequestEnvelope,
) credentialSelectionOptions {
	options.CredentialConfigID = strings.TrimSpace(options.CredentialConfigID)
	options.CredentialFormat = strings.TrimSpace(options.CredentialFormat)
	options.CredentialID = strings.TrimSpace(options.CredentialID)
	options.LookingGlassSessionID = strings.TrimSpace(options.LookingGlassSessionID)
	if options.CredentialFormat == "" && options.CredentialConfigID == "" {
		if held, ok := heldCredentialForRequest(wallet, options.CredentialID, envelope); ok {
			options.CredentialID = strings.TrimSpace(held.CredentialID)
			options.CredentialFormat = strings.TrimSpace(held.Format)
			options.CredentialConfigID = strings.TrimSpace(held.CredentialConfigurationID)
			return options
		}
		inferredFormat, inferredConfigID := s.inferCredentialSelection(ctx, envelope, options.LookingGlassSessionID)
		if inferredFormat != "" {
			options.CredentialFormat = inferredFormat
			options.CredentialConfigID = inferredConfigID
		}
	}
	return options
}

// heldCredentialForRequest returns the Credential the wallet already holds
// for a request: the one named by credentialID, otherwise one that satisfies
// the request's query. Among several that do, the active Credential is kept,
// then the most recently stored, then the lowest id, so the choice never
// depends on map iteration order.
func heldCredentialForRequest(wallet *walletMaterial, credentialID string, envelope *resolvedRequestEnvelope) (walletCredentialMaterial, bool) {
	if wallet == nil || len(wallet.Credentials) == 0 {
		return walletCredentialMaterial{}, false
	}
	if credentialID != "" {
		held, ok := wallet.Credentials[credentialID]
		return held, ok
	}
	if envelope == nil || envelope.DecodedPayload == nil {
		return walletCredentialMaterial{}, false
	}
	query, _, err := requestedDCQLQuery(envelope.DecodedPayload)
	if err != nil {
		return walletCredentialMaterial{}, false
	}
	matched, _ := matchWalletCredentialsToDCQL(wallet.Credentials, query)
	var (
		selected walletCredentialMaterial
		found    bool
	)
	for _, candidate := range matched {
		if strings.TrimSpace(candidate.CredentialID) == strings.TrimSpace(wallet.CredentialID) {
			return candidate, true
		}
		if !found || candidate.UpdatedAt.After(selected.UpdatedAt) ||
			(candidate.UpdatedAt.Equal(selected.UpdatedAt) && candidate.CredentialID < selected.CredentialID) {
			selected = candidate
			found = true
		}
	}
	return selected, found
}

// inferCredentialQueryFromVPRequest returns the Credential Format a request
// asks for: the format of its first Credential Query that names one, together
// with that query, otherwise the first OpenID4VP format the Verifier's
// vp_formats_supported names.
func inferCredentialQueryFromVPRequest(envelope *resolvedRequestEnvelope) (string, *vc.DCQLCredentialRequirement) {
	if envelope == nil || envelope.DecodedPayload == nil {
		return "", nil
	}

	if query, _, err := requestedDCQLQuery(envelope.DecodedPayload); err == nil {
		for _, requirement := range vc.ParseDCQLCredentialRequirements(query) {
			if requirement.Format != "" {
				return requirement.Format, &requirement
			}
		}
	}

	if clientMetadata, ok := envelope.DecodedPayload["client_metadata"].(map[string]interface{}); ok {
		if vpFormats, ok := clientMetadata["vp_formats_supported"].(map[string]interface{}); ok {
			for _, candidate := range []string{"dc+sd-jwt", "jwt_vc_json", "ldp_vc"} {
				if _, supported := vpFormats[candidate]; supported {
					return candidate, nil
				}
			}
		}
	}
	return "", nil
}

// inferCredentialSelection names the format a request asks for and the
// Credential Configuration of the wallet's own issuer that can answer it. The
// configuration is empty when the issuer's metadata cannot be read or
// advertises none that satisfies the request; issuance for the format alone
// then reports what is wrong.
func (s *walletHarnessServer) inferCredentialSelection(ctx context.Context, envelope *resolvedRequestEnvelope, lookingGlassSessionID string) (string, string) {
	format, query := inferCredentialQueryFromVPRequest(envelope)
	if format == "" {
		return "", ""
	}
	configurations, err := s.ownIssuerCredentialConfigurations(ctx, lookingGlassSessionID)
	if err != nil {
		return format, ""
	}
	configurationID, _ := selectCredentialConfiguration(configurations, format, query, s.haipIssuanceEnabled())
	return format, configurationID
}

// selectCredentialConfiguration picks, from the Credential Configurations an
// issuer advertises (OID4VCI 1.0 Section 12.2.4), the one the wallet obtains
// when no configuration was named: one in the requested format whose type
// is one the Credential Query asks for. An SD-JWT VC configuration is compared
// by vct (OID4VCI 1.0 Appendix A.3.2) with the query's vct_values (OID4VP 1.0
// Appendix B.3.5), an mdoc configuration by doctype (Appendix A.2.2) with
// doctype_value (Appendix B.2.3). The W3C formats are compared by format
// alone: type_values holds expanded types, and issuer metadata does not.
//
// Among those, a wallet that has attestation material prefers a configuration
// that requires a key attestation, and a wallet without it prefers one that
// does not; the lowest configuration id then decides.
func selectCredentialConfiguration(
	configurations map[string]interface{},
	format string,
	query *vc.DCQLCredentialRequirement,
	attested bool,
) (string, map[string]interface{}) {
	configurationIDs := make([]string, 0, len(configurations))
	for configurationID := range configurations {
		configurationIDs = append(configurationIDs, configurationID)
	}
	sort.Strings(configurationIDs)
	var (
		selectedID            string
		selectedConfiguration map[string]interface{}
	)
	for _, configurationID := range configurationIDs {
		configuration, _ := configurations[configurationID].(map[string]interface{})
		if strings.TrimSpace(asString(configuration["format"])) != format {
			continue
		}
		if query != nil {
			if len(query.VCTValues) > 0 && format == "dc+sd-jwt" && !containsExactString(query.VCTValues, asString(configuration["vct"])) {
				continue
			}
			if len(query.DoctypeValues) > 0 && format == credentialFormatMsoMdoc && !containsExactString(query.DoctypeValues, asString(configuration["doctype"])) {
				continue
			}
		}
		if configurationRequiresKeyAttestation(configuration) == attested {
			return configurationID, configuration
		}
		if selectedID == "" {
			selectedID, selectedConfiguration = configurationID, configuration
		}
	}
	return selectedID, selectedConfiguration
}

// matchWalletCredentialsToDCQL reports which stored wallet credentials are
// eligible to be presented for a DCQL query. This wallet harness presents
// exactly one credential per request/response (see createVPToken, which
// takes a single presentedCredentialJWT and never combines credentials into
// one vp_token), so:
//
//   - Without credential_sets (OID4VP 1.0 Section 6.1 credential_sets is
//     absent): a credential is eligible if it satisfies at least one
//     Credential Query in the DCQL query, exactly as before credential_sets
//     support existed. (A DCQL query with more than one Credential Query and
//     no credential_sets technically requires all of them per Section 6.4.2,
//     but presenting all of them at once is the pre-existing architectural
//     limit this function has always had; that is unrelated to credential_sets
//     and out of scope here.)
//   - With credential_sets present: a credential is only eligible if
//     presenting it ALONE would satisfy the whole query -- every
//     unconditionally-required Credential Query (one not referenced by any
//     credential_sets option) plus vc.EvaluateCredentialSets. This can only
//     ever be true for a credential_sets option of size one; a required
//     option needing two or more distinct Credential Query ids together is
//     structurally unsatisfiable by this single-credential wallet, and is
//     reported via reasons rather than silently claimed as a match.
func matchWalletCredentialsToDCQL(credentials map[string]walletCredentialMaterial, dcqlQueryRaw string) ([]walletCredentialMaterial, []string) {
	query := vc.ParseDCQLQuery(dcqlQueryRaw)
	requirements := query.Credentials
	if len(requirements) == 0 {
		return nil, nil
	}
	referencedByCredentialSets := vc.CredentialIDsReferencedByCredentialSets(query)

	var matched []walletCredentialMaterial
	var reasons []string
	for credID, cred := range credentials {
		matchedRequirementIDs, credReasons := matchedDCQLRequirementIDsForCredential(credID, cred, requirements)
		reasons = append(reasons, credReasons...)
		if len(matchedRequirementIDs) == 0 {
			continue
		}
		if len(query.CredentialSets) == 0 {
			matched = append(matched, cred)
			continue
		}
		eligible := true
		for _, requirement := range requirements {
			id := strings.TrimSpace(requirement.ID)
			if referencedByCredentialSets[id] {
				continue
			}
			if !matchedRequirementIDs[id] {
				eligible = false
				break
			}
		}
		if eligible {
			if satisfied, _ := vc.EvaluateCredentialSets(query, matchedRequirementIDs); !satisfied {
				eligible = false
			}
		}
		if !eligible {
			reasons = append(reasons, fmt.Sprintf("credential %s: cannot alone satisfy the requested credential_sets combination(s); this wallet presents one credential per request", credID))
			continue
		}
		matched = append(matched, cred)
	}
	sort.Slice(matched, func(i, j int) bool {
		return matched[i].UpdatedAt.After(matched[j].UpdatedAt)
	})
	return matched, reasons
}

// matchedDCQLRequirementIDsForCredential evaluates a single stored wallet
// credential against every Credential Query in a DCQL query's `credentials`
// array (mso_mdoc and JWT/SD-JWT credentials use different DCQL matchers,
// mirroring the two branches matchWalletCredentialsToDCQL had before it
// needed per-requirement-id granularity for credential_sets) and returns the
// set of Credential Query `id`s the credential individually satisfies.
func matchedDCQLRequirementIDsForCredential(credID string, cred walletCredentialMaterial, requirements []vc.DCQLCredentialRequirement) (map[string]bool, []string) {
	matchedIDs := make(map[string]bool, len(requirements))
	var reasons []string
	// mso_mdoc credentials are base64url CBOR (not a JWT/SD-JWT), so they take
	// the mdoc DCQL matcher (doctype + [namespace, elementIdentifier] paths)
	// rather than vc.BuildCredentialEvidence. vc.MSOMdocFormat means
	// BuildCredentialEvidence now parses mdoc successfully rather than
	// failing, but its CredentialEvidence.FullClaims is still the flat
	// JWT/SD-JWT claim shape, not [namespace, elementIdentifier] paths --
	// the wrong shape for vc.RequirementMatchesMdoc below, so mdoc still
	// needs this separate branch even though the parse no longer fails.
	if strings.EqualFold(strings.TrimSpace(cred.Format), credentialFormatMsoMdoc) {
		mdocEvidence, err := mdocMatchEvidence(cred)
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("credential %s: %v", credID, err))
			return matchedIDs, reasons
		}
		for _, req := range requirements {
			ok, _, reason := vc.RequirementMatchesMdoc(req, mdocEvidence)
			if ok {
				matchedIDs[strings.TrimSpace(req.ID)] = true
				continue
			}
			reasons = append(reasons, fmt.Sprintf("credential %s: %s", credID, reason))
		}
		return matchedIDs, reasons
	}
	// The wallet's own stored copy of an issued credential is being checked
	// for eligibility here, not something the holder has presented, so this
	// is LifecycleStageIssued.
	evidence, err := vc.BuildCredentialEvidence(cred.CredentialJWT, vc.LifecycleStageIssued)
	if err != nil {
		reasons = append(reasons, fmt.Sprintf("credential %s: %v", credID, err))
		return matchedIDs, reasons
	}
	if normalizedFormat := strings.TrimSpace(cred.Format); normalizedFormat != "" {
		evidence.Format = normalizedFormat
	}
	if normalizedVCT := strings.TrimSpace(cred.VCT); normalizedVCT != "" {
		evidence.VCT = normalizedVCT
	}
	if normalizedDoctype := strings.TrimSpace(cred.Doctype); normalizedDoctype != "" {
		evidence.Doctype = normalizedDoctype
	}
	if len(evidence.CredentialTypes) == 0 {
		summary := summarizeCredential(cred.CredentialJWT)
		if summary != nil {
			evidence.CredentialTypes = append([]string{}, summary.CredentialTypes...)
		}
	}
	for _, req := range requirements {
		ok, _, reason := vc.RequirementMatchesEvidence(req, *evidence)
		if ok {
			matchedIDs[strings.TrimSpace(req.ID)] = true
			continue
		}
		reasons = append(reasons, fmt.Sprintf("credential %s: %s", credID, reason))
	}
	return matchedIDs, reasons
}

func summarizeWalletRequestMatches(wallet *walletMaterial, envelope *resolvedRequestEnvelope, requestContext *resolvedRequestContext) walletRequestMatchSummary {
	summary := walletRequestMatchSummary{
		Matched:              true,
		MatchedCredentialIDs: []string{},
		Reasons:              []string{},
	}
	if wallet == nil || wallet.Credentials == nil {
		summary.Matched = false
		return summary
	}

	if envelope == nil {
		return summary
	}
	query, queryType, err := requestedDCQLQuery(envelope.DecodedPayload)
	if err != nil {
		return summary
	}
	summary.QueryType = queryType
	matchedCredentials, reasons := matchWalletCredentialsToDCQL(wallet.Credentials, query)

	summary.Reasons = append(summary.Reasons, reasons...)
	for _, credential := range matchedCredentials {
		credentialID := strings.TrimSpace(credential.CredentialID)
		if credentialID == "" {
			continue
		}
		summary.MatchedCredentialIDs = append(summary.MatchedCredentialIDs, credentialID)
	}
	sort.Strings(summary.MatchedCredentialIDs)
	summary.MatchedCredentialCount = len(summary.MatchedCredentialIDs)
	summary.Matched = summary.MatchedCredentialCount > 0
	if len(matchedCredentials) > 0 {
		summary.RecommendedCredentialID = strings.TrimSpace(matchedCredentials[0].CredentialID)
	}
	return summary
}

func ensureWalletMatchesPresentationRequest(wallet *walletMaterial, envelope *resolvedRequestEnvelope, requestContext *resolvedRequestContext) (walletRequestMatchSummary, bool) {
	summary := summarizeWalletRequestMatches(wallet, envelope, requestContext)
	if summary.QueryType == "" {
		return summary, false
	}
	if !summary.Matched {
		return summary, false
	}
	if wallet == nil || wallet.Credentials == nil {
		return summary, false
	}
	activeCredentialID := strings.TrimSpace(wallet.CredentialID)
	for _, matchedCredentialID := range summary.MatchedCredentialIDs {
		if matchedCredentialID == activeCredentialID {
			return summary, true
		}
	}
	if recommendedCredentialID := strings.TrimSpace(summary.RecommendedCredentialID); recommendedCredentialID != "" {
		if credential, ok := wallet.Credentials[recommendedCredentialID]; ok {
			activateWalletCredential(wallet, credential)
			return summary, true
		}
	}
	return summary, false
}

func (s *walletHarnessServer) submitToVerifier(
	ctx context.Context,
	wallet *walletMaterial,
	requestContext *resolvedRequestContext,
	vpToken string,
	lookingGlassSessionID string,
) (int, interface{}, error) {
	if requestContext == nil {
		return 0, nil, fmt.Errorf("request context is required")
	}
	normalizedVPToken := strings.TrimSpace(vpToken)
	if normalizedVPToken == "" {
		return 0, nil, fmt.Errorf("vp_token is required")
	}

	form := url.Values{}
	if requestContext.ResponseMode == "direct_post.jwt" {
		if requestContext.ResponseEncryptionJWK != nil {
			// OID4VP 1.0 Section 8.3 / HAIP 1.0 Section 5: encrypt the
			// Authorization Response (vp_token + state) to the verifier's
			// ephemeral ECDH-ES key. Used for both mso_mdoc and dc+sd-jwt when
			// client_metadata advertises the key (including external suite
			// verifiers after x509_hash trust + user approval).
			//
			// OID4VP §8.3.1: the HTTP form must contain only `response` —
			// state travels inside the JWE, never as a sibling form field.
			enc := selectMdocResponseEnc(requestContext.ResponseEncValues)
			encryptedResponse, plaintext, err := encryptMdocResponseForVerifier(*requestContext.ResponseEncryptionJWK, normalizedVPToken, requestContext.State, enc)
			if err != nil {
				return 0, nil, fmt.Errorf("encrypt direct_post.jwt response with ECDH-ES: %w", err)
			}
			form.Set("response", encryptedResponse)
			// The hop records the JWE as sent and, beside it, the payload
			// the wallet encrypted into it.
			ctx = withRequestPlaintext(ctx, plaintext)
		} else {
			return 0, nil, fmt.Errorf("direct_post.jwt requires a response encryption key in client_metadata.jwks (OpenID4VP 1.0 Section 8.3)")
		}
	} else {
		if requestContext.State != "" {
			form.Set("state", requestContext.State)
		}
		form.Set("vp_token", normalizedVPToken)
	}

	responseStep := protocolStep{Step: "Authorization Response", RFCReference: "OpenID4VP 1.0 Section 8.2", Actor: "wallet→verifier"}
	if requestContext.ResponseMode == "direct_post.jwt" {
		responseStep.RFCReference = "OpenID4VP 1.0 Section 8.3.1"
	}
	return s.postAuthorizationResponse(ctx, requestContext, form, responseStep, lookingGlassSessionID)
}

// postAuthorizationResponse sends form, the parameters of an Authorization
// Response or of an Authorization Error Response, to the Response URI of a
// request and returns the status and body the Response Endpoint answered
// with. OID4VP 1.0 Section 8.2: "The Authorization Response MUST be encoded
// in the request body using the format defined by the
// application/x-www-form-urlencoded HTTP content type."
func (s *walletHarnessServer) postAuthorizationResponse(
	ctx context.Context,
	requestContext *resolvedRequestContext,
	form url.Values,
	step protocolStep,
	lookingGlassSessionID string,
) (int, interface{}, error) {
	upstreamReq, err := http.NewRequestWithContext(ctx, http.MethodPost, requestContext.ResponseURI, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, fmt.Errorf("build upstream request: %w", err)
	}
	upstreamReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	upstreamReq.Header.Set("Accept", "application/json")
	if lookingGlassSessionID != "" {
		upstreamReq.Header.Set("X-Looking-Glass-Session", lookingGlassSessionID)
	}
	upstreamResp, err := s.doHTTP(withProtocolStep(ctx, step), upstreamReq)
	if err != nil {
		return 0, nil, &authorizationResponseTransitError{cause: err}
	}
	defer upstreamResp.Body.Close()
	upstreamBody, _ := io.ReadAll(upstreamResp.Body)
	var decodedBody interface{}
	if len(strings.TrimSpace(string(upstreamBody))) > 0 {
		if err := json.Unmarshal(upstreamBody, &decodedBody); err != nil {
			decodedBody = string(upstreamBody)
		}
	}
	return upstreamResp.StatusCode, decodedBody, nil
}

// resolveRequestContext validates the Authorization Request in envelope and
// returns what the wallet needs to answer it. The request is the claims of a
// Request Object, or the Authorization Request parameters of a request that
// is not signed.
//
// It works in two parts. The first finds where the request is answered and by
// whom: the Response Mode, the Response URI and the Client Identifier. A
// failure there returns no context, because the request names no Response URI
// the wallet may post to. The second validates the rest of the request. A
// failure there is an *authorizationRequestError and is returned together
// with the context, so that the caller can answer the Verifier with an
// Authorization Error Response (OID4VP 1.0 Section 8.5).
func (s *walletHarnessServer) resolveRequestContext(envelope *resolvedRequestEnvelope, allowExternal bool) (*resolvedRequestContext, error) {
	parameters := envelope.DecodedPayload
	signed := envelope.RequestJWT != ""
	subject := "authorization request"
	if signed {
		subject = "request object"
	}
	requestID := strings.TrimSpace(envelope.RequestID)
	if signed {
		if requestObjectID := strings.TrimSpace(asString(parameters["jti"])); requestObjectID != "" && requestID != requestObjectID {
			return nil, fmt.Errorf("request_id does not match request object jti")
		}
	}

	responseMode := strings.TrimSpace(asString(parameters["response_mode"]))
	if responseMode != "direct_post" && responseMode != "direct_post.jwt" {
		return nil, fmt.Errorf("unsupported response_mode %q", responseMode)
	}
	clientID := strings.TrimSpace(asString(parameters["client_id"]))
	clientIDPrefix := inferClientIDPrefix(clientID, parameters)
	responseURI := strings.TrimSpace(asString(parameters["response_uri"]))
	if clientIDPrefix == "redirect_uri" {
		// OID4VP 1.0 Section 5.9.3: under this prefix the Client Identifier
		// without its prefix "is the Verifier's Redirect URI (or Response URI
		// when Response Mode direct_post is used)", and the Verifier "MAY
		// omit the redirect_uri Authorization Request parameter (or
		// response_uri when Response Mode direct_post is used)." A
		// response_uri that names another URI contradicts the identifier.
		identifiedURI := strings.TrimPrefix(clientID, "redirect_uri:")
		switch {
		case responseURI == "":
			responseURI = identifiedURI
		case responseURI != identifiedURI:
			return nil, fmt.Errorf("%s response_uri %q is not the Response URI that client_id %q names", subject, responseURI, clientID)
		}
	}
	if responseURI == "" {
		return nil, fmt.Errorf("%s is missing response_uri", subject)
	}
	parsedResponseURI, err := url.ParseRequestURI(responseURI)
	if err != nil {
		return nil, fmt.Errorf("%s response_uri is invalid: %w", subject, err)
	}
	if parsedResponseURI.Scheme != "http" && parsedResponseURI.Scheme != "https" {
		return nil, fmt.Errorf("%s response_uri uses unsupported scheme %q", subject, parsedResponseURI.Scheme)
	}
	if parsedResponseURI.User != nil {
		return nil, fmt.Errorf("%s response_uri includes userinfo", subject)
	}
	responseURI = parsedResponseURI.String()
	expectedResponseURI, err := s.validateAllowedURL(s.targetResponseURI)
	if err != nil {
		return nil, fmt.Errorf("validate target response URI: %w", err)
	}
	trusted := responseURI == expectedResponseURI
	if !trusted {
		if !allowExternal {
			return nil, fmt.Errorf("%s response_uri %q does not match trusted verifier callback", subject, responseURI)
		}
		if _, err := s.validateExternalURL(responseURI); err != nil {
			return nil, fmt.Errorf("%s response_uri is not allowed: %w", subject, err)
		}
	}
	if clientID == "" {
		return nil, fmt.Errorf("%s is missing client_id", subject)
	}
	switch clientIDPrefix {
	case "unknown":
		return nil, fmt.Errorf("unsupported Client Identifier Prefix in %q", clientID)
	case "pre-registered":
		// OID4VP 1.0 Section 5.9.2: a Client Identifier without a prefix
		// references a pre-registered client, where "the Client Identifier
		// needs to be known to the Wallet in advance of the Authorization
		// Request". This wallet registers no Verifiers, so it knows none and
		// holds no key that RFC 9101 Section 6.2 would let it validate such
		// a client's Request Object with.
		return nil, fmt.Errorf("client_id %q carries no Client Identifier Prefix this wallet supports, so it would name a pre-registered client, and this wallet has none", clientID)
	}
	if !signed && requiresRequestObjectVerification(clientIDPrefix) {
		// OID4VP 1.0 Section 5.9.3 has a request under each of these
		// prefixes signed, so its parameters cannot arrive bare.
		return nil, fmt.Errorf("a request using the %s Client Identifier Prefix must be signed, and this one carries no request object", clientIDPrefix)
	}
	// OID4VP Section 5.10: URI client_id and request object client_id MUST be identical
	if uriClientID := strings.TrimSpace(envelope.URIClientID); uriClientID != "" && uriClientID != clientID {
		return nil, fmt.Errorf("request object client_id %q does not match URI client_id %q", clientID, uriClientID)
	}

	requestContext := &resolvedRequestContext{
		RequestID:    requestID,
		State:        strings.TrimSpace(asString(parameters["state"])),
		ClientID:     clientID,
		ResponseMode: responseMode,
		ResponseURI:  responseURI,
		Trusted:      trusted,
	}
	// OID4VP 1.0 Section 8.3: the verifier advertises its ephemeral response
	// encryption key (and supported content encryption algorithms) in
	// client_metadata. For mso_mdoc the EC key's thumbprint is bound into the
	// SessionTranscript handover and the response is encrypted to it.
	if clientMetadata, ok := parameters["client_metadata"].(map[string]interface{}); ok {
		requestContext.ResponseEncryptionJWK = extractResponseEncryptionJWK(clientMetadata)
		requestContext.VPFormatsSupported, _ = clientMetadata["vp_formats_supported"].(map[string]interface{})
		if rawEncValues, ok := clientMetadata["encrypted_response_enc_values_supported"].([]interface{}); ok {
			for _, rawEncValue := range rawEncValues {
				if encValue := strings.TrimSpace(asString(rawEncValue)); encValue != "" {
					requestContext.ResponseEncValues = append(requestContext.ResponseEncValues, encValue)
				}
			}
		}
	}

	// From here the wallet knows where the request is answered. Each failure
	// below carries the error code of an Authorization Error Response.
	switch responseType := strings.TrimSpace(asString(parameters["response_type"])); responseType {
	case "vp_token":
	case "":
		return requestContext, requestError("invalid_request", "response_type is missing",
			fmt.Errorf("%s response_type must be vp_token, got %q", subject, responseType))
	default:
		return requestContext, requestError("unsupported_response_type", "response_type is not vp_token",
			fmt.Errorf("%s response_type must be vp_token, got %q", subject, responseType))
	}
	// OID4VP 1.0 Section 8.2: "If the redirect_uri Authorization Request
	// parameter is present when the Response Mode is direct_post, the Wallet
	// MUST return an invalid_request Authorization Response error." Section
	// 8.3.1 has the mechanisms of Section 8.2 apply to direct_post.jwt.
	if redirectURI := strings.TrimSpace(asString(parameters["redirect_uri"])); redirectURI != "" {
		return requestContext, requestError("invalid_request", "redirect_uri is present and the Response Mode is direct_post",
			fmt.Errorf("%s must not include redirect_uri when the Response Mode is %s", subject, responseMode))
	}
	// OID4VP 1.0 Section 8.3 has the Wallet encrypt the response to a key
	// from client metadata. A direct_post.jwt request that carries none
	// cannot be answered with a presentation, and Section 8.3.1 lets the
	// Wallet say so in the clear: "If a Wallet is unable to generate an
	// encrypted response, it MAY send an error response without encryption
	// as per Section 8.2."
	if responseMode == "direct_post.jwt" && requestContext.ResponseEncryptionJWK == nil {
		return requestContext, requestError("invalid_request", "client_metadata carries no key the response can be encrypted to",
			fmt.Errorf("%s asks for direct_post.jwt and carries no response encryption key in client_metadata.jwks (OpenID4VP 1.0 Section 8.3)", subject))
	}
	requestContext.Nonce = strings.TrimSpace(asString(parameters["nonce"]))
	if requestContext.Nonce == "" {
		return requestContext, requestError("invalid_request", "nonce is missing", fmt.Errorf("%s is missing nonce", subject))
	}
	if signed {
		// A Request Object is a JWT, so its exp and nbf claims bound when the
		// wallet may act on it (RFC 7519 Section 4.1.4 and 4.1.5).
		const outsideValidity = "the request object is outside its validity period"
		if err := checkJWTValidityPeriod("request object", parameters, requestClockSkew); err != nil {
			return requestContext, requestError("invalid_request", outsideValidity, err)
		}
		if iatVal, ok := parameters["iat"]; ok {
			if iatFloat, fok := iatVal.(float64); fok {
				if time.Unix(int64(iatFloat), 0).After(time.Now().Add(requestClockSkew)) {
					return requestContext, requestError("invalid_request", outsideValidity,
						fmt.Errorf("request object iat is in the future (iat=%d)", int64(iatFloat)))
				}
			}
		}
	}
	if err := rejectUnsupportedTransactionData(parameters); err != nil {
		return requestContext, requestError("invalid_transaction_data", "transaction_data is not supported", err)
	}
	dcqlQuery, _, err := requestedDCQLQuery(parameters)
	if errors.Is(err, errInvalidScope) {
		return requestContext, requestError("invalid_scope", "the requested scope value is not known", err)
	}
	if err != nil {
		return requestContext, requestError("invalid_request", "exactly one of dcql_query and scope must be present", err)
	}
	requestContext.DCQLQuery = dcqlQuery
	return requestContext, nil
}

// requestedDCQLQuery returns the DCQL query a request object asks for, and
// how it asks: "dcql" for a dcql_query, "scope" for a scope value. OID4VP 1.0
// Section 5.1: "Either a dcql_query or a scope parameter representing a DCQL
// Query MUST be present in the Authorization Request, but not both." Section
// 5.5: "Such a scope parameter value MUST be an alias for a well-defined DCQL
// query", so a scope request is answered exactly as its query would be, keyed
// by that query's Credential Query ids. A scope value this wallet does not
// define is the invalid_scope of Section 8.5: "Requested scope value is
// invalid, unknown, or malformed."
func requestedDCQLQuery(payload map[string]interface{}) (query string, queryType string, err error) {
	rawDCQL := payload["dcql_query"]
	scope := strings.TrimSpace(asString(payload["scope"]))
	if (rawDCQL != nil) == (scope != "") {
		return "", "", fmt.Errorf("request object must contain exactly one of dcql_query or scope")
	}
	if rawDCQL != nil {
		encoded, err := json.Marshal(rawDCQL)
		if err != nil {
			return "", "", fmt.Errorf("serialize dcql_query: %w", err)
		}
		return string(encoded), "dcql", nil
	}
	query, err = vc.DCQLQueryForScope(scope)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", errInvalidScope, err)
	}
	return query, "scope", nil
}

func resolveWalletSigningAlgorithm(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "ES256":
		return "ES256", nil
	case "RS256":
		return "RS256", nil
	case "EDDSA":
		return "EdDSA", nil
	default:
		return "", fmt.Errorf("unsupported wallet signing algorithm %q", raw)
	}
}

func resolveWalletDIDMethod(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "key":
		return "key", nil
	case "jwk":
		return "jwk", nil
	case "web":
		return "web", nil
	default:
		return "", fmt.Errorf("unsupported did method %q", raw)
	}
}

// resolveWalletDefaultCredentialFormat validates the wallet's default stored and
// presented credential format. It sits alongside the DID-method and
// signing-algorithm defaults; the default is the ISO/IEC 18013-5
// mobile driving licence (mso_mdoc). SD-JWT VC and the W3C formats remain fully
// selectable per-request.
func resolveWalletDefaultCredentialFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "mso_mdoc":
		return "mso_mdoc", nil
	case "dc+sd-jwt":
		return "dc+sd-jwt", nil
	case "jwt_vc_json":
		return "jwt_vc_json", nil
	case "jwt_vc_json-ld":
		return "jwt_vc_json-ld", nil
	case "ldp_vc":
		return "ldp_vc", nil
	default:
		return "", fmt.Errorf("unsupported wallet default credential format %q", raw)
	}
}

// defaultCredentialFormat returns the wallet's configured default stored and
// presented credential format, falling back to mso_mdoc (the mDL) if unset.
func (s *walletHarnessServer) defaultCredentialFormat() string {
	if s != nil {
		if format := strings.TrimSpace(s.walletDefaultCredentialFormat); format != "" {
			return format
		}
	}
	return credentialFormatMsoMdoc
}

func walletActiveKeyID(wallet *walletMaterial) (string, error) {
	if wallet == nil || wallet.KeySet == nil {
		return "", fmt.Errorf("wallet key material is unavailable")
	}
	switch wallet.SigningAlgorithm {
	case "ES256":
		return wallet.KeySet.ECKeyID(), nil
	case "RS256":
		return wallet.KeySet.RSAKeyID(), nil
	case "EdDSA":
		return wallet.KeySet.Ed25519KeyID(), nil
	default:
		return "", fmt.Errorf("unsupported signing algorithm %q", wallet.SigningAlgorithm)
	}
}

func walletSignToken(wallet *walletMaterial, claims jwt.MapClaims, headerOverrides map[string]interface{}) (string, error) {
	key, err := walletActiveHolderKey(wallet)
	if err != nil {
		return "", err
	}
	return signHolderJWT(key, claims, headerOverrides)
}

func walletActiveJWK(wallet *walletMaterial) (intcrypto.JWK, string, error) {
	kid, err := walletActiveKeyID(wallet)
	if err != nil {
		return intcrypto.JWK{}, "", err
	}
	pubJWK, found := wallet.KeySet.GetJWKByID(kid)
	if !found {
		return intcrypto.JWK{}, "", fmt.Errorf("wallet public jwk is unavailable for algorithm %s", wallet.SigningAlgorithm)
	}
	thumbprint := strings.TrimSpace(pubJWK.Thumbprint())
	if thumbprint == "" {
		return intcrypto.JWK{}, "", fmt.Errorf("wallet jwk thumbprint is unavailable")
	}
	return pubJWK, thumbprint, nil
}

func walletVerificationMethodID(wallet *walletMaterial) (string, error) {
	if wallet == nil || wallet.KeySet == nil {
		return "", fmt.Errorf("wallet key material is unavailable")
	}
	publicJWK, err := activeJWKForKeyMaterial(wallet.KeySet, wallet.SigningAlgorithm)
	if err != nil {
		return "", err
	}
	subject := strings.TrimSpace(wallet.Subject)
	if subject == "" {
		return "", fmt.Errorf("wallet subject is required")
	}
	switch {
	case strings.HasPrefix(subject, "did:web:") && strings.TrimSpace(publicJWK.Kid) != "":
		return subject + "#" + strings.TrimSpace(publicJWK.Kid), nil
	default:
		methodID := strings.TrimSpace(vc.DefaultVerificationMethodID(subject))
		if methodID != "" {
			return methodID, nil
		}
		if strings.TrimSpace(publicJWK.Kid) != "" {
			return subject + "#" + strings.TrimSpace(publicJWK.Kid), nil
		}
		return "", fmt.Errorf("wallet verification method is unavailable")
	}
}

// vpTokenConstructedEvent reports the key the wallet signed a presentation of
// its active Credential with.
func (s *walletHarnessServer) vpTokenConstructedEvent(wallet *walletMaterial, format string) walletLifecycleEvent {
	record := walletActiveCredential(wallet, "")
	data := map[string]interface{}{
		"format":        format,
		"credential_id": wallet.CredentialID,
	}
	if vc.IsW3CCredentialFormat(record.Format) {
		if summary := summarizeCredential(record.CredentialJWT); summary != nil {
			data["holder"] = summary.Subject
			if key, ok := s.holderKeyForDID(wallet, summary.Subject); ok {
				data["algorithm"] = key.Algorithm
				data["holder_key_thumbprint"] = key.Thumbprint
			}
		}
	} else if key, err := s.presentationHolderKey(wallet, record, record.CredentialJWT); err == nil {
		data["algorithm"] = key.Algorithm
		data["holder_key_thumbprint"] = key.Thumbprint
	}
	if record.BatchID != "" {
		data["batch_id"] = record.BatchID
	}
	return newWalletEvent("vp_token_construction", "VP Token Constructed", data)
}

func (s *walletHarnessServer) createVPToken(wallet *walletMaterial, requestContext *resolvedRequestContext, presentedCredentialJWT string) (string, string, error) {
	presentedCredential := strings.TrimSpace(presentedCredentialJWT)
	if presentedCredential == "" {
		presentedCredential = strings.TrimSpace(wallet.CredentialJWT)
	}
	activeCredential := walletActiveCredential(wallet, presentedCredential)

	// mso_mdoc (ISO/IEC 18013-5) presentations are CBOR DeviceResponses bound to
	// the verifier-reconstructed OID4VP SessionTranscript, not JWT/SD-JWT VPs, so
	// they build via the dedicated mdoc holder path rather than the credential
	// format registry (which only handles the JOSE-based formats).
	if strings.EqualFold(strings.TrimSpace(activeCredential.Format), credentialFormatMsoMdoc) {
		return s.createMdocVPToken(wallet, requestContext, activeCredential)
	}

	registry := vc.DefaultCredentialFormatRegistry()
	// The format a credential was issued in decides how it is presented.
	// jwt_vc_json and jwt_vc_json-ld share one encoding, so only the issuance
	// record tells them apart; the credential is read for its format only
	// when the wallet holds no such record.
	credentialFormat := strings.TrimSpace(activeCredential.Format)
	if credentialFormat == "" {
		detected, detectErr := registry.ParseAnyCredential(presentedCredential)
		if detectErr != nil {
			return "", "", fmt.Errorf("credential format could not be determined: %w", detectErr)
		}
		credentialFormat = strings.TrimSpace(detected.Format)
	}
	formatHandler, ok := registry.Lookup(credentialFormat)
	if !ok {
		return "", "", fmt.Errorf("unsupported credential format %q", credentialFormat)
	}
	if !formatHandler.CanPresent() {
		return "", "", fmt.Errorf("credential format %q cannot be presented: OpenID4VP 1.0 Appendix B defines no Credential Format Identifier for it", credentialFormat)
	}
	parsedCredential, err := formatHandler.ParseCredential(presentedCredential)
	if err != nil {
		return "", "", fmt.Errorf("parse %s credential: %w", credentialFormat, err)
	}
	// The presentation is signed with the key the Credential is bound to: the
	// wallet's own key or, for a copy from a batch Credential Response, the
	// proof key the wallet kept for it (OpenID4VCI 1.0 Section 8.3: "Each key
	// provided by the Wallet is used to bind to, at most, one Credential").
	holder := strings.TrimSpace(wallet.Subject)
	var holderKey *walletHolderKey
	if vc.IsW3CCredentialFormat(credentialFormat) {
		// A W3C credential names its holder in credentialSubject.id. The
		// wallet presents as that DID, and only when it holds the DID's key:
		// the Verifier retrieves the key from the DID.
		holder = strings.TrimSpace(parsedCredential.Subject)
		key, ok := s.holderKeyForDID(wallet, holder)
		if !ok {
			return "", "", fmt.Errorf("credentialSubject.id %q is not a DID of this wallet's key, so the wallet cannot present the credential as its holder", holder)
		}
		holderKey = key
	} else {
		holderKey, err = s.presentationHolderKey(wallet, activeCredential, presentedCredential)
		if err != nil {
			return "", "", err
		}
	}
	holderVerificationMethod := vc.DefaultVerificationMethodID(holder)
	if holder == strings.TrimSpace(wallet.Subject) {
		holderVerificationMethod, err = walletVerificationMethodID(wallet)
		if err != nil {
			return "", "", err
		}
	}
	vpResult, err := formatHandler.BuildPresentation(vc.PresentationBuildInput{
		Credential:               presentedCredential,
		ParsedCredential:         parsedCredential,
		Holder:                   holder,
		HolderPublicJWK:          holderKey.PublicJWK,
		HolderJWKThumbprint:      holderKey.Thumbprint,
		HolderVerificationMethod: holderVerificationMethod,
		Audience:                 requestContext.ClientID,
		Nonce:                    requestContext.Nonce,
		Signer: func(claims map[string]interface{}, headerOverrides map[string]interface{}) (string, error) {
			jwtClaims := jwt.MapClaims{}
			for key, value := range claims {
				jwtClaims[key] = value
			}
			return signHolderJWT(holderKey, jwtClaims, headerOverrides)
		},
		ProofSigner: func(data []byte) ([]byte, error) {
			return signHolderBytes(holderKey, data)
		},
	})
	if err != nil {
		return "", "", err
	}
	credentialFormat = firstNonEmpty(vpResult.CredentialFormat, credentialFormat)
	vpToken := vpResult.VPToken
	if vc.IsW3CCredentialFormat(credentialFormat) {
		if err := vc.CheckW3CVPFormatsSupported(credentialFormat, requestContext.VPFormatsSupported, vpToken); err != nil {
			return "", "", fmt.Errorf("the Verifier does not accept this presentation: %w", err)
		}
	}
	if strings.TrimSpace(requestContext.DCQLQuery) != "" {
		matchedQueryIDs, _ := matchedDCQLRequirementIDsForCredential(
			activeCredential.CredentialID,
			activeCredential,
			vc.ParseDCQLCredentialRequirements(requestContext.DCQLQuery),
		)
		wrapped, wrapErr := wrapDCQLKeyedVPToken(
			requestContext.DCQLQuery,
			vpToken,
			credentialFormat,
			matchedQueryIDs,
		)
		if wrapErr != nil {
			return "", "", wrapErr
		}
		vpToken = wrapped
	}
	return vpToken, credentialFormat, nil
}

func (s *walletHarnessServer) issueCredentialForWallet(ctx context.Context, wallet *walletMaterial, options credentialSelectionOptions) (*issuedWalletCredential, error) {
	if wallet == nil || wallet.KeySet == nil {
		return nil, fmt.Errorf("wallet key material is unavailable")
	}
	options.CredentialConfigID = strings.TrimSpace(options.CredentialConfigID)
	options.CredentialFormat = strings.TrimSpace(options.CredentialFormat)
	// No explicit selection: store the wallet's default credential format
	// (default: mso_mdoc, the mDL). Setting the format here drives both
	// the device-key proof branch below and the credential request format, so
	// the default issuance is a complete mdoc flow. Explicit selection (a config
	// id or format) is left untouched.
	if options.CredentialConfigID == "" && options.CredentialFormat == "" {
		options.CredentialFormat = s.defaultCredentialFormat()
	}
	credentialConfigID, proofSigningAlgorithm, bindingMethods, err := s.resolveCredentialConfigurationForIssue(
		ctx,
		options.CredentialConfigID,
		options.CredentialFormat,
		strings.TrimSpace(options.LookingGlassSessionID),
	)
	if err != nil {
		return nil, err
	}
	if proofSigningAlgorithm != "" && !strings.EqualFold(options.CredentialFormat, credentialFormatMsoMdoc) {
		if err := selectWalletSigningAlgorithm(wallet, proofSigningAlgorithm); err != nil {
			return nil, fmt.Errorf("select credential proof signing algorithm: %w", err)
		}
	}

	offerPayload, err := func() (map[string]interface{}, error) {
		offerURL := s.issuerBaseURL + "/oid4vci/offers/pre-authorized"
		offerBody := buildOID4VCIOfferRequest(credentialConfigID)
		rawBody, err := json.Marshal(offerBody)
		if err != nil {
			return nil, fmt.Errorf("marshal offer request: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, offerURL, strings.NewReader(string(rawBody)))
		if err != nil {
			return nil, fmt.Errorf("build offer request: %w", err)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		if strings.TrimSpace(options.LookingGlassSessionID) != "" {
			req.Header.Set("X-Looking-Glass-Session", strings.TrimSpace(options.LookingGlassSessionID))
		}
		resp, err := s.doHTTP(ctx, req)
		if err != nil {
			return nil, fmt.Errorf("offer request failed: %w", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusCreated {
			return nil, fmt.Errorf("offer request returned %d: %s", resp.StatusCode, oneLine(string(body)))
		}
		var payload map[string]interface{}
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, fmt.Errorf("decode offer response: %w", err)
		}
		return payload, nil
	}()
	if err != nil {
		return nil, err
	}

	preAuthorizedCode := asString(offerPayload["pre_authorized_code"])
	if preAuthorizedCode == "" {
		return nil, fmt.Errorf("offer response missing pre_authorized_code")
	}
	haipIssuance := isHAIPCredentialConfigurationID(credentialConfigID)
	var haipSession *haipIssuanceSession
	if haipIssuance {
		if !s.haipIssuanceEnabled() {
			return nil, fmt.Errorf("credential configuration %q requires haip attestation material", credentialConfigID)
		}
		haipSession, err = s.newHAIPIssuanceSession()
		if err != nil {
			return nil, err
		}
	}

	tokenURL := s.issuerBaseURL + "/oid4vci/token"
	tokenForm := url.Values{}
	tokenForm.Set("grant_type", "urn:ietf:params:oauth:grant-type:pre-authorized_code")
	tokenForm.Set("pre-authorized_code", preAuthorizedCode)

	var tokenPayload map[string]interface{}
	if haipIssuance {
		tokenPayload, err = s.exchangeHAIPPreAuthorizedToken(ctx, haipTokenExchangeInput{
			TokenEndpoint:         tokenURL,
			Form:                  tokenForm,
			LookingGlassSessionID: options.LookingGlassSessionID,
			Session:               haipSession,
			PopAudience:           s.oid4vciIssuerAudience(),
		})
	} else {
		tokenPayload, err = func() (map[string]interface{}, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(tokenForm.Encode()))
			if err != nil {
				return nil, fmt.Errorf("build token request: %w", err)
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if strings.TrimSpace(options.LookingGlassSessionID) != "" {
				req.Header.Set("X-Looking-Glass-Session", strings.TrimSpace(options.LookingGlassSessionID))
			}
			resp, err := s.doHTTP(ctx, req)
			if err != nil {
				return nil, fmt.Errorf("token request failed: %w", err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("token request returned %d: %s", resp.StatusCode, oneLine(string(body)))
			}
			var payload map[string]interface{}
			if err := json.Unmarshal(body, &payload); err != nil {
				return nil, fmt.Errorf("decode token response: %w", err)
			}
			return payload, nil
		}()
	}
	if err != nil {
		return nil, err
	}

	accessToken := asString(tokenPayload["access_token"])
	if accessToken == "" {
		return nil, fmt.Errorf("token response missing access_token")
	}
	cNonce, err := s.fetchExternalNonce(
		ctx,
		s.issuerBaseURL+"/oid4vci/nonce",
		accessToken,
		options.LookingGlassSessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("nonce request failed: %w", err)
	}

	credentialURL := s.issuerBaseURL + "/oid4vci/credential"
	tokenType := firstNonEmpty(strings.TrimSpace(asString(tokenPayload["token_type"])), "Bearer")
	credentialIdentifiers := credentialIdentifiersFromTokenResponse(tokenPayload)
	encryptionSupport := credentialResponseEncryptionSupport{
		AlgValuesSupported: []string{"ECDH-ES"},
		EncValuesSupported: []string{"A128GCM", "A256GCM"},
	}
	var requestEncryptionSupport *credentialRequestEncryptionSupport
	issuerMetadata, err := s.resolveExternalIssuerMetadata(ctx, s.oid4vciIssuerAudience(), options.LookingGlassSessionID)
	if err != nil {
		return nil, err
	}
	authorizationServerMetadata, err := s.resolveExternalAuthorizationServerMetadata(ctx, issuerMetadata, options.LookingGlassSessionID)
	if err != nil {
		return nil, err
	}
	requestEncryptionSupport = &issuerMetadata.CredentialRequestEncryption
	if len(issuerMetadata.CredentialResponseEncryption.AlgValuesSupported) > 0 {
		encryptionSupport = issuerMetadata.CredentialResponseEncryption
	}
	// One proof, unless the Issuer's metadata carries batch_credential_issuance
	// (OpenID4VCI 1.0 Section 12.2.4).
	proofCount := batchCredentialProofCount(
		issuerMetadata.BatchCredentialIssuanceSize,
		issuerMetadata.BatchCredentialIssuanceAdvertised,
	)

	issuerAudience := s.oid4vciIssuerAudience()
	var (
		proofJWTs []string
		proofKeys []*walletHolderKey
	)
	if haipIssuance {
		proofJWTs, proofKeys, err = s.createHAIPCredentialProofJWTs(
			wallet,
			cNonce,
			issuerAudience,
			credentialConfigID,
			strings.TrimSpace(options.CredentialFormat),
			bindingMethods,
			proofCount,
		)
	} else {
		proofJWTs, proofKeys, err = s.createCredentialProofJWTs(
			wallet,
			cNonce,
			issuerAudience,
			bindingMethods,
			strings.EqualFold(strings.TrimSpace(options.CredentialFormat), credentialFormatMsoMdoc),
			proofCount,
		)
	}
	if err != nil {
		return nil, err
	}

	var credentialPayload map[string]interface{}
	if haipIssuance {
		credentialPayload, err = s.requestHAIPCredential(
			ctx,
			credentialURL,
			credentialConfigID,
			accessToken,
			tokenType,
			proofJWTs,
			haipSession,
			options.LookingGlassSessionID,
			&encryptionSupport,
			requestEncryptionSupport,
			credentialIdentifiers,
		)
	} else {
		credentialPayload, err = s.requestCredentialWithLifecycle(ctx, credentialURL, credentialRequestBuildInput{
			CredentialConfigurationID: credentialConfigID,
			CredentialIdentifiers:     credentialIdentifiers,
			ProofJWTs:                 proofJWTs,
			Encryption:                &encryptionSupport,
			RequestEncryption:         requestEncryptionSupport,
			RequireEncryption:         false,
		}, accessToken, tokenType, nil, options.LookingGlassSessionID)
	}
	if err != nil {
		return nil, err
	}

	if txID := strings.TrimSpace(asString(credentialPayload["transaction_id"])); txID != "" {
		if waitErr := waitDeferredInterval(ctx, credentialPayload); waitErr != nil {
			return nil, waitErr
		}
		deferredPayload, err := s.pollDeferredCredential(
			ctx,
			accessToken,
			tokenType,
			txID,
			options.LookingGlassSessionID,
			haipSession,
			requestEncryptionSupport,
		)
		if err != nil {
			return nil, fmt.Errorf("deferred credential polling failed: %w", err)
		}
		credentialPayload = deferredPayload
	}

	primaryCredential, err := s.storeIssuedCredentials(
		ctx,
		wallet,
		credentialPayload,
		proofKeys,
		credentialConfigID,
		strings.TrimSpace(options.CredentialFormat),
		s.issuedCredentialValidator(ctx, issuerMetadata, authorizationServerMetadata, options.LookingGlassSessionID),
	)
	if err != nil {
		return nil, err
	}
	return &issuedWalletCredential{
		CredentialJWT:      primaryCredential.CredentialJWT,
		CredentialFormat:   primaryCredential.Format,
		CredentialConfigID: credentialConfigID,
		NotificationID:     strings.TrimSpace(asString(credentialPayload["notification_id"])),
		NotificationURL:    s.issuerBaseURL + "/oid4vci/notification",
		AccessToken:        accessToken,
		TokenType:          tokenType,
		HAIPDPoPSession:    haipSession,
	}, nil
}

const deferredMaxRetries = 10
const deferredDefaultBackoff = 5 * time.Second

func (s *walletHarnessServer) pollDeferredCredential(
	ctx context.Context,
	accessToken string,
	tokenType string,
	transactionID string,
	lookingGlassSessionID string,
	haipSession *haipIssuanceSession,
	requestEncryption *credentialRequestEncryptionSupport,
) (map[string]interface{}, error) {
	deferredURL := s.issuerBaseURL + "/oid4vci/deferred_credential"
	var encryption *credentialResponseEncryptionSupport
	requireEncryption := false
	if haipSession != nil {
		encryption = &credentialResponseEncryptionSupport{
			AlgValuesSupported: []string{"ECDH-ES"},
			EncValuesSupported: []string{"A128GCM", "A256GCM"},
		}
		requireEncryption = true
	}
	return s.pollDeferredCredentialAt(
		ctx,
		deferredURL,
		accessToken,
		tokenType,
		transactionID,
		lookingGlassSessionID,
		haipSession,
		encryption,
		requestEncryption,
		requireEncryption,
	)
}

// resolveCredentialConfigurationForIssue names the Credential Configuration
// the wallet requests from its own issuer. A configuration the caller named is
// requested as named when the issuer advertises it. Otherwise the issuer's
// metadata decides (selectCredentialConfiguration) for the requested format,
// or for the wallet's default format when none was requested.
func (s *walletHarnessServer) resolveCredentialConfigurationForIssue(
	ctx context.Context,
	requestedCredentialConfigID string,
	requestedCredentialFormat string,
	lookingGlassSessionID string,
) (string, string, []string, error) {
	normalizedCredentialConfigID := strings.TrimSpace(requestedCredentialConfigID)
	normalizedCredentialFormat := strings.TrimSpace(requestedCredentialFormat)
	if normalizedCredentialFormat == "" {
		normalizedCredentialFormat = s.defaultCredentialFormat()
	}

	configurations, err := s.ownIssuerCredentialConfigurations(ctx, lookingGlassSessionID)
	if err != nil {
		return "", "", nil, err
	}
	if normalizedCredentialConfigID != "" {
		configuration, found := configurations[normalizedCredentialConfigID].(map[string]interface{})
		if !found {
			return "", "", nil, fmt.Errorf("issuer metadata does not advertise credential configuration %q", normalizedCredentialConfigID)
		}
		return normalizedCredentialConfigID, preferredCredentialProofSigningAlgorithm(configuration), stringSliceFromValue(configuration["cryptographic_binding_methods_supported"]), nil
	}
	configurationID, configuration := selectCredentialConfiguration(configurations, normalizedCredentialFormat, nil, s.haipIssuanceEnabled())
	if configurationID == "" {
		return "", "", nil, fmt.Errorf("no credential configuration supports requested format %q", normalizedCredentialFormat)
	}
	return configurationID, preferredCredentialProofSigningAlgorithm(configuration), stringSliceFromValue(configuration["cryptographic_binding_methods_supported"]), nil
}

// ownIssuerCredentialConfigurations fetches the Credential Issuer Metadata of
// the wallet's own issuer and returns its credential_configurations_supported.
// OpenID4VCI 1.0 Section 12.2.2: "To fetch the Credential Issuer Metadata, the
// Wallet MUST send an HTTP request using the GET method and the path formed
// following the steps above", which insert the well-known string between the
// host and the path of the Credential Issuer Identifier.
func (s *walletHarnessServer) ownIssuerCredentialConfigurations(ctx context.Context, lookingGlassSessionID string) (map[string]interface{}, error) {
	metadataURLs, err := wellKnownMetadataURLCandidates(s.issuerBaseURL+"/oid4vci", "openid-credential-issuer")
	if err != nil {
		return nil, fmt.Errorf("form issuer metadata URL: %w", err)
	}
	metadataURL := metadataURLs[0]
	metadataReq, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build issuer metadata request: %w", err)
	}
	metadataReq.Header.Set("Accept", "application/json")
	if strings.TrimSpace(lookingGlassSessionID) != "" {
		metadataReq.Header.Set("X-Looking-Glass-Session", strings.TrimSpace(lookingGlassSessionID))
	}
	metadataResp, err := s.doHTTP(ctx, metadataReq)
	if err != nil {
		return nil, fmt.Errorf("issuer metadata request failed: %w", err)
	}
	defer metadataResp.Body.Close()
	metadataBody, _ := io.ReadAll(metadataResp.Body)
	if metadataResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("issuer metadata request returned %d: %s", metadataResp.StatusCode, oneLine(string(metadataBody)))
	}
	var metadataPayload map[string]interface{}
	if err := json.Unmarshal(metadataBody, &metadataPayload); err != nil {
		return nil, fmt.Errorf("decode issuer metadata response: %w", err)
	}
	configurations, _ := metadataPayload["credential_configurations_supported"].(map[string]interface{})
	if len(configurations) == 0 {
		return nil, fmt.Errorf("issuer metadata missing credential_configurations_supported")
	}
	return configurations, nil
}

func preferredCredentialProofSigningAlgorithm(configuration map[string]interface{}) string {
	proofTypes, _ := configuration["proof_types_supported"].(map[string]interface{})
	jwtProof, _ := proofTypes["jwt"].(map[string]interface{})
	rawAlgorithms := stringSliceFromValue(jwtProof["proof_signing_alg_values_supported"])
	// Prefer ES256 when advertised: the hosted wallet's holder key is P-256.
	for _, algorithm := range []string{"ES256", "RS256", "EdDSA"} {
		if containsStringFold(rawAlgorithms, algorithm) {
			return algorithm
		}
	}
	return ""
}

func selectWalletSigningAlgorithm(wallet *walletMaterial, algorithm string) error {
	if wallet == nil || wallet.KeySet == nil {
		return fmt.Errorf("wallet key material is unavailable")
	}
	switch algorithm {
	case "ES256":
		if wallet.KeySet.ECPrivateKey() == nil {
			return fmt.Errorf("wallet has no ES256 signing key")
		}
	case "RS256":
		if wallet.KeySet.RSAPrivateKey() == nil {
			return fmt.Errorf("wallet has no RS256 signing key")
		}
	case "EdDSA":
		if wallet.KeySet.Ed25519PrivateKey() == nil {
			return fmt.Errorf("wallet has no EdDSA signing key")
		}
	default:
		return fmt.Errorf("unsupported credential proof signing algorithm %q", algorithm)
	}
	wallet.SigningAlgorithm = algorithm
	return nil
}

func credentialPayloadToString(raw interface{}) (string, error) {
	switch typed := raw.(type) {
	case string:
		return strings.TrimSpace(typed), nil
	case map[string]interface{}, []interface{}:
		serialized, err := json.Marshal(typed)
		if err != nil {
			return "", fmt.Errorf("serialize credential payload: %w", err)
		}
		return strings.TrimSpace(string(serialized)), nil
	default:
		if raw == nil {
			return "", nil
		}
		serialized, err := json.Marshal(raw)
		if err != nil {
			return "", fmt.Errorf("serialize credential payload: %w", err)
		}
		return strings.TrimSpace(string(serialized)), nil
	}
}

func (s *walletHarnessServer) notifyCredentialAccepted(
	ctx context.Context,
	credential *issuedWalletCredential,
	lookingGlassSessionID string,
) error {
	if credential == nil ||
		strings.TrimSpace(credential.NotificationID) == "" ||
		strings.TrimSpace(credential.NotificationURL) == "" {
		return nil
	}
	notificationURL, err := s.validateExternalURL(credential.NotificationURL)
	if err != nil {
		return fmt.Errorf("validate credential notification URL: %w", err)
	}
	body, err := json.Marshal(map[string]string{
		"notification_id": credential.NotificationID,
		"event":           "credential_accepted",
	})
	if err != nil {
		return fmt.Errorf("marshal credential notification: %w", err)
	}
	useDPoP := isDPoPBoundTokenType(credential.TokenType)
	input := dpopAuthenticatedRequestInput{
		Method:                http.MethodPost,
		URL:                   notificationURL,
		BodyBytes:             body,
		ContentType:           "application/json",
		Accept:                "application/json",
		AccessToken:           credential.AccessToken,
		TokenType:             credential.TokenType,
		Session:               credential.HAIPDPoPSession,
		LookingGlassSessionID: lookingGlassSessionID,
		IncludeDPoP:           useDPoP,
		Ath:                   useDPoP,
		ExtraHeaders: map[string]string{
			"x-fapi-interaction-id": randomFAPIInteractionID(),
		},
	}
	payload, status, headers, responseBody, reqErr := s.doDPoPRequest(ctx, input, "")
	if isSuccessfulNotificationStatus(status) {
		return nil
	}
	if isUseDPoPNonceChallenge(status, payload, headers, responseBody) {
		nonce := strings.TrimSpace(headers.Get(dpop.NonceHeaderName))
		if nonce == "" {
			return fmt.Errorf("credential notification returned use_dpop_nonce without %s header", dpop.NonceHeaderName)
		}
		_, status, _, responseBody, retryErr := s.doDPoPRequest(ctx, input, nonce)
		if isSuccessfulNotificationStatus(status) {
			return nil
		}
		if retryErr != nil {
			return fmt.Errorf("credential notification retry: %w", retryErr)
		}
		return fmt.Errorf("credential notification retry returned %d: %s", status, oneLine(string(responseBody)))
	}
	if reqErr != nil {
		return fmt.Errorf("credential notification failed: %w", reqErr)
	}
	return fmt.Errorf("credential notification returned %d: %s", status, oneLine(string(responseBody)))
}

func isSuccessfulNotificationStatus(status int) bool {
	return status == http.StatusNoContent || (status >= 200 && status < 300)
}

// proofKeyReference returns the JOSE header a jwt proof names its key with.
// OID4VCI 1.0 Appendix F.1 defines jwk, "the key material the new Credential
// is to be bound to", and kid: "If the Credential is to be bound to a DID, the
// kid refers to a DID URL which identifies a particular key in the DID
// Document that the Credential is to be bound to." The Credential
// Configuration's cryptographic_binding_methods_supported (Section 12.2.4)
// says which the Issuer takes: jwk, or DID methods written as "a did: prefix
// followed by a method-name". ownKeyDIDURL is a DID URL the caller already has
// for the key; it is used when the Issuer lists its method.
func proofKeyReference(bindingMethods []string, publicJWK intcrypto.JWK, ownKeyDIDURL string) (string, interface{}, error) {
	didMethods := make([]string, 0, len(bindingMethods))
	for _, method := range bindingMethods {
		if method == "jwk" {
			return "jwk", publicJWK, nil
		}
		if strings.HasPrefix(method, "did:") {
			didMethods = append(didMethods, method)
		}
	}
	if len(didMethods) == 0 {
		return "jwk", publicJWK, nil
	}
	for _, method := range didMethods {
		if strings.HasPrefix(ownKeyDIDURL, method+":") {
			return "kid", ownKeyDIDURL, nil
		}
	}
	for _, method := range didMethods {
		if did, err := didForPublicJWK(method, publicJWK); err == nil {
			return "kid", vc.DefaultVerificationMethodID(did), nil
		}
	}
	return "", nil, fmt.Errorf("the Issuer binds this Credential to a DID of %v; this wallet names its keys with did:jwk and did:key", didMethods)
}

// didForPublicJWK expresses a public key as a did:jwk or a did:key.
func didForPublicJWK(method string, publicJWK intcrypto.JWK) (string, error) {
	switch method {
	case "did:jwk":
		return vc.DIDJWKFromJSON(publicJWK)
	case "did:key":
		switch publicJWK.Kty {
		case "EC":
			publicKey, err := intcrypto.ParseECPublicKeyFromJWK(publicJWK)
			if err != nil {
				return "", err
			}
			return vc.DIDKeyFromECPublicKey(publicKey)
		case "OKP":
			publicKey, err := intcrypto.ParseEd25519PublicKeyFromJWK(publicJWK)
			if err != nil {
				return "", err
			}
			return vc.DIDKeyFromEd25519PublicKey(publicKey)
		case "RSA":
			publicKey, err := intcrypto.ParseRSAPublicKeyFromJWK(publicJWK)
			if err != nil {
				return "", err
			}
			return vc.DIDKeyFromRSAPublicKey(publicKey)
		}
		return "", fmt.Errorf("key type %q has no did:key form in this wallet", publicJWK.Kty)
	}
	return "", fmt.Errorf("did method %q is not one this wallet names keys in", method)
}

// walletOwnKeyDIDURL returns the DID URL of the wallet's active key in the
// wallet's own did:key or did:jwk. It is "" when the wallet's DID is of
// another method or holds a different key: the signing algorithm, and so the
// active key, can change after the DID was derived.
func walletOwnKeyDIDURL(wallet *walletMaterial) string {
	subject := strings.TrimSpace(wallet.Subject)
	if !strings.HasPrefix(subject, "did:jwk:") && !strings.HasPrefix(subject, "did:key:") {
		return ""
	}
	methodID := vc.DefaultVerificationMethodID(subject)
	didKey, err := vc.RetrieveLocalVerificationMethodJWK(methodID, "authentication")
	if err != nil {
		return ""
	}
	if _, thumbprint, err := walletActiveJWK(wallet); err != nil || strings.TrimSpace(didKey.Thumbprint()) != thumbprint {
		return ""
	}
	return methodID
}

func (s *walletHarnessServer) createCredentialProofJWT(wallet *walletMaterial, cNonce string, audience string, bindingMethods []string) (string, error) {
	// This pre-authorized wallet deliberately omits iss because its access is
	// anonymous at the OAuth client layer.
	if strings.TrimSpace(cNonce) == "" {
		return "", fmt.Errorf("c_nonce is required for proof")
	}
	pubJWK, _, err := walletActiveJWK(wallet)
	if err != nil {
		return "", err
	}
	keyHeader, keyReference, err := proofKeyReference(bindingMethods, pubJWK, walletOwnKeyDIDURL(wallet))
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"aud":   firstNonEmpty(strings.TrimSpace(audience), s.issuerBaseURL+"/oid4vci"),
		"nonce": cNonce,
		"iat":   now.Unix(),
		"jti":   randomValue(20),
	}
	return walletSignToken(wallet, claims, map[string]interface{}{
		"typ":     "openid4vci-proof+jwt",
		keyHeader: keyReference,
	})
}

// createCredentialProofJWTs builds proofs.jwt for a Credential Request. A
// request for one Credential carries one proof, by the wallet's own key, or
// by the persistent device key for mso_mdoc, which the Issuer binds into the
// MSO deviceKeyInfo.deviceKey. Every proof of a batch request is by a new key
// (OpenID4VCI 1.0 Section 3.3.2: "each credential should be bound to different
// cryptographic keys"), and none is by a key the wallet uses again: OpenID4VP
// 1.0 Section 15.5 names "the public key a Credential is bound to" as a way to
// link presentations, and each instance of a batch is presented once
// (credential_instances.go). The keys are returned in proof order; the caller
// keeps the ones a Credential comes back bound to.
func (s *walletHarnessServer) createCredentialProofJWTs(
	wallet *walletMaterial,
	cNonce string,
	audience string,
	bindingMethods []string,
	mdocFormat bool,
	proofCount int,
) ([]string, []*walletHolderKey, error) {
	batchAlgorithm := "ES256"
	if !mdocFormat {
		ownKey, err := walletActiveHolderKey(wallet)
		if err != nil {
			return nil, nil, err
		}
		batchAlgorithm = ownKey.Algorithm
		if proofCount <= 1 {
			if err := refuseExpiredKey(wallet, ownKey, time.Now()); err != nil {
				return nil, nil, err
			}
			proof, err := s.createCredentialProofJWT(wallet, cNonce, audience, bindingMethods)
			if err != nil {
				return nil, nil, err
			}
			return []string{proof}, []*walletHolderKey{ownKey}, nil
		}
	} else if proofCount <= 1 {
		deviceKey, ok := s.deviceHolderKey()
		if !ok {
			return nil, nil, fmt.Errorf("wallet device key is unavailable")
		}
		if err := refuseExpiredKey(wallet, deviceKey, time.Now()); err != nil {
			return nil, nil, err
		}
		proof, err := s.createMdocDeviceProofJWT(cNonce, audience)
		if err != nil {
			return nil, nil, err
		}
		return []string{proof}, []*walletHolderKey{deviceKey}, nil
	}
	proofJWTs := make([]string, 0, proofCount)
	proofKeys := make([]*walletHolderKey, 0, proofCount)
	for len(proofJWTs) < proofCount {
		batchKey, err := newBatchProofKey(batchAlgorithm)
		if err != nil {
			return nil, nil, err
		}
		batchProof, err := createBatchProofJWT(batchKey, cNonce, audience, bindingMethods)
		if err != nil {
			return nil, nil, err
		}
		proofJWTs = append(proofJWTs, batchProof)
		proofKeys = append(proofKeys, batchKey)
	}
	return proofJWTs, proofKeys, nil
}

// storeIssuedCredentials stores every Credential of a Credential Response and
// leaves active, and returns, the one bound to the key of the request's first
// proof. offeredKeys are the keys of the request's proofs in proof order; it
// is empty when the request carried none.
//
// OpenID4VCI 1.0 Section 8.3: "Each key provided by the Wallet is used to bind
// to, at most, one Credential." The response does not say which proof a
// Credential answers, so each Credential is matched to its key by the key it
// names. A Credential that names a key the wallet sent no proof for is one the
// wallet could never present, so it is refused, and so is a second Credential
// for a key the response has already used: two Credentials on one key are
// linkable by that key wherever they are presented. Section 11.1: "Partial errors
// during issuance of multiple Credentials as a batch (e.g., one of the
// Credentials could not be stored) MUST be treated as the overall issuance
// flow failing", so when one Credential fails, none of the response is kept.
//
// validate checks the issuer signature of each Credential before it is stored,
// whoever issued it (issuedCredentialValidator).
func (s *walletHarnessServer) storeIssuedCredentials(
	ctx context.Context,
	wallet *walletMaterial,
	credentialPayload map[string]interface{},
	offeredKeys []*walletHolderKey,
	credentialConfigID string,
	credentialFormatHint string,
	validate func(credential string, credentialFormat string) error,
) (walletCredentialMaterial, error) {
	rawCredentials, err := credentialResponseValues(credentialPayload)
	if err != nil {
		return walletCredentialMaterial{}, err
	}
	if wallet.Credentials == nil {
		wallet.Credentials = make(map[string]walletCredentialMaterial)
	}
	if wallet.ProofKeys == nil {
		wallet.ProofKeys = make(map[string]*walletHolderKey)
	}
	previousActive := walletActiveCredential(wallet, "")
	hadActive := strings.TrimSpace(wallet.CredentialID) != ""
	previousRecords := make(map[string]walletCredentialMaterial)
	var (
		stored        []walletCredentialMaterial
		newRecordIDs  []string
		keptProofKeys []string
	)
	fail := func(failure error) (walletCredentialMaterial, error) {
		for _, credentialID := range newRecordIDs {
			delete(wallet.Credentials, credentialID)
		}
		for credentialID, record := range previousRecords {
			wallet.Credentials[credentialID] = record
		}
		for _, thumbprint := range keptProofKeys {
			delete(wallet.ProofKeys, thumbprint)
		}
		if hadActive {
			activateWalletCredential(wallet, previousActive)
		} else {
			activateWalletCredential(wallet, walletCredentialMaterial{})
		}
		return walletCredentialMaterial{}, failure
	}

	batchID := ""
	if len(rawCredentials) > 1 {
		batchID = randomValue(16)
	}
	proofIndexes := make(map[string]int, len(offeredKeys))
	for proofIndex, key := range offeredKeys {
		proofIndexes[key.Thumbprint] = proofIndex
	}
	boundKeys := make(map[string]struct{}, len(rawCredentials))
	eventCredentials := make([]map[string]interface{}, 0, len(rawCredentials))
	for _, rawCredential := range rawCredentials {
		credential, err := credentialPayloadToString(rawCredential)
		if err != nil {
			return fail(err)
		}
		if strings.TrimSpace(credential) == "" {
			continue
		}
		credentialFormat := firstNonEmpty(
			strings.TrimSpace(asString(credentialPayload["format"])),
			strings.TrimSpace(credentialFormatHint),
			summaryFormat(summarizeCredential(credential)),
		)
		if err := validate(credential, credentialFormat); err != nil {
			return fail(&walletAPIError{Status: http.StatusBadGateway, Code: "wallet_import_failed", Description: err.Error()})
		}
		thumbprint := credentialHolderKeyThumbprint(credential, credentialFormat)
		proofIndex, offered := proofIndexes[thumbprint]
		if thumbprint != "" && len(offeredKeys) > 0 {
			if !offered {
				return fail(&walletAPIError{
					Status: http.StatusBadGateway,
					Code:   "wallet_import_failed",
					Description: fmt.Sprintf(
						"the Credential is bound to a key with JWK Thumbprint %s, which is not one of the %d the wallet sent a proof for (OpenID4VCI 1.0 Section 8.3)",
						thumbprint, len(offeredKeys),
					),
				})
			}
			if _, bound := boundKeys[thumbprint]; bound {
				return fail(&walletAPIError{
					Status: http.StatusBadGateway,
					Code:   "wallet_import_failed",
					Description: fmt.Sprintf(
						"the Credential Response binds more than one Credential to the key with JWK Thumbprint %s (OpenID4VCI 1.0 Section 8.3)",
						thumbprint,
					),
				})
			}
			boundKeys[thumbprint] = struct{}{}
			if _, held := s.holderKey(wallet, thumbprint); !held {
				wallet.ProofKeys[thumbprint] = offeredKeys[proofIndex]
				keptProofKeys = append(keptProofKeys, thumbprint)
			}
		}
		knownIDs := make(map[string]walletCredentialMaterial, len(wallet.Credentials))
		for credentialID, record := range wallet.Credentials {
			knownIDs[credentialID] = record
		}
		if err := s.bindCredential(wallet, credential, credentialConfigID, credentialFormat); err != nil {
			return fail(&walletAPIError{Status: http.StatusBadGateway, Code: "wallet_import_failed", Description: fmt.Sprintf("bind credential: %v", err)})
		}
		record := walletActiveCredential(wallet, "")
		if previous, existed := knownIDs[record.CredentialID]; existed {
			if _, saved := previousRecords[record.CredentialID]; !saved {
				previousRecords[record.CredentialID] = previous
			}
		} else {
			newRecordIDs = append(newRecordIDs, record.CredentialID)
		}
		if batchID != "" {
			record.BatchID = batchID
			wallet.Credentials[record.CredentialID] = record
		}
		stored = append(stored, record)
		eventCredential := map[string]interface{}{
			"credential_id": record.CredentialID,
			"format":        record.Format,
		}
		if thumbprint != "" {
			eventCredential["holder_key_thumbprint"] = thumbprint
		}
		if offered {
			eventCredential["proof_index"] = proofIndex
		}
		eventCredentials = append(eventCredentials, eventCredential)
	}
	if len(stored) == 0 {
		return fail(&walletAPIError{Status: http.StatusBadGateway, Code: "wallet_import_failed", Description: "credential response missing credential"})
	}
	primary := stored[0]
	if len(offeredKeys) > 0 {
		for _, record := range stored {
			if record.HolderKeyThumbprint == offeredKeys[0].Thumbprint {
				primary = record
				break
			}
		}
	}
	activateWalletCredential(wallet, primary)
	if transcript := protocolTranscriptFrom(ctx); transcript != nil {
		eventData := map[string]interface{}{
			"rfc_reference":        "OpenID4VCI 1.0 Section 8.3",
			"proof_count":          len(offeredKeys),
			"credential_count":     len(stored),
			"credentials":          eventCredentials,
			"active_credential_id": primary.CredentialID,
		}
		if batchID != "" {
			eventData["batch_id"] = batchID
		}
		transcript.addEvent("crypto", "Store Issued Credentials", eventData)
	}
	return primary, nil
}

// removeWalletCredential deletes a stored Credential together with the other
// instances of its batch, their refresh context, and the proof keys that only
// they were bound to.
func removeWalletCredential(wallet *walletMaterial, credentialID string) {
	if wallet == nil {
		return
	}
	record, found := wallet.Credentials[credentialID]
	if !found {
		return
	}
	for _, instance := range credentialInstances(wallet, record) {
		delete(wallet.Credentials, instance.CredentialID)
	}
	delete(wallet.Refresh, credentialRefreshKey(record))
	dropUnboundProofKeys(wallet)
}

func confirmationClaimPresent(claims map[string]interface{}) bool {
	cnf, _ := claims["cnf"].(map[string]interface{})
	return len(cnf) > 0
}

func holderKeyThumbprintFromCredential(credential string) string {
	normalized := strings.TrimSpace(credential)
	if normalized == "" {
		return ""
	}
	payload := map[string]interface{}(nil)
	if envelope, err := vc.ParseSDJWTEnvelope(normalized); err == nil && envelope != nil {
		decoded, err := intcrypto.DecodeTokenWithoutValidation(strings.TrimSpace(envelope.IssuerSignedJWT))
		if err != nil || decoded == nil {
			return ""
		}
		processed, _, procErr := vc.ProcessSDJWTDisclosures(map[string]interface{}(decoded.Payload), envelope.Disclosures)
		if procErr == nil && processed != nil {
			payload = processed
		} else {
			payload = decoded.Payload
		}
	} else {
		decoded, err := intcrypto.DecodeTokenWithoutValidation(normalized)
		if err != nil || decoded == nil {
			return ""
		}
		payload = decoded.Payload
	}
	cnf, _ := payload["cnf"].(map[string]interface{})
	if cnf == nil {
		return ""
	}
	if jkt := strings.TrimSpace(asString(cnf["jkt"])); jkt != "" {
		return jkt
	}
	rawJWK, _ := cnf["jwk"].(map[string]interface{})
	if rawJWK == nil {
		return ""
	}
	encoded, err := json.Marshal(rawJWK)
	if err != nil {
		return ""
	}
	var jwk intcrypto.JWK
	if err := json.Unmarshal(encoded, &jwk); err != nil {
		return ""
	}
	return strings.TrimSpace(jwk.Thumbprint())
}

func credentialResponseValues(payload map[string]interface{}) ([]interface{}, error) {
	rawCredentials, ok := payload["credentials"]
	if !ok {
		return nil, fmt.Errorf("credential response missing credentials")
	}
	credentials, ok := rawCredentials.([]interface{})
	if !ok || len(credentials) == 0 {
		return nil, fmt.Errorf("credential response credentials must be a non-empty array")
	}
	values := make([]interface{}, 0, len(credentials))
	for index, rawEntry := range credentials {
		entry, ok := rawEntry.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("credential response credentials[%d] must be an object", index)
		}
		credential, ok := entry["credential"]
		if !ok {
			return nil, fmt.Errorf("credential response credentials[%d] missing credential", index)
		}
		values = append(values, credential)
	}
	return values, nil
}

func (s *walletHarnessServer) resolveWalletScopeKey(req walletSubmitRequest) (string, error) {
	lookingGlassSessionID := strings.TrimSpace(req.LookingGlassSessionID)
	if lookingGlassSessionID != "" {
		return "lg:" + lookingGlassSessionID, nil
	}

	requestID := strings.TrimSpace(req.RequestID)
	if requestID != "" {
		return "req:" + requestID, nil
	}

	requestJWT := strings.TrimSpace(req.Request)
	if requestJWT != "" {
		decodedRequest, err := intcrypto.DecodeTokenWithoutValidation(requestJWT)
		if err == nil {
			if requestObjectID := strings.TrimSpace(asString(decodedRequest.Payload["jti"])); requestObjectID != "" {
				return "req:" + requestObjectID, nil
			}
		}
		sum := sha256.Sum256([]byte(requestJWT))
		return "req:ext-" + hex.EncodeToString(sum[:12]), nil
	}

	if s.strictIsolation {
		return "", fmt.Errorf("session isolation key is required provide looking_glass_session_id or request_id")
	}
	return "legacy:shared", nil
}

func scopeKeyFingerprint(scopeKey string) string {
	digest := sha256.Sum256([]byte(strings.TrimSpace(scopeKey)))
	encoded := hex.EncodeToString(digest[:])
	if len(encoded) < 12 {
		return encoded
	}
	return encoded[:12]
}

func requestBaseURL(r *http.Request) string {
	if r == nil {
		return ""
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if forwardedProto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); forwardedProto != "" {
		scheme = forwardedProto
	}
	host := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" {
		return ""
	}
	return scheme + "://" + host
}

func activeJWKForKeyMaterial(keySet *intcrypto.KeySet, signingAlgorithm string) (intcrypto.JWK, error) {
	if keySet == nil {
		return intcrypto.JWK{}, fmt.Errorf("wallet key material is unavailable")
	}
	var kid string
	switch signingAlgorithm {
	case "ES256":
		kid = keySet.ECKeyID()
	case "RS256":
		kid = keySet.RSAKeyID()
	case "EdDSA":
		kid = keySet.Ed25519KeyID()
	default:
		return intcrypto.JWK{}, fmt.Errorf("unsupported signing algorithm %q", signingAlgorithm)
	}
	publicJWK, found := keySet.GetJWKByID(kid)
	if !found {
		return intcrypto.JWK{}, fmt.Errorf("wallet public jwk is unavailable for algorithm %s", signingAlgorithm)
	}
	return publicJWK, nil
}

func deriveWalletDIDWeb(baseURL string, scopeKey string) (string, error) {
	normalizedBaseURL := strings.TrimSpace(baseURL)
	if normalizedBaseURL == "" {
		return "", fmt.Errorf("wallet public base URL is required for did:web")
	}
	parsed, err := url.Parse(normalizedBaseURL)
	if err != nil {
		return "", fmt.Errorf("parse wallet public base URL: %w", err)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("wallet public base URL host is required for did:web")
	}
	hostSegment := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(parsed.Host)), ":", "%3A")
	pathSegments := []string{}
	if fingerprint := scopeKeyFingerprint(scopeKey); fingerprint != "" {
		pathSegments = append(pathSegments, "wallet", fingerprint)
	}
	identifierSegments := []string{hostSegment}
	for _, segment := range pathSegments {
		identifierSegments = append(identifierSegments, url.PathEscape(strings.TrimSpace(segment)))
	}
	return "did:web:" + strings.Join(identifierSegments, ":"), nil
}

func walletDIDSubjectFromDocumentRequest(r *http.Request) (string, error) {
	baseURL := requestBaseURL(r)
	if strings.TrimSpace(baseURL) == "" {
		return "", fmt.Errorf("wallet public base URL is required")
	}
	parsedBaseURL, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("parse wallet public base URL: %w", err)
	}
	hostSegment := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(parsedBaseURL.Host)), ":", "%3A")
	if hostSegment == "" {
		return "", fmt.Errorf("wallet did:web host is required")
	}
	cleanPath := path.Clean("/" + strings.TrimSpace(r.URL.Path))
	if cleanPath == "/.well-known/did.json" {
		return "did:web:" + hostSegment, nil
	}
	if !strings.HasSuffix(cleanPath, "/did.json") {
		return "", fmt.Errorf("request path %q is not a did document path", cleanPath)
	}
	trimmedPath := strings.Trim(strings.TrimSuffix(cleanPath, "/did.json"), "/")
	if trimmedPath == "" {
		return "did:web:" + hostSegment, nil
	}
	pathSegments := strings.Split(trimmedPath, "/")
	identifierSegments := []string{hostSegment}
	for _, segment := range pathSegments {
		if strings.TrimSpace(segment) == "" {
			continue
		}
		identifierSegments = append(identifierSegments, url.PathEscape(strings.TrimSpace(segment)))
	}
	return "did:web:" + strings.Join(identifierSegments, ":"), nil
}

func buildWalletDIDDocument(wallet *walletMaterial) (map[string]interface{}, error) {
	if wallet == nil {
		return nil, fmt.Errorf("wallet is unavailable")
	}
	publicJWK, err := activeJWKForKeyMaterial(wallet.KeySet, wallet.SigningAlgorithm)
	if err != nil {
		return nil, err
	}
	methodID, err := walletVerificationMethodID(wallet)
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"@context": []string{"https://www.w3.org/ns/did/v1"},
		"id":       strings.TrimSpace(wallet.Subject),
		"verificationMethod": []interface{}{
			map[string]interface{}{
				"id":           methodID,
				"type":         "JsonWebKey2020",
				"controller":   strings.TrimSpace(wallet.Subject),
				"publicKeyJwk": publicJWK,
			},
		},
		"authentication":  []interface{}{methodID},
		"assertionMethod": []interface{}{methodID},
	}, nil
}

func (s *walletHarnessServer) pruneExpiredWalletsLocked(now time.Time) {
	if s.walletSessionTTL <= 0 {
		return
	}
	for walletID, wallet := range s.wallets {
		if wallet == nil {
			delete(s.wallets, walletID)
			continue
		}
		if now.Sub(wallet.LastAccess) > s.walletSessionTTL {
			delete(s.wallets, walletID)
		}
	}
}

// getOrCreateWallet returns the wallet of a session scope, creating it with
// fresh key material on first use. A session has one wallet. Its subject is
// always the DID that WALLET_DID_METHOD derives from the wallet's own key (or,
// for did:web, from the wallet's own origin), so the wallet never names itself
// with an identifier it holds no key for.
func (s *walletHarnessServer) getOrCreateWallet(scopeKey string, requestBaseURL string) (*walletMaterial, error) {
	normalizedScope := strings.TrimSpace(scopeKey)
	if normalizedScope == "" {
		if s.strictIsolation {
			return nil, fmt.Errorf("session isolation key is required")
		}
		normalizedScope = "legacy:shared"
	}

	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredWalletsLocked(now)

	if existing, ok := s.wallets[normalizedScope]; ok && existing != nil {
		existing.LastAccess = now
		return existing, nil
	}
	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		return nil, fmt.Errorf("create wallet keyset: %w", err)
	}
	signingAlgorithm, err := resolveWalletSigningAlgorithm(envOrDefault("WALLET_DEFAULT_SIGNING_ALG", "ES256"))
	if err != nil {
		return nil, err
	}
	didMethod := firstNonEmpty(strings.TrimSpace(s.walletDIDMethod), "key")
	subject := ""
	switch didMethod {
	case "key":
		switch signingAlgorithm {
		case "ES256":
			subject, err = vc.DIDKeyFromECPublicKey(keySet.ECPublicKey())
		case "EdDSA":
			subject, err = vc.DIDKeyFromEd25519PublicKey(keySet.Ed25519PublicKey())
		case "RS256":
			subject, err = vc.DIDKeyFromRSAPublicKey(keySet.RSAPublicKey())
		}
	case "jwk":
		publicJWK, publicJWKErr := activeJWKForKeyMaterial(keySet, signingAlgorithm)
		if publicJWKErr != nil {
			err = publicJWKErr
		} else {
			subject, err = vc.DIDJWKFromJSON(publicJWK)
		}
	case "web":
		subject, err = deriveWalletDIDWeb(requestBaseURL, normalizedScope)
	default:
		err = fmt.Errorf("unsupported did method %q", didMethod)
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(subject) == "" {
		return nil, fmt.Errorf("no did:%s subject can be derived for signing algorithm %q", didMethod, signingAlgorithm)
	}
	wallet := &walletMaterial{
		ScopeKey:         normalizedScope,
		Subject:          subject,
		KeySet:           keySet,
		SigningAlgorithm: signingAlgorithm,
		DIDMethod:        didMethod,
		Credentials:      make(map[string]walletCredentialMaterial),
		CreatedAt:        now,
		LastAccess:       now,
	}
	s.wallets[normalizedScope] = wallet
	return wallet, nil
}

func (s *walletHarnessServer) bindCredential(wallet *walletMaterial, credentialJWT string, credentialConfigID string, credentialFormat string) error {
	normalizedCredential := strings.TrimSpace(credentialJWT)
	if normalizedCredential == "" {
		return fmt.Errorf("credential is required")
	}

	// mso_mdoc credentials are base64url CBOR (not a JWT/SD-JWT), so binding
	// them needs mso_mdoc-specific handling rather than the generic path
	// below. vc.MSOMdocFormat means vc.DefaultCredentialFormatRegistry() can
	// parse mso_mdoc now, so this is no longer a parse-capability gap, but
	// bindMdocCredential still does two things the generic path has no
	// concept of: verifying issuer authentication against the wallet's IACA
	// trust anchors, and refusing a credential whose device key the wallet
	// does not hold.
	if strings.EqualFold(strings.TrimSpace(credentialFormat), credentialFormatMsoMdoc) {
		return s.bindMdocCredential(wallet, normalizedCredential, credentialConfigID)
	}

	parsedCredential, err := vc.DefaultCredentialFormatRegistry().ParseAnyCredential(normalizedCredential)
	if err != nil {
		return fmt.Errorf("credential parse failed: %w", err)
	}
	// A credential names its holder's key in one of two places. A W3C
	// credential carries the holder's DID in credentialSubject.id, which the
	// wallet checks against its own key when it presents the credential
	// (createVPToken). An SD-JWT VC carries the key in cnf; its sub is the
	// identifier the Issuer knows the Subject by, and SD-JWT VC draft 11
	// Section 3.2.2.2 says "There is no requirement for a binding to exist
	// between sub and cnf claims", so sub is not compared with anything of
	// the wallet's.
	if strings.TrimSpace(parsedCredential.Subject) == "" && !confirmationClaimPresent(parsedCredential.Claims) {
		return fmt.Errorf("credential is missing subject binding")
	}
	if wallet.Credentials == nil {
		wallet.Credentials = make(map[string]walletCredentialMaterial)
	}
	summary := summarizeCredential(normalizedCredential)
	normalizedCredentialID := ""
	if decodedCredential, decodeErr := intcrypto.DecodeTokenWithoutValidation(normalizedCredential); decodeErr == nil {
		normalizedCredentialID = strings.TrimSpace(asString(decodedCredential.Payload["jti"]))
	}
	if normalizedCredentialID == "" {
		sum := sha256.Sum256([]byte(normalizedCredential))
		normalizedCredentialID = hex.EncodeToString(sum[:16])
	}
	normalizedCredentialFormat := strings.TrimSpace(credentialFormat)
	if normalizedCredentialFormat == "" {
		normalizedCredentialFormat = summaryFormat(summary)
	}
	normalizedCredentialConfigID := strings.TrimSpace(credentialConfigID)
	now := time.Now().UTC()
	record := walletCredentialMaterial{
		CredentialID:              normalizedCredentialID,
		CredentialJWT:             normalizedCredential,
		Format:                    normalizedCredentialFormat,
		CredentialConfigurationID: normalizedCredentialConfigID,
		VCT:                       summaryVCT(summary),
		Doctype:                   summaryDoctype(summary),
		HolderKeyThumbprint:       credentialHolderKeyThumbprint(normalizedCredential, normalizedCredentialFormat),
		IssuedAt:                  now,
		UpdatedAt:                 now,
	}
	if existing, ok := wallet.Credentials[normalizedCredentialID]; ok {
		if !existing.IssuedAt.IsZero() {
			record.IssuedAt = existing.IssuedAt
		}
		record.BatchID = existing.BatchID
		if record.CredentialConfigurationID == "" {
			record.CredentialConfigurationID = existing.CredentialConfigurationID
		}
		if record.Format == "" {
			record.Format = existing.Format
		}
		if record.VCT == "" {
			record.VCT = existing.VCT
		}
		if record.Doctype == "" {
			record.Doctype = existing.Doctype
		}
	}
	wallet.Credentials[normalizedCredentialID] = record
	activateWalletCredential(wallet, record)
	return nil
}

func credentialRefreshRequired(credentialJWT string, minRemaining time.Duration) (bool, error) {
	normalizedCredential := strings.TrimSpace(credentialJWT)
	if normalizedCredential == "" {
		return true, fmt.Errorf("credential is required")
	}
	// Tried directly, ahead of the registry, rather than gated on
	// parsedCredential.Format: mso_mdoc has no expectedUpdate-driven refresh
	// signal analogous to a JWT exp claim beyond ValidityInfo.ValidUntil
	// read here, and decodeMdocIssuerSignedB64 fails fast on non-mdoc input,
	// so trying it first costs nothing for the other four formats and needs
	// no separate format check.
	if issuerSigned, err := decodeMdocIssuerSignedB64(normalizedCredential); err == nil {
		msoBytes, _, err := mdoc.ParseIssuerAuth(issuerSigned.IssuerAuth)
		if err != nil {
			return true, fmt.Errorf("parse mso_mdoc IssuerAuth: %w", err)
		}
		mso, err := mdoc.DecodeMSOBytes(msoBytes)
		if err != nil {
			return true, fmt.Errorf("decode mso_mdoc MSO: %w", err)
		}
		if mso.ValidityInfo.ValidUntil.IsZero() {
			return false, nil
		}
		return time.Until(mso.ValidityInfo.ValidUntil) <= minRemaining, nil
	}
	parsedCredential, err := vc.DefaultCredentialFormatRegistry().ParseAnyCredential(normalizedCredential)
	if err != nil {
		return true, fmt.Errorf("parse credential: %w", err)
	}
	if parsedCredential.ExpiresAt.IsZero() {
		return false, nil
	}
	return time.Until(parsedCredential.ExpiresAt) <= minRemaining, nil
}

func buildOID4VCIOfferRequest(credentialConfigID string) map[string]interface{} {
	offerBody := make(map[string]interface{})
	if normalizedConfigID := strings.TrimSpace(credentialConfigID); normalizedConfigID != "" {
		offerBody["credential_configuration_ids"] = []string{normalizedConfigID}
	}
	// wallet_user_id is intentionally omitted. A holder DID identifies wallet
	// key material; it is not an identity-provider database key. The issuer
	// selects its designated default identity when no explicit user is chosen.
	return offerBody
}

func (s *walletHarnessServer) validateAllowedURL(raw string) (string, error) {
	parsed, err := url.ParseRequestURI(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("unsupported URL scheme %q", parsed.Scheme)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("URL userinfo is not allowed")
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Host))
	if host != s.targetHost {
		return "", fmt.Errorf("URL host %q is not allowed", host)
	}
	return parsed.String(), nil
}

func withNoStoreHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		next.ServeHTTP(w, r)
	})
}

func withCORS(next http.Handler, allowedOrigins map[string]struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		originAllowed := false
		if origin != "" {
			if _, ok := allowedOrigins[origin]; ok {
				originAllowed = true
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, X-Wallet-Session, X-Looking-Glass-Session")
				w.Header().Set("Access-Control-Max-Age", "600")
				w.Header().Set("Vary", "Origin")
			}
		}
		if r.Method == http.MethodOptions {
			if origin != "" && !originAllowed {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func parseOriginAllowList(raw string) map[string]struct{} {
	allowed := make(map[string]struct{})
	for _, candidate := range strings.Split(raw, ",") {
		normalized := strings.TrimSpace(candidate)
		if normalized == "" {
			continue
		}
		parsed, err := url.ParseRequestURI(normalized)
		if err != nil {
			continue
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			continue
		}
		if parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			continue
		}
		allowed[parsed.Scheme+"://"+parsed.Host] = struct{}{}
	}
	return allowed
}

func parseURLAllowList(raw string) map[string]struct{} {
	allowed := make(map[string]struct{})
	for _, candidate := range strings.Split(raw, ",") {
		normalized := strings.TrimSpace(candidate)
		if normalized == "" {
			continue
		}
		parsed, err := url.ParseRequestURI(normalized)
		if err != nil {
			continue
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			continue
		}
		if parsed.Host == "" || parsed.User != nil {
			continue
		}
		allowed[strings.TrimRight(parsed.String(), "/")] = struct{}{}
	}
	return allowed
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	// Marshal before writing the status so a serialization failure surfaces as a
	// clear 500 rather than an opaque empty 200: the previous streaming encoder
	// wrote the 200 header first, then silently dropped the encode error, leaving
	// the client with a successful-looking empty body.
	body, err := json.Marshal(payload)
	if err != nil {
		log.Printf("wallet harness: response serialization failed: %v", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"server_error","error_description":"response serialization failed"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func systemRootsWithAdditionalPEM(rawPEM string) (*x509.CertPool, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if strings.TrimSpace(rawPEM) != "" && !roots.AppendCertsFromPEM([]byte(rawPEM)) {
		return nil, fmt.Errorf("WALLET_VERIFIER_X509_TRUST_ANCHOR_PEM contains no valid certificates")
	}
	return roots, nil
}

// explicitRootsFromPEM reads PEM certificates as the only trust anchors of one
// purpose. source names where they came from, for the error. It returns nil
// when there are none.
func explicitRootsFromPEM(source string, rawPEM string) (*x509.CertPool, error) {
	if strings.TrimSpace(rawPEM) == "" {
		return nil, nil
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(rawPEM)) {
		return nil, fmt.Errorf("%s contains no valid certificates", source)
	}
	return roots, nil
}

func envOrDefault(key string, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}

func parseBoolEnv(key string, fallback bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if raw == "" {
		return fallback
	}
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func asString(value interface{}) string {
	str, _ := value.(string)
	return strings.TrimSpace(str)
}

func randomValue(size int) string {
	if size <= 0 {
		size = 24
	}
	raw := make([]byte, size)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)[:size]
}

func oneLine(value string) string {
	replacer := strings.NewReplacer("\n", " ", "\r", " ", "\t", " ")
	return strings.TrimSpace(replacer.Replace(value))
}
