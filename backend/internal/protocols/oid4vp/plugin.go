package oid4vp

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
	"github.com/go-chi/chi/v5"
)

const (
	requestObjectTTL = 5 * time.Minute
)

// The key set keeps a retired signing key published for the longest lifetime
// declared here and by the other packages that sign with it.
func init() {
	crypto.DeclareSignedLifetime("OpenID4VP Request Object", requestObjectTTL)
}

// defaultDCQLQuery is the canonical presentation request used when a verifier
// creates an authorization request without an explicit dcql_query or scope. As
// The default targets the ISO/IEC 18013-5 mobile driving licence
// (mso_mdoc). SD-JWT VC and the W3C formats remain fully selectable by sending
// an explicit dcql_query (or scope) that names them.
var defaultDCQLQuery = map[string]interface{}{
	"credentials": []map[string]interface{}{
		{
			"id":     "mdl",
			"format": "mso_mdoc",
			"meta": map[string]interface{}{
				"doctype_value": "org.iso.18013.5.1.mDL",
			},
			"claims": []map[string]interface{}{
				{"path": []string{"org.iso.18013.5.1", "family_name"}},
				{"path": []string{"org.iso.18013.5.1", "document_number"}},
			},
		},
	},
}

type requestSession struct {
	ID string
	// TransactionID is the second of the "Two cryptographically random
	// numbers" of OID4VP 1.0 Section 14.3.3, the one "used to ensure that only
	// a legitimate component of the Verifier can obtain the Authorization
	// Response data". It is returned once, to the party that created the
	// request, and is in nothing the Wallet is sent: not the request_uri, not
	// the Request Object, not the Response Endpoint's reply.
	TransactionID string `json:",omitempty"`
	// ResponseCode is the "fresh secret (Response Code)" of OID4VP 1.0
	// Section 14.2. The Response Endpoint creates it when it has processed
	// the Authorization Response and returns it in redirect_uri; the result
	// is then released only to a caller that passes it. Empty when the
	// Response Endpoint returned no redirect_uri.
	ResponseCode   string `json:",omitempty"`
	ClientID       string
	ClientIDPrefix ClientIDPrefix
	Nonce          string
	State          string
	ResponseMode   string
	ResponseURI    string
	RedirectURI    string
	// ScopeAlias is the scope value of a request made with one, and
	// DCQLQuery the DCQL query the request asks for: the dcql_query it
	// carries, or the query ScopeAlias stands for (OID4VP 1.0 Section 5.5).
	ScopeAlias       string
	DCQLQuery        string
	RequestJWT       string
	RequestURIMethod string `json:",omitempty"`
	WalletNonce      string `json:",omitempty"`
	WalletMetadata   string `json:",omitempty"`
	// MdocHandover is an optional pre-encoded CBOR Handover override for the
	// shared mdoc SessionTranscript ([null, null, Handover]). The
	// production path reconstructs the real OID4VP 1.0 OpenID4VPHandover from the
	// session parameters (client_id, nonce, response_uri) plus the response
	// encryption key thumbprint via reconstructSessionHandover, so this field is
	// normally empty and is retained only so tests can pin an exact handover.
	MdocHandover []byte
	// VPFormatsSupported is the vp_formats_supported value this request sent in
	// client_metadata. A W3C Presentation is checked against it (OID4VP 1.0
	// Appendix B.1.3.1.3 and B.1.3.2.3).
	VPFormatsSupported map[string]interface{} `json:",omitempty"`
	// ResponseEncryptionJWK is the verifier's ephemeral EC response-encryption
	// key for an encrypted response mode (direct_post.jwt, dc_api.jwt). It
	// carries the private d so the verifier can decrypt the JWE response, and
	// for mso_mdoc its RFC 7638 thumbprint is bound into the OpenID4VPHandover.
	// It is persisted with the short-lived (requestObjectTTL) request session
	// under 0600 and never leaves the verifier.
	ResponseEncryptionJWK *crypto.JWK `json:",omitempty"`
	// Profile narrows the allowed option set when set to "haip". In
	// HAIP mode the verifier requires DCQL, an encrypted response mode, ES256,
	// and (for signed requests) the x509_hash Client Identifier Prefix, and
	// rejects out-of-profile choices. Empty means the general (non-HAIP) profile,
	// which keeps every existing option available and unchanged.
	Profile string `json:",omitempty"`
	// Origin is the Verifier's Web Origin for the W3C Digital Credentials API
	// path (response_mode dc_api / dc_api.jwt). It is the value bound into the
	// OpenID4VPDCAPIHandover (OID4VP 1.0 Appendix B.2.6.2, NOT prefixed with
	// "origin:") and, with the "origin:" prefix, is the response audience
	// (Appendix A.4). Empty for the redirect path.
	Origin string `json:",omitempty"`
	// ExpectedOrigins is the expected_origins request parameter for signed DC API
	// requests (OID4VP 1.0 Appendix A.2); retained for evidence/inspection.
	ExpectedOrigins []string `json:",omitempty"`
	// ResponseEncEnc records the JWE content-encryption algorithm advertised for
	// this session (A128GCM or, under HAIP, A256GCM). Empty defaults to A128GCM.
	ResponseEncEnc string `json:",omitempty"`
	CreatedAt      time.Time
	ExpiresAt      time.Time
	Result         *models.OID4VPVerificationResult
	// ErrorResponse is the Authorization Error Response the Wallet sent for
	// this request in place of a VP Token (OID4VP 1.0 Section 8.5). A request
	// ends with a Result or with an ErrorResponse, never both.
	ErrorResponse *authorizationErrorResponse `json:",omitempty"`
}

// isDCAPI reports whether this session uses the W3C Digital Credentials API
// invocation path (response_mode dc_api or dc_api.jwt), which selects the
// OpenID4VPDCAPIHandover transcript variant and the origin-bound response
// audience instead of the redirect handover and client_id audience.
func (s *requestSession) isDCAPI() bool {
	return isDCAPIResponseMode(s.ResponseMode)
}

// expectedResponseAudience returns the audience the wallet must bind the
// response to: for the DC API path it is the Origin prefixed with "origin:"
// (OID4VP 1.0 Appendix A.4); otherwise it is the Verifier's client_id.
func (s *requestSession) expectedResponseAudience() string {
	if s.isDCAPI() && strings.TrimSpace(s.Origin) != "" {
		return dcAPIAudience(s.Origin)
	}
	return s.ClientID
}

// returnsRedirectURI reports whether the Response Endpoint answers this
// request's Authorization Response with a redirect_uri. HAIP 1.0 Section 5.1:
// "Verifiers MUST include redirect_uri in the HTTP response to the Wallet's
// HTTP POST to the response_uri, as defined in Section 8.2 of [OIDF.OID4VP]."
// A request outside the HAIP profile can be answered by a Wallet on another
// device, whose user agent holds no session to redirect back to, so its
// reply carries none (OID4VP 1.0 Section 8.2 makes redirect_uri OPTIONAL).
func (s *requestSession) returnsRedirectURI() bool {
	return !s.isDCAPI() && s.Profile == profileHAIP
}

// Plugin implements OpenID for Verifiable Presentations with DCQL-first semantics.
type Plugin struct {
	*plugin.BasePlugin

	keySet       *crypto.KeySet
	lookingGlass *lookingglass.Engine
	baseURL      string

	supportedClientIDPrefixes map[ClientIDPrefix]struct{}
	verifierAttestation       *verifierAttestationIssuer
	x509SANDNSSigner          *x509RequestSigner

	// mdocTrustAnchors is the ISO/IEC 18013-5 IACA root pool the verifier chains
	// presented mso_mdoc document-signer certificates to (issuer PKI).
	// The trust anchor is the IACA root, never the DS certificate.
	mdocTrustAnchors *x509.CertPool
	// sdJWTIssuerTrustAnchors is the CA root pool the verifier chains the x5c
	// of every presented SD-JWT VC to (SD-JWT VC draft 11 Section 3.5, X.509
	// Certificates): the roots the operator configured for other issuers and
	// the root the issuer of this deployment persisted.
	sdJWTIssuerTrustAnchors *x509.CertPool
	// trustedW3CIssuerID is the Credential Issuer Identifier of the issuer
	// this deployment runs. It is the one issuer whose jwt_vc_json,
	// jwt_vc_json-ld and ldp_vc credentials the verifier accepts, by the keys
	// in the key set that issuer publishes (issuer_trust.go).
	trustedW3CIssuerID string
	// mdocTrustAnchorCerts retains the same IACA root(s) in parsed form so the
	// verifier can read each root's SubjectKeyIdentifier for the HAIP mso_mdoc
	// Authority Key Identifier Trusted Authorities Query (HAIP 1.0 Section 5).
	mdocTrustAnchorCerts []*x509.Certificate
	// issuerRoots tracks the root file the issuer of this deployment writes,
	// so the three fields above follow it when a root is replaced
	// (issuerTrust).
	issuerRoots issuerRootWatch

	// dataDir is the configured persistence root. When set, the auto-generated
	// x509_hash request-signing certificate is persisted under it so the
	// HAIP-mandated x509_hash Client Identifier (the SHA-256 of the leaf) stays
	// stable across restarts rather than churning every process start.
	dataDir string

	mu              sync.RWMutex
	requests        map[string]*requestSession
	requestsByState map[string]string
	// requestsByTransaction maps a transaction_id to its request_id. The
	// result of a request is looked up through it and through nothing else.
	requestsByTransaction map[string]string
	requestSessionDir     string

	stopPruning chan struct{}
}

// NewPlugin creates a new OID4VP plugin instance.
func NewPlugin() *Plugin {
	return &Plugin{
		BasePlugin: plugin.NewBasePlugin(plugin.PluginInfo{
			ID:          "oid4vp",
			Name:        "OpenID4VP",
			Version:     "1.0.0",
			Description: "OpenID for Verifiable Presentations with DCQL-first request contracts",
			Tags:        []string{"vc", "oid4vp", "presentation", "dcql"},
			RFCs:        []string{"OpenID4VP 1.0", "OAuth 2.0", "JOSE"},
		}),
		supportedClientIDPrefixes: DefaultClientIDPrefixSet(),
		requests:                  make(map[string]*requestSession),
		requestsByState:           make(map[string]string),
		requestsByTransaction:     make(map[string]string),
	}
}

// Initialize wires shared services used by OID4VP.
func (p *Plugin) Initialize(ctx context.Context, config plugin.PluginConfig) error {
	_ = ctx

	p.SetConfig(config)
	p.baseURL = strings.TrimRight(config.BaseURL, "/")
	if p.baseURL == "" {
		p.baseURL = "http://localhost:8080"
	}
	p.dataDir = strings.TrimSpace(config.DataDir)
	if ks, ok := config.KeySet.(*crypto.KeySet); ok {
		p.keySet = ks
	}
	if lg, ok := config.LookingGlass.(*lookingglass.Engine); ok {
		p.lookingGlass = lg
	}
	p.trustedW3CIssuerID = p.baseURL + "/oid4vci"
	if err := p.configureVerifierIdentities(); err != nil {
		return fmt.Errorf("configure verifier identities: %w", err)
	}
	if err := p.initMdocTrustAnchors(strings.TrimSpace(config.DataDir)); err != nil {
		return fmt.Errorf("configure mso_mdoc trust anchors: %w", err)
	}
	if err := p.initSDJWTIssuerTrustAnchors(strings.TrimSpace(config.DataDir)); err != nil {
		return fmt.Errorf("configure SD-JWT issuer trust anchors: %w", err)
	}
	p.issuerRoots.watch(strings.TrimSpace(config.DataDir))
	if dataDir := strings.TrimSpace(config.DataDir); dataDir != "" {
		if err := p.loadRequestSessions(filepath.Join(dataDir, "vc", "oid4vp_request_sessions")); err != nil {
			return fmt.Errorf("load oid4vp request sessions: %w", err)
		}
	}
	p.stopPruning = make(chan struct{})
	go p.pruneExpiredSessions()
	return nil
}

// Shutdown closes plugin lifecycle resources.
func (p *Plugin) Shutdown(ctx context.Context) error {
	_ = ctx
	if p.stopPruning != nil {
		close(p.stopPruning)
	}
	return nil
}

func (p *Plugin) pruneExpiredSessions() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopPruning:
			return
		case <-ticker.C:
			p.evictExpiredSessions()
		}
	}
}

func (p *Plugin) evictExpiredSessions() {
	now := time.Now().UTC()

	p.mu.Lock()
	defer p.mu.Unlock()

	for _, session := range p.requests {
		if now.After(session.ExpiresAt.Add(requestSessionGrace)) {
			p.forgetRequestSessionLocked(session)
		}
	}
}

// forgetRequestSessionLocked removes a request session with every value that
// finds it: its request_id, its state and its transaction_id. Its nonce and
// its result go with it.
func (p *Plugin) forgetRequestSessionLocked(session *requestSession) {
	delete(p.requests, session.ID)
	if session.State != "" {
		delete(p.requestsByState, session.State)
	}
	if session.TransactionID != "" {
		delete(p.requestsByTransaction, session.TransactionID)
	}
	p.removeRequestSessionFileLocked(session.ID)
}

// RegisterRoutes registers OID4VP verifier endpoints.
func (p *Plugin) RegisterRoutes(router chi.Router) {
	router.Post("/request/create", p.handleCreateAuthorizationRequest)
	router.Get("/request/{requestID}", p.handleGetAuthorizationRequest)
	router.Post("/request/{requestID}", p.handlePostAuthorizationRequest)
	router.Get(verifierAttestationCAPath, p.handleVerifierAttestationCA)
	router.Get(requestSignerCAPath, p.handleRequestSignerCA)
	router.Post("/response", p.handleWalletResponse)
	router.Post("/result", p.handleVerificationResult)
}

// GetInspectors returns OID4VP-specific inspectors.
func (p *Plugin) GetInspectors() []plugin.Inspector {
	return []plugin.Inspector{
		{
			ID:          "oid4vp-request-inspector",
			Name:        "OID4VP Request Inspector",
			Description: "Inspect authorization requests, direct_post transport payloads, and policy decisions",
			Type:        "request",
		},
	}
}

// GetFlowDefinitions returns executable OID4VP flow definitions.
func (p *Plugin) GetFlowDefinitions() []plugin.FlowDefinition {
	return []plugin.FlowDefinition{
		{
			ID:          "oid4vp-direct-post",
			Name:        "OID4VP DCQL + direct_post",
			Description: "Verifier creates an Authorization Request with a DCQL query: a signed Request Object published at a request_uri, or unsigned Authorization Request parameters under the redirect_uri Client Identifier Prefix (OID4VP §5.9.3). Wallet reads the request, evaluates the query, and posts vp_token to response_uri using direct_post (OID4VP §5, §8.2).",
			Executable:  true,
			Category:    "verification",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Create Authorization Request",
					Description: "Verifier builds the request with a DCQL query or scope alias and binds a fresh nonce and state. Under x509_san_dns, x509_hash and verifier_attestation it is a signed Request Object (typ=oauth-authz-req+jwt) published at a request_uri. Under redirect_uri it is not signed and is sent as Authorization Request parameters (OID4VP §5.1, §5.9.3).",
					From:        "Verifier",
					To:          "Wallet",
					Type:        "request",
					Parameters: map[string]string{
						"client_id":     "Verifier identifier with supported Client Identifier Prefix (REQUIRED)",
						"response_type": "vp_token (REQUIRED)",
						"response_mode": "direct_post (REQUIRED)",
						"response_uri":  "Verifier endpoint for wallet callback (REQUIRED for direct_post)",
						"dcql_query":    "Credential query object (XOR with scope — exactly one REQUIRED)",
						"nonce":         "Cryptographically random replay protection nonce (REQUIRED)",
						"state":         "Session correlation value for request-response binding (REQUIRED)",
						"exp":           "Request Object expiration timestamp (signed requests only)",
					},
					Security: []string{
						"A Request Object is signed as JWT with typ=oauth-authz-req+jwt",
						"A redirect_uri request cannot be signed: the wallet has no trusted key to verify it with, so it learns only where the response goes (OID4VP §5.9.3)",
						"Exactly one of dcql_query or scope alias must be present (XOR contract)",
						"response_uri is required and redirect_uri must be absent for direct_post mode",
						"Client Identifier Prefix must follow OpenID4VP client identification rules and be verifiable by wallet and verifier",
						"Nonce must be cryptographically random and unique per request",
					},
				},
				{
					Order:       2,
					Name:        "Fetch Request Object",
					Description: "For a signed request, Wallet fetches the Request Object from the Verifier's request_uri endpoint via GET or POST (OID4VP §5.10). An unsigned redirect_uri request has no request_uri and skips this step: its parameters arrived with the request.",
					From:        "Wallet",
					To:          "Verifier",
					Type:        "request",
					Parameters: map[string]string{
						"request_uri": "URI referencing the Request Object (signed requests only)",
					},
					Security: []string{
						"Wallet must validate request object JWT signature before processing",
						"Wallet refuses a Request Object under redirect_uri with invalid_request_object: no key is associated with the client (RFC 9101 §6.2)",
						"Wallet must verify typ header is oauth-authz-req+jwt",
						"Request object must not be expired (exp claim check)",
					},
				},
				{
					Order:       3,
					Name:        "Wallet Presentation Submission",
					Description: "Wallet evaluates the DCQL query, selects matching credentials, builds a Presentation in each credential's format, and posts vp_token + state to the Verifier's response_uri (OID4VP §8.1, §8.2).",
					From:        "Wallet",
					To:          "Verifier",
					Type:        "request",
					Parameters: map[string]string{
						"vp_token": "JSON object keyed by Credential Query id; each value is an array of Presentations in that query's format (REQUIRED)",
						"state":    "State value from original authorization request (REQUIRED)",
					},
					Security: []string{
						"dc+sd-jwt: the Key Binding JWT carries the request nonce and the Verifier's Client Identifier as aud, and is signed by the cnf key (Appendix B.3.6)",
						"jwt_vc_json: the presentation JWT carries nonce and aud, and is signed by a verification method of the holder DID in iss (Appendix B.1.3.1.5)",
						"ldp_vc: the Data Integrity proof carries the request nonce as challenge and the Client Identifier as domain (Appendix B.1.3.2.5)",
						"mso_mdoc: the DeviceResponse is bound to the request through the SessionTranscript (Appendix B.2.6)",
						"Presented credential must satisfy the Credential Query it is keyed under",
					},
				},
				{
					Order:       4,
					Name:        "Verifier Validation + Policy Decision",
					Description: "Verifier resolves the request session by state, validates the VP token signature and claims, verifies credential evidence, and evaluates the verifier policy (OID4VP §6).",
					From:        "Verifier",
					To:          "Verifier",
					Type:        "internal",
					Parameters: map[string]string{
						"nonce_binding":       "Each Presentation must carry the request nonce",
						"audience_binding":    "Each Presentation must name the Verifier's Client Identifier",
						"expiry_check":        "Presentation and credential must not be expired",
						"holder_binding":      "Presentation must be signed by the key the credential is bound to: cnf for dc+sd-jwt, the DID in credentialSubject.id for jwt_vc_json and ldp_vc, the device key for mso_mdoc",
						"credential_evidence": "Presented credential issuer, signature, subject, and disclosed claims must satisfy verifier trust policy",
						"dcql_claims":         "All required claim paths from DCQL query must be present in disclosed claims",
					},
					Security: []string{
						"Policy decision is stored as allowed/denied with reason codes",
						"All checks must pass for policy to return allowed",
						"Credential signature and issuer trust must be verified before policy allow",
					},
				},
				{
					Order:       5,
					Name:        "Response Endpoint Answer",
					Description: "Verifier answers the processed Authorization Response or Authorization Error Response with 200 and a JSON object (OID4VP §8.2). Under the HAIP profile the object carries redirect_uri, with a fresh Response Code in its fragment, and the Wallet redirects the user agent there (OID4VP §8.2, HAIP §5.1). Outside the profile the object is empty.",
					From:        "Verifier",
					To:          "Wallet",
					Type:        "response",
					Parameters: map[string]string{
						"redirect_uri": "Absolute URI at the origin of response_uri, with response_code in the fragment (HAIP profile)",
					},
					Security: []string{
						"The Response Code is 256 bits from the system's random source, created after the Authorization Response is processed (OID4VP §8.2)",
						"It is in the fragment, which a user agent sends to no server",
						"The Wallet must redirect the user agent to redirect_uri when it is present (OID4VP §8.2)",
					},
				},
				{
					Order:       6,
					Name:        "Result Release",
					Description: "The session that created the request posts its transaction_id to the Verifier's result interface (OID4VP §13.3, §14.3.3). When a redirect_uri was returned, the Verifier releases the result only with the Response Code that redirect delivered (OID4VP §14.2, HAIP §5.1). A request the Wallet answered with an Authorization Error Response releases that error, with the status authorization_error (OID4VP §8.5).",
					From:        "Verifier",
					To:          "Verifier",
					Type:        "internal",
					Parameters: map[string]string{
						"transaction_id": "Returned at request creation to its creator, and in nothing the Wallet is sent (REQUIRED)",
						"response_code":  "Response Code from the redirect_uri fragment (REQUIRED when a redirect_uri was returned)",
					},
					Security: []string{
						"The request_id, which the request_uri and the Request Object carry, reads no result",
						"Without the Response Code the status is awaiting_redirect and no result is released",
						"A Response Code that is not the one returned for the transaction is refused with 403 access_denied",
						"A result is released once; the transaction_id, state, nonce and Response Code are invalidated with it (OID4VP 1.0 Section 13.3)",
					},
				},
			},
		},
		{
			ID:          "oid4vp-direct-post-jwt",
			Name:        "OID4VP DCQL + direct_post.jwt",
			Description: "Verifier creates an Authorization Request: a signed Request Object published at a request_uri, or unsigned Authorization Request parameters under the redirect_uri Client Identifier Prefix (OID4VP §5.9.3). Wallet reads it, encrypts the Authorization Response (vp_token and state) as an unsigned JWE to the Verifier's ephemeral ECDH-ES key, and posts it to response_uri. Verifier decrypts and validates (OID4VP §5, §8.3, §8.3.1).",
			Executable:  true,
			Category:    "verification",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Create Authorization Request",
					Description: "Verifier builds the request with a DCQL query and response_mode=direct_post.jwt. Under x509_san_dns, x509_hash and verifier_attestation it is a signed Request Object (typ=oauth-authz-req+jwt) published at a request_uri. Under redirect_uri it is not signed and is sent as Authorization Request parameters (OID4VP §5.1, §5.9.3).",
					From:        "Verifier",
					To:          "Wallet",
					Type:        "request",
					Parameters: map[string]string{
						"client_id":     "Verifier identifier with supported Client Identifier Prefix (REQUIRED)",
						"response_type": "vp_token (REQUIRED)",
						"response_mode": "direct_post.jwt (REQUIRED)",
						"response_uri":  "Verifier endpoint for encrypted wallet callback (REQUIRED)",
						"dcql_query":    "Credential query object (XOR with scope)",
						"nonce":         "Cryptographically random replay protection nonce (REQUIRED)",
						"state":         "Session correlation value (REQUIRED)",
					},
					Security: []string{
						"A Request Object is signed as JWT with typ=oauth-authz-req+jwt",
						"A redirect_uri request cannot be signed: the wallet has no trusted key to verify it with (OID4VP §5.9.3)",
						"response_uri is required and redirect_uri must be absent for direct_post.jwt",
						"Wallet encrypts response using verifier-published key material and supported JWE parameters",
					},
				},
				{
					Order:       2,
					Name:        "Fetch Request Object",
					Description: "For a signed request, Wallet fetches the Request Object from the Verifier's request_uri via GET or POST (OID4VP §5.10). An unsigned redirect_uri request has no request_uri and skips this step.",
					From:        "Wallet",
					To:          "Verifier",
					Type:        "request",
					Parameters: map[string]string{
						"request_uri": "URI referencing the Request Object (signed requests only)",
					},
					Security: []string{
						"Wallet must validate request object JWT signature",
						"Wallet refuses a Request Object under redirect_uri with invalid_request_object (RFC 9101 §6.2)",
						"Wallet must verify typ header is oauth-authz-req+jwt",
						"Request must not be expired",
					},
				},
				{
					Order:       3,
					Name:        "Wallet Encrypted Response",
					Description: "Wallet builds the Authorization Response parameters (vp_token and state) as the JSON payload of an unsigned, encrypted JWT, encrypts it to the ECDH-ES key in client_metadata.jwks with an enc from encrypted_response_enc_values_supported, and posts it as the response parameter to response_uri (OID4VP §8.3, §8.3.1).",
					From:        "Wallet",
					To:          "Verifier",
					Type:        "request",
					Parameters: map[string]string{
						"response": "Compact JWE whose payload is a JSON object with vp_token and state as top-level members (REQUIRED)",
					},
					Security: []string{
						"The Authorization Response is an unsigned, encrypted JWT (OID4VP §8.3)",
						"JWE alg must equal the alg of the chosen key in client_metadata.jwks, and the JWE kid must equal that key's kid",
						"JWE enc must be one of encrypted_response_enc_values_supported",
						"state travels inside the JWE payload; the form carries only response",
						"Each Presentation in vp_token carries the same nonce and audience binding as under direct_post",
					},
				},
				{
					Order:       4,
					Name:        "Decrypt + Validate + Policy Decision",
					Description: "Verifier decrypts the JWE response with the ephemeral key of this request, checks state, extracts vp_token, verifies each Presentation and its credential, and evaluates verifier policy (OID4VP §8.3, §8.3.1, §8.6).",
					From:        "Verifier",
					To:          "Verifier",
					Type:        "internal",
					Parameters: map[string]string{
						"jwe_decryption":    "Decrypt response JWE with the ephemeral ECDH-ES private key kept on the request session",
						"state_consistency": "state in the JWE payload must match state from the request",
						"vp_token_checks":   "nonce binding, audience binding, expiry, holder binding, issuer signature against the verifier's trust anchors and trusted issuer keys",
					},
					Security: []string{
						"Decryption failure rejects the entire response",
						"All VP token validation checks from direct_post apply after decryption",
						"Policy decision is stored as allowed/denied with reason codes",
					},
				},
				{
					Order:       5,
					Name:        "Response Endpoint Answer",
					Description: "Verifier answers the processed Authorization Response or Authorization Error Response with 200 and a JSON object (OID4VP §8.2). Under the HAIP profile the object carries redirect_uri, with a fresh Response Code in its fragment, and the Wallet redirects the user agent there (OID4VP §8.2, HAIP §5.1). Outside the profile the object is empty.",
					From:        "Verifier",
					To:          "Wallet",
					Type:        "response",
					Parameters: map[string]string{
						"redirect_uri": "Absolute URI at the origin of response_uri, with response_code in the fragment (HAIP profile)",
					},
					Security: []string{
						"The Response Code is 256 bits from the system's random source, created after the Authorization Response is processed (OID4VP §8.2)",
						"It is in the fragment, which a user agent sends to no server",
						"The Wallet must redirect the user agent to redirect_uri when it is present (OID4VP §8.2)",
					},
				},
				{
					Order:       6,
					Name:        "Result Release",
					Description: "The session that created the request posts its transaction_id to the Verifier's result interface (OID4VP §13.3, §14.3.3). When a redirect_uri was returned, the Verifier releases the result only with the Response Code that redirect delivered (OID4VP §14.2, HAIP §5.1). A request the Wallet answered with an Authorization Error Response releases that error, with the status authorization_error (OID4VP §8.5).",
					From:        "Verifier",
					To:          "Verifier",
					Type:        "internal",
					Parameters: map[string]string{
						"transaction_id": "Returned at request creation to its creator, and in nothing the Wallet is sent (REQUIRED)",
						"response_code":  "Response Code from the redirect_uri fragment (REQUIRED when a redirect_uri was returned)",
					},
					Security: []string{
						"The request_id, which the request_uri and the Request Object carry, reads no result",
						"Without the Response Code the status is awaiting_redirect and no result is released",
						"A Response Code that is not the one returned for the transaction is refused with 403 access_denied",
						"A result is released once; the transaction_id, state, nonce and Response Code are invalidated with it (OID4VP 1.0 Section 13.3)",
					},
				},
			},
		},
	}
}

// GetDemoScenarios returns flow scenarios for OID4VP.
func (p *Plugin) GetDemoScenarios() []plugin.DemoScenario {
	return []plugin.DemoScenario{
		{
			ID:          "oid4vp-direct-post",
			Name:        "DCQL direct_post",
			Description: "Create a verifier request, then submit wallet presentation through direct_post",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Create Request", Description: "Build the authorization request with DCQL + nonce", Auto: true},
				{Order: 2, Name: "Wallet Submit", Description: "External wallet posts vp_token + state to response_uri", Auto: false},
				{Order: 3, Name: "Inspect Result", Description: "Review verification result and policy decision", Auto: true},
			},
		},
		{
			ID:          "oid4vp-direct-post-jwt",
			Name:        "DCQL direct_post.jwt",
			Description: "Create a verifier request and submit encrypted wallet response as direct_post.jwt",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Create JWT Request", Description: "Issue typ=oauth-authz-req+jwt request", Auto: true},
				{Order: 2, Name: "Encrypted Wallet Post", Description: "External wallet submits JWE response to response_uri", Auto: false},
				{Order: 3, Name: "Decrypt + Evaluate", Description: "Inspect verifier validation outcome", Auto: true},
			},
		},
	}
}

func (p *Plugin) getSessionFromRequest(r *http.Request) string {
	if sessionID := r.Header.Get("X-Looking-Glass-Session"); sessionID != "" {
		return sessionID
	}
	return r.URL.Query().Get("lg_session")
}

func (p *Plugin) emitEvent(sessionID string, eventType lookingglass.EventType, title string, data map[string]interface{}, annotations ...lookingglass.Annotation) {
	if p.lookingGlass == nil || sessionID == "" {
		return
	}
	p.lookingGlass.NewEventBroadcaster(sessionID).Emit(eventType, title, data, annotations...)
}

func (p *Plugin) vpAnnotation(key string) []lookingglass.Annotation {
	annotationSet := lookingglass.NewAnnotationLibrary().OID4VPAnnotations()
	if items, ok := annotationSet[key]; ok {
		return items
	}
	return nil
}

func (p *Plugin) verifierBaseURL() string {
	return p.baseURL + "/oid4vp"
}

// requestSessionGrace is how long a request session is kept after it expires,
// so that a result can still be read once the request itself is no longer
// answerable. A session whose result has been read is removed at once.
const requestSessionGrace = 2 * requestObjectTTL

// requestSessionIDPattern is the shape of a request_id as randomValue makes
// it. A request_id is the only thing used as a session file name.
var requestSessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// openRequestSessionRoot opens the session directory as a root. Every session
// file is read, written, renamed and removed through it, so no file name and
// no symbolic link inside the directory leads to a file outside it.
func (p *Plugin) openRequestSessionRoot() (*os.Root, error) {
	return os.OpenRoot(p.requestSessionDir)
}

// loadRequestSessions reads the durable request sessions, once, at startup.
// Each session has its own file under dir, named by its request_id, so a
// request reads and writes one session however many are live. A running
// verifier answers from memory; the files exist so that a restart does not
// lose a request a wallet is still answering.
func (p *Plugin) loadRequestSessions(dir string) error {
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.requestSessionDir = dir
	root, err := p.openRequestSessionRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, entry := range entries {
		name := entry.Name()
		requestID, isSession := strings.CutSuffix(name, ".json")
		if entry.IsDir() || !isSession || !requestSessionIDPattern.MatchString(requestID) {
			continue
		}
		raw, err := root.ReadFile(name)
		if err != nil {
			return err
		}
		var session requestSession
		if err := json.Unmarshal(raw, &session); err != nil {
			return fmt.Errorf("decode request session %s: %w", name, err)
		}
		if session.ID != requestID {
			return fmt.Errorf("request session file %s holds session %q", name, session.ID)
		}
		if now.After(session.ExpiresAt.Add(requestSessionGrace)) {
			p.removeRequestSessionFileLocked(requestID)
			continue
		}
		p.requests[requestID] = &session
		if state := strings.TrimSpace(session.State); state != "" {
			p.requestsByState[state] = requestID
		}
		if session.TransactionID != "" {
			p.requestsByTransaction[session.TransactionID] = requestID
		}
	}
	return nil
}

// persistRequestSessionLocked writes one session to its own file.
func (p *Plugin) persistRequestSessionLocked(session *requestSession) error {
	if p.requestSessionDir == "" {
		return nil
	}
	if !requestSessionIDPattern.MatchString(session.ID) {
		return fmt.Errorf("request session id cannot name a file")
	}
	serialized, err := json.Marshal(session)
	if err != nil {
		return err
	}
	root, err := p.openRequestSessionRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	sessionFile := session.ID + ".json"
	tempFile := sessionFile + ".tmp"
	if err := root.WriteFile(tempFile, serialized, 0o600); err != nil {
		return err
	}
	return root.Rename(tempFile, sessionFile)
}

// removeRequestSessionFileLocked deletes the file of a session that has been
// evicted.
func (p *Plugin) removeRequestSessionFileLocked(requestID string) {
	if p.requestSessionDir == "" || !requestSessionIDPattern.MatchString(requestID) {
		return
	}
	root, err := p.openRequestSessionRoot()
	if err != nil {
		return
	}
	defer root.Close()
	_ = root.Remove(requestID + ".json")
}

func (p *Plugin) randomValue(size int) string {
	if size <= 0 {
		size = 24
	}
	raw := make([]byte, size)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)[:size]
}

func randomAuthorizationNonce() (string, error) {
	// OID4VP 1.0 §5.2 requires a fresh, cryptographically random nonce with
	// sufficient entropy. Encode all 32 random bytes (256 bits) so empirical
	// entropy estimators remain above 128 bits.
	nonce, err := randomSecret()
	if err != nil {
		return "", fmt.Errorf("generate authorization nonce: %w", err)
	}
	return nonce, nil
}

// randomSecret returns 32 bytes from crypto/rand, base64url encoded: 256
// bits, above the "128 bits or more" OID4VP 1.0 Section 8.2 recommends for
// the random value in a redirect_uri.
func randomSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeOID4VPError(w http.ResponseWriter, status int, code string, description string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": description,
	})
}

func writeServerError(w http.ResponseWriter, action string, err error) {
	writeOID4VPError(w, http.StatusInternalServerError, "server_error", fmt.Sprintf("%s: %v", action, err))
}
