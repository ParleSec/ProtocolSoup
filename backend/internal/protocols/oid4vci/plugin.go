package oid4vci

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/dpop"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mdoc"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/internal/outbound"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
	"github.com/go-chi/chi/v5"
)

const (
	tokenTTL                      = 5 * time.Minute
	nonceTTL                      = 5 * time.Minute
	refreshTokenTTL               = 7 * 24 * time.Hour
	deferredReadyDelay            = 3 * time.Second
	issuerInitiatedTransactionTTL = 10 * time.Minute
	// batchCredentialIssuanceBatchSize is OID4VCI 1.0 §11.2.3
	// batch_credential_issuance.batch_size: maximum proofs.jwt array length
	// accepted in one Credential Request. Must be >= 2 when the metadata
	// object is advertised.
	batchCredentialIssuanceBatchSize = 20
)

// The key set keeps a retired signing key published for the longest lifetime
// declared here and by the other packages that sign with it. The SD-JWT VC,
// mdoc and status list signatures are made with the Document Signer key, not
// a key of the key set, so they are not declared.
func init() {
	crypto.DeclareSignedLifetime("OpenID4VCI access token", tokenTTL)
	crypto.DeclareSignedLifetime("OpenID4VCI refresh token", refreshTokenTTL)
	crypto.DeclareSignedLifetime("jwt_vc_json, jwt_vc_json-ld or ldp_vc Credential", jwtCredentialLifetime)
}

type offerRecord struct {
	ID             string
	Offer          models.VCCredentialOffer
	TxCodeRequired bool
	TxCodeValue    string
	WalletID       string
	Deferred       bool
	Exchanged      bool
	CreatedAt      time.Time
	ExpiresAt      time.Time
}

type accessGrant struct {
	Token string
	// Subject is the End-User the grant was issued for: the Mock IdP user id,
	// the same value the Mock IdP puts in an ID Token's sub.
	Subject string
	// ClientID is the client_id the token was issued to. It is empty only for
	// a Pre-Authorized Code Token Request sent without a client_id, which
	// OID4VCI 1.0 calls anonymous access (Appendix G.3.1). A proof's iss is
	// checked against it (Appendix F.1).
	ClientID                   string
	WalletID                   string
	CredentialConfigurationIDs map[string]struct{}
	CredentialIdentifiers      map[string]string
	AuthorizationDetailsUsed   bool
	OfferID                    string
	IssuerState                string
	Deferred                   bool
	ExpiresAt                  time.Time
	// JKT is the RFC 7638 JWK thumbprint this access token is bound to when
	// it was issued against a DPoP proof (RFC 9449 Section 4.1). Empty for
	// ordinary bearer-issued tokens, which continue to work unchanged.
	JKT string
}

// refreshGrant retains OID4VCI authorization state across refresh_token
// redemptions so refreshed access tokens keep the same credential bindings.
type refreshGrant struct {
	Subject                    string
	WalletID                   string
	CredentialConfigurationIDs map[string]struct{}
	CredentialIdentifiers      map[string]string
	AuthorizationDetailsUsed   bool
	IssuerState                string
	// RequireDPoP is true when the access token issued with this refresh
	// token was DPoP-bound. FAPI2 sender-constrained refresh must then present
	// a DPoP proof even when the refresh token itself is bound only to a
	// Client Instance Key (OAuth2-ATCA §10.3).
	RequireDPoP bool
}

type issuerInitiatedTransaction struct {
	StatusID                   string
	IssuerState                string
	SessionID                  string
	ClientID                   string
	CredentialConfigurationIDs []string
	Status                     string
	CreatedAt                  time.Time
	UpdatedAt                  time.Time
	ExpiresAt                  time.Time
}

type walletIdentity struct {
	ID             string
	UserID         string
	GivenName      string
	FamilyName     string
	Birthdate      string
	Department     string
	Degree         string
	GraduationYear int
	Claims         map[string]string
	CreatedAt      time.Time
}

type deferredCredentialArtifact struct {
	Credential   interface{}
	CredentialID string
}

type issuanceTransaction struct {
	Model       models.VCIssuanceTransaction
	Subject     string
	ReadyAt     time.Time
	Credentials []deferredCredentialArtifact
}

type notificationEvent struct {
	Event            string
	EventDescription string
	ReceivedAt       time.Time
}

type notificationRecord struct {
	ID                        string
	AccessToken               string
	CredentialConfigurationID string
	CredentialIDs             []string
	State                     string
	Events                    []notificationEvent
	EventKeys                 map[string]struct{}
	CreatedAt                 time.Time
	UpdatedAt                 time.Time
	ExpiresAt                 time.Time
}

// Plugin implements OpenID for Verifiable Credential Issuance.
type Plugin struct {
	*plugin.BasePlugin

	mockIDP *mockidp.MockIdP
	keySet  *crypto.KeySet
	mdocPKI *mdoc.IssuerPKI
	// requestEncryptionKey decrypts encrypted Credential and Deferred
	// Credential Requests and nothing else (see loadOrCreateRequestEncryptionKey).
	requestEncryptionKey     *ecdsa.PrivateKey
	lookingGlass             *lookingglass.Engine
	baseURL                  string
	credentialConfigurations map[string]credentialConfiguration
	issuerDrivers            map[string]credentialIssuerDriver

	// clientAttestationTrustAnchors anchors the x5c chain on incoming OAuth
	// 2.0 Attestation-Based Client Authentication JWTs (OAuth-Client-Attestation
	// header). Nil means the issuer accepts none -- HAIP client-attestation
	// auth is refused rather than silently downgraded (client_attestation.go).
	clientAttestationTrustAnchors *x509.CertPool
	// keyAttestationTrustAnchors anchors the x5c chain on OID4VCI 1.0 Appendix
	// D.1 Key Attestation JWTs carried in the jwt proof's key_attestation JOSE
	// header (key_attestation.go). Nil means none are accepted.
	keyAttestationTrustAnchors *x509.CertPool
	// offerEndpointGuard is the destination rule for a wallet's Credential
	// Offer Endpoint (deliverCredentialOffer). Tests replace its resolver
	// and dialer.
	offerEndpointGuard outbound.Guard

	mu                     sync.RWMutex
	offers                 map[string]*offerRecord
	offersByPreAuthCode    map[string]string
	issuerInitiatedOffers  map[string]*issuerInitiatedTransaction
	issuerInitiatedStatus  map[string]string
	accessGrants           map[string]*accessGrant
	refreshGrants          map[string]*refreshGrant
	issuanceTransactions   map[string]*issuanceTransaction
	notifications          map[string]*notificationRecord
	credentialNonces       map[string]time.Time
	statusListIndexes      map[int]struct{}
	wallets                map[string]*walletIdentity
	walletsByUserID        map[string]string
	usedAttestationPoPJTIs map[string]time.Time

	// dpopReplay tracks DPoP proof jti values (RFC 9449 Section 11.1) for
	// both this plugin's own token endpoint and its resource endpoints,
	// scoped by jkt. A distinct store instance from the oauth2 plugin's --
	// oid4vci issues and validates its own tokens independently.
	dpopReplay dpop.ReplayStore
	// dpopASNonceIssuer and dpopRSNonceIssuer put the RFC 9449 Section 8
	// nonce challenge in force at, respectively, this plugin's own token
	// endpoint (AS role) and its credential/nonce/deferred_credential
	// endpoints (RS role). Kept as two independent NonceIssuer instances,
	// each nil unless separately enabled by config, because Section 8.2
	// requires the AS and RS nonce spaces be independent even when -- as
	// here -- they belong to the same plugin instance.
	dpopASNonceIssuer *dpop.NonceIssuer
	dpopRSNonceIssuer *dpop.NonceIssuer

	stopPruning chan struct{}
}

// NewPlugin creates a new OID4VCI plugin instance.
func NewPlugin() *Plugin {
	return &Plugin{
		BasePlugin: plugin.NewBasePlugin(plugin.PluginInfo{
			ID:          "oid4vci",
			Name:        "OpenID4VCI",
			Version:     "1.0.0",
			Description: "OpenID for Verifiable Credential Issuance with multi-format VC support",
			Tags:        []string{"vc", "oid4vci", "credential-issuance", "sd-jwt", "jwt-vc", "ldp-vc"},
			RFCs:        []string{"OpenID4VCI 1.0", "OAuth 2.0", "SD-JWT VC", "VC Data Model 2.0"},
		}),
		credentialConfigurations: defaultCredentialConfigurationRegistry(),
		offers:                   make(map[string]*offerRecord),
		offersByPreAuthCode:      make(map[string]string),
		issuerInitiatedOffers:    make(map[string]*issuerInitiatedTransaction),
		issuerInitiatedStatus:    make(map[string]string),
		accessGrants:             make(map[string]*accessGrant),
		refreshGrants:            make(map[string]*refreshGrant),
		issuanceTransactions:     make(map[string]*issuanceTransaction),
		notifications:            make(map[string]*notificationRecord),
		credentialNonces:         make(map[string]time.Time),
		statusListIndexes:        make(map[int]struct{}),
		wallets:                  make(map[string]*walletIdentity),
		walletsByUserID:          make(map[string]string),
		usedAttestationPoPJTIs:   make(map[string]time.Time),
		dpopReplay:               dpop.NewMemoryReplayStore(),
	}
}

// Initialize wires shared services used by the plugin.
func (p *Plugin) Initialize(ctx context.Context, config plugin.PluginConfig) error {
	_ = ctx

	p.SetConfig(config)
	p.baseURL = strings.TrimRight(config.BaseURL, "/")
	if p.baseURL == "" {
		p.baseURL = "http://localhost:8080"
	}
	configuration := p.credentialConfigurations["UniversityDegreeCredentialSDJWTHAIP"]
	configuration.VCT = p.baseURL + "/oid4vci/credential-types/university-degree"
	p.credentialConfigurations[configuration.ID] = configuration

	if idp, ok := config.MockIdP.(*mockidp.MockIdP); ok {
		p.mockIDP = idp
	}
	if ks, ok := config.KeySet.(*crypto.KeySet); ok {
		p.keySet = ks
	}
	if lg, ok := config.LookingGlass.(*lookingglass.Engine); ok {
		p.lookingGlass = lg
	}
	p.issuerDrivers = map[string]credentialIssuerDriver{
		credentialFormatDCSdJWT:    &sdJWTCredentialIssuerDriver{plugin: p},
		credentialFormatJWTVCJSON:  &jwtVCCredentialIssuerDriver{plugin: p},
		credentialFormatJWTVCJSONL: &jwtVCCredentialIssuerDriver{plugin: p},
		credentialFormatLDPVC:      &ldpVCCredentialIssuerDriver{plugin: p},
		credentialFormatMsoMdoc:    &msoMdocCredentialIssuerDriver{plugin: p},
	}

	// Initialise the ISO/IEC 18013-5 issuer PKI (IACA root + document signer).
	// Persist under SHOWCASE_MDOC_PKI_PATH if set, otherwise under
	// {DataDir}/mdoc so the trust anchor and signing key survive restarts. An
	// empty path yields an ephemeral PKI for development and tests.
	if err := p.initIssuerPKI(config.DataDir); err != nil {
		return fmt.Errorf("initialize mso_mdoc issuer pki: %w", err)
	}
	if err := p.initClientAttestationTrust(); err != nil {
		return fmt.Errorf("initialize client attestation trust anchor: %w", err)
	}
	if err := p.initKeyAttestationTrust(); err != nil {
		return fmt.Errorf("initialize key attestation trust anchor: %w", err)
	}

	// DPoP replay store (RFC 9449 Section 11.1): reuses the same Redis
	// instance configured for the oauth2 plugin's client-assertion replay
	// cache when present, via its own store instance and RFC 9449 dpop
	// package key prefix so the two replay spaces cannot collide.
	// oid4vci's own access-grant state is already process-local (see
	// accessGrants above), so falling back to the in-memory default when no
	// Redis URL is configured is consistent with the rest of this plugin,
	// not a new single-instance limitation.
	if strings.TrimSpace(config.OAuth2ReplayRedisURL) != "" {
		dpopStore, err := dpop.NewRedisReplayStore(
			context.Background(),
			config.OAuth2ReplayRedisURL,
			config.Environment == "production",
		)
		if err != nil {
			return fmt.Errorf("initialize dpop replay store: %w", err)
		}
		if p.dpopReplay != nil {
			_ = p.dpopReplay.Close()
		}
		p.dpopReplay = dpopStore
	}

	if config.DPoPNonceRequired {
		p.dpopASNonceIssuer = dpop.NewNonceIssuer(5 * time.Minute)
	}
	if config.DPoPResourceNonceRequired {
		p.dpopRSNonceIssuer = dpop.NewNonceIssuer(5 * time.Minute)
	}

	p.stopPruning = make(chan struct{})
	go p.pruneExpiredIssuanceState()

	return nil
}

// Shutdown stops plugin lifecycle resources.
func (p *Plugin) Shutdown(ctx context.Context) error {
	_ = ctx
	if p.stopPruning != nil {
		close(p.stopPruning)
	}
	if p.dpopReplay != nil {
		return p.dpopReplay.Close()
	}
	return nil
}

func (p *Plugin) pruneExpiredIssuanceState() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopPruning:
			return
		case <-ticker.C:
			p.evictExpiredIssuanceState()
		}
	}
}

func (p *Plugin) evictExpiredIssuanceState() {
	now := time.Now().UTC()
	p.mu.Lock()
	defer p.mu.Unlock()

	for id, record := range p.offers {
		if now.After(record.ExpiresAt) {
			delete(p.offers, id)
			for code, offerID := range p.offersByPreAuthCode {
				if offerID == id {
					delete(p.offersByPreAuthCode, code)
				}
			}
		}
	}
	for issuerState, transaction := range p.issuerInitiatedOffers {
		if now.After(transaction.ExpiresAt) {
			delete(p.issuerInitiatedStatus, transaction.StatusID)
			delete(p.issuerInitiatedOffers, issuerState)
		}
	}
	for token, grant := range p.accessGrants {
		if now.After(grant.ExpiresAt) {
			delete(p.accessGrants, token)
		}
	}
	for txID, tx := range p.issuanceTransactions {
		staleCutoff := tx.ReadyAt.Add(30 * time.Minute)
		if now.After(staleCutoff) {
			delete(p.issuanceTransactions, txID)
		}
	}
	for notificationID, notification := range p.notifications {
		if now.After(notification.ExpiresAt) {
			delete(p.notifications, notificationID)
		}
	}
	for nonce, expiry := range p.credentialNonces {
		if now.After(expiry) {
			delete(p.credentialNonces, nonce)
		}
	}
	for jti, expiry := range p.usedAttestationPoPJTIs {
		if now.After(expiry) {
			delete(p.usedAttestationPoPJTIs, jti)
		}
	}
}

// RegisterOriginRoutes publishes the three metadata documents whose location
// is formed from the Credential Issuer Identifier, {origin}/oid4vci, which is
// also this issuer's authorization server issuer identifier and the iss of
// the SD-JWT VCs it signs. Each is served at the one path formed from that
// identifier. /oid4vci/.well-known/... is not a path any of the three
// specifications forms, and the same path with a terminating "/" belongs to
// another identifier.
func (p *Plugin) RegisterOriginRoutes(router chi.Router) {
	// OpenID4VCI 1.0 Section 12.2.2: "Credential Issuers publishing metadata
	// MUST make a JSON document available at the path formed by inserting the
	// string /.well-known/openid-credential-issuer into the Credential Issuer
	// Identifier between the host component and the path component, if any."
	router.Get(p.metadataWellKnownPath(), p.handleCredentialIssuerMetadata)

	// RFC 8414 Section 3, for the authorization server the Credential Issuer
	// Metadata names in authorization_servers. OpenID4VCI 1.0 Section 12.2.4:
	// "The actual OAuth 2.0 Authorization Server metadata is obtained from
	// the oauth-authorization-server well-known location as defined in
	// Section 3 of [RFC8414]."
	router.Get(p.authorizationServerMetadataWellKnownPath(), p.handleAuthorizationServerMetadata)

	// SD-JWT VC draft 11 Section 5.
	router.Get(p.jwtVCIssuerMetadataPath(), p.handleJWTVCIssuerMetadata)
}

// RegisterRoutes registers OID4VCI endpoints.
func (p *Plugin) RegisterRoutes(router chi.Router) {
	// The JWK Set the Authorization Server metadata names in jwks_uri. A
	// jwks_uri is whatever URL the metadata gives (RFC 8414 Section 2); it is
	// not formed from the issuer, so it stays under the plugin's mount.
	router.Get("/.well-known/jwks.json", p.handleJWKS)
	router.Get("/jwks", p.handleJWKS)
	router.Get("/credential-offer/{offerID}", p.handleCredentialOfferByReference)
	router.Post("/offers/pre-authorized", p.handleCreatePreAuthorizedOffer)
	router.Post("/offers/pre-authorized/by-value", p.handleCreatePreAuthorizedOfferByValue)
	router.Post("/offers/pre-authorized/deferred", p.handleCreateDeferredPreAuthorizedOffer)
	router.Post("/offers/authorization-code", p.handleCreateAuthorizationCodeOffer)
	router.Get("/offers/authorization-code/status/{statusID}", p.handleAuthorizationCodeOfferStatus)

	// The wallet that redeems an authorization_code Credential Offer runs
	// outside Looking Glass and names no session. These three endpoints
	// attribute its request to the session the offer was created from
	// (offerSession), and the exchange is recorded there in full.
	offerCapture := router.With(lookingglass.AttributedCaptureMiddleware(p.lookingGlass))
	offerCapture.Post("/token", p.handleToken)
	offerCapture.Post("/par", p.handlePushedAuthorizationRequest)
	offerCapture.Post("/credential", p.handleCredential)
	router.Get("/status-lists/{listID}", p.handleStatusList)
	router.Get(mdoc.CRLDistributionPrefix+"{name}", p.handleIACACRL)
	router.Get("/iaca/roots", p.handleIACARoots)
	router.Get("/iaca/link-certificates", p.handleIACALinkCertificates)
	router.Get("/credential-types/university-degree", p.handleUniversityDegreeTypeMetadata)
	router.Get("/contexts/university-degree/v1", p.handleUniversityDegreeContext)
	router.Post("/nonce", p.handleNonce)
	router.Post("/deferred_credential", p.handleDeferredCredential)
	router.Post("/notification", p.handleNotification)
}

// GetInspectors returns OID4VCI-focused inspectors.
func (p *Plugin) GetInspectors() []plugin.Inspector {
	return []plugin.Inspector{
		{
			ID:          "oid4vci-credential-inspector",
			Name:        "VC Issuance Inspector",
			Description: "Inspect credential offers, c_nonce challenges, and issued VC artifacts across all supported formats",
			Type:        "token",
		},
	}
}

// GetFlowDefinitions returns executable OID4VCI flow definitions.
func (p *Plugin) GetFlowDefinitions() []plugin.FlowDefinition {
	return []plugin.FlowDefinition{
		{
			ID:          "oid4vci-pre-authorized",
			Name:        "OID4VCI Pre-Authorized Code",
			Description: "Wallet resolves a credential offer URI, discovers issuer metadata, exchanges a pre-authorized code for an access token, obtains c_nonce from the Nonce Endpoint, and requests a Verifiable Credential bound to a proof JWT.",
			Executable:  true,
			Category:    "issuance",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Resolve Credential Offer",
					Description: "Wallet receives credential_offer_uri out-of-band and resolves it by fetching the credential offer object from the Credential Issuer (OID4VCI §4.1.3).",
					From:        "Wallet",
					To:          "Credential Issuer",
					Type:        "request",
					Parameters: map[string]string{
						"credential_offer_uri": "Reference URI delivered out-of-band to the wallet",
					},
					Security: []string{
						"Credential offer envelope must include exactly one of credential_offer or credential_offer_uri (XOR)",
						"Offer carries credential_issuer and credential_configuration_ids (both REQUIRED) and, for this flow, a pre-authorized_code grant",
					},
				},
				{
					Order:       2,
					Name:        "Discover Issuer Metadata",
					Description: "Wallet fetches Credential Issuer Metadata from /.well-known/openid-credential-issuer to discover supported credential configurations, endpoints, and proof requirements (OID4VCI §12.2.2).",
					From:        "Wallet",
					To:          "Credential Issuer",
					Type:        "request",
					Parameters: map[string]string{
						"metadata_path": "/.well-known/openid-credential-issuer/{issuer_path}",
					},
					Security: []string{
						"Wallet must verify credential_issuer in metadata matches the offer's credential_issuer",
						"Metadata must declare credential_configurations_supported for offered configuration IDs",
					},
				},
				{
					Order:       3,
					Name:        "Token Request (Pre-Authorized Code)",
					Description: "Wallet exchanges the pre-authorized code from the offer's grant block for an access token at the token endpoint (OID4VCI §6.1).",
					From:        "Wallet",
					To:          "Authorization Server",
					Type:        "request",
					Parameters: map[string]string{
						"grant_type":          "urn:ietf:params:oauth:grant-type:pre-authorized_code (REQUIRED)",
						"pre-authorized_code": "Code from credential offer grants block (REQUIRED)",
					},
					Security: []string{
						"Content-Type must be application/x-www-form-urlencoded",
						"Pre-authorized code is single-use and expires within offer TTL",
						"If offer grant includes tx_code object, token request must include tx_code",
					},
				},
				{
					Order:       4,
					Name:        "Token Response",
					Description: "Authorization Server validates the pre-authorized code and returns an access token (OID4VCI §6.2). The wallet obtains the proof challenge from the Nonce Endpoint.",
					From:        "Authorization Server",
					To:          "Wallet",
					Type:        "response",
					Parameters: map[string]string{
						"access_token": "Bearer token authorizing credential issuance (REQUIRED)",
						"token_type":   "Bearer, or DPoP when the Token Request carried a DPoP proof (REQUIRED)",
						"expires_in":   "Token lifetime in seconds",
						"scope":        "Scope values of the Credential Configurations the token authorizes",
					},
					Security: []string{
						"Access token is bound to specific credential_configuration_ids from the offer",
						"The Token Response carries no proof nonce: the wallet requests c_nonce from the Nonce Endpoint (OID4VCI §7)",
					},
				},
				{
					Order:       5,
					Name:        "Credential Request",
					Description: "Wallet submits a credential request with proof JWT(s) bound to the active c_nonce and the issuer audience (OID4VCI §8.2).",
					From:        "Wallet",
					To:          "Credential Issuer",
					Type:        "request",
					Parameters: map[string]string{
						"credential_configuration_id / credential_identifier": "Exactly one identifier selected according to the Token Response (REQUIRED)",
						"proofs": "Proof object keyed by proof type with a non-empty JWT array (REQUIRED when proof_types_supported declared)",
					},
					Security: []string{
						"Proof JWT header typ must be openid4vci-proof+jwt",
						"Proof header names the holder key with exactly one of jwk, kid, or x5c (OID4VCI Appendix F.1)",
						"Proof body carries aud (the Credential Issuer Identifier), iat, and nonce (a c_nonce from the Nonce Endpoint)",
						"Proof iss is OPTIONAL: when present it is the client_id, and it is omitted after anonymous pre-authorized access",
						"c_nonce is consumed on use — replayed or expired nonces are rejected",
					},
				},
				{
					Order:       6,
					Name:        "Credential Response",
					Description: "Credential Issuer validates proof key binding, nonce freshness, and audience, then returns the issued Verifiable Credential in the requested format (OID4VCI §8.3).",
					From:        "Credential Issuer",
					To:          "Wallet",
					Type:        "response",
					Parameters: map[string]string{
						"credentials":     "Array of objects containing issuer-signed credentials",
						"notification_id": "Identifier for status notification at the notification endpoint",
					},
					Security: []string{
						"Credential must be signed by the issuer using advertised key material and algorithm",
						"Format-specific integrity applies (SD-JWT disclosures, JSON-LD proofs, etc.)",
						"Wallet stores issued credential material securely for later presentation",
					},
				},
			},
		},
		{
			ID:          "oid4vci-pre-authorized-tx-code",
			Name:        "OID4VCI Pre-Authorized Code + tx_code",
			Description: "Pre-authorized credential issuance with mandatory transaction code enforcement at token exchange — the offer's grant block declares a tx_code object requiring wallet to include a user-entered code (OID4VCI §6.1).",
			Executable:  true,
			Category:    "issuance",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Resolve Credential Offer with tx_code",
					Description: "Wallet resolves credential_offer_uri and observes the tx_code object in the pre-authorized_code grant, indicating a transaction code is required at token exchange (OID4VCI §4.1.1).",
					From:        "Wallet",
					To:          "Credential Issuer",
					Type:        "request",
					Parameters: map[string]string{
						"credential_offer_uri": "Reference URI delivered out-of-band to the wallet",
					},
					Security: []string{
						"The tx_code object in the grant carries input_mode, length, and description, each OPTIONAL (OID4VCI §4.1.1)",
						"Wallet must prompt user for the transaction code before proceeding to token exchange",
					},
				},
				{
					Order:       2,
					Name:        "Discover Issuer Metadata",
					Description: "Wallet fetches Credential Issuer Metadata to discover supported configurations, endpoints, and proof requirements (OID4VCI §12.2.2).",
					From:        "Wallet",
					To:          "Credential Issuer",
					Type:        "request",
					Parameters: map[string]string{
						"metadata_path": "/.well-known/openid-credential-issuer/{issuer_path}",
					},
					Security: []string{
						"Metadata credential_issuer must match the offer's credential_issuer",
					},
				},
				{
					Order:       3,
					Name:        "Token Request with tx_code",
					Description: "Wallet includes the user-entered tx_code alongside the pre-authorized code to obtain an access token (OID4VCI §6.1).",
					From:        "Wallet",
					To:          "Authorization Server",
					Type:        "request",
					Parameters: map[string]string{
						"grant_type":          "urn:ietf:params:oauth:grant-type:pre-authorized_code (REQUIRED)",
						"pre-authorized_code": "Code from credential offer grants block (REQUIRED)",
						"tx_code":             "User-entered transaction code (REQUIRED when tx_code object present in offer)",
					},
					Security: []string{
						"A missing tx_code is refused with invalid_request and a wrong one with invalid_grant (OID4VCI §6.3)",
						"tx_code is delivered via an out-of-band channel (e.g., email, SMS)",
						"Content-Type must be application/x-www-form-urlencoded",
					},
				},
				{
					Order:       4,
					Name:        "Token Response",
					Description: "Authorization Server validates pre-authorized code and tx_code, then returns an access token (OID4VCI §6.2). The wallet obtains the proof challenge from the Nonce Endpoint.",
					From:        "Authorization Server",
					To:          "Wallet",
					Type:        "response",
					Parameters: map[string]string{
						"access_token": "Bearer token authorizing credential issuance (REQUIRED)",
						"token_type":   "Bearer, or DPoP when the Token Request carried a DPoP proof (REQUIRED)",
					},
					Security: []string{
						"Access token is bound to credential_configuration_ids from the offer",
						"The Token Response carries no proof nonce: the wallet requests c_nonce from the Nonce Endpoint (OID4VCI §7)",
					},
				},
				{
					Order:       5,
					Name:        "Credential Request",
					Description: "Wallet submits credential request with proof JWT bound to c_nonce and issuer audience (OID4VCI §8.2).",
					From:        "Wallet",
					To:          "Credential Issuer",
					Type:        "request",
					Parameters: map[string]string{
						"credential_configuration_id / credential_identifier": "Exactly one identifier selected according to the Token Response (REQUIRED)",
						"proofs": "Proof object keyed by proof type with a non-empty JWT array (REQUIRED)",
					},
					Security: []string{
						"Proof JWT typ must be openid4vci-proof+jwt",
						"Proof must bind to active c_nonce and credential issuer audience",
					},
				},
				{
					Order:       6,
					Name:        "Credential Response",
					Description: "Credential Issuer validates proof and returns the issued Verifiable Credential (OID4VCI §8.3).",
					From:        "Credential Issuer",
					To:          "Wallet",
					Type:        "response",
					Parameters: map[string]string{
						"credentials":     "Array of objects containing issuer-signed credentials",
						"notification_id": "Identifier for status notification at the notification endpoint",
					},
					Security: []string{
						"Credential is signed by the issuer and returned in the negotiated format",
					},
				},
			},
		},
		{
			ID:          "oid4vci-deferred-issuance",
			Name:        "OID4VCI Deferred Credential Issuance",
			Description: "Full pre-authorized code flow where the credential endpoint returns a transaction_id for deferred issuance — wallet polls the deferred_credential endpoint until the credential is ready (OID4VCI §9).",
			Executable:  true,
			Category:    "issuance",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Resolve Credential Offer",
					Description: "Wallet resolves credential_offer_uri from the Credential Issuer. The offer uses a pre-authorized_code grant and the issuer marks issuance for deferred delivery (OID4VCI §4.1).",
					From:        "Wallet",
					To:          "Credential Issuer",
					Type:        "request",
					Parameters: map[string]string{
						"credential_offer_uri": "Reference URI delivered out-of-band to the wallet",
					},
					Security: []string{
						"Offer envelope must include exactly one of credential_offer or credential_offer_uri",
					},
				},
				{
					Order:       2,
					Name:        "Discover Issuer Metadata",
					Description: "Wallet fetches Credential Issuer Metadata to discover supported configurations, token endpoint, nonce endpoint, and deferred_credential_endpoint (OID4VCI §12.2.2).",
					From:        "Wallet",
					To:          "Credential Issuer",
					Type:        "request",
					Parameters: map[string]string{
						"metadata_path": "/.well-known/openid-credential-issuer/{issuer_path}",
					},
					Security: []string{
						"Metadata must declare deferred_credential_endpoint for deferred issuance support",
					},
				},
				{
					Order:       3,
					Name:        "Token Request (Pre-Authorized Code)",
					Description: "Wallet exchanges the pre-authorized code for an access token (OID4VCI §6.1).",
					From:        "Wallet",
					To:          "Authorization Server",
					Type:        "request",
					Parameters: map[string]string{
						"grant_type":          "urn:ietf:params:oauth:grant-type:pre-authorized_code (REQUIRED)",
						"pre-authorized_code": "Code from credential offer grants block (REQUIRED)",
					},
					Security: []string{
						"Content-Type must be application/x-www-form-urlencoded",
					},
				},
				{
					Order:       4,
					Name:        "Token Response",
					Description: "Authorization Server returns an access token (OID4VCI §6.2); proof nonce acquisition is a separate Nonce Endpoint request.",
					From:        "Authorization Server",
					To:          "Wallet",
					Type:        "response",
					Parameters: map[string]string{
						"access_token": "Bearer token (REQUIRED)",
					},
					Security: []string{
						"Access token lineage is verified on deferred polling — only the original token can retrieve the credential",
					},
				},
				{
					Order:       5,
					Name:        "Credential Request",
					Description: "Wallet submits credential request with proof JWT bound to c_nonce. Issuer accepts proof but defers credential delivery (OID4VCI §8.2).",
					From:        "Wallet",
					To:          "Credential Issuer",
					Type:        "request",
					Parameters: map[string]string{
						"credential_configuration_id / credential_identifier": "Exactly one identifier selected according to the Token Response (REQUIRED)",
						"proofs": "Proof object keyed by proof type with a non-empty JWT array (REQUIRED)",
					},
					Security: []string{
						"Proof JWT typ must be openid4vci-proof+jwt",
						"Proof must bind to active c_nonce and credential issuer audience",
					},
				},
				{
					Order:       6,
					Name:        "Deferred Credential Response",
					Description: "Credential Issuer validates proof but responds with HTTP 202 and a transaction_id instead of an immediate credential, signalling deferred issuance (OID4VCI §8.3).",
					From:        "Credential Issuer",
					To:          "Wallet",
					Type:        "response",
					Parameters: map[string]string{
						"transaction_id": "Opaque identifier for the pending issuance transaction (REQUIRED)",
						"interval":       "Minimum seconds the wallet waits before a Deferred Credential Request (REQUIRED with transaction_id)",
					},
					Security: []string{
						"transaction_id is bound to the original access token — a different token cannot poll for this credential",
					},
				},
				{
					Order:       7,
					Name:        "Poll Deferred Endpoint",
					Description: "Wallet polls the deferred_credential endpoint with transaction_id until the credential is ready. While pending, the issuer returns HTTP 202 with the same transaction_id and an interval (OID4VCI §9.1, §9.2).",
					From:        "Wallet",
					To:          "Credential Issuer",
					Type:        "request",
					Parameters: map[string]string{
						"transaction_id": "Transaction ID from deferred credential response (REQUIRED)",
						"Authorization":  "Bearer {access_token} (REQUIRED — must match original token lineage)",
					},
					Security: []string{
						"Access token must match the token used in the original credential request",
						"Wallet waits at least interval seconds before each Deferred Credential Request (OID4VCI §8.3)",
						"HTTP 202 with transaction_id and interval indicates the credential is not yet ready",
					},
				},
				{
					Order:       8,
					Name:        "Credential Ready",
					Description: "Credential Issuer returns the final Verifiable Credential once the issuance backend marks the transaction as ready (OID4VCI §9.2).",
					From:        "Credential Issuer",
					To:          "Wallet",
					Type:        "response",
					Parameters: map[string]string{
						"credentials":     "Array of objects containing issuer-signed credentials",
						"notification_id": "Identifier for status notification at the notification endpoint",
					},
					Security: []string{
						"Credential is identical to what would have been returned in an immediate response",
						"Transaction is consumed — a later request for the same transaction_id is refused with invalid_transaction_id (OID4VCI §9.3)",
					},
				},
			},
		},
		{
			ID:          "oid4vci-issuer-initiated",
			Name:        "OID4VCI Issuer-Initiated Offer",
			Description: "Issuer builds an authorization_code Credential Offer with a server-generated issuer_state and hands it to a wallet's Credential Offer Endpoint. The wallet then drives its own client-attested RFC 9126 PAR, token exchange, and credential request while Looking Glass checks the issuer's persisted processing context on demand for real lifecycle milestones (OID4VCI §4.1, §5.1).",
			Executable:  true,
			Category:    "issuance",
			Steps: []plugin.FlowStep{
				{
					Order:       1,
					Name:        "Create Credential Offer",
					Description: "Issuer generates a Credential Offer naming one or more credential_configuration_ids and an authorization_code grant with a fresh, opaque issuer_state (OID4VCI §4.1.1).",
					From:        "Credential Issuer",
					To:          "Credential Issuer",
					Type:        "internal",
					Parameters: map[string]string{
						"credential_configuration_ids":           "Requested credential configuration(s) (REQUIRED)",
						"grants.authorization_code.issuer_state": "Opaque value binding the later Authorization Request to this offer",
					},
					Security: []string{
						"issuer_state is generated per-offer and never reused across offers",
					},
				},
				{
					Order:       2,
					Name:        "Deliver Offer to Wallet",
					Description: "Issuer delivers the Credential Offer to the wallet's published Credential Offer Endpoint as a credential_offer query parameter over HTTPS (OID4VCI §4.1.2), e.g. via QR code, deep link, or direct HTTP GET.",
					From:        "Credential Issuer",
					To:          "Wallet",
					Type:        "request",
					Parameters: map[string]string{
						"credential_offer": "The Credential Offer object, URL-encoded as a query parameter",
					},
					Security: []string{
						"Delivery endpoint must use https://",
					},
				},
				{
					Order:       3,
					Name:        "Wallet Drives Authorization Code Flow",
					Description: "The wallet pushes a client-attested Authorization Request carrying issuer_state (RFC 9126 PAR), completes any interactive authorization, exchanges the code for a DPoP-bound access token, and requests the credential with a nonce-bound proof.",
					From:        "Wallet",
					To:          "Credential Issuer",
					Type:        "request",
					Security: []string{
						"issuer_state must resolve to a live issuer-created context and the requested Credential Configurations must be a subset of the offer",
					},
				},
				{
					Order:       4,
					Name:        "Observe Issuance Lifecycle",
					Description: "Looking Glass checks the separate opaque status_uri on demand (an operator-triggered \"Check Result\", reusing the OID4VP wallet-handoff awaiting_user chrome) and completes only after the issuer has observed the wallet's PAR, token exchange, and successful credential request, or reports the offer context has expired. The issuer records the wallet's pushed authorization, Token and Credential Requests in this session as it handles them.",
					From:        "Looking Glass",
					To:          "Credential Issuer",
					Type:        "request",
					Parameters: map[string]string{
						"status_uri": "Opaque lifecycle reference returned alongside the Credential Offer",
					},
					Security: []string{
						"The status reference is independent from issuer_state so checking status does not expose the authorization binding value",
					},
				},
			},
		},
	}
}

// GetDemoScenarios returns Looking Glass flow scenarios for OID4VCI.
func (p *Plugin) GetDemoScenarios() []plugin.DemoScenario {
	return []plugin.DemoScenario{
		{
			ID:          "oid4vci-pre-authorized",
			Name:        "Pre-Authorized Issuance",
			Description: "Credential issuance using pre-authorized_code grant with proof and c_nonce checks",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Create Offer", Description: "Generate credential_offer_uri", Auto: true},
				{Order: 2, Name: "Exchange Token", Description: "Use pre-authorized code for access token", Auto: true},
				{Order: 3, Name: "Submit Proof", Description: "Create nonce-bound proof JWT", Auto: true},
				{Order: 4, Name: "Receive Credential", Description: "Fetch issued Verifiable Credential", Auto: true},
			},
		},
		{
			ID:          "oid4vci-pre-authorized-tx-code",
			Name:        "Pre-Authorized + tx_code",
			Description: "Flow that enforces tx_code in token exchange",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Create tx_code Offer", Description: "Generate offer with tx_code object", Auto: true},
				{Order: 2, Name: "Token Request", Description: "Enter matching out-of-band tx_code value before token exchange", Auto: false},
				{Order: 3, Name: "Credential Request", Description: "Submit proof and obtain credential", Auto: true},
			},
		},
		{
			ID:          "oid4vci-deferred-issuance",
			Name:        "Deferred Issuance Polling",
			Description: "Issue transaction_id first then complete issuance through deferred endpoint",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Create Deferred Offer", Description: "Generate deferred-capable offer", Auto: true},
				{Order: 2, Name: "Initial Credential Request", Description: "Receive transaction_id", Auto: true},
				{Order: 3, Name: "Poll Deferred Endpoint", Description: "Retrieve final credential", Auto: true},
			},
		},
		{
			ID:          "oid4vci-issuer-initiated",
			Name:        "Issuer-Initiated Offer",
			Description: "Build an authorization_code offer with issuer_state, hand it to a wallet, and click Check Result to observe real issuer-observed milestones until credential issuance",
			Steps: []plugin.DemoStep{
				{Order: 1, Name: "Create Offer", Description: "Generate authorization_code offer with issuer_state", Auto: true},
				{Order: 2, Name: "Deliver to Wallet", Description: "Issuer HTTPS-GETs the wallet credential_offer_endpoint when supplied; otherwise expose openid-credential-offer:// QR", Auto: true},
				{Order: 3, Name: "Check Result", Description: "Click Check Result until PAR, token exchange, and credential issuance are observed", Auto: false},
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

func (p *Plugin) vcAnnotation(key string) []lookingglass.Annotation {
	annotationSet := lookingglass.NewAnnotationLibrary().OID4VCIAnnotations()
	if items, ok := annotationSet[key]; ok {
		return items
	}
	return nil
}

func (p *Plugin) issuerID() string {
	return p.baseURL + "/oid4vci"
}

// handleIACACRL serves the CRL of the IACA root whose certificate names the
// requested URI in cRLDistributionPoints, as do the certificates that root
// issued. Each root has its own CRL. RFC 5280 Section 4.2.1.13: "When
// the HTTP or FTP URI scheme is used, the URI MUST point to a single DER
// encoded CRL as specified in [RFC2585]. HTTP server implementations accessed
// via the URI SHOULD specify the media type application/pkix-crl in the
// content-type header field of the response."
func (p *Plugin) handleIACACRL(w http.ResponseWriter, r *http.Request) {
	if p.mdocPKI == nil {
		writeServerError(w, "issue IACA CRL", fmt.Errorf("issuer PKI is unavailable"))
		return
	}
	distributionPoint := p.issuerID() + mdoc.CRLDistributionPrefix + chi.URLParam(r, "name")
	der, found, err := p.mdocPKI.RevocationList(time.Now(), distributionPoint)
	if err != nil {
		writeServerError(w, "issue IACA CRL", err)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}

// handleIACARoots serves every current IACA root certificate as PEM: the
// trust anchors for what this issuer signs. A replacement root is listed from
// the moment it is generated, before any certificate chains to it, and a
// replaced root until it expires. ISO/IEC 18013-5 clause B.1.2 calls the time
// between the two the lead time, "time required to create and disseminate the
// IACA root certificate before its usage period."
func (p *Plugin) handleIACARoots(w http.ResponseWriter, _ *http.Request) {
	if p.mdocPKI == nil {
		writeServerError(w, "serve IACA roots", fmt.Errorf("issuer PKI is unavailable"))
		return
	}
	// Reading the signer brings the PKI up to date, so a root that is due is
	// generated and listed even when nothing has been signed lately.
	if _, err := p.documentSigner(); err != nil {
		writeServerError(w, "serve IACA roots", err)
		return
	}
	writePEMCertificates(w, p.mdocPKI.IACARootPEM())
}

// handleIACALinkCertificates serves the link certificate of each current IACA
// root that replaced another. ISO/IEC 18013-5 clause B.1.3: "The IA should
// generate and distribute an IACA link certificate when doing an IACA re-key.
// The link certificate establishes a trust path from the old IACA root
// certificate to the new one." The response is empty until a root is replaced.
func (p *Plugin) handleIACALinkCertificates(w http.ResponseWriter, _ *http.Request) {
	if p.mdocPKI == nil {
		writeServerError(w, "serve IACA link certificates", fmt.Errorf("issuer PKI is unavailable"))
		return
	}
	if _, err := p.documentSigner(); err != nil {
		writeServerError(w, "serve IACA link certificates", err)
		return
	}
	writePEMCertificates(w, p.mdocPKI.IACALinkPEM())
}

// writePEMCertificates writes PEM certificates with the media type RFC 8555
// Section 9.1 registers for them, application/pem-certificate-chain.
func writePEMCertificates(w http.ResponseWriter, pemBytes []byte) {
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pemBytes)
}

// documentSigner returns the document signer key and certificate to sign with
// now. The issuer PKI replaces them before the certificate has too little
// validity left for what is signed (mdoc.IssuerPKI.DocumentSigner). A failure
// there can name the store path, so it is logged and not returned: callers
// put this error in responses.
func (p *Plugin) documentSigner() (mdoc.DocumentSigner, error) {
	if p.mdocPKI == nil {
		return mdoc.DocumentSigner{}, fmt.Errorf("issuer PKI is unavailable")
	}
	signer, err := p.mdocPKI.DocumentSigner(time.Now())
	if err != nil {
		log.Printf("OID4VCI: document signer unavailable: %v", err)
		return mdoc.DocumentSigner{}, fmt.Errorf("document signer is unavailable")
	}
	return signer, nil
}

// documentSignerX5C is the x5c JOSE header parameter for a JWT the document signer
// signs: its certificate chain, leaf first and without the trust anchor, each
// certificate base64 (not base64url) encoded DER (RFC 7515 Section 4.1.6).
func documentSignerX5C(signer mdoc.DocumentSigner) []string {
	chain := signer.Chain()
	x5c := make([]string, 0, len(chain))
	for _, certificate := range chain {
		x5c = append(x5c, base64.StdEncoding.EncodeToString(certificate.Raw))
	}
	return x5c
}

// initIssuerPKI loads or creates the persistent ISO/IEC 18013-5 issuer PKI.
// The store directory is SHOWCASE_MDOC_PKI_PATH when set, else {dataDir}/mdoc;
// an empty result is ephemeral (development/tests only). Country and
// organisation in the Annex B certificate subjects can be overridden via env.
func (p *Plugin) initIssuerPKI(dataDir string) error {
	storeDir := strings.TrimSpace(os.Getenv("SHOWCASE_MDOC_PKI_PATH"))
	if storeDir == "" {
		if dataDir = strings.TrimSpace(dataDir); dataDir != "" {
			storeDir = filepath.Join(dataDir, "mdoc")
		}
	}

	params := mdoc.DefaultPKIParams(p.issuerID())
	if country := strings.TrimSpace(os.Getenv("MDOC_ISSUER_COUNTRY")); country != "" {
		params.Country = strings.ToUpper(country)
	}
	if org := strings.TrimSpace(os.Getenv("MDOC_ISSUER_ORG")); org != "" {
		params.Organization = org
	}

	// The document signer signs MSOs, SD-JWT VCs, status list tokens and
	// signed metadata; the longest-lived of them decides when it is replaced.
	params.DSSignedValidity = max(msoValidity, jwtCredentialLifetime)

	pki, err := mdoc.LoadOrCreateIssuerPKI(storeDir, params)
	if err != nil {
		return err
	}
	pki.SetLogf(log.Printf)
	p.mdocPKI = pki
	requestEncryptionKey, err := loadOrCreateRequestEncryptionKey(storeDir)
	if err != nil {
		return fmt.Errorf("oid4vci: credential request encryption key: %w", err)
	}
	p.requestEncryptionKey = requestEncryptionKey
	if storeDir == "" {
		log.Println("OID4VCI: mso_mdoc issuer PKI initialised (ephemeral, in-memory)")
	} else {
		log.Printf("OID4VCI: mso_mdoc issuer PKI initialised (persistent store at %s)", storeDir)
	}
	return nil
}

func (p *Plugin) metadataWellKnownPath() string {
	parsed, err := url.Parse(p.issuerID())
	if err != nil {
		return "/.well-known/openid-credential-issuer"
	}
	issuerPath := strings.Trim(strings.TrimSpace(parsed.Path), "/")
	if issuerPath == "" {
		return "/.well-known/openid-credential-issuer"
	}
	return "/.well-known/openid-credential-issuer/" + issuerPath
}

// authorizationServerMetadataWellKnownPath mirrors metadataWellKnownPath's
// RFC 8414 Section 3.1 well-known URI insertion rule: for an issuer identifier
// with a path component, the well-known suffix is inserted between the host
// and the path (e.g. https://host/.well-known/oauth-authorization-server/oid4vci
// for issuer https://host/oid4vci).
func (p *Plugin) authorizationServerMetadataWellKnownPath() string {
	parsed, err := url.Parse(p.issuerID())
	if err != nil {
		return "/.well-known/oauth-authorization-server"
	}
	issuerPath := strings.Trim(strings.TrimSpace(parsed.Path), "/")
	if issuerPath == "" {
		return "/.well-known/oauth-authorization-server"
	}
	return "/.well-known/oauth-authorization-server/" + issuerPath
}

func (p *Plugin) credentialConfigurationsSupported() map[string]map[string]interface{} {
	return credentialConfigurationsSupportedFromRegistry(p.credentialConfigurations)
}

func (p *Plugin) randomValue(size int) string {
	if size <= 0 {
		size = 24
	}
	raw := make([]byte, size)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)[:size]
}

func (p *Plugin) randomNumericCode(length int) string {
	if length <= 0 {
		length = 6
	}
	raw := make([]byte, length)
	_, _ = rand.Read(raw)
	code := make([]byte, length)
	for i := 0; i < length; i++ {
		code[i] = '0' + raw[i]%10
	}
	return string(code)
}

func (p *Plugin) getOrCreateWallet(userID string) (*walletIdentity, error) {
	normalizedUserID := strings.TrimSpace(userID)
	if normalizedUserID == "" {
		// The interactive demo defaults to the IdP's designated seeded identity.
		// Do not manufacture a holder record when wallet_user_id is omitted.
		if p.mockIDP == nil {
			return nil, fmt.Errorf("identity provider is unavailable")
		}
		normalizedUserID = strings.TrimSpace(p.mockIDP.DefaultUserID())
		if normalizedUserID == "" {
			return nil, fmt.Errorf("identity provider has no default identity")
		}
	}

	p.mu.RLock()
	if walletID, ok := p.walletsByUserID[normalizedUserID]; ok {
		if wallet, exists := p.wallets[walletID]; exists {
			p.mu.RUnlock()
			return wallet, nil
		}
	}
	p.mu.RUnlock()

	if p.mockIDP == nil {
		return nil, fmt.Errorf("identity provider is unavailable")
	}
	user, ok := p.mockIDP.GetUser(normalizedUserID)
	if !ok {
		return nil, fmt.Errorf("identity record %q does not exist", normalizedUserID)
	}
	givenName := strings.TrimSpace(user.GivenName)
	familyName := strings.TrimSpace(user.FamilyName)
	if givenName == "" || familyName == "" {
		fallbackGiven, fallbackFamily := splitName(user.Name)
		if givenName == "" {
			givenName = fallbackGiven
		}
		if familyName == "" {
			familyName = fallbackFamily
		}
	}
	if givenName == "" || familyName == "" {
		return nil, fmt.Errorf("identity record %q is missing given_name or family_name", normalizedUserID)
	}
	claims := make(map[string]string, len(user.Claims))
	for name, value := range user.Claims {
		claims[name] = value
	}

	now := time.Now().UTC()
	subjectComponent := normalizeSubjectComponent(normalizedUserID)
	walletID := "wallet-" + subjectComponent
	wallet := &walletIdentity{
		ID:             walletID,
		UserID:         normalizedUserID,
		GivenName:      givenName,
		FamilyName:     familyName,
		Birthdate:      strings.TrimSpace(user.Birthdate),
		Department:     strings.TrimSpace(claims["department"]),
		Degree:         strings.TrimSpace(claims["degree"]),
		GraduationYear: parsePositiveInt(claims["graduation_year"]),
		Claims:         claims,
		CreatedAt:      now,
	}

	p.mu.Lock()
	p.wallets[walletID] = wallet
	p.walletsByUserID[normalizedUserID] = walletID
	p.mu.Unlock()
	return wallet, nil
}

func (p *Plugin) getWalletByID(walletID string) (*walletIdentity, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	wallet, ok := p.wallets[walletID]
	return wallet, ok
}

func splitName(name string) (string, string) {
	parts := strings.Fields(strings.TrimSpace(name))
	if len(parts) == 0 {
		return "", ""
	}
	if len(parts) == 1 {
		return parts[0], ""
	}
	return parts[0], strings.Join(parts[1:], " ")
}

func parsePositiveInt(raw string) int {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || value <= 0 {
		return 0
	}
	return value
}

func normalizeSubjectComponent(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "holder"
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for _, r := range trimmed {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r):
			b.WriteRune(unicode.ToLower(r))
		case r == '-', r == '_':
			b.WriteRune('-')
		default:
			b.WriteRune('-')
		}
	}
	normalized := strings.Trim(b.String(), "-")
	if normalized == "" {
		return "holder"
	}
	return normalized
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeOID4VCIError(w http.ResponseWriter, status int, code string, description string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": description,
	})
}

func writeServerError(w http.ResponseWriter, action string, err error) {
	writeOID4VCIError(w, http.StatusInternalServerError, "server_error", fmt.Sprintf("%s: %v", action, err))
}
