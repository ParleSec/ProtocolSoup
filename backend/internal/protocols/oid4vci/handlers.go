package oid4vci

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/dpop"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
)

type createOfferRequest struct {
	CredentialConfigurationIDs []string `json:"credential_configuration_ids"`
	TxCodeRequired             bool     `json:"tx_code_required"`
	Deferred                   bool     `json:"deferred"`
	WalletUserID               string   `json:"wallet_user_id,omitempty"`
	// CredentialOfferEndpoint is the wallet's OID4VCI ?4.1.2 Credential Offer
	// Endpoint. When set on an issuer-initiated create, the issuer performs a
	// real HTTPS GET that delivers credential_offer as a query parameter.
	CredentialOfferEndpoint string `json:"credential_offer_endpoint,omitempty"`
}

const credentialOfferDeliveryTimeout = 15 * time.Second
const maxCredentialOfferDeliveryBodyBytes = 64 * 1024

const (
	issuerInitiatedStatusWaitingForWallet             = "waiting_for_wallet"
	issuerInitiatedStatusAuthorizationRequestReceived = "authorization_request_received"
	issuerInitiatedStatusTokenIssued                  = "token_issued"
	issuerInitiatedStatusCredentialIssued             = "credential_issued"
)

type credentialRequest struct {
	CredentialConfigurationID    string                               `json:"credential_configuration_id,omitempty"`
	CredentialIdentifier         string                               `json:"credential_identifier,omitempty"`
	Proofs                       json.RawMessage                      `json:"proofs,omitempty"`
	CredentialResponseEncryption *credentialResponseEncryptionRequest `json:"credential_response_encryption,omitempty"`
}

type credentialProof struct {
	ProofType string `json:"proof_type"`
	JWT       string `json:"jwt"`
}

type deferredCredentialRequest struct {
	TransactionID                string                               `json:"transaction_id"`
	CredentialResponseEncryption *credentialResponseEncryptionRequest `json:"credential_response_encryption,omitempty"`
}

type authorizationDetail struct {
	Type                      string   `json:"type"`
	CredentialConfigurationID string   `json:"credential_configuration_id"`
	Locations                 []string `json:"locations,omitempty"`
}

type notificationRequest struct {
	NotificationID   string `json:"notification_id"`
	Event            string `json:"event"`
	EventDescription string `json:"event_description,omitempty"`
}

func (p *Plugin) handleCredentialIssuerMetadata(w http.ResponseWriter, r *http.Request) {
	if !p.isAllowedMetadataRequestPath(r.URL.Path) {
		http.NotFound(w, r)
		return
	}

	sessionID := p.getSessionFromRequest(r)
	issuerID := p.issuerID()
	nonceEndpoint := issuerID + "/nonce"

	if err := ValidateNonceEndpointRequirement(true, nonceEndpoint); err != nil {
		writeOID4VCIError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}

	metadata := p.credentialIssuerMetadata(issuerID, nonceEndpoint)

	p.emitEvent(
		sessionID,
		lookingglass.EventTypeFlowStep,
		"Credential Issuer Metadata Retrieved",
		map[string]interface{}{
			"issuer":            issuerID,
			"metadata_endpoint": p.metadataWellKnownPath(),
			"request_path":      r.URL.Path,
		},
		p.vcAnnotation("metadata_discovery")...,
	)

	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/jwt") {
		signedMetadata, err := p.signCredentialIssuerMetadata(metadata)
		if err != nil {
			writeServerError(w, "sign credential issuer metadata", err)
			return
		}
		w.Header().Set("Content-Type", "application/jwt")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(signedMetadata))
		return
	}
	writeJSON(w, http.StatusOK, metadata)
}

func (p *Plugin) credentialIssuerMetadata(issuerID, nonceEndpoint string) map[string]interface{} {
	metadata := map[string]interface{}{
		"credential_issuer":                   issuerID,
		"authorization_servers":               []string{issuerID},
		"credential_endpoint":                 issuerID + "/credential",
		"deferred_credential_endpoint":        issuerID + "/deferred_credential",
		"notification_endpoint":               issuerID + "/notification",
		"nonce_endpoint":                      nonceEndpoint,
		"credential_configurations_supported": p.credentialConfigurationsSupported(),
		// OID4VCI 1.0 ?11.2.3: presence advertises multi-proof batch issuance
		// of the same Credential Dataset via the Credential Endpoint.
		"batch_credential_issuance": map[string]interface{}{
			"batch_size": batchCredentialIssuanceBatchSize,
		},
		"display": []map[string]interface{}{
			{
				"name":   "ProtocolSoup Credential Issuer",
				"locale": "en-US",
			},
		},
		"credential_response_encryption": credentialResponseEncryptionMetadata(),
	}
	if requestEncryption, err := p.credentialRequestEncryptionMetadata(); err == nil {
		metadata["credential_request_encryption"] = requestEncryption
	}
	return metadata
}

func (p *Plugin) signCredentialIssuerMetadata(metadata map[string]interface{}) (string, error) {
	if p.mdocPKI == nil || p.mdocPKI.DocumentSignerKey() == nil {
		return "", fmt.Errorf("certificate-backed metadata signer is unavailable")
	}
	chain := p.mdocPKI.DocumentSignerChain()
	if len(chain) == 0 {
		return "", fmt.Errorf("certificate-backed metadata signer chain is unavailable")
	}
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"iss": p.issuerID(),
		"sub": p.issuerID(),
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	}
	for name, value := range metadata {
		claims[name] = value
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = "openidvci-issuer-metadata+jwt"
	x5c := make([]string, 0, len(chain))
	for _, certificate := range chain {
		if certificate == nil {
			return "", fmt.Errorf("certificate-backed metadata signer chain contains an empty certificate")
		}
		x5c = append(x5c, base64.StdEncoding.EncodeToString(certificate.Raw))
	}
	token.Header["x5c"] = x5c
	return token.SignedString(p.mdocPKI.DocumentSignerKey())
}

func (p *Plugin) handleUniversityDegreeTypeMetadata(w http.ResponseWriter, r *http.Request) {
	// The registry always holds this configuration, and Initialize sets its
	// vct to the URL of this route.
	configuration := p.credentialConfigurations["UniversityDegreeCredentialSDJWTHAIP"]
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"vct":         configuration.VCT,
		"name":        "ProtocolSoup University Degree Credential",
		"description": "A selectively disclosable university degree credential issued by ProtocolSoup's HAIP profile.",
		"claims": []map[string]interface{}{
			{
				"path":      []string{"given_name"},
				"mandatory": true,
				"sd":        "always",
			},
			{
				"path":      []string{"family_name"},
				"mandatory": true,
				"sd":        "always",
			},
		},
	})
}

// handleUniversityDegreeContext serves the JSON-LD context that defines the
// terms of the university degree credential, the same bytes the issuer,
// wallet and verifier process from their local copy. Verifiable Credentials
// Data Model v1.1 Section 4.1: "It is RECOMMENDED that each URI in the
// @context be one which, if dereferenced, results in a document containing
// machine-readable information about the @context."
func (p *Plugin) handleUniversityDegreeContext(w http.ResponseWriter, _ *http.Request) {
	document, _ := vc.ApprovedJSONLDContext(vc.UniversityDegreeContextV1)
	w.Header().Set("Content-Type", "application/ld+json")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(document)
}

func (p *Plugin) handleCreatePreAuthorizedOffer(w http.ResponseWriter, r *http.Request) {
	p.handleCreateOffer(w, r, false, false)
}

func (p *Plugin) handleCreatePreAuthorizedOfferByValue(w http.ResponseWriter, r *http.Request) {
	p.handleCreateOffer(w, r, true, false)
}

func (p *Plugin) handleCreateDeferredPreAuthorizedOffer(w http.ResponseWriter, r *http.Request) {
	p.handleCreateOffer(w, r, false, true)
}

func (p *Plugin) handleCreateOffer(w http.ResponseWriter, r *http.Request, byValue bool, deferred bool) {
	sessionID := p.getSessionFromRequest(r)

	var req createOfferRequest
	if err := jsonDecode(r, &req); err != nil {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	req.Deferred = req.Deferred || deferred
	credentialIDs := p.normalizeCredentialConfigurationIDs(req.CredentialConfigurationIDs)
	wallet, err := p.getOrCreateWallet(req.WalletUserID)
	if err != nil {
		writeServerError(w, "create wallet identity", err)
		return
	}

	preAuthorizedCode := p.randomValue(32)
	offerID := p.randomValue(24)
	txCodeValue := ""
	var txCodeObject *models.VCTxCode
	if req.TxCodeRequired {
		txCodeValue = p.randomNumericCode(6)
		txCodeObject = &models.VCTxCode{
			Description: "Transaction code delivered via out-of-band channel",
			Length:      6,
			InputMode:   "numeric",
		}
	}

	offer := models.VCCredentialOffer{
		CredentialIssuer:           p.issuerID(),
		CredentialConfigurationIDs: credentialIDs,
		Grants: models.VCCredentialOfferGrants{
			PreAuthorizedCode: &models.VCPreAuthorizedCodeGrant{
				PreAuthorizedCode: preAuthorizedCode,
				TxCode:            txCodeObject,
			},
		},
		CreatedAt: time.Now().UTC(),
	}

	record := &offerRecord{
		ID:             offerID,
		Offer:          offer,
		TxCodeRequired: req.TxCodeRequired,
		TxCodeValue:    txCodeValue,
		WalletID:       wallet.ID,
		Deferred:       req.Deferred,
		CreatedAt:      time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(15 * time.Minute),
	}

	p.mu.Lock()
	p.offers[offerID] = record
	p.offersByPreAuthCode[preAuthorizedCode] = offerID
	p.mu.Unlock()

	data := map[string]interface{}{
		"offer_id":                     offerID,
		"credential_issuer":            p.issuerID(),
		"pre_authorized_code":          preAuthorizedCode,
		"credential_configuration_ids": credentialIDs,
		"deferred":                     req.Deferred,
		"wallet_id":                    wallet.ID,
		"wallet_user_id":               wallet.UserID,
	}
	if req.TxCodeRequired {
		data["tx_code_required"] = true
		// Looking Glass capture channel for the issuer's out-of-band tx_code value.
		data["tx_code_oob_value"] = txCodeValue
	}

	if byValue {
		if err := ValidateCredentialOfferEnvelope(true, false); err != nil {
			writeOID4VCIError(w, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
		data["credential_offer"] = offer
	} else {
		if err := ValidateCredentialOfferEnvelope(false, true); err != nil {
			writeOID4VCIError(w, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
		data["credential_offer_uri"] = p.issuerID() + "/credential-offer/" + offerID
	}

	p.emitEvent(
		sessionID,
		lookingglass.EventTypeFlowStep,
		"Credential Offer Created",
		data,
		p.vcAnnotation("metadata_discovery")...,
	)
	writeJSON(w, http.StatusCreated, data)
}

// handleCreateAuthorizationCodeOffer builds an issuer-initiated OID4VCI 1.0
// Section 4.1 Credential Offer for the authorization_code grant. Unlike the
// pre-authorized offer endpoints, this never issues a code itself: the
// wallet is expected to use the returned issuer_state as the
// `issuer_state` parameter on its own RFC 9126 PAR request to this
// issuer's authorization server, per Section 5.1. The issuer persists the
// processing context so issuer_state can be authenticated as issuer-created,
// bound to the offered credential configurations, and observed through the
// real PAR, token, and credential requests that follow.
func (p *Plugin) handleCreateAuthorizationCodeOffer(w http.ResponseWriter, r *http.Request) {
	sessionID := p.getSessionFromRequest(r)

	var req createOfferRequest
	if err := jsonDecode(r, &req); err != nil {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	credentialIDs := p.normalizeCredentialConfigurationIDs(req.CredentialConfigurationIDs)
	if len(credentialIDs) == 0 {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_request", "credential_configuration_ids must name at least one known credential configuration")
		return
	}

	now := time.Now().UTC()
	issuerState := p.randomValue(32)
	statusID := p.randomValue(32)
	issuerID := p.issuerID()
	offer := models.VCCredentialOffer{
		CredentialIssuer:           issuerID,
		CredentialConfigurationIDs: credentialIDs,
		Grants: models.VCCredentialOfferGrants{
			AuthorizationCode: &models.VCAuthorizationCodeGrant{
				IssuerState:         issuerState,
				AuthorizationServer: issuerID,
			},
		},
		CreatedAt: now,
	}

	transaction := &issuerInitiatedTransaction{
		StatusID:                   statusID,
		IssuerState:                issuerState,
		SessionID:                  sessionID,
		CredentialConfigurationIDs: append([]string(nil), credentialIDs...),
		Status:                     issuerInitiatedStatusWaitingForWallet,
		CreatedAt:                  now,
		UpdatedAt:                  now,
		ExpiresAt:                  now.Add(issuerInitiatedTransactionTTL),
	}
	p.mu.Lock()
	p.issuerInitiatedOffers[issuerState] = transaction
	p.issuerInitiatedStatus[statusID] = issuerState
	p.mu.Unlock()

	data := map[string]interface{}{
		"credential_issuer":            issuerID,
		"credential_configuration_ids": credentialIDs,
		"issuer_state":                 issuerState,
		"credential_offer":             offer,
		"status_uri":                   issuerID + "/offers/authorization-code/status/" + statusID,
		"expires_in":                   int(issuerInitiatedTransactionTTL.Seconds()),
	}

	p.emitEvent(
		sessionID,
		lookingglass.EventTypeFlowStep,
		"Issuer-Initiated Credential Offer Created",
		data,
		p.vcAnnotation("metadata_discovery")...,
	)

	if endpoint := strings.TrimSpace(req.CredentialOfferEndpoint); endpoint != "" {
		deliveryURL, statusCode, err := p.deliverCredentialOffer(r.Context(), endpoint, offer)
		if err != nil {
			writeOID4VCIError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		data["credential_offer_endpoint"] = endpoint
		data["credential_offer_delivery_url"] = deliveryURL
		data["credential_offer_delivered"] = true
		data["credential_offer_delivery_status"] = statusCode
		p.emitEvent(
			sessionID,
			lookingglass.EventTypeHTTPExchange,
			"Credential Offer Delivered to Wallet Endpoint",
			map[string]interface{}{
				"credential_offer_endpoint": endpoint,
				"delivery_url":              deliveryURL,
				"status_code":               statusCode,
			},
			p.vcAnnotation("metadata_discovery")...,
		)
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, data)
}

// deliverCredentialOffer performs the OID4VCI 1.0 ?4.1.2 issuer-to-wallet
// handoff: an HTTPS GET to the wallet's Credential Offer Endpoint with the
// Credential Offer object as the credential_offer query parameter.
func (p *Plugin) deliverCredentialOffer(ctx context.Context, endpoint string, offer models.VCCredentialOffer) (string, int, error) {
	deliveryURL, err := buildCredentialOfferDeliveryURL(endpoint, offer)
	if err != nil {
		return "", 0, err
	}
	if err := rejectCredentialOfferEndpointSSRF(deliveryURL); err != nil {
		return "", 0, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, credentialOfferDeliveryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, deliveryURL, nil)
	if err != nil {
		return "", 0, fmt.Errorf("build credential offer delivery request: %w", err)
	}
	req.Header.Set("Accept", "application/json, text/html, */*")

	client := &http.Client{
		Timeout: credentialOfferDeliveryTimeout,
		// Wallets often 302 after accepting the offer. The
		// Credential Offer Endpoint has already received credential_offer on
		// the first response; do not follow redirects into HTML/error pages.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("deliver credential offer: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxCredentialOfferDeliveryBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		detail := strings.TrimSpace(string(body))
		if detail == "" {
			return "", resp.StatusCode, fmt.Errorf("wallet credential_offer_endpoint returned HTTP %d", resp.StatusCode)
		}
		if len(detail) > 240 {
			detail = detail[:240] + "?"
		}
		return "", resp.StatusCode, fmt.Errorf("wallet credential_offer_endpoint returned HTTP %d: %s", resp.StatusCode, detail)
	}
	return deliveryURL, resp.StatusCode, nil
}

func buildCredentialOfferDeliveryURL(endpoint string, offer models.VCCredentialOffer) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("credential_offer_endpoint must be an absolute URL")
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		host := strings.ToLower(parsed.Hostname())
		if host != "localhost" && !strings.HasPrefix(host, "127.") {
			return "", fmt.Errorf("credential_offer_endpoint must use https:// (OID4VCI 1.0 Section 4.1.2)")
		}
	}
	if parsed.User != nil {
		return "", fmt.Errorf("credential_offer_endpoint must not include userinfo")
	}
	rawOffer, err := marshalCredentialOfferForWire(offer)
	if err != nil {
		return "", fmt.Errorf("marshal credential_offer: %w", err)
	}
	query := parsed.Query()
	query.Set("credential_offer", string(rawOffer))
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

// marshalCredentialOfferForWire encodes the OID4VCI Credential Offer object
// without ProtocolSoup-internal fields (for example created_at) that are not
// part of OpenID4VCI 1.0 Section 4.1.1.
func marshalCredentialOfferForWire(offer models.VCCredentialOffer) ([]byte, error) {
	wire := struct {
		CredentialIssuer           string                         `json:"credential_issuer"`
		CredentialConfigurationIDs []string                       `json:"credential_configuration_ids"`
		Grants                     models.VCCredentialOfferGrants `json:"grants,omitempty"`
	}{
		CredentialIssuer:           offer.CredentialIssuer,
		CredentialConfigurationIDs: offer.CredentialConfigurationIDs,
		Grants:                     offer.Grants,
	}
	return json.Marshal(wire)
}

func rejectCredentialOfferEndpointSSRF(rawURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Hostname() == "" {
		return fmt.Errorf("credential_offer_endpoint host is required")
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		// Local Looking Glass / test harnesses may expose the endpoint on loopback.
		return nil
	}
	if strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("credential_offer_endpoint must not target internal hosts")
	}
	if ip := net.ParseIP(host); ip != nil {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return fmt.Errorf("credential_offer_endpoint host is invalid")
		}
		addr = addr.Unmap()
		// Literal loopback is allowed for local harness delivery only.
		if addr.IsLoopback() {
			return nil
		}
		if addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
			return fmt.Errorf("credential_offer_endpoint must not target private or link-local addresses")
		}
		return nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("credential_offer_endpoint host could not be resolved")
	}
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
			return fmt.Errorf("credential_offer_endpoint must not target private or link-local addresses")
		}
	}
	return nil
}

func (p *Plugin) handleAuthorizationCodeOfferStatus(w http.ResponseWriter, r *http.Request) {
	statusID := strings.TrimSpace(chi.URLParam(r, "statusID"))
	p.mu.RLock()
	issuerState := p.issuerInitiatedStatus[statusID]
	transaction := p.issuerInitiatedOffers[issuerState]
	if transaction == nil {
		p.mu.RUnlock()
		writeOID4VCIError(w, http.StatusNotFound, "invalid_request", "issuer-initiated transaction not found")
		return
	}
	snapshot := *transaction
	snapshot.CredentialConfigurationIDs = append([]string(nil), transaction.CredentialConfigurationIDs...)
	p.mu.RUnlock()

	now := time.Now().UTC()
	status := snapshot.Status
	terminal := status == issuerInitiatedStatusCredentialIssued
	if now.After(snapshot.ExpiresAt) && !terminal {
		status = "expired"
		terminal = true
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":                       status,
		"terminal":                     terminal,
		"credential_configuration_ids": snapshot.CredentialConfigurationIDs,
		"created_at":                   snapshot.CreatedAt,
		"updated_at":                   snapshot.UpdatedAt,
		"expires_at":                   snapshot.ExpiresAt,
	})
}

func (p *Plugin) acceptIssuerInitiatedAuthorizationRequest(issuerState, clientID string, credentialConfigurationIDs []string) (*issuerInitiatedTransaction, error) {
	issuerState = strings.TrimSpace(issuerState)
	if issuerState == "" {
		return nil, nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	transaction := p.issuerInitiatedOffers[issuerState]
	if transaction == nil || time.Now().UTC().After(transaction.ExpiresAt) {
		return nil, fmt.Errorf("issuer_state is unknown or expired")
	}
	// OpenID4VCI 1.0 Section 5.1.3 defines issuer_state as an opaque Issuer
	// processing context returned with the Credential Offer. It does not
	// require single-use. Multi-client happy flows reuse the same issuer_state
	// for a consecutive second client (with a distinct redirect_uri query
	// suffix), so the offer remains redeemable until ExpiresAt while still
	// enforcing Credential Configuration binding.
	offered := make(map[string]struct{}, len(transaction.CredentialConfigurationIDs))
	for _, configurationID := range transaction.CredentialConfigurationIDs {
		offered[configurationID] = struct{}{}
	}
	if err := validateCredentialConfigurationSubset(credentialConfigurationIDs, offered); err != nil {
		return nil, fmt.Errorf("issuer_state credential binding failed: %w", err)
	}
	transaction.ClientID = strings.TrimSpace(clientID)
	transaction.Status = issuerInitiatedStatusAuthorizationRequestReceived
	transaction.UpdatedAt = time.Now().UTC()
	snapshot := *transaction
	snapshot.CredentialConfigurationIDs = append([]string(nil), transaction.CredentialConfigurationIDs...)
	return &snapshot, nil
}

func (p *Plugin) updateIssuerInitiatedTransaction(issuerState, status string) *issuerInitiatedTransaction {
	issuerState = strings.TrimSpace(issuerState)
	if issuerState == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	transaction := p.issuerInitiatedOffers[issuerState]
	if transaction == nil || time.Now().UTC().After(transaction.ExpiresAt) {
		return nil
	}
	transaction.Status = status
	transaction.UpdatedAt = time.Now().UTC()
	snapshot := *transaction
	snapshot.CredentialConfigurationIDs = append([]string(nil), transaction.CredentialConfigurationIDs...)
	return &snapshot
}

// offerSession returns the Looking Glass session a wallet's request belongs
// to. A request that names a session keeps it. A wallet outside Looking Glass
// names none, so its request belongs to the session the issuer-initiated
// Credential Offer was created from, when issuerState is that offer's, and its
// HTTP exchange is recorded there (lookingglass.AttributedCaptureMiddleware).
func (p *Plugin) offerSession(r *http.Request, issuerState string) string {
	if sessionID := p.getSessionFromRequest(r); sessionID != "" {
		return sessionID
	}
	p.mu.RLock()
	transaction := p.issuerInitiatedOffers[strings.TrimSpace(issuerState)]
	p.mu.RUnlock()
	if transaction == nil {
		return ""
	}
	lookingglass.AttributeExchange(r, transaction.SessionID)
	return transaction.SessionID
}

// tokenRequestIssuerState returns the issuer_state of the issuer-initiated
// Credential Offer that the grant in a token request came from, without
// consuming the grant. It is empty when the grant came from no such offer.
func (p *Plugin) tokenRequestIssuerState(r *http.Request) string {
	switch r.FormValue("grant_type") {
	case "authorization_code":
		if p.mockIDP != nil {
			if authCode, ok := p.mockIDP.GetAuthorizationCode(strings.TrimSpace(r.FormValue("code"))); ok {
				return authCode.IssuerState
			}
		}
	case "refresh_token":
		p.mu.RLock()
		defer p.mu.RUnlock()
		if grant := p.refreshGrants[strings.TrimSpace(r.FormValue("refresh_token"))]; grant != nil {
			return grant.IssuerState
		}
	}
	return ""
}

// accessTokenIssuerState returns the issuer_state of the issuer-initiated
// Credential Offer that the presented access token was issued for. It reads
// the grant before the token is validated, so a Credential Request the issuer
// refuses is attributed to the offer's session like one it accepts.
func (p *Plugin) accessTokenIssuerState(r *http.Request) string {
	_, token, err := parseAuthorizedToken(r)
	if err != nil {
		return ""
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if grant := p.accessGrants[token]; grant != nil {
		return grant.IssuerState
	}
	return ""
}

func (p *Plugin) handleCredentialOfferByReference(w http.ResponseWriter, r *http.Request) {
	offerID := strings.TrimSpace(chi.URLParam(r, "offerID"))
	if offerID == "" {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_request", "offerID is required")
		return
	}

	p.mu.RLock()
	record, ok := p.offers[offerID]
	p.mu.RUnlock()
	if !ok {
		writeOID4VCIError(w, http.StatusNotFound, "invalid_request", "credential offer not found")
		return
	}
	if time.Now().UTC().After(record.ExpiresAt) {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_request", "credential offer expired")
		return
	}

	writeJSON(w, http.StatusOK, record.Offer)
}

func (p *Plugin) handleToken(w http.ResponseWriter, r *http.Request) {
	sessionID := p.getSessionFromRequest(r)

	if !requestHasMediaType(r, "application/x-www-form-urlencoded") {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_request", "Content-Type must be application/x-www-form-urlencoded")
		return
	}
	if err := r.ParseForm(); err != nil {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_request", "invalid token request")
		return
	}
	sessionID = p.offerSession(r, p.tokenRequestIssuerState(r))
	requiresHAIPSecurity := p.tokenRequestRequiresHAIPSecurity(r)

	// OAuth 2.0 Attestation-Based Client Authentication: when a
	// request presents OAuth-Client-Attestation(-PoP) headers at all, that is
	// the authentication verdict -- a failure here is never treated as "no
	// attestation attempted, fall back to client_secret", since that would
	// silently downgrade a rejected stronger method to a weaker one.
	attestation, attestationUsed, err := p.authenticateClientAttestation(r)
	if attestationUsed && err != nil {
		p.emitEvent(
			sessionID,
			lookingglass.EventTypeSecurityWarning,
			"Client Attestation Rejected",
			map[string]interface{}{"reason": err.Error()},
			p.vcAnnotation("client_attestation")...,
		)
		setClientAuthenticationChallenge(w, r)
		writeOID4VCIError(w, http.StatusUnauthorized, "invalid_client", err.Error())
		return
	}
	if requiresHAIPSecurity && !attestationUsed {
		p.refuseTokenRequest(w, r, sessionID, http.StatusUnauthorized, "invalid_client", "OAuth client attestation is required for HAIP issuance")
		return
	}

	// RFC 9449 (DPoP): validate an optional proof once, up front, since htm
	// and htu are identical across both grant types at this single token
	// endpoint. Absent header -> zero-value result, no behavioural change.
	// Validate DPoP before committing the Client Attestation PoP jti so a
	// use_dpop_nonce challenge can be retried with the same attestation PoP
	// (FAPI2 RefreshTokenRequestSteps regenerates DPoP only).
	dpopResult, dpopErr := p.validateTokenEndpointDPoP(r)
	if dpopErr != nil {
		var infrastructureErr *dpop.InfrastructureError
		if errors.As(dpopErr, &infrastructureErr) {
			p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "DPoP Replay Store Unavailable", map[string]interface{}{
				"error":  "server_error",
				"reason": "dpop_replay_store_unavailable",
			}, lookingglass.Annotation{
				Type:        lookingglass.AnnotationTypeSecurityHint,
				Title:       "DPoP Replay Protection Unavailable",
				Description: "The issuer failed closed because it could not reserve the proof's jti atomically.",
				Severity:    "warning",
				Reference:   "RFC 9449 Section 11.1",
			})
			writeOID4VCIError(w, http.StatusInternalServerError, "server_error", "DPoP validation is temporarily unavailable")
			return
		}
		var nonceErr *dpop.NonceRequiredError
		if errors.As(dpopErr, &nonceErr) {
			p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "DPoP Nonce Challenge", map[string]interface{}{
				"error":  dpop.ErrorUseDPoPNonce,
				"reason": "server_requires_fresh_nonce",
			}, lookingglass.Annotation{
				Type:        lookingglass.AnnotationTypeSecurityHint,
				Title:       "DPoP Nonce Required",
				Description: "The issuer requires the DPoP proof to carry a server-provided nonce. The wallet must retry with a fresh proof echoing the nonce from the DPoP-Nonce response header.",
				Severity:    "info",
				Reference:   "RFC 9449 Section 8",
			})
			w.Header().Set(dpop.NonceHeaderName, nonceErr.Nonce)
			writeOID4VCIError(w, http.StatusBadRequest, dpop.ErrorUseDPoPNonce, "A fresh DPoP proof nonce is required; retry with the nonce from the DPoP-Nonce response header")
			return
		}
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "DPoP Proof Rejected", map[string]interface{}{
			"error":  dpop.ErrorInvalidDPoPProof,
			"reason": dpopErr.Error(),
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeSecurityHint,
			Title:       "Invalid DPoP Proof",
			Description: "The DPoP proof JWT failed validation, so the token request was rejected before any grant was processed.",
			Severity:    "warning",
			Reference:   "RFC 9449 Section 4.3",
		})
		writeOID4VCIError(w, http.StatusBadRequest, dpop.ErrorInvalidDPoPProof, dpopErr.Error())
		return
	}
	if requiresHAIPSecurity && !dpopResult.Present {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, dpop.ErrorInvalidDPoPProof, "a DPoP proof is required for HAIP issuance")
		return
	}
	if p.tokenRequestRequiresDPoP(r) && !dpopResult.Present {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, dpop.ErrorInvalidDPoPProof, "a DPoP proof is required to redeem this refresh token")
		return
	}
	if attestationUsed {
		if commitErr := p.commitClientAttestationPoP(attestation); commitErr != nil {
			p.refuseTokenRequest(w, r, sessionID, http.StatusUnauthorized, "invalid_client", commitErr.Error())
			return
		}
	}
	if dpopResult.Present {
		p.emitEvent(sessionID, lookingglass.EventTypeCryptoOperation, "DPoP Proof Validated", map[string]interface{}{
			"jkt": dpopResult.JKT,
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeRFCReference,
			Title:       "DPoP Proof-of-Possession",
			Description: "The wallet demonstrated possession of the private key bound to this token request. The issued access token will carry a cnf.jkt claim and a DPoP token_type.",
			Reference:   "RFC 9449 Section 4.3",
		})
	}

	grantType := r.FormValue("grant_type")
	switch grantType {
	case "urn:ietf:params:oauth:grant-type:pre-authorized_code":
		p.handlePreAuthorizedTokenGrant(w, r, sessionID, attestation, attestationUsed, dpopResult.JKT)
	case "authorization_code":
		p.handleAuthorizationCodeTokenGrant(w, r, sessionID, attestation, attestationUsed, dpopResult.JKT)
	case "refresh_token":
		p.handleRefreshTokenGrant(w, r, sessionID, attestation, attestationUsed, dpopResult.JKT)
	default:
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "unsupported_grant_type", "grant_type is not supported")
	}
}

// tokenRequestRequiresHAIPSecurity resolves the credential configurations
// bound to the grant without consuming it. HAIP 1.0 requires OAuth client
// authentication and DPoP sender-constrained access tokens for HAIP issuance;
// the issuer's non-HAIP educational profiles retain their own OAuth policy.
// refuseTokenRequest answers a token request this authorization server will
// not honour and records the refusal in Looking Glass, so an exchange that
// failed is as visible as one that succeeded. The error codes are those of
// RFC 6749 Section 5.2, and RFC 9449 Section 5 adds invalid_dpop_proof: "If
// the DPoP proof is invalid, the authorization server issues an error
// response per Section 5.2 of [RFC6749] with invalid_dpop_proof as the
// value of the error parameter."
func (p *Plugin) refuseTokenRequest(w http.ResponseWriter, r *http.Request, sessionID string, status int, code, description string) {
	annotation := lookingglass.Annotation{
		Type:      lookingglass.AnnotationTypeSecurityHint,
		Title:     "Token Error Response: " + code,
		Severity:  "warning",
		Reference: "RFC 6749 Section 5.2",
	}
	switch code {
	case "invalid_request":
		annotation.Description = `"The request is missing a required parameter, includes an unsupported parameter value (other than grant type), repeats a parameter, includes multiple credentials, utilizes more than one mechanism for authenticating the client, or is otherwise malformed."`
	case "invalid_client":
		annotation.Description = `"Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method)."`
	case "invalid_grant":
		annotation.Description = `"The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client."`
	case "unsupported_grant_type":
		annotation.Description = `"The authorization grant type is not supported by the authorization server."`
	case dpop.ErrorInvalidDPoPProof:
		annotation.Description = `"If the DPoP proof is invalid, the authorization server issues an error response per Section 5.2 of [RFC6749] with invalid_dpop_proof as the value of the error parameter."`
		annotation.Reference = "RFC 9449 Section 5"
	}

	data := map[string]interface{}{
		"endpoint":          r.URL.Path,
		"grant_type":        r.PostFormValue("grant_type"),
		"status":            status,
		"error":             code,
		"error_description": description,
	}
	if clientID := strings.TrimSpace(r.PostFormValue("client_id")); clientID != "" {
		data["client_id"] = clientID
	}
	p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Token Request Refused", data, annotation)

	if status == http.StatusUnauthorized && code == "invalid_client" {
		setClientAuthenticationChallenge(w, r)
	}
	writeOID4VCIError(w, status, code, description)
}

// setClientAuthenticationChallenge adds the challenges a 401 for failed
// client authentication carries. RFC 6749 Section 5.2: "The authorization
// server MAY return an HTTP 401 (Unauthorized) status code to indicate which
// HTTP authentication schemes are supported. If the client attempted to
// authenticate via the "Authorization" request header field, the
// authorization server MUST respond with an HTTP 401 (Unauthorized) status
// code and include the "WWW-Authenticate" response header field matching the
// authentication scheme used by the client."
//
// HTTP Basic is the HTTP authentication scheme this token endpoint supports
// (client_secret_basic in its metadata), so its challenge is always sent. A
// client that used another scheme gets that scheme back as well, when it is
// an RFC 9110 Section 5.6.2 token, so no unvalidated input reaches the
// header. Bearer carries a realm because RFC 6750 Section 3 says of it: "This
// scheme MUST be followed by one or more auth-param values."
func setClientAuthenticationChallenge(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("WWW-Authenticate", `Basic realm="oid4vci"`)
	scheme, _, _ := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	if scheme == "" || strings.EqualFold(scheme, "Basic") {
		return
	}
	for _, c := range []byte(scheme) {
		isAlphanumeric := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isAlphanumeric && strings.IndexByte("!#$%&'*+-.^_`|~", c) < 0 {
			return
		}
	}
	if strings.EqualFold(scheme, "Bearer") {
		w.Header().Add("WWW-Authenticate", `Bearer realm="oid4vci"`)
		return
	}
	w.Header().Add("WWW-Authenticate", scheme)
}

func (p *Plugin) tokenRequestRequiresHAIPSecurity(r *http.Request) bool {
	if r == nil {
		return false
	}
	var configurationIDs []string
	switch r.FormValue("grant_type") {
	case "urn:ietf:params:oauth:grant-type:pre-authorized_code":
		code := strings.TrimSpace(r.FormValue("pre-authorized_code"))
		p.mu.RLock()
		offerID := p.offersByPreAuthCode[code]
		record := p.offers[offerID]
		if record != nil {
			configurationIDs = append(configurationIDs, record.Offer.CredentialConfigurationIDs...)
		}
		p.mu.RUnlock()
	case "authorization_code":
		if p.mockIDP != nil {
			if authCode, ok := p.mockIDP.GetAuthorizationCode(r.FormValue("code")); ok {
				configurationIDs = append(configurationIDs, authCode.CredentialConfigurationIDs...)
			}
		}
	case "refresh_token":
		refreshToken := strings.TrimSpace(r.FormValue("refresh_token"))
		p.mu.RLock()
		if grant := p.refreshGrants[refreshToken]; grant != nil {
			for configurationID := range grant.CredentialConfigurationIDs {
				configurationIDs = append(configurationIDs, configurationID)
			}
		}
		p.mu.RUnlock()
	}
	for _, configurationID := range configurationIDs {
		if configuration, ok := p.credentialConfigurations[configurationID]; ok && configuration.HAIP {
			return true
		}
	}
	return false
}

// tokenRequestRequiresDPoP reports whether a refresh_token request must present
// a DPoP proof because the grant was originally issued with a DPoP-bound access
// token (FAPI2 SP sender-constrained refresh without proof must fail).
func (p *Plugin) tokenRequestRequiresDPoP(r *http.Request) bool {
	if r == nil || r.FormValue("grant_type") != "refresh_token" {
		return false
	}
	refreshToken := strings.TrimSpace(r.FormValue("refresh_token"))
	p.mu.RLock()
	grant := p.refreshGrants[refreshToken]
	p.mu.RUnlock()
	return grant != nil && grant.RequireDPoP
}

// parseAuthorizationDetails implements the OpenID4VCI Final ?5.1.1 profile of
// RFC 9396 used at the Token Endpoint.
func (p *Plugin) parseAuthorizationDetails(raw string) ([]string, bool, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, false, nil
	}
	var details []authorizationDetail
	if err := json.Unmarshal([]byte(raw), &details); err != nil || len(details) == 0 {
		return nil, true, fmt.Errorf("authorization_details must be a non-empty JSON array")
	}

	seen := make(map[string]struct{}, len(details))
	configurationIDs := make([]string, 0, len(details))
	for _, detail := range details {
		if detail.Type != "openid_credential" {
			return nil, true, fmt.Errorf("authorization_details type must be openid_credential")
		}
		configurationID := strings.TrimSpace(detail.CredentialConfigurationID)
		if configurationID == "" {
			return nil, true, fmt.Errorf("credential_configuration_id is required")
		}
		if _, supported := p.credentialConfigurations[configurationID]; !supported {
			return nil, true, fmt.Errorf("credential_configuration_id %q is not supported", configurationID)
		}
		locationMatched := false
		for _, location := range detail.Locations {
			if strings.TrimSpace(location) == p.issuerID() {
				locationMatched = true
				break
			}
		}
		if !locationMatched {
			return nil, true, fmt.Errorf("locations must contain the Credential Issuer identifier")
		}
		if _, duplicate := seen[configurationID]; duplicate {
			continue
		}
		seen[configurationID] = struct{}{}
		configurationIDs = append(configurationIDs, configurationID)
	}
	return configurationIDs, true, nil
}

func validateCredentialConfigurationSubset(requested []string, authorized map[string]struct{}) error {
	for _, configurationID := range requested {
		if _, allowed := authorized[configurationID]; !allowed {
			return fmt.Errorf("credential_configuration_id %q exceeds the authorized set", configurationID)
		}
	}
	return nil
}

func (p *Plugin) createCredentialAuthorization(configurationIDs []string, used bool) (map[string]string, []map[string]interface{}) {
	if !used {
		return nil, nil
	}
	identifiers := make(map[string]string, len(configurationIDs))
	details := make([]map[string]interface{}, 0, len(configurationIDs))
	for _, configurationID := range configurationIDs {
		identifier := p.randomValue(32)
		identifiers[identifier] = configurationID
		details = append(details, map[string]interface{}{
			"type":                        "openid_credential",
			"credential_configuration_id": configurationID,
			"credential_identifiers":      []string{identifier},
		})
	}
	return identifiers, details
}

func (p *Plugin) handlePreAuthorizedTokenGrant(w http.ResponseWriter, r *http.Request, sessionID string, attestation clientAttestationAuth, attestationUsed bool, dpopJKT string) {
	preAuthorizedCode := strings.TrimSpace(r.FormValue("pre-authorized_code"))
	txCode := strings.TrimSpace(r.FormValue("tx_code"))
	if preAuthorizedCode == "" {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_request", "pre-authorized_code is required")
		return
	}

	p.mu.RLock()
	offerID, ok := p.offersByPreAuthCode[preAuthorizedCode]
	record := p.offers[offerID]
	// Exchanged is the one field written after an offer is stored, so it is
	// read under the lock that guards that write. This is an early answer
	// only: the exchange itself is decided under the write lock below.
	exchanged := record != nil && record.Exchanged
	p.mu.RUnlock()
	if !ok || record == nil {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "unknown pre-authorized code")
		return
	}
	if exchanged {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "pre-authorized code has already been exchanged")
		return
	}
	if time.Now().UTC().After(record.ExpiresAt) {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "pre-authorized code expired")
		return
	}
	if record.TxCodeRequired && txCode == "" {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_request", "tx_code is required")
		return
	}
	if !record.TxCodeRequired && txCode != "" {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_request", "tx_code was not expected")
		return
	}
	// tx_code is a secret the user transcribes from another channel, so it is
	// compared in constant time. Its length is not secret: the offer's tx_code
	// object publishes it (OID4VCI 1.0 Section 4.1.1).
	if record.TxCodeRequired && subtle.ConstantTimeCompare([]byte(txCode), []byte(record.TxCodeValue)) != 1 {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "invalid tx_code")
		return
	}

	if p.mockIDP == nil {
		writeOID4VCIError(w, http.StatusServiceUnavailable, "server_error", "mock identity provider is unavailable")
		return
	}

	allowedCredentialIDs := make(map[string]struct{}, len(record.Offer.CredentialConfigurationIDs))
	for _, id := range record.Offer.CredentialConfigurationIDs {
		allowedCredentialIDs[id] = struct{}{}
	}
	requestedCredentialIDs, authorizationDetailsUsed, err := p.parseAuthorizationDetails(r.FormValue("authorization_details"))
	if err != nil {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if authorizationDetailsUsed {
		if err := validateCredentialConfigurationSubset(requestedCredentialIDs, allowedCredentialIDs); err != nil {
			p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		allowedCredentialIDs = make(map[string]struct{}, len(requestedCredentialIDs))
		for _, configurationID := range requestedCredentialIDs {
			allowedCredentialIDs[configurationID] = struct{}{}
		}
	} else {
		requestedCredentialIDs = append([]string(nil), record.Offer.CredentialConfigurationIDs...)
	}
	p.mu.Lock()
	currentOfferID, stillAvailable := p.offersByPreAuthCode[preAuthorizedCode]
	currentRecord := p.offers[currentOfferID]
	if !stillAvailable || currentRecord == nil || currentRecord != record || currentRecord.Exchanged {
		p.mu.Unlock()
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "pre-authorized code has already been exchanged")
		return
	}
	currentRecord.Exchanged = true
	delete(p.offersByPreAuthCode, preAuthorizedCode)
	p.mu.Unlock()

	credentialIdentifiers, responseAuthorizationDetails := p.createCredentialAuthorization(requestedCredentialIDs, authorizationDetailsUsed)

	scope := strings.Join(p.scopesOf(requestedCredentialIDs), " ")
	accessTokenClaims := map[string]interface{}{
		"offer_id":                     offerID,
		"credential_configuration_ids": requestedCredentialIDs,
	}
	if dpopJKT != "" {
		// RFC 9449 Section 4.1: bind the token to the presented proof key.
		accessTokenClaims = dpop.WithCnfJKT(accessTokenClaims, dpopJKT)
	}
	// The client_id is empty for a request sent without one, which the
	// metadata allows (pre-authorized_grant_anonymous_access_supported).
	tokenClientID := strings.TrimSpace(r.FormValue("client_id"))
	if attestationUsed {
		tokenClientID = attestation.ClientID
	}
	accessToken, err := p.mockIDP.JWTService().CreateUnprofiledAccessToken(p.accessTokenFor("wallet:"+offerID, tokenClientID, scope, accessTokenClaims))
	if err != nil {
		writeServerError(w, "issue access token", err)
		return
	}

	wallet, ok := p.getWalletByID(record.WalletID)
	if !ok {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "wallet context for offer is unavailable")
		return
	}

	p.mu.Lock()
	p.accessGrants[accessToken] = &accessGrant{
		Token:                      accessToken,
		Subject:                    wallet.UserID,
		ClientID:                   tokenClientID,
		WalletID:                   wallet.ID,
		CredentialConfigurationIDs: allowedCredentialIDs,
		CredentialIdentifiers:      credentialIdentifiers,
		AuthorizationDetailsUsed:   authorizationDetailsUsed,
		OfferID:                    offerID,
		Deferred:                   record.Deferred,
		ExpiresAt:                  time.Now().UTC().Add(tokenTTL),
		JKT:                        dpopJKT,
	}
	p.mu.Unlock()

	response := map[string]interface{}{
		"access_token": accessToken,
		"token_type":   dpop.TokenType(dpopJKT),
		"expires_in":   int(tokenTTL.Seconds()),
		"scope":        scope,
	}
	if authorizationDetailsUsed {
		response["authorization_details"] = responseAuthorizationDetails
	}

	eventData := map[string]interface{}{
		"grant_type":             "pre-authorized_code",
		"offer_id":               offerID,
		"tx_code_required":       record.TxCodeRequired,
		"tx_code_supplied":       txCode != "",
		"credential_ids":         requestedCredentialIDs,
		"scope":                  scope,
		"deferred":               record.Deferred,
		"wallet_id":              wallet.ID,
		"wallet_user_id":         wallet.UserID,
		"access_token_expires":   int(tokenTTL.Seconds()),
		"access_token_issued_at": time.Now().UTC().Format(time.RFC3339),
	}
	if attestationUsed {
		eventData["client_attestation_client_id"] = attestation.ClientID
	}
	p.emitEvent(
		sessionID,
		lookingglass.EventTypeFlowStep,
		"Pre-Authorized Token Issued",
		eventData,
		p.vcAnnotation("token_response")...,
	)
	writeJSON(w, http.StatusOK, response)
}

func (p *Plugin) handleAuthorizationCodeTokenGrant(w http.ResponseWriter, r *http.Request, sessionID string, attestation clientAttestationAuth, attestationUsed bool, dpopJKT string) {
	if p.mockIDP == nil {
		writeOID4VCIError(w, http.StatusServiceUnavailable, "server_error", "mock identity provider is unavailable")
		return
	}

	code := strings.TrimSpace(r.FormValue("code"))
	redirectURI := strings.TrimSpace(r.FormValue("redirect_uri"))
	clientID := strings.TrimSpace(r.FormValue("client_id"))
	clientSecret := strings.TrimSpace(r.FormValue("client_secret"))
	codeVerifier := strings.TrimSpace(r.FormValue("code_verifier"))
	if attestationUsed {
		// draft-ietf-oauth-attestation-based-client-auth-09 ?7: the Client
		// Attestation authenticates the Client Instance; its sub claim is the
		// authoritative client_id, so it takes precedence over (and must not
		// contradict) any client_id form parameter.
		if clientID == "" {
			clientID = attestation.ClientID
		} else if clientID != attestation.ClientID {
			p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_client", "client_id does not match the authenticated client attestation subject")
			return
		}
		// Attestation alone authenticates the Client Instance. FAPI2
		// ensure-authorization-code-is-bound-to-client authenticates as the
		// second client without a prior PAR from that client; register it here
		// so the grant check can return invalid_grant (HTTP 400) instead of
		// treating a successfully attested client as unknown (HTTP 401).
		p.ensureAttestedWalletClient(clientID, redirectURI)
	} else if basicID, basicSecret, hasBasic := crypto.ClientBasicAuth(r); hasBasic {
		// RFC 6749 Section 2.3.1: the HTTP Basic username and password are
		// the form-encoded client identifier and client password. Basic
		// credentials that name no client, or are not form-encoded, are a
		// failed authentication attempt (Section 5.2), not a missing
		// client_id. A client_id in the body that names the same client
		// (Section 3.2.1) does not replace them.
		if basicID == "" {
			p.refuseTokenRequest(w, r, sessionID, http.StatusUnauthorized, "invalid_client", "client authentication failed")
			return
		}
		if clientID == "" || clientID == basicID {
			clientID, clientSecret = basicID, basicSecret
		}
	}

	if code == "" || clientID == "" || redirectURI == "" {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_request", "code, client_id, and redirect_uri are required")
		return
	}
	tokenRequestedCredentialIDs, tokenAuthorizationDetailsUsed, err := p.parseAuthorizationDetails(r.FormValue("authorization_details"))
	if err != nil {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	client, exists := p.mockIDP.GetClient(clientID)
	if !exists {
		p.refuseTokenRequest(w, r, sessionID, http.StatusUnauthorized, "invalid_client", "unknown client")
		return
	}
	if client.TokenEndpointAuthMethod == "attest_jwt_client_auth" && !attestationUsed {
		p.refuseTokenRequest(w, r, sessionID, http.StatusUnauthorized, "invalid_client", "OAuth client attestation is required for this client")
		return
	}
	if !attestationUsed && !client.Public {
		// draft-ietf-oauth-attestation-based-client-auth-09 ?7: a validated
		// Client Attestation + PoP already authenticates the Client Instance,
		// replacing (not stacking with) client_secret authentication.
		if _, err := p.mockIDP.ValidateClient(clientID, clientSecret); err != nil {
			p.refuseTokenRequest(w, r, sessionID, http.StatusUnauthorized, "invalid_client", "client authentication failed")
			return
		}
	}

	authCode, err := p.mockIDP.ValidateAuthorizationCode(code, clientID, redirectURI, codeVerifier)
	if err != nil {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", err.Error())
		return
	}
	if authCode.DPoPJKT != "" && dpopJKT != authCode.DPoPJKT {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "authorization code is bound to a different DPoP key")
		return
	}

	// OpenID4VCI 1.0 Section 5.1.2: "Credential Issuers MUST interpret each
	// scope value as a request to access the Credential Endpoint as defined in
	// Section 8 for the issuance of a Credential type identified by that scope
	// value." A code whose authorization named no Credential Configuration,
	// such as one from a plain OpenID Connect login, authorizes no issuance.
	authorizedCredentialConfigurationIDs := authCode.CredentialConfigurationIDs
	if len(authorizedCredentialConfigurationIDs) == 0 {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "authorization code was not issued for any credential_configuration_id")
		return
	}
	authorizedCredentialConfigurations := make(map[string]struct{}, len(authorizedCredentialConfigurationIDs))
	for _, credentialConfigurationID := range authorizedCredentialConfigurationIDs {
		if _, supported := p.credentialConfigurations[credentialConfigurationID]; !supported {
			p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "authorization code contains an unsupported credential_configuration_id")
			return
		}
		authorizedCredentialConfigurations[credentialConfigurationID] = struct{}{}
	}
	if tokenAuthorizationDetailsUsed {
		if err := validateCredentialConfigurationSubset(tokenRequestedCredentialIDs, authorizedCredentialConfigurations); err != nil {
			p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		authorizedCredentialConfigurationIDs = tokenRequestedCredentialIDs
		authorizedCredentialConfigurations = make(map[string]struct{}, len(tokenRequestedCredentialIDs))
		for _, credentialConfigurationID := range tokenRequestedCredentialIDs {
			authorizedCredentialConfigurations[credentialConfigurationID] = struct{}{}
		}
	}
	authorizationDetailsUsed := authCode.CredentialAuthorizationDetailsUsed || tokenAuthorizationDetailsUsed
	credentialIdentifiers, responseAuthorizationDetails := p.createCredentialAuthorization(authorizedCredentialConfigurationIDs, authorizationDetailsUsed)

	scope := strings.Join(p.scopesOf(authorizedCredentialConfigurationIDs), " ")
	accessTokenClaims := map[string]interface{}{
		"credential_configuration_ids": authorizedCredentialConfigurationIDs,
	}
	if dpopJKT != "" {
		accessTokenClaims = dpop.WithCnfJKT(accessTokenClaims, dpopJKT)
	}
	accessToken, err := p.mockIDP.JWTService().CreateUnprofiledAccessToken(p.accessTokenFor(authCode.UserID, clientID, scope, accessTokenClaims))
	if err != nil {
		writeServerError(w, "issue access token", err)
		return
	}
	// RFC 6749 Section 4.1.2: if an authorization code is replayed, the
	// Authorization Server SHOULD revoke tokens previously issued from it.
	refreshToken, err := p.mockIDP.JWTService().CreateRefreshToken(
		authCode.UserID,
		clientID,
		scope,
		refreshTokenTTL,
	)
	if err != nil {
		writeServerError(w, "issue refresh token", err)
		return
	}
	p.mockIDP.StoreRefreshToken(refreshToken, clientID, authCode.UserID, scope, authCode.AuthTime, time.Now().Add(refreshTokenTTL))
	// RFC 9449 ?5: DPoP-bind refresh tokens only for public clients that are
	// not otherwise sender-constrained. Attestation-authenticated clients are
	// bound to the Client Instance Key (OAuth2-ATCA ?9.3); FAPI2 refresh
	// tests also rotate the DPoP proof key on refresh and expect success.
	if dpopJKT != "" && !attestationUsed {
		p.mockIDP.BindRefreshTokenKey(refreshToken, dpopJKT)
	}
	if attestationUsed && attestation.InstanceJKT != "" {
		// draft-ietf-oauth-attestation-based-client-auth ?9.3: bind to the
		// Client Instance Key, not merely the client_id.
		p.mockIDP.BindRefreshTokenClientInstanceKey(refreshToken, attestation.InstanceJKT)
	}
	p.mockIDP.RecordIssuedTokens(authCode.Code, accessToken, refreshToken)
	// Revoking the refresh token also invalidates the access tokens of its
	// authorization grant (RFC 7009 Section 2.1).
	p.mockIDP.RecordGrantTokens(accessToken, refreshToken, nil)

	wallet, err := p.getOrCreateWallet(authCode.UserID)
	if err != nil {
		writeServerError(w, "create wallet identity", err)
		return
	}

	p.mu.Lock()
	p.accessGrants[accessToken] = &accessGrant{
		Token:                      accessToken,
		Subject:                    wallet.UserID,
		ClientID:                   clientID,
		WalletID:                   wallet.ID,
		CredentialConfigurationIDs: authorizedCredentialConfigurations,
		CredentialIdentifiers:      credentialIdentifiers,
		AuthorizationDetailsUsed:   authorizationDetailsUsed,
		OfferID:                    "authorization_code",
		IssuerState:                authCode.IssuerState,
		Deferred:                   false,
		ExpiresAt:                  time.Now().UTC().Add(tokenTTL),
		JKT:                        dpopJKT,
	}
	p.refreshGrants[refreshToken] = &refreshGrant{
		Subject:                    wallet.UserID,
		WalletID:                   wallet.ID,
		CredentialConfigurationIDs: cloneStringSet(authorizedCredentialConfigurations),
		CredentialIdentifiers:      cloneStringMap(credentialIdentifiers),
		AuthorizationDetailsUsed:   authorizationDetailsUsed,
		IssuerState:                authCode.IssuerState,
		RequireDPoP:                dpopJKT != "",
	}
	p.mu.Unlock()

	issuerTransaction := p.updateIssuerInitiatedTransaction(authCode.IssuerState, issuerInitiatedStatusTokenIssued)
	authEventData := map[string]interface{}{
		"grant_type":                           "authorization_code",
		"client_id":                            clientID,
		"user_id":                              authCode.UserID,
		"wallet_id":                            wallet.ID,
		"scope":                                scope,
		"expires_in":                           int(tokenTTL.Seconds()),
		"client_authenticated_via_attestation": attestationUsed,
		"issuer_initiated":                     issuerTransaction != nil,
		"refresh_token_issued":                 true,
	}
	p.emitEvent(
		sessionID,
		lookingglass.EventTypeFlowStep,
		"Authorization Code Token Issued",
		authEventData,
		p.vcAnnotation("token_response")...,
	)

	response := map[string]interface{}{
		"access_token":  accessToken,
		"token_type":    dpop.TokenType(dpopJKT),
		"expires_in":    int(tokenTTL.Seconds()),
		"scope":         scope,
		"refresh_token": refreshToken,
	}
	if authorizationDetailsUsed {
		response["authorization_details"] = responseAuthorizationDetails
	}
	writeJSON(w, http.StatusOK, response)
}

func (p *Plugin) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request, sessionID string, attestation clientAttestationAuth, attestationUsed bool, dpopJKT string) {
	if p.mockIDP == nil {
		writeOID4VCIError(w, http.StatusServiceUnavailable, "server_error", "mock identity provider is unavailable")
		return
	}

	refreshToken := strings.TrimSpace(r.FormValue("refresh_token"))
	clientID := strings.TrimSpace(r.FormValue("client_id"))
	clientSecret := strings.TrimSpace(r.FormValue("client_secret"))
	scope := strings.TrimSpace(r.FormValue("scope"))
	if attestationUsed {
		if clientID == "" {
			clientID = attestation.ClientID
		} else if clientID != attestation.ClientID {
			p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_client", "client_id does not match the authenticated client attestation subject")
			return
		}
		p.ensureAttestedWalletClient(clientID, "")
	} else if basicID, basicSecret, hasBasic := crypto.ClientBasicAuth(r); hasBasic {
		// RFC 6749 Section 2.3.1: the HTTP Basic username and password are
		// the form-encoded client identifier and client password. Basic
		// credentials that name no client, or are not form-encoded, are a
		// failed authentication attempt (Section 5.2), not a missing
		// client_id. A client_id in the body that names the same client
		// (Section 3.2.1) does not replace them.
		if basicID == "" {
			p.refuseTokenRequest(w, r, sessionID, http.StatusUnauthorized, "invalid_client", "client authentication failed")
			return
		}
		if clientID == "" || clientID == basicID {
			clientID, clientSecret = basicID, basicSecret
		}
	}

	if refreshToken == "" || clientID == "" {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_request", "refresh_token and client_id are required")
		return
	}

	client, exists := p.mockIDP.GetClient(clientID)
	if !exists {
		p.refuseTokenRequest(w, r, sessionID, http.StatusUnauthorized, "invalid_client", "unknown client")
		return
	}
	// RFC 6749 ?6 / FAPI2 SP: confidential and attestation-authenticated
	// clients MUST authenticate on refresh; omitting auth is rejected.
	if client.TokenEndpointAuthMethod == "attest_jwt_client_auth" && !attestationUsed {
		p.refuseTokenRequest(w, r, sessionID, http.StatusUnauthorized, "invalid_client", "OAuth client attestation is required for this client")
		return
	}
	if !attestationUsed && !client.Public {
		if _, err := p.mockIDP.ValidateClient(clientID, clientSecret); err != nil {
			p.refuseTokenRequest(w, r, sessionID, http.StatusUnauthorized, "invalid_client", "client authentication failed")
			return
		}
	}

	rt, ok := p.mockIDP.GetRefreshToken(refreshToken)
	if !ok {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "invalid refresh token")
		return
	}
	if rt.ClientID != clientID {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "client ID mismatch")
		return
	}
	if rt.ExpiresAt.Before(time.Now()) {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "refresh token expired")
		return
	}

	if rt.ClientInstanceJKT != "" {
		// draft-ietf-oauth-attestation-based-client-auth ?10.3: refresh MUST
		// use attestation with the same Client Instance Key as issuance.
		if !attestationUsed {
			p.refuseTokenRequest(w, r, sessionID, http.StatusUnauthorized, "invalid_client", "OAuth client attestation is required to redeem this refresh token")
			return
		}
		if attestation.InstanceJKT != rt.ClientInstanceJKT {
			p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "refresh token is bound to a different client instance key")
			return
		}
	}
	if rt.JKT != "" && dpopJKT != rt.JKT {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "refresh token is bound to a different DPoP key")
		return
	}

	p.mu.RLock()
	priorGrant := p.refreshGrants[refreshToken]
	p.mu.RUnlock()
	if priorGrant == nil {
		p.refuseTokenRequest(w, r, sessionID, http.StatusBadRequest, "invalid_grant", "refresh token grant context is unavailable")
		return
	}

	// RFC 6749 Section 6: "The requested scope MUST NOT include any scope not
	// originally granted by the resource owner, and if omitted is treated as
	// equal to the scope originally granted by the resource owner." Section
	// 5.2, invalid_scope: "The requested scope is invalid, unknown,
	// malformed, or exceeds the scope granted by the resource owner."
	grantedConfigurationIDs := sortedSetKeys(priorGrant.CredentialConfigurationIDs)
	grantedScopes := p.scopesOf(grantedConfigurationIDs)
	requestedScopes := strings.Fields(scope)
	if len(requestedScopes) == 0 {
		requestedScopes = grantedScopes
	}
	if exceeding := slices.DeleteFunc(slices.Clone(requestedScopes), func(value string) bool {
		return slices.Contains(grantedScopes, value)
	}); len(exceeding) > 0 {
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Refresh Refused: Scope Exceeds The Grant", map[string]interface{}{
			"error":            "invalid_scope",
			"client_id":        clientID,
			"requested_scope":  scope,
			"requested_scopes": requestedScopes,
			"granted_scope":    strings.Join(grantedScopes, " "),
			"granted_scopes":   grantedScopes,
			"not_granted":      exceeding,
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeSecurityHint,
			Title:       "A Refresh Cannot Widen The Scope",
			Description: `"The requested scope MUST NOT include any scope not originally granted by the resource owner, and if omitted is treated as equal to the scope originally granted by the resource owner." The refresh token is not consumed by this refusal.`,
			Severity:    "warning",
			Reference:   "RFC 6749 Section 6",
		})
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_scope", "The requested scope exceeds the scope granted by the resource owner")
		return
	}

	// The new access token authorizes only the granted Credential
	// Configurations its scope identifies. The grant itself is unchanged, so
	// a later refresh can ask for the whole of it again.
	configurationIDs := slices.DeleteFunc(grantedConfigurationIDs, func(id string) bool {
		return !slices.Contains(requestedScopes, p.credentialConfigurations[id].Scope)
	})
	configurations := make(map[string]struct{}, len(configurationIDs))
	for _, id := range configurationIDs {
		configurations[id] = struct{}{}
	}
	credentialIdentifiers := cloneStringMap(priorGrant.CredentialIdentifiers)
	maps.DeleteFunc(credentialIdentifiers, func(_, id string) bool {
		return !slices.Contains(configurationIDs, id)
	})
	scope = strings.Join(p.scopesOf(configurationIDs), " ")

	accessTokenClaims := map[string]interface{}{
		"credential_configuration_ids": configurationIDs,
	}
	// Prefer the DPoP key presented on this refresh (FAPI2 rotates it). Only
	// fall back to the refresh-token binding when the token itself is DPoP-bound.
	boundJKT := dpopJKT
	if rt.JKT != "" {
		boundJKT = rt.JKT
	}
	if boundJKT != "" {
		accessTokenClaims = dpop.WithCnfJKT(accessTokenClaims, boundJKT)
	}
	accessToken, err := p.mockIDP.JWTService().CreateUnprofiledAccessToken(p.accessTokenFor(rt.UserID, clientID, scope, accessTokenClaims))
	if err != nil {
		writeServerError(w, "issue access token", err)
		return
	}
	// The refresh token is not rotated, so the new access token joins the
	// ones revoking it invalidates (RFC 7009 Section 2.1).
	p.mockIDP.RecordGrantTokens(accessToken, refreshToken, nil)

	p.mu.Lock()
	p.accessGrants[accessToken] = &accessGrant{
		Token:                      accessToken,
		Subject:                    priorGrant.Subject,
		ClientID:                   clientID,
		WalletID:                   priorGrant.WalletID,
		CredentialConfigurationIDs: configurations,
		CredentialIdentifiers:      credentialIdentifiers,
		AuthorizationDetailsUsed:   priorGrant.AuthorizationDetailsUsed,
		OfferID:                    "refresh_token",
		IssuerState:                priorGrant.IssuerState,
		Deferred:                   false,
		ExpiresAt:                  time.Now().UTC().Add(tokenTTL),
		JKT:                        boundJKT,
	}
	// FAPI2 SP Final ?5.3.2.1-9: do not rotate refresh tokens. Keep the same
	// refresh_token and grant context so the client can retry after a lost
	// access-token response.
	if boundJKT != "" {
		priorGrant.RequireDPoP = true
	}
	p.mu.Unlock()

	p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "Refresh Token Redeemed", map[string]interface{}{
		"grant_type":                           "refresh_token",
		"client_id":                            clientID,
		"client_authenticated_via_attestation": attestationUsed,
		"scope":                                scope,
		"credential_configuration_ids":         configurationIDs,
		"dpop_bound":                           boundJKT != "",
		"refresh_token_rotated":                false,
	})

	response := map[string]interface{}{
		"access_token": accessToken,
		"token_type":   dpop.TokenType(boundJKT),
		"expires_in":   int(tokenTTL.Seconds()),
		"scope":        scope,
		// Same refresh_token value (FAPI2 SP Final ?5.3.2.1-9: no rotation).
		"refresh_token": refreshToken,
	}
	if priorGrant.AuthorizationDetailsUsed {
		response["authorization_details"] = p.authorizationDetailsForIdentifiers(credentialIdentifiers)
	}
	writeJSON(w, http.StatusOK, response)
}

func cloneStringSet(in map[string]struct{}) map[string]struct{} {
	if in == nil {
		return nil
	}
	out := make(map[string]struct{}, len(in))
	for key := range in {
		out[key] = struct{}{}
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func sortedSetKeys(in map[string]struct{}) []string {
	keys := make([]string, 0, len(in))
	for key := range in {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func (p *Plugin) authorizationDetailsForIdentifiers(identifiers map[string]string) []map[string]interface{} {
	details := make([]map[string]interface{}, 0, len(identifiers))
	for credentialIdentifier, configurationID := range identifiers {
		details = append(details, map[string]interface{}{
			"type":                        "openid_credential",
			"credential_configuration_id": configurationID,
			"credential_identifiers":      []string{credentialIdentifier},
		})
	}
	return details
}

func (p *Plugin) handleNonce(w http.ResponseWriter, r *http.Request) {
	sessionID := p.getSessionFromRequest(r)
	now := time.Now().UTC()
	newNonce := p.randomValue(24)
	p.mu.Lock()
	p.credentialNonces[newNonce] = now.Add(nonceTTL)
	p.mu.Unlock()

	p.emitEvent(
		sessionID,
		lookingglass.EventTypeFlowStep,
		"Credential Nonce Issued",
		map[string]interface{}{
			"new_nonce":              newNonce,
			"nonce_lifetime_seconds": int(nonceTTL.Seconds()),
		},
		p.vcAnnotation("c_nonce")...,
	)

	// OID4VCI 1.0 Section 7.2 defines c_nonce as the only Nonce Response
	// parameter. How long the issuer accepts it is issuer policy and is not sent.
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"c_nonce": newNonce,
	})
}

func (p *Plugin) handleCredential(w http.ResponseWriter, r *http.Request) {
	sessionID := p.offerSession(r, p.accessTokenIssuerState(r))
	accessToken, grant, authErr := p.authorizeResourceRequest(r, sessionID)
	if authErr != nil {
		authErr.respond(w)
		return
	}
	var req credentialRequest
	requestEncrypted, err := p.decodeCredentialRequest(r, &req)
	if err != nil {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_credential_request", err.Error())
		return
	}
	if req.CredentialResponseEncryption != nil && !requestEncrypted {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_encryption_parameters", errResponseEncryptionNeedsEncryptedRequest)
		return
	}
	req.CredentialConfigurationID = strings.TrimSpace(req.CredentialConfigurationID)
	req.CredentialIdentifier = strings.TrimSpace(req.CredentialIdentifier)
	if req.CredentialConfigurationID != "" && req.CredentialIdentifier != "" {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_credential_request", "credential_identifier and credential_configuration_id are mutually exclusive")
		return
	}
	// OID4VCI 1.0 ?8.3.1.2 unknown_credential_configuration: when the wallet
	// presents credential_configuration_id, validate it against issuer metadata
	// before other Credential Request shape rules. An unknown configuration id
	// must yield unknown_credential_configuration even on tokens that returned
	// credential_identifiers (where credential_configuration_id MUST NOT be
	// used), rather than invalid_credential_request for the missing identifier.
	if req.CredentialConfigurationID != "" {
		if _, supported := p.credentialConfigurations[req.CredentialConfigurationID]; !supported {
			writeOID4VCIError(w, http.StatusBadRequest, "unknown_credential_configuration", "credential_configuration_id is not supported by issuer metadata")
			return
		}
	}
	// OID4VCI 1.0 ?8.3.1.2 unknown_credential_identifier takes precedence over a
	// generic invalid_credential_request when the Wallet presents a
	// credential_identifier that is not bound to this access token ? including
	// when the Token Response never returned credential_identifiers.
	if req.CredentialIdentifier != "" {
		configurationID, allowed := grant.CredentialIdentifiers[req.CredentialIdentifier]
		if !allowed {
			writeOID4VCIError(w, http.StatusBadRequest, "unknown_credential_identifier", "credential_identifier is unknown or is not bound to this access token")
			return
		}
		req.CredentialConfigurationID = configurationID
	} else if grant.AuthorizationDetailsUsed {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_credential_request", "credential_identifier is required for this access token")
		return
	} else if req.CredentialConfigurationID == "" {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_credential_request", "credential_configuration_id is required")
		return
	}
	credentialConfiguration, supported := p.credentialConfigurations[req.CredentialConfigurationID]
	if !supported {
		writeOID4VCIError(w, http.StatusBadRequest, "unknown_credential_configuration", "credential_configuration_id is not supported by issuer metadata")
		return
	}
	if _, allowed := grant.CredentialConfigurationIDs[req.CredentialConfigurationID]; !allowed {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_credential_request", "credential_configuration_id is not authorized")
		return
	}
	if req.CredentialResponseEncryption != nil {
		// OID4VCI 1.0 ?8.2/?10: the
		// wallet MAY request an encrypted response; encryption_required stays
		// false (credentialResponseEncryptionMetadata), so a missing object is
		// never rejected here.
		if err := req.CredentialResponseEncryption.validate(); err != nil {
			writeOID4VCIError(w, http.StatusBadRequest, "invalid_encryption_parameters", err.Error())
			return
		}
	}

	proofs, err := p.collectProofs(req)
	if err != nil {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_proof", err.Error())
		return
	}
	if err := ValidateProofRequirement(true, len(proofs)); err != nil {
		p.emitEvent(
			sessionID,
			lookingglass.EventTypeSecurityWarning,
			"Credential Request Rejected",
			map[string]interface{}{
				"reason":             "missing_or_invalid_proofs",
				"proof_count":        len(proofs),
				"credential_request": req.CredentialConfigurationID,
			},
			p.vcAnnotation("proof_validation")...,
		)
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_proof", err.Error())
		return
	}

	holderJWKs := make([]*crypto.JWK, 0, len(proofs))
	credentialNonce := ""
	seenHolderThumbprints := make(map[string]struct{}, len(proofs))
	var attestedKeys []crypto.JWK
	attestationNonces := make(map[string]struct{})
	for _, proof := range proofs {
		nonce, proofKey, keyAttestationJWT, err := p.validateProofJWT(
			proof,
			p.issuerID(),
			grant.ClientID,
			credentialConfiguration.ProofSigningAlgsSupported,
			credentialConfiguration.BindingMethodsSupported,
		)
		if err != nil {
			p.emitEvent(
				sessionID,
				lookingglass.EventTypeSecurityWarning,
				"Credential Request Rejected",
				map[string]interface{}{
					"reason":        "proof_validation_failed",
					"proof_type":    proof.ProofType,
					"proof_message": err.Error(),
				},
				p.vcAnnotation("proof_validation")...,
			)
			writeOID4VCIError(w, http.StatusBadRequest, "invalid_proof", err.Error())
			return
		}
		var holderJWK *crypto.JWK
		if strings.TrimSpace(proofKey.Kty) != "" {
			keyCopy := proofKey
			holderJWK = &keyCopy
			// OID4VCI 1.0 ?3.3.2: batch credentials SHOULD use different
			// cryptographic keys; reject duplicate proof keys so each issued
			// credential binds to a distinct key from the proofs array.
			thumbprint := keyCopy.Thumbprint()
			if thumbprint != "" {
				if _, duplicate := seenHolderThumbprints[thumbprint]; duplicate {
					writeOID4VCIError(w, http.StatusBadRequest, "invalid_proof", "batch Credential Request proofs must use distinct cryptographic keys")
					return
				}
				seenHolderThumbprints[thumbprint] = struct{}{}
			}
		}
		holderJWKs = append(holderJWKs, holderJWK)
		if credentialNonce == "" {
			credentialNonce = nonce
		} else if nonce != credentialNonce {
			writeOID4VCIError(w, http.StatusBadRequest, "invalid_nonce", "all proofs must use the same c_nonce")
			return
		}

		// OID4VCI 1.0 Section 12.2.4, key_attestations_required: "Object that
		// describes the requirement for key attestations as described in
		// Appendix D, which the Credential Issuer expects the Wallet to send
		// within the proof(s) of the Credential Request."
		if err := ValidateKeyAttestationRequirement(credentialConfiguration.RequireKeyAttestation, keyAttestationJWT != ""); err != nil {
			writeOID4VCIError(w, http.StatusBadRequest, "invalid_proof", err.Error())
			return
		}
		if keyAttestationJWT == "" {
			continue
		}
		// A key attestation a Wallet sends is read whether or not the
		// Credential Configuration requires one (key_attestation.go).
		rejectKeyAttestation := func(errorCode string, reason string) {
			p.emitEvent(
				sessionID,
				lookingglass.EventTypeSecurityWarning,
				"Credential Request Rejected",
				map[string]interface{}{
					"reason":        "key_attestation_invalid",
					"proof_message": reason,
				},
				p.vcAnnotation("key_attestation")...,
			)
			writeOID4VCIError(w, http.StatusBadRequest, errorCode, fmt.Sprintf("key_attestation: %s", reason))
		}
		attestation, err := p.validateKeyAttestationJWT(keyAttestationJWT)
		if err != nil {
			rejectKeyAttestation("invalid_proof", err.Error())
			return
		}
		if err := keyAttestationNamesProofKey(attestation, proofKey); err != nil {
			rejectKeyAttestation("invalid_proof", err.Error())
			return
		}
		if attestation.Nonce != credentialNonce {
			if !p.credentialNonceIsLive(attestation.Nonce, time.Now().UTC()) {
				rejectKeyAttestation("invalid_nonce", "nonce claim is not a c_nonce this Credential Issuer provided, or it has expired or been used")
				return
			}
			attestationNonces[attestation.Nonce] = struct{}{}
		}
		if credentialConfiguration.RequireKeyAttestation {
			if err := keyAttestationSatisfiesRequirement(attestation, credentialConfiguration.KeyAttestationKeyStorage, credentialConfiguration.KeyAttestationUserAuth); err != nil {
				rejectKeyAttestation("invalid_proof", err.Error())
				return
			}
		}
		keysToBind := attestedKeysToBind(attestation, proofKey)
		attestedKeys = append(attestedKeys, keysToBind...)
		evaluation := map[string]interface{}{
			"trusted":             attestation.Trusted,
			"required":            credentialConfiguration.RequireKeyAttestation,
			"attested_keys":       len(attestation.AttestedKeys),
			"proof_key_attested":  true,
			"exp":                 attestation.ExpiresAt.Format(time.RFC3339),
			"key_storage":         attestation.KeyStorage,
			"user_authentication": attestation.UserAuthentication,
		}
		if !attestation.Trusted {
			evaluation["not_trusted_because"] = attestation.Untrusted
		}
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityInfo, "Key Attestation Evaluated", evaluation, p.vcAnnotation("key_attestation")...)
	}
	// OID4VCI 1.0 Appendix F.1: "The Credential Issuer SHOULD issue a
	// Credential for each cryptographic public key specified in the
	// attested_keys claim within the key_attestation parameter." The keys a
	// trusted key attestation names beside the proof keys are bound after the
	// proof keys, in the order the attestation lists them. Section 8.3: "Each
	// key provided by the Wallet is used to bind to, at most, one Credential."
	// One Credential Response carries no more Credentials than batch_size;
	// Section 14.6: "The Credential Issuer determines the number of the
	// Credentials issued in the Credential Response, regardless of number of
	// proofs/keys contained in the proofs parameter in the Credential Request."
	for _, attestedKey := range attestedKeys {
		if len(holderJWKs) >= batchCredentialIssuanceBatchSize {
			break
		}
		thumbprint := attestedKey.Thumbprint()
		if thumbprint == "" {
			continue
		}
		if _, bound := seenHolderThumbprints[thumbprint]; bound {
			continue
		}
		seenHolderThumbprints[thumbprint] = struct{}{}
		keyCopy := attestedKey
		holderJWKs = append(holderJWKs, &keyCopy)
	}
	if !p.consumeCredentialNonce(credentialNonce, time.Now().UTC()) {
		p.emitEvent(
			sessionID,
			lookingglass.EventTypeSecurityWarning,
			"Credential Request Rejected",
			map[string]interface{}{
				"reason":        "nonce_mismatch_replay_or_expired",
				"credential_id": req.CredentialConfigurationID,
				"proof_nonce":   credentialNonce,
			},
			p.vcAnnotation("c_nonce")...,
		)
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_nonce", "c_nonce is unknown, expired, or already consumed")
		return
	}
	for attestationNonce := range attestationNonces {
		if !p.consumeCredentialNonce(attestationNonce, time.Now().UTC()) {
			writeOID4VCIError(w, http.StatusBadRequest, "invalid_nonce", "key_attestation: nonce claim is unknown, expired, or already consumed")
			return
		}
	}

	// The credential is issued about the End-User the access token was granted
	// for, named by the Mock IdP user id. A proof's iss names the client
	// (OID4VCI 1.0 Appendix F.1), not the holder, so it never chooses whose
	// credential this is.
	effectiveSubject := grant.Subject

	wallet, ok := p.getWalletByID(grant.WalletID)
	if !ok {
		writeServerError(w, "resolve wallet identity", fmt.Errorf("wallet identity %q is unavailable", grant.WalletID))
		return
	}

	// OID4VCI 1.0 Section 15.3: "After Issuance, Credential Issuers SHOULD NOT
	// store the Issuer-signed Credentials if they contain privacy-sensitive
	// data." Section 15.4.1: "Credential Issuers specifically SHOULD discard
	// values that can be used in collusion with a Verifier to track a user,
	// such as the Issuer's signature or cryptographic key material to which an
	// issued credential was bound to." An issued Credential leaves in the
	// Credential Response, or waits in its deferred transaction until the
	// Wallet collects it or the transaction expires. The issuer keeps no
	// other copy and no record of the Credential or its holder key.
	// OID4VCI 1.0 Section 3.3.2: "the batch of issued Credentials sent in
	// response MUST share the same Credential Format and Credential Dataset,
	// but SHOULD contain different Cryptographic Data." One Credential is
	// issued for each key the Wallet provided, bound to that key.
	issuedArtifacts := make([]deferredCredentialArtifact, 0, len(holderJWKs))
	credentialEntries := make([]map[string]interface{}, 0, len(holderJWKs))
	credentialIDs := make([]string, 0, len(holderJWKs))
	issuedFormat := ""
	for _, holderJWK := range holderJWKs {
		issuedCredential, err := p.issueCredential(effectiveSubject, req.CredentialConfigurationID, wallet, holderJWK)
		if err != nil {
			writeServerError(w, "issue credential", err)
			return
		}
		issuedCredentialID := strings.TrimSpace(issuedCredential.CredentialID)
		if issuedCredentialID == "" {
			issuedCredentialID = p.randomValue(24)
		}
		issuedArtifacts = append(issuedArtifacts, deferredCredentialArtifact{
			Credential:   issuedCredential.Credential,
			CredentialID: issuedCredentialID,
		})
		credentialEntries = append(credentialEntries, map[string]interface{}{
			"credential": issuedCredential.Credential,
		})
		credentialIDs = append(credentialIDs, issuedCredentialID)
		issuedFormat = issuedCredential.Format
	}
	p.updateIssuerInitiatedTransaction(grant.IssuerState, issuerInitiatedStatusCredentialIssued)

	if grant.Deferred {
		transactionID := p.randomValue(24)
		now := time.Now().UTC()
		deferredRetryAfterSeconds := int(math.Ceil(deferredReadyDelay.Seconds()))
		if deferredRetryAfterSeconds < 1 {
			deferredRetryAfterSeconds = 1
		}
		p.mu.Lock()
		p.issuanceTransactions[transactionID] = &issuanceTransaction{
			Model: models.VCIssuanceTransaction{
				TransactionID:             transactionID,
				CredentialConfigurationID: req.CredentialConfigurationID,
				Format:                    issuedFormat,
				AccessTokenID:             accessToken,
				Deferred:                  true,
				Status:                    "pending",
				CreatedAt:                 now,
				UpdatedAt:                 now,
			},
			Subject:     grant.Subject,
			ReadyAt:     now.Add(deferredReadyDelay),
			Credentials: issuedArtifacts,
		}
		p.mu.Unlock()

		p.emitEvent(
			sessionID,
			lookingglass.EventTypeFlowStep,
			"Deferred Credential Transaction Created",
			map[string]interface{}{
				"transaction_id":                transactionID,
				"credential_configuration_id":   req.CredentialConfigurationID,
				"deferred_ready_in_seconds":     int(deferredReadyDelay.Seconds()),
				"deferred_credential_endpoint":  "/oid4vci/deferred_credential",
				"proofs_submitted":              len(proofs),
				"keys_provided":                 len(holderJWKs),
				"credentials_prepared":          len(issuedArtifacts),
				"credential_request_deferred":   true,
				"credential_response_immediate": false,
			},
			p.vcAnnotation("proof_validation")...,
		)

		if err := writeCredentialResponse(w, http.StatusAccepted, map[string]interface{}{
			"transaction_id": transactionID,
			"interval":       deferredRetryAfterSeconds,
		}, req.CredentialResponseEncryption); err != nil {
			writeServerError(w, "encrypt credential response", err)
		}
		return
	}

	p.emitEvent(
		sessionID,
		lookingglass.EventTypeTokenIssued,
		"Credential Issued",
		map[string]interface{}{
			"credential_configuration_id": req.CredentialConfigurationID,
			"format":                      issuedFormat,
			"proofs_submitted":            len(proofs),
			"keys_provided":               len(holderJWKs),
			"credentials_issued":          len(credentialEntries),
		},
		p.vcAnnotation("credential_endpoint")...,
	)

	notificationID := p.createNotificationRecord(
		accessToken,
		req.CredentialConfigurationID,
		credentialIDs,
		grant.ExpiresAt,
	)
	if err := writeCredentialResponse(w, http.StatusOK, map[string]interface{}{
		"credentials":     credentialEntries,
		"notification_id": notificationID,
	}, req.CredentialResponseEncryption); err != nil {
		writeServerError(w, "encrypt credential response", err)
	}
}

func (p *Plugin) handleDeferredCredential(w http.ResponseWriter, r *http.Request) {
	sessionID := p.getSessionFromRequest(r)
	accessToken, grant, authErr := p.authorizeResourceRequest(r, sessionID)
	if authErr != nil {
		authErr.respond(w)
		return
	}
	var req deferredCredentialRequest
	requestEncrypted, err := p.decodeJSONOrEncryptedJWTRequest(r, &req, "deferred credential request")
	if err != nil {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_credential_request", err.Error())
		return
	}
	if req.CredentialResponseEncryption != nil && !requestEncrypted {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_encryption_parameters", errResponseEncryptionNeedsEncryptedRequest)
		return
	}
	req.TransactionID = strings.TrimSpace(req.TransactionID)
	if req.TransactionID == "" {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_credential_request", "transaction_id is required")
		return
	}
	if req.CredentialResponseEncryption != nil {
		// OID4VCI 1.0 ?9.1: the Deferred Credential Request's own encryption
		// parameters govern the Deferred Credential Response, independent of
		// what (if anything) was sent on the original Credential Request.
		if err := req.CredentialResponseEncryption.validate(); err != nil {
			writeOID4VCIError(w, http.StatusBadRequest, "invalid_encryption_parameters", err.Error())
			return
		}
	}

	now := time.Now().UTC()
	p.mu.Lock()
	transaction, ok := p.issuanceTransactions[req.TransactionID]
	if !ok {
		p.mu.Unlock()
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_transaction_id", "transaction_id not found")
		return
	}
	if transaction.Model.AccessTokenID != accessToken {
		p.mu.Unlock()
		writeOID4VCIError(w, http.StatusForbidden, "invalid_token", "transaction does not belong to access token")
		return
	}
	if now.Before(transaction.ReadyAt) {
		readyAt := transaction.ReadyAt
		transactionFormat := transaction.Model.Format
		p.mu.Unlock()
		retryAfterSeconds := int(math.Ceil(readyAt.Sub(now).Seconds()))
		if retryAfterSeconds < 1 {
			retryAfterSeconds = 1
		}

		p.emitEvent(
			sessionID,
			lookingglass.EventTypeFlowStep,
			"Deferred Credential Pending",
			map[string]interface{}{
				"transaction_id":      req.TransactionID,
				"retry_after_seconds": retryAfterSeconds,
				"ready_at":            readyAt.Format(time.RFC3339),
				"format":              transactionFormat,
			},
			p.vcAnnotation("deferred_credential")...,
		)

		// OID4VCI 1.0 Section 9.2: a requested encryption applies to the
		// Deferred Credential Response "regardless of the content", so the
		// still-pending answer is encrypted exactly like an issued one.
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds))
		if err := writeCredentialResponse(w, http.StatusAccepted, map[string]interface{}{
			"transaction_id": req.TransactionID,
			"interval":       retryAfterSeconds,
		}, req.CredentialResponseEncryption); err != nil {
			writeServerError(w, "encrypt deferred credential response", err)
		}
		return
	}

	// OID4VCI 1.0 Final Section 9.1 requires transaction_id invalidation after
	// the Credential is obtained. Removal occurs while holding the same lock as
	// the readiness and token-lineage checks, so concurrent polls cannot both
	// obtain the Credential.
	delete(p.issuanceTransactions, req.TransactionID)
	transaction.Model.Status = "issued"
	transaction.Model.UpdatedAt = now
	p.mu.Unlock()

	p.emitEvent(
		sessionID,
		lookingglass.EventTypeFlowStep,
		"Deferred Credential Issued",
		map[string]interface{}{
			"transaction_id": req.TransactionID,
			"format":         transaction.Model.Format,
		},
		p.vcAnnotation("deferred_credential")...,
	)

	deferredCredentialIDs := make([]string, 0, len(transaction.Credentials))
	deferredCredentialEntries := make([]map[string]interface{}, 0, len(transaction.Credentials))
	for _, artifact := range transaction.Credentials {
		deferredCredentialIDs = append(deferredCredentialIDs, artifact.CredentialID)
		deferredCredentialEntries = append(deferredCredentialEntries, map[string]interface{}{
			"credential": artifact.Credential,
		})
	}
	notificationID := p.createNotificationRecord(
		accessToken,
		transaction.Model.CredentialConfigurationID,
		deferredCredentialIDs,
		grant.ExpiresAt,
	)
	if err := writeCredentialResponse(w, http.StatusOK, map[string]interface{}{
		"credentials":     deferredCredentialEntries,
		"notification_id": notificationID,
	}, req.CredentialResponseEncryption); err != nil {
		writeServerError(w, "encrypt deferred credential response", err)
	}
}

func (p *Plugin) createNotificationRecord(accessToken, credentialConfigurationID string, credentialIDs []string, expiresAt time.Time) string {
	notificationID := p.randomValue(32)
	now := time.Now().UTC()
	p.mu.Lock()
	p.notifications[notificationID] = &notificationRecord{
		ID:                        notificationID,
		AccessToken:               accessToken,
		CredentialConfigurationID: credentialConfigurationID,
		CredentialIDs:             append([]string(nil), credentialIDs...),
		Events:                    make([]notificationEvent, 0, 1),
		EventKeys:                 make(map[string]struct{}),
		CreatedAt:                 now,
		UpdatedAt:                 now,
		ExpiresAt:                 expiresAt,
	}
	p.mu.Unlock()
	return notificationID
}

func validNotificationEventDescription(value string) bool {
	for _, character := range value {
		if character < 0x20 || character > 0x7e || character == 0x22 || character == 0x5c {
			return false
		}
	}
	return true
}

func decodeNotificationRequest(body io.Reader) (notificationRequest, error) {
	decoder := json.NewDecoder(body)
	start, err := decoder.Token()
	if err != nil {
		return notificationRequest{}, fmt.Errorf("invalid JSON body: %w", err)
	}
	if delimiter, ok := start.(json.Delim); !ok || delimiter != '{' {
		return notificationRequest{}, fmt.Errorf("notification request must be a JSON object")
	}

	var req notificationRequest
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return notificationRequest{}, fmt.Errorf("invalid JSON body: %w", err)
		}
		key, ok := keyToken.(string)
		if !ok {
			return notificationRequest{}, fmt.Errorf("notification request contains a non-string member name")
		}
		if _, duplicate := seen[key]; duplicate {
			return notificationRequest{}, fmt.Errorf("notification request repeats parameter %q", key)
		}
		seen[key] = struct{}{}

		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return notificationRequest{}, fmt.Errorf("invalid JSON body: %w", err)
		}
		switch key {
		case "notification_id":
			if err := json.Unmarshal(value, &req.NotificationID); err != nil {
				return notificationRequest{}, fmt.Errorf("notification_id must be a string")
			}
		case "event":
			if err := json.Unmarshal(value, &req.Event); err != nil {
				return notificationRequest{}, fmt.Errorf("event must be a string")
			}
		case "event_description":
			if err := json.Unmarshal(value, &req.EventDescription); err != nil {
				return notificationRequest{}, fmt.Errorf("event_description must be a string")
			}
		}
	}
	if _, err := decoder.Token(); err != nil {
		return notificationRequest{}, fmt.Errorf("invalid JSON body: %w", err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return notificationRequest{}, fmt.Errorf("notification request must contain exactly one JSON object")
	}
	return req, nil
}

func decodeRequestObject(body io.Reader, target interface{}, requestName string) error {
	decoder := json.NewDecoder(body)
	start, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	if delimiter, ok := start.(json.Delim); !ok || delimiter != '{' {
		return fmt.Errorf("%s must be a JSON object", requestName)
	}

	members := make(map[string]json.RawMessage)
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("invalid JSON body: %w", err)
		}
		key, ok := keyToken.(string)
		if !ok {
			return fmt.Errorf("%s contains a non-string member name", requestName)
		}
		if _, duplicate := members[key]; duplicate {
			return fmt.Errorf("%s repeats parameter %q", requestName, key)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return fmt.Errorf("invalid JSON body: %w", err)
		}
		members[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return fmt.Errorf("%s must contain exactly one JSON object", requestName)
	}
	encoded, err := json.Marshal(members)
	if err != nil {
		return fmt.Errorf("encode %s: %w", requestName, err)
	}
	if err := json.Unmarshal(encoded, target); err != nil {
		return fmt.Errorf("invalid %s: %w", requestName, err)
	}
	return nil
}

func (p *Plugin) handleNotification(w http.ResponseWriter, r *http.Request) {
	sessionID := p.getSessionFromRequest(r)
	accessToken, _, authErr := p.authorizeResourceRequest(r, sessionID)
	if authErr != nil {
		authErr.respond(w)
		return
	}
	if !requestHasMediaType(r, "application/json") {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_notification_request", "Content-Type must be application/json")
		return
	}

	req, err := decodeNotificationRequest(r.Body)
	if err != nil {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_notification_request", err.Error())
		return
	}
	req.NotificationID = strings.TrimSpace(req.NotificationID)
	if req.NotificationID == "" {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_notification_request", "notification_id is required")
		return
	}
	switch req.Event {
	case "credential_accepted", "credential_failure", "credential_deleted":
	default:
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_notification_request", "event must be credential_accepted, credential_failure, or credential_deleted")
		return
	}
	if !validNotificationEventDescription(req.EventDescription) {
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_notification_request", "event_description contains characters outside the allowed US-ASCII set")
		return
	}

	eventKey := req.Event + "\x00" + req.EventDescription
	now := time.Now().UTC()
	p.mu.Lock()
	record, exists := p.notifications[req.NotificationID]
	if !exists || record.AccessToken != accessToken {
		p.mu.Unlock()
		writeOID4VCIError(w, http.StatusBadRequest, "invalid_notification_id", "notification_id is invalid for this access token")
		return
	}
	_, idempotentRetry := record.EventKeys[eventKey]
	if !idempotentRetry {
		if !notificationTransitionAllowed(record.State, req.Event) {
			currentState := record.State
			p.mu.Unlock()
			writeOID4VCIError(
				w,
				http.StatusBadRequest,
				"invalid_notification_request",
				fmt.Sprintf("event %q conflicts with notification state %q", req.Event, currentState),
			)
			return
		}
		record.EventKeys[eventKey] = struct{}{}
		record.Events = append(record.Events, notificationEvent{
			Event:            req.Event,
			EventDescription: req.EventDescription,
			ReceivedAt:       now,
		})
		record.State = req.Event
		record.UpdatedAt = now
	}
	credentialConfigurationID := record.CredentialConfigurationID
	credentialIDs := append([]string(nil), record.CredentialIDs...)
	p.mu.Unlock()

	p.emitEvent(
		sessionID,
		lookingglass.EventTypeFlowStep,
		"Credential Status Notification Received",
		map[string]interface{}{
			"notification_id":             req.NotificationID,
			"event":                       req.Event,
			"event_description":           req.EventDescription,
			"credential_configuration_id": credentialConfigurationID,
			"credential_ids":              credentialIDs,
			"idempotent_retry":            idempotentRetry,
		},
		lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeRFCReference,
			Title:       "OID4VCI Credential Notification",
			Description: "The wallet reported the outcome of storing the issued Credential, and the issuer mutated the notification state associated with the issuing access grant.",
			Reference:   "OpenID for Verifiable Credential Issuance 1.0 Final Section 11",
		},
	)
	w.WriteHeader(http.StatusNoContent)
}

func (p *Plugin) normalizeCredentialConfigurationIDs(rawIDs []string) []string {
	return normalizeCredentialConfigurationIDs(rawIDs, p.credentialConfigurations)
}

// consumeCredentialNonce accepts a c_nonce the Nonce Endpoint issued, once,
// until it expires. The Nonce Endpoint is the only source of a c_nonce
// (OID4VCI 1.0 Section 7).
func (p *Plugin) consumeCredentialNonce(nonce string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	expiry, ok := p.credentialNonces[nonce]
	if !ok {
		return false
	}
	delete(p.credentialNonces, nonce)
	return !now.After(expiry)
}

// credentialNonceIsLive reports whether nonce is a c_nonce this Credential
// Issuer provided that has neither expired nor been used. It does not use it.
func (p *Plugin) credentialNonceIsLive(nonce string, now time.Time) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	expiry, ok := p.credentialNonces[nonce]
	return ok && !now.After(expiry)
}

func (p *Plugin) collectProofs(req credentialRequest) ([]credentialProof, error) {
	if len(req.Proofs) == 0 {
		return nil, nil
	}
	var proofSets map[string][]string
	if err := json.Unmarshal(req.Proofs, &proofSets); err != nil || proofSets == nil {
		return nil, fmt.Errorf("proofs must be an object keyed by proof type")
	}
	if len(proofSets) != 1 {
		return nil, fmt.Errorf("proofs must contain exactly one proof type")
	}
	for proofType, values := range proofSets {
		if strings.TrimSpace(proofType) != "jwt" {
			return nil, fmt.Errorf("unsupported proof type %q", proofType)
		}
		if len(values) == 0 {
			return nil, fmt.Errorf("proofs.jwt must be a non-empty array")
		}
		// OID4VCI 1.0 ?11.2.3: when batch_credential_issuance is advertised,
		// batch_size is the maximum proofs array length in one request.
		if len(values) > batchCredentialIssuanceBatchSize {
			return nil, fmt.Errorf(
				"proofs.jwt length %d exceeds batch_credential_issuance.batch_size %d",
				len(values),
				batchCredentialIssuanceBatchSize,
			)
		}
		proofs := make([]credentialProof, 0, len(values))
		for _, value := range values {
			proofs = append(proofs, credentialProof{
				ProofType: "jwt",
				JWT:       value,
			})
		}
		return proofs, nil
	}
	return nil, nil
}

// validateProofJWT validates an OID4VCI 1.0 ?7 proof JWT and returns its
// nonce, optional issuer subject, JOSE-header holder key, and (if present) the raw
// key_attestation JOSE header value (Appendix F.1) for the caller to validate
// separately against a credential configuration's key_attestations_required
// (registry.go, key_attestation.go).
func (p *Plugin) validateProofJWT(proof credentialProof, expectedAudience string, expectedClientID string, supportedAlgorithms []string, bindingMethods []string) (nonce string, holderJWK crypto.JWK, keyAttestationJWT string, err error) {
	emptyJWK := crypto.JWK{}
	if strings.TrimSpace(proof.JWT) == "" {
		return "", emptyJWK, "", fmt.Errorf("proof jwt is required")
	}
	if strings.TrimSpace(strings.ToLower(proof.ProofType)) != "jwt" {
		return "", emptyJWK, "", fmt.Errorf("unsupported proof_type %q", proof.ProofType)
	}

	decodedToken, err := crypto.DecodeTokenWithoutValidation(proof.JWT)
	if err != nil {
		return "", emptyJWK, "", fmt.Errorf("proof jwt decode failed: %w", err)
	}
	if err := ValidateOID4VCIProofType(fmt.Sprint(decodedToken.Header["typ"])); err != nil {
		return "", emptyJWK, "", err
	}
	keyAttestationHeader, _ := decodedToken.Header["key_attestation"].(string)
	verificationKey, expectedAlgPrefix, proofJWK, err := proofVerificationKeyFromHeader(decodedToken.Header, bindingMethods)
	if err != nil {
		return "", emptyJWK, "", err
	}
	parsed, err := jwt.Parse(proof.JWT, func(token *jwt.Token) (interface{}, error) {
		if err := crypto.RejectCriticalHeader(token.Header); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(token.Method.Alg(), expectedAlgPrefix) {
			return nil, fmt.Errorf("proof jwt uses unexpected algorithm")
		}
		if !stringSliceContains(supportedAlgorithms, token.Method.Alg()) {
			return nil, fmt.Errorf("proof jwt algorithm %q is not supported for this Credential Configuration", token.Method.Alg())
		}
		if jwkAlg := strings.TrimSpace(proofJWK.Alg); jwkAlg != "" && jwkAlg != token.Method.Alg() {
			return nil, fmt.Errorf("proof key alg does not match proof jwt alg")
		}
		return verificationKey, nil
	})
	if err != nil {
		return "", emptyJWK, "", fmt.Errorf("invalid proof jwt: %w", err)
	}
	if !parsed.Valid {
		return "", emptyJWK, "", fmt.Errorf("proof jwt failed signature validation")
	}
	if err := ValidateOID4VCIProofType(fmt.Sprint(parsed.Header["typ"])); err != nil {
		return "", emptyJWK, "", err
	}

	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return "", emptyJWK, "", fmt.Errorf("proof claims are invalid")
	}
	if err := validateAudienceClaim(claims["aud"], expectedAudience); err != nil {
		return "", emptyJWK, "", err
	}
	iatUnix, err := numericDateToInt64(claims["iat"])
	if err != nil {
		return "", emptyJWK, "", fmt.Errorf("proof iat claim is invalid")
	}
	now := time.Now().UTC().Unix()
	if rawExp, exists := claims["exp"]; exists {
		expUnix, expErr := numericDateToInt64(rawExp)
		if expErr != nil {
			return "", emptyJWK, "", fmt.Errorf("proof exp claim is invalid")
		}
		if now >= expUnix {
			return "", emptyJWK, "", fmt.Errorf("proof is expired")
		}
	}
	if iatUnix > now+60 {
		return "", emptyJWK, "", fmt.Errorf("proof iat is in the future")
	}
	nonceValue, _ := claims["nonce"].(string)
	if strings.TrimSpace(nonceValue) == "" {
		return "", emptyJWK, "", fmt.Errorf("proof nonce is required")
	}
	if err := validateProofIssuer(decodedToken.Payload, expectedClientID); err != nil {
		return "", emptyJWK, "", err
	}
	return nonceValue, proofJWK, strings.TrimSpace(keyAttestationHeader), nil
}

// validateProofIssuer applies OID4VCI 1.0 Appendix F.1 to a jwt proof's iss:
// "The value of this claim MUST be the client_id of the Client making the
// Credential request. This claim MUST be omitted if the access token
// authorizing the issuance call was obtained from a Pre-Authorized Code Flow
// through anonymous access to the token endpoint." An empty clientID means the
// access token came from that anonymous access.
func validateProofIssuer(payload map[string]interface{}, clientID string) error {
	rawIss, present := payload["iss"]
	if !present {
		return nil
	}
	iss, ok := rawIss.(string)
	if !ok {
		return fmt.Errorf("proof iss must be a string")
	}
	if clientID == "" {
		return fmt.Errorf("proof iss must be omitted: the access token was obtained through anonymous access to the token endpoint (OID4VCI 1.0 Appendix F.1)")
	}
	if iss != clientID {
		return fmt.Errorf("proof iss %q must be the client_id %q of the Client making the Credential request (OID4VCI 1.0 Appendix F.1)", iss, clientID)
	}
	return nil
}

// proofVerificationKeyFromHeader returns the key a jwt proof names. OID4VCI 1.0
// Appendix F.1 defines the references: "jwk: OPTIONAL. JOSE Header containing
// the key material the new Credential is to be bound to. It MUST NOT be
// present if kid or x5c is present." and "kid: OPTIONAL. JOSE Header
// containing the key ID. If the Credential is to be bound to a DID, the kid
// refers to a DID URL which identifies a particular key in the DID Document
// that the Credential is to be bound to. It MUST NOT be present if jwk or x5c
// is present." Which of them a Credential Configuration takes follows from its
// cryptographic_binding_methods_supported (Section 12.2.4). A configuration
// that lists only DID methods binds the Credential to a DID, so its proof
// names the key with kid, in a DID of a listed method. One that lists jwk or
// cose_key binds the Credential to the key material itself, which the proof
// carries in jwk. A key named by kid is returned with that DID URL as its
// kid, which is how a credential comes to be bound to the DID. Only a DID of
// a method the configuration lists is resolved.
func proofVerificationKeyFromHeader(header map[string]interface{}, bindingMethods []string) (interface{}, string, crypto.JWK, error) {
	rawKID, hasKID := header["kid"]
	jwkRaw, hasJWK := header["jwk"]
	_, hasX5C := header["x5c"]
	keyReferences := 0
	for _, present := range []bool{hasKID, hasJWK, hasX5C} {
		if present {
			keyReferences++
		}
	}
	if keyReferences != 1 {
		return nil, "", crypto.JWK{}, fmt.Errorf("proof JOSE header must contain exactly one of kid, jwk, or x5c")
	}
	var jwk crypto.JWK
	switch {
	case hasJWK:
		if bindsOnlyToDID(bindingMethods) {
			return nil, "", crypto.JWK{}, fmt.Errorf("this Credential Configuration binds the Credential to a DID (cryptographic_binding_methods_supported %v): the proof names its key with a kid that is a DID URL, not with jwk (OID4VCI 1.0 Appendix F.1)", bindingMethods)
		}
		parsed, err := parseProofJWK(jwkRaw)
		if err != nil {
			return nil, "", crypto.JWK{}, err
		}
		jwk = parsed
	case hasKID:
		kid, _ := rawKID.(string)
		kid = strings.TrimSpace(kid)
		if !stringSliceContains(bindingMethods, didMethodPrefix(kid)) {
			return nil, "", crypto.JWK{}, fmt.Errorf("proof kid %q is not a DID URL of a method in cryptographic_binding_methods_supported %v (OID4VCI 1.0 Appendix F.1)", kid, bindingMethods)
		}
		resolved, err := vc.RetrieveLocalVerificationMethodJWK(kid, "authentication")
		if err != nil {
			return nil, "", crypto.JWK{}, fmt.Errorf("proof kid: %w", err)
		}
		resolved.Kid = kid
		jwk = resolved
	default:
		return nil, "", crypto.JWK{}, fmt.Errorf("proof x5c key reference is not supported; name the key with jwk or kid")
	}
	key, algPrefix, err := verificationKeyFromJWK(jwk)
	if err != nil {
		return nil, "", crypto.JWK{}, fmt.Errorf("proof key: %w", err)
	}
	return key, algPrefix, jwk, nil
}

// bindsOnlyToDID reports whether every Cryptographic Key Binding method a
// Credential Configuration lists is a DID method.
func bindsOnlyToDID(bindingMethods []string) bool {
	for _, method := range bindingMethods {
		if !strings.HasPrefix(method, "did:") {
			return false
		}
	}
	return len(bindingMethods) > 0
}

// didMethodPrefix returns the "did:" prefix and method-name of a DID or DID
// URL, the form cryptographic_binding_methods_supported lists a DID method in,
// or "" when the value is not a DID.
func didMethodPrefix(didURL string) string {
	parts := strings.SplitN(didURL, ":", 3)
	if len(parts) != 3 || parts[0] != "did" || parts[1] == "" || parts[2] == "" {
		return ""
	}
	return "did:" + parts[1]
}

// parsePublicJWK reads a JWK that must be a public key. name is how the
// errors refer to it.
func parsePublicJWK(raw interface{}, name string) (crypto.JWK, error) {
	jwkBytes, err := json.Marshal(raw)
	if err != nil {
		return crypto.JWK{}, fmt.Errorf("%s is invalid JSON: %w", name, err)
	}
	var jwk crypto.JWK
	if err := json.Unmarshal(jwkBytes, &jwk); err != nil {
		return crypto.JWK{}, fmt.Errorf("%s parse failed: %w", name, err)
	}
	if strings.TrimSpace(jwk.Kty) == "" {
		return crypto.JWK{}, fmt.Errorf("%s kty is required", name)
	}
	if strings.TrimSpace(jwk.D) != "" ||
		strings.TrimSpace(jwk.P) != "" ||
		strings.TrimSpace(jwk.Q) != "" ||
		strings.TrimSpace(jwk.DP) != "" ||
		strings.TrimSpace(jwk.DQ) != "" ||
		strings.TrimSpace(jwk.QI) != "" ||
		len(jwk.Oth) != 0 ||
		strings.TrimSpace(jwk.K) != "" {
		return crypto.JWK{}, fmt.Errorf("%s must not contain private key material", name)
	}
	return jwk, nil
}

func parseProofJWK(raw interface{}) (crypto.JWK, error) {
	jwk, err := parsePublicJWK(raw, "proof jwk")
	if err != nil {
		return crypto.JWK{}, err
	}
	if use := strings.TrimSpace(jwk.Use); use != "" && use != "sig" {
		return crypto.JWK{}, fmt.Errorf("proof jwk use must be sig when present")
	}
	for _, operation := range jwk.KeyOps {
		if strings.TrimSpace(operation) != "verify" {
			return crypto.JWK{}, fmt.Errorf("proof jwk key_ops must contain only verify")
		}
	}
	return jwk, nil
}

func notificationTransitionAllowed(currentState, nextEvent string) bool {
	switch currentState {
	case "":
		return true
	case "credential_accepted":
		return nextEvent == "credential_accepted" || nextEvent == "credential_deleted"
	case "credential_failure":
		return nextEvent == "credential_failure"
	case "credential_deleted":
		return nextEvent == "credential_deleted"
	default:
		return false
	}
}

func stringSliceContains(values []string, expected string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == expected {
			return true
		}
	}
	return false
}

func requestHasMediaType(r *http.Request, expected string) bool {
	contentType := strings.TrimSpace(r.Header.Get("Content-Type"))
	if contentType == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && strings.EqualFold(mediaType, expected)
}

func validateAudienceClaim(rawAudience interface{}, expected string) error {
	expected = strings.TrimSpace(expected)
	if expected == "" {
		return fmt.Errorf("expected audience is empty")
	}
	switch value := rawAudience.(type) {
	case string:
		if value == expected {
			return nil
		}
	case []interface{}:
		for _, candidate := range value {
			if candidateString, ok := candidate.(string); ok && candidateString == expected {
				return nil
			}
		}
	}
	return fmt.Errorf("proof audience does not include issuer identifier")
}

func numericDateToInt64(raw interface{}) (int64, error) {
	switch value := raw.(type) {
	case float64:
		return int64(value), nil
	case json.Number:
		return value.Int64()
	case int64:
		return value, nil
	case int:
		return int64(value), nil
	default:
		return 0, fmt.Errorf("unsupported numeric date type %T", raw)
	}
}

func nowIssuer(issuer string) string {
	return strings.TrimSpace(issuer)
}

func parseBearerToken(r *http.Request) (string, error) {
	authorization := strings.TrimSpace(r.Header.Get("Authorization"))
	if authorization == "" {
		return "", errors.New("missing bearer token")
	}
	parts := strings.SplitN(authorization, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", errors.New("invalid authorization header")
	}
	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", errors.New("missing bearer token")
	}
	return token, nil
}

func jsonDecode(r *http.Request, target interface{}) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	return decodeJSONValue(decoder, target)
}

func decodeJSONValue(decoder *json.Decoder, target interface{}) error {
	err := decoder.Decode(target)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func (p *Plugin) isAllowedMetadataRequestPath(requestPath string) bool {
	normalized := normalizePathForMatch(requestPath)
	canonical := normalizePathForMatch(p.metadataWellKnownPath())
	pluginLocal := normalizePathForMatch("/oid4vci/.well-known/openid-credential-issuer")
	return normalized == canonical || normalized == pluginLocal
}

func normalizePathForMatch(path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "/"
	}
	normalized := strings.TrimSuffix(trimmed, "/")
	if normalized == "" {
		return "/"
	}
	return normalized
}
