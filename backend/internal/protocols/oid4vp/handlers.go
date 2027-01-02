package oid4vp

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
)

const (
	credentialFormatDCSdJWT   = "dc+sd-jwt"
	credentialFormatJWTVCJSON = "jwt_vc_json"
	credentialFormatLDPVC     = "ldp_vc"

	// kbJWTFreshnessSkew bounds how far from "now" a Key Binding JWT's iat may
	// be (SD-JWT RFC 9901 §7.3 step 5.e: the Verifier MUST "check that the
	// creation time of the Key Binding JWT, as determined by the iat claim,
	// is within an acceptable window"); applied symmetrically since clocks can
	// also run fast.
	kbJWTFreshnessSkew = 5 * time.Minute
)

// kbJWTIatWithinFreshnessWindow reports whether a Key Binding JWT's iat is within kbJWTFreshnessSkew of now (SD-JWT RFC 9901 §7.3 step 5.e)
func kbJWTIatWithinFreshnessWindow(issuedAt, now time.Time) bool {
	return !issuedAt.Before(now.Add(-kbJWTFreshnessSkew)) && !issuedAt.After(now.Add(kbJWTFreshnessSkew))
}

type createAuthorizationRequest struct {
	ClientID         string                 `json:"client_id"`
	ClientIDPrefix   string                 `json:"client_id_prefix,omitempty"`
	ResponseMode     string                 `json:"response_mode"`
	ResponseURI      string                 `json:"response_uri"`
	RedirectURI      string                 `json:"redirect_uri,omitempty"`
	Scope            string                 `json:"scope,omitempty"`
	DCQLQuery        json.RawMessage        `json:"dcql_query,omitempty"`
	ClientMetadata   map[string]interface{} `json:"client_metadata,omitempty"`
	RequestURIMethod string                 `json:"request_uri_method,omitempty"`
	// Profile, when "haip", enforces the OpenID4VC HAIP 1.0 presentation
	// constraints and rejects out-of-profile choices.
	Profile string `json:"profile,omitempty"`
	// Origin is the Verifier Web Origin for the W3C Digital Credentials API path
	// (response_mode dc_api / dc_api.jwt). ExpectedOrigins is the
	// expected_origins request parameter for signed DC API requests (OID4VP 1.0
	// Appendix A.2).
	Origin          string   `json:"origin,omitempty"`
	ExpectedOrigins []string `json:"expected_origins,omitempty"`
}

type walletResponsePayload struct {
	State   string `json:"state"`
	VPToken string `json:"vp_token,omitempty"`
	// Response carries the encrypted (JWE) Authorization Response for
	// direct_post.jwt and dc_api.jwt.
	Response string `json:"response,omitempty"`
	// RequestID correlates a W3C Digital Credentials API response to its request
	// session. The DC API does not carry the OAuth state parameter (OID4VP 1.0
	// Appendix A.2), so the Verifier frontend, which holds the request_id from
	// the same browser context, submits it here for correlation.
	RequestID string `json:"request_id,omitempty"`
	// Error, ErrorDescription and ErrorURI are the parameters of an
	// Authorization Error Response (OID4VP 1.0 Section 8.5). A Wallet posts
	// them form-encoded to the Response Endpoint, so the JSON body of the
	// Digital Credentials API path does not carry them.
	Error            string `json:"-"`
	ErrorDescription string `json:"-"`
	ErrorURI         string `json:"-"`
}

// authorizationError returns the Authorization Error Response in the payload,
// or nil when the payload has no error parameter.
func (payload *walletResponsePayload) authorizationError() *authorizationErrorResponse {
	if payload.Error == "" {
		return nil
	}
	return &authorizationErrorResponse{
		Error:            payload.Error,
		ErrorDescription: payload.ErrorDescription,
		ErrorURI:         payload.ErrorURI,
	}
}

// authorizationErrorResponse is the Authorization Error Response a Wallet
// sent in place of a VP Token. OID4VP 1.0 Section 8.5: "The error response
// follows the rules as defined in [RFC6749], with the following additional
// clarifications:". The parameters are kept as the Wallet sent them.
type authorizationErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
	ErrorURI         string `json:"error_uri,omitempty"`
}

// validate checks the parameters against the character sets of RFC 6749
// Section 4.1.2.1: "Values for the "error" parameter MUST NOT include
// characters outside the set %x20-21 / %x23-5B / %x5D-7E." The same set
// holds for error_description, and error_uri has it without the space.
func (e *authorizationErrorResponse) validate() error {
	if !inErrorCharacterSet(e.Error, true) {
		return errors.New("error includes a character outside the set %x20-21 / %x23-5B / %x5D-7E")
	}
	if !inErrorCharacterSet(e.ErrorDescription, true) {
		return errors.New("error_description includes a character outside the set %x20-21 / %x23-5B / %x5D-7E")
	}
	if !inErrorCharacterSet(e.ErrorURI, false) {
		return errors.New("error_uri includes a character outside the set %x21 / %x23-5B / %x5D-7E")
	}
	return nil
}

// inErrorCharacterSet reports whether value stays inside %x21 / %x23-5B /
// %x5D-7E, with %x20 as well when space is allowed.
func inErrorCharacterSet(value string, space bool) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c == 0x20 && space:
		case c == 0x21, c >= 0x23 && c <= 0x5B, c >= 0x5D && c <= 0x7E:
		default:
			return false
		}
	}
	return true
}

func (p *Plugin) handleCreateAuthorizationRequest(w http.ResponseWriter, r *http.Request) {
	sessionID := p.getSessionFromRequest(r)

	if p.keySet == nil {
		writeOID4VPError(w, http.StatusServiceUnavailable, "server_error", "keyset is unavailable")
		return
	}

	var req createAuthorizationRequest
	if err := jsonDecode(r, &req); err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	req.ResponseMode = strings.TrimSpace(req.ResponseMode)
	if req.ResponseMode == "" {
		req.ResponseMode = responseModeDirectPost
	}
	if err := ValidateResponseMode(req.ResponseMode); err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	req.Profile = strings.ToLower(strings.TrimSpace(req.Profile))
	isDCAPI := isDCAPIResponseMode(req.ResponseMode)

	// W3C Digital Credentials API path (OID4VP 1.0 Appendix A, HAIP 1.0 Section
	// 5.2): there is no response_uri; the Verifier Origin binds the response
	// (OpenID4VPDCAPIHandover + the origin: audience). The redirect path keeps
	// its existing response_uri defaulting, untouched.
	var verifierOrigin string
	if isDCAPI {
		origin := strings.TrimSpace(req.Origin)
		if origin == "" {
			origin = p.baseURL
		}
		normalized, err := normalizeOrigin(origin)
		if err != nil {
			writeOID4VPError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		verifierOrigin = normalized
		req.ResponseURI = ""
	} else {
		req.ResponseURI = strings.TrimSpace(req.ResponseURI)
		if req.ResponseURI == "" {
			req.ResponseURI = p.verifierBaseURL() + "/response"
		}
	}

	req.ClientID = strings.TrimSpace(req.ClientID)
	req.ClientIDPrefix = strings.TrimSpace(req.ClientIDPrefix)
	// The default Client Identifier Prefix is x509_hash. HAIP 1.0 Section 5:
	// "For signed requests, the Verifier MUST use, and the Wallet MUST accept
	// the Client Identifier Prefix x509_hash as defined in Section 5.9.3 of
	// [OIDF.OID4VP]." It is the one prefix a profile obliges a Wallet to
	// accept, and a signed request has the request_uri that OID4VP 1.0 Section
	// 5.7 recommends for a request passed across devices.
	if req.ClientID == "" && req.ClientIDPrefix == "" {
		req.ClientIDPrefix = string(ClientIDPrefixX509Hash)
	}
	requestedClientIDPrefix := ClientIDPrefixUnknown
	if req.ClientIDPrefix != "" {
		prefix, err := ParseClientIDPrefixName(req.ClientIDPrefix)
		if err != nil {
			writeOID4VPError(w, http.StatusBadRequest, "invalid_client", err.Error())
			return
		}
		requestedClientIDPrefix = prefix
		if req.ClientID == "" {
			req.ClientID = p.defaultClientIDForPrefix(prefix, req.ResponseURI)
			if req.ClientID == "" {
				writeOID4VPError(
					w,
					http.StatusBadRequest,
					"invalid_client",
					fmt.Sprintf("Client Identifier Prefix %q is not configured for this verifier", req.ClientIDPrefix),
				)
				return
			}
		}
	}

	dcqlQuery := strings.TrimSpace(string(req.DCQLQuery))
	if dcqlQuery == "" && strings.TrimSpace(req.Scope) == "" {
		defaultDCQLBytes, _ := json.Marshal(defaultDCQLQuery)
		req.DCQLQuery = defaultDCQLBytes
		dcqlQuery = strings.TrimSpace(string(defaultDCQLBytes))
	}

	// HAIP 1.0 Section 5: advertise the AKI Trusted Authorities Query for any
	// mso_mdoc credential in the query, derived from the configured IACA root(s).
	// The wallet uses it to select an issuer the verifier trusts; the verifier
	// still validates that the returned credential chains to that same root. This
	// is HAIP-only so the general profile's queries are emitted unchanged.
	if req.Profile == profileHAIP && dcqlQuery != "" {
		if augmented, changed, aerr := injectMdocTrustedAuthorities(req.DCQLQuery, p.mdocTrustedAuthorityAKIs()); aerr == nil && changed {
			req.DCQLQuery = augmented
			dcqlQuery = strings.TrimSpace(string(augmented))
		}
	}

	if err := ValidateDCQLQueryContract(dcqlQuery, req.Scope); err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	// requestedQuery is the DCQL query this request asks for: the dcql_query
	// it carries, or the query its scope value stands for. OID4VP 1.0 Section
	// 5.5: "Such a scope parameter value MUST be an alias for a well-defined
	// DCQL query." A scope request carries only the scope value; the query is
	// what the response is checked against.
	requestedQuery := dcqlQuery
	if requestedQuery == "" {
		aliased, err := vc.DCQLQueryForScope(req.Scope)
		if err != nil {
			writeOID4VPError(w, http.StatusBadRequest, "invalid_scope", err.Error())
			return
		}
		requestedQuery = aliased
	}
	if err := ValidateCredentialQueries(requestedQuery); err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := ValidateDirectPostContract(req.ResponseMode, req.ResponseURI, req.RedirectURI); err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	clientIDPrefix, err := ParseClientIDPrefix(req.ClientID)
	if err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_client", err.Error())
		return
	}
	if requestedClientIDPrefix != ClientIDPrefixUnknown && clientIDPrefix != requestedClientIDPrefix {
		writeOID4VPError(
			w,
			http.StatusBadRequest,
			"invalid_client",
			fmt.Sprintf("client_id %q does not match client_id_prefix %q", req.ClientID, req.ClientIDPrefix),
		)
		return
	}
	if err := ValidateSupportedClientIDPrefix(req.ClientID, p.supportedClientIDPrefixes); err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_client", err.Error())
		return
	}
	if err := p.validateVerifierIdentityRequest(clientIDPrefix, req.ClientID, req.ResponseURI); err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_client", err.Error())
		return
	}
	// OID4VP 1.0 Section 5.9.3: "Requests using the redirect_uri Client
	// Identifier Prefix cannot be signed because there is no method for the
	// Wallet to obtain a trusted key for verification." Such a request is sent
	// as Authorization Request parameters, with no Request Object and so no
	// request_uri. Section 5.1: "request_uri_method parameter MUST NOT be
	// present if a request_uri parameter is not present."
	unsignedRequest := clientIDPrefix == ClientIDPrefixRedirectURI
	requestURIMethod := strings.ToLower(strings.TrimSpace(req.RequestURIMethod))
	if unsignedRequest {
		if requestURIMethod != "" {
			writeOID4VPError(
				w,
				http.StatusBadRequest,
				"invalid_request",
				"request_uri_method must not be present with the redirect_uri Client Identifier Prefix: the request is not signed and has no request_uri",
			)
			return
		}
	} else {
		if requestURIMethod == "" {
			requestURIMethod = "get"
		}
		if requestURIMethod != "get" && requestURIMethod != "post" {
			writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "request_uri_method must be get or post")
			return
		}
	}

	// HAIP 1.0 Section 5: in HAIP mode the verifier enforces the pinned profile
	// (DCQL, encrypted response mode, x509_hash for signed requests) and rejects
	// out-of-profile choices. The general profile is unaffected.
	if req.Profile == profileHAIP {
		if err := validateHAIPProfile(req.ResponseMode, dcqlQuery, req.Scope, clientIDPrefix); err != nil {
			writeOID4VPError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
	}

	nonce, err := randomAuthorizationNonce()
	if err != nil {
		writeServerError(w, "generate authorization nonce", err)
		return
	}
	state := p.randomValue(24)
	if err := ValidateNoncePresence(nonce); err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	now := time.Now().UTC()
	requestID := p.randomValue(24)
	// request_id names the request to the Wallet: it is the path of the
	// request_uri and the jti of the Request Object. transaction_id is the
	// second random number of OID4VP 1.0 Section 14.3.3 and goes only to the
	// caller that is creating this request.
	transactionID, err := randomSecret()
	if err != nil {
		writeServerError(w, "generate transaction_id", err)
		return
	}
	// requestClaims holds the Authorization Request parameters (OID4VP 1.0
	// Section 5.1). A signed request adds the Request Object claims to them
	// below; an unsigned request sends them as they are.
	requestClaims := jwt.MapClaims{
		"client_id":     req.ClientID,
		"response_type": "vp_token",
		"response_mode": req.ResponseMode,
		"nonce":         nonce,
	}
	if isDCAPI {
		// OID4VP 1.0 Appendix A.2: response_uri and state are not used over the
		// DC API; signed DC API requests carry expected_origins so the Wallet can
		// detect request replay from a malicious Verifier.
		expectedOrigins := req.ExpectedOrigins
		if len(expectedOrigins) == 0 {
			expectedOrigins = []string{verifierOrigin}
		}
		requestClaims["expected_origins"] = expectedOrigins
	} else {
		requestClaims["response_uri"] = req.ResponseURI
		requestClaims["state"] = state
	}
	if req.Scope != "" {
		requestClaims["scope"] = req.Scope
	}
	if dcqlQuery != "" {
		var dcqlObject interface{}
		if err := json.Unmarshal(req.DCQLQuery, &dcqlObject); err != nil {
			writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "dcql_query must be valid JSON")
			return
		}
		requestClaims["dcql_query"] = dcqlObject
	}

	// OID4VP Section 5.1/11.1: include client_metadata with vp_formats_supported
	clientMetadata := req.ClientMetadata
	if clientMetadata == nil {
		clientMetadata = make(map[string]interface{})
	}
	if _, hasFormats := clientMetadata["vp_formats_supported"]; !hasFormats {
		clientMetadata["vp_formats_supported"] = defaultVPFormatsSupported()
	}
	vpFormatsSupported, _ := clientMetadata["vp_formats_supported"].(map[string]interface{})

	// ECDH-ES response encryption (OID4VP 1.0 Section 8.3): provision an
	// ephemeral EC P-256 key, advertise its public half in client_metadata.jwks,
	// and retain the private half on the session. The key's RFC 7638 thumbprint
	// binds the SessionTranscript handover to the encryption (anti-substitution).
	//
	// Encrypted response modes (direct_post.jwt / dc_api.jwt) always advertise
	// this key so the wallet can post only `response` (OID4VP §8.3.1) and the
	// verifier can correlate the JWE via kid / authenticated decryption.
	// HAIP 1.0 Section 5 additionally requires both A128GCM and A256GCM.
	encValues := []string{mdocResponseEncEnc}
	if req.Profile == profileHAIP || isDCAPI {
		encValues = []string{encA128GCM, encA256GCM}
	}
	needsECDHES := isEncryptedResponseMode(req.ResponseMode)
	var responseEncKey *crypto.JWK
	if needsECDHES {
		privateEncJWK, err := injectResponseEncryption(clientMetadata, p.randomValue(8), encValues)
		if err != nil {
			writeServerError(w, "provision response encryption key", err)
			return
		}
		responseEncKey = &privateEncJWK
	}
	// OID4VP 1.0 Section 5.9.3, redirect_uri: "All Verifier metadata
	// parameters MUST be passed using the client_metadata parameter defined in
	// Section 5.1." Every prefix this verifier uses carries it in the request.
	requestClaims["client_metadata"] = clientMetadata

	var requestJWT string
	var requestParameters map[string]string
	if unsignedRequest {
		requestParameters, err = unsignedAuthorizationRequestParameters(requestClaims)
		if err != nil {
			writeServerError(w, "encode authorization request parameters", err)
			return
		}
	} else {
		// Request Object claims (RFC 9101 Section 4; OID4VP 1.0 Section 5.8
		// for aud under Static Discovery).
		requestClaims["iss"] = req.ClientID
		requestClaims["aud"] = "https://self-issued.me/v2"
		requestClaims["iat"] = now.Unix()
		requestClaims["exp"] = now.Add(requestObjectTTL).Unix()
		requestClaims["jti"] = requestID
		requestJWT, err = p.signAuthorizationRequestObject(clientIDPrefix, req.ClientID, requestClaims, req.ResponseURI)
		if err != nil {
			writeServerError(w, "sign request object", err)
			return
		}
	}

	responseEncEnc := ""
	if responseEncKey != nil {
		responseEncEnc = encValues[len(encValues)-1]
	}
	session := &requestSession{
		ID:                    requestID,
		TransactionID:         transactionID,
		ClientID:              req.ClientID,
		ClientIDPrefix:        clientIDPrefix,
		Nonce:                 nonce,
		State:                 state,
		ResponseMode:          req.ResponseMode,
		ResponseURI:           req.ResponseURI,
		RedirectURI:           req.RedirectURI,
		ScopeAlias:            req.Scope,
		DCQLQuery:             requestedQuery,
		RequestJWT:            requestJWT,
		RequestURIMethod:      requestURIMethod,
		VPFormatsSupported:    vpFormatsSupported,
		ResponseEncryptionJWK: responseEncKey,
		Profile:               req.Profile,
		Origin:                verifierOrigin,
		ExpectedOrigins:       req.ExpectedOrigins,
		ResponseEncEnc:        responseEncEnc,
		CreatedAt:             now,
		ExpiresAt:             now.Add(requestObjectTTL),
	}

	p.mu.Lock()
	p.requests[requestID] = session
	p.requestsByState[state] = requestID
	p.requestsByTransaction[transactionID] = requestID
	if err := p.persistRequestSessionLocked(session); err != nil {
		p.mu.Unlock()
		writeServerError(w, "persist request session", err)
		return
	}
	p.mu.Unlock()

	eventData := map[string]interface{}{
		"request_id":       requestID,
		"client_id":        req.ClientID,
		"client_id_prefix": string(clientIDPrefix),
		"request_signed":   !unsignedRequest,
		"response_mode":    req.ResponseMode,
		"response_uri":     req.ResponseURI,
		"has_dcql_query":   dcqlQuery != "",
		"scope_alias":      req.Scope,
		"nonce":            nonce,
		"state":            state,
		"profile":          firstNonEmpty(req.Profile, "general"),
	}
	if isDCAPI {
		eventData["invocation"] = "w3c_digital_credentials_api"
		eventData["origin"] = verifierOrigin
		eventData["response_audience"] = dcAPIAudience(verifierOrigin)
		if originsClaim, ok := requestClaims["expected_origins"]; ok {
			eventData["expected_origins"] = originsClaim
		}
	}
	if responseEncKey != nil {
		eventData["response_enc_values_supported"] = encValues
	}
	if (clientIDPrefix == ClientIDPrefixX509SANDNS || clientIDPrefix == ClientIDPrefixX509Hash) && p.x509SANDNSSigner != nil {
		eventData["x509_chain"] = p.describeX509Chain()
	}
	queryAnnotations := p.vpAnnotation("dcql_contract")
	if dcqlQuery == "" {
		// The request object carries only scope, so the event shows the DCQL
		// query that scope is an alias for: the one the response is checked
		// against (OID4VP 1.0 Section 5.5).
		eventData["scope_dcql_query"] = json.RawMessage(requestedQuery)
		queryAnnotations = append(queryAnnotations, p.vpAnnotation("scope_alias")...)
	}

	requestFormAnnotations := p.vpAnnotation("request_object_typ")
	if unsignedRequest {
		eventData["authorization_request_parameters"] = requestParameters
		requestFormAnnotations = p.vpAnnotation("unsigned_request")
	}

	p.emitEvent(
		sessionID,
		lookingglass.EventTypeFlowStep,
		"OID4VP Authorization Request Created",
		eventData,
		append(
			append(
				append(
					queryAnnotations,
					p.vpAnnotation("direct_post")...,
				),
				requestFormAnnotations...,
			),
			p.vpAnnotation("client_id_prefix")...,
		)...,
	)

	responsePayload := map[string]interface{}{
		"request_id":          requestID,
		"transaction_id":      transactionID,
		"response_mode":       req.ResponseMode,
		"response_uri":        req.ResponseURI,
		"state":               state,
		"nonce":               nonce,
		"client_id":           req.ClientID,
		"expires_in_seconds":  int(requestObjectTTL.Seconds()),
		"dcql_query_supplied": dcqlQuery != "",
		"profile":             firstNonEmpty(req.Profile, "general"),
	}
	if isDCAPI {
		responsePayload["origin"] = verifierOrigin
		responsePayload["response_audience"] = dcAPIAudience(verifierOrigin)
		if originsClaim, ok := requestClaims["expected_origins"]; ok {
			responsePayload["expected_origins"] = originsClaim
		}
	}
	if responseEncKey != nil {
		responsePayload["encrypted_response_enc_values_supported"] = encValues
	}
	if unsignedRequest {
		// The whole request: the party that hands it to the Wallet adds these
		// to the query component of the Wallet's Authorization Endpoint URI.
		responsePayload["authorization_request_parameters"] = requestParameters
	} else {
		responsePayload["request_uri"] = p.verifierBaseURL() + "/request/" + requestID
		responsePayload["request_uri_method"] = requestURIMethod
		responsePayload["request"] = requestJWT
	}
	writeJSON(w, http.StatusCreated, responsePayload)
}

// unsignedAuthorizationRequestParameters returns the Authorization Request
// parameters of a request that is not signed, each as the string that goes
// into the query. OID4VP 1.0 Section 5.1: "In the context of an authorization
// request according to [RFC6749], parameters containing objects are
// transferred as JSON-serialized strings (using the
// application/x-www-form-urlencoded format as usual for request parameters)."
func unsignedAuthorizationRequestParameters(parameters jwt.MapClaims) (map[string]string, error) {
	encoded := make(map[string]string, len(parameters))
	for name, value := range parameters {
		if text, ok := value.(string); ok {
			encoded[name] = text
			continue
		}
		serialized, err := json.Marshal(value)
		if err != nil {
			return nil, fmt.Errorf("serialize %s: %w", name, err)
		}
		encoded[name] = string(serialized)
	}
	return encoded, nil
}

func (p *Plugin) handleGetAuthorizationRequest(w http.ResponseWriter, r *http.Request) {
	requestID := strings.TrimSpace(chi.URLParam(r, "requestID"))
	if requestID == "" {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "requestID is required")
		return
	}

	p.mu.RLock()
	session, ok := p.requests[requestID]
	p.mu.RUnlock()
	// A request under the redirect_uri Client Identifier Prefix is not signed
	// and has no Request Object, so no request_uri exists for it.
	if !ok || session.RequestJWT == "" {
		writeOID4VPError(w, http.StatusNotFound, "invalid_request_uri", "request object not found")
		return
	}
	if session.RequestURIMethod == "post" {
		w.Header().Set("Allow", http.MethodPost)
		writeOID4VPError(w, http.StatusMethodNotAllowed, "invalid_request", "this request_uri requires POST")
		return
	}
	if time.Now().UTC().After(session.ExpiresAt) {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request_uri", "request object expired")
		return
	}
	if err := validateRequestObjectTyp(session.RequestJWT); err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request_object", err.Error())
		return
	}

	// OID4VP 1.0 Final Section 5.10.1: a GET request_uri endpoint returns the
	// compact Request Object JWT directly, not a JSON envelope.
	w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(session.RequestJWT))
}

func (p *Plugin) handlePostAuthorizationRequest(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	requestID := strings.TrimSpace(chi.URLParam(r, "requestID"))
	walletNonce := strings.TrimSpace(r.Form.Get("wallet_nonce"))
	if requestID == "" {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "requestID is required")
		return
	}
	p.mu.RLock()
	routeSession, exists := p.requests[requestID]
	p.mu.RUnlock()
	if !exists || routeSession.RequestJWT == "" {
		writeOID4VPError(w, http.StatusNotFound, "invalid_request_uri", "request object not found")
		return
	}
	if routeSession.RequestURIMethod != "post" {
		w.Header().Set("Allow", http.MethodGet)
		writeOID4VPError(w, http.StatusMethodNotAllowed, "invalid_request", "this request_uri uses GET")
		return
	}
	// OID4VP 1.0 Section 5.10: wallet_nonce is OPTIONAL. A POST without one
	// is a valid retrieval and is answered with the stored request object.
	if len(walletNonce) > 256 {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "wallet_nonce is too long")
		return
	}
	walletMetadata := strings.TrimSpace(r.Form.Get("wallet_metadata"))
	if walletMetadata != "" {
		var metadata map[string]interface{}
		if len(walletMetadata) > 32*1024 || json.Unmarshal([]byte(walletMetadata), &metadata) != nil {
			writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "wallet_metadata must be a JSON object")
			return
		}
	}

	p.mu.Lock()
	session, ok := p.requests[requestID]
	if !ok {
		p.mu.Unlock()
		writeOID4VPError(w, http.StatusNotFound, "invalid_request_uri", "request object not found")
		return
	}
	if session.RequestURIMethod != "post" {
		p.mu.Unlock()
		w.Header().Set("Allow", http.MethodGet)
		writeOID4VPError(w, http.StatusMethodNotAllowed, "invalid_request", "this request_uri uses GET")
		return
	}
	if time.Now().UTC().After(session.ExpiresAt) {
		p.mu.Unlock()
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request_uri", "request object expired")
		return
	}
	// Once a wallet_nonce is bound, the request object belongs to that
	// retrieval: any other value, including none, is refused rather than
	// handed the object bound to someone else's nonce.
	if session.WalletNonce != "" && session.WalletNonce != walletNonce {
		p.mu.Unlock()
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "wallet_nonce does not match the first request")
		return
	}
	// "When received, the Verifier MUST use it as the wallet_nonce value in the
	// signed authorization request object." Without one there is nothing to
	// bind, and the object is served exactly as signed at creation.
	if session.WalletNonce == "" && walletNonce != "" {
		decoded, err := crypto.DecodeTokenWithoutValidation(session.RequestJWT)
		if err != nil {
			p.mu.Unlock()
			writeOID4VPError(w, http.StatusInternalServerError, "server_error", "stored request object is invalid")
			return
		}
		claims := jwt.MapClaims(decoded.Payload)
		claims["wallet_nonce"] = walletNonce
		requestJWT, err := p.signAuthorizationRequestObject(
			session.ClientIDPrefix,
			session.ClientID,
			claims,
			session.ResponseURI,
		)
		if err != nil {
			p.mu.Unlock()
			writeOID4VPError(w, http.StatusInternalServerError, "server_error", "failed to bind wallet_nonce")
			return
		}
		session.WalletNonce = walletNonce
		session.WalletMetadata = walletMetadata
		session.RequestJWT = requestJWT
	}
	requestJWT := session.RequestJWT
	if err := p.persistRequestSessionLocked(session); err != nil {
		p.mu.Unlock()
		writeServerError(w, "persist request state", err)
		return
	}
	p.mu.Unlock()

	w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(requestJWT))
}

func (p *Plugin) handleWalletResponse(w http.ResponseWriter, r *http.Request) {
	sessionID := p.getSessionFromRequest(r)

	payload, err := parseWalletResponsePayload(r)
	if err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	// Correlate the response to its request session. The redirect path uses the
	// OAuth state parameter; the W3C Digital Credentials API path has no state
	// (OID4VP 1.0 Appendix A.2), so the Verifier frontend supplies the request_id
	// from the same browser context.
	state := strings.TrimSpace(payload.State)
	requestID := strings.TrimSpace(payload.RequestID)

	var session *requestSession
	if state == "" && requestID == "" && strings.TrimSpace(payload.Response) != "" {
		requestID, session = p.requestSessionForEncryptedResponse(payload.Response)
		if session != nil {
			state = session.State
		}
	}
	p.mu.RLock()
	if state != "" {
		if session == nil {
			requestID = p.requestsByState[state]
			session = p.requests[requestID]
		}
	} else if requestID != "" {
		session = p.requests[requestID]
	}
	p.mu.RUnlock()
	if session == nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "state or request_id does not map to active request")
		return
	}
	if session.isDCAPI() {
		if strings.TrimSpace(payload.RequestID) == "" {
			writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "request_id is required for DC API response modes")
			return
		}
	} else if state == "" || state != session.State {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "state must exactly match the authorization request")
		return
	}
	if time.Now().UTC().After(session.ExpiresAt) {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "request session expired")
		return
	}

	vpToken := payload.VPToken
	// OID4VP 1.0 Section 8.3.1: "If a Wallet is unable to generate an
	// encrypted response, it MAY send an error response without encryption as
	// per Section 8.2." So error parameters in the form body are read under
	// either Response Mode. Under an encrypted Response Mode they can also
	// arrive as members of the encrypted response.
	errorResponse := payload.authorizationError()
	if errorResponse != nil && strings.TrimSpace(payload.Response) != "" {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "error and response must not be sent together")
		return
	}
	if isEncryptedResponseMode(session.ResponseMode) && errorResponse == nil {
		if strings.TrimSpace(payload.Response) == "" {
			writeOID4VPError(w, http.StatusBadRequest, "invalid_request", fmt.Sprintf("response is required for %s", session.ResponseMode))
			return
		}
		// OID4VP 1.0 Section 8.3: "To encrypt the Authorization Response,
		// implementations MUST use an unsigned, encrypted JWT" whose payload
		// carries the response parameters "as top-level JSON members". Every
		// encrypted-response session is created with an ephemeral ECDH-ES key
		// advertised in client_metadata.jwks, and the response is decrypted
		// with that key.
		if session.ResponseEncryptionJWK == nil {
			writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "request session has no response encryption key")
			return
		}
		extractedVPToken, extractedState, extractedError, err := decryptMdocResponse(payload.Response, *session.ResponseEncryptionJWK)
		if err != nil {
			writeOID4VPError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if session.isDCAPI() {
			if extractedState != "" {
				writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "state must be omitted from DC API response payload")
				return
			}
		} else if extractedState != session.State {
			writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "state mismatch in encrypted response payload")
			return
		}
		vpToken = extractedVPToken
		errorResponse = extractedError
	}
	if errorResponse != nil {
		p.processAuthorizationErrorResponse(w, sessionID, session, vpToken, errorResponse)
		return
	}
	if strings.TrimSpace(vpToken) == "" {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "vp_token is required")
		return
	}

	result := p.evaluateVPToken(session, vpToken)
	acknowledgement, concluded := p.concludeRequest(w, session, result, nil)
	if !concluded {
		return
	}

	eventType := lookingglass.EventTypeFlowStep
	eventTitle := "OID4VP Response Evaluated"
	if !result.Policy.Allowed {
		eventType = lookingglass.EventTypeSecurityWarning
		eventTitle = "OID4VP Policy Denied"
	}

	eventData := map[string]interface{}{
		"request_id":                session.ID,
		"response_mode":             session.ResponseMode,
		"nonce_validated":           result.NonceValidated,
		"audience_validated":        result.AudienceValidated,
		"expiry_validated":          result.ExpiryValidated,
		"holder_binding_verified":   result.HolderBindingVerified,
		"policy_allowed":            result.Policy.Allowed,
		"policy_code":               result.Policy.Code,
		"policy_reasons":            result.Policy.Reasons,
		"policy_reason_codes":       result.Policy.ReasonCodes,
		"vp_token_present":          vpToken != "",
		"direct_post_jwt_encrypted": isEncryptedResponseMode(session.ResponseMode),
		"invocation":                map[bool]string{true: "w3c_digital_credentials_api", false: "redirect"}[session.isDCAPI()],
	}
	annotations := append(
		p.vpAnnotation("nonce_binding"),
		p.vpAnnotation("direct_post")...,
	)
	if requestsW3CCredential(session.DCQLQuery) {
		// What the W3C checks established: the holder DID each presentation
		// was verified under, and the expanded types matched to type_values.
		verified := make([]map[string]interface{}, 0, len(result.CredentialEvidenceSet))
		for _, evidence := range result.CredentialEvidenceSet {
			verified = append(verified, map[string]interface{}{
				"format":         evidence.Format,
				"holder":         evidence.Subject,
				"issuer":         evidence.Issuer,
				"expanded_types": evidence.ExpandedTypes,
			})
		}
		eventData["verified_credentials"] = verified
		annotations = append(annotations, p.vpAnnotation("w3c_presentation")...)
	}
	p.emitEvent(sessionID, eventType, eventTitle, eventData, annotations...)

	// The browser-mediated direct_post response endpoint is an
	// authorization-response receiver, not a result API. Keep the full
	// verification result in the request session (and release it through
	// POST /result). Return a JSON object without internal policy fields:
	// OID4VP wallets require a response body, while extra result keys are not
	// part of the direct_post contract.
	if !session.isDCAPI() {
		p.answerResponseEndpoint(w, sessionID, session, acknowledgement)
		return
	}

	// The DC API uses the same callback endpoint, but its caller is the
	// verifier's browser context rather than an OID4VP wallet authorization
	// endpoint. Preserve its local result payload for the Looking Glass flow.
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"request_id": requestID,
		"policy":     result.Policy,
		"result":     result,
	})
}

// processAuthorizationErrorResponse records the Authorization Error Response
// a Wallet sent for a request and answers it. OID4VP 1.0 Section 8.2: "If the
// Response URI has successfully processed the Authorization Response or
// Authorization Error Response, it MUST respond with an HTTP status code of
// 200 with Content-Type of application/json and a JSON object in the response
// body." The error is the outcome of the request: no presentation is
// evaluated, and the session that created the request reads the error
// through POST /result.
func (p *Plugin) processAuthorizationErrorResponse(w http.ResponseWriter, sessionID string, session *requestSession, vpToken string, errorResponse *authorizationErrorResponse) {
	if session.isDCAPI() {
		// OID4VP 1.0 Appendix A.4 returns a protocol error to the Verifier's
		// page through the Digital Credentials API, not to this endpoint.
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "vp_token is required")
		return
	}
	if strings.TrimSpace(vpToken) != "" {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "error and vp_token must not be sent together")
		return
	}
	if err := errorResponse.validate(); err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	acknowledgement, concluded := p.concludeRequest(w, session, nil, errorResponse)
	if !concluded {
		return
	}
	p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "OID4VP Authorization Error Response Received", map[string]interface{}{
		"request_id":             session.ID,
		"response_mode":          session.ResponseMode,
		"error":                  errorResponse.Error,
		"error_description":      errorResponse.ErrorDescription,
		"error_uri":              errorResponse.ErrorURI,
		"vp_token_present":       false,
		"presentation_evaluated": false,
	}, append(p.vpAnnotation("error_response"), p.vpAnnotation("direct_post")...)...)
	p.answerResponseEndpoint(w, sessionID, session, acknowledgement)
}

// concludeRequest records how a request ended, with a verification result or
// with the Wallet's Authorization Error Response, and returns the JSON object
// the Response Endpoint answers with. When the request cannot be concluded it
// writes the error answer itself and reports false.
func (p *Plugin) concludeRequest(w http.ResponseWriter, session *requestSession, result *models.OID4VPVerificationResult, errorResponse *authorizationErrorResponse) (map[string]interface{}, bool) {
	// OID4VP 1.0 Section 8.2: "The Verifier MUST include a fresh,
	// cryptographically random value in the URL." It is made here, once the
	// Authorization Response has been processed, so no party holds it before
	// the Wallet is handed the redirect_uri that carries it.
	responseCode := ""
	if session.returnsRedirectURI() {
		var err error
		responseCode, err = randomSecret()
		if err != nil {
			writeServerError(w, "generate response_code", err)
			return nil, false
		}
	}
	acknowledgement, err := p.directPostAcknowledgement(session, responseCode)
	if err != nil {
		writeServerError(w, "build redirect_uri", err)
		return nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if session.Result != nil || session.ErrorResponse != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "request session already completed")
		return nil, false
	}
	session.Result = result
	session.ErrorResponse = errorResponse
	session.ResponseCode = responseCode
	if err := p.persistRequestSessionLocked(session); err != nil {
		writeServerError(w, "persist request result", err)
		return nil, false
	}
	return acknowledgement, true
}

// answerResponseEndpoint writes the JSON object a Wallet's POST to the
// Response Endpoint is answered with, and reports a redirect_uri it carries.
func (p *Plugin) answerResponseEndpoint(w http.ResponseWriter, sessionID string, session *requestSession, acknowledgement map[string]interface{}) {
	if redirectURI, returned := acknowledgement["redirect_uri"].(string); returned {
		// The event names where the Wallet is sent, not the Response Code:
		// that is for the receiver of the redirect and no one else.
		endpoint, _, _ := strings.Cut(redirectURI, "#")
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityInfo, "OID4VP redirect_uri Returned", map[string]interface{}{
			"request_id":             session.ID,
			"redirect_uri_endpoint":  endpoint,
			"response_code_location": "fragment",
			"response_code_bits":     256,
			"result_release":         "transaction_id and response_code",
		}, append(p.vpAnnotation("response_code"), p.vpAnnotation("haip_redirect")...)...)
	}
	writeJSON(w, http.StatusOK, acknowledgement)
}

// requestsW3CCredential reports whether a dcql_query asks for a W3C Verifiable
// Credential format.
func requestsW3CCredential(dcqlQuery string) bool {
	for _, requirement := range vc.ParseDCQLQuery(dcqlQuery).Credentials {
		if vc.IsW3CCredentialFormat(requirement.Format) {
			return true
		}
	}
	return false
}

// verifierRedirectPath is where the Verifier's frontend receives the Wallet's
// redirect: the page that reads the Response Code from the fragment and hands
// it to the session that created the request.
const verifierRedirectPath = "/callback"

// directPostAcknowledgement is the JSON object the Response Endpoint answers
// a processed Authorization Response or Authorization Error Response with
// (OID4VP 1.0 Section 8.2). It carries redirect_uri when responseCode is set.
func (p *Plugin) directPostAcknowledgement(session *requestSession, responseCode string) (map[string]interface{}, error) {
	acknowledgement := map[string]interface{}{}
	if responseCode == "" {
		return acknowledgement, nil
	}
	redirectURI, err := p.redirectURI(session, responseCode)
	if err != nil {
		return nil, err
	}
	acknowledgement["redirect_uri"] = redirectURI
	return acknowledgement, nil
}

// redirectURI builds the redirect_uri the Response Endpoint returns. OID4VP
// 1.0 Section 8.2: "The value can be added as a path component, as a fragment
// or as a parameter to the URL." The Response Code goes in the fragment, the
// one of the three a user agent sends to no server, so it reaches no access
// log and no Referer header.
//
// The URI is at the origin the Wallet posted the Authorization Response to,
// so the user agent returns to the frontend that named that response_uri. A
// request whose response_uri is not an http or https URL has the Verifier's
// own origin.
func (p *Plugin) redirectURI(session *requestSession, responseCode string) (string, error) {
	origin, err := url.Parse(p.baseURL)
	if err != nil {
		return "", fmt.Errorf("verifier base URL: %w", err)
	}
	if responseURI, err := url.Parse(session.ResponseURI); err == nil && responseURI.Host != "" &&
		(responseURI.Scheme == "https" || responseURI.Scheme == "http") {
		origin = responseURI
	}
	redirect := url.URL{
		Scheme:   origin.Scheme,
		Host:     origin.Host,
		Path:     verifierRedirectPath,
		Fragment: url.Values{"response_code": {responseCode}}.Encode(),
	}
	return redirect.String(), nil
}

// verificationResultRequest is what the Verifier's frontend sends to read the
// result of a request it created. Both values are secrets, so they travel in
// the body of a POST and never in a URL.
type verificationResultRequest struct {
	TransactionID string `json:"transaction_id"`
	ResponseCode  string `json:"response_code,omitempty"`
}

// handleVerificationResult is the interface the Verifier's frontend reads
// Authorization Response data through (OID4VP 1.0 Section 13.3, steps 8 and
// 9). Section 14.3.3: "Implementations of this specification MUST have
// security mechanisms in place to prevent inadvertent requests against this
// internal interface." The result is found by transaction_id alone, which
// only the session that created the request holds, and, when the Response
// Endpoint returned a redirect_uri, is released only with the Response Code
// that redirect carried. It is released once: step 10 of Section 13.3 has the
// Verifier consume the response and then invalidate what found it.
func (p *Plugin) handleVerificationResult(w http.ResponseWriter, r *http.Request) {
	sessionID := p.getSessionFromRequest(r)

	var req verificationResultRequest
	if err := jsonDecode(r, &req); err != nil {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	transactionID := strings.TrimSpace(req.TransactionID)
	presentedCode := strings.TrimSpace(req.ResponseCode)
	if transactionID == "" {
		writeOID4VPError(w, http.StatusBadRequest, "invalid_request", "transaction_id is required")
		return
	}

	p.mu.Lock()
	var (
		found         bool
		released      bool
		requestID     string
		responseCode  string
		result        *models.OID4VPVerificationResult
		errorResponse *authorizationErrorResponse
	)
	if session := p.requests[p.requestsByTransaction[transactionID]]; session != nil &&
		!time.Now().UTC().After(session.ExpiresAt.Add(requestSessionGrace)) {
		found = true
		requestID = session.ID
		responseCode = session.ResponseCode
		result = session.Result
		errorResponse = session.ErrorResponse
		concluded := result != nil || errorResponse != nil
		if concluded && (responseCode == "" || subtle.ConstantTimeCompare([]byte(presentedCode), []byte(responseCode)) == 1) {
			// OID4VP 1.0 Section 13.3, step 10: "The Verifier then consumes
			// the VP Token and invalidates the transaction-id, request-id
			// and nonce in the session." The session is removed in the same
			// critical section that decides the release, so a transaction_id
			// and Response Code release the result to one request only.
			p.forgetRequestSessionLocked(session)
			released = true
		}
	}
	p.mu.Unlock()
	if !found {
		writeOID4VPError(w, http.StatusNotFound, "invalid_request", "transaction not found")
		return
	}
	if result == nil && errorResponse == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"request_id": requestID,
			"status":     "pending",
		})
		return
	}

	eventData := map[string]interface{}{
		"request_id":              requestID,
		"transaction_id_matched":  true,
		"response_code_required":  responseCode != "",
		"response_code_presented": presentedCode != "",
	}
	if responseCode != "" {
		// OID4VP 1.0 Section 14.2: "the Verifier's Response URI MUST require
		// the frontend to pass the respective Response Code when fetching the
		// Authorization Response." HAIP 1.0 Section 5.1: "Verifiers MUST
		// reject presentations if Wallets do not follow the redirect back or
		// the redirect back arrives in a different user session to the one
		// the request was initiated in." A redirect that was not followed
		// delivers no Response Code, and one that arrives in another user
		// session finds no transaction_id there, so in both cases the
		// presentation is released to no one.
		if presentedCode == "" {
			eventData["result_released"] = false
			p.emitEvent(sessionID, lookingglass.EventTypeSecurityInfo, "OID4VP Result Withheld Until Redirect", eventData,
				append(p.vpAnnotation("result_release"), p.vpAnnotation("haip_redirect_back")...)...)
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"request_id": requestID,
				"status":     "awaiting_redirect",
			})
			return
		}
		if !released {
			eventData["response_code_matched"] = false
			eventData["result_released"] = false
			p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "OID4VP Response Code Rejected", eventData,
				append(p.vpAnnotation("result_release"), p.vpAnnotation("haip_redirect_back")...)...)
			writeOID4VPError(w, http.StatusForbidden, "access_denied", "response_code is not the Response Code returned for this transaction")
			return
		}
		eventData["response_code_matched"] = true
	}
	eventData["result_released"] = true
	eventData["transaction_invalidated"] = true
	if errorResponse != nil {
		// The Wallet answered the request with an Authorization Error
		// Response, so there is no presentation and no policy decision. The
		// error is released as the Wallet sent it.
		eventData["authorization_error"] = errorResponse
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "OID4VP Authorization Error Response Released", eventData,
			append(append(p.vpAnnotation("transaction_id"), p.vpAnnotation("error_response")...), p.vpAnnotation("transaction_invalidated")...)...)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"request_id":          requestID,
			"status":              "authorization_error",
			"authorization_error": errorResponse,
		})
		return
	}
	eventData["policy_allowed"] = result.Policy.Allowed
	p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "OID4VP Result Released", eventData,
		append(append(p.vpAnnotation("transaction_id"), p.vpAnnotation("result_release")...), p.vpAnnotation("transaction_invalidated")...)...)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"request_id": requestID,
		"status":     "completed",
		"result":     result,
	})
}

func (p *Plugin) requestSessionForEncryptedResponse(compactJWE string) (string, *requestSession) {
	parts := strings.Split(strings.TrimSpace(compactJWE), ".")
	if len(parts) != 5 || len(parts[0]) > 4096 {
		return "", nil
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", nil
	}
	var header struct {
		KeyID string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return "", nil
	}

	p.mu.RLock()
	candidates := make(map[string]*requestSession)
	for candidateID, candidate := range p.requests {
		if candidate == nil || candidate.ResponseEncryptionJWK == nil {
			continue
		}
		if time.Now().UTC().After(candidate.ExpiresAt) {
			continue
		}
		candidates[candidateID] = candidate
	}
	p.mu.RUnlock()

	keyID := strings.TrimSpace(header.KeyID)
	if keyID != "" {
		var (
			matchedID      string
			matchedSession *requestSession
		)
		for candidateID, candidate := range candidates {
			if strings.TrimSpace(candidate.ResponseEncryptionJWK.Kid) != keyID {
				continue
			}
			if matchedSession != nil {
				return "", nil
			}
			matchedID = candidateID
			matchedSession = candidate
		}
		if matchedSession != nil {
			return matchedID, matchedSession
		}
	}

	// OID4VP does not require the wallet to copy the recipient JWK kid into
	// the JWE protected header. If kid is absent or unknown, identify the
	// request by successful authenticated decryption and exact state binding.
	// This remains unambiguous because each request has a fresh ECDH key.
	var (
		matchedID      string
		matchedSession *requestSession
	)
	for candidateID, candidate := range candidates {
		_, extractedState, _, err := decryptMdocResponse(compactJWE, *candidate.ResponseEncryptionJWK)
		if err != nil || extractedState != candidate.State {
			continue
		}
		if matchedSession != nil {
			return "", nil
		}
		matchedID = candidateID
		matchedSession = candidate
	}
	return matchedID, matchedSession
}

func (p *Plugin) evaluateVPToken(session *requestSession, vpToken string) *models.OID4VPVerificationResult {
	result := &models.OID4VPVerificationResult{
		NonceValidated:        false,
		AudienceValidated:     false,
		ExpiryValidated:       false,
		HolderBindingVerified: false,
		Policy: models.OID4VPPolicyDecision{
			Allowed:     false,
			Code:        "verification_failed",
			Message:     "Presentation failed verifier policy checks",
			Reasons:     []string{},
			ReasonCodes: []string{},
			EvaluatedAt: time.Now().UTC(),
		},
	}

	presentations, ok := keyedPresentations(session, vpToken, result)
	if !ok {
		finalizePolicyDecision(result)
		return result
	}

	total := presentationOutcome{nonce: true, audience: true, expiry: true, holderBound: true}
	for _, presentation := range presentations {
		var outcome presentationOutcome
		verified := false
		switch presentation.format {
		case credentialFormatDCSdJWT:
			outcome, verified = p.verifySDJWTPresentation(session, presentation.raw, result)
		case credentialFormatMsoMdoc:
			outcome, verified = p.verifyMdocPresentation(session, presentation.raw, result)
		case credentialFormatJWTVCJSON:
			outcome, verified = p.verifyJWTPresentation(session, presentation.raw, result)
		case credentialFormatLDPVC:
			outcome, verified = p.verifyLDPPresentation(session, presentation.raw, result)
		default:
			addPolicyReason(result, "vp_token_invalid", fmt.Sprintf("vp_token entry %q answers a Credential Query for format %q, which this Verifier does not verify", presentation.queryID, presentation.format))
		}
		if !verified {
			finalizePolicyDecision(result)
			return result
		}
		for idx := range outcome.credentials {
			outcome.credentials[idx].QueryID = presentation.queryID
		}
		for idx := range outcome.mdocs {
			outcome.mdocs[idx].DCQLID = presentation.queryID
		}
		total.nonce = total.nonce && outcome.nonce
		total.audience = total.audience && outcome.audience
		total.expiry = total.expiry && outcome.expiry
		total.holderBound = total.holderBound && outcome.holderBound
		total.credentials = append(total.credentials, outcome.credentials...)
		total.mdocs = append(total.mdocs, outcome.mdocs...)
		total.unvalidatedEvidence = append(total.unvalidatedEvidence, outcome.unvalidatedEvidence...)
	}

	result.NonceValidated = total.nonce
	result.AudienceValidated = total.audience
	result.ExpiryValidated = total.expiry
	result.HolderBindingVerified = total.holderBound

	credentialEvidenceSet, credentialErr := p.validatePresentedCredentials(session, total.credentials, total.mdocs)
	if credentialErr != nil {
		addPresentedCredentialPolicyError(result, credentialErr)
		if policyErr, isPolicyErr := asVerifierPolicyError(credentialErr); isPolicyErr && (policyErr.Code == "credential_subject_mismatch" || policyErr.Code == "holder_binding_mismatch") {
			result.HolderBindingVerified = false
		}
		// What was presented stays visible when it is refused.
		credentialEvidenceSet = total.unvalidatedEvidence
	}
	if len(credentialEvidenceSet) > 0 {
		result.CredentialEvidence = &credentialEvidenceSet[0]
		result.CredentialEvidenceSet = credentialEvidenceSet
	}

	result.Policy.Allowed = result.NonceValidated &&
		result.AudienceValidated &&
		result.ExpiryValidated &&
		result.HolderBindingVerified &&
		len(result.Policy.ReasonCodes) == 0
	if result.Policy.Allowed {
		result.Policy.Code = "allowed"
		result.Policy.Message = "Presentation accepted"
		result.Policy.Reasons = nil
		result.Policy.ReasonCodes = nil
		return result
	}
	finalizePolicyDecision(result)
	return result
}

// keyedPresentation is one Presentation of a vp_token, with the Credential
// Query it is keyed under and the format that query asks for.
type keyedPresentation struct {
	queryID string
	format  string
	raw     json.RawMessage
}

// presentationOutcome is what one verified Presentation established.
type presentationOutcome struct {
	nonce       bool
	audience    bool
	expiry      bool
	holderBound bool
	// credentials are the credentials of a dc+sd-jwt, jwt_vc_json or ldp_vc
	// Presentation, to be validated against the verifier's issuer trust.
	credentials []presentedCredentialEnvelope
	// mdocs are the documents of an mso_mdoc Presentation, whose issuer was
	// validated with the DeviceResponse.
	mdocs []verifiedMdocPresentation
	// unvalidatedEvidence describes a presented SD-JWT VC before its issuer
	// is validated, so a refused credential is still shown.
	unvalidatedEvidence []models.OID4VPCredentialEvidence
}

// keyedPresentations reads a vp_token as OID4VP 1.0 Section 8.1 defines it:
// "This is a JSON-encoded object containing entries where the key is the id
// value used for a Credential Query in the DCQL query and the value is an
// array of one or more Presentations that match the respective Credential
// Query. When multiple is omitted, or set to false, the array MUST contain
// only one Presentation." Section 8.6 has the Verifier "Validate the format of
// the VP Token as defined in Section 8.1", so a token of any other shape, an
// entry under an id the request did not use, and an entry with more
// Presentations than its query allows are each refused. Every Presentation
// is returned with the format of its Credential Query, in key order.
func keyedPresentations(session *requestSession, vpToken string, result *models.OID4VPVerificationResult) ([]keyedPresentation, bool) {
	var keyed map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(vpToken)), &keyed); err != nil || len(keyed) == 0 {
		addPolicyReason(result, "vp_token_invalid", "vp_token must be a JSON object keyed by Credential Query id, each value an array of Presentations (OID4VP 1.0 Section 8.1)")
		return nil, false
	}
	queriesByID := make(map[string]vc.DCQLCredentialRequirement)
	for _, requirement := range vc.ParseDCQLQuery(session.DCQLQuery).Credentials {
		queriesByID[strings.TrimSpace(requirement.ID)] = requirement
	}
	queryIDs := make([]string, 0, len(keyed))
	for queryID := range keyed {
		queryIDs = append(queryIDs, queryID)
	}
	sort.Strings(queryIDs)

	presentations := make([]keyedPresentation, 0, len(keyed))
	for _, queryID := range queryIDs {
		var entries []json.RawMessage
		if err := json.Unmarshal(keyed[queryID], &entries); err != nil {
			addPolicyReason(result, "vp_token_invalid", fmt.Sprintf("vp_token entry %q is not an array of Presentations (OID4VP 1.0 Section 8.1)", queryID))
			return nil, false
		}
		if len(entries) == 0 {
			addPolicyReason(result, "vp_token_invalid", fmt.Sprintf("vp_token entry %q carries no Presentation", queryID))
			return nil, false
		}
		query, known := queriesByID[queryID]
		if !known {
			addPolicyReason(result, "vp_token_invalid", fmt.Sprintf("vp_token key %q is not the id of a Credential Query in the request", queryID))
			return nil, false
		}
		if len(entries) > 1 && !query.Multiple {
			addPolicyReason(result, "vp_token_invalid", fmt.Sprintf("vp_token entry %q carries %d Presentations, but its Credential Query does not set multiple (OID4VP 1.0 Section 8.1)", queryID, len(entries)))
			return nil, false
		}
		for _, entry := range entries {
			presentations = append(presentations, keyedPresentation{queryID: queryID, format: strings.TrimSpace(query.Format), raw: entry})
		}
	}
	return presentations, true
}

// verifySDJWTPresentation verifies a dc+sd-jwt Presentation: an SD-JWT VC with
// its Key Binding JWT (OID4VP 1.0 Appendix B.3.6).
func (p *Plugin) verifySDJWTPresentation(session *requestSession, rawPresentation json.RawMessage, result *models.OID4VPVerificationResult) (presentationOutcome, bool) {
	outcome := presentationOutcome{}
	var vpToken string
	if err := json.Unmarshal(rawPresentation, &vpToken); err != nil || strings.TrimSpace(vpToken) == "" {
		addPolicyReason(result, "vp_token_invalid", "a dc+sd-jwt Presentation is an SD-JWT string (OID4VP 1.0 Appendix B.3.6)")
		return outcome, false
	}
	vpToken = strings.TrimSpace(vpToken)
	envelope, err := vc.ParseSDJWTEnvelope(vpToken)
	if err != nil {
		addPolicyReason(result, "vp_token_invalid", fmt.Sprintf("sd-jwt parse: %v", err))
		return outcome, false
	}

	issuerToken, err := crypto.DecodeTokenWithoutValidation(envelope.IssuerSignedJWT)
	if err != nil {
		addPolicyReason(result, "vp_token_invalid", fmt.Sprintf("issuer jwt decode: %v", err))
		return outcome, false
	}
	processedPayload, decodedDisclosures, err := vc.ProcessSDJWTDisclosures(
		map[string]interface{}(issuerToken.Payload),
		envelope.Disclosures,
	)
	if err != nil {
		addPolicyReason(result, "disclosure_invalid", err.Error())
	}

	credSubject := ""
	if sub, ok := issuerToken.Payload["sub"].(string); ok {
		credSubject = strings.TrimSpace(sub)
	}
	if credSubject == "" {
		if iss, ok := issuerToken.Payload["iss"].(string); ok {
			credSubject = strings.TrimSpace(iss)
		}
	}

	cnfMap, _ := issuerToken.Payload["cnf"].(map[string]interface{})
	if cnfMap == nil {
		vcObj, _ := issuerToken.Payload["vc"].(map[string]interface{})
		if vcObj != nil {
			if csObj, _ := vcObj["credentialSubject"].(map[string]interface{}); csObj != nil {
				cnfMap, _ = csObj["cnf"].(map[string]interface{})
			}
		}
	}

	var holderJWK crypto.JWK
	var holderKey interface{}
	var holderAlgPrefix string

	if cnfMap != nil {
		if jwkRaw, ok := cnfMap["jwk"]; ok {
			jwkBytes, _ := json.Marshal(jwkRaw)
			if err := json.Unmarshal(jwkBytes, &holderJWK); err == nil {
				holderKey, holderAlgPrefix, _ = credentialVerificationKeyFromJWK(holderJWK)
			}
		}
	}

	if !envelope.HasKeyBindingJWT() {
		addPolicyReason(result, "kb_jwt_missing", "sd-jwt presentation requires key binding jwt")
		return outcome, false
	}

	// Validate KB-JWT
	if holderKey != nil {
		kbParsed, kbErr := jwt.Parse(envelope.KeyBindingJWT, func(token *jwt.Token) (interface{}, error) {
			if err := crypto.RejectCriticalHeader(token.Header); err != nil {
				return nil, err
			}
			if !strings.HasPrefix(token.Method.Alg(), holderAlgPrefix) {
				return nil, fmt.Errorf("kb-jwt uses unexpected algorithm")
			}
			return holderKey, nil
		})
		if kbErr != nil {
			addPolicyReason(result, "kb_jwt_invalid", fmt.Sprintf("kb-jwt signature: %v", kbErr))
		} else if kbParsed.Valid {
			kbClaims, _ := kbParsed.Claims.(jwt.MapClaims)
			if kbClaims != nil {
				kbTyp, _ := kbParsed.Header["typ"].(string)
				if strings.TrimSpace(kbTyp) != "kb+jwt" {
					addPolicyReason(result, "kb_jwt_invalid", "kb-jwt typ must be kb+jwt")
				}
				if kbAud, _ := kbClaims["aud"].(string); strings.TrimSpace(kbAud) != session.expectedResponseAudience() {
					addPolicyReason(result, "audience_mismatch", "kb-jwt audience mismatch")
				} else {
					outcome.audience = true
				}
				if kbNonce, _ := kbClaims["nonce"].(string); strings.TrimSpace(kbNonce) != session.Nonce {
					addPolicyReason(result, "nonce_mismatch", "kb-jwt nonce mismatch")
				} else {
					outcome.nonce = true
				}
				if issuedAt, err := kbClaims.GetIssuedAt(); err != nil || issuedAt == nil {
					addPolicyReason(result, "kb_jwt_invalid", "kb-jwt missing iat")
				} else if !kbJWTIatWithinFreshnessWindow(issuedAt.Time, time.Now().UTC()) {
					addPolicyReason(result, "kb_jwt_invalid", "kb-jwt iat is outside the acceptable freshness window")
				}
				// Verify sd_hash
				sdJWTWithoutKB := vc.BuildSDJWTSerialization(envelope.IssuerSignedJWT, envelope.Disclosures, "")
				if !strings.HasSuffix(sdJWTWithoutKB, "~") {
					sdJWTWithoutKB += "~"
				}
				expectedHash := sha256.Sum256([]byte(sdJWTWithoutKB))
				expectedSDHash := base64.RawURLEncoding.EncodeToString(expectedHash[:])
				if sdHash, _ := kbClaims["sd_hash"].(string); strings.TrimSpace(sdHash) != expectedSDHash {
					addPolicyReason(result, "kb_jwt_invalid", "kb-jwt sd_hash mismatch")
				}
				outcome.holderBound = len(result.Policy.ReasonCodes) == 0
			}
		}
	} else {
		addPolicyReason(result, "holder_binding_missing", "credential cnf.jwk not found for kb-jwt verification")
	}

	outcome.expiry = true
	if expRaw, ok := issuerToken.Payload["exp"]; ok {
		outcome.expiry = claimExpiryIsValid(expRaw)
		if !outcome.expiry {
			addPolicyReason(result, "credential_expired", "issuer credential expired")
		}
	}
	disclosedClaims := vc.DisclosedClaimMap(decodedDisclosures)
	fullClaims := processedPayload
	if fullClaims == nil {
		fullClaims = map[string]interface{}{}
	}

	// The issuer is not validated yet, so iss is shown among the claims and
	// not reported as the Issuer.
	outcome.unvalidatedEvidence = []models.OID4VPCredentialEvidence{{
		Format:          credentialFormatDCSdJWT,
		VCT:             strings.TrimSpace(asString(issuerToken.Payload["vct"])),
		Subject:         credSubject,
		FullClaims:      fullClaims,
		DisclosedClaims: disclosedClaims,
	}}
	outcome.credentials = []presentedCredentialEnvelope{{
		Format:     credentialFormatDCSdJWT,
		Credential: vpToken,
		Holder:     credSubject,
	}}
	return outcome, true
}

// verifyJWTPresentation verifies a jwt_vc_json Presentation: a VC Data Model
// 1.1 verifiable presentation in the JWT encoding (Section 6.3.1), signed by
// the holder. The signature is checked under the key retrieved from the
// holder's DID, so a presentation signed with any other key is refused.
func (p *Plugin) verifyJWTPresentation(session *requestSession, rawPresentation json.RawMessage, result *models.OID4VPVerificationResult) (presentationOutcome, bool) {
	outcome := presentationOutcome{}
	var vpJWT string
	if err := json.Unmarshal(rawPresentation, &vpJWT); err != nil || strings.TrimSpace(vpJWT) == "" {
		addPolicyReason(result, "vp_token_invalid", "a jwt_vc_json Presentation is a JWT string (OID4VP 1.0 Appendix B.1.3.1)")
		return outcome, false
	}
	vpJWT = strings.TrimSpace(vpJWT)
	if !compactJWSPattern.MatchString(vpJWT) {
		addPolicyReason(result, "vp_token_invalid", "a jwt_vc_json Presentation is a JWT in the JWS Compact Serialization (OID4VP 1.0 Appendix B.1.3.1)")
		return outcome, false
	}
	if err := vc.CheckW3CVPFormatsSupported(credentialFormatJWTVCJSON, session.VPFormatsSupported, vpJWT); err != nil {
		addPolicyReason(result, "vp_format_unsupported", err.Error())
		return outcome, false
	}
	holder, holderKey, holderAlgPrefix, err := resolveJWTPresentationHolder(vpJWT)
	if err != nil {
		addPolicyReason(result, "holder_binding_mismatch", err.Error())
		return outcome, false
	}
	parsed, err := jwt.Parse(vpJWT, func(token *jwt.Token) (interface{}, error) {
		if err := crypto.RejectCriticalHeader(token.Header); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(token.Method.Alg(), holderAlgPrefix) {
			return nil, fmt.Errorf("vp_token uses unexpected algorithm")
		}
		return holderKey, nil
	}, jwt.WithoutClaimsValidation())
	if err != nil || !parsed.Valid {
		addPolicyReason(result, "vp_token_signature_invalid", "presentation signature does not verify under the key of its holder")
		return outcome, false
	}
	// VC Data Model 1.1 Section 6.3.1: "typ, if present, MUST be set to JWT."
	if typ, present := parsed.Header["typ"]; present && asString(typ) != "JWT" {
		addPolicyReason(result, "vp_token_type_invalid", fmt.Sprintf("presentation typ is %q: VC Data Model 1.1 Section 6.3.1 says typ, if present, MUST be set to JWT", asString(typ)))
		return outcome, false
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		addPolicyReason(result, "vp_token_claims_invalid", "presentation claims are invalid")
		return outcome, false
	}
	outcome.holderBound = true
	// OID4VP 1.0 Appendix B.1.3.1.5: "the nonce claim MUST be the value of
	// nonce from the Authorization Request" and "the aud claim MUST be the
	// value of the Client Identifier, except for requests over the DC API
	// where it MUST be the Origin prefixed with origin:".
	nonceClaim, _ := claims["nonce"].(string)
	outcome.nonce = nonceClaim == session.Nonce
	outcome.audience = audienceIncludes(claims["aud"], session.expectedResponseAudience())
	outcome.expiry = claimExpiryIsValid(claims["exp"])
	if !outcome.nonce {
		addPolicyReason(result, "nonce_mismatch", "presentation nonce is not the nonce of the Authorization Request")
	}
	if !outcome.audience {
		addPolicyReason(result, "audience_mismatch", "presentation aud is not this Verifier")
	}
	if !outcome.expiry {
		addPolicyReason(result, "vp_token_expired", "presentation has expired")
	}

	vpObject, _ := claims["vp"].(map[string]interface{})
	rawCredentials, _ := vpObject["verifiableCredential"].([]interface{})
	if len(rawCredentials) == 0 {
		addPolicyReason(result, "credential_missing", "presentation vp claim carries no verifiableCredential")
		return outcome, false
	}
	for _, rawCredential := range rawCredentials {
		credentialJWT, isString := rawCredential.(string)
		if !isString || strings.TrimSpace(credentialJWT) == "" {
			addPolicyReason(result, "credential_malformed", "a jwt_vc_json presentation carries each credential as a JWT string")
			return outcome, false
		}
		outcome.credentials = append(outcome.credentials, presentedCredentialEnvelope{
			Format:     credentialFormatJWTVCJSON,
			Credential: strings.TrimSpace(credentialJWT),
			Holder:     holder,
		})
	}
	return outcome, true
}

// verifyLDPPresentation verifies an ldp_vc Presentation: a verifiable
// presentation secured with a Data Integrity proof made by the holder.
func (p *Plugin) verifyLDPPresentation(session *requestSession, rawPresentation json.RawMessage, result *models.OID4VPVerificationResult) (presentationOutcome, bool) {
	outcome := presentationOutcome{}
	var vpObject map[string]interface{}
	if err := json.Unmarshal(rawPresentation, &vpObject); err != nil {
		addPolicyReason(result, "vp_token_invalid", "an ldp_vc Presentation is a JSON object (OID4VP 1.0 Appendix B.1.3.2)")
		return outcome, false
	}
	if err := vc.CheckW3CVPFormatsSupported(credentialFormatLDPVC, session.VPFormatsSupported, string(rawPresentation)); err != nil {
		addPolicyReason(result, "vp_format_unsupported", err.Error())
		return outcome, false
	}
	if err := vc.VerifyDataIntegrityPresentation(vpObject, externalHTTPSClient("verification method")); err != nil {
		addPolicyReason(result, "vp_token_signature_invalid", err.Error())
		return outcome, false
	}
	proofs, err := extractProofObjectsOID4VP(vpObject["proof"])
	if err != nil || len(proofs) == 0 {
		addPolicyReason(result, "vp_token_invalid", "presentation proof is missing")
		return outcome, false
	}
	holder := ldpPresentationHolder(vpObject, proofs)
	if holder == "" {
		addPolicyReason(result, "holder_binding_mismatch", "presentation names no holder and its proof names no verification method")
		return outcome, false
	}
	outcome.expiry = true
	for _, proof := range proofs {
		// OID4VP 1.0 Appendix B.1.3.2.5: "the challenge claim MUST be the
		// value of nonce from the Authorization Request" and "the domain
		// claim MUST be the value of the Client Identifier, except for
		// requests over the DC API where it MUST be the Origin prefixed with
		// origin:".
		if strings.TrimSpace(asString(proof["challenge"])) == session.Nonce {
			outcome.nonce = true
		}
		if audienceIncludes(proof["domain"], session.expectedResponseAudience()) {
			outcome.audience = true
		}
		if expiresAt, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(asString(proof["expires"]))); parseErr == nil && expiresAt.Before(time.Now().UTC()) {
			outcome.expiry = false
		}
		if verificationMethodBoundToHolder(proofVerificationMethodID(proof["verificationMethod"]), holder) {
			outcome.holderBound = true
		}
	}
	if !outcome.nonce {
		addPolicyReason(result, "nonce_mismatch", "presentation proof challenge is not the nonce of the Authorization Request")
	}
	if !outcome.audience {
		addPolicyReason(result, "audience_mismatch", "presentation proof domain is not this Verifier")
	}
	if !outcome.expiry {
		addPolicyReason(result, "vp_token_expired", "presentation proof has expired")
	}
	if !outcome.holderBound {
		addPolicyReason(result, "holder_binding_mismatch", "presentation proof is not made by a verification method of its holder")
	}

	rawCredentials, _ := vpObject["verifiableCredential"].([]interface{})
	if len(rawCredentials) == 0 {
		addPolicyReason(result, "credential_missing", "presentation carries no verifiableCredential")
		return outcome, false
	}
	for _, rawCredential := range rawCredentials {
		credentialObject, isObject := rawCredential.(map[string]interface{})
		if !isObject {
			addPolicyReason(result, "credential_malformed", "an ldp_vc presentation carries each credential as a JSON object")
			return outcome, false
		}
		serialized, err := json.Marshal(credentialObject)
		if err != nil {
			addPolicyReason(result, "credential_malformed", err.Error())
			return outcome, false
		}
		outcome.credentials = append(outcome.credentials, presentedCredentialEnvelope{
			Format:     credentialFormatLDPVC,
			Credential: string(serialized),
			Holder:     holder,
		})
	}
	return outcome, true
}

func validateRequestObjectTyp(requestJWT string) error {
	decodedToken, err := crypto.DecodeTokenWithoutValidation(requestJWT)
	if err != nil {
		return fmt.Errorf("request object decode failed: %w", err)
	}
	typRaw, _ := decodedToken.Header["typ"].(string)
	return ValidateRequestObjectType(typRaw)
}

func defaultVPFormatsSupported() map[string]interface{} {
	return map[string]interface{}{
		credentialFormatDCSdJWT: map[string]interface{}{
			"sd-jwt_alg_values": []string{"ES256"},
			"kb-jwt_alg_values": []string{"ES256"},
		},
		// OID4VP 1.0 Appendix B.1.3.1.3: the jwt_vc_json value "MUST be an
		// object consisting of" alg_values.
		credentialFormatJWTVCJSON: map[string]interface{}{
			"alg_values": []string{"ES256", "RS256", "EdDSA"},
		},
		// Appendix B.1.3.2.3: the ldp_vc value is built from proof_type_values
		// and cryptosuite_values. These are the proof types the Data
		// Integrity verifier accepts (internal/vc/ldp.go). jwt_vc_json-ld has
		// no entry: OID4VP 1.0 Appendix B defines no such Credential Format
		// Identifier.
		credentialFormatLDPVC: map[string]interface{}{
			"proof_type_values": []string{
				"DataIntegrityProof",
				"Ed25519Signature2020",
			},
		},
		credentialFormatMsoMdoc: map[string]interface{}{
			// ISO/IEC 18013-5 IssuerAuth and DeviceAuth both use ES256 (P-256)
			// in this build. OID4VP 1.0 Final Appendix B.2 requires COSE
			// algorithm identifiers, where ES256 is the integer -7.
			"issuerauth_alg_values": []int{-7},
			"deviceauth_alg_values": []int{-7},
		},
	}
}

func claimExpiryIsValid(rawExp interface{}) bool {
	var unix int64
	switch value := rawExp.(type) {
	case float64:
		unix = int64(value)
	case int64:
		unix = value
	case int:
		unix = int64(value)
	case json.Number:
		parsed, err := value.Int64()
		if err != nil {
			return false
		}
		unix = parsed
	default:
		return false
	}
	return time.Unix(unix, 0).After(time.Now().UTC())
}

// resolveJWTPresentationHolder resolves the holder of a JWT verifiable
// presentation and the key that signs it. The holder is the DID in iss (VC
// Data Model 1.1 Section 6.3.1: "iss MUST represent the issuer property of a
// verifiable credential or the holder property of a verifiable
// presentation"). Its key is retrieved from that DID for the authentication
// relationship (Controlled Identifiers v1.0 Section 3.3). A key sent with the
// presentation is never used.
func resolveJWTPresentationHolder(presentationJWT string) (holder string, verificationKey interface{}, algPrefix string, err error) {
	decoded, err := crypto.DecodeTokenWithoutValidation(presentationJWT)
	if err != nil {
		return "", nil, "", fmt.Errorf("presentation decode failed: %w", err)
	}
	holder = strings.TrimSpace(asString(decoded.Payload["iss"]))
	if holder == "" {
		return "", nil, "", fmt.Errorf("presentation iss, which names the holder, is missing")
	}
	verificationMethod := strings.TrimSpace(asString(decoded.Header["kid"]))
	if verificationMethod == "" {
		verificationMethod = vc.DefaultVerificationMethodID(holder)
	}
	if !verificationMethodBoundToHolder(verificationMethod, holder) {
		return "", nil, "", fmt.Errorf("presentation kid %q is not a verification method of its holder %q", verificationMethod, holder)
	}
	holderJWK, err := vc.RetrieveVerificationMethodJWK(verificationMethod, "authentication", externalHTTPSClient("verification method"))
	if err != nil {
		return "", nil, "", fmt.Errorf("retrieve presentation verification method: %w", err)
	}
	if strings.EqualFold(strings.TrimSpace(holderJWK.Kty), "OKP") {
		holderKey, err := crypto.ParseEd25519PublicKeyFromJWK(holderJWK)
		if err != nil {
			return "", nil, "", fmt.Errorf("parse holder okp jwk: %w", err)
		}
		return holder, holderKey, "EdDSA", nil
	}
	verificationKey, algPrefix, err = credentialVerificationKeyFromJWK(holderJWK)
	if err != nil {
		return "", nil, "", err
	}
	return holder, verificationKey, algPrefix, nil
}

// ldpPresentationHolder returns the holder of a Data Integrity presentation:
// its holder property, or, because VC Data Model 1.1 makes that property
// optional, the DID whose verification method made the first proof.
func ldpPresentationHolder(presentation map[string]interface{}, proofs []map[string]interface{}) string {
	if holder := strings.TrimSpace(asString(presentation["holder"])); holder != "" {
		return holder
	}
	if len(proofs) == 0 {
		return ""
	}
	holder, _, _ := strings.Cut(proofVerificationMethodID(proofs[0]["verificationMethod"]), "#")
	return strings.TrimSpace(holder)
}

// presentedCredentialEnvelope is one credential taken from a verified
// presentation: its format, the holder that presentation was signed by, and
// the id of the Credential Query it was presented for.
type presentedCredentialEnvelope struct {
	Format     string
	Credential string
	Holder     string
	QueryID    string
}

type dcqlCredentialRequirement = vc.DCQLCredentialRequirement

// parsePresentedCredential parses a presented credential with the handler
// for its declared format, so a malformed credential is refused with that
// format's own error rather than whichever format was tried last. Without a
// declared format, the registry detects one.
func parsePresentedCredential(registry *vc.CredentialFormatRegistry, declaredFormat, rawCredential string) (*vc.ParsedCredential, error) {
	declaredFormat = strings.TrimSpace(declaredFormat)
	if declaredFormat == "" {
		parsed, err := registry.ParseAnyCredential(rawCredential)
		if err != nil {
			return nil, newVerifierPolicyError("credential_malformed", "presented credential parse failed", err)
		}
		return parsed, nil
	}
	handler, ok := registry.Lookup(declaredFormat)
	if !ok {
		return nil, newVerifierPolicyError("credential_format_mismatch", "presented credential format is unsupported", nil)
	}
	parsed, err := handler.ParseCredential(rawCredential)
	if err == nil {
		return parsed, nil
	}
	if other, otherErr := registry.ParseAnyCredential(rawCredential); otherErr == nil && strings.TrimSpace(other.Format) != declaredFormat {
		return nil, newVerifierPolicyError("credential_format_mismatch", "presented credential format does not match actual credential format", nil)
	}
	return nil, newVerifierPolicyError("credential_malformed", fmt.Sprintf("presented %s credential parse failed", declaredFormat), err)
}

// validatePresentedCredentials validates the issuer of each presented
// credential and checks the presented credentials against the DCQL query of
// the request. An mso_mdoc document arrives with its issuer already validated
// by the DeviceResponse check; the other formats are validated here.
func (p *Plugin) validatePresentedCredentials(
	session *requestSession,
	presentedCredentials []presentedCredentialEnvelope,
	presentedMdocs []verifiedMdocPresentation,
) ([]models.OID4VPCredentialEvidence, error) {
	registry := vc.DefaultCredentialFormatRegistry()
	evidenceSet := make([]models.OID4VPCredentialEvidence, 0, len(presentedCredentials)+len(presentedMdocs))
	evidenceQueryIDs := make([]string, 0, len(presentedCredentials)+len(presentedMdocs))
	for _, presented := range presentedCredentials {
		rawCredential := strings.TrimSpace(presented.Credential)
		if rawCredential == "" {
			continue
		}

		parsedCredential, err := parsePresentedCredential(registry, presented.Format, rawCredential)
		if err != nil {
			return nil, err
		}
		credentialFormat := firstNonEmpty(strings.TrimSpace(presented.Format), strings.TrimSpace(parsedCredential.Format))
		if credentialFormat == "" {
			credentialFormat = strings.TrimSpace(parsedCredential.Format)
		}
		if strings.TrimSpace(presented.Format) != "" && strings.TrimSpace(parsedCredential.Format) != "" && strings.TrimSpace(presented.Format) != strings.TrimSpace(parsedCredential.Format) {
			return nil, newVerifierPolicyError("credential_format_mismatch", "presented credential format does not match actual credential format", nil)
		}
		// A W3C credential is bound to its holder by credentialSubject.id:
		// the presentation is accepted only when the DID that signed it is
		// the one the issuer named as the subject. An SD-JWT VC is bound by
		// its cnf claim instead, which the Key Binding JWT check enforces.
		if vc.IsW3CCredentialFormat(credentialFormat) {
			holder := strings.TrimSpace(presented.Holder)
			if holder == "" {
				return nil, newVerifierPolicyError("holder_binding_mismatch", "presentation holder is missing", nil)
			}
			credentialSubject := strings.TrimSpace(parsedCredential.Subject)
			if credentialSubject == "" {
				return nil, newVerifierPolicyError("credential_subject_mismatch", "presented credential names no credentialSubject.id, so it is not bound to the holder of the presentation", nil)
			}
			if credentialSubject != holder {
				return nil, newVerifierPolicyError("credential_subject_mismatch", "presented credential subject is not the holder that signed the presentation", nil)
			}
		}

		credentialEvidence, err := vc.BuildCredentialEvidence(rawCredential, vc.LifecycleStagePresented)
		if err != nil {
			return nil, newVerifierPolicyError("credential_malformed", "presented credential evidence could not be derived", err)
		}

		formatHandler, ok := registry.Lookup(credentialFormat)
		if !ok {
			return nil, newVerifierPolicyError("credential_format_mismatch", "presented credential format is unsupported", nil)
		}
		// The issuer's verification key comes from the verifier's own trust
		// configuration, never from anything the issuer kept about the
		// credential (issuer_trust.go).
		issuerKeys, issuer, err := p.trustedIssuerKeys(credentialFormat, rawCredential, parsedCredential)
		if err != nil {
			return nil, err
		}
		// Any non-Verified status carries a non-nil error (see
		// vc.IssuerTrustStatus), so both a checked failure and an
		// unevaluated signature refuse the presentation. This path verifies
		// a *presented* credential, so unlike the decode endpoint it has no
		// use for a lenient "unevaluated but shown anyway" outcome.
		if trustStatus, err := formatHandler.ValidateIssuerSignature(vc.CredentialValidationInput{
			Credential:       rawCredential,
			ParsedCredential: parsedCredential,
			IssuerKeys:       issuerKeys,
		}); err != nil {
			return nil, newVerifierPolicyError("credential_signature_invalid", fmt.Sprintf("presented credential signature validation failed (issuer_trust=%s)", trustStatus), err)
		}
		if credentialFormat == credentialFormatDCSdJWT {
			envelope, err := vc.ParseSDJWTEnvelope(rawCredential)
			if err != nil {
				return nil, newVerifierPolicyError("credential_malformed", "presented SD-JWT could not be parsed for status validation", err)
			}
			issuerToken, err := crypto.DecodeTokenWithoutValidation(envelope.IssuerSignedJWT)
			if err != nil {
				return nil, newVerifierPolicyError("credential_malformed", "presented SD-JWT issuer token could not be decoded", err)
			}
			if statusClaim, present := issuerToken.Payload["status"]; present {
				// Token Status List §8.3: referenced-token validation (signature
				// above) MUST precede status-list fetch and evaluation.
				if err := p.validateSDJWTCredentialStatus(statusClaim, issuerKeys); err != nil {
					return nil, newVerifierPolicyError("credential_status_invalid", "presented credential status validation failed", err)
				}
			}
		}
		if !parsedCredential.ExpiresAt.IsZero() && !parsedCredential.ExpiresAt.After(time.Now().UTC()) {
			return nil, newVerifierPolicyError("credential_expired", "presented credential expired", nil)
		}

		evidence := models.OID4VPCredentialEvidence{
			Subject:            strings.TrimSpace(presented.Holder),
			Format:             credentialFormat,
			VCT:                strings.TrimSpace(parsedCredential.VCT),
			Doctype:            strings.TrimSpace(parsedCredential.Doctype),
			CredentialTypes:    dedupeStrings(parsedCredential.CredentialTypes),
			ExpandedTypes:      dedupeStrings(parsedCredential.ExpandedTypes),
			Issuer:             issuer,
			RequiredClaimPaths: nil,
			DisclosedClaims:    credentialEvidence.DisclosedClaims,
			FullClaims:         credentialEvidence.FullClaims,
		}
		evidenceSet = append(evidenceSet, evidence)
		evidenceQueryIDs = append(evidenceQueryIDs, strings.TrimSpace(presented.QueryID))
	}
	// mdocEvidence holds, by evidence index, the view a Credential Query is
	// matched against for an mso_mdoc document.
	mdocEvidence := make(map[int]vc.MdocCredentialEvidence, len(presentedMdocs))
	for _, presented := range presentedMdocs {
		evidence, matchable := mdocCredentialEvidence(presented.Document)
		mdocEvidence[len(evidenceSet)] = matchable
		evidenceSet = append(evidenceSet, evidence)
		evidenceQueryIDs = append(evidenceQueryIDs, strings.TrimSpace(presented.DCQLID))
	}
	if len(evidenceSet) == 0 {
		return nil, newVerifierPolicyError("credential_missing", "presented credential is missing", nil)
	}

	var dcqlQuery vc.DCQLQuery
	if session != nil {
		dcqlQuery = vc.ParseDCQLQuery(session.DCQLQuery)
	}
	requirements := dcqlQuery.Credentials
	// referencedByCredentialSets is nil when the query has no credential_sets
	// (OID4VP 1.0 Section 6.2), so every requirement below is unconditionally
	// required exactly as it was before credential_sets support existed --
	// this is the backward-compatibility bar for this loop.
	referencedByCredentialSets := vc.CredentialIDsReferencedByCredentialSets(dcqlQuery)
	matchedRequirementIDs := make(map[string]bool, len(requirements))
	for _, requirement := range requirements {
		matched := false
		failureCode := "dcql_format_mismatch"
		failureMessage := "presented credential does not satisfy requested dcql constraints"
		for idx := range evidenceSet {
			// A Presentation answers the Credential Query whose id it is
			// keyed under (OID4VP 1.0 Section 8.1), and no other.
			if evidenceQueryIDs[idx] != "" && evidenceQueryIDs[idx] != strings.TrimSpace(requirement.ID) {
				continue
			}
			var ok bool
			var code, message string
			if mdocView, isMdoc := mdocEvidence[idx]; isMdoc {
				ok, code, message = vc.RequirementMatchesMdoc(requirement, mdocView)
				if ok {
					evidenceSet[idx].RequiredClaimPaths = mergeMdocClaimPaths(evidenceSet[idx].RequiredClaimPaths, requirement.RequiredClaimPathSegments)
				}
			} else {
				ok, code, message = requirementMatchesEvidence(requirement, evidenceSet[idx])
				if ok {
					evidenceSet[idx].RequiredClaimPaths = mergeClaimPaths(evidenceSet[idx].RequiredClaimPaths, requirement.RequiredClaimPaths)
				}
			}
			if ok {
				matched = true
				break
			}
			if strings.TrimSpace(code) != "" {
				failureCode = code
			}
			if strings.TrimSpace(message) != "" {
				failureMessage = message
			}
		}
		if matched {
			if id := strings.TrimSpace(requirement.ID); id != "" {
				matchedRequirementIDs[id] = true
			}
			continue
		}
		// A requirement referenced by a credential_sets option is only
		// required as part of satisfying that option (Section 6.4.2: with
		// credential_sets present, the Wallet returns presentations for the
		// required Credential Set Queries' options, not unconditionally every
		// entry in `credentials`); its failure to match is adjudicated below
		// by vc.EvaluateCredentialSets, not here.
		if !referencedByCredentialSets[strings.TrimSpace(requirement.ID)] {
			return nil, newVerifierPolicyError(failureCode, failureMessage, nil)
		}
	}
	if satisfied, unsatisfiedSets := vc.EvaluateCredentialSets(dcqlQuery, matchedRequirementIDs); !satisfied {
		return nil, newVerifierPolicyError("dcql_credential_set_unsatisfied", fmt.Sprintf("presented credentials do not satisfy required dcql credential_sets %v", unsatisfiedSets), nil)
	}

	return evidenceSet, nil
}

func extractProofObjectsOID4VP(raw interface{}) ([]map[string]interface{}, error) {
	switch typed := raw.(type) {
	case map[string]interface{}:
		return []map[string]interface{}{typed}, nil
	case []interface{}:
		proofs := make([]map[string]interface{}, 0, len(typed))
		for _, item := range typed {
			proofMap, ok := item.(map[string]interface{})
			if ok {
				proofs = append(proofs, proofMap)
			}
		}
		return proofs, nil
	case nil:
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported proof type %T", raw)
	}
}

func proofVerificationMethodID(raw interface{}) string {
	switch typed := raw.(type) {
	case string:
		return strings.TrimSpace(typed)
	case map[string]interface{}:
		return strings.TrimSpace(asString(typed["id"]))
	default:
		return ""
	}
}

func verificationMethodBoundToHolder(methodID string, holder string) bool {
	normalizedMethodID := strings.TrimSpace(methodID)
	normalizedHolder := strings.TrimSpace(holder)
	if normalizedMethodID == "" || normalizedHolder == "" {
		return false
	}
	return normalizedMethodID == normalizedHolder || strings.HasPrefix(normalizedMethodID, normalizedHolder+"#")
}

func requirementMatchesEvidence(requirement dcqlCredentialRequirement, evidence models.OID4VPCredentialEvidence) (bool, string, string) {
	return vc.RequirementMatchesEvidence(requirement, vc.DCQLCredentialEvidence{
		Format:          evidence.Format,
		VCT:             evidence.VCT,
		Doctype:         evidence.Doctype,
		CredentialTypes: evidence.CredentialTypes,
		ExpandedTypes:   evidence.ExpandedTypes,
		FullClaims:      evidence.FullClaims,
	})
}

func mergeClaimPaths(existing []string, additions []string) []string {
	if len(additions) == 0 {
		return existing
	}
	seen := make(map[string]struct{}, len(existing)+len(additions))
	merged := make([]string, 0, len(existing)+len(additions))
	for _, item := range existing {
		normalized := strings.TrimSpace(item)
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		merged = append(merged, normalized)
	}
	for _, item := range additions {
		normalized := strings.TrimSpace(item)
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		merged = append(merged, normalized)
	}
	sort.Strings(merged)
	return merged
}

func dedupeStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		normalized := strings.TrimSpace(value)
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	return result
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if normalized := strings.TrimSpace(value); normalized != "" {
			return normalized
		}
	}
	return ""
}

type verifierPolicyError struct {
	Code    string
	Message string
	Cause   error
}

func (e *verifierPolicyError) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Cause)
	}
	return e.Message
}

func (e *verifierPolicyError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func newVerifierPolicyError(code string, message string, cause error) error {
	return &verifierPolicyError{
		Code:    strings.TrimSpace(code),
		Message: strings.TrimSpace(message),
		Cause:   cause,
	}
}

func asVerifierPolicyError(err error) (*verifierPolicyError, bool) {
	var policyErr *verifierPolicyError
	if errors.As(err, &policyErr) {
		return policyErr, true
	}
	return nil, false
}

func addPresentedCredentialPolicyError(result *models.OID4VPVerificationResult, err error) {
	if policyErr, ok := asVerifierPolicyError(err); ok {
		addPolicyReason(result, policyErr.Code, policyErr.Error())
		return
	}
	addPolicyReason(result, "credential_validation_failed", err.Error())
}

func addPolicyReason(result *models.OID4VPVerificationResult, code string, message string) {
	if result == nil {
		return
	}
	normalizedCode := strings.TrimSpace(code)
	normalizedMessage := strings.TrimSpace(message)
	if normalizedCode == "" || normalizedMessage == "" {
		return
	}
	for idx := range result.Policy.ReasonCodes {
		if result.Policy.ReasonCodes[idx] == normalizedCode {
			return
		}
	}
	result.Policy.ReasonCodes = append(result.Policy.ReasonCodes, normalizedCode)
	result.Policy.Reasons = append(result.Policy.Reasons, normalizedMessage)
}

func containsPolicyCode(result *models.OID4VPVerificationResult, code string) bool {
	if result == nil {
		return false
	}
	for _, rc := range result.Policy.ReasonCodes {
		if rc == code {
			return true
		}
	}
	return false
}

func finalizePolicyDecision(result *models.OID4VPVerificationResult) {
	if result == nil {
		return
	}
	if len(result.Policy.ReasonCodes) == 0 || len(result.Policy.Reasons) == 0 {
		result.Policy.Code = "verification_failed"
		result.Policy.Message = "Presentation failed verifier policy checks"
		return
	}
	result.Policy.Code = result.Policy.ReasonCodes[0]
	result.Policy.Message = "Presentation denied: " + result.Policy.Reasons[0]
}

func credentialVerificationKeyFromJWK(jwk crypto.JWK) (interface{}, string, error) {
	switch strings.ToUpper(strings.TrimSpace(jwk.Kty)) {
	case "RSA":
		key, err := crypto.ParseRSAPublicKeyFromJWK(jwk)
		if err != nil {
			return nil, "", fmt.Errorf("parse issuer rsa jwk: %w", err)
		}
		return key, "RS", nil
	case "EC":
		key, err := crypto.ParseECPublicKeyFromJWK(jwk)
		if err != nil {
			return nil, "", fmt.Errorf("parse issuer ec jwk: %w", err)
		}
		return key, "ES", nil
	default:
		return nil, "", fmt.Errorf("unsupported issuer jwk kty %q", jwk.Kty)
	}
}

func parseWalletResponsePayload(r *http.Request) (*walletResponsePayload, error) {
	contentType := r.Header.Get("Content-Type")
	if strings.HasPrefix(contentType, "application/json") {
		var payload walletResponsePayload
		if err := jsonDecode(r, &payload); err != nil {
			return nil, err
		}
		return &payload, nil
	}
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("invalid response payload")
	}
	return &walletResponsePayload{
		State:            strings.TrimSpace(r.FormValue("state")),
		VPToken:          strings.TrimSpace(r.FormValue("vp_token")),
		Response:         strings.TrimSpace(r.FormValue("response")),
		Error:            r.FormValue("error"),
		ErrorDescription: r.FormValue("error_description"),
		ErrorURI:         r.FormValue("error_uri"),
	}, nil
}

func audienceIncludes(rawAudience interface{}, expected string) bool {
	expected = strings.TrimSpace(expected)
	if expected == "" {
		return false
	}
	switch value := rawAudience.(type) {
	case string:
		return strings.TrimSpace(value) == expected
	case []interface{}:
		for _, candidate := range value {
			if candidateString, ok := candidate.(string); ok && strings.TrimSpace(candidateString) == expected {
				return true
			}
		}
	}
	return false
}

func asString(raw interface{}) string {
	if raw == nil {
		return ""
	}
	switch typed := raw.(type) {
	case string:
		return typed
	case json.Number:
		return typed.String()
	case fmt.Stringer:
		return typed.String()
	default:
		return ""
	}
}

func jsonDecode(r *http.Request, target interface{}) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	err := decoder.Decode(target)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}
