package oidc

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
)

// getSessionFromRequest extracts the session ID from request headers or query params
func (p *Plugin) getSessionFromRequest(r *http.Request) string {
	if sessionID := r.Header.Get("X-Looking-Glass-Session"); sessionID != "" {
		return sessionID
	}
	return r.URL.Query().Get("lg_session")
}

// emitEvent emits an event to the Looking Glass session if active
func (p *Plugin) emitEvent(sessionID string, eventType lookingglass.EventType, title string, data map[string]interface{}, annotations ...lookingglass.Annotation) {
	if p.lookingGlass == nil || sessionID == "" {
		return
	}
	broadcaster := p.lookingGlass.NewEventBroadcaster(sessionID)
	broadcaster.Emit(eventType, title, data, annotations...)
}

// handleAuthorize handles OIDC authorization requests.
//
// Request validation follows RFC 6749 Section 4.1.2.1 ordering strictly:
//  1. client_id and redirect_uri are validated first; errors here are shown to
//     the user agent and never redirected.
//  2. response_type and response_mode are resolved so a response channel exists.
//  3. every other request error is delivered by redirecting to the validated
//     redirect_uri with error and state, in that channel.
//
// Interaction (login page versus silent session reuse) is then decided per
// OpenID Connect Core 1.0 Section 3.1.2.1 using prompt and max_age.
func (p *Plugin) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	// The authorization endpoint MUST support both HTTP GET and POST (OIDC Core
	// 1.0 Section 3.1.2.1). r.Form merges the URL query and any form-encoded
	// body, so a single handler serves both methods; for GET it is exactly the
	// query parameters.
	if err := r.ParseForm(); err != nil {
		p.writeAuthorizationErrorPage(w, http.StatusBadRequest, "invalid_request", "Invalid request encoding")
		return
	}
	query := withoutInternalParameters(r.Form)
	sessionID := p.getSessionFromRequest(r)
	if p.rejectUnsupportedResponseMode(w, sessionID, query.Get("response_mode")) {
		return
	}
	// Only a request_uri the pushed authorization request endpoint issued
	// brings the server's own parameters with it. A Request Object is the
	// client's, so the same names in it are dropped after the merge.
	pushed := strings.HasPrefix(strings.TrimSpace(query.Get("request_uri")), pushedRequestURIPrefix)

	// Dynamic OPs MUST support Request Objects by reference (OIDC Core §15.2).
	if merged, errCode, errDesc := p.applyRequestURI(query); errCode != "" {
		// client_id/redirect_uri may still be usable for error delivery.
		clientID := query.Get("client_id")
		redirectURI := query.Get("redirect_uri")
		state := query.Get("state")
		responseType := query.Get("response_type")
		if clientID != "" && redirectURI != "" {
			if normalized, err := p.mockIdP.NormalizeRedirectURI(clientID, redirectURI); err == nil {
				mode := defaultResponseMode(responseType)
				if responseType == "" {
					mode = errorResponseModeForMissingType(query.Get("response_mode"))
				} else if m, ec, _ := resolveResponseMode(responseType, query.Get("response_mode")); ec == "" {
					mode = m
				}
				earlyIss := p.authorizationResponseIssuer(query.Get("scope"), query.Get("_ps_issuer_state"), nil)
				p.redirectAuthError(w, r, normalized, responseType, mode, state, errCode, errDesc, earlyIss)
				return
			}
		}
		if errCode == "request_uri_not_supported" || errCode == "request_not_supported" {
			p.writeAuthorizationErrorPage(w, http.StatusBadRequest, errCode, errDesc)
			return
		}
		p.writeAuthorizationErrorPage(w, http.StatusBadRequest, errCode, errDesc)
		return
	} else {
		query = merged
		if !pushed {
			query = withoutInternalParameters(merged)
		}
	}
	// A Request Object can carry response_mode too.
	if p.rejectUnsupportedResponseMode(w, sessionID, query.Get("response_mode")) {
		return
	}

	responseType := query.Get("response_type")
	clientID := query.Get("client_id")
	redirectURI := query.Get("redirect_uri")
	scope := query.Get("scope")
	state := query.Get("state")
	nonce := query.Get("nonce")
	codeChallenge := query.Get("code_challenge")
	codeChallengeMethod := query.Get("code_challenge_method")
	prompt := query.Get("prompt")
	maxAgeRaw := query.Get("max_age")
	responseModeRaw := query.Get("response_mode")
	claimsParam := query.Get("claims")
	loginHint := query.Get("login_hint")
	idTokenHint := query.Get("id_token_hint")
	authorizationDetailsParam := query.Get("authorization_details")

	// Emit OIDC authorization request
	p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "OIDC Authentication Request", map[string]interface{}{
		"step":                   1,
		"from":                   "Client",
		"to":                     "OpenID Provider",
		"response_type":          responseType,
		"response_mode":          responseModeRaw,
		"client_id":              clientID,
		"redirect_uri":           redirectURI,
		"scope":                  scope,
		"scopes":                 strings.Fields(scope),
		"state":                  state,
		"state_present":          state != "",
		"nonce":                  nonce,
		"nonce_present":          nonce != "",
		"prompt":                 prompt,
		"max_age":                maxAgeRaw,
		"code_challenge":         codeChallenge,
		"code_challenge_present": codeChallenge != "",
		"code_challenge_method":  codeChallengeMethod,
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "OpenID Connect Authentication",
		Description: "OIDC extends OAuth 2.0 with identity verification. The openid scope is required.",
		Reference:   "OpenID Connect Core 1.0 Section 3.1.2",
	})

	// Step 1 (RFC 6749 Section 4.1.2.1): client_id and redirect_uri are
	// validated BEFORE anything else, and their errors are never redirected.
	if clientID == "" {
		p.writeAuthorizationErrorPage(w, http.StatusBadRequest, "invalid_request", "client_id is required")
		return
	}
	client, exists := p.mockIdP.GetClient(clientID)
	if !exists {
		p.writeAuthorizationErrorPage(w, http.StatusBadRequest, "invalid_client", "Unknown client")
		return
	}
	normalizedRedirectURI, err := p.mockIdP.NormalizeRedirectURI(clientID, redirectURI)
	if err != nil {
		p.writeAuthorizationErrorPage(w, http.StatusBadRequest, "invalid_request", "Invalid redirect_uri")
		return
	}
	redirectURI = normalizedRedirectURI

	// RFC 9126 Section 5: the OID4VCI authorization server advertises
	// require_pushed_authorization_requests=true, so every OID4VCI
	// authorization request must arrive through the issuer's PAR endpoint.
	// Ordinary OIDC requests remain available on this shared endpoint.
	isOID4VCIRequest := strings.TrimSpace(query.Get("authorization_details")) != "" ||
		strings.TrimSpace(query.Get("_ps_credential_configuration_ids")) != "" ||
		strings.TrimSpace(query.Get("_ps_authorization_details_used")) == "true"
	if !isOID4VCIRequest {
		for _, scopeValue := range strings.Fields(query.Get("scope")) {
			if strings.HasPrefix(scopeValue, "vc:") {
				isOID4VCIRequest = true
				break
			}
		}
	}
	// RFC 9207: iss must match the AS issuer the client discovered. OID4VCI
	// clients discover .../oid4vci; OIDC clients discover the OP issuer.
	responseIss := p.authorizationResponseIssuer(scope, query.Get("_ps_issuer_state"), nil)
	if isOID4VCIRequest {
		responseIss = strings.TrimRight(p.baseURL, "/") + "/oid4vci"
	}
	if isOID4VCIRequest && strings.TrimSpace(query.Get("_ps_par_request_uri")) == "" {
		p.redirectAuthError(w, r, redirectURI, responseType, defaultResponseMode(responseType), state,
			"invalid_request", "pushed authorization requests are required for OID4VCI", responseIss)
		return
	}

	// OAuth 2.0 Form Post Response Mode Section 2: "The action attribute of
	// the form MUST be the Client's Redirection URI." A user agent sends an
	// HTTP POST only to an http or https URI, so the response cannot be
	// posted to a native Client's private-use URI scheme. That request is
	// refused in the channel its response type defaults to, never rendered
	// as a form.
	if responseModeRaw == "form_post" && !isHTTPRedirectionURI(redirectURI) {
		p.redirectAuthError(w, r, redirectURI, responseType, defaultResponseMode(responseType), state,
			"invalid_request", "response_mode=form_post needs an http or https redirect_uri", responseIss)
		return
	}

	// Step 2: response_type must be recognised before a channel can be chosen.
	validResponseTypes := map[string]bool{
		"code":                true,
		"token":               true,
		"id_token":            true,
		"id_token token":      true,
		"token id_token":      true,
		"code id_token":       true,
		"code token":          true,
		"code id_token token": true,
		"code token id_token": true,
	}
	if !validResponseTypes[responseType] {
		// response_type is missing or unrecognised, so no per-response-type
		// default channel applies. The requested response_mode still governs how
		// the response is returned (OAuth 2.0 Multiple Response Type Encoding
		// Section 2), so an explicitly requested form_post or fragment is
		// honoured for the error; otherwise it goes in the query default (RFC
		// 6749), which is safe because an error response carries no token.
		mode := errorResponseModeForMissingType(responseModeRaw)
		p.redirectAuthError(w, r, redirectURI, "", mode, state,
			"unsupported_response_type", "Unsupported response_type", responseIss)
		return
	}

	// Resolve response_mode now that response_type is known (Phase 2e).
	responseMode, rmErrCode, rmErrDesc := resolveResponseMode(responseType, responseModeRaw)
	if rmErrCode != "" {
		p.redirectAuthError(w, r, redirectURI, responseType, defaultResponseMode(responseType), state, rmErrCode, rmErrDesc, responseIss)
		return
	}

	// Step 3: every remaining request error redirects to redirect_uri.

	// RFC 8707 Section 2.1: a "resource" parameter names the protected
	// resource the grant is for. An OID4VCI request is for the Credential
	// Issuer and is authorized by its own authorization server, so only an
	// OpenID Connect request is checked against the OP's one resource.
	if !isOID4VCIRequest {
		if description := p.resourceIndicatorError(query["resource"]); description != "" {
			p.emitTargetRejected(sessionID, "/oidc/authorize", query["resource"], description)
			p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state, "invalid_target", description, responseIss)
			return
		}
	}

	// request (by value) remains unsupported. request_uri is handled by
	// applyRequestURI above when Dynamic Registration is enabled (OIDC Core §15.2).
	if rawRequestObject := query.Get("request"); rawRequestObject != "" {
		// The OP does not support request objects and rejects them with
		// request_not_supported (OIDC Core 1.0 Section 6.2). The rejection is an
		// authorization error response, so it MUST be delivered to redirect_uri
		// using the client's requested response_mode and echo state (RFC 6749
		// Section 4.1.2.1). For a by-value request object the requested
		// response_mode and state are carried inside the JWT, not at top level,
		// so they are read from it (signature not verified, no other claim used)
		// purely to deliver the rejection in the correct channel.
		rejMode, rejState := responseMode, state
		if objMode, objState := requestObjectResponseHints(rawRequestObject); objMode != "" || objState != "" {
			if objMode != "" {
				if m, ec, _ := resolveResponseMode(responseType, objMode); ec == "" {
					rejMode = m
				}
			}
			if objState != "" {
				rejState = objState
			}
		}
		p.redirectAuthError(w, r, redirectURI, responseType, rejMode, rejState,
			"request_not_supported", "The request parameter is not supported (OIDC Core 1.0 Section 6.2.1)", responseIss)
		return
	}

	// The claims request parameter (OIDC Core 1.0 Section 5.5) is supported and
	// advertised via claims_parameter_supported. Its value MUST be a JSON object;
	// a malformed value is rejected as invalid_request rather than ignored.
	requestedClaimSet, claimsErr := parseClaimsParameter(claimsParam)
	if claimsErr != nil {
		p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state,
			"invalid_request", "The claims parameter is not a valid JSON object (OIDC Core 1.0 Section 5.5)", responseIss)
		return
	}

	credentialConfigurationIDs, err := parseOID4VCIAuthorizationDetails(
		authorizationDetailsParam,
		strings.TrimRight(p.baseURL, "/")+"/oid4vci",
	)
	if err != nil {
		p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state,
			"invalid_authorization_details", err.Error(), responseIss)
		return
	}
	authorizationDetailsUsed := strings.TrimSpace(query.Get("_ps_authorization_details_used")) == "true" ||
		strings.TrimSpace(authorizationDetailsParam) != ""
	if len(credentialConfigurationIDs) == 0 {
		credentialConfigurationIDs, err = parsePushedCredentialConfigurationIDs(query.Get("_ps_credential_configuration_ids"))
		if err != nil {
			p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state,
				"invalid_request", err.Error(), responseIss)
			return
		}
	}

	// The shared endpoint serves both OIDC authentication requests and
	// OID4VCI OAuth authorization requests. Only the former requires openid.
	if len(credentialConfigurationIDs) == 0 && !containsScope(scope, "openid") {
		p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state,
			"invalid_scope", "openid scope is required for OIDC", responseIss)
		return
	}

	// nonce is REQUIRED when response_type includes id_token (OIDC Core 1.0
	// Section 3.2.2.1).
	if strings.Contains(responseType, "id_token") && nonce == "" {
		p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state,
			"invalid_request", "nonce is REQUIRED when response_type includes id_token (OIDC Core 1.0 Section 3.2.2.1)", responseIss)
		return
	}

	// prompt syntax (OIDC Core 1.0 Section 3.1.2.1).
	prompts := promptValues(prompt)
	if code, desc := validatePrompt(prompts); code != "" {
		p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state, code, desc, responseIss)
		return
	}

	// max_age syntax (OIDC Core 1.0 Section 3.1.2.1).
	maxAge, maxAgePresent, maxAgeErr := parseMaxAge(maxAgeRaw)
	if maxAgeErr != "" {
		p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state, "invalid_request", maxAgeErr, responseIss)
		return
	}

	// OpenID Connect Dynamic Client Registration 1.0 Section 2,
	// default_max_age: "Specifies that the End-User MUST be actively
	// authenticated if the End-User was authenticated longer ago than the
	// specified number of seconds. The max_age request parameter overrides
	// this default value."
	if !maxAgePresent && client.DefaultMaxAge != nil {
		maxAge, maxAgePresent = int(*client.DefaultMaxAge), true
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityInfo, "default_max_age Applied", map[string]interface{}{
			"client_id":       clientID,
			"default_max_age": *client.DefaultMaxAge,
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeRFCReference,
			Title:       "Default Maximum Authentication Age",
			Description: "The request carries no max_age, so the default_max_age the Client registered bounds how long ago the End-User may have been authenticated.",
			Reference:   "OpenID Connect Dynamic Client Registration 1.0 Section 2",
		})
	}

	// id_token_hint (OIDC Core 1.0 Section 3.1.2.2): "When an id_token_hint is
	// present, the OP MUST validate that it was the issuer of the ID Token."
	if idTokenHint != "" {
		if _, hintErr := p.parseIDTokenHint(idTokenHint); hintErr != nil {
			p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "id_token_hint Refused", map[string]interface{}{
				"error":         "invalid_request",
				"reason":        hintErr.Error(),
				"id_token_hint": idTokenHint,
				"issuer":        p.mockIdP.GetIssuer(),
			}, lookingglass.Annotation{
				Type:        lookingglass.AnnotationTypeSecurityHint,
				Title:       "The OP Accepts Only Its Own ID Tokens As A Hint",
				Description: `"When an id_token_hint is present, the OP MUST validate that it was the issuer of the ID Token. The OP SHOULD accept ID Tokens when the RP identified by the ID Token has a current session or had a recent session at the OP, even when the exp time has passed."`,
				Severity:    "warning",
				Reference:   "OpenID Connect Core 1.0 Section 3.1.2.2",
			})
			p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state,
				"invalid_request", "id_token_hint is not an ID Token this OpenID Provider issued: "+hintErr.Error(), responseIss)
			return
		}
	}

	// acr requested as an Essential Claim with specific values (OIDC Core 1.0
	// Section 5.5.1.1): "the Authorization Server MUST return an acr Claim
	// Value that matches one of the requested values. [...] If this is an
	// Essential Claim and the requirement cannot be met, then the
	// Authorization Server MUST treat that outcome as a failed authentication
	// attempt." The OP performs one Authentication Context Class, so a request
	// that excludes it cannot be met by any login and is refused before one.
	// Section 3.1.2.6: "If the End-User denies the request or the End-User
	// authentication fails, the OP (Authorization Server) informs the RP
	// (Client) by using the Error Response parameters defined in Section
	// 4.1.2.1 of OAuth 2.0".
	if essentialACRUnmet(requestedClaimSet) {
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Essential acr Cannot Be Met", map[string]interface{}{
			"error":                "access_denied",
			"claims":               claimsParam,
			"acr_values_supported": []string{acrSingleFactorLogin},
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeSecurityHint,
			Title:       "An Essential acr The OP Cannot Satisfy Fails The Authentication",
			Description: `"If this is an Essential Claim and the requirement cannot be met, then the Authorization Server MUST treat that outcome as a failed authentication attempt."`,
			Severity:    "warning",
			Reference:   "OpenID Connect Core 1.0 Section 5.5.1.1",
		})
		p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state,
			"access_denied", "The acr Claim is requested as Essential with values this OpenID Provider cannot satisfy (OIDC Core 1.0 Section 5.5.1.1)", responseIss)
		return
	}

	// PKCE enforcement for public clients (Phase 2f). A public client that asks
	// for an authorization code MUST supply a code_challenge (RFC 7636 Section
	// 4.4.1, OAuth 2.0 Security BCP Section 2.1.1).
	if client.Public && strings.Contains(responseType, "code") && codeChallenge == "" {
		p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state,
			"invalid_request", "code_challenge is required for public clients (PKCE, RFC 7636 Section 4.4.1)", responseIss)
		return
	}
	// S256 is the only supported transformation. A code_challenge with any
	// other code_challenge_method, or with none (which RFC 7636 Section 4.3
	// defines as plain), is refused with invalid_request (Section 4.4.1).
	if codeChallenge != "" {
		if description := mockidp.PKCEMethodError(codeChallengeMethod); description != "" {
			p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Unsupported PKCE Transformation", map[string]interface{}{
				"error":                         "invalid_request",
				"code_challenge_method":         codeChallengeMethod,
				"code_challenge_method_present": query.Has("code_challenge_method"),
				"supported":                     codeChallengeMethodsSupported,
			}, lookingglass.Annotation{
				Type:        lookingglass.AnnotationTypeSecurityHint,
				Title:       "PKCE Transformation Not Supported",
				Description: `"If the server supporting PKCE does not support the requested transformation, the authorization endpoint MUST return the authorization error response with "error" value set to "invalid_request"." This server supports S256 only. A code_challenge with no code_challenge_method requests plain.`,
				Severity:    "warning",
				Reference:   "RFC 7636 Section 4.4.1",
			})
			p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state,
				"invalid_request", description, responseIss)
			return
		}
	}

	// Enforce registered response_types for dynamically registered clients
	// (OIDC Dynamic Client Registration 1.0 Section 2).
	if len(client.ResponseTypes) > 0 {
		allowed := false
		canonicalRT, ok := canonicalizeResponseType(responseType)
		if !ok {
			canonicalRT = responseType
		}
		for _, registered := range client.ResponseTypes {
			if registered == canonicalRT || registered == responseType {
				allowed = true
				break
			}
		}
		if !allowed {
			p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state,
				"unauthorized_client", "response_type is not registered for this client", responseIss)
			return
		}
	}

	params := authParams{
		ClientID:                   clientID,
		RedirectURI:                redirectURI,
		Scope:                      scope,
		State:                      state,
		Nonce:                      nonce,
		CodeChallenge:              codeChallenge,
		CodeChallengeMethod:        codeChallengeMethod,
		ResponseType:               responseType,
		ResponseMode:               responseMode,
		Claims:                     claimsParam,
		IDTokenHint:                idTokenHint,
		LoginHint:                  loginHint,
		CredentialConfigurationIDs: credentialConfigurationIDs,
		AuthorizationDetailsUsed:   authorizationDetailsUsed,
		PARRequestURI:              query.Get("_ps_par_request_uri"),
		DPoPJKT:                    query.Get("_ps_dpop_jkt"),
		IssuerState:                query.Get("_ps_issuer_state"),
	}

	// An Authentication Request is granted only the scope values the OP
	// supports, and offline_access only with consent (OIDC Core 1.0 Sections
	// 3.1.2.1 and 11). OID4VCI authorization requests share this endpoint and
	// keep their scope: its values name Credential Configurations.
	if len(credentialConfigurationIDs) == 0 {
		requestedScope := scope
		var ignored []ignoredScope
		if scope, ignored = grantedScope(scope, prompts, responseType); len(ignored) > 0 {
			params.Scope = scope
			p.emitEvent(sessionID, lookingglass.EventTypeSecurityInfo, "Scope Values Ignored", map[string]interface{}{
				"requested_scope": requestedScope,
				"granted_scope":   scope,
				"ignored":         ignored,
				"prompt":          prompt,
				"response_type":   responseType,
			}, lookingglass.Annotation{
				Type:        lookingglass.AnnotationTypeExplanation,
				Title:       "Scope Values Ignored",
				Description: `"Scope values used that are not understood by an implementation SHOULD be ignored." (Section 3.1.2.1) The Authorization Server "MUST ignore the offline_access request unless the Client is using a response_type value that would result in an Authorization Code being returned", and ignores it too unless the prompt parameter contains consent (Section 11). The Token Response's scope member names what was granted.`,
				Reference:   "OIDC Core 1.0 Section 3.1.2.1",
			})
		}
	}

	// Interaction decision (OIDC Core 1.0 Section 3.1.2.1).
	session, hasSession := p.currentAuthSession(r)
	now := time.Now()
	needReauth := hasSession && reauthRequired(prompts, maxAge, maxAgePresent, session.CreatedAt, now)
	// A session of an End-User other than the one the request is for (an
	// id_token_hint, or a requested sub value) cannot answer it. Without
	// prompt=none the sign-in page is shown, so the End-User the request
	// names can log in as a result of it (OIDC Core 1.0 Section 3.1.2.2).
	sessionIsForRequest := hasSession && p.endUserMismatch(clientID, claimsParam, idTokenHint, session.UserID) == ""
	// prompt=select_account: "The Authorization Server SHOULD prompt the
	// End-User to select a user account." The sign-in page is where an
	// End-User chooses the account, so a request carrying it is never
	// completed from a session alone.
	selectAccount := containsValue(prompts, "select_account")

	if containsValue(prompts, "none") {
		// prompt=none MUST NOT display any UI. Without a usable session the OP
		// returns login_required to the client (OIDC Core 1.0 Section 3.1.2.6).
		if !hasSession || needReauth {
			p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "prompt=none login_required", map[string]interface{}{
				"prompt":       prompt,
				"has_session":  hasSession,
				"redirect_uri": redirectURI,
			})
			p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state,
				"login_required", "No End-User session is available for prompt=none", responseIss)
			return
		}
		p.issueAuthorizationResponse(w, r, sessionID, params, session.UserID, session.CreatedAt)
		return
	}

	// Reuse an existing session without an interactive login when the RP
	// explicitly bounded freshness with max_age and the session is recent
	// enough. A request with neither prompt nor max_age keeps the interactive
	// login so the authentication step stays visible (the OP MAY require fresh
	// authentication, OIDC Core 1.0 Section 3.1.2.1).
	//
	// FAPI2 SP Final §5.3.2.2 Note 3: PAR request_uri preloads must not
	// complete authorization. Never silent-SSO a PAR-backed request — a
	// leftover session cookie (or browser password-manager auto-submit on a
	// password form) must not finish the first visit before the suite's
	// intentional second visit.
	//
	// prompt=consent: "The Authorization Server SHOULD prompt the End-User for
	// consent before returning information to the Client." The sign-in page
	// names the client and the requested scopes and can be cancelled, so a
	// request carrying it is never completed from a session alone.
	parBacked := params.PARRequestURI != ""
	if hasSession && !needReauth && maxAgePresent && !parBacked && !containsValue(prompts, "consent") && !selectAccount && sessionIsForRequest {
		p.issueAuthorizationResponse(w, r, sessionID, params, session.UserID, session.CreatedAt)
		return
	}

	loginRequestID := p.storeLoginRequest(loginRequestInfo{
		ClientID:                   clientID,
		RedirectURI:                redirectURI,
		Scope:                      scope,
		State:                      state,
		Nonce:                      nonce,
		CodeChallenge:              codeChallenge,
		CodeChallengeMethod:        codeChallengeMethod,
		ResponseType:               responseType,
		ResponseMode:               responseMode,
		Claims:                     claimsParam,
		IDTokenHint:                idTokenHint,
		LoginHint:                  loginHint,
		CredentialConfigurationIDs: credentialConfigurationIDs,
		AuthorizationDetailsUsed:   authorizationDetailsUsed,
		PARRequestURI:              query.Get("_ps_par_request_uri"),
		DPoPJKT:                    query.Get("_ps_dpop_jkt"),
		IssuerState:                query.Get("_ps_issuer_state"),
	})

	p.endUserPages.WriteHeaders(w)

	// PAR + usable session: show a continue confirmation with no password
	// fields so preload visits and password managers cannot complete auth
	// without an explicit click (FAPI2 SP Final §5.3.2.2 Note 3).
	if parBacked && hasSession && !needReauth && !selectAccount && sessionIsForRequest {
		displayName := session.UserID
		if user, ok := p.mockIdP.GetUser(session.UserID); ok && user.Email != "" {
			displayName = user.Email
		}
		page := newEndUserPage(clientID, client, sessionID, loginRequestID, scope)
		page.DisplayName = displayName
		_ = endUserPageTemplates.ExecuteTemplate(w, "continue", page)
		return
	}

	page := newEndUserPage(clientID, client, sessionID, loginRequestID, scope)
	page.LoginHint = loginHint
	page.DemoUsers = p.mockIdP.GetDemoUserPresets()
	_ = endUserPageTemplates.ExecuteTemplate(w, "sign_in", page)
}

// containsScope reports whether scope (a space-delimited list) contains target
// as a whole token, avoiding substring false positives.
func containsScope(scope, target string) bool {
	for _, s := range strings.Fields(scope) {
		if s == target {
			return true
		}
	}
	return false
}

// handleAuthorizePost dispatches POST requests to the authorization endpoint.
//
// The authorization endpoint MUST accept authorization requests by both GET and
// POST (OIDC Core 1.0 Section 3.1.2.1). This OP also serves its interactive
// login form by POST to the same path. The two are distinguished by the
// login_request_id field, which only the login form carries: its presence means
// a credential submission (handleAuthorizeSubmit); its absence means a direct
// authorization request, handled identically to GET (handleAuthorize).
func (p *Plugin) handleAuthorizePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "Invalid form data")
		return
	}
	if r.PostForm.Get("login_request_id") != "" {
		p.handleAuthorizeSubmit(w, r)
		return
	}
	p.handleAuthorize(w, r)
}

// handleAuthorizeSubmit handles OIDC login form submission
func (p *Plugin) handleAuthorizeSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "Invalid form data")
		return
	}
	sessionID := p.getSessionFromRequest(r)

	// OpenID Connect Core 1.0 Section 3.1.2.3: "When interacting with the
	// End-User, the Authorization Server MUST employ appropriate measures
	// against Cross-Site Request Forgery and Clickjacking as, described in
	// Sections 10.12 and 10.13 of OAuth 2.0 [RFC6749]." The sign-in form is
	// posted by the page this server rendered, so a submission the browser
	// reports as coming from another origin is refused before anything in it
	// is read: no credentials are checked, no session is used and the login
	// request stays unredeemed.
	if err := p.endUserPages.CheckSubmission(r); err != nil {
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Sign-in Form Submission Refused", map[string]interface{}{
			"from":           "User Agent",
			"to":             "OpenID Provider",
			"status":         http.StatusForbidden,
			"sec_fetch_site": r.Header.Get("Sec-Fetch-Site"),
			"origin":         r.Header.Get("Origin"),
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeSecurityHint,
			Title:       "Cross-Site Request Forgery",
			Description: "The browser reports that the sign-in form was posted from another origin. The form is posted only by the page this server rendered, so the submission is refused and nothing in it is read.",
			Reference:   "OpenID Connect Core 1.0 Section 3.1.2.3; RFC 6749 Section 10.12",
		})
		writeOIDCError(w, http.StatusForbidden, "invalid_request", "The sign-in form was submitted from another origin")
		return
	}

	// Get form values
	email := r.FormValue("email")
	password := r.FormValue("password")
	loginRequestID := r.FormValue("login_request_id")
	if loginRequestID == "" {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "Missing login request")
		return
	}

	requestInfo, ok := p.getLoginRequest(loginRequestID)
	if !ok {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "Login request expired or invalid")
		return
	}

	clientID := requestInfo.ClientID
	redirectURI := requestInfo.RedirectURI
	scope := requestInfo.Scope
	state := requestInfo.State
	nonce := requestInfo.Nonce
	codeChallenge := requestInfo.CodeChallenge
	codeChallengeMethod := requestInfo.CodeChallengeMethod
	responseType := requestInfo.ResponseType
	if responseType == "" {
		responseType = "code"
	}
	responseMode := requestInfo.ResponseMode
	if responseMode == "" {
		responseMode = defaultResponseMode(responseType)
	}

	// OIDC Core 1.0 §3.1.2.6 / RFC 6749 §4.1.2.1: when the End-User denies or
	// cancels authentication, redirect to redirect_uri with access_denied.
	if strings.EqualFold(strings.TrimSpace(r.FormValue("user_action")), "cancel") {
		p.consumeLoginRequest(loginRequestID)
		responseIss := p.authorizationResponseIssuer(
			scope,
			requestInfo.IssuerState,
			requestInfo.CredentialConfigurationIDs,
		)
		p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "OIDC Authorization Denied by User", map[string]interface{}{
			"from":          "OpenID Provider",
			"to":            "Client",
			"error":         "access_denied",
			"client_id":     clientID,
			"redirect_uri":  redirectURI,
			"response_type": responseType,
			"response_mode": responseMode,
			"state":         state,
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeRFCReference,
			Title:       "User Rejected Authentication",
			Description: "The End-User cancelled the login screen. The Authorization Endpoint returns access_denied to the registered redirect_uri.",
			Reference:   "OpenID Connect Core 1.0 Section 3.1.2.6; RFC 6749 Section 4.1.2.1",
		})
		p.redirectAuthError(w, r, redirectURI, responseType, responseMode, state,
			"access_denied", "The resource owner or authorization server denied the request", responseIss)
		return
	}

	// PAR continue confirmation (FAPI2 SP Final §5.3.2.2 Note 3): an existing
	// session is acknowledged only after an explicit Continue click — never on
	// the initial authorize GET, and never via a password-form auto-submit.
	if strings.EqualFold(strings.TrimSpace(r.FormValue("user_action")), "continue") {
		if requestInfo.PARRequestURI == "" {
			writeOIDCError(w, http.StatusBadRequest, "invalid_request", "continue is only valid for PAR-backed authorization")
			return
		}
		session, ok := p.currentAuthSession(r)
		if !ok {
			writeOIDCError(w, http.StatusBadRequest, "invalid_request", "No End-User session is available to continue")
			return
		}
		p.consumeLoginRequest(loginRequestID)
		params := authParams{
			ClientID:                   clientID,
			RedirectURI:                redirectURI,
			Scope:                      scope,
			State:                      state,
			Nonce:                      nonce,
			CodeChallenge:              codeChallenge,
			CodeChallengeMethod:        codeChallengeMethod,
			ResponseType:               responseType,
			ResponseMode:               responseMode,
			Claims:                     requestInfo.Claims,
			IDTokenHint:                requestInfo.IDTokenHint,
			CredentialConfigurationIDs: requestInfo.CredentialConfigurationIDs,
			AuthorizationDetailsUsed:   requestInfo.AuthorizationDetailsUsed,
			PARRequestURI:              requestInfo.PARRequestURI,
			DPoPJKT:                    requestInfo.DPoPJKT,
			IssuerState:                requestInfo.IssuerState,
		}
		p.issueAuthorizationResponse(w, r, sessionID, params, session.UserID, session.CreatedAt)
		return
	}

	// Validate user credentials
	user, err := p.mockIdP.ValidateCredentials(email, password)
	if err != nil {
		// Show the sign-in page again, with the reason.
		client, _ := p.mockIdP.GetClient(clientID)
		page := newEndUserPage(clientID, client, sessionID, requestInfo.ID, scope)
		page.LoginHint = requestInfo.LoginHint
		page.DemoUsers = p.mockIdP.GetDemoUserPresets()
		page.Error = "Invalid email or password"
		p.endUserPages.WriteHeaders(w)
		_ = endUserPageTemplates.ExecuteTemplate(w, "sign_in", page)
		return
	}

	p.consumeLoginRequest(loginRequestID)

	params := authParams{
		ClientID:                   clientID,
		RedirectURI:                redirectURI,
		Scope:                      scope,
		State:                      state,
		Nonce:                      nonce,
		CodeChallenge:              codeChallenge,
		CodeChallengeMethod:        codeChallengeMethod,
		ResponseType:               responseType,
		ResponseMode:               responseMode,
		Claims:                     requestInfo.Claims,
		IDTokenHint:                requestInfo.IDTokenHint,
		CredentialConfigurationIDs: requestInfo.CredentialConfigurationIDs,
		AuthorizationDetailsUsed:   requestInfo.AuthorizationDetailsUsed,
		PARRequestURI:              requestInfo.PARRequestURI,
		DPoPJKT:                    requestInfo.DPoPJKT,
		IssuerState:                requestInfo.IssuerState,
	}

	// The End-User who signed in must be the one the request is for. When it
	// is another, the authentication fails for this request and no session is
	// established from it (OIDC Core 1.0 Sections 3.1.2.2 and 5.5.1).
	if p.refuseOtherEndUser(w, r, sessionID, params, user.ID) {
		return
	}

	// Record the fresh end-user authentication so later prompt=none and max_age
	// requests can be answered correctly (OIDC Core 1.0 Section 3.1.2.1).
	session := p.establishAuthSession(w, user.ID, clientID)

	// auth_time is the moment this session was established, so a later silent
	// reuse of the same session reports an identical auth_time (OIDC Core 1.0
	// Section 2; keeps max_age evaluation consistent across requests).
	p.issueAuthorizationResponse(w, r, sessionID, params, user.ID, session.CreatedAt)
}

// issueAuthorizationResponse builds and returns the authorization response for a
// resolved request. It is the single issuance path shared by interactive login
// and silent session reuse, so the two can never diverge. Response parameters
// are placed in the channel given by params.ResponseMode (OAuth 2.0 Multiple
// Response Type Encoding Practices Section 2). authTime is the time of the
// End-User authentication that this response is based on and is carried into the
// ID Token (OIDC Core 1.0 Section 2).
func (p *Plugin) issueAuthorizationResponse(w http.ResponseWriter, r *http.Request, sessionID string, params authParams, userID string, authTime time.Time) {
	redirectURL, err := url.Parse(params.RedirectURI)
	if err != nil {
		p.writeAuthorizationErrorPage(w, http.StatusBadRequest, "invalid_request", "Malformed redirect_uri")
		return
	}
	responseIss := p.authorizationResponseIssuer(params.Scope, params.IssuerState, params.CredentialConfigurationIDs)

	// Every response is issued here, so this is where a response for an
	// End-User other than the one the request names is stopped: a session
	// reused under prompt=none, max_age or a pushed request's Continue.
	if p.refuseOtherEndUser(w, r, sessionID, params, userID) {
		return
	}

	hasCode := strings.Contains(params.ResponseType, "code")
	hasToken := params.ResponseType == "token" ||
		strings.Contains(params.ResponseType, " token") ||
		strings.HasPrefix(params.ResponseType, "token ")
	hasIDToken := strings.Contains(params.ResponseType, "id_token")

	jwtService := p.mockIdP.JWTService()
	subject, subjectErr := p.outwardSubject(params.ClientID, userID)
	if subjectErr != nil {
		p.redirectAuthError(w, r, params.RedirectURI, params.ResponseType, params.ResponseMode, params.State,
			"server_error", "Failed to resolve subject identifier", responseIss)
		return
	}
	var authorizationCode string
	var accessToken string

	if hasCode {
		authCode, err := p.mockIdP.CreateAuthorizationCode(
			params.ClientID, userID, params.RedirectURI, params.Scope, params.State, params.Nonce,
			params.CodeChallenge, params.CodeChallengeMethod, params.Claims, authTime,
		)
		if err != nil {
			// CreateAuthorizationCode validates the code_challenge format; a
			// failure is a request error, not a server error, so it is
			// delivered to the client.
			p.redirectAuthError(w, r, params.RedirectURI, params.ResponseType, params.ResponseMode, params.State,
				"invalid_request", err.Error(), responseIss)
			return
		}
		if len(params.CredentialConfigurationIDs) > 0 {
			if params.AuthorizationDetailsUsed {
				if err := p.mockIdP.BindCredentialAuthorizationDetails(authCode.Code, params.CredentialConfigurationIDs); err != nil {
					p.redirectAuthError(w, r, params.RedirectURI, params.ResponseType, params.ResponseMode, params.State,
						"server_error", "Failed to bind credential authorization details", responseIss)
					return
				}
			} else if err := p.mockIdP.BindCredentialConfigurationIDs(authCode.Code, params.CredentialConfigurationIDs); err != nil {
				p.redirectAuthError(w, r, params.RedirectURI, params.ResponseType, params.ResponseMode, params.State,
					"server_error", "Failed to bind credential configuration ids", responseIss)
				return
			}
		}
		if params.DPoPJKT != "" {
			if err := p.mockIdP.BindAuthorizationCodeDPoP(authCode.Code, params.DPoPJKT); err != nil {
				p.redirectAuthError(w, r, params.RedirectURI, params.ResponseType, params.ResponseMode, params.State,
					"server_error", "Failed to bind the authorization code to its DPoP key", responseIss)
				return
			}
		}
		if params.IssuerState != "" {
			if err := p.mockIdP.BindAuthorizationCodeIssuerState(authCode.Code, params.IssuerState); err != nil {
				p.redirectAuthError(w, r, params.RedirectURI, params.ResponseType, params.ResponseMode, params.State,
					"server_error", "Failed to bind issuer_state to the authorization code", responseIss)
				return
			}
		}
		if params.PARRequestURI != "" {
			p.mockIdP.CompletePushedAuthorizationRequest(params.PARRequestURI)
		}
		authorizationCode = authCode.Code
	}

	if hasToken {
		// Requested UserInfo claims (OIDC Core 1.0 Section 5.5) travel with the
		// access token so the UserInfo endpoint knows which extra claims to
		// return; identity claim values are not embedded (Section 5.4).
		accessToken, err = jwtService.CreateAccessToken(p.accessTokenFor(subject, params.ClientID, params.Scope, p.requestedUserInfoClaimNames(userID, params.Claims)))
		if err != nil {
			p.redirectAuthError(w, r, params.RedirectURI, params.ResponseType, params.ResponseMode, params.State,
				"server_error", "Failed to create access token", responseIss)
			return
		}
		p.mockIdP.TrackAccessToken(subject, accessToken)
	}

	var idToken string
	if hasIDToken {
		// Scope-requested claims (profile, email, ...) are returned from the
		// UserInfo endpoint whenever the flow issues an access token, and only
		// carried in the ID Token when no access token is issued, which is the
		// response_type=id_token case (OIDC Core 1.0 Section 5.4). hasCode covers
		// hybrid flows where the access token is issued later at the token
		// endpoint, so the front-channel ID Token still omits the scope claims.
		var idClaims map[string]interface{}
		if !hasCode && !hasToken {
			idClaims = p.mockIdP.UserClaims(userID, strings.Fields(params.Scope))
			idClaims["sub"] = subject
		}

		// Claims the client requested specifically for the ID Token via the
		// claims parameter (OIDC Core 1.0 Section 5.5) are delivered in the ID
		// Token. UserInfo-targeted requested claims are deliberately not added
		// here; they are served from the UserInfo endpoint instead.
		if rc, _ := parseClaimsParameter(params.Claims); rc != nil && len(rc.idToken) > 0 {
			if idClaims == nil {
				idClaims = make(map[string]interface{})
			}
			for name, value := range p.requestedClaimValues(userID, rc.idToken) {
				idClaims[name] = value
			}
		}

		// at_hash and c_hash are included based on what the authorization
		// endpoint returns (OIDC Core 1.0 Section 3.3.2.11).
		idTokenOptions := &crypto.IDTokenOptions{
			ACR: acrSingleFactorLogin,
			AMR: amrSingleFactorLogin,
		}
		if accessToken != "" {
			idTokenOptions.AccessToken = accessToken
		}
		if authorizationCode != "" {
			idTokenOptions.AuthorizationCode = authorizationCode
		}

		idToken, err = jwtService.CreateIDTokenWithOptions(
			subject, params.ClientID, params.Nonce, authTime, time.Hour, idClaims, idTokenOptions,
		)
		if err != nil {
			p.redirectAuthError(w, r, params.RedirectURI, params.ResponseType, params.ResponseMode, params.State,
				"server_error", "Failed to create ID token", responseIss)
			return
		}
	}

	// Assemble response parameters and place them in the resolved channel. The
	// same assembly serves code, implicit, and hybrid flows.
	out := url.Values{}
	if authorizationCode != "" {
		out.Set("code", authorizationCode)
	}
	if accessToken != "" {
		out.Set("access_token", accessToken)
		out.Set("token_type", "Bearer")
		out.Set("expires_in", "3600")
	}
	if idToken != "" {
		out.Set("id_token", idToken)
	}
	if params.State != "" {
		out.Set("state", params.State)
	}
	out.Set("iss", responseIss)

	p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "OIDC Authorization Response", map[string]interface{}{
		"from":             "OpenID Provider",
		"to":               "Client",
		"response_type":    params.ResponseType,
		"response_mode":    params.ResponseMode,
		"code_present":     authorizationCode != "",
		"token_present":    accessToken != "",
		"id_token_present": idToken != "",
		"state":            params.State,
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "Authorization Response",
		Description: "Response parameters are returned in the query (code flow default), the fragment (implicit and hybrid), or a self-submitting form body (response_mode=form_post).",
		Reference:   "OpenID Connect Core 1.0 Section 3; OAuth 2.0 Form Post Response Mode",
	})

	// form_post delivers the parameters in an HTTP POST body via a
	// self-submitting form rather than a redirect (OAuth 2.0 Form Post Response
	// Mode, Section 2). The redirect URI was validated against the registered
	// set, so it is a trusted form action.
	if params.ResponseMode == "form_post" {
		p.writeFormPost(w, params.RedirectURI, out)
		return
	}

	location := ""
	if params.ResponseMode == "fragment" {
		location = fragmentResponseLocation(redirectURL, out)
	} else {
		existing := redirectURL.Query()
		for key := range out {
			existing.Set(key, out.Get(key))
		}
		redirectURL.RawQuery = existing.Encode()
		location = redirectURL.String()
	}

	// Redirect to client (safe - redirect URI validated against registered URIs)
	http.Redirect(w, r, location, http.StatusFound)
}

// handleToken handles OIDC token requests
// Per RFC 6749 Section 4.1.3 and OIDC Core 1.0: Content-Type MUST be application/x-www-form-urlencoded
func (p *Plugin) handleToken(w http.ResponseWriter, r *http.Request) {
	sessionID := p.getSessionFromRequest(r)

	// RFC 6749 Section 4.1.3 / OIDC Core 1.0: Content-Type validation
	contentType := r.Header.Get("Content-Type")
	if contentType != "" && !strings.HasPrefix(contentType, "application/x-www-form-urlencoded") {
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Invalid Content-Type", map[string]interface{}{
			"content_type": contentType,
			"expected":     "application/x-www-form-urlencoded",
			"endpoint":     "/oidc/token",
		})
		writeOIDCErrorWithURI(w, http.StatusBadRequest, "invalid_request",
			"Content-Type must be application/x-www-form-urlencoded (RFC 6749 Section 4.1.3)",
			"https://openid.net/specs/openid-connect-core-1_0.html#TokenRequest")
		return
	}

	if err := r.ParseForm(); err != nil {
		writeOIDCTokenError(w, http.StatusBadRequest, "invalid_request", "Invalid form data", "")
		return
	}

	grantType := r.FormValue("grant_type")
	clientID := r.FormValue("client_id")
	scope := r.FormValue("scope")
	code := r.FormValue("code")
	codeVerifier := r.FormValue("code_verifier")
	refreshToken := r.FormValue("refresh_token")
	if clientID == "" {
		if basicClientID, _, ok := crypto.ClientBasicAuth(r); ok {
			clientID = basicClientID
		}
	}
	clientAuthMethod := "none"
	if _, _, ok := crypto.ClientBasicAuth(r); ok {
		clientAuthMethod = "basic"
	} else if r.FormValue("client_secret") != "" {
		clientAuthMethod = "post"
	}

	// Emit token request event
	p.emitEvent(sessionID, lookingglass.EventTypeRequestSent, "OIDC Token Request", map[string]interface{}{
		"grant_type":            grantType,
		"endpoint":              "/oidc/token",
		"client_id":             clientID,
		"client_auth_method":    clientAuthMethod,
		"scope":                 scope,
		"scopes":                strings.Fields(scope),
		"code":                  code,
		"code_present":          code != "",
		"code_verifier":         codeVerifier,
		"code_verifier_present": codeVerifier != "",
		"refresh_token":         refreshToken,
		"refresh_token_present": refreshToken != "",
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "OIDC Token Endpoint Request",
		Description: "OIDC uses the OAuth 2.0 token endpoint with additional ID token processing",
		Reference:   "OpenID Connect Core 1.0 Section 3.1.3",
	})

	// RFC 8707 Section 2.2: a "resource" parameter on a token request names
	// "the target service or protected resource where the client intends to
	// use the requested access token." This token endpoint issues access
	// tokens for UserInfo only.
	if description := p.resourceIndicatorError(r.Form["resource"]); description != "" {
		p.emitTargetRejected(sessionID, "/oidc/token", r.Form["resource"], description)
		writeOIDCTokenError(w, http.StatusBadRequest, "invalid_target", description, "")
		return
	}

	switch grantType {
	case "authorization_code":
		p.handleAuthorizationCodeGrant(w, r, sessionID)
	case "refresh_token":
		p.handleRefreshTokenGrant(w, r, sessionID)
	default:
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Unsupported Grant Type", map[string]interface{}{
			"grant_type": grantType,
			"endpoint":   "/oidc/token",
		})
		writeOIDCTokenError(w, http.StatusBadRequest, "unsupported_grant_type", "Grant type not supported", "")
	}
}

func (p *Plugin) handleAuthorizationCodeGrant(w http.ResponseWriter, r *http.Request, sessionID string) {
	code := r.FormValue("code")
	redirectURI := r.FormValue("redirect_uri")
	codeVerifier := r.FormValue("code_verifier")

	client, clientAuthMethod, err := p.authenticateOIDCClient(r)
	if err != nil {
		errorCode := clientAuthMethod
		if errorCode == "" {
			errorCode = "invalid_client"
		}
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Client Auth Failed", map[string]interface{}{
			"error":              err.Error(),
			"client_auth_method": errorCode,
		})
		status := http.StatusUnauthorized
		if errorCode == "invalid_request" {
			status = http.StatusBadRequest
		}
		challenge := ""
		if _, _, ok := crypto.ClientBasicAuth(r); ok {
			challenge = basicChallenge("basic")
		}
		writeOIDCTokenError(w, status, errorCode, err.Error(), challenge)
		return
	}
	clientID := client.ID
	if !clientSupportsGrant(client, "authorization_code") {
		writeOIDCTokenError(w, http.StatusBadRequest, "unauthorized_client", "Client is not authorized for authorization_code", "")
		return
	}

	// Emit token exchange request
	p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "OIDC Token Exchange", map[string]interface{}{
		"step":                  6,
		"from":                  "Client",
		"to":                    "OpenID Provider",
		"grant_type":            "authorization_code",
		"client_id":             clientID,
		"redirect_uri":          redirectURI,
		"code":                  code,
		"code_verifier":         codeVerifier,
		"code_verifier_present": codeVerifier != "",
		"client_auth_method":    clientAuthMethod,
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "OIDC Token Request",
		Description: "The client exchanges the authorization code for tokens, including the ID token with identity claims",
		Reference:   "OpenID Connect Core 1.0 Section 3.1.3",
	})

	// Validate authorization code
	authCode, err := p.mockIdP.ValidateAuthorizationCode(code, clientID, redirectURI, codeVerifier)
	if err != nil {
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Code Validation Failed", map[string]interface{}{
			"error":                 err.Error(),
			"client_id":             clientID,
			"redirect_uri":          redirectURI,
			"code":                  code,
			"code_verifier_present": codeVerifier != "",
		})
		var replay *mockidp.AuthorizationCodeReplay
		if errors.As(err, &replay) {
			p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Authorization Code Replayed: Tokens Revoked", map[string]interface{}{
				"error":                     "invalid_grant",
				"client_id":                 clientID,
				"code":                      code,
				"access_token_jtis_revoked": replay.AccessTokenJTIs,
				"refresh_tokens_revoked":    replay.RefreshTokens,
			}, lookingglass.Annotation{
				Type:        lookingglass.AnnotationTypeSecurityHint,
				Title:       "A Replayed Code Revokes What It Issued",
				Description: `"If an authorization code is used more than once, the authorization server MUST deny the request and SHOULD revoke (when possible) all tokens previously issued based on that authorization code." That covers the tokens issued when the code was redeemed and the ones obtained since by refreshing.`,
				Severity:    "warning",
				Reference:   "RFC 6749 Section 4.1.2",
			})
		}
		writeOIDCTokenError(w, http.StatusBadRequest, "invalid_grant", err.Error(), "")
		return
	}

	// Generate tokens including ID token
	tokenResponse, err := p.issueOIDCTokens(authCode)
	if err != nil {
		writeOIDCTokenError(w, http.StatusInternalServerError, "server_error", "Failed to issue tokens", "")
		return
	}

	// Emit ID token issued event
	p.emitEvent(sessionID, lookingglass.EventTypeTokenIssued, "OIDC Tokens Issued", map[string]interface{}{
		"step":              7,
		"from":              "OpenID Provider",
		"to":                "Client",
		"access_token":      tokenResponse.AccessToken,
		"refresh_token":     tokenResponse.RefreshToken,
		"id_token":          tokenResponse.IDToken,
		"token_type":        "Bearer",
		"has_id_token":      tokenResponse.IDToken != "",
		"scope":             tokenResponse.Scope,
		"scopes":            strings.Fields(tokenResponse.Scope),
		"expires_in":        tokenResponse.ExpiresIn,
		"has_refresh_token": tokenResponse.RefreshToken != "",
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "ID Token Issued",
		Description: "The ID token is a JWT containing claims about the authenticated user. It must be validated before use.",
		Reference:   "OpenID Connect Core 1.0 Section 2",
	})

	// Emit ID token validation reminder
	if tokenResponse.IDToken != "" {
		p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "ID Token Validation Required", map[string]interface{}{
			"step":             8,
			"from":             "Client",
			"to":               "Client",
			"nonce":            authCode.Nonce,
			"nonce_present":    authCode.Nonce != "",
			"validation_steps": []string{"Verify signature", "Check iss", "Check aud", "Check exp", "Verify nonce"},
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeBestPractice,
			Title:       "ID Token Validation Steps",
			Description: "Always validate: signature using JWKS, issuer (iss), audience (aud), expiration (exp), and nonce if present",
			Reference:   "OpenID Connect Core 1.0 Section 3.1.3.7",
		})
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	json.NewEncoder(w).Encode(tokenResponse)
}

func (p *Plugin) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request, sessionID string) {
	refreshToken := r.FormValue("refresh_token")
	scope := r.FormValue("scope")

	client, clientAuthMethod, err := p.authenticateOIDCClient(r)
	if err != nil {
		errorCode := clientAuthMethod
		if errorCode == "" {
			errorCode = "invalid_client"
		}
		status := http.StatusUnauthorized
		if errorCode == "invalid_request" {
			status = http.StatusBadRequest
		}
		challenge := ""
		if _, _, ok := crypto.ClientBasicAuth(r); ok {
			challenge = basicChallenge("basic")
		}
		writeOIDCTokenError(w, status, errorCode, err.Error(), challenge)
		return
	}
	clientID := client.ID
	if !clientSupportsGrant(client, "refresh_token") {
		writeOIDCTokenError(w, http.StatusBadRequest, "unauthorized_client", "Client is not authorized for refresh_token", "")
		return
	}

	// Emit refresh request
	p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "OIDC Token Refresh", map[string]interface{}{
		"grant_type":            "refresh_token",
		"client_id":             clientID,
		"client_auth_method":    clientAuthMethod,
		"refresh_token":         refreshToken,
		"refresh_token_length":  len(refreshToken),
		"scope":                 scope,
		"scopes":                strings.Fields(scope),
		"refresh_token_present": refreshToken != "",
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "Token Refresh with OIDC",
		Description: "Refreshing tokens in OIDC can also issue a new ID token if openid scope is present",
		Reference:   "OpenID Connect Core 1.0 Section 12",
	})

	// RFC 6749 Section 6: "The requested scope MUST NOT include any scope not
	// originally granted by the resource owner, and if omitted is treated as
	// equal to the scope originally granted by the resource owner." Section
	// 5.2, invalid_scope: "The requested scope is invalid, unknown,
	// malformed, or exceeds the scope granted by the resource owner." The
	// check reads a snapshot of the refresh token, so a refused request does
	// not cost the client its refresh token.
	if snapshot, live := p.mockIdP.GetRefreshToken(refreshToken); live && snapshot.ClientID == clientID {
		granted := strings.Fields(snapshot.Scope)
		var exceeding []string
		for _, value := range strings.Fields(scope) {
			if !containsValue(granted, value) {
				exceeding = append(exceeding, value)
			}
		}
		if len(exceeding) > 0 {
			p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Refresh Refused: Scope Exceeds The Grant", map[string]interface{}{
				"error":            "invalid_scope",
				"client_id":        clientID,
				"requested_scope":  scope,
				"requested_scopes": strings.Fields(scope),
				"granted_scope":    snapshot.Scope,
				"granted_scopes":   granted,
				"not_granted":      exceeding,
			}, lookingglass.Annotation{
				Type:        lookingglass.AnnotationTypeSecurityHint,
				Title:       "A Refresh Cannot Widen The Scope",
				Description: `"The requested scope MUST NOT include any scope not originally granted by the resource owner, and if omitted is treated as equal to the scope originally granted by the resource owner." The refresh token is not consumed by this refusal.`,
				Severity:    "warning",
				Reference:   "RFC 6749 Section 6",
			})
			writeOIDCTokenError(w, http.StatusBadRequest, "invalid_scope", "The requested scope exceeds the scope granted by the resource owner", "")
			return
		}
	}

	// Validate refresh token
	rt, err := p.mockIdP.ValidateRefreshToken(refreshToken, clientID)
	if err != nil {
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Refresh Token Invalid", map[string]interface{}{
			"error":                err.Error(),
			"client_id":            clientID,
			"refresh_token":        refreshToken,
			"refresh_token_length": len(refreshToken),
		})
		writeOIDCTokenError(w, http.StatusBadRequest, "invalid_grant", err.Error(), "")
		return
	}

	// RFC 6749 Section 6: the scope "if omitted is treated as equal to the
	// scope originally granted by the resource owner."
	if scope == "" {
		scope = rt.Scope
	}

	jwtService := p.mockIdP.JWTService()
	subject, err := p.outwardSubject(clientID, rt.UserID)
	if err != nil {
		writeOIDCTokenError(w, http.StatusInternalServerError, "server_error", "Failed to resolve subject identifier", "")
		return
	}

	// As with the code flow, the access token carries the granted scope and the
	// UserInfo endpoint serves the scope-requested claims; the token does not
	// embed identity claims (OIDC Core 1.0 Section 5.4).
	accessToken, err := jwtService.CreateAccessToken(p.accessTokenFor(subject, clientID, scope, nil))
	if err != nil {
		writeOIDCTokenError(w, http.StatusInternalServerError, "server_error", "Failed to create access token", "")
		return
	}

	// RFC 6749 Section 6: "If a new refresh token is issued, the refresh token
	// scope MUST be identical to that of the refresh token included by the
	// client in the request." The new refresh token carries the scope of the
	// one it replaces, whatever narrower scope this request asked for.
	newRefreshToken, err := jwtService.CreateRefreshToken(subject, clientID, rt.Scope, 7*24*time.Hour)
	if err != nil {
		writeOIDCTokenError(w, http.StatusInternalServerError, "server_error", "Failed to create refresh token", "")
		return
	}

	response := models.TokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    3600,
		RefreshToken: newRefreshToken,
		Scope:        scope,
	}

	if containsValue(strings.Fields(scope), "openid") {
		// auth_time MUST be the original authentication time, not now: the
		// End-User did not re-authenticate to refresh. nonce is omitted: OIDC
		// Core 1.0 Section 12.2 says the refreshed ID Token "SHOULD NOT have a
		// nonce Claim". Scope claims are served from UserInfo, so the refreshed
		// ID Token carries only authentication claims (Section 5.4). acr/amr
		// describe the original authentication context, which persists across
		// refresh (the session was established by a password login).
		idToken, err := jwtService.CreateIDTokenWithOptions(
			subject,
			clientID,
			"",
			rt.AuthTime,
			time.Hour,
			nil,
			&crypto.IDTokenOptions{ACR: acrSingleFactorLogin, AMR: amrSingleFactorLogin},
		)
		if err != nil {
			writeOIDCTokenError(w, http.StatusInternalServerError, "server_error", "Failed to create ID token", "")
			return
		}
		response.IDToken = idToken
	}

	// Every token is signed: record them. The new refresh token keeps the
	// original authentication time, so a rotated chain keeps reporting the
	// same auth_time (OIDC Core 1.0 Section 12.2). The new access token joins
	// the grant's access tokens, which revoking the refresh token invalidates
	// (RFC 7009 Section 2.1).
	p.mockIdP.TrackAccessToken(subject, accessToken)
	p.mockIdP.StoreRefreshToken(newRefreshToken, clientID, rt.UserID, rt.Scope, rt.AuthTime, time.Now().Add(7*24*time.Hour))
	p.mockIdP.RecordGrantTokens(accessToken, newRefreshToken, rt)

	// Emit token refresh success
	p.emitEvent(sessionID, lookingglass.EventTypeTokenIssued, "OIDC Tokens Refreshed", map[string]interface{}{
		"access_token":      response.AccessToken,
		"refresh_token":     response.RefreshToken,
		"id_token":          response.IDToken,
		"token_type":        response.TokenType,
		"expires_in":        response.ExpiresIn,
		"scope":             response.Scope,
		"scopes":            strings.Fields(response.Scope),
		"has_id_token":      response.IDToken != "",
		"has_refresh_token": response.RefreshToken != "",
		"token_rotation":    true,
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeBestPractice,
		Title:       "OIDC Refresh Response",
		Description: "OIDC refresh responses may include a new ID token when openid scope is present",
		Reference:   "OpenID Connect Core 1.0 Section 12",
	})

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	json.NewEncoder(w).Encode(response)
}

func clientSupportsGrant(client *models.Client, grant string) bool {
	if client == nil {
		return false
	}
	if len(client.GrantTypes) == 0 {
		// Static demo clients historically omit an explicit grant list; treat
		// authorization_code and refresh_token as available for those records.
		return grant == "authorization_code" || grant == "refresh_token"
	}
	for _, g := range client.GrantTypes {
		if g == grant {
			return true
		}
	}
	return false
}

// accessTokenFor describes the access token the OP issues to clientID for an
// End-User. It follows RFC 9068: "iss" is the OP issuer that discovery
// publishes, "aud" is the UserInfo endpoint, the one protected resource the
// OP issues tokens for (RFC 9068 Section 3: "the authorization server MUST
// use a default resource indicator in the "aud" claim"), and "client_id" is
// the Relying Party.
func (p *Plugin) accessTokenFor(subject, clientID, scope string, claims map[string]interface{}) crypto.AccessToken {
	return crypto.AccessToken{
		Issuer:   p.mockIdP.GetIssuer(),
		Subject:  subject,
		Audience: p.userInfoResource(),
		ClientID: clientID,
		Scope:    scope,
		Lifetime: mockidp.AccessTokenLifetime,
		Claims:   claims,
	}
}

// outwardSubject derives the client-visible subject while canonical local user
// IDs remain in authorization-code, refresh-token, and session storage.
func (p *Plugin) outwardSubject(clientID, userID string) (string, error) {
	client, exists := p.mockIdP.GetClient(clientID)
	if !exists {
		return "", fmt.Errorf("unknown client %q", clientID)
	}
	return p.mockIdP.SubjectForClient(client, userID)
}

// issueOIDCTokens creates access token, refresh token, and ID token
func (p *Plugin) issueOIDCTokens(authCode *models.AuthorizationCode) (*models.TokenResponse, error) {
	jwtService := p.mockIdP.JWTService()
	subject, err := p.outwardSubject(authCode.ClientID, authCode.UserID)
	if err != nil {
		return nil, err
	}

	// Parse scopes
	scopes := strings.Split(authCode.Scope, " ")

	// The access token carries the granted scope; the UserInfo endpoint derives
	// the profile/email/... claims from that scope on demand. The token itself
	// does not embed identity claims (OIDC Core 1.0 Section 5.4). Any UserInfo
	// claims the client requested via the claims parameter (Section 5.5) ride
	// along as claim names so UserInfo can return them.
	accessToken, err := jwtService.CreateAccessToken(p.accessTokenFor(
		subject,
		authCode.ClientID,
		authCode.Scope,
		p.requestedUserInfoClaimNames(authCode.UserID, authCode.Claims),
	))
	if err != nil {
		return nil, err
	}
	p.mockIdP.TrackAccessToken(subject, accessToken)

	// Create refresh token
	refreshToken, err := jwtService.CreateRefreshToken(
		subject,
		authCode.ClientID,
		authCode.Scope,
		7*24*time.Hour,
	)
	if err != nil {
		return nil, err
	}

	// Store refresh token, carrying the authentication time so a refreshed ID
	// Token keeps the same auth_time (OIDC Core 1.0 Section 12.2).
	p.mockIdP.StoreRefreshToken(refreshToken, authCode.ClientID, authCode.UserID, authCode.Scope, authCode.AuthTime, time.Now().Add(7*24*time.Hour))

	// Bind the issued tokens to the redeemed code so that, if the code is ever
	// replayed, these exact tokens are revoked (RFC 6749 Section 4.1.2).
	p.mockIdP.RecordIssuedTokens(authCode.Code, accessToken, refreshToken)
	// Revoking the refresh token also invalidates the access tokens of its
	// authorization grant (RFC 7009 Section 2.1).
	p.mockIdP.RecordGrantTokens(accessToken, refreshToken, nil)

	response := &models.TokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    3600,
		RefreshToken: refreshToken,
		Scope:        authCode.Scope,
	}

	// Create ID token if openid scope is present
	hasOpenID := false
	for _, scope := range scopes {
		if scope == "openid" {
			hasOpenID = true
			break
		}
	}

	if hasOpenID {
		// The code flow always issues an access token, so the scope-requested
		// claims are served from UserInfo and the ID Token carries only the
		// authentication claims (sub, auth_time, nonce, ...) per OIDC Core 1.0
		// Section 5.4. auth_time reflects when the End-User actually
		// authenticated, captured at the authorization endpoint (Section 2).
		// acr/amr reflect the password authentication performed at the
		// authorization endpoint (OIDC Core 1.0 Section 2, RFC 8176).
		//
		// Claims the client asked for in the ID Token with the claims
		// parameter are the exception: "id_token OPTIONAL. Requests that the
		// listed individual Claims be returned in the ID Token." (Section 5.5)
		// In this flow the ID Token comes from here, so they are added here.
		var idClaims map[string]interface{}
		if requested, _ := parseClaimsParameter(authCode.Claims); requested != nil && len(requested.idToken) > 0 {
			idClaims = p.requestedClaimValues(authCode.UserID, requested.idToken)
		}
		idToken, err := jwtService.CreateIDTokenWithOptions(
			subject,
			authCode.ClientID,
			authCode.Nonce,
			authCode.AuthTime,
			time.Hour,
			idClaims,
			&crypto.IDTokenOptions{ACR: acrSingleFactorLogin, AMR: amrSingleFactorLogin},
		)
		if err != nil {
			return nil, err
		}
		response.IDToken = idToken
	}

	return response, nil
}

// endUserPage is what the sign-in and Continue pages show the End-User.
type endUserPage struct {
	ClientName     string
	Client         *models.Client
	FormAction     string
	LoginRequestID string
	LoginHint      string
	DisplayName    string
	Scopes         []string
	DemoUsers      []mockidp.DemoUserPreset
	Error          string
}

// newEndUserPage fills in what the sign-in and Continue pages share. The
// client is named by its registered client_name, or by its client_id when it
// registered none.
func newEndUserPage(clientID string, client *models.Client, sessionID, loginRequestID, scope string) endUserPage {
	page := endUserPage{
		ClientName:     clientID,
		Client:         client,
		FormAction:     "/oidc/authorize",
		LoginRequestID: loginRequestID,
		Scopes:         strings.Fields(scope),
	}
	if client != nil && client.Name != "" {
		page.ClientName = client.Name
	}
	if sessionID != "" {
		action := url.URL{Path: page.FormAction, RawQuery: url.Values{"lg_session": {sessionID}}.Encode()}
		page.FormAction = action.String()
	}
	return page
}

// endUserPageTemplates holds the "sign_in" and "continue" pages. html/template
// escapes every value for the place it lands in (element content, attribute
// value or URL), so callers pass values as they received them. RFC 6749
// Section 10.14 has the Authorization Server sanitize any value it receives.
var endUserPageTemplates = template.Must(template.New("oidc_end_user_pages").Parse(
	`{{define "client_metadata"}}{{with .Client}}` +
		`{{if .LogoURI}}<div class="client-branding"><img src="{{.LogoURI}}" alt="Client logo"/></div>{{end}}` +
		`{{if or .PolicyURI .TosURI .ClientURI}}<div class="client-links">` +
		`{{if .PolicyURI}}<a href="{{.PolicyURI}}" target="_blank" rel="noopener noreferrer">Privacy Policy</a>{{end}}` +
		`{{if .TosURI}}<a href="{{.TosURI}}" target="_blank" rel="noopener noreferrer">Terms of Service</a>{{end}}` +
		`{{if .ClientURI}}<a href="{{.ClientURI}}" target="_blank" rel="noopener noreferrer">Client Home</a>{{end}}` +
		`</div>{{end}}{{end}}{{end}}` +
		`{{define "scopes"}}{{range .Scopes}}<span{{if eq . "openid"}} class="openid"{{end}}>{{.}}</span>{{else}}<span>none</span>{{end}}{{end}}` +
		`{{define "demo_users"}}{{if .DemoUsers}}<div class="demo-users"><h3>Demo Users (click to autofill)</h3>` +
		`{{range .DemoUsers}}{{if and .Credentials.Email .Credentials.Password}}` +
		`<div class="demo-user" data-email="{{.Credentials.Email}}" data-password="{{.Credentials.Password}}" onclick="fillCredentials(this.dataset.email || '', this.dataset.password || '')">` +
		`<div class="name">{{.Name}}</div><div class="email">{{.Credentials.Email}}</div></div>` +
		`{{end}}{{end}}</div>{{end}}{{end}}` +
		`{{define "continue"}}<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <title>Continue - OpenID Connect</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Segoe UI', system-ui, sans-serif;
            background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #e4e4e7;
            padding: 16px;
        }
        .container {
            background: rgba(255, 255, 255, 0.03);
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 16px;
            padding: 28px;
            width: 100%;
            max-width: 420px;
            box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5);
        }
        .logo { text-align: center; margin-bottom: 30px; }
        .logo h1 { font-size: 24px; font-weight: 600; color: #fff; }
        .logo .oidc-badge {
            display: inline-block;
            background: linear-gradient(135deg, #f97316 0%, #ea580c 100%);
            color: white;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 600;
            margin-top: 8px;
        }
        .client-info {
            background: rgba(249, 115, 22, 0.1);
            border: 1px solid rgba(249, 115, 22, 0.2);
            border-radius: 8px;
            padding: 16px;
            margin-bottom: 24px;
            text-align: center;
        }
        .client-info span { color: #fdba74; font-size: 14px; }
        .client-info strong { color: #fff; }
        .session-info {
            background: rgba(0, 0, 0, 0.2);
            border: 1px solid rgba(255, 255, 255, 0.05);
            border-radius: 8px;
            padding: 16px;
            margin-bottom: 24px;
            text-align: center;
            color: #d4d4d8;
            font-size: 14px;
        }
        .session-info strong { color: #fff; }
        button {
            width: 100%;
            padding: 14px;
            background: linear-gradient(135deg, #f97316 0%, #ea580c 100%);
            border: none;
            border-radius: 8px;
            color: #fff;
            font-size: 16px;
            font-weight: 600;
            cursor: pointer;
            margin-bottom: 12px;
        }
        button.cancel {
            background: transparent;
            border: 1px solid rgba(255, 255, 255, 0.2);
            color: #a1a1aa;
        }
        .scopes { margin-top: 16px; font-size: 12px; color: #71717a; }
        .scopes span {
            display: inline-block;
            background: rgba(249, 115, 22, 0.1);
            padding: 4px 8px;
            border-radius: 4px;
            margin: 2px;
        }
        .scopes .openid { background: rgba(34, 197, 94, 0.2); color: #86efac; }
    </style>
</head>
<body>
    <div class="container">
        <div class="logo">
            <h1>Protocol Showcase</h1>
            <div class="oidc-badge">OpenID Connect</div>
        </div>
        <div class="client-info">
            <span>Continue to <strong>{{.ClientName}}</strong></span>
        </div>
        {{template "client_metadata" .}}
        <div class="session-info">Signed in as <strong>{{.DisplayName}}</strong></div>
        <form method="POST" action="{{.FormAction}}" autocomplete="off">
            <input type="hidden" name="login_request_id" value="{{.LoginRequestID}}">
            <button type="submit" name="user_action" value="continue">Continue</button>
        </form>
        <form method="POST" action="{{.FormAction}}" autocomplete="off">
            <input type="hidden" name="login_request_id" value="{{.LoginRequestID}}">
            <button type="submit" name="user_action" value="cancel" formnovalidate class="cancel">Cancel</button>
        </form>
        <div class="scopes">Requested scopes: {{template "scopes" .}}</div>
    </div>
</body>
</html>{{end}}` +
		`{{define "sign_in"}}<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <title>Login - OpenID Connect</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Segoe UI', system-ui, sans-serif;
            background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #e4e4e7;
            padding: 16px;
        }
        .container {
            background: rgba(255, 255, 255, 0.03);
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 16px;
            padding: 28px;
            width: 100%;
            max-width: 420px;
            box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5);
        }
        @media (min-width: 480px) {
            body { padding: 0; }
            .container { padding: 40px; }
        }
        .logo {
            text-align: center;
            margin-bottom: 30px;
        }
        .logo h1 {
            font-size: 24px;
            font-weight: 600;
            color: #fff;
        }
        .logo .oidc-badge {
            display: inline-block;
            background: linear-gradient(135deg, #f97316 0%, #ea580c 100%);
            color: white;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 600;
            margin-top: 8px;
        }
        .client-info {
            background: rgba(249, 115, 22, 0.1);
            border: 1px solid rgba(249, 115, 22, 0.2);
            border-radius: 8px;
            padding: 16px;
            margin-bottom: 24px;
            text-align: center;
        }
        .client-info span {
            color: #fdba74;
            font-size: 14px;
        }
        .client-info strong {
            color: #fff;
        }
        .client-branding { text-align: center; margin-bottom: 16px; }
        .client-branding img { max-height: 64px; max-width: 100%; border-radius: 8px; }
        .client-links { margin-top: 8px; font-size: 0.8rem; text-align: center; }
        .client-links a { color: #93c5fd; margin: 0 8px; }
        .form-group {
            margin-bottom: 20px;
        }
        label {
            display: block;
            font-size: 14px;
            font-weight: 500;
            margin-bottom: 8px;
            color: #d4d4d8;
        }
        input[type="email"], input[type="password"] {
            width: 100%;
            padding: 12px 16px;
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 8px;
            background: rgba(0, 0, 0, 0.2);
            color: #fff;
            font-size: 16px;
            transition: all 0.2s;
        }
        input:focus {
            outline: none;
            border-color: #f97316;
            box-shadow: 0 0 0 3px rgba(249, 115, 22, 0.2);
        }
        button {
            width: 100%;
            padding: 14px;
            background: linear-gradient(135deg, #f97316 0%, #ea580c 100%);
            border: none;
            border-radius: 8px;
            color: #fff;
            font-size: 16px;
            font-weight: 600;
            cursor: pointer;
            transition: transform 0.2s, box-shadow 0.2s;
        }
        button:hover {
            transform: translateY(-2px);
            box-shadow: 0 10px 20px -10px rgba(249, 115, 22, 0.5);
        }
        .actions {
            display: flex;
            flex-direction: column;
            gap: 10px;
        }
        button.cancel {
            background: transparent;
            border: 1px solid rgba(255, 255, 255, 0.2);
            color: #d4d4d8;
            box-shadow: none;
        }
        button.cancel:hover {
            background: rgba(255, 255, 255, 0.06);
            border-color: rgba(255, 255, 255, 0.35);
            box-shadow: none;
            transform: none;
        }
        .error {
            background: rgba(239, 68, 68, 0.1);
            border: 1px solid rgba(239, 68, 68, 0.2);
            color: #fca5a5;
            padding: 12px;
            border-radius: 8px;
            margin-bottom: 20px;
            font-size: 14px;
        }
        .demo-users {
            margin-top: 24px;
            padding-top: 24px;
            border-top: 1px solid rgba(255, 255, 255, 0.1);
        }
        .demo-users h3 {
            font-size: 14px;
            color: #a1a1aa;
            margin-bottom: 12px;
        }
        .demo-user {
            background: rgba(0, 0, 0, 0.2);
            border: 1px solid rgba(255, 255, 255, 0.05);
            border-radius: 8px;
            padding: 12px;
            margin-bottom: 8px;
            cursor: pointer;
            transition: all 0.2s;
        }
        .demo-user:hover {
            background: rgba(249, 115, 22, 0.1);
            border-color: rgba(249, 115, 22, 0.2);
        }
        .demo-user .name { font-weight: 500; color: #fff; }
        .demo-user .email { font-size: 12px; color: #71717a; }
        .scopes {
            margin-top: 16px;
            font-size: 12px;
            color: #71717a;
        }
        .scopes span {
            display: inline-block;
            background: rgba(249, 115, 22, 0.1);
            padding: 4px 8px;
            border-radius: 4px;
            margin: 2px;
        }
        .scopes .openid { background: rgba(34, 197, 94, 0.2); color: #86efac; }
    </style>
</head>
<body>
    <div class="container">
        <div class="logo">
            <h1>Protocol Showcase</h1>
            <div class="oidc-badge">OpenID Connect</div>
        </div>
        
        <div class="client-info">
            <span>Signing in to <strong>{{.ClientName}}</strong></span>
        </div>
        {{template "client_metadata" .}}

        {{if .Error}}<div class="error">{{.Error}}</div>{{end}}

        <form method="POST" action="{{.FormAction}}" autocomplete="off">
            <input type="hidden" name="login_request_id" value="{{.LoginRequestID}}">
            
            <div class="form-group">
                <label for="email">Email</label>
                <input type="email" id="email" name="email" value="{{.LoginHint}}" placeholder="alice@example.com" required autocomplete="username">
            </div>
            
            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" placeholder="password" required autocomplete="current-password">
            </div>
            
            <div class="actions">
                <button type="submit" name="user_action" value="login">Sign In with OpenID Connect</button>
            </div>
        </form>
        <form method="POST" action="{{.FormAction}}" autocomplete="off">
            <input type="hidden" name="login_request_id" value="{{.LoginRequestID}}">
            <button type="submit" name="user_action" value="cancel" formnovalidate class="cancel">Cancel</button>
        </form>

        {{template "demo_users" .}}

        <div class="scopes">
            Requested scopes: {{template "scopes" .}}
        </div>
    </div>

    <script>
        function fillCredentials(email, password) {
            document.getElementById('email').value = email;
            document.getElementById('password').value = password;
        }
    </script>
</body>
</html>{{end}}`))

type loginRequestInfo struct {
	ID                         string
	ClientID                   string
	RedirectURI                string
	Scope                      string
	State                      string
	Nonce                      string
	CodeChallenge              string
	CodeChallengeMethod        string
	ResponseType               string
	ResponseMode               string
	Claims                     string
	IDTokenHint                string
	LoginHint                  string
	CredentialConfigurationIDs []string
	AuthorizationDetailsUsed   bool
	PARRequestURI              string
	DPoPJKT                    string
	IssuerState                string
	CreatedAt                  time.Time
}

// authorizationResponseIssuer returns the RFC 9207 iss value for an
// authorization response. OID4VCI clients discover the Credential Issuer's
// authorization server (.../oid4vci); ordinary OIDC clients discover the OP
// issuer. The shared /oidc/authorize endpoint serves both.
func (p *Plugin) authorizationResponseIssuer(scope, issuerState string, credentialConfigurationIDs []string) string {
	if len(credentialConfigurationIDs) > 0 || strings.TrimSpace(issuerState) != "" {
		return strings.TrimRight(p.baseURL, "/") + "/oid4vci"
	}
	for _, scopeValue := range strings.Fields(scope) {
		if strings.HasPrefix(scopeValue, "vc:") {
			return strings.TrimRight(p.baseURL, "/") + "/oid4vci"
		}
	}
	if p.mockIdP != nil {
		return strings.TrimRight(p.mockIdP.GetIssuer(), "/")
	}
	return strings.TrimRight(p.baseURL, "/")
}

func (p *Plugin) storeLoginRequest(info loginRequestInfo) string {
	loginRequestID := newLoginRequestID()
	info.ID = loginRequestID
	info.CreatedAt = time.Now()

	p.loginRequestsMu.Lock()
	p.loginRequests[loginRequestID] = info
	p.loginRequestsMu.Unlock()

	return loginRequestID
}

func (p *Plugin) getLoginRequest(loginRequestID string) (loginRequestInfo, bool) {
	p.loginRequestsMu.RLock()
	defer p.loginRequestsMu.RUnlock()

	info, ok := p.loginRequests[loginRequestID]
	return info, ok
}

func (p *Plugin) consumeLoginRequest(loginRequestID string) {
	p.loginRequestsMu.Lock()
	delete(p.loginRequests, loginRequestID)
	p.loginRequestsMu.Unlock()
}

func (p *Plugin) cleanupLoginRequests() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		cutoff := time.Now().Add(-p.loginRequestTTL)
		p.loginRequestsMu.Lock()
		for id, info := range p.loginRequests {
			if info.CreatedAt.Before(cutoff) {
				delete(p.loginRequests, id)
			}
		}
		p.loginRequestsMu.Unlock()
	}
}

func newLoginRequestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
