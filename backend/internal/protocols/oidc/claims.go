package oidc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
)

// handleUserInfo handles the UserInfo endpoint
func (p *Plugin) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	sessionID := p.getSessionFromRequest(r)

	// Emit UserInfo request
	p.emitEvent(sessionID, lookingglass.EventTypeFlowStep, "UserInfo Request", map[string]interface{}{
		"step":              9,
		"from":              "Client",
		"to":                "OpenID Provider",
		"endpoint":          "/oidc/userinfo",
		"method":            r.Method,
		"has_authorization": r.Header.Get("Authorization") != "",
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "UserInfo Endpoint",
		Description: "Returns claims about the authenticated user. The access token determines which claims are returned based on the scopes.",
		Reference:   "OpenID Connect Core 1.0 Section 5.3",
	})

	// Extract the access token. RFC 6750 defines two transmission methods the
	// UserInfo endpoint accepts: the Authorization request header field
	// (Section 2.1) and, for form-encoded bodies, an access_token form parameter
	// (Section 2.2). A client MUST NOT use more than one method per request
	// (Section 2); doing so is an invalid_request.
	authHeader := r.Header.Get("Authorization")
	var bodyToken string
	if r.Method == http.MethodPost {
		// Only an application/x-www-form-urlencoded body may carry the token
		// (RFC 6750 Section 2.2).
		if ct := r.Header.Get("Content-Type"); strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "application/x-www-form-urlencoded") {
			if err := r.ParseForm(); err == nil {
				bodyToken = r.PostForm.Get("access_token")
			}
		}
	}

	var accessToken string
	switch {
	case authHeader != "" && bodyToken != "":
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Multiple Token Methods", map[string]interface{}{
			"error":    "invalid_request",
			"endpoint": "/oidc/userinfo",
		})
		p.writeUserInfoError(w, http.StatusBadRequest, "invalid_request", "More than one method used to transmit the access token (RFC 6750 Section 2)")
		return
	case authHeader != "":
		scheme, presented, _ := strings.Cut(strings.TrimSpace(authHeader), " ")
		if !strings.EqualFold(scheme, "Bearer") {
			// An Authorization header for another scheme is an attempt
			// "using an unsupported authentication method": the request
			// carries no access token.
			p.challengeUserInfo(w, sessionID, "the Authorization header does not use the Bearer scheme")
			return
		}
		if strings.TrimSpace(presented) == "" {
			p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Invalid Authorization Format", map[string]interface{}{
				"error":           "invalid_token",
				"authorization":   authHeader,
				"expected_scheme": "Bearer",
			})
			p.writeUserInfoError(w, http.StatusUnauthorized, "invalid_token", "Invalid Authorization header format")
			return
		}
		accessToken = presented
	case bodyToken != "":
		accessToken = bodyToken
	default:
		p.challengeUserInfo(w, sessionID, "the request carries no access token")
		return
	}

	// Validate the access token. UserInfo is an OAuth 2.0 Protected Resource
	// (OpenID Connect Core 1.0 Section 5.3), so it runs the resource server
	// validation of RFC 9068 Section 4: the typ header is at+jwt, iss is the
	// OP issuer, aud names UserInfo, the signature verifies with the key of
	// the OP's JWK Set that the kid names and the token has not expired. "In
	// particular, in case of any failure in the validation
	// checks listed above, the authorization server response MUST include
	// the error code "invalid_token"."
	jwtService := p.mockIdP.JWTService()
	claims, err := jwtService.ValidateAccessToken(accessToken, p.mockIdP.GetIssuer(), p.userInfoResource())
	if err != nil {
		description := "Token validation failed"
		eventData := map[string]interface{}{
			"endpoint":     "/oidc/userinfo",
			"error":        "invalid_token",
			"reason":       err.Error(),
			"token_length": len(accessToken),
		}
		var tokenErr *crypto.AccessTokenError
		if errors.As(err, &tokenErr) && tokenErr.Check != "signature" {
			description = "The access token is not valid at UserInfo: its " + tokenErr.Check + " does not match (RFC 9068 Section 4)"
			eventData["failed_check"] = tokenErr.Check
			eventData["expected_issuer"] = p.mockIdP.GetIssuer()
			eventData["expected_audience"] = p.userInfoResource()
		}
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Token Validation Failed", eventData, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeSecurityHint,
			Title:       "JWT Access Token Validation",
			Description: "UserInfo accepts a JWT only when its typ header says at+jwt, its iss is the OpenID Provider, its aud names UserInfo, its signature verifies with the key of the OpenID Provider's JWK Set that its kid names and it has not expired. An ID Token, a refresh token or an access token issued for another resource fails one of these checks.",
			Severity:    "warning",
			Reference:   "RFC 9068 Section 4",
		})
		p.writeUserInfoError(w, http.StatusUnauthorized, "invalid_token", description)
		return
	}

	// A revoked access token MUST NOT grant access, even though its signature and
	// expiry still check out. This covers tokens revoked via the revocation
	// endpoint (RFC 7009) and tokens revoked because their authorization code was
	// replayed (RFC 6749 Section 4.1.2). RFC 6750 Section 3.1 maps a revoked
	// token to the invalid_token error with a 401 response.
	if p.mockIdP.IsTokenRevoked(accessToken) {
		p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Revoked Token Presented", map[string]interface{}{
			"error":    "invalid_token",
			"endpoint": "/oidc/userinfo",
		})
		p.writeUserInfoError(w, http.StatusUnauthorized, "invalid_token", "The access token has been revoked (RFC 6750 Section 3.1)")
		return
	}

	// The access-token subject is the client-visible public or pairwise
	// identifier. Resolve it through the client the token was issued to, its
	// client_id claim (RFC 8693 Section 4.3), so claim lookup uses the
	// canonical local identity while UserInfo returns the same sub.
	tokenSubject, ok := claims["sub"].(string)
	if !ok {
		p.writeUserInfoError(w, http.StatusUnauthorized, "invalid_token", "Missing subject claim")
		return
	}
	clientID, ok := claims["client_id"].(string)
	if !ok {
		p.writeUserInfoError(w, http.StatusUnauthorized, "invalid_token", "Missing client_id claim")
		return
	}
	client, exists := p.mockIdP.GetClient(clientID)
	if !exists {
		p.writeUserInfoError(w, http.StatusUnauthorized, "invalid_token", "Unknown client_id claim")
		return
	}
	userID, found := p.mockIdP.ResolveUserIDForSubject(client, tokenSubject)
	if !found {
		p.writeUserInfoError(w, http.StatusUnauthorized, "invalid_token", "Unknown subject claim")
		return
	}

	// Get scope from token
	scopeStr, _ := claims["scope"].(string)
	scopes := strings.Split(scopeStr, " ")

	// Get user claims based on scopes
	userClaims := p.mockIdP.CreateUserInfoResponse(userID, scopes)
	if userClaims == nil {
		writeOIDCError(w, http.StatusNotFound, "invalid_request", "User not found")
		return
	}
	userClaims["sub"] = tokenSubject

	// Honour the claims request parameter (OpenID Connect Core 1.0 Section 5.5):
	// claims the client explicitly requested for the UserInfo endpoint are
	// returned alongside the scope-derived claims, sourced from the user record.
	// The requested claim names travel with the access token from the
	// authorization request.
	if requested := requestedUserInfoClaimsFromToken(claims); len(requested) > 0 {
		for name, value := range p.mockIdP.UserClaimsByNames(userID, requested) {
			if _, present := userClaims[name]; !present {
				userClaims[name] = value
			}
		}
	}

	// Emit UserInfo response
	p.emitEvent(sessionID, lookingglass.EventTypeResponseReceived, "UserInfo Response", map[string]interface{}{
		"user_id":      userID,
		"scopes":       scopes,
		"scope":        scopeStr,
		"claims":       keysFromMap(userClaims),
		"claims_count": len(userClaims),
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "UserInfo Claims",
		Description: "The claims returned depend on the scopes in the access token: openid→sub, profile→name/etc, email→email/verified",
		Reference:   "OpenID Connect Core 1.0 Section 5.4",
	})

	// Signed UserInfo (OIDC Core 1.0 Section 5.3.2): when the client registered
	// userinfo_signed_response_alg=RS256, return application/jwt instead of JSON.
	if strings.EqualFold(client.UserinfoSignedResponseAlg, "RS256") {
		// OIDC Core 1.0 Section 5.3.2: a signed UserInfo JWT MUST identify the
		// OP and intended RP. These are JWT envelope claims, not user-profile
		// attributes, so they are added only to the signed representation.
		userClaims["iss"] = p.mockIdP.GetIssuer()
		userClaims["aud"] = clientID
		signed, err := jwtService.SignClaimsRS256(userClaims)
		if err != nil {
			writeOIDCError(w, http.StatusInternalServerError, "server_error", "Failed to sign UserInfo response")
			return
		}
		p.emitEvent(sessionID, lookingglass.EventTypeResponseReceived, "Signed UserInfo JWT", map[string]interface{}{
			"alg":       "RS256",
			"client_id": clientID,
			"format":    "application/jwt",
		}, lookingglass.Annotation{
			Type:        lookingglass.AnnotationTypeExplanation,
			Title:       "Signed UserInfo",
			Description: "The UserInfo response is a JWT signed with RS256 because the client registered userinfo_signed_response_alg=RS256.",
			Reference:   "OpenID Connect Core 1.0 Section 5.3.2",
		})
		w.Header().Set("Content-Type", "application/jwt")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(signed))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(userClaims)
}

func keysFromMap(input map[string]interface{}) []string {
	keys := make([]string, 0, len(input))
	for key := range input {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// requestedUserInfoClaimsTokenKey is the private access-token claim that carries
// the UserInfo claim names a client requested via the claims parameter (OpenID
// Connect Core 1.0 Section 5.5). It is request metadata, not an identity claim,
// so it does not breach the Section 5.4 rule about embedding identity claims in
// tokens; the UserInfo endpoint reads it to know which extra claims to return.
const requestedUserInfoClaimsTokenKey = "requested_userinfo_claims"

// claimRequest is one member of the userinfo or id_token object of the claims
// request parameter (OpenID Connect Core 1.0 Section 5.5.1).
type claimRequest struct {
	// essential is the "essential" member. "The default is false."
	essential bool
	// values holds the "value" member and the members of "values": the Claim
	// Values the client asked for. It is empty when the request names neither,
	// and then any value satisfies the request.
	values []json.RawMessage
}

// accepts reports whether value is a Claim Value the request asked for.
// Section 5.5.1: "An equality comparison is used to determine whether the
// requested Claim value matches." Both sides are compared as JSON.
func (c claimRequest) accepts(value interface{}) bool {
	if len(c.values) == 0 {
		return true
	}
	have, err := json.Marshal(value)
	if err != nil {
		return false
	}
	for _, raw := range c.values {
		var decoded interface{}
		if err := json.Unmarshal(raw, &decoded); err != nil {
			continue
		}
		if want, err := json.Marshal(decoded); err == nil && bytes.Equal(have, want) {
			return true
		}
	}
	return false
}

// requestedClaims holds the individual Claims a client asked for via the
// claims request parameter (OpenID Connect Core 1.0 Section 5.5), split by the
// delivery location the client targeted.
type requestedClaims struct {
	userInfo map[string]claimRequest
	idToken  map[string]claimRequest
}

// parseClaimsParameter parses the OIDC claims request parameter (OpenID Connect
// Core 1.0 Section 5.5). An empty value yields (nil, nil). A value that is not
// a JSON object is malformed, returning an error so the caller can reject the
// request with invalid_request. Top-level members other than userinfo and
// id_token are ignored: "Any members used that are not understood MUST be
// ignored."
func parseClaimsParameter(raw string) (*requestedClaims, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var top struct {
		UserInfo map[string]json.RawMessage `json:"userinfo"`
		IDToken  map[string]json.RawMessage `json:"id_token"`
	}
	if err := json.Unmarshal([]byte(raw), &top); err != nil {
		return nil, err
	}
	userInfo, err := parseClaimRequests(top.UserInfo)
	if err != nil {
		return nil, err
	}
	idToken, err := parseClaimRequests(top.IDToken)
	if err != nil {
		return nil, err
	}
	return &requestedClaims{userInfo: userInfo, idToken: idToken}, nil
}

// parseClaimRequests reads the members of a userinfo or id_token object.
// Section 5.5.1: "The member values MUST be one of the following": null, or a
// JSON object whose essential, value and values members this OP understands.
// "Other members MAY be defined to provide additional information about the
// requested Claims. Any members used that are not understood MUST be ignored."
func parseClaimRequests(members map[string]json.RawMessage) (map[string]claimRequest, error) {
	if len(members) == 0 {
		return nil, nil
	}
	requests := make(map[string]claimRequest, len(members))
	for name, raw := range members {
		trimmed := bytes.TrimSpace(raw)
		if bytes.Equal(trimmed, []byte("null")) {
			requests[name] = claimRequest{}
			continue
		}
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return nil, fmt.Errorf("the request for the %s Claim is neither null nor a JSON object", name)
		}
		var member struct {
			Essential bool              `json:"essential"`
			Value     json.RawMessage   `json:"value"`
			Values    []json.RawMessage `json:"values"`
		}
		if err := json.Unmarshal(trimmed, &member); err != nil {
			return nil, fmt.Errorf("the request for the %s Claim is malformed: %w", name, err)
		}
		request := claimRequest{essential: member.Essential}
		if value := bytes.TrimSpace(member.Value); len(value) > 0 && !bytes.Equal(value, []byte("null")) {
			request.values = append(request.values, member.Value)
		}
		request.values = append(request.values, member.Values...)
		requests[name] = request
	}
	return requests, nil
}

// requestedClaimValues returns the individually requested Claims the End-User
// holds a value for and whose value the request accepts. Section 5.5.1: "When
// the Claim value does not match the requested value, the Claim is not
// included in the response."
func (p *Plugin) requestedClaimValues(userID string, requests map[string]claimRequest) map[string]interface{} {
	names := make([]string, 0, len(requests))
	for name := range requests {
		names = append(names, name)
	}
	sort.Strings(names)
	claims := p.mockIdP.UserClaimsByNames(userID, names)
	for name, value := range claims {
		if !requests[name].accepts(value) {
			delete(claims, name)
		}
	}
	return claims
}

// requestedUserInfoClaimNames builds the access-token custom-claims map that
// carries the names of the Claims requested for the UserInfo endpoint via the
// claims parameter that the End-User holds an accepted value for. It returns
// nil when there are none, so the token gains no extra claim.
func (p *Plugin) requestedUserInfoClaimNames(userID, rawClaims string) map[string]interface{} {
	rc, err := parseClaimsParameter(rawClaims)
	if err != nil || rc == nil {
		return nil
	}
	names := keysFromMap(p.requestedClaimValues(userID, rc.userInfo))
	if len(names) == 0 {
		return nil
	}
	return map[string]interface{}{requestedUserInfoClaimsTokenKey: names}
}

// essentialACRUnmet reports whether the claims parameter requests acr for the
// ID Token as an Essential Claim with values that do not include the one
// Authentication Context Class this OP performs (Section 5.5.1.1).
func essentialACRUnmet(requested *requestedClaims) bool {
	if requested == nil {
		return false
	}
	request, present := requested.idToken["acr"]
	return present && request.essential && len(request.values) > 0 && !request.accepts(acrSingleFactorLogin)
}

// requestedUserInfoClaimsFromToken extracts the requested UserInfo claim names
// from a validated access token's claims. After a JWT round-trip a JSON array
// decodes to []interface{}, so both that and []string are handled.
func requestedUserInfoClaimsFromToken(claims map[string]interface{}) []string {
	raw, ok := claims[requestedUserInfoClaimsTokenKey]
	if !ok {
		return nil
	}
	switch v := raw.(type) {
	case []string:
		return v
	case []interface{}:
		names := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				names = append(names, s)
			}
		}
		return names
	}
	return nil
}

// StandardClaims defines the standard OIDC claims and their descriptions
var StandardClaims = map[string]ClaimDefinition{
	// Required claims
	"sub": {
		Name:        "sub",
		Description: "Subject - Identifier for the End-User at the Issuer",
		Required:    true,
		Scope:       "openid",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"iss": {
		Name:        "iss",
		Description: "Issuer - Issuer Identifier for the Issuer of the response",
		Required:    true,
		Scope:       "openid",
		RFCSection:  "OpenID Connect Core 1.0 Section 2",
	},
	"aud": {
		Name:        "aud",
		Description: "Audience - Audience(s) that this ID Token is intended for",
		Required:    true,
		Scope:       "openid",
		RFCSection:  "OpenID Connect Core 1.0 Section 2",
	},
	"exp": {
		Name:        "exp",
		Description: "Expiration time - Time at which the ID Token expires",
		Required:    true,
		Scope:       "openid",
		RFCSection:  "OpenID Connect Core 1.0 Section 2",
	},
	"iat": {
		Name:        "iat",
		Description: "Issued At - Time at which the JWT was issued",
		Required:    true,
		Scope:       "openid",
		RFCSection:  "OpenID Connect Core 1.0 Section 2",
	},

	// Optional standard claims
	"auth_time": {
		Name:        "auth_time",
		Description: "Time when the End-User authentication occurred",
		Required:    false,
		Scope:       "openid",
		RFCSection:  "OpenID Connect Core 1.0 Section 2",
	},
	"nonce": {
		Name:        "nonce",
		Description: "String value used to associate a Client session with an ID Token",
		Required:    false,
		Scope:       "openid",
		RFCSection:  "OpenID Connect Core 1.0 Section 2",
	},
	"acr": {
		Name:        "acr",
		Description: "Authentication Context Class Reference",
		Required:    false,
		Scope:       "openid",
		RFCSection:  "OpenID Connect Core 1.0 Section 2",
	},
	"amr": {
		Name:        "amr",
		Description: "Authentication Methods References",
		Required:    false,
		Scope:       "openid",
		RFCSection:  "OpenID Connect Core 1.0 Section 2",
	},
	"azp": {
		Name:        "azp",
		Description: "Authorized party - The party to which the ID Token was issued",
		Required:    false,
		Scope:       "openid",
		RFCSection:  "OpenID Connect Core 1.0 Section 2",
	},

	// Profile scope claims
	"name": {
		Name:        "name",
		Description: "End-User's full name in displayable form",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"family_name": {
		Name:        "family_name",
		Description: "Surname(s) or last name(s) of the End-User",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"given_name": {
		Name:        "given_name",
		Description: "Given name(s) or first name(s) of the End-User",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"middle_name": {
		Name:        "middle_name",
		Description: "Middle name(s) of the End-User",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"nickname": {
		Name:        "nickname",
		Description: "Casual name of the End-User",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"preferred_username": {
		Name:        "preferred_username",
		Description: "Shorthand name by which the End-User wishes to be referred to",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"profile": {
		Name:        "profile",
		Description: "URL of the End-User's profile page",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"picture": {
		Name:        "picture",
		Description: "URL of the End-User's profile picture",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"website": {
		Name:        "website",
		Description: "URL of the End-User's Web page or blog",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"gender": {
		Name:        "gender",
		Description: "End-User's gender",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"birthdate": {
		Name:        "birthdate",
		Description: "End-User's birthday in ISO 8601 format",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"zoneinfo": {
		Name:        "zoneinfo",
		Description: "String from zoneinfo time zone database representing the End-User's time zone",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"locale": {
		Name:        "locale",
		Description: "End-User's locale, represented as a BCP47 language tag",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"updated_at": {
		Name:        "updated_at",
		Description: "Time the End-User's information was last updated",
		Required:    false,
		Scope:       "profile",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},

	// Email scope claims
	"email": {
		Name:        "email",
		Description: "End-User's preferred e-mail address",
		Required:    false,
		Scope:       "email",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"email_verified": {
		Name:        "email_verified",
		Description: "True if the End-User's e-mail address has been verified",
		Required:    false,
		Scope:       "email",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},

	// Address scope claims
	"address": {
		Name:        "address",
		Description: "End-User's preferred postal address (JSON object)",
		Required:    false,
		Scope:       "address",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},

	// Phone scope claims
	"phone_number": {
		Name:        "phone_number",
		Description: "End-User's preferred telephone number",
		Required:    false,
		Scope:       "phone",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
	"phone_number_verified": {
		Name:        "phone_number_verified",
		Description: "True if the End-User's phone number has been verified",
		Required:    false,
		Scope:       "phone",
		RFCSection:  "OpenID Connect Core 1.0 Section 5.1",
	},
}

// ClaimDefinition defines metadata about an OIDC claim
type ClaimDefinition struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
	Scope       string `json:"scope"`
	RFCSection  string `json:"rfc_section"`
}

// ScopeDefinitions defines the standard OIDC scopes
var ScopeDefinitions = map[string]ScopeDefinition{
	"openid": {
		Name:        "openid",
		Description: "Required scope for OpenID Connect. Returns the sub claim.",
		Required:    true,
		Claims:      []string{"sub"},
	},
	"profile": {
		Name:        "profile",
		Description: "Requests access to the End-User's default profile Claims.",
		Required:    false,
		Claims:      []string{"name", "family_name", "given_name", "middle_name", "nickname", "preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at"},
	},
	"email": {
		Name:        "email",
		Description: "Requests access to the email and email_verified Claims.",
		Required:    false,
		Claims:      []string{"email", "email_verified"},
	},
	"address": {
		Name:        "address",
		Description: "Requests access to the address Claim.",
		Required:    false,
		Claims:      []string{"address"},
	},
	"phone": {
		Name:        "phone",
		Description: "Requests access to the phone_number and phone_number_verified Claims.",
		Required:    false,
		Claims:      []string{"phone_number", "phone_number_verified"},
	},
}

// ScopeDefinition defines metadata about an OIDC scope
type ScopeDefinition struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Required    bool     `json:"required"`
	Claims      []string `json:"claims"`
}

// GetClaimsForScopes returns the claims associated with the given scopes
func GetClaimsForScopes(scopes []string) []string {
	claimsMap := make(map[string]bool)
	for _, scope := range scopes {
		if scopeDef, exists := ScopeDefinitions[scope]; exists {
			for _, claim := range scopeDef.Claims {
				claimsMap[claim] = true
			}
		}
	}

	claims := make([]string, 0, len(claimsMap))
	for claim := range claimsMap {
		claims = append(claims, claim)
	}
	return claims
}

// OIDC/OAuth2 error URIs - links to relevant OIDC documentation
var oidcErrorURIs = map[string]string{
	"invalid_request":           "https://openid.net/specs/openid-connect-core-1_0.html#AuthError",
	"invalid_client":            "https://openid.net/specs/openid-connect-core-1_0.html#TokenErrorResponse",
	"invalid_grant":             "https://openid.net/specs/openid-connect-core-1_0.html#TokenErrorResponse",
	"unauthorized_client":       "https://openid.net/specs/openid-connect-core-1_0.html#AuthError",
	"unsupported_grant_type":    "https://openid.net/specs/openid-connect-core-1_0.html#TokenErrorResponse",
	"invalid_scope":             "https://openid.net/specs/openid-connect-core-1_0.html#AuthError",
	"unsupported_response_type": "https://openid.net/specs/openid-connect-core-1_0.html#AuthError",
	"access_denied":             "https://openid.net/specs/openid-connect-core-1_0.html#AuthError",
	"server_error":              "https://openid.net/specs/openid-connect-core-1_0.html#AuthError",
	"invalid_token":             "https://openid.net/specs/openid-connect-core-1_0.html#UserInfoError",
	"login_required":            "https://openid.net/specs/openid-connect-core-1_0.html#AuthError",
	"request_not_supported":     "https://openid.net/specs/openid-connect-core-1_0.html#AuthError",
	"request_uri_not_supported": "https://openid.net/specs/openid-connect-core-1_0.html#AuthError",
	"consent_required":          "https://openid.net/specs/openid-connect-core-1_0.html#AuthError",
	"interaction_required":      "https://openid.net/specs/openid-connect-core-1_0.html#AuthError",
}

// Helper function for OIDC errors - includes error_uri per RFC 6749 Section 5.2 and OIDC Core
func writeOIDCError(w http.ResponseWriter, status int, errorCode, description string) {
	writeOIDCErrorWithURI(w, status, errorCode, description, "")
}

// writeOIDCTokenError writes a token-endpoint error response (RFC 6749 Section
// 5.2). The token endpoint is not a Bearer-protected resource, so these errors
// MUST NOT carry a Bearer challenge. When the client attempted HTTP Basic
// authentication and it failed, the 401 MUST include a matching
// "WWW-Authenticate: Basic" header (RFC 6749 Section 5.2). Pass an empty
// wwwAuthenticate for every other case.
func writeOIDCTokenError(w http.ResponseWriter, status int, errorCode, description, wwwAuthenticate string) {
	w.Header().Set("Content-Type", "application/json")
	// RFC 6749 Section 5.1 requires no-store/no-cache on token responses; the
	// same applies to error responses so credentials are never cached.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if wwwAuthenticate != "" {
		w.Header().Set("WWW-Authenticate", wwwAuthenticate)
	}
	w.WriteHeader(status)

	response := map[string]string{
		"error":             errorCode,
		"error_description": description,
	}
	if uri, exists := oidcErrorURIs[errorCode]; exists {
		response["error_uri"] = uri
	}
	json.NewEncoder(w).Encode(response)
}

// basicChallenge returns the WWW-Authenticate value for a failed token-endpoint
// client authentication when the client used HTTP Basic, and "" otherwise so no
// Bearer challenge is emitted on the token endpoint (RFC 6749 Section 5.2).
func basicChallenge(clientAuthMethod string) string {
	if clientAuthMethod == "basic" {
		return `Basic realm="oidc"`
	}
	return ""
}

// writeOIDCErrorWithURI writes an OIDC-compliant error response with optional error_uri
func writeOIDCErrorWithURI(w http.ResponseWriter, status int, errorCode, description, errorURI string) {
	// Determine error_uri
	uri := errorURI
	if uri == "" {
		if defaultURI, exists := oidcErrorURIs[errorCode]; exists {
			uri = defaultURI
		}
	}

	// Build WWW-Authenticate header
	authHeader := `Bearer error="` + errorCode + `", error_description="` + description + `"`
	if uri != "" {
		authHeader += `, error_uri="` + uri + `"`
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", authHeader)
	w.WriteHeader(status)

	// Build response body
	response := map[string]string{
		"error":             errorCode,
		"error_description": description,
	}
	if uri != "" {
		response["error_uri"] = uri
	}

	json.NewEncoder(w).Encode(response)
}
