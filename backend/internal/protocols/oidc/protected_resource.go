package oidc

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
)

// userInfoResourcePath is the path of UserInfo, the one protected resource the
// OpenID Provider issues access tokens for (OpenID Connect Core 1.0 Section
// 5.3).
const userInfoResourcePath = "/oidc/userinfo"

// userInfoResourceMetadataPath is where its RFC 9728 metadata is published.
const userInfoResourceMetadataPath = plugin.ProtectedResourceWellKnown + userInfoResourcePath

// userInfoResource is the resource identifier of the UserInfo endpoint, the
// "resource" value of its RFC 9728 metadata. Every access token the OP issues
// carries it in "aud", and UserInfo accepts only a token that does (RFC 9068
// Section 4).
func (p *Plugin) userInfoResource() string {
	return strings.TrimRight(p.mockIdP.GetIssuer(), "/") + userInfoResourcePath
}

// resourceIndicatorError checks the "resource" parameter values of a request
// to the OP (RFC 8707 Section 2). The OP issues access tokens for one
// protected resource, UserInfo, so that is the only value it accepts. It
// returns the invalid_target description, or "" when the request is
// acceptable.
func (p *Plugin) resourceIndicatorError(resources []string) string {
	for _, value := range resources {
		// RFC 8707 Section 2: "Its value MUST be an absolute URI, as
		// specified by Section 4.3 of [RFC3986]. The URI MUST NOT include a
		// fragment component."
		parsed, err := url.Parse(value)
		if err != nil || !parsed.IsAbs() || parsed.Fragment != "" || strings.Contains(value, "#") {
			return "resource must be an absolute URI with no fragment component (RFC 8707 Section 2)"
		}
		if value != p.userInfoResource() {
			return "resource does not name a protected resource this OpenID Provider issues access tokens for"
		}
	}
	return ""
}

// emitTargetRejected records a refused resource indicator in Looking Glass.
func (p *Plugin) emitTargetRejected(sessionID, endpoint string, resources []string, description string) {
	p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "Resource Indicator Rejected", map[string]interface{}{
		"endpoint":          endpoint,
		"error":             "invalid_target",
		"error_description": description,
		"resource":          resources,
		"accepted_resource": p.userInfoResource(),
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeSecurityHint,
		Title:       "Access Tokens Are For UserInfo",
		Description: "The OpenID Provider audience-restricts every access token to its UserInfo endpoint and refuses a request for any other resource.",
		Severity:    "warning",
		Reference:   "RFC 8707 Section 2",
	})
}

// ProtectedResources describes UserInfo in OAuth 2.0 Protected Resource
// Metadata (RFC 9728).
func (p *Plugin) ProtectedResources() []plugin.ProtectedResource {
	if p.mockIdP == nil {
		return nil
	}
	issuer := strings.TrimRight(p.mockIdP.GetIssuer(), "/")
	return []plugin.ProtectedResource{{
		Resource:             p.userInfoResource(),
		ResourceName:         "ProtocolSoup UserInfo Endpoint",
		AuthorizationServers: []string{issuer},
		ScopesSupported:      scopesSupported,
		// RFC 6750 Section 2.1 (Authorization header) and Section 2.2
		// (form-encoded access_token parameter) are both accepted by
		// handleUserInfo. The URI query parameter of Section 2.3 is not.
		BearerMethodsSupported: []string{"header", "body"},
		ResourceDocumentation:  issuer + "/auth.md",
	}}
}

// writeUserInfoError writes a Bearer-protected resource error (RFC 6750
// Section 3). RFC 9728 Section 5.1 has the resource server point clients at its
// metadata document through the resource_metadata challenge parameter, so an
// agent that gets rejected can discover which authorization server issues
// tokens for UserInfo instead of having to guess.
func (p *Plugin) writeUserInfoError(w http.ResponseWriter, status int, errorCode, description string) {
	issuer := ""
	if p.mockIdP != nil {
		issuer = p.mockIdP.GetIssuer()
	}
	errorURI := oidcErrorURIs[errorCode]

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", protectedResourceChallenge(issuer, errorCode, description, errorURI))
	w.WriteHeader(status)

	response := map[string]string{
		"error":             errorCode,
		"error_description": description,
	}
	if errorURI != "" {
		response["error_uri"] = errorURI
	}
	json.NewEncoder(w).Encode(response)
}

// challengeUserInfo answers a UserInfo Request that carries no access token.
// RFC 6750 Section 3.1: "If the request lacks any authentication information
// (e.g., the client was unaware that authentication is necessary or attempted
// using an unsupported authentication method), the resource server SHOULD NOT
// include an error code or other error information." The challenge keeps the
// resource_metadata parameter of RFC 9728 Section 5.1, which names where the
// resource describes itself and is not error information.
func (p *Plugin) challengeUserInfo(w http.ResponseWriter, sessionID, reason string) {
	challenge := "Bearer"
	if p.mockIdP != nil {
		if issuer := p.mockIdP.GetIssuer(); issuer != "" {
			challenge += ` resource_metadata="` + strings.TrimRight(issuer, "/") + userInfoResourceMetadataPath + `"`
		}
	}
	p.emitEvent(sessionID, lookingglass.EventTypeSecurityWarning, "UserInfo Challenges The Client", map[string]interface{}{
		"endpoint":         "/oidc/userinfo",
		"status":           http.StatusUnauthorized,
		"www_authenticate": challenge,
		"reason":           reason,
	}, lookingglass.Annotation{
		Type:        lookingglass.AnnotationTypeExplanation,
		Title:       "A Challenge With No Error Code",
		Description: `"If the request lacks any authentication information (e.g., the client was unaware that authentication is necessary or attempted using an unsupported authentication method), the resource server SHOULD NOT include an error code or other error information." The answer is 401 with a Bearer challenge that names the resource's metadata and carries no error.`,
		Reference:   "RFC 6750 Section 3.1",
	})
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusUnauthorized)
}

func protectedResourceChallenge(issuer, errorCode, description, errorURI string) string {
	challenge := `Bearer error="` + errorCode + `", error_description="` + description + `"`
	if errorURI != "" {
		challenge += `, error_uri="` + errorURI + `"`
	}
	if issuer != "" {
		challenge += `, resource_metadata="` + strings.TrimRight(issuer, "/") + userInfoResourceMetadataPath + `"`
	}
	return challenge
}
