package oidc

import (
	"encoding/json"
	"net/http"
	"strings"
)

// authorizationServerWellKnown is the RFC 8414 Section 3 well-known suffix. The
// OP issuer is the pathless site origin, so its metadata document lives at the
// bare suffix with no path component appended.
const authorizationServerWellKnown = "/.well-known/oauth-authorization-server"

// AgentAuthMetadataProvider supplies the auth.md agent_auth block. The agentic
// registration plugin implements it. Keeping this an interface lets the OP
// advertise where agents register without importing that plugin.
type AgentAuthMetadataProvider interface {
	AgentAuthMetadata() map[string]interface{}
}

// SetAgentAuthProvider attaches the agentic registration server whose
// endpoints this OP should advertise.
func (p *Plugin) SetAgentAuthProvider(provider AgentAuthMetadataProvider) {
	p.agentAuth = provider
}

// handleAuthorizationServerMetadata serves OAuth 2.0 Authorization Server
// Metadata (RFC 8414) for the origin issuer.
//
// The OP already publishes an OpenID Provider configuration at
// /.well-known/openid-configuration, but RFC 8414 Section 5 keeps the two
// documents distinct: a plain OAuth 2.0 client resolving this issuer looks
// under oauth-authorization-server and has no reason to try the OpenID
// Connect location. Protected Resource Metadata names this issuer as an
// authorization server, so RFC 9728 Section 3 sends clients here and the
// document has to exist.
//
// RFC 8414 Section 3.3: "The "issuer" value returned MUST be identical to the
// authorization server's issuer identifier value into which the well-known
// URI string was inserted to create the URL used to retrieve the metadata."
// The OP issuer has no path component, so the bare well-known path is the one
// location derived from it. The same path under the plugin's own prefix would
// belong to an issuer ending in /oidc, which this server is not, so nothing is
// served there.
func (p *Plugin) handleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != authorizationServerWellKnown {
		http.NotFound(w, r)
		return
	}
	if p.mockIdP == nil {
		http.Error(w, "authorization server metadata unavailable", http.StatusServiceUnavailable)
		return
	}

	issuer := strings.TrimRight(p.mockIdP.GetIssuer(), "/")
	if issuer == "" {
		http.Error(w, "authorization server metadata unavailable", http.StatusServiceUnavailable)
		return
	}

	// Every value here is the one the OpenID Provider configuration reports
	// for the same issuer (discovery.go), because it describes the same
	// server.
	metadata := map[string]interface{}{
		"issuer":                 issuer,
		"authorization_endpoint": issuer + "/oidc/authorize",
		"token_endpoint":         issuer + "/oidc/token",
		"userinfo_endpoint":      issuer + "/oidc/userinfo",
		"jwks_uri":               issuer + "/oidc/.well-known/jwks.json",
		"revocation_endpoint":    issuer + "/oauth2/revoke",
		"introspection_endpoint": issuer + "/oauth2/introspect",
		"scopes_supported":       scopesSupported,
		// RFC 9728 Section 4. Every access token this server issues is for
		// UserInfo.
		"protected_resources":                   []string{p.userInfoResource()},
		"response_types_supported":              responseTypesSupported,
		"response_modes_supported":              responseModesSupported,
		"grant_types_supported":                 grantTypesSupported,
		"token_endpoint_auth_methods_supported": tokenEndpointAuthMethods,
		"code_challenge_methods_supported":      codeChallengeMethodsSupported,
		// RFC 9207 Section 3 / FAPI 2.0 SP §5.3.2.2
		"authorization_response_iss_parameter_supported": true,
		"service_documentation":                          issuer + "/auth.md",
	}
	// Client authentication at the token, revocation and introspection
	// endpoints (RFC 8414 Section 2), from the values the OpenID Provider
	// configuration publishes too (discovery.go).
	metadata["token_endpoint_auth_signing_alg_values_supported"] = clientAssertionSigningAlgs
	metadata["revocation_endpoint_auth_methods_supported"] = revocationEndpointAuthMethods
	metadata["revocation_endpoint_auth_signing_alg_values_supported"] = clientAssertionSigningAlgs
	metadata["introspection_endpoint_auth_methods_supported"] = introspectionEndpointAuthMethods
	if p.registrationEnabled() {
		metadata["registration_endpoint"] = issuer + "/oidc/register"
	}

	// auth.md profile extension. RFC 8414 Section 2 allows additional
	// metadata, and this is how an agent discovers that registration exists
	// and where it happens. The block carries its own token_endpoint because
	// the agent grants are served by the agentic registration server, not by
	// the OP token endpoint named above.
	if p.agentAuth != nil {
		metadata["agent_auth"] = p.agentAuth.AgentAuthMetadata()
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	json.NewEncoder(w).Encode(metadata)
}
