package agentauth

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/plugin"
)

// ProtectedResources describes the resource mintAccessToken writes to "aud",
// the origin, in OAuth 2.0 Protected Resource Metadata (RFC 9728).
func (p *Plugin) ProtectedResources() []plugin.ProtectedResource {
	return []plugin.ProtectedResource{{
		Resource:              p.origin(),
		ResourceName:          "ProtocolSoup",
		AuthorizationServers:  []string{p.issuer()},
		ScopesSupported:       scopesSupported,
		ResourceDocumentation: p.origin() + "/auth.md",
	}}
}

// scopesSupported are the scope values this authorization server grants.
var scopesSupported = []string{"agent:read", "agent:write"}

// handleAuthorizationServerMetadata serves RFC 8414 Authorization Server
// Metadata for the agentic registration server, extended with the auth.md
// agent_auth block that tells an agent where to register.
//
// RFC 8414 Section 3 places the document "at a path formed by inserting a
// well-known URI string into the authorization server's issuer identifier
// between the host component and the path component, if any", which for
// this issuer is /.well-known/oauth-authorization-server/agentauth. It is
// also served under the issuer's own path. Any other suffix names a
// different issuer, whose metadata this is not.
func (p *Plugin) handleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	switch strings.TrimRight(r.URL.Path, "/") {
	case "/.well-known/oauth-authorization-server/agentauth", "/agentauth/.well-known/oauth-authorization-server":
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeJSONCacheable(w, http.StatusOK, p.AuthorizationServerMetadata())
}

// AuthorizationServerMetadata builds this server's RFC 8414 document. It is
// exported so the origin-level authorization server can embed the same
// agent_auth block instead of maintaining a second copy of the endpoint list.
func (p *Plugin) AuthorizationServerMetadata() map[string]interface{} {
	issuer := p.issuer()

	return map[string]interface{}{
		"issuer":         issuer,
		"token_endpoint": issuer + "/token",
		// RFC 7009 Section 2 revocation for identity assertions. The endpoint
		// authenticates no client: the claim_token it is handed is the only
		// credential an agent holds. RFC 8414 Section 2 says of
		// revocation_endpoint_auth_methods_supported: "If omitted, the
		// default is "client_secret_basic"", which this endpoint does not
		// implement, so the method it does use is stated.
		"revocation_endpoint":                        issuer + "/revoke",
		"revocation_endpoint_auth_methods_supported": []string{"none"},
		"jwks_uri": p.origin() + "/api/.well-known/jwks.json",

		// grant_types_supported is stated because RFC 8414 Section 2 says of
		// it: "If omitted, the default value is "["authorization_code",
		// "implicit"]"", and this server supports neither.
		"grant_types_supported": []string{grantTypeJWTBearer, grantTypeClaim},
		// There is no authorization_endpoint and no response_types_supported.
		// No grant type here uses the authorization endpoint, so the server
		// supports zero response types, and RFC 8414 Section 3.2 says:
		// "Claims with zero elements MUST be omitted from the response."
		"scopes_supported": scopesSupported,
		// RFC 9728 Section 4.
		"protected_resources": []string{p.origin()},
		// The assertion is signed by the server that consumes it, so there is
		// no separate client authentication step at the token endpoint, and
		// token_endpoint_auth_signing_alg_values_supported is left out: RFC
		// 8414 Section 2 defines it for "the JWT [JWT] used to authenticate
		// the client at the token endpoint for the "private_key_jwt" and
		// "client_secret_jwt" authentication methods", and neither is
		// supported here.
		"token_endpoint_auth_methods_supported": []string{"none"},
		"service_documentation":                 p.origin() + "/auth.md",

		"agent_auth": p.AgentAuthMetadata(),
	}
}

// AgentAuthMetadata is the auth.md profile extension. Every URL in it is a
// route this plugin actually serves.
func (p *Plugin) AgentAuthMetadata() map[string]interface{} {
	issuer := p.issuer()

	return map[string]interface{}{
		// Where an agent reads the procedure in prose.
		"skill": p.origin() + "/auth.md",

		// register_uri and identity_endpoint name the same route. The auth.md
		// reference implementation calls it identity_endpoint; the published
		// discovery skill looks for register_uri. Both are given so an agent
		// following either one arrives at the endpoint that exists.
		"register_uri":          issuer + "/identity",
		"identity_endpoint":     issuer + "/identity",
		"claim_endpoint":        issuer + "/identity/claim",
		"claim_uri":             issuer + "/identity/claim",
		"revocation_uri":        issuer + "/revoke",
		"token_endpoint":        issuer + "/token",
		"verification_uri":      issuer + "/claim",
		"grant_types_supported": []string{grantTypeJWTBearer, grantTypeClaim},

		// Only anonymous registration is implemented. ID-JAG is omitted
		// deliberately: verifying one requires an agent provider's key set,
		// and this deployment federates with none, so claiming support would
		// tell an agent its assertion had been checked when it had not.
		"identity_types_supported": []string{identityTypeAnonymous},
		"anonymous": map[string]interface{}{
			"credential_types_supported": []string{credentialTypeJWT},
			"claim_uri":                  issuer + "/identity/claim",
			"scopes_before_claim":        []string{scopePreClaim},
			"scopes_after_claim":         scopesSupported,
		},

		"events_supported": []string{eventAssertionRevoked},
	}
}

// writeJSONCacheable writes JSON without the no-store header that credential
// responses carry, since metadata is public and worth caching.
func writeJSONCacheable(w http.ResponseWriter, status int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}
