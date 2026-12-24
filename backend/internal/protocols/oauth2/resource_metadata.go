package oauth2

import (
	"net/http"

	"github.com/ParleSec/ProtocolSoup/internal/dpop"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
)

// scopesSupported are the scope values this authorization server grants.
var scopesSupported = []string{"profile", "email", "api:read", "api:write", "ssf.read", "ssf.manage", "scim.read", "scim.write"}

// protectedResources is the "protected_resources" value of this server's
// metadata. RFC 9728 Section 4: "JSON array containing a list of resource
// identifiers for OAuth protected resources that can be used with this
// authorization server." The values are the ones tokenAudience writes to
// "aud", so a client can learn an identifier that the deployment configures.
//
// The SSF Transmitter is not listed. Its identifier is the origin, and the
// metadata published there does not name the ssf scopes. Section 4:
// "Authorization servers MAY choose not to advertise some supported protected
// resources even when this parameter is used."
func (p *Plugin) protectedResources() []string {
	return []string{p.resourceURL(), p.scimResourceAudience()}
}

// ProtectedResourceMetadataPaths is where the metadata of /oauth2/resource is.
func (p *Plugin) ProtectedResourceMetadataPaths() []string {
	if path := plugin.ProtectedResourceMetadataPath(p.resourceURL()); path != "" {
		return []string{path}
	}
	return nil
}

// handleProtectedResourceMetadata serves the OAuth 2.0 Protected Resource
// Metadata (RFC 9728) of /oauth2/resource.
func (p *Plugin) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if !plugin.IsProtectedResourceMetadataRequest(r, p.resourceURL()) {
		http.NotFound(w, r)
		return
	}
	scopes := []string{}
	for _, scope := range scopesSupported {
		if p.scopeResource(scope) == p.resourceURL() {
			scopes = append(scopes, scope)
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"resource":              p.resourceURL(),
		"resource_name":         "ProtocolSoup OAuth 2.0 Resource",
		"authorization_servers": []string{p.issuer()},
		"scopes_supported":      scopes,
		// RFC 6750 Section 2.1 is the one method the resource accepts.
		"bearer_methods_supported":          []string{"header"},
		"dpop_signing_alg_values_supported": dpop.AllowedAlgorithmsList,
	})
}
