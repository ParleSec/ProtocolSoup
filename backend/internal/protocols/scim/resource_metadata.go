package scim

import (
	"encoding/json"
	"net/http"

	"github.com/ParleSec/ProtocolSoup/internal/plugin"
)

// ProtectedResourceMetadataPaths is where this service provider's metadata is.
// It follows the resource identifier, which SCIM_RESOURCE configures.
func (p *Plugin) ProtectedResourceMetadataPaths() []string {
	if path := plugin.ProtectedResourceMetadataPath(p.resource); path != "" {
		return []string{path}
	}
	return nil
}

// handleProtectedResourceMetadata serves OAuth 2.0 Protected Resource Metadata
// (RFC 9728): the identifier an access token's "aud" must contain here, the
// authorization server its "iss" must name, and the scopes that grant access.
func (p *Plugin) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if !plugin.IsProtectedResourceMetadataRequest(r, p.resource) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"resource":              p.resource,
		"resource_name":         "ProtocolSoup SCIM Service Provider",
		"authorization_servers": []string{p.asIssuer},
		"scopes_supported":      []string{ScopeRead, ScopeWrite},
		// RFC 6750 Section 2.1 is the one method authorize accepts.
		"bearer_methods_supported": []string{"header"},
	})
}
