package scim

import "github.com/ParleSec/ProtocolSoup/internal/plugin"

// ProtectedResources describes this service provider in OAuth 2.0 Protected
// Resource Metadata (RFC 9728): the identifier an access token's "aud" must
// contain here, the authorization server its "iss" must name, and the scopes
// that grant access.
func (p *Plugin) ProtectedResources() []plugin.ProtectedResource {
	return []plugin.ProtectedResource{{
		Resource:             p.resource,
		ResourceName:         "ProtocolSoup SCIM Service Provider",
		AuthorizationServers: []string{p.asIssuer},
		ScopesSupported:      []string{ScopeRead, ScopeWrite},
		// RFC 6750 Section 2.1 is the one method authorize accepts.
		BearerMethodsSupported: []string{"header"},
	}}
}
