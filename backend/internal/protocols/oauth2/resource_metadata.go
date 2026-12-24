package oauth2

import (
	"slices"

	"github.com/ParleSec/ProtocolSoup/internal/dpop"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
)

// scopesSupported are the scope values this authorization server grants.
var scopesSupported = []string{"profile", "email", "api:read", "api:write", "ssf.read", "ssf.manage", "scim.read", "scim.write"}

// ProtectedResources describes the resources tokenAudience writes to "aud":
// /oauth2/resource, which this plugin serves, and the SSF Transmitter and the
// SCIM service provider, whose identifiers a deployment configures and which
// may run in another process. Of those two this server knows the identifier,
// the scopes and that it is their authorization server.
func (p *Plugin) ProtectedResources() []plugin.ProtectedResource {
	resources := []plugin.ProtectedResource{
		{
			Resource:     p.resourceURL(),
			ResourceName: "ProtocolSoup OAuth 2.0 Resource",
			// RFC 6750 Section 2.1 is the one method the resource accepts.
			BearerMethodsSupported:        []string{"header"},
			DPoPSigningAlgValuesSupported: dpop.AllowedAlgorithmsList,
		},
		{Resource: p.ssfResourceAudience(), ResourceName: "ProtocolSoup SSF Transmitter", ServedBy: "ssf"},
		{Resource: p.scimResourceAudience(), ResourceName: "ProtocolSoup SCIM Service Provider", ServedBy: "scim"},
	}
	for i := range resources {
		resources[i].AuthorizationServers = []string{p.issuer()}
		for _, scope := range scopesSupported {
			if p.scopeResource(scope) == resources[i].Resource {
				resources[i].ScopesSupported = append(resources[i].ScopesSupported, scope)
			}
		}
	}
	return resources
}

// protectedResources is the "protected_resources" value of this server's
// metadata. RFC 9728 Section 4: "JSON array containing a list of resource
// identifiers for OAuth protected resources that can be used with this
// authorization server." A configured identifier that no metadata URL can be
// formed from is left out, since a client could not look it up.
func (p *Plugin) protectedResources() []string {
	var identifiers []string
	for _, resource := range p.ProtectedResources() {
		if plugin.ProtectedResourceMetadataURL(resource.Resource) != nil && !slices.Contains(identifiers, resource.Resource) {
			identifiers = append(identifiers, resource.Resource)
		}
	}
	return identifiers
}
