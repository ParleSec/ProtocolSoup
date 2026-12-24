package plugin

import (
	"net/url"
	"strings"
)

// ProtectedResourceWellKnown is the well-known URI string of RFC 9728 Section 3.
const ProtectedResourceWellKnown = "/.well-known/oauth-protected-resource"

// ProtectedResource is what a plugin publishes about an OAuth 2.0 protected
// resource, in the parameters of RFC 9728 Section 2. Section 3.2: "Parameters
// with zero values MUST be omitted from the response."
type ProtectedResource struct {
	Resource                      string   `json:"resource"`
	ResourceName                  string   `json:"resource_name,omitempty"`
	AuthorizationServers          []string `json:"authorization_servers,omitempty"`
	ScopesSupported               []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported        []string `json:"bearer_methods_supported,omitempty"`
	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported,omitempty"`
	ResourceDocumentation         string   `json:"resource_documentation,omitempty"`

	// ServedBy is the ID of the plugin that is this resource, set when an
	// authorization server describes a resource that another plugin serves.
	// That plugin's own description is published where it runs in the same
	// process.
	ServedBy string `json:"-"`
}

// ProtectedResourcePublisher is a plugin that is a protected resource, or that
// issues access tokens for one. The server publishes the metadata, because two
// plugins can describe one identifier and the metadata URL is derived from the
// identifier, not from the prefix a plugin is mounted under.
type ProtectedResourcePublisher interface {
	ProtectedResources() []ProtectedResource
}

// ProtectedResourceMetadataURL is where the metadata of a resource identifier
// is published. RFC 9728 Section 3: "Protected resources supporting metadata
// MUST make a JSON document containing metadata as specified in Section 2
// available at a URL formed by inserting a well-known URI string into the
// protected resource's resource identifier between the host component and the
// path and/or query components, if any." It is nil for a value no such URL can
// be formed from: one that is not an http or https URL, or that has a fragment.
func ProtectedResourceMetadataURL(resource string) *url.URL {
	parsed, err := url.Parse(resource)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || strings.Contains(resource, "#") {
		return nil
	}
	// RFC 9728 Section 3.1: "any terminating slash (/) following the host
	// component MUST be removed before inserting /.well-known/".
	path := parsed.EscapedPath()
	if path == "/" {
		path = ""
	}
	metadata, err := url.Parse(parsed.Scheme + "://" + parsed.Host + ProtectedResourceWellKnown + path)
	if err != nil {
		return nil
	}
	metadata.RawQuery = parsed.RawQuery
	return metadata
}
