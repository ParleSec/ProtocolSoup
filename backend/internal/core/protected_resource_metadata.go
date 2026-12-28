package core

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/plugin"
)

// handleProtectedResourceMetadata serves the OAuth 2.0 Protected Resource
// Metadata (RFC 9728) of every resource the plugins in this process describe.
// Section 3.1: "A protected resource metadata document MUST be queried using
// an HTTP GET request at the previously specified URL."
func (s *Server) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	metadata := s.requestedProtectedResource(r)
	if metadata == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_ = json.NewEncoder(w).Encode(metadata)
}

// requestedProtectedResource is the resource whose metadata URL the request
// names, or nil. RFC 9728 Section 3.3: "The resource value returned MUST be
// identical to the protected resource's resource identifier value into which
// the well-known URI path suffix was inserted to create the URL used to
// retrieve the metadata." Identifiers on two hosts can share a path, so the
// host decides between them. A proxy may have replaced it, and then the
// resource on this deployment's own origin is the one requested.
func (s *Server) requestedProtectedResource(r *http.Request) *plugin.ProtectedResource {
	ownHost := ""
	if base, err := url.Parse(s.config.BaseURL); err == nil {
		ownHost = base.Host
	}
	var onOwnHost *plugin.ProtectedResource
	for _, resource := range s.protectedResources() {
		location := plugin.ProtectedResourceMetadataURL(resource.Resource)
		if location == nil || location.EscapedPath() != r.URL.EscapedPath() || location.RawQuery != r.URL.RawQuery {
			continue
		}
		if strings.EqualFold(location.Host, r.Host) {
			return resource
		}
		if strings.EqualFold(location.Host, ownHost) {
			onOwnHost = resource
		}
	}
	return onOwnHost
}

// protectedResources is one description for each resource identifier. Where
// plugins share an identifier, as the agentic registration server and the SSF
// Transmitter do at the origin, it is their descriptions combined: first those
// of the plugins that are the resource, then what an authorization server
// says of a resource that another process serves. The document is then the
// same whether the Transmitter runs in this process or in a service of its
// own.
func (s *Server) protectedResources() []*plugin.ProtectedResource {
	var own, servedElsewhere []plugin.ProtectedResource
	for _, p := range s.registry.List() {
		publisher, ok := p.(plugin.ProtectedResourcePublisher)
		if !ok {
			continue
		}
		for _, described := range publisher.ProtectedResources() {
			if described.ServedBy == "" {
				own = append(own, described)
			} else if _, running := s.registry.Get(described.ServedBy); !running {
				servedElsewhere = append(servedElsewhere, described)
			}
		}
	}

	var resources []*plugin.ProtectedResource
	for _, described := range append(own, servedElsewhere...) {
		at := slices.IndexFunc(resources, func(known *plugin.ProtectedResource) bool {
			return known.Resource == described.Resource
		})
		if at < 0 {
			resources = append(resources, &described)
			continue
		}
		combined := resources[at]
		combined.AuthorizationServers = union(combined.AuthorizationServers, described.AuthorizationServers)
		combined.ScopesSupported = union(combined.ScopesSupported, described.ScopesSupported)
		combined.BearerMethodsSupported = union(combined.BearerMethodsSupported, described.BearerMethodsSupported)
		combined.DPoPSigningAlgValuesSupported = union(combined.DPoPSigningAlgValuesSupported, described.DPoPSigningAlgValuesSupported)
		if combined.ResourceName == "" {
			combined.ResourceName = described.ResourceName
		}
		if combined.ResourceDocumentation == "" {
			combined.ResourceDocumentation = described.ResourceDocumentation
		}
	}
	return resources
}

// union is the values of both lists, each once, in order. It never writes to
// either list, which a plugin may share between calls.
func union(first, second []string) []string {
	values := slices.Clone(first)
	for _, value := range second {
		if !slices.Contains(values, value) {
			values = append(values, value)
		}
	}
	return values
}
