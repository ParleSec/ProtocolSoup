package plugin

import (
	"net/http"
	"net/url"
	"strings"
)

// protectedResourceWellKnown is the well-known URI string of RFC 9728 Section 3.
const protectedResourceWellKnown = "/.well-known/oauth-protected-resource"

// ProtectedResourcePublisher is a plugin that serves OAuth 2.0 Protected
// Resource Metadata. The server mounts each path at the root of the origin,
// because the metadata URL is derived from the resource identifier and not
// from the prefix the plugin is mounted under.
type ProtectedResourcePublisher interface {
	ProtectedResourceMetadataPaths() []string
}

// ProtectedResourceMetadataPath is the path a protected resource publishes its
// metadata at. RFC 9728 Section 3: "Protected resources supporting metadata
// MUST make a JSON document containing metadata as specified in Section 2
// available at a URL formed by inserting a well-known URI string into the
// protected resource's resource identifier between the host component and the
// path and/or query components, if any."
//
// It is the path as the router matches it, and "" for an identifier with no
// such path: one that is not an http or https URL, or that has a query or a
// fragment.
func ProtectedResourceMetadataPath(resource string) string {
	parsed, err := url.Parse(resource)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" ||
		parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(resource, "#") || strings.ContainsAny(routePath(parsed), "{}*") {
		return ""
	}
	return protectedResourceWellKnown + strings.TrimSuffix(routePath(parsed), "/")
}

// IsProtectedResourceMetadataRequest reports whether a request is for the
// metadata of this resource. RFC 9728 Section 3.3: "The resource value returned
// MUST be identical to the protected resource's resource identifier value into
// which the well-known URI path suffix was inserted to create the URL used to
// retrieve the metadata." So no other path is answered with it.
func IsProtectedResourceMetadataRequest(r *http.Request, resource string) bool {
	path := ProtectedResourceMetadataPath(resource)
	return path != "" && routePath(r.URL) == path
}

// routePath is the path chi routes a URL by: the encoded form only where it
// differs from the default encoding of the decoded one.
func routePath(u *url.URL) string {
	if u.RawPath != "" {
		return u.RawPath
	}
	return u.Path
}
