// Package corspolicy holds the Cross-Origin Resource Sharing rules the
// single-process server and the gateway share.
package corspolicy

import "net/http"

// AllowedHeaders returns the request headers a browser on an allowed origin
// may send. The gateway answers a preflight request itself, before the service
// that serves the path sees it, so the gateway and the services allow the
// same headers: the protocols' own, the Looking Glass session headers, and
// the three the MCP Streamable HTTP transport mirrors the request body into.
func AllowedHeaders() []string {
	return []string{
		"Accept", "Authorization", "Content-Type", "DPoP", "X-Request-ID",
		"X-Looking-Glass-Session", "X-Looking-Glass-Session-Token",
		"If-Match", "If-None-Match",
		"MCP-Protocol-Version", "Mcp-Method", "Mcp-Name",
	}
}

// authorizationEndpointPath is the OpenID Provider's Authorization Endpoint.
const authorizationEndpointPath = "/oidc/authorize"

// ExceptAuthorizationEndpoint applies withCORS to every request but those for
// the OpenID Provider's Authorization Endpoint. OpenID Connect Discovery 1.0
// Section 3: "The Token Endpoint, UserInfo Endpoint, jwks_uri endpoint,
// Dynamic Client Registration Endpoint, and any other endpoints directly
// accessed by Clients SHOULD support the use of Cross-Origin Resource Sharing
// (CORS) [CORS] and/or other methods as appropriate to enable JavaScript
// Clients and other Browser-Based Clients to access them. The use of CORS at
// the Authorization Endpoint is NOT RECOMMENDED as it is redirected to by the
// client and not directly accessed."
func ExceptAuthorizationEndpoint(withCORS func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		shared := withCORS(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == authorizationEndpointPath {
				next.ServeHTTP(w, r)
				return
			}
			shared.ServeHTTP(w, r)
		})
	}
}
