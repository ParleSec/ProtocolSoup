package crypto

import (
	"net/http"
	"net/url"
)

// HTTP Basic client authentication as OAuth 2.0 defines it. RFC 6749 Section
// 2.3.1: "The client identifier is encoded using the
// "application/x-www-form-urlencoded" encoding algorithm per Appendix B, and
// the encoded value is used as the username; the client password is encoded
// using the same algorithm and used as the password." Appendix B: "names and
// values MUST be encoded using the UTF-8 character encoding scheme [RFC3629]
// first; the resulting octet sequence then needs to be further encoded using
// the escaping rules defined in [W3C.REC-html401-19991224]."
//
// OpenID Connect Core 1.0 Section 9 defines client_secret_basic the same way:
// "in accordance with Section 2.3.1 of OAuth 2.0 [RFC6749] using the HTTP
// Basic authentication scheme."
//
// The encoding matters for any identifier or password with a character it
// changes: a colon would otherwise end the username early (RFC 7617 Section
// 2), and "+" and "%" mean something else once decoded.

// SetClientBasicAuth sets the Authorization header of a client's request to
// HTTP Basic credentials built from the form-encoded client identifier and
// client password.
func SetClientBasicAuth(r *http.Request, clientID, clientSecret string) {
	r.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(clientSecret))
}

// ClientBasicAuth reads HTTP Basic client credentials from a request and
// reverses the form encoding. ok reports whether the request carries Basic
// credentials at all. Credentials that are not validly form-encoded, such as
// a "%" that does not start an escape, come back as empty strings with ok
// true: the client attempted HTTP Basic authentication, and no client has an
// empty identifier, so the attempt fails as invalid_client.
func ClientBasicAuth(r *http.Request) (clientID, clientSecret string, ok bool) {
	username, password, ok := r.BasicAuth()
	if !ok {
		return "", "", false
	}
	clientID, idErr := url.QueryUnescape(username)
	clientSecret, secretErr := url.QueryUnescape(password)
	if idErr != nil || secretErr != nil {
		return "", "", true
	}
	return clientID, clientSecret, true
}
