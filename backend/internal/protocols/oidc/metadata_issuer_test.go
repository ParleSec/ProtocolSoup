package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// The tests in this file cover the OpenID Provider's side of OAuth 2.0
// Authorization Server Metadata (RFC 8414), Authorization Server Issuer
// Identification (RFC 9207) and the RFC 6750 Section 3.1 challenge that RFC
// 9068 Section 4 has UserInfo follow.

// RFC 8414 Section 3.3: "The "issuer" value returned MUST be identical to the
// authorization server's issuer identifier value into which the well-known
// URI string was inserted to create the URL used to retrieve the metadata."
// The OpenID Provider's issuer is the origin, so the routes the plugin
// registers on the origin and under its mount answer at the bare well-known
// path and nowhere under /oidc, which is the location of an issuer identifier
// that does not exist.
func TestAuthorizationServerMetadataIsServedOnlyForTheOriginIssuer(t *testing.T) {
	p := newTestPlugin(t)
	router := chi.NewRouter()
	mounted := chi.NewRouter()
	p.RegisterRoutes(mounted)
	router.Mount("/oidc", mounted)
	p.RegisterOriginRoutes(router)

	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, authorizationServerWellKnown, nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", authorizationServerWellKnown, rr.Code)
	}
	var document map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &document); err != nil {
		t.Fatalf("the response is not a JSON object: %v", err)
	}
	if document["issuer"] != p.mockIdP.GetIssuer() {
		t.Fatalf("issuer = %v, want %s", document["issuer"], p.mockIdP.GetIssuer())
	}

	for _, path := range []string{
		"/oidc/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/oidc",
		"/.well-known/oauth-authorization-server/",
	} {
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		if rr.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404: no issuer identifier puts its metadata there", path, rr.Code)
		}
	}
}

// RFC 8414 Section 3.2: "Claims with zero elements MUST be omitted from the
// response."
func TestMetadataDocumentsOmitClaimsWithZeroElements(t *testing.T) {
	p := newTestPlugin(t)
	for name, document := range map[string]map[string]interface{}{
		"openid-configuration":       metadataDocument(t, p.handleDiscovery, "/.well-known/openid-configuration"),
		"oauth-authorization-server": metadataDocument(t, p.handleAuthorizationServerMetadata, authorizationServerWellKnown),
	} {
		for member, value := range document {
			if values, isArray := value.([]interface{}); isArray && len(values) == 0 {
				t.Errorf("%s: %s is an empty array", name, member)
			}
			if value == nil {
				t.Errorf("%s: %s is null", name, member)
			}
		}
	}
}

// RFC 9207 Section 2.4: "In OpenID Connect [OIDC.Core] flows where an ID
// Token is returned from the authorization endpoint, the value in the iss
// parameter MUST always be identical to the iss claim in the ID Token."
func TestHybridAuthorizationResponseIssIsTheIDTokenIssuer(t *testing.T) {
	p := newTestPlugin(t)
	rr := doAuthorize(t, p, authenticationRequest(url.Values{"response_type": {"code id_token"}}))
	if rr.Code != http.StatusOK {
		t.Fatalf("authorize status = %d; Location=%s", rr.Code, rr.Header().Get("Location"))
	}
	location := signIn(t, p, rr.Body.String()).Header().Get("Location")
	if !strings.Contains(location, "#") {
		t.Fatalf("the hybrid response is not in the fragment: %s", location)
	}
	parameters, err := url.ParseQuery(strings.SplitN(location, "#", 2)[1])
	if err != nil {
		t.Fatal(err)
	}
	idToken := parameters.Get("id_token")
	if idToken == "" || parameters.Get("code") == "" {
		t.Fatalf("the response carries no code and id_token: %v", parameters)
	}
	iss := parameters["iss"]
	if len(iss) != 1 {
		t.Fatalf("iss appears %d times, want once", len(iss))
	}
	claims := decodeJWTClaims(t, idToken)
	if claims["iss"] != iss[0] {
		t.Fatalf("iss parameter %q is not the ID Token's iss claim %v", iss[0], claims["iss"])
	}
	if iss[0] != p.mockIdP.GetIssuer() {
		t.Fatalf("iss = %q, want the issuer %s", iss[0], p.mockIdP.GetIssuer())
	}
}

// RFC 9068 Section 4: "The resource server MUST handle errors as described in
// Section 3.1 of [RFC6750]." RFC 6750 Section 3.1: "If the request lacks any
// authentication information (e.g., the client was unaware that
// authentication is necessary or attempted using an unsupported
// authentication method), the resource server SHOULD NOT include an error
// code or other error information."
func TestUserInfoChallengesWithoutAnErrorCodeWhenNoTokenIsPresented(t *testing.T) {
	p := newTestPlugin(t)
	want := `Bearer resource_metadata="` + p.mockIdP.GetIssuer() + userInfoResourceMetadataPath + `"`

	for name, authorization := range map[string]string{
		"no Authorization header":       "",
		"another authentication scheme": "Basic dXNlcjpwYXNzd29yZA==",
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
			if authorization != "" {
				req.Header.Set("Authorization", authorization)
			}
			rr := httptest.NewRecorder()
			p.handleUserInfo(rr, req)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rr.Code)
			}
			if got := rr.Header().Get("WWW-Authenticate"); got != want {
				t.Fatalf("WWW-Authenticate = %q, want %q", got, want)
			}
			if rr.Body.Len() != 0 {
				t.Fatalf("the response carries error information: %s", rr.Body.String())
			}
		})
	}

	// A token that fails validation is answered with the error code.
	rr := userInfoResponse(t, p, "not-a-jwt")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
	if got := rr.Header().Get("WWW-Authenticate"); !strings.HasPrefix(got, `Bearer error="invalid_token"`) {
		t.Fatalf("WWW-Authenticate = %q, want an invalid_token error", got)
	}
}
