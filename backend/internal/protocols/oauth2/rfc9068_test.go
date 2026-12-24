package oauth2

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	internalcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/crypto/keystoretest"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/golang-jwt/jwt/v5"
)

// The tests in this file cover the JWT Profile for OAuth 2.0 Access Tokens
// (RFC 9068) for the authorization server at /oauth2 and the protected
// resource at /oauth2/resource. resource_test.go holds the tests for "aud",
// the "resource" parameter and the Section 4 checks on typ, iss and aud.

// codeFlowAccessToken redeems an authorization code alice granted to
// public-app and returns the access token.
func codeFlowAccessToken(t *testing.T, server *oauthAssertionTestServer) string {
	t.Helper()
	code := createDPoPTestAuthCode(t, server)
	status, body := postTokenRequest(t, server.server.URL, url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code.Code},
		"redirect_uri": {"http://localhost:3000/callback"},
		"client_id":    {"public-app"},
	}, "")
	if status != http.StatusOK {
		t.Fatalf("status = %d, body = %#v", status, body)
	}
	accessToken, _ := body["access_token"].(string)
	return accessToken
}

// seededClientToken requests a client_credentials token as one of the Mock
// IdP's seeded clients.
func seededClientToken(t *testing.T, server *oauthAssertionTestServer, clientID, scope string) string {
	t.Helper()
	client, ok := server.idp.GetClient(clientID)
	if !ok || client == nil || client.Secret == "" {
		t.Fatalf("seeded client %s is missing", clientID)
	}
	accessToken, _ := clientCredentialsToken(t, server, clientID, client.Secret, scope)
	return accessToken
}

// RFC 9068 Section 2.1: "JWT access tokens MUST be signed.", "use of
// asymmetric cryptography is RECOMMENDED", "JWT access tokens MUST NOT use
// "none" as the signing algorithm." and "Authorization servers and resource
// servers conforming to this specification MUST include RS256 (as defined in
// [RFC7518]) among their supported signature algorithms." Section 4: "The
// resource server MUST use the keys provided by the authorization server."
// The token is RS256-signed under the key the JWK Set publishes, and the
// resource accepts it.
func TestAccessTokenIsSignedWithRS256UnderAPublishedKey(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerDPoPClientCredentialsClient(t, server, "signature-client", "signature-secret")
	accessToken, _ := clientCredentialsToken(t, server, "signature-client", "signature-secret", "api:read")

	header, _ := accessTokenParts(t, accessToken)
	if header["alg"] != "RS256" {
		t.Fatalf("alg = %v, want RS256", header["alg"])
	}
	if header["kid"] != server.plugin.keySet.RSAKeyID() {
		t.Fatalf("kid = %v, want the published RSA key %s", header["kid"], server.plugin.keySet.RSAKeyID())
	}
	if signature := strings.Split(accessToken, ".")[2]; signature == "" {
		t.Fatal("the access token has no signature")
	}

	// A resource server that holds only the published JWK Set validates the
	// token: the signature, RS256, and the issuer and audience it expects.
	published := server.plugin.keySet.PublicJWKS()
	if _, err := internalcrypto.ValidateAccessTokenWithJWKS(accessToken, &published, server.plugin.issuer(), server.plugin.resourceURL()); err != nil {
		t.Fatalf("the token does not validate under the published JWK Set: %v", err)
	}
	if status, body, _ := getResourceRequest(t, server, "Bearer "+accessToken, ""); status != http.StatusOK {
		t.Fatalf("resource status = %d, want 200; body = %#v", status, body)
	}
}

// RFC 9068 Section 2.1: "JWT access tokens MUST include this media type in
// the "typ" header parameter to explicitly declare that the JWT represents an
// access token complying with this profile." and "Therefore, the "typ" value
// used SHOULD be "at+jwt"."
func TestAccessTokenTypIsAtJWT(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerDPoPClientCredentialsClient(t, server, "typ-client", "typ-secret")
	machine, _ := clientCredentialsToken(t, server, "typ-client", "typ-secret", "api:read")

	for grant, accessToken := range map[string]string{
		"client_credentials": machine,
		"authorization_code": codeFlowAccessToken(t, server),
	} {
		header, _ := accessTokenParts(t, accessToken)
		if header["typ"] != "at+jwt" {
			t.Errorf("%s: typ = %v, want at+jwt", grant, header["typ"])
		}
	}
}

// RFC 9068 Section 2.2, "sub": "In cases of access tokens obtained through
// grants where no resource owner is involved, such as the client credentials
// grant, the value of "sub" SHOULD correspond to an identifier the
// authorization server uses to indicate the client application." With a
// resource owner, "the value of "sub" SHOULD correspond to the subject
// identifier of the resource owner."
func TestAccessTokenSubjectIsTheClientOrTheResourceOwner(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerDPoPClientCredentialsClient(t, server, "subject-client", "subject-secret")
	machine, _ := clientCredentialsToken(t, server, "subject-client", "subject-secret", "api:read")

	_, claims := accessTokenParts(t, machine)
	if claims["sub"] != "subject-client" || claims["client_id"] != "subject-client" {
		t.Errorf("client_credentials: sub = %v, client_id = %v, want both subject-client", claims["sub"], claims["client_id"])
	}

	_, claims = accessTokenParts(t, codeFlowAccessToken(t, server))
	if claims["sub"] != "alice" {
		t.Errorf("authorization_code: sub = %v, want the resource owner alice", claims["sub"])
	}
	if claims["client_id"] != "public-app" {
		t.Errorf("authorization_code: client_id = %v, want public-app", claims["client_id"])
	}
}

// RFC 9068 Section 2.2.3: "If an authorization request includes a scope
// parameter, the corresponding issued JWT access token SHOULD include a
// "scope" claim as defined in Section 4.2 of [RFC8693]." and "All the
// individual scope strings in the "scope" claim MUST have meaning for the
// resources indicated in the "aud" claim." Section 5: "authorization servers
// MUST use a distinct identifier as an "aud" claim value to uniquely identify
// access tokens issued by the same issuer for distinct resources."
func TestAccessTokenScopeBelongsToTheResourceItsAudienceNames(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	audiences := map[string]string{}
	for _, tc := range []struct {
		clientID, scope, resource string
	}{
		{"machine-client", "api:read api:write", server.plugin.resourceURL()},
		{mockidp.SSFStreamClientID, "ssf.read ssf.manage", server.plugin.ssfResourceAudience()},
		{mockidp.SCIMClientID, "scim.read scim.write", server.plugin.scimResourceAudience()},
	} {
		_, claims := accessTokenParts(t, seededClientToken(t, server, tc.clientID, tc.scope))
		if claims["scope"] != tc.scope {
			t.Errorf("%s: scope claim = %v, want the requested %q", tc.clientID, claims["scope"], tc.scope)
		}
		audience, _ := claims["aud"].(string)
		if audience != tc.resource {
			t.Errorf("%s: aud = %v, want %s", tc.clientID, claims["aud"], tc.resource)
		}
		scope, _ := claims["scope"].(string)
		for _, value := range strings.Fields(scope) {
			if at := server.plugin.scopeResource(value); at != audience {
				t.Errorf("%s: scope value %s has meaning at %s, not at the token's aud %s", tc.clientID, value, at, audience)
			}
		}
		if other, taken := audiences[audience]; taken {
			t.Errorf("%s and %s were issued the same aud %s for distinct resources", tc.clientID, other, audience)
		}
		audiences[audience] = tc.clientID
	}
	if len(audiences) != 3 {
		t.Fatalf("three resources share %d aud values", len(audiences))
	}
}

// The receiver that runs beside the SSF Transmitter is the seeded client
// ssf-receiver. Its access token names it, is for the SSF Transmitter, and
// carries ssf.read and never ssf.manage: the receiver reads the configuration
// of its stream, and changes none.
func TestSSFReceiverClientIsIssuedAReadOnlyStreamManagementToken(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	for _, requested := range []string{"ssf.read", "ssf.read ssf.manage"} {
		_, claims := accessTokenParts(t, seededClientToken(t, server, mockidp.SSFReceiverClientID, requested))
		if claims["sub"] != mockidp.SSFReceiverClientID || claims["client_id"] != mockidp.SSFReceiverClientID {
			t.Errorf("scope %q: sub %v and client_id %v, want %s", requested, claims["sub"], claims["client_id"], mockidp.SSFReceiverClientID)
		}
		if claims["scope"] != "ssf.read" {
			t.Errorf("scope %q: the token's scope is %v, want ssf.read", requested, claims["scope"])
		}
		if claims["aud"] != server.plugin.ssfResourceAudience() {
			t.Errorf("scope %q: aud %v, want the SSF Transmitter %s", requested, claims["aud"], server.plugin.ssfResourceAudience())
		}
	}
}

// RFC 9068 Section 4: "The resource server MUST validate the signature of all
// incoming JWT access tokens according to [RFC7515] using the algorithm
// specified in the JWT "alg" Header Parameter. The resource server MUST
// reject any JWT in which the value of "alg" is "none". The resource server
// MUST use the keys provided by the authorization server." Each token below
// carries the claims of a token this server issued. The key a token is
// verified with is the one of the authorization server's JWK Set that its kid
// names (RFC 7515 Section 4.1.4: "When used with a JWK, the "kid" value is
// used to match a JWK "kid" parameter value."), and a token that names none
// has no key to be verified with.
func TestProtectedResourceRejectsUnsignedAndForgedTokens(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerDPoPClientCredentialsClient(t, server, "forgery-client", "forgery-secret")
	accessToken, _ := clientCredentialsToken(t, server, "forgery-client", "forgery-secret", "api:read")
	parts := strings.Split(accessToken, ".")

	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt"}`)) + "." + parts[1] + "."

	tampered := parts[0] + "." + parts[1] + "." + parts[2][:len(parts[2])-4] + "AAAA"
	if tampered == accessToken {
		tampered = parts[0] + "." + parts[1] + "." + parts[2][:len(parts[2])-4] + "BBBB"
	}

	// A token with the same claims and typ, signed by a key the authorization
	// server never published and named by that key's kid.
	otherKeys, err := internalcrypto.NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	forged, err := internalcrypto.NewJWTService(otherKeys, server.plugin.issuer()).CreateAccessToken(internalcrypto.AccessToken{
		Issuer:   server.plugin.issuer(),
		Subject:  "forgery-client",
		Audience: server.plugin.resourceURL(),
		ClientID: "forgery-client",
		Scope:    "api:read",
		Lifetime: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	// The header of the issued token, which names the authorization server's
	// signing key, over a signature that another key made.
	borrowed, err := jwt.SigningMethodRS256.Sign(parts[0]+"."+parts[1], otherKeys.RSAPrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	borrowedKid := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(borrowed)

	// The same claims signed by the authorization server's own key, with no
	// kid to say which key of its JWK Set that is.
	unnamedHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"at+jwt"}`))
	unnamedSignature, err := jwt.SigningMethodRS256.Sign(unnamedHeader+"."+parts[1], server.plugin.keySet.RSAPrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	unnamed := unnamedHeader + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(unnamedSignature)

	for name, token := range map[string]string{
		"alg is none":                              unsigned,
		"the signature was altered":                tampered,
		"signed by a key that is not the AS's":     forged,
		"the AS's kid on another key's signature":  borrowedKid,
		"signed by the AS's key and naming no key": unnamed,
	} {
		t.Run(name, func(t *testing.T) {
			status, body, header := getResourceRequest(t, server, "Bearer "+token, "")
			if status != http.StatusUnauthorized || body["error"] != "invalid_token" {
				t.Fatalf("status = %d, body = %#v; want 401 invalid_token", status, body)
			}
			if got := header.Get("WWW-Authenticate"); got != `Bearer error="invalid_token"` {
				t.Fatalf("WWW-Authenticate = %q", got)
			}
		})
	}

	if status, body, _ := getResourceRequest(t, server, "Bearer "+accessToken, ""); status != http.StatusOK {
		t.Fatalf("the token as issued: status = %d, want 200; body = %#v", status, body)
	}
}

// RFC 9068 Section 4: "The resource server MUST handle errors as described in
// Section 3.1 of [RFC6750]. In particular, in case of any failure in the
// validation checks listed above, the authorization server response MUST
// include the error code "invalid_token"." RFC 6750 Section 3.1: "If the
// request lacks any authentication information (e.g., the client was unaware
// that authentication is necessary or attempted using an unsupported
// authentication method), the resource server SHOULD NOT include an error
// code or other error information."
func TestProtectedResourceChallengesWithoutAnErrorCodeWhenNoTokenIsPresented(t *testing.T) {
	server := newOAuthAssertionTestServer(t)

	for name, authorization := range map[string]string{
		"no Authorization header":       "",
		"another authentication scheme": "Basic dXNlcjpwYXNzd29yZA==",
	} {
		t.Run(name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, server.server.URL+"/oauth2/resource", nil)
			if err != nil {
				t.Fatal(err)
			}
			if authorization != "" {
				request.Header.Set("Authorization", authorization)
			}
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", response.StatusCode)
			}
			if got := response.Header.Get("WWW-Authenticate"); got != "Bearer" {
				t.Fatalf("WWW-Authenticate = %q, want a Bearer challenge with no error code", got)
			}
			if len(body) != 0 {
				t.Fatalf("the response carries error information: %s", body)
			}
		})
	}

	// A request that does present a token, one that fails validation, is
	// answered with the error code.
	status, body, header := getResourceRequest(t, server, "Bearer not-a-jwt", "")
	if status != http.StatusUnauthorized || body["error"] != "invalid_token" {
		t.Fatalf("status = %d, body = %#v; want 401 invalid_token", status, body)
	}
	if got := header.Get("WWW-Authenticate"); got != `Bearer error="invalid_token"` {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
}

// RFC 9068 Section 4: "The resource server MUST use the keys provided by the
// authorization server." and "An authorization server can sign JWT access
// tokens with any of the keys advertised via authorization server (AS)
// metadata or OpenID Connect discovery." The protected resource and the
// introspection endpoint verify an access token with the key of the
// authorization server's JWK Set that the token's kid names (RFC 7515 Section
// 4.1.4: "When used with a JWK, the "kid" value is used to match a JWK "kid"
// parameter value."). A token signed before a key rotation is accepted for as
// long as its key is in the JWK Set, across a restart, and refused once the
// key has left the set.
func TestAccessTokenSignedBeforeAKeyRotationIsVerifiedWithTheKeyItsKidNames(t *testing.T) {
	retention, _ := internalcrypto.RetiredKeyRetention()
	if retention < mockidp.AccessTokenLifetime {
		t.Fatalf("a retired key is held for %s, less than the %s an access token lasts", retention, mockidp.AccessTokenLifetime)
	}
	dir := t.TempDir()
	keySet, err := internalcrypto.LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateKeySet: %v", err)
	}
	server := newOAuthAssertionTestServerWithKeySet(t, keySet)
	registerDPoPClientCredentialsClient(t, server, "rotation-client", "rotation-secret")

	// answers checks what the protected resource and the introspection
	// endpoint of server say of token.
	answers := func(when string, server *oauthAssertionTestServer, token string, accepted bool) {
		t.Helper()
		status, body, header := getResourceRequest(t, server, "Bearer "+token, "")
		if accepted && status != http.StatusOK {
			t.Fatalf("%s: resource status = %d, want 200; body = %#v", when, status, body)
		}
		if !accepted && (status != http.StatusUnauthorized || body["error"] != "invalid_token" || header.Get("WWW-Authenticate") != `Bearer error="invalid_token"`) {
			t.Fatalf("%s: resource status = %d, body = %#v, WWW-Authenticate = %q; want 401 invalid_token", when, status, body, header.Get("WWW-Authenticate"))
		}
		status, body = introspect(t, server, "rotation-client", "rotation-secret", token)
		if status != http.StatusOK || body["active"] != accepted {
			t.Fatalf("%s: introspection status = %d, active = %v, want 200 and %v; body = %#v", when, status, body["active"], accepted, body)
		}
	}

	accessToken, _ := clientCredentialsToken(t, server, "rotation-client", "rotation-secret", "api:read")
	header, _ := accessTokenParts(t, accessToken)
	kid, _ := header["kid"].(string)
	if kid == "" || kid != keySet.RSAKeyID() {
		t.Fatalf("the access token's kid is %q, want the current signing key %q", kid, keySet.RSAKeyID())
	}
	answers("as issued", server, accessToken, true)

	if err := keySet.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if keySet.RSAKeyID() == kid {
		t.Fatal("the rotation did not replace the signing key")
	}
	answers("after the rotation", server, accessToken, true)
	later, _ := clientCredentialsToken(t, server, "rotation-client", "rotation-secret", "api:read")
	if laterHeader, _ := accessTokenParts(t, later); laterHeader["kid"] != keySet.RSAKeyID() {
		t.Fatalf("a token issued after the rotation has kid %v, want the new signing key %q", laterHeader["kid"], keySet.RSAKeyID())
	}
	answers("issued after the rotation", server, later, true)

	// restarted is the authorization server a restart finds when the
	// rotation was ago ago: the same issuer and client, on the key store as
	// it is then.
	restarted := func(ago time.Duration) *oauthAssertionTestServer {
		t.Helper()
		next := newOAuthAssertionTestServerWithKeySet(t, keystoretest.ReloadWithKeysRetired(t, dir, ago))
		next.plugin.baseURL = server.server.URL
		next.idp.SetIssuer(server.server.URL)
		registerDPoPClientCredentialsClient(t, next, "rotation-client", "rotation-secret")
		return next
	}
	answers("a minute before the period ends, after a restart", restarted(retention-time.Minute), accessToken, true)
	answers("after the period, after a restart", restarted(retention+time.Second), accessToken, false)
}
