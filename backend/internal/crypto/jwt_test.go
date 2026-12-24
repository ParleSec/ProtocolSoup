package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TestVerifySignatureWithKeyRejectsCriticalHeader proves a JWS that carries
// the "crit" Header Parameter is invalid although its signature is valid: no
// JWS extension is understood and supported here (RFC 7515 Section 4.1.11).
func TestVerifySignatureWithKeyRejectsCriticalHeader(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sign := func(critical bool) string {
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"iss": "https://issuer.example"})
		if critical {
			token.Header["crit"] = []string{"urn:example:not-understood"}
			token.Header["urn:example:not-understood"] = true
		}
		signed, err := token.SignedString(key)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		return signed
	}

	if valid, err := VerifySignatureWithKey(sign(false), &key.PublicKey); err != nil || !valid {
		t.Fatalf("JWS without crit: valid=%v err=%v, want valid", valid, err)
	}
	valid, err := VerifySignatureWithKey(sign(true), &key.PublicKey)
	if valid || err == nil || !strings.Contains(err.Error(), "RFC 7515 Section 4.1.11") {
		t.Fatalf("JWS with crit: valid=%v err=%v, want the RFC 7515 Section 4.1.11 refusal", valid, err)
	}
}

func decodeClaims(t *testing.T, token string) map[string]interface{} {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token does not have 3 segments")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	return claims
}

func newTestJWT(t *testing.T) *JWTService {
	t.Helper()
	ks, err := NewKeySet()
	if err != nil {
		t.Fatalf("NewKeySet: %v", err)
	}
	return NewJWTService(ks, "https://op.example.com")
}

// TestIDTokenRequiredClaims pins OpenID Connect Core 1.0 Section 2: an ID Token
// MUST contain iss, sub, aud, exp, iat (and auth_time as issued here), and
// nonce MUST be echoed only when supplied.
func TestIDTokenRequiredClaims(t *testing.T) {
	svc := newTestJWT(t)
	authTime := time.Now().Add(-5 * time.Minute).Truncate(time.Second)

	token, err := svc.CreateIDToken("user-123", "client-abc", "nonce-xyz", authTime, time.Hour, nil)
	if err != nil {
		t.Fatalf("CreateIDToken: %v", err)
	}
	claims := decodeClaims(t, token)

	for _, required := range []string{"iss", "sub", "aud", "exp", "iat", "auth_time"} {
		if _, ok := claims[required]; !ok {
			t.Errorf("ID Token missing required claim %q", required)
		}
	}
	if claims["iss"] != "https://op.example.com" {
		t.Errorf("iss = %v, want issuer", claims["iss"])
	}
	if claims["sub"] != "user-123" {
		t.Errorf("sub = %v, want user-123", claims["sub"])
	}
	if claims["aud"] != "client-abc" {
		t.Errorf("aud = %v, want client-abc", claims["aud"])
	}
	if claims["nonce"] != "nonce-xyz" {
		t.Errorf("nonce = %v, want echoed nonce-xyz", claims["nonce"])
	}

	// nonce MUST be absent when it was not supplied.
	token2, err := svc.CreateIDToken("user-123", "client-abc", "", authTime, time.Hour, nil)
	if err != nil {
		t.Fatalf("CreateIDToken (no nonce): %v", err)
	}
	if _, present := decodeClaims(t, token2)["nonce"]; present {
		t.Errorf("nonce must be absent when not supplied")
	}
}

// TestIDTokenHashClaims pins OpenID Connect Core 1.0 Section 3.3.2.11: at_hash
// is present when an access token is returned and c_hash when a code is
// returned, each computed as the base64url left-half of the value's hash.
func TestIDTokenHashClaims(t *testing.T) {
	svc := newTestJWT(t)
	authTime := time.Now().Truncate(time.Second)

	accessToken := "test-access-token-value"
	code := "test-authorization-code"

	token, err := svc.CreateIDTokenWithOptions("user-1", "client-1", "n1", authTime, time.Hour, nil, &IDTokenOptions{
		AccessToken:       accessToken,
		AuthorizationCode: code,
	})
	if err != nil {
		t.Fatalf("CreateIDTokenWithOptions: %v", err)
	}
	claims := decodeClaims(t, token)

	atHash, ok := claims["at_hash"].(string)
	if !ok || atHash == "" {
		t.Fatalf("at_hash missing")
	}
	if want := computeHashClaim(accessToken, "RS256"); atHash != want {
		t.Errorf("at_hash = %q, want %q", atHash, want)
	}

	cHash, ok := claims["c_hash"].(string)
	if !ok || cHash == "" {
		t.Fatalf("c_hash missing")
	}
	if want := computeHashClaim(code, "RS256"); cHash != want {
		t.Errorf("c_hash = %q, want %q", cHash, want)
	}

	// Neither hash should appear when its corresponding value is absent.
	plain, err := svc.CreateIDToken("user-1", "client-1", "n1", authTime, time.Hour, nil)
	if err != nil {
		t.Fatalf("CreateIDToken: %v", err)
	}
	pc := decodeClaims(t, plain)
	if _, present := pc["at_hash"]; present {
		t.Errorf("at_hash must be absent without an access token")
	}
	if _, present := pc["c_hash"]; present {
		t.Errorf("c_hash must be absent without a code")
	}
}

// TestCreateAccessTokenFollowsRFC9068 covers RFC 9068 Section 2: the "typ"
// header is at+jwt, and iss, exp, aud, sub, client_id, iat and jti are
// present. A token with no client, audience or subject is not issued.
func TestCreateAccessTokenFollowsRFC9068(t *testing.T) {
	ks, err := NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	svc := NewJWTService(ks, "https://as.example")
	token := AccessToken{
		Subject:  "alice",
		Audience: "https://rs.example/api",
		ClientID: "client-abc",
		Scope:    "read",
		Lifetime: time.Minute,
		// A caller's extra claims never replace the ones the profile sets.
		Claims: map[string]interface{}{"aud": "client-abc", "department": "physics"},
	}
	signed, err := svc.CreateAccessToken(token)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeTokenWithoutValidation(signed)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Header["typ"] != "at+jwt" {
		t.Errorf("typ = %v, want at+jwt", decoded.Header["typ"])
	}
	for claim, want := range map[string]interface{}{
		"iss":        "https://as.example",
		"sub":        "alice",
		"aud":        "https://rs.example/api",
		"client_id":  "client-abc",
		"scope":      "read",
		"department": "physics",
	} {
		if decoded.Payload[claim] != want {
			t.Errorf("%s = %v, want %v", claim, decoded.Payload[claim], want)
		}
	}
	for _, required := range []string{"exp", "iat", "jti"} {
		if _, present := decoded.Payload[required]; !present {
			t.Errorf("%s is REQUIRED by RFC 9068 Section 2.2 and is missing", required)
		}
	}

	for name, missing := range map[string]func(*AccessToken){
		"client_id": func(a *AccessToken) { a.ClientID = "" },
		"aud":       func(a *AccessToken) { a.Audience = "" },
		"sub":       func(a *AccessToken) { a.Subject = "" },
	} {
		incomplete := token
		missing(&incomplete)
		if _, err := svc.CreateAccessToken(incomplete); err == nil {
			t.Errorf("an access token without %s was issued", name)
		}
	}
}

// TestValidateAccessTokenRunsEachRFC9068Check covers RFC 9068 Section 4. Each
// refused token is signed by the service's own key and unexpired, so the
// named check is what refuses it.
func TestValidateAccessTokenRunsEachRFC9068Check(t *testing.T) {
	ks, err := NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	svc := NewJWTService(ks, "https://as.example")
	const issuer, resource = "https://as.example", "https://rs.example/api"
	base := AccessToken{Subject: "alice", Audience: resource, ClientID: "client-abc", Scope: "read", Lifetime: time.Minute}

	accepted, err := svc.CreateAccessToken(base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ValidateAccessToken(accepted, issuer, resource); err != nil {
		t.Fatalf("a conforming token was refused: %v", err)
	}

	untyped, err := svc.CreateUnprofiledAccessToken(base)
	if err != nil {
		t.Fatal(err)
	}
	refreshToken, err := svc.CreateRefreshToken("alice", "client-abc", "read", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	expired := base
	expired.Lifetime = -time.Minute
	expiredToken, err := svc.CreateAccessToken(expired)
	if err != nil {
		t.Fatal(err)
	}
	otherKeys, err := NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	forged, err := NewJWTService(otherKeys, issuer).CreateAccessToken(base)
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		token, issuer, audience, check string
	}{
		"typ is JWT":                     {untyped, issuer, resource, "typ"},
		"a refresh token":                {refreshToken, issuer, resource, "typ"},
		"iss is another server":          {accepted, "https://as.example/oauth2", resource, "iss"},
		"aud names another resource":     {accepted, issuer, "https://rs.example/other", "aud"},
		"the token has expired":          {expiredToken, issuer, resource, "signature"},
		"the signature is another key's": {forged, issuer, resource, "signature"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := svc.ValidateAccessToken(tc.token, tc.issuer, tc.audience)
			var tokenErr *AccessTokenError
			if !errors.As(err, &tokenErr) {
				t.Fatalf("err = %v, want an *AccessTokenError", err)
			}
			if tokenErr.Check != tc.check {
				t.Fatalf("failed check = %q (%s), want %q", tokenErr.Check, tokenErr.Reason, tc.check)
			}
		})
	}
}

// TestAudienceContains covers the two "aud" shapes of RFC 7519 Section 4.1.3:
// an array of strings, or a single string for one audience.
func TestAudienceContains(t *testing.T) {
	const resource = "https://rs.example/api"
	for name, tc := range map[string]struct {
		aud  interface{}
		want bool
	}{
		"single string":           {resource, true},
		"another single string":   {"https://rs.example/other", false},
		"array naming it":         {[]interface{}{"https://rs.example/other", resource}, true},
		"array not naming it":     {[]interface{}{"https://rs.example/other"}, false},
		"string array":            {[]string{resource}, true},
		"a prefix is not a match": {resource + "/v2", false},
		"absent":                  {nil, false},
	} {
		if got := AudienceContains(tc.aud, resource); got != tc.want {
			t.Errorf("%s: AudienceContains = %v, want %v", name, got, tc.want)
		}
	}
	if AudienceContains("", "") {
		t.Error("an empty expected audience matched")
	}
}

// TestIssuedAccessTokenKnowsHowATokenWasMinted checks that an access token is
// recognised from how it was minted and never from what a JWT lacks. An RFC
// 9068 token declares itself (Section 2.1: "JWT access tokens MUST include
// this media type in the "typ" header parameter to explicitly declare that
// the JWT represents an access token complying with this profile"). An
// unprofiled one has "typ": "JWT" like an ID Token, so the service knows it
// by the jti it recorded. Any other JWT of the key set is not an access
// token, and a JWT of another key set is not a valid token at all.
func TestIssuedAccessTokenKnowsHowATokenWasMinted(t *testing.T) {
	keySet, err := NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	service := NewJWTService(keySet, "https://as.example")
	accessToken := AccessToken{Subject: "alice", Audience: "https://rs.example", ClientID: "client-1", Scope: "api:read", Lifetime: time.Hour}
	must := func(token string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	profiled := must(service.CreateAccessToken(accessToken))
	unprofiled := must(service.CreateUnprofiledAccessToken(accessToken))
	anonymous := accessToken
	anonymous.ClientID = ""
	unprofiledAnonymous := must(service.CreateUnprofiledAccessToken(anonymous))
	idToken := must(service.CreateIDToken("alice", "client-1", "", time.Now(), time.Hour, nil))
	refreshToken := must(service.CreateRefreshToken("alice", "client-1", "api:read", time.Hour))
	userInfo := must(service.SignClaimsRS256(map[string]interface{}{"sub": "alice"}))
	// The claims of an access token, signed with the same key, by something
	// other than the access token minting.
	lookalike := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": "https://as.example", "sub": "alice", "aud": "https://rs.example", "client_id": "client-1", "scope": "api:read",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nbf": time.Now().Unix(), "jti": "jti-lookalike",
	})
	lookalike.Header["kid"] = keySet.RSAKeyID()
	lookalikeToken := must(lookalike.SignedString(keySet.RSAPrivateKey()))

	for name, token := range map[string]struct {
		value         string
		isAccessToken bool
		clientID      interface{}
	}{
		"an RFC 9068 access token":                     {profiled, true, "client-1"},
		"an unprofiled access token":                   {unprofiled, true, "client-1"},
		"an unprofiled access token with no client_id": {unprofiledAnonymous, true, nil},
		"an ID Token":                                  {idToken, false, nil},
		"a refresh token":                              {refreshToken, false, "client-1"},
		"a signed UserInfo response":                   {userInfo, false, nil},
		"a JWT with the claims of an access token":     {lookalikeToken, false, "client-1"},
	} {
		t.Run(name, func(t *testing.T) {
			claims, isAccessToken, err := service.IssuedAccessToken(token.value)
			if err != nil {
				t.Fatalf("a valid JWT of the key set was refused: %v", err)
			}
			if isAccessToken != token.isAccessToken {
				t.Fatalf("isAccessToken = %v, want %v", isAccessToken, token.isAccessToken)
			}
			if claims["client_id"] != token.clientID {
				t.Fatalf("client_id = %v, want %v", claims["client_id"], token.clientID)
			}
		})
	}

	// Another service on the same key set did not mint the unprofiled token,
	// and another key set did not sign any of them.
	if _, isAccessToken, err := NewJWTService(keySet, "https://as.example").IssuedAccessToken(unprofiled); err != nil || isAccessToken {
		t.Fatalf("a service that did not mint the unprofiled token: isAccessToken = %v, err = %v", isAccessToken, err)
	}
	otherKeySet, err := NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewJWTService(otherKeySet, "https://as.example").IssuedAccessToken(profiled); err == nil {
		t.Fatal("a JWT of another key set was accepted")
	}
	if _, _, err := service.IssuedAccessToken("not-a-jwt"); err == nil {
		t.Fatal("a string that is no JWT was accepted")
	}
}

// TestJWTIsVerifiedWithTheKeyItsKidNames covers how the service picks the key
// a JWT is verified with. RFC 7515 Section 4.1.4: "When used with a JWK, the
// "kid" value is used to match a JWK "kid" parameter value." RFC 9068 Section
// 4: "The resource server MUST use the keys provided by the authorization
// server." and "An authorization server can sign JWT access tokens with any of
// the keys advertised via authorization server (AS) metadata or OpenID Connect
// discovery." A JWT signed before a key rotation is verified with the retired
// key for as long as the JWK Set holds it, and refused once the key has left
// the set. RFC 7515 Section 6: "Validation of the signature or MAC fails when
// the algorithm used requires a key (which is true of all algorithms except
// for "none") and the key used cannot be determined."
func TestJWTIsVerifiedWithTheKeyItsKidNames(t *testing.T) {
	const issuer, resource = "https://as.example", "https://rs.example/api"
	retention, _ := RetiredKeyRetention()
	ks, err := NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	svc := NewJWTService(ks, issuer)
	must := func(token string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	kidOf := func(token string) string {
		t.Helper()
		decoded, err := DecodeTokenWithoutValidation(token)
		if err != nil {
			t.Fatal(err)
		}
		kid, _ := decoded.Header["kid"].(string)
		return kid
	}
	base := AccessToken{Subject: "alice", Audience: resource, ClientID: "client-abc", Scope: "read", Lifetime: time.Hour}
	if base.Lifetime > retention {
		t.Fatalf("the access token lasts %s, longer than the %s a retired key is held", base.Lifetime, retention)
	}

	before := must(svc.CreateAccessToken(base))
	idToken := must(svc.CreateIDToken("alice", "client-abc", "", time.Now(), time.Hour, nil))
	retiredKid := ks.RSAKeyID()
	if kidOf(before) != retiredKid || kidOf(idToken) != retiredKid {
		t.Fatalf("kid = %q and %q, want the signing key %q", kidOf(before), kidOf(idToken), retiredKid)
	}
	if err := ks.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	after := must(svc.CreateAccessToken(base))
	if kidOf(after) != ks.RSAKeyID() || kidOf(after) == retiredKid {
		t.Fatalf("a token issued after the rotation has kid %q, want the new signing key %q", kidOf(after), ks.RSAKeyID())
	}

	// Signed before the rotation, verified with the retired key the JWK Set
	// still holds.
	if _, err := svc.ValidateAccessToken(before, issuer, resource); err != nil {
		t.Fatalf("an access token signed before the rotation was refused: %v", err)
	}
	if _, isAccessToken, err := svc.IssuedAccessToken(before); err != nil || !isAccessToken {
		t.Fatalf("an access token signed before the rotation: isAccessToken = %v, err = %v", isAccessToken, err)
	}
	if _, err := svc.ValidateToken(idToken); err != nil {
		t.Fatalf("an ID Token signed before the rotation was refused: %v", err)
	}
	if _, err := svc.ValidateAccessToken(after, issuer, resource); err != nil {
		t.Fatalf("an access token signed after the rotation was refused: %v", err)
	}

	// Each JWT below carries the claims and typ of a token the service
	// issued. None names, with its algorithm, the key that signed it.
	parsed, _, err := jwt.NewParser().ParseUnverified(after, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	otherKeys, err := NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	signed := func(method jwt.SigningMethod, kid string, key interface{}) string {
		t.Helper()
		token := jwt.NewWithClaims(method, parsed.Claims)
		token.Header["typ"] = AccessTokenType
		if kid != "" {
			token.Header["kid"] = kid
		}
		return must(token.SignedString(key))
	}
	currentJWK, _ := ks.GetJWKByID(ks.RSAKeyID())
	for name, token := range map[string]string{
		"no kid, signed by the current key":              signed(jwt.SigningMethodRS256, "", ks.RSAPrivateKey()),
		"a kid that names no key of the JWK Set":         must(NewJWTService(otherKeys, issuer).CreateAccessToken(base)),
		"the current kid on another key's signature":     signed(jwt.SigningMethodRS256, ks.RSAKeyID(), otherKeys.RSAPrivateKey()),
		"the retired kid on the current key's signature": signed(jwt.SigningMethodRS256, retiredKid, ks.RSAPrivateKey()),
		"the EC key's kid on an RS256 signature":         signed(jwt.SigningMethodRS256, ks.ECKeyID(), ks.RSAPrivateKey()),
		"HS256 keyed with the published RSA modulus":     signed(jwt.SigningMethodHS256, ks.RSAKeyID(), []byte(currentJWK.N)),
		"alg none under the current kid":                 signed(jwt.SigningMethodNone, ks.RSAKeyID(), jwt.UnsafeAllowNoneSignatureType),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := svc.ValidateAccessToken(token, issuer, resource)
			var tokenErr *AccessTokenError
			if !errors.As(err, &tokenErr) || tokenErr.Check != "signature" {
				t.Fatalf("err = %v, want the signature check to refuse the token", err)
			}
			if _, err := svc.ValidateToken(token); err == nil {
				t.Fatal("ValidateToken accepted the token")
			}
		})
	}

	// The retention period of the retired key ends: the JWK Set drops it,
	// and nothing it signed has a key to be verified with.
	ks.mu.Lock()
	for i := range ks.retired {
		ks.retired[i].RetiredAt = time.Now().Add(-retention)
	}
	ks.mu.Unlock()
	_, err = svc.ValidateAccessToken(before, issuer, resource)
	var tokenErr *AccessTokenError
	if !errors.As(err, &tokenErr) || tokenErr.Check != "signature" {
		t.Fatalf("after the retention period: err = %v, want the signature check to refuse the token", err)
	}
	if _, err := svc.ValidateToken(idToken); err == nil {
		t.Fatal("after the retention period an ID Token signed with the dropped key was accepted")
	}
	if _, err := svc.ValidateAccessToken(after, issuer, resource); err != nil {
		t.Fatalf("after the retention period a token of the current key was refused: %v", err)
	}
}
