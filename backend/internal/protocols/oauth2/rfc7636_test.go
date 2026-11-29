package oauth2

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The tests in this file are the evidence for the RFC 7636 rows of the
// requirement registry (backend/internal/conformance/vc-requirements.yaml).

// The code_verifier and code_challenge of RFC 7636 Appendix B.
const (
	pkceVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	pkceChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// pkceRequest is an authorization request that carries the Appendix B
// code_challenge with the S256 method.
func pkceRequest(overrides url.Values) url.Values {
	query := codeRequest("public-app", url.Values{
		"code_challenge":        {pkceChallenge},
		"code_challenge_method": {"S256"},
	})
	for name, values := range overrides {
		if values == nil {
			delete(query, name)
			continue
		}
		query[name] = values
	}
	return query
}

// pkceGrant is the access token request that redeems code with verifier.
func pkceGrant(code, verifier string) url.Values {
	form := codeGrant("public-app", code)
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	return form
}

// RFC 7636 Section 4.2: "If the client is capable of using "S256", it MUST
// use "S256", as "S256" is Mandatory To Implement (MTI) on the server."
//
// Section 4.6: "If the values are equal, the token endpoint MUST continue
// processing as normal (as defined by OAuth 2.0 [RFC6749])."
func TestS256CodeChallengeIsVerifiedAndTheTokenRequestContinues(t *testing.T) {
	server := newOAuthAssertionTestServer(t)

	// The Appendix B pair is what S256 defines: the challenge is
	// BASE64URL-ENCODE(SHA256(ASCII(code_verifier))).
	hash := sha256.Sum256([]byte(pkceVerifier))
	if base64.RawURLEncoding.EncodeToString(hash[:]) != pkceChallenge {
		t.Fatal("the test values are not an S256 pair")
	}

	code := authorizationCodeFor(t, server, pkceRequest(nil))
	status, body, header := tokenRequest(t, server, pkceGrant(code, pkceVerifier), nil)
	if status != http.StatusOK {
		t.Fatalf("matching code_verifier: status = %d, body = %#v", status, body)
	}
	// Processing continued as RFC 6749 defines it: the Section 5.1 response.
	if body["access_token"] == nil || body["token_type"] != "Bearer" || body["expires_in"] == nil || body["scope"] != "profile" {
		t.Fatalf("token response = %#v", body)
	}
	if header.Get("Cache-Control") != "no-store" || header.Get("Pragma") != "no-cache" {
		t.Fatalf("Cache-Control = %q, Pragma = %q", header.Get("Cache-Control"), header.Get("Pragma"))
	}
	// And the code was redeemed: it does not work a second time.
	status, body, _ = tokenRequest(t, server, pkceGrant(code, pkceVerifier), nil)
	wantOAuthError(t, "the same code again", status, body, http.StatusBadRequest, "invalid_grant")
}

// RFC 7636 Section 4.4: "When the server issues the authorization code in the
// authorization response, it MUST associate the "code_challenge" and
// "code_challenge_method" values with the authorization code so it can be
// verified later."
func TestCodeChallengeIsAssociatedWithTheAuthorizationCode(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	code := authorizationCodeFor(t, server, pkceRequest(nil))
	other := authorizationCodeFor(t, server, codeRequest("public-app", nil))

	stored, ok := server.idp.GetAuthorizationCode(code)
	if !ok || stored.CodeChallenge != pkceChallenge || stored.CodeChallengeMethod != "S256" {
		t.Fatalf("stored code = %#v, want the code_challenge and code_challenge_method of the request", stored)
	}
	if unbound, ok := server.idp.GetAuthorizationCode(other); !ok || unbound.CodeChallenge != "" {
		t.Fatalf("a code issued without a code_challenge has one: %#v", unbound)
	}

	// The association is with this code: the token request for it is
	// verified against its challenge, and the other code's is not.
	status, body, _ := tokenRequest(t, server, pkceGrant(code, ""), nil)
	wantOAuthError(t, "bound code, no code_verifier", status, body, http.StatusBadRequest, "invalid_grant")
	status, body, _ = tokenRequest(t, server, pkceGrant(code, pkceVerifier), nil)
	if status != http.StatusOK {
		t.Fatalf("bound code, its code_verifier: status = %d, body = %#v", status, body)
	}
	status, body, _ = tokenRequest(t, server, pkceGrant(other, ""), nil)
	if status != http.StatusOK {
		t.Fatalf("unbound code: status = %d, body = %#v", status, body)
	}
}

// RFC 7636 Section 4.4: "The server MUST NOT include the "code_challenge"
// value in client requests in a form that other entities can extract."
func TestCodeChallengeIsNotExposedInTheAuthorizationResponse(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	redirect := authorizeAs(t, server, pkceRequest(nil))
	code := redirect.Query().Get("code")
	if code == "" {
		t.Fatalf("no code in %s", redirect)
	}

	// The code is what the client sends back in its token request. Neither
	// it nor anything else in the response carries the challenge, as sent or
	// in an encoding anyone could reverse.
	location := redirect.String()
	decodedCode, _ := base64.RawURLEncoding.DecodeString(code)
	for name, form := range map[string]string{
		"as sent":   pkceChallenge,
		"base64url": base64.RawURLEncoding.EncodeToString([]byte(pkceChallenge)),
		"base64":    base64.StdEncoding.EncodeToString([]byte(pkceChallenge)),
		"hex":       hex.EncodeToString([]byte(pkceChallenge)),
	} {
		if strings.Contains(location, form) || strings.Contains(string(decodedCode), form) {
			t.Fatalf("the authorization response exposes the code_challenge (%s): %s", name, location)
		}
	}
	// Two requests with the same challenge get unrelated codes, so the code
	// is not derived from it.
	again := authorizationCodeFor(t, server, pkceRequest(nil))
	if again == code {
		t.Fatal("the same code_challenge produced the same code")
	}
	// The server keeps the challenge itself, with the code.
	if stored, ok := server.idp.GetAuthorizationCode(code); !ok || stored.CodeChallenge != pkceChallenge {
		t.Fatalf("stored code = %#v", stored)
	}
}

// RFC 7636 Section 4.4.1: "The "error_description" or the response of
// "error_uri" SHOULD explain the nature of error, e.g., transform algorithm
// not supported."
func TestUnsupportedCodeChallengeMethodErrorExplainsItself(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	for name, method := range map[string][]string{"plain": {"plain"}, "absent": nil, "unregistered": {"S512"}} {
		_, location, _ := getAuthorize(t, server.server.URL, pkceRequest(url.Values{"code_challenge_method": method}))
		redirect, err := url.Parse(location)
		if err != nil || redirect.Query().Get("error") != "invalid_request" {
			t.Fatalf("%s: Location = %q, want invalid_request", name, location)
		}
		description := redirect.Query().Get("error_description")
		if !strings.Contains(description, "S256") || !strings.Contains(description, "support") {
			t.Fatalf("%s: error_description = %q, want it to say which transformation is supported", name, description)
		}
		// With no code_challenge_method the request asked for plain without
		// saying so (Section 4.3), and the description says that.
		if name == "absent" && !strings.Contains(description, "plain") {
			t.Fatalf("%s: error_description = %q, want it to name the plain transformation", name, description)
		}
	}
}

// RFC 7636 Section 4.5: "The "code_challenge_method" is bound to the
// Authorization Code when the Authorization Code is issued. That is the
// method that the token endpoint MUST use to verify the "code_verifier"."
func TestCodeVerifierIsVerifiedWithTheMethodBoundToTheCode(t *testing.T) {
	server := newOAuthAssertionTestServer(t)

	// The code is bound to S256. A code_verifier equal to the code_challenge
	// would pass the plain comparison and must not pass here.
	code := authorizationCodeFor(t, server, pkceRequest(nil))
	status, body, _ := tokenRequest(t, server, pkceGrant(code, pkceChallenge), nil)
	wantOAuthError(t, "code_verifier equal to the code_challenge", status, body, http.StatusBadRequest, "invalid_grant")
	// A token request cannot choose another method.
	form := pkceGrant(code, pkceChallenge)
	form.Set("code_challenge_method", "plain")
	status, body, _ = tokenRequest(t, server, form, nil)
	wantOAuthError(t, "code_challenge_method in the token request", status, body, http.StatusBadRequest, "invalid_grant")

	// The S256 transformation of the verifier is what matches.
	status, body, _ = tokenRequest(t, server, pkceGrant(code, pkceVerifier), nil)
	if status != http.StatusOK {
		t.Fatalf("S256 code_verifier: status = %d, body = %#v", status, body)
	}
}

// RFC 7636 Section 4.6: "If the values are not equal, an error response
// indicating "invalid_grant" as described in Section 5.2 of [RFC6749] MUST be
// returned."
func TestCodeVerifierMismatchIsInvalidGrant(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	code := authorizationCodeFor(t, server, pkceRequest(nil))

	for name, verifier := range map[string]string{
		"another verifier":       strings.Repeat("a", 43),
		"one character changed":  pkceVerifier[:len(pkceVerifier)-1] + "x",
		"the verifier, extended": pkceVerifier + "A",
		"a different case":       strings.ToUpper(pkceVerifier),
	} {
		status, body, header := tokenRequest(t, server, pkceGrant(code, verifier), nil)
		wantOAuthError(t, name, status, body, http.StatusBadRequest, "invalid_grant")
		if body["access_token"] != nil {
			t.Fatalf("%s: tokens issued", name)
		}
		// "as described in Section 5.2 of [RFC6749]": a JSON error response
		// that is not cacheable.
		if !strings.HasPrefix(header.Get("Content-Type"), "application/json") || header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: Content-Type = %q, Cache-Control = %q", name, header.Get("Content-Type"), header.Get("Cache-Control"))
		}
	}

	status, body, _ := tokenRequest(t, server, pkceGrant(code, pkceVerifier), nil)
	if status != http.StatusOK {
		t.Fatalf("the matching code_verifier: status = %d, body = %#v", status, body)
	}
}
