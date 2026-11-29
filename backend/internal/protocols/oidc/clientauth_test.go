package oidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
)

// OpenID Connect Core 1.0 Section 9, client_secret_basic: "Clients that have
// received a client_secret value from the Authorization Server authenticate
// with the Authorization Server in accordance with Section 2.3.1 of OAuth 2.0
// [RFC6749] using the HTTP Basic authentication scheme."
//
// RFC 6749 Section 2.3.1: "The client identifier is encoded using the
// "application/x-www-form-urlencoded" encoding algorithm per Appendix B, and
// the encoded value is used as the username; the client password is encoded
// using the same algorithm and used as the password."
func TestClientSecretBasicUsesFormEncodedCredentials(t *testing.T) {
	p := newTestPlugin(t)
	// Characters the encoding changes: a colon, a space, "+", "%" and two
	// outside US-ASCII.
	const clientID = "basic client:1+2%&=£"
	const clientSecret = "p w:d+50%&=£€"
	p.mockIdP.RegisterClient(&models.Client{
		ID:           clientID,
		Secret:       clientSecret,
		RedirectURIs: []string{suiteURI},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
		Scopes:       []string{"openid", "profile"},
	})

	redeem := func(form url.Values, authenticate func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		code, err := p.mockIdP.CreateAuthorizationCode(clientID, testUserID, suiteURI, "openid", "", "", "", "", "", time.Now())
		if err != nil {
			t.Fatalf("CreateAuthorizationCode: %v", err)
		}
		form.Set("grant_type", "authorization_code")
		form.Set("code", code.Code)
		form.Set("redirect_uri", suiteURI)
		request := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		authenticate(request)
		recorder := httptest.NewRecorder()
		p.handleToken(recorder, request)
		return recorder
	}
	encoded := func(request *http.Request) { crypto.SetClientBasicAuth(request, clientID, clientSecret) }

	if rr := redeem(url.Values{}, encoded); rr.Code != http.StatusOK {
		t.Fatalf("form-encoded Basic credentials: status = %d, body = %s", rr.Code, rr.Body.String())
	}
	// client_id in the body beside HTTP Basic (RFC 6749 Section 3.2.1) names
	// the same client and does not replace the Authorization header.
	if rr := redeem(url.Values{"client_id": {clientID}}, encoded); rr.Code != http.StatusOK {
		t.Fatalf("form-encoded Basic credentials with client_id: status = %d, body = %s", rr.Code, rr.Body.String())
	}

	// Sent as they are, the credentials are not this client's.
	rr := redeem(url.Values{}, func(request *http.Request) { request.SetBasicAuth(clientID, clientSecret) })
	if rr.Code != http.StatusUnauthorized || !strings.Contains(rr.Body.String(), "invalid_client") {
		t.Fatalf("credentials not form-encoded: status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if !strings.HasPrefix(rr.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("WWW-Authenticate = %q", rr.Header().Get("WWW-Authenticate"))
	}
}
