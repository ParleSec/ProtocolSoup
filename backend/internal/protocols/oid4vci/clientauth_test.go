package oid4vci

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	internalcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
)

// RFC 6749 Section 2.3.1: "The client identifier is encoded using the
// "application/x-www-form-urlencoded" encoding algorithm per Appendix B, and
// the encoded value is used as the username; the client password is encoded
// using the same algorithm and used as the password."
//
// The token requests here present an authorization code the server never
// issued, so what tells the two apart is how far each gets: form-encoded
// credentials pass client authentication and fail on the code, and the same
// credentials sent as they are fail client authentication.
func TestTokenEndpointReadsFormEncodedBasicCredentials(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	const clientID = "basic client:1+2%&=£"
	const clientSecret = "p w:d+50%&=£€"
	const redirectURI = "https://client.example/callback"
	server.plugin.mockIDP.RegisterClient(&models.Client{
		ID:           clientID,
		Secret:       clientSecret,
		RedirectURIs: []string{redirectURI},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
	})

	post := func(form url.Values, authenticate func(*http.Request)) (int, string) {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, server.server.URL+"/oid4vci/token", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		authenticate(request)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var body map[string]interface{}
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		errorCode, _ := body["error"].(string)
		return response.StatusCode, errorCode
	}
	encoded := func(request *http.Request) { internalcrypto.SetClientBasicAuth(request, clientID, clientSecret) }
	raw := func(request *http.Request) { request.SetBasicAuth(clientID, clientSecret) }

	for name, form := range map[string]url.Values{
		"authorization_code":                {"grant_type": {"authorization_code"}, "code": {"not-an-issued-code"}, "redirect_uri": {redirectURI}},
		"authorization_code with client_id": {"grant_type": {"authorization_code"}, "code": {"not-an-issued-code"}, "redirect_uri": {redirectURI}, "client_id": {clientID}},
		"refresh_token":                     {"grant_type": {"refresh_token"}, "refresh_token": {"not-an-issued-refresh-token"}},
	} {
		if status, errorCode := post(form, encoded); status != http.StatusBadRequest || errorCode != "invalid_grant" {
			t.Errorf("%s, form-encoded Basic credentials: %d %s, want the client authenticated and the grant refused (400 invalid_grant)", name, status, errorCode)
		}
		if name == "authorization_code with client_id" {
			continue
		}
		if status, errorCode := post(form, raw); status != http.StatusUnauthorized || errorCode != "invalid_client" {
			t.Errorf("%s, credentials not form-encoded: %d %s, want 401 invalid_client", name, status, errorCode)
		}
	}
}
