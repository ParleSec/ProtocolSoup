package oidc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/clientaddr"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oauth2"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
)

func newRegistrationPlugin(t *testing.T) *Plugin {
	t.Helper()
	p := newTestPlugin(t)
	p.dynamicRegistrationEnabled = true
	p.dynamicRegistrationTTL = time.Hour
	p.maxDynamicClients = 50
	p.registrationLimiter = newRegistrationRateLimiter(100, time.Minute)
	return p
}

func newOIDCTestMux(p *Plugin) http.Handler {
	r := chi.NewRouter()
	r.Route("/oidc", func(oidcRouter chi.Router) {
		p.RegisterRoutes(oidcRouter)
	})
	return r
}

// Every registration reaches the provider from its proxy's address. Counted
// under that address, all clients would share one allowance and one of them
// could spend it for the rest.
func TestRegistrationsAreCountedPerClientAndNotPerProxy(t *testing.T) {
	p := newRegistrationPlugin(t)
	p.registrationLimiter = newRegistrationRateLimiter(2, time.Minute)
	clients, err := clientaddr.NewResolver("Fly-Client-IP", nil)
	if err != nil {
		t.Fatal(err)
	}
	p.clients = clients
	mux := newOIDCTestMux(p)
	register := func(client string) int {
		req := httptest.NewRequest(http.MethodPost, "/oidc/register",
			strings.NewReader(`{"redirect_uris":["https://rp.example.com/callback"]}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "172.19.0.2:41000"
		req.Header.Set("Fly-Client-IP", client)
		req.Header.Set("X-Forwarded-For", "192.0.2.66")
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr.Code
	}

	for i := 0; i < 6; i++ {
		client := "198.51.100." + string(rune('1'+i))
		if got := register(client); got != http.StatusCreated {
			t.Fatalf("first registration from %s = %d, want 201", client, got)
		}
	}
	if got := register("2001:db8:7:1::1"); got != http.StatusCreated {
		t.Fatalf("first registration from an IPv6 client = %d, want 201", got)
	}
	if got := register("2001:db8:7:1::2"); got != http.StatusCreated {
		t.Fatalf("second registration from its /64 = %d, want 201", got)
	}
	if got := register("2001:db8:7:1::3"); got != http.StatusTooManyRequests {
		t.Fatalf("third registration from its /64 = %d, want 429", got)
	}
}

func TestPairwiseRegistrationRequiresSectorDocumentForMultipleHosts(t *testing.T) {
	req := &registrationRequest{
		SubjectType:  "pairwise",
		RedirectURIs: []string{"https://one.example/callback", "https://two.example/callback"},
	}
	if err := validateRegistrationRequest(req); err == nil {
		t.Fatal("multiple pairwise redirect URI hosts were accepted without sector_identifier_uri")
	}

	req.SectorIdentifierURI = "https://sector.example/redirect-uris.json"
	if err := validateRegistrationRequest(req); err != nil {
		t.Fatalf("pairwise registration with HTTPS sector_identifier_uri rejected: %v", err)
	}
}

func TestDynamicRegistrationCreatesClientAndConfigRead(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)

	body := map[string]interface{}{
		"redirect_uris":                []string{"https://rp.example.com/callback"},
		"client_name":                  "Demo Client",
		"token_endpoint_auth_method":   "client_secret_basic",
		"logo_uri":                     "https://rp.example.com/logo.png",
		"policy_uri":                   "https://rp.example.com/policy",
		"tos_uri":                      "https://rp.example.com/tos",
		"initiate_login_uri":           "https://rp.example.com/initiate",
		"userinfo_signed_response_alg": "RS256",
		"unknown_extension":            "ignored",
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/oidc/register", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("register status = %d body=%s, want 201", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", rr.Header().Get("Cache-Control"))
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode registration response: %v", err)
	}
	clientID, _ := resp["client_id"].(string)
	secret, _ := resp["client_secret"].(string)
	rat, _ := resp["registration_access_token"].(string)
	rcu, _ := resp["registration_client_uri"].(string)
	if clientID == "" || secret == "" || rat == "" || rcu == "" {
		t.Fatalf("missing credentials in response: %#v", resp)
	}
	if _, ok := resp["unknown_extension"]; ok {
		t.Fatalf("unknown metadata must be ignored, not echoed")
	}
	if resp["initiate_login_uri"] != "https://rp.example.com/initiate" {
		t.Fatalf("initiate_login_uri = %v", resp["initiate_login_uri"])
	}
	if resp["userinfo_signed_response_alg"] != "RS256" {
		t.Fatalf("userinfo_signed_response_alg = %v", resp["userinfo_signed_response_alg"])
	}

	cfgReq := httptest.NewRequest(http.MethodGet, "/oidc/register/"+clientID, nil)
	cfgReq.Header.Set("Authorization", "Bearer "+rat)
	cfgRR := httptest.NewRecorder()
	mux.ServeHTTP(cfgRR, cfgReq)

	if cfgRR.Code != http.StatusOK {
		t.Fatalf("config GET status = %d body=%s, want 200", cfgRR.Code, cfgRR.Body.String())
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(cfgRR.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if cfg["client_id"] != clientID {
		t.Fatalf("config client_id = %v, want %s", cfg["client_id"], clientID)
	}
	if cfg["initiate_login_uri"] != "https://rp.example.com/initiate" {
		t.Fatalf("config initiate_login_uri = %v", cfg["initiate_login_uri"])
	}
	if _, ok := cfg["registration_access_token"]; ok {
		t.Fatalf("configuration read must not re-issue registration_access_token")
	}
}

func TestDynamicRegistrationRejectsNonHTTPSInitiateLoginURI(t *testing.T) {
	p := newRegistrationPlugin(t)
	body := map[string]interface{}{
		"redirect_uris":      []string{"https://rp.example.com/callback"},
		"initiate_login_uri": "http://rp.example.com/initiate",
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/oidc/register", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	p.handleRegister(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
	var errBody map[string]string
	_ = json.Unmarshal(rr.Body.Bytes(), &errBody)
	if errBody["error"] != "invalid_client_metadata" {
		t.Fatalf("error = %q, want invalid_client_metadata", errBody["error"])
	}
}

func TestDynamicRegistrationRejectsFragmentRedirectURI(t *testing.T) {
	p := newRegistrationPlugin(t)
	body := map[string]interface{}{
		"redirect_uris": []string{"https://rp.example.com/callback#frag"},
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/oidc/register", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	p.handleRegister(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
	var errBody map[string]string
	_ = json.Unmarshal(rr.Body.Bytes(), &errBody)
	if errBody["error"] != "invalid_redirect_uri" {
		t.Fatalf("error = %q, want invalid_redirect_uri", errBody["error"])
	}
}

func TestDiscoveryAdvertisesRegistrationWhenEnabled(t *testing.T) {
	p := newRegistrationPlugin(t)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	rr := httptest.NewRecorder()
	p.handleDiscovery(rr, req)

	var doc map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	reg, _ := doc["registration_endpoint"].(string)
	if !strings.HasSuffix(reg, "/oidc/register") {
		t.Fatalf("registration_endpoint = %q", reg)
	}
	if doc["request_uri_parameter_supported"] != true {
		t.Fatalf("request_uri_parameter_supported = %v, want true", doc["request_uri_parameter_supported"])
	}
	if !containsStringSlice(doc["grant_types_supported"], "implicit") {
		t.Fatalf("grant_types_supported missing implicit: %v", doc["grant_types_supported"])
	}
	if !containsStringSlice(doc["token_endpoint_auth_methods_supported"], "private_key_jwt") {
		t.Fatalf("missing private_key_jwt: %v", doc["token_endpoint_auth_methods_supported"])
	}
}

func TestThirdPartyInitiateRedirectsToRegisteredURI(t *testing.T) {
	p := newRegistrationPlugin(t)
	body := map[string]interface{}{
		"redirect_uris":      []string{"https://rp.example.com/callback"},
		"initiate_login_uri": "https://rp.example.com/start",
		"client_name":        "3P RP",
	}
	raw, _ := json.Marshal(body)
	regReq := httptest.NewRequest(http.MethodPost, "/oidc/register", bytes.NewReader(raw))
	regReq.Header.Set("Content-Type", "application/json")
	regRR := httptest.NewRecorder()
	p.handleRegister(regRR, regReq)
	var resp map[string]interface{}
	_ = json.Unmarshal(regRR.Body.Bytes(), &resp)
	clientID, _ := resp["client_id"].(string)

	form := strings.NewReader("client_id=" + clientID + "&login_hint=alice%40example.com&target_link_uri=https%3A%2F%2Frp.example.com%2Fapp")
	req := httptest.NewRequest(http.MethodPost, "/oidc/third-party/initiate", form)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	p.handleThirdPartyInitiate(rr, req)

	if rr.Code != http.StatusFound {
		t.Fatalf("status = %d body=%s, want 302", rr.Code, rr.Body.String())
	}
	loc := rr.Header().Get("Location")
	if !strings.HasPrefix(loc, "https://rp.example.com/start?") {
		t.Fatalf("Location = %q", loc)
	}
	if !strings.Contains(loc, "iss=") {
		t.Fatalf("Location missing iss: %q", loc)
	}
	if !strings.Contains(loc, "login_hint=") {
		t.Fatalf("Location missing login_hint: %q", loc)
	}
	if !strings.Contains(loc, "target_link_uri=") {
		t.Fatalf("Location missing target_link_uri: %q", loc)
	}
}

func TestSignedUserInfoReturnsJWT(t *testing.T) {
	p := newRegistrationPlugin(t)
	body := map[string]interface{}{
		"redirect_uris":                []string{"https://rp.example.com/callback"},
		"userinfo_signed_response_alg": "RS256",
		"token_endpoint_auth_method":   "client_secret_post",
	}
	raw, _ := json.Marshal(body)
	regReq := httptest.NewRequest(http.MethodPost, "/oidc/register", bytes.NewReader(raw))
	regReq.Header.Set("Content-Type", "application/json")
	regRR := httptest.NewRecorder()
	p.handleRegister(regRR, regReq)
	var resp map[string]interface{}
	_ = json.Unmarshal(regRR.Body.Bytes(), &resp)
	clientID, _ := resp["client_id"].(string)

	accessToken, err := p.mockIdP.JWTService().CreateAccessToken(p.accessTokenFor("alice", clientID, "openid profile email", nil))
	if err != nil {
		t.Fatalf("CreateAccessToken: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rr := httptest.NewRecorder()
	p.handleUserInfo(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); ct != "application/jwt" {
		t.Fatalf("Content-Type = %q, want application/jwt", ct)
	}
	parts := strings.Split(rr.Body.String(), ".")
	if len(parts) != 3 {
		t.Fatalf("expected compact JWT, got %q", rr.Body.String())
	}
	parsed, err := jwt.Parse(rr.Body.String(), func(token *jwt.Token) (interface{}, error) {
		return p.keySet.RSAPublicKey(), nil
	})
	if err != nil || !parsed.Valid {
		t.Fatalf("signed UserInfo JWT is invalid: %v", err)
	}
	signedClaims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		t.Fatalf("signed UserInfo claims type = %T", parsed.Claims)
	}
	if signedClaims["iss"] != p.mockIdP.GetIssuer() {
		t.Fatalf("signed UserInfo iss = %v, want %s", signedClaims["iss"], p.mockIdP.GetIssuer())
	}
	if signedClaims["aud"] != clientID {
		t.Fatalf("signed UserInfo aud = %v, want %s", signedClaims["aud"], clientID)
	}
}

func TestDynamicRegistrationManagementUpdateAndDelete(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)

	createBody, _ := json.Marshal(map[string]interface{}{
		"redirect_uris":              []string{"https://rp.example.com/old-callback"},
		"client_name":                "Original client",
		"logo_uri":                   "https://rp.example.com/logo.png",
		"token_endpoint_auth_method": "client_secret_basic",
	})
	createReq := httptest.NewRequest(http.MethodPost, "/oidc/register", bytes.NewReader(createBody))
	createReq.Header.Set("Content-Type", "application/json")
	createRR := httptest.NewRecorder()
	mux.ServeHTTP(createRR, createReq)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("register status = %d body=%s", createRR.Code, createRR.Body.String())
	}
	var created map[string]interface{}
	if err := json.Unmarshal(createRR.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode registration: %v", err)
	}
	clientID := created["client_id"].(string)
	clientSecret := created["client_secret"].(string)
	registrationToken := created["registration_access_token"].(string)

	updateBody, _ := json.Marshal(map[string]interface{}{
		"client_id":                  clientID,
		"client_secret":              clientSecret,
		"redirect_uris":              []string{"https://rp.example.com/new-callback"},
		"client_name":                "Replacement client",
		"token_endpoint_auth_method": "client_secret_post",
	})
	updateReq := httptest.NewRequest(http.MethodPut, "/oidc/register/"+clientID, bytes.NewReader(updateBody))
	updateReq.Header.Set("Content-Type", "application/json")
	updateReq.Header.Set("Authorization", "Bearer "+registrationToken)
	updateRR := httptest.NewRecorder()
	mux.ServeHTTP(updateRR, updateReq)
	if updateRR.Code != http.StatusOK {
		t.Fatalf("update status = %d body=%s", updateRR.Code, updateRR.Body.String())
	}
	var updated map[string]interface{}
	if err := json.Unmarshal(updateRR.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode update: %v", err)
	}
	updatedToken, _ := updated["registration_access_token"].(string)
	if updatedToken == "" || updatedToken == registrationToken {
		t.Fatalf("update must rotate registration_access_token, got %q", updatedToken)
	}
	if updated["client_id"] != clientID || updated["client_name"] != "Replacement client" {
		t.Fatalf("unexpected update response: %#v", updated)
	}
	if _, ok := updated["logo_uri"]; ok {
		t.Fatalf("PUT must replace omitted metadata, response=%#v", updated)
	}

	oldTokenReadReq := httptest.NewRequest(http.MethodGet, "/oidc/register/"+clientID, nil)
	oldTokenReadReq.Header.Set("Authorization", "Bearer "+registrationToken)
	oldTokenReadRR := httptest.NewRecorder()
	mux.ServeHTTP(oldTokenReadRR, oldTokenReadReq)
	if oldTokenReadRR.Code != http.StatusUnauthorized {
		t.Fatalf("old registration token status = %d, want 401", oldTokenReadRR.Code)
	}

	readReq := httptest.NewRequest(http.MethodGet, "/oidc/register/"+clientID, nil)
	readReq.Header.Set("Authorization", "Bearer "+updatedToken)
	readRR := httptest.NewRecorder()
	mux.ServeHTTP(readRR, readReq)
	if readRR.Code != http.StatusOK {
		t.Fatalf("updated config GET status = %d body=%s", readRR.Code, readRR.Body.String())
	}
	var current map[string]interface{}
	if err := json.Unmarshal(readRR.Body.Bytes(), &current); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if current["client_name"] != "Replacement client" {
		t.Fatalf("client_name = %v, want replacement", current["client_name"])
	}
	redirectURIs, ok := current["redirect_uris"].([]interface{})
	if !ok || len(redirectURIs) != 1 || redirectURIs[0] != "https://rp.example.com/new-callback" {
		t.Fatalf("redirect_uris = %#v", current["redirect_uris"])
	}

	deleteReq := httptest.NewRequest(http.MethodDelete, "/oidc/register/"+clientID, nil)
	deleteReq.Header.Set("Authorization", "Bearer "+updatedToken)
	deleteRR := httptest.NewRecorder()
	mux.ServeHTTP(deleteRR, deleteReq)
	if deleteRR.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d body=%s, want 204", deleteRR.Code, deleteRR.Body.String())
	}
	if deleteRR.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("delete Cache-Control = %q, want no-store", deleteRR.Header().Get("Cache-Control"))
	}
	if _, exists := p.mockIdP.GetClient(clientID); exists {
		t.Fatal("deleted client is still registered")
	}

	deletedReadReq := httptest.NewRequest(http.MethodGet, "/oidc/register/"+clientID, nil)
	deletedReadReq.Header.Set("Authorization", "Bearer "+updatedToken)
	deletedReadRR := httptest.NewRecorder()
	mux.ServeHTTP(deletedReadRR, deletedReadReq)
	if deletedReadRR.Code != http.StatusUnauthorized {
		t.Fatalf("deleted config GET status = %d, want 401", deletedReadRR.Code)
	}
	if _, err := p.mockIdP.ValidateClient(clientID, clientSecret); err == nil {
		t.Fatal("deleted client remained valid at the token endpoint")
	}
	deletedAuthorizeRR := doAuthorize(t, p, url.Values{
		"client_id":     {clientID},
		"redirect_uri":  {"https://rp.example.com/new-callback"},
		"response_type": {"code"},
		"scope":         {"openid"},
	})
	if deletedAuthorizeRR.Code != http.StatusBadRequest {
		t.Fatalf("deleted authorization client status = %d, want 400", deletedAuthorizeRR.Code)
	}
}

func TestDynamicRegistrationManagementRejectsInvalidUpdateMetadata(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)

	createBody, _ := json.Marshal(map[string]interface{}{
		"redirect_uris":              []string{"https://rp.example.com/callback"},
		"token_endpoint_auth_method": "client_secret_basic",
	})
	createReq := httptest.NewRequest(http.MethodPost, "/oidc/register", bytes.NewReader(createBody))
	createReq.Header.Set("Content-Type", "application/json")
	createRR := httptest.NewRecorder()
	mux.ServeHTTP(createRR, createReq)
	var created map[string]interface{}
	_ = json.Unmarshal(createRR.Body.Bytes(), &created)
	clientID := created["client_id"].(string)
	registrationToken := created["registration_access_token"].(string)

	cases := []struct {
		name string
		body map[string]interface{}
	}{
		{
			name: "missing client id",
			body: map[string]interface{}{
				"redirect_uris": []string{"https://rp.example.com/callback"},
			},
		},
		{
			name: "mismatched client id",
			body: map[string]interface{}{
				"client_id":     "different-client",
				"redirect_uris": []string{"https://rp.example.com/callback"},
			},
		},
		{
			name: "response only field",
			body: map[string]interface{}{
				"client_id":               clientID,
				"registration_client_uri": "https://attacker.example/register",
				"redirect_uris":           []string{"https://rp.example.com/callback"},
			},
		},
		{
			name: "wrong client secret",
			body: map[string]interface{}{
				"client_id":     clientID,
				"client_secret": "wrong-secret",
				"redirect_uris": []string{"https://rp.example.com/callback"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(tc.body)
			req := httptest.NewRequest(http.MethodPut, "/oidc/register/"+clientID, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+registrationToken)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s, want 400", rr.Code, rr.Body.String())
			}
		})
	}

	invalidTokenReq := httptest.NewRequest(http.MethodDelete, "/oidc/register/"+clientID, nil)
	invalidTokenReq.Header.Set("Authorization", "Bearer invalid")
	invalidTokenRR := httptest.NewRecorder()
	mux.ServeHTTP(invalidTokenRR, invalidTokenReq)
	if invalidTokenRR.Code != http.StatusUnauthorized {
		t.Fatalf("invalid registration token status = %d, want 401", invalidTokenRR.Code)
	}
}

func containsStringSlice(raw interface{}, want string) bool {
	list, ok := raw.([]interface{})
	if !ok {
		return false
	}
	for _, v := range list {
		if s, ok := v.(string); ok && s == want {
			return true
		}
	}
	return false
}

// OpenID Connect Dynamic Client Registration 1.0 Section 2, application_type:
// "Web Clients using the OAuth Implicit Grant Type MUST only register URLs
// using the https scheme as redirect_uris; they MUST NOT use localhost as the
// hostname. Native Clients MUST only register redirect_uris using custom URI
// schemes or loopback URLs using the http scheme; loopback URLs use localhost
// or the IP loopback literals 127.0.0.1 or [::1] as the hostname." And: "The
// Authorization Server MUST verify that all the registered redirect_uris
// conform to these constraints."
func TestRegisteredRedirectURIsConformToTheApplicationType(t *testing.T) {
	code := []string{"code"}
	idToken := []string{"id_token"}
	hybrid := []string{"code id_token"}
	cases := []struct {
		name            string
		applicationType string
		responseTypes   []string
		grantTypes      []string
		redirectURI     string
		registered      bool
	}{
		{"web, implicit, https", "web", idToken, []string{"implicit"}, "https://rp.example.com/callback", true},
		{"web, implicit, http", "web", idToken, []string{"implicit"}, "http://rp.example.com/callback", false},
		{"web, implicit, http loopback", "web", idToken, []string{"implicit"}, "http://127.0.0.1:8080/callback", false},
		{"web, implicit, https localhost", "web", idToken, []string{"implicit"}, "https://localhost/callback", false},
		{"web, hybrid, http loopback", "web", hybrid, []string{"authorization_code", "implicit"}, "http://localhost:8080/callback", false},
		{"web, implicit by default from response_types, http loopback", "", idToken, nil, "http://127.0.0.1:8080/callback", false},
		{"web, code, https", "web", code, []string{"authorization_code"}, "https://rp.example.com/callback", true},
		{"web, code, http loopback", "web", code, []string{"authorization_code"}, "http://127.0.0.1:8080/callback", true},
		{"web, code, http elsewhere", "web", code, []string{"authorization_code"}, "http://rp.example.com/callback", false},
		{"native, custom URI scheme", "native", code, []string{"authorization_code"}, "com.example.app:/callback", true},
		{"native, http localhost", "native", code, []string{"authorization_code"}, "http://localhost:7000/callback", true},
		{"native, http 127.0.0.1", "native", code, []string{"authorization_code"}, "http://127.0.0.1:7000/callback", true},
		{"native, http [::1]", "native", code, []string{"authorization_code"}, "http://[::1]:7000/callback", true},
		{"native, http another loopback address", "native", code, []string{"authorization_code"}, "http://127.0.0.2:7000/callback", false},
		{"native, http elsewhere", "native", code, []string{"authorization_code"}, "http://app.example.com/callback", false},
		{"native, https", "native", code, []string{"authorization_code"}, "https://app.example.com/callback", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateRegistrationRequest(&registrationRequest{
				RedirectURIs:    []string{tc.redirectURI},
				ApplicationType: tc.applicationType,
				ResponseTypes:   tc.responseTypes,
				GrantTypes:      tc.grantTypes,
			})
			if tc.registered {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			refusal, ok := err.(*registrationValidationError)
			if !ok || refusal.Code != "invalid_redirect_uri" {
				t.Fatalf("err = %v, want invalid_redirect_uri", err)
			}
		})
	}
}

// OpenID Connect Dynamic Client Registration 1.0 Section 2, default_max_age:
// "Specifies that the End-User MUST be actively authenticated if the End-User
// was authenticated longer ago than the specified number of seconds. The
// max_age request parameter overrides this default value."
func TestDefaultMaxAgeBoundsTheSessionWhenTheRequestCarriesNoMaxAge(t *testing.T) {
	p := newTestPlugin(t)
	cookies := sessionOf(t, p, testUserID)
	register := func(seconds int64) {
		t.Helper()
		client, ok := p.mockIdP.GetClient(testConfClient)
		if !ok {
			t.Fatalf("seeded client %q not found", testConfClient)
		}
		updated := *client
		updated.DefaultMaxAge = &seconds
		p.mockIdP.RegisterClient(&updated)
	}
	answeredWithACode := func(rr *httptest.ResponseRecorder) bool {
		return rr.Code == http.StatusFound && redirectParam(t, rr.Header().Get("Location"), "code") != ""
	}

	// A session inside the registered default answers the request, as a
	// max_age of the same value would.
	register(3600)
	if rr := authorizeWithSession(t, p, cookies, nil); !answeredWithACode(rr) {
		t.Fatalf("a session inside default_max_age was answered %d %s, want a code", rr.Code, rr.Header().Get("Location"))
	}

	// One second is exceeded once the sign-in is more than a second old.
	for stored, ok := p.mockIdP.GetSession(cookies[0].Value); ok && time.Since(stored.CreatedAt) < 1100*time.Millisecond; {
		time.Sleep(50 * time.Millisecond)
	}
	register(1)
	rr := authorizeWithSession(t, p, cookies, nil)
	if rr.Code != http.StatusOK || rr.Header().Get("Location") != "" {
		t.Fatalf("a session older than default_max_age was answered %d %s, want the sign-in page", rr.Code, rr.Header().Get("Location"))
	}
	_ = extractLoginRequestID(t, rr.Body.String())

	// "The max_age request parameter overrides this default value."
	if rr := authorizeWithSession(t, p, cookies, url.Values{"max_age": {"3600"}}); !answeredWithACode(rr) {
		t.Fatalf("max_age=3600 over default_max_age=1 was answered %d %s, want a code", rr.Code, rr.Header().Get("Location"))
	}
}

// postRegistration sends a Client Registration Request and decodes the JSON
// object the Client Registration Endpoint answers with.
// registeredClient is a copy of the stored Client. GetClient returns the
// stored value itself, which an update changes in place, so a test that
// compares a registration before and after a request compares copies.
func registeredClient(t *testing.T, p *Plugin, clientID string) models.Client {
	t.Helper()
	stored, exists := p.mockIdP.GetClient(clientID)
	if !exists {
		t.Fatalf("client %s is not registered", clientID)
	}
	return *stored
}

func postRegistration(t *testing.T, handler http.Handler, metadata map[string]interface{}) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()
	raw, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/oidc/register", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr, decodeJSONObject(t, rr.Body.Bytes())
}

// mustRegister registers a Client and fails the test on any answer but 201.
func mustRegister(t *testing.T, handler http.Handler, metadata map[string]interface{}) map[string]interface{} {
	t.Helper()
	rr, registered := postRegistration(t, handler, metadata)
	if rr.Code != http.StatusCreated {
		t.Fatalf("registration answered %d %s, want 201", rr.Code, rr.Body.String())
	}
	return registered
}

// wantRegistrationRefused holds an answer to the Client Registration Error
// Response of Section 3.3: "the Client Registration Endpoint returns a HTTP
// 400 Bad Request status code including a JSON object describing the error in
// the response body."
func wantRegistrationRefused(t *testing.T, rr *httptest.ResponseRecorder, code string) {
	t.Helper()
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("answered %d %s, want 400 %s", rr.Code, rr.Body.String(), code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	refusal := decodeJSONObject(t, rr.Body.Bytes())
	if refusal["error"] != code {
		t.Fatalf("error = %v (%v), want %s", refusal["error"], refusal["error_description"], code)
	}
	if description, _ := refusal["error_description"].(string); description == "" {
		t.Fatalf("the refusal carries no error_description: %s", rr.Body.String())
	}
}

// configurationRequest sends a request to the Client Configuration Endpoint
// of clientID. An empty token sends no Authorization header; nil metadata
// sends no body.
func configurationRequest(t *testing.T, handler http.Handler, method, clientID, token string, metadata map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	var body *bytes.Reader
	if metadata == nil {
		body = bytes.NewReader(nil)
	} else {
		raw, err := json.Marshal(metadata)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, "/oidc/register/"+url.PathEscape(clientID), body)
	if metadata != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

// authorizeAs sends an Authentication Request for a registered Client.
func authorizeAs(t *testing.T, p *Plugin, clientID, redirectURI string, extra url.Values) *httptest.ResponseRecorder {
	t.Helper()
	params := url.Values{"client_id": {clientID}, "redirect_uri": {redirectURI}}
	for name, values := range extra {
		params[name] = values
	}
	return doAuthorize(t, p, authenticationRequest(params))
}

// OpenID Connect Dynamic Client Registration 1.0 Section 2, redirect_uris:
// "REQUIRED. Array of Redirection URI values used by the Client."
func TestRegistrationWithoutRedirectURIsIsRefused(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	for name, metadata := range map[string]map[string]interface{}{
		"member absent": {"client_name": "No redirect URIs"},
		"empty array":   {"redirect_uris": []string{}},
		"null":          {"redirect_uris": nil},
		"empty string":  {"redirect_uris": []string{""}},
	} {
		t.Run(name, func(t *testing.T) {
			rr, _ := postRegistration(t, mux, metadata)
			wantRegistrationRefused(t, rr, "invalid_redirect_uri")
		})
	}
	if registered := p.mockIdP.CountDynamicClients(); registered != 0 {
		t.Fatalf("%d clients were registered without redirect_uris", registered)
	}
}

// Section 2, redirect_uris: "One of these registered Redirection URI values
// MUST exactly match the redirect_uri parameter value used in each
// Authorization Request, with the matching performed as described in Section
// 6.2.1 of [RFC3986] (Simple String Comparison)."
func TestAuthorizationRequestRedirectURIMustExactlyMatchARegisteredValue(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	const first, second = "https://rp.example.com/callback", "https://rp.example.com/second?tenant=a"
	registered := mustRegister(t, mux, map[string]interface{}{"redirect_uris": []string{first, second}})
	clientID := registered["client_id"].(string)

	for _, redirectURI := range []string{first, second} {
		rr := authorizeAs(t, p, clientID, redirectURI, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("redirect_uri %q: status = %d, want the sign-in page", redirectURI, rr.Code)
		}
		_ = extractLoginRequestID(t, rr.Body.String())
	}

	// Each of these names the same resource to a URI normaliser and is a
	// different string, so none of them matches.
	for name, redirectURI := range map[string]string{
		"trailing slash":          "https://rp.example.com/callback/",
		"upper-case host":         "https://RP.example.com/callback",
		"upper-case scheme":       "HTTPS://rp.example.com/callback",
		"default port":            "https://rp.example.com:443/callback",
		"percent-encoded letter":  "https://rp.example.com/c%61llback",
		"added query":             "https://rp.example.com/callback?tenant=a",
		"dropped query":           "https://rp.example.com/second",
		"reordered query":         "https://rp.example.com/second?a=tenant",
		"dot segment":             "https://rp.example.com/./callback",
		"prefix of the value":     "https://rp.example.com/call",
		"value as a prefix":       "https://rp.example.com/callback2",
		"surrounding white space": " https://rp.example.com/callback",
	} {
		t.Run(name, func(t *testing.T) {
			rr := authorizeAs(t, p, clientID, redirectURI, nil)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rr.Code)
			}
			if location := rr.Header().Get("Location"); location != "" {
				t.Fatalf("the refusal redirected to %q", location)
			}
		})
	}
}

// Section 2, grant_types: "The following table lists the correspondence
// between response_type values that the Client will use and grant_type values
// that MUST be included in the registered grant_types list:" code:
// authorization_code; id_token: implicit; id_token token: implicit; code
// id_token: authorization_code, implicit; code token: authorization_code,
// implicit; code id_token token: authorization_code, implicit.
func TestRegisteredGrantTypesCoverTheRegisteredResponseTypes(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	table := []struct {
		responseType string
		grantTypes   []string
	}{
		{"code", []string{"authorization_code"}},
		{"id_token", []string{"implicit"}},
		{"id_token token", []string{"implicit"}},
		{"code id_token", []string{"authorization_code", "implicit"}},
		{"code token", []string{"authorization_code", "implicit"}},
		{"code id_token token", []string{"authorization_code", "implicit"}},
	}
	for _, row := range table {
		t.Run(row.responseType, func(t *testing.T) {
			metadata := func(grantTypes []string) map[string]interface{} {
				return map[string]interface{}{
					"redirect_uris":  []string{"https://rp.example.com/callback"},
					"response_types": []string{row.responseType},
					"grant_types":    grantTypes,
				}
			}
			registered := mustRegister(t, mux, metadata(row.grantTypes))
			for _, grantType := range row.grantTypes {
				if !containsStringSlice(registered["grant_types"], grantType) {
					t.Fatalf("grant_types = %v, want %s among them", registered["grant_types"], grantType)
				}
			}

			// Leaving any one grant type of the row out is refused, also when
			// refresh_token stands in its place.
			for missing := range row.grantTypes {
				short := []string{"refresh_token"}
				for index, grantType := range row.grantTypes {
					if index != missing {
						short = append(short, grantType)
					}
				}
				rr, _ := postRegistration(t, mux, metadata(short))
				wantRegistrationRefused(t, rr, "invalid_client_metadata")
			}
		})
	}
}

// Section 2, application_type: "Native Clients MUST only register
// redirect_uris using custom URI schemes or loopback URLs using the http
// scheme; loopback URLs use localhost or the IP loopback literals 127.0.0.1 or
// [::1] as the hostname." The custom URI scheme is the private-use URI scheme
// of RFC 8252 Section 7.1, "a URI scheme based on a domain name under their
// control, expressed in reverse order", and Section 8.4 says of it: "At a
// minimum, any private-use URI scheme that doesn't contain a period character
// (".") SHOULD be rejected."
func TestNativeClientRegistersOnlyPrivateUseSchemesOrLoopbackURLs(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	native := func(redirectURI string) map[string]interface{} {
		return map[string]interface{}{"application_type": "native", "redirect_uris": []string{redirectURI}}
	}

	registers := []string{
		"com.example.app:/oauth2redirect",
		"com.example.app://callback",
		"com.example.app:/oauth2redirect/example-provider",
		"org.example.wallet.dev:/cb",
		"http://localhost:7000/callback",
		"http://127.0.0.1:7000/callback",
		"http://[::1]:7000/callback",
		"http://localhost/callback",
	}
	for _, redirectURI := range registers {
		t.Run("registers "+redirectURI, func(t *testing.T) {
			registered := mustRegister(t, mux, native(redirectURI))
			if !containsStringSlice(registered["redirect_uris"], redirectURI) {
				t.Fatalf("redirect_uris = %v, want %q as sent", registered["redirect_uris"], redirectURI)
			}
		})
	}

	for name, redirectURI := range map[string]string{
		"scheme without a period":         "myapp:/callback",
		"scheme with an empty label":      "com.example.:/callback",
		"javascript":                      "javascript:alert(document.domain)",
		"javascript in another case":      "JavaScript:alert(document.domain)",
		"data":                            "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg",
		"vbscript":                        "vbscript:msgbox(1)",
		"blob":                            "blob:https://rp.example.com/0f3c9a52-7c1e-4d2b-9d0e-0a7f6f1f2b11",
		"file":                            "file:///C:/Users/Public/callback.html",
		"about":                           "about:blank",
		"view-source":                     "view-source:https://rp.example.com/callback",
		"intent":                          "intent://callback#Intent;scheme=myapp;end",
		"https":                           "https://app.example.com/callback",
		"http that is not loopback":       "http://app.example.com/callback",
		"http on another loopback":        "http://127.0.0.2:7000/callback",
		"private-use scheme, fragment":    "com.example.app:/callback#fragment",
		"private-use scheme, white space": "com.example.app:/call back",
		"no scheme":                       "/callback",
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			rr, _ := postRegistration(t, mux, native(redirectURI))
			wantRegistrationRefused(t, rr, "invalid_redirect_uri")
		})
	}

	// A web Client registers none of them either.
	for _, redirectURI := range []string{"javascript:alert(document.domain)", "data:text/html,x", "com.example.app:/callback", "myapp:/callback"} {
		rr, _ := postRegistration(t, mux, map[string]interface{}{"application_type": "web", "redirect_uris": []string{redirectURI}})
		wantRegistrationRefused(t, rr, "invalid_redirect_uri")
	}

	if got := p.mockIdP.CountDynamicClients(); got != len(registers) {
		t.Fatalf("%d clients are registered, want the %d whose redirect_uris conform", got, len(registers))
	}
}

// Section 2, application_type: "The Authorization Server MUST verify that all
// the registered redirect_uris conform to these constraints." A registration
// update replaces the redirect_uris, so it is held to the same check.
func TestEveryRegisteredRedirectURIIsVerifiedOnRegistrationAndUpdate(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	const good, alsoGood = "https://rp.example.com/callback", "https://rp.example.com/other"

	// One value that does not conform refuses the whole registration,
	// wherever it stands in the array.
	for name, redirectURIs := range map[string][]string{
		"last of three":    {good, alsoGood, "http://rp.example.com/callback"},
		"first of three":   {"http://rp.example.com/callback", good, alsoGood},
		"middle of three":  {good, "https://rp.example.com/callback#fragment", alsoGood},
		"white space":      {good, " https://rp.example.com/padded"},
		"relative":         {good, "/callback"},
		"script scheme":    {good, "javascript:alert(document.domain)"},
		"not a URI at all": {good, "https://rp.example.com/%zz"},
	} {
		t.Run(name, func(t *testing.T) {
			rr, _ := postRegistration(t, mux, map[string]interface{}{"redirect_uris": redirectURIs})
			wantRegistrationRefused(t, rr, "invalid_redirect_uri")
		})
	}
	if registered := p.mockIdP.CountDynamicClients(); registered != 0 {
		t.Fatalf("%d clients were registered with a redirect_uri that does not conform", registered)
	}

	registered := mustRegister(t, mux, map[string]interface{}{"redirect_uris": []string{good, alsoGood}})
	clientID := registered["client_id"].(string)
	token := registered["registration_access_token"].(string)

	update := configurationRequest(t, mux, http.MethodPut, clientID, token, map[string]interface{}{
		"client_id":     clientID,
		"client_secret": registered["client_secret"],
		"redirect_uris": []string{good, "http://rp.example.com/callback"},
	})
	wantRegistrationRefused(t, update, "invalid_redirect_uri")

	stored, _ := p.mockIdP.GetClient(clientID)
	if !reflect.DeepEqual(stored.RedirectURIs, []string{good, alsoGood}) {
		t.Fatalf("redirect_uris after a refused update = %v, want them unchanged", stored.RedirectURIs)
	}
}

// Section 2: logo_uri "If present, the server SHOULD display this image to
// the End-User during approval."; client_uri "If present, the server SHOULD
// display this URL to the End-User in a followable fashion."; policy_uri and
// tos_uri "The OpenID Provider SHOULD display this URL to the End-User if it
// is given."
func TestSignInPageShowsTheRegisteredLogoAndLinks(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	const redirectURI = "https://rp.example.com/callback"
	metadata := map[string]string{
		"logo_uri":   "https://rp.example.com/logo.png",
		"client_uri": "https://rp.example.com/",
		"policy_uri": "https://rp.example.com/privacy?lang=en&v=2",
		"tos_uri":    "https://rp.example.com/terms",
	}
	request := map[string]interface{}{"redirect_uris": []string{redirectURI}}
	for name, value := range metadata {
		request[name] = value
	}
	registered := mustRegister(t, mux, request)

	page := authorizeAs(t, p, registered["client_id"].(string), redirectURI, nil)
	if page.Code != http.StatusOK {
		t.Fatalf("authorize status = %d, want the sign-in page", page.Code)
	}
	body := page.Body.String()
	for name, markup := range map[string]string{
		"logo_uri":   `<img src="` + html.EscapeString(metadata["logo_uri"]) + `"`,
		"client_uri": `<a href="` + html.EscapeString(metadata["client_uri"]) + `"`,
		"policy_uri": `<a href="` + html.EscapeString(metadata["policy_uri"]) + `"`,
		"tos_uri":    `<a href="` + html.EscapeString(metadata["tos_uri"]) + `"`,
	} {
		if !strings.Contains(body, markup) {
			t.Errorf("the sign-in page does not show %s as %s", name, markup)
		}
	}

	// A Client that registered none of them gets a page with none of them.
	plain := mustRegister(t, mux, map[string]interface{}{"redirect_uris": []string{redirectURI}})
	plainPage := authorizeAs(t, p, plain["client_id"].(string), redirectURI, nil).Body.String()
	for _, markup := range []string{`class="client-branding"`, `class="client-links"`} {
		if strings.Contains(plainPage, markup) {
			t.Errorf("a Client with no logo or links was shown %s", markup)
		}
	}
}

// Section 2, jwks_uri: "URL for the Client's JWK Set [JWK] document, which
// MUST use the https scheme."
func TestRegisteredJWKSURIMustUseHTTPS(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	metadata := func(jwksURI string) map[string]interface{} {
		return map[string]interface{}{
			"redirect_uris":              []string{"https://rp.example.com/callback"},
			"token_endpoint_auth_method": "private_key_jwt",
			"jwks_uri":                   jwksURI,
		}
	}
	for name, jwksURI := range map[string]string{
		"http":          "http://rp.example.com/jwks.json",
		"http loopback": "http://127.0.0.1:8080/jwks.json",
		"no scheme":     "rp.example.com/jwks.json",
		"file":          "file:///jwks.json",
		"with fragment": "https://rp.example.com/jwks.json#keys",
	} {
		t.Run(name, func(t *testing.T) {
			rr, _ := postRegistration(t, mux, metadata(jwksURI))
			wantRegistrationRefused(t, rr, "invalid_client_metadata")
		})
	}
	if registered := p.mockIdP.CountDynamicClients(); registered != 0 {
		t.Fatalf("%d clients were registered with a jwks_uri that is not https", registered)
	}

	registered := mustRegister(t, mux, metadata("https://rp.example.com/jwks.json"))
	if registered["jwks_uri"] != "https://rp.example.com/jwks.json" {
		t.Fatalf("jwks_uri = %v", registered["jwks_uri"])
	}
}

// Section 2, jwks: "The JWK Set MUST NOT contain private or symmetric key
// values."
func TestRegisteredJWKSetWithPrivateOrSymmetricKeyValuesIsRefused(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public := crypto.JWKFromRSAPublicKey(&key.PublicKey, "rp-key-1")
	encode := func(value *big.Int) string { return base64.RawURLEncoding.EncodeToString(value.Bytes()) }
	metadata := func(keys ...crypto.JWK) map[string]interface{} {
		return map[string]interface{}{
			"redirect_uris":              []string{"https://rp.example.com/callback"},
			"token_endpoint_auth_method": "private_key_jwt",
			"jwks":                       crypto.JWKS{Keys: keys},
		}
	}

	private := map[string]func(*crypto.JWK){
		"d":  func(jwk *crypto.JWK) { jwk.D = encode(key.D) },
		"p":  func(jwk *crypto.JWK) { jwk.P = encode(key.Primes[0]) },
		"q":  func(jwk *crypto.JWK) { jwk.Q = encode(key.Primes[1]) },
		"dp": func(jwk *crypto.JWK) { jwk.DP = encode(key.Precomputed.Dp) },
		"dq": func(jwk *crypto.JWK) { jwk.DQ = encode(key.Precomputed.Dq) },
		"qi": func(jwk *crypto.JWK) { jwk.QI = encode(key.Precomputed.Qinv) },
		"oth": func(jwk *crypto.JWK) {
			jwk.Oth = json.RawMessage(`[{"r":"` + encode(key.Primes[0]) + `","d":"` + encode(key.Precomputed.Dp) + `","t":"` + encode(key.Precomputed.Qinv) + `"}]`)
		},
	}
	for member, add := range private {
		t.Run("private member "+member, func(t *testing.T) {
			withPrivate := public
			add(&withPrivate)
			rr, _ := postRegistration(t, mux, metadata(withPrivate))
			wantRegistrationRefused(t, rr, "invalid_client_metadata")
		})
	}
	t.Run("symmetric key", func(t *testing.T) {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			t.Fatal(err)
		}
		symmetric := crypto.JWK{Kty: "oct", Kid: "rp-secret-1", K: base64.RawURLEncoding.EncodeToString(secret)}
		rr, _ := postRegistration(t, mux, metadata(symmetric))
		wantRegistrationRefused(t, rr, "invalid_client_metadata")
	})
	t.Run("private key beside a public one", func(t *testing.T) {
		withPrivate := public
		withPrivate.Kid = "rp-key-2"
		withPrivate.D = encode(key.D)
		rr, _ := postRegistration(t, mux, metadata(public, withPrivate))
		wantRegistrationRefused(t, rr, "invalid_client_metadata")
	})
	if registered := p.mockIdP.CountDynamicClients(); registered != 0 {
		t.Fatalf("%d clients were registered with private or symmetric key values", registered)
	}

	registered := mustRegister(t, mux, metadata(public))
	stored, _ := p.mockIdP.GetClient(registered["client_id"].(string))
	if stored.JWKS == nil || len(stored.JWKS.Keys) != 1 || stored.JWKS.Keys[0].N != public.N {
		t.Fatalf("the public JWK Set was not registered as sent: %+v", stored.JWKS)
	}
}

// Section 2, jwks: "The jwks_uri and jwks parameters MUST NOT be used
// together."
func TestRegistrationWithBothJWKSAndJWKSURIIsRefused(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := crypto.JWKS{Keys: []crypto.JWK{crypto.JWKFromRSAPublicKey(&key.PublicKey, "rp-key-1")}}
	metadata := map[string]interface{}{
		"redirect_uris":              []string{"https://rp.example.com/callback"},
		"token_endpoint_auth_method": "private_key_jwt",
		"jwks":                       jwks,
		"jwks_uri":                   "https://rp.example.com/jwks.json",
	}
	rr, _ := postRegistration(t, mux, metadata)
	wantRegistrationRefused(t, rr, "invalid_client_metadata")
	if registered := p.mockIdP.CountDynamicClients(); registered != 0 {
		t.Fatalf("%d clients were registered with both jwks and jwks_uri", registered)
	}

	// Either one alone registers.
	for _, only := range []string{"jwks", "jwks_uri"} {
		single := map[string]interface{}{}
		for name, value := range metadata {
			single[name] = value
		}
		if only == "jwks" {
			delete(single, "jwks_uri")
		} else {
			delete(single, "jwks")
		}
		mustRegister(t, mux, single)
	}
}

// Section 2, id_token_signed_response_alg: "The value none MUST NOT be used
// as the ID Token alg value unless the Client uses only Response Types that
// return no ID Token from the Authorization Endpoint (such as when only using
// the Authorization Code Flow)." This OP signs every ID Token with RS256, so
// none registers for no Client.
func TestIDTokenSignedResponseAlgNoneIsNotRegistered(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	for _, responseType := range []string{"id_token", "id_token token", "code id_token", "code id_token token", "code"} {
		t.Run(responseType, func(t *testing.T) {
			metadata := map[string]interface{}{
				"redirect_uris":                []string{"https://rp.example.com/callback"},
				"response_types":               []string{responseType},
				"id_token_signed_response_alg": "none",
			}
			rr, _ := postRegistration(t, mux, metadata)
			wantRegistrationRefused(t, rr, "invalid_client_metadata")

			delete(metadata, "id_token_signed_response_alg")
			if registered := mustRegister(t, mux, metadata); registered["id_token_signed_response_alg"] != "RS256" {
				t.Fatalf("id_token_signed_response_alg = %v, want the RS256 default", registered["id_token_signed_response_alg"])
			}
		})
	}

	// An ID Token from the Authorization Endpoint of a registered Client is
	// signed with RS256.
	const redirectURI = "https://rp.example.com/callback"
	registered := mustRegister(t, mux, map[string]interface{}{
		"redirect_uris":  []string{redirectURI},
		"response_types": []string{"id_token"},
	})
	page := authorizeAs(t, p, registered["client_id"].(string), redirectURI, url.Values{"response_type": {"id_token"}})
	idToken := fragmentParameters(t, p, page).Get("id_token")
	if alg := joseHeader(t, idToken)["alg"]; alg != "RS256" {
		t.Fatalf("the ID Token alg is %v, want RS256", alg)
	}
}

// Section 2, token_endpoint_auth_signing_alg: "Servers SHOULD support RS256.
// The value none MUST NOT be used."
func TestTokenEndpointAuthSigningAlgRS256RegistersAndNoneIsRefused(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	metadata := func(alg string) map[string]interface{} {
		return map[string]interface{}{
			"redirect_uris":                   []string{"https://rp.example.com/callback"},
			"token_endpoint_auth_method":      "private_key_jwt",
			"jwks":                            crypto.JWKS{Keys: []crypto.JWK{crypto.JWKFromRSAPublicKey(&key.PublicKey, "rp-key-1")}},
			"token_endpoint_auth_signing_alg": alg,
		}
	}
	for _, alg := range []string{"none", "None", "NONE"} {
		rr, _ := postRegistration(t, mux, metadata(alg))
		wantRegistrationRefused(t, rr, "invalid_client_metadata")
	}
	if registered := p.mockIdP.CountDynamicClients(); registered != 0 {
		t.Fatalf("%d clients were registered with token_endpoint_auth_signing_alg none", registered)
	}

	registered := mustRegister(t, mux, metadata("RS256"))
	if registered["token_endpoint_auth_signing_alg"] != "RS256" {
		t.Fatalf("token_endpoint_auth_signing_alg = %v, want RS256", registered["token_endpoint_auth_signing_alg"])
	}
	stored, _ := p.mockIdP.GetClient(registered["client_id"].(string))
	if stored.TokenEndpointAuthSigningAlg != "RS256" {
		t.Fatalf("the Client is registered for %q, want RS256", stored.TokenEndpointAuthSigningAlg)
	}
}

// Section 2, token_endpoint_auth_signing_alg: "All Token Requests using these
// authentication methods from this Client MUST be rejected, if the JWT is not
// signed with this algorithm."
func TestTokenEndpointRefusesAClientAssertionNotSignedWithTheRegisteredAlgorithm(t *testing.T) {
	p := newRegistrationPlugin(t)
	assertions := oauth2.NewPlugin()
	if err := assertions.Initialize(context.Background(), plugin.PluginConfig{
		BaseURL: p.mockIdP.GetIssuer(),
		MockIdP: p.mockIdP,
		KeySet:  p.keySet,
	}); err != nil {
		t.Fatal(err)
	}
	p.oauth2Plugin = assertions
	mux := newOIDCTestMux(p)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const redirectURI = "https://rp.example.com/callback"
	// Both keys are the Client's own, so only the registered algorithm
	// separates the two assertions.
	registered := mustRegister(t, mux, map[string]interface{}{
		"redirect_uris":              []string{redirectURI},
		"token_endpoint_auth_method": "private_key_jwt",
		"jwks": crypto.JWKS{Keys: []crypto.JWK{
			crypto.JWKFromRSAPublicKey(&rsaKey.PublicKey, "rp-rsa"),
			crypto.JWKFromECPublicKey(&ecKey.PublicKey, "rp-ec"),
		}},
		"token_endpoint_auth_signing_alg": "RS256",
	})
	clientID := registered["client_id"].(string)

	assertion := func(method jwt.SigningMethod, key interface{}, kid, jti string) string {
		t.Helper()
		now := time.Now()
		token := jwt.NewWithClaims(method, jwt.MapClaims{
			"iss": clientID,
			"sub": clientID,
			"aud": p.mockIdP.GetIssuer() + "/oidc/token",
			"jti": jti,
			"iat": now.Unix(),
			"exp": now.Add(time.Minute).Unix(),
		})
		token.Header["kid"] = kid
		signed, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	page := authorizeAs(t, p, clientID, redirectURI, nil)
	if page.Code != http.StatusOK {
		t.Fatalf("authorize status = %d", page.Code)
	}
	code := redirectParam(t, signIn(t, p, page.Body.String()).Header().Get("Location"), "code")
	tokenRequest := func(clientAssertion string) *httptest.ResponseRecorder {
		t.Helper()
		return postTokenForm(t, p, url.Values{
			"grant_type":            {"authorization_code"},
			"code":                  {code},
			"redirect_uri":          {redirectURI},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {clientAssertion},
		}, "", "")
	}

	refused := tokenRequest(assertion(jwt.SigningMethodES256, ecKey, "rp-ec", "other-alg"))
	body := decodeJSONObject(t, refused.Body.Bytes())
	if refused.Code != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("ES256 assertion from a Client registered for RS256: status = %d, body = %v, want 401 invalid_client", refused.Code, body)
	}
	for _, member := range []string{"access_token", "id_token", "refresh_token"} {
		if _, issued := body[member]; issued {
			t.Fatalf("the refusal carries %s: %v", member, body)
		}
	}

	// The refused request redeemed nothing: the same code is still good for
	// the assertion signed with the registered algorithm.
	accepted := tokenRequest(assertion(jwt.SigningMethodRS256, rsaKey, "rp-rsa", "registered-alg"))
	if accepted.Code != http.StatusOK {
		t.Fatalf("RS256 assertion from a Client registered for RS256: status = %d %s", accepted.Code, accepted.Body.String())
	}
	if idToken, _ := decodeJSONObject(t, accepted.Body.Bytes())["id_token"].(string); idToken == "" {
		t.Fatalf("no ID Token was issued: %s", accepted.Body.String())
	}
}

// Section 2, request_object_signing_alg: "Servers SHOULD support RS256. The
// value none MAY be used."
func TestRequestObjectSigningAlgRS256Registers(t *testing.T) {
	p := newRegistrationPlugin(t)
	p.oauth2Plugin = oauth2.NewPlugin()
	mux := newOIDCTestMux(p)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	registered := mustRegister(t, mux, map[string]interface{}{
		"redirect_uris":              []string{"https://rp.example.com/callback"},
		"jwks":                       crypto.JWKS{Keys: []crypto.JWK{crypto.JWKFromRSAPublicKey(&key.PublicKey, "rp-key-1")}},
		"request_object_signing_alg": "RS256",
	})
	if registered["request_object_signing_alg"] != "RS256" {
		t.Fatalf("request_object_signing_alg = %v, want RS256", registered["request_object_signing_alg"])
	}
	clientID := registered["client_id"].(string)
	stored, _ := p.mockIdP.GetClient(clientID)

	// The registered Client's RS256 Request Object is accepted, and its
	// unsigned one is not.
	claims := jwt.MapClaims{"client_id": clientID, "iss": clientID, "aud": p.mockIdP.GetIssuer(), "scope": "openid"}
	if got, err := p.verifyRequestObjectJWT(signedRequestObject(t, key, "rp-key-1", claims), stored); err != nil || got["scope"] != "openid" {
		t.Fatalf("an RS256 Request Object from a Client registered for RS256: claims = %v, err = %v", got, err)
	}
	if _, err := p.verifyRequestObjectJWT(unsecuredRequestObject(t, claims, ""), stored); err == nil {
		t.Fatal("an unsigned Request Object from a Client registered for RS256 was accepted")
	}
}

// Section 2, require_auth_time: "Boolean value specifying whether the
// auth_time Claim in the ID Token is REQUIRED. It is REQUIRED when the value
// is true."
func TestRequireAuthTimePutsAuthTimeInTheIDToken(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	const redirectURI = "https://rp.example.com/callback"
	registered := mustRegister(t, mux, map[string]interface{}{
		"redirect_uris":     []string{redirectURI},
		"response_types":    []string{"code", "id_token"},
		"grant_types":       []string{"authorization_code", "implicit"},
		"require_auth_time": true,
	})
	if registered["require_auth_time"] != true {
		t.Fatalf("require_auth_time = %v, want true", registered["require_auth_time"])
	}
	clientID := registered["client_id"].(string)
	before := time.Now().Unix()

	wantAuthTime := func(t *testing.T, idToken string) {
		t.Helper()
		authTime, ok := decodeJWTClaims(t, idToken)["auth_time"].(float64)
		if !ok {
			t.Fatalf("the ID Token carries no numeric auth_time: %v", decodeJWTClaims(t, idToken))
		}
		if int64(authTime) < before || int64(authTime) > time.Now().Unix() {
			t.Fatalf("auth_time = %v, want the time of the sign-in (%d to %d)", authTime, before, time.Now().Unix())
		}
	}

	t.Run("from the Token Endpoint", func(t *testing.T) {
		page := authorizeAs(t, p, clientID, redirectURI, nil)
		if page.Code != http.StatusOK {
			t.Fatalf("authorize status = %d", page.Code)
		}
		code := redirectParam(t, signIn(t, p, page.Body.String()).Header().Get("Location"), "code")
		token := postTokenForm(t, p, url.Values{
			"grant_type":   {"authorization_code"},
			"code":         {code},
			"redirect_uri": {redirectURI},
		}, clientID, registered["client_secret"].(string))
		if token.Code != http.StatusOK {
			t.Fatalf("token status = %d %s", token.Code, token.Body.String())
		}
		wantAuthTime(t, decodeJSONObject(t, token.Body.Bytes())["id_token"].(string))
	})
	t.Run("from the Authorization Endpoint", func(t *testing.T) {
		page := authorizeAs(t, p, clientID, redirectURI, url.Values{"response_type": {"id_token"}})
		wantAuthTime(t, fragmentParameters(t, p, page).Get("id_token"))
	})
}

// Section 2.1: "If such a human-readable field is sent without a language
// tag, parties using it MUST NOT make any assumptions about the language,
// character set, or script of the string value, and the string value MUST be
// used as-is wherever it is presented in a user interface."
func TestClientNameIsUsedAsSentWhereverItIsShown(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	const redirectURI = "https://rp.example.com/callback"
	for label, name := range map[string]string{
		"markup and an ampersand": `<b>Acme</b> & Söhne "Portal"`,
		"surrounding white space": "  Acme Portal  ",
		"right-to-left script":    "بوابة أكمي",
		"combining characters":    "Cafe\u0301 Zoe\u0308",
		"han and kana":            "クライアント名 客户端",
	} {
		t.Run(label, func(t *testing.T) {
			registered := mustRegister(t, mux, map[string]interface{}{"redirect_uris": []string{redirectURI}, "client_name": name})
			if registered["client_name"] != name {
				t.Fatalf("the registration response's client_name is %q, want %q", registered["client_name"], name)
			}
			clientID := registered["client_id"].(string)
			read := configurationRequest(t, mux, http.MethodGet, clientID, registered["registration_access_token"].(string), nil)
			if got := decodeJSONObject(t, read.Body.Bytes())["client_name"]; got != name {
				t.Fatalf("the read response's client_name is %q, want %q", got, name)
			}
			page := authorizeAs(t, p, clientID, redirectURI, nil)
			if page.Code != http.StatusOK {
				t.Fatalf("authorize status = %d, want the sign-in page", page.Code)
			}
			// The page is HTML, so the string appears escaped for HTML and
			// otherwise unchanged.
			if !strings.Contains(page.Body.String(), html.EscapeString(name)) {
				t.Fatalf("the sign-in page does not show the client_name %q as sent", name)
			}
		})
	}
}

// Section 3: "To support open Dynamic Registration, the Client Registration
// Endpoint SHOULD accept registration requests without OAuth 2.0 Access
// Tokens."
func TestRegistrationRequestWithoutAnAccessTokenIsAccepted(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	raw, _ := json.Marshal(map[string]interface{}{"redirect_uris": []string{"https://rp.example.com/callback"}})
	req := httptest.NewRequest(http.MethodPost, "/oidc/register", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if authorization := req.Header.Get("Authorization"); authorization != "" {
		t.Fatalf("the request carries Authorization: %s", authorization)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("a registration request with no access token answered %d %s, want 201", rr.Code, rr.Body.String())
	}
	clientID, _ := decodeJSONObject(t, rr.Body.Bytes())["client_id"].(string)
	if stored, ok := p.mockIdP.GetClient(clientID); !ok || !stored.Dynamic {
		t.Fatalf("client %q is not registered", clientID)
	}
}

// Section 3.2: "The Authorization Server MAY reject or replace any of the
// Client's requested field values, other than the redirect_uris value, and
// substitute them with suitable values. If this happens, the Authorization
// Server MUST include these fields in the response to the Client."
func TestRegistrationResponseIncludesTheValuesTheServerSubstituted(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	redirectURIs := []string{"https://rp.example.com/callback", "https://rp.example.com/second?tenant=a"}

	// Every member the server fills in for a Client that sent only
	// redirect_uris comes back, and redirect_uris come back as sent.
	registered := mustRegister(t, mux, map[string]interface{}{"redirect_uris": redirectURIs})
	for member, want := range map[string]interface{}{
		"redirect_uris":                []interface{}{redirectURIs[0], redirectURIs[1]},
		"response_types":               []interface{}{"code"},
		"grant_types":                  []interface{}{"authorization_code"},
		"application_type":             "web",
		"token_endpoint_auth_method":   "client_secret_basic",
		"subject_type":                 "public",
		"id_token_signed_response_alg": "RS256",
		"client_name":                  "Dynamically Registered Client",
		"scope":                        "openid profile email address phone roles",
	} {
		if !reflect.DeepEqual(registered[member], want) {
			t.Errorf("%s = %#v, want %#v", member, registered[member], want)
		}
	}

	// Values the server replaces with its own form of them come back in
	// that form: a response_type in the order the server keeps, the grant
	// types those response types need, and a scope that names openid.
	replaced := mustRegister(t, mux, map[string]interface{}{
		"redirect_uris":  redirectURIs,
		"response_types": []string{"token id_token code", "code", "code"},
		"scope":          "profile email",
	})
	for member, want := range map[string]interface{}{
		"redirect_uris":  []interface{}{redirectURIs[0], redirectURIs[1]},
		"response_types": []interface{}{"code id_token token", "code"},
		"grant_types":    []interface{}{"authorization_code", "implicit"},
		"scope":          "openid profile email",
	} {
		if !reflect.DeepEqual(replaced[member], want) {
			t.Errorf("%s = %#v, want %#v", member, replaced[member], want)
		}
	}
}

// Section 3.2: "An Authorization Server MAY ignore values provided by the
// client and MUST ignore any fields sent by the Client that it does not
// understand."
func TestRegistrationIgnoresFieldsItDoesNotUnderstand(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	unknown := map[string]interface{}{
		"unknown_string":             "ignored",
		"unknown_number":             42,
		"unknown_object":             map[string]interface{}{"nested": []int{1, 2, 3}},
		"unknown_array":              []string{"a", "b"},
		"unknown_null":               nil,
		"client_name#ja-Jpan-JP":     "クライアント名",
		"x-vendor-extension":         true,
		"redirect_uri":               "https://attacker.example/callback",
		"Redirect_Uris_":             []string{"https://attacker.example/callback"},
		"Redirect_Uris":              []string{"https://attacker.example/callback"},
		"REDIRECT_URIS":              []string{"https://attacker.example/callback"},
		"Client_Name":                "Not The Name",
		"APPLICATION_TYPE":           "native",
		"Token_Endpoint_Auth_Method": "none",
		"software_version_internal":  "9.9.9",
	}
	metadata := map[string]interface{}{"redirect_uris": []string{"https://rp.example.com/callback"}, "client_name": "Known"}
	for name, value := range unknown {
		metadata[name] = value
	}
	registered := mustRegister(t, mux, metadata)
	for name := range unknown {
		if _, echoed := registered[name]; echoed {
			t.Errorf("the response carries %s, a field the server does not understand", name)
		}
	}
	if registered["client_name"] != "Known" || !containsStringSlice(registered["redirect_uris"], "https://rp.example.com/callback") {
		t.Fatalf("the understood fields were not registered: %v", registered)
	}
	// A member whose name differs from a Client Metadata name in letter case
	// is a field the server does not understand, so the defaults stand.
	if registered["application_type"] != "web" || registered["token_endpoint_auth_method"] != "client_secret_basic" {
		t.Fatalf("a field the server does not understand was read as Client Metadata: %v", registered)
	}
	stored, _ := p.mockIdP.GetClient(registered["client_id"].(string))
	if !reflect.DeepEqual(stored.RedirectURIs, []string{"https://rp.example.com/callback"}) {
		t.Fatalf("redirect_uris = %v: a field the server does not understand changed them", stored.RedirectURIs)
	}
}

// Section 3.2: "A successful response SHOULD use the HTTP 201 Created status
// code and return a JSON document [RFC8259] using the application/json
// content type with the following fields and the Client Metadata parameters
// as top-level members of the root JSON object:"
func TestSuccessfulRegistrationAnswers201WithAJSONDocument(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	rr, registered := postRegistration(t, mux, map[string]interface{}{
		"redirect_uris": []string{"https://rp.example.com/callback"},
		"client_name":   "Demo Client",
		"contacts":      []string{"admin@rp.example.com"},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d %s, want 201", rr.Code, rr.Body.String())
	}
	if mediaType := strings.TrimSpace(strings.SplitN(rr.Header().Get("Content-Type"), ";", 2)[0]); mediaType != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", rr.Header().Get("Content-Type"))
	}
	if !json.Valid(rr.Body.Bytes()) {
		t.Fatalf("the body is not a JSON document: %s", rr.Body.String())
	}
	// The response fields and the Client Metadata are top-level members.
	for _, member := range []string{
		"client_id", "client_secret", "registration_access_token", "registration_client_uri",
		"client_id_issued_at", "client_secret_expires_at",
		"redirect_uris", "client_name", "contacts", "response_types", "grant_types", "application_type",
		"token_endpoint_auth_method", "subject_type", "id_token_signed_response_alg",
	} {
		if _, present := registered[member]; !present {
			t.Errorf("the response has no top-level %s member", member)
		}
	}
}

// Section 3.2, client_id: "REQUIRED. Unique Client Identifier. It MUST NOT be
// currently valid for any other registered Client." client_secret: "The same
// Client Secret value MUST NOT be assigned to multiple Clients."
func TestEveryRegistrationIssuesItsOwnClientIDAndSecret(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	metadata := map[string]interface{}{"redirect_uris": []string{"https://rp.example.com/callback"}, "client_name": "Same request"}

	clientIDs := map[string]bool{}
	secrets := map[string]bool{}
	tokens := map[string]bool{}
	for _, static := range p.mockIdP.ListClients() {
		clientIDs[static.ID] = true
		if static.Secret != "" {
			secrets[static.Secret] = true
		}
	}
	const registrations = 40
	for i := 0; i < registrations; i++ {
		registered := mustRegister(t, mux, metadata)
		clientID, _ := registered["client_id"].(string)
		secret, _ := registered["client_secret"].(string)
		token, _ := registered["registration_access_token"].(string)
		if clientID == "" || secret == "" || token == "" {
			t.Fatalf("registration %d issued no client_id, client_secret or registration_access_token: %v", i, registered)
		}
		if clientIDs[clientID] {
			t.Fatalf("client_id %q was issued to more than one Client", clientID)
		}
		if secrets[secret] {
			t.Fatalf("one client_secret was assigned to more than one Client")
		}
		if tokens[token] {
			t.Fatalf("one registration_access_token was issued to more than one Client")
		}
		clientIDs[clientID], secrets[secret], tokens[token] = true, true, true
	}
	if got := p.mockIdP.CountDynamicClients(); got != registrations {
		t.Fatalf("%d clients are registered, want %d", got, registrations)
	}
}

// Section 3.2, registration_client_uri: "This URL MUST use the https scheme.
// Implementations MUST either return both a Client Configuration Endpoint and
// a Registration Access Token or neither of them." Section 4.1: "the
// Authorization Server MUST provide the Client with the fully qualified URL in
// the registration_client_uri element of the Client Registration Response, per
// Section 3.2. The Authorization Server MUST NOT expect the Client to
// construct or discover this URL on its own."
func TestRegistrationResponseReturnsTheConfigurationEndpointWithItsToken(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	for _, authMethod := range []string{"client_secret_basic", "client_secret_post", "none"} {
		t.Run(authMethod, func(t *testing.T) {
			registered := mustRegister(t, mux, map[string]interface{}{
				"redirect_uris":              []string{"https://rp.example.com/callback"},
				"token_endpoint_auth_method": authMethod,
			})
			token, hasToken := registered["registration_access_token"].(string)
			location, hasLocation := registered["registration_client_uri"].(string)
			if !hasToken || !hasLocation || token == "" || location == "" {
				t.Fatalf("registration_access_token present: %v, registration_client_uri present: %v; want both", hasToken, hasLocation)
			}

			parsed, err := url.Parse(location)
			if err != nil {
				t.Fatalf("registration_client_uri %q: %v", location, err)
			}
			if parsed.Scheme != "https" {
				t.Fatalf("registration_client_uri %q does not use the https scheme", location)
			}
			if !parsed.IsAbs() || parsed.Host == "" || parsed.Path == "" || parsed.Fragment != "" {
				t.Fatalf("registration_client_uri %q is not a fully qualified URL", location)
			}
			if want := p.mockIdP.GetIssuer() + "/oidc/register/" + registered["client_id"].(string); location != want {
				t.Fatalf("registration_client_uri = %q, want %q", location, want)
			}

			// The URL is used as given: a GET to it with the token reads
			// this Client's registration.
			req := httptest.NewRequest(http.MethodGet, location, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("GET %s = %d %s, want 200", location, rr.Code, rr.Body.String())
			}
			if got := decodeJSONObject(t, rr.Body.Bytes())["client_id"]; got != registered["client_id"] {
				t.Fatalf("the Client Configuration Endpoint returned client_id %v, want %v", got, registered["client_id"])
			}
		})
	}
}

// Section 3.2, client_secret_expires_at: "REQUIRED if client_secret is
// issued. Time at which the client_secret will expire or 0 if it will not
// expire."
func TestClientSecretExpiresAtAccompaniesEveryIssuedSecret(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := crypto.JWKS{Keys: []crypto.JWK{crypto.JWKFromRSAPublicKey(&key.PublicKey, "rp-key-1")}}

	for _, authMethod := range []string{"client_secret_basic", "client_secret_post"} {
		t.Run(authMethod, func(t *testing.T) {
			before := time.Now()
			registered := mustRegister(t, mux, map[string]interface{}{
				"redirect_uris":              []string{"https://rp.example.com/callback"},
				"token_endpoint_auth_method": authMethod,
			})
			if secret, _ := registered["client_secret"].(string); secret == "" {
				t.Fatalf("no client_secret was issued: %v", registered)
			}
			expiresAt, ok := registered["client_secret_expires_at"].(float64)
			if !ok {
				t.Fatalf("client_secret_expires_at = %#v, want a JSON number", registered["client_secret_expires_at"])
			}
			earliest, latest := before.Add(p.dynamicRegistrationTTL).Unix(), time.Now().Add(p.dynamicRegistrationTTL).Unix()
			if int64(expiresAt) < earliest || int64(expiresAt) > latest {
				t.Fatalf("client_secret_expires_at = %v, want the registration's expiry (%d to %d)", expiresAt, earliest, latest)
			}
			// The read response carries the secret, so it carries its
			// expiry too.
			read := decodeJSONObject(t, configurationRequest(t, mux, http.MethodGet,
				registered["client_id"].(string), registered["registration_access_token"].(string), nil).Body.Bytes())
			if read["client_secret"] != registered["client_secret"] || read["client_secret_expires_at"] != registered["client_secret_expires_at"] {
				t.Fatalf("the read response has client_secret_expires_at %v, want %v", read["client_secret_expires_at"], registered["client_secret_expires_at"])
			}
		})
	}

	// No secret is issued to these Clients, so no expiry is stated.
	for authMethod, extra := range map[string]interface{}{"none": nil, "private_key_jwt": jwks} {
		t.Run(authMethod, func(t *testing.T) {
			metadata := map[string]interface{}{
				"redirect_uris":              []string{"https://rp.example.com/callback"},
				"token_endpoint_auth_method": authMethod,
			}
			if extra != nil {
				metadata["jwks"] = extra
			}
			registered := mustRegister(t, mux, metadata)
			for _, member := range []string{"client_secret", "client_secret_expires_at"} {
				if value, present := registered[member]; present {
					t.Errorf("%s = %v for a Client that is issued no secret", member, value)
				}
			}
		})
	}

	// "or 0 if it will not expire."
	response := buildRegistrationResponse(&models.Client{ID: "rp", Secret: "a-secret-with-no-expiry"}, "")
	if expiresAt, present := response["client_secret_expires_at"]; !present || expiresAt != int64(0) {
		t.Fatalf("client_secret_expires_at = %#v for a secret that does not expire, want 0", expiresAt)
	}
}

// Section 4.1, of the Client the request pertains to: "which MUST be matched
// against the Client to which the Registration Access Token was issued."
func TestRegistrationAccessTokenOpensOnlyItsOwnClient(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	first := mustRegister(t, mux, map[string]interface{}{"redirect_uris": []string{"https://one.example.com/callback"}})
	second := mustRegister(t, mux, map[string]interface{}{"redirect_uris": []string{"https://two.example.com/callback"}})
	firstID, secondID := first["client_id"].(string), second["client_id"].(string)
	firstToken, secondToken := first["registration_access_token"].(string), second["registration_access_token"].(string)
	before := registeredClient(t, p, secondID)

	takeover := map[string]interface{}{
		"client_id":     secondID,
		"client_secret": second["client_secret"],
		"redirect_uris": []string{"https://one.example.com/callback"},
	}
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		var body map[string]interface{}
		if method == http.MethodPut {
			body = takeover
		}
		rr := configurationRequest(t, mux, method, secondID, firstToken, body)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s on another Client's registration answered %d %s, want 401", method, rr.Code, rr.Body.String())
		}
		if challenge := rr.Header().Get("WWW-Authenticate"); !strings.Contains(challenge, `error="invalid_token"`) {
			t.Fatalf("%s: WWW-Authenticate = %q, want error=\"invalid_token\"", method, challenge)
		}
		if strings.Contains(rr.Body.String(), "two.example.com") {
			t.Fatalf("%s: the refusal disclosed the other Client's metadata: %s", method, rr.Body.String())
		}
	}
	if after := registeredClient(t, p, secondID); !reflect.DeepEqual(before, after) {
		t.Fatalf("another Client's token changed the registration: before %+v, after %+v", before, after)
	}

	// Each token still opens its own Client.
	for clientID, token := range map[string]string{firstID: firstToken, secondID: secondToken} {
		rr := configurationRequest(t, mux, http.MethodGet, clientID, token, nil)
		if rr.Code != http.StatusOK || decodeJSONObject(t, rr.Body.Bytes())["client_id"] != clientID {
			t.Fatalf("a Client's own token answered %d %s", rr.Code, rr.Body.String())
		}
	}
}

// Section 4.2: "This operation SHOULD be idempotent -- not causing changes to
// the Client configuration." Section 4.3: "Upon a successful read operation,
// the Authorization Server SHOULD return all registered Metadata about this
// Client, including any fields provisioned by the Authorization Server
// itself." and "A successful response SHOULD use the HTTP 200 OK status code
// and return a JSON document [RFC8259] using the application/json content
// type with the Client Metadata values as top-level members of the root JSON
// object."
func TestClientReadIsIdempotentAndReturnsAllRegisteredMetadata(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	registered := mustRegister(t, mux, map[string]interface{}{
		"redirect_uris":                []string{"https://rp.example.com/callback", "https://rp.example.com/second"},
		"response_types":               []string{"code", "code id_token"},
		"grant_types":                  []string{"authorization_code", "implicit", "refresh_token"},
		"application_type":             "web",
		"contacts":                     []string{"admin@rp.example.com"},
		"client_name":                  "Read me back",
		"logo_uri":                     "https://rp.example.com/logo.png",
		"client_uri":                   "https://rp.example.com/",
		"policy_uri":                   "https://rp.example.com/privacy",
		"tos_uri":                      "https://rp.example.com/terms",
		"jwks":                         crypto.JWKS{Keys: []crypto.JWK{crypto.JWKFromRSAPublicKey(&key.PublicKey, "rp-key-1")}},
		"subject_type":                 "pairwise",
		"id_token_signed_response_alg": "RS256",
		"userinfo_signed_response_alg": "RS256",
		"request_object_signing_alg":   "RS256",
		"token_endpoint_auth_method":   "client_secret_post",
		"default_max_age":              600,
		"require_auth_time":            true,
		"initiate_login_uri":           "https://rp.example.com/login",
		"scope":                        "openid profile offline_access",
	})
	clientID := registered["client_id"].(string)
	token := registered["registration_access_token"].(string)
	before := registeredClient(t, p, clientID)

	first := configurationRequest(t, mux, http.MethodGet, clientID, token, nil)
	if first.Code != http.StatusOK {
		t.Fatalf("read status = %d %s, want 200", first.Code, first.Body.String())
	}
	if mediaType := strings.TrimSpace(strings.SplitN(first.Header().Get("Content-Type"), ";", 2)[0]); mediaType != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", first.Header().Get("Content-Type"))
	}
	read := decodeJSONObject(t, first.Body.Bytes())

	// Everything the registration response stated is in the read response,
	// the server-provisioned fields included. The Registration Access Token
	// is the one member Section 4.3 lets the read leave out.
	for member, want := range registered {
		if member == "registration_access_token" {
			continue
		}
		if !reflect.DeepEqual(read[member], want) {
			t.Errorf("read %s = %#v, want %#v as registered", member, read[member], want)
		}
	}
	for _, provisioned := range []string{"client_id", "client_secret", "client_secret_expires_at", "client_id_issued_at", "registration_client_uri"} {
		if _, present := read[provisioned]; !present {
			t.Errorf("the read response leaves out %s, which the server provisioned", provisioned)
		}
	}

	// Reading again returns the same document and leaves the registration
	// as it was, token included.
	for i := 0; i < 3; i++ {
		again := configurationRequest(t, mux, http.MethodGet, clientID, token, nil)
		if again.Code != http.StatusOK || again.Body.String() != first.Body.String() {
			t.Fatalf("read %d answered %d %s, want the first read's document %s", i+2, again.Code, again.Body.String(), first.Body.String())
		}
	}
	if after := registeredClient(t, p, clientID); !reflect.DeepEqual(before, after) {
		t.Fatalf("reading changed the registration: before %+v, after %+v", before, after)
	}
}

// Section 4.4: "If the Registration Access Token used to make this request is
// not valid, the server MUST respond with an error as described in OAuth
// Bearer Token Usage [RFC6750]." and "If the Client does not exist on this
// server, the Client is invalid, or the Registration Access Token used is
// invalid, the server MUST respond with the HTTP 401 Unauthorized status
// code." and "Note that for security reasons, to inhibit brute force attacks,
// endpoints MUST NOT return the HTTP 404 Not Found status code."
func TestClientConfigurationEndpointAnswers401WithABearerErrorAndNever404(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	registered := mustRegister(t, mux, map[string]interface{}{"redirect_uris": []string{"https://rp.example.com/callback"}})
	clientID := registered["client_id"].(string)
	token := registered["registration_access_token"].(string)

	deleted := mustRegister(t, mux, map[string]interface{}{"redirect_uris": []string{"https://gone.example.com/callback"}})
	deletedID, deletedToken := deleted["client_id"].(string), deleted["registration_access_token"].(string)
	if rr := configurationRequest(t, mux, http.MethodDelete, deletedID, deletedToken, nil); rr.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d, want 204", rr.Code)
	}

	// The first character of a base64url token carries six bits, so another
	// character there is always another token.
	changed := "A"
	if token[0] == 'A' {
		changed = "B"
	}
	cases := []struct {
		name, clientID, token string
	}{
		{"a token that was never issued", clientID, "not-a-registration-access-token"},
		{"the client_secret in place of the token", clientID, registered["client_secret"].(string)},
		{"the token with one character changed", clientID, changed + token[1:]},
		{"a client_id that was never issued", "no-such-client", token},
		{"a client_id that was never issued, no valid token", "no-such-client", "not-a-registration-access-token"},
		{"a deleted Client with its last token", deletedID, deletedToken},
		{"a Client that is not dynamically registered", testConfClient, token},
	}
	for _, tc := range cases {
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
			t.Run(tc.name+", "+method, func(t *testing.T) {
				var body map[string]interface{}
				if method == http.MethodPut {
					body = map[string]interface{}{"client_id": tc.clientID, "redirect_uris": []string{"https://rp.example.com/callback"}}
				}
				rr := configurationRequest(t, mux, method, tc.clientID, tc.token, body)
				if rr.Code == http.StatusNotFound {
					t.Fatalf("answered 404 %s", rr.Body.String())
				}
				if rr.Code != http.StatusUnauthorized {
					t.Fatalf("answered %d %s, want 401", rr.Code, rr.Body.String())
				}
				// RFC 6750 Section 3: "the resource server MUST include
				// the HTTP "WWW-Authenticate" response header field", and
				// Section 3.1 gives invalid_token for an access token that
				// "is expired, revoked, malformed, or invalid for other
				// reasons."
				challenge := rr.Header().Get("WWW-Authenticate")
				if !strings.HasPrefix(challenge, "Bearer ") || !strings.Contains(challenge, `error="invalid_token"`) {
					t.Fatalf("WWW-Authenticate = %q, want a Bearer challenge with error=\"invalid_token\"", challenge)
				}
			})
		}
	}

	// The registered Client is untouched by all of it.
	if rr := configurationRequest(t, mux, http.MethodGet, clientID, token, nil); rr.Code != http.StatusOK {
		t.Fatalf("the Client's own token answered %d after the refused requests", rr.Code)
	}
}

// Section 4.4 has the server "respond with an error as described in OAuth
// Bearer Token Usage [RFC6750]". RFC 6750 Section 3.1: "If the request lacks
// any authentication information (e.g., the client was unaware that
// authentication is necessary or attempted using an unsupported
// authentication method), the resource server SHOULD NOT include an error
// code or other error information." Section 3: "This scheme MUST be followed
// by one or more auth-param values."
func TestClientConfigurationRequestWithNoTokenIsChallengedWithoutAnErrorCode(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	registered := mustRegister(t, mux, map[string]interface{}{"redirect_uris": []string{"https://rp.example.com/callback"}})
	clientID := registered["client_id"].(string)
	const challenge = `Bearer realm="https://op.example.com/oidc/register"`

	for name, authorization := range map[string]string{
		"no Authorization header":    "",
		"Basic authentication":       "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+registered["client_secret"].(string))),
		"Bearer with no token":       "Bearer ",
		"an unknown scheme":          "Token " + registered["registration_access_token"].(string),
		"the token without a scheme": registered["registration_access_token"].(string),
	} {
		for _, target := range []string{clientID, "no-such-client"} {
			for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
				t.Run(name+", "+method+" "+target, func(t *testing.T) {
					req := httptest.NewRequest(method, "/oidc/register/"+target, nil)
					if authorization != "" {
						req.Header.Set("Authorization", authorization)
					}
					rr := httptest.NewRecorder()
					mux.ServeHTTP(rr, req)
					if rr.Code != http.StatusUnauthorized {
						t.Fatalf("answered %d %s, want 401", rr.Code, rr.Body.String())
					}
					if got := rr.Header().Get("WWW-Authenticate"); got != challenge {
						t.Fatalf("WWW-Authenticate = %q, want %q with no error code", got, challenge)
					}
					if rr.Body.Len() != 0 {
						t.Fatalf("the challenge carries error information in its body: %s", rr.Body.String())
					}
					if rr.Header().Get("Cache-Control") != "no-store" {
						t.Fatalf("Cache-Control = %q, want no-store", rr.Header().Get("Cache-Control"))
					}
				})
			}
		}
	}
	if _, exists := p.mockIdP.GetClient(clientID); !exists {
		t.Fatal("a request with no token deleted the Client")
	}
}

// Section 5: "The value of the sector_identifier_uri MUST be a URL using the
// https scheme that references a JSON file containing an array of
// redirect_uri values."
func TestSectorIdentifierURIMustBeAnHTTPSURLOfAJSONArray(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	for name, sectorIdentifierURI := range map[string]string{
		"http":          "http://rp.example.com/redirect_uris.json",
		"http loopback": "http://localhost/redirect_uris.json",
		"no scheme":     "rp.example.com/redirect_uris.json",
		"file":          "file:///redirect_uris.json",
		"data":          `data:application/json,["https://rp.example.com/callback"]`,
		"with fragment": "https://rp.example.com/redirect_uris.json#list",
	} {
		t.Run(name, func(t *testing.T) {
			rr, _ := postRegistration(t, mux, map[string]interface{}{
				"redirect_uris":         []string{"https://rp.example.com/callback"},
				"subject_type":          "pairwise",
				"sector_identifier_uri": sectorIdentifierURI,
			})
			wantRegistrationRefused(t, rr, "invalid_client_metadata")
		})
	}
	if registered := p.mockIdP.CountDynamicClients(); registered != 0 {
		t.Fatalf("%d clients were registered with a sector_identifier_uri that is not an https URL", registered)
	}

	// The file is "a JSON file containing an array of redirect_uri values".
	registered := []string{"https://rp.example.com/callback"}
	for name, document := range map[string]string{
		"an object":                  `{"redirect_uris":["https://rp.example.com/callback"]}`,
		"a string":                   `"https://rp.example.com/callback"`,
		"an array of objects":        `[{"redirect_uri":"https://rp.example.com/callback"}]`,
		"an array with a number":     `["https://rp.example.com/callback", 7]`,
		"not JSON":                   `https://rp.example.com/callback`,
		"empty":                      ``,
		"null":                       `null`,
		"JSON followed by more JSON": `["https://rp.example.com/callback"] ["https://rp.example.com/callback"]`,
	} {
		if err := sectorDocumentListsRedirectURIs([]byte(document), registered); err == nil {
			t.Errorf("%s was accepted as a sector identifier document", name)
		}
	}
	if err := sectorDocumentListsRedirectURIs([]byte(`["https://rp.example.com/callback"]`), registered); err != nil {
		t.Fatalf("a JSON array of redirect_uri values was refused: %v", err)
	}
}

// Section 5: "The values registered in redirect_uris MUST be included in the
// elements of the array, or registration MUST fail."
func TestSectorIdentifierDocumentMustListEveryRegisteredRedirectURI(t *testing.T) {
	const document = `[
		"https://client.example.org/callback",
		"https://client.example.org/callback2",
		"https://client.other_company.example.net/callback"
	]`
	listed := [][]string{
		{"https://client.example.org/callback"},
		{"https://client.example.org/callback", "https://client.example.org/callback2"},
		{"https://client.other_company.example.net/callback", "https://client.example.org/callback"},
	}
	for _, redirectURIs := range listed {
		if err := sectorDocumentListsRedirectURIs([]byte(document), redirectURIs); err != nil {
			t.Errorf("redirect_uris %v are all in the array and were refused: %v", redirectURIs, err)
		}
	}

	for name, redirectURIs := range map[string][]string{
		"one that is not listed":             {"https://client.example.org/callback3"},
		"one listed and one not":             {"https://client.example.org/callback", "https://attacker.example/callback"},
		"a listed value with a slash":        {"https://client.example.org/callback/"},
		"a listed value in another case":     {"https://Client.example.org/callback"},
		"a listed value with a query":        {"https://client.example.org/callback?x=1"},
		"a listed value with a default port": {"https://client.example.org:443/callback"},
	} {
		err := sectorDocumentListsRedirectURIs([]byte(document), redirectURIs)
		refusal, ok := err.(*registrationValidationError)
		if !ok || refusal.Code != "invalid_client_metadata" {
			t.Errorf("%s: err = %v, want invalid_client_metadata", name, err)
		}
	}
	if err := sectorDocumentListsRedirectURIs([]byte(`[]`), []string{"https://client.example.org/callback"}); err == nil {
		t.Error("an empty array lists no redirect_uri and was accepted")
	}
}

// Section 5: "This MUST be validated at registration time; there is no
// requirement for the OP to retain the contents of this JSON file or to
// retrieve or revalidate its contents in the future." A document the OP
// cannot retrieve is one it has not validated, so nothing is registered.
func TestRegistrationFailsWhenTheSectorIdentifierDocumentIsNotValidated(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	// The OP refuses to open a connection to these addresses, so no request
	// leaves the test.
	for name, sectorIdentifierURI := range map[string]string{
		"loopback address":   "https://127.0.0.1/redirect_uris.json",
		"IPv6 loopback":      "https://[::1]/redirect_uris.json",
		"private address":    "https://10.0.0.1/redirect_uris.json",
		"link-local address": "https://169.254.169.254/redirect_uris.json",
	} {
		t.Run(name, func(t *testing.T) {
			rr, _ := postRegistration(t, mux, map[string]interface{}{
				"redirect_uris":         []string{"https://rp.example.com/callback"},
				"subject_type":          "pairwise",
				"sector_identifier_uri": sectorIdentifierURI,
			})
			wantRegistrationRefused(t, rr, "invalid_client_metadata")
		})
	}
	if registered := p.mockIdP.CountDynamicClients(); registered != 0 {
		t.Fatalf("%d clients were registered with a sector identifier document that was not validated", registered)
	}

	// An update is a registration of new values, so it is validated the same
	// way and changes nothing when the document is not retrieved.
	registered := mustRegister(t, mux, map[string]interface{}{"redirect_uris": []string{"https://rp.example.com/callback"}})
	clientID := registered["client_id"].(string)
	before := registeredClient(t, p, clientID)
	update := configurationRequest(t, mux, http.MethodPut, clientID, registered["registration_access_token"].(string), map[string]interface{}{
		"client_id":             clientID,
		"client_secret":         registered["client_secret"],
		"redirect_uris":         []string{"https://rp.example.com/callback"},
		"subject_type":          "pairwise",
		"sector_identifier_uri": "https://127.0.0.1/redirect_uris.json",
	})
	wantRegistrationRefused(t, update, "invalid_client_metadata")
	if after := registeredClient(t, p, clientID); !reflect.DeepEqual(before, after) {
		t.Fatalf("a refused update changed the registration: before %+v, after %+v", before, after)
	}
}

// Section 6: "Unicode Normalization [USA15] MUST NOT be applied at any point
// to either the JSON string or to the string it is to be compared against."
// and "Comparisons between the two strings MUST be performed as a Unicode
// code point to code point equality comparison." The first step is "Remove
// any JSON applied escaping to produce an array of Unicode code points."
func TestRedirectURIComparisonIsCodePointForCodePointWithNoNormalization(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	// The same text to a reader: U+00E9, and U+0065 followed by U+0301.
	const composed, decomposed = "https://rp.example.com/caf\u00e9", "https://rp.example.com/cafe\u0301"

	// The registration request escapes the code point in JSON; removing the
	// escaping gives the composed string.
	req := httptest.NewRequest(http.MethodPost, "/oidc/register", strings.NewReader(`{"redirect_uris":["https:\/\/rp.example.com\/caf\u00e9"]}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("registration answered %d %s", rr.Code, rr.Body.String())
	}
	registered := decodeJSONObject(t, rr.Body.Bytes())
	clientID := registered["client_id"].(string)
	if !containsStringSlice(registered["redirect_uris"], composed) {
		t.Fatalf("redirect_uris = %q, want %q", registered["redirect_uris"], composed)
	}

	if page := authorizeAs(t, p, clientID, composed, nil); page.Code != http.StatusOK {
		t.Fatalf("the registered code points were answered %d, want the sign-in page", page.Code)
	}
	refused := authorizeAs(t, p, clientID, decomposed, nil)
	if refused.Code != http.StatusBadRequest || refused.Header().Get("Location") != "" {
		t.Fatalf("the decomposed form was answered %d %s, want 400 and no redirect", refused.Code, refused.Header().Get("Location"))
	}

	// The same holds where the registered values are compared with a sector
	// identifier document.
	if err := sectorDocumentListsRedirectURIs([]byte(`["https://rp.example.com/caf\u00e9"]`), []string{composed}); err != nil {
		t.Fatalf("an escaped code point did not match itself: %v", err)
	}
	if err := sectorDocumentListsRedirectURIs([]byte(`["`+decomposed+`"]`), []string{composed}); err == nil {
		t.Fatal("the decomposed form in the document matched the composed registered value")
	}
	// And where the registered values are compared with each other: the two
	// forms are two redirect_uris, both kept.
	both := mustRegister(t, mux, map[string]interface{}{"redirect_uris": []string{composed, decomposed}})
	if uris, _ := both["redirect_uris"].([]interface{}); len(uris) != 2 || uris[0] != composed || uris[1] != decomposed {
		t.Fatalf("redirect_uris = %q, want both forms as sent", both["redirect_uris"])
	}
}

// Section 7: "If any of the validation procedures defined in this
// specification fail, any operations requiring the information that failed to
// correctly validate MUST be aborted and the information that failed to
// validate MUST NOT be used."
func TestFailedValidationRegistersNothingAndChangesNothing(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	valid := func(with map[string]interface{}) map[string]interface{} {
		metadata := map[string]interface{}{
			"redirect_uris": []string{"https://rp.example.com/callback"},
			"client_name":   "Mostly valid",
			"logo_uri":      "https://rp.example.com/logo.png",
		}
		for name, value := range with {
			metadata[name] = value
		}
		return metadata
	}
	failing := map[string]map[string]interface{}{
		"application_type":                   {"application_type": "desktop"},
		"response_types":                     {"response_types": []string{"code", "device_code"}},
		"grant_types":                        {"grant_types": []string{"authorization_code", "password"}},
		"grant_types for response_types":     {"response_types": []string{"code id_token"}, "grant_types": []string{"authorization_code"}},
		"token_endpoint_auth_method":         {"token_endpoint_auth_method": "tls_client_auth"},
		"private_key_jwt without a key":      {"token_endpoint_auth_method": "private_key_jwt"},
		"jwks_uri":                           {"jwks_uri": "http://rp.example.com/jwks.json"},
		"subject_type":                       {"subject_type": "ephemeral"},
		"sector_identifier_uri":              {"subject_type": "pairwise", "sector_identifier_uri": "http://rp.example.com/sector.json"},
		"sector identifier without pairwise": {"sector_identifier_uri": "https://rp.example.com/sector.json"},
		"id_token_signed_response_alg":       {"id_token_signed_response_alg": "HS256"},
		"userinfo_signed_response_alg":       {"userinfo_signed_response_alg": "none"},
		"request_object_signing_alg":         {"request_object_signing_alg": "HS256"},
		"token_endpoint_auth_signing_alg":    {"token_endpoint_auth_signing_alg": "none"},
		"logo_uri":                           {"logo_uri": "http://rp.example.com/logo.png"},
		"policy_uri":                         {"policy_uri": "javascript:alert(document.domain)"},
		"initiate_login_uri":                 {"initiate_login_uri": "http://rp.example.com/login"},
		"default_max_age":                    {"default_max_age": -1},
	}
	for name, with := range failing {
		t.Run(name, func(t *testing.T) {
			rr, answer := postRegistration(t, mux, valid(with))
			wantRegistrationRefused(t, rr, "invalid_client_metadata")
			for _, issued := range []string{"client_id", "client_secret", "registration_access_token", "registration_client_uri"} {
				if _, present := answer[issued]; present {
					t.Errorf("the refusal carries %s", issued)
				}
			}
		})
	}
	t.Run("a body that is not a JSON object", func(t *testing.T) {
		for _, body := range []string{`["https://rp.example.com/callback"]`, `"redirect_uris"`, `{"redirect_uris":`, ``} {
			req := httptest.NewRequest(http.MethodPost, "/oidc/register", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Errorf("body %q answered %d, want 400", body, rr.Code)
			}
		}
	})
	if registered := p.mockIdP.CountDynamicClients(); registered != 0 {
		t.Fatalf("%d clients were registered from requests that failed validation", registered)
	}

	// An update that fails validation leaves the registration, the secret
	// and the Registration Access Token as they were.
	registered := mustRegister(t, mux, valid(nil))
	clientID := registered["client_id"].(string)
	token := registered["registration_access_token"].(string)
	before := registeredClient(t, p, clientID)
	for name, with := range failing {
		update := valid(with)
		update["client_id"] = clientID
		update["client_secret"] = registered["client_secret"]
		rr := configurationRequest(t, mux, http.MethodPut, clientID, token, update)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("update with an invalid %s answered %d %s, want 400", name, rr.Code, rr.Body.String())
		}
	}
	if after := registeredClient(t, p, clientID); !reflect.DeepEqual(before, after) {
		t.Fatalf("a refused update changed the registration: before %+v, after %+v", before, after)
	}
	if rr := configurationRequest(t, mux, http.MethodGet, clientID, token, nil); rr.Code != http.StatusOK {
		t.Fatalf("the Registration Access Token answered %d after refused updates, want 200", rr.Code)
	}
}

// Section 9.1: "The Authorization Server SHOULD check to see if the logo_uri
// and policy_uri have the same host as the hosts defined in the array of
// redirect_uris."
func TestLogoAndPolicyURIMustShareAHostWithARedirectURI(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	cases := []struct {
		name      string
		metadata  map[string]interface{}
		registers bool
	}{
		{"logo and policy on the redirect URI host", map[string]interface{}{
			"redirect_uris": []string{"https://rp.example.com/callback"},
			"logo_uri":      "https://rp.example.com/logo.png",
			"policy_uri":    "https://rp.example.com/privacy",
		}, true},
		{"each on the host of a different redirect URI", map[string]interface{}{
			"redirect_uris": []string{"https://rp.example.com/callback", "https://app.example.org/callback"},
			"logo_uri":      "https://app.example.org/logo.png",
			"policy_uri":    "https://rp.example.com/privacy",
		}, true},
		{"host compared without case or port", map[string]interface{}{
			"redirect_uris": []string{"https://rp.example.com:8443/callback"},
			"logo_uri":      "https://RP.Example.com/logo.png",
		}, true},
		{"native Client, the domain name its scheme is built from", map[string]interface{}{
			"application_type": "native",
			"redirect_uris":    []string{"com.example.app:/oauth2redirect"},
			"logo_uri":         "https://app.example.com/logo.png",
			"policy_uri":       "https://app.example.com/privacy",
		}, true},
		{"neither given", map[string]interface{}{
			"redirect_uris": []string{"https://rp.example.com/callback"},
			"client_uri":    "https://www.example.net/",
			"tos_uri":       "https://legal.example.net/terms",
		}, true},
		{"logo on another host", map[string]interface{}{
			"redirect_uris": []string{"https://rp.example.com/callback"},
			"logo_uri":      "https://bank.example/logo.png",
		}, false},
		{"policy on another host", map[string]interface{}{
			"redirect_uris": []string{"https://rp.example.com/callback"},
			"logo_uri":      "https://rp.example.com/logo.png",
			"policy_uri":    "https://downloads.example/installer.exe",
		}, false},
		{"logo on a subdomain of the redirect URI host", map[string]interface{}{
			"redirect_uris": []string{"https://rp.example.com/callback"},
			"logo_uri":      "https://cdn.rp.example.com/logo.png",
		}, false},
		{"logo on the parent domain of the redirect URI host", map[string]interface{}{
			"redirect_uris": []string{"https://login.rp.example.com/callback"},
			"logo_uri":      "https://rp.example.com/logo.png",
		}, false},
		{"redirect URI host as userinfo of another host", map[string]interface{}{
			"redirect_uris": []string{"https://rp.example.com/callback"},
			"logo_uri":      "https://rp.example.com@bank.example/logo.png",
		}, false},
		{"native Client, another domain than its scheme names", map[string]interface{}{
			"application_type": "native",
			"redirect_uris":    []string{"com.example.app:/oauth2redirect"},
			"logo_uri":         "https://example.com/logo.png",
		}, false},
		{"native Client with only a loopback redirect URI", map[string]interface{}{
			"application_type": "native",
			"redirect_uris":    []string{"http://127.0.0.1:7000/callback"},
			"logo_uri":         "https://app.example.com/logo.png",
		}, false},
	}
	want := 0
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr, registered := postRegistration(t, mux, tc.metadata)
			if !tc.registers {
				wantRegistrationRefused(t, rr, "invalid_client_metadata")
				return
			}
			if rr.Code != http.StatusCreated {
				t.Fatalf("answered %d %s, want 201", rr.Code, rr.Body.String())
			}
			for _, member := range []string{"logo_uri", "policy_uri"} {
				if sent, given := tc.metadata[member]; given && registered[member] != sent {
					t.Errorf("%s = %v, want %v as sent", member, registered[member], sent)
				}
			}
		})
		if tc.registers {
			want++
		}
	}
	if got := p.mockIdP.CountDynamicClients(); got != want {
		t.Fatalf("%d clients are registered, want %d", got, want)
	}

	// An update is held to the same check.
	registered := mustRegister(t, mux, map[string]interface{}{
		"redirect_uris": []string{"https://rp.example.com/callback"},
		"logo_uri":      "https://rp.example.com/logo.png",
	})
	clientID := registered["client_id"].(string)
	update := configurationRequest(t, mux, http.MethodPut, clientID, registered["registration_access_token"].(string), map[string]interface{}{
		"client_id":     clientID,
		"client_secret": registered["client_secret"],
		"redirect_uris": []string{"https://rp.example.com/callback"},
		"logo_uri":      "https://bank.example/logo.png",
	})
	wantRegistrationRefused(t, update, "invalid_client_metadata")
	if stored, _ := p.mockIdP.GetClient(clientID); stored.LogoURI != "https://rp.example.com/logo.png" {
		t.Fatalf("logo_uri after a refused update = %q", stored.LogoURI)
	}
}

// RFC 7592 Section 2.3: "If possible, the authorization server SHOULD
// immediately invalidate all existing authorization grants and currently
// active access tokens, all refresh tokens, and all other tokens associated
// with this client."
func TestDeletingAClientInvalidatesItsGrantsAndTokens(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	const redirectURI = "https://rp.example.com/callback"
	registered := mustRegister(t, mux, map[string]interface{}{
		"redirect_uris": []string{redirectURI},
		"grant_types":   []string{"authorization_code", "refresh_token"},
		"scope":         "openid profile offline_access",
	})
	clientID, clientSecret := registered["client_id"].(string), registered["client_secret"].(string)
	bystander := mustRegister(t, mux, map[string]interface{}{"redirect_uris": []string{redirectURI}})
	bystanderID, bystanderSecret := bystander["client_id"].(string), bystander["client_secret"].(string)

	authorizationCode := func(t *testing.T, clientID string) string {
		t.Helper()
		page := authorizeAs(t, p, clientID, redirectURI, url.Values{"scope": {"openid profile offline_access"}, "prompt": {"consent"}})
		if page.Code != http.StatusOK {
			t.Fatalf("authorize status = %d %s", page.Code, page.Header().Get("Location"))
		}
		code := redirectParam(t, signIn(t, p, page.Body.String()).Header().Get("Location"), "code")
		if code == "" {
			t.Fatal("the Authorization Response carries no code")
		}
		return code
	}
	redeem := func(t *testing.T, clientID, clientSecret, code string) map[string]interface{} {
		t.Helper()
		token := postTokenForm(t, p, url.Values{
			"grant_type":   {"authorization_code"},
			"code":         {code},
			"redirect_uri": {redirectURI},
		}, clientID, clientSecret)
		if token.Code != http.StatusOK {
			t.Fatalf("token status = %d %s", token.Code, token.Body.String())
		}
		return decodeJSONObject(t, token.Body.Bytes())
	}

	tokens := redeem(t, clientID, clientSecret, authorizationCode(t, clientID))
	accessToken, _ := tokens["access_token"].(string)
	refreshToken, _ := tokens["refresh_token"].(string)
	if accessToken == "" || refreshToken == "" {
		t.Fatalf("the Token Response carries no access token or no refresh token: %v", tokens)
	}
	unredeemed := authorizationCode(t, clientID)
	bystanderTokens := redeem(t, bystanderID, bystanderSecret, authorizationCode(t, bystanderID))
	bystanderAccess, _ := bystanderTokens["access_token"].(string)

	// Before the delete all of them are live.
	if status := userInfoStatus(t, p, accessToken); status != http.StatusOK {
		t.Fatalf("UserInfo with the Client's access token = %d before the delete, want 200", status)
	}
	if _, live := p.mockIdP.GetAuthorizationCode(unredeemed); !live {
		t.Fatal("the unredeemed authorization code is not live before the delete")
	}
	if _, live := p.mockIdP.GetRefreshToken(refreshToken); !live {
		t.Fatal("the refresh token is not live before the delete")
	}

	rr := configurationRequest(t, mux, http.MethodDelete, clientID, registered["registration_access_token"].(string), nil)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d %s, want 204", rr.Code, rr.Body.String())
	}

	if status := userInfoStatus(t, p, accessToken); status != http.StatusUnauthorized {
		t.Errorf("UserInfo with the deleted Client's access token = %d, want 401", status)
	}
	if !p.mockIdP.IsTokenRevoked(accessToken) {
		t.Error("the deleted Client's access token is not revoked")
	}
	if _, live := p.mockIdP.GetAuthorizationCode(unredeemed); live {
		t.Error("the deleted Client's authorization code is still live")
	}
	if _, live := p.mockIdP.GetRefreshToken(refreshToken); live {
		t.Error("the deleted Client's refresh token is still live")
	}
	for name, form := range map[string]url.Values{
		"authorization code": {"grant_type": {"authorization_code"}, "code": {unredeemed}, "redirect_uri": {redirectURI}},
		"refresh token":      {"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}},
	} {
		if token := postTokenForm(t, p, form, clientID, clientSecret); token.Code == http.StatusOK {
			t.Errorf("the deleted Client's %s was still redeemed: %s", name, token.Body.String())
		}
	}

	// Another Client's tokens are not touched.
	if status := userInfoStatus(t, p, bystanderAccess); status != http.StatusOK {
		t.Errorf("UserInfo with another Client's access token = %d after the delete, want 200", status)
	}
}

// OAuth 2.0 Form Post Response Mode Section 2: "The action attribute of the
// form MUST be the Client's Redirection URI." A user agent posts a form only
// to an http or https URL, so a native Client's private-use URI scheme
// redirect_uri cannot be the action of one. The request is refused in the
// channel its response type defaults to.
func TestFormPostToAPrivateUseSchemeRedirectURIIsRefusedNotRendered(t *testing.T) {
	p := newRegistrationPlugin(t)
	mux := newOIDCTestMux(p)
	const redirectURI = "com.example.app:/oauth2redirect"
	registered := mustRegister(t, mux, map[string]interface{}{
		"application_type":           "native",
		"redirect_uris":              []string{redirectURI},
		"response_types":             []string{"code", "id_token"},
		"grant_types":                []string{"authorization_code", "implicit"},
		"token_endpoint_auth_method": "none",
		"request_object_signing_alg": "none",
	})
	clientID := registered["client_id"].(string)
	challenge := url.Values{"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}}

	wantRefusal := func(t *testing.T, rr *httptest.ResponseRecorder, errorCode string, inFragment bool) {
		t.Helper()
		if rr.Code != http.StatusFound {
			t.Fatalf("status = %d %s, want a redirect carrying the error", rr.Code, rr.Body.String())
		}
		location := rr.Header().Get("Location")
		if !strings.HasPrefix(location, redirectURI) {
			t.Fatalf("Location = %q, want the registered redirect_uri", location)
		}
		parsed, err := url.Parse(location)
		if err != nil {
			t.Fatal(err)
		}
		if (parsed.Fragment != "") != inFragment {
			t.Fatalf("Location = %q, want the error in the %s", location, map[bool]string{true: "fragment", false: "query"}[inFragment])
		}
		answer := locationError(t, location)
		if answer.Get("error") != errorCode || answer.Get("state") != "st-1" {
			t.Fatalf("error = %q, state = %q; want %s with the request's state", answer.Get("error"), answer.Get("state"), errorCode)
		}
		if answer.Get("code") != "" || answer.Get("id_token") != "" {
			t.Fatalf("the refusal carries a code or an ID Token: %s", location)
		}
		if strings.Contains(rr.Body.String(), "<form") {
			t.Fatalf("the refusal rendered a form: %s", rr.Body.String())
		}
	}

	t.Run("response_mode in the query", func(t *testing.T) {
		extra := url.Values{"response_mode": {"form_post"}}
		for name, values := range challenge {
			extra[name] = values
		}
		wantRefusal(t, authorizeAs(t, p, clientID, redirectURI, extra), "invalid_request", false)
	})
	t.Run("id_token response type", func(t *testing.T) {
		wantRefusal(t, authorizeAs(t, p, clientID, redirectURI, url.Values{"response_type": {"id_token"}, "response_mode": {"form_post"}}), "invalid_request", true)
	})
	// This OP answers a request parameter with request_not_supported, in the
	// response mode the Request Object names. Named form_post for this
	// Client, that error is redirected too.
	t.Run("an error whose Request Object names form_post", func(t *testing.T) {
		requestObject := unsecuredRequestObject(t, map[string]interface{}{
			"iss":           clientID,
			"aud":           p.mockIdP.GetIssuer(),
			"client_id":     clientID,
			"response_type": "code",
			"redirect_uri":  redirectURI,
			"scope":         "openid",
			"state":         "st-1",
			"response_mode": "form_post",
		}, "")
		extra := url.Values{"request": {requestObject}, "state": nil}
		for name, values := range challenge {
			extra[name] = values
		}
		wantRefusal(t, authorizeAs(t, p, clientID, redirectURI, extra), "request_not_supported", false)
	})

	// Without form_post the same Client is shown the sign-in page, and an
	// http loopback redirect_uri can be the action of a form.
	if page := authorizeAs(t, p, clientID, redirectURI, challenge); page.Code != http.StatusOK {
		t.Fatalf("the request without form_post answered %d %s, want the sign-in page", page.Code, page.Header().Get("Location"))
	}
	const loopback = "http://127.0.0.1:7000/callback"
	loopbackClient := mustRegister(t, mux, map[string]interface{}{
		"application_type":           "native",
		"redirect_uris":              []string{loopback},
		"token_endpoint_auth_method": "none",
	})
	extra := url.Values{"response_mode": {"form_post"}}
	for name, values := range challenge {
		extra[name] = values
	}
	page := authorizeAs(t, p, loopbackClient["client_id"].(string), loopback, extra)
	if page.Code != http.StatusOK {
		t.Fatalf("form_post to an http loopback redirect_uri answered %d %s, want the sign-in page", page.Code, page.Header().Get("Location"))
	}
	form := signInAs(t, p, page.Body.String(), testUserID)
	if form.Code != http.StatusOK || form.Header().Get("Location") != "" {
		t.Fatalf("the form_post Authorization Response answered %d %s, want a 200 document", form.Code, form.Header().Get("Location"))
	}
	if !strings.Contains(form.Body.String(), `action="`+loopback+`"`) {
		t.Fatalf("the form's action is not the Client's Redirection URI: %s", form.Body.String())
	}
}
