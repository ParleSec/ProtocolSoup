package oid4vci

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	internalcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/dpop"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
)

// dpopOID4VCITestServer bundles the running httptest server with a handle to
// the plugin instance, needed for tests that inject a failing replay store.
// newTestServer (plugin_test.go) intentionally does not expose the plugin,
// so this is a separate, minimal constructor rather than a signature change
// to a helper every other test in this package already depends on.
type dpopOID4VCITestServer struct {
	server *httptest.Server
	plugin *Plugin
}

func newDPoPOID4VCITestServer(t *testing.T) *dpopOID4VCITestServer {
	t.Helper()
	keySet, err := internalcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("new key set: %v", err)
	}
	idp := mockidp.NewMockIdP(keySet)
	testPlugin := NewPlugin()
	if err := testPlugin.Initialize(context.Background(), plugin.PluginConfig{
		BaseURL: "http://localhost:8080",
		KeySet:  keySet,
		MockIdP: idp,
	}); err != nil {
		t.Fatalf("initialize plugin: %v", err)
	}

	router := chi.NewRouter()
	router.Route("/oid4vci", func(r chi.Router) {
		testPlugin.RegisterRoutes(r)
	})
	testPlugin.RegisterOriginRoutes(router)
	httpServer := httptest.NewServer(router)
	t.Cleanup(httpServer.Close)
	// The plugin computes htu comparison targets (tokenEndpointURL) from its
	// configured baseURL, which must match the actual httptest listener
	// address issuing the requests, not the placeholder passed to
	// Initialize above.
	testPlugin.baseURL = httpServer.URL
	idp.SetIssuer(httpServer.URL)
	return &dpopOID4VCITestServer{server: httpServer, plugin: testPlugin}
}

type dpopOID4VCITestKey struct {
	privateKey *ecdsa.PrivateKey
	jwk        internalcrypto.JWK
}

func newDPoPOID4VCITestKey(t *testing.T) dpopOID4VCITestKey {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return dpopOID4VCITestKey{
		privateKey: privateKey,
		jwk:        internalcrypto.JWKFromECPublicKey(&privateKey.PublicKey, "oid4vci-dpop-test-key"),
	}
}

func (k dpopOID4VCITestKey) proof(t *testing.T, htm, htu string, overrides jwt.MapClaims) string {
	t.Helper()
	claims := jwt.MapClaims{
		"jti": "oid4vci-dpop-jti-" + randomTestSuffix(t),
		"htm": htm,
		"htu": htu,
		"iat": time.Now().UTC().Unix(),
	}
	for key, value := range overrides {
		claims[key] = value
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = dpop.ProofTyp
	token.Header["jwk"] = map[string]interface{}{
		"kty": k.jwk.Kty,
		"crv": k.jwk.Crv,
		"x":   k.jwk.X,
		"y":   k.jwk.Y,
	}
	signed, err := token.SignedString(k.privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// computeTestATH mirrors the unexported dpop.computeATH (RFC 9449 Section
// 4.2): base64url(SHA-256(access token)). Resource-endpoint proofs must
// carry this so ValidateProof's mandatory ath check succeeds.
func computeTestATH(accessToken string) string {
	hash := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func randomTestSuffix(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	const hexDigits = "0123456789abcdef"
	out := make([]byte, len(raw)*2)
	for i, c := range raw {
		out[i*2] = hexDigits[c>>4]
		out[i*2+1] = hexDigits[c&0x0f]
	}
	return string(out)
}

func accessTokenCnfJKT(t *testing.T, accessToken string) string {
	t.Helper()
	decoded, err := internalcrypto.DecodeTokenWithoutValidation(accessToken)
	if err != nil {
		t.Fatalf("decode access token: %v", err)
	}
	cnf, ok := decoded.Payload["cnf"].(map[string]interface{})
	if !ok {
		return ""
	}
	jkt, _ := cnf["jkt"].(string)
	return jkt
}

func requestPreAuthorizedOffer(t *testing.T, server *dpopOID4VCITestServer) (preAuthCode, walletUserID string) {
	t.Helper()
	offerResp := postJSON(t, server.server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeJSONMap(t, offerResp)
	return asString(t, offerPayload["pre_authorized_code"]), asString(t, offerPayload["wallet_user_id"])
}

func postTokenRequestForm(t *testing.T, serverURL string, form url.Values, dpopProof string) (int, map[string]interface{}) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, serverURL+"/oid4vci/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if dpopProof != "" {
		request.Header.Set(dpop.HeaderName, dpopProof)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode, decodeJSONMap(t, response)
}

// postTokenRequestFormCapturingHeaders mirrors postTokenRequestForm but
// also returns the response headers, needed for asserting on the
// DPoP-Nonce response header (RFC 9449 Section 8).
func postTokenRequestFormCapturingHeaders(t *testing.T, serverURL string, form url.Values, dpopProof string) (int, map[string]interface{}, http.Header) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, serverURL+"/oid4vci/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if dpopProof != "" {
		request.Header.Set(dpop.HeaderName, dpopProof)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode, decodeJSONMap(t, response), response.Header
}

func TestPreAuthorizedTokenGrantBindsDPoPAccessToken(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	preAuthCode, _ := requestPreAuthorizedOffer(t, server)
	key := newDPoPOID4VCITestKey(t)
	tokenURL := server.server.URL + "/oid4vci/token"
	proof := key.proof(t, http.MethodPost, tokenURL, nil)

	form := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthCode},
	}
	status, body := postTokenRequestForm(t, server.server.URL, form, proof)
	if status != http.StatusOK {
		t.Fatalf("status = %d, body = %#v", status, body)
	}
	if body["token_type"] != "DPoP" {
		t.Fatalf("token_type = %v, want DPoP", body["token_type"])
	}
	accessToken := asString(t, body["access_token"])
	if jkt := accessTokenCnfJKT(t, accessToken); jkt != key.jwk.Thumbprint() {
		t.Fatalf("cnf.jkt = %q, want %q", jkt, key.jwk.Thumbprint())
	}
}

func TestPreAuthorizedTokenGrantWithoutDPoPStaysBearer(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	preAuthCode, _ := requestPreAuthorizedOffer(t, server)

	form := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthCode},
	}
	status, body := postTokenRequestForm(t, server.server.URL, form, "")
	if status != http.StatusOK {
		t.Fatalf("status = %d, body = %#v", status, body)
	}
	if body["token_type"] != "Bearer" {
		t.Fatalf("token_type = %v, want Bearer", body["token_type"])
	}
	accessToken := asString(t, body["access_token"])
	if jkt := accessTokenCnfJKT(t, accessToken); jkt != "" {
		t.Fatalf("unbound token carries cnf.jkt = %q", jkt)
	}
}

func TestTokenEndpointRejectsInvalidDPoPProofOID4VCI(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	preAuthCode, _ := requestPreAuthorizedOffer(t, server)

	form := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthCode},
	}
	status, body := postTokenRequestForm(t, server.server.URL, form, "not-a-valid-proof")
	if status != http.StatusBadRequest || body["error"] != dpop.ErrorInvalidDPoPProof {
		t.Fatalf("status = %d, body = %#v, want 400 %s", status, body, dpop.ErrorInvalidDPoPProof)
	}
}

// TestTokenEndpointRejectsMultipleDPoPHeadersOID4VCI covers RFC 9449
// Section 4.3 check 1 at this plugin's own token endpoint: a request
// carrying more than one DPoP header field must be rejected outright, not
// silently resolved to the first value.
func TestTokenEndpointRejectsMultipleDPoPHeadersOID4VCI(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	preAuthCode, _ := requestPreAuthorizedOffer(t, server)
	key := newDPoPOID4VCITestKey(t)
	tokenURL := server.server.URL + "/oid4vci/token"
	proof := key.proof(t, http.MethodPost, tokenURL, nil)

	form := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthCode},
	}
	request, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Add(dpop.HeaderName, proof)
	request.Header.Add(dpop.HeaderName, proof)

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body := decodeJSONMap(t, response)
	if response.StatusCode != http.StatusBadRequest || body["error"] != dpop.ErrorInvalidDPoPProof {
		t.Fatalf("status = %d, body = %#v, want 400 %s", response.StatusCode, body, dpop.ErrorInvalidDPoPProof)
	}
}

func TestTokenEndpointDPoPReplayStoreOutageFailsClosedOID4VCI(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	server.plugin.dpopReplay = failingOID4VCIDPoPReplayStore{}
	preAuthCode, _ := requestPreAuthorizedOffer(t, server)
	key := newDPoPOID4VCITestKey(t)
	tokenURL := server.server.URL + "/oid4vci/token"
	proof := key.proof(t, http.MethodPost, tokenURL, nil)

	form := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthCode},
	}
	status, body := postTokenRequestForm(t, server.server.URL, form, proof)
	if status != http.StatusInternalServerError || body["error"] != "server_error" {
		t.Fatalf("status = %d, body = %#v, want 500 server_error (fail closed)", status, body)
	}
}

type failingOID4VCIDPoPReplayStore struct{}

func (failingOID4VCIDPoPReplayStore) Reserve(context.Context, string, string, time.Time, time.Time) (bool, error) {
	return false, errDPoPProofReplayed
}
func (failingOID4VCIDPoPReplayStore) Close() error { return nil }

// issueDPoPBoundCredentialGrant runs the pre-authorized token grant bound to
// key and returns the resulting access token, for resource-endpoint tests.
func issueDPoPBoundCredentialGrant(t *testing.T, server *dpopOID4VCITestServer, key dpopOID4VCITestKey) (accessToken, walletUserID string) {
	t.Helper()
	preAuthCode, subject := requestPreAuthorizedOffer(t, server)
	tokenURL := server.server.URL + "/oid4vci/token"
	proof := key.proof(t, http.MethodPost, tokenURL, nil)
	form := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthCode},
	}
	status, body := postTokenRequestForm(t, server.server.URL, form, proof)
	if status != http.StatusOK {
		t.Fatalf("token issuance status = %d, body = %#v", status, body)
	}
	return asString(t, body["access_token"]), subject
}

func TestNonceEndpointAcceptsBoundTokenWithMatchingProof(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	key := newDPoPOID4VCITestKey(t)
	accessToken, _ := issueDPoPBoundCredentialGrant(t, server, key)
	nonceURL := server.server.URL + "/oid4vci/nonce"
	proof := key.proof(t, http.MethodPost, nonceURL, jwt.MapClaims{"ath": computeTestATH(accessToken)})

	request, err := http.NewRequest(http.MethodPost, nonceURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", dpop.HeaderName+" "+accessToken)
	request.Header.Set(dpop.HeaderName, proof)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
}

// TestNonceEndpointIsPublicWithIrrelevantAuthHeaders covers OID4VCI 1.0
// Section 7: the Nonce Endpoint requires no authorization. Auth headers,
// including malformed or repeated DPoP headers, are not processed there.
func TestNonceEndpointIsPublicWithIrrelevantAuthHeaders(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	key := newDPoPOID4VCITestKey(t)
	accessToken, _ := issueDPoPBoundCredentialGrant(t, server, key)
	nonceURL := server.server.URL + "/oid4vci/nonce"
	proof := key.proof(t, http.MethodPost, nonceURL, jwt.MapClaims{"ath": computeTestATH(accessToken)})

	request, err := http.NewRequest(http.MethodPost, nonceURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", dpop.HeaderName+" "+accessToken)
	request.Header.Add(dpop.HeaderName, proof)
	request.Header.Add(dpop.HeaderName, proof)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}
	payload := decodeJSONMap(t, response)
	if strings.TrimSpace(asString(t, payload["c_nonce"])) == "" {
		t.Fatal("public nonce response is missing c_nonce")
	}
	// OID4VCI 1.0 Section 7.2 defines c_nonce as the only Nonce Response
	// parameter and requires Cache-Control: no-store.
	if len(payload) != 1 {
		t.Fatalf("nonce response members = %v, want only c_nonce", payload)
	}
	if cacheControl := response.Header.Get("Cache-Control"); !strings.Contains(cacheControl, "no-store") {
		t.Fatalf("Cache-Control = %q, want no-store", cacheControl)
	}
}

func TestNonceEndpointDoesNotRequireAccessToken(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	key := newDPoPOID4VCITestKey(t)
	accessToken, _ := issueDPoPBoundCredentialGrant(t, server, key)

	request, err := http.NewRequest(http.MethodPost, server.server.URL+"/oid4vci/nonce", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Presented as a bare bearer token, no DPoP proof at all -- this is the
	// entire security property DPoP exists to enforce.
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}
}

func TestNonceEndpointDoesNotProcessDPoPAuthorization(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	key := newDPoPOID4VCITestKey(t)
	accessToken, _ := issueDPoPBoundCredentialGrant(t, server, key)

	request, err := http.NewRequest(http.MethodPost, server.server.URL+"/oid4vci/nonce", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", dpop.HeaderName+" "+accessToken)
	// No DPoP proof header at all.
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}
}

func TestNonceEndpointIgnoresUnneededDPoPProof(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	originalKey := newDPoPOID4VCITestKey(t)
	attackerKey := newDPoPOID4VCITestKey(t)
	accessToken, _ := issueDPoPBoundCredentialGrant(t, server, originalKey)
	nonceURL := server.server.URL + "/oid4vci/nonce"
	wrongKeyProof := attackerKey.proof(t, http.MethodPost, nonceURL, jwt.MapClaims{"ath": computeTestATH(accessToken)})

	request, err := http.NewRequest(http.MethodPost, nonceURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", dpop.HeaderName+" "+accessToken)
	request.Header.Set(dpop.HeaderName, wrongKeyProof)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}
}

func TestNonceEndpointDoesNotConsumeDPoPReplayState(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	key := newDPoPOID4VCITestKey(t)
	accessToken, _ := issueDPoPBoundCredentialGrant(t, server, key)
	nonceURL := server.server.URL + "/oid4vci/nonce"
	sharedProof := key.proof(t, http.MethodPost, nonceURL, jwt.MapClaims{
		"jti": "fixed-nonce-endpoint-jti",
		"ath": computeTestATH(accessToken),
	})

	makeRequest := func() *http.Response {
		request, err := http.NewRequest(http.MethodPost, nonceURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", dpop.HeaderName+" "+accessToken)
		request.Header.Set(dpop.HeaderName, sharedProof)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}

	first := makeRequest()
	defer first.Body.Close()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", first.StatusCode)
	}

	second := makeRequest()
	defer second.Body.Close()
	if second.StatusCode != http.StatusOK {
		t.Fatalf("second public nonce request status = %d, want 200", second.StatusCode)
	}
}

func TestNonceEndpointUnboundTokenStaysUnchangedWithoutProof(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	preAuthCode, _ := requestPreAuthorizedOffer(t, server)
	tokenResp, err := http.PostForm(server.server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthCode},
	})
	if err != nil {
		t.Fatal(err)
	}
	tokenPayload := decodeJSONMap(t, tokenResp)
	accessToken := asString(t, tokenPayload["access_token"])

	request, err := http.NewRequest(http.MethodPost, server.server.URL+"/oid4vci/nonce", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (unbound token unaffected by DPoP)", response.StatusCode)
	}
}

func TestCredentialEndpointEnforcesDPoPBinding(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	key := newDPoPOID4VCITestKey(t)
	accessToken, walletUserID := issueDPoPBoundCredentialGrant(t, server, key)

	// Fetch the c_nonce from the Nonce Endpoint using the DPoP-bound token.
	nonceURL := server.server.URL + "/oid4vci/nonce"
	nonceProof := key.proof(t, http.MethodPost, nonceURL, jwt.MapClaims{"ath": computeTestATH(accessToken)})
	nonceRequest, err := http.NewRequest(http.MethodPost, nonceURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	nonceRequest.Header.Set("Authorization", dpop.HeaderName+" "+accessToken)
	nonceRequest.Header.Set(dpop.HeaderName, nonceProof)
	nonceResponse, err := http.DefaultClient.Do(nonceRequest)
	if err != nil {
		t.Fatal(err)
	}
	noncePayload := decodeJSONMap(t, nonceResponse)
	cNonce := asString(t, noncePayload["c_nonce"])

	walletProofJWT := createWalletProofJWT(t, cNonce, walletUserID, server.plugin.issuerID())
	credentialURL := server.server.URL + "/oid4vci/credential"

	// Without a DPoP proof at all: the bound token must be rejected outright.
	bearerOnlyResp := postJSONWithHeaders(
		t,
		credentialURL,
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs": map[string]interface{}{
				"jwt": []string{walletProofJWT},
			},
		},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, bearerOnlyResp, http.StatusUnauthorized)
	if challenge := bearerOnlyResp.Header.Get("WWW-Authenticate"); !strings.Contains(challenge, `algs="RS256 ES256 EdDSA"`) {
		t.Fatalf("DPoP challenge = %q, want supported algs", challenge)
	}
	_ = bearerOnlyResp.Body.Close()

	missingProofResp := postJSONWithHeaders(
		t,
		credentialURL,
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs":                      map[string]interface{}{"jwt": []string{walletProofJWT}},
		},
		map[string]string{"Authorization": dpop.HeaderName + " " + accessToken},
	)
	assertStatus(t, missingProofResp, http.StatusUnauthorized)
	missingProofPayload := decodeJSONMap(t, missingProofResp)
	if got := asString(t, missingProofPayload["error"]); got != "invalid_dpop_proof" {
		t.Fatalf("missing proof error = %q, want invalid_dpop_proof", got)
	}

	// With a valid, matching DPoP proof: success.
	credentialProof := key.proof(t, http.MethodPost, credentialURL, jwt.MapClaims{"ath": computeTestATH(accessToken)})
	credentialResp := postJSONWithHeaders(
		t,
		credentialURL,
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs": map[string]interface{}{
				"jwt": []string{walletProofJWT},
			},
		},
		map[string]string{
			"Authorization": dpop.HeaderName + " " + accessToken,
			dpop.HeaderName: credentialProof,
		},
	)
	assertStatus(t, credentialResp, http.StatusOK)
	credentialPayload := decodeJSONMap(t, credentialResp)
	notificationID := asString(t, credentialPayload["notification_id"])
	if notificationID == "" {
		t.Fatal("credential response missing notification_id")
	}

	notificationURL := server.server.URL + "/oid4vci/notification"
	notificationPayload := map[string]interface{}{
		"notification_id": notificationID,
		"event":           "credential_accepted",
	}
	bearerNotification := postJSONWithHeaders(
		t,
		notificationURL,
		notificationPayload,
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, bearerNotification, http.StatusUnauthorized)
	_ = bearerNotification.Body.Close()

	notificationProof := key.proof(t, http.MethodPost, notificationURL, jwt.MapClaims{"ath": computeTestATH(accessToken)})
	dpopNotification := postJSONWithHeaders(
		t,
		notificationURL,
		notificationPayload,
		map[string]string{
			"Authorization": dpop.HeaderName + " " + accessToken,
			dpop.HeaderName: notificationProof,
		},
	)
	assertStatus(t, dpopNotification, http.StatusNoContent)
	_ = dpopNotification.Body.Close()
}

// TestCredentialEndpointRejectsDPoPProofFromAnotherKey covers the second
// half of RFC 9449 Section 4.3 check 12, "confirm that the public key to
// which the access token is bound matches the public key from the DPoP
// proof": a proof that is valid in every other respect, ath included, but
// signed by a key the token is not bound to is refused.
func TestCredentialEndpointRejectsDPoPProofFromAnotherKey(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	boundKey := newDPoPOID4VCITestKey(t)
	otherKey := newDPoPOID4VCITestKey(t)
	accessToken, _ := issueDPoPBoundCredentialGrant(t, server, boundKey)

	credentialURL := server.server.URL + "/oid4vci/credential"
	otherKeyProof := otherKey.proof(t, http.MethodPost, credentialURL, jwt.MapClaims{"ath": computeTestATH(accessToken)})
	response := postJSONWithHeaders(
		t,
		credentialURL,
		map[string]interface{}{"credential_configuration_id": "UniversityDegreeCredential"},
		map[string]string{
			"Authorization": dpop.HeaderName + " " + accessToken,
			dpop.HeaderName: otherKeyProof,
		},
	)
	assertStatus(t, response, http.StatusUnauthorized)
	if challenge := response.Header.Get("WWW-Authenticate"); !strings.HasPrefix(challenge, dpop.HeaderName+" ") {
		t.Fatalf("WWW-Authenticate = %q, want a DPoP challenge", challenge)
	}
	payload := decodeJSONMap(t, response)
	if got := asString(t, payload["error"]); got != "invalid_dpop_proof" {
		t.Fatalf("error = %q, want invalid_dpop_proof", got)
	}
	if got := asString(t, payload["error_description"]); got != "DPoP proof key does not match the token's bound key" {
		t.Fatalf("error_description = %q, want the key binding refusal", got)
	}
}

func TestDeferredCredentialEndpointEnforcesDPoPBinding(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	key := newDPoPOID4VCITestKey(t)

	preAuthCode, walletUserID := requestDeferredOffer(t, server)
	tokenURL := server.server.URL + "/oid4vci/token"
	tokenProof := key.proof(t, http.MethodPost, tokenURL, nil)
	form := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthCode},
	}
	status, tokenBody := postTokenRequestForm(t, server.server.URL, form, tokenProof)
	if status != http.StatusOK {
		t.Fatalf("token issuance status = %d, body = %#v", status, tokenBody)
	}
	accessToken := asString(t, tokenBody["access_token"])
	nonceURL := server.server.URL + "/oid4vci/nonce"
	nonceProof := key.proof(t, http.MethodPost, nonceURL, jwt.MapClaims{"ath": computeTestATH(accessToken)})
	nonceRequest, err := http.NewRequest(http.MethodPost, nonceURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	nonceRequest.Header.Set("Authorization", dpop.HeaderName+" "+accessToken)
	nonceRequest.Header.Set(dpop.HeaderName, nonceProof)
	nonceResponse, err := http.DefaultClient.Do(nonceRequest)
	if err != nil {
		t.Fatal(err)
	}
	noncePayload := decodeJSONMap(t, nonceResponse)
	cNonce := asString(t, noncePayload["c_nonce"])
	walletProofJWT := createWalletProofJWT(t, cNonce, walletUserID, server.plugin.issuerID())

	credentialURL := server.server.URL + "/oid4vci/credential"
	credentialProof := key.proof(t, http.MethodPost, credentialURL, jwt.MapClaims{"ath": computeTestATH(accessToken)})
	credentialResp := postJSONWithHeaders(
		t,
		credentialURL,
		map[string]interface{}{
			"credential_configuration_id": "UniversityDegreeCredential",
			"proofs": map[string]interface{}{
				"jwt": []string{walletProofJWT},
			},
		},
		map[string]string{
			"Authorization": dpop.HeaderName + " " + accessToken,
			dpop.HeaderName: credentialProof,
		},
	)
	assertStatus(t, credentialResp, http.StatusAccepted)
	credentialPayload := decodeJSONMap(t, credentialResp)
	transactionID := asString(t, credentialPayload["transaction_id"])
	if transactionID == "" {
		t.Fatalf("expected deferred transaction_id")
	}

	time.Sleep(deferredReadyDelay + 200*time.Millisecond)
	deferredURL := server.server.URL + "/oid4vci/deferred_credential"

	// Bound token presented as bearer, no proof: rejected outright.
	bearerOnlyResp := postJSONWithHeaders(
		t,
		deferredURL,
		map[string]interface{}{"transaction_id": transactionID},
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	assertStatus(t, bearerOnlyResp, http.StatusUnauthorized)

	// Bound token with a valid, matching DPoP proof: success.
	deferredProof := key.proof(t, http.MethodPost, deferredURL, jwt.MapClaims{"ath": computeTestATH(accessToken)})
	deferredResp := postJSONWithHeaders(
		t,
		deferredURL,
		map[string]interface{}{"transaction_id": transactionID},
		map[string]string{
			"Authorization": dpop.HeaderName + " " + accessToken,
			dpop.HeaderName: deferredProof,
		},
	)
	assertStatus(t, deferredResp, http.StatusOK)
	deferredPayload := decodeJSONMap(t, deferredResp)
	if asString(t, firstCredential(t, deferredPayload)) == "" {
		t.Fatalf("expected deferred credential")
	}
}

// --- Phase 5: DPoP-Nonce (RFC 9449 Section 8) ---
//
// dpopASNonceIssuer/dpopRSNonceIssuer are nil by default (nonces are
// opt-in per PluginConfig, off unless SHOWCASE_DPOP_NONCE_REQUIRED /
// SHOWCASE_DPOP_RESOURCE_NONCE_REQUIRED are set), so these tests turn them
// on directly on the test server's plugin, mirroring how
// TestTokenEndpointDPoPReplayStoreOutageFailsClosedOID4VCI substitutes
// server.plugin.dpopReplay. The two issuers are exercised separately to
// prove the AS-role and RS-role nonce spaces are independent (Section
// 8.2) even though both live on this one plugin instance.

func TestTokenEndpointNonceDisabledByDefaultOID4VCI(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	if server.plugin.dpopASNonceIssuer != nil || server.plugin.dpopRSNonceIssuer != nil {
		t.Fatal("nonce issuers must be nil by default -- nonces are opt-in hardening")
	}
	preAuthCode, _ := requestPreAuthorizedOffer(t, server)
	key := newDPoPOID4VCITestKey(t)
	tokenURL := server.server.URL + "/oid4vci/token"
	proof := key.proof(t, http.MethodPost, tokenURL, nil)

	form := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthCode},
	}
	status, body := postTokenRequestForm(t, server.server.URL, form, proof)
	if status != http.StatusOK {
		t.Fatalf("status = %d, body = %#v, want 200 (nonces disabled by default)", status, body)
	}
}

// TestInitializeWiresDPoPNonceFlagsIndependentlyOID4VCI covers the path
// production takes: the two SHOWCASE_DPOP_*NONCE_REQUIRED switches reach the
// plugin through PluginConfig, and each enables only its own nonce space
// (RFC 9449 Section 9: "nonces will be only accepted by the server that
// issued them").
func TestInitializeWiresDPoPNonceFlagsIndependentlyOID4VCI(t *testing.T) {
	cases := []struct {
		name          string
		tokenNonce    bool
		resourceNonce bool
	}{
		{name: "token endpoint only", tokenNonce: true},
		{name: "resource only", resourceNonce: true},
		{name: "both", tokenNonce: true, resourceNonce: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keySet, err := internalcrypto.NewKeySet()
			if err != nil {
				t.Fatalf("new key set: %v", err)
			}
			testPlugin := NewPlugin()
			if err := testPlugin.Initialize(context.Background(), plugin.PluginConfig{
				BaseURL:                   "http://localhost:8080",
				KeySet:                    keySet,
				MockIdP:                   mockidp.NewMockIdP(keySet),
				DPoPNonceRequired:         tc.tokenNonce,
				DPoPResourceNonceRequired: tc.resourceNonce,
			}); err != nil {
				t.Fatalf("initialize plugin: %v", err)
			}
			t.Cleanup(func() { _ = testPlugin.Shutdown(context.Background()) })
			if got := testPlugin.dpopASNonceIssuer != nil; got != tc.tokenNonce {
				t.Fatalf("token endpoint nonce issuer enabled = %v, want %v", got, tc.tokenNonce)
			}
			if got := testPlugin.dpopRSNonceIssuer != nil; got != tc.resourceNonce {
				t.Fatalf("resource nonce issuer enabled = %v, want %v", got, tc.resourceNonce)
			}
			if tc.tokenNonce && tc.resourceNonce && testPlugin.dpopASNonceIssuer == testPlugin.dpopRSNonceIssuer {
				t.Fatal("AS and RS nonce spaces must be independent issuers (RFC 9449 Section 9)")
			}
		})
	}
}

func TestTokenEndpointChallengesMissingNonceOID4VCI(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	server.plugin.dpopASNonceIssuer = dpop.NewNonceIssuer(time.Minute)
	preAuthCode, _ := requestPreAuthorizedOffer(t, server)
	key := newDPoPOID4VCITestKey(t)
	tokenURL := server.server.URL + "/oid4vci/token"
	proof := key.proof(t, http.MethodPost, tokenURL, nil)

	form := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthCode},
	}
	status, body, headers := postTokenRequestFormCapturingHeaders(t, server.server.URL, form, proof)
	if status != http.StatusBadRequest || body["error"] != dpop.ErrorUseDPoPNonce {
		t.Fatalf("status = %d, body = %#v, want 400 %s", status, body, dpop.ErrorUseDPoPNonce)
	}
	if headers.Get(dpop.NonceHeaderName) == "" {
		t.Fatal("expected a DPoP-Nonce response header on the challenge")
	}
}

func TestTokenEndpointRetryWithChallengedNonceSucceedsOID4VCI(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	server.plugin.dpopASNonceIssuer = dpop.NewNonceIssuer(time.Minute)
	key := newDPoPOID4VCITestKey(t)
	tokenURL := server.server.URL + "/oid4vci/token"

	firstCode, _ := requestPreAuthorizedOffer(t, server)
	firstProof := key.proof(t, http.MethodPost, tokenURL, nil)
	firstForm := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {firstCode},
	}
	status, body, headers := postTokenRequestFormCapturingHeaders(t, server.server.URL, firstForm, firstProof)
	if status != http.StatusBadRequest || body["error"] != dpop.ErrorUseDPoPNonce {
		t.Fatalf("first request status = %d, body = %#v, want 400 %s", status, body, dpop.ErrorUseDPoPNonce)
	}
	nonce := headers.Get(dpop.NonceHeaderName)
	if nonce == "" {
		t.Fatal("expected a DPoP-Nonce response header")
	}

	retryCode, _ := requestPreAuthorizedOffer(t, server)
	retryProof := key.proof(t, http.MethodPost, tokenURL, jwt.MapClaims{"nonce": nonce})
	retryForm := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {retryCode},
	}
	retryStatus, retryBody := postTokenRequestForm(t, server.server.URL, retryForm, retryProof)
	if retryStatus != http.StatusOK {
		t.Fatalf("retry status = %d, body = %#v", retryStatus, retryBody)
	}
	if retryBody["token_type"] != "DPoP" {
		t.Fatalf("token_type = %v, want DPoP", retryBody["token_type"])
	}
}

func TestTokenEndpointForeignNonceRejectedAsFreshChallengeOID4VCI(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	server.plugin.dpopASNonceIssuer = dpop.NewNonceIssuer(time.Minute)
	preAuthCode, _ := requestPreAuthorizedOffer(t, server)
	key := newDPoPOID4VCITestKey(t)
	tokenURL := server.server.URL + "/oid4vci/token"
	proof := key.proof(t, http.MethodPost, tokenURL, jwt.MapClaims{"nonce": "a-nonce-this-issuer-never-issued"})

	form := url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {preAuthCode},
	}
	status, body, headers := postTokenRequestFormCapturingHeaders(t, server.server.URL, form, proof)
	if status != http.StatusBadRequest || body["error"] != dpop.ErrorUseDPoPNonce {
		t.Fatalf("status = %d, body = %#v, want 400 %s", status, body, dpop.ErrorUseDPoPNonce)
	}
	if headers.Get(dpop.NonceHeaderName) == "" {
		t.Fatal("expected a fresh DPoP-Nonce even for a foreign nonce")
	}
}

func TestPublicNonceEndpointDoesNotUseDPoPResourceNonce(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	server.plugin.dpopRSNonceIssuer = dpop.NewNonceIssuer(time.Minute)
	key := newDPoPOID4VCITestKey(t)
	accessToken, _ := issueDPoPBoundCredentialGrant(t, server, key)
	nonceURL := server.server.URL + "/oid4vci/nonce"
	proof := key.proof(t, http.MethodPost, nonceURL, jwt.MapClaims{"ath": computeTestATH(accessToken)})

	request, err := http.NewRequest(http.MethodPost, nonceURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", dpop.HeaderName+" "+accessToken)
	request.Header.Set(dpop.HeaderName, proof)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}
	body := decodeJSONMap(t, response)
	if strings.TrimSpace(asString(t, body["c_nonce"])) == "" {
		t.Fatal("expected credential c_nonce")
	}
	if response.Header.Get(dpop.NonceHeaderName) != "" {
		t.Fatal("public credential nonce response must not issue a DPoP resource nonce challenge")
	}
}

func TestPublicNonceEndpointSucceedsWithoutDPoPRetry(t *testing.T) {
	server := newDPoPOID4VCITestServer(t)
	server.plugin.dpopRSNonceIssuer = dpop.NewNonceIssuer(time.Minute)
	key := newDPoPOID4VCITestKey(t)
	accessToken, _ := issueDPoPBoundCredentialGrant(t, server, key)
	nonceURL := server.server.URL + "/oid4vci/nonce"
	firstProof := key.proof(t, http.MethodPost, nonceURL, jwt.MapClaims{"ath": computeTestATH(accessToken)})

	firstRequest, err := http.NewRequest(http.MethodPost, nonceURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	firstRequest.Header.Set("Authorization", dpop.HeaderName+" "+accessToken)
	firstRequest.Header.Set(dpop.HeaderName, firstProof)
	firstResponse, err := http.DefaultClient.Do(firstRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer firstResponse.Body.Close()
	if firstResponse.StatusCode != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", firstResponse.StatusCode)
	}
	serverNonce := firstResponse.Header.Get(dpop.NonceHeaderName)
	if serverNonce != "" {
		t.Fatalf("unexpected DPoP-Nonce challenge %q", serverNonce)
	}
}

func requestDeferredOffer(t *testing.T, server *dpopOID4VCITestServer) (preAuthCode, walletUserID string) {
	t.Helper()
	offerResp := postJSON(t, server.server.URL+"/oid4vci/offers/pre-authorized/deferred", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeJSONMap(t, offerResp)
	return asString(t, offerPayload["pre_authorized_code"]), asString(t, offerPayload["wallet_user_id"])
}

// TestAccessTokenNamesTheCredentialIssuer covers RFC 7519 Section 4.1.3,
// "Each principal intended to process the JWT MUST identify itself with a
// value in the audience claim": the access token's aud is the Credential
// Issuer Identifier. The token does not claim the RFC 9068 profile, because
// an anonymous Pre-Authorized Code Token Request has no client_id to carry.
func TestAccessTokenNamesTheCredentialIssuer(t *testing.T) {
	env := newTestEnvironment(t)
	accessToken, _, _, _ := issuePreAuthorizedGrantWithAuthorizationDetails(
		t,
		env.Server.URL,
		[]string{"UniversityDegreeCredential"},
		[]string{"UniversityDegreeCredential"},
	)
	decoded, err := internalcrypto.DecodeTokenWithoutValidation(accessToken)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Payload["aud"] != testIssuerAudience {
		t.Errorf("aud = %v, want the Credential Issuer Identifier %s", decoded.Payload["aud"], testIssuerAudience)
	}
	if decoded.Header["typ"] != "JWT" {
		t.Errorf("typ = %v, want JWT: the token does not follow RFC 9068", decoded.Header["typ"])
	}
	if clientID, present := decoded.Payload["client_id"]; present {
		t.Errorf("client_id = %v on a token from anonymous access, want it absent", clientID)
	}
}

// TestAccessTokenCarriesTheClientThatRequestedIt covers RFC 8693 Section 4.3:
// a Pre-Authorized Code Token Request that names a client gets that client in
// the token's client_id claim.
func TestAccessTokenCarriesTheClientThatRequestedIt(t *testing.T) {
	env := newTestEnvironment(t)
	offerResp := postJSON(t, env.Server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	tokenResp, err := http.PostForm(env.Server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offer["pre_authorized_code"])},
		"client_id":           {"wallet-client"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	decoded, err := internalcrypto.DecodeTokenWithoutValidation(asString(t, decodeJSONMap(t, tokenResp)["access_token"]))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Payload["client_id"] != "wallet-client" {
		t.Fatalf("client_id = %v, want wallet-client", decoded.Payload["client_id"])
	}
}

// TestResourceEndpointsRejectTokenForAnotherAudience covers the second
// sentence of RFC 7519 Section 4.1.3: "If the principal processing the claim
// does not identify itself with a value in the "aud" claim when this claim is
// present, then the JWT MUST be rejected." The token is signed by the
// issuer's own authorization server key, names that authorization server as
// its issuer and is unexpired, so only its aud can refuse it, at each
// resource endpoint, with RFC 6750 Section 3.1's invalid_token.
func TestResourceEndpointsRejectTokenForAnotherAudience(t *testing.T) {
	env := newTestEnvironment(t)
	const authorizationServer = "http://localhost:8080/oid4vci"
	forAnotherResource, err := env.IDP.JWTService().CreateUnprofiledAccessToken(internalcrypto.AccessToken{
		Issuer:   authorizationServer,
		Subject:  "wallet:other",
		Audience: "http://localhost:8080/oidc/userinfo",
		Scope:    "vc:university_degree",
		Lifetime: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	withoutAudience, err := env.IDP.JWTService().SignClaimsRS256(map[string]interface{}{
		"iss":   authorizationServer,
		"sub":   "wallet:other",
		"scope": "vc:university_degree",
		"iat":   now.Unix(),
		"exp":   now.Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	rejectedAtResourceEndpoints(t, env, map[string]string{
		"aud names another resource": forAnotherResource,
		"no aud":                     withoutAudience,
	}, "the access token's aud claim does not name this Credential Issuer")
}

// TestResourceEndpointsRejectTokenFromAnotherIssuer covers RFC 8725 Section
// 3.8: "when the JWT contains a "sub" (subject) claim, the application MUST
// validate that the subject value corresponds to a valid subject and/or
// issuer-subject pair at the application. This may include confirming that
// the issuer is trusted by the application. If the issuer, subject, or the
// pair are invalid, the application MUST reject the JWT." Each token is
// signed by the key this Credential Issuer verifies with, is unexpired and
// names the Credential Issuer as its audience, so only its iss can refuse it.
func TestResourceEndpointsRejectTokenFromAnotherIssuer(t *testing.T) {
	env := newTestEnvironment(t)
	const credentialIssuer = "http://localhost:8080/oid4vci"
	fromTheOpenIDProvider, err := env.IDP.JWTService().CreateUnprofiledAccessToken(internalcrypto.AccessToken{
		Subject:  "wallet:other",
		Audience: credentialIssuer,
		Scope:    "vc:university_degree",
		Lifetime: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	fromTheOAuthIssuer, err := env.IDP.JWTService().CreateAccessToken(internalcrypto.AccessToken{
		Issuer:   "http://localhost:8080/oauth2",
		Subject:  "wallet-client",
		Audience: credentialIssuer,
		ClientID: "wallet-client",
		Scope:    "vc:university_degree",
		Lifetime: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	withoutIssuer, err := env.IDP.JWTService().SignClaimsRS256(map[string]interface{}{
		"sub":   "wallet:other",
		"aud":   credentialIssuer,
		"scope": "vc:university_degree",
		"iat":   now.Unix(),
		"exp":   now.Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	rejectedAtResourceEndpoints(t, env, map[string]string{
		"iss is the OpenID Provider":  fromTheOpenIDProvider,
		"iss is the OAuth 2.0 issuer": fromTheOAuthIssuer,
		"no iss":                      withoutIssuer,
	}, "the access token's iss claim does not name this Credential Issuer's authorization server")
}

// rejectedAtResourceEndpoints presents each token to every resource endpoint
// as a Bearer token and expects RFC 6750 Section 3.1's invalid_token with
// the given description.
func rejectedAtResourceEndpoints(t *testing.T, env *oid4vciTestEnvironment, tokens map[string]string, description string) {
	t.Helper()
	for _, endpoint := range []string{"/oid4vci/credential", "/oid4vci/deferred_credential", "/oid4vci/notification"} {
		for name, token := range tokens {
			t.Run(endpoint+" "+name, func(t *testing.T) {
				resp := postJSONWithHeaders(t, env.Server.URL+endpoint, map[string]interface{}{},
					map[string]string{"Authorization": "Bearer " + token})
				assertStatus(t, resp, http.StatusUnauthorized)
				if challenge := resp.Header.Get("WWW-Authenticate"); challenge != `Bearer error="invalid_token"` {
					t.Fatalf("WWW-Authenticate = %q", challenge)
				}
				payload := decodeJSONMap(t, resp)
				if payload["error"] != "invalid_token" {
					t.Fatalf("error = %v, want invalid_token", payload["error"])
				}
				if payload["error_description"] != description {
					t.Fatalf("error_description = %v", payload["error_description"])
				}
			})
		}
	}
}

// TestAccessTokenNamesItsAuthorizationServer covers RFC 7519 Section 4.1.1:
// "The "iss" (issuer) claim identifies the principal that issued the JWT."
// The principal is the authorization server whose RFC 8414 metadata names
// the token endpoint that issued the token, so the token's iss is that
// metadata's issuer, which is also the one entry of the Credential Issuer's
// authorization_servers.
func TestAccessTokenNamesItsAuthorizationServer(t *testing.T) {
	env := newTestEnvironment(t)
	metadataResp, err := http.Get(env.Server.URL + "/.well-known/oauth-authorization-server/oid4vci")
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(t, metadataResp, http.StatusOK)
	metadata := decodeJSONMap(t, metadataResp)
	issuer := asString(t, metadata["issuer"])
	if metadata["token_endpoint"] != issuer+"/token" {
		t.Fatalf("token_endpoint = %v, want it under issuer %q", metadata["token_endpoint"], issuer)
	}

	offerResp := postJSON(t, env.Server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{"UniversityDegreeCredential"},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	tokenResp, err := http.PostForm(env.Server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offer["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	decoded, err := internalcrypto.DecodeTokenWithoutValidation(asString(t, decodeJSONMap(t, tokenResp)["access_token"]))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Payload["iss"] != issuer {
		t.Fatalf("iss = %v, want the authorization server's issuer identifier %q", decoded.Payload["iss"], issuer)
	}
	if decoded.Payload["aud"] != issuer {
		t.Fatalf("aud = %v, want the Credential Issuer Identifier %q", decoded.Payload["aud"], issuer)
	}
}
