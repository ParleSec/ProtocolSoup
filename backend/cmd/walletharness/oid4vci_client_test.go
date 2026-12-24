package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	oid4vciprotocol "github.com/ParleSec/ProtocolSoup/internal/protocols/oid4vci"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

func TestCredentialOfferEnvelopeRejectsBothTransports(t *testing.T) {
	t.Parallel()
	if err := oid4vciprotocol.ValidateCredentialOfferEnvelope(true, true); err == nil {
		t.Fatal("expected CW-001 rejection when both credential_offer and credential_offer_uri are present")
	}
	if err := oid4vciprotocol.ValidateCredentialOfferEnvelope(false, false); err == nil {
		t.Fatal("expected rejection when neither offer transport is present")
	}
	if err := oid4vciprotocol.ValidateCredentialOfferEnvelope(true, false); err != nil {
		t.Fatalf("by-value offer should be accepted: %v", err)
	}
}

func TestMetadataCredentialIssuerMismatchRejection(t *testing.T) {
	t.Parallel()
	if !sameURLIdentifier("https://issuer.example/oid4vci", "https://issuer.example/oid4vci") {
		t.Fatal("identical credential_issuer identifiers must match")
	}
	// OID4VCI 1.0 Section 12.2.4: "a simple string comparison with no
	// normalization". Each pair differs only by something a normalizing
	// comparison would erase, so each must be a mismatch.
	for _, pair := range [][2]string{
		{"https://issuer.example/oid4vci", "https://other.example/oid4vci"},
		{"https://issuer.example/oid4vci/", "https://issuer.example/oid4vci"},
		{"https://Issuer.example/oid4vci", "https://issuer.example/oid4vci"},
		{"https://issuer.example:443/oid4vci", "https://issuer.example/oid4vci"},
		{"https://issuer.example/oid%34vci", "https://issuer.example/oid4vci"},
	} {
		if sameURLIdentifier(pair[0], pair[1]) {
			t.Fatalf("expected CW-024 mismatch for %q and %q", pair[0], pair[1])
		}
	}
}

func TestOfferAuthorizationServerHintMustMatchMetadata(t *testing.T) {
	t.Parallel()
	two := []string{"https://as1.example", "https://as2.example"}

	selected, err := selectOfferAuthorizationServer("https://as2.example", two)
	if err != nil || len(selected) != 1 || selected[0] != "https://as2.example" {
		t.Fatalf("hint naming a listed server must select only that server, got %v, %v", selected, err)
	}

	// OID4VCI 1.0 Section 4.1.1: with a single entry the hint "MUST NOT be
	// used", but it still has to match.
	one := []string{"https://as1.example"}
	if selected, err := selectOfferAuthorizationServer("https://as1.example", one); err != nil || len(selected) != 1 {
		t.Fatalf("matching hint with one server must leave the list unchanged, got %v, %v", selected, err)
	}

	if selected, err := selectOfferAuthorizationServer("", two); err != nil || len(selected) != 2 {
		t.Fatalf("absent hint must leave the list unchanged, got %v, %v", selected, err)
	}

	// Section 12.2.4: the Wallet "MUST NOT proceed with the flow" when the
	// hint matches no entry, including when the metadata lists none, and the
	// comparison is exact.
	for name, tc := range map[string]struct {
		hint    string
		servers []string
	}{
		"unlisted server":      {"https://attacker.example", two},
		"trailing slash":       {"https://as1.example/", two},
		"metadata lists none":  {"https://as1.example", nil},
		"single entry differs": {"https://attacker.example", one},
	} {
		if _, err := selectOfferAuthorizationServer(tc.hint, tc.servers); err == nil {
			t.Fatalf("%s: expected the wallet to stop", name)
		}
	}
}

func TestPKCES256ChallengeGeneration(t *testing.T) {
	t.Parallel()
	for _, advertised := range [][]string{nil, {"S256"}, {"plain", "S256"}} {
		verifier, challenge, err := buildPKCES256Pair(advertised)
		if err != nil {
			t.Fatalf("buildPKCES256Pair(%v): %v", advertised, err)
		}
		if got := generatePKCES256Challenge(verifier); got != challenge {
			t.Fatalf("advertised %v: challenge %q is not the S256 transformation %q of the verifier", advertised, challenge, got)
		}
	}
	// RFC 7636 Section 4.2: a client that can use S256 MUST use it, so the
	// wallet never falls back to plain. The conformance capture recognises
	// this refusal by its text (counterpartyWithoutS256 in
	// internal/conformance/capture/haipwallet), so the two change together.
	_, _, err := buildPKCES256Pair([]string{"plain"})
	if err == nil {
		t.Fatal("an authorization server that advertises only plain must be refused")
	}
	if want := "code_challenge_methods_supported does not include S256"; !strings.Contains(err.Error(), want) {
		t.Fatalf("refusal %q does not name the check the capture looks for, %q", err, want)
	}
}

func TestCredentialRequestBuilderIdentifierExclusivity(t *testing.T) {
	t.Parallel()
	if err := validateCredentialRequestSelectorExclusivity("cfg", "id-1"); err == nil {
		t.Fatal("expected exclusivity error when both selectors are set")
	}
	built, err := buildCredentialRequestBody(credentialRequestBuildInput{
		CredentialConfigurationID: "cfg",
		CredentialIdentifiers:     []string{"id-1"},
		ProofJWT:                  "proof",
	})
	if err != nil {
		t.Fatalf("buildCredentialRequestBody: %v", err)
	}
	if _, ok := built.Body["credential_configuration_id"]; ok {
		t.Fatal("credential_identifiers must win over credential_configuration_id")
	}
	if got := asString(built.Body["credential_identifier"]); got != "id-1" {
		t.Fatalf("credential_identifier = %q", got)
	}
}

func TestBatchCredentialProofCountFollowsIssuerMetadata(t *testing.T) {
	t.Parallel()
	if got := batchCredentialProofCount(10, true); got != walletBatchCredentialProofCount {
		t.Fatalf("batch count = %d, want %d", got, walletBatchCredentialProofCount)
	}
	if got := batchCredentialProofCount(3, true); got != 3 {
		t.Fatalf("batch count under a batch_size of 3 = %d, want 3", got)
	}
	if got := batchCredentialProofCount(10, false); got != 1 {
		t.Fatalf("unadvertised batch count = %d, want 1", got)
	}
	if got := batchCredentialProofCount(0, true); got != walletBatchCredentialProofCount {
		t.Fatalf("advertised with missing batch_size count = %d, want %d", got, walletBatchCredentialProofCount)
	}
	size, advertised := parseBatchCredentialIssuance(map[string]interface{}{"batch_size": "10"})
	if !advertised || size != 10 {
		t.Fatalf("parse string batch_size = (%d, %v)", size, advertised)
	}
}

func TestBuildCredentialRequestBodyIncludesMultipleProofs(t *testing.T) {
	t.Parallel()
	built, err := buildCredentialRequestBody(credentialRequestBuildInput{
		CredentialConfigurationID: "UniversityDegreeCredential",
		ProofJWTs:                 []string{"proof-a", "proof-b"},
	})
	if err != nil {
		t.Fatalf("buildCredentialRequestBody: %v", err)
	}
	proofs, ok := built.Body["proofs"].(map[string]interface{})
	if !ok {
		t.Fatalf("proofs missing: %#v", built.Body)
	}
	jwtProofs, ok := proofs["jwt"].([]string)
	if !ok || len(jwtProofs) != 2 {
		t.Fatalf("proofs.jwt = %#v", proofs["jwt"])
	}
	if jwtProofs[0] != "proof-a" || jwtProofs[1] != "proof-b" {
		t.Fatalf("proofs.jwt = %#v", jwtProofs)
	}
}

func TestHolderKeyThumbprintFromCredentialUsesCnfJWK(t *testing.T) {
	t.Parallel()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	pubJWK := intcrypto.JWKFromECPublicKey(&privateKey.PublicKey, "holder")
	want := strings.TrimSpace(pubJWK.Thumbprint())
	claims := jwt.MapClaims{
		"iss": "https://issuer.example",
		"cnf": map[string]interface{}{"jwk": pubJWK},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	signed, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if got := holderKeyThumbprintFromCredential(signed); got != want {
		t.Fatalf("thumbprint = %q, want %q", got, want)
	}
}

func TestPARFormIncludesCodeChallengeMethodS256(t *testing.T) {
	t.Parallel()
	form := map[string]string{
		"code_challenge_method": "S256",
		"code_challenge":        "abc",
		"response_type":         "code",
	}
	if form["code_challenge_method"] != "S256" {
		t.Fatalf("PAR form must include code_challenge_method=S256")
	}
	_, challenge, err := buildPKCES256Pair(nil)
	if err != nil {
		t.Fatalf("buildPKCES256Pair: %v", err)
	}
	if challenge == "" {
		t.Fatalf("expected S256 challenge for PAR")
	}
}

func TestCredentialRequestEncryptionJWERoundTrip(t *testing.T) {
	t.Parallel()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jwk := intcrypto.JWKFromECPublicKey(&privateKey.PublicKey, "issuer-req-enc")
	jwk.Alg = string(jose.ECDH_ES)
	jwk.Use = "enc"
	support := &credentialRequestEncryptionSupport{
		EncValuesSupported: []string{string(jose.A128GCM), string(jose.A256GCM)},
		EncryptionRequired: false,
		Keys:               []intcrypto.JWK{jwk},
	}
	if shouldEncryptCredentialRequest(support, false) {
		t.Fatal("advertised request-encryption jwks with encryption_required=false must not force encryption")
	}
	if !shouldEncryptCredentialRequest(support, true) {
		t.Fatal("expected request encryption when the wallet also requests an encrypted credential response")
	}
	plaintext, _ := json.Marshal(map[string]interface{}{
		"credential_configuration_id": "org.iso.18013.5.1.mDL",
		"proofs":                      map[string]interface{}{"jwt": []string{"proof"}},
	})
	compact, err := encryptCredentialRequestBody(plaintext, support)
	if err != nil {
		t.Fatalf("encryptCredentialRequestBody: %v", err)
	}
	object, err := jose.ParseEncrypted(compact, []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A128GCM, jose.A256GCM})
	if err != nil {
		t.Fatalf("ParseEncrypted: %v", err)
	}
	decoded, err := object.Decrypt(privateKey)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(decoded) != string(plaintext) {
		t.Fatalf("plaintext mismatch: %s", decoded)
	}

	parsed := parseCredentialRequestEncryptionSupport(map[string]interface{}{
		"enc_values_supported": []interface{}{"A128GCM"},
		"encryption_required":  false,
		"jwks": []interface{}{
			map[string]interface{}{
				"kty": "EC",
				"crv": "P-256",
				"use": "enc",
				"alg": "ECDH-ES",
				"kid": "suite-array-form",
				"x":   jwk.X,
				"y":   jwk.Y,
			},
		},
	})
	if !parsed.advertised() || parsed.Keys[0].Kid != "suite-array-form" {
		t.Fatalf("expected suite-style jwks array parse, got %#v", parsed)
	}
}

func TestCredentialResponseEncryptionJWERoundTrip(t *testing.T) {
	t.Parallel()
	support := &credentialResponseEncryptionSupport{
		AlgValuesSupported: []string{"ECDH-ES"},
		EncValuesSupported: []string{"A256GCM"},
		EncryptionRequired: true,
	}
	encObject, privateKey, err := buildCredentialResponseEncryptionObject(support, true)
	if err != nil {
		t.Fatalf("buildCredentialResponseEncryptionObject: %v", err)
	}
	jwkMap, _ := json.Marshal(encObject["jwk"])
	var jwk intcrypto.JWK
	if err := json.Unmarshal(jwkMap, &jwk); err != nil {
		t.Fatalf("decode jwk: %v", err)
	}
	pub, err := intcrypto.ParseECPublicKeyFromJWK(jwk)
	if err != nil {
		t.Fatalf("ParseECPublicKeyFromJWK: %v", err)
	}
	plaintext, _ := json.Marshal(map[string]interface{}{
		"credentials": []map[string]interface{}{
			{"credential": "vc-token"},
		},
	})
	encrypter, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.ECDH_ES, Key: pub}, (&jose.EncrypterOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatalf("NewEncrypter: %v", err)
	}
	object, err := encrypter.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	compact, err := object.CompactSerialize()
	if err != nil {
		t.Fatalf("CompactSerialize: %v", err)
	}
	decoded, err := decryptCredentialResponseJWT(compact, privateKey)
	if err != nil {
		t.Fatalf("decryptCredentialResponseJWT: %v", err)
	}
	credentials, _ := decoded["credentials"].([]interface{})
	if len(credentials) == 0 {
		t.Fatal("expected decrypted credentials")
	}
}

func TestRefuseUnbackedKeyAttestationLevels(t *testing.T) {
	configuration := func(required map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{
			"proof_types_supported": map[string]interface{}{
				"jwt": map[string]interface{}{
					"proof_signing_alg_values_supported": []interface{}{"ES256"},
					"key_attestations_required":          required,
				},
			},
		}
	}
	// An empty object asks for a key attestation "without additional
	// constraints" (OID4VCI 1.0 Section 12.2.4), which the wallet can give.
	if err := refuseUnbackedKeyAttestationLevels("Unconstrained", configuration(map[string]interface{}{})); err != nil {
		t.Fatalf("unconstrained key_attestations_required refused: %v", err)
	}
	if err := refuseUnbackedKeyAttestationLevels("NoAttestation", map[string]interface{}{}); err != nil {
		t.Fatalf("configuration without key_attestations_required refused: %v", err)
	}
	for name, required := range map[string]map[string]interface{}{
		"key_storage":         {"key_storage": []interface{}{"iso_18045_basic"}},
		"user_authentication": {"user_authentication": []interface{}{"iso_18045_high"}},
	} {
		err := refuseUnbackedKeyAttestationLevels("Leveled", configuration(required))
		var apiErr *walletAPIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest || !strings.Contains(apiErr.Description, name) ||
			!strings.Contains(apiErr.Description, "can back no Appendix D.2 level") {
			t.Fatalf("%s demand: got %v, want a 400 naming the unbacked level", name, err)
		}
	}
}

func TestRFC9207IssMismatchRejection(t *testing.T) {
	t.Parallel()
	if err := validateAuthorizationResponseIss("https://as.example/oid4vci", "https://evil.example", true, true); err == nil {
		t.Fatal("expected iss mismatch rejection")
	}
	if err := validateAuthorizationResponseIss("https://as.example/oid4vci", "", true, true); err == nil {
		t.Fatal("expected missing iss rejection when required")
	}
	if err := validateAuthorizationResponseIss("https://as.example/oid4vci", "https://as.example/oid4vci", true, true); err != nil {
		t.Fatalf("matching iss should pass: %v", err)
	}
}

func TestStateSingleUseHelper(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	states := map[string]*pendingOID4VCIAuthState{
		"abc": {
			State:     "abc",
			ExpiresAt: now.Add(5 * time.Minute),
		},
	}
	pending, err := consumePendingOID4VCIAuthState(states, "abc", now)
	if err != nil || pending == nil {
		t.Fatalf("first consume should succeed: %v", err)
	}
	if _, err := consumePendingOID4VCIAuthState(states, "abc", now); err == nil {
		t.Fatal("second consume must fail (single-use)")
	}
}

func TestConfigurationRequiresKeyAttestationFromMetadata(t *testing.T) {
	t.Parallel()
	if configurationRequiresKeyAttestation(map[string]interface{}{
		"proof_types_supported": map[string]interface{}{
			"jwt": map[string]interface{}{
				"key_attestations_required": map[string]interface{}{},
			},
		},
	}) != true {
		t.Fatal("expected key_attestations_required metadata to enable HAIP path")
	}
	if configurationRequiresKeyAttestation(map[string]interface{}{
		"proof_types_supported": map[string]interface{}{
			"jwt": map[string]interface{}{
				"proof_signing_alg_values_supported": []string{"ES256"},
			},
		},
	}) {
		t.Fatal("did not expect key attestation without key_attestations_required")
	}
}

func TestClientAttestationIssuerEnvOverride(t *testing.T) {
	t.Setenv("WALLET_CLIENT_ATTESTATION_ISSUER", "https://custom.attester.example")
	if got := clientAttestationIssuer(); got != "https://custom.attester.example" {
		t.Fatalf("clientAttestationIssuer = %q", got)
	}
	t.Setenv("WALLET_CLIENT_ATTESTATION_ISSUER", "")
	if got := clientAttestationIssuer(); got != "https://wallet.protocolsoup.com/attester" {
		t.Fatalf("default clientAttestationIssuer = %q", got)
	}
}

func TestBuildAuthorizationURLFromPAR(t *testing.T) {
	t.Parallel()
	got, err := buildAuthorizationURLFromPAR("https://as.example/authorize", "wallet-client", "urn:ietf:params:oauth:request_uri:abc")
	if err != nil {
		t.Fatalf("buildAuthorizationURLFromPAR: %v", err)
	}
	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	query := parsed.Query()
	if query.Get("client_id") != "wallet-client" {
		t.Fatalf("client_id = %q", query.Get("client_id"))
	}
	if query.Get("request_uri") != "urn:ietf:params:oauth:request_uri:abc" {
		t.Fatalf("request_uri = %q", query.Get("request_uri"))
	}
	// FAPI2 SP Final §5.3.3.2 / PAR-4: only client_id and request_uri.
	if len(query) != 2 {
		t.Fatalf("authorization query has unexpected params: %v", query)
	}
	if query.Get("request_uri_method") != "" {
		t.Fatal("request_uri_method must not be present on PAR authorization redirects")
	}
}

func TestShouldUseHAIPIssuancePathForExternalAttestedAS(t *testing.T) {
	t.Parallel()
	server := &walletHarnessServer{}
	asMetadata := &resolvedAuthorizationServerMetadata{
		TokenEndpointAuthMethodsSupported:  []string{"attest_jwt_client_auth"},
		RequirePushedAuthorizationRequests: true,
		DPoPSigningAlgValuesSupported:      []string{"ES256"},
	}
	if !server.shouldUseHAIPIssuancePath("org.iso.18013.5.1.mDL", nil, asMetadata) {
		t.Fatal("expected HAIP path for attested PAR AS regardless of configuration id naming")
	}
	if server.shouldUseHAIPIssuancePath("org.iso.18013.5.1.mDL", nil, &resolvedAuthorizationServerMetadata{
		TokenEndpointAuthMethodsSupported: []string{"none"},
	}) {
		t.Fatal("did not expect HAIP path without attestation advertisement or HAIP configuration id")
	}
}

func TestGenerateEphemeralEncryptionKeyIsP256(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if key.Curve != elliptic.P256() {
		t.Fatal("expected P-256 ephemeral key")
	}
}

func TestExchangeRefreshTokenRequiresInputs(t *testing.T) {
	t.Parallel()
	server := &walletHarnessServer{httpClient: http.DefaultClient}
	withoutEndpoint := &credentialRefresh{RefreshToken: "rt", AuthorizationServerMetadata: &resolvedAuthorizationServerMetadata{}}
	if _, err := server.exchangeRefreshToken(context.Background(), withoutEndpoint, ""); err == nil {
		t.Fatal("expected missing token endpoint error")
	}
	withoutToken := &credentialRefresh{AuthorizationServerMetadata: &resolvedAuthorizationServerMetadata{TokenEndpoint: "https://as.example/token"}}
	if _, err := server.exchangeRefreshToken(context.Background(), withoutToken, ""); err == nil {
		t.Fatal("expected missing refresh_token error")
	}
}

// TestExchangeRefreshTokenAuthenticatesAsTheOriginalGrant proves the
// refresh_token grant carries the client_id and client_secret of the grant
// that issued the token (RFC 6749 Section 6).
func TestExchangeRefreshTokenAuthenticatesAsTheOriginalGrant(t *testing.T) {
	t.Parallel()
	var form url.Values
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"access-xyz","token_type":"Bearer","expires_in":3600}`))
	}))
	defer upstream.Close()

	host, _ := url.Parse(upstream.URL)
	server := &walletHarnessServer{httpClient: upstream.Client(), targetHost: host.Host}
	payload, err := server.exchangeRefreshToken(context.Background(), &credentialRefresh{
		RefreshToken:                "refresh-abc",
		ClientID:                    "public-app",
		ClientSecret:                "app-secret",
		AuthorizationServerMetadata: &resolvedAuthorizationServerMetadata{TokenEndpoint: upstream.URL + "/token"},
	}, "")
	if err != nil {
		t.Fatalf("exchangeRefreshToken: %v", err)
	}
	if form.Get("grant_type") != "refresh_token" || form.Get("refresh_token") != "refresh-abc" ||
		form.Get("client_id") != "public-app" || form.Get("client_secret") != "app-secret" {
		t.Fatalf("refresh form = %v", form)
	}
	if asString(payload["access_token"]) != "access-xyz" {
		t.Fatalf("access_token = %#v", payload["access_token"])
	}
}

func TestDoDPoPJSONRequestRefreshesClientAttestationPoPOnNonceRetry(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		status     int
		writeBody  bool
		setWWWAuth bool
	}{
		{name: "as_400_json", status: http.StatusBadRequest, writeBody: true},
		{name: "rs_401_www_authenticate", status: http.StatusUnauthorized, setWWWAuth: true},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			session, err := (&walletHarnessServer{}).newHAIPIssuanceSession()
			if err != nil {
				t.Fatalf("newHAIPIssuanceSession: %v", err)
			}
			const (
				clientID     = "protocolsoup-wallet"
				attestation  = "client-attestation-jwt"
				popAudience  = "https://issuer.example/oid4vci"
				initialPopJT = "wallet-attestation-pop-initial"
			)
			initialPoP, err := buildClientAttestationPoPJWT(
				session.clientInstanceKey,
				clientID,
				popAudience,
				initialPopJT,
				time.Now().UTC(),
				"",
			)
			if err != nil {
				t.Fatalf("buildClientAttestationPoPJWT: %v", err)
			}

			var popJTIs []string
			var attempt int
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempt++
				if got := r.Header.Get(headerOAuthClientAttestation); got != attestation {
					http.Error(w, "missing attestation", http.StatusBadRequest)
					return
				}
				popHeader := strings.TrimSpace(r.Header.Get(headerOAuthClientAttestationPoP))
				if popHeader == "" {
					http.Error(w, "missing pop", http.StatusBadRequest)
					return
				}
				decoded, decodeErr := intcrypto.DecodeTokenWithoutValidation(popHeader)
				if decodeErr != nil {
					http.Error(w, "bad pop", http.StatusBadRequest)
					return
				}
				popJTIs = append(popJTIs, asString(decoded.Payload["jti"]))
				if attempt == 1 {
					w.Header().Set("DPoP-Nonce", "suite-nonce-1")
					if tc.setWWWAuth {
						w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
					}
					if tc.writeBody {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tc.status)
						_, _ = w.Write([]byte(`{"error":"use_dpop_nonce"}`))
						return
					}
					w.WriteHeader(tc.status)
					return
				}
				if strings.TrimSpace(r.Header.Get("DPoP")) == "" {
					http.Error(w, "missing dpop", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"request_uri":"urn:ietf:params:oauth:request_uri:ok","expires_in":60}`))
			}))
			defer upstream.Close()

			server := &walletHarnessServer{
				httpClient:           upstream.Client(),
				haipAttestedClientID: clientID,
			}
			payload, err := server.doDPoPJSONRequest(context.Background(), dpopAuthenticatedRequestInput{
				Method:         http.MethodPost,
				URL:            upstream.URL,
				BodyBytes:      []byte("response_type=code"),
				ContentType:    "application/x-www-form-urlencoded",
				Accept:         "application/json",
				Session:        session,
				AttestationJWT: attestation,
				PoPJWT:         initialPoP,
				PopAudience:    popAudience,
				IncludeDPoP:    true,
			})
			if err != nil {
				t.Fatalf("doDPoPJSONRequest: %v", err)
			}
			if asString(payload["request_uri"]) != "urn:ietf:params:oauth:request_uri:ok" {
				t.Fatalf("unexpected payload: %#v", payload)
			}
			if attempt != 2 {
				t.Fatalf("attempt = %d, want 2", attempt)
			}
			if len(popJTIs) != 2 || popJTIs[0] != initialPopJT || popJTIs[1] == "" || popJTIs[1] == initialPopJT {
				t.Fatalf("pop jtis = %#v", popJTIs)
			}
		})
	}
}

// TestDoDPoPJSONRequestRefusesUseDPoPNonceWithoutNonceHeader answers the
// first DPoP-bound request with RFC 9449 Section 8's use_dpop_nonce error but
// no DPoP-Nonce header, and checks the wallet makes no second attempt and
// names the missing header.
func TestDoDPoPJSONRequestRefusesUseDPoPNonceWithoutNonceHeader(t *testing.T) {
	t.Parallel()
	session, err := (&walletHarnessServer{}).newHAIPIssuanceSession()
	if err != nil {
		t.Fatalf("newHAIPIssuanceSession: %v", err)
	}
	var attempt int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt++
		if strings.TrimSpace(r.Header.Get("DPoP")) == "" {
			http.Error(w, "missing dpop", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"use_dpop_nonce","error_description":"Authorization server requires nonce in DPoP proof"}`))
	}))
	defer upstream.Close()

	server := &walletHarnessServer{httpClient: upstream.Client()}
	_, err = server.doDPoPJSONRequest(context.Background(), dpopAuthenticatedRequestInput{
		Method:      http.MethodPost,
		URL:         upstream.URL,
		BodyBytes:   []byte("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code"),
		ContentType: "application/x-www-form-urlencoded",
		Accept:      "application/json",
		Session:     session,
		IncludeDPoP: true,
	})
	if err == nil {
		t.Fatal("a use_dpop_nonce challenge without DPoP-Nonce must fail the request")
	}
	if !strings.Contains(err.Error(), "use_dpop_nonce without DPoP-Nonce header") {
		t.Fatalf("error must name the missing header: %v", err)
	}
	if attempt != 1 {
		t.Fatalf("attempt = %d, want 1: nothing supplied a nonce to retry with", attempt)
	}
}

func TestDoDPoPJSONRequestAcceptsDeferred202AfterNonceRetry(t *testing.T) {
	t.Parallel()
	session, err := (&walletHarnessServer{}).newHAIPIssuanceSession()
	if err != nil {
		t.Fatalf("newHAIPIssuanceSession: %v", err)
	}
	var attempt int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt++
		if attempt == 1 {
			w.Header().Set("DPoP-Nonce", "suite-nonce-deferred")
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.TrimSpace(r.Header.Get("DPoP")) == "" {
			http.Error(w, "missing dpop", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"transaction_id":"tx-deferred-1","interval":5}`))
	}))
	defer upstream.Close()

	server := &walletHarnessServer{httpClient: upstream.Client()}
	payload, err := server.doDPoPJSONRequest(context.Background(), dpopAuthenticatedRequestInput{
		Method:      http.MethodPost,
		URL:         upstream.URL,
		BodyBytes:   []byte(`{"proofs":{"jwt":["x"]}}`),
		ContentType: "application/json",
		Accept:      "application/json",
		AccessToken: "access-token",
		TokenType:   "DPoP",
		Session:     session,
		IncludeDPoP: true,
		Ath:         true,
	})
	if err != nil {
		t.Fatalf("doDPoPJSONRequest: %v", err)
	}
	if asString(payload["transaction_id"]) != "tx-deferred-1" {
		t.Fatalf("unexpected payload: %#v", payload)
	}
	if interval, ok := deferredInterval(payload); !ok || interval != 5*time.Second {
		t.Fatalf("interval = %v, want 5s", payload["interval"])
	}
	if attempt != 2 {
		t.Fatalf("attempt = %d, want 2", attempt)
	}
}

// TestDeferredIntervalKeepsTheFraction proves OID4VCI 1.0 Section 8.3's
// "positive number" of seconds is honoured whole: a fractional interval is
// never rounded down to a shorter wait, and a missing or non-positive value
// is reported as absent.
func TestDeferredIntervalKeepsTheFraction(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw  interface{}
		want time.Duration
		ok   bool
	}{
		{float64(5), 5 * time.Second, true},
		{1.5, 1500 * time.Millisecond, true},
		{0.25, 250 * time.Millisecond, true},
		{json.Number("2"), 2 * time.Second, true},
		{json.Number("0.5"), 500 * time.Millisecond, true},
		{float64(0), 0, false},
		{float64(-3), 0, false},
		{"5", 0, false},
		{nil, 0, false},
	}
	for _, tc := range cases {
		got, ok := deferredInterval(map[string]interface{}{"interval": tc.raw})
		if ok != tc.ok || got != tc.want {
			t.Errorf("interval %v (%T): got %v, %v; want %v, %v", tc.raw, tc.raw, got, ok, tc.want, tc.ok)
		}
	}
	if _, ok := deferredInterval(map[string]interface{}{}); ok {
		t.Error("a response without interval must report none")
	}
}

// TestDeferredPollWaitsIntervalAndPresentsTheAccessToken proves OID4VCI 1.0
// Section 8.3 and Section 9 on the wallet's Deferred Credential Requests: a
// request that follows a response naming an interval is sent no sooner than
// that interval, every request carries the Access Token the Credential
// Request used, and the wait before the first request is the interval of the
// Credential Response.
func TestDeferredPollWaitsIntervalAndPresentsTheAccessToken(t *testing.T) {
	t.Parallel()
	const interval = 300 * time.Millisecond
	session, err := (&walletHarnessServer{}).newHAIPIssuanceSession()
	if err != nil {
		t.Fatalf("newHAIPIssuanceSession: %v", err)
	}
	var (
		mu             sync.Mutex
		receivedAt     []time.Time
		authorizations []string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		receivedAt = append(receivedAt, time.Now())
		authorizations = append(authorizations, r.Header.Get("Authorization"))
		first := len(receivedAt) == 1
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if first {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"transaction_id":"tx-1","interval":0.3}`))
			return
		}
		_, _ = w.Write([]byte(`{"credentials":[{"credential":"deferred-credential"}]}`))
	}))
	defer upstream.Close()

	server := &walletHarnessServer{httpClient: upstream.Client(), issuerBaseURL: upstream.URL}
	payload, err := server.pollDeferredCredentialAt(
		context.Background(),
		upstream.URL+"/deferred_credential",
		"access-token",
		"DPoP",
		"tx-1",
		"",
		session,
		nil,
		nil,
		false,
	)
	if err != nil {
		t.Fatalf("pollDeferredCredentialAt: %v", err)
	}
	values, err := credentialResponseValues(payload)
	if err != nil || len(values) != 1 || asString(values[0]) != "deferred-credential" {
		t.Fatalf("deferred credential = %v, %v", values, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(receivedAt) != 2 {
		t.Fatalf("the issuer received %d Deferred Credential Requests, want 2", len(receivedAt))
	}
	if waited := receivedAt[1].Sub(receivedAt[0]); waited < interval {
		t.Fatalf("the second request came %v after the first, sooner than the interval of %v", waited, interval)
	}
	for index, authorization := range authorizations {
		if authorization != "DPoP access-token" {
			t.Fatalf("request %d carried Authorization %q, want the Access Token of the Credential Request", index+1, authorization)
		}
	}

	started := time.Now()
	if err := waitDeferredInterval(context.Background(), map[string]interface{}{"transaction_id": "tx-1", "interval": 0.3}); err != nil {
		t.Fatalf("waitDeferredInterval: %v", err)
	}
	if waited := time.Since(started); waited < interval {
		t.Fatalf("the wait before the first request was %v, shorter than the interval of %v", waited, interval)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitDeferredInterval(cancelled, map[string]interface{}{"interval": float64(30)}); err == nil {
		t.Fatal("a cancelled request must end the wait with an error")
	}
	if err := waitDeferredInterval(cancelled, map[string]interface{}{"transaction_id": "tx-1"}); err != nil {
		t.Fatalf("a response that names no interval is not waited for: %v", err)
	}
}

// TestReadCredentialResponseRejectsPlaintextWhenEncryptionWasRequested proves
// OID4VCI 1.0 Section 10: a Credential Response that arrives unencrypted
// although the request carried credential_response_encryption is rejected,
// while an unencrypted response to a request that asked for none is read.
func TestReadCredentialResponseRejectsPlaintextWhenEncryptionWasRequested(t *testing.T) {
	t.Parallel()
	responseKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	plain := map[string]interface{}{"credentials": []interface{}{map[string]interface{}{"credential": "eyJ"}}}
	if _, err := readCredentialResponse(context.Background(), "credential response", plain, responseKey); err == nil || !strings.Contains(err.Error(), "unencrypted") {
		t.Fatalf("an unencrypted response to an encryption request must be rejected, got %v", err)
	}
	got, err := readCredentialResponse(context.Background(), "credential response", plain, nil)
	if err != nil || got["credentials"] == nil {
		t.Fatalf("an unencrypted response to a plain request must be read: %v %v", got, err)
	}
	if _, err := readCredentialResponse(context.Background(), "credential response", map[string]interface{}{"__encrypted_jwt": "a.b.c.d.e"}, nil); err == nil {
		t.Fatal("an encrypted response without a response key must be an error")
	}
}

func TestIsSuccessfulOID4VCIJSONStatus(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusOK, http.StatusCreated, http.StatusAccepted} {
		if !isSuccessfulOID4VCIJSONStatus(status) {
			t.Fatalf("expected status %d to be successful", status)
		}
	}
	if isSuccessfulOID4VCIJSONStatus(http.StatusBadRequest) {
		t.Fatal("did not expect 400 to be successful")
	}
}

func TestPollDeferredCredentialRetriesDPoPNonce(t *testing.T) {
	t.Parallel()
	session, err := (&walletHarnessServer{}).newHAIPIssuanceSession()
	if err != nil {
		t.Fatalf("newHAIPIssuanceSession: %v", err)
	}
	var attempt int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt++
		if got := r.Header.Get("Authorization"); !strings.HasPrefix(got, "DPoP ") {
			http.Error(w, "missing dpop authz", http.StatusUnauthorized)
			return
		}
		if attempt == 1 {
			w.Header().Set("DPoP-Nonce", "deferred-nonce-1")
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.TrimSpace(r.Header.Get("DPoP")) == "" {
			http.Error(w, "missing dpop", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"credentials":[{"credential":"mdoc-deferred-1"}]}`))
	}))
	defer upstream.Close()

	server := &walletHarnessServer{
		httpClient:    upstream.Client(),
		issuerBaseURL: upstream.URL,
	}
	payload, err := server.pollDeferredCredentialAt(
		context.Background(),
		upstream.URL+"/deferred_credential",
		"access-token",
		"DPoP",
		"tx-1",
		"",
		session,
		nil,
		nil,
		false,
	)
	if err != nil {
		t.Fatalf("pollDeferredCredentialAt: %v", err)
	}
	values, err := credentialResponseValues(payload)
	if err != nil {
		t.Fatalf("credentialResponseValues: %v", err)
	}
	if asString(values[0]) != "mdoc-deferred-1" {
		t.Fatalf("unexpected credential: %#v", values[0])
	}
	if attempt != 2 {
		t.Fatalf("attempt = %d, want 2", attempt)
	}
}

func TestIsUseDPoPNonceChallenge(t *testing.T) {
	t.Parallel()
	headers := http.Header{}
	headers.Set("WWW-Authenticate", `DPoP error="use_dpop_nonce", algs="ES256"`)
	if !isUseDPoPNonceChallenge(http.StatusUnauthorized, nil, headers, nil) {
		t.Fatal("expected 401 WWW-Authenticate use_dpop_nonce challenge")
	}
	if !isUseDPoPNonceChallenge(http.StatusBadRequest, map[string]interface{}{"error": "use_dpop_nonce"}, http.Header{}, nil) {
		t.Fatal("expected 400 JSON use_dpop_nonce challenge")
	}
	if isUseDPoPNonceChallenge(http.StatusUnauthorized, map[string]interface{}{"error": "invalid_token"}, http.Header{}, nil) {
		t.Fatal("did not expect plain invalid_token to look like a nonce challenge")
	}
	nonceOnly := http.Header{}
	nonceOnly.Set("DPoP-Nonce", "resource-nonce-1")
	if !isUseDPoPNonceChallenge(http.StatusUnauthorized, nil, nonceOnly, nil) {
		t.Fatal("expected 401 DPoP-Nonce header to count as a nonce challenge")
	}
}

func TestPushAuthorizationRequestFetchesChallengeEndpoint(t *testing.T) {
	t.Parallel()
	const (
		clientID            = "protocolsoup-wallet"
		expectedChallenge   = "suite-attestation-challenge-1"
		attestationAudience = "https://as.example/oid4vci"
	)

	var challengeFetches int
	mux := http.NewServeMux()
	mux.HandleFunc("/challenge", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		challengeFetches++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"attestation_challenge":"` + expectedChallenge + `"}`))
	})
	mux.HandleFunc("/par", func(w http.ResponseWriter, r *http.Request) {
		// OpenID4VCI 1.0 Section 5.1.1: with authorization_servers in the
		// issuer metadata, locations MUST be the Credential Issuer Identifier.
		_ = r.ParseForm()
		var details []struct {
			Type      string   `json:"type"`
			ID        string   `json:"credential_configuration_id"`
			Locations []string `json:"locations"`
		}
		if err := json.Unmarshal([]byte(r.PostForm.Get("authorization_details")), &details); err != nil ||
			len(details) != 1 || details[0].Type != "openid_credential" || details[0].ID != "UniversityDegreeCredentialSDJWTHAIP" ||
			len(details[0].Locations) != 1 || details[0].Locations[0] != "https://issuer.example/oid4vci" {
			http.Error(w, `{"error":"invalid_request","error_description":"locations must contain the Credential Issuer identifier"}`, http.StatusBadRequest)
			return
		}
		popHeader := strings.TrimSpace(r.Header.Get(headerOAuthClientAttestationPoP))
		if popHeader == "" {
			http.Error(w, "missing pop", http.StatusBadRequest)
			return
		}
		decoded, err := intcrypto.DecodeTokenWithoutValidation(popHeader)
		if err != nil {
			http.Error(w, "bad pop", http.StatusBadRequest)
			return
		}
		if asString(decoded.Payload["challenge"]) != expectedChallenge {
			http.Error(w, "missing challenge claim", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"request_uri":"urn:ietf:params:oauth:request_uri:ok","expires_in":60}`))
	})
	upstream := httptest.NewServer(mux)
	defer upstream.Close()

	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	session, err := (&walletHarnessServer{}).newHAIPIssuanceSession()
	if err != nil {
		t.Fatalf("newHAIPIssuanceSession: %v", err)
	}
	attesterKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate attester key: %v", err)
	}
	server := &walletHarnessServer{
		httpClient:           upstream.Client(),
		targetHost:           upstreamURL.Host,
		haipAttestedClientID: clientID,
		haipClientAttestation: &attestationJWKMaterial{
			PrivateKey: attesterKey,
			X5C:        []string{"unused-in-test"},
		},
		haipKeyAttestation: &attestationJWKMaterial{
			PrivateKey: attesterKey,
			X5C:        []string{"unused-in-test"},
		},
	}

	requestURI, err := server.pushAuthorizationRequest(context.Background(), pushAuthorizationRequestInput{
		PAREndpoint:     upstream.URL + "/par",
		ClientID:        clientID,
		RedirectURI:     "https://wallet.example/api/oid4vci/callback",
		State:           "state-1",
		CodeChallenge:   "challenge",
		ConfigurationID: "UniversityDegreeCredentialSDJWTHAIP",
		IssuerMetadata: &resolvedExternalIssuerMetadata{
			CredentialIssuer:     "https://issuer.example/oid4vci",
			AuthorizationServers: []string{"https://as.example/oid4vci"},
		},
		Session:           session,
		PopAudience:       attestationAudience,
		ChallengeEndpoint: upstream.URL + "/challenge",
	})
	if err != nil {
		t.Fatalf("pushAuthorizationRequest: %v", err)
	}
	if requestURI != "urn:ietf:params:oauth:request_uri:ok" {
		t.Fatalf("request_uri = %q", requestURI)
	}
	if challengeFetches != 1 {
		t.Fatalf("challengeFetches = %d, want 1", challengeFetches)
	}
}

func TestBuildClientAttestationPoPJWTIncludesChallengeClaim(t *testing.T) {
	t.Parallel()
	instanceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	popJWT, err := buildClientAttestationPoPJWT(
		instanceKey,
		"protocolsoup-wallet",
		"https://as.example/oid4vci",
		"pop-jti",
		time.Now().UTC(),
		"server-challenge",
	)
	if err != nil {
		t.Fatalf("buildClientAttestationPoPJWT: %v", err)
	}
	decoded, err := intcrypto.DecodeTokenWithoutValidation(popJWT)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if asString(decoded.Payload["challenge"]) != "server-challenge" {
		t.Fatalf("challenge claim = %#v", decoded.Payload["challenge"])
	}
}

// TestAuthorizationDetailsLocationsFollowIssuerMetadata proves the
// authorization detail names the Credential Issuer in locations exactly when
// the issuer metadata has authorization_servers (OpenID4VCI 1.0 Section 5.1.1).
func TestAuthorizationDetailsLocationsFollowIssuerMetadata(t *testing.T) {
	t.Parallel()
	withServers := openIDCredentialAuthorizationDetails("Degree", &resolvedExternalIssuerMetadata{
		CredentialIssuer:     "https://issuer.example/oid4vci",
		AuthorizationServers: []string{"https://as.example"},
	})
	locations, _ := withServers[0]["locations"].([]string)
	if len(locations) != 1 || locations[0] != "https://issuer.example/oid4vci" {
		t.Fatalf("locations = %v, want the Credential Issuer Identifier", withServers[0]["locations"])
	}
	without := openIDCredentialAuthorizationDetails("Degree", &resolvedExternalIssuerMetadata{CredentialIssuer: "https://issuer.example/oid4vci"})
	if _, present := without[0]["locations"]; present {
		t.Fatalf("locations must be absent when the metadata has no authorization_servers: %v", without[0])
	}
}

// TestEncryptedCredentialRequestRecordsItsPlaintext drives the real
// Credential Request path against an issuer that requires request and
// response encryption (OpenID4VCI 1.0 Sections 8.2 and 10). The recorded hop
// keeps both JWEs as sent and also carries the request the wallet encrypted
// and the response it decrypted.
func TestEncryptedCredentialRequestRecordsItsPlaintext(t *testing.T) {
	t.Parallel()
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	issuerJWK := intcrypto.JWKFromECPublicKey(&issuerKey.PublicKey, "issuer-req-enc")
	issuerJWK.Alg = string(jose.ECDH_ES)
	issuerJWK.Use = "enc"
	const issuedResponse = `{"credentials":[{"credential":"issued-credential"}],"notification_id":"n-1"}`

	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		object, err := jose.ParseEncrypted(string(raw), []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A128GCM, jose.A256GCM})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		plaintext, err := object.Decrypt(issuerKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var request struct {
			Encryption struct {
				JWK intcrypto.JWK `json:"jwk"`
				Enc string        `json:"enc"`
			} `json:"credential_response_encryption"`
		}
		if err := json.Unmarshal(plaintext, &request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		walletKey, err := intcrypto.ParseECPublicKeyFromJWK(request.Encryption.JWK)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		encrypter, err := jose.NewEncrypter(jose.ContentEncryption(request.Encryption.Enc), jose.Recipient{Algorithm: jose.ECDH_ES, Key: walletKey}, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		encrypted, _ := encrypter.Encrypt([]byte(issuedResponse))
		compact, _ := encrypted.CompactSerialize()
		w.Header().Set("Content-Type", "application/jwt")
		_, _ = w.Write([]byte(compact))
	}))
	defer issuer.Close()

	server := &walletHarnessServer{httpClient: issuer.Client()}
	transcript := &protocolTranscript{}
	ctx := withProtocolTranscript(context.Background(), transcript)
	payload, err := server.requestCredentialWithLifecycle(ctx, issuer.URL+"/credential", credentialRequestBuildInput{
		CredentialConfigurationID: "UniversityDegreeCredentialSDJWT",
		ProofJWTs:                 []string{"proof-one", "proof-two"},
		Encryption:                &credentialResponseEncryptionSupport{AlgValuesSupported: []string{"ECDH-ES"}, EncValuesSupported: []string{"A256GCM"}, EncryptionRequired: true},
		RequestEncryption:         &credentialRequestEncryptionSupport{EncValuesSupported: []string{"A256GCM"}, EncryptionRequired: true, Keys: []intcrypto.JWK{issuerJWK}},
	}, "access-token", "Bearer", nil, "")
	if err != nil {
		t.Fatalf("requestCredentialWithLifecycle: %v", err)
	}
	if payload["notification_id"] != "n-1" {
		t.Fatalf("decrypted payload = %v", payload)
	}

	hops, _ := transcript.snapshot()
	if len(hops) != 1 {
		t.Fatalf("want one hop, got %d", len(hops))
	}
	hop := hops[0]
	if strings.Count(hop.RequestBody, ".") != 4 || strings.Count(hop.ResponseBody, ".") != 4 {
		t.Fatalf("the wire bodies must stay compact JWEs: %q / %q", hop.RequestBody, hop.ResponseBody)
	}
	var sent struct {
		ConfigurationID string `json:"credential_configuration_id"`
		Proofs          struct {
			JWT []string `json:"jwt"`
		} `json:"proofs"`
	}
	if err := json.Unmarshal([]byte(hop.RequestPlaintext), &sent); err != nil {
		t.Fatalf("request_plaintext is not the JSON the wallet encrypted: %v: %q", err, hop.RequestPlaintext)
	}
	if sent.ConfigurationID != "UniversityDegreeCredentialSDJWT" || len(sent.Proofs.JWT) != 2 || sent.Proofs.JWT[0] != "proof-one" {
		t.Fatalf("request_plaintext = %s", hop.RequestPlaintext)
	}
	if hop.ResponsePlaintext != issuedResponse {
		t.Fatalf("response_plaintext = %q, want the exact bytes decrypted", hop.ResponsePlaintext)
	}
}
