package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/outbound"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	"github.com/golang-jwt/jwt/v5"
)

func TestHealthReportsDeployedCommit(t *testing.T) {
	t.Setenv("BUILD_COMMIT", "0123456789abcdef")
	request := httptest.NewRequest(http.MethodGet, "/health", nil)
	response := httptest.NewRecorder()
	(&walletHarnessServer{}).handleHealth(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", response.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	if payload["commit"] != "0123456789abcdef" {
		t.Fatalf("health commit = %q", payload["commit"])
	}
}

func TestResolveWalletScopeKeyPrecedence(t *testing.T) {
	server := &walletHarnessServer{strictIsolation: true}

	scope, err := server.resolveWalletScopeKey(walletSubmitRequest{
		LookingGlassSessionID: "lg-123",
		RequestID:             "req-ignored",
	})
	if err != nil {
		t.Fatalf("resolveWalletScopeKey with looking glass session: %v", err)
	}
	if scope != "lg:lg-123" {
		t.Fatalf("unexpected scope %q", scope)
	}

	scope, err = server.resolveWalletScopeKey(walletSubmitRequest{
		RequestID: "req-123",
	})
	if err != nil {
		t.Fatalf("resolveWalletScopeKey with request id: %v", err)
	}
	if scope != "req:req-123" {
		t.Fatalf("unexpected scope %q", scope)
	}
}

func TestCredentialResponseValuesRequireFinalCredentialsArray(t *testing.T) {
	values, err := credentialResponseValues(map[string]interface{}{
		"credentials": []interface{}{
			map[string]interface{}{"credential": "signed-credential"},
		},
	})
	if err != nil {
		t.Fatalf("credentialResponseValues returned error: %v", err)
	}
	if len(values) != 1 || values[0] != "signed-credential" {
		t.Fatalf("credentialResponseValues = %v, want [signed-credential]", values)
	}
	if _, err := credentialResponseValues(map[string]interface{}{
		"credential": "removed-draft-shape",
	}); err == nil {
		t.Fatal("expected singular credential response shape to be rejected")
	}
}

func TestNotifyCredentialAcceptedUsesNotificationBinding(t *testing.T) {
	var gotAuthorization string
	var gotPayload map[string]string
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthorization = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotPayload); err != nil {
			t.Fatalf("decode notification: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer issuer.Close()

	server := &walletHarnessServer{httpClient: issuer.Client(), issuerBaseURL: issuer.URL}
	err := server.notifyCredentialAccepted(context.Background(), &issuedWalletCredential{
		NotificationID:  "notification-1",
		NotificationURL: issuer.URL,
		AccessToken:     "access-1",
		TokenType:       "Bearer",
	}, "session-1")
	if err != nil {
		t.Fatalf("notifyCredentialAccepted returned error: %v", err)
	}
	if gotAuthorization != "Bearer access-1" {
		t.Fatalf("Authorization = %q, want Bearer access-1", gotAuthorization)
	}
	if gotPayload["notification_id"] != "notification-1" ||
		gotPayload["event"] != "credential_accepted" {
		t.Fatalf("unexpected notification payload: %#v", gotPayload)
	}
}

func TestNotifyCredentialAcceptedUsesDPoPWhenTokenBound(t *testing.T) {
	session, err := (&walletHarnessServer{}).newHAIPIssuanceSession()
	if err != nil {
		t.Fatalf("newHAIPIssuanceSession: %v", err)
	}
	accessToken := "dpop-access-token"
	var gotAuthorization string
	var gotDPoP string
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthorization = r.Header.Get("Authorization")
		gotDPoP = r.Header.Get("DPoP")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer issuer.Close()

	server := &walletHarnessServer{httpClient: issuer.Client(), issuerBaseURL: issuer.URL}
	err = server.notifyCredentialAccepted(context.Background(), &issuedWalletCredential{
		NotificationID:  "notification-1",
		NotificationURL: issuer.URL,
		AccessToken:     accessToken,
		TokenType:       "DPoP",
		HAIPDPoPSession: session,
	}, "session-1")
	if err != nil {
		t.Fatalf("notifyCredentialAccepted returned error: %v", err)
	}
	if gotAuthorization != "DPoP "+accessToken {
		t.Fatalf("Authorization = %q, want DPoP %s", gotAuthorization, accessToken)
	}
	if strings.TrimSpace(gotDPoP) == "" {
		t.Fatal("expected DPoP proof header")
	}
	decoded, err := intcrypto.DecodeTokenWithoutValidation(gotDPoP)
	if err != nil {
		t.Fatalf("decode dpop proof: %v", err)
	}
	if asString(decoded.Payload["htm"]) != "POST" {
		t.Fatalf("dpop htm = %q", decoded.Payload["htm"])
	}
	if asString(decoded.Payload["htu"]) != issuer.URL {
		t.Fatalf("dpop htu = %q, want %s", decoded.Payload["htu"], issuer.URL)
	}
	expectedATH := computeAccessTokenHash(accessToken)
	if asString(decoded.Payload["ath"]) != expectedATH {
		t.Fatalf("dpop ath = %q, want %s", decoded.Payload["ath"], expectedATH)
	}
}

func TestNotifyCredentialAcceptedRetriesDPoPNonce(t *testing.T) {
	session, err := (&walletHarnessServer{}).newHAIPIssuanceSession()
	if err != nil {
		t.Fatalf("newHAIPIssuanceSession: %v", err)
	}
	var attempt int
	var gotNonce string
	var sawInteractionID bool
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt++
		if strings.TrimSpace(r.Header.Get("x-fapi-interaction-id")) != "" {
			sawInteractionID = true
		}
		if attempt == 1 {
			w.Header().Set("DPoP-Nonce", "notification-nonce-1")
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("DPoP") == "" {
			http.Error(w, "missing dpop", http.StatusBadRequest)
			return
		}
		gotNonce = r.Header.Get("DPoP")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer issuer.Close()
	host, _ := url.Parse(issuer.URL)
	server := &walletHarnessServer{
		httpClient:    issuer.Client(),
		targetHost:    host.Host,
		allowExternal: true,
		issuerBaseURL: issuer.URL,
	}
	err = server.notifyCredentialAccepted(context.Background(), &issuedWalletCredential{
		NotificationID:  "notification-1",
		NotificationURL: issuer.URL + "/notification",
		AccessToken:     "dpop-access-token",
		TokenType:       "DPoP",
		HAIPDPoPSession: session,
	}, "")
	if err != nil {
		t.Fatalf("notifyCredentialAccepted: %v", err)
	}
	if attempt != 2 {
		t.Fatalf("attempt = %d, want 2", attempt)
	}
	if strings.TrimSpace(gotNonce) == "" {
		t.Fatal("expected DPoP proof on retry")
	}
	if !sawInteractionID {
		t.Fatal("expected x-fapi-interaction-id on notification")
	}
}

func TestResolveWalletScopeKeyStrictIsolation(t *testing.T) {
	strictServer := &walletHarnessServer{strictIsolation: true}
	if _, err := strictServer.resolveWalletScopeKey(walletSubmitRequest{}); err == nil {
		t.Fatalf("expected strict isolation to reject empty scope key")
	}

	legacyServer := &walletHarnessServer{strictIsolation: false}
	scope, err := legacyServer.resolveWalletScopeKey(walletSubmitRequest{})
	if err != nil {
		t.Fatalf("expected legacy fallback scope without error, got %v", err)
	}
	if scope != "legacy:shared" {
		t.Fatalf("unexpected legacy scope %q", scope)
	}
}

func TestBuildOID4VCIOfferRequestDoesNotDeriveUserIDFromHolderDID(t *testing.T) {
	body := buildOID4VCIOfferRequest(" UniversityDegreeCredential ")
	if _, exists := body["wallet_user_id"]; exists {
		t.Fatal("offer request must not treat the holder DID as an identity-provider user ID")
	}
	configurationIDs, ok := body["credential_configuration_ids"].([]string)
	if !ok || len(configurationIDs) != 1 || configurationIDs[0] != "UniversityDegreeCredential" {
		t.Fatalf("credential_configuration_ids = %#v", body["credential_configuration_ids"])
	}
}

func TestCreateCredentialProofJWTUsesFinalAnonymousProofShape(t *testing.T) {
	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("create wallet keyset: %v", err)
	}
	wallet := &walletMaterial{
		Subject:          "did:key:z6MkrandomHolderKey",
		KeySet:           keySet,
		SigningAlgorithm: "ES256",
	}
	server := &walletHarnessServer{issuerBaseURL: "https://issuer.example"}

	proof, err := server.createCredentialProofJWT(
		wallet,
		"test-c-nonce",
		"https://issuer.example/oid4vci",
		[]string{"jwk"},
	)
	if err != nil {
		t.Fatalf("createCredentialProofJWT: %v", err)
	}
	parsed, _, err := jwt.NewParser().ParseUnverified(proof, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("parse proof JWT: %v", err)
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		t.Fatalf("proof claims type = %T", parsed.Claims)
	}
	if _, exists := claims["iss"]; exists {
		t.Fatal("anonymous pre-authorized proof must omit iss")
	}
	if _, exists := claims["sub"]; exists {
		t.Fatal("OID4VCI Final proof must not use a sub claim for key binding")
	}
	if _, exists := parsed.Header["jwk"]; !exists {
		t.Fatal("proof JOSE header must carry jwk")
	}
	if _, exists := parsed.Header["kid"]; exists {
		t.Fatal("proof JOSE header must not carry kid when it carries jwk")
	}
	if _, exists := claims["cnf"]; exists {
		t.Fatal("proof key must not be carried in payload cnf")
	}
}

func TestSignWalletJWTOmitsKidForKeyBindingJWT(t *testing.T) {
	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("create wallet keyset: %v", err)
	}
	wallet := &walletMaterial{
		KeySet:           keySet,
		SigningAlgorithm: "ES256",
	}
	signed, err := walletSignToken(wallet, jwt.MapClaims{
		"aud":   "https://verifier.example",
		"nonce": "n",
		"iat":   time.Now().UTC().Unix(),
	}, map[string]interface{}{"typ": "kb+jwt"})
	if err != nil {
		t.Fatalf("walletSignToken: %v", err)
	}
	parsed, _, err := jwt.NewParser().ParseUnverified(signed, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("parse kb-jwt: %v", err)
	}
	if parsed.Header["typ"] != "kb+jwt" {
		t.Fatalf("typ = %#v, want kb+jwt", parsed.Header["typ"])
	}
	if _, exists := parsed.Header["kid"]; exists {
		t.Fatal("kb+jwt JOSE header must not carry kid (SD-JWT §4.3)")
	}
}

func TestSelectWalletSigningAlgorithmUsesCredentialMetadataAlgorithm(t *testing.T) {
	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("create wallet keyset: %v", err)
	}
	wallet := &walletMaterial{KeySet: keySet, SigningAlgorithm: "ES256"}
	configuration := map[string]interface{}{
		"proof_types_supported": map[string]interface{}{
			"jwt": map[string]interface{}{
				"proof_signing_alg_values_supported": []interface{}{"RS256"},
			},
		},
	}

	algorithm := preferredCredentialProofSigningAlgorithm(configuration)
	if algorithm != "RS256" {
		t.Fatalf("preferredCredentialProofSigningAlgorithm() = %q, want RS256", algorithm)
	}
	if err := selectWalletSigningAlgorithm(wallet, algorithm); err != nil {
		t.Fatalf("selectWalletSigningAlgorithm: %v", err)
	}
	if wallet.SigningAlgorithm != "RS256" {
		t.Fatalf("wallet SigningAlgorithm = %q, want RS256", wallet.SigningAlgorithm)
	}

	both := map[string]interface{}{
		"proof_types_supported": map[string]interface{}{
			"jwt": map[string]interface{}{
				"proof_signing_alg_values_supported": []string{"RS256", "ES256"},
			},
		},
	}
	if got := preferredCredentialProofSigningAlgorithm(both); got != "ES256" {
		t.Fatalf("preferredCredentialProofSigningAlgorithm(RS256+ES256) = %q, want ES256", got)
	}
}

// TestCredentialProofNamesItsKeyAsTheIssuerBinds covers OID4VCI 1.0 Appendix
// F.1 against cryptographic_binding_methods_supported (Section 12.2.4). For a
// configuration bound to a DID the proof's kid "refers to a DID URL which
// identifies a particular key in the DID Document that the Credential is to
// be bound to", and jwk "MUST NOT be present if kid or x5c is present".
func TestCredentialProofNamesItsKeyAsTheIssuerBinds(t *testing.T) {
	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("create wallet keyset: %v", err)
	}
	didKey, err := vc.DIDKeyFromECPublicKey(keySet.ECPublicKey())
	if err != nil {
		t.Fatalf("derive did:key: %v", err)
	}
	publicJWK, _ := keySet.GetJWKByID(keySet.ECKeyID())
	didJWK, err := vc.DIDJWKFromJSON(publicJWK)
	if err != nil {
		t.Fatalf("derive did:jwk: %v", err)
	}
	server := &walletHarnessServer{issuerBaseURL: "https://issuer.example"}
	proofHeader := func(t *testing.T, wallet *walletMaterial, bindingMethods []string) map[string]interface{} {
		t.Helper()
		proof, err := server.createCredentialProofJWT(wallet, "test-c-nonce", "https://issuer.example/oid4vci", bindingMethods)
		if err != nil {
			t.Fatalf("createCredentialProofJWT: %v", err)
		}
		// The proof verifies under the wallet's active key whichever way
		// the header names it.
		parsed, err := jwt.Parse(proof, func(*jwt.Token) (interface{}, error) { return keySet.ECPublicKey(), nil })
		if err != nil || !parsed.Valid {
			t.Fatalf("proof does not verify under the wallet key: %v", err)
		}
		return parsed.Header
	}
	didKeyWallet := &walletMaterial{Subject: didKey, KeySet: keySet, SigningAlgorithm: "ES256"}

	for name, testCase := range map[string]struct {
		wallet         *walletMaterial
		bindingMethods []string
		wantKID        string
	}{
		"the wallet's own DID when the Issuer lists its method": {
			wallet:         didKeyWallet,
			bindingMethods: []string{"did:jwk", "did:key"},
			wantKID:        vc.DefaultVerificationMethodID(didKey),
		},
		"a did:jwk of the key when the Issuer lists only did:jwk": {
			wallet:         didKeyWallet,
			bindingMethods: []string{"did:jwk"},
			wantKID:        vc.DefaultVerificationMethodID(didJWK),
		},
		"a did:key of the key when the wallet's DID is of another method": {
			wallet:         &walletMaterial{Subject: "did:web:wallet.example", KeySet: keySet, SigningAlgorithm: "ES256"},
			bindingMethods: []string{"did:key"},
			wantKID:        vc.DefaultVerificationMethodID(didKey),
		},
	} {
		t.Run(name, func(t *testing.T) {
			header := proofHeader(t, testCase.wallet, testCase.bindingMethods)
			if _, embedsKey := header["jwk"]; embedsKey {
				t.Fatal("a proof bound to a DID must not carry jwk")
			}
			if got := asString(header["kid"]); got != testCase.wantKID {
				t.Fatalf("kid = %q, want %q", got, testCase.wantKID)
			}
			resolved, err := vc.RetrieveVerificationMethodJWK(asString(header["kid"]), "authentication", nil)
			if err != nil || resolved.Thumbprint() != publicJWK.Thumbprint() {
				t.Fatalf("kid does not resolve to the wallet key: %v", err)
			}
		})
	}

	// A wallet DID that holds a key other than the active one is not used.
	otherKeySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("create second keyset: %v", err)
	}
	otherDIDKey, err := vc.DIDKeyFromECPublicKey(otherKeySet.ECPublicKey())
	if err != nil {
		t.Fatalf("derive did:key: %v", err)
	}
	header := proofHeader(t, &walletMaterial{Subject: otherDIDKey, KeySet: keySet, SigningAlgorithm: "ES256"}, []string{"did:key", "did:jwk"})
	if got := asString(header["kid"]); got != vc.DefaultVerificationMethodID(didKey) {
		t.Fatalf("kid = %q, want the did:key of the active key %q", got, vc.DefaultVerificationMethodID(didKey))
	}

	for name, bindingMethods := range map[string][]string{
		"jwk listed":           {"did:jwk", "jwk"},
		"no DID method listed": {"cose_key"},
		"no binding methods":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			header := proofHeader(t, didKeyWallet, bindingMethods)
			if _, embedsKey := header["jwk"]; !embedsKey {
				t.Fatal("proof JOSE header must carry jwk")
			}
			if _, hasKID := header["kid"]; hasKID {
				t.Fatal("proof JOSE header must not combine kid with jwk")
			}
		})
	}

	if _, err := server.createCredentialProofJWT(didKeyWallet, "test-c-nonce", "https://issuer.example/oid4vci", []string{"did:web"}); err == nil {
		t.Fatal("a DID method the wallet cannot name its key in must be refused")
	}

	// A batch proof key is named the same way.
	batchKey, err := newBatchProofKey("ES256")
	if err != nil {
		t.Fatalf("newBatchProofKey: %v", err)
	}
	batchProof, err := createBatchProofJWT(batchKey, "c-nonce", "https://issuer.example/oid4vci", []string{"did:jwk", "did:key"})
	if err != nil {
		t.Fatalf("batch proof: %v", err)
	}
	decoded, err := intcrypto.DecodeTokenWithoutValidation(batchProof)
	if err != nil {
		t.Fatalf("decode batch proof: %v", err)
	}
	if _, embedsKey := decoded.Header["jwk"]; embedsKey || !strings.HasPrefix(asString(decoded.Header["kid"]), "did:jwk:") {
		t.Fatalf("batch proof header = %v, want a did:jwk DID URL in kid and no jwk", decoded.Header)
	}
}

// TestCreateBatchProofJWTIsSignedByItsOwnKey proves a batch proof carries the
// batch key in its jwk header and is signed by it, in each algorithm.
func TestCreateBatchProofJWTIsSignedByItsOwnKey(t *testing.T) {
	for _, algorithm := range []string{"ES256", "RS256", "EdDSA"} {
		t.Run(algorithm, func(t *testing.T) {
			batchKey, err := newBatchProofKey(algorithm)
			if err != nil {
				t.Fatalf("newBatchProofKey: %v", err)
			}
			if batchKey.PublicJWK.Kid != batchKey.Thumbprint {
				t.Fatalf("batch key kid = %q, want its thumbprint %q", batchKey.PublicJWK.Kid, batchKey.Thumbprint)
			}
			proofJWT, err := createBatchProofJWT(batchKey, "c-nonce", "https://issuer.example/oid4vci", []string{"jwk"})
			if err != nil {
				t.Fatalf("createBatchProofJWT: %v", err)
			}
			parsed, err := jwt.Parse(proofJWT, func(*jwt.Token) (interface{}, error) {
				return batchKey.PrivateKey.Public(), nil
			}, jwt.WithValidMethods([]string{algorithm}))
			if err != nil {
				t.Fatalf("the proof does not verify under the batch key: %v", err)
			}
			headerJWK, err := json.Marshal(parsed.Header["jwk"])
			if err != nil {
				t.Fatalf("marshal jwk header: %v", err)
			}
			var proofJWK intcrypto.JWK
			if err := json.Unmarshal(headerJWK, &proofJWK); err != nil {
				t.Fatalf("decode jwk header: %v", err)
			}
			if proofJWK.Thumbprint() != batchKey.Thumbprint {
				t.Fatalf("jwk header thumbprint = %q, want %q", proofJWK.Thumbprint(), batchKey.Thumbprint)
			}
			if _, hasKID := parsed.Header["kid"]; hasKID {
				t.Fatal("proof JOSE header must not combine kid with jwk")
			}
		})
	}
	if _, err := newBatchProofKey("HS256"); err == nil {
		t.Fatal("an algorithm the wallet has no key type for must be refused")
	}
}

func TestGetOrCreateWalletIsolatesByScope(t *testing.T) {
	server := &walletHarnessServer{
		strictIsolation:  true,
		walletSessionTTL: 10 * time.Minute,
		wallets:          make(map[string]*walletMaterial),
	}

	walletA1, err := server.getOrCreateWallet("req:a", "")
	if err != nil {
		t.Fatalf("getOrCreateWallet A1: %v", err)
	}
	walletA2, err := server.getOrCreateWallet("req:a", "")
	if err != nil {
		t.Fatalf("getOrCreateWallet A2: %v", err)
	}
	if walletA1 != walletA2 {
		t.Fatalf("expected same wallet for same scope")
	}

	walletB, err := server.getOrCreateWallet("req:b", "")
	if err != nil {
		t.Fatalf("getOrCreateWallet B: %v", err)
	}
	if walletB == walletA1 {
		t.Fatalf("expected different wallet for different scope")
	}
	// Each wallet names itself with the did:key of its own key, so two
	// sessions never share a subject.
	for _, wallet := range []*walletMaterial{walletA1, walletB} {
		want, err := vc.DIDKeyFromECPublicKey(wallet.KeySet.ECPublicKey())
		if err != nil {
			t.Fatalf("DIDKeyFromECPublicKey: %v", err)
		}
		if wallet.Subject != want || wallet.DIDMethod != "key" {
			t.Fatalf("wallet subject = %q (method %q), want the did:key of its own key %q", wallet.Subject, wallet.DIDMethod, want)
		}
	}
	if walletA1.Subject == walletB.Subject {
		t.Fatalf("two sessions share the subject %q", walletA1.Subject)
	}
}

func TestGetOrCreateWalletPrunesExpiredEntries(t *testing.T) {
	server := &walletHarnessServer{
		strictIsolation:  true,
		walletSessionTTL: 1 * time.Second,
		wallets:          make(map[string]*walletMaterial),
	}

	wallet, err := server.getOrCreateWallet("req:old", "")
	if err != nil {
		t.Fatalf("getOrCreateWallet old: %v", err)
	}
	wallet.LastAccess = time.Now().UTC().Add(-2 * time.Second)

	if _, err := server.getOrCreateWallet("req:new", ""); err != nil {
		t.Fatalf("getOrCreateWallet new: %v", err)
	}

	server.mu.Lock()
	_, stillExists := server.wallets["req:old"]
	server.mu.Unlock()
	if stillExists {
		t.Fatalf("expected expired wallet entry to be pruned")
	}
}

func TestGetOrCreateWalletSupportsEdDSA(t *testing.T) {
	t.Setenv("WALLET_DEFAULT_SIGNING_ALG", "EdDSA")

	server := &walletHarnessServer{
		strictIsolation:  true,
		walletSessionTTL: 10 * time.Minute,
		wallets:          make(map[string]*walletMaterial),
	}

	wallet, err := server.getOrCreateWallet("req:eddsa", "")
	if err != nil {
		t.Fatalf("getOrCreateWallet EdDSA: %v", err)
	}
	if wallet.SigningAlgorithm != "EdDSA" {
		t.Fatalf("unexpected signing algorithm %q", wallet.SigningAlgorithm)
	}
	if !strings.HasPrefix(wallet.Subject, "did:key:z") {
		t.Fatalf("expected did:key subject, got %q", wallet.Subject)
	}

	publicJWK, thumbprint, err := walletActiveJWK(wallet)
	if err != nil {
		t.Fatalf("walletActiveJWK: %v", err)
	}
	if publicJWK.Kty != "OKP" || publicJWK.Crv != "Ed25519" || publicJWK.Alg != "EdDSA" {
		t.Fatalf("unexpected active JWK %+v", publicJWK)
	}
	if thumbprint == "" {
		t.Fatalf("expected Ed25519 thumbprint")
	}

	signed, err := walletSignToken(wallet, jwt.MapClaims{
		"sub": wallet.Subject,
		"iat": time.Now().Unix(),
	}, map[string]interface{}{"typ": "test+jwt"})
	if err != nil {
		t.Fatalf("walletSignToken EdDSA: %v", err)
	}

	parsed, err := jwt.Parse(signed, func(token *jwt.Token) (interface{}, error) {
		return wallet.KeySet.Ed25519PublicKey(), nil
	})
	if err != nil {
		t.Fatalf("jwt.Parse EdDSA: %v", err)
	}
	if !parsed.Valid {
		t.Fatalf("expected EdDSA signed token to validate")
	}
}

func TestGetOrCreateWalletSupportsDIDJWK(t *testing.T) {
	server := &walletHarnessServer{
		walletDIDMethod:  "jwk",
		strictIsolation:  true,
		walletSessionTTL: 10 * time.Minute,
		wallets:          make(map[string]*walletMaterial),
	}

	wallet, err := server.getOrCreateWallet("req:jwk", "https://wallet.example")
	if err != nil {
		t.Fatalf("getOrCreateWallet did:jwk: %v", err)
	}
	if wallet.DIDMethod != "jwk" {
		t.Fatalf("unexpected did method %q", wallet.DIDMethod)
	}
	if !strings.HasPrefix(wallet.Subject, "did:jwk:") {
		t.Fatalf("expected did:jwk subject, got %q", wallet.Subject)
	}
}

func TestHandleWalletDIDDocumentServesDIDWeb(t *testing.T) {
	server := &walletHarnessServer{
		walletDIDMethod:  "web",
		strictIsolation:  true,
		walletSessionTTL: 10 * time.Minute,
		wallets:          make(map[string]*walletMaterial),
	}

	wallet, err := server.getOrCreateWallet("req:web", "https://wallet.example")
	if err != nil {
		t.Fatalf("getOrCreateWallet did:web: %v", err)
	}
	if wallet.DIDMethod != "web" {
		t.Fatalf("unexpected did method %q", wallet.DIDMethod)
	}
	path := "/wallet/" + scopeKeyFingerprint("req:web") + "/did.json"
	req := httptest.NewRequest(http.MethodGet, "https://wallet.example"+path, nil)
	req.Host = "wallet.example"
	recorder := httptest.NewRecorder()

	server.handleWalletDIDDocument(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("unexpected status %d: %s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); !strings.Contains(got, "application/did+json") {
		t.Fatalf("unexpected content type %q", got)
	}
	var document map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &document); err != nil {
		t.Fatalf("unmarshal did document: %v", err)
	}
	if got := strings.TrimSpace(asString(document["id"])); got != wallet.Subject {
		t.Fatalf("unexpected did document id %q want %q", got, wallet.Subject)
	}
}

func TestEnsureWalletMatchesPresentationRequestActivatesMatchingCredential(t *testing.T) {
	wallet := &walletMaterial{
		ScopeKey:                  "req:test",
		Subject:                   "did:key:zExampleHolder",
		CredentialID:              "cred-ldp",
		CredentialFormat:          "ldp_vc",
		CredentialConfigurationID: "UniversityDegreeCredentialLDP",
		Credentials: map[string]walletCredentialMaterial{
			"cred-ldp": {
				CredentialID:              "cred-ldp",
				CredentialJWT:             rawLDPCredentialWithClaims(t, "did:key:zExampleHolder"),
				Format:                    "ldp_vc",
				CredentialConfigurationID: "UniversityDegreeCredentialLDP",
				UpdatedAt:                 time.Now().UTC().Add(-1 * time.Minute),
			},
			"cred-jwt": {
				CredentialID:              "cred-jwt",
				CredentialJWT:             signedCredentialJWT(t, "https://issuer.example", jwt.SigningMethodHS256, []byte("issuer-secret"), "", "did:key:zExampleHolder"),
				Format:                    "jwt_vc_json",
				CredentialConfigurationID: "UniversityDegreeCredential",
				UpdatedAt:                 time.Now().UTC(),
			},
		},
	}
	envelope := &resolvedRequestEnvelope{
		DecodedPayload: map[string]interface{}{
			"dcql_query": map[string]interface{}{
				"credentials": []interface{}{
					map[string]interface{}{
						"id":     "degree",
						"format": "jwt_vc_json",
						// OID4VP 1.0 Appendix B.1.1: "If a type value in a
						// Verifiable Credential is not defined in any
						// @context, it remains unchanged, i.e., remains a
						// relative IRI after JSON-LD processing." The
						// fixture's only context is credentials v1, which
						// does not define UniversityDegreeCredential.
						"meta": map[string]interface{}{
							"type_values": []interface{}{
								[]interface{}{expandedVerifiableCredentialType, "UniversityDegreeCredential"},
							},
						},
					},
				},
			},
		},
	}

	matchSummary, matchedActiveCredential := ensureWalletMatchesPresentationRequest(wallet, envelope, nil)
	if !matchSummary.Matched {
		t.Fatalf("expected request matching to find a wallet credential")
	}
	if !matchedActiveCredential {
		t.Fatalf("expected matching credential to become active")
	}
	if wallet.CredentialID != "cred-jwt" {
		t.Fatalf("expected matching credential to be activated, got %q", wallet.CredentialID)
	}
	if matchSummary.RecommendedCredentialID != "cred-jwt" {
		t.Fatalf("unexpected recommended credential %q", matchSummary.RecommendedCredentialID)
	}
}

// TestSummarizeCredentialKeepsW3CClaimsAtTheCredentialRoot proves the summary
// of a W3C credential shows its claims where the credential has them, under
// credentialSubject at the root of the Verifiable Credential, which is also
// where a DCQL claims path matches (OID4VP 1.0 Appendix B.1.2). Nothing is
// lifted to the top level.
func TestSummarizeCredentialKeepsW3CClaimsAtTheCredentialRoot(t *testing.T) {
	subject := "did:key:zExampleHolder"
	testCases := []struct {
		name   string
		raw    string
		format string
	}{
		{
			name:   "jwt_vc_json",
			raw:    signedCredentialJWTWithClaims(t, subject),
			format: "jwt_vc_json",
		},
		{
			name:   "ldp_vc",
			raw:    rawLDPCredentialWithClaims(t, subject),
			format: "ldp_vc",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			summary := summarizeCredential(testCase.raw)
			if summary == nil {
				t.Fatalf("summarizeCredential() returned nil")
				return
			}
			if summary.Format != testCase.format {
				t.Fatalf("unexpected format %q", summary.Format)
			}
			if summary.Subject != subject {
				t.Fatalf("unexpected subject %q", summary.Subject)
			}
			credentialSubject, ok := summary.Claims["credentialSubject"].(map[string]interface{})
			if !ok {
				t.Fatalf("expected credentialSubject at the root of the summary claims, got %v", summary.Claims)
			}
			if got := strings.TrimSpace(asString(credentialSubject["degree"])); got != "General Credential" {
				t.Fatalf("unexpected credentialSubject.degree %q", got)
			}
			if _, lifted := summary.Claims["degree"]; lifted {
				t.Fatalf("degree must stay under credentialSubject, got top-level claims %v", summary.Claims)
			}
			if _, wrapped := summary.Claims["vc"]; wrapped {
				t.Fatalf("summary claims must be the Verifiable Credential itself, not the JWT that carries it: %v", summary.Claims)
			}
			if !containsString(summary.CredentialTypes, "UniversityDegreeCredential") {
				t.Fatalf("expected credential types to include UniversityDegreeCredential, got %v", summary.CredentialTypes)
			}
		})
	}
}

// w3cDegreeQuery is a DCQL query for the degree fixtures in the given format:
// type_values holds fully expanded types and the claims path starts at the
// root of the Verifiable Credential (OID4VP 1.0 Appendix B.1.1, B.1.2).
func w3cDegreeQuery(format string, typeValues string) string {
	return `{
		"credentials": [
			{
				"id": "degree_requirement",
				"format": "` + format + `",
				"meta": {"type_values": ` + typeValues + `},
				"claims": [
					{"path": ["credentialSubject", "degree"]}
				]
			}
		]
	}`
}

func degreeCredentialRecord(raw string, format string) map[string]walletCredentialMaterial {
	return map[string]walletCredentialMaterial{
		"cred-1": {
			CredentialID:              "cred-1",
			CredentialJWT:             raw,
			Format:                    format,
			CredentialConfigurationID: "UniversityDegreeCredential",
			UpdatedAt:                 time.Now().UTC(),
		},
	}
}

// TestMatchWalletCredentialsToDCQLMatchesW3CCredentialsByExpandedType proves a
// stored jwt_vc_json or ldp_vc credential is matched by the fully expanded
// types of its type property and by a claims path from the credential root.
func TestMatchWalletCredentialsToDCQLMatchesW3CCredentialsByExpandedType(t *testing.T) {
	subject := "did:key:zExampleHolder"
	testCases := []struct {
		name   string
		raw    string
		format string
	}{
		{name: "jwt_vc_json", raw: signedCredentialJWTWithClaims(t, subject), format: "jwt_vc_json"},
		{name: "ldp_vc", raw: rawLDPCredentialWithClaims(t, subject), format: "ldp_vc"},
	}
	// Two alternatives: the first names a type the credential does not have,
	// the second is satisfied "regardless of order or the presence of
	// additional types".
	typeValues := `[["https://example.org/types#NeverIssued"], ["` + expandedUniversityDegreeCredentialType + `", "` + expandedVerifiableCredentialType + `"]]`

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			matched, reasons := matchWalletCredentialsToDCQL(
				degreeCredentialRecord(testCase.raw, testCase.format),
				w3cDegreeQuery(testCase.format, typeValues),
			)
			if len(matched) != 1 {
				t.Fatalf("expected one matched credential, got %d (reasons=%v)", len(matched), reasons)
			}
			if matched[0].CredentialID != "cred-1" {
				t.Fatalf("unexpected matched credential id %q", matched[0].CredentialID)
			}
		})
	}
}

// TestMatchWalletCredentialsToDCQLRefusesW3CQueriesThatDoNotFit proves the
// refusals: type_values written as the short type name rather than the
// expanded IRI, type_values missing, and a claims path that skips
// credentialSubject.
func TestMatchWalletCredentialsToDCQLRefusesW3CQueriesThatDoNotFit(t *testing.T) {
	subject := "did:key:zExampleHolder"
	expanded := `[["` + expandedUniversityDegreeCredentialType + `"]]`
	testCases := []struct {
		name       string
		query      string
		wantReason string
	}{
		{
			name:       "short type name",
			query:      w3cDegreeQuery("jwt_vc_json", `[["UniversityDegreeCredential"]]`),
			wantReason: "credential type does not satisfy dcql type_values",
		},
		{
			name:       "flat type_values",
			query:      w3cDegreeQuery("jwt_vc_json", `["`+expandedUniversityDegreeCredentialType+`"]`),
			wantReason: "type_values is REQUIRED",
		},
		{
			name: "no type_values",
			query: `{"credentials": [{"id": "degree_requirement", "format": "jwt_vc_json",
				"claims": [{"path": ["credentialSubject", "degree"]}]}]}`,
			wantReason: "type_values is REQUIRED",
		},
		{
			name: "claims path not from the credential root",
			query: `{"credentials": [{"id": "degree_requirement", "format": "jwt_vc_json",
				"meta": {"type_values": ` + expanded + `},
				"claims": [{"path": ["degree"]}]}]}`,
			wantReason: `required claim "degree" is missing`,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			matched, reasons := matchWalletCredentialsToDCQL(
				degreeCredentialRecord(signedCredentialJWTWithClaims(t, subject), "jwt_vc_json"),
				testCase.query,
			)
			if len(matched) != 0 {
				t.Fatalf("expected no matched credential, got %d", len(matched))
			}
			if !strings.Contains(strings.Join(reasons, "\n"), testCase.wantReason) {
				t.Fatalf("expected a reason containing %q, got %v", testCase.wantReason, reasons)
			}
		})
	}
}

// TestMatchWalletCredentialsToDCQLDoesNotOfferJWTVCJSONLDForJWTVCJSON proves a
// credential issued as jwt_vc_json-ld is not offered for a jwt_vc_json
// Credential Query. The two share one encoding, so the wallet goes by the
// format the credential was issued in; OpenID4VP 1.0 Appendix B defines no
// Credential Format Identifier for jwt_vc_json-ld.
func TestMatchWalletCredentialsToDCQLDoesNotOfferJWTVCJSONLDForJWTVCJSON(t *testing.T) {
	raw := signedCredentialJWTWithClaims(t, "did:key:zExampleHolder")
	query := w3cDegreeQuery("jwt_vc_json", `[["`+expandedUniversityDegreeCredentialType+`"]]`)

	if matched, reasons := matchWalletCredentialsToDCQL(degreeCredentialRecord(raw, "jwt_vc_json"), query); len(matched) != 1 {
		t.Fatalf("the same credential issued as jwt_vc_json must match, got %d (reasons=%v)", len(matched), reasons)
	}
	matched, reasons := matchWalletCredentialsToDCQL(degreeCredentialRecord(raw, "jwt_vc_json-ld"), query)
	if len(matched) != 0 {
		t.Fatalf("expected a jwt_vc_json-ld credential not to be offered for a jwt_vc_json query, got %d", len(matched))
	}
	if !strings.Contains(strings.Join(reasons, "\n"), `credential format "jwt_vc_json-ld" does not satisfy requested format "jwt_vc_json"`) {
		t.Fatalf("expected a format mismatch reason, got %v", reasons)
	}
}

// walletCredentialSetsFixture returns a single stored jwt_vc_json credential
// plus a DCQL query builder with two Credential Queries -- "degree_requirement"
// (satisfiable by that credential) and "unused_requirement" (a type the
// fixture credential never carries) -- so tests can attach different
// top-level credential_sets arrays (OID4VP 1.0 Section 6.2) and exercise
// matchWalletCredentialsToDCQL's single-credential-aware credential_sets
// handling.
const credentialSetsFixtureQueries = `
	{
		"id": "degree_requirement",
		"format": "jwt_vc_json",
		"meta": {"type_values": [["` + expandedUniversityDegreeCredentialType + `"]]},
		"claims": [{"path": ["credentialSubject", "degree"]}]
	},
	{
		"id": "unused_requirement",
		"format": "jwt_vc_json",
		"meta": {"type_values": [["https://example.org/types#NeverIssued"]]}
	}`

func walletCredentialSetsFixture(t *testing.T) (map[string]walletCredentialMaterial, func(credentialSets string) string) {
	t.Helper()
	credentials := degreeCredentialRecord(signedCredentialJWTWithClaims(t, "did:key:zExampleHolder"), "jwt_vc_json")
	buildQuery := func(credentialSets string) string {
		return `{
			"credentials": [` + credentialSetsFixtureQueries + `],
			"credential_sets": [` + credentialSets + `]
		}`
	}
	return credentials, buildQuery
}

// TestMatchWalletCredentialsToDCQLCredentialSetSatisfiedByOneAlternative
// proves the stored credential is still recommended when a required
// credential_sets option references it, even though a second Credential
// Query ("unused_requirement") in the same query is never satisfied -- the
// pre-credential_sets behaviour of requiring every entry in `credentials`
// does not apply once credential_sets is present (OID4VP 1.0 Section 6.4.2).
func TestMatchWalletCredentialsToDCQLCredentialSetSatisfiedByOneAlternative(t *testing.T) {
	credentials, buildQuery := walletCredentialSetsFixture(t)
	dcql := buildQuery(`{"options": [["unused_requirement"], ["degree_requirement"]], "required": true}`)

	matched, reasons := matchWalletCredentialsToDCQL(credentials, dcql)
	if len(matched) != 1 {
		t.Fatalf("expected the credential to be recommended via the degree_requirement option, got %d matched (reasons=%v)", len(matched), reasons)
	}
}

// TestMatchWalletCredentialsToDCQLDeniesUnsatisfiedRequiredCredentialSet
// proves the credential is NOT recommended when a required credential_sets
// entry's only option needs a Credential Query the credential cannot satisfy
// -- this wallet harness presents exactly one credential per request
// (createVPToken), so it can never single-handedly satisfy both
// "degree_requirement" and "unused_requirement" together.
func TestMatchWalletCredentialsToDCQLDeniesUnsatisfiedRequiredCredentialSet(t *testing.T) {
	credentials, _ := walletCredentialSetsFixture(t)
	// The fixture's buildQuery helper only supports a single credential_sets
	// entry per call; this test needs two, so it's built directly here.
	dcql := `{
		"credentials": [` + credentialSetsFixtureQueries + `],
		"credential_sets": [
			{"options": [["degree_requirement"]], "required": true},
			{"options": [["unused_requirement"]], "required": true}
		]
	}`

	matched, reasons := matchWalletCredentialsToDCQL(credentials, dcql)
	if len(matched) != 0 {
		t.Fatalf("expected no match since the credential cannot alone satisfy every required credential_sets entry, got %d matched", len(matched))
	}
	if len(reasons) == 0 {
		t.Fatal("expected a reason explaining why the credential was not recommended")
	}
}

// TestMatchWalletCredentialsToDCQLAllowsUnsatisfiedOptionalCredentialSet
// proves a credential_sets entry marked required:false does not prevent the
// credential from being recommended even though that entry's only option is
// unsatisfiable.
func TestMatchWalletCredentialsToDCQLAllowsUnsatisfiedOptionalCredentialSet(t *testing.T) {
	credentials, _ := walletCredentialSetsFixture(t)
	dcql := `{
		"credentials": [` + credentialSetsFixtureQueries + `],
		"credential_sets": [
			{"options": [["degree_requirement"]], "required": true},
			{"options": [["unused_requirement"]], "required": false}
		]
	}`

	matched, reasons := matchWalletCredentialsToDCQL(credentials, dcql)
	if len(matched) != 1 {
		t.Fatalf("expected the credential to still be recommended, got %d matched (reasons=%v)", len(matched), reasons)
	}
}

func TestExtractPublicKeyFromMethodSupportsOKP(t *testing.T) {
	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("NewKeySet: %v", err)
	}

	publicJWK := intcrypto.JWKFromEd25519PublicKey(keySet.Ed25519PublicKey(), keySet.Ed25519KeyID())
	key := extractPublicKeyFromMethod(map[string]interface{}{
		"publicKeyJwk": publicJWK,
	})
	if _, ok := key.(ed25519.PublicKey); !ok {
		t.Fatalf("publicKeyJwk returned %T, want ed25519.PublicKey", key)
	}

	did, err := vc.DIDKeyFromEd25519PublicKey(keySet.Ed25519PublicKey())
	if err != nil {
		t.Fatalf("DIDKeyFromEd25519PublicKey: %v", err)
	}
	key = extractPublicKeyFromMethod(map[string]interface{}{
		"publicKeyMultibase": strings.TrimPrefix(did, "did:key:"),
	})
	if _, ok := key.(ed25519.PublicKey); !ok {
		t.Fatalf("publicKeyMultibase returned %T, want ed25519.PublicKey", key)
	}
}

func TestParseOpenID4VPURIExtractsRequestURI(t *testing.T) {
	parsed, err := parseOpenID4VPURI("openid4vp://authorize?request_uri=https%3A%2F%2Fprotocolsoup.com%2Foid4vp%2Frequest%2Fabc123")
	if err != nil {
		t.Fatalf("parseOpenID4VPURI: %v", err)
	}
	requestURI, requestJWT, method := parsed.RequestURI, parsed.RequestJWT, parsed.RequestURIMethod
	if parsed.Parameters != nil {
		t.Fatalf("a request that references a request object must not be read as unsigned parameters")
	}
	if requestJWT != "" {
		t.Fatalf("expected empty request JWT, got %q", requestJWT)
	}
	if requestURI != "https://protocolsoup.com/oid4vp/request/abc123" {
		t.Fatalf("unexpected requestURI %q", requestURI)
	}
	if method != "get" {
		t.Fatalf("unexpected request_uri_method %q", method)
	}
}

func TestParseOpenID4VPURIAcceptsRequestURIMethodPost(t *testing.T) {
	parsed, err := parseOpenID4VPURI("openid4vp://authorize?request_uri=https%3A%2F%2Fprotocolsoup.com%2Foid4vp%2Frequest%2Fabc123&request_uri_method=post")
	if err != nil {
		t.Fatalf("parseOpenID4VPURI(post): %v", err)
	}
	if method := parsed.RequestURIMethod; method != "post" {
		t.Fatalf("unexpected request_uri_method %q", method)
	}
}

func TestFetchRequestObjectConsumesFinalCompactJWTBody(t *testing.T) {
	requestJWT := buildTestRequestJWT(t, "https://protocolsoup.com/oid4vp/response")
	requestServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected request method %s", r.Method)
		}
		if got := r.Header.Get("Accept"); got != "application/oauth-authz-req+jwt" {
			t.Fatalf("unexpected Accept header %q", got)
		}
		w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
		_, _ = w.Write([]byte(requestJWT))
	}))
	defer requestServer.Close()

	host, _ := url.Parse(requestServer.URL)
	server := &walletHarnessServer{httpClient: requestServer.Client(), targetHost: host.Host}
	gotJWT, requestID, err := server.fetchRequestObject(context.Background(), requestServer.URL, "get")
	if err != nil {
		t.Fatalf("fetchRequestObject: %v", err)
	}
	if gotJWT != requestJWT || requestID != "" {
		t.Fatalf("unexpected request object result jwt=%q requestID=%q", gotJWT, requestID)
	}
}

func TestResolveRequestContextRejectsExternalByDefault(t *testing.T) {
	server := &walletHarnessServer{
		targetHost:        "protocolsoup.com",
		targetResponseURI: "https://protocolsoup.com/oid4vp/response",
		allowExternal:     false,
	}
	requestJWT := buildTestRequestJWT(t, "https://wallet.example.org/oid4vp/response")
	if _, err := resolveRequestObjectContext(server, "req-123", requestJWT, false); err == nil {
		t.Fatalf("expected external response_uri to be rejected when allowExternal=false")
	}
}

func TestResolveRequestContextAllowsExternalWhenEnabled(t *testing.T) {
	server := &walletHarnessServer{
		targetHost:        "protocolsoup.com",
		targetResponseURI: "https://protocolsoup.com/oid4vp/response",
		allowExternal:     true,
		guard:             outbound.Guard{Lookup: lookupPublicUnicastIPs},
	}
	requestJWT := buildTestRequestJWT(t, "https://wallet.example.org/oid4vp/response")
	context, err := resolveRequestObjectContext(server, "req-123", requestJWT, true)
	if err != nil {
		t.Fatalf("resolveRequestContext external: %v", err)
	}
	if context.Trusted {
		t.Fatalf("expected external context to be untrusted")
	}
	if context.ResponseURI != "https://wallet.example.org/oid4vp/response" {
		t.Fatalf("unexpected response URI %q", context.ResponseURI)
	}
}

func TestResolveRequestContextRequiresFinalRequestContract(t *testing.T) {
	responseURI := "https://protocolsoup.com/oid4vp/response"
	server := &walletHarnessServer{
		targetHost:        "protocolsoup.com",
		targetResponseURI: responseURI,
	}
	validClaims := jwt.MapClaims{
		"jti":           "req-123",
		"state":         "state-123",
		"nonce":         "nonce-123",
		"client_id":     "redirect_uri:" + responseURI,
		"response_type": "vp_token",
		"response_mode": "direct_post",
		"response_uri":  responseURI,
		"dcql_query": map[string]interface{}{
			"credentials": []interface{}{map[string]interface{}{"id": "credential-query"}},
		},
	}
	testCases := []struct {
		name   string
		mutate func(jwt.MapClaims)
	}{
		{
			name: "missing response_type",
			mutate: func(claims jwt.MapClaims) {
				delete(claims, "response_type")
			},
		},
		{
			name: "unsupported response_mode",
			mutate: func(claims jwt.MapClaims) {
				claims["response_mode"] = "fragment"
			},
		},
		{
			name: "both dcql_query and scope",
			mutate: func(claims jwt.MapClaims) {
				claims["scope"] = "com.protocolsoup.mobile_driving_licence_presentation"
			},
		},
		{
			name: "neither dcql_query nor scope",
			mutate: func(claims jwt.MapClaims) {
				delete(claims, "dcql_query")
			},
		},
	}
	resolve := func(t *testing.T, mutate func(jwt.MapClaims)) error {
		t.Helper()
		claims := jwt.MapClaims{}
		for key, value := range validClaims {
			claims[key] = value
		}
		mutate(claims)
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		token.Header["typ"] = "oauth-authz-req+jwt"
		requestJWT, err := token.SignedString([]byte("wallet-harness-test-secret"))
		if err != nil {
			t.Fatalf("sign request jwt: %v", err)
		}
		_, err = resolveRequestObjectContext(server, "req-123", requestJWT, false)
		return err
	}
	// The unaltered request resolves, so each case below is refused for the
	// one change it makes.
	if err := resolve(t, func(jwt.MapClaims) {}); err != nil {
		t.Fatalf("the unaltered request must resolve: %v", err)
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			if err := resolve(t, testCase.mutate); err == nil {
				t.Fatal("expected invalid Final request contract to be rejected")
			}
		})
	}
}

func TestWalletCredentialSelectionMismatch(t *testing.T) {
	testCases := []struct {
		name        string
		wallet      *walletMaterial
		configID    string
		format      string
		hasMismatch bool
	}{
		{
			name: "no_selection_constraints",
			wallet: &walletMaterial{
				CredentialJWT:             "placeholder",
				CredentialConfigurationID: "UniversityDegreeCredential",
				CredentialFormat:          "dc+sd-jwt",
			},
			configID:    "",
			format:      "",
			hasMismatch: false,
		},
		{
			name: "empty_wallet_requires_issue",
			wallet: &walletMaterial{
				CredentialJWT: "",
			},
			configID:    "UniversityDegreeCredential",
			format:      "dc+sd-jwt",
			hasMismatch: true,
		},
		{
			name: "matching_active_selection",
			wallet: &walletMaterial{
				CredentialJWT:             "placeholder",
				CredentialConfigurationID: "UniversityDegreeCredential",
				CredentialFormat:          "dc+sd-jwt",
			},
			configID:    "UniversityDegreeCredential",
			format:      "dc+sd-jwt",
			hasMismatch: false,
		},
		{
			name: "format_mismatch",
			wallet: &walletMaterial{
				CredentialJWT:             "placeholder",
				CredentialConfigurationID: "UniversityDegreeCredentialLDP",
				CredentialFormat:          "ldp_vc",
			},
			configID:    "UniversityDegreeCredentialLDP",
			format:      "dc+sd-jwt",
			hasMismatch: true,
		},
		{
			name: "config_mismatch",
			wallet: &walletMaterial{
				CredentialJWT:             "placeholder",
				CredentialConfigurationID: "UniversityDegreeCredentialLDP",
				CredentialFormat:          "ldp_vc",
			},
			configID:    "UniversityDegreeCredential",
			format:      "ldp_vc",
			hasMismatch: true,
		},
		{
			name: "empty_active_format_with_constraints_is_mismatch",
			wallet: &walletMaterial{
				CredentialJWT:             "placeholder",
				CredentialConfigurationID: "UniversityDegreeCredentialLDP",
				CredentialFormat:          "",
			},
			configID:    "UniversityDegreeCredentialLDP",
			format:      "ldp_vc",
			hasMismatch: true,
		},
	}

	for _, testCase := range testCases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			hasMismatch := walletCredentialSelectionMismatch(testCase.wallet, testCase.configID, testCase.format)
			if hasMismatch != testCase.hasMismatch {
				t.Fatalf("walletCredentialSelectionMismatch() = %v, want %v", hasMismatch, testCase.hasMismatch)
			}
		})
	}
}

// resolveRequestObjectContext resolves the request context of a Request
// Object handed to the wallet by value, as resolveRequestEnvelope prepares it.
func resolveRequestObjectContext(server *walletHarnessServer, requestID string, requestJWT string, allowExternal bool) (*resolvedRequestContext, error) {
	decoded, err := intcrypto.DecodeTokenWithoutValidation(requestJWT)
	if err != nil {
		return nil, fmt.Errorf("decode request object jwt: %w", err)
	}
	return server.resolveRequestContext(&resolvedRequestEnvelope{
		RequestJWT:     requestJWT,
		RequestID:      requestID,
		DecodedHeader:  decoded.Header,
		DecodedPayload: decoded.Payload,
	}, allowExternal)
}

func buildTestRequestJWT(t *testing.T, responseURI string) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"jti":           "req-123",
		"state":         "state-123",
		"nonce":         "nonce-123",
		"client_id":     "x509_san_dns:verifier.example",
		"response_type": "vp_token",
		"response_mode": "direct_post",
		"response_uri":  responseURI,
		"dcql_query": map[string]interface{}{
			"credentials": []interface{}{map[string]interface{}{"id": "credential-query"}},
		},
	})
	token.Header["typ"] = "oauth-authz-req+jwt"
	signed, err := token.SignedString([]byte("wallet-harness-test-secret"))
	if err != nil {
		t.Fatalf("sign request jwt: %v", err)
	}
	return signed
}

func TestPresentationAPIsRejectUnsupportedTransactionData(t *testing.T) {
	unknownType := base64.RawURLEncoding.EncodeToString([]byte(
		`{"type":"https://example.com/transaction","credential_ids":["degree"]}`,
	))
	testCases := []struct {
		name            string
		transactionData interface{}
		wantDescription string
	}{
		{
			name:            "unknown type",
			transactionData: []string{unknownType},
			wantDescription: `transaction data type "https://example.com/transaction" is not supported`,
		},
		{
			name:            "malformed content",
			transactionData: []string{"%%%"},
			wantDescription: "is not valid base64url",
		},
	}
	apiPaths := []struct {
		name    string
		handler http.HandlerFunc
		body    func(string) string
	}{
		{
			name:    "resolve",
			handler: nil,
			body:    func(requestJWT string) string { return fmt.Sprintf(`{"request":%q}`, requestJWT) },
		},
		{
			name:    "preview",
			handler: nil,
			body:    func(requestJWT string) string { return fmt.Sprintf(`{"request":%q}`, requestJWT) },
		},
		{
			name:    "present",
			handler: nil,
			body:    func(requestJWT string) string { return fmt.Sprintf(`{"request":%q}`, requestJWT) },
		},
		{
			name:    "submit",
			handler: nil,
			body: func(requestJWT string) string {
				return fmt.Sprintf(`{"mode":"one_click","request_id":"req-123","request":%q}`, requestJWT)
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			requestJWT := buildTestRequestJWTWithTransactionData(t, testCase.transactionData)
			server := &walletHarnessServer{
				targetHost:        "verifier.example",
				targetResponseURI: "https://verifier.example/oid4vp/response",
				walletSessionTTL:  10 * time.Minute,
				wallets:           make(map[string]*walletMaterial),
			}
			apiPaths[0].handler = server.handleAPIResolve
			apiPaths[1].handler = server.handleAPIPreview
			apiPaths[2].handler = server.handleAPIPresent
			apiPaths[3].handler = server.handleSubmit

			for _, apiPath := range apiPaths {
				t.Run(apiPath.name, func(t *testing.T) {
					request := httptest.NewRequest(
						http.MethodPost,
						"https://wallet.example/"+apiPath.name,
						strings.NewReader(apiPath.body(requestJWT)),
					)
					recorder := httptest.NewRecorder()
					apiPath.handler(recorder, request)

					if recorder.Code != http.StatusBadRequest {
						t.Fatalf("status = %d, want %d; body=%s", recorder.Code, http.StatusBadRequest, recorder.Body.String())
					}
					var response map[string]interface{}
					if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
						t.Fatalf("decode error response: %v", err)
					}
					if response["error"] != "invalid_transaction_data" {
						t.Fatalf("error = %q, want invalid_transaction_data", response["error"])
					}
					if description := fmt.Sprint(response["error_description"]); !strings.Contains(description, testCase.wantDescription) {
						t.Fatalf("error_description = %q, want substring %q", description, testCase.wantDescription)
					}
				})
			}
		})
	}
}

// TestAPIRequestsRefuseACredentialInTheBody proves a caller cannot hand the
// wallet a Credential to hold or present: credential_jwt is a member of the
// wallet's responses only, and the /api endpoints refuse a body that sends it.
func TestAPIRequestsRefuseACredentialInTheBody(t *testing.T) {
	server := &walletHarnessServer{
		targetHost:        "verifier.example",
		targetResponseURI: "https://verifier.example/oid4vp/response",
		walletSessionTTL:  10 * time.Minute,
		wallets:           make(map[string]*walletMaterial),
	}
	for name, handler := range map[string]http.HandlerFunc{
		"issue":   server.handleAPIIssue,
		"preview": server.handleAPIPreview,
		"present": server.handleAPIPresent,
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(
				http.MethodPost,
				"https://wallet.example/api/"+name,
				strings.NewReader(`{"credential_jwt":"eyJhbGciOiJFUzI1NiJ9.e30.c2ln"}`),
			)
			recorder := httptest.NewRecorder()
			handler(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			var response map[string]interface{}
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatalf("decode error response: %v", err)
			}
			if response["error"] != "invalid_request" {
				t.Fatalf("error = %q, want invalid_request", response["error"])
			}
			if description := fmt.Sprint(response["error_description"]); !strings.Contains(description, `unknown field "credential_jwt"`) {
				t.Fatalf("error_description = %q, want it to name the unknown member", description)
			}
			if len(server.wallets) != 0 {
				t.Fatalf("a refused request created %d wallet(s)", len(server.wallets))
			}
		})
	}
}

func buildTestRequestJWTWithTransactionData(t *testing.T, transactionData interface{}) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"jti":              "req-123",
		"nonce":            "nonce-123",
		"client_id":        "redirect_uri:https://verifier.example/oid4vp/response",
		"response_type":    "vp_token",
		"response_mode":    "direct_post",
		"response_uri":     "https://verifier.example/oid4vp/response",
		"dcql_query":       map[string]interface{}{"credentials": []interface{}{map[string]interface{}{"id": "credential-query"}}},
		"transaction_data": transactionData,
	})
	token.Header["typ"] = "oauth-authz-req+jwt"
	signed, err := token.SignedString([]byte("wallet-harness-test-secret"))
	if err != nil {
		t.Fatalf("sign request jwt: %v", err)
	}
	return signed
}

func TestInferClientIDPrefixReadsClientIDOnly(t *testing.T) {
	testCases := []struct {
		clientID string
		payload  map[string]interface{}
		want     string
	}{
		{clientID: "x509_san_dns:verifier.example", want: "x509_san_dns"},
		{clientID: "verifier_attestation:verifier.example", want: "verifier_attestation"},
		{
			clientID: "x509_hash:thumbprint",
			payload:  map[string]interface{}{"client_id_scheme": "redirect_uri"},
			want:     "x509_hash",
		},
		{
			clientID: "https://verifier.example/callback",
			payload:  map[string]interface{}{"client_id_scheme": "verifier_attestation"},
			want:     "pre-registered",
		},
		{
			clientID: "did:web:verifier.example",
			payload:  map[string]interface{}{"client_id_scheme": "decentralized_identifier"},
			want:     "pre-registered",
		},
		{clientID: "example-client", want: "pre-registered"},
		{clientID: "invalid_scheme:attacker", want: "unknown"},
	}

	for _, testCase := range testCases {
		if got := inferClientIDPrefix(testCase.clientID, testCase.payload); got != testCase.want {
			t.Fatalf("inferClientIDPrefix(%q) = %q, want %q", testCase.clientID, got, testCase.want)
		}
	}
}

func TestEnsurePresentationRequestTrustRequiresVerifiedRequestObject(t *testing.T) {
	server := &walletHarnessServer{allowExternal: true}

	err := server.ensurePresentationRequestTrust(trustEvaluation{
		ClientIDPrefix:         "verifier_attestation",
		TrustedTarget:          false,
		RequiresExternalAccept: true,
		RequestObjectVerification: &requestObjectVerificationResult{
			Verified: false,
			Error:    "signature mismatch",
		},
	}, true, true)
	if err == nil || !strings.Contains(err.Error(), "request object verification failed") {
		t.Fatalf("expected request object verification error, got %v", err)
	}
}

func TestEnsurePresentationRequestTrustRequiresExternalApproval(t *testing.T) {
	server := &walletHarnessServer{allowExternal: true}

	err := server.ensurePresentationRequestTrust(trustEvaluation{
		ClientIDPrefix:         "redirect_uri",
		TrustedTarget:          false,
		RequiresExternalAccept: true,
	}, true, false)
	if err == nil || !strings.Contains(err.Error(), "trust approval") {
		t.Fatalf("expected external trust approval error, got %v", err)
	}
}

func TestVerifyRequestObjectSignatureRejectsUnsupportedPrefix(t *testing.T) {
	server := &walletHarnessServer{}

	_, err := server.verifyRequestObjectSignature(
		context.Background(),
		&resolvedRequestEnvelope{},
		&resolvedRequestContext{},
		trustEvaluation{ClientIDPrefix: "openid_federation"},
	)
	if err == nil || !strings.Contains(err.Error(), "does not yet support Client Identifier Prefix") {
		t.Fatalf("expected unsupported prefix error, got %v", err)
	}
}

func TestVerifyRequestObjectSignatureX509SANDNS(t *testing.T) {
	verifierKey, certificateChain := createECDSACertificateChain(t, []string{"verifier.example"}, "Verifier Certificate")
	requestJWT := signECDSAJWT(t, verifierKey, jwt.MapClaims{
		"jti":           "req-x509",
		"client_id":     "x509_san_dns:verifier.example",
		"nonce":         "nonce-123",
		"response_mode": "direct_post",
		"response_uri":  "https://verifier.example/callback",
	}, map[string]interface{}{
		"typ": "oauth-authz-req+jwt",
		"x5c": encodeCertificateChain(certificateChain),
	})
	decodedRequest, err := intcrypto.DecodeTokenWithoutValidation(requestJWT)
	if err != nil {
		t.Fatalf("DecodeTokenWithoutValidation(request): %v", err)
	}

	server := &walletHarnessServer{
		verifierX509Roots: certificateRootsFromDERChain(t, certificateChain),
	}
	keyType, err := server.verifyRequestObjectSignature(
		context.Background(),
		&resolvedRequestEnvelope{
			RequestJWT:    requestJWT,
			DecodedHeader: decodedRequest.Header,
		},
		&resolvedRequestContext{
			ClientID:    "x509_san_dns:verifier.example",
			ResponseURI: "https://verifier.example/callback",
		},
		trustEvaluation{ClientIDPrefix: "x509_san_dns"},
	)
	if err != nil {
		t.Fatalf("verifyRequestObjectSignature(x509_san_dns): %v", err)
	}
	if keyType != "EC" {
		t.Fatalf("unexpected key type %q", keyType)
	}
}

// OpenID4VP 1.0 Section 5.9.3: "The Wallet MUST validate the signature on the
// Verifier attestation JWT. The iss claim value of the Verifier Attestation JWT
// MUST identify a party the Wallet trusts for issuing Verifier Attestation
// JWTs. If the Wallet cannot establish trust, it MUST refuse the request." The
// wallet takes the attestation's key from its x5c chain, and the key is the
// issuer's only when the chain validates to a CA the wallet holds for
// Verifier Attestation issuers and the leaf certificate names the host of iss.
func TestVerifyRequestObjectSignatureVerifierAttestation(t *testing.T) {
	attestationKey, attestationChain := createECDSACertificateChain(t, []string{"attestation.example"}, "Attestation Authority")
	otherHostKey, otherHostChain := createECDSACertificateChain(t, []string{"unrelated.example"}, "Attestation Authority")
	unrelatedKey, unrelatedChain := createECDSACertificateChain(t, []string{"attestation.example"}, "Some Public CA")
	attestationRoots := certificateRootsFromDERChain(t, attestationChain)
	otherHostRoots := certificateRootsFromDERChain(t, otherHostChain)
	unrelatedRoots := certificateRootsFromDERChain(t, unrelatedChain)
	const issuer = "https://attestation.example/issuer"
	trusted := map[string]struct{}{issuer: {}}

	for _, test := range []struct {
		name       string
		signingKey *ecdsa.PrivateKey
		x5c        [][]byte
		wallet     *walletHarnessServer
		wantErr    string
	}{
		{
			name:       "chain to the issuer's CA, leaf names the issuer's host",
			signingKey: attestationKey,
			x5c:        attestationChain,
			wallet:     &walletHarnessServer{trustedVerifierAttestationIssuers: trusted, verifierAttestationRoots: attestationRoots},
		},
		{
			name:       "chain to a CA the wallet does not hold for attestation issuers",
			signingKey: unrelatedKey,
			x5c:        unrelatedChain,
			wallet:     &walletHarnessServer{trustedVerifierAttestationIssuers: trusted, verifierAttestationRoots: attestationRoots},
			wantErr:    "verifier attestation certificate chain",
		},
		{
			name:       "chain to a CA the wallet holds for request signers only",
			signingKey: unrelatedKey,
			x5c:        unrelatedChain,
			wallet:     &walletHarnessServer{trustedVerifierAttestationIssuers: trusted, verifierAttestationRoots: attestationRoots, verifierX509Roots: unrelatedRoots},
			wantErr:    "verifier attestation certificate chain",
		},
		{
			name:       "leaf certificate names another host",
			signingKey: otherHostKey,
			x5c:        otherHostChain,
			wallet:     &walletHarnessServer{trustedVerifierAttestationIssuers: trusted, verifierAttestationRoots: otherHostRoots},
			wantErr:    "does not name the host of issuer",
		},
		{
			name:       "chain of another key",
			signingKey: unrelatedKey,
			x5c:        attestationChain,
			wallet:     &walletHarnessServer{trustedVerifierAttestationIssuers: trusted, verifierAttestationRoots: attestationRoots},
			wantErr:    "verifier attestation signature verification failed",
		},
		{
			name:       "no x5c header",
			signingKey: attestationKey,
			wallet:     &walletHarnessServer{trustedVerifierAttestationIssuers: trusted, verifierAttestationRoots: attestationRoots},
			wantErr:    "carries no x5c header",
		},
		{
			name:       "wallet holds no trust anchor for attestation issuers",
			signingKey: attestationKey,
			x5c:        attestationChain,
			wallet:     &walletHarnessServer{trustedVerifierAttestationIssuers: trusted, verifierX509Roots: attestationRoots},
			wantErr:    "holds no trust anchor for Verifier Attestation issuers",
		},
		{
			name:       "issuer the wallet does not trust",
			signingKey: attestationKey,
			x5c:        attestationChain,
			wallet:     &walletHarnessServer{verifierAttestationRoots: attestationRoots},
			wantErr:    "is not trusted",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			verifierKey := generateECDSAKey(t)
			verifierJWK := intcrypto.JWKFromECPublicKey(&verifierKey.PublicKey, "verifier-key")
			attestationHeader := map[string]interface{}{"typ": "verifier-attestation+jwt"}
			if test.x5c != nil {
				attestationHeader["x5c"] = encodeCertificateChain(test.x5c)
			}
			attestationJWT := signECDSAJWT(t, test.signingKey, jwt.MapClaims{
				"iss": issuer,
				"sub": "verifier.example",
				"exp": time.Now().Add(5 * time.Minute).Unix(),
				"cnf": map[string]interface{}{
					"jwk": verifierJWK,
				},
				"redirect_uris": []string{"https://verifier.example/callback"},
			}, attestationHeader)
			requestJWT := signECDSAJWT(t, verifierKey, jwt.MapClaims{
				"jti":           "req-attestation",
				"client_id":     "verifier_attestation:verifier.example",
				"nonce":         "nonce-456",
				"response_mode": "direct_post",
				"response_uri":  "https://verifier.example/callback",
			}, map[string]interface{}{
				"typ": "oauth-authz-req+jwt",
				"jwt": attestationJWT,
				"kid": verifierJWK.Kid,
			})
			decodedRequest, err := intcrypto.DecodeTokenWithoutValidation(requestJWT)
			if err != nil {
				t.Fatalf("DecodeTokenWithoutValidation(request): %v", err)
			}

			keyType, err := test.wallet.verifyRequestObjectSignature(
				context.Background(),
				&resolvedRequestEnvelope{
					RequestJWT:    requestJWT,
					DecodedHeader: decodedRequest.Header,
				},
				&resolvedRequestContext{
					ClientID:    "verifier_attestation:verifier.example",
					ResponseURI: "https://verifier.example/callback",
				},
				trustEvaluation{ClientIDPrefix: "verifier_attestation"},
			)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("verifyRequestObjectSignature = %v, want an error containing %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("verifyRequestObjectSignature(verifier_attestation): %v", err)
			}
			if keyType != "EC" {
				t.Fatalf("unexpected key type %q", keyType)
			}
		})
	}
}

// OpenID4VP 1.0 Section 5.9.3 and Section 12 on what a Verifier Attestation
// JWT carries and how a request is bound to it. Each case changes one thing
// in a request the wallet accepts: an attestation an issuer the wallet trusts
// signed, in the jwt JOSE header of a Request Object signed with the key in
// its cnf claim.
// A Request Object is accepted within the clock skew the wallet allows either
// side of its exp and nbf claims, and refused by name beyond it. RFC 7519
// Section 4.1.4: "The "exp" (expiration time) claim identifies the expiration
// time on or after which the JWT MUST NOT be accepted for processing." Section
// 4.1.5: "The "nbf" (not before) claim identifies the time before which the
// JWT MUST NOT be accepted for processing."
func TestRequestObjectValidityPeriodAllowsClockSkew(t *testing.T) {
	responseURI := "https://protocolsoup.com/oid4vp/response"
	server := &walletHarnessServer{
		targetHost:        "protocolsoup.com",
		targetResponseURI: responseURI,
	}
	now := time.Now()
	for _, test := range []struct {
		name    string
		claims  map[string]interface{}
		wantErr string
	}{
		{name: "no exp and no nbf", claims: map[string]interface{}{}},
		{name: "exp ahead", claims: map[string]interface{}{"exp": now.Add(5 * time.Minute).Unix()}},
		{name: "exp passed within the clock skew", claims: map[string]interface{}{"exp": now.Add(-10 * time.Second).Unix()}},
		{
			name:    "exp passed beyond the clock skew",
			claims:  map[string]interface{}{"exp": now.Add(-requestClockSkew - 5*time.Second).Unix()},
			wantErr: "request object has expired",
		},
		{name: "exp is not a number", claims: map[string]interface{}{"exp": "later"}, wantErr: "request object exp claim is not a valid number"},
		{name: "nbf passed", claims: map[string]interface{}{"nbf": now.Add(-time.Minute).Unix()}},
		{name: "nbf comes within the clock skew", claims: map[string]interface{}{"nbf": now.Add(10 * time.Second).Unix()}},
		{
			name:    "nbf comes beyond the clock skew",
			claims:  map[string]interface{}{"nbf": now.Add(requestClockSkew + 5*time.Second).Unix()},
			wantErr: "request object is not yet valid",
		},
		{name: "nbf is not a number", claims: map[string]interface{}{"nbf": "soon"}, wantErr: "request object nbf claim is not a valid number"},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims := jwt.MapClaims{
				"jti":           "req-123",
				"state":         "state-123",
				"nonce":         "nonce-123",
				"client_id":     "redirect_uri:" + responseURI,
				"response_type": "vp_token",
				"response_mode": "direct_post",
				"response_uri":  responseURI,
				"dcql_query": map[string]interface{}{
					"credentials": []interface{}{map[string]interface{}{"id": "credential-query"}},
				},
			}
			for name, value := range test.claims {
				claims[name] = value
			}
			token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
			token.Header["typ"] = "oauth-authz-req+jwt"
			requestJWT, err := token.SignedString([]byte("wallet-harness-test-secret"))
			if err != nil {
				t.Fatalf("sign request jwt: %v", err)
			}
			_, err = resolveRequestObjectContext(server, "req-123", requestJWT, false)
			switch {
			case test.wantErr == "" && err != nil:
				t.Fatalf("the request object was refused: %v", err)
			case test.wantErr != "" && (err == nil || !strings.Contains(err.Error(), test.wantErr)):
				t.Fatalf("error = %v, want one containing %q", err, test.wantErr)
			}
		})
	}
}

// verifyCompactJWTSignature answers for the signature alone, so the clock
// skew the wallet allows is the only one applied to exp and nbf.
func TestVerifyCompactJWTSignatureReadsNoClaim(t *testing.T) {
	key := generateECDSAKey(t)
	otherKey := generateECDSAKey(t)
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"exp": now.Add(-time.Hour).Unix(),
		"nbf": now.Add(time.Hour).Unix(),
	})
	compact, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	if err := verifyCompactJWTSignature(compact, &key.PublicKey); err != nil {
		t.Fatalf("a valid signature was refused for the claims of its JWT: %v", err)
	}
	if err := verifyCompactJWTSignature(compact, &otherKey.PublicKey); err == nil {
		t.Fatal("a signature made with another key was accepted")
	}
	critical := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{})
	critical.Header["crit"] = []string{"example"}
	critical.Header["example"] = true
	compact, err = critical.SignedString(key)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	if err := verifyCompactJWTSignature(compact, &key.PublicKey); err == nil {
		t.Fatal("a JWS with a crit extension the wallet does not understand was accepted")
	}
}

func TestVerifierAttestationClaimsAndRequestBinding(t *testing.T) {
	attestationKey, attestationChain := createECDSACertificateChain(t, []string{"attestation.example"}, "Attestation Authority")
	const issuer = "https://attestation.example/issuer"
	wallet := &walletHarnessServer{
		trustedVerifierAttestationIssuers: map[string]struct{}{issuer: {}},
		verifierAttestationRoots:          certificateRootsFromDERChain(t, attestationChain),
	}
	verifierKey := generateECDSAKey(t)
	otherKey := generateECDSAKey(t)
	verifierJWK := intcrypto.JWKFromECPublicKey(&verifierKey.PublicKey, "verifier-key")
	now := time.Now()

	type attestedRequest struct {
		attestationClaims jwt.MapClaims
		attestationHeader map[string]interface{}
		omitAttestation   bool
		requestSigner     *ecdsa.PrivateKey
		clientID          string
		responseURI       string
	}
	for _, test := range []struct {
		name    string
		change  func(*attestedRequest)
		wantErr string
	}{
		{name: "attestation as its issuer makes it", change: func(*attestedRequest) {}},
		{
			// Section 12: "The Wallet MUST reject any Verifier Attestation JWT
			// with an expiration time that has passed, subject to allowable
			// clock skew between systems."
			name:    "exp has passed",
			change:  func(r *attestedRequest) { r.attestationClaims["exp"] = now.Add(-time.Hour).Unix() },
			wantErr: "verifier attestation has expired",
		},
		{
			// Section 12: "exp: REQUIRED."
			name:    "no exp",
			change:  func(r *attestedRequest) { delete(r.attestationClaims, "exp") },
			wantErr: "verifier attestation exp claim is required",
		},
		{
			// Section 12: "nbf: OPTIONAL. A number representing the time
			// before which the token MUST NOT be accepted for processing."
			name:    "nbf is in the future",
			change:  func(r *attestedRequest) { r.attestationClaims["nbf"] = now.Add(time.Hour).Unix() },
			wantErr: "verifier attestation is not yet valid",
		},
		{
			name:   "nbf has passed",
			change: func(r *attestedRequest) { r.attestationClaims["nbf"] = now.Add(-time.Minute).Unix() },
		},
		{
			name:    "nbf is not a number",
			change:  func(r *attestedRequest) { r.attestationClaims["nbf"] = "soon" },
			wantErr: "verifier attestation nbf claim is not a valid number",
		},
		{
			// The clock skew the wallet allows covers an exp that passed, and
			// an nbf that comes, a few seconds from now.
			name:   "exp passed within the clock skew",
			change: func(r *attestedRequest) { r.attestationClaims["exp"] = now.Add(-10 * time.Second).Unix() },
		},
		{
			name:   "nbf comes within the clock skew",
			change: func(r *attestedRequest) { r.attestationClaims["nbf"] = now.Add(10 * time.Second).Unix() },
		},
		{
			name: "exp passed beyond the clock skew",
			change: func(r *attestedRequest) {
				r.attestationClaims["exp"] = now.Add(-attestationClockSkew - 5*time.Second).Unix()
			},
			wantErr: "verifier attestation has expired",
		},
		{
			name:    "exp is not a number",
			change:  func(r *attestedRequest) { r.attestationClaims["exp"] = "later" },
			wantErr: "verifier attestation exp claim is not a valid number",
		},
		{
			// Section 12: "A Verifier Attestation JWT MUST set the typ JOSE
			// header to verifier-attestation+jwt."
			name:    "typ of a plain JWT",
			change:  func(r *attestedRequest) { r.attestationHeader["typ"] = "JWT" },
			wantErr: "verifier attestation typ must be verifier-attestation+jwt",
		},
		{
			// Section 5.9.3: "the original Client Identifier (the part without
			// the verifier_attestation: prefix) MUST equal the sub claim value
			// in the Verifier attestation JWT."
			name:    "sub names another client",
			change:  func(r *attestedRequest) { r.attestationClaims["sub"] = "other.example" },
			wantErr: "does not match client_id",
		},
		{
			name:    "attestation presented by another client",
			change:  func(r *attestedRequest) { r.clientID = "verifier_attestation:other.example" },
			wantErr: "does not match client_id",
		},
		{
			// Section 5.9.3: "the Wallet MUST ensure the redirect_uri request
			// parameter value exactly matches one of the redirect_uris claim
			// entries." Section 8.2: "The response_uri value MUST be a value
			// that the client would be permitted to use as redirect_uri when
			// following the rules defined in Section 5.9."
			name:    "response_uri is not a redirect_uris entry",
			change:  func(r *attestedRequest) { r.responseURI = "https://verifier.example/callback/other" },
			wantErr: "is not authorized by verifier attestation redirect_uris",
		},
		{
			name: "issuer added no redirect_uris claim",
			change: func(r *attestedRequest) {
				delete(r.attestationClaims, "redirect_uris")
				r.responseURI = "https://verifier.example/callback/other"
			},
		},
		{
			// Section 12: "It MUST contain a JSON Web Key [RFC7517] as defined
			// in Section 3.2 of [RFC7800]."
			name: "cnf without a JSON Web Key",
			change: func(r *attestedRequest) {
				r.attestationClaims["cnf"] = map[string]interface{}{"kid": verifierJWK.Kid}
			},
			wantErr: "cnf.jwk is required",
		},
		{
			name:    "no cnf",
			change:  func(r *attestedRequest) { delete(r.attestationClaims, "cnf") },
			wantErr: "cnf claim is required",
		},
		{
			// Section 5.9.3: "The request MUST be signed with the private key
			// corresponding to the public key in the cnf claim in the Verifier
			// attestation JWT."
			name:    "request signed with a key that is not the cnf key",
			change:  func(r *attestedRequest) { r.requestSigner = otherKey },
			wantErr: "request object signature verification failed",
		},
		{
			// Section 5.9.3: "The Verifier attestation JWT MUST be added to
			// the jwt JOSE Header of the request object (see Section 12)."
			name:    "no jwt JOSE header",
			change:  func(r *attestedRequest) { r.omitAttestation = true },
			wantErr: "verifier_attestation request objects must include a jwt JOSE header",
		},
		{
			// Section 12: "The Wallet MUST ignore any unrecognized claims."
			name: "claims the wallet does not recognize",
			change: func(r *attestedRequest) {
				r.attestationClaims["jti"] = "attestation-1"
				r.attestationClaims["x_issuer_policy"] = map[string]interface{}{"level": "high"}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := &attestedRequest{
				attestationClaims: jwt.MapClaims{
					"iss":           issuer,
					"sub":           "verifier.example",
					"iat":           now.Unix(),
					"exp":           now.Add(5 * time.Minute).Unix(),
					"cnf":           map[string]interface{}{"jwk": verifierJWK},
					"redirect_uris": []string{"https://verifier.example/callback"},
				},
				attestationHeader: map[string]interface{}{
					"typ": "verifier-attestation+jwt",
					"x5c": encodeCertificateChain(attestationChain[:1]),
				},
				requestSigner: verifierKey,
				clientID:      "verifier_attestation:verifier.example",
				responseURI:   "https://verifier.example/callback",
			}
			test.change(request)

			requestHeader := map[string]interface{}{"typ": "oauth-authz-req+jwt", "kid": verifierJWK.Kid}
			if !request.omitAttestation {
				requestHeader["jwt"] = signECDSAJWT(t, attestationKey, request.attestationClaims, request.attestationHeader)
			}
			requestJWT := signECDSAJWT(t, request.requestSigner, jwt.MapClaims{
				"jti":           "req-attestation",
				"client_id":     request.clientID,
				"nonce":         "nonce-456",
				"response_mode": "direct_post",
				"response_uri":  request.responseURI,
			}, requestHeader)
			decodedRequest, err := intcrypto.DecodeTokenWithoutValidation(requestJWT)
			if err != nil {
				t.Fatalf("DecodeTokenWithoutValidation(request): %v", err)
			}

			_, err = wallet.verifyRequestObjectSignature(
				context.Background(),
				&resolvedRequestEnvelope{RequestJWT: requestJWT, DecodedHeader: decodedRequest.Header},
				&resolvedRequestContext{ClientID: request.clientID, ResponseURI: request.responseURI},
				trustEvaluation{ClientIDPrefix: "verifier_attestation"},
			)
			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("verifyRequestObjectSignature: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("verifyRequestObjectSignature = %v, want an error containing %q", err, test.wantErr)
			}
		})
	}
}

func createECDSACertificateChain(t *testing.T, dnsNames []string, commonName string) (*ecdsa.PrivateKey, [][]byte) {
	t.Helper()
	caKey := generateECDSAKey(t)
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName: commonName + " Root",
		},
		NotBefore:             time.Now().Add(-1 * time.Minute),
		NotAfter:              time.Now().Add(10 * time.Minute),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
	}
	caCertificateDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate(ca): %v", err)
	}
	caCertificate, err := x509.ParseCertificate(caCertificateDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate(ca): %v", err)
	}

	leafKey := generateECDSAKey(t)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano() + 1),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             time.Now().Add(-1 * time.Minute),
		NotAfter:              time.Now().Add(10 * time.Minute),
		DNSNames:              append([]string{}, dnsNames...),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	leafCertificateDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCertificate, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate(leaf): %v", err)
	}
	return leafKey, [][]byte{leafCertificateDER, caCertificateDER}
}

func certificateRootsFromDERChain(t *testing.T, chain [][]byte) *x509.CertPool {
	t.Helper()
	if len(chain) == 0 {
		t.Fatal("certificate chain is empty")
	}
	root, err := x509.ParseCertificate(chain[len(chain)-1])
	if err != nil {
		t.Fatalf("parse certificate root: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return roots
}

func generateECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	return privateKey
}

func encodeCertificateChain(certificates [][]byte) []string {
	encoded := make([]string, 0, len(certificates))
	for _, certificate := range certificates {
		encoded = append(encoded, base64.StdEncoding.EncodeToString(certificate))
	}
	return encoded
}

func signECDSAJWT(t *testing.T, privateKey *ecdsa.PrivateKey, claims jwt.MapClaims, headers map[string]interface{}) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	for key, value := range headers {
		token.Header[key] = value
	}
	signed, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatalf("SignedString: %v", err)
	}
	return signed
}

// The fully expanded types of the degree fixtures below, as JSON-LD expansion
// of their @context gives them (OID4VP 1.0 Appendix B.1.1).
const (
	expandedVerifiableCredentialType       = "https://www.w3.org/2018/credentials#VerifiableCredential"
	expandedUniversityDegreeCredentialType = vc.UniversityDegreeContextV1 + "#UniversityDegreeCredential"
)

// signedCredentialJWTWithClaims signs a degree credential in the JWT encoding
// of VC Data Model 1.1 Section 6.3.1, as the issuer's jwt_vc_json and
// jwt_vc_json-ld configurations both produce it.
func signedCredentialJWTWithClaims(t *testing.T, subject string) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": "https://issuer.example",
		"sub": subject,
		"nbf": time.Now().Add(-1 * time.Minute).Unix(),
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"vc": map[string]interface{}{
			"@context": []string{"https://www.w3.org/2018/credentials/v1", vc.UniversityDegreeContextV1},
			"type":     []string{"VerifiableCredential", "UniversityDegreeCredential"},
			"credentialSubject": map[string]interface{}{
				"id":              subject,
				"degree":          "General Credential",
				"department":      "General",
				"family_name":     "Holder",
				"given_name":      "Credential",
				"graduation_year": 2021,
			},
		},
	})
	token.Header["typ"] = "JWT"
	signed, err := token.SignedString([]byte("wallet-harness-test-secret"))
	if err != nil {
		t.Fatalf("SignedString(credential with claims): %v", err)
	}
	return signed
}

// rawLDPCredentialWithClaims returns a degree credential in the ldp_vc shape.
// Its proof value is not a signature: the tests that use it read and match the
// credential, and none verifies the proof.
func rawLDPCredentialWithClaims(t *testing.T, subject string) string {
	t.Helper()
	payload := map[string]interface{}{
		"@context":       []string{"https://www.w3.org/2018/credentials/v1", vc.UniversityDegreeContextV1},
		"type":           []string{"VerifiableCredential", "UniversityDegreeCredential"},
		"issuer":         "did:jwk:issuer",
		"issuanceDate":   time.Now().UTC().Add(-1 * time.Minute).Format(time.RFC3339),
		"expirationDate": time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"id":              subject,
			"degree":          "General Credential",
			"department":      "General",
			"family_name":     "Holder",
			"given_name":      "Credential",
			"graduation_year": 2021,
		},
		"proof": map[string]interface{}{
			"type":               "DataIntegrityProof",
			"cryptosuite":        "ecdsa-rdfc-2019",
			"proofPurpose":       "assertionMethod",
			"verificationMethod": "did:jwk:issuer#0",
			"created":            time.Now().UTC().Format(time.RFC3339),
			"proofValue":         "zExampleProofValue",
		},
	}
	serialized, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal(ldp credential): %v", err)
	}
	return string(serialized)
}

func TestInferCredentialQueryFromVPRequestDCQLFormat(t *testing.T) {
	for _, wantFormat := range []string{"dc+sd-jwt", "jwt_vc_json", "jwt_vc_json-ld", "ldp_vc", "mso_mdoc"} {
		t.Run(wantFormat, func(t *testing.T) {
			envelope := &resolvedRequestEnvelope{
				DecodedPayload: map[string]interface{}{
					"dcql_query": map[string]interface{}{
						"credentials": []interface{}{
							map[string]interface{}{
								"id":     "test_cred",
								"format": wantFormat,
								"meta": map[string]interface{}{
									"vct_values":    []interface{}{"https://issuer.example/types/degree"},
									"doctype_value": "org.iso.18013.5.1.mDL",
								},
							},
						},
					},
				},
			}
			format, query := inferCredentialQueryFromVPRequest(envelope)
			if format != wantFormat {
				t.Fatalf("expected format %q, got %q", wantFormat, format)
			}
			if query == nil || query.ID != "test_cred" {
				t.Fatalf("expected the Credential Query the format came from, got %+v", query)
			}
		})
	}
}

// ownIssuerTestConfigurations is credential_configurations_supported as the
// ProtocolSoup issuer advertises its two SD-JWT VC types and its mDL: the
// configurations that require a key attestation carry their own vct.
func ownIssuerTestConfigurations() map[string]interface{} {
	attested := map[string]interface{}{
		"jwt": map[string]interface{}{
			"proof_signing_alg_values_supported": []interface{}{"ES256"},
			"key_attestations_required":          map[string]interface{}{},
		},
	}
	plain := map[string]interface{}{
		"jwt": map[string]interface{}{"proof_signing_alg_values_supported": []interface{}{"ES256"}},
	}
	return map[string]interface{}{
		"UniversityDegreeCredential":          map[string]interface{}{"format": "dc+sd-jwt", "vct": "https://issuer.example/credentials/university_degree", "proof_types_supported": plain},
		"UniversityDegreeCredentialSDJWT":     map[string]interface{}{"format": "dc+sd-jwt", "vct": "https://issuer.example/credentials/university_degree", "proof_types_supported": plain},
		"UniversityDegreeCredentialSDJWTHAIP": map[string]interface{}{"format": "dc+sd-jwt", "vct": "https://issuer.example/oid4vci/credential-types/university-degree", "proof_types_supported": attested},
		"UniversityDegreeCredentialJWT":       map[string]interface{}{"format": "jwt_vc_json", "proof_types_supported": plain},
		"MobileDrivingLicenceMsoMdoc":         map[string]interface{}{"format": "mso_mdoc", "doctype": "org.iso.18013.5.1.mDL", "proof_types_supported": plain},
		"MobileDrivingLicenceMsoMdocHAIP":     map[string]interface{}{"format": "mso_mdoc", "doctype": "org.iso.18013.5.1.mDL", "proof_types_supported": attested},
	}
}

// TestSelectCredentialConfigurationFollowsTheCredentialQuery proves the
// configuration the wallet obtains for a request is one whose vct or doctype
// the request's Credential Query names (OpenID4VP 1.0 Appendix B.3.5 and
// B.2.3), read from the issuer's metadata, and that attestation material only
// decides between configurations that satisfy the query.
func TestSelectCredentialConfigurationFollowsTheCredentialQuery(t *testing.T) {
	configurations := ownIssuerTestConfigurations()
	generalVCT := &vc.DCQLCredentialRequirement{Format: "dc+sd-jwt", VCTValues: []string{"https://issuer.example/credentials/university_degree"}}
	attestedVCT := &vc.DCQLCredentialRequirement{Format: "dc+sd-jwt", VCTValues: []string{"https://issuer.example/oid4vci/credential-types/university-degree"}}
	eitherVCT := &vc.DCQLCredentialRequirement{Format: "dc+sd-jwt", VCTValues: append(append([]string{}, generalVCT.VCTValues...), attestedVCT.VCTValues...)}
	unknownVCT := &vc.DCQLCredentialRequirement{Format: "dc+sd-jwt", VCTValues: []string{"https://other.example/types/pid"}}
	mdl := &vc.DCQLCredentialRequirement{Format: "mso_mdoc", DoctypeValues: []string{"org.iso.18013.5.1.mDL"}}
	otherDoctype := &vc.DCQLCredentialRequirement{Format: "mso_mdoc", DoctypeValues: []string{"org.iso.7367.1.mVRC"}}

	testCases := []struct {
		name     string
		format   string
		query    *vc.DCQLCredentialRequirement
		attested bool
		want     string
	}{
		{"general vct with attestation material", "dc+sd-jwt", generalVCT, true, "UniversityDegreeCredential"},
		{"general vct without attestation material", "dc+sd-jwt", generalVCT, false, "UniversityDegreeCredential"},
		{"attested vct with attestation material", "dc+sd-jwt", attestedVCT, true, "UniversityDegreeCredentialSDJWTHAIP"},
		{"attested vct without attestation material", "dc+sd-jwt", attestedVCT, false, "UniversityDegreeCredentialSDJWTHAIP"},
		{"either vct with attestation material", "dc+sd-jwt", eitherVCT, true, "UniversityDegreeCredentialSDJWTHAIP"},
		{"either vct without attestation material", "dc+sd-jwt", eitherVCT, false, "UniversityDegreeCredential"},
		{"vct the issuer does not issue", "dc+sd-jwt", unknownVCT, true, ""},
		{"mDL with attestation material", "mso_mdoc", mdl, true, "MobileDrivingLicenceMsoMdocHAIP"},
		{"mDL without attestation material", "mso_mdoc", mdl, false, "MobileDrivingLicenceMsoMdoc"},
		{"doctype the issuer does not issue", "mso_mdoc", otherDoctype, true, ""},
		{"format alone with attestation material", "dc+sd-jwt", nil, true, "UniversityDegreeCredentialSDJWTHAIP"},
		{"format alone without attestation material", "dc+sd-jwt", nil, false, "UniversityDegreeCredential"},
		{"format with one configuration", "jwt_vc_json", nil, true, "UniversityDegreeCredentialJWT"},
		{"format the issuer does not issue", "ldp_vc", nil, false, ""},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got, configuration := selectCredentialConfiguration(configurations, testCase.format, testCase.query, testCase.attested)
			if got != testCase.want {
				t.Fatalf("selected %q, want %q", got, testCase.want)
			}
			if (configuration == nil) != (testCase.want == "") {
				t.Fatalf("configuration metadata = %v for %q", configuration, got)
			}
		})
	}
}

// ownIssuerMetadataServer serves Credential Issuer Metadata with the given
// credential_configurations_supported at the path the wallet reads its own
// issuer's metadata from.
func ownIssuerMetadataServer(t *testing.T, configurations map[string]interface{}) *httptest.Server {
	t.Helper()
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-credential-issuer/oid4vci" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"credential_configurations_supported": configurations})
	}))
	t.Cleanup(issuer.Close)
	return issuer
}

// TestNamedCredentialConfigurationIsRequestedAsNamed proves the wallet asks
// its issuer for the Credential Configuration a caller named. It used to
// replace a general SD-JWT VC configuration with the one that requires a key
// attestation whenever it had attestation material, and so obtained a
// Credential of another vct than the one asked for.
func TestNamedCredentialConfigurationIsRequestedAsNamed(t *testing.T) {
	issuer := ownIssuerMetadataServer(t, ownIssuerTestConfigurations())
	server := &walletHarnessServer{
		issuerBaseURL:         issuer.URL,
		httpClient:            issuer.Client(),
		haipClientAttestation: &attestationJWKMaterial{},
		haipKeyAttestation:    &attestationJWKMaterial{},
	}
	if !server.haipIssuanceEnabled() {
		t.Fatal("test wallet must have attestation material")
	}
	for _, named := range []string{"UniversityDegreeCredential", "UniversityDegreeCredentialSDJWT", "UniversityDegreeCredentialSDJWTHAIP", "MobileDrivingLicenceMsoMdoc"} {
		got, _, _, err := server.resolveCredentialConfigurationForIssue(context.Background(), named, "", "")
		if err != nil || got != named {
			t.Fatalf("named %q: got %q, err %v", named, got, err)
		}
	}
	if got, _, _, err := server.resolveCredentialConfigurationForIssue(context.Background(), "", "mso_mdoc", ""); err != nil || got != "MobileDrivingLicenceMsoMdocHAIP" {
		t.Fatalf("mso_mdoc by format: got %q, err %v", got, err)
	}
	if _, _, _, err := server.resolveCredentialConfigurationForIssue(context.Background(), "NotAdvertised", "", ""); err == nil {
		t.Fatal("a configuration the issuer does not advertise must be refused")
	}
}

// TestInferCredentialFormatFromVerifierMetadataIgnoresJWTVCJSONLD proves the
// wallet reads only the Credential Format Identifiers OpenID4VP 1.0 Appendix B
// defines out of vp_formats_supported. jwt_vc_json-ld is an OpenID4VCI
// identifier, so a Verifier's metadata naming it selects nothing.
func TestInferCredentialFormatFromVerifierMetadataIgnoresJWTVCJSONLD(t *testing.T) {
	envelopeWith := func(vpFormats map[string]interface{}) *resolvedRequestEnvelope {
		return &resolvedRequestEnvelope{
			DecodedPayload: map[string]interface{}{
				"client_metadata": map[string]interface{}{"vp_formats_supported": vpFormats},
			},
		}
	}
	if format, query := inferCredentialQueryFromVPRequest(envelopeWith(map[string]interface{}{
		"jwt_vc_json-ld": map[string]interface{}{},
	})); format != "" || query != nil {
		t.Fatalf("jwt_vc_json-ld alone must select nothing, got format=%q query=%+v", format, query)
	}
	if format, query := inferCredentialQueryFromVPRequest(envelopeWith(map[string]interface{}{
		"jwt_vc_json-ld": map[string]interface{}{},
		"ldp_vc":         map[string]interface{}{},
	})); format != "ldp_vc" || query != nil {
		t.Fatalf("expected ldp_vc to be selected, got format=%q query=%+v", format, query)
	}
}

func TestInferCredentialFormatFromVPRequestNoFormat(t *testing.T) {
	envelope := &resolvedRequestEnvelope{
		DecodedPayload: map[string]interface{}{
			"dcql_query": map[string]interface{}{
				"credentials": []interface{}{
					map[string]interface{}{
						"id": "test_cred",
					},
				},
			},
		},
	}
	format, query := inferCredentialQueryFromVPRequest(envelope)
	if format != "" {
		t.Fatalf("expected empty format, got %q", format)
	}
	if query != nil {
		t.Fatalf("expected no Credential Query, got %+v", query)
	}
}

// TestPresentationOptionsPreferAHeldCredential proves a request that names
// neither a format nor a configuration is answered with a Credential the
// wallet holds that satisfies its query, whatever configuration that
// Credential is of, and that a configuration is inferred for the wallet to
// obtain only when it holds none.
func TestPresentationOptionsPreferAHeldCredential(t *testing.T) {
	raw := signedCredentialJWTWithClaims(t, "did:key:zExampleHolder")
	var query map[string]interface{}
	if err := json.Unmarshal([]byte(w3cDegreeQuery("jwt_vc_json", `[["`+expandedUniversityDegreeCredentialType+`"]]`)), &query); err != nil {
		t.Fatalf("decode query: %v", err)
	}
	envelope := &resolvedRequestEnvelope{DecodedPayload: map[string]interface{}{"dcql_query": query}}
	issuer := ownIssuerMetadataServer(t, ownIssuerTestConfigurations())
	server := &walletHarnessServer{issuerBaseURL: issuer.URL, httpClient: issuer.Client()}
	ctx := context.Background()

	held := walletCredentialMaterial{
		CredentialID:              "imported",
		CredentialJWT:             raw,
		Format:                    "jwt_vc_json",
		CredentialConfigurationID: "AnIssuersOwnConfiguration",
		UpdatedAt:                 time.Now().UTC(),
	}
	other := held
	other.CredentialID = "another"
	wallet := &walletMaterial{Credentials: map[string]walletCredentialMaterial{"imported": held, "another": other}}

	options := server.preparePresentationCredentialOptions(ctx, credentialSelectionOptions{}, wallet, envelope)
	if options.CredentialID != "another" || options.CredentialConfigID != "AnIssuersOwnConfiguration" || options.CredentialFormat != "jwt_vc_json" {
		t.Fatalf("want the held Credential with the lowest id, got %+v", options)
	}
	wallet.CredentialID = "imported"
	if options := server.preparePresentationCredentialOptions(ctx, credentialSelectionOptions{}, wallet, envelope); options.CredentialID != "imported" {
		t.Fatalf("want the active Credential kept, got %q", options.CredentialID)
	}
	if options := server.preparePresentationCredentialOptions(ctx, credentialSelectionOptions{CredentialID: "another"}, wallet, envelope); options.CredentialID != "another" || options.CredentialConfigID != "AnIssuersOwnConfiguration" {
		t.Fatalf("want the Credential named by id with its own configuration, got %+v", options)
	}
	if options := server.preparePresentationCredentialOptions(ctx, credentialSelectionOptions{CredentialConfigID: "UniversityDegreeCredentialJWT"}, wallet, envelope); options.CredentialID != "" || options.CredentialConfigID != "UniversityDegreeCredentialJWT" {
		t.Fatalf("a named configuration must be followed, got %+v", options)
	}

	empty := &walletMaterial{}
	options = server.preparePresentationCredentialOptions(ctx, credentialSelectionOptions{}, empty, envelope)
	if options.CredentialID != "" || options.CredentialConfigID != "UniversityDegreeCredentialJWT" || options.CredentialFormat != "jwt_vc_json" {
		t.Fatalf("a wallet that holds no match must infer the configuration to obtain, got %+v", options)
	}
}

func TestInferCredentialFormatFromVPRequestNilEnvelope(t *testing.T) {
	format, query := inferCredentialQueryFromVPRequest(nil)
	if format != "" || query != nil {
		t.Fatalf("expected empty results for nil envelope, got format=%q query=%+v", format, query)
	}
}

func TestHandleAuthorizeRedirectsToConsentFlow(t *testing.T) {
	server := &walletHarnessServer{
		targetHost:    "protocolsoup.com",
		allowExternal: true,
		guard:         outbound.Guard{Lookup: lookupPublicUnicastIPs},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", server.handleAuthorize)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	requestURI := "https://suite.example/request/abc"
	resp, err := client.Get(ts.URL + "/authorize?" + url.Values{
		"client_id":          {"x509_hash:abc"},
		"request_uri":        {requestURI},
		"request_uri_method": {"post"},
	}.Encode())
	if err != nil {
		t.Fatalf("GET /authorize: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	location := resp.Header.Get("Location")
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	query := parsed.Query()
	if query.Get("request_uri") != requestURI {
		t.Fatalf("request_uri = %q", query.Get("request_uri"))
	}
	if query.Get("request_uri_method") != "post" {
		t.Fatalf("request_uri_method = %q", query.Get("request_uri_method"))
	}
	if !strings.Contains(query.Get("uri"), "openid4vp://authorize?") {
		t.Fatalf("uri = %q", query.Get("uri"))
	}
}

// TestFetchRequestObjectPOSTChecksWalletNonce covers OID4VP 1.0 Section
// 5.10.1: the Wallet sends a wallet_nonce on POST request_uri retrieval and
// "MUST terminate request processing" unless the request object carries the
// same value in its wallet_nonce claim.
// unsignedAuthorizationRequestURI returns an Authorization Request that is not
// signed, as the openid4vp: URI a wallet is handed: its parameters are the
// request (OID4VP 1.0 Section 5.9.3).
func unsignedAuthorizationRequestURI(parameters map[string]string) string {
	query := url.Values{}
	for name, value := range parameters {
		query.Set(name, value)
	}
	return (&url.URL{Scheme: "openid4vp", Host: "authorize", RawQuery: query.Encode()}).String()
}

// redirectURIRequestParameters returns the parameters of a redirect_uri
// request for the verifier the test wallet treats as its own.
func redirectURIRequestParameters() map[string]string {
	return map[string]string{
		"response_type":   "vp_token",
		"client_id":       "redirect_uri:https://verifier.example/oid4vp/response",
		"response_mode":   "direct_post",
		"response_uri":    "https://verifier.example/oid4vp/response",
		"nonce":           "nonce-123",
		"state":           "state-123",
		"dcql_query":      `{"credentials":[{"id":"degree","format":"dc+sd-jwt","meta":{"vct_values":["https://protocolsoup.com/credentials/university_degree"]}}]}`,
		"client_metadata": `{"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["ES256"],"kb-jwt_alg_values":["ES256"]}}}`,
	}
}

func redirectURIRequestWallet() *walletHarnessServer {
	return &walletHarnessServer{
		targetHost:        "verifier.example",
		targetResponseURI: "https://verifier.example/oid4vp/response",
	}
}

// TestUnsignedRedirectURIRequestIsReadFromItsParameters covers the request
// OID4VP 1.0 Section 5.9.3 defines for the redirect_uri Client Identifier
// Prefix: it is not signed, so the wallet reads it from the Authorization
// Request parameters, with the object parameters JSON-serialized (Section 5.1).
func TestUnsignedRedirectURIRequestIsReadFromItsParameters(t *testing.T) {
	server := redirectURIRequestWallet()
	parameters := redirectURIRequestParameters()
	// Section 5: "The Wallet MUST ignore any unrecognized parameters, other
	// than the transaction_data parameter".
	parameters["x_protocolsoup_extension"] = "ignored"
	requestURI := unsignedAuthorizationRequestURI(parameters)

	envelope, requestContext, trust, err := server.resolveWalletPresentationContext(context.Background(), apiWalletRequest{OpenID4VP: requestURI})
	if err != nil {
		t.Fatalf("resolve unsigned request: %v", err)
	}
	if envelope.RequestJWT != "" || envelope.RequestURI != "" || envelope.DecodedHeader != nil {
		t.Fatalf("an unsigned request has no request object, got request %q request_uri %q header %v", envelope.RequestJWT, envelope.RequestURI, envelope.DecodedHeader)
	}
	if envelope.AuthorizationRequestURI != requestURI || envelope.RequestURISource != "authorization_request_parameters" {
		t.Fatalf("envelope does not keep the request as it arrived: %q from %q", envelope.AuthorizationRequestURI, envelope.RequestURISource)
	}
	query, _ := envelope.DecodedPayload["dcql_query"].(map[string]interface{})
	if credentials, _ := query["credentials"].([]interface{}); len(credentials) != 1 {
		t.Fatalf("dcql_query was not decoded from its JSON-serialized string: %v", envelope.DecodedPayload["dcql_query"])
	}
	if requestContext.ClientID != parameters["client_id"] || requestContext.Nonce != "nonce-123" || requestContext.State != "state-123" ||
		requestContext.ResponseURI != parameters["response_uri"] || requestContext.ResponseMode != "direct_post" || !requestContext.Trusted {
		t.Fatalf("request context = %+v", requestContext)
	}
	if _, listed := requestContext.VPFormatsSupported["dc+sd-jwt"]; !listed {
		t.Fatalf("client_metadata vp_formats_supported was not read: %v", requestContext.VPFormatsSupported)
	}
	if len(vc.ParseDCQLCredentialRequirements(requestContext.DCQLQuery)) != 1 {
		t.Fatalf("request context DCQL query = %q", requestContext.DCQLQuery)
	}
	if trust.ClientIDPrefix != "redirect_uri" || trust.RequestObjectVerification != nil {
		t.Fatalf("trust = %+v, want the redirect_uri prefix with no request object to verify", trust)
	}
	if err := server.ensurePresentationRequestTrust(trust, true, false); err != nil {
		t.Fatalf("an unsigned redirect_uri request from the wallet's verifier must be answerable: %v", err)
	}
	repeated, _, _, err := server.resolveWalletPresentationContext(context.Background(), apiWalletRequest{OpenID4VP: requestURI})
	if err != nil || repeated.RequestID != envelope.RequestID || !strings.HasPrefix(envelope.RequestID, "ext-") {
		t.Fatalf("request id of an unsigned request is not stable: %q then %q (%v)", envelope.RequestID, repeated.RequestID, err)
	}

	t.Run("response_uri omitted", func(t *testing.T) {
		// Section 5.9.3: "The Verifier MAY omit the redirect_uri
		// Authorization Request parameter (or response_uri when Response
		// Mode direct_post is used)."
		parameters := redirectURIRequestParameters()
		delete(parameters, "response_uri")
		_, requestContext, _, err := server.resolveWalletPresentationContext(context.Background(), apiWalletRequest{OpenID4VP: unsignedAuthorizationRequestURI(parameters)})
		if err != nil {
			t.Fatalf("resolve request without response_uri: %v", err)
		}
		if requestContext.ResponseURI != "https://verifier.example/oid4vp/response" {
			t.Fatalf("Response URI = %q, want the URI the Client Identifier names", requestContext.ResponseURI)
		}
	})

	refusals := []struct {
		name   string
		change func(parameters map[string]string) string
		want   string
	}{
		{
			name: "response_uri names another URI",
			change: func(parameters map[string]string) string {
				parameters["response_uri"] = "https://attacker.example/oid4vp/response"
				return ""
			},
			want: `is not the Response URI that client_id "redirect_uri:https://verifier.example/oid4vp/response" names`,
		},
		{
			name:   "parameter included twice",
			change: func(map[string]string) string { return "&nonce=second" },
			want:   "authorization request parameter nonce is included more than once",
		},
		{
			name: "dcql_query not JSON-serialized",
			change: func(parameters map[string]string) string {
				parameters["dcql_query"] = "credentials"
				return ""
			},
			want: "authorization request parameter dcql_query is not JSON-serialized",
		},
		{
			name: "request_uri_method without request_uri",
			change: func(parameters map[string]string) string {
				parameters["request_uri_method"] = "post"
				return ""
			},
			want: "request_uri_method is present in an authorization request that has no request_uri",
		},
		{
			name: "prefix whose request must be signed",
			change: func(parameters map[string]string) string {
				parameters["client_id"] = "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk"
				return ""
			},
			want: "a request using the x509_hash Client Identifier Prefix must be signed, and this one carries no request object",
		},
		{
			name: "no Client Identifier Prefix",
			change: func(parameters map[string]string) string {
				parameters["client_id"] = "example-client"
				return ""
			},
			want: "so it would name a pre-registered client, and this wallet has none",
		},
		{
			name: "nonce sent without a value",
			change: func(parameters map[string]string) string {
				parameters["nonce"] = ""
				return ""
			},
			want: "authorization request is missing nonce",
		},
	}
	for _, refusal := range refusals {
		t.Run(refusal.name, func(t *testing.T) {
			parameters := redirectURIRequestParameters()
			suffix := refusal.change(parameters)
			_, _, _, err := server.resolveWalletPresentationContext(context.Background(), apiWalletRequest{OpenID4VP: unsignedAuthorizationRequestURI(parameters) + suffix})
			if err == nil || !strings.Contains(err.Error(), refusal.want) {
				t.Fatalf("error = %v, want it to contain %q", err, refusal.want)
			}
		})
	}

	t.Run("transaction_data", func(t *testing.T) {
		parameters := redirectURIRequestParameters()
		parameters["transaction_data"] = `["` + base64.RawURLEncoding.EncodeToString([]byte(`{"type":"https://example.com/transaction","credential_ids":["degree"]}`)) + `"]`
		_, _, _, err := server.resolveWalletPresentationContext(context.Background(), apiWalletRequest{OpenID4VP: unsignedAuthorizationRequestURI(parameters)})
		if !errors.Is(err, errInvalidTransactionData) {
			t.Fatalf("error = %v, want invalid_transaction_data", err)
		}
	})
}

// TestRequestObjectUnderRedirectURIPrefixIsRefused covers OID4VP 1.0 Section
// 5.9.3, "Requests using the redirect_uri Client Identifier Prefix cannot be
// signed because there is no method for the Wallet to obtain a trusted key for
// verification", together with RFC 9101 Section 6.2: the wallet has no key
// associated with the client, so it answers invalid_request_object on every
// path that would present.
func TestRequestObjectUnderRedirectURIPrefixIsRefused(t *testing.T) {
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate request signing key: %v", err)
	}
	requestJWT := signECDSAJWT(t, signingKey, jwt.MapClaims{
		"jti":           "req-123",
		"state":         "state-123",
		"nonce":         "nonce-123",
		"client_id":     "redirect_uri:https://verifier.example/oid4vp/response",
		"response_type": "vp_token",
		"response_mode": "direct_post",
		"response_uri":  "https://verifier.example/oid4vp/response",
		"dcql_query": map[string]interface{}{
			"credentials": []interface{}{map[string]interface{}{"id": "credential-query"}},
		},
	}, map[string]interface{}{"typ": "oauth-authz-req+jwt", "kid": "verifier-key-1"})

	server := redirectURIRequestWallet()
	server.walletSessionTTL = 10 * time.Minute
	server.wallets = make(map[string]*walletMaterial)

	_, _, trust, err := server.resolveWalletPresentationContext(context.Background(), apiWalletRequest{RequestJWT: requestJWT})
	if err != nil {
		t.Fatalf("resolve request object: %v", err)
	}
	if trust.ClientIDPrefix != "redirect_uri" || trust.RequestObjectVerification == nil || trust.RequestObjectVerification.Verified {
		t.Fatalf("trust = %+v, want a redirect_uri request object reported as not verified", trust)
	}
	trustErr := server.ensurePresentationRequestTrust(trust, true, true)
	if !errors.Is(trustErr, errInvalidRequestObject) {
		t.Fatalf("trust error = %v, want invalid_request_object", trustErr)
	}

	paths := []struct {
		name    string
		handler http.HandlerFunc
		body    string
	}{
		{name: "preview", handler: server.handleAPIPreview, body: fmt.Sprintf(`{"request":%q}`, requestJWT)},
		{name: "present", handler: server.handleAPIPresent, body: fmt.Sprintf(`{"request":%q,"approve_external_trust":true}`, requestJWT)},
		{name: "submit", handler: server.handleSubmit, body: fmt.Sprintf(`{"mode":"one_click","request_id":"req-123","request":%q}`, requestJWT)},
		{name: "build_presentation", handler: server.handleSubmit, body: fmt.Sprintf(`{"mode":"stepwise","step":"build_presentation","request_id":"req-123","request":%q}`, requestJWT)},
		{name: "submit_response", handler: server.handleSubmit, body: fmt.Sprintf(`{"mode":"stepwise","step":"submit_response","request_id":"req-123","request":%q}`, requestJWT)},
	}
	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			path.handler(recorder, httptest.NewRequest(http.MethodPost, "https://wallet.example/"+path.name, strings.NewReader(path.body)))
			var refusal map[string]string
			if err := json.Unmarshal(recorder.Body.Bytes(), &refusal); err != nil {
				t.Fatalf("decode refusal: %v (%s)", err, recorder.Body.String())
			}
			if recorder.Code != http.StatusBadRequest || refusal["error"] != "invalid_request_object" {
				t.Fatalf("status %d error %q, want 400 invalid_request_object: %s", recorder.Code, refusal["error"], recorder.Body.String())
			}
			if !strings.Contains(refusal["error_description"], "a request using the redirect_uri Client Identifier Prefix cannot be signed") {
				t.Fatalf("error_description = %q", refusal["error_description"])
			}
		})
	}
}

// TestClientIdentifierWithoutSupportedPrefixIsRefused covers OID4VP 1.0
// Section 5.9.2. A Client Identifier with no prefix references a
// pre-registered client, which "needs to be known to the Wallet in advance of
// the Authorization Request", and one with an unrecognised prefix may be
// treated the same way or refused. This wallet registers no Verifiers, so it
// refuses both rather than answer a client it cannot identify.
func TestClientIdentifierWithoutSupportedPrefixIsRefused(t *testing.T) {
	server := redirectURIRequestWallet()
	for _, clientID := range []string{"example-client", "https://verifier.example", "did:example:verifier"} {
		t.Run(clientID, func(t *testing.T) {
			token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
				"jti":           "req-123",
				"nonce":         "nonce-123",
				"client_id":     clientID,
				"response_type": "vp_token",
				"response_mode": "direct_post",
				"response_uri":  "https://verifier.example/oid4vp/response",
				"dcql_query": map[string]interface{}{
					"credentials": []interface{}{map[string]interface{}{"id": "credential-query"}},
				},
			})
			token.Header["typ"] = "oauth-authz-req+jwt"
			requestJWT, err := token.SignedString([]byte("wallet-harness-test-secret"))
			if err != nil {
				t.Fatalf("sign request jwt: %v", err)
			}
			_, err = resolveRequestObjectContext(server, "req-123", requestJWT, true)
			if err == nil || !strings.Contains(err.Error(), "so it would name a pre-registered client, and this wallet has none") {
				t.Fatalf("request object: error = %v, want the pre-registered client refusal", err)
			}

			parameters := redirectURIRequestParameters()
			parameters["client_id"] = clientID
			_, _, _, err = server.resolveWalletPresentationContext(context.Background(), apiWalletRequest{OpenID4VP: unsignedAuthorizationRequestURI(parameters)})
			if err == nil || !strings.Contains(err.Error(), "so it would name a pre-registered client, and this wallet has none") {
				t.Fatalf("unsigned request: error = %v, want the pre-registered client refusal", err)
			}
		})
	}
}

func TestParseOpenID4VPURIReadsUnsignedRequestParameters(t *testing.T) {
	parsed, err := parseOpenID4VPURI(unsignedAuthorizationRequestURI(redirectURIRequestParameters()))
	if err != nil {
		t.Fatalf("parseOpenID4VPURI: %v", err)
	}
	if parsed.RequestURI != "" || parsed.RequestJWT != "" || parsed.RequestURIMethod != "" {
		t.Fatalf("an unsigned request has no request object, request_uri or request_uri_method: %+v", parsed)
	}
	if parsed.Parameters.Get("response_type") != "vp_token" || parsed.ClientID != "redirect_uri:https://verifier.example/oid4vp/response" {
		t.Fatalf("parameters = %v", parsed.Parameters)
	}
	if _, err := parseOpenID4VPURI("openid4vp://authorize?state=state-123"); err == nil {
		t.Fatal("a URI that carries no request must be refused")
	}
}

func TestHandleAuthorizePassesUnsignedRequestToConsentFlow(t *testing.T) {
	server := &walletHarnessServer{targetHost: "verifier.example"}
	parameters := url.Values{}
	for name, value := range redirectURIRequestParameters() {
		parameters.Set(name, value)
	}

	recorder := httptest.NewRecorder()
	server.handleAuthorize(recorder, httptest.NewRequest(http.MethodGet, "https://wallet.example/authorize?"+parameters.Encode(), nil))
	if recorder.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302: %s", recorder.Code, recorder.Body.String())
	}
	location, err := url.Parse(recorder.Header().Get("Location"))
	if err != nil || location.Path != "/" {
		t.Fatalf("Location = %q (%v)", recorder.Header().Get("Location"), err)
	}
	parsed, err := parseOpenID4VPURI(location.Query().Get("uri"))
	if err != nil {
		t.Fatalf("the consent flow was not handed an openid4vp: request: %v", err)
	}
	for name := range parameters {
		if parsed.Parameters.Get(name) != parameters.Get(name) {
			t.Fatalf("parameter %s = %q, want %q", name, parsed.Parameters.Get(name), parameters.Get(name))
		}
	}

	parameters.Del("client_id")
	recorder = httptest.NewRecorder()
	server.handleAuthorize(recorder, httptest.NewRequest(http.MethodGet, "https://wallet.example/authorize?"+parameters.Encode(), nil))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("a request with neither request_uri nor client_id answered %d, want 400", recorder.Code)
	}
}

func TestFetchRequestObjectPOSTChecksWalletNonce(t *testing.T) {
	signWithWalletNonce := func(t *testing.T, walletNonce interface{}) string {
		t.Helper()
		claims := jwt.MapClaims{
			"jti":           "req-123",
			"state":         "state-123",
			"nonce":         "nonce-123",
			"client_id":     "x509_san_dns:verifier.example",
			"response_type": "vp_token",
			"response_mode": "direct_post",
			"response_uri":  "https://protocolsoup.com/oid4vp/response",
		}
		if walletNonce != nil {
			claims["wallet_nonce"] = walletNonce
		}
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		token.Header["typ"] = "oauth-authz-req+jwt"
		signed, err := token.SignedString([]byte("wallet-harness-test-secret"))
		if err != nil {
			t.Fatalf("sign request jwt: %v", err)
		}
		return signed
	}

	for name, tc := range map[string]struct {
		claim   func(sent string) interface{}
		wantErr bool
	}{
		"echoed nonce":     {func(sent string) interface{} { return sent }, false},
		"claim missing":    {func(string) interface{} { return nil }, true},
		"different nonce":  {func(sent string) interface{} { return sent + "-tampered" }, true},
		"non-string claim": {func(string) interface{} { return 42 }, true},
	} {
		t.Run(name, func(t *testing.T) {
			var sawNonce string
			var served string
			requestServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Fatalf("unexpected method %s", r.Method)
				}
				if err := r.ParseForm(); err != nil {
					t.Fatalf("ParseForm: %v", err)
				}
				sawNonce = strings.TrimSpace(r.Form.Get("wallet_nonce"))
				if sawNonce == "" {
					t.Fatal("expected wallet_nonce")
				}
				served = signWithWalletNonce(t, tc.claim(sawNonce))
				w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
				_, _ = w.Write([]byte(served))
			}))
			defer requestServer.Close()

			host, _ := url.Parse(requestServer.URL)
			server := &walletHarnessServer{httpClient: requestServer.Client(), targetHost: host.Host}
			gotJWT, _, err := server.fetchRequestObject(context.Background(), requestServer.URL, "post")
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "wallet_nonce") {
					t.Fatalf("expected the wallet to terminate on a wallet_nonce mismatch, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("fetchRequestObject(post): %v", err)
			}
			if gotJWT != served {
				t.Fatalf("unexpected JWT %q", gotJWT)
			}
		})
	}
}

func TestResolveRequestContextRejectsRedirectURIWithResponseURI(t *testing.T) {
	responseURI := "https://protocolsoup.com/oid4vp/response"
	server := &walletHarnessServer{
		targetHost:        "protocolsoup.com",
		targetResponseURI: responseURI,
	}
	claims := jwt.MapClaims{
		"jti":           "req-123",
		"nonce":         "nonce-123",
		"client_id":     "redirect_uri:" + responseURI,
		"response_type": "vp_token",
		"response_mode": "direct_post",
		"response_uri":  responseURI,
		"redirect_uri":  "https://protocolsoup.com/callback",
		"dcql_query": map[string]interface{}{
			"credentials": []interface{}{map[string]interface{}{"id": "credential-query"}},
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	token.Header["typ"] = "oauth-authz-req+jwt"
	requestJWT, err := token.SignedString([]byte("wallet-harness-test-secret"))
	if err != nil {
		t.Fatalf("sign request: %v", err)
	}
	_, err = resolveRequestObjectContext(server, "req-123", requestJWT, true)
	if err == nil || !strings.Contains(err.Error(), "must not include redirect_uri") {
		t.Fatalf("expected redirect_uri rejection, got %v", err)
	}
}

// TestResolveRequestContextIgnoresUnrecognizedParameters covers OID4VP 1.0
// Section 5: "The Wallet MUST ignore any unrecognized parameters, other than
// the transaction_data parameter." The draft presentation_definition and
// client_id_scheme parameters are not defined by 1.0, so a request carrying
// them resolves exactly as one without them.
func TestResolveRequestContextIgnoresUnrecognizedParameters(t *testing.T) {
	responseURI := "https://protocolsoup.com/oid4vp/response"
	server := &walletHarnessServer{
		targetHost:        "protocolsoup.com",
		targetResponseURI: responseURI,
	}
	claims := jwt.MapClaims{
		"jti":           "req-123",
		"nonce":         "nonce-123",
		"client_id":     "redirect_uri:" + responseURI,
		"response_type": "vp_token",
		"response_mode": "direct_post",
		"response_uri":  responseURI,
		"dcql_query": map[string]interface{}{
			"credentials": []interface{}{map[string]interface{}{"id": "credential-query"}},
		},
		"presentation_definition": map[string]interface{}{
			"id":                "pd-123",
			"input_descriptors": []interface{}{map[string]interface{}{"id": "descriptor"}},
		},
		"client_id_scheme": "x509_san_dns",
		"x-unrecognized":   map[string]interface{}{"nested": true},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	token.Header["typ"] = "oauth-authz-req+jwt"
	requestJWT, err := token.SignedString([]byte("wallet-harness-test-secret"))
	if err != nil {
		t.Fatalf("sign request: %v", err)
	}
	requestContext, err := resolveRequestObjectContext(server, "req-123", requestJWT, true)
	if err != nil {
		t.Fatalf("unrecognized parameters must be ignored, got %v", err)
	}
	if requestContext.ResponseURI != responseURI || requestContext.Nonce != "nonce-123" {
		t.Fatalf("unexpected request context %+v", requestContext)
	}
	if !strings.Contains(requestContext.DCQLQuery, "credential-query") {
		t.Fatalf("dcql_query must still drive the request, got %q", requestContext.DCQLQuery)
	}
}

func TestResolveRequestContextRejectsUnknownClientIDPrefix(t *testing.T) {
	responseURI := "https://protocolsoup.com/oid4vp/response"
	server := &walletHarnessServer{
		targetHost:        "protocolsoup.com",
		targetResponseURI: responseURI,
	}
	claims := jwt.MapClaims{
		"jti":           "req-123",
		"nonce":         "nonce-123",
		"client_id":     "invalid_scheme:attacker",
		"response_type": "vp_token",
		"response_mode": "direct_post",
		"response_uri":  responseURI,
		"dcql_query": map[string]interface{}{
			"credentials": []interface{}{map[string]interface{}{"id": "credential-query"}},
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	token.Header["typ"] = "oauth-authz-req+jwt"
	requestJWT, err := token.SignedString([]byte("wallet-harness-test-secret"))
	if err != nil {
		t.Fatalf("sign request: %v", err)
	}
	_, err = resolveRequestObjectContext(server, "req-123", requestJWT, true)
	if err == nil || !strings.Contains(err.Error(), "unsupported Client Identifier Prefix") {
		t.Fatalf("expected unknown scheme rejection, got %v", err)
	}
}

func TestDisclosureClaimsFromDCQLExactEmptyMeansNone(t *testing.T) {
	claims := disclosureClaimsFromDCQL(`{"credentials":[{"id":"credential","format":"dc+sd-jwt"}]}`)
	if len(claims) != 0 {
		t.Fatalf("expected no claims for empty DCQL claims, got %v", claims)
	}
	claims = disclosureClaimsFromDCQL(`{"credentials":[{"id":"credential","format":"dc+sd-jwt","claims":[{"path":["family_name"]},{"path":["address","street"]}]}]}`)
	if !containsString(claims, "family_name") || !containsString(claims, "street") {
		t.Fatalf("unexpected claims %v", claims)
	}
	resolved, exact := resolvePresentationDisclosureClaims(nil, `{"credentials":[{"id":"credential","format":"dc+sd-jwt"}]}`)
	if !exact || len(resolved) != 0 {
		t.Fatalf("expected exact empty selection, got exact=%v claims=%v", exact, resolved)
	}
}

func TestWrapDCQLKeyedVPToken(t *testing.T) {
	wrapped, err := wrapDCQLKeyedVPToken(
		`{"credentials":[{"id":"pid","format":"dc+sd-jwt"}]}`,
		"eyJhbGciOiJFUzI1NiJ9.e30.sig~disclosure~",
		"dc+sd-jwt",
		map[string]bool{"pid": true},
	)
	if err != nil {
		t.Fatalf("wrapDCQLKeyedVPToken: %v", err)
	}
	var keyed map[string][]string
	if err := json.Unmarshal([]byte(wrapped), &keyed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(keyed["pid"]) != 1 {
		t.Fatalf("unexpected keyed token %v", keyed)
	}
}

// TestWrapDCQLKeyedVPTokenEncodesEachFormatAsAppendixBDefines proves OID4VP 1.0
// Section 8.1, "Each Presentation is represented as a string or object,
// depending on the format as defined in Appendix B": a jwt_vc_json
// Presentation is a JSON string and an ldp_vc Presentation is a JSON object,
// not that object encoded into a string.
func TestWrapDCQLKeyedVPTokenEncodesEachFormatAsAppendixBDefines(t *testing.T) {
	wrap := func(format string, presentation string) json.RawMessage {
		t.Helper()
		wrapped, err := wrapDCQLKeyedVPToken(
			`{"credentials":[{"id":"degree","format":"`+format+`"}]}`,
			presentation,
			format,
			map[string]bool{"degree": true},
		)
		if err != nil {
			t.Fatalf("wrapDCQLKeyedVPToken(%s): %v", format, err)
		}
		var keyed map[string][]json.RawMessage
		if err := json.Unmarshal([]byte(wrapped), &keyed); err != nil {
			t.Fatalf("unmarshal %s vp_token: %v", format, err)
		}
		if len(keyed) != 1 || len(keyed["degree"]) != 1 {
			t.Fatalf("expected one Presentation under the degree query id, got %s", wrapped)
		}
		return keyed["degree"][0]
	}

	jwtEntry := wrap("jwt_vc_json", "eyJhbGciOiJFUzI1NiJ9.e30.sig")
	var jwtPresentation string
	if err := json.Unmarshal(jwtEntry, &jwtPresentation); err != nil || jwtPresentation != "eyJhbGciOiJFUzI1NiJ9.e30.sig" {
		t.Fatalf("a jwt_vc_json Presentation must be a JSON string, got %s", jwtEntry)
	}

	ldpPresentation := `{"type":["VerifiablePresentation"],"holder":"did:jwk:holder"}`
	ldpEntry := wrap("ldp_vc", ldpPresentation)
	var ldpObject map[string]interface{}
	if err := json.Unmarshal(ldpEntry, &ldpObject); err != nil {
		t.Fatalf("an ldp_vc Presentation must be a JSON object, got %s", ldpEntry)
	}
	if asString(ldpObject["holder"]) != "did:jwk:holder" {
		t.Fatalf("unexpected ldp_vc Presentation %s", ldpEntry)
	}

	if _, err := wrapDCQLKeyedVPToken(
		`{"credentials":[{"id":"degree","format":"ldp_vc"}]}`,
		"eyJhbGciOiJFUzI1NiJ9.e30.sig",
		"ldp_vc",
		map[string]bool{"degree": true},
	); err == nil || !strings.Contains(err.Error(), "ldp_vc presentation is not a JSON object") {
		t.Fatalf("expected a non-object ldp_vc presentation to be refused, got %v", err)
	}
}

// TestWrapDCQLKeyedVPTokenOmitsUnmatchedOptionalCredential proves OID4VP
// optional credential_sets behaviour: only the matched Credential Query id is
// present in vp_token even when another same-format query is in the DCQL.
func TestWrapDCQLKeyedVPTokenOmitsUnmatchedOptionalCredential(t *testing.T) {
	dcql := `{
		"credentials": [
			{"id":"real","format":"dc+sd-jwt","meta":{"vct_values":["https://protocolsoup.com/oid4vci/credential-types/university-degree"]}},
			{"id":"optional_other","format":"dc+sd-jwt","meta":{"vct_values":["urn:example:never"]}}
		],
		"credential_sets": [
			{"options":[["real"]]},
			{"options":[["optional_other"]],"required":false}
		]
	}`
	wrapped, err := wrapDCQLKeyedVPToken(
		dcql,
		"eyJhbGciOiJFUzI1NiJ9.e30.sig~disclosure~",
		"dc+sd-jwt",
		map[string]bool{"real": true},
	)
	if err != nil {
		t.Fatalf("wrapDCQLKeyedVPToken: %v", err)
	}
	var keyed map[string][]string
	if err := json.Unmarshal([]byte(wrapped), &keyed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(keyed) != 1 || len(keyed["real"]) != 1 {
		t.Fatalf("expected only real credential key, got %v", keyed)
	}
	if _, ok := keyed["optional_other"]; ok {
		t.Fatalf("optional unmatched credential must not appear in vp_token: %v", keyed)
	}
}

// OpenID4VP 1.0 Section 8.2 has the Wallet redirect the user agent to the
// redirect_uri the Verifier chose, and defines the value as an absolute URI.
// The wallet refuses only a value that is not one; it does not judge the
// scheme, the host or userinfo.
func TestRequireAbsoluteURI(t *testing.T) {
	for _, uri := range []string{
		"https://verifier.example/cb#response_code=abc",
		"https://verifier.example/cb?response_code=abc",
		"https://localhost:8443/test/a/callback#abc",
		"https://127.0.0.1/cb",
		"https://[::1]/cb",
		"https://user:secret@verifier.example/cb",
		"http://verifier.example/cb",
		"http://localhost:8080/oid4vp/result/abc",
		"com.verifier.app://callback?response_code=abc",
		"javascript:alert(1)",
		"data:text/html,x",
		"file:///etc/hosts",
		"https://verifier.example/cb/%23abc",
	} {
		if err := requireAbsoluteURI(uri); err != nil {
			t.Errorf("%q: %v, want an absolute URI accepted", uri, err)
		}
	}
	for _, uri := range []string{"/continue", "//verifier.example/continue", "continue#response_code=abc", "?response_code=abc"} {
		if err := requireAbsoluteURI(uri); err == nil || err.Error() != "redirect_uri is not an absolute URI (RFC 3986 Section 4.3)" {
			t.Errorf("%q: error %v, want the value refused as not absolute", uri, err)
		}
	}
	if err := requireAbsoluteURI("https://verifier.example/cb\x00"); err == nil {
		t.Error("a value with a control character parsed as a URI")
	}
}

func TestAddVerifierRedirectHoldsTheURIAndReportsIt(t *testing.T) {
	wallet := &walletMaterial{ScopeKey: "web:redirect-test", LastAccess: time.Now().UTC()}
	server := &walletHarnessServer{wallets: map[string]*walletMaterial{wallet.ScopeKey: wallet}}
	earlier := []walletLifecycleEvent{newWalletEvent("submission_result", "Submitted to Verifier", nil)}

	// Every absolute URI is held as the verifier sent it, whatever its scheme.
	for _, uri := range []string{
		"https://verifier.example/cb#response_code=abc",
		"http://verifier.example/cb?response_code=abc",
		"com.verifier.app://callback?response_code=abc",
		"https://verifier.example/cb/%23abc",
	} {
		response := map[string]interface{}{"_looking_glass_events": earlier}
		server.addVerifierRedirect(wallet, response, map[string]interface{}{"redirect_uri": uri}, earlier)
		if response["redirect_uri"] != uri {
			t.Fatalf("redirect_uri = %v, want %q as received", response["redirect_uri"], uri)
		}
		if _, refused := response["redirect_uri_not_followed"]; refused {
			t.Fatalf("redirect_uri_not_followed is set for %q: %v", uri, response)
		}
		redirectPath, _ := response["wallet_redirect_path"].(string)
		if wallet.PendingRedirect == nil || wallet.PendingRedirect.URI != uri || redirectPath != "/api/redirect/"+wallet.PendingRedirect.Handle || len(wallet.PendingRedirect.Handle) != 32 {
			t.Fatalf("wallet_redirect_path = %q, held = %+v", redirectPath, wallet.PendingRedirect)
		}
		events := response["_looking_glass_events"].([]walletLifecycleEvent)
		if len(events) != 2 || events[1].Type != "verifier_redirect" || events[1].Title != "Verifier Redirect" {
			t.Fatalf("events = %+v, want the earlier event and a verifier_redirect event", events)
		}
		data := events[1].Data
		if data["redirect_uri"] != uri || data["wallet_redirect_path"] != redirectPath || data["wallet_redirect_status"] != http.StatusSeeOther || data["rfc_reference"] != "OpenID4VP 1.0 Section 8.2" {
			t.Fatalf("event data = %v", data)
		}
	}

	held := wallet.PendingRedirect
	refused := map[string]interface{}{"_looking_glass_events": earlier}
	server.addVerifierRedirect(wallet, refused, map[string]interface{}{"redirect_uri": "/continue#response_code=abc"}, earlier)
	if _, set := refused["redirect_uri"]; set {
		t.Fatalf("redirect_uri is set for a value that is not a URI: %v", refused)
	}
	if _, set := refused["wallet_redirect_path"]; set {
		t.Fatalf("wallet_redirect_path is set for a value that is not a URI: %v", refused)
	}
	const reason = "redirect_uri is not an absolute URI (RFC 3986 Section 4.3)"
	if refused["redirect_uri_not_followed"] != reason {
		t.Fatalf("redirect_uri_not_followed = %v", refused["redirect_uri_not_followed"])
	}
	events := refused["_looking_glass_events"].([]walletLifecycleEvent)
	if len(events) != 2 || events[1].Title != "Verifier Redirect Not Followed" {
		t.Fatalf("events = %+v, want a Verifier Redirect Not Followed event", events)
	}
	if events[1].Data["redirect_uri"] != "/continue#response_code=abc" || events[1].Data["not_followed"] != reason {
		t.Fatalf("event data = %v, want the value as received and the reason", events[1].Data)
	}
	if wallet.PendingRedirect != held {
		t.Fatal("a value that is not a URI replaced the held redirect")
	}

	none := map[string]interface{}{"_looking_glass_events": earlier}
	server.addVerifierRedirect(wallet, none, map[string]interface{}{}, earlier)
	if len(none) != 1 || len(none["_looking_glass_events"].([]walletLifecycleEvent)) != 1 {
		t.Fatalf("a reply without redirect_uri changed the response: %v", none)
	}
}

// The wallet redirects the user agent itself: 303 See Other with the
// verifier's URI in Location, once per handle and for every scheme.
func TestVerifierRedirectEndpointRedirectsTheUserAgentOnce(t *testing.T) {
	wallet := &walletMaterial{ScopeKey: "web:redirect-test", LastAccess: time.Now().UTC()}
	server := &walletHarnessServer{wallets: map[string]*walletMaterial{wallet.ScopeKey: wallet}}
	mux := http.NewServeMux()
	server.registerRoutes(mux)
	walletServer := httptest.NewServer(mux)
	defer walletServer.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	request := func(method, redirectPath string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, walletRedirectRouteURL(t, walletServer.URL, redirectPath), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}

	for uri, location := range map[string]string{
		"https://verifier.example/cb#response_code=abc":         "https://verifier.example/cb#response_code=abc",
		"http://verifier.example/cb?response_code=abc":          "http://verifier.example/cb?response_code=abc",
		"https://user:secret@verifier.example/cb":               "https://user:secret@verifier.example/cb",
		"com.verifier.app://callback?response_code=abc":         "com.verifier.app://callback?response_code=abc",
		"javascript:alert(1)":                                   "javascript:alert(1)",
		"https://verifier.example/cb/%23abc":                    "https://verifier.example/cb/%23abc",
		"https://verifier.example/a b/\u00e9?response_code=abc": "https://verifier.example/a%20b/%C3%A9?response_code=abc",
	} {
		response := map[string]interface{}{}
		server.addVerifierRedirect(wallet, response, map[string]interface{}{"redirect_uri": uri}, nil)
		redirectPath := response["wallet_redirect_path"].(string)

		if resp := request(http.MethodPost, redirectPath); resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%q: POST answered %d, want 405", uri, resp.StatusCode)
		}
		resp := request(http.MethodGet, redirectPath)
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("%q: GET answered %d, want 303", uri, resp.StatusCode)
		}
		if got := resp.Header.Get("Location"); got != location {
			t.Fatalf("%q: Location = %q, want %q", uri, got, location)
		}
		if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%q: headers = %v", uri, resp.Header)
		}
		if body, _ := io.ReadAll(resp.Body); len(body) != 0 {
			t.Fatalf("%q: the redirect carries a body: %q", uri, body)
		}
		if wallet.PendingRedirect != nil {
			t.Fatalf("%q: the redirect is still held after it was answered", uri)
		}
		if resp := request(http.MethodGet, redirectPath); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%q: a second GET answered %d, want 404", uri, resp.StatusCode)
		}
	}

	if resp := request(http.MethodGet, "/api/redirect/unknown-handle"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("an unknown handle answered %d, want 404", resp.StatusCode)
	}

	// A session holds the redirect of its latest presentation only.
	first := map[string]interface{}{}
	server.addVerifierRedirect(wallet, first, map[string]interface{}{"redirect_uri": "https://verifier.example/first"}, nil)
	second := map[string]interface{}{}
	server.addVerifierRedirect(wallet, second, map[string]interface{}{"redirect_uri": "https://verifier.example/second"}, nil)
	if resp := request(http.MethodGet, first["wallet_redirect_path"].(string)); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("the earlier presentation's handle answered %d, want 404", resp.StatusCode)
	}
	if resp := request(http.MethodGet, second["wallet_redirect_path"].(string)); resp.Header.Get("Location") != "https://verifier.example/second" {
		t.Fatalf("Location = %q", resp.Header.Get("Location"))
	}
}

func TestHAIPAttestationJWTBuildersUseExpectedHeaders(t *testing.T) {
	attesterKey, attesterChain := createECDSACertificateChain(t, []string{"attester.example"}, "HAIP Attester")
	keyAttesterKey, keyAttesterChain := createECDSACertificateChain(t, []string{"key-attestation.example"}, "Key Attester")
	holderKey := generateECDSAKey(t)
	holderJWK := intcrypto.JWKFromECPublicKey(&holderKey.PublicKey, "holder-key")
	instanceKey := generateECDSAKey(t)
	const clientID = "protocolsoup-wallet"

	attestationJWT, err := buildClientAttestationJWT(
		attesterKey,
		encodeCertificateChain(attesterChain),
		clientID,
		intcrypto.JWKFromECPublicKey(&instanceKey.PublicKey, "client-instance"),
		time.Now().Add(5*time.Minute),
	)
	if err != nil {
		t.Fatalf("buildClientAttestationJWT: %v", err)
	}
	decodedAttestation, err := intcrypto.DecodeTokenWithoutValidation(attestationJWT)
	if err != nil {
		t.Fatalf("decode client attestation jwt: %v", err)
	}
	if got := strings.TrimSpace(asString(decodedAttestation.Header["typ"])); got != typOAuthClientAttestationJWT {
		t.Fatalf("client attestation typ = %q", got)
	}
	if asString(decodedAttestation.Payload["sub"]) != clientID {
		t.Fatalf("client attestation sub = %q", decodedAttestation.Payload["sub"])
	}

	popJWT, err := buildClientAttestationPoPJWT(instanceKey, clientID, "https://issuer.example/oid4vci", "pop-jti-1", time.Now().UTC(), "")
	if err != nil {
		t.Fatalf("buildClientAttestationPoPJWT: %v", err)
	}
	decodedPoP, err := intcrypto.DecodeTokenWithoutValidation(popJWT)
	if err != nil {
		t.Fatalf("decode client attestation pop jwt: %v", err)
	}
	if got := strings.TrimSpace(asString(decodedPoP.Header["typ"])); got != typOAuthClientAttestationPoPJWT {
		t.Fatalf("client attestation pop typ = %q", got)
	}
	if asString(decodedPoP.Payload["iss"]) != clientID {
		t.Fatalf("client attestation pop iss = %q, want %q", decodedPoP.Payload["iss"], clientID)
	}

	keyAttestationJWT, err := buildKeyAttestationJWT(
		keyAttesterKey,
		encodeCertificateChain(keyAttesterChain),
		[]intcrypto.JWK{holderJWK},
		"test-c-nonce",
		time.Now(),
		time.Now().Add(walletAttestedKeyLifetime),
	)
	if err != nil {
		t.Fatalf("buildKeyAttestationJWT: %v", err)
	}
	decodedKeyAttestation, err := intcrypto.DecodeTokenWithoutValidation(keyAttestationJWT)
	if err != nil {
		t.Fatalf("decode key attestation jwt: %v", err)
	}
	if got := strings.TrimSpace(asString(decodedKeyAttestation.Header["typ"])); got != typKeyAttestationJWT {
		t.Fatalf("key attestation typ = %q", got)
	}
	if asString(decodedKeyAttestation.Payload["nonce"]) != "test-c-nonce" {
		t.Fatalf("key attestation nonce = %q", decodedKeyAttestation.Payload["nonce"])
	}

	proofJWT, err := createCredentialProofJWTWithKeyAttestation(
		holderKey,
		"jwk",
		holderJWK,
		"test-c-nonce",
		"protocolsoup-wallet",
		"https://issuer.example/oid4vci",
		keyAttestationJWT,
	)
	if err != nil {
		t.Fatalf("createCredentialProofJWTWithKeyAttestation: %v", err)
	}
	decodedProof, err := intcrypto.DecodeTokenWithoutValidation(proofJWT)
	if err != nil {
		t.Fatalf("decode proof jwt: %v", err)
	}
	if got := strings.TrimSpace(asString(decodedProof.Header["typ"])); got != "openid4vci-proof+jwt" {
		t.Fatalf("proof typ = %q", got)
	}
	if _, ok := decodedProof.Header["key_attestation"]; !ok {
		t.Fatal("proof must carry key_attestation header")
	}
	if asString(decodedProof.Payload["nonce"]) != "test-c-nonce" {
		t.Fatalf("proof nonce = %q", decodedProof.Payload["nonce"])
	}
	// OID4VCI 1.0 Appendix F.1: iss is the client_id, and the proof names no
	// holder subject.
	if got := asString(decodedProof.Payload["iss"]); got != "protocolsoup-wallet" {
		t.Fatalf("proof iss = %q, want the client_id", got)
	}
	if _, ok := decodedProof.Payload["sub"]; ok {
		t.Fatal("proof must not carry sub")
	}

	anonymousProof, err := createCredentialProofJWTWithKeyAttestation(holderKey, "jwk", holderJWK, "test-c-nonce", "", "https://issuer.example/oid4vci", keyAttestationJWT)
	if err != nil {
		t.Fatalf("createCredentialProofJWTWithKeyAttestation without client_id: %v", err)
	}
	decodedAnonymous, err := intcrypto.DecodeTokenWithoutValidation(anonymousProof)
	if err != nil {
		t.Fatalf("decode anonymous proof jwt: %v", err)
	}
	if _, ok := decodedAnonymous.Payload["iss"]; ok {
		t.Fatal("proof without a client_id must omit iss")
	}
}

func TestHAIPBatchProofsShareSingleKeyAttestation(t *testing.T) {
	keyAttesterKey, keyAttesterChain := createECDSACertificateChain(t, []string{"key-attestation.example"}, "Key Attester")
	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("create wallet keyset: %v", err)
	}
	wallet := &walletMaterial{
		KeySet:           keySet,
		SigningAlgorithm: "ES256",
	}
	s := &walletHarnessServer{
		haipClientAttestation: &attestationJWKMaterial{},
		haipKeyAttestation: &attestationJWKMaterial{
			PrivateKey: keyAttesterKey,
			X5C:        encodeCertificateChain(keyAttesterChain),
		},
	}
	proofJWTs, proofKeys, err := s.createHAIPCredentialProofJWTs(
		wallet,
		"test-c-nonce",
		"https://issuer.example/oid4vci",
		"UniversityDegreeCredentialSDJWTHAIP",
		"dc+sd-jwt",
		[]string{"jwk"},
		2,
	)
	if err != nil {
		t.Fatalf("createHAIPCredentialProofJWTs: %v", err)
	}
	if len(proofJWTs) != 2 {
		t.Fatalf("proof count = %d, want 2", len(proofJWTs))
	}
	if len(proofKeys) != 2 || proofKeys[0].Thumbprint == "" || proofKeys[0].Thumbprint == proofKeys[1].Thumbprint {
		t.Fatalf("expected the keys of two distinct proofs, got %#v", holderKeyThumbprints(proofKeys))
	}
	ownKey, err := walletActiveHolderKey(wallet)
	if err != nil {
		t.Fatalf("walletActiveHolderKey: %v", err)
	}
	for index, proofKey := range proofKeys {
		if proofKey.Thumbprint == ownKey.Thumbprint {
			t.Fatalf("proof %d of a batch is by the wallet's own key, which the wallet uses again", index)
		}
	}

	var sharedAttestation string
	for i, proofJWT := range proofJWTs {
		decodedProof, decodeErr := intcrypto.DecodeTokenWithoutValidation(proofJWT)
		if decodeErr != nil {
			t.Fatalf("decode proof jwt %d: %v", i, decodeErr)
		}
		keyAttestationJWT := asString(decodedProof.Header["key_attestation"])
		if keyAttestationJWT == "" {
			t.Fatalf("proof %d missing key_attestation", i)
		}
		if i == 0 {
			sharedAttestation = keyAttestationJWT
			continue
		}
		if keyAttestationJWT != sharedAttestation {
			t.Fatal("HAIP 1.0 Section 4.5.1: batch proofs must carry the same key attestation JWT")
		}
	}

	decodedAttestation, err := intcrypto.DecodeTokenWithoutValidation(sharedAttestation)
	if err != nil {
		t.Fatalf("decode key attestation jwt: %v", err)
	}
	// OID4VCI 1.0 Appendix D.2: the software wallet backs no attack-potential
	// level, so its key attestation asserts none.
	for _, claim := range []string{"key_storage", "user_authentication"} {
		if value, present := decodedAttestation.Payload[claim]; present {
			t.Fatalf("key attestation asserts %s %v, which the software wallet cannot back", claim, value)
		}
	}
	attestedKeys, ok := decodedAttestation.Payload["attested_keys"].([]interface{})
	if !ok || len(attestedKeys) != 2 {
		t.Fatalf("attested_keys count = %#v, want 2", decodedAttestation.Payload["attested_keys"])
	}
	// OID4VCI 1.0 Appendix D.1, exp: "MUST be present if the attestation is
	// used with the JWT proof type." The wallet records it against each key.
	exp, ok := decodedAttestation.Payload["exp"].(float64)
	if !ok {
		t.Fatalf("key attestation exp = %#v, want a NumericDate", decodedAttestation.Payload["exp"])
	}
	for index, proofKey := range proofKeys {
		if proofKey.AttestedUntil.Unix() != int64(exp) {
			t.Fatalf("proof key %d is recorded to expire at %s, want the key attestation's exp %d", index, proofKey.AttestedUntil, int64(exp))
		}
	}
}

// TestAttestedProofNamesItsKeyByDIDForADIDBoundConfiguration proves a proof
// that carries a key attestation still names its key the way the Credential
// Configuration binds the Credential. OID4VCI 1.0 Appendix F.1: "If the
// Credential is to be bound to a DID, the kid refers to a DID URL which
// identifies a particular key in the DID Document that the Credential is to
// be bound to. It MUST NOT be present if jwk or x5c is present."
func TestAttestedProofNamesItsKeyByDIDForADIDBoundConfiguration(t *testing.T) {
	keyAttesterKey, keyAttesterChain := createECDSACertificateChain(t, []string{"key-attestation.example"}, "Key Attester")
	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("create wallet keyset: %v", err)
	}
	wallet := &walletMaterial{KeySet: keySet, SigningAlgorithm: "ES256"}
	s := &walletHarnessServer{
		haipClientAttestation: &attestationJWKMaterial{},
		haipKeyAttestation: &attestationJWKMaterial{
			PrivateKey: keyAttesterKey,
			X5C:        encodeCertificateChain(keyAttesterChain),
		},
	}
	for _, proofCount := range []int{1, 2} {
		proofJWTs, proofKeys, err := s.createHAIPCredentialProofJWTs(
			wallet,
			"test-c-nonce",
			"https://issuer.example/oid4vci",
			"UniversityDegreeCredentialJWT",
			"jwt_vc_json",
			[]string{"did:jwk", "did:key"},
			proofCount,
		)
		if err != nil {
			t.Fatalf("createHAIPCredentialProofJWTs(%d proofs): %v", proofCount, err)
		}
		if len(proofJWTs) != proofCount {
			t.Fatalf("proof count = %d, want %d", len(proofJWTs), proofCount)
		}
		for index, proofJWT := range proofJWTs {
			decoded, err := intcrypto.DecodeTokenWithoutValidation(proofJWT)
			if err != nil {
				t.Fatalf("decode proof %d: %v", index, err)
			}
			if _, present := decoded.Header["jwk"]; present {
				t.Fatalf("proof %d of a DID-bound configuration carries jwk beside kid", index)
			}
			kid := asString(decoded.Header["kid"])
			if !strings.HasPrefix(kid, "did:jwk:") {
				t.Fatalf("proof %d kid = %q, want a did:jwk DID URL", index, kid)
			}
			named, err := vc.RetrieveVerificationMethodJWK(kid, "authentication", nil)
			if err != nil {
				t.Fatalf("resolve proof %d kid: %v", index, err)
			}
			if named.Thumbprint() != proofKeys[index].Thumbprint {
				t.Fatalf("proof %d kid names key %s, want the proof key %s", index, named.Thumbprint(), proofKeys[index].Thumbprint)
			}
			if asString(decoded.Header["key_attestation"]) == "" {
				t.Fatalf("proof %d carries no key_attestation", index)
			}
		}
	}
}

func TestIsHAIPCredentialConfigurationID(t *testing.T) {
	if !isHAIPCredentialConfigurationID("UniversityDegreeCredentialSDJWTHAIP") {
		t.Fatal("expected SD-JWT HAIP configuration to be detected")
	}
	if !isHAIPCredentialConfigurationID("MobileDrivingLicenceMsoMdocHAIP") {
		t.Fatal("expected mdoc HAIP configuration to be detected")
	}
	if isHAIPCredentialConfigurationID("UniversityDegreeCredential") {
		t.Fatal("did not expect non-HAIP configuration to match")
	}
}

func TestHAIPDPoPProofBuilderIncludesHTMHTU(t *testing.T) {
	session, err := (&walletHarnessServer{}).newHAIPIssuanceSession()
	if err != nil {
		t.Fatalf("newHAIPIssuanceSession: %v", err)
	}
	proof, err := session.buildDPoPProof(http.MethodPost, "https://issuer.example/oid4vci/token", jwt.MapClaims{"nonce": "server-nonce"})
	if err != nil {
		t.Fatalf("buildDPoPProof: %v", err)
	}
	decoded, err := intcrypto.DecodeTokenWithoutValidation(proof)
	if err != nil {
		t.Fatalf("decode dpop proof: %v", err)
	}
	if asString(decoded.Payload["htm"]) != "POST" {
		t.Fatalf("dpop htm = %q", decoded.Payload["htm"])
	}
	if asString(decoded.Payload["htu"]) != "https://issuer.example/oid4vci/token" {
		t.Fatalf("dpop htu = %q", decoded.Payload["htu"])
	}
	if asString(decoded.Payload["nonce"]) != "server-nonce" {
		t.Fatalf("dpop nonce = %q", decoded.Payload["nonce"])
	}
}

func TestAuthorizationHeaderForAccessTokenUsesDPoPScheme(t *testing.T) {
	got := authorizationHeaderForAccessToken("DPoP", "access-token")
	if got != "DPoP access-token" {
		t.Fatalf("authorization header = %q", got)
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == strings.TrimSpace(target) {
			return true
		}
	}
	return false
}

// TestValidateAttestationX5CExcludesTheTrustAnchor proves the wallet accepts
// only an attestation chain HAIP 1.0 Sections 4.4.1 and 4.5.1 allow in x5c:
// the signing certificate first, no self-signed certificate, so no trust
// anchor.
func TestValidateAttestationX5CExcludesTheTrustAnchor(t *testing.T) {
	t.Parallel()
	leafKey, chain := createECDSACertificateChain(t, []string{"attester.example"}, "Attester")
	leafOnly := encodeCertificateChain(chain[:1])
	if err := validateAttestationX5C(leafOnly, &leafKey.PublicKey); err != nil {
		t.Fatalf("a leaf signed by an absent trust anchor must be accepted: %v", err)
	}
	err := validateAttestationX5C(encodeCertificateChain(chain), &leafKey.PublicKey)
	if err == nil || !strings.Contains(err.Error(), "self-signed") {
		t.Fatalf("a chain carrying the self-signed trust anchor must be refused, got %v", err)
	}
	otherKey := generateECDSAKey(t)
	if err := validateAttestationX5C(leafOnly, &otherKey.PublicKey); err == nil {
		t.Fatal("a leaf that does not carry the signing key must be refused")
	}
	if err := validateAttestationX5C([]string{"not base64!"}, &leafKey.PublicKey); err == nil {
		t.Fatal("an undecodable x5c entry must be refused")
	}
}

func TestParseAttestationJWKInputPreservesX5C(t *testing.T) {
	raw := `{"keys":[{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","x5c":["MIIB"]}]}`
	_, x5c, err := parseAttestationJWKInput(raw)
	if err != nil {
		t.Fatalf("parseAttestationJWKInput: %v", err)
	}
	if len(x5c) != 1 || x5c[0] != "MIIB" {
		t.Fatalf("x5c = %#v", x5c)
	}
}

// w3cWalletFixture is a wallet with an ES256 key and the did:jwk a Credential
// Issuer derives from the public members of that key, which is the key in the
// jwk header of the wallet's OID4VCI proof. A W3C credential issued to the
// wallet names that DID in credentialSubject.id.
type w3cWalletFixture struct {
	server    *walletHarnessServer
	wallet    *walletMaterial
	holderDID string
}

func newW3CWalletFixture(t *testing.T, didMethod string) *w3cWalletFixture {
	t.Helper()
	server := &walletHarnessServer{
		walletDIDMethod:  didMethod,
		strictIsolation:  true,
		walletSessionTTL: 10 * time.Minute,
		wallets:          make(map[string]*walletMaterial),
	}
	wallet, err := server.getOrCreateWallet("req:w3c-"+didMethod, "https://wallet.example")
	if err != nil {
		t.Fatalf("getOrCreateWallet: %v", err)
	}
	if wallet.SigningAlgorithm != "ES256" {
		t.Fatalf("fixture expects an ES256 wallet, got %q", wallet.SigningAlgorithm)
	}
	return &w3cWalletFixture{server: server, wallet: wallet, holderDID: publicMembersDIDJWK(t, wallet)}
}

// publicMembersDIDJWK returns the did:jwk of the public members that define
// the wallet's active EC key.
func publicMembersDIDJWK(t *testing.T, wallet *walletMaterial) string {
	t.Helper()
	publicJWK, _, err := walletActiveJWK(wallet)
	if err != nil {
		t.Fatalf("walletActiveJWK: %v", err)
	}
	did, err := vc.DIDJWKFromJSON(map[string]interface{}{
		"kty": publicJWK.Kty,
		"crv": publicJWK.Crv,
		"x":   publicJWK.X,
		"y":   publicJWK.Y,
	})
	if err != nil {
		t.Fatalf("DIDJWKFromJSON: %v", err)
	}
	return did
}

// store records raw as a credential of the given format and makes it the
// active one, as issuance does.
func (f *w3cWalletFixture) store(raw string, format string) {
	f.wallet.Credentials["cred-w3c"] = walletCredentialMaterial{
		CredentialID:  "cred-w3c",
		CredentialJWT: raw,
		Format:        format,
		UpdatedAt:     time.Now().UTC(),
	}
	f.wallet.CredentialID = "cred-w3c"
	f.wallet.CredentialJWT = raw
	f.wallet.CredentialFormat = format
}

func w3cRequestContext(format string) *resolvedRequestContext {
	return &resolvedRequestContext{
		ClientID:     "x509_san_dns:verifier.example",
		Nonce:        "nonce-w3c-vp",
		ResponseURI:  "https://verifier.example/oid4vp/response",
		ResponseMode: "direct_post",
		DCQLQuery:    w3cDegreeQuery(format, `[["`+expandedUniversityDegreeCredentialType+`"]]`),
	}
}

// signedLDPDegreeCredential returns an ldp_vc degree credential for subject,
// secured with a Data Integrity proof made by a key of its own, whose did:jwk
// is the credential's issuer.
func signedLDPDegreeCredential(t *testing.T, subject string) string {
	t.Helper()
	issuer := newW3CWalletFixture(t, "key")
	issuerJWK, _, err := walletActiveJWK(issuer.wallet)
	if err != nil {
		t.Fatalf("issuer walletActiveJWK: %v", err)
	}
	secured, err := vc.SecureDataIntegrityDocument(
		map[string]interface{}{
			"@context":       []string{"https://www.w3.org/2018/credentials/v1", vc.UniversityDegreeContextV1},
			"type":           []string{"VerifiableCredential", "UniversityDegreeCredential"},
			"issuer":         issuer.holderDID,
			"issuanceDate":   time.Now().UTC().Add(-1 * time.Minute).Format(time.RFC3339),
			"expirationDate": time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339),
			"credentialSubject": map[string]interface{}{
				"id":         subject,
				"degree":     "BSc",
				"given_name": "Alice",
			},
		},
		map[string]interface{}{
			"created":            time.Now().UTC().Format(time.RFC3339),
			"proofPurpose":       "assertionMethod",
			"verificationMethod": vc.DefaultVerificationMethodID(issuer.holderDID),
		},
		issuerJWK,
		func(data []byte) ([]byte, error) {
			issuerKey, err := walletActiveHolderKey(issuer.wallet)
			if err != nil {
				return nil, err
			}
			return signHolderBytes(issuerKey, data)
		},
	)
	if err != nil {
		t.Fatalf("SecureDataIntegrityDocument: %v", err)
	}
	serialized, err := json.Marshal(secured)
	if err != nil {
		t.Fatalf("marshal ldp_vc credential: %v", err)
	}
	return string(serialized)
}

// keyedPresentation returns the single Presentation a vp_token carries under
// the degree_requirement Credential Query id (OID4VP 1.0 Section 8.1).
func keyedPresentation(t *testing.T, vpToken string) json.RawMessage {
	t.Helper()
	var keyed map[string][]json.RawMessage
	if err := json.Unmarshal([]byte(vpToken), &keyed); err != nil {
		t.Fatalf("vp_token is not a JSON object keyed by Credential Query id: %v (%s)", err, vpToken)
	}
	if len(keyed) != 1 || len(keyed["degree_requirement"]) != 1 {
		t.Fatalf("expected one Presentation under degree_requirement, got %s", vpToken)
	}
	return keyed["degree_requirement"][0]
}

// TestHolderKeyForDID proves the wallet presents as a DID only when it holds
// the DID's key: its own subject, a DID that contains one of its own keys, or
// a DID that contains a batch proof key it kept.
func TestHolderKeyForDID(t *testing.T) {
	fixture := newW3CWalletFixture(t, "key")
	other := newW3CWalletFixture(t, "key")
	other.wallet.KeySet = mustNewKeySet(t)
	if publicMembersDIDJWK(t, other.wallet) == fixture.holderDID {
		t.Fatal("fixture wallets must hold different keys")
	}
	otherDIDKey, err := vc.DIDKeyFromECPublicKey(other.wallet.KeySet.ECPublicKey())
	if err != nil {
		t.Fatalf("DIDKeyFromECPublicKey: %v", err)
	}
	webWallet := &walletMaterial{
		Subject:          "did:web:wallet.example:wallet:alice",
		KeySet:           fixture.wallet.KeySet,
		SigningAlgorithm: "ES256",
	}
	keptKey, err := newBatchProofKey("ES256")
	if err != nil {
		t.Fatalf("newBatchProofKey: %v", err)
	}
	keptDID, err := didForPublicJWK("did:jwk", keptKey.PublicJWK)
	if err != nil {
		t.Fatalf("didForPublicJWK: %v", err)
	}
	discardedKey, err := newBatchProofKey("ES256")
	if err != nil {
		t.Fatalf("newBatchProofKey: %v", err)
	}
	discardedDID, err := didForPublicJWK("did:key", discardedKey.PublicJWK)
	if err != nil {
		t.Fatalf("didForPublicJWK: %v", err)
	}
	fixture.wallet.ProofKeys = map[string]*walletHolderKey{keptKey.Thumbprint: keptKey}

	testCases := []struct {
		name           string
		wallet         *walletMaterial
		did            string
		wantThumbprint string
	}{
		{"own did:key subject", fixture.wallet, fixture.wallet.Subject, didKeyThumbprint(fixture.holderDID)},
		{"did:jwk of the wallet key", fixture.wallet, fixture.holderDID, didKeyThumbprint(fixture.holderDID)},
		{"did:jwk of a batch proof key the wallet kept", fixture.wallet, keptDID, keptKey.Thumbprint},
		{"did:key of a batch proof key the wallet did not keep", fixture.wallet, discardedDID, ""},
		{"did:jwk of another key", fixture.wallet, publicMembersDIDJWK(t, other.wallet), ""},
		{"did:key of another key", fixture.wallet, otherDIDKey, ""},
		{"own did:web subject", webWallet, webWallet.Subject, didKeyThumbprint(fixture.holderDID)},
		{"another did:web", webWallet, "did:web:wallet.example:wallet:mallory", ""},
		{"did:web for a did:key wallet", fixture.wallet, "did:web:wallet.example:wallet:alice", ""},
		{"placeholder did", fixture.wallet, "did:example:wallet:alice", ""},
		{"malformed did:jwk", fixture.wallet, "did:jwk:not-base64url-json", ""},
		{"empty", fixture.wallet, "", ""},
		{"nil wallet", nil, fixture.holderDID, ""},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			key, held := fixture.server.holderKeyForDID(testCase.wallet, testCase.did)
			if held != (testCase.wantThumbprint != "") {
				t.Fatalf("holderKeyForDID(%q) held = %v, want %v", testCase.did, held, testCase.wantThumbprint != "")
			}
			if held && key.Thumbprint != testCase.wantThumbprint {
				t.Fatalf("holderKeyForDID(%q) key = %q, want %q", testCase.did, key.Thumbprint, testCase.wantThumbprint)
			}
		})
	}
}

func mustNewKeySet(t *testing.T) *intcrypto.KeySet {
	t.Helper()
	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("NewKeySet: %v", err)
	}
	return keySet
}

// TestCreateVPTokenPresentsJWTVCJSONAsItsHolderDID proves the jwt_vc_json
// Presentation the wallet builds is a VC Data Model 1.1 verifiable
// presentation in the JWT encoding (Section 6.3.1), signed as the DID the
// credential names in credentialSubject.id: typ is JWT, kid is a verification
// method of that DID, iss is that DID, and the signature verifies under the
// key retrieved from the DID. The presentation carries no key of its own.
func TestCreateVPTokenPresentsJWTVCJSONAsItsHolderDID(t *testing.T) {
	fixture := newW3CWalletFixture(t, "key")
	if fixture.holderDID == fixture.wallet.Subject {
		t.Fatal("the fixture needs a credential subject that differs from wallet.Subject")
	}
	credential := signedCredentialJWTWithClaims(t, fixture.holderDID)
	fixture.store(credential, "jwt_vc_json")
	requestContext := w3cRequestContext("jwt_vc_json")

	vpToken, format, err := fixture.server.createVPToken(fixture.wallet, requestContext, credential)
	if err != nil {
		t.Fatalf("createVPToken: %v", err)
	}
	if format != "jwt_vc_json" {
		t.Fatalf("unexpected presentation format %q", format)
	}
	var presentationJWT string
	if err := json.Unmarshal(keyedPresentation(t, vpToken), &presentationJWT); err != nil {
		t.Fatalf("a jwt_vc_json Presentation must be a JSON string: %v", err)
	}

	decoded, err := intcrypto.DecodeTokenWithoutValidation(presentationJWT)
	if err != nil {
		t.Fatalf("decode presentation: %v", err)
	}
	if typ := asString(decoded.Header["typ"]); typ != "JWT" {
		t.Fatalf("presentation typ = %q, want JWT", typ)
	}
	verificationMethod := fixture.holderDID + "#0"
	if kid := asString(decoded.Header["kid"]); kid != verificationMethod {
		t.Fatalf("presentation kid = %q, want %q", kid, verificationMethod)
	}
	if _, embedsKey := decoded.Header["jwk"]; embedsKey {
		t.Fatal("presentation header must not embed a jwk")
	}
	if iss := asString(decoded.Payload["iss"]); iss != fixture.holderDID {
		t.Fatalf("presentation iss = %q, want the holder DID %q", iss, fixture.holderDID)
	}
	if _, hasCNF := decoded.Payload["cnf"]; hasCNF {
		t.Fatal("presentation must not carry a cnf claim: the Verifier retrieves the key from the holder DID")
	}
	if nonce := asString(decoded.Payload["nonce"]); nonce != requestContext.Nonce {
		t.Fatalf("presentation nonce = %q, want %q", nonce, requestContext.Nonce)
	}
	if aud := asString(decoded.Payload["aud"]); aud != requestContext.ClientID {
		t.Fatalf("presentation aud = %q, want %q", aud, requestContext.ClientID)
	}
	vp, _ := decoded.Payload["vp"].(map[string]interface{})
	contexts, _ := vp["@context"].([]interface{})
	if len(contexts) == 0 || asString(contexts[0]) != "https://www.w3.org/2018/credentials/v1" {
		t.Fatalf("unexpected vp @context %v", vp["@context"])
	}
	types, _ := vp["type"].([]interface{})
	if len(types) != 1 || asString(types[0]) != "VerifiablePresentation" {
		t.Fatalf("unexpected vp type %v", vp["type"])
	}
	credentials, _ := vp["verifiableCredential"].([]interface{})
	if len(credentials) != 1 || asString(credentials[0]) != credential {
		t.Fatalf("vp.verifiableCredential must carry the credential JWT unchanged, got %v", vp["verifiableCredential"])
	}
	for _, legacy := range []string{"credential_jwt", "credentials", "format"} {
		if _, present := vp[legacy]; present {
			t.Fatalf("vp must not carry %q", legacy)
		}
	}

	// The key comes from the DID, as a Verifier retrieves it.
	holderJWK, err := vc.RetrieveVerificationMethodJWK(verificationMethod, "authentication", nil)
	if err != nil {
		t.Fatalf("retrieve holder verification method: %v", err)
	}
	holderKey, err := intcrypto.ParseECPublicKeyFromJWK(holderJWK)
	if err != nil {
		t.Fatalf("parse holder key: %v", err)
	}
	parsed, err := jwt.Parse(presentationJWT, func(token *jwt.Token) (interface{}, error) {
		if token.Method.Alg() != "ES256" {
			return nil, fmt.Errorf("unexpected alg %q", token.Method.Alg())
		}
		return holderKey, nil
	})
	if err != nil || !parsed.Valid {
		t.Fatalf("presentation does not verify under the key of its holder DID: %v", err)
	}
}

// TestCreateVPTokenPresentsLDPVCAsAnObject proves the ldp_vc Presentation in
// the vp_token is a JSON object whose Data Integrity proof is made by the
// holder DID and carries the request nonce as challenge and the Client
// Identifier as domain (OID4VP 1.0 Appendix B.1.3.2.5).
func TestCreateVPTokenPresentsLDPVCAsAnObject(t *testing.T) {
	fixture := newW3CWalletFixture(t, "key")
	credential := signedLDPDegreeCredential(t, fixture.holderDID)
	fixture.store(credential, "ldp_vc")
	requestContext := w3cRequestContext("ldp_vc")

	vpToken, format, err := fixture.server.createVPToken(fixture.wallet, requestContext, credential)
	if err != nil {
		t.Fatalf("createVPToken: %v", err)
	}
	if format != "ldp_vc" {
		t.Fatalf("unexpected presentation format %q", format)
	}
	entry := keyedPresentation(t, vpToken)
	var asJSONString string
	if json.Unmarshal(entry, &asJSONString) == nil {
		t.Fatalf("an ldp_vc Presentation must be a JSON object, not a string: %s", entry)
	}
	var presentation map[string]interface{}
	if err := json.Unmarshal(entry, &presentation); err != nil {
		t.Fatalf("an ldp_vc Presentation must be a JSON object: %v", err)
	}
	if holder := asString(presentation["holder"]); holder != fixture.holderDID {
		t.Fatalf("presentation holder = %q, want %q", holder, fixture.holderDID)
	}
	proof, _ := presentation["proof"].(map[string]interface{})
	if got := asString(proof["verificationMethod"]); got != fixture.holderDID+"#0" {
		t.Fatalf("proof verificationMethod = %q, want %q", got, fixture.holderDID+"#0")
	}
	if got := asString(proof["proofPurpose"]); got != "authentication" {
		t.Fatalf("proof proofPurpose = %q, want authentication", got)
	}
	if got := asString(proof["challenge"]); got != requestContext.Nonce {
		t.Fatalf("proof challenge = %q, want the request nonce %q", got, requestContext.Nonce)
	}
	if got := asString(proof["domain"]); got != requestContext.ClientID {
		t.Fatalf("proof domain = %q, want the Client Identifier %q", got, requestContext.ClientID)
	}
	credentials, _ := presentation["verifiableCredential"].([]interface{})
	if len(credentials) != 1 {
		t.Fatalf("expected one embedded credential, got %v", presentation["verifiableCredential"])
	}
	if _, isObject := credentials[0].(map[string]interface{}); !isObject {
		t.Fatalf("the embedded ldp_vc credential must be a JSON object, got %T", credentials[0])
	}
	if err := vc.VerifyDataIntegrityPresentation(presentation, nil); err != nil {
		t.Fatalf("presentation proof does not verify under the holder DID: %v", err)
	}
}

// TestCreateVPTokenRefusesW3CCredentialOfAnotherHolder proves the wallet does
// not sign a presentation as a DID that does not contain its key. A W3C
// credential is bound to its holder by credentialSubject.id, so the wallet
// cannot present a credential issued to another DID.
func TestCreateVPTokenRefusesW3CCredentialOfAnotherHolder(t *testing.T) {
	fixture := newW3CWalletFixture(t, "key")
	other := newW3CWalletFixture(t, "key")
	other.wallet.KeySet = mustNewKeySet(t)
	otherDID := publicMembersDIDJWK(t, other.wallet)

	for _, testCase := range []struct {
		format     string
		credential string
	}{
		{"jwt_vc_json", signedCredentialJWTWithClaims(t, otherDID)},
		{"ldp_vc", signedLDPDegreeCredential(t, otherDID)},
		{"jwt_vc_json", signedCredentialJWTWithClaims(t, "did:example:wallet:alice")},
	} {
		fixture.store(testCase.credential, testCase.format)
		vpToken, _, err := fixture.server.createVPToken(fixture.wallet, w3cRequestContext(testCase.format), testCase.credential)
		if err == nil {
			t.Fatalf("%s: expected the presentation to be refused, got vp_token %s", testCase.format, vpToken)
		}
		if !strings.Contains(err.Error(), "is not a DID of this wallet's key") {
			t.Fatalf("%s: unexpected error %v", testCase.format, err)
		}
	}
}

// TestCreateVPTokenRefusesJWTVCJSONLD proves a credential issued as
// jwt_vc_json-ld is not presented: OpenID4VP 1.0 Appendix B defines no
// Credential Format Identifier for it. The same credential issued as
// jwt_vc_json is presented, so the refusal rests on the issuance record alone.
func TestCreateVPTokenRefusesJWTVCJSONLD(t *testing.T) {
	fixture := newW3CWalletFixture(t, "key")
	credential := signedCredentialJWTWithClaims(t, fixture.holderDID)

	fixture.store(credential, "jwt_vc_json-ld")
	vpToken, _, err := fixture.server.createVPToken(fixture.wallet, w3cRequestContext("jwt_vc_json"), credential)
	if err == nil {
		t.Fatalf("expected a jwt_vc_json-ld credential not to be presented, got vp_token %s", vpToken)
	}
	if !strings.Contains(err.Error(), `credential format "jwt_vc_json-ld" cannot be presented`) {
		t.Fatalf("unexpected error %v", err)
	}

	fixture.store(credential, "jwt_vc_json")
	if _, _, err := fixture.server.createVPToken(fixture.wallet, w3cRequestContext("jwt_vc_json"), credential); err != nil {
		t.Fatalf("the same credential issued as jwt_vc_json must be presented: %v", err)
	}
}

// TestBindCredentialStoresW3CCredentialBoundToItsOwnDID proves a W3C credential
// whose credentialSubject.id is the did:jwk of the wallet's proof key is
// stored even though that DID is not wallet.Subject, and that the wallet then
// presents it as that DID.
func TestBindCredentialStoresW3CCredentialBoundToItsOwnDID(t *testing.T) {
	fixture := newW3CWalletFixture(t, "jwk")
	if !strings.HasPrefix(fixture.wallet.Subject, "did:jwk:") || fixture.wallet.Subject == fixture.holderDID {
		t.Fatalf("the fixture needs a did:jwk wallet subject that differs from the credential subject, got %q", fixture.wallet.Subject)
	}
	credential := signedCredentialJWTWithClaims(t, fixture.holderDID)

	if err := fixture.server.bindCredential(fixture.wallet, credential, "UniversityDegreeCredentialJWT", "jwt_vc_json"); err != nil {
		t.Fatalf("bindCredential: %v", err)
	}
	stored := walletActiveCredential(fixture.wallet, credential)
	if stored.CredentialJWT != credential || stored.Format != "jwt_vc_json" || stored.CredentialConfigurationID != "UniversityDegreeCredentialJWT" {
		t.Fatalf("unexpected stored credential %+v", stored)
	}
	if _, _, err := fixture.server.createVPToken(fixture.wallet, w3cRequestContext("jwt_vc_json"), credential); err != nil {
		t.Fatalf("createVPToken after bind: %v", err)
	}
}

// TestSubmitToVerifierRefusesDirectPostJWTWithoutEncryptionKey proves the
// wallet sends no direct_post.jwt response when the request gives it no key
// to encrypt to. OID4VP 1.0 Section 8.3: "To encrypt the Authorization
// Response, implementations MUST use an unsigned, encrypted JWT", to a key
// the Wallet obtains "from client metadata". The wallet has no other way to
// answer, for a trusted Verifier or any other.
func TestSubmitToVerifierRefusesDirectPostJWTWithoutEncryptionKey(t *testing.T) {
	requests := 0
	verifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer verifier.Close()
	server := &walletHarnessServer{httpClient: verifier.Client(), targetBaseURL: verifier.URL}

	for _, trusted := range []bool{true, false} {
		_, _, err := server.submitToVerifier(context.Background(), nil, &resolvedRequestContext{
			ResponseMode: "direct_post.jwt",
			ResponseURI:  verifier.URL,
			State:        "state-123",
			Trusted:      trusted,
		}, `{"degree_requirement":["vp-token-value"]}`, "")
		if err == nil || !strings.Contains(err.Error(), "direct_post.jwt requires a response encryption key in client_metadata.jwks") {
			t.Fatalf("trusted=%v: expected the response to be refused for want of an encryption key, got %v", trusted, err)
		}
	}
	if requests != 0 {
		t.Fatalf("the wallet must send nothing to the Verifier, it sent %d request(s)", requests)
	}
}

// TestCreateVPTokenRefusesAlgorithmTheVerifierDoesNotList gives the wallet a
// request whose vp_formats_supported lists an alg the wallet does not sign
// with. OID4VP 1.0 Appendix B.1.3.1.3: "If present, the alg JOSE header (as
// defined in [RFC7515]) of the presented Verifiable Credential or Verifiable
// Presentation MUST match one of the array values." The wallet builds no
// vp_token it knows the Verifier does not accept.
func TestCreateVPTokenRefusesAlgorithmTheVerifierDoesNotList(t *testing.T) {
	fixture := newW3CWalletFixture(t, "key")
	credential := signedCredentialJWTWithClaims(t, fixture.holderDID)
	fixture.store(credential, "jwt_vc_json")

	requestContext := w3cRequestContext("jwt_vc_json")
	requestContext.VPFormatsSupported = map[string]interface{}{
		"jwt_vc_json": map[string]interface{}{"alg_values": []interface{}{"ES384"}},
	}
	if _, _, err := fixture.server.createVPToken(fixture.wallet, requestContext, credential); err == nil || !strings.Contains(err.Error(), "alg_values") {
		t.Fatalf("createVPToken error = %v, want a refusal that names alg_values", err)
	}

	requestContext.VPFormatsSupported = nil
	if _, _, err := fixture.server.createVPToken(fixture.wallet, requestContext, credential); err != nil {
		t.Fatalf("createVPToken without vp_formats_supported: %v", err)
	}
}

// TestScopeRequestIsAnsweredAsTheDCQLQueryItStandsFor proves OID4VP 1.0
// Section 5.5, "Such a scope parameter value MUST be an alias for a
// well-defined DCQL query": the wallet answers a scope request as it answers
// the aliased query, keyed by that query's Credential Query id, and reports a
// value it does not define as the invalid_scope of Section 8.5.
func TestScopeRequestIsAnsweredAsTheDCQLQueryItStandsFor(t *testing.T) {
	responseURI := "https://protocolsoup.com/oid4vp/response"
	server := &walletHarnessServer{targetHost: "protocolsoup.com", targetResponseURI: responseURI}
	requestObject := func(scope string) string {
		t.Helper()
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"jti":           "req-123",
			"state":         "state-123",
			"nonce":         "nonce-123",
			"client_id":     "redirect_uri:" + responseURI,
			"response_type": "vp_token",
			"response_mode": "direct_post",
			"response_uri":  responseURI,
			"scope":         scope,
		})
		token.Header["typ"] = "oauth-authz-req+jwt"
		requestJWT, err := token.SignedString([]byte("wallet-harness-test-secret"))
		if err != nil {
			t.Fatalf("sign request jwt: %v", err)
		}
		return requestJWT
	}

	requestContext, err := resolveRequestObjectContext(server, "req-123", requestObject("com.protocolsoup.university_degree_sd_jwt_presentation"), false)
	if err != nil {
		t.Fatalf("a defined scope value must resolve: %v", err)
	}
	requirements := vc.ParseDCQLCredentialRequirements(requestContext.DCQLQuery)
	if len(requirements) != 1 || requirements[0].ID != "university_degree_sd_jwt" || requirements[0].Format != "dc+sd-jwt" {
		t.Fatalf("scope resolved to %+v, want the one dc+sd-jwt Credential Query university_degree_sd_jwt", requirements)
	}
	wrapped, err := wrapDCQLKeyedVPToken(
		requestContext.DCQLQuery,
		"eyJhbGciOiJFUzI1NiJ9.e30.sig~disclosure~",
		"dc+sd-jwt",
		map[string]bool{"university_degree_sd_jwt": true},
	)
	if err != nil {
		t.Fatalf("wrapDCQLKeyedVPToken: %v", err)
	}
	var keyed map[string][]string
	if err := json.Unmarshal([]byte(wrapped), &keyed); err != nil {
		t.Fatalf("vp_token is not an object of Presentation arrays: %v", err)
	}
	if len(keyed) != 1 || len(keyed["university_degree_sd_jwt"]) != 1 {
		t.Fatalf("vp_token = %v, want one Presentation under university_degree_sd_jwt", keyed)
	}

	both, err := resolveRequestObjectContext(server, "req-123", requestObject(
		"com.protocolsoup.university_degree_sd_jwt_presentation com.protocolsoup.mobile_driving_licence_presentation"), false)
	if err != nil {
		t.Fatalf("two defined scope values must resolve: %v", err)
	}
	if got := len(vc.ParseDCQLCredentialRequirements(both.DCQLQuery)); got != 2 {
		t.Fatalf("two scope values ask for %d credentials, want 2", got)
	}

	for _, undefined := range []string{"openid", "com.protocolsoup.university_degree", "com.protocolsoup.university_degree_sd_jwt_presentation openid"} {
		_, err := resolveRequestObjectContext(server, "req-123", requestObject(undefined), false)
		if !errors.Is(err, errInvalidScope) {
			t.Fatalf("scope %q: err = %v, want invalid_scope", undefined, err)
		}
		if got := presentationRequestError(err)["error"]; got != "invalid_scope" {
			t.Fatalf("scope %q: wallet reports %q, want invalid_scope", undefined, got)
		}
	}
}
