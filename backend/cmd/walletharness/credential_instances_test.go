package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
)

// storedBatchFixture is a wallet that holds the two instances of a batch.
func storedBatchFixture(t *testing.T) (*batchWalletFixture, walletCredentialMaterial) {
	t.Helper()
	fixture := newBatchWalletFixture(t, []string{"jwk"})
	response := credentialResponseOf(
		sdJWTVCBoundTo(t, fixture.proofKeys[0].PublicJWK),
		sdJWTVCBoundTo(t, fixture.proofKeys[1].PublicJWK),
	)
	primary, err := fixture.server.storeIssuedCredentials(context.Background(), fixture.wallet, response, fixture.proofKeys, "UniversityDegreeCredential", "dc+sd-jwt", acceptAnyIssuerSignature)
	if err != nil {
		t.Fatalf("storeIssuedCredentials: %v", err)
	}
	return fixture, primary
}

func eventTitles(events []walletLifecycleEvent) []string {
	titles := make([]string, 0, len(events))
	for _, event := range events {
		titles = append(titles, event.Title)
	}
	return titles
}

// TestSettlePresentedInstanceDiscardsABatchInstance proves the wallet presents
// an instance of a batch once: after a presentation the instance and the key
// it was bound to are gone and another instance of the batch is active
// (OpenID4VP 1.0 Section 15.5), and when the last one is gone and the wallet
// has no Refresh Token it says that the Credential needs to be reissued
// (OpenID4VCI 1.0 Section 14.5).
func TestSettlePresentedInstanceDiscardsABatchInstance(t *testing.T) {
	fixture, primary := storedBatchFixture(t)
	wallet := fixture.wallet

	first := fixture.server.settlePresentedInstance(context.Background(), wallet, primary, "")
	if first.Report["single_use"] != true || first.Report["discarded"] != true || first.Report["unused_instances_remaining"] != 1 {
		t.Fatalf("unexpected report %v", first.Report)
	}
	if first.Report["rfc_reference"] != "OpenID4VP 1.0 Section 15.5" || first.Report["batch_id"] != primary.BatchID {
		t.Fatalf("unexpected report %v", first.Report)
	}
	if titles := eventTitles(first.Events); len(titles) != 1 || titles[0] != "Credential Instance Discarded" {
		t.Fatalf("events = %v", titles)
	}
	if _, kept := wallet.Credentials[primary.CredentialID]; kept {
		t.Fatal("a presented instance of a batch must be discarded")
	}
	if _, kept := wallet.ProofKeys[primary.HolderKeyThumbprint]; kept {
		t.Fatal("the key of a discarded instance must be discarded with it")
	}
	second := walletActiveCredential(wallet, "")
	if second.CredentialID == "" || second.CredentialID == primary.CredentialID || second.BatchID != primary.BatchID || wallet.CredentialJWT != second.CredentialJWT {
		t.Fatalf("another instance of the batch must be active, got %q", second.CredentialID)
	}

	last := fixture.server.settlePresentedInstance(context.Background(), wallet, second, "")
	if last.Report["unused_instances_remaining"] != 0 {
		t.Fatalf("unexpected report %v", last.Report)
	}
	topUp, _ := last.Report["top_up"].(map[string]interface{})
	if topUp["requested"] != false || !strings.Contains(asString(topUp["reason"]), "A Credential needs to be reissued if the Wallet does not have a valid Access Token or a valid Refresh Token.") {
		t.Fatalf("unexpected top_up %v", topUp)
	}
	if titles := eventTitles(last.Events); len(titles) != 2 || titles[1] != "No Unused Credential Instance Remains" {
		t.Fatalf("events = %v", titles)
	}
	if len(wallet.Credentials) != 0 || len(wallet.ProofKeys) != 0 || wallet.CredentialID != "" || wallet.CredentialJWT != "" {
		t.Fatalf("the wallet must hold nothing of a spent batch: %d credentials, %d keys, active %q", len(wallet.Credentials), len(wallet.ProofKeys), wallet.CredentialID)
	}
}

// TestSettlePresentedInstanceKeepsACredentialIssuedAlone proves a Credential
// that is the wallet's only instance stays after a presentation, and that the
// wallet says so.
func TestSettlePresentedInstanceKeepsACredentialIssuedAlone(t *testing.T) {
	fixture := newBatchWalletFixture(t, []string{"jwk"})
	ownKey, err := walletActiveHolderKey(fixture.wallet)
	if err != nil {
		t.Fatalf("walletActiveHolderKey: %v", err)
	}
	response := credentialResponseOf(sdJWTVCBoundTo(t, ownKey.PublicJWK))
	sole, err := fixture.server.storeIssuedCredentials(context.Background(), fixture.wallet, response, []*walletHolderKey{ownKey}, "UniversityDegreeCredential", "dc+sd-jwt", acceptAnyIssuerSignature)
	if err != nil {
		t.Fatalf("storeIssuedCredentials: %v", err)
	}

	instance := fixture.server.settlePresentedInstance(context.Background(), fixture.wallet, sole, "")
	if instance.Report["single_use"] != false || instance.Report["discarded"] != false || asString(instance.Report["reason"]) == "" {
		t.Fatalf("unexpected report %v", instance.Report)
	}
	if titles := eventTitles(instance.Events); len(titles) != 1 || titles[0] != "Credential Instance Kept" {
		t.Fatalf("events = %v", titles)
	}
	if _, kept := fixture.wallet.Credentials[sole.CredentialID]; !kept || fixture.wallet.CredentialID != sole.CredentialID {
		t.Fatal("a Credential issued alone must stay the wallet's active Credential")
	}
}

// TestPresentToVerifierSettlesOnlyAnInstanceItSent proves the wallet counts an
// instance as presented once the Authorization Response has left it, also
// when the exchange fails in transit, and not when nothing was sent.
func TestPresentToVerifierSettlesOnlyAnInstanceItSent(t *testing.T) {
	fixture, primary := storedBatchFixture(t)
	fixture.server.httpClient = &http.Client{Timeout: 5 * time.Second}

	_, _, instance, err := fixture.server.presentToVerifier(context.Background(), fixture.wallet, &resolvedRequestContext{
		ResponseMode: "direct_post.jwt",
		ResponseURI:  "https://verifier.example/oid4vp/response",
	}, "vp-token-value", "")
	if err == nil || instance != nil {
		t.Fatalf("a response the wallet could not build must not be settled: instance=%v err=%v", instance, err)
	}
	if _, kept := fixture.wallet.Credentials[primary.CredentialID]; !kept {
		t.Fatal("an instance the wallet did not send must stay")
	}

	verifier := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	unreachable := verifier.URL
	verifier.Close()
	_, _, instance, err = fixture.server.presentToVerifier(context.Background(), fixture.wallet, &resolvedRequestContext{
		ResponseMode: "direct_post",
		ResponseURI:  unreachable,
	}, "vp-token-value", "")
	if err == nil || !strings.HasPrefix(err.Error(), "upstream request failed: ") {
		t.Fatalf("want a transit failure, got %v", err)
	}
	if instance == nil || instance.Presented.CredentialID != primary.CredentialID || instance.Report["discarded"] != true {
		t.Fatalf("an instance whose Authorization Response failed in transit counts as presented: %+v", instance)
	}
	if _, kept := fixture.wallet.Credentials[primary.CredentialID]; kept {
		t.Fatal("an instance sent to the Verifier must be discarded")
	}
}

// TestLastBatchInstanceIsToppedUpWithTheRefreshToken drives the top-up end to
// end against an Issuer that offers batch issuance and a Refresh Token: the
// wallet holds two instances, and presenting the second one makes it request
// two more with a refresh_token grant and a Credential Request (OpenID4VCI 1.0
// Section 14.5), each bound to a key no earlier instance used.
func TestLastBatchInstanceIsToppedUpWithTheRefreshToken(t *testing.T) {
	t.Parallel()

	const credentialConfigurationID = "UniversityDegreeCredential"
	const walletBaseURL = "https://wallet.example"

	issuerKeySet := mustNewKeySet(t)
	mux := http.NewServeMux()
	testServer := httptest.NewServer(mux)
	defer testServer.Close()
	credentialIssuer := testServer.URL + "/issuer"

	mux.HandleFunc("/.well-known/openid-credential-issuer/issuer", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"credential_issuer":         credentialIssuer,
			"authorization_servers":     []string{credentialIssuer},
			"credential_endpoint":       credentialIssuer + "/credential",
			"nonce_endpoint":            credentialIssuer + "/nonce",
			"jwks_uri":                  testServer.URL + "/.well-known/jwks.json",
			"batch_credential_issuance": map[string]interface{}{"batch_size": 2},
			"credential_configurations_supported": map[string]interface{}{
				credentialConfigurationID: map[string]interface{}{
					"format": "dc+sd-jwt",
					"vct":    "https://issuer.example/vct/university_degree",
					"cryptographic_binding_methods_supported": []string{"jwk"},
					"proof_types_supported": map[string]interface{}{
						"jwt": map[string]interface{}{"proof_signing_alg_values_supported": []string{"ES256"}},
					},
				},
			},
		})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server/issuer", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":                           credentialIssuer,
			"authorization_endpoint":           credentialIssuer + "/authorize",
			"token_endpoint":                   credentialIssuer + "/token",
			"code_challenge_methods_supported": []string{"S256"},
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(issuerKeySet.PublicJWKS())
	})
	mux.HandleFunc("/issuer/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch {
		case r.FormValue("grant_type") == "authorization_code" && r.FormValue("code") == "auth-code":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"access_token": "first-access-token", "refresh_token": "refresh-1"})
		case r.FormValue("grant_type") == "refresh_token" && r.FormValue("refresh_token") == "refresh-1":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"access_token": "second-access-token", "refresh_token": "refresh-2"})
		default:
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/issuer/nonce", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"c_nonce": "c-nonce"})
	})
	var accessTokensUsed []string
	mux.HandleFunc("/issuer/credential", func(w http.ResponseWriter, r *http.Request) {
		accessTokensUsed = append(accessTokensUsed, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		var request struct {
			Proofs struct {
				JWT []string `json:"jwt"`
			} `json:"proofs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		credentials := make([]map[string]interface{}, 0, len(request.Proofs.JWT))
		for _, proofJWT := range request.Proofs.JWT {
			decodedProof, err := intcrypto.DecodeTokenWithoutValidation(proofJWT)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
				"iss": credentialIssuer,
				"vct": "https://issuer.example/vct/university_degree",
				"cnf": map[string]interface{}{"jwk": decodedProof.Header["jwk"]},
				"exp": time.Now().Add(5 * time.Minute).Unix(),
			})
			token.Header["typ"] = "dc+sd-jwt"
			token.Header["kid"] = issuerKeySet.ECKeyID()
			signed, err := token.SignedString(issuerKeySet.ECPrivateKey())
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			credentials = append(credentials, map[string]interface{}{"credential": vc.BuildSDJWTSerialization(signed, nil, "")})
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"credentials": credentials})
	})

	server := &walletHarnessServer{
		httpClient:        testServer.Client(),
		issuerBaseURL:     testServer.URL,
		oid4vciClientID:   "public-app",
		walletSessionTTL:  10 * time.Minute,
		wallets:           make(map[string]*walletMaterial),
		oid4vciAuthStates: make(map[string]*pendingOID4VCIAuthState),
	}
	wallet, err := server.getOrCreateWallet("web:top-up-session", walletBaseURL)
	if err != nil {
		t.Fatalf("getOrCreateWallet: %v", err)
	}
	authOffer := `{"credential_issuer":"` + credentialIssuer + `","credential_configuration_ids":["` + credentialConfigurationID + `"],"grants":{"authorization_code":{"issuer_state":"issuer-state"}}}`
	if _, err := server.issueFromExternalIssuer(context.Background(), wallet, externalIssuerImportRequest{
		OfferInput:       authOffer,
		WalletBaseURL:    walletBaseURL,
		CredentialFormat: "dc+sd-jwt",
	}); err != nil {
		t.Fatalf("issueFromExternalIssuer: %v", err)
	}
	var state string
	server.mu.Lock()
	for pendingState := range server.oid4vciAuthStates {
		state = pendingState
	}
	server.mu.Unlock()
	callback := httptest.NewRequest(http.MethodGet, walletBaseURL+"/api/oid4vci/callback?code=auth-code&state="+url.QueryEscape(state), nil)
	callback.Host = "wallet.example"
	callbackRecorder := httptest.NewRecorder()
	server.handleAPIOID4VCICallback(callbackRecorder, callback)
	if location := callbackRecorder.Header().Get("Location"); !strings.Contains(location, "oid4vci_status=success") {
		t.Fatalf("authorization_code import did not succeed: %s", location)
	}

	if len(wallet.Credentials) != 2 || len(wallet.ProofKeys) != 2 {
		t.Fatalf("wallet holds %d instances and %d proof keys, want 2 of each", len(wallet.Credentials), len(wallet.ProofKeys))
	}
	firstBatch := walletActiveCredential(wallet, "")
	if firstBatch.BatchID == "" || wallet.Refresh[firstBatch.BatchID] == nil || len(wallet.Refresh) != 1 {
		t.Fatalf("the Refresh Token must be kept for the batch: %#v", wallet.Refresh)
	}
	usedKeys := make(map[string]bool)
	for _, record := range wallet.Credentials {
		usedKeys[record.HolderKeyThumbprint] = true
	}

	first := server.settlePresentedInstance(context.Background(), wallet, firstBatch, "")
	if first.Report["unused_instances_remaining"] != 1 || first.Report["top_up"] != nil {
		t.Fatalf("the first presentation must leave one instance and request nothing: %v", first.Report)
	}
	if len(accessTokensUsed) != 1 {
		t.Fatalf("Credential Requests so far = %d, want 1", len(accessTokensUsed))
	}

	last := server.settlePresentedInstance(context.Background(), wallet, walletActiveCredential(wallet, ""), "")
	topUp, _ := last.Report["top_up"].(map[string]interface{})
	if topUp["requested"] != true || topUp["completed"] != true || topUp["refresh_token_rotated"] != true || topUp["unused_instances"] != 2 {
		t.Fatalf("unexpected top_up %v", topUp)
	}
	if titles := eventTitles(last.Events); len(titles) != 2 || titles[1] != "Credential Instances Topped Up" {
		t.Fatalf("events = %v", titles)
	}
	if len(accessTokensUsed) != 2 || accessTokensUsed[1] != "second-access-token" {
		t.Fatalf("the top-up must use the refreshed Access Token: %v", accessTokensUsed)
	}
	if len(wallet.Credentials) != 2 || len(wallet.ProofKeys) != 2 {
		t.Fatalf("after the top-up the wallet holds %d instances and %d proof keys, want 2 of each", len(wallet.Credentials), len(wallet.ProofKeys))
	}
	secondBatch := walletActiveCredential(wallet, "")
	if secondBatch.BatchID == "" || secondBatch.BatchID == firstBatch.BatchID || topUp["batch_id"] != secondBatch.BatchID {
		t.Fatalf("the top-up must store a new batch, got %q after %q", secondBatch.BatchID, firstBatch.BatchID)
	}
	for _, record := range wallet.Credentials {
		if usedKeys[record.HolderKeyThumbprint] {
			t.Fatal("an instance of the top-up is bound to a key an earlier instance used")
		}
	}
	if len(wallet.Refresh) != 1 || wallet.Refresh[secondBatch.BatchID] == nil || wallet.Refresh[secondBatch.BatchID].RefreshToken != "refresh-2" {
		t.Fatalf("RFC 6749 Section 6: the rotated refresh_token must be kept for the new batch: %#v", wallet.Refresh)
	}
}
