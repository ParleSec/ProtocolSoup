package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
)

// sdJWTVCBoundTo returns an SD-JWT VC whose cnf names holderJWK.
func sdJWTVCBoundTo(t *testing.T, holderJWK intcrypto.JWK) string {
	t.Helper()
	issuerKeySet := mustNewKeySet(t)
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": "https://issuer.example/oid4vci",
		"vct": "https://issuer.example/vct/university_degree",
		"cnf": map[string]interface{}{"jwk": holderJWK},
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	token.Header["typ"] = "dc+sd-jwt"
	token.Header["kid"] = issuerKeySet.ECKeyID()
	signed, err := token.SignedString(issuerKeySet.ECPrivateKey())
	if err != nil {
		t.Fatalf("sign SD-JWT VC: %v", err)
	}
	return vc.BuildSDJWTSerialization(signed, nil, "")
}

// acceptAnyIssuerSignature stands in for the issuer signature check in tests of
// what the wallet does with a credential once its issuer is verified.
func acceptAnyIssuerSignature(string, string) error { return nil }

func credentialResponseOf(credentials ...string) map[string]interface{} {
	entries := make([]interface{}, 0, len(credentials))
	for _, credential := range credentials {
		entries = append(entries, map[string]interface{}{"credential": credential})
	}
	return map[string]interface{}{"credentials": entries}
}

// batchWalletFixture is a wallet that has built the two proofs of a batch
// Credential Request.
type batchWalletFixture struct {
	server    *walletHarnessServer
	wallet    *walletMaterial
	proofJWTs []string
	proofKeys []*walletHolderKey
}

func newBatchWalletFixture(t *testing.T, bindingMethods []string) *batchWalletFixture {
	t.Helper()
	server := &walletHarnessServer{
		walletDIDMethod:  "key",
		walletSessionTTL: 10 * time.Minute,
		wallets:          make(map[string]*walletMaterial),
	}
	wallet, err := server.getOrCreateWallet("req:batch", "https://wallet.example")
	if err != nil {
		t.Fatalf("getOrCreateWallet: %v", err)
	}
	proofJWTs, proofKeys, err := server.createCredentialProofJWTs(wallet, "c-nonce", "https://issuer.example/oid4vci", bindingMethods, false, 2)
	if err != nil {
		t.Fatalf("createCredentialProofJWTs: %v", err)
	}
	if len(proofJWTs) != 2 || len(proofKeys) != 2 {
		t.Fatalf("got %d proofs and %d keys, want 2 of each", len(proofJWTs), len(proofKeys))
	}
	return &batchWalletFixture{server: server, wallet: wallet, proofJWTs: proofJWTs, proofKeys: proofKeys}
}

// TestCreateCredentialProofJWTsUsesAKeyPerProof proves the proofs of a batch
// Credential Request are by different keys, none of them the wallet's own,
// and that each proof verifies under the key the wallet reports for it.
func TestCreateCredentialProofJWTsUsesAKeyPerProof(t *testing.T) {
	fixture := newBatchWalletFixture(t, []string{"jwk"})
	ownKey, err := walletActiveHolderKey(fixture.wallet)
	if err != nil {
		t.Fatalf("walletActiveHolderKey: %v", err)
	}
	for index, proofKey := range fixture.proofKeys {
		if proofKey.Thumbprint == ownKey.Thumbprint {
			t.Fatalf("proof %d of a batch is by the wallet's own key, which the wallet uses again", index)
		}
	}
	if fixture.proofKeys[0].Thumbprint == fixture.proofKeys[1].Thumbprint {
		t.Fatal("each proof of a batch must be by its own key")
	}
	for index, proofJWT := range fixture.proofJWTs {
		proofKey := fixture.proofKeys[index]
		parsed, err := jwt.Parse(proofJWT, func(*jwt.Token) (interface{}, error) {
			return proofKey.PrivateKey.Public(), nil
		}, jwt.WithValidMethods([]string{proofKey.Algorithm}))
		if err != nil {
			t.Fatalf("proof %d does not verify under its key: %v", index, err)
		}
		headerJWK, err := json.Marshal(parsed.Header["jwk"])
		if err != nil {
			t.Fatalf("marshal jwk header: %v", err)
		}
		var proofJWK intcrypto.JWK
		if err := json.Unmarshal(headerJWK, &proofJWK); err != nil {
			t.Fatalf("decode jwk header: %v", err)
		}
		if proofJWK.Thumbprint() != proofKey.Thumbprint {
			t.Fatalf("proof %d names key %q, want %q", index, proofJWK.Thumbprint(), proofKey.Thumbprint)
		}
	}
	if len(fixture.wallet.ProofKeys) != 0 {
		t.Fatal("a proof key is kept only once a Credential comes back bound to it")
	}
}

// TestStoreIssuedCredentialsKeepsEachBatchProofKey proves that the wallet
// stores every Credential of a batch Credential Response with the proof key it
// is bound to, whatever order the Issuer returns them in, and that it then
// presents each copy with that copy's own key (OpenID4VCI 1.0 Section 8.3).
func TestStoreIssuedCredentialsKeepsEachBatchProofKey(t *testing.T) {
	fixture := newBatchWalletFixture(t, []string{"jwk"})
	response := credentialResponseOf(
		sdJWTVCBoundTo(t, fixture.proofKeys[1].PublicJWK),
		sdJWTVCBoundTo(t, fixture.proofKeys[0].PublicJWK),
	)
	primary, err := fixture.server.storeIssuedCredentials(context.Background(), fixture.wallet, response, fixture.proofKeys, "UniversityDegreeCredential", "dc+sd-jwt", acceptAnyIssuerSignature)
	if err != nil {
		t.Fatalf("storeIssuedCredentials: %v", err)
	}
	if primary.HolderKeyThumbprint != fixture.proofKeys[0].Thumbprint {
		t.Fatal("the Credential bound to the first proof's key must be the one returned")
	}
	if fixture.wallet.CredentialID != primary.CredentialID {
		t.Fatal("the Credential bound to the first proof's key must be the active one")
	}
	if len(fixture.wallet.Credentials) != 2 {
		t.Fatalf("stored %d credentials, want 2", len(fixture.wallet.Credentials))
	}
	if len(fixture.wallet.ProofKeys) != 2 || fixture.wallet.ProofKeys[fixture.proofKeys[0].Thumbprint] == nil || fixture.wallet.ProofKeys[fixture.proofKeys[1].Thumbprint] == nil {
		t.Fatalf("kept proof keys = %d, want both batch keys", len(fixture.wallet.ProofKeys))
	}

	requestContext := &resolvedRequestContext{
		ClientID:     "x509_san_dns:verifier.example",
		Nonce:        "nonce-batch",
		ResponseURI:  "https://verifier.example/oid4vp/response",
		ResponseMode: "direct_post",
	}
	boundKeys := make(map[string]bool)
	for _, record := range fixture.wallet.Credentials {
		if record.BatchID == "" || record.BatchID != primary.BatchID {
			t.Fatalf("copy %s has batch id %q, want %q", record.CredentialID, record.BatchID, primary.BatchID)
		}
		boundKeys[record.HolderKeyThumbprint] = true
		activateWalletCredential(fixture.wallet, record)
		vpToken, format, err := fixture.server.createVPToken(fixture.wallet, requestContext, record.CredentialJWT)
		if err != nil {
			t.Fatalf("createVPToken for copy %s: %v", record.CredentialID, err)
		}
		if format != "dc+sd-jwt" {
			t.Fatalf("presentation format = %q", format)
		}
		envelope, err := vc.ParseSDJWTEnvelope(vpToken)
		if err != nil || strings.TrimSpace(envelope.KeyBindingJWT) == "" {
			t.Fatalf("presentation has no Key Binding JWT (err %v)", err)
		}
		holderKey, held := fixture.server.holderKey(fixture.wallet, record.HolderKeyThumbprint)
		if !held {
			t.Fatalf("wallet holds no key for copy %s", record.CredentialID)
		}
		if _, err := jwt.Parse(envelope.KeyBindingJWT, func(*jwt.Token) (interface{}, error) {
			return holderKey.PrivateKey.Public(), nil
		}, jwt.WithValidMethods([]string{holderKey.Algorithm})); err != nil {
			t.Fatalf("the Key Binding JWT of copy %s does not verify under the key in its cnf: %v", record.CredentialID, err)
		}
		event := fixture.server.vpTokenConstructedEvent(fixture.wallet, format)
		if event.Data["holder_key_thumbprint"] != record.HolderKeyThumbprint || event.Data["batch_id"] != record.BatchID {
			t.Fatalf("VP Token Constructed event = %v, want the copy's key and batch", event.Data)
		}
	}
	if !boundKeys[fixture.proofKeys[0].Thumbprint] || !boundKeys[fixture.proofKeys[1].Thumbprint] {
		t.Fatal("each proof key must have one stored Credential bound to it")
	}
}

// TestStoreIssuedCredentialsRefusesAKeyTheWalletSentNoProofFor proves the
// wallet keeps nothing of a Credential Response in which one Credential is
// bound to a key that was not in the request's proofs (OpenID4VCI 1.0 Section
// 8.3 and Section 11.1).
func TestStoreIssuedCredentialsRefusesAKeyTheWalletSentNoProofFor(t *testing.T) {
	fixture := newBatchWalletFixture(t, []string{"jwk"})
	held := sdJWTVCBoundTo(t, fixture.proofKeys[0].PublicJWK)
	if err := fixture.server.bindCredential(fixture.wallet, held, "UniversityDegreeCredential", "dc+sd-jwt"); err != nil {
		t.Fatalf("bindCredential: %v", err)
	}
	heldID := fixture.wallet.CredentialID

	foreignKey, err := newBatchProofKey("ES256")
	if err != nil {
		t.Fatalf("newBatchProofKey: %v", err)
	}
	response := credentialResponseOf(
		sdJWTVCBoundTo(t, fixture.proofKeys[1].PublicJWK),
		sdJWTVCBoundTo(t, foreignKey.PublicJWK),
	)
	_, err = fixture.server.storeIssuedCredentials(context.Background(), fixture.wallet, response, fixture.proofKeys, "UniversityDegreeCredential", "dc+sd-jwt", acceptAnyIssuerSignature)
	if err == nil || !strings.Contains(err.Error(), "not one of the 2 the wallet sent a proof for") {
		t.Fatalf("storeIssuedCredentials error = %v, want a refusal of the unknown key", err)
	}
	if len(fixture.wallet.Credentials) != 1 || fixture.wallet.CredentialID != heldID {
		t.Fatalf("wallet holds %d credentials with %q active, want only the earlier one", len(fixture.wallet.Credentials), fixture.wallet.CredentialID)
	}
	if len(fixture.wallet.ProofKeys) != 0 {
		t.Fatal("no proof key of a refused response may be kept")
	}
}

// TestCreateVPTokenRefusesACredentialBoundToAKeyItDoesNotHold proves the wallet
// does not sign a Key Binding JWT with some other key when it holds no private
// key for the one in the Credential's cnf.
func TestCreateVPTokenRefusesACredentialBoundToAKeyItDoesNotHold(t *testing.T) {
	fixture := newBatchWalletFixture(t, []string{"jwk"})
	foreignKey, err := newBatchProofKey("ES256")
	if err != nil {
		t.Fatalf("newBatchProofKey: %v", err)
	}
	credential := sdJWTVCBoundTo(t, foreignKey.PublicJWK)
	if err := fixture.server.bindCredential(fixture.wallet, credential, "UniversityDegreeCredential", "dc+sd-jwt"); err != nil {
		t.Fatalf("bindCredential: %v", err)
	}
	requestContext := &resolvedRequestContext{ClientID: "x509_san_dns:verifier.example", Nonce: "nonce", ResponseMode: "direct_post"}
	if _, _, err := fixture.server.createVPToken(fixture.wallet, requestContext, credential); err == nil || !strings.Contains(err.Error(), "holds no private key") {
		t.Fatalf("createVPToken error = %v, want a refusal", err)
	}
}

// TestCreateVPTokenPresentsABatchCopyAsTheDIDOfItsProofKey proves a W3C
// credential bound to the DID of a batch proof key is presented as that DID,
// signed with the proof key the wallet kept.
func TestCreateVPTokenPresentsABatchCopyAsTheDIDOfItsProofKey(t *testing.T) {
	fixture := newBatchWalletFixture(t, []string{"did:jwk"})
	decodedProof, err := intcrypto.DecodeTokenWithoutValidation(fixture.proofJWTs[1])
	if err != nil {
		t.Fatalf("decode batch proof: %v", err)
	}
	batchDID := strings.SplitN(asString(decodedProof.Header["kid"]), "#", 2)[0]
	if !strings.HasPrefix(batchDID, "did:jwk:") {
		t.Fatalf("batch proof kid = %v, want a did:jwk DID URL", decodedProof.Header["kid"])
	}
	credential := signedCredentialJWTWithClaims(t, batchDID)
	// The Issuer may issue fewer Credentials than it was sent proofs.
	primary, err := fixture.server.storeIssuedCredentials(context.Background(), fixture.wallet, credentialResponseOf(credential), fixture.proofKeys, "UniversityDegreeCredentialJWT", "jwt_vc_json", acceptAnyIssuerSignature)
	if err != nil {
		t.Fatalf("storeIssuedCredentials: %v", err)
	}
	if primary.HolderKeyThumbprint != fixture.proofKeys[1].Thumbprint || primary.BatchID != "" {
		t.Fatalf("stored holder key %q and batch id %q, want the batch proof key and no batch", primary.HolderKeyThumbprint, primary.BatchID)
	}

	vpToken, _, err := fixture.server.createVPToken(fixture.wallet, w3cRequestContext("jwt_vc_json"), credential)
	if err != nil {
		t.Fatalf("createVPToken: %v", err)
	}
	var presentationJWT string
	if err := json.Unmarshal(keyedPresentation(t, vpToken), &presentationJWT); err != nil {
		t.Fatalf("a jwt_vc_json Presentation must be a JSON string: %v", err)
	}
	parsed, err := jwt.Parse(presentationJWT, func(*jwt.Token) (interface{}, error) {
		return fixture.proofKeys[1].PrivateKey.Public(), nil
	}, jwt.WithValidMethods([]string{"ES256"}))
	if err != nil {
		t.Fatalf("the presentation does not verify under the batch proof key: %v", err)
	}
	if kid := asString(parsed.Header["kid"]); kid != batchDID+"#0" {
		t.Fatalf("presentation kid = %q, want %q", kid, batchDID+"#0")
	}
}

// TestRemoveWalletCredentialDropsItsBatchAndTheirProofKeys proves that
// replacing a Credential removes the other copies of its batch and the proof
// keys only they used, and leaves other Credentials alone.
func TestRemoveWalletCredentialDropsItsBatchAndTheirProofKeys(t *testing.T) {
	fixture := newBatchWalletFixture(t, []string{"jwk"})
	response := credentialResponseOf(
		sdJWTVCBoundTo(t, fixture.proofKeys[0].PublicJWK),
		sdJWTVCBoundTo(t, fixture.proofKeys[1].PublicJWK),
	)
	primary, err := fixture.server.storeIssuedCredentials(context.Background(), fixture.wallet, response, fixture.proofKeys, "UniversityDegreeCredential", "dc+sd-jwt", acceptAnyIssuerSignature)
	if err != nil {
		t.Fatalf("storeIssuedCredentials: %v", err)
	}
	ownKey, err := walletActiveHolderKey(fixture.wallet)
	if err != nil {
		t.Fatalf("walletActiveHolderKey: %v", err)
	}
	unrelated := sdJWTVCBoundTo(t, ownKey.PublicJWK)
	if err := fixture.server.bindCredential(fixture.wallet, unrelated, "UniversityDegreeCredential", "dc+sd-jwt"); err != nil {
		t.Fatalf("bindCredential: %v", err)
	}
	unrelatedID := fixture.wallet.CredentialID

	removeWalletCredential(fixture.wallet, primary.CredentialID)
	if len(fixture.wallet.Credentials) != 1 {
		t.Fatalf("wallet holds %d credentials, want only the unrelated one", len(fixture.wallet.Credentials))
	}
	if _, kept := fixture.wallet.Credentials[unrelatedID]; !kept {
		t.Fatal("a Credential outside the batch must stay")
	}
	if len(fixture.wallet.ProofKeys) != 0 {
		t.Fatal("the proof key of a removed copy must go with it")
	}
}

// TestStoreIssuedCredentialsRefusesTwoCredentialsForOneKey proves the wallet
// keeps nothing of a Credential Response that binds two Credentials to one of
// its proof keys. OpenID4VCI 1.0 Section 8.3: "Each key provided by the Wallet
// is used to bind to, at most, one Credential."
func TestStoreIssuedCredentialsRefusesTwoCredentialsForOneKey(t *testing.T) {
	fixture := newBatchWalletFixture(t, []string{"jwk"})
	response := credentialResponseOf(
		sdJWTVCBoundTo(t, fixture.proofKeys[0].PublicJWK),
		sdJWTVCBoundTo(t, fixture.proofKeys[0].PublicJWK),
	)
	_, err := fixture.server.storeIssuedCredentials(context.Background(), fixture.wallet, response, fixture.proofKeys, "UniversityDegreeCredential", "dc+sd-jwt", acceptAnyIssuerSignature)
	if err == nil || !strings.Contains(err.Error(), "binds more than one Credential to the key") {
		t.Fatalf("storeIssuedCredentials error = %v, want a refusal of the second Credential for one key", err)
	}
	if len(fixture.wallet.Credentials) != 0 || len(fixture.wallet.ProofKeys) != 0 {
		t.Fatalf("wallet kept %d credentials and %d proof keys of a refused response", len(fixture.wallet.Credentials), len(fixture.wallet.ProofKeys))
	}
}

// TestWalletDoesNotUseAKeyAfterItsKeyAttestationExpires proves the wallet
// keeps to the exp of the Key Attestation it sent for a key (OpenID4VCI 1.0
// Appendix D.1: the "time at which the key attestation and the key(s) it is
// attesting expire"): it presents no Credential with the key from then on,
// for a batch proof key and for the wallet's own key alike.
func TestWalletDoesNotUseAKeyAfterItsKeyAttestationExpires(t *testing.T) {
	fixture := newBatchWalletFixture(t, []string{"jwk"})
	credential := sdJWTVCBoundTo(t, fixture.proofKeys[0].PublicJWK)
	record, err := fixture.server.storeIssuedCredentials(context.Background(), fixture.wallet, credentialResponseOf(credential), fixture.proofKeys, "UniversityDegreeCredential", "dc+sd-jwt", acceptAnyIssuerSignature)
	if err != nil {
		t.Fatalf("storeIssuedCredentials: %v", err)
	}
	if _, err := fixture.server.presentationHolderKey(fixture.wallet, record, credential); err != nil {
		t.Fatalf("a key no Key Attestation names is refused: %v", err)
	}

	rememberAttestedKeyExpiry(fixture.wallet, fixture.proofKeys, time.Now().Add(time.Minute))
	if _, err := fixture.server.presentationHolderKey(fixture.wallet, record, credential); err != nil {
		t.Fatalf("a key is refused before its Key Attestation's exp: %v", err)
	}
	rememberAttestedKeyExpiry(fixture.wallet, fixture.proofKeys, time.Now().Add(-time.Second))
	if _, err := fixture.server.presentationHolderKey(fixture.wallet, record, credential); err == nil || !strings.Contains(err.Error(), "expired at") {
		t.Fatalf("presentationHolderKey error = %v, want a refusal of the expired batch proof key", err)
	}

	ownKey, err := walletActiveHolderKey(fixture.wallet)
	if err != nil {
		t.Fatalf("walletActiveHolderKey: %v", err)
	}
	rememberAttestedKeyExpiry(fixture.wallet, []*walletHolderKey{ownKey}, time.Now().Add(-time.Second))
	again, err := walletActiveHolderKey(fixture.wallet)
	if err != nil {
		t.Fatalf("walletActiveHolderKey: %v", err)
	}
	if err := refuseExpiredKey(fixture.wallet, again, time.Now()); err == nil {
		t.Fatal("the wallet's own key is still usable after the exp of the Key Attestation sent for it")
	}
	if _, _, err := fixture.server.createCredentialProofJWTs(fixture.wallet, "c-nonce", "https://issuer.example/oid4vci", []string{"jwk"}, false, 1); err == nil {
		t.Fatal("the wallet made a proof with its own key after the key expired")
	}
}
