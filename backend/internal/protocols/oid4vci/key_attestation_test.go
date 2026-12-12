package oid4vci

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/dpop"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

// keyAttestationFixture is a Credential Issuer that trusts one key attestation
// issuer, with an access token for UniversityDegreeCredentialSDJWTHAIP, whose
// metadata carries key_attestations_required.
type keyAttestationFixture struct {
	t           *testing.T
	server      *httptest.Server
	issuer      *Plugin
	accessToken string
	dpopKey     dpopOID4VCITestKey
	attesterKey *ecdsa.PrivateKey
	attesterX5C []string
}

const keyAttestationFixtureConfiguration = "UniversityDegreeCredentialSDJWTHAIP"

func newKeyAttestationFixture(t *testing.T) *keyAttestationFixture {
	t.Helper()
	caKey, caCert, caCertDER := generateTestCA(t, "Key Attestation Test CA")
	t.Setenv("OID4VCI_KEY_ATTESTATION_TRUST_ANCHOR_PEM", pemEncodeCert(caCertDER))
	t.Setenv("OID4VCI_CLIENT_ATTESTATION_TRUST_ANCHOR_PEM", pemEncodeCert(caCertDER))
	server, issuer, _ := newAttestationTestServer(t)
	t.Cleanup(server.Close)
	issuer.baseURL = server.URL

	offerResp := postJSON(t, server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{keyAttestationFixtureConfiguration},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	tokenResp, dpopKey := exchangeHAIPPreAuthorizedToken(t, server.URL, issuer, caKey, caCert, caCertDER, asString(t, offer["pre_authorized_code"]))
	assertStatus(t, tokenResp, http.StatusOK)

	attesterKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key attestation leaf key: %v", err)
	}
	return &keyAttestationFixture{
		t:           t,
		server:      server,
		issuer:      issuer,
		accessToken: asString(t, decodeJSONMap(t, tokenResp)["access_token"]),
		dpopKey:     dpopKey,
		attesterKey: attesterKey,
		attesterX5C: x5cHeader(issueLeafCertificate(t, caKey, caCert, attesterKey, "Key Attestation Leaf"), caCertDER),
	}
}

func (f *keyAttestationFixture) cNonce() string {
	return fetchCNonce(f.t, f.server.URL, f.accessToken)
}

// attestation signs a Key Attestation JWT for keys with the claims a
// conformant Wallet sends, then applies change to them.
func (f *keyAttestationFixture) attestation(keys []crypto.JWK, nonce string, change func(jwt.MapClaims)) string {
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"iat":           now.Unix(),
		"exp":           now.Add(5 * time.Minute).Unix(),
		"attested_keys": keys,
		"nonce":         nonce,
	}
	if change != nil {
		change(claims)
	}
	return signKeyAttestationJWT(f.t, f.attesterKey, f.attesterX5C, claims)
}

func (f *keyAttestationFixture) proof(key *ecdsa.PrivateKey, nonce string, attestation string) string {
	return createECProofJWTWithKeyAttestation(f.t, key, crypto.JWKFromECPublicKey(&key.PublicKey, ""), nonce, "wallet", f.issuer.issuerID(), attestation)
}

func (f *keyAttestationFixture) credentialRequest(proofs []string) map[string]interface{} {
	return map[string]interface{}{
		"credential_configuration_id": keyAttestationFixtureConfiguration,
		"proofs":                      map[string]interface{}{"jwt": proofs},
	}
}

func (f *keyAttestationFixture) headers() map[string]string {
	endpoint := f.server.URL + "/oid4vci/credential"
	return map[string]string{
		"Authorization": dpop.HeaderName + " " + f.accessToken,
		dpop.HeaderName: f.dpopKey.proof(f.t, http.MethodPost, endpoint, jwt.MapClaims{"ath": computeTestATH(f.accessToken)}),
	}
}

func (f *keyAttestationFixture) request(proofs ...string) *http.Response {
	return postJSONWithHeaders(f.t, f.server.URL+"/oid4vci/credential", f.credentialRequest(proofs), f.headers())
}

func newTestHolderKey(t *testing.T) (*ecdsa.PrivateKey, crypto.JWK) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate holder key: %v", err)
	}
	return key, crypto.JWKFromECPublicKey(&key.PublicKey, "")
}

func assertCredentialError(t *testing.T, resp *http.Response, wantError string, wantDescription string) {
	t.Helper()
	assertStatus(t, resp, http.StatusBadRequest)
	payload := decodeJSONMap(t, resp)
	if got := asString(t, payload["error"]); got != wantError {
		t.Fatalf("error = %q (%v), want %q", got, payload["error_description"], wantError)
	}
	if description := asString(t, payload["error_description"]); !strings.Contains(description, wantDescription) {
		t.Fatalf("error_description = %q, want it to contain %q", description, wantDescription)
	}
}

// credentialHolderThumbprints returns the JWK Thumbprint of cnf.jwk of every
// SD-JWT VC in a Credential Response, in response order.
func credentialHolderThumbprints(t *testing.T, payload map[string]interface{}) []string {
	t.Helper()
	credentials, _ := payload["credentials"].([]interface{})
	thumbprints := make([]string, 0, len(credentials))
	for _, entry := range credentials {
		entryMap, _ := entry.(map[string]interface{})
		envelope, err := vc.ParseSDJWTEnvelope(asString(t, entryMap["credential"]))
		if err != nil {
			t.Fatalf("ParseSDJWTEnvelope: %v", err)
		}
		decoded, err := crypto.DecodeTokenWithoutValidation(envelope.IssuerSignedJWT)
		if err != nil {
			t.Fatalf("decode issuer-signed jwt: %v", err)
		}
		cnf, _ := decoded.Payload["cnf"].(map[string]interface{})
		raw, err := json.Marshal(cnf["jwk"])
		if err != nil {
			t.Fatalf("marshal cnf.jwk: %v", err)
		}
		var holder crypto.JWK
		if err := json.Unmarshal(raw, &holder); err != nil {
			t.Fatalf("decode cnf.jwk: %v", err)
		}
		thumbprints = append(thumbprints, holder.Thumbprint())
	}
	return thumbprints
}

// OID4VCI 1.0 Appendix D.1, exp: "MUST be present if the attestation is used
// with the JWT proof type."
func TestKeyAttestationInAJWTProofMustCarryExp(t *testing.T) {
	fixture := newKeyAttestationFixture(t)
	key, jwk := newTestHolderKey(t)
	nonce := fixture.cNonce()

	withoutExp := fixture.attestation([]crypto.JWK{jwk}, nonce, func(claims jwt.MapClaims) { delete(claims, "exp") })
	assertCredentialError(t, fixture.request(fixture.proof(key, nonce, withoutExp)), "invalid_proof", "exp claim is required")

	expired := fixture.attestation([]crypto.JWK{jwk}, nonce, func(claims jwt.MapClaims) {
		claims["iat"] = time.Now().Add(-10 * time.Minute).Unix()
		claims["exp"] = time.Now().Add(-5 * time.Minute).Unix()
	})
	assertCredentialError(t, fixture.request(fixture.proof(key, nonce, expired)), "invalid_proof", "key_attestation")

	resp := fixture.request(fixture.proof(key, nonce, fixture.attestation([]crypto.JWK{jwk}, nonce, nil)))
	assertStatus(t, resp, http.StatusOK)
	_ = resp.Body.Close()
}

// OID4VCI 1.0 Appendix F.1, key_attestation: "If the Credential Issuer
// provided a c_nonce, the nonce claim in the key attestation MUST be set to a
// server-provided c_nonce."
func TestKeyAttestationNonceMustBeAServerProvidedCNonce(t *testing.T) {
	fixture := newKeyAttestationFixture(t)
	key, jwk := newTestHolderKey(t)
	nonce := fixture.cNonce()

	withoutNonce := fixture.attestation([]crypto.JWK{jwk}, nonce, func(claims jwt.MapClaims) { delete(claims, "nonce") })
	assertCredentialError(t, fixture.request(fixture.proof(key, nonce, withoutNonce)), "invalid_proof", "nonce claim is required")

	notProvided := fixture.attestation([]crypto.JWK{jwk}, "not-a-c-nonce", nil)
	assertCredentialError(t, fixture.request(fixture.proof(key, nonce, notProvided)), "invalid_nonce", "nonce claim is not a c_nonce")

	// A second c_nonce from the Nonce Endpoint is also server-provided, and
	// is used up with the request.
	second := fixture.cNonce()
	resp := fixture.request(fixture.proof(key, nonce, fixture.attestation([]crypto.JWK{jwk}, second, nil)))
	assertStatus(t, resp, http.StatusOK)
	_ = resp.Body.Close()
	if fixture.issuer.credentialNonceIsLive(second, time.Now().UTC()) {
		t.Fatal("the c_nonce of the key attestation is still usable after the Credential Request")
	}
}

// OID4VCI 1.0 Appendix D.1: "If used with the jwt proof type, the Credential
// Issuer MUST validate that the JWT used as a proof is signed by a key
// contained in the attestation in the JOSE Header."
func TestJWTProofKeyMustBeAmongTheAttestedKeys(t *testing.T) {
	fixture := newKeyAttestationFixture(t)
	key, _ := newTestHolderKey(t)
	_, otherJWK := newTestHolderKey(t)
	nonce := fixture.cNonce()
	assertCredentialError(t,
		fixture.request(fixture.proof(key, nonce, fixture.attestation([]crypto.JWK{otherJWK}, nonce, nil))),
		"invalid_proof", "proof key is not among the key attestation's attested_keys")
}

// The same rule holds for a Credential Configuration that does not require a
// key attestation: one a Wallet sends anyway is still read. Its issuer is
// unknown to this Credential Issuer, so the other key it names gets no
// Credential.
func TestKeyAttestationIsReadWhenNotRequired(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	accessToken, walletUserID, identifier, _ := issuePreAuthorizedGrantWithAuthorizationDetails(t, server.URL, []string{"UniversityDegreeCredential"}, []string{"UniversityDegreeCredential"})
	unknownCAKey, unknownCA, unknownCADER := generateTestCA(t, "Unknown Key Attestation CA")
	attesterKey, _ := newTestHolderKey(t)
	x5c := x5cHeader(issueLeafCertificate(t, unknownCAKey, unknownCA, attesterKey, "Unknown Attester"), unknownCADER)
	key, jwk := newTestHolderKey(t)
	_, otherJWK := newTestHolderKey(t)
	request := func(nonce string, attestedKeys []crypto.JWK) *http.Response {
		now := time.Now().UTC()
		attestation := signKeyAttestationJWT(t, attesterKey, x5c, jwt.MapClaims{
			"iat":           now.Unix(),
			"exp":           now.Add(5 * time.Minute).Unix(),
			"attested_keys": attestedKeys,
			"nonce":         nonce,
		})
		proof := createECProofJWTWithKeyAttestation(t, key, jwk, nonce, walletUserID, testIssuerAudience, attestation)
		return postJSONWithHeaders(t, server.URL+"/oid4vci/credential", map[string]interface{}{
			"credential_identifier": identifier,
			"proofs":                map[string]interface{}{"jwt": []string{proof}},
		}, map[string]string{"Authorization": "Bearer " + accessToken})
	}

	nonce := fetchCNonce(t, server.URL, accessToken)
	assertCredentialError(t, request(nonce, []crypto.JWK{otherJWK}), "invalid_proof", "proof key is not among the key attestation's attested_keys")

	resp := request(nonce, []crypto.JWK{jwk, otherJWK})
	assertStatus(t, resp, http.StatusOK)
	thumbprints := credentialHolderThumbprints(t, decodeJSONMap(t, resp))
	if len(thumbprints) != 1 || thumbprints[0] != jwk.Thumbprint() {
		t.Fatalf("credentials are bound to %v, want only the proof key %s", thumbprints, jwk.Thumbprint())
	}
}

// OID4VCI 1.0 Appendix F.1: "The Credential Issuer SHOULD issue a Credential
// for each cryptographic public key specified in the attested_keys claim
// within the key_attestation parameter."
func TestCredentialIssuedForEachAttestedKey(t *testing.T) {
	fixture := newKeyAttestationFixture(t)
	key, jwk := newTestHolderKey(t)
	_, second := newTestHolderKey(t)
	_, third := newTestHolderKey(t)
	_, encryption := newTestHolderKey(t)
	encryption.Use = "enc"
	nonce := fixture.cNonce()

	resp := fixture.request(fixture.proof(key, nonce, fixture.attestation([]crypto.JWK{second, jwk, third, encryption}, nonce, nil)))
	assertStatus(t, resp, http.StatusOK)
	got := credentialHolderThumbprints(t, decodeJSONMap(t, resp))
	// The proof key first, then the other attested keys in attestation order.
	// A key whose use is encryption cannot sign a presentation.
	want := []string{jwk.Thumbprint(), second.Thumbprint(), third.Thumbprint()}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("credentials are bound to %v, want %v", got, want)
	}
}

// OID4VCI 1.0 Section 12.2.4, batch_size: "Integer value specifying the
// maximum array size for the proofs parameter in a Credential Request." A
// request of batch_size jwt proofs, each carrying the Key Attestation of every
// key of the request, is one the metadata invites, in either encoding.
func TestCredentialRequestAdmitsAFullBatchOfAttestedProofs(t *testing.T) {
	for _, encoding := range []string{"application/json", "application/jwt"} {
		t.Run(encoding, func(t *testing.T) {
			fixture := newKeyAttestationFixture(t)
			nonce := fixture.cNonce()
			keys := make([]*ecdsa.PrivateKey, 0, batchCredentialIssuanceBatchSize)
			jwks := make([]crypto.JWK, 0, batchCredentialIssuanceBatchSize)
			for len(keys) < batchCredentialIssuanceBatchSize {
				key, jwk := newTestHolderKey(t)
				keys = append(keys, key)
				jwks = append(jwks, jwk)
			}
			attestation := fixture.attestation(jwks, nonce, nil)
			proofs := make([]string, 0, len(keys))
			for _, key := range keys {
				proofs = append(proofs, fixture.proof(key, nonce, attestation))
			}
			body := mustMarshalJSON(t, fixture.credentialRequest(proofs))
			if len(body) <= 64*1024 {
				t.Fatalf("request is %d bytes; the test is meant to exceed 64 KiB", len(body))
			}
			if encoding == "application/jwt" {
				encrypter, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.ECDH_ES, Key: &fixture.issuer.requestEncryptionKey.PublicKey}, nil)
				if err != nil {
					t.Fatalf("NewEncrypter: %v", err)
				}
				object, err := encrypter.Encrypt([]byte(body))
				if err != nil {
					t.Fatalf("Encrypt: %v", err)
				}
				if body, err = object.CompactSerialize(); err != nil {
					t.Fatalf("CompactSerialize: %v", err)
				}
			}
			req, err := http.NewRequest(http.MethodPost, fixture.server.URL+"/oid4vci/credential", strings.NewReader(body))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Content-Type", encoding)
			for name, value := range fixture.headers() {
				req.Header.Set(name, value)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("credential request: %v", err)
			}
			assertStatus(t, resp, http.StatusOK)
			if got := len(credentialHolderThumbprints(t, decodeJSONMap(t, resp))); got != batchCredentialIssuanceBatchSize {
				t.Fatalf("issued %d credentials, want %d", got, batchCredentialIssuanceBatchSize)
			}
		})
	}
}

// A Credential Configuration that binds the Credential to a DID takes the
// proof key as a DID URL in kid (Appendix F.1). The other attested keys of a
// trusted key attestation are bound the same way: each Credential names its
// holder by the DID of one attested key, in the DID method of the proof.
func TestCredentialForEachAttestedKeyIsBoundToADID(t *testing.T) {
	fixture := newKeyAttestationFixture(t)
	const configuration = "UniversityDegreeCredentialJWT"
	offerResp := postJSON(t, fixture.server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
		"credential_configuration_ids": []string{configuration},
	})
	assertStatus(t, offerResp, http.StatusCreated)
	offer := decodeJSONMap(t, offerResp)
	tokenResp, err := http.PostForm(fixture.server.URL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asString(t, offer["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(t, tokenResp, http.StatusOK)
	accessToken := asString(t, decodeJSONMap(t, tokenResp)["access_token"])

	key, jwk := newTestHolderKey(t)
	_, second := newTestHolderKey(t)
	proofDID, err := vc.DIDJWKFromJSON(crypto.JWK{Kty: jwk.Kty, Crv: jwk.Crv, X: jwk.X, Y: jwk.Y})
	if err != nil {
		t.Fatalf("did:jwk of the proof key: %v", err)
	}
	secondDID, err := vc.DIDJWKFromJSON(crypto.JWK{Kty: second.Kty, Crv: second.Crv, X: second.X, Y: second.Y})
	if err != nil {
		t.Fatalf("did:jwk of the second attested key: %v", err)
	}
	nonce := fetchCNonce(t, fixture.server.URL, accessToken)
	proof := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"aud":   fixture.issuer.issuerID(),
		"iat":   time.Now().Unix(),
		"nonce": nonce,
	})
	proof.Header["typ"] = "openid4vci-proof+jwt"
	proof.Header["kid"] = vc.DefaultVerificationMethodID(proofDID)
	proof.Header["key_attestation"] = fixture.attestation([]crypto.JWK{jwk, second}, nonce, nil)
	signedProof, err := proof.SignedString(key)
	if err != nil {
		t.Fatalf("sign proof: %v", err)
	}

	resp := postJSONWithHeaders(t, fixture.server.URL+"/oid4vci/credential", map[string]interface{}{
		"credential_configuration_id": configuration,
		"proofs":                      map[string]interface{}{"jwt": []string{signedProof}},
	}, map[string]string{"Authorization": "Bearer " + accessToken})
	assertStatus(t, resp, http.StatusOK)
	entries, _ := decodeJSONMap(t, resp)["credentials"].([]interface{})
	holders := make([]string, 0, len(entries))
	for _, raw := range entries {
		entry, _ := raw.(map[string]interface{})
		decoded, err := crypto.DecodeTokenWithoutValidation(asString(t, entry["credential"]))
		if err != nil {
			t.Fatalf("decode issued credential: %v", err)
		}
		credential, _ := decoded.Payload["vc"].(map[string]interface{})
		subject, _ := credential["credentialSubject"].(map[string]interface{})
		holders = append(holders, asString(t, subject["id"]))
	}
	want := []string{proofDID, secondDID}
	if strings.Join(holders, " ") != strings.Join(want, " ") {
		t.Fatalf("credentials are bound to %v, want the DIDs of the attested keys %v", holders, want)
	}
}
