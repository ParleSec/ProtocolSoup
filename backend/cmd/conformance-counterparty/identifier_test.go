package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
)

// newTLSTestServer serves the counterparty over https at the URL it believes
// it has, as the deployed counterparty does.
func newTLSTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	var handler http.Handler
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	built, err := newServer(config{baseURL: server.URL})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	handler = built
	return server
}

// identifierTestHolder is a holder with a fresh key and a credential bound to
// the key's did:jwk, secured by the same key standing in for an issuer.
func identifierTestHolder(t *testing.T) *capture.LDPVCHolder {
	t.Helper()
	key, err := capture.NewHolderKey()
	if err != nil {
		t.Fatalf("NewHolderKey: %v", err)
	}
	did, err := key.DID()
	if err != nil {
		t.Fatalf("DID: %v", err)
	}
	publicJWK, err := key.PublicJWK()
	if err != nil {
		t.Fatalf("PublicJWK: %v", err)
	}
	encoded, err := json.Marshal(publicJWK)
	if err != nil {
		t.Fatalf("marshal JWK: %v", err)
	}
	var jwk crypto.JWK
	if err := json.Unmarshal(encoded, &jwk); err != nil {
		t.Fatalf("decode JWK: %v", err)
	}
	secured, err := vc.SecureDataIntegrityDocument(
		map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1", vc.UniversityDegreeContextV1},
			"type":              []interface{}{"VerifiableCredential", "UniversityDegreeCredential"},
			"issuer":            did,
			"issuanceDate":      "2026-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{"id": did, "degree": "BSc"},
		},
		map[string]interface{}{
			"created":            "2026-01-01T00:00:00Z",
			"proofPurpose":       "assertionMethod",
			"verificationMethod": did + "#0",
		},
		jwk,
		func(hashData []byte) ([]byte, error) {
			digest := sha256.Sum256(hashData)
			r, s, err := ecdsa.Sign(rand.Reader, key.PrivateKey, digest[:])
			if err != nil {
				return nil, err
			}
			signature := make([]byte, 64)
			r.FillBytes(signature[:32])
			s.FillBytes(signature[32:])
			return signature, nil
		},
	)
	if err != nil {
		t.Fatalf("secure the credential: %v", err)
	}
	credential, err := json.Marshal(secured)
	if err != nil {
		t.Fatalf("marshal credential: %v", err)
	}
	return &capture.LDPVCHolder{Key: key, DID: did, Credential: string(credential)}
}

// TestControlledIdentifierDocumentsBreakOneRuleEach has a holder make a
// presentation proof that names the verification method of each scenario's
// document, and verifies it as the verifier does, retrieving the document
// over https. Each is refused for the one rule its scenario breaks.
func TestControlledIdentifierDocumentsBreakOneRuleEach(t *testing.T) {
	server := newTLSTestServer(t)
	refusals := map[string]string{
		"cid-003": "INVALID_CONTROLLED_IDENTIFIER_DOCUMENT_ID:",
		"cid-004": "has no type",
		"cid-006": "INVALID_VERIFICATION_METHOD: controller",
		"cid-008": "verification method revoked:",
		"cid-009": "verification method expired:",
	}
	if len(refusals) != len(identifierScenarios) {
		t.Fatalf("the test covers %d scenarios, the counterparty serves %d", len(refusals), len(identifierScenarios))
	}
	for scenario, want := range refusals {
		holder := identifierTestHolder(t)
		documentURL, err := holder.CounterpartyDocumentURL(server.URL, scenario)
		if err != nil {
			t.Fatalf("%s: document URL: %v", scenario, err)
		}
		publicJWK, err := holder.Key.PublicJWK()
		if err != nil {
			t.Fatalf("%s: PublicJWK: %v", scenario, err)
		}
		presentation, err := holder.PresentAs(documentURL, documentURL+"#key-1", publicJWK, "x509_hash:verifier", "request-nonce")
		if err != nil {
			t.Fatalf("%s: build the presentation: %v", scenario, err)
		}
		err = vc.VerifyDataIntegrityPresentation(presentation, server.Client())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: expected a refusal containing %q, got %v", scenario, want, err)
		}
	}
}

// TestControlledIdentifierDocumentPublishesTheKeyInItsURL reads one document
// and checks it is the document of its own URL for the key the URL carries.
func TestControlledIdentifierDocumentPublishesTheKeyInItsURL(t *testing.T) {
	server := newTLSTestServer(t)
	holder := identifierTestHolder(t)
	documentURL, err := holder.CounterpartyDocumentURL(server.URL, "cid-008")
	if err != nil {
		t.Fatalf("document URL: %v", err)
	}
	resp, err := server.Client().Get(documentURL)
	if err != nil {
		t.Fatalf("GET document: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/cid" {
		t.Fatalf("document response: %d %q %s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	var document struct {
		ID                 string `json:"id"`
		VerificationMethod []struct {
			ID           string            `json:"id"`
			Type         string            `json:"type"`
			Controller   string            `json:"controller"`
			Revoked      string            `json:"revoked"`
			PublicKeyJwk map[string]string `json:"publicKeyJwk"`
		} `json:"verificationMethod"`
		Authentication []string `json:"authentication"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatalf("decode document: %v", err)
	}
	if document.ID != documentURL || len(document.VerificationMethod) != 1 || len(document.Authentication) != 1 {
		t.Fatalf("document = %s", body)
	}
	method := document.VerificationMethod[0]
	publicJWK, _ := holder.Key.PublicJWK()
	if method.ID != documentURL+"#key-1" || method.Controller != documentURL || method.Type != "JsonWebKey" ||
		document.Authentication[0] != method.ID || method.Revoked != pastDateTimeStamp ||
		method.PublicKeyJwk["x"] != publicJWK["x"] || method.PublicKeyJwk["y"] != publicJWK["y"] || len(method.PublicKeyJwk) != 4 {
		t.Fatalf("verification method = %+v", method)
	}
}

// TestControlledIdentifierDocumentRefusesOtherInput keeps the route from
// repeating anything but a P-256 public JWK, and from answering for a
// scenario it does not have.
func TestControlledIdentifierDocumentRefusesOtherInput(t *testing.T) {
	server := newTLSTestServer(t)
	encode := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	holder := identifierTestHolder(t)
	valid, err := holder.CounterpartyDocumentURL(server.URL, "cid-003")
	if err != nil {
		t.Fatalf("document URL: %v", err)
	}
	validKey := valid[strings.LastIndex(valid, "/")+1:]
	cases := map[string]int{
		"/scenarios/cid-003/keys/" + encode(`{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}`): http.StatusBadRequest,
		"/scenarios/cid-003/keys/" + encode(`{"kty":"RSA","n":"AA","e":"AQAB"}`):            http.StatusBadRequest,
		"/scenarios/cid-003/keys/" + encode(`<script>alert(1)</script>`):                    http.StatusBadRequest,
		"/scenarios/cid-003/keys/not-base64url!":                                            http.StatusBadRequest,
		"/scenarios/cid-001/keys/" + validKey:                                               http.StatusNotFound,
		"/scenarios/vp-001/keys/" + validKey:                                                http.StatusNotFound,
	}
	for path, want := range cases {
		resp, err := server.Client().Get(server.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s: status %d, want %d", path, resp.StatusCode, want)
		}
		if strings.Contains(string(body), "<script>") {
			t.Errorf("GET %s: the response repeats its input", path)
		}
	}
}
