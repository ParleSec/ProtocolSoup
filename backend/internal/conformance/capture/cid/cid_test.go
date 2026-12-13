package cid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture/capturetest"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
)

// TestLive captures this package's scenarios against the local server on
// CAPTURE_PORT; it skips when CAPTURE_PORT is unset.
func TestLive(t *testing.T) {
	capturetest.RunLive(t)
}

// testHolder is a holder with a fresh key and a credential that names the
// key's did:jwk as its subject, secured by a second fresh key that stands in
// for an issuer.
func testHolder(t *testing.T) *capture.LDPVCHolder {
	t.Helper()
	key, err := capture.NewHolderKey()
	if err != nil {
		t.Fatalf("NewHolderKey: %v", err)
	}
	did, err := key.DID()
	if err != nil {
		t.Fatalf("DID: %v", err)
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}
	issuerHolderKey := &capture.HolderKey{PrivateKey: issuerKey}
	issuerDID, err := issuerHolderKey.DID()
	if err != nil {
		t.Fatalf("issuer DID: %v", err)
	}
	issuerPublicJWK, err := issuerHolderKey.PublicJWK()
	if err != nil {
		t.Fatalf("issuer JWK: %v", err)
	}
	encodedJWK, err := json.Marshal(issuerPublicJWK)
	if err != nil {
		t.Fatalf("marshal issuer JWK: %v", err)
	}
	var issuerJWK crypto.JWK
	if err := json.Unmarshal(encodedJWK, &issuerJWK); err != nil {
		t.Fatalf("decode issuer JWK: %v", err)
	}
	secured, err := vc.SecureDataIntegrityDocument(
		map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1", vc.UniversityDegreeContextV1},
			"type":              []interface{}{"VerifiableCredential", "UniversityDegreeCredential"},
			"issuer":            issuerDID,
			"issuanceDate":      "2026-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{"id": did, "degree": "BSc"},
		},
		map[string]interface{}{
			"created":            "2026-01-01T00:00:00Z",
			"proofPurpose":       "assertionMethod",
			"verificationMethod": issuerDID + "#0",
		},
		issuerJWK,
		func(hashData []byte) ([]byte, error) {
			digest := sha256.Sum256(hashData)
			r, s, err := ecdsa.Sign(rand.Reader, issuerKey, digest[:])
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

// TestPresentationsAreRefusedForTheStatedReason builds the presentation of
// every scenario that needs no counterparty and checks it with the code the
// verifier checks a presentation proof with: the conformant presentation
// verifies, and each failing one is refused with the text its scenario
// expects in the verifier's reason.
func TestPresentationsAreRefusedForTheStatedReason(t *testing.T) {
	env := &capture.Env{}
	conformant, err := own(env, testHolder(t), "x509_hash:verifier", "request-nonce")
	if err != nil {
		t.Fatalf("build the conformant presentation: %v", err)
	}
	if err := vc.VerifyDataIntegrityPresentation(conformant, nil); err != nil {
		t.Fatalf("the conformant presentation does not verify: %v", err)
	}

	checked := 0
	for name, refusal := range refusals {
		if refusal.counterparty != "" {
			continue
		}
		presentation, err := refusal.build(env, testHolder(t), "x509_hash:verifier", "request-nonce")
		if err != nil {
			t.Errorf("%s: build the presentation: %v", name, err)
			continue
		}
		// The presentation crosses the wire as JSON, so it is checked as the
		// verifier decodes it.
		encoded, err := json.Marshal(presentation)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		var received map[string]interface{}
		if err := json.Unmarshal(encoded, &received); err != nil {
			t.Fatalf("%s: unmarshal: %v", name, err)
		}
		err = vc.VerifyDataIntegrityPresentation(received, nil)
		if err == nil || !strings.Contains(err.Error(), refusal.detail) {
			t.Errorf("%s: expected a refusal containing %q, got %v", name, refusal.detail, err)
		}
		checked++
	}
	if checked < 9 {
		t.Fatalf("checked %d failing presentations, expected at least 9", checked)
	}
}

// TestCounterpartyScenariosNeedACounterparty keeps a run without a
// counterparty from sending a presentation that names no document.
func TestCounterpartyScenariosNeedACounterparty(t *testing.T) {
	seen := 0
	for name, refusal := range refusals {
		if refusal.counterparty == "" {
			continue
		}
		seen++
		if _, err := refusal.build(&capture.Env{}, testHolder(t), "x509_hash:verifier", "request-nonce"); err == nil || !strings.Contains(err.Error(), "no counterparty") {
			t.Errorf("%s: expected the no-counterparty error, got %v", name, err)
		}
		presentation, err := refusal.build(&capture.Env{CounterpartyURL: "https://counterparty.example"}, testHolder(t), "x509_hash:verifier", "request-nonce")
		if err != nil {
			t.Errorf("%s: build with a counterparty: %v", name, err)
			continue
		}
		holder, _ := presentation["holder"].(string)
		if !strings.HasPrefix(holder, "https://counterparty.example/scenarios/"+refusal.counterparty+"/keys/") {
			t.Errorf("%s: holder %q is not the counterparty document of %s", name, holder, refusal.counterparty)
		}
	}
	if seen != 5 {
		t.Fatalf("found %d counterparty scenarios, expected 5", seen)
	}
}
