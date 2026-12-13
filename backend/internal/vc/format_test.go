package vc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/mdoc"
	"github.com/golang-jwt/jwt/v5"
)

func TestParseAnyCredentialDetectsFormats(t *testing.T) {
	registry := DefaultCredentialFormatRegistry()

	disclosure, err := CreateSDJWTDisclosure("family_name", "Doe", "fixed-salt")
	if err != nil {
		t.Fatalf("CreateSDJWTDisclosure: %v", err)
	}
	sdJWT := BuildSDJWTSerialization(
		signedTestJWT(t, jwt.SigningMethodHS256, []byte("sd-secret"), "dc+sd-jwt", jwt.MapClaims{
			"sub": "did:example:holder",
			"vct": "https://example.org/credential",
			"exp": time.Now().Add(5 * time.Minute).Unix(),
			"_sd": []string{disclosure.Digest},
			"vc": map[string]interface{}{
				"type": []string{"VerifiableCredential", "UniversityDegreeCredential"},
				"credentialSubject": map[string]interface{}{
					"id": "did:example:holder",
				},
			},
		}),
		[]string{disclosure.Encoded},
		"",
	)
	parsedSDJWT, err := registry.ParseAnyCredential(sdJWT)
	if err != nil {
		t.Fatalf("ParseAnyCredential(sd-jwt): %v", err)
	}
	if parsedSDJWT.Format != "dc+sd-jwt" {
		t.Fatalf("unexpected sd-jwt format %q", parsedSDJWT.Format)
	}
	if !parsedSDJWT.IsSDJWT || parsedSDJWT.DisclosureCount != 1 || len(parsedSDJWT.DisclosureClaims) != 1 {
		t.Fatalf("unexpected sd-jwt parse result %+v", parsedSDJWT)
	}

	// jwt_vc_json and jwt_vc_json-ld are one encoding (OID4VCI 1.0 Appendix
	// A.1.3.4 applies the jwt_vc_json Credential Response definition to
	// jwt_vc_json-ld), so nothing in the credential tells them apart. Read
	// without a format, a JWT VC is jwt_vc_json; the jwt_vc_json-ld handler
	// reads the same token as its own format.
	jwtVC := signedTestJWT(t, jwt.SigningMethodHS256, []byte("jwt-secret"), "JWT", testJWTVCClaims("did:example:holder"))
	parsedJWTVC, err := registry.ParseAnyCredential(jwtVC)
	if err != nil {
		t.Fatalf("ParseAnyCredential(jwt-vc): %v", err)
	}
	if parsedJWTVC.Format != "jwt_vc_json" {
		t.Fatalf("unexpected jwt-vc format %q", parsedJWTVC.Format)
	}
	if parsedJWTVC.Subject != "did:example:holder" {
		t.Fatalf("unexpected jwt-vc subject %q", parsedJWTVC.Subject)
	}
	if parsedJWTVC.VCT != "" {
		t.Fatalf("a W3C credential has no vct, got %q", parsedJWTVC.VCT)
	}
	wantExpanded := []string{
		"https://www.w3.org/2018/credentials#VerifiableCredential",
		UniversityDegreeContextV1 + "#UniversityDegreeCredential",
	}
	if !sameStringSet(parsedJWTVC.ExpandedTypes, wantExpanded) {
		t.Fatalf("jwt-vc expanded types = %v, want %v", parsedJWTVC.ExpandedTypes, wantExpanded)
	}
	jwtVCLDHandler, ok := registry.Lookup("jwt_vc_json-ld")
	if !ok {
		t.Fatalf("jwt_vc_json-ld format handler not found")
	}
	parsedJWTVCLD, err := jwtVCLDHandler.ParseCredential(jwtVC)
	if err != nil {
		t.Fatalf("jwt_vc_json-ld.ParseCredential: %v", err)
	}
	if parsedJWTVCLD.Format != "jwt_vc_json-ld" {
		t.Fatalf("unexpected jwt_vc_json-ld format %q", parsedJWTVCLD.Format)
	}

	ldpVC := `{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","UniversityDegreeCredential"],"issuer":"did:example:issuer","issuanceDate":"2024-01-01T00:00:00Z","credentialSubject":{"id":"did:example:holder"},"proof":{"type":"Ed25519Signature2020"}}`
	parsedLDPVC, err := registry.ParseAnyCredential(ldpVC)
	if err != nil {
		t.Fatalf("ParseAnyCredential(ldp_vc): %v", err)
	}
	if parsedLDPVC.Format != "ldp_vc" {
		t.Fatalf("unexpected ldp_vc format %q", parsedLDPVC.Format)
	}

	// mso_mdoc is the default and lead credential profile, so it must parse
	// through the same registry dispatch as the JWT/JSON-LD formats above --
	// not through a special-cased path outside ParseAnyCredential.
	mdocFixture := buildTestMdocCredential(t)
	parsedMdoc, err := registry.ParseAnyCredential(mdocFixture.credential)
	if err != nil {
		t.Fatalf("ParseAnyCredential(mso_mdoc): %v", err)
	}
	if parsedMdoc.Format != "mso_mdoc" {
		t.Fatalf("unexpected mso_mdoc format %q", parsedMdoc.Format)
	}
	if parsedMdoc.Doctype != mdoc.DocTypeMDL {
		t.Fatalf("unexpected mso_mdoc doctype %q, want %q", parsedMdoc.Doctype, mdoc.DocTypeMDL)
	}
	nsClaims, ok := parsedMdoc.Claims["org.iso.18013.5.1"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected org.iso.18013.5.1 namespace claims, got %#v", parsedMdoc.Claims)
	}
	if len(nsClaims) != 2 {
		t.Fatalf("expected 2 disclosed elements (family_name, age_over_18), got %d: %#v", len(nsClaims), nsClaims)
	}
}

// TestCredentialFormatHandlersRejectForeignInput pins the claim in
// MSOMdocFormat's doc comment that mdoc "can never shadow an earlier
// format's input by accident, and does not need to run before one that
// would otherwise mis-accept it": the mdoc handler must reject every other
// format's credential, and every other format's handler must reject an
// mdoc credential. Without this, mdoc's registration could silently swallow
// another format's credential (or vice versa), and ParseAnyCredential's
// first-match iteration would hide the collision as long as the true owner
// still happened to run first.
//
// This deliberately checks only the mdoc-vs-others pairing, not a full
// cross product of all five formats: jwt_vc_json and jwt_vc_json-ld are one
// encoding read by one handler type, so each accepts the other's credential
// by design. That is not the regression surface mso_mdoc registration
// introduces.
func TestCredentialFormatHandlersRejectForeignInput(t *testing.T) {
	registry := DefaultCredentialFormatRegistry()
	samples := buildCredentialFormatSamples(t)

	mdocHandler, ok := registry.Lookup("mso_mdoc")
	if !ok {
		t.Fatalf("registry.Lookup(%q) missing", "mso_mdoc")
	}
	if _, err := mdocHandler.ParseCredential(samples["mso_mdoc"]); err != nil {
		t.Fatalf("mso_mdoc.ParseCredential rejected its own sample: %v", err)
	}

	for _, otherFormatID := range []string{"dc+sd-jwt", "jwt_vc_json-ld", "jwt_vc_json", "ldp_vc"} {
		otherHandler, ok := registry.Lookup(otherFormatID)
		if !ok {
			t.Fatalf("registry.Lookup(%q) missing", otherFormatID)
		}
		if _, err := otherHandler.ParseCredential(samples[otherFormatID]); err != nil {
			t.Fatalf("%s.ParseCredential rejected its own sample: %v", otherFormatID, err)
		}

		if _, err := mdocHandler.ParseCredential(samples[otherFormatID]); err == nil {
			t.Fatalf("mso_mdoc.ParseCredential accepted a %s credential; mdoc must reject foreign input", otherFormatID)
		}
		if _, err := otherHandler.ParseCredential(samples["mso_mdoc"]); err == nil {
			t.Fatalf("%s.ParseCredential accepted an mso_mdoc credential; every format must reject mdoc input", otherFormatID)
		}
	}
}

// TestDefaultCredentialFormatRegistryLookupCoversAllFormats pins that all
// five formats -- including mso_mdoc -- are reachable via Lookup with the
// exact ID each FormatID() reports, so a caller resolving a format handler
// by string (as walletharness's PE/DCQL guards and validateImportedCredential
// do) never silently misses one.
func TestDefaultCredentialFormatRegistryLookupCoversAllFormats(t *testing.T) {
	registry := DefaultCredentialFormatRegistry()
	for _, formatID := range credentialFormatSampleIDs {
		handler, ok := registry.Lookup(formatID)
		if !ok {
			t.Fatalf("registry.Lookup(%q) = not found", formatID)
		}
		if handler.FormatID() != formatID {
			t.Fatalf("registry.Lookup(%q).FormatID() = %q", formatID, handler.FormatID())
		}
	}
}

// credentialFormatSampleIDs enumerates every registered format for the
// cross-format tests above. mso_mdoc is included alongside the four
// JWT/JSON-LD formats deliberately: this list is what makes "all five
// formats" a checked fact rather than a comment.
var credentialFormatSampleIDs = []string{"dc+sd-jwt", "jwt_vc_json-ld", "jwt_vc_json", "ldp_vc", "mso_mdoc"}

// buildCredentialFormatSamples builds one valid raw credential per
// registered format, keyed by FormatID, for the cross-format rejection and
// registry coverage tests.
func buildCredentialFormatSamples(t *testing.T) map[string]string {
	t.Helper()
	disclosure, err := CreateSDJWTDisclosure("family_name", "Doe", "fixed-salt")
	if err != nil {
		t.Fatalf("CreateSDJWTDisclosure: %v", err)
	}
	sdJWT := BuildSDJWTSerialization(
		signedTestJWT(t, jwt.SigningMethodHS256, []byte("sd-secret"), "dc+sd-jwt", jwt.MapClaims{
			"sub": "did:example:holder",
			"vct": "https://example.org/credential",
			"exp": time.Now().Add(5 * time.Minute).Unix(),
			"_sd": []string{disclosure.Digest},
			"vc": map[string]interface{}{
				"type": []string{"VerifiableCredential", "UniversityDegreeCredential"},
				"credentialSubject": map[string]interface{}{
					"id": "did:example:holder",
				},
			},
		}),
		[]string{disclosure.Encoded},
		"",
	)

	// jwt_vc_json and jwt_vc_json-ld share one encoding, so one credential is
	// a valid sample of both.
	jwtVC := signedTestJWT(t, jwt.SigningMethodHS256, []byte("jwt-secret"), "JWT", testJWTVCClaims("did:example:holder"))

	ldpVC := `{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","UniversityDegreeCredential"],"issuer":"did:example:issuer","issuanceDate":"2024-01-01T00:00:00Z","credentialSubject":{"id":"did:example:holder"},"proof":{"type":"Ed25519Signature2020"}}`

	mdocFixture := buildTestMdocCredential(t)

	return map[string]string{
		"dc+sd-jwt":      sdJWT,
		"jwt_vc_json-ld": jwtVC,
		"jwt_vc_json":    jwtVC,
		"ldp_vc":         ldpVC,
		"mso_mdoc":       mdocFixture.credential,
	}
}

func TestSDJWTFormatBuildPresentationBuildsKBJWT(t *testing.T) {
	registry := DefaultCredentialFormatRegistry()
	format, ok := registry.Lookup("dc+sd-jwt")
	if !ok {
		t.Fatalf("dc+sd-jwt format handler not found")
	}

	disclosure, err := CreateSDJWTDisclosure("degree", "BSc", "fixed-salt")
	if err != nil {
		t.Fatalf("CreateSDJWTDisclosure: %v", err)
	}
	issuerSignedJWT := signedTestJWT(t, jwt.SigningMethodHS256, []byte("issuer-secret"), "dc+sd-jwt", jwt.MapClaims{
		"sub": "did:example:holder",
		"_sd": []string{disclosure.Digest},
		"vc": map[string]interface{}{
			"type": []string{"VerifiableCredential", "UniversityDegreeCredential"},
		},
	})
	rawCredential := BuildSDJWTSerialization(issuerSignedJWT, []string{disclosure.Encoded}, "")

	var (
		capturedClaims  map[string]interface{}
		capturedHeaders map[string]interface{}
	)
	result, err := format.BuildPresentation(PresentationBuildInput{
		Credential: rawCredential,
		Holder:     "did:example:holder",
		Audience:   "did:example:verifier",
		Nonce:      "nonce-123",
		Signer: func(claims map[string]interface{}, headerOverrides map[string]interface{}) (string, error) {
			capturedClaims = claims
			capturedHeaders = headerOverrides
			return "kb.jwt.token", nil
		},
	})
	if err != nil {
		t.Fatalf("BuildPresentation(sd-jwt): %v", err)
	}
	expected := BuildSDJWTSerialization(issuerSignedJWT, []string{disclosure.Encoded}, "kb.jwt.token")
	if result.VPToken != expected {
		t.Fatalf("unexpected sd-jwt presentation %q", result.VPToken)
	}
	if capturedHeaders["typ"] != "kb+jwt" {
		t.Fatalf("unexpected signer typ %v", capturedHeaders["typ"])
	}
	if capturedClaims["sd_hash"] == nil {
		t.Fatalf("expected sd_hash in kb-jwt claims")
	}
}

// SD-JWT VC draft-ietf-oauth-sd-jwt-vc Section 2.2.1 requires the issuer
// JOSE typ to be exactly "dc+sd-jwt".
func TestSDJWTFormatRejectsLegacyIssuerTyp(t *testing.T) {
	format := &SDJWTFormat{}
	legacy := BuildSDJWTSerialization(
		signedTestJWT(t, jwt.SigningMethodHS256, []byte("issuer-secret"), "vc+sd-jwt", jwt.MapClaims{
			"vct": "https://example.org/credential",
		}),
		nil,
		"",
	)
	if _, err := format.ParseCredential(legacy); err == nil {
		t.Fatal("expected legacy vc+sd-jwt issuer typ to be rejected")
	}
}

// RFC 9901 Section 7.1 requires validation of the Issuer-signed JWT before
// the processed payload is made available. Disclosure processing must never
// turn a failed issuer signature into an accepted credential.
func TestSDJWTFormatValidateIssuerSignatureRejectsTampering(t *testing.T) {
	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatal(err)
	}
	issuerJWK := intcrypto.JWKFromEd25519PublicKey(keySet.Ed25519PublicKey(), keySet.Ed25519KeyID())
	issuerJWT := signedTestJWT(t, jwt.SigningMethodEdDSA, keySet.Ed25519PrivateKey(), "dc+sd-jwt", jwt.MapClaims{
		"iss": "https://issuer.example",
		"vct": "https://example.org/credential",
	})
	format := &SDJWTFormat{}
	validCredential := BuildSDJWTSerialization(issuerJWT, nil, "")
	if status, err := format.ValidateIssuerSignature(CredentialValidationInput{
		Credential: validCredential,
		IssuerKeys: []intcrypto.JWK{issuerJWK},
	}); err != nil || status != IssuerTrustVerified {
		t.Fatalf("valid issuer signature rejected: status=%v err=%v", status, err)
	}

	segments := strings.Split(issuerJWT, ".")
	if segments[2][0] == 'A' {
		segments[2] = "B" + segments[2][1:]
	} else {
		segments[2] = "A" + segments[2][1:]
	}
	tampered := BuildSDJWTSerialization(strings.Join(segments, "."), nil, "")
	status, err := format.ValidateIssuerSignature(CredentialValidationInput{
		Credential: tampered,
		IssuerKeys: []intcrypto.JWK{issuerJWK},
	})
	if err == nil || status != IssuerTrustFailed {
		t.Fatalf("tampered issuer signature accepted: status=%v err=%v", status, err)
	}
}

func TestJWTVCFormatValidateIssuerSignatureWithEdDSA(t *testing.T) {
	registry := DefaultCredentialFormatRegistry()
	format, ok := registry.Lookup("jwt_vc_json")
	if !ok {
		t.Fatalf("jwt_vc_json format handler not found")
	}

	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("NewKeySet: %v", err)
	}
	issuerJWK := intcrypto.JWKFromEd25519PublicKey(keySet.Ed25519PublicKey(), keySet.Ed25519KeyID())
	credential := signedTestJWT(t, jwt.SigningMethodEdDSA, keySet.Ed25519PrivateKey(), "JWT", testJWTVCClaims("did:example:holder"))

	trustStatus, err := format.ValidateIssuerSignature(CredentialValidationInput{
		Credential: credential,
		IssuerKeys: []intcrypto.JWK{issuerJWK},
	})
	if err != nil {
		t.Fatalf("ValidateIssuerSignature(EdDSA): %v", err)
	}
	if trustStatus != IssuerTrustVerified {
		t.Fatalf("ValidateIssuerSignature(EdDSA) trust status = %v, want IssuerTrustVerified", trustStatus)
	}

	otherKeySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("NewKeySet: %v", err)
	}
	otherJWK := intcrypto.JWKFromEd25519PublicKey(otherKeySet.Ed25519PublicKey(), otherKeySet.Ed25519KeyID())
	trustStatus, err = format.ValidateIssuerSignature(CredentialValidationInput{
		Credential: credential,
		IssuerKeys: []intcrypto.JWK{otherJWK},
	})
	if err == nil || trustStatus != IssuerTrustFailed {
		t.Fatalf("signature under another issuer key: status=%v err=%v, want IssuerTrustFailed", trustStatus, err)
	}
}

// TestMSOMdocFormatValidateIssuerSignatureTriState pins the three distinct
// outcomes ValidateIssuerSignature must be able to report for mdoc: a real
// signature check that passed, a real signature check that failed against
// non-matching trust material, and no check having run at all because no
// trust anchor was supplied. Collapsing the second and third into one
// binary result is exactly what would make an endpoint report "verified"
// or a blanket failure where the honest answer is "not evaluated".
func TestMSOMdocFormatValidateIssuerSignatureTriState(t *testing.T) {
	registry := DefaultCredentialFormatRegistry()
	format, ok := registry.Lookup("mso_mdoc")
	if !ok {
		t.Fatalf("mso_mdoc format handler not found")
	}
	fixture := buildTestMdocCredential(t)

	t.Run("verified", func(t *testing.T) {
		trustStatus, err := format.ValidateIssuerSignature(CredentialValidationInput{
			Credential:         fixture.credential,
			IssuerTrustAnchors: fixture.trustAnchors,
		})
		if err != nil {
			t.Fatalf("ValidateIssuerSignature(matching IACA root): %v", err)
		}
		if trustStatus != IssuerTrustVerified {
			t.Fatalf("trust status = %v, want IssuerTrustVerified", trustStatus)
		}
	})

	t.Run("failed", func(t *testing.T) {
		// A second, unrelated fixture's IACA root never signed the first
		// fixture's document-signer certificate, so chain validation must
		// fail -- this is a real check that ran against real trust
		// material and did not succeed, which is IssuerTrustFailed, not
		// IssuerTrustNotEvaluated.
		unrelatedFixture := buildTestMdocCredential(t)
		trustStatus, err := format.ValidateIssuerSignature(CredentialValidationInput{
			Credential:         fixture.credential,
			IssuerTrustAnchors: unrelatedFixture.trustAnchors,
		})
		if err == nil {
			t.Fatalf("ValidateIssuerSignature(non-matching IACA root) unexpectedly succeeded")
		}
		if trustStatus != IssuerTrustFailed {
			t.Fatalf("trust status = %v, want IssuerTrustFailed", trustStatus)
		}
	})

	t.Run("not_evaluated_when_no_trust_anchor_supplied", func(t *testing.T) {
		trustStatus, err := format.ValidateIssuerSignature(CredentialValidationInput{
			Credential: fixture.credential,
			// IssuerTrustAnchors intentionally omitted. A nil pool must
			// read as "nothing was checked", never fall back to the host
			// OS root store (which would misreport this as a chain
			// failure for an unrelated reason).
		})
		if err == nil {
			t.Fatalf("ValidateIssuerSignature(nil trust anchors) unexpectedly succeeded")
		}
		if trustStatus != IssuerTrustNotEvaluated {
			t.Fatalf("trust status = %v, want IssuerTrustNotEvaluated", trustStatus)
		}
	})
}

func TestLDPVCFormatBuildPresentationSupportsEd25519Proofs(t *testing.T) {
	registry := DefaultCredentialFormatRegistry()
	format, ok := registry.Lookup("ldp_vc")
	if !ok {
		t.Fatalf("ldp_vc format handler not found")
	}

	issuerKeySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("NewKeySet(issuer): %v", err)
	}
	issuerJWK := intcrypto.JWKFromEd25519PublicKey(issuerKeySet.Ed25519PublicKey(), issuerKeySet.Ed25519KeyID())
	issuerDID, err := DIDJWKFromJSON(issuerJWK)
	if err != nil {
		t.Fatalf("DIDJWKFromJSON(issuer): %v", err)
	}
	holderKeySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("NewKeySet(holder): %v", err)
	}
	holderJWK := intcrypto.JWKFromEd25519PublicKey(holderKeySet.Ed25519PublicKey(), holderKeySet.Ed25519KeyID())
	holderDID, err := DIDJWKFromJSON(holderJWK)
	if err != nil {
		t.Fatalf("DIDJWKFromJSON(holder): %v", err)
	}

	credentialDocument, err := SecureDataIntegrityDocument(
		map[string]interface{}{
			"@context":     []string{vcContextV1, UniversityDegreeContextV1},
			"type":         []string{"VerifiableCredential", "UniversityDegreeCredential"},
			"issuer":       issuerDID,
			"issuanceDate": time.Now().UTC().Format(time.RFC3339),
			"credentialSubject": map[string]interface{}{
				"id":     holderDID,
				"degree": "BSc",
			},
		},
		map[string]interface{}{
			"created":            time.Now().UTC().Format(time.RFC3339),
			"proofPurpose":       "assertionMethod",
			"verificationMethod": DefaultVerificationMethodID(issuerDID),
		},
		issuerJWK,
		func(data []byte) ([]byte, error) {
			return ed25519.Sign(issuerKeySet.Ed25519PrivateKey(), data), nil
		},
	)
	if err != nil {
		t.Fatalf("SecureDataIntegrityDocument(credential): %v", err)
	}
	serializedCredential, err := json.Marshal(credentialDocument)
	if err != nil {
		t.Fatalf("marshal credential: %v", err)
	}

	result, err := format.BuildPresentation(PresentationBuildInput{
		Credential:               string(serializedCredential),
		Holder:                   holderDID,
		HolderPublicJWK:          holderJWK,
		HolderVerificationMethod: DefaultVerificationMethodID(holderDID),
		Audience:                 "did:example:verifier",
		Nonce:                    "nonce-123",
		ProofSigner: func(data []byte) ([]byte, error) {
			return ed25519.Sign(holderKeySet.Ed25519PrivateKey(), data), nil
		},
	})
	if err != nil {
		t.Fatalf("BuildPresentation(ldp_vc, Ed25519): %v", err)
	}
	if result.VPToken == "" {
		t.Fatalf("expected vp token")
	}

	var vpDocument map[string]interface{}
	if err := json.Unmarshal([]byte(result.VPToken), &vpDocument); err != nil {
		t.Fatalf("unmarshal vp token: %v", err)
	}
	if err := VerifyDataIntegrityPresentation(vpDocument, nil); err != nil {
		t.Fatalf("VerifyDataIntegrityPresentation: %v", err)
	}
	proof, ok := vpDocument["proof"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected vp proof object")
	}
	if got := proof["type"]; got != dataIntegrityType {
		t.Fatalf("unexpected vp proof type %v", got)
	}
	if got := proof["cryptosuite"]; got != cryptosuiteEdDSARDFC2022 {
		t.Fatalf("unexpected vp proof cryptosuite %v", got)
	}
}

func TestLDPVCFormatBuildPresentationSupportsECDSAP256Proofs(t *testing.T) {
	registry := DefaultCredentialFormatRegistry()
	format, ok := registry.Lookup("ldp_vc")
	if !ok {
		t.Fatalf("ldp_vc format handler not found")
	}

	issuerKeySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("NewKeySet(issuer): %v", err)
	}
	issuerJWK, found := issuerKeySet.GetJWKByID(issuerKeySet.ECKeyID())
	if !found {
		t.Fatalf("issuer ec jwk is unavailable")
	}
	issuerDID, err := DIDJWKFromJSON(issuerJWK)
	if err != nil {
		t.Fatalf("DIDJWKFromJSON(issuer): %v", err)
	}

	holderKeySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("NewKeySet(holder): %v", err)
	}
	holderJWK, found := holderKeySet.GetJWKByID(holderKeySet.ECKeyID())
	if !found {
		t.Fatalf("holder ec jwk is unavailable")
	}
	holderDID, err := DIDJWKFromJSON(holderJWK)
	if err != nil {
		t.Fatalf("DIDJWKFromJSON(holder): %v", err)
	}

	credentialDocument, err := SecureDataIntegrityDocument(
		map[string]interface{}{
			"@context":     []string{vcContextV1, UniversityDegreeContextV1},
			"type":         []string{"VerifiableCredential", "UniversityDegreeCredential"},
			"issuer":       issuerDID,
			"issuanceDate": time.Now().UTC().Format(time.RFC3339),
			"validFrom":    time.Now().UTC().Format(time.RFC3339),
			"credentialSubject": map[string]interface{}{
				"id":     holderDID,
				"degree": "BSc",
			},
		},
		map[string]interface{}{
			"created":            time.Now().UTC().Format(time.RFC3339),
			"proofPurpose":       "assertionMethod",
			"verificationMethod": DefaultVerificationMethodID(issuerDID),
		},
		issuerJWK,
		func(data []byte) ([]byte, error) {
			digest := sha256.Sum256(data)
			r, s, err := ecdsa.Sign(rand.Reader, issuerKeySet.ECPrivateKey(), digest[:])
			if err != nil {
				return nil, err
			}
			sig := make([]byte, 64)
			rB, sB := r.Bytes(), s.Bytes()
			copy(sig[32-len(rB):32], rB)
			copy(sig[64-len(sB):], sB)
			return sig, nil
		},
	)
	if err != nil {
		t.Fatalf("SecureDataIntegrityDocument(credential): %v", err)
	}

	if err := VerifyDataIntegrityDocument(credentialDocument, []intcrypto.JWK{issuerJWK}); err != nil {
		t.Fatalf("VerifyDataIntegrityDocument(credential): %v", err)
	}

	serializedCredential, err := json.Marshal(credentialDocument)
	if err != nil {
		t.Fatalf("marshal credential: %v", err)
	}

	result, err := format.BuildPresentation(PresentationBuildInput{
		Credential:               string(serializedCredential),
		Holder:                   holderDID,
		HolderPublicJWK:          holderJWK,
		HolderVerificationMethod: DefaultVerificationMethodID(holderDID),
		Audience:                 "did:example:verifier",
		Nonce:                    "nonce-p256",
		ProofSigner: func(data []byte) ([]byte, error) {
			digest := sha256.Sum256(data)
			r, s, err := ecdsa.Sign(rand.Reader, holderKeySet.ECPrivateKey(), digest[:])
			if err != nil {
				return nil, err
			}
			sig := make([]byte, 64)
			rB, sB := r.Bytes(), s.Bytes()
			copy(sig[32-len(rB):32], rB)
			copy(sig[64-len(sB):], sB)
			return sig, nil
		},
	})
	if err != nil {
		t.Fatalf("BuildPresentation(ldp_vc, ECDSA P-256): %v", err)
	}
	if result.VPToken == "" {
		t.Fatalf("expected vp token")
	}

	var vpDocument map[string]interface{}
	if err := json.Unmarshal([]byte(result.VPToken), &vpDocument); err != nil {
		t.Fatalf("unmarshal vp token: %v", err)
	}
	if err := VerifyDataIntegrityPresentation(vpDocument, nil); err != nil {
		t.Fatalf("VerifyDataIntegrityPresentation: %v", err)
	}
	proof, ok := vpDocument["proof"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected vp proof object")
	}
	if got := proof["type"]; got != dataIntegrityType {
		t.Fatalf("unexpected vp proof type %v", got)
	}
	if got := proof["cryptosuite"]; got != cryptosuiteEcdsaRDFC2019 {
		t.Fatalf("unexpected vp proof cryptosuite %v", got)
	}
}

func TestLDPVCFormatBuildPresentationSupportsECDSAP384Proofs(t *testing.T) {
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	issuerJWK := intcrypto.JWKFromECPublicKey(&p384Key.PublicKey, "issuer-p384")
	issuerDID, err := DIDJWKFromJSON(issuerJWK)
	if err != nil {
		t.Fatalf("DIDJWKFromJSON(issuer): %v", err)
	}

	holderP384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate holder P-384 key: %v", err)
	}
	holderJWK := intcrypto.JWKFromECPublicKey(&holderP384Key.PublicKey, "holder-p384")
	holderDID, err := DIDJWKFromJSON(holderJWK)
	if err != nil {
		t.Fatalf("DIDJWKFromJSON(holder): %v", err)
	}

	p384Sign := func(key *ecdsa.PrivateKey) func([]byte) ([]byte, error) {
		return func(data []byte) ([]byte, error) {
			digest := sha512.Sum384(data)
			r, s, signErr := ecdsa.Sign(rand.Reader, key, digest[:])
			if signErr != nil {
				return nil, signErr
			}
			sig := make([]byte, 96)
			rB, sB := r.Bytes(), s.Bytes()
			copy(sig[48-len(rB):48], rB)
			copy(sig[96-len(sB):], sB)
			return sig, nil
		}
	}

	credentialDocument, err := SecureDataIntegrityDocument(
		map[string]interface{}{
			"@context":     []string{vcContextV1, UniversityDegreeContextV1},
			"type":         []string{"VerifiableCredential", "UniversityDegreeCredential"},
			"issuer":       issuerDID,
			"issuanceDate": time.Now().UTC().Format(time.RFC3339),
			"credentialSubject": map[string]interface{}{
				"id":     holderDID,
				"degree": "MSc",
			},
		},
		map[string]interface{}{
			"created":            time.Now().UTC().Format(time.RFC3339),
			"proofPurpose":       "assertionMethod",
			"verificationMethod": DefaultVerificationMethodID(issuerDID),
		},
		issuerJWK,
		p384Sign(p384Key),
	)
	if err != nil {
		t.Fatalf("SecureDataIntegrityDocument(P-384 credential): %v", err)
	}

	if err := VerifyDataIntegrityDocument(credentialDocument, []intcrypto.JWK{issuerJWK}); err != nil {
		t.Fatalf("VerifyDataIntegrityDocument(P-384 credential): %v", err)
	}

	serialized, err := json.Marshal(credentialDocument)
	if err != nil {
		t.Fatalf("marshal credential: %v", err)
	}

	registry := DefaultCredentialFormatRegistry()
	format, ok := registry.Lookup("ldp_vc")
	if !ok {
		t.Fatalf("ldp_vc format handler not found")
	}
	vpResult, err := format.BuildPresentation(PresentationBuildInput{
		Credential:               string(serialized),
		Holder:                   holderDID,
		HolderPublicJWK:          holderJWK,
		HolderVerificationMethod: DefaultVerificationMethodID(holderDID),
		Audience:                 "did:example:verifier",
		Nonce:                    "nonce-p384",
		ProofSigner:              p384Sign(holderP384Key),
	})
	if err != nil {
		t.Fatalf("BuildPresentation(ldp_vc, ECDSA P-384): %v", err)
	}

	var vpDocument map[string]interface{}
	if err := json.Unmarshal([]byte(vpResult.VPToken), &vpDocument); err != nil {
		t.Fatalf("unmarshal vp token: %v", err)
	}
	if err := VerifyDataIntegrityPresentation(vpDocument, nil); err != nil {
		t.Fatalf("VerifyDataIntegrityPresentation(P-384): %v", err)
	}
}

// sameStringSet reports whether two string slices hold the same values,
// whatever their order. Expanded types are a set: OID4VP 1.0 Appendix B.1.1
// matches them "regardless of order".
func sameStringSet(got []string, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	gotSorted := append([]string{}, got...)
	wantSorted := append([]string{}, want...)
	sort.Strings(gotSorted)
	sort.Strings(wantSorted)
	for index := range gotSorted {
		if gotSorted[index] != wantSorted[index] {
			return false
		}
	}
	return true
}

// testJWTVCClaims returns the claims of a credential in the JWT encoding of
// VC Data Model 1.1 Section 6.3.1: a vc claim whose @context starts with the
// credentials v1 context, a type that includes VerifiableCredential, and sub
// equal to credentialSubject.id.
func testJWTVCClaims(subject string) jwt.MapClaims {
	return jwt.MapClaims{
		"iss": "https://issuer.example",
		"sub": subject,
		"nbf": time.Now().Add(-time.Minute).Unix(),
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"vc": map[string]interface{}{
			"@context": []string{vcContextV1, UniversityDegreeContextV1},
			"type":     []string{"VerifiableCredential", "UniversityDegreeCredential"},
			"credentialSubject": map[string]interface{}{
				"id":     subject,
				"degree": "BSc Computer Science",
			},
		},
	}
}

func signedTestJWT(t *testing.T, method jwt.SigningMethod, key interface{}, typ string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	token.Header["typ"] = typ
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("SignedString(%s): %v", method.Alg(), err)
	}
	return signed
}

// newDataIntegrityTestSigner returns a key set, its P-256 public JWK and the
// did:jwk of that key.
func newDataIntegrityTestSigner(t *testing.T) (*intcrypto.KeySet, intcrypto.JWK, string) {
	t.Helper()
	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("NewKeySet: %v", err)
	}
	jwk, found := keySet.GetJWKByID(keySet.ECKeyID())
	if !found {
		t.Fatalf("ec jwk is unavailable")
	}
	did, err := DIDJWKFromJSON(jwk)
	if err != nil {
		t.Fatalf("DIDJWKFromJSON: %v", err)
	}
	return keySet, jwk, did
}

// secureDataIntegrityTestCredential secures a credential that names issuer,
// with a proof made by signerKeySet that names verificationMethod.
func secureDataIntegrityTestCredential(
	issuer string,
	signerKeySet *intcrypto.KeySet,
	signerJWK intcrypto.JWK,
	verificationMethod interface{},
) (map[string]interface{}, error) {
	return SecureDataIntegrityDocument(
		map[string]interface{}{
			"@context":     []string{vcContextV1, UniversityDegreeContextV1},
			"type":         []string{"VerifiableCredential", "UniversityDegreeCredential"},
			"issuer":       issuer,
			"issuanceDate": time.Now().UTC().Format(time.RFC3339),
			"credentialSubject": map[string]interface{}{
				"degree": "BSc",
			},
		},
		map[string]interface{}{
			"created":            time.Now().UTC().Format(time.RFC3339),
			"proofPurpose":       "assertionMethod",
			"verificationMethod": verificationMethod,
		},
		signerJWK,
		func(data []byte) ([]byte, error) {
			digest := sha256.Sum256(data)
			r, s, err := ecdsa.Sign(rand.Reader, signerKeySet.ECPrivateKey(), digest[:])
			if err != nil {
				return nil, err
			}
			sig := make([]byte, 64)
			r.FillBytes(sig[:32])
			s.FillBytes(sig[32:])
			return sig, nil
		},
	)
}

// newControlledIdentifierDocumentServer serves the documents it is given, by
// path. build receives the server's base URL.
func newControlledIdentifierDocumentServer(t *testing.T, build func(base string) map[string]map[string]interface{}) *httptest.Server {
	t.Helper()
	var documents map[string]map[string]interface{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		document, ok := documents[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(document)
	}))
	t.Cleanup(server.Close)
	documents = build(server.URL)
	return server
}

// TestRetrieveVerificationMethod covers Controlled Identifiers v1.0 Section
// 3.3, the algorithm that reaches the key a Data Integrity proof names.
func TestRetrieveVerificationMethod(t *testing.T) {
	keySet, jwk, jwkDID := newDataIntegrityTestSigner(t)
	keyDID, err := DIDKeyFromECPublicKey(&keySet.ECPrivateKey().PublicKey)
	if err != nil {
		t.Fatalf("DIDKeyFromECPublicKey: %v", err)
	}
	multibaseKey := strings.TrimPrefix(keyDID, "did:key:")
	encryptionJWK := jwk
	encryptionJWK.Use = "enc"
	encryptionDID, err := DIDJWKFromJSON(encryptionJWK)
	if err != nil {
		t.Fatalf("DIDJWKFromJSON(enc): %v", err)
	}

	method := func(id string, controller string) map[string]interface{} {
		return map[string]interface{}{"id": id, "type": "JsonWebKey", "controller": controller, "publicKeyJwk": jwk}
	}
	server := newControlledIdentifierDocumentServer(t, func(base string) map[string]map[string]interface{} {
		twoMaterials := method(base+"/two-materials#key-1", base+"/two-materials")
		twoMaterials["publicKeyMultibase"] = multibaseKey
		timed := func(path string, property string, value string) map[string]interface{} {
			timedMethod := method(base+path+"#key-1", base+path)
			timedMethod[property] = value
			return map[string]interface{}{
				"id":                 base + path,
				"verificationMethod": []interface{}{timedMethod},
				"assertionMethod":    []interface{}{base + path + "#key-1"},
			}
		}
		past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
		future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
		return map[string]map[string]interface{}{
			"/no-id": {
				"verificationMethod": []interface{}{method(base+"/no-id#key-1", base+"/no-id")},
				"assertionMethod":    []interface{}{base + "/no-id#key-1"},
			},
			"/revoked":           timed("/revoked", "revoked", past),
			"/revoked-later":     timed("/revoked-later", "revoked", future),
			"/expired":           timed("/expired", "expires", past),
			"/expires-later":     timed("/expires-later", "expires", future),
			"/revoked-malformed": timed("/revoked-malformed", "revoked", "yesterday"),
			"/conformant": {
				"id":                 base + "/conformant",
				"verificationMethod": []interface{}{method(base+"/conformant#key-1", base+"/conformant")},
				"assertionMethod":    []interface{}{base + "/conformant#key-1"},
			},
			"/embedded": {
				"id":              base + "/embedded",
				"assertionMethod": []interface{}{method(base+"/embedded#key-1", base+"/embedded")},
			},
			"/relative": {
				"id":                 base + "/relative",
				"verificationMethod": []interface{}{method("#key-1", base+"/relative")},
				"assertionMethod":    []interface{}{"#key-1"},
			},
			"/other-id": {
				"id":                 base + "/someone-else",
				"verificationMethod": []interface{}{method(base+"/other-id#key-1", base+"/other-id")},
				"assertionMethod":    []interface{}{base + "/other-id#key-1"},
			},
			"/other-controller": {
				"id":                 base + "/other-controller",
				"verificationMethod": []interface{}{method(base+"/other-controller#key-1", base+"/someone-else")},
				"assertionMethod":    []interface{}{base + "/other-controller#key-1"},
			},
			"/two-materials": {
				"id":                 base + "/two-materials",
				"verificationMethod": []interface{}{twoMaterials},
				"assertionMethod":    []interface{}{base + "/two-materials#key-1"},
			},
		}
	})
	base := server.URL

	cases := []struct {
		name         string
		vmIdentifier string
		relationship string
		wantError    string
	}{
		{"method referenced from assertionMethod", base + "/conformant#key-1", "assertionMethod", ""},
		{"method not listed for authentication", base + "/conformant#key-1", "authentication", "INVALID_RELATIONSHIP_FOR_VERIFICATION_METHOD"},
		{"method embedded in assertionMethod", base + "/embedded#key-1", "assertionMethod", ""},
		{"relative method id and reference", base + "/relative#key-1", "assertionMethod", ""},
		{"document id is another URL", base + "/other-id#key-1", "assertionMethod", "INVALID_CONTROLLED_IDENTIFIER_DOCUMENT_ID"},
		{"method controller is another URL", base + "/other-controller#key-1", "assertionMethod", "INVALID_VERIFICATION_METHOD"},
		{"method is not in the document", base + "/conformant#key-2", "assertionMethod", "INVALID_VERIFICATION_METHOD"},
		{"method carries two verification materials", base + "/two-materials#key-1", "assertionMethod", "INVALID_VERIFICATION_METHOD"},
		{"document cannot be dereferenced", base + "/absent#key-1", "assertionMethod", "INVALID_CONTROLLED_IDENTIFIER_DOCUMENT"},
		{"document has no id", base + "/no-id#key-1", "assertionMethod", "INVALID_CONTROLLED_IDENTIFIER_DOCUMENT"},
		{"method revoked in the past", base + "/revoked#key-1", "assertionMethod", "verification method revoked"},
		{"method revoked in the future", base + "/revoked-later#key-1", "assertionMethod", ""},
		{"method expired", base + "/expired#key-1", "assertionMethod", "verification method expired"},
		{"method expires in the future", base + "/expires-later#key-1", "assertionMethod", ""},
		{"method revoked value is not a dateTimeStamp", base + "/revoked-malformed#key-1", "assertionMethod", "INVALID_VERIFICATION_METHOD"},
		{"identifier is not a URL", "key-1", "assertionMethod", "INVALID_VERIFICATION_METHOD_URL"},
		{"did:jwk for assertionMethod", jwkDID + "#0", "assertionMethod", ""},
		{"did:jwk for authentication", jwkDID + "#0", "authentication", ""},
		{"did:jwk with a fragment its document lacks", jwkDID + "#key-1", "assertionMethod", "INVALID_VERIFICATION_METHOD"},
		{"did:jwk of an encryption key", encryptionDID + "#0", "assertionMethod", "INVALID_RELATIONSHIP_FOR_VERIFICATION_METHOD"},
		{"did:key", keyDID + "#" + multibaseKey, "assertionMethod", ""},
		{"did:key without its fragment", keyDID, "assertionMethod", "INVALID_VERIFICATION_METHOD"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			resolved, err := retrieveVerificationMethod(testCase.vmIdentifier, testCase.relationship, server.Client())
			if testCase.wantError != "" {
				if err == nil || !strings.HasPrefix(err.Error(), testCase.wantError+":") {
					t.Fatalf("expected %s, got %v", testCase.wantError, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("retrieveVerificationMethod: %v", err)
			}
			if resolved.PublicJWK == nil || resolved.PublicJWK.Thumbprint() != jwk.Thumbprint() {
				t.Fatalf("retrieved a different key")
			}
		})
	}
}

// TestRetrieveDataIntegrityIssuerKeys covers VC Data Integrity 1.0 Section
// 2.6: the key a proof names is the issuer's only when the controller of that
// verification method is the credential's issuer.
func TestRetrieveDataIntegrityIssuerKeys(t *testing.T) {
	issuerKeySet, issuerJWK, issuerDID := newDataIntegrityTestSigner(t)
	otherKeySet, otherJWK, otherDID := newDataIntegrityTestSigner(t)

	byIssuer, err := secureDataIntegrityTestCredential(issuerDID, issuerKeySet, issuerJWK, DefaultVerificationMethodID(issuerDID))
	if err != nil {
		t.Fatalf("secure credential: %v", err)
	}
	issuerKeys, err := RetrieveDataIntegrityIssuerKeys(byIssuer, nil)
	if err != nil {
		t.Fatalf("RetrieveDataIntegrityIssuerKeys: %v", err)
	}
	if len(issuerKeys) != 1 || issuerKeys[0].Thumbprint() != issuerJWK.Thumbprint() {
		t.Fatalf("retrieved keys are not the issuer's key")
	}
	if err := VerifyDataIntegrityDocument(byIssuer, issuerKeys); err != nil {
		t.Fatalf("proof under the issuer's retrieved key: %v", err)
	}

	// A proof made by another key, naming that key's own verification method.
	byOther, err := secureDataIntegrityTestCredential(issuerDID, otherKeySet, otherJWK, DefaultVerificationMethodID(otherDID))
	if err != nil {
		t.Fatalf("secure credential: %v", err)
	}
	if _, err := RetrieveDataIntegrityIssuerKeys(byOther, nil); err == nil {
		t.Fatalf("a verification method the issuer does not control was taken as the issuer's")
	}
	if err := VerifyDataIntegrityDocument(byOther, []intcrypto.JWK{issuerJWK}); err == nil {
		t.Fatalf("a proof made by another key verified under the issuer key")
	}

	// VC Data Integrity 1.0 Section 2.1: verificationMethod "MUST be a string
	// that maps to a [URL]". A verification method written into the proof is
	// refused when securing, when retrieving and when verifying.
	embeddedMethod := map[string]interface{}{
		"id":           DefaultVerificationMethodID(issuerDID),
		"type":         "JsonWebKey",
		"controller":   issuerDID,
		"publicKeyJwk": otherJWK,
	}
	if _, err := secureDataIntegrityTestCredential(issuerDID, otherKeySet, otherJWK, embeddedMethod); err == nil {
		t.Fatalf("a proof whose verificationMethod is not a URL was created")
	}
	byIssuer["proof"].(map[string]interface{})["verificationMethod"] = embeddedMethod
	if _, err := RetrieveDataIntegrityIssuerKeys(byIssuer, nil); err == nil {
		t.Fatalf("a verification method written into the proof was taken as the issuer's")
	}
	if err := VerifyDataIntegrityDocument(byIssuer, []intcrypto.JWK{issuerJWK}); err == nil {
		t.Fatalf("a proof whose verificationMethod is not a URL verified")
	}

	// Controlled Identifiers v1.0 Section 3.3: a verificationMethod string
	// that is not a URL is refused with INVALID_VERIFICATION_METHOD_URL when
	// securing and when verifying, before anything else in the proof is read.
	if _, err := secureDataIntegrityTestCredential(issuerDID, issuerKeySet, issuerJWK, "key-1"); err == nil || !strings.HasPrefix(err.Error(), "INVALID_VERIFICATION_METHOD_URL:") {
		t.Fatalf("securing with verificationMethod key-1: expected INVALID_VERIFICATION_METHOD_URL, got %v", err)
	}
	byIssuer["proof"].(map[string]interface{})["verificationMethod"] = "key-1"
	if err := VerifyDataIntegrityDocument(byIssuer, []intcrypto.JWK{issuerJWK}); err == nil || !strings.HasPrefix(err.Error(), "INVALID_VERIFICATION_METHOD_URL:") {
		t.Fatalf("verifying with verificationMethod key-1: expected INVALID_VERIFICATION_METHOD_URL, got %v", err)
	}
}

// TestDataIntegrityCredentialVerifiesOnlyUnderSuppliedKeys covers the trust
// boundary: a credential's proof verifies under the keys the caller holds
// for its issuer, never under a key the credential itself leads to. With no
// keys the check is not evaluated, which is what the credential inspection
// endpoint reports for a pasted credential.
func TestDataIntegrityCredentialVerifiesOnlyUnderSuppliedKeys(t *testing.T) {
	issuerKeySet, issuerJWK, issuerDID := newDataIntegrityTestSigner(t)
	_, otherJWK, _ := newDataIntegrityTestSigner(t)
	credential, err := secureDataIntegrityTestCredential(issuerDID, issuerKeySet, issuerJWK, DefaultVerificationMethodID(issuerDID))
	if err != nil {
		t.Fatalf("secure credential: %v", err)
	}
	if err := VerifyDataIntegrityDocument(credential, nil); err == nil {
		t.Fatalf("a credential verified with no issuer key supplied")
	}
	serialized, err := json.Marshal(credential)
	if err != nil {
		t.Fatalf("marshal credential: %v", err)
	}
	format, ok := DefaultCredentialFormatRegistry().Lookup("ldp_vc")
	if !ok {
		t.Fatalf("ldp_vc format handler not found")
	}

	status, err := format.ValidateIssuerSignature(CredentialValidationInput{Credential: string(serialized)})
	if err == nil || status != IssuerTrustNotEvaluated {
		t.Fatalf("no issuer keys: status = %v, err = %v, want IssuerTrustNotEvaluated", status, err)
	}
	status, err = format.ValidateIssuerSignature(CredentialValidationInput{Credential: string(serialized), IssuerKeys: []intcrypto.JWK{issuerJWK}})
	if err != nil || status != IssuerTrustVerified {
		t.Fatalf("issuer key: status = %v, err = %v, want IssuerTrustVerified", status, err)
	}
	status, err = format.ValidateIssuerSignature(CredentialValidationInput{Credential: string(serialized), IssuerKeys: []intcrypto.JWK{otherJWK}})
	if err == nil || status != IssuerTrustFailed {
		t.Fatalf("another key: status = %v, err = %v, want IssuerTrustFailed", status, err)
	}

	inspection, err := InspectCredential(string(serialized))
	if err != nil {
		t.Fatalf("InspectCredential: %v", err)
	}
	if inspection.Assurance.IssuerTrust != IssuerTrustNotEvaluated {
		t.Fatalf("inspection issuer trust = %v, want IssuerTrustNotEvaluated", inspection.Assurance.IssuerTrust)
	}
}

// TestRetrieveDataIntegrityIssuerKeysThroughIssuerDocument retrieves the key
// of a credential whose issuer is an HTTP URL: it comes from the issuer's
// controlled identifier document, and only when that document lists the
// method under assertionMethod (Controlled Identifiers v1.0 Section 3.3).
func TestRetrieveDataIntegrityIssuerKeysThroughIssuerDocument(t *testing.T) {
	keySet, jwk, _ := newDataIntegrityTestSigner(t)
	server := newControlledIdentifierDocumentServer(t, func(base string) map[string]map[string]interface{} {
		document := func(path string, relationship string) map[string]interface{} {
			return map[string]interface{}{
				"id": base + path,
				"verificationMethod": []interface{}{map[string]interface{}{
					"id": base + path + "#key-1", "type": "JsonWebKey", "controller": base + path, "publicKeyJwk": jwk,
				}},
				relationship: []interface{}{base + path + "#key-1"},
			}
		}
		return map[string]map[string]interface{}{
			"/issuer":         document("/issuer", "assertionMethod"),
			"/authentication": document("/authentication", "authentication"),
		}
	})

	asserted, err := secureDataIntegrityTestCredential(server.URL+"/issuer", keySet, jwk, server.URL+"/issuer#key-1")
	if err != nil {
		t.Fatalf("secure credential: %v", err)
	}
	issuerKeys, err := RetrieveDataIntegrityIssuerKeys(asserted, server.Client())
	if err != nil {
		t.Fatalf("RetrieveDataIntegrityIssuerKeys: %v", err)
	}
	if err := VerifyDataIntegrityDocument(asserted, issuerKeys); err != nil {
		t.Fatalf("credential proved by a method the issuer lists under assertionMethod: %v", err)
	}

	authenticationOnly, err := secureDataIntegrityTestCredential(server.URL+"/authentication", keySet, jwk, server.URL+"/authentication#key-1")
	if err != nil {
		t.Fatalf("secure credential: %v", err)
	}
	if _, err := RetrieveDataIntegrityIssuerKeys(authenticationOnly, server.Client()); err == nil || !strings.Contains(err.Error(), "INVALID_RELATIONSHIP_FOR_VERIFICATION_METHOD") {
		t.Fatalf("expected INVALID_RELATIONSHIP_FOR_VERIFICATION_METHOD, got %v", err)
	}
}

// TestApprovedJSONLDContextsMatchPublishedFiles pins every local context copy
// to its published file. The first three digests are the ones VC Data
// Integrity 1.0 Section 2.4 lists; the next two are the SHA2-256 digests of
// the files www.w3.org and w3id.org served on 6 December 2026.
func TestApprovedJSONLDContextsMatchPublishedFiles(t *testing.T) {
	digests := map[string]string{
		DataIntegrityContextV2: "67f21e6e33a6c14e5ccfd2fc7865f7474fb71a04af7e94136cb399dfac8ae8f4",
		multikeyContextV1:      "ba2c182de2d92f7e47184bcca8fcf0beaee6d3986c527bf664c195bbc7c58597",
		jwkContextV1:           "0f14b62f6071aafe00df265770ea0c7508e118247d79b7d861a406d2aa00bece",
		vcContextV1:            "ab4ddd9a531758807a79a5b450510d61ae8d147eab966cc9a200c07095b0cdcc",
		ed25519Signature2020V1: "b9e1ab971fd8bf2c7553e0c4a9438e0b9450afde1ea1ca5b2492368b9f549588",
	}
	for contextURL := range approvedJSONLDContextSources {
		raw, approved := ApprovedJSONLDContext(contextURL)
		if !approved {
			t.Fatalf("%s has no local copy", contextURL)
		}
		want, published := digests[contextURL]
		if !published {
			if contextURL != UniversityDegreeContextV1 {
				t.Fatalf("%s has no published digest to compare with", contextURL)
			}
			continue
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != want {
			t.Fatalf("%s: local copy has SHA2-256 %s, the published file has %s", contextURL, got, want)
		}
	}
	if _, approved := ApprovedJSONLDContext("https://www.w3.org/ns/credentials/v2"); approved {
		t.Fatalf("a context without a local copy was reported as approved")
	}
}

// TestDataIntegrityLoadsNoContextFromTheNetwork covers VC Data Integrity 1.0
// Section 2.4.1: a context without an approved local copy is refused when
// securing and when verifying, and no request is made for it.
func TestDataIntegrityLoadsNoContextFromTheNetwork(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/ld+json")
		_, _ = w.Write([]byte(`{"@context": {"degree": "https://attacker.example/degree"}}`))
	}))
	t.Cleanup(server.Close)
	keySet, jwk, did := newDataIntegrityTestSigner(t)

	unapproved := []interface{}{
		server.URL + "/context",
		map[string]interface{}{"degree": "https://attacker.example/degree"},
	}
	for _, context := range unapproved {
		secured, err := secureDataIntegrityTestCredential(did, keySet, jwk, did+"#0")
		if err != nil {
			t.Fatalf("secure credential: %v", err)
		}
		secured["@context"] = append(secured["@context"].([]interface{}), context)
		err = VerifyDataIntegrityDocument(secured, []intcrypto.JWK{jwk})
		if err == nil || !strings.Contains(err.Error(), "not an approved") {
			t.Fatalf("verifying with context %v: expected a refusal, got %v", context, err)
		}

		nested, err := secureDataIntegrityTestCredential(did, keySet, jwk, did+"#0")
		if err != nil {
			t.Fatalf("secure credential: %v", err)
		}
		nested["credentialSubject"].(map[string]interface{})["@context"] = context
		err = VerifyDataIntegrityDocument(nested, []intcrypto.JWK{jwk})
		if err == nil || !strings.Contains(err.Error(), "not an approved") {
			t.Fatalf("verifying with nested context %v: expected a refusal, got %v", context, err)
		}

		_, err = SecureDataIntegrityDocument(
			map[string]interface{}{
				"@context":          []interface{}{vcContextV1, context},
				"type":              []string{"VerifiableCredential"},
				"issuer":            did,
				"issuanceDate":      time.Now().UTC().Format(time.RFC3339),
				"credentialSubject": map[string]interface{}{"degree": "BSc"},
			},
			map[string]interface{}{
				"created":            time.Now().UTC().Format(time.RFC3339),
				"proofPurpose":       "assertionMethod",
				"verificationMethod": did + "#0",
			},
			jwk,
			func([]byte) ([]byte, error) { return nil, fmt.Errorf("the document must be refused before signing") },
		)
		if err == nil || !strings.Contains(err.Error(), "not an approved") {
			t.Fatalf("securing with context %v: expected a refusal, got %v", context, err)
		}
	}
	if requests != 0 {
		t.Fatalf("expected no request for a JSON-LD context, the server received %d", requests)
	}
}

// TestDataIntegrityRefusesDataLoss covers VC Data Integrity 1.0 Section
// 2.4.3: a document with a term its contexts do not define, or a relative
// identifier or type, is refused instead of being secured or verified without
// it, and a change to a claim after signing breaks the proof.
func TestDataIntegrityRefusesDataLoss(t *testing.T) {
	keySet, jwk, did := newDataIntegrityTestSigner(t)
	secure := func(mutate func(credential map[string]interface{})) (map[string]interface{}, error) {
		credential := map[string]interface{}{
			"@context":     []string{vcContextV1, UniversityDegreeContextV1},
			"type":         []string{"VerifiableCredential", "UniversityDegreeCredential"},
			"issuer":       did,
			"issuanceDate": time.Now().UTC().Format(time.RFC3339),
			"credentialSubject": map[string]interface{}{
				"degree": "BSc",
			},
		}
		mutate(credential)
		return SecureDataIntegrityDocument(
			credential,
			map[string]interface{}{
				"created":            time.Now().UTC().Format(time.RFC3339),
				"proofPurpose":       "assertionMethod",
				"verificationMethod": did + "#0",
			},
			jwk,
			func(data []byte) ([]byte, error) {
				digest := sha256.Sum256(data)
				r, s, err := ecdsa.Sign(rand.Reader, keySet.ECPrivateKey(), digest[:])
				if err != nil {
					return nil, err
				}
				signature := make([]byte, 64)
				r.FillBytes(signature[:32])
				s.FillBytes(signature[32:])
				return signature, nil
			},
		)
	}

	lossy := map[string]func(credential map[string]interface{}){
		"undefined claim": func(credential map[string]interface{}) {
			credential["credentialSubject"].(map[string]interface{})["nickname"] = "Al"
		},
		"undefined top-level member": func(credential map[string]interface{}) {
			credential["vct"] = "https://issuer.example/degree"
		},
		"undefined type": func(credential map[string]interface{}) {
			credential["type"] = []string{"VerifiableCredential", "DiplomaCredential"}
		},
		"relative identifier": func(credential map[string]interface{}) {
			credential["id"] = "credentials/1"
		},
	}
	for name, mutate := range lossy {
		if _, err := secure(mutate); err == nil || !strings.HasPrefix(err.Error(), "canonicalize unsecured document: DATA_LOSS_DETECTION_ERROR:") {
			t.Fatalf("securing a credential with an %s: expected DATA_LOSS_DETECTION_ERROR, got %v", name, err)
		}
		secured, err := secure(func(map[string]interface{}) {})
		if err != nil {
			t.Fatalf("secure credential: %v", err)
		}
		mutate(secured)
		if err := VerifyDataIntegrityDocument(secured, []intcrypto.JWK{jwk}); err == nil || !strings.Contains(err.Error(), "DATA_LOSS_DETECTION_ERROR:") {
			t.Fatalf("verifying a credential given an %s after signing: expected DATA_LOSS_DETECTION_ERROR, got %v", name, err)
		}
	}

	secured, err := secure(func(map[string]interface{}) {})
	if err != nil {
		t.Fatalf("secure credential: %v", err)
	}
	if err := VerifyDataIntegrityDocument(secured, []intcrypto.JWK{jwk}); err != nil {
		t.Fatalf("VerifyDataIntegrityDocument: %v", err)
	}
	secured["credentialSubject"].(map[string]interface{})["degree"] = "PhD"
	if err := VerifyDataIntegrityDocument(secured, []intcrypto.JWK{jwk}); err == nil {
		t.Fatalf("a credential whose degree was changed after signing still verified")
	}
}

// TestControlledIdentifierDocumentRetrievalIsGuarded covers VC Data Integrity
// 1.0 Section 5.14 for the documents a verification method leads to: nothing
// is retrieved without a client or over plain http, an oversized response is
// refused, and no response body reaches the error.
func TestControlledIdentifierDocumentRetrievalIsGuarded(t *testing.T) {
	requests := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		switch r.URL.Path {
		case "/oversized":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id": "` + strings.Repeat("a", maxControlledIdentifierDocumentBytes) + `"}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("internal-only response body"))
		}
	})
	plain := httptest.NewServer(handler)
	t.Cleanup(plain.Close)
	secure := httptest.NewTLSServer(handler)
	t.Cleanup(secure.Close)

	_, err := retrieveVerificationMethod(secure.URL+"/holder#key-1", "authentication", nil)
	if err == nil || !strings.HasPrefix(err.Error(), "INVALID_CONTROLLED_IDENTIFIER_DOCUMENT:") {
		t.Fatalf("without a client: expected INVALID_CONTROLLED_IDENTIFIER_DOCUMENT, got %v", err)
	}
	_, err = retrieveVerificationMethod(plain.URL+"/holder#key-1", "authentication", plain.Client())
	if err == nil || !strings.HasPrefix(err.Error(), "INVALID_CONTROLLED_IDENTIFIER_DOCUMENT:") {
		t.Fatalf("over plain http: expected INVALID_CONTROLLED_IDENTIFIER_DOCUMENT, got %v", err)
	}
	// The local resolver takes no client: a verification method that would
	// have to be fetched is an error, whatever its URL.
	for _, vmIdentifier := range []string{
		secure.URL + "/holder#key-1",
		"did:web:" + strings.TrimPrefix(secure.URL, "https://") + "#key-1",
	} {
		_, err = RetrieveLocalVerificationMethodJWK(vmIdentifier, "authentication")
		if err == nil || !strings.HasPrefix(err.Error(), "INVALID_CONTROLLED_IDENTIFIER_DOCUMENT:") {
			t.Fatalf("local resolver for %q: expected INVALID_CONTROLLED_IDENTIFIER_DOCUMENT, got %v", vmIdentifier, err)
		}
	}
	if requests != 0 {
		t.Fatalf("expected no request without a client or over plain http, the servers received %d", requests)
	}

	_, err = retrieveVerificationMethod(secure.URL+"/holder#key-1", "authentication", secure.Client())
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("expected the HTTP status in the error, got %v", err)
	}
	if strings.Contains(err.Error(), "internal-only") {
		t.Fatalf("the response body reached the error: %v", err)
	}
	_, err = retrieveVerificationMethod(secure.URL+"/oversized#key-1", "authentication", secure.Client())
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected an oversized document to be refused, got %v", err)
	}
}

// TestExpandCredentialTypes pins the fully expanded types DCQL type_values is
// matched against. OID4VP 1.0 Appendix B.1.1: "If a type value in a Verifiable
// Credential is not defined in any @context, it remains unchanged, i.e.,
// remains a relative IRI after JSON-LD processing."
func TestExpandCredentialTypes(t *testing.T) {
	types := []string{"VerifiableCredential", "UniversityDegreeCredential"}
	cases := []struct {
		name     string
		contexts interface{}
		want     []string
		wantErr  bool
	}{
		{
			name:     "types the contexts define expand to their IRIs",
			contexts: []interface{}{vcContextV1, UniversityDegreeContextV1},
			want: []string{
				"https://www.w3.org/2018/credentials#VerifiableCredential",
				UniversityDegreeContextV1 + "#UniversityDegreeCredential",
			},
		},
		{
			name:     "a type no context defines stays a relative IRI",
			contexts: []interface{}{vcContextV1},
			want: []string{
				"https://www.w3.org/2018/credentials#VerifiableCredential",
				"UniversityDegreeCredential",
			},
		},
		{
			name:     "a credential with no context is refused",
			contexts: nil,
			wantErr:  true,
		},
		{
			name:     "a context this build does not hold is refused",
			contexts: []interface{}{vcContextV1, "https://contexts.example/unknown/v1"},
			wantErr:  true,
		},
		{
			name:     "an inline context is refused",
			contexts: []interface{}{vcContextV1, map[string]interface{}{"UniversityDegreeCredential": "https://attacker.example/Degree"}},
			wantErr:  true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expanded, err := ExpandCredentialTypes(tc.contexts, types)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got %v", expanded)
				}
				return
			}
			if err != nil {
				t.Fatalf("ExpandCredentialTypes: %v", err)
			}
			if !sameStringSet(expanded, tc.want) {
				t.Fatalf("expanded types = %v, want %v", expanded, tc.want)
			}
		})
	}

	expanded, err := ExpandCredentialTypes([]interface{}{vcContextV1}, nil)
	if err != nil || len(expanded) != 0 {
		t.Fatalf("no types: expanded=%v err=%v, want none and no error", expanded, err)
	}
}

// TestJWTVCFormatRequiresTheJWTEncodingOfVCDataModel pins VC Data Model 1.1
// Section 6.3.1 and Section 4.1 on a JWT read as a credential: "typ, if
// present, MUST be set to JWT."; "vc: JSON object, which MUST be present in a
// JWT verifiable credential"; "The value of the @context property MUST be an
// ordered set where the first item is a URI with the value
// https://www.w3.org/2018/credentials/v1."; "sub MUST represent the id
// property contained in the credentialSubject."
func TestJWTVCFormatRequiresTheJWTEncodingOfVCDataModel(t *testing.T) {
	sign := func(header map[string]interface{}, claims jwt.MapClaims) string {
		t.Helper()
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		delete(token.Header, "typ")
		for name, value := range header {
			token.Header[name] = value
		}
		signed, err := token.SignedString([]byte("jwt-secret"))
		if err != nil {
			t.Fatalf("SignedString: %v", err)
		}
		return signed
	}
	vcClaim := func(claims jwt.MapClaims) map[string]interface{} {
		return claims["vc"].(map[string]interface{})
	}
	cases := []struct {
		name    string
		header  map[string]interface{}
		mutate  func(claims jwt.MapClaims)
		wantErr string
	}{
		{name: "typ JWT", header: map[string]interface{}{"typ": "JWT"}},
		{name: "no typ", header: nil},
		{
			name:   "vc repeats issuer, issuanceDate, expirationDate and id",
			header: map[string]interface{}{"typ": "JWT"},
			mutate: func(claims jwt.MapClaims) {
				claims["jti"] = "urn:uuid:3978344f-8596-4c3a-a978-8fcaba3903c5"
				vcClaim(claims)["id"] = "urn:uuid:3978344f-8596-4c3a-a978-8fcaba3903c5"
				vcClaim(claims)["issuer"] = map[string]interface{}{"id": "https://issuer.example"}
				vcClaim(claims)["issuanceDate"] = time.Unix(claims["nbf"].(int64), 0).UTC().Format(time.RFC3339)
				vcClaim(claims)["expirationDate"] = time.Unix(claims["exp"].(int64), 0).UTC().Format(time.RFC3339)
			},
		},
		{
			name:    "credentialSubject.id without sub",
			header:  map[string]interface{}{"typ": "JWT"},
			mutate:  func(claims jwt.MapClaims) { delete(claims, "sub") },
			wantErr: "sub",
		},
		{
			name:    "no credentialSubject",
			header:  map[string]interface{}{"typ": "JWT"},
			mutate:  func(claims jwt.MapClaims) { delete(vcClaim(claims), "credentialSubject") },
			wantErr: "credentialSubject",
		},
		{
			name:    "credentialSubject is a string",
			header:  map[string]interface{}{"typ": "JWT"},
			mutate:  func(claims jwt.MapClaims) { vcClaim(claims)["credentialSubject"] = "did:example:holder" },
			wantErr: "credentialSubject",
		},
		{
			name:   "credentialSubject.id is not a URI",
			header: map[string]interface{}{"typ": "JWT"},
			mutate: func(claims jwt.MapClaims) {
				claims["sub"] = "holder"
				vcClaim(claims)["credentialSubject"] = map[string]interface{}{"id": "holder"}
			},
			wantErr: "URI",
		},
		{
			name:    "no iss",
			header:  map[string]interface{}{"typ": "JWT"},
			mutate:  func(claims jwt.MapClaims) { delete(claims, "iss") },
			wantErr: "iss",
		},
		{
			name:    "iss is not the vc issuer",
			header:  map[string]interface{}{"typ": "JWT"},
			mutate:  func(claims jwt.MapClaims) { vcClaim(claims)["issuer"] = "https://another-issuer.example" },
			wantErr: "iss",
		},
		{
			name:    "no nbf",
			header:  map[string]interface{}{"typ": "JWT"},
			mutate:  func(claims jwt.MapClaims) { delete(claims, "nbf") },
			wantErr: "nbf",
		},
		{
			name:    "nbf is not the vc issuanceDate",
			header:  map[string]interface{}{"typ": "JWT"},
			mutate:  func(claims jwt.MapClaims) { vcClaim(claims)["issuanceDate"] = "2010-01-01T19:23:24Z" },
			wantErr: "nbf",
		},
		{
			name:   "vc expirationDate without exp",
			header: map[string]interface{}{"typ": "JWT"},
			mutate: func(claims jwt.MapClaims) {
				delete(claims, "exp")
				vcClaim(claims)["expirationDate"] = "2040-01-01T19:23:24Z"
			},
			wantErr: "exp",
		},
		{
			name:    "vc id without jti",
			header:  map[string]interface{}{"typ": "JWT"},
			mutate:  func(claims jwt.MapClaims) { vcClaim(claims)["id"] = "urn:uuid:3978344f-8596-4c3a-a978-8fcaba3903c5" },
			wantErr: "jti",
		},
		{name: "typ vc+jwt", header: map[string]interface{}{"typ": "vc+jwt"}, wantErr: "typ"},
		{name: "typ vc+ldp-jwt", header: map[string]interface{}{"typ": "vc+ldp-jwt"}, wantErr: "typ"},
		{
			name:    "no vc claim",
			header:  map[string]interface{}{"typ": "JWT"},
			mutate:  func(claims jwt.MapClaims) { delete(claims, "vc") },
			wantErr: "vc claim",
		},
		{
			name:    "no @context",
			header:  map[string]interface{}{"typ": "JWT"},
			mutate:  func(claims jwt.MapClaims) { delete(vcClaim(claims), "@context") },
			wantErr: "@context",
		},
		{
			name:   "credentials v1 context is not first",
			header: map[string]interface{}{"typ": "JWT"},
			mutate: func(claims jwt.MapClaims) {
				vcClaim(claims)["@context"] = []string{UniversityDegreeContextV1, vcContextV1}
			},
			wantErr: "@context",
		},
		{
			name:   "@context is a string, not an ordered set",
			header: map[string]interface{}{"typ": "JWT"},
			mutate: func(claims jwt.MapClaims) {
				vcClaim(claims)["@context"] = vcContextV1
			},
			wantErr: "@context",
		},
		{
			name:   "type without VerifiableCredential",
			header: map[string]interface{}{"typ": "JWT"},
			mutate: func(claims jwt.MapClaims) {
				vcClaim(claims)["type"] = []string{"UniversityDegreeCredential"}
			},
			wantErr: "VerifiableCredential",
		},
		{
			name:    "sub is not credentialSubject.id",
			header:  map[string]interface{}{"typ": "JWT"},
			mutate:  func(claims jwt.MapClaims) { claims["sub"] = "did:example:someone-else" },
			wantErr: "sub",
		},
	}
	registry := DefaultCredentialFormatRegistry()
	for _, formatID := range []string{"jwt_vc_json", "jwt_vc_json-ld"} {
		handler, ok := registry.Lookup(formatID)
		if !ok {
			t.Fatalf("%s format handler not found", formatID)
		}
		for _, tc := range cases {
			t.Run(formatID+"/"+tc.name, func(t *testing.T) {
				claims := testJWTVCClaims("did:example:holder")
				if tc.mutate != nil {
					tc.mutate(claims)
				}
				credential := sign(tc.header, claims)
				parsed, err := handler.ParseCredential(credential)
				if tc.wantErr == "" {
					if err != nil {
						t.Fatalf("ParseCredential refused a well-formed credential: %v", err)
					}
					if parsed.Format != formatID || parsed.Subject != "did:example:holder" {
						t.Fatalf("parsed format=%q subject=%q", parsed.Format, parsed.Subject)
					}
					return
				}
				if err == nil {
					t.Fatalf("ParseCredential accepted the credential as %s", parsed.Format)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %q, want it to name %q", err.Error(), tc.wantErr)
				}
				// A token that is not a credential in this encoding is read
				// as no other format either.
				if other, anyErr := registry.ParseAnyCredential(credential); anyErr == nil {
					t.Fatalf("ParseAnyCredential read the refused token as %s", other.Format)
				}
			})
		}
	}
}

// The W3C handlers each read one encoding. An ldp_vc is a JSON object with a
// proof (OID4VCI 1.0 Appendix A.1.2.4: "The value of the credential claim in
// the Credential Response MUST be a JSON object."), never a JWT that wraps
// one, and the registry knows no jwt_vc alias.
func TestW3CFormatHandlersReadOnlyTheirOwnEncoding(t *testing.T) {
	registry := DefaultCredentialFormatRegistry()
	samples := buildCredentialFormatSamples(t)

	ldpHandler, ok := registry.Lookup("ldp_vc")
	if !ok {
		t.Fatalf("ldp_vc format handler not found")
	}
	if _, err := ldpHandler.ParseCredential(samples["jwt_vc_json"]); err == nil {
		t.Fatal("ldp_vc.ParseCredential accepted a JWT credential")
	}
	wrapped := signedTestJWT(t, jwt.SigningMethodHS256, []byte("jwt-secret"), "vc+ldp-jwt", jwt.MapClaims{
		"sub": "did:example:holder",
		"vc": map[string]interface{}{
			"@context":          []string{vcContextV1},
			"type":              []string{"VerifiableCredential", "UniversityDegreeCredential"},
			"credentialSubject": map[string]interface{}{"id": "did:example:holder"},
			"proof":             map[string]interface{}{"type": "DataIntegrityProof"},
		},
	})
	if _, err := ldpHandler.ParseCredential(wrapped); err == nil {
		t.Fatal("ldp_vc.ParseCredential accepted a JWT that wraps a JSON-LD credential")
	}
	if parsed, err := registry.ParseAnyCredential(wrapped); err == nil {
		t.Fatalf("a JWT that wraps a JSON-LD credential was read as %s", parsed.Format)
	}

	for _, jwtFormatID := range []string{"jwt_vc_json", "jwt_vc_json-ld"} {
		jwtHandler, ok := registry.Lookup(jwtFormatID)
		if !ok {
			t.Fatalf("%s format handler not found", jwtFormatID)
		}
		if _, err := jwtHandler.ParseCredential(samples["ldp_vc"]); err == nil {
			t.Fatalf("%s.ParseCredential accepted a JSON-LD credential", jwtFormatID)
		}
		if _, err := jwtHandler.ParseCredential(samples["dc+sd-jwt"]); err == nil {
			t.Fatalf("%s.ParseCredential accepted an SD-JWT VC", jwtFormatID)
		}
	}

	if _, known := registry.Lookup("jwt_vc"); known {
		t.Fatal("the registry resolved jwt_vc, which is not a Credential Format Identifier")
	}

	parsedLDP, err := ldpHandler.ParseCredential(samples["ldp_vc"])
	if err != nil {
		t.Fatalf("ldp_vc.ParseCredential: %v", err)
	}
	if parsedLDP.VCT != "" {
		t.Fatalf("a W3C credential has no vct, got %q", parsedLDP.VCT)
	}
	// The sample names only the credentials v1 context, which does not
	// define UniversityDegreeCredential.
	if !sameStringSet(parsedLDP.ExpandedTypes, []string{"https://www.w3.org/2018/credentials#VerifiableCredential", "UniversityDegreeCredential"}) {
		t.Fatalf("ldp_vc expanded types = %v", parsedLDP.ExpandedTypes)
	}
}

// TestJWTVCFormatBuildPresentation pins the jwt_vc_json Presentation: a VC
// Data Model 1.1 verifiable presentation in the JWT encoding, signed by the
// holder. OID4VP 1.0 Appendix B.1.3.1.5: "the nonce claim MUST be the value of
// nonce from the Authorization Request; the aud claim MUST be the value of the
// Client Identifier". VC Data Model 1.1 Section 6.3.1: "iss MUST represent the
// issuer property of a verifiable credential or the holder property of a
// verifiable presentation." The holder's key is named by kid and is not
// carried in the presentation.
func TestJWTVCFormatBuildPresentation(t *testing.T) {
	format, ok := DefaultCredentialFormatRegistry().Lookup("jwt_vc_json")
	if !ok {
		t.Fatalf("jwt_vc_json format handler not found")
	}
	if !format.CanPresent() {
		t.Fatal("jwt_vc_json must be presentable")
	}
	const holder = "did:jwk:eyJrdHkiOiJFQyJ9"
	credential := signedTestJWT(t, jwt.SigningMethodHS256, []byte("jwt-secret"), "JWT", testJWTVCClaims(holder))

	cases := []struct {
		name               string
		verificationMethod string
		wantKID            string
	}{
		{name: "named verification method", verificationMethod: holder + "#key-7", wantKID: holder + "#key-7"},
		{name: "default verification method of the holder", wantKID: DefaultVerificationMethodID(holder)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				capturedClaims  map[string]interface{}
				capturedHeaders map[string]interface{}
			)
			before := time.Now().UTC().Unix()
			result, err := format.BuildPresentation(PresentationBuildInput{
				Credential:               credential,
				Holder:                   holder,
				HolderVerificationMethod: tc.verificationMethod,
				Audience:                 "x509_san_dns:verifier.example",
				Nonce:                    "nonce-123",
				Signer: func(claims map[string]interface{}, headerOverrides map[string]interface{}) (string, error) {
					capturedClaims = claims
					capturedHeaders = headerOverrides
					return "vp.jwt.token", nil
				},
			})
			if err != nil {
				t.Fatalf("BuildPresentation(jwt_vc_json): %v", err)
			}
			if result.VPToken != "vp.jwt.token" || result.CredentialFormat != "jwt_vc_json" {
				t.Fatalf("unexpected result %+v", result)
			}

			if len(capturedHeaders) != 2 || capturedHeaders["typ"] != "JWT" || capturedHeaders["kid"] != tc.wantKID {
				t.Fatalf("presentation header = %#v, want typ JWT and kid %q only", capturedHeaders, tc.wantKID)
			}

			wantClaimNames := []string{"iss", "aud", "nonce", "iat", "exp", "vp"}
			gotClaimNames := make([]string, 0, len(capturedClaims))
			for name := range capturedClaims {
				gotClaimNames = append(gotClaimNames, name)
			}
			if !sameStringSet(gotClaimNames, wantClaimNames) {
				t.Fatalf("presentation claims = %v, want exactly %v", gotClaimNames, wantClaimNames)
			}
			for _, absent := range []string{"cnf", "sub", "jti"} {
				if _, present := capturedClaims[absent]; present {
					t.Fatalf("presentation carries %q", absent)
				}
			}
			if capturedClaims["iss"] != holder {
				t.Fatalf("iss = %v, want the holder %q", capturedClaims["iss"], holder)
			}
			if capturedClaims["aud"] != "x509_san_dns:verifier.example" {
				t.Fatalf("aud = %v", capturedClaims["aud"])
			}
			if capturedClaims["nonce"] != "nonce-123" {
				t.Fatalf("nonce = %v", capturedClaims["nonce"])
			}
			issuedAt, _ := capturedClaims["iat"].(int64)
			expiresAt, _ := capturedClaims["exp"].(int64)
			if issuedAt < before || expiresAt <= issuedAt {
				t.Fatalf("iat = %v exp = %v, want iat now and exp after it", capturedClaims["iat"], capturedClaims["exp"])
			}

			serializedVP, err := json.Marshal(capturedClaims["vp"])
			if err != nil {
				t.Fatalf("marshal vp claim: %v", err)
			}
			var vpClaim map[string]interface{}
			if err := json.Unmarshal(serializedVP, &vpClaim); err != nil {
				t.Fatalf("unmarshal vp claim: %v", err)
			}
			if len(vpClaim) != 3 {
				t.Fatalf("vp claim = %s, want @context, type and verifiableCredential only", serializedVP)
			}
			contexts, _ := vpClaim["@context"].([]interface{})
			if len(contexts) != 1 || contexts[0] != vcContextV1 {
				t.Fatalf("vp @context = %#v", vpClaim["@context"])
			}
			presentationTypes, _ := vpClaim["type"].([]interface{})
			if len(presentationTypes) != 1 || presentationTypes[0] != "VerifiablePresentation" {
				t.Fatalf("vp type = %#v", vpClaim["type"])
			}
			credentials, _ := vpClaim["verifiableCredential"].([]interface{})
			if len(credentials) != 1 || credentials[0] != credential {
				t.Fatalf("vp verifiableCredential = %#v, want the credential JWT unchanged", vpClaim["verifiableCredential"])
			}
		})
	}

	if _, err := format.BuildPresentation(PresentationBuildInput{
		Credential: credential,
		Holder:     holder,
	}); err == nil {
		t.Fatal("BuildPresentation succeeded without a signer")
	}
	if _, err := format.BuildPresentation(PresentationBuildInput{
		Credential: credential,
		Signer: func(map[string]interface{}, map[string]interface{}) (string, error) {
			return "vp.jwt.token", nil
		},
	}); err == nil {
		t.Fatal("BuildPresentation succeeded without a holder")
	}
}

// OpenID4VP 1.0 Appendix B defines no Credential Format Identifier for
// jwt_vc_json-ld, so a credential issued in that format is not presented.
func TestJWTVCJSONLDFormatCannotBePresented(t *testing.T) {
	format, ok := DefaultCredentialFormatRegistry().Lookup("jwt_vc_json-ld")
	if !ok {
		t.Fatalf("jwt_vc_json-ld format handler not found")
	}
	if format.CanPresent() {
		t.Fatal("jwt_vc_json-ld reports that it can be presented")
	}
	credential := signedTestJWT(t, jwt.SigningMethodHS256, []byte("jwt-secret"), "JWT", testJWTVCClaims("did:example:holder"))
	signed := false
	result, err := format.BuildPresentation(PresentationBuildInput{
		Credential: credential,
		Holder:     "did:example:holder",
		Audience:   "x509_san_dns:verifier.example",
		Nonce:      "nonce-123",
		Signer: func(map[string]interface{}, map[string]interface{}) (string, error) {
			signed = true
			return "vp.jwt.token", nil
		},
	})
	if err == nil {
		t.Fatalf("BuildPresentation(jwt_vc_json-ld) produced %+v", result)
	}
	if signed {
		t.Fatal("BuildPresentation(jwt_vc_json-ld) signed a presentation before refusing")
	}
}

// TestCheckW3CVPFormatsSupported applies a Verifier's vp_formats_supported to
// a W3C Presentation and the credentials it carries. OID4VP 1.0 Appendix
// B.1.3.1.3: "If present, the alg JOSE header (as defined in [RFC7515]) of the
// presented Verifiable Credential or Verifiable Presentation MUST match one of
// the array values." Appendix B.1.3.2.3 says the same of the proof type for
// proof_type_values and of the proof cryptosuite for cryptosuite_values.
func TestCheckW3CVPFormatsSupported(t *testing.T) {
	credentialJWT := signedTestJWT(t, jwt.SigningMethodHS384, []byte("issuer-secret"), "JWT", testJWTVCClaims("did:example:holder"))
	presentationJWT := signedTestJWT(t, jwt.SigningMethodHS256, []byte("holder-secret"), "JWT", jwt.MapClaims{
		"iss": "did:example:holder",
		"vp": map[string]interface{}{
			"@context":             []string{"https://www.w3.org/2018/credentials/v1"},
			"type":                 []string{"VerifiablePresentation"},
			"verifiableCredential": []string{credentialJWT},
		},
	})
	ldpPresentation, err := json.Marshal(map[string]interface{}{
		"type": []string{"VerifiablePresentation"},
		"verifiableCredential": []interface{}{
			map[string]interface{}{
				"type":  []string{"VerifiableCredential"},
				"proof": map[string]interface{}{"type": "Ed25519Signature2020"},
			},
		},
		"proof": map[string]interface{}{"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019"},
	})
	if err != nil {
		t.Fatalf("encode ldp_vc presentation: %v", err)
	}

	testCases := []struct {
		name         string
		format       string
		presentation string
		metadata     map[string]interface{}
		wantError    string
	}{
		{name: "no vp_formats_supported", format: "jwt_vc_json", presentation: presentationJWT},
		{name: "no entry for the format", format: "jwt_vc_json", presentation: presentationJWT, metadata: map[string]interface{}{"ldp_vc": map[string]interface{}{"proof_type_values": []string{"DataIntegrityProof"}}}},
		{name: "entry without alg_values", format: "jwt_vc_json", presentation: presentationJWT, metadata: map[string]interface{}{"jwt_vc_json": map[string]interface{}{"other": true}}},
		{name: "both algs listed", format: "jwt_vc_json", presentation: presentationJWT, metadata: map[string]interface{}{"jwt_vc_json": map[string]interface{}{"alg_values": []string{"HS256", "HS384"}}}},
		{name: "both algs listed in decoded JSON", format: "jwt_vc_json", presentation: presentationJWT, metadata: map[string]interface{}{"jwt_vc_json": map[string]interface{}{"alg_values": []interface{}{"HS256", "HS384"}}}},
		{name: "presentation alg not listed", format: "jwt_vc_json", presentation: presentationJWT, metadata: map[string]interface{}{"jwt_vc_json": map[string]interface{}{"alg_values": []string{"HS384"}}}, wantError: `presentation alg "HS256"`},
		{name: "credential alg not listed", format: "jwt_vc_json", presentation: presentationJWT, metadata: map[string]interface{}{"jwt_vc_json": map[string]interface{}{"alg_values": []string{"HS256"}}}, wantError: `credential alg "HS384"`},
		{name: "both proof types listed", format: "ldp_vc", presentation: string(ldpPresentation), metadata: map[string]interface{}{"ldp_vc": map[string]interface{}{"proof_type_values": []string{"DataIntegrityProof", "Ed25519Signature2020"}}}},
		{name: "presentation proof type not listed", format: "ldp_vc", presentation: string(ldpPresentation), metadata: map[string]interface{}{"ldp_vc": map[string]interface{}{"proof_type_values": []string{"Ed25519Signature2020"}}}, wantError: `presentation proof type "DataIntegrityProof"`},
		{name: "credential proof type not listed", format: "ldp_vc", presentation: string(ldpPresentation), metadata: map[string]interface{}{"ldp_vc": map[string]interface{}{"proof_type_values": []string{"DataIntegrityProof"}}}, wantError: `credential proof type "Ed25519Signature2020"`},
		// A proof with no cryptosuite parameter, here the credential's
		// Ed25519Signature2020, is not matched against cryptosuite_values.
		{name: "cryptosuite listed", format: "ldp_vc", presentation: string(ldpPresentation), metadata: map[string]interface{}{"ldp_vc": map[string]interface{}{"cryptosuite_values": []string{"ecdsa-rdfc-2019"}}}},
		{name: "cryptosuite not listed", format: "ldp_vc", presentation: string(ldpPresentation), metadata: map[string]interface{}{"ldp_vc": map[string]interface{}{"cryptosuite_values": []string{"eddsa-rdfc-2022"}}}, wantError: `presentation proof cryptosuite "ecdsa-rdfc-2019"`},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			err := CheckW3CVPFormatsSupported(testCase.format, testCase.metadata, testCase.presentation)
			if testCase.wantError == "" {
				if err != nil {
					t.Fatalf("CheckW3CVPFormatsSupported: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), testCase.wantError) {
				t.Fatalf("CheckW3CVPFormatsSupported error = %v, want it to name %s", err, testCase.wantError)
			}
		})
	}
}

// TestLDPVCFormatRequiresTheDataModelProperties proves that a JSON-LD
// credential is read as ldp_vc only when it has the properties VC Data Model
// 1.1 says a verifiable credential MUST have: the credentials v1 context
// first (Section 4.1), credentialSubject (4.4), issuer (4.5) and issuanceDate
// (4.6), with identifiers that are URIs (4.2) and dates that are XML Schema
// dateTime values (4.6, 4.8).
func TestLDPVCFormatRequiresTheDataModelProperties(t *testing.T) {
	handler, ok := DefaultCredentialFormatRegistry().Lookup("ldp_vc")
	if !ok {
		t.Fatalf("ldp_vc format handler not found")
	}
	cases := []struct {
		name    string
		mutate  func(credential map[string]interface{})
		wantErr string
	}{
		{name: "complete"},
		{
			name:   "issuer is an object with an id",
			mutate: func(c map[string]interface{}) { c["issuer"] = map[string]interface{}{"id": "https://issuer.example"} },
		},
		{
			name:   "issuanceDate without a time zone",
			mutate: func(c map[string]interface{}) { c["issuanceDate"] = "2024-01-01T00:00:00" },
		},
		{
			name: "several subjects",
			mutate: func(c map[string]interface{}) {
				c["credentialSubject"] = []interface{}{
					map[string]interface{}{"id": "did:example:holder"},
					map[string]interface{}{"id": "did:example:spouse"},
				}
			},
		},
		{
			name:    "credentials v1 context is not first",
			mutate:  func(c map[string]interface{}) { c["@context"] = []interface{}{UniversityDegreeContextV1, vcContextV1} },
			wantErr: "@context",
		},
		{name: "no credentialSubject", mutate: func(c map[string]interface{}) { delete(c, "credentialSubject") }, wantErr: "credentialSubject"},
		{name: "empty credentialSubject set", mutate: func(c map[string]interface{}) { c["credentialSubject"] = []interface{}{} }, wantErr: "credentialSubject"},
		{
			name:    "credentialSubject.id is not a URI",
			mutate:  func(c map[string]interface{}) { c["credentialSubject"] = map[string]interface{}{"id": "holder"} },
			wantErr: "URI",
		},
		{name: "id is not a URI", mutate: func(c map[string]interface{}) { c["id"] = "credential-1" }, wantErr: "URI"},
		{name: "no issuer", mutate: func(c map[string]interface{}) { delete(c, "issuer") }, wantErr: "issuer"},
		{name: "issuer is not a URI", mutate: func(c map[string]interface{}) { c["issuer"] = "the issuer" }, wantErr: "issuer"},
		{
			name:    "issuer object without an id",
			mutate:  func(c map[string]interface{}) { c["issuer"] = map[string]interface{}{"name": "Example University"} },
			wantErr: "issuer",
		},
		{name: "no issuanceDate", mutate: func(c map[string]interface{}) { delete(c, "issuanceDate") }, wantErr: "issuanceDate"},
		{name: "issuanceDate is not a dateTime", mutate: func(c map[string]interface{}) { c["issuanceDate"] = "1 January 2024" }, wantErr: "issuanceDate"},
		{
			name:    "validFrom in place of issuanceDate",
			mutate:  func(c map[string]interface{}) { delete(c, "issuanceDate"); c["validFrom"] = "2024-01-01T00:00:00Z" },
			wantErr: "issuanceDate",
		},
		{name: "expirationDate is not a dateTime", mutate: func(c map[string]interface{}) { c["expirationDate"] = "never" }, wantErr: "expirationDate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			credential := map[string]interface{}{
				"@context":          []interface{}{vcContextV1, UniversityDegreeContextV1},
				"type":              []interface{}{"VerifiableCredential", "UniversityDegreeCredential"},
				"issuer":            "did:example:issuer",
				"issuanceDate":      "2024-01-01T00:00:00Z",
				"expirationDate":    "2040-01-01T00:00:00Z",
				"credentialSubject": map[string]interface{}{"id": "did:example:holder", "degree": "BSc Computer Science"},
				"proof":             map[string]interface{}{"type": "DataIntegrityProof"},
			}
			if tc.mutate != nil {
				tc.mutate(credential)
			}
			raw, err := json.Marshal(credential)
			if err != nil {
				t.Fatalf("marshal credential: %v", err)
			}
			parsed, err := handler.ParseCredential(string(raw))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ParseCredential refused a well-formed credential: %v", err)
				}
				if parsed.IssuedAt.IsZero() || parsed.ExpiresAt.IsZero() {
					t.Fatalf("issued at %v, expires at %v: both dates must be read", parsed.IssuedAt, parsed.ExpiresAt)
				}
				return
			}
			if err == nil {
				t.Fatalf("ParseCredential accepted the credential")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want it to name %q", err.Error(), tc.wantErr)
			}
		})
	}
}
