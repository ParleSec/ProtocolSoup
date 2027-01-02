package oid4vp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	intcose "github.com/ParleSec/ProtocolSoup/internal/cose"
	"github.com/ParleSec/ProtocolSoup/internal/mdoc"
	"github.com/fxamacker/cbor/v2"
)

const mdocDCQLQuery = `{
	"credentials": [{
		"id": "mdl",
		"format": "mso_mdoc",
		"meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
		"claims": [
			{"path": ["org.iso.18013.5.1", "family_name"]},
			{"path": ["org.iso.18013.5.1", "document_number"]}
		]
	}]
}`

func TestMdocTrustAnchorsCombineExternalAndLocalIssuerRoots(t *testing.T) {
	externalPKI, err := mdoc.GenerateIssuerPKI(mdoc.DefaultPKIParams("https://external-issuer.example"))
	if err != nil {
		t.Fatalf("GenerateIssuerPKI external: %v", err)
	}
	localPKI, err := mdoc.GenerateIssuerPKI(mdoc.DefaultPKIParams("https://protocolsoup.example"))
	if err != nil {
		t.Fatalf("GenerateIssuerPKI local: %v", err)
	}
	dataDir := t.TempDir()
	localPKIDir := filepath.Join(dataDir, "mdoc")
	if err := os.MkdirAll(localPKIDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(localPKIDir, "iaca_root.pem"), localPKI.IACARootPEM(), 0o600); err != nil {
		t.Fatalf("WriteFile local IACA: %v", err)
	}
	t.Setenv("MDOC_IACA_ROOT_PEM", string(externalPKI.IACARootPEM()))
	t.Setenv("MDOC_IACA_ROOT_PEM_FILE", "")
	t.Setenv("SHOWCASE_MDOC_PKI_PATH", "")

	pemBytes, source := mdocIACARootPEM(dataDir)
	certificates, err := mdoc.TrustAnchorCertificatesFromPEM(pemBytes)
	if err != nil {
		t.Fatalf("TrustAnchorCertificatesFromPEM: %v", err)
	}
	if len(certificates) != 2 {
		t.Fatalf("trust anchor count = %d, want external + local roots (source %q)", len(certificates), source)
	}
}

// issueMdocForVerifier issues a real mDL IssuerSigned bound to deviceKey, signed
// by a fresh IACA document signer, returning the credential and the IssuerPKI
// whose IACA root is the verifier trust anchor.
func issueMdocForVerifier(t *testing.T, deviceKey *ecdsa.PrivateKey) (mdoc.IssuerSigned, *mdoc.IssuerPKI) {
	t.Helper()
	return issueMdocForVerifierWithProtectedHeader(t, deviceKey, nil)
}

// issueMdocForVerifierWithProtectedHeader is issueMdocForVerifier with the
// IssuerAuth COSE_Sign1 signed under the given protected header, for tests that
// need a validly signed IssuerAuth carrying extra protected header parameters.
// A nil header signs the usual IssuerAuth through mdoc.BuildIssuerAuth.
func issueMdocForVerifierWithProtectedHeader(t *testing.T, deviceKey *ecdsa.PrivateKey, protected intcose.ProtectedHeader) (mdoc.IssuerSigned, *mdoc.IssuerPKI) {
	t.Helper()
	pki, err := mdoc.GenerateIssuerPKI(mdoc.DefaultPKIParams("https://issuer.example"))
	if err != nil {
		t.Fatalf("GenerateIssuerPKI: %v", err)
	}
	family, err := mdoc.NewIssuerSignedItem(0, "family_name", "Citizen")
	if err != nil {
		t.Fatalf("NewIssuerSignedItem: %v", err)
	}
	docNumber, err := mdoc.NewIssuerSignedItem(1, "document_number", "D-9007-2026")
	if err != nil {
		t.Fatalf("NewIssuerSignedItem: %v", err)
	}
	ns, err := mdoc.BuildIssuerNameSpaces(map[mdoc.NameSpace][]mdoc.IssuerSignedItem{mdoc.NameSpaceMDL: {family, docNumber}})
	if err != nil {
		t.Fatalf("BuildIssuerNameSpaces: %v", err)
	}
	vd, err := mdoc.BuildValueDigests(ns, mdoc.DigestAlgorithmSHA256)
	if err != nil {
		t.Fatalf("BuildValueDigests: %v", err)
	}
	deviceCOSEKey, err := intcose.ECPublicKeyToCOSEKey(&deviceKey.PublicKey)
	if err != nil {
		t.Fatalf("ECPublicKeyToCOSEKey: %v", err)
	}
	now := time.Now().Truncate(time.Second).UTC()
	mso := mdoc.BuildMSO(vd, deviceCOSEKey, mdoc.DocTypeMDL, mdoc.ValidityInfo{
		Signed:     now.Add(-time.Minute),
		ValidFrom:  now.Add(-time.Minute),
		ValidUntil: now.Add(48 * time.Hour),
	})
	msoBytes, err := mdoc.EncodeMSOBytes(mso)
	if err != nil {
		t.Fatalf("EncodeMSOBytes: %v", err)
	}
	var issuerAuth []byte
	if protected == nil {
		issuerAuth, err = mdoc.BuildIssuerAuth(msoBytes, testDocumentSigner(t, pki).Key, testDocumentSigner(t, pki).Chain())
	} else {
		unprotected := intcose.UnprotectedHeader{}
		if err := intcose.SetX5Chain(unprotected, testDocumentSigner(t, pki).Chain()); err != nil {
			t.Fatalf("SetX5Chain: %v", err)
		}
		issuerAuth, err = intcose.Sign1Untagged(msoBytes, nil, testDocumentSigner(t, pki).Key, protected, unprotected)
	}
	if err != nil {
		t.Fatalf("sign IssuerAuth: %v", err)
	}
	return mdoc.IssuerSigned{NameSpaces: ns, IssuerAuth: issuerAuth}, pki
}

// realHandover builds the real OID4VP 1.0 OpenID4VPHandover (Appendix B.2.6.1)
// the wallet signs over. The verifier reconstructs the identical bytes from the
// same session fields via reconstructSessionHandover, so these tests exercise
// the production handover, not a placeholder. thumbprint is nil for an
// unencrypted presentation.
func realHandover(t *testing.T, clientID, nonce, responseURI string, thumbprint []byte) []byte {
	t.Helper()
	handover, err := mdoc.NewOpenID4VPHandover(clientID, nonce, thumbprint, responseURI)
	if err != nil {
		t.Fatalf("NewOpenID4VPHandover: %v", err)
	}
	return handover
}

func buildMdocVPToken(t *testing.T, deviceKey *ecdsa.PrivateKey, issuerSigned mdoc.IssuerSigned, handover []byte) string {
	t.Helper()
	st, err := mdoc.NewOID4VPSessionTranscript(handover)
	if err != nil {
		t.Fatalf("NewOID4VPSessionTranscript: %v", err)
	}
	transcript, err := st.Encode()
	if err != nil {
		t.Fatalf("encode transcript: %v", err)
	}
	requested := map[mdoc.NameSpace][]string{mdoc.NameSpaceMDL: {"family_name", "document_number"}}
	response, err := mdoc.BuildDeviceResponse(deviceKey, issuerSigned, mdoc.DocTypeMDL, transcript, requested, nil)
	if err != nil {
		t.Fatalf("BuildDeviceResponse: %v", err)
	}
	wire, err := mdoc.EncodeDeviceResponse(response)
	if err != nil {
		t.Fatalf("EncodeDeviceResponse: %v", err)
	}
	vpToken, err := json.Marshal(map[string][]string{
		"mdl": {base64.RawURLEncoding.EncodeToString(wire)},
	})
	if err != nil {
		t.Fatalf("marshal DCQL-keyed vp_token: %v", err)
	}
	return string(vpToken)
}

// TestEvaluateMdocPresentationRoundTrip is the joint wallet-to-verifier gate at
// the service layer: the wallet builds a DeviceResponse over the shared
// SessionTranscript, and the verifier dispatches the base64url CBOR vp_token to
// the mdoc branch, verifies issuer + device authentication against the IACA
// trust anchor, satisfies the DCQL query, and allows the presentation.
func TestEvaluateMdocPresentationRoundTrip(t *testing.T) {
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	issuerSigned, pki := issueMdocForVerifier(t, deviceKey)

	p := NewPlugin()
	p.mdocTrustAnchors = pki.TrustAnchors()

	// The wallet signs over the real OpenID4VPHandover; the verifier session
	// holds only the request fields and reconstructs the identical handover.
	handover := realHandover(t, "verifier-client-1", "nonce-xyz", "https://verifier.example/response", nil)
	vpToken := buildMdocVPToken(t, deviceKey, issuerSigned, handover)

	session := &requestSession{
		ID:          "req-1",
		ClientID:    "verifier-client-1",
		Nonce:       "nonce-xyz",
		ResponseURI: "https://verifier.example/response",
		DCQLQuery:   mdocDCQLQuery,
	}

	result := p.evaluateVPToken(session, vpToken)
	if !result.Policy.Allowed {
		t.Fatalf("expected mdoc presentation to be allowed, got code=%q reasons=%v", result.Policy.Code, result.Policy.Reasons)
	}
	if !result.HolderBindingVerified {
		t.Fatal("expected holder binding verified via deviceSignature")
	}
	if result.CredentialEvidence == nil {
		t.Fatal("expected credential evidence")
	}
	if result.CredentialEvidence.Format != "mso_mdoc" || result.CredentialEvidence.Doctype != mdoc.DocTypeMDL {
		t.Fatalf("unexpected evidence format/doctype: %q/%q", result.CredentialEvidence.Format, result.CredentialEvidence.Doctype)
	}
}

// TestEvaluateMdocPresentationRejectsSessionTranscriptMismatch proves the
// binding is genuine at the service layer: the verifier session carries a
// different handover (a different nonce) than the wallet signed over, so device
// authentication fails and the presentation is denied.
func TestEvaluateMdocPresentationRejectsSessionTranscriptMismatch(t *testing.T) {
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	issuerSigned, pki := issueMdocForVerifier(t, deviceKey)

	p := NewPlugin()
	p.mdocTrustAnchors = pki.TrustAnchors()

	// Wallet signs over the handover for nonce-xyz; the verifier session carries
	// nonce-DIFFERENT, so its reconstructed handover differs and device auth fails.
	walletHandover := realHandover(t, "verifier-client-1", "nonce-xyz", "https://verifier.example/response", nil)
	vpToken := buildMdocVPToken(t, deviceKey, issuerSigned, walletHandover)

	session := &requestSession{
		ID:          "req-2",
		ClientID:    "verifier-client-1",
		Nonce:       "nonce-DIFFERENT",
		ResponseURI: "https://verifier.example/response",
		DCQLQuery:   mdocDCQLQuery,
	}

	result := p.evaluateVPToken(session, vpToken)
	if result.Policy.Allowed {
		t.Fatal("expected denial on SessionTranscript mismatch")
	}
	if !containsPolicyCode(result, "device_auth_invalid") {
		t.Fatalf("expected device_auth_invalid reason, got %v", result.Policy.ReasonCodes)
	}
}

// TestEvaluateMdocPresentationRejectsIssuerAuthUnknownCritical denies a
// DeviceResponse whose IssuerAuth is validly signed by a trusted document
// signer but names, in its protected "crit" header parameter, a label the
// verifier does not understand (RFC 9052 Section 3.1).
func TestEvaluateMdocPresentationRejectsIssuerAuthUnknownCritical(t *testing.T) {
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	const unknownLabel = int64(-70001)
	protected := intcose.ES256ProtectedHeader()
	protected[int64(2)] = []any{unknownLabel}
	protected[unknownLabel] = "not understood"
	issuerSigned, pki := issueMdocForVerifierWithProtectedHeader(t, deviceKey, protected)

	p := NewPlugin()
	p.mdocTrustAnchors = pki.TrustAnchors()

	handover := realHandover(t, "verifier-client-1", "nonce-xyz", "https://verifier.example/response", nil)
	vpToken := buildMdocVPToken(t, deviceKey, issuerSigned, handover)

	session := &requestSession{
		ID:          "req-crit",
		ClientID:    "verifier-client-1",
		Nonce:       "nonce-xyz",
		ResponseURI: "https://verifier.example/response",
		DCQLQuery:   mdocDCQLQuery,
	}

	result := p.evaluateVPToken(session, vpToken)
	if result.Policy.Allowed {
		t.Fatal("expected denial of an IssuerAuth with an unknown critical label")
	}
	if !strings.Contains(strings.Join(result.Policy.Reasons, " "), "RFC 9052 Section 3.1") {
		t.Fatalf("expected the refusal to cite RFC 9052 Section 3.1, got codes=%v reasons=%v", result.Policy.ReasonCodes, result.Policy.Reasons)
	}
}

// TestEvaluateMdocPresentationRejectsUntrustedIssuer denies a DeviceResponse
// whose document-signer chains to an IACA root the verifier does not trust.
func TestEvaluateMdocPresentationRejectsUntrustedIssuer(t *testing.T) {
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	issuerSigned, _ := issueMdocForVerifier(t, deviceKey)

	// The verifier trusts a different (unrelated) IACA root.
	otherPKI, err := mdoc.GenerateIssuerPKI(mdoc.DefaultPKIParams("https://other-issuer.example"))
	if err != nil {
		t.Fatalf("GenerateIssuerPKI: %v", err)
	}
	p := NewPlugin()
	p.mdocTrustAnchors = otherPKI.TrustAnchors()

	handover := realHandover(t, "verifier-client-1", "nonce-xyz", "https://verifier.example/response", nil)
	vpToken := buildMdocVPToken(t, deviceKey, issuerSigned, handover)
	session := &requestSession{
		ID:          "req-3",
		ClientID:    "verifier-client-1",
		Nonce:       "nonce-xyz",
		ResponseURI: "https://verifier.example/response",
		DCQLQuery:   mdocDCQLQuery,
	}

	result := p.evaluateVPToken(session, vpToken)
	if result.Policy.Allowed {
		t.Fatal("expected denial when the DS cert does not chain to a trusted IACA root")
	}
	if !containsPolicyCode(result, "device_auth_invalid") {
		t.Fatalf("expected device_auth_invalid reason, got %v", result.Policy.ReasonCodes)
	}
}

// TestEvaluateMdocPresentationRejectsDCQLMismatch denies when the disclosed mdoc
// elements do not satisfy the DCQL query (a requested element was not disclosed).
func TestEvaluateMdocPresentationRejectsDCQLMismatch(t *testing.T) {
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	issuerSigned, pki := issueMdocForVerifier(t, deviceKey)

	p := NewPlugin()
	p.mdocTrustAnchors = pki.TrustAnchors()

	handover := realHandover(t, "verifier-client-1", "nonce-xyz", "https://verifier.example/response", nil)
	vpToken := buildMdocVPToken(t, deviceKey, issuerSigned, handover)

	// DCQL requires birth_date, which was not disclosed.
	dcql := `{"credentials":[{"id":"mdl","format":"mso_mdoc","meta":{"doctype_value":"org.iso.18013.5.1.mDL"},"claims":[{"path":["org.iso.18013.5.1","birth_date"]}]}]}`
	session := &requestSession{
		ID:          "req-4",
		ClientID:    "verifier-client-1",
		Nonce:       "nonce-xyz",
		ResponseURI: "https://verifier.example/response",
		DCQLQuery:   dcql,
	}

	result := p.evaluateVPToken(session, vpToken)
	if result.Policy.Allowed {
		t.Fatal("expected denial when a required DCQL element was not disclosed")
	}
	if !containsPolicyCode(result, "missing_required_claim") {
		t.Fatalf("expected missing_required_claim reason, got %v", result.Policy.ReasonCodes)
	}
}

// mdocCredentialSetsDCQLQuery builds an mso_mdoc DCQL query with two
// Credential Queries -- "mdl" (satisfiable by the mDL DeviceResponse these
// tests build via buildMdocVPToken) and "unused_pid" (a distinct doctype the
// tests never present) -- plus the given top-level credential_sets array
// (OID4VP 1.0 Section 6.2), for exercising vc.EvaluateCredentialSets on the
// mdoc verification path (matchMdocAgainstDCQL).
func mdocCredentialSetsDCQLQuery(t *testing.T, credentialSets []map[string]interface{}) string {
	t.Helper()
	query := map[string]interface{}{
		"credentials": []map[string]interface{}{
			{
				"id":     "mdl",
				"format": "mso_mdoc",
				"meta":   map[string]interface{}{"doctype_value": "org.iso.18013.5.1.mDL"},
				"claims": []map[string]interface{}{
					{"path": []string{"org.iso.18013.5.1", "family_name"}},
					{"path": []string{"org.iso.18013.5.1", "document_number"}},
				},
			},
			{
				"id":     "unused_pid",
				"format": "mso_mdoc",
				"meta":   map[string]interface{}{"doctype_value": "eu.europa.ec.eudi.pid.1"},
			},
		},
		"credential_sets": credentialSets,
	}
	raw, err := json.Marshal(query)
	if err != nil {
		t.Fatalf("marshal mdoc credential_sets dcql query: %v", err)
	}
	return string(raw)
}

// TestEvaluateMdocPresentationCredentialSetSatisfiedByOneAlternative proves a
// required credential_sets entry on the mdoc path succeeds when the presented
// DeviceResponse satisfies at least one of its options, even though
// "unused_pid" (a different Credential Query in the same `credentials` array)
// was never presented.
func TestEvaluateMdocPresentationCredentialSetSatisfiedByOneAlternative(t *testing.T) {
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	issuerSigned, pki := issueMdocForVerifier(t, deviceKey)

	p := NewPlugin()
	p.mdocTrustAnchors = pki.TrustAnchors()

	handover := realHandover(t, "verifier-client-1", "nonce-xyz", "https://verifier.example/response", nil)
	vpToken := buildMdocVPToken(t, deviceKey, issuerSigned, handover)
	session := &requestSession{
		ID:          "req-cs-1",
		ClientID:    "verifier-client-1",
		Nonce:       "nonce-xyz",
		ResponseURI: "https://verifier.example/response",
		DCQLQuery: mdocCredentialSetsDCQLQuery(t, []map[string]interface{}{
			{"options": [][]string{{"unused_pid"}, {"mdl"}}, "required": true},
		}),
	}

	result := p.evaluateVPToken(session, vpToken)
	if !result.Policy.Allowed {
		t.Fatalf("expected credential_sets satisfied by mdl alone, got code=%q reasons=%v", result.Policy.Code, result.Policy.Reasons)
	}
}

// TestEvaluateMdocPresentationDeniesUnsatisfiedRequiredCredentialSet proves a
// required credential_sets entry whose only option references a Credential
// Query the wallet never presented is denied with the new
// dcql_credential_set_unsatisfied reason code, even though a different,
// independently-satisfied credential_sets entry exists for "mdl".
func TestEvaluateMdocPresentationDeniesUnsatisfiedRequiredCredentialSet(t *testing.T) {
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	issuerSigned, pki := issueMdocForVerifier(t, deviceKey)

	p := NewPlugin()
	p.mdocTrustAnchors = pki.TrustAnchors()

	handover := realHandover(t, "verifier-client-1", "nonce-xyz", "https://verifier.example/response", nil)
	vpToken := buildMdocVPToken(t, deviceKey, issuerSigned, handover)
	session := &requestSession{
		ID:          "req-cs-2",
		ClientID:    "verifier-client-1",
		Nonce:       "nonce-xyz",
		ResponseURI: "https://verifier.example/response",
		DCQLQuery: mdocCredentialSetsDCQLQuery(t, []map[string]interface{}{
			{"options": [][]string{{"mdl"}}, "required": true},
			{"options": [][]string{{"unused_pid"}}, "required": true},
		}),
	}

	result := p.evaluateVPToken(session, vpToken)
	if result.Policy.Allowed {
		t.Fatal("expected denial when a required credential_sets entry has no satisfiable option")
	}
	if !containsPolicyCode(result, "dcql_credential_set_unsatisfied") {
		t.Fatalf("expected dcql_credential_set_unsatisfied reason, got %v", result.Policy.ReasonCodes)
	}
}

// TestEvaluateMdocPresentationAllowsUnsatisfiedOptionalCredentialSet proves a
// credential_sets entry marked required:false does not block the overall mdoc
// query from succeeding even when none of its options are satisfiable.
func TestEvaluateMdocPresentationAllowsUnsatisfiedOptionalCredentialSet(t *testing.T) {
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	issuerSigned, pki := issueMdocForVerifier(t, deviceKey)

	p := NewPlugin()
	p.mdocTrustAnchors = pki.TrustAnchors()

	handover := realHandover(t, "verifier-client-1", "nonce-xyz", "https://verifier.example/response", nil)
	vpToken := buildMdocVPToken(t, deviceKey, issuerSigned, handover)
	session := &requestSession{
		ID:          "req-cs-3",
		ClientID:    "verifier-client-1",
		Nonce:       "nonce-xyz",
		ResponseURI: "https://verifier.example/response",
		DCQLQuery: mdocCredentialSetsDCQLQuery(t, []map[string]interface{}{
			{"options": [][]string{{"mdl"}}, "required": true},
			{"options": [][]string{{"unused_pid"}}, "required": false},
		}),
	}

	result := p.evaluateVPToken(session, vpToken)
	if !result.Policy.Allowed {
		t.Fatalf("expected optional unsatisfied credential_sets entry to not block, got code=%q reasons=%v", result.Policy.Code, result.Policy.Reasons)
	}
}

// TestEvaluateMdocPresentationRequiresHandover confirms the verifier does not
// guess a handover: without one bound to the session it reports a clear reason
// (the OID4VP handover is fixed by the online profile).
func TestEvaluateMdocPresentationRequiresHandover(t *testing.T) {
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	issuerSigned, pki := issueMdocForVerifier(t, deviceKey)

	p := NewPlugin()
	p.mdocTrustAnchors = pki.TrustAnchors()

	handover := realHandover(t, "verifier-client-1", "nonce-xyz", "https://verifier.example/response", nil)
	vpToken := buildMdocVPToken(t, deviceKey, issuerSigned, handover)
	// No client_id/nonce/response_uri on the session: the verifier cannot
	// reconstruct a handover and must refuse rather than guess one.
	session := &requestSession{ID: "req-5", DCQLQuery: mdocDCQLQuery}

	result := p.evaluateVPToken(session, vpToken)
	if result.Policy.Allowed {
		t.Fatal("expected denial when no SessionTranscript handover is bound")
	}
	if !containsPolicyCode(result, "mdoc_handover_unavailable") {
		t.Fatalf("expected mdoc_handover_unavailable reason, got %v", result.Policy.ReasonCodes)
	}
}

// TestEvaluateMdocPresentationReportsUndecodableDeviceResponse proves that a
// vp_token keyed by an mso_mdoc Credential Query is refused on the mdoc path
// with the DeviceResponse decode error, here an unsupported ISO/IEC 18013-5
// DeviceResponse version, rather than being evaluated as a JSON-LD VP.
func TestEvaluateMdocPresentationReportsUndecodableDeviceResponse(t *testing.T) {
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	issuerSigned, pki := issueMdocForVerifier(t, deviceKey)

	p := NewPlugin()
	p.mdocTrustAnchors = pki.TrustAnchors()

	handover := realHandover(t, "verifier-client-1", "nonce-xyz", "https://verifier.example/response", nil)
	var keyed map[string][]string
	if err := json.Unmarshal([]byte(buildMdocVPToken(t, deviceKey, issuerSigned, handover)), &keyed); err != nil {
		t.Fatalf("parse vp_token: %v", err)
	}
	wire, err := base64.RawURLEncoding.DecodeString(keyed["mdl"][0])
	if err != nil {
		t.Fatalf("decode DeviceResponse: %v", err)
	}
	var fields map[string]cbor.RawMessage
	if err := cbor.Unmarshal(wire, &fields); err != nil {
		t.Fatalf("unmarshal DeviceResponse: %v", err)
	}
	if fields["version"], err = cbor.Marshal("2.0"); err != nil {
		t.Fatalf("marshal version: %v", err)
	}
	altered, err := cbor.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal DeviceResponse: %v", err)
	}
	vpToken, err := json.Marshal(map[string][]string{"mdl": {base64.RawURLEncoding.EncodeToString(altered)}})
	if err != nil {
		t.Fatalf("marshal vp_token: %v", err)
	}

	session := &requestSession{
		ID:          "req-6",
		ClientID:    "verifier-client-1",
		Nonce:       "nonce-xyz",
		ResponseURI: "https://verifier.example/response",
		DCQLQuery:   mdocDCQLQuery,
	}
	result := p.evaluateVPToken(session, string(vpToken))
	if result.Policy.Allowed {
		t.Fatal("expected a version 2.0 DeviceResponse to be refused")
	}
	if !containsPolicyCode(result, "vp_token_invalid") {
		t.Fatalf("expected vp_token_invalid, got %v", result.Policy.ReasonCodes)
	}
	found := false
	for _, reason := range result.Policy.Reasons {
		if strings.Contains(reason, `unsupported DeviceResponse version "2.0"`) {
			found = true
		}
		if strings.Contains(reason, "proof") {
			t.Fatalf("an mso_mdoc vp_token must not be evaluated as a JSON-LD VP, got %v", result.Policy.Reasons)
		}
	}
	if !found {
		t.Fatalf("expected the DeviceResponse version error, got %v", result.Policy.Reasons)
	}
}

// TestMdocVPTokenIsKeyedByCredentialQueryID presents a valid DeviceResponse in
// each vp_token shape OID4VP 1.0 Section 8.1 rules out. An entry is never
// skipped: a second Presentation that does not decode refuses the response
// even when the Credential Query sets multiple.
func TestMdocVPTokenIsKeyedByCredentialQueryID(t *testing.T) {
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	issuerSigned, pki := issueMdocForVerifier(t, deviceKey)

	p := NewPlugin()
	p.mdocTrustAnchors = pki.TrustAnchors()

	handover := realHandover(t, "verifier-client-1", "nonce-xyz", "https://verifier.example/response", nil)
	var keyed map[string][]string
	if err := json.Unmarshal([]byte(buildMdocVPToken(t, deviceKey, issuerSigned, handover)), &keyed); err != nil {
		t.Fatalf("decode vp_token: %v", err)
	}
	deviceResponse := keyed["mdl"][0]
	multipleDCQLQuery := `{"credentials":[{"id":"mdl","format":"mso_mdoc","multiple":true,"meta":{"doctype_value":"org.iso.18013.5.1.mDL"}}]}`

	testCases := []struct {
		name      string
		dcqlQuery string
		vpToken   interface{}
		wantCode  string
	}{
		{"one Presentation under the Credential Query id", mdocDCQLQuery, map[string][]string{"mdl": {deviceResponse}}, ""},
		{"bare DeviceResponse with no Credential Query id", mdocDCQLQuery, deviceResponse, "vp_token_invalid"},
		{"Presentation that is not in an array", mdocDCQLQuery, map[string]string{"mdl": deviceResponse}, "vp_token_invalid"},
		{"key that is not a Credential Query id of the request", mdocDCQLQuery, map[string][]string{"not_in_the_request": {deviceResponse}}, "vp_token_invalid"},
		{"two Presentations for a query that does not set multiple", mdocDCQLQuery, map[string][]string{"mdl": {deviceResponse, deviceResponse}}, "vp_token_invalid"},
		{"a second entry under an id the request did not use", mdocDCQLQuery, map[string][]string{"mdl": {deviceResponse}, "not_in_the_request": {"aGVsbG8"}}, "vp_token_invalid"},
		{"a second Presentation that is not a DeviceResponse", multipleDCQLQuery, map[string][]string{"mdl": {deviceResponse, "aGVsbG8"}}, "vp_token_invalid"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			vpToken, isBare := testCase.vpToken.(string)
			if !isBare {
				encoded, err := json.Marshal(testCase.vpToken)
				if err != nil {
					t.Fatalf("encode vp_token: %v", err)
				}
				vpToken = string(encoded)
			}
			result := p.evaluateVPToken(&requestSession{
				ID:          "req-keyed",
				ClientID:    "verifier-client-1",
				Nonce:       "nonce-xyz",
				ResponseURI: "https://verifier.example/response",
				DCQLQuery:   testCase.dcqlQuery,
			}, vpToken)
			if testCase.wantCode == "" {
				if !result.Policy.Allowed {
					t.Fatalf("expected the presentation to be accepted, got %v: %v", result.Policy.ReasonCodes, result.Policy.Reasons)
				}
				return
			}
			if result.Policy.Allowed {
				t.Fatalf("expected the presentation to be refused with %s, it was accepted", testCase.wantCode)
			}
			if len(result.Policy.ReasonCodes) != 1 || result.Policy.ReasonCodes[0] != testCase.wantCode {
				t.Fatalf("reason codes = %v (%v), want only %s", result.Policy.ReasonCodes, result.Policy.Reasons, testCase.wantCode)
			}
		})
	}
}

// TestVerifierFollowsTheIssuerRootFile checks that the verifier trusts a root
// the issuer adds to its root file without being restarted: the issuer writes
// a replacement root there a lead time before any credential chains to it.
func TestVerifierFollowsTheIssuerRootFile(t *testing.T) {
	first, err := mdoc.GenerateIssuerPKI(mdoc.DefaultPKIParams("https://issuer.test/oid4vci"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := mdoc.GenerateIssuerPKI(mdoc.DefaultPKIParams("https://issuer.test/oid4vci"))
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	t.Setenv("SHOWCASE_MDOC_PKI_PATH", "")
	t.Setenv("MDOC_IACA_ROOT_PEM", "")
	t.Setenv("MDOC_IACA_ROOT_PEM_FILE", "")
	t.Setenv("OID4VP_SD_JWT_TRUST_ANCHOR_PEM", "")
	t.Setenv("OID4VP_SD_JWT_TRUST_ANCHOR_PEM_FILE", "")
	rootFile := filepath.Join(dataDir, "mdoc", "iaca_root.pem")
	if err := os.MkdirAll(filepath.Dir(rootFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootFile, first.IACARootPEM(), 0o600); err != nil {
		t.Fatal(err)
	}

	p := NewPlugin()
	if err := p.initMdocTrustAnchors(dataDir); err != nil {
		t.Fatal(err)
	}
	if err := p.initSDJWTIssuerTrustAnchors(dataDir); err != nil {
		t.Fatal(err)
	}
	p.issuerRoots.watch(dataDir)

	trustsSecond := func(anchors issuerTrustAnchors) (mdocTrust, sdJWTTrust bool) {
		leaf := testDocumentSigner(t, second).Certificate
		options := x509.VerifyOptions{CurrentTime: time.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
		options.Roots = anchors.mdoc
		_, mdocErr := leaf.Verify(options)
		options.Roots = anchors.sdJWT
		_, sdJWTErr := leaf.Verify(options)
		return mdocErr == nil, sdJWTErr == nil
	}
	if mdocTrust, sdJWTTrust := trustsSecond(p.issuerTrust()); mdocTrust || sdJWTTrust || len(p.issuerTrust().mdocCerts) != 1 {
		t.Fatal("the verifier trusts a root that is not in the issuer's root file")
	}

	if err := os.WriteFile(rootFile, append(first.IACARootPEM(), second.IACARootPEM()...), 0o600); err != nil {
		t.Fatal(err)
	}
	anchors := p.issuerTrust()
	if mdocTrust, sdJWTTrust := trustsSecond(anchors); !mdocTrust || !sdJWTTrust {
		t.Fatalf("the verifier does not trust a root added to the issuer's root file (mso_mdoc %v, dc+sd-jwt %v)", mdocTrust, sdJWTTrust)
	}
	if len(anchors.mdocCerts) != 2 {
		t.Errorf("%d IACA roots retained for the Authority Key Identifier query, want 2", len(anchors.mdocCerts))
	}
}

// testDocumentSigner returns the issuer PKI's current document signer.
func testDocumentSigner(t testing.TB, pki *mdoc.IssuerPKI) mdoc.DocumentSigner {
	t.Helper()
	signer, err := pki.DocumentSigner(time.Now())
	if err != nil {
		t.Fatalf("document signer: %v", err)
	}
	return signer
}
