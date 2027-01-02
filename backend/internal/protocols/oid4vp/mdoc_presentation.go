package oid4vp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/mdoc"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
)

// credentialFormatMsoMdoc is the OID4VP/ISO-18013-5 mdoc credential format. An
// mso_mdoc vp_token is a base64url-encoded CBOR DeviceResponse, distinct from
// the SD-JWT (`~`), JSON-LD (`{`), and JWT VP token shapes.
const credentialFormatMsoMdoc = "mso_mdoc"

type verifiedMdocPresentation struct {
	DCQLID   string
	Document mdoc.VerifiedDocument
}

// initMdocTrustAnchors loads the ISO/IEC 18013-5 IACA root the verifier trusts
// for mso_mdoc presentations. The trust anchor is the IACA root (issuer
// PKI), never the document-signer certificate; the DS cert arrives in the
// IssuerAuth x5chain and chains to this root.
//
// Every configured source is additive: external ecosystem roots from the
// environment are combined with the issuer-persisted iaca_root.pem under
// SHOWCASE_MDOC_PKI_PATH or {DataDir}/mdoc. This lets a combined
// issuer/verifier deployment validate both external suite credentials and the
// real mdocs it issued itself. When no anchor is configured the pool stays nil
// and the mdoc branch reports a clear policy reason.
func (p *Plugin) initMdocTrustAnchors(dataDir string) error {
	pemBytes, source := mdocIACARootPEM(dataDir)
	if len(pemBytes) == 0 {
		return nil
	}
	pool, err := mdoc.TrustAnchorsFromPEM(pemBytes)
	if err != nil {
		return fmt.Errorf("%s: %w", source, err)
	}
	// Retain the parsed root(s) so the HAIP mso_mdoc Authority Key Identifier
	// Trusted Authorities Query can be derived from each root's
	// SubjectKeyIdentifier (HAIP 1.0 Section 5).
	certs, err := mdoc.TrustAnchorCertificatesFromPEM(pemBytes)
	if err != nil {
		return fmt.Errorf("%s: %w", source, err)
	}
	p.mdocTrustAnchors = pool
	p.mdocTrustAnchorCerts = certs
	return nil
}

// mdocIACARootPEM resolves the configured ISO/IEC 18013-5 IACA root PEM and the
// labels of the sources they came from (for error messages). Explicit
// ecosystem roots and the local issuer-persisted root are additive. It returns
// nil bytes when no anchor is configured, leaving the verifier to report a
// clear policy reason rather than trusting anything.
func mdocIACARootPEM(dataDir string) ([]byte, string) {
	var combined []byte
	var sources []string
	if pemEnv := strings.TrimSpace(os.Getenv("MDOC_IACA_ROOT_PEM")); pemEnv != "" {
		combined = appendPEM(combined, []byte(pemEnv))
		sources = append(sources, "MDOC_IACA_ROOT_PEM")
	}
	candidates := make([]string, 0, 3)
	if path := strings.TrimSpace(os.Getenv("MDOC_IACA_ROOT_PEM_FILE")); path != "" {
		candidates = append(candidates, path)
	}
	candidates = append(candidates, localIssuerRootPaths(dataDir)...)
	seenPaths := make(map[string]struct{}, len(candidates))
	for _, path := range candidates {
		cleanPath := filepath.Clean(path)
		if _, duplicate := seenPaths[cleanPath]; duplicate {
			continue
		}
		seenPaths[cleanPath] = struct{}{}
		pemBytes, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		combined = appendPEM(combined, pemBytes)
		sources = append(sources, fmt.Sprintf("mso_mdoc IACA trust anchor %q", path))
	}
	return combined, strings.Join(sources, ", ")
}

// localIssuerRootPaths lists where the issuer of this deployment persists
// its root certificate (iaca_root.pem): under SHOWCASE_MDOC_PKI_PATH when
// set, and under {DataDir}/mdoc. That one root signs the document signer
// certificate behind both the mso_mdoc credentials and the SD-JWT VCs the
// issuer signs, so the verifier reads it for both formats.
func localIssuerRootPaths(dataDir string) []string {
	paths := make([]string, 0, 2)
	if pkiDir := strings.TrimSpace(os.Getenv("SHOWCASE_MDOC_PKI_PATH")); pkiDir != "" {
		paths = append(paths, filepath.Join(pkiDir, "iaca_root.pem"))
	}
	if dataDir != "" {
		paths = append(paths, filepath.Join(dataDir, "mdoc", "iaca_root.pem"))
	}
	return paths
}

func appendPEM(destination, pemBytes []byte) []byte {
	if len(destination) > 0 && destination[len(destination)-1] != '\n' {
		destination = append(destination, '\n')
	}
	return append(destination, pemBytes...)
}

// decodeMdocDeviceResponse decodes an mso_mdoc Presentation: "the
// base64url-encoded DeviceResponse" (OID4VP 1.0 Appendix B.2), which carries at
// least one document.
func decodeMdocDeviceResponse(encoded string) (mdoc.DeviceResponse, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return mdoc.DeviceResponse{}, fmt.Errorf("presentation is not base64url: %w", err)
	}
	response, err := mdoc.DecodeDeviceResponse(raw)
	if err != nil {
		return mdoc.DeviceResponse{}, err
	}
	if len(response.Documents) == 0 {
		return mdoc.DeviceResponse{}, fmt.Errorf("DeviceResponse carries no documents")
	}
	return response, nil
}

// verifyMdocPresentation verifies one mso_mdoc Presentation, a DeviceResponse
// (ISO/IEC 18013-5 clauses 9.3.1 and 9.1.3.4):
//
//  1. Decode the base64url CBOR DeviceResponse.
//  2. Reconstruct the shared SessionTranscript from the handover bound to this
//     session (production uses OpenID4VPHandover; tests may supply a fixed
//     handover on the session). The verifier reconstructs the transcript
//     itself rather than trusting any transmitted value.
//  3. Verify each document: issuer signature + x5chain to the IACA root + digest
//     recompute + validityInfo (VerifyIssuerSigned), then the detached
//     deviceSignature over the reconstructed DeviceAuthenticationBytes against the
//     MSO-bound device key (VerifyDeviceResponse).
//
// The documents are matched against the DCQL query of the request with the
// credentials of every other Presentation (validatePresentedCredentials).
func (p *Plugin) verifyMdocPresentation(session *requestSession, rawPresentation json.RawMessage, result *models.OID4VPVerificationResult) (presentationOutcome, bool) {
	outcome := presentationOutcome{}
	var encoded string
	if err := json.Unmarshal(rawPresentation, &encoded); err != nil || strings.TrimSpace(encoded) == "" {
		addPolicyReason(result, "vp_token_invalid", "an mso_mdoc Presentation is a base64url-encoded DeviceResponse string (OID4VP 1.0 Appendix B.2)")
		return outcome, false
	}
	deviceResponse, err := decodeMdocDeviceResponse(encoded)
	if err != nil {
		addPolicyReason(result, "vp_token_invalid", fmt.Sprintf("mso_mdoc vp_token did not contain a decodable DeviceResponse: %v", err))
		return outcome, false
	}
	trustAnchors := p.issuerTrust().mdoc
	if trustAnchors == nil {
		addPolicyReason(result, "mdoc_trust_anchor_unavailable", "no ISO/IEC 18013-5 IACA trust anchor is configured for mso_mdoc verification")
		return outcome, false
	}

	// Reconstruct the shared SessionTranscript handover. The verifier rebuilds
	// the OID4VP 1.0 OpenID4VPHandover from this session's
	// client_id, nonce, response_uri, and response-encryption key thumbprint --
	// never trusting any transmitted value. Tests may pin an exact handover via
	// session.MdocHandover; production leaves it empty and reconstructs.
	handover := session.MdocHandover
	if len(handover) == 0 {
		reconstructed, herr := reconstructSessionHandover(session)
		if herr != nil {
			addPolicyReason(result, "mdoc_handover_unavailable", fmt.Sprintf("cannot reconstruct OpenID4VPHandover for this request: %v", herr))
			return outcome, false
		}
		handover = reconstructed
	}
	transcript, err := mdoc.NewOID4VPSessionTranscript(handover)
	if err != nil {
		addPolicyReason(result, "vp_token_invalid", fmt.Sprintf("build SessionTranscript: %v", err))
		return outcome, false
	}
	transcriptBytes, err := transcript.Encode()
	if err != nil {
		addPolicyReason(result, "vp_token_invalid", fmt.Sprintf("encode SessionTranscript: %v", err))
		return outcome, false
	}

	docs, verr := mdoc.VerifyDeviceResponse(deviceResponse, transcriptBytes, trustAnchors, time.Now().UTC())
	if verr != nil {
		// A device-authentication failure is most often a SessionTranscript
		// mismatch; the error chain distinguishes issuer vs device failures.
		addPolicyReason(result, "device_auth_invalid", verr.Error())
		return outcome, false
	}
	for _, document := range docs {
		outcome.mdocs = append(outcome.mdocs, verifiedMdocPresentation{Document: document})
	}

	// Issuer verification (chain + digests + validityInfo) and device
	// authentication both passed for every document. The deviceSignature is over
	// the session-bound SessionTranscript, so holder binding, request binding
	// (nonce/audience via the handover), and validity are all established by the
	// mdoc proof itself rather than by JWT claims.
	outcome.holderBound = true
	outcome.nonce = true
	outcome.audience = true
	outcome.expiry = true
	return outcome, true
}

// mdocCredentialEvidence builds the verifier evidence of one verified mdoc
// document (doctype and disclosed namespace/element values) and the view
// vc.RequirementMatchesMdoc matches a Credential Query against.
func mdocCredentialEvidence(doc mdoc.VerifiedDocument) (models.OID4VPCredentialEvidence, vc.MdocCredentialEvidence) {
	namespaces := make(map[string]map[string]struct{}, len(doc.DisclosedClaims))
	disclosed := make(map[string]interface{}, len(doc.DisclosedClaims))
	for ns, elements := range doc.DisclosedClaims {
		set := make(map[string]struct{}, len(elements))
		nsClaims := make(map[string]interface{}, len(elements))
		for element, value := range elements {
			set[element] = struct{}{}
			// CBOR decoders use map[interface{}]interface{} for nested
			// values. Convert it before storing verifier evidence because
			// completed OID4VP request sessions are persisted as JSON.
			nsClaims[element] = mdoc.JSONSafeValue(value)
		}
		namespaces[ns] = set
		disclosed[ns] = nsClaims
	}
	evidence := models.OID4VPCredentialEvidence{
		Format:          credentialFormatMsoMdoc,
		Doctype:         doc.DocType,
		DisclosedClaims: disclosed,
		FullClaims:      disclosed,
	}
	matchable := vc.MdocCredentialEvidence{
		Format:                       credentialFormatMsoMdoc,
		Doctype:                      doc.DocType,
		IssuerAuthorityKeyIdentifier: base64.RawURLEncoding.EncodeToString(doc.IssuerAuthorityKeyIdentifier),
		NameSpaces:                   namespaces,
	}
	return evidence, matchable
}

// mergeMdocClaimPaths records the satisfied mdoc claim paths (namespace/element)
// on the evidence using a "namespace/element" rendering distinct from SD-JWT's
// dot-joined JSON-pointer form (an mdoc namespace itself contains dots).
func mergeMdocClaimPaths(existing []string, segments [][]string) []string {
	seen := make(map[string]struct{}, len(existing))
	for _, path := range existing {
		seen[path] = struct{}{}
	}
	for _, seg := range segments {
		rendered := strings.Join(seg, "/")
		if rendered == "" {
			continue
		}
		if _, ok := seen[rendered]; ok {
			continue
		}
		seen[rendered] = struct{}{}
		existing = append(existing, rendered)
	}
	return existing
}
