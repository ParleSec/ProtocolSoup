package vc

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/mdoc"
)

// IssuerTrustStatus reports the outcome of ValidateIssuerSignature as a
// tri-state rather than a binary pass/fail. A plain error return cannot
// distinguish "checked the signature against real trust material and it did
// not verify" from "no trust material was available to check against at
// all" (no IACA root for an mdoc, no issuer JWKs for a JWT-based format) --
// yet callers such as the credential decode endpoint (POST
// /lookingglass/decode/credential) must report exactly that distinction to
// the user rather than reconstructing it from context.
//
// The zero value is IssuerTrustNotEvaluated, so a status left unset by
// mistake reads as "not evaluated" rather than as a false Verified.
//
// ValidateIssuerSignature returns a non-nil error for both IssuerTrustFailed
// and IssuerTrustNotEvaluated, never only for IssuerTrustFailed. Every
// existing "if err != nil { reject }" caller therefore keeps its current,
// conservative behaviour unchanged by this signature growing a return value:
// it continues to refuse both a checked failure and an unevaluated
// signature. A nil error occurs only with IssuerTrustVerified. Only a caller
// that explicitly inspects the returned status -- rather than only the error
// -- can tell a checked failure apart from an unevaluated one.
type IssuerTrustStatus int

const (
	IssuerTrustNotEvaluated IssuerTrustStatus = iota
	IssuerTrustVerified
	IssuerTrustFailed
)

// String renders the status for logs and API responses. These values are
// serialized verbatim by the credential decode endpoint, so keep them stable.
func (s IssuerTrustStatus) String() string {
	switch s {
	case IssuerTrustVerified:
		return "verified"
	case IssuerTrustFailed:
		return "failed"
	default:
		return "not_evaluated"
	}
}

// TokenSigner signs a JWT-like claim set with the wallet's active key material.
type TokenSigner func(claims map[string]interface{}, headerOverrides map[string]interface{}) (string, error)

// PresentationBuildInput carries the wallet context required to build a presentation.
type PresentationBuildInput struct {
	Credential               string
	ParsedCredential         *ParsedCredential
	Holder                   string
	HolderPublicJWK          intcrypto.JWK
	HolderJWKThumbprint      string
	HolderVerificationMethod string
	Audience                 string
	Nonce                    string
	Signer                   TokenSigner
	ProofSigner              func(data []byte) ([]byte, error)
}

// PresentationBuildResult contains the serialized presentation token and its format.
type PresentationBuildResult struct {
	VPToken          string
	CredentialFormat string
}

// CredentialValidationInput supplies the issuer trust material for a format-specific signature check.
type CredentialValidationInput struct {
	Credential       string
	ParsedCredential *ParsedCredential
	IssuerKeys       []intcrypto.JWK
	// IssuerTrustAnchors carries IACA root certificates for mso_mdoc's
	// x5chain path validation (mdoc.VerifyIssuerSigned). JWT-based formats
	// use IssuerKeys instead; this field exists because mdoc's trust model is
	// X.509 certificate chains, not JWKs, and CredentialValidationInput was
	// otherwise shaped entirely around the JWT formats it originally served.
	// A nil pool means "no trust anchor was supplied", which MSOMdocFormat
	// reports as IssuerTrustNotEvaluated rather than attempting path
	// validation against it -- x509.Certificate.Verify falls back to the
	// host OS root store when Roots is nil, which would otherwise turn an
	// absent trust anchor into a misleading certificate-path error that
	// reads as IssuerTrustFailed.
	IssuerTrustAnchors *x509.CertPool
	// IssuedByNamedIssuer says the caller received the credential from the
	// Credential Issuer its iss names, in the issuance itself. That binds iss
	// for an x5c credential whose certificate carries no name to compare it
	// with. Without it such a credential is refused, because any holder of a
	// certificate under the same trust anchor could have written that iss.
	IssuedByNamedIssuer bool
}

// ParsedCredential is a normalized, format-agnostic view of a held credential.
type ParsedCredential struct {
	Original        string
	Format          string
	Subject         string
	Issuer          string
	VCT             string
	Doctype         string
	CredentialTypes []string
	// ExpandedTypes holds the fully expanded type IRIs of a W3C credential,
	// "after applying the @context to the Verifiable Credential" (OID4VP 1.0
	// Appendix B.1.1), in the order of the credential's type property. It is
	// empty when the types cannot be expanded with the contexts this build
	// holds, because nothing is loaded from the network. A credential in a
	// JWT encoding is still readable then, so parsing does not fail; a DCQL
	// query, which matches on expanded types, refuses it.
	ExpandedTypes    []string
	Claims           map[string]interface{}
	VCClaims         map[string]interface{}
	IssuerSignedJWT  string
	DisclosureClaims []string
	DisclosureCount  int
	HasKeyBindingJWT bool
	IsSDJWT          bool
	IssuedAt         time.Time
	ExpiresAt        time.Time
}

// CredentialFormat encapsulates parsing, presentation, and issuer validation for one credential format.
type CredentialFormat interface {
	FormatID() string
	CanPresent() bool
	BuildPresentation(input PresentationBuildInput) (*PresentationBuildResult, error)
	ParseCredential(raw string) (*ParsedCredential, error)
	ValidateIssuerSignature(input CredentialValidationInput) (IssuerTrustStatus, error)
}

// CredentialFormatRegistry stores supported credential format handlers and provides format detection.
type CredentialFormatRegistry struct {
	mu      sync.RWMutex
	formats map[string]CredentialFormat
	order   []CredentialFormat
}

var (
	defaultCredentialFormatRegistry     *CredentialFormatRegistry
	defaultCredentialFormatRegistryOnce sync.Once
)

// NewCredentialFormatRegistry creates a registry with the provided formats.
func NewCredentialFormatRegistry(formats ...CredentialFormat) *CredentialFormatRegistry {
	registry := &CredentialFormatRegistry{
		formats: make(map[string]CredentialFormat),
	}
	for _, format := range formats {
		registry.Register(format)
	}
	return registry
}

// DefaultCredentialFormatRegistry returns the process-wide credential format registry.
func DefaultCredentialFormatRegistry() *CredentialFormatRegistry {
	defaultCredentialFormatRegistryOnce.Do(func() {
		defaultCredentialFormatRegistry = NewCredentialFormatRegistry(
			&SDJWTFormat{},
			&LDPVCFormat{},
			// jwt_vc_json and jwt_vc_json-ld are the same on the wire
			// (OID4VCI 1.0 Appendix A.1.3.4), so detection without a declared
			// format reports jwt_vc_json. A holder that was issued
			// jwt_vc_json-ld looks its handler up by that identifier.
			&JWTVCFormat{formatID: "jwt_vc_json"},
			&JWTVCFormat{formatID: "jwt_vc_json-ld"},
			// Registered last: see MSOMdocFormat's doc comment for why
			// ordering here is defensive rather than load-bearing.
			&MSOMdocFormat{},
		)
	})
	return defaultCredentialFormatRegistry
}

// Register adds or replaces a format handler.
func (r *CredentialFormatRegistry) Register(format CredentialFormat) {
	if r == nil || format == nil {
		return
	}
	normalizedID := strings.TrimSpace(format.FormatID())
	if normalizedID == "" {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if existing, ok := r.formats[normalizedID]; !ok {
		r.order = append(r.order, format)
	} else {
		for idx, registered := range r.order {
			if registered == existing {
				r.order[idx] = format
				break
			}
		}
	}
	r.formats[normalizedID] = format
}

// Lookup resolves a format handler by format identifier.
func (r *CredentialFormatRegistry) Lookup(formatID string) (CredentialFormat, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	format, ok := r.formats[strings.TrimSpace(formatID)]
	return format, ok
}

// ParseAnyCredential reads a credential whose format is not known, trying
// each registered handler in order. When none reads it, the error gives every
// handler's reason, so a credential refused by the handler of its own
// encoding is not reported with another format's decoding error.
func (r *CredentialFormatRegistry) ParseAnyCredential(raw string) (*ParsedCredential, error) {
	if r == nil {
		return nil, fmt.Errorf("credential format registry is unavailable")
	}
	normalized := strings.TrimSpace(raw)
	if normalized == "" {
		return nil, fmt.Errorf("credential is required")
	}

	r.mu.RLock()
	formats := append([]CredentialFormat(nil), r.order...)
	r.mu.RUnlock()

	reasons := make([]string, 0, len(formats))
	for _, format := range formats {
		parsed, err := format.ParseCredential(normalized)
		if err == nil {
			return parsed, nil
		}
		reasons = append(reasons, format.FormatID()+": "+err.Error())
	}
	if len(reasons) == 0 {
		return nil, fmt.Errorf("unsupported credential format")
	}
	return nil, fmt.Errorf("credential is not readable as any supported format (%s)", strings.Join(reasons, "; "))
}

// SDJWTFormat implements dc+sd-jwt parsing and presentation rules.
type SDJWTFormat struct{}

func (f *SDJWTFormat) FormatID() string { return "dc+sd-jwt" }

func (f *SDJWTFormat) CanPresent() bool { return true }

func (f *SDJWTFormat) ParseCredential(raw string) (*ParsedCredential, error) {
	envelope, err := ParseSDJWTEnvelope(raw)
	if err != nil {
		return nil, err
	}
	decodedIssuer, err := intcrypto.DecodeTokenWithoutValidation(strings.TrimSpace(envelope.IssuerSignedJWT))
	if err != nil {
		return nil, fmt.Errorf("decode sd-jwt issuer-signed jwt: %w", err)
	}
	if typ := strings.TrimSpace(formatString(decodedIssuer.Header["typ"])); typ != "dc+sd-jwt" {
		return nil, fmt.Errorf("sd-jwt vc issuer typ must be dc+sd-jwt, got %q", typ)
	}
	processedPayload, _, err := ProcessSDJWTDisclosures(map[string]interface{}(decodedIssuer.Payload), envelope.Disclosures)
	if err != nil {
		return nil, fmt.Errorf("process sd-jwt disclosures: %w", err)
	}
	parsed, err := parseJWTCredential(strings.TrimSpace(envelope.IssuerSignedJWT))
	if err != nil {
		return nil, err
	}
	parsed.Claims = processedPayload
	parsed.VCClaims, _ = processedPayload["vc"].(map[string]interface{})
	parsed.Subject = strings.TrimSpace(formatString(processedPayload["sub"]))
	if parsed.Subject == "" {
		if credentialSubject, ok := parsed.VCClaims["credentialSubject"].(map[string]interface{}); ok {
			parsed.Subject = strings.TrimSpace(formatString(credentialSubject["id"]))
		}
	}
	parsed.Original = strings.TrimSpace(raw)
	parsed.Format = f.FormatID()
	parsed.IsSDJWT = true
	parsed.IssuerSignedJWT = strings.TrimSpace(envelope.IssuerSignedJWT)
	parsed.DisclosureCount = len(envelope.Disclosures)
	parsed.HasKeyBindingJWT = strings.TrimSpace(envelope.KeyBindingJWT) != ""
	disclosureClaims := make([]string, 0, len(envelope.Disclosures))
	for _, disclosure := range envelope.Disclosures {
		decodedDisclosure, err := DecodeSDJWTDisclosure(disclosure)
		if err != nil {
			continue
		}
		claimName := strings.TrimSpace(decodedDisclosure.ClaimName)
		if claimName == "" {
			continue
		}
		disclosureClaims = append(disclosureClaims, claimName)
	}
	sort.Strings(disclosureClaims)
	parsed.DisclosureClaims = dedupeStringsFormat(disclosureClaims)
	return parsed, nil
}

func (f *SDJWTFormat) BuildPresentation(input PresentationBuildInput) (*PresentationBuildResult, error) {
	if input.Signer == nil {
		return nil, fmt.Errorf("presentation signer is required")
	}
	parsed, err := ensureParsedCredential(f, input)
	if err != nil {
		return nil, err
	}
	envelope, err := ParseSDJWTEnvelope(parsed.Original)
	if err != nil {
		return nil, err
	}

	sdJWTWithoutKB := BuildSDJWTSerialization(envelope.IssuerSignedJWT, envelope.Disclosures, "")
	if !strings.HasSuffix(sdJWTWithoutKB, "~") {
		sdJWTWithoutKB += "~"
	}
	sdHashRaw := sha256.Sum256([]byte(sdJWTWithoutKB))
	kbClaims := map[string]interface{}{
		"aud":     input.Audience,
		"nonce":   input.Nonce,
		"iat":     time.Now().UTC().Unix(),
		"sd_hash": base64.RawURLEncoding.EncodeToString(sdHashRaw[:]),
	}
	kbJWT, err := input.Signer(kbClaims, map[string]interface{}{"typ": "kb+jwt"})
	if err != nil {
		return nil, fmt.Errorf("sign kb-jwt: %w", err)
	}
	return &PresentationBuildResult{
		VPToken:          BuildSDJWTSerialization(envelope.IssuerSignedJWT, envelope.Disclosures, kbJWT),
		CredentialFormat: parsed.Format,
	}, nil
}

func (f *SDJWTFormat) ValidateIssuerSignature(input CredentialValidationInput) (IssuerTrustStatus, error) {
	parsed, err := ensureParsedCredentialForValidation(f, input)
	if err != nil {
		return IssuerTrustNotEvaluated, err
	}
	return validateJWTSignature(parsed.IssuerSignedJWT, input.IssuerKeys, input.IssuerTrustAnchors, input.IssuedByNamedIssuer)
}

// CheckW3CVPFormatsSupported applies a Verifier's vp_formats_supported entry to
// a W3C Presentation and the credentials it carries. OID4VP 1.0 Appendix
// B.1.3.1.3 says of alg_values for jwt_vc_json: "If present, the alg JOSE
// header (as defined in [RFC7515]) of the presented Verifiable Credential or
// Verifiable Presentation MUST match one of the array values." Appendix
// B.1.3.2.3 says the same for ldp_vc of the proof type and proof_type_values,
// and of the proof cryptosuite and cryptosuite_values. A parameter the
// metadata omits constrains nothing. presentation is the compact JWT for
// jwt_vc_json and the JSON object text for ldp_vc.
func CheckW3CVPFormatsSupported(format string, vpFormatsSupported map[string]interface{}, presentation string) error {
	format = strings.TrimSpace(format)
	formatMetadata, _ := vpFormatsSupported[format].(map[string]interface{})
	if len(formatMetadata) == 0 {
		return nil
	}
	switch format {
	case "jwt_vc_json":
		algValues := metadataStringValues(formatMetadata["alg_values"])
		if len(algValues) == 0 {
			return nil
		}
		decoded, err := intcrypto.DecodeTokenWithoutValidation(strings.TrimSpace(presentation))
		if err != nil {
			return fmt.Errorf("presentation decode failed: %w", err)
		}
		if alg := formatString(decoded.Header["alg"]); !containsStringDCQL(algValues, alg) {
			return fmt.Errorf("presentation alg %q is not one of the alg_values %v in vp_formats_supported (OID4VP 1.0 Appendix B.1.3.1.3)", alg, algValues)
		}
		vpClaim, _ := decoded.Payload["vp"].(map[string]interface{})
		rawCredentials, _ := vpClaim["verifiableCredential"].([]interface{})
		for _, rawCredential := range rawCredentials {
			credentialJWT, _ := rawCredential.(string)
			decodedCredential, err := intcrypto.DecodeTokenWithoutValidation(strings.TrimSpace(credentialJWT))
			if err != nil {
				return fmt.Errorf("credential decode failed: %w", err)
			}
			if alg := formatString(decodedCredential.Header["alg"]); !containsStringDCQL(algValues, alg) {
				return fmt.Errorf("credential alg %q is not one of the alg_values %v in vp_formats_supported (OID4VP 1.0 Appendix B.1.3.1.3)", alg, algValues)
			}
		}
	case "ldp_vc":
		proofTypeValues := metadataStringValues(formatMetadata["proof_type_values"])
		cryptosuiteValues := metadataStringValues(formatMetadata["cryptosuite_values"])
		if len(proofTypeValues) == 0 && len(cryptosuiteValues) == 0 {
			return nil
		}
		var presentationObject map[string]interface{}
		if err := json.Unmarshal([]byte(presentation), &presentationObject); err != nil {
			return fmt.Errorf("presentation is not a JSON object: %w", err)
		}
		checkProofs := func(subject string, document map[string]interface{}) error {
			proofs, err := proofObjectsFromValue(document["proof"])
			if err != nil {
				return fmt.Errorf("%s proof: %w", subject, err)
			}
			for _, proof := range proofs {
				if proofType := formatString(proof["type"]); len(proofTypeValues) > 0 && !containsStringDCQL(proofTypeValues, proofType) {
					return fmt.Errorf("%s proof type %q is not one of the proof_type_values %v in vp_formats_supported (OID4VP 1.0 Appendix B.1.3.2.3)", subject, proofType, proofTypeValues)
				}
				// Only a proof that has a cryptosuite parameter is matched
				// against cryptosuite_values.
				if cryptosuite := formatString(proof["cryptosuite"]); cryptosuite != "" && len(cryptosuiteValues) > 0 && !containsStringDCQL(cryptosuiteValues, cryptosuite) {
					return fmt.Errorf("%s proof cryptosuite %q is not one of the cryptosuite_values %v in vp_formats_supported (OID4VP 1.0 Appendix B.1.3.2.3)", subject, cryptosuite, cryptosuiteValues)
				}
			}
			return nil
		}
		if err := checkProofs("presentation", presentationObject); err != nil {
			return err
		}
		rawCredentials, _ := presentationObject["verifiableCredential"].([]interface{})
		for _, rawCredential := range rawCredentials {
			credentialObject, _ := rawCredential.(map[string]interface{})
			if err := checkProofs("credential", credentialObject); err != nil {
				return err
			}
		}
	}
	return nil
}

// metadataStringValues reads a metadata array of strings, whether it was built
// in this process or decoded from JSON.
func metadataStringValues(raw interface{}) []string {
	switch typed := raw.(type) {
	case []string:
		return typed
	case []interface{}:
		values := make([]string, 0, len(typed))
		for _, item := range typed {
			if value, ok := item.(string); ok {
				values = append(values, value)
			}
		}
		return values
	default:
		return nil
	}
}

// JWTVCFormat implements the two JWT encodings of a VC Data Model 1.1
// credential: jwt_vc_json and jwt_vc_json-ld (OID4VCI 1.0 Appendix A.1.1 and
// A.1.3).
type JWTVCFormat struct {
	formatID string
}

func (f *JWTVCFormat) FormatID() string {
	return strings.TrimSpace(f.formatID)
}

// CanPresent reports whether OID4VP 1.0 defines a way to present the format.
// Appendix B.1.3.1 defines jwt_vc_json. It defines no identifier for
// jwt_vc_json-ld, which is an OID4VCI Credential Format only.
func (f *JWTVCFormat) CanPresent() bool { return f.FormatID() == "jwt_vc_json" }

func (f *JWTVCFormat) ParseCredential(raw string) (*ParsedCredential, error) {
	if _, err := ParseSDJWTEnvelope(raw); err == nil {
		return nil, fmt.Errorf("sd-jwt credential does not match %s", f.FormatID())
	}
	parsed, err := parseJWTCredential(raw)
	if err != nil {
		return nil, err
	}
	decoded, err := intcrypto.DecodeTokenWithoutValidation(parsed.Original)
	if err != nil {
		return nil, err
	}
	if err := validateJWTCredentialForm(decoded.Header, decoded.Payload, parsed.VCClaims); err != nil {
		return nil, err
	}
	parsed.Format = f.FormatID()
	parsed.CredentialTypes = credentialTypesFromValue(parsed.VCClaims["type"])
	parsed.ExpandedTypes, _ = ExpandCredentialTypes(parsed.VCClaims["@context"], parsed.CredentialTypes)
	return parsed, nil
}

// validateCredentialDataModel checks the properties VC Data Model 1.1 requires
// of every credential, whatever secures it. what names the credential in
// errors.
func validateCredentialDataModel(what string, credential map[string]interface{}) error {
	// Section 4.1: "The value of the @context property MUST be an ordered set
	// where the first item is a URI with the value
	// https://www.w3.org/2018/credentials/v1."
	contexts, _ := credential["@context"].([]interface{})
	if len(contexts) == 0 || formatString(contexts[0]) != vcContextV1 {
		return fmt.Errorf("%s @context must be an ordered set whose first item is %s (VC Data Model 1.1 Section 4.1)", what, vcContextV1)
	}
	if !containsFormatString(credentialTypesFromValue(credential["type"]), "VerifiableCredential") {
		return fmt.Errorf("%s type must include VerifiableCredential (VC Data Model 1.1 Section 4.3)", what)
	}
	// Section 4.4: "A verifiable credential MUST have a credentialSubject
	// property." Its value "is defined as a set of objects".
	subjects, err := credentialSubjectObjects(credential["credentialSubject"])
	if err != nil {
		return fmt.Errorf("%s %w (VC Data Model 1.1 Section 4.4)", what, err)
	}
	// Section 4.2, of an id that is present: "The value of the id property
	// MUST be a URI."
	if id, present := credential["id"]; present && !isURI(formatString(id)) {
		return fmt.Errorf("%s id must be a URI (VC Data Model 1.1 Section 4.2)", what)
	}
	for _, subject := range subjects {
		if id, present := subject["id"]; present && !isURI(formatString(id)) {
			return fmt.Errorf("%s credentialSubject.id must be a URI (VC Data Model 1.1 Section 4.2)", what)
		}
	}
	return nil
}

// credentialSubjectObjects returns the objects of a credentialSubject value:
// the object itself, or every member of a non-empty array of objects.
func credentialSubjectObjects(value interface{}) ([]map[string]interface{}, error) {
	switch typed := value.(type) {
	case nil:
		return nil, fmt.Errorf("has no credentialSubject, which a verifiable credential MUST have")
	case map[string]interface{}:
		return []map[string]interface{}{typed}, nil
	case []interface{}:
		subjects := make([]map[string]interface{}, 0, len(typed))
		for _, entry := range typed {
			subject, ok := entry.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("credentialSubject must be an object or a set of objects")
			}
			subjects = append(subjects, subject)
		}
		if len(subjects) == 0 {
			return nil, fmt.Errorf("credentialSubject is empty")
		}
		return subjects, nil
	default:
		return nil, fmt.Errorf("credentialSubject must be an object or a set of objects")
	}
}

// isURI reports whether value is a URI: a scheme followed by a
// scheme-specific part (RFC 3986 Section 3).
func isURI(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	return err == nil && parsed.Scheme != "" && strings.TrimSpace(value) != parsed.Scheme+":"
}

// parseXMLSchemaDateTime reads an [XMLSCHEMA11-2] dateTime, the type VC Data
// Model 1.1 gives issuanceDate and expirationDate. The time zone is optional
// in that type; a value without one is read as UTC.
func parseXMLSchemaDateTime(value string) (time.Time, error) {
	trimmed := strings.TrimSpace(value)
	if parsed, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
		return parsed.UTC(), nil
	}
	parsed, err := time.Parse("2006-01-02T15:04:05", trimmed)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is not an XML Schema dateTime", value)
	}
	return parsed.UTC(), nil
}

// validateJWTCredentialForm checks a JWT against the JWT encoding of VC Data
// Model 1.1 Section 6.3.1, so a token that is not a credential in that
// encoding is refused rather than read as one.
func validateJWTCredentialForm(header map[string]interface{}, payload map[string]interface{}, vcObject map[string]interface{}) error {
	// "typ, if present, MUST be set to JWT."
	if typ, present := header["typ"]; present && formatString(typ) != "JWT" {
		return fmt.Errorf("JWT credential typ is %q: VC Data Model 1.1 Section 6.3.1 says typ, if present, MUST be set to JWT", formatString(typ))
	}
	if len(vcObject) == 0 {
		return fmt.Errorf("JWT has no vc claim, which MUST be present in a JWT verifiable credential (VC Data Model 1.1 Section 6.3.1)")
	}
	if err := validateCredentialDataModel("JWT credential vc", vcObject); err != nil {
		return err
	}

	// Section 6.3.1: "For backward compatibility with JWT processors, the
	// following registered JWT claim names MUST be used, instead of or in
	// addition to, their respective standard verifiable credential
	// counterparts". Each claim below is therefore required whenever the
	// property it stands for is required or present, and equal to that
	// property when the vc claim repeats it.

	// "iss MUST represent the issuer property of a verifiable credential".
	// Section 4.5: "A verifiable credential MUST have an issuer property."
	iss := strings.TrimSpace(formatString(payload["iss"]))
	if !isURI(iss) {
		return fmt.Errorf("JWT credential iss must be the URI of the issuer, which a verifiable credential MUST have (VC Data Model 1.1 Sections 4.5 and 6.3.1)")
	}
	if issuer, present := vcObject["issuer"]; present && jsonLDCredentialIssuer(issuer) != iss {
		return fmt.Errorf("JWT credential iss does not represent the vc issuer property (VC Data Model 1.1 Section 6.3.1)")
	}

	// "nbf MUST represent issuanceDate, encoded as a UNIX timestamp
	// (NumericDate)." Section 4.6: "A credential MUST have an issuanceDate
	// property."
	nbf, err := toUnixTimestampFormat(payload["nbf"])
	if err != nil {
		return fmt.Errorf("JWT credential nbf must be a NumericDate that represents issuanceDate, which a credential MUST have (VC Data Model 1.1 Sections 4.6 and 6.3.1)")
	}
	if issuanceDate, present := vcObject["issuanceDate"]; present {
		issued, err := parseXMLSchemaDateTime(formatString(issuanceDate))
		if err != nil || issued.Unix() != nbf {
			return fmt.Errorf("JWT credential nbf does not represent the vc issuanceDate property (VC Data Model 1.1 Section 6.3.1)")
		}
	}

	// "exp MUST represent the expirationDate property, encoded as a UNIX
	// timestamp (NumericDate)."
	if expirationDate, present := vcObject["expirationDate"]; present {
		expires, parseErr := parseXMLSchemaDateTime(formatString(expirationDate))
		exp, expErr := toUnixTimestampFormat(payload["exp"])
		if parseErr != nil || expErr != nil || expires.Unix() != exp {
			return fmt.Errorf("JWT credential exp does not represent the vc expirationDate property (VC Data Model 1.1 Section 6.3.1)")
		}
	}

	// "jti MUST represent the id property of the verifiable credential".
	if id, present := vcObject["id"]; present && formatString(payload["jti"]) != formatString(id) {
		return fmt.Errorf("JWT credential jti does not represent the vc id property (VC Data Model 1.1 Section 6.3.1)")
	}

	// "sub MUST represent the id property contained in the
	// credentialSubject." A credential whose subject has no id is the bearer
	// credential of the note that follows: "In bearer credentials and
	// presentations, sub will not be present."
	subjects, err := credentialSubjectObjects(vcObject["credentialSubject"])
	if err != nil {
		return err
	}
	sub := strings.TrimSpace(formatString(payload["sub"]))
	for _, subject := range subjects {
		subjectID, present := subject["id"]
		if present && strings.TrimSpace(formatString(subjectID)) != sub {
			return fmt.Errorf("JWT credential sub does not represent credentialSubject.id (VC Data Model 1.1 Section 6.3.1)")
		}
	}
	return nil
}

func (f *JWTVCFormat) BuildPresentation(input PresentationBuildInput) (*PresentationBuildResult, error) {
	if !f.CanPresent() {
		return nil, fmt.Errorf("%s cannot be presented: OpenID4VP 1.0 Appendix B defines no Credential Format Identifier for it", f.FormatID())
	}
	parsed, err := ensureParsedCredential(f, input)
	if err != nil {
		return nil, err
	}
	return buildJWTPresentation(input, strings.TrimSpace(parsed.Original), f.FormatID())
}

func (f *JWTVCFormat) ValidateIssuerSignature(input CredentialValidationInput) (IssuerTrustStatus, error) {
	parsed, err := ensureParsedCredentialForValidation(f, input)
	if err != nil {
		return IssuerTrustNotEvaluated, err
	}
	return validateJWTSignature(parsed.Original, input.IssuerKeys, input.IssuerTrustAnchors, input.IssuedByNamedIssuer)
}

// LDPVCFormat implements ldp_vc: a VC Data Model 1.1 credential secured with
// a Data Integrity proof (OID4VCI 1.0 Appendix A.1.2, OID4VP 1.0 Appendix
// B.1.3.2).
type LDPVCFormat struct{}

func (f *LDPVCFormat) FormatID() string { return "ldp_vc" }

func (f *LDPVCFormat) CanPresent() bool { return true }

func (f *LDPVCFormat) ParseCredential(raw string) (*ParsedCredential, error) {
	return parseJSONLDCredential(raw, f.FormatID())
}

func (f *LDPVCFormat) BuildPresentation(input PresentationBuildInput) (*PresentationBuildResult, error) {
	parsed, err := ensureParsedCredential(f, input)
	if err != nil {
		return nil, err
	}
	return buildDataIntegrityPresentation(parsed, input)
}

func (f *LDPVCFormat) ValidateIssuerSignature(input CredentialValidationInput) (IssuerTrustStatus, error) {
	parsed, err := ensureParsedCredentialForValidation(f, input)
	if err != nil {
		return IssuerTrustNotEvaluated, err
	}
	// A Data Integrity credential verifies under the keys the caller holds
	// for its issuer. None supplied means nothing was checked.
	if len(input.IssuerKeys) == 0 {
		return IssuerTrustNotEvaluated, fmt.Errorf("issuer keys are required")
	}
	if err := validateDataIntegrityCredential(parsed, input); err != nil {
		return IssuerTrustFailed, err
	}
	return IssuerTrustVerified, nil
}

// MSOMdocFormat implements the ISO/IEC 18013-5 mso_mdoc profile: base64url-encoded
// CBOR IssuerSigned, selective disclosure via per-element salted digests
// committed in the MobileSecurityObject (MSO) rather than SD-JWT-style
// tilde-delimited disclosures, and issuer trust via an x5chain of
// certificates rooted at an IACA, rather than a JWK set.
//
// Registered last in DefaultCredentialFormatRegistry: ParseAnyCredential
// returns the first successful parse, and mdoc is unambiguous against the
// other four formats purely by input shape. base64.RawURLEncoding rejects
// the '.' in a compact JWT/SD-JWT immediately, and rejects the '{' that
// opens a raw JSON-LD credential immediately, so mdoc can never shadow an
// earlier format's input by accident, and does not need to run before one
// that would otherwise mis-accept it.
type MSOMdocFormat struct{}

func (f *MSOMdocFormat) FormatID() string { return "mso_mdoc" }

// CanPresent reports false. mdoc presentation is real, but it is the ISO/IEC
// 18013-5 DeviceResponse path (mdoc.BuildDeviceResponse, driven by
// walletharness's createMdocVPToken), not the generic JWT-wrapped VP path
// every other format shares through BuildPresentation. That path needs the
// holder's mdoc device private key and the OID4VP SessionTranscript
// (handover bytes), neither of which PresentationBuildInput carries -- it
// was shaped for a bearer JWT signer. CanPresent exists so callers can ask
// "does the generic path work for this format" without attempting it; for
// mdoc the honest answer is no, and BuildPresentation below is unreachable
// through any caller that respects CanPresent.
func (f *MSOMdocFormat) CanPresent() bool { return false }

func (f *MSOMdocFormat) BuildPresentation(input PresentationBuildInput) (*PresentationBuildResult, error) {
	return nil, fmt.Errorf("mdoc: presentation is built via the ISO/IEC 18013-5 DeviceResponse path, not CredentialFormat.BuildPresentation; CanPresent() reports false for this format")
}

func (f *MSOMdocFormat) ParseCredential(raw string) (*ParsedCredential, error) {
	issuerSigned, err := decodeMdocIssuerSignedGated(raw)
	if err != nil {
		return nil, err
	}
	msoBytes, _, err := mdoc.ParseIssuerAuth(issuerSigned.IssuerAuth)
	if err != nil {
		return nil, fmt.Errorf("mdoc: parse IssuerAuth: %w", err)
	}
	mso, err := mdoc.DecodeMSOBytes(msoBytes)
	if err != nil {
		return nil, fmt.Errorf("mdoc: decode MobileSecurityObject: %w", err)
	}
	disclosed, err := mdoc.CollectDisclosedElements(issuerSigned)
	if err != nil {
		return nil, fmt.Errorf("mdoc: collect disclosed elements: %w", err)
	}

	claims := make(map[string]interface{}, len(disclosed))
	subject := ""
	for ns, elements := range disclosed {
		nsClaims := make(map[string]interface{}, len(elements))
		for elementID, value := range elements {
			safeValue := mdoc.JSONSafeValue(value)
			nsClaims[elementID] = safeValue
			if elementID == "document_number" && subject == "" {
				if s, ok := safeValue.(string); ok {
					subject = s
				} else {
					subject = fmt.Sprint(safeValue)
				}
			}
		}
		claims[ns] = nsClaims
	}

	return &ParsedCredential{
		Original:  strings.TrimSpace(raw),
		Format:    f.FormatID(),
		Subject:   subject,
		Doctype:   mso.DocType,
		Claims:    claims,
		IsSDJWT:   false,
		IssuedAt:  mso.ValidityInfo.Signed,
		ExpiresAt: mso.ValidityInfo.ValidUntil,
	}, nil
}

// ValidateIssuerSignature verifies the mdoc's IssuerAuth COSE_Sign1 against
// IssuerTrustAnchors (an IACA root pool) and recomputes valueDigests. It
// independently re-decodes and re-gates input.Credential rather than reusing
// input.ParsedCredential, so the hardened CBOR limits apply on this path even
// if a future caller reaches ValidateIssuerSignature without having called
// ParseCredential first.
func (f *MSOMdocFormat) ValidateIssuerSignature(input CredentialValidationInput) (IssuerTrustStatus, error) {
	issuerSigned, err := decodeMdocIssuerSignedGated(input.Credential)
	if err != nil {
		return IssuerTrustNotEvaluated, err
	}
	// A nil pool must not reach mdoc.VerifyIssuerSigned: x509.Certificate.Verify
	// falls back to the host OS root store when VerifyOptions.Roots is nil,
	// which would turn "no trust anchor was supplied" into a certificate-path
	// error indistinguishable from a genuine chain failure. Checking here is
	// what makes "no IACA root" read as IssuerTrustNotEvaluated rather than
	// IssuerTrustFailed.
	if input.IssuerTrustAnchors == nil {
		return IssuerTrustNotEvaluated, fmt.Errorf("mdoc: no IACA trust anchor was supplied")
	}
	if _, err := mdoc.VerifyIssuerSigned(issuerSigned, input.IssuerTrustAnchors, time.Now().UTC()); err != nil {
		return IssuerTrustFailed, fmt.Errorf("mdoc: issuer signature verification failed: %w", err)
	}
	return IssuerTrustVerified, nil
}

// decodeMdocIssuerSignedGated decodes a base64url mso_mdoc credential into an
// IssuerSigned, applying mdoc.CheckUntrustedCBOR unconditionally before any
// typed decode. Both ParseCredential and ValidateIssuerSignature call this
// rather than mdoc.DecodeIssuerSigned directly, so the hardened limits apply
// regardless of which method a caller reaches first -- the gate cannot be
// bypassed by a call path that only exercises one of the two.
func decodeMdocIssuerSignedGated(raw string) (mdoc.IssuerSigned, error) {
	normalized := strings.TrimSpace(raw)
	if normalized == "" {
		return mdoc.IssuerSigned{}, fmt.Errorf("mdoc: credential is required")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(normalized)
	if err != nil {
		return mdoc.IssuerSigned{}, fmt.Errorf("mdoc: decode base64url credential: %w", err)
	}
	if _, err := mdoc.CheckUntrustedCBOR(decoded); err != nil {
		return mdoc.IssuerSigned{}, err
	}
	issuerSigned, err := mdoc.DecodeIssuerSigned(decoded)
	if err != nil {
		return mdoc.IssuerSigned{}, fmt.Errorf("mdoc: decode IssuerSigned: %w", err)
	}
	return issuerSigned, nil
}

// MdocDigestsConsistentWithMSO independently re-decodes an mso_mdoc
// credential under the same hardened untrusted-CBOR gate as ParseCredential
// (via decodeMdocIssuerSignedGated) and recomputes each presented
// IssuerSignedItem's digest against the credential's own MSO valueDigests
// via mdoc.VerifyValueDigests.
//
// This is NOT signature or issuer-trust verification, and must never be
// described as such in a field name, a UI label, or docs text: it
// establishes that the presented items hash to the values the MSO itself
// declares -- internal self-consistency -- not that the MSO was produced by
// a trusted issuer. An MSO with no valid signature at all, or no signature
// checked at all, can still be perfectly self-consistent, because whoever
// built the credential computed the items and the digests together from the
// same source. Only ValidateIssuerSignature, checked against a real IACA
// trust anchor, establishes authenticity.
func MdocDigestsConsistentWithMSO(raw string) (bool, error) {
	issuerSigned, err := decodeMdocIssuerSignedGated(raw)
	if err != nil {
		return false, err
	}
	msoBytes, _, err := mdoc.ParseIssuerAuth(issuerSigned.IssuerAuth)
	if err != nil {
		return false, fmt.Errorf("mdoc: parse IssuerAuth: %w", err)
	}
	mso, err := mdoc.DecodeMSOBytes(msoBytes)
	if err != nil {
		return false, fmt.Errorf("mdoc: decode MobileSecurityObject: %w", err)
	}
	if err := mdoc.VerifyValueDigests(issuerSigned.NameSpaces, mso.ValueDigests, mso.DigestAlgorithm); err != nil {
		return false, err
	}
	return true, nil
}

// CredentialAssurance reports how much of a decoded credential has actually
// been checked, kept structurally separate from CredentialEvidence so a
// caller cannot read "what this artifact contains" and "what has been
// verified about it" as the same fact. See InspectCredential.
type CredentialAssurance struct {
	// IssuerTrust is ValidateIssuerSignature's tri-state, carried verbatim
	// rather than derived or hardcoded. InspectCredential supplies no
	// IssuerKeys and no IssuerTrustAnchors, so this reads
	// IssuerTrustNotEvaluated for every format. It is still computed by
	// calling ValidateIssuerSignature rather than assumed ahead of time.
	IssuerTrust IssuerTrustStatus
	// IssuerTrustDetail is ValidateIssuerSignature's error text, if any.
	IssuerTrustDetail string
	// DigestsConsistentWithMSO is nil for every format except mso_mdoc,
	// because mdoc is the only format with a self-contained per-item digest
	// -- MSO valueDigests -- that can be recomputed from the artifact alone
	// with no external trust material. Non-nil means the check in
	// MdocDigestsConsistentWithMSO ran; the bool is its result. See that
	// function's doc comment for why this is not authenticity.
	DigestsConsistentWithMSO *bool
	// DigestConsistencyDetail is the mismatch or decode error detail when
	// DigestsConsistentWithMSO is non-nil and false.
	DigestConsistencyDetail string
}

// CredentialInspectionResult is the shared body behind POST
// /lookingglass/decode/credential: the same format-agnostic evidence every
// other BuildCredentialEvidence caller uses, plus the assurance envelope
// stating plainly how much of it has been checked.
type CredentialInspectionResult struct {
	Evidence  CredentialEvidence
	Assurance CredentialAssurance
}

// InspectCredential decodes a pasted credential for the Looking Glass
// credential-inspection endpoint. It is the "issued" lifecycle stage by
// definition: whatever this function is given is being looked at as a
// standalone artifact, never as what a holder chose to reveal in a
// presentation.
//
// Every credential passed here is externally supplied -- this is the
// paste-a-credential endpoint -- so the HTTP handler calling this must apply
// a body-size cap before this is reached (a transport concern, per A2); the
// mdoc-specific hardened CBOR decode limits apply unconditionally inside
// MSOMdocFormat.ParseCredential regardless of that cap.
//
// This function never supplies IssuerKeys or IssuerTrustAnchors, so
// Assurance.IssuerTrust reads not-evaluated for every format by default --
// there is deliberately no IACA root or issuer JWK set for a pasted
// credential from an arbitrary issuer to be checked against.
func InspectCredential(raw string) (*CredentialInspectionResult, error) {
	evidence, err := BuildCredentialEvidence(raw, LifecycleStageIssued)
	if err != nil {
		return nil, err
	}

	assurance := CredentialAssurance{IssuerTrust: IssuerTrustNotEvaluated}
	if formatHandler, ok := DefaultCredentialFormatRegistry().Lookup(evidence.Format); ok {
		trustStatus, trustErr := formatHandler.ValidateIssuerSignature(CredentialValidationInput{Credential: raw})
		assurance.IssuerTrust = trustStatus
		if trustErr != nil {
			assurance.IssuerTrustDetail = trustErr.Error()
		}
	}

	if strings.EqualFold(evidence.Format, "mso_mdoc") {
		consistent, digestErr := MdocDigestsConsistentWithMSO(raw)
		assurance.DigestsConsistentWithMSO = &consistent
		if digestErr != nil {
			assurance.DigestConsistencyDetail = digestErr.Error()
		}
	}

	return &CredentialInspectionResult{Evidence: *evidence, Assurance: assurance}, nil
}

func ensureParsedCredential(format CredentialFormat, input PresentationBuildInput) (*ParsedCredential, error) {
	if input.ParsedCredential != nil {
		return input.ParsedCredential, nil
	}
	parsed, err := format.ParseCredential(input.Credential)
	if err != nil {
		return nil, err
	}
	return parsed, nil
}

func ensureParsedCredentialForValidation(format CredentialFormat, input CredentialValidationInput) (*ParsedCredential, error) {
	if input.ParsedCredential != nil {
		return input.ParsedCredential, nil
	}
	parsed, err := format.ParseCredential(input.Credential)
	if err != nil {
		return nil, err
	}
	return parsed, nil
}

// buildJWTPresentation builds a VC Data Model 1.1 verifiable presentation in
// the JWT encoding of Section 6.3.1, signed by the holder. The holder is named
// by iss ("iss MUST represent ... the holder property of a verifiable
// presentation") and its key by kid, a verification method of that DID, so a
// Verifier resolves the key from the DID instead of trusting one sent with the
// presentation.
func buildJWTPresentation(input PresentationBuildInput, credentialJWT string, credentialFormat string) (*PresentationBuildResult, error) {
	if input.Signer == nil {
		return nil, fmt.Errorf("presentation signer is required")
	}
	holder := strings.TrimSpace(input.Holder)
	if holder == "" {
		return nil, fmt.Errorf("presentation holder is required")
	}
	verificationMethod := strings.TrimSpace(input.HolderVerificationMethod)
	if verificationMethod == "" {
		verificationMethod = DefaultVerificationMethodID(holder)
	}

	now := time.Now().UTC()
	claims := map[string]interface{}{
		"iss": holder,
		// OID4VP 1.0 Appendix B.1.3.1.5: "the nonce claim MUST be the value of
		// nonce from the Authorization Request" and "the aud claim MUST be the
		// value of the Client Identifier, except for requests over the DC API
		// where it MUST be the Origin prefixed with origin:".
		"aud":   input.Audience,
		"nonce": input.Nonce,
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
		"vp": map[string]interface{}{
			"@context":             []string{vcContextV1},
			"type":                 []string{"VerifiablePresentation"},
			"verifiableCredential": []interface{}{credentialJWT},
		},
	}
	// VC Data Model 1.1 Section 6.3.1: "typ, if present, MUST be set to JWT."
	vpToken, err := input.Signer(claims, map[string]interface{}{"typ": "JWT", "kid": verificationMethod})
	if err != nil {
		return nil, err
	}
	return &PresentationBuildResult{
		VPToken:          vpToken,
		CredentialFormat: credentialFormat,
	}, nil
}

// parseJWTCredential reads the claims of a JWT-encoded credential. It decides
// no format: the caller's format handler does.
func parseJWTCredential(raw string) (*ParsedCredential, error) {
	normalized := strings.TrimSpace(raw)
	if normalized == "" {
		return nil, fmt.Errorf("credential is required")
	}
	decoded, err := intcrypto.DecodeTokenWithoutValidation(normalized)
	if err != nil {
		return nil, err
	}

	parsed := &ParsedCredential{
		Original:        normalized,
		Claims:          copyMap(decoded.Payload),
		Issuer:          strings.TrimSpace(formatString(decoded.Payload["iss"])),
		Subject:         strings.TrimSpace(formatString(decoded.Payload["sub"])),
		VCT:             strings.TrimSpace(formatString(decoded.Payload["vct"])),
		Doctype:         strings.TrimSpace(formatString(decoded.Payload["doctype"])),
		IssuerSignedJWT: normalized,
	}
	if expUnix, err := toUnixTimestampFormat(decoded.Payload["exp"]); err == nil && expUnix > 0 {
		parsed.ExpiresAt = time.Unix(expUnix, 0).UTC()
	}
	if nbfUnix, err := toUnixTimestampFormat(decoded.Payload["nbf"]); err == nil && nbfUnix > 0 {
		parsed.IssuedAt = time.Unix(nbfUnix, 0).UTC()
	}
	vcObject, _ := decoded.Payload["vc"].(map[string]interface{})
	parsed.VCClaims = copyMap(vcObject)
	return parsed, nil
}

func parseJSONLDCredential(raw string, formatID string) (*ParsedCredential, error) {
	normalized := strings.TrimSpace(raw)
	if normalized == "" || !strings.HasPrefix(normalized, "{") {
		return nil, fmt.Errorf("credential is not raw json-ld")
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(normalized), &payload); err != nil {
		return nil, err
	}

	credentialTypes := credentialTypesFromValue(payload["type"])
	if len(credentialTypes) == 0 {
		return nil, fmt.Errorf("json-ld credential is missing type")
	}
	if err := validateCredentialDataModel("json-ld credential", payload); err != nil {
		return nil, err
	}
	// VC Data Model 1.1 Section 4.5: "A verifiable credential MUST have an
	// issuer property", whose value "MUST be either a URI or an object
	// containing an id property."
	if !isURI(jsonLDCredentialIssuer(payload["issuer"])) {
		return nil, fmt.Errorf("json-ld credential issuer must be a URI or an object containing an id that is one (VC Data Model 1.1 Section 4.5)")
	}
	// Section 4.6: "A credential MUST have an issuanceDate property. The
	// value of the issuanceDate property MUST be a string value of an
	// [XMLSCHEMA11-2] combined date-time string".
	issuedAt, err := parseXMLSchemaDateTime(formatString(payload["issuanceDate"]))
	if err != nil {
		return nil, fmt.Errorf("json-ld credential issuanceDate must be an XML Schema dateTime, which a credential MUST have (VC Data Model 1.1 Section 4.6)")
	}
	// Section 4.8: "If present, the value of the expirationDate property MUST
	// be a string value of an [XMLSCHEMA11-2] date-time".
	var expiresAt time.Time
	if expirationDate, present := payload["expirationDate"]; present {
		if expiresAt, err = parseXMLSchemaDateTime(formatString(expirationDate)); err != nil {
			return nil, fmt.Errorf("json-ld credential expirationDate must be an XML Schema dateTime (VC Data Model 1.1 Section 4.8)")
		}
	}
	if _, ok := payload["proof"]; !ok {
		return nil, fmt.Errorf("json-ld credential is missing proof")
	}

	parsed := &ParsedCredential{
		Original:        normalized,
		Format:          strings.TrimSpace(formatID),
		Claims:          copyMap(payload),
		VCClaims:        copyMap(payload),
		Issuer:          jsonLDCredentialIssuer(payload["issuer"]),
		CredentialTypes: credentialTypes,
		IssuedAt:        issuedAt,
		ExpiresAt:       expiresAt,
	}
	parsed.ExpandedTypes, _ = ExpandCredentialTypes(payload["@context"], credentialTypes)

	if credentialSubject, ok := payload["credentialSubject"].(map[string]interface{}); ok {
		parsed.Subject = strings.TrimSpace(formatString(credentialSubject["id"]))
	}
	return parsed, nil
}

// validateJWTSignature verifies token against issuerKeys and reports the
// tri-state outcome. Both an empty token and no issuer keys are
// IssuerTrustNotEvaluated: neither is "checked and failed", each is "there
// was nothing to check, or nothing to check it against". Every other
// negative outcome -- an unusable key, a signature that does not verify --
// is IssuerTrustFailed, because a check was actually attempted against real
// trust material and did not succeed.
func validateJWTSignature(token string, issuerKeys []intcrypto.JWK, trustAnchors *x509.CertPool, issuedByNamedIssuer bool) (IssuerTrustStatus, error) {
	normalized := strings.TrimSpace(token)
	if normalized == "" {
		return IssuerTrustNotEvaluated, fmt.Errorf("credential jwt is required")
	}

	decoded, err := intcrypto.DecodeTokenWithoutValidation(normalized)
	if err != nil {
		return IssuerTrustNotEvaluated, fmt.Errorf("decode credential jwt: %w", err)
	}
	kid := strings.TrimSpace(formatString(decoded.Header["kid"]))
	alg := strings.TrimSpace(formatString(decoded.Header["alg"]))

	var lastErr error
	if len(issuerKeys) > 0 {
		candidates := make([]intcrypto.JWK, 0, len(issuerKeys))
		for _, issuerKey := range issuerKeys {
			if kid != "" && strings.TrimSpace(issuerKey.Kid) != "" && strings.TrimSpace(issuerKey.Kid) != kid {
				continue
			}
			if alg != "" && strings.TrimSpace(issuerKey.Alg) != "" && strings.TrimSpace(issuerKey.Alg) != alg {
				continue
			}
			candidates = append(candidates, issuerKey)
		}
		if len(candidates) == 0 {
			candidates = append(candidates, issuerKeys...)
		}

		for _, issuerKey := range candidates {
			publicKey, err := issuerKey.ToPublicKey()
			if err != nil {
				lastErr = err
				continue
			}
			valid, err := intcrypto.VerifySignatureWithKey(normalized, publicKey)
			if err == nil && valid {
				return IssuerTrustVerified, nil
			}
			if err != nil {
				lastErr = err
				continue
			}
			lastErr = fmt.Errorf("credential signature verification failed")
		}
	}

	// HAIP / certificate-backed credentials carry trust in x5c. When the
	// caller supplies independently configured trust anchors (for ProtocolSoup
	// this is the same IACA pool used for mso_mdoc), verify the chain and the
	// leaf signature instead of requiring a JWKS hit.
	if _, hasX5C := decoded.Header["x5c"]; hasX5C {
		if trustAnchors == nil {
			if lastErr == nil {
				return IssuerTrustNotEvaluated, fmt.Errorf("x5c credential requires issuer trust anchors")
			}
			return IssuerTrustFailed, lastErr
		}
		certificates, err := intcrypto.ParseX5CCertificateChain(decoded.Header["x5c"])
		if err != nil {
			return IssuerTrustFailed, fmt.Errorf("parse credential x5c: %w", err)
		}
		leaf, err := intcrypto.ValidateCertificateChainAgainstRoots(certificates, trustAnchors, time.Now().UTC())
		if err != nil {
			return IssuerTrustFailed, fmt.Errorf("validate credential x5c chain: %w", err)
		}
		iss, _ := decoded.Payload["iss"].(string)
		if _, bound, err := CertificateIssuer(iss, leaf); err != nil {
			return IssuerTrustFailed, fmt.Errorf("validate credential issuer: %w", err)
		} else if iss != "" && !bound && !issuedByNamedIssuer {
			return IssuerTrustFailed, fmt.Errorf("validate credential issuer: the issuer certificate %q has no name that binds iss %q", leaf.Subject, iss)
		}
		valid, err := intcrypto.VerifySignatureWithKey(normalized, leaf.PublicKey)
		if err != nil {
			return IssuerTrustFailed, fmt.Errorf("verify credential signature with x5c leaf: %w", err)
		}
		if !valid {
			return IssuerTrustFailed, fmt.Errorf("credential signature verification failed against x5c leaf")
		}
		return IssuerTrustVerified, nil
	}

	if len(issuerKeys) == 0 {
		return IssuerTrustNotEvaluated, fmt.Errorf("issuer keys are required")
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no usable issuer keys were provided")
	}
	return IssuerTrustFailed, lastErr
}

func credentialTypesFromValue(raw interface{}) []string {
	switch typed := raw.(type) {
	case []interface{}:
		values := make([]string, 0, len(typed))
		for _, item := range typed {
			value := strings.TrimSpace(formatString(item))
			if value != "" {
				values = append(values, value)
			}
		}
		sort.Strings(values)
		return dedupeStringsFormat(values)
	case []string:
		values := append([]string{}, typed...)
		sort.Strings(values)
		return dedupeStringsFormat(values)
	case string:
		value := strings.TrimSpace(typed)
		if value == "" {
			return nil
		}
		return []string{value}
	default:
		return nil
	}
}

func containsFormatString(values []string, needle string) bool {
	normalizedNeedle := strings.TrimSpace(needle)
	for _, value := range values {
		if strings.TrimSpace(value) == normalizedNeedle {
			return true
		}
	}
	return false
}

func dedupeStringsFormat(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		normalized := strings.TrimSpace(value)
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	return result
}

func copyMap(source map[string]interface{}) map[string]interface{} {
	if len(source) == 0 {
		return nil
	}
	copied := make(map[string]interface{}, len(source))
	for key, value := range source {
		copied[key] = value
	}
	return copied
}

func formatString(value interface{}) string {
	stringValue, _ := value.(string)
	return stringValue
}

func toUnixTimestampFormat(raw interface{}) (int64, error) {
	switch typed := raw.(type) {
	case int64:
		return typed, nil
	case int32:
		return int64(typed), nil
	case int:
		return int64(typed), nil
	case float64:
		return int64(typed), nil
	case json.Number:
		return typed.Int64()
	case string:
		if strings.TrimSpace(typed) == "" {
			return 0, fmt.Errorf("timestamp is empty")
		}
		return json.Number(strings.TrimSpace(typed)).Int64()
	default:
		return 0, fmt.Errorf("unsupported timestamp type %T", raw)
	}
}
