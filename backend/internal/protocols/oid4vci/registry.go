package oid4vci

import (
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/vc"
)

const (
	// defaultCredentialConfigurationID is the issuer's default and lead
	// credential configuration. The default is the ISO/IEC
	// 18013-5 mobile driving licence (mso_mdoc): an offer or credential request
	// that does not name a configuration receives the mDL. SD-JWT VC and the
	// W3C formats remain fully supported and selectable by naming their
	// configuration explicitly.
	defaultCredentialConfigurationID = "MobileDrivingLicenceMsoMdoc"
	// universityDegreeVCT and universityDegreeScope are the VCT and scope shared
	// by the (now non-default) university-degree SD-JWT VC, JWT VC, JWT VC JSON-LD
	// and LDP VC configurations.
	universityDegreeVCT   = vc.UniversityDegreeVCT
	universityDegreeScope = "vc:university_degree"
)

const (
	credentialFormatDCSdJWT    = "dc+sd-jwt"
	credentialFormatJWTVCJSON  = "jwt_vc_json"
	credentialFormatJWTVCJSONL = "jwt_vc_json-ld"
	credentialFormatLDPVC      = "ldp_vc"
	credentialFormatMsoMdoc    = "mso_mdoc"
)

const (
	// mdlDoctype is the ISO/IEC 18013-5 mobile driving licence document type.
	mdlDoctype = "org.iso.18013.5.1.mDL"
	// mdlNamespace is the ISO/IEC 18013-5 mDL namespace for data elements.
	mdlNamespace = "org.iso.18013.5.1"
)

// claimDescription is an OID4VCI 1.0 claims description object (Appendix B). For
// the mso_mdoc format the path is [namespace, elementIdentifier].
type claimDescription struct {
	Path      []string
	Mandatory bool
}

type credentialConfiguration struct {
	ID                          string
	HAIP                        bool
	Format                      string
	Scope                       string
	VCT                         string
	Doctype                     string
	CredentialTypes             []string
	Contexts                    []string
	Claims                      []claimDescription
	BindingMethodsSupported     []string
	ProofSigningAlgsSupported   []string
	CredentialSigningAlgs       []interface{}
	SupportedDisplayName        string
	SupportsSelectiveDisclosure bool
	// ReferencesStatusList adds a status claim that references the Issuer's
	// Token Status List to an SD-JWT VC of this configuration.
	ReferencesStatusList bool

	// RequireKeyAttestation gates OID4VCI 1.0 Appendix D key attestation
	// enforcement (key_attestation.go) for this configuration only, so the
	// unattested Final plan configuration keeps working unchanged while a
	// distinct HAIP-flavoured configuration id can demand it.
	RequireKeyAttestation bool
	// KeyAttestationKeyStorage / KeyAttestationUserAuth are the accepted
	// key_storage / user_authentication attack-potential values (Appendix
	// D.2), advertised in key_attestations_required and enforced in
	// keyAttestationSatisfiesRequirement. Empty means "any" (only presence of
	// a valid attestation is required).
	KeyAttestationKeyStorage []string
	KeyAttestationUserAuth   []string
}

func (c credentialConfiguration) toMetadataObject() map[string]interface{} {
	metadata := map[string]interface{}{
		"format": c.Format,
	}
	if scope := strings.TrimSpace(c.Scope); scope != "" {
		metadata["scope"] = scope
	}
	if len(c.BindingMethodsSupported) > 0 {
		metadata["cryptographic_binding_methods_supported"] = append([]string{}, c.BindingMethodsSupported...)
	}
	if len(c.ProofSigningAlgsSupported) > 0 {
		jwtProofMetadata := map[string]interface{}{
			"proof_signing_alg_values_supported": append([]string{}, c.ProofSigningAlgsSupported...),
		}
		if c.RequireKeyAttestation {
			// OID4VCI 1.0 §5 / Appendix D: key_attestations_required MUST NOT be
			// present unless the issuer actually requires an attestation, and its
			// key_storage / user_authentication members are only included when
			// constrained (empty otherwise permits any attested key).
			requirement := map[string]interface{}{}
			if len(c.KeyAttestationKeyStorage) > 0 {
				requirement["key_storage"] = append([]string{}, c.KeyAttestationKeyStorage...)
			}
			if len(c.KeyAttestationUserAuth) > 0 {
				requirement["user_authentication"] = append([]string{}, c.KeyAttestationUserAuth...)
			}
			jwtProofMetadata["key_attestations_required"] = requirement
		}
		metadata["proof_types_supported"] = map[string]interface{}{
			"jwt": jwtProofMetadata,
		}
	}
	if len(c.CredentialSigningAlgs) > 0 {
		metadata["credential_signing_alg_values_supported"] = append([]interface{}{}, c.CredentialSigningAlgs...)
	}
	if vct := strings.TrimSpace(c.VCT); vct != "" {
		metadata["vct"] = vct
	}
	if doctype := strings.TrimSpace(c.Doctype); doctype != "" {
		metadata["doctype"] = doctype
	}
	// OID4VCI 1.0 Final §12.2.4 / Appendix A put claims (and display) under
	// credential_metadata for every format profile, including dc+sd-jwt.
	credentialMetadata := map[string]interface{}{}
	if name := strings.TrimSpace(c.SupportedDisplayName); name != "" {
		credentialMetadata["display"] = []map[string]interface{}{
			{
				"name":   name,
				"locale": "en-US",
			},
		}
	}
	if len(c.Claims) > 0 {
		claims := make([]map[string]interface{}, 0, len(c.Claims))
		for _, claim := range c.Claims {
			entry := map[string]interface{}{
				"path": append([]string{}, claim.Path...),
			}
			if claim.Mandatory {
				entry["mandatory"] = true
			}
			claims = append(claims, entry)
		}
		credentialMetadata["claims"] = claims
	}
	if len(credentialMetadata) > 0 {
		metadata["credential_metadata"] = credentialMetadata
	}
	// OID4VCI 1.0 Appendix A.1: credential_definition is REQUIRED for the
	// W3C formats. Its type is REQUIRED for all three, and its @context is
	// REQUIRED for ldp_vc and jwt_vc_json-ld (A.1.2.2, A.1.3.2). A.1.1.2
	// defines no @context member for jwt_vc_json.
	switch c.Format {
	case credentialFormatJWTVCJSON:
		metadata["credential_definition"] = map[string]interface{}{
			"type": credentialTypes(c),
		}
	case credentialFormatJWTVCJSONL, credentialFormatLDPVC:
		metadata["credential_definition"] = map[string]interface{}{
			"@context": credentialContexts(c),
			"type":     credentialTypes(c),
		}
	}
	return metadata
}

// w3cBindingMethods is cryptographic_binding_methods_supported for the VC Data
// Model 1.1 configurations. Their credentials name the holder with a DID in
// credentialSubject.id, so the binding method is a DID. OID4VCI 1.0 Section
// 12.2.4: "When the Cryptographic Key Binding method is a DID, valid values
// are a did: prefix followed by a method-name using a syntax as defined in
// Section 3.1 of [DID-Core], but without a : and method-specific-id." Both
// methods resolve from the DID alone, so the Issuer fetches nothing to verify
// a proof.
func w3cBindingMethods() []string {
	return []string{"did:jwk", "did:key"}
}

func defaultCredentialConfigurationRegistry() map[string]credentialConfiguration {
	registry := map[string]credentialConfiguration{
		"UniversityDegreeCredentialSDJWT": {
			ID:                          "UniversityDegreeCredentialSDJWT",
			Format:                      credentialFormatDCSdJWT,
			Scope:                       universityDegreeScope,
			VCT:                         universityDegreeVCT,
			CredentialTypes:             []string{"VerifiableCredential", "UniversityDegreeCredential"},
			BindingMethodsSupported:     []string{"jwk"},
			ProofSigningAlgsSupported:   []string{"ES256", "RS256"},
			CredentialSigningAlgs:       []interface{}{"ES256"},
			SupportedDisplayName:        "University Degree (SD-JWT VC)",
			SupportsSelectiveDisclosure: true,
		},
		"UniversityDegreeCredentialSDJWTHAIP": {
			ID:                          "UniversityDegreeCredentialSDJWTHAIP",
			HAIP:                        true,
			Format:                      credentialFormatDCSdJWT,
			Scope:                       "vc:university_degree_haip",
			VCT:                         universityDegreeVCT,
			CredentialTypes:             []string{"VerifiableCredential", "UniversityDegreeCredential"},
			BindingMethodsSupported:     []string{"jwk"},
			ProofSigningAlgsSupported:   []string{"ES256"},
			CredentialSigningAlgs:       []interface{}{"ES256"},
			SupportedDisplayName:        "University Degree (SD-JWT VC, HAIP)",
			SupportsSelectiveDisclosure: true,
			ReferencesStatusList:        true,
			RequireKeyAttestation:       true,
		},
		"UniversityDegreeCredentialJWT": {
			ID:                        "UniversityDegreeCredentialJWT",
			Format:                    credentialFormatJWTVCJSON,
			Scope:                     universityDegreeScope,
			CredentialTypes:           []string{"VerifiableCredential", "UniversityDegreeCredential"},
			BindingMethodsSupported:   w3cBindingMethods(),
			ProofSigningAlgsSupported: []string{"ES256", "RS256"},
			CredentialSigningAlgs:     []interface{}{"RS256"},
			SupportedDisplayName:      "University Degree (JWT VC JSON)",
		},
		"UniversityDegreeCredentialJWTLD": {
			ID:                        "UniversityDegreeCredentialJWTLD",
			Format:                    credentialFormatJWTVCJSONL,
			Scope:                     universityDegreeScope,
			CredentialTypes:           []string{"VerifiableCredential", "UniversityDegreeCredential"},
			Contexts:                  []string{"https://www.w3.org/2018/credentials/v1", vc.UniversityDegreeContextV1},
			BindingMethodsSupported:   w3cBindingMethods(),
			ProofSigningAlgsSupported: []string{"ES256", "RS256"},
			CredentialSigningAlgs:     []interface{}{"RS256"},
			SupportedDisplayName:      "University Degree (JWT VC JSON-LD)",
		},
		"UniversityDegreeCredentialLDP": {
			ID:              "UniversityDegreeCredentialLDP",
			Format:          credentialFormatLDPVC,
			Scope:           universityDegreeScope,
			CredentialTypes: []string{"VerifiableCredential", "UniversityDegreeCredential"},
			// OID4VCI 1.0 Appendix A.1.2.1: "The @context value in the
			// credential_definition object can be used by the Wallet to check
			// whether it supports a certain VC or not." The Data Integrity
			// context is listed because the issued credential carries it: it
			// defines the proof, which the 2018 credentials context does not.
			Contexts:                  []string{"https://www.w3.org/2018/credentials/v1", vc.UniversityDegreeContextV1, vc.DataIntegrityContextV2},
			BindingMethodsSupported:   w3cBindingMethods(),
			ProofSigningAlgsSupported: []string{"ES256"},
			// No credential_signing_alg_values_supported: OID4VCI 1.0 Appendix
			// A.1.2.2 says its values "SHOULD be one of those signature suite
			// identifiers defined in [LD_Suite_Registry]", and that registry
			// has no identifier for the ecdsa-rdfc-2019 cryptosuite this
			// issuer signs with. The parameter is OPTIONAL (Section 12.2.4).
			SupportedDisplayName: "University Degree (Data Integrity)",
		},
		// mso_mdoc mobile driving licence (ISO/IEC 18013-5). The device key is
		// bound from the proof as a COSE_Key; IssuerAuth is signed with ES256 by
		// the document signer. OID4VCI 1.0 Appendix A.2 defines the mso_mdoc
		// configuration parameters: format, doctype, and claims by [namespace,
		// element] path.
		"MobileDrivingLicenceMsoMdoc": {
			ID:                        "MobileDrivingLicenceMsoMdoc",
			Format:                    credentialFormatMsoMdoc,
			Scope:                     "vc:mdl",
			Doctype:                   mdlDoctype,
			BindingMethodsSupported:   []string{"cose_key"},
			ProofSigningAlgsSupported: []string{"ES256"},
			CredentialSigningAlgs:     []interface{}{-7},
			SupportedDisplayName:      "Mobile Driving Licence (ISO/IEC 18013-5 mso_mdoc)",
			Claims: []claimDescription{
				{Path: []string{mdlNamespace, "family_name"}, Mandatory: true},
				{Path: []string{mdlNamespace, "given_name"}, Mandatory: true},
				{Path: []string{mdlNamespace, "birth_date"}, Mandatory: true},
				{Path: []string{mdlNamespace, "issue_date"}, Mandatory: true},
				{Path: []string{mdlNamespace, "expiry_date"}, Mandatory: true},
				{Path: []string{mdlNamespace, "issuing_country"}, Mandatory: true},
				{Path: []string{mdlNamespace, "issuing_authority"}, Mandatory: true},
				{Path: []string{mdlNamespace, "document_number"}, Mandatory: true},
				{Path: []string{mdlNamespace, "portrait"}, Mandatory: true},
				{Path: []string{mdlNamespace, "un_distinguishing_sign"}, Mandatory: true},
				{Path: []string{mdlNamespace, "driving_privileges"}, Mandatory: true},
				{Path: []string{mdlNamespace, "age_over_21"}},
			},
		},
		// HAIP-flavoured mDL configuration: identical credential content to
		// MobileDrivingLicenceMsoMdoc, but requires OID4VCI 1.0 Appendix D key
		// attestation in the jwt proof (key_attestation.go), matching the
		// non-normative key_storage/user_authentication example the spec itself
		// gives (Appendix D.1/D.2). Kept as a separate id, rather than toggling
		// the default configuration, so the already-passing unattested Final
		// plan is unaffected.
		"MobileDrivingLicenceMsoMdocHAIP": {
			ID:                        "MobileDrivingLicenceMsoMdocHAIP",
			HAIP:                      true,
			Format:                    credentialFormatMsoMdoc,
			Scope:                     "vc:mdl",
			Doctype:                   mdlDoctype,
			BindingMethodsSupported:   []string{"cose_key"},
			ProofSigningAlgsSupported: []string{"ES256"},
			CredentialSigningAlgs:     []interface{}{-7},
			SupportedDisplayName:      "Mobile Driving Licence (ISO/IEC 18013-5 mso_mdoc, HAIP key-attested)",
			// A valid key attestation is required, at no particular
			// attack-potential level: key_attestations_required is published
			// empty, "indicating a key attestation is needed without additional
			// constraints" (OID4VCI 1.0 Section 12.2.4). HAIP 1.0 sets no level,
			// and the hosted wallet is software, so demanding iso_18045_moderate
			// could only be met by claiming a level it cannot prove (OID4VCI 1.0
			// Appendix D.2; registry requirement CW-101).
			RequireKeyAttestation: true,
			Claims: []claimDescription{
				{Path: []string{mdlNamespace, "family_name"}, Mandatory: true},
				{Path: []string{mdlNamespace, "given_name"}, Mandatory: true},
				{Path: []string{mdlNamespace, "birth_date"}, Mandatory: true},
				{Path: []string{mdlNamespace, "issue_date"}, Mandatory: true},
				{Path: []string{mdlNamespace, "expiry_date"}, Mandatory: true},
				{Path: []string{mdlNamespace, "issuing_country"}, Mandatory: true},
				{Path: []string{mdlNamespace, "issuing_authority"}, Mandatory: true},
				{Path: []string{mdlNamespace, "document_number"}, Mandatory: true},
				{Path: []string{mdlNamespace, "portrait"}, Mandatory: true},
				{Path: []string{mdlNamespace, "un_distinguishing_sign"}, Mandatory: true},
				{Path: []string{mdlNamespace, "driving_privileges"}, Mandatory: true},
				{Path: []string{mdlNamespace, "age_over_21"}},
			},
		},
	}

	// Backward-compatible alias used by older clients and tests.
	registry["UniversityDegreeCredential"] = registry["UniversityDegreeCredentialSDJWT"]
	return registry
}

func credentialConfigurationsSupportedFromRegistry(registry map[string]credentialConfiguration) map[string]map[string]interface{} {
	supported := make(map[string]map[string]interface{}, len(registry))
	// Every configuration this issuer issues is advertised: an offer's
	// credential_configuration_ids "each identify one of the keys in the
	// name/value pairs stored in the credential_configurations_supported
	// Credential Issuer metadata" (OID4VCI 1.0 Section 4.1.1).
	for id, configuration := range registry {
		supported[id] = configuration.toMetadataObject()
	}
	return supported
}

func normalizeCredentialConfigurationIDs(rawIDs []string, registry map[string]credentialConfiguration) []string {
	seen := make(map[string]struct{}, len(rawIDs))
	normalized := make([]string, 0, len(rawIDs))
	for _, rawID := range rawIDs {
		configurationID := strings.TrimSpace(rawID)
		if configurationID == "" {
			continue
		}
		if _, exists := seen[configurationID]; exists {
			continue
		}
		if _, supported := registry[configurationID]; !supported {
			continue
		}
		seen[configurationID] = struct{}{}
		normalized = append(normalized, configurationID)
	}
	if len(normalized) == 0 {
		normalized = append(normalized, defaultCredentialConfigurationID)
	}
	return normalized
}
