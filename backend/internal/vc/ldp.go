package vc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/piprate/json-gold/ld"
)

const (
	vcContextV1              = "https://www.w3.org/2018/credentials/v1"
	didContextV1             = "https://www.w3.org/ns/did/v1"
	dataIntegrityContextV2   = "https://w3id.org/security/data-integrity/v2"
	ed25519Signature2020V1   = "https://w3id.org/security/suites/ed25519-2020/v1"
	dataIntegrityType        = "DataIntegrityProof"
	cryptosuiteEcdsaRDFC2019 = "ecdsa-rdfc-2019"
	cryptosuiteEdDSARDFC2022 = "eddsa-rdfc-2022"
	legacyEd25519ProofType   = "Ed25519Signature2020"
)

type ldpProofSuite struct {
	ProofType       string
	Cryptosuite     string
	RequiredContext string
	RequiredKeyType string
	Curve           string
}

type resolvedVerificationKey struct {
	PublicKey interface{}
	PublicJWK *intcrypto.JWK
	Curve     string
}

// verificationRelationshipsLDP are the verification relationships a controlled
// identifier document can express (Controlled Identifiers v1.0 Section 2.3).
var verificationRelationshipsLDP = []string{
	"authentication",
	"assertionMethod",
	"keyAgreement",
	"capabilityInvocation",
	"capabilityDelegation",
}

var embeddedJSONLDContextsLDP = map[string]interface{}{
	vcContextV1: mustUnmarshalJSONLDP(`{
  "@context": {
    "@version": 1.1,
    "@protected": true,
    "id": "@id",
    "type": "@type",
    "VerifiableCredential": {
      "@id": "https://www.w3.org/2018/credentials#VerifiableCredential",
      "@context": {
        "@version": 1.1,
        "@protected": true,
        "id": "@id",
        "type": "@type",
        "cred": "https://www.w3.org/2018/credentials#",
        "sec": "https://w3id.org/security#",
        "xsd": "http://www.w3.org/2001/XMLSchema#",
        "credentialStatus": {"@id": "cred:credentialStatus", "@type": "@id"},
        "credentialSubject": {"@id": "cred:credentialSubject", "@type": "@id"},
        "evidence": {"@id": "cred:evidence", "@type": "@id"},
        "expirationDate": {"@id": "cred:expirationDate", "@type": "xsd:dateTime"},
        "holder": {"@id": "cred:holder", "@type": "@id"},
        "issued": {"@id": "cred:issued", "@type": "xsd:dateTime"},
        "issuer": {"@id": "cred:issuer", "@type": "@id"},
        "issuanceDate": {"@id": "cred:issuanceDate", "@type": "xsd:dateTime"},
        "proof": {"@id": "sec:proof", "@type": "@id", "@container": "@graph"},
        "termsOfUse": {"@id": "cred:termsOfUse", "@type": "@id"},
        "validFrom": {"@id": "cred:validFrom", "@type": "xsd:dateTime"},
        "validUntil": {"@id": "cred:validUntil", "@type": "xsd:dateTime"}
      }
    },
    "VerifiablePresentation": {
      "@id": "https://www.w3.org/2018/credentials#VerifiablePresentation",
      "@context": {
        "@version": 1.1,
        "@protected": true,
        "id": "@id",
        "type": "@type",
        "cred": "https://www.w3.org/2018/credentials#",
        "sec": "https://w3id.org/security#",
        "holder": {"@id": "cred:holder", "@type": "@id"},
        "proof": {"@id": "sec:proof", "@type": "@id", "@container": "@graph"},
        "verifiableCredential": {"@id": "cred:verifiableCredential", "@type": "@id", "@container": "@graph"}
      }
    },
    "proof": {"@id": "https://w3id.org/security#proof", "@type": "@id", "@container": "@graph"}
  }
}`),
	dataIntegrityContextV2: mustUnmarshalJSONLDP(`{
  "@context": {
    "id": "@id",
    "type": "@type",
    "@protected": true,
    "proof": {
      "@id": "https://w3id.org/security#proof",
      "@type": "@id",
      "@container": "@graph"
    },
    "DataIntegrityProof": {
      "@id": "https://w3id.org/security#DataIntegrityProof",
      "@context": {
        "@protected": true,
        "id": "@id",
        "type": "@type",
        "challenge": "https://w3id.org/security#challenge",
        "created": {
          "@id": "http://purl.org/dc/terms/created",
          "@type": "http://www.w3.org/2001/XMLSchema#dateTime"
        },
        "domain": "https://w3id.org/security#domain",
        "expires": {
          "@id": "https://w3id.org/security#expiration",
          "@type": "http://www.w3.org/2001/XMLSchema#dateTime"
        },
        "nonce": "https://w3id.org/security#nonce",
        "proofPurpose": {
          "@id": "https://w3id.org/security#proofPurpose",
          "@type": "@vocab",
          "@context": {
            "@protected": true,
            "id": "@id",
            "type": "@type",
            "assertionMethod": {
              "@id": "https://w3id.org/security#assertionMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "authentication": {
              "@id": "https://w3id.org/security#authenticationMethod",
              "@type": "@id",
              "@container": "@set"
            }
          }
        },
        "cryptosuite": {
          "@id": "https://w3id.org/security#cryptosuite",
          "@type": "https://w3id.org/security#cryptosuiteString"
        },
        "proofValue": {
          "@id": "https://w3id.org/security#proofValue",
          "@type": "https://w3id.org/security#multibase"
        },
        "verificationMethod": {
          "@id": "https://w3id.org/security#verificationMethod",
          "@type": "@id"
        }
      }
    }
  }
}`),
	ed25519Signature2020V1: mustUnmarshalJSONLDP(`{
  "@context": {
    "id": "@id",
    "type": "@type",
    "@protected": true,
    "proof": {
      "@id": "https://w3id.org/security#proof",
      "@type": "@id",
      "@container": "@graph"
    },
    "Ed25519VerificationKey2020": {
      "@id": "https://w3id.org/security#Ed25519VerificationKey2020",
      "@context": {
        "@protected": true,
        "id": "@id",
        "type": "@type",
        "controller": {
          "@id": "https://w3id.org/security#controller",
          "@type": "@id"
        },
        "publicKeyMultibase": {
          "@id": "https://w3id.org/security#publicKeyMultibase",
          "@type": "https://w3id.org/security#multibase"
        }
      }
    },
    "Ed25519Signature2020": {
      "@id": "https://w3id.org/security#Ed25519Signature2020",
      "@context": {
        "@protected": true,
        "id": "@id",
        "type": "@type",
        "challenge": "https://w3id.org/security#challenge",
        "created": {
          "@id": "http://purl.org/dc/terms/created",
          "@type": "http://www.w3.org/2001/XMLSchema#dateTime"
        },
        "domain": "https://w3id.org/security#domain",
        "expires": {
          "@id": "https://w3id.org/security#expiration",
          "@type": "http://www.w3.org/2001/XMLSchema#dateTime"
        },
        "nonce": "https://w3id.org/security#nonce",
        "proofPurpose": {
          "@id": "https://w3id.org/security#proofPurpose",
          "@type": "@vocab",
          "@context": {
            "@protected": true,
            "id": "@id",
            "type": "@type",
            "assertionMethod": {
              "@id": "https://w3id.org/security#assertionMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "authentication": {
              "@id": "https://w3id.org/security#authenticationMethod",
              "@type": "@id",
              "@container": "@set"
            }
          }
        },
        "proofValue": {
          "@id": "https://w3id.org/security#proofValue",
          "@type": "https://w3id.org/security#multibase"
        },
        "verificationMethod": {
          "@id": "https://w3id.org/security#verificationMethod",
          "@type": "@id"
        }
      }
    }
  }
}`),
}

// SecureDataIntegrityDocument signs a JSON-LD document and returns the secured copy.
func SecureDataIntegrityDocument(
	unsecuredDocument map[string]interface{},
	proofOptions map[string]interface{},
	publicJWK intcrypto.JWK,
	signer func(data []byte) ([]byte, error),
) (map[string]interface{}, error) {
	if len(unsecuredDocument) == 0 {
		return nil, fmt.Errorf("unsecured document is required")
	}
	if len(proofOptions) == 0 {
		return nil, fmt.Errorf("proof options are required")
	}
	if signer == nil {
		return nil, fmt.Errorf("proof signer is required")
	}

	suite, err := proofSuiteFromOptions(proofOptions, publicJWK)
	if err != nil {
		return nil, err
	}

	document := cloneJSONMapLDP(unsecuredDocument)
	delete(document, "proof")
	document["@context"] = mergeJSONLDContexts(document["@context"], suite.RequiredContext)

	proof := cloneJSONMapLDP(proofOptions)
	proof["type"] = suite.ProofType
	if strings.TrimSpace(suite.Cryptosuite) != "" {
		proof["cryptosuite"] = suite.Cryptosuite
	} else {
		delete(proof, "cryptosuite")
	}
	if err := validateProofMetadataLDP(proof, ""); err != nil {
		return nil, err
	}
	proof["@context"] = cloneJSONValueLDP(document["@context"])

	transformedDocument, err := canonicalizeJSONLDDocument(document, nil)
	if err != nil {
		return nil, fmt.Errorf("canonicalize unsecured document: %w", err)
	}
	canonicalProofConfig, err := canonicalizeJSONLDDocument(proof, nil)
	if err != nil {
		return nil, fmt.Errorf("canonicalize proof configuration: %w", err)
	}

	hashData, err := ldpHashData(suite, transformedDocument, canonicalProofConfig, curveForJWK(publicJWK))
	if err != nil {
		return nil, err
	}
	proofBytes, err := signer(hashData)
	if err != nil {
		return nil, err
	}
	proof["proofValue"] = multibaseBase58EncodeLDP(proofBytes)
	delete(proof, "@context")

	securedDocument := cloneJSONMapLDP(document)
	securedDocument["proof"] = proof
	return securedDocument, nil
}

// VerifyDataIntegrityDocument verifies a credential's Data Integrity proof
// under issuerKeys, the keys the caller holds for the credential's issuer. It
// never takes a key from the credential itself: a signature that verifies
// under a key the proof leads to says nothing about who signed it. A caller
// that trusts an issuer by its identifier gets that issuer's keys from
// RetrieveDataIntegrityIssuerKeys first.
func VerifyDataIntegrityDocument(
	securedDocument map[string]interface{},
	issuerKeys []intcrypto.JWK,
	httpClient *http.Client,
) error {
	verificationKeys := make([]resolvedVerificationKey, 0, len(issuerKeys))
	for _, issuerKey := range issuerKeys {
		resolved, err := resolvedVerificationKeyFromJWK(issuerKey)
		if err != nil {
			continue
		}
		verificationKeys = append(verificationKeys, resolved)
	}
	if len(verificationKeys) == 0 {
		return fmt.Errorf("issuer keys are required")
	}
	return verifyDataIntegrityDocument(securedDocument, httpClient, "assertionMethod", func(map[string]interface{}) ([]resolvedVerificationKey, error) {
		return verificationKeys, nil
	})
}

// VerifyDataIntegrityPresentation verifies a presentation's Data Integrity
// proof under the key of the verification method the proof names, retrieved
// for the authentication relationship. The proof is the holder's own; the
// caller decides whether that holder is the one a credential is bound to.
func VerifyDataIntegrityPresentation(
	securedDocument map[string]interface{},
	httpClient *http.Client,
) error {
	return verifyDataIntegrityDocument(securedDocument, httpClient, "authentication", func(proof map[string]interface{}) ([]resolvedVerificationKey, error) {
		resolved, err := retrieveVerificationMethod(asString(proof["verificationMethod"]), "authentication", httpClient)
		if err != nil {
			return nil, err
		}
		return []resolvedVerificationKey{resolved}, nil
	})
}

// RetrieveDataIntegrityIssuerKeys returns the public keys of the verification
// methods a Data Integrity credential's proofs name, for a caller that trusts
// the credential's issuer by its identifier. A method counts only when its
// controller is the issuer, the association VC Data Integrity 1.0 Section 2.6
// describes. Controlled Identifiers v1.0 Section 3.3 requires a retrieved
// method's controller to be the URL of the document it was retrieved from,
// which is the method identifier without its fragment, so the issuer is
// compared with that URL before anything is dereferenced.
func RetrieveDataIntegrityIssuerKeys(securedDocument map[string]interface{}, httpClient *http.Client) ([]intcrypto.JWK, error) {
	issuer := jsonLDCredentialIssuer(securedDocument["issuer"])
	if issuer == "" {
		return nil, fmt.Errorf("secured credential names no issuer")
	}
	proofs, err := proofObjectsFromValue(securedDocument["proof"])
	if err != nil {
		return nil, err
	}
	var issuerKeys []intcrypto.JWK
	lastErr := fmt.Errorf("secured document is missing proof")
	for _, proof := range proofs {
		vmIdentifier, _ := proof["verificationMethod"].(string)
		vmIdentifier = strings.TrimSpace(vmIdentifier)
		if controller, _, _ := strings.Cut(vmIdentifier, "#"); vmIdentifier == "" || controller != issuer {
			lastErr = fmt.Errorf("proof verificationMethod %q is not controlled by issuer %q", vmIdentifier, issuer)
			continue
		}
		resolved, err := retrieveVerificationMethod(vmIdentifier, "assertionMethod", httpClient)
		if err != nil {
			lastErr = err
			continue
		}
		if resolved.PublicJWK != nil {
			issuerKeys = append(issuerKeys, *resolved.PublicJWK)
		}
	}
	if len(issuerKeys) == 0 {
		return nil, lastErr
	}
	return issuerKeys, nil
}

// verifyDataIntegrityDocument verifies a Data Integrity proof under the keys
// verificationKeys returns for it.
func verifyDataIntegrityDocument(
	securedDocument map[string]interface{},
	httpClient *http.Client,
	expectedProofPurpose string,
	verificationKeys func(proof map[string]interface{}) ([]resolvedVerificationKey, error),
) error {
	if len(securedDocument) == 0 {
		return fmt.Errorf("secured document is required")
	}

	proofs, err := proofObjectsFromValue(securedDocument["proof"])
	if err != nil {
		return err
	}
	if len(proofs) == 0 {
		return fmt.Errorf("secured document is missing proof")
	}

	unsecuredDocument := cloneJSONMapLDP(securedDocument)
	delete(unsecuredDocument, "proof")
	var lastErr error

	for _, originalProof := range proofs {
		suite, err := proofSuiteFromMap(originalProof)
		if err != nil {
			lastErr = err
			continue
		}
		if err := validateProofMetadataLDP(originalProof, expectedProofPurpose); err != nil {
			lastErr = err
			continue
		}
		proofValue := strings.TrimSpace(asString(originalProof["proofValue"]))
		if proofValue == "" {
			lastErr = fmt.Errorf("data integrity proof is missing proofValue")
			continue
		}
		proofBytes, err := multibaseBase58DecodeLDP(proofValue)
		if err != nil {
			lastErr = err
			continue
		}

		proofConfig := cloneJSONMapLDP(originalProof)
		delete(proofConfig, "proofValue")
		proofConfig["@context"] = cloneJSONValueLDP(unsecuredDocument["@context"])

		transformedDocument, err := canonicalizeJSONLDDocument(unsecuredDocument, httpClient)
		if err != nil {
			lastErr = fmt.Errorf("canonicalize unsecured document: %w", err)
			continue
		}
		canonicalProofConfig, err := canonicalizeJSONLDDocument(proofConfig, httpClient)
		if err != nil {
			lastErr = fmt.Errorf("canonicalize proof configuration: %w", err)
			continue
		}

		candidates, err := verificationKeys(originalProof)
		if err != nil {
			lastErr = err
			continue
		}
		if len(candidates) == 0 {
			lastErr = fmt.Errorf("no verification keys are available for proof")
			continue
		}

		for _, candidate := range candidates {
			if !isVerificationKeyCompatible(suite, candidate) {
				continue
			}
			hashData, err := ldpHashData(suite, transformedDocument, canonicalProofConfig, candidate.Curve)
			if err != nil {
				lastErr = err
				continue
			}
			if err := verifyDataIntegritySignature(suite, hashData, proofBytes, candidate.PublicKey); err == nil {
				return nil
			} else {
				lastErr = err
			}
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("document does not contain a supported data integrity proof")
	}
	return lastErr
}

func buildDataIntegrityPresentation(parsed *ParsedCredential, input PresentationBuildInput) (*PresentationBuildResult, error) {
	if parsed == nil {
		return nil, fmt.Errorf("parsed credential is required")
	}
	if input.ProofSigner == nil {
		return nil, fmt.Errorf("presentation proof signer is required")
	}
	holder := strings.TrimSpace(input.Holder)
	if holder == "" {
		return nil, fmt.Errorf("presentation holder is required")
	}

	var credentialDocument map[string]interface{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(parsed.Original)), &credentialDocument); err != nil {
		return nil, fmt.Errorf("decode ldp_vc credential: %w", err)
	}

	suite, err := proofSuiteForJWK(input.HolderPublicJWK)
	if err != nil {
		return nil, err
	}
	verificationMethod := strings.TrimSpace(input.HolderVerificationMethod)
	if verificationMethod == "" {
		verificationMethod = DefaultVerificationMethodID(holder)
	}
	if verificationMethod == "" {
		return nil, fmt.Errorf("holder verification method is required for ldp_vc presentation")
	}

	vpDocument := map[string]interface{}{
		"@context":             mergeJSONLDContexts(credentialDocument["@context"], vcContextV1),
		"type":                 []interface{}{"VerifiablePresentation"},
		"holder":               holder,
		"verifiableCredential": []interface{}{credentialDocument},
	}
	proof := map[string]interface{}{
		"type":               suite.ProofType,
		"created":            time.Now().UTC().Format(time.RFC3339),
		"verificationMethod": verificationMethod,
		"proofPurpose":       "authentication",
	}
	if strings.TrimSpace(suite.Cryptosuite) != "" {
		proof["cryptosuite"] = suite.Cryptosuite
	}
	if audience := strings.TrimSpace(input.Audience); audience != "" {
		proof["domain"] = audience
	}
	if nonce := strings.TrimSpace(input.Nonce); nonce != "" {
		proof["challenge"] = nonce
	}

	securedPresentation, err := SecureDataIntegrityDocument(vpDocument, proof, input.HolderPublicJWK, input.ProofSigner)
	if err != nil {
		return nil, err
	}
	serialized, err := json.Marshal(securedPresentation)
	if err != nil {
		return nil, fmt.Errorf("marshal ldp_vp: %w", err)
	}
	return &PresentationBuildResult{
		VPToken:          string(serialized),
		CredentialFormat: parsed.Format,
	}, nil
}

func validateDataIntegrityCredential(parsed *ParsedCredential, input CredentialValidationInput) error {
	if parsed == nil {
		return fmt.Errorf("parsed credential is required")
	}
	var securedDocument map[string]interface{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(parsed.Original)), &securedDocument); err != nil {
		return fmt.Errorf("decode ldp_vc credential: %w", err)
	}
	return VerifyDataIntegrityDocument(securedDocument, input.IssuerKeys, input.HTTPClient)
}

// DefaultVerificationMethodID returns the default verification method fragment for a DID.
func DefaultVerificationMethodID(did string) string {
	normalized := strings.TrimSpace(did)
	switch {
	case strings.HasPrefix(normalized, "did:key:"):
		return normalized + "#" + strings.TrimPrefix(normalized, "did:key:")
	case strings.HasPrefix(normalized, "did:jwk:"):
		return normalized + "#0"
	case strings.HasPrefix(normalized, "did:web:"):
		return normalized + "#keys-1"
	case normalized != "":
		return normalized + "#keys-1"
	default:
		return ""
	}
}

func jsonLDCredentialIssuer(raw interface{}) string {
	switch typed := raw.(type) {
	case string:
		return strings.TrimSpace(typed)
	case map[string]interface{}:
		return strings.TrimSpace(asString(typed["id"]))
	default:
		return ""
	}
}

func proofSuiteForJWK(jwk intcrypto.JWK) (ldpProofSuite, error) {
	switch strings.TrimSpace(jwk.Kty) {
	case "OKP":
		if strings.TrimSpace(jwk.Crv) != "Ed25519" {
			return ldpProofSuite{}, fmt.Errorf("unsupported OKP curve %q for ldp_vc proofs", jwk.Crv)
		}
		return ldpProofSuite{
			ProofType:       dataIntegrityType,
			Cryptosuite:     cryptosuiteEdDSARDFC2022,
			RequiredContext: dataIntegrityContextV2,
			RequiredKeyType: "OKP",
			Curve:           "Ed25519",
		}, nil
	case "EC":
		switch strings.TrimSpace(jwk.Crv) {
		case "P-256", "P-384":
			return ldpProofSuite{
				ProofType:       dataIntegrityType,
				Cryptosuite:     cryptosuiteEcdsaRDFC2019,
				RequiredContext: dataIntegrityContextV2,
				RequiredKeyType: "EC",
				Curve:           strings.TrimSpace(jwk.Crv),
			}, nil
		default:
			return ldpProofSuite{}, fmt.Errorf("unsupported EC curve %q for ldp_vc proofs", jwk.Crv)
		}
	default:
		return ldpProofSuite{}, fmt.Errorf("wallet key type %q cannot build ldp_vc proofs", jwk.Kty)
	}
}

func proofSuiteFromOptions(proofOptions map[string]interface{}, publicJWK intcrypto.JWK) (ldpProofSuite, error) {
	if len(proofOptions) == 0 {
		return proofSuiteForJWK(publicJWK)
	}
	if strings.TrimSpace(asString(proofOptions["type"])) == "" {
		suite, err := proofSuiteForJWK(publicJWK)
		if err != nil {
			return ldpProofSuite{}, err
		}
		return suite, nil
	}
	return proofSuiteFromMap(proofOptions)
}

func proofSuiteFromMap(proof map[string]interface{}) (ldpProofSuite, error) {
	proofType := strings.TrimSpace(asString(proof["type"]))
	cryptosuite := strings.TrimSpace(asString(proof["cryptosuite"]))
	switch {
	case proofType == legacyEd25519ProofType:
		return ldpProofSuite{
			ProofType:       legacyEd25519ProofType,
			RequiredContext: ed25519Signature2020V1,
			RequiredKeyType: "OKP",
			Curve:           "Ed25519",
		}, nil
	case proofType == dataIntegrityType && cryptosuite == cryptosuiteEcdsaRDFC2019:
		return ldpProofSuite{
			ProofType:       dataIntegrityType,
			Cryptosuite:     cryptosuiteEcdsaRDFC2019,
			RequiredContext: dataIntegrityContextV2,
			RequiredKeyType: "EC",
		}, nil
	case proofType == dataIntegrityType && cryptosuite == cryptosuiteEdDSARDFC2022:
		return ldpProofSuite{
			ProofType:       dataIntegrityType,
			Cryptosuite:     cryptosuiteEdDSARDFC2022,
			RequiredContext: dataIntegrityContextV2,
			RequiredKeyType: "OKP",
			Curve:           "Ed25519",
		}, nil
	default:
		return ldpProofSuite{}, fmt.Errorf("unsupported ldp_vc proof type %q cryptosuite %q", proofType, cryptosuite)
	}
}

func validateProofMetadataLDP(proof map[string]interface{}, expectedProofPurpose string) error {
	if len(proof) == 0 {
		return fmt.Errorf("ldp_vc proof is required")
	}
	if created := strings.TrimSpace(asString(proof["created"])); created != "" {
		if _, err := time.Parse(time.RFC3339, created); err != nil {
			return fmt.Errorf("ldp_vc proof created is invalid: %w", err)
		}
	}
	proofPurpose := strings.TrimSpace(asString(proof["proofPurpose"]))
	if proofPurpose == "" {
		return fmt.Errorf("ldp_vc proof is missing proofPurpose")
	}
	if strings.TrimSpace(expectedProofPurpose) != "" && proofPurpose != strings.TrimSpace(expectedProofPurpose) {
		return fmt.Errorf("ldp_vc proofPurpose must be %s", strings.TrimSpace(expectedProofPurpose))
	}
	// VC Data Integrity 1.0 Section 2.1: "If included, the value MUST be a
	// string that maps to a [URL]." Every cryptosuite here reaches its key
	// through it, so it is required.
	verificationMethod, ok := proof["verificationMethod"].(string)
	if !ok || strings.TrimSpace(verificationMethod) == "" {
		return fmt.Errorf("ldp_vc proof verificationMethod must be a URL string")
	}
	return nil
}

func ldpHashData(suite ldpProofSuite, transformedDocument string, canonicalProofConfig string, curve string) ([]byte, error) {
	switch {
	case suite.RequiredKeyType == "OKP" || curve == "Ed25519":
		proofConfigHash := sha256.Sum256([]byte(canonicalProofConfig))
		transformedDocumentHash := sha256.Sum256([]byte(transformedDocument))
		hashData := make([]byte, 0, len(proofConfigHash)+len(transformedDocumentHash))
		hashData = append(hashData, proofConfigHash[:]...)
		hashData = append(hashData, transformedDocumentHash[:]...)
		return hashData, nil
	case curve == "P-256":
		proofConfigHash := sha256.Sum256([]byte(canonicalProofConfig))
		transformedDocumentHash := sha256.Sum256([]byte(transformedDocument))
		hashData := make([]byte, 0, len(proofConfigHash)+len(transformedDocumentHash))
		hashData = append(hashData, proofConfigHash[:]...)
		hashData = append(hashData, transformedDocumentHash[:]...)
		return hashData, nil
	case curve == "P-384":
		proofConfigHash := sha512.Sum384([]byte(canonicalProofConfig))
		transformedDocumentHash := sha512.Sum384([]byte(transformedDocument))
		hashData := make([]byte, 0, len(proofConfigHash)+len(transformedDocumentHash))
		hashData = append(hashData, proofConfigHash[:]...)
		hashData = append(hashData, transformedDocumentHash[:]...)
		return hashData, nil
	default:
		return nil, fmt.Errorf("unsupported proof curve %q", curve)
	}
}

func verifyDataIntegritySignature(suite ldpProofSuite, hashData []byte, proofBytes []byte, publicKey interface{}) error {
	switch suite.RequiredKeyType {
	case "OKP":
		edKey, ok := publicKey.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("proof verification key has type %T, expected ed25519.PublicKey", publicKey)
		}
		if !ed25519.Verify(edKey, hashData, proofBytes) {
			return fmt.Errorf("ed25519 data integrity proof verification failed")
		}
		return nil
	case "EC":
		ecKey, ok := publicKey.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("proof verification key has type %T, expected *ecdsa.PublicKey", publicKey)
		}
		componentSize := 32
		curve := ecKey.Curve
		if curve != nil && curve.Params() != nil {
			componentSize = (curve.Params().BitSize + 7) / 8
		}
		if len(proofBytes) != componentSize*2 {
			return fmt.Errorf("ecdsa proofValue length %d does not match curve size %d", len(proofBytes), componentSize*2)
		}
		r := new(big.Int).SetBytes(proofBytes[:componentSize])
		s := new(big.Int).SetBytes(proofBytes[componentSize:])
		var digest []byte
		switch componentSize {
		case 48:
			d := sha512.Sum384(hashData)
			digest = d[:]
		default:
			d := sha256.Sum256(hashData)
			digest = d[:]
		}
		if !ecdsa.Verify(ecKey, digest, r, s) {
			return fmt.Errorf("ecdsa data integrity proof verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported proof key type %q", suite.RequiredKeyType)
	}
}

func canonicalizeJSONLDDocument(document interface{}, httpClient *http.Client) (string, error) {
	processor := ld.NewJsonLdProcessor()
	options := ld.NewJsonLdOptions("")
	options.Algorithm = ld.AlgorithmURDNA2015
	options.Format = "application/n-quads"
	options.DocumentLoader = newLDPDocumentLoader(httpClient)
	normalized, err := processor.Normalize(document, options)
	if err != nil {
		return "", err
	}
	normalizedString, ok := normalized.(string)
	if !ok {
		return "", fmt.Errorf("json-ld normalization returned %T, expected string", normalized)
	}
	return normalizedString, nil
}

// RetrieveVerificationMethodJWK retrieves the public JWK of a verification
// method for a verification relationship (Controlled Identifiers v1.0 Section
// 3.3).
func RetrieveVerificationMethodJWK(vmIdentifier string, verificationRelationship string, httpClient *http.Client) (intcrypto.JWK, error) {
	resolved, err := retrieveVerificationMethod(vmIdentifier, verificationRelationship, httpClient)
	if err != nil {
		return intcrypto.JWK{}, err
	}
	if resolved.PublicJWK == nil {
		return intcrypto.JWK{}, fmt.Errorf("verificationMethod did not resolve to a public jwk")
	}
	return *resolved.PublicJWK, nil
}

// retrieveVerificationMethod implements Controlled Identifiers v1.0 Section
// 3.3, Retrieve Verification Method. Each error starts with the error type
// that section names for the failed step.
func retrieveVerificationMethod(vmIdentifier string, verificationRelationship string, httpClient *http.Client) (resolvedVerificationKey, error) {
	vmIdentifier = strings.TrimSpace(vmIdentifier)
	if parsed, err := url.Parse(vmIdentifier); err != nil || parsed.Scheme == "" {
		return resolvedVerificationKey{}, fmt.Errorf("INVALID_VERIFICATION_METHOD_URL: verificationMethod %q is not a URL", vmIdentifier)
	}
	controllerDocumentURL, _, _ := strings.Cut(vmIdentifier, "#")
	controllerDocument, err := dereferenceControlledIdentifierDocument(controllerDocumentURL, httpClient)
	if err != nil {
		return resolvedVerificationKey{}, fmt.Errorf("INVALID_CONTROLLED_IDENTIFIER_DOCUMENT: dereference %q: %w", controllerDocumentURL, err)
	}
	// Section 2.1.1: the id of a controlled identifier document is REQUIRED
	// and is a string.
	documentID, hasID := controllerDocument["id"].(string)
	if !hasID || strings.TrimSpace(documentID) == "" {
		return resolvedVerificationKey{}, fmt.Errorf("INVALID_CONTROLLED_IDENTIFIER_DOCUMENT: the document at %q has no id", controllerDocumentURL)
	}
	if documentID = strings.TrimSpace(documentID); documentID != controllerDocumentURL {
		return resolvedVerificationKey{}, fmt.Errorf("INVALID_CONTROLLED_IDENTIFIER_DOCUMENT_ID: document id %q does not match %q", documentID, controllerDocumentURL)
	}

	// The section compares absolute URL values; a document may write a
	// method id or reference relative to itself.
	absolute := func(value interface{}) string {
		reference := strings.TrimSpace(asString(value))
		if strings.HasPrefix(reference, "#") {
			return controllerDocumentURL + reference
		}
		return reference
	}
	var verificationMethod map[string]interface{}
	associated := false
	for _, property := range append([]string{"verificationMethod"}, verificationRelationshipsLDP...) {
		entries, _ := controllerDocument[property].([]interface{})
		for _, entry := range entries {
			switch typed := entry.(type) {
			case map[string]interface{}:
				if absolute(typed["id"]) != vmIdentifier {
					continue
				}
				if verificationMethod == nil {
					verificationMethod = typed
				}
				associated = associated || property == verificationRelationship
			case string:
				if property != "verificationMethod" && absolute(typed) == vmIdentifier {
					associated = associated || property == verificationRelationship
				}
			}
		}
	}
	if verificationMethod == nil {
		return resolvedVerificationKey{}, fmt.Errorf("INVALID_VERIFICATION_METHOD: %q is not in the document at %q", vmIdentifier, controllerDocumentURL)
	}
	if strings.TrimSpace(asString(verificationMethod["type"])) == "" {
		return resolvedVerificationKey{}, fmt.Errorf("INVALID_VERIFICATION_METHOD: %q has no type", vmIdentifier)
	}
	if controller := absolute(verificationMethod["controller"]); controller != controllerDocumentURL {
		return resolvedVerificationKey{}, fmt.Errorf("INVALID_VERIFICATION_METHOD: controller %q of %q is not %q", controller, vmIdentifier, controllerDocumentURL)
	}
	if !associated {
		return resolvedVerificationKey{}, fmt.Errorf("INVALID_RELATIONSHIP_FOR_VERIFICATION_METHOD: %q is not listed under %s in the document at %q", vmIdentifier, verificationRelationship, controllerDocumentURL)
	}
	// Controlled Identifiers v1.0 Section 2.2: revoked is "when the
	// verification method MUST NOT be used", expires is when it "SHOULD cease
	// to be used", and for both "systems depending on the value are expected
	// to not verify any proofs associated with the verification method at or
	// after" that time. Only the document's present state is known here, so
	// Section 5.5.1 applies: the only safe course is the present moment.
	now := time.Now().UTC()
	for property, outcome := range map[string]string{"revoked": "revoked", "expires": "expired"} {
		raw, present := verificationMethod[property]
		if !present {
			continue
		}
		at, err := time.Parse(time.RFC3339, strings.TrimSpace(asString(raw)))
		if err != nil {
			return resolvedVerificationKey{}, fmt.Errorf("INVALID_VERIFICATION_METHOD: %s of %q is not a dateTimeStamp", property, vmIdentifier)
		}
		if !now.Before(at) {
			return resolvedVerificationKey{}, fmt.Errorf("verification method %s: %q %s at %s", outcome, vmIdentifier, outcome, at.Format(time.RFC3339))
		}
	}
	resolved, err := resolvedVerificationKeyFromMethodObject(verificationMethod)
	if err != nil {
		return resolvedVerificationKey{}, fmt.Errorf("INVALID_VERIFICATION_METHOD: %w", err)
	}
	return resolved, nil
}

// dereferenceControlledIdentifierDocument returns the controlled identifier
// document at controllerDocumentURL according to the rules of its URL scheme:
// the document a did:key or did:jwk DID expands to, the did.json of a did:web
// DID, or the JSON document at an HTTP URL.
func dereferenceControlledIdentifierDocument(controllerDocumentURL string, httpClient *http.Client) (map[string]interface{}, error) {
	switch {
	case strings.HasPrefix(controllerDocumentURL, "did:key:"):
		multibaseKey := strings.TrimPrefix(controllerDocumentURL, "did:key:")
		if _, _, err := DecodeMultibaseMulticodecKey(multibaseKey); err != nil {
			return nil, err
		}
		methodID := controllerDocumentURL + "#" + multibaseKey
		return map[string]interface{}{
			"id": controllerDocumentURL,
			"verificationMethod": []interface{}{map[string]interface{}{
				"id":                 methodID,
				"type":               "Multikey",
				"controller":         controllerDocumentURL,
				"publicKeyMultibase": multibaseKey,
			}},
			"authentication":       []interface{}{methodID},
			"assertionMethod":      []interface{}{methodID},
			"capabilityInvocation": []interface{}{methodID},
			"capabilityDelegation": []interface{}{methodID},
		}, nil
	case strings.HasPrefix(controllerDocumentURL, "did:jwk:"):
		jwk, err := decodeDIDJWK(controllerDocumentURL)
		if err != nil {
			return nil, err
		}
		methodID := controllerDocumentURL + "#0"
		document := map[string]interface{}{
			"id": controllerDocumentURL,
			"verificationMethod": []interface{}{map[string]interface{}{
				"id":           methodID,
				"type":         "JsonWebKey2020",
				"controller":   controllerDocumentURL,
				"publicKeyJwk": jwk,
			}},
		}
		// did:jwk: a key with use "sig" is left out of keyAgreement, and a
		// key with use "enc" appears under keyAgreement only.
		for _, relationship := range verificationRelationshipsLDP {
			if relationship == "keyAgreement" && jwk.Use == "sig" {
				continue
			}
			if relationship != "keyAgreement" && jwk.Use == "enc" {
				continue
			}
			document[relationship] = []interface{}{methodID}
		}
		return document, nil
	case strings.HasPrefix(controllerDocumentURL, "did:web:"):
		documentURL, err := didWebDocumentURLForLDP(controllerDocumentURL)
		if err != nil {
			return nil, err
		}
		return fetchJSONDocumentLDP(documentURL, httpClient)
	case strings.HasPrefix(controllerDocumentURL, "http://"), strings.HasPrefix(controllerDocumentURL, "https://"):
		return fetchJSONDocumentLDP(controllerDocumentURL, httpClient)
	default:
		return nil, fmt.Errorf("unsupported verificationMethod URL scheme")
	}
}

func resolvedVerificationKeyFromMethodObject(method map[string]interface{}) (resolvedVerificationKey, error) {
	// Controlled Identifiers v1.0 Section 2.2.1: "A verification method MUST
	// NOT contain multiple verification material properties for the same
	// material."
	if _, hasMultibase := method["publicKeyMultibase"]; hasMultibase && method["publicKeyJwk"] != nil {
		return resolvedVerificationKey{}, fmt.Errorf("verification method carries both publicKeyJwk and publicKeyMultibase")
	}
	if jwkRaw, ok := method["publicKeyJwk"]; ok {
		jwkBytes, err := json.Marshal(jwkRaw)
		if err != nil {
			return resolvedVerificationKey{}, err
		}
		var jwk intcrypto.JWK
		if err := json.Unmarshal(jwkBytes, &jwk); err != nil {
			return resolvedVerificationKey{}, err
		}
		return resolvedVerificationKeyFromJWK(jwk)
	}
	if multibaseRaw := strings.TrimSpace(asString(method["publicKeyMultibase"])); multibaseRaw != "" {
		publicKey, kty, err := DecodeMultibaseMulticodecKey(multibaseRaw)
		if err != nil {
			return resolvedVerificationKey{}, err
		}
		publicJWK, err := jwkFromPublicKeyLDP(publicKey, strings.TrimSpace(asString(method["id"])))
		if err != nil {
			return resolvedVerificationKey{}, err
		}
		return resolvedVerificationKey{
			PublicKey: publicKey,
			PublicJWK: publicJWK,
			Curve:     curveFromPublicKey(publicKey, kty),
		}, nil
	}
	return resolvedVerificationKey{}, fmt.Errorf("verification method is missing publicKeyJwk/publicKeyMultibase")
}

func resolvedVerificationKeyFromJWK(jwk intcrypto.JWK) (resolvedVerificationKey, error) {
	publicKey, err := jwk.ToPublicKey()
	if err != nil {
		return resolvedVerificationKey{}, err
	}
	jwkCopy := jwk
	return resolvedVerificationKey{
		PublicKey: publicKey,
		PublicJWK: &jwkCopy,
		Curve:     curveForJWK(jwk),
	}, nil
}

func isVerificationKeyCompatible(suite ldpProofSuite, candidate resolvedVerificationKey) bool {
	switch suite.RequiredKeyType {
	case "OKP":
		return candidate.Curve == "Ed25519"
	case "EC":
		return candidate.Curve == "P-256" || candidate.Curve == "P-384"
	default:
		return false
	}
}

func proofObjectsFromValue(raw interface{}) ([]map[string]interface{}, error) {
	switch typed := raw.(type) {
	case map[string]interface{}:
		return []map[string]interface{}{typed}, nil
	case []interface{}:
		proofs := make([]map[string]interface{}, 0, len(typed))
		for _, item := range typed {
			proofMap, ok := item.(map[string]interface{})
			if ok {
				proofs = append(proofs, proofMap)
			}
		}
		return proofs, nil
	case nil:
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported proof type %T", raw)
	}
}

func fetchJSONDocumentLDP(documentURL string, httpClient *http.Client) (map[string]interface{}, error) {
	client := httpClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	req, err := http.NewRequest(http.MethodGet, documentURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/did+json, application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("verification method fetch returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func newLDPDocumentLoader(httpClient *http.Client) ld.DocumentLoader {
	loader := ld.NewCachingDocumentLoader(ld.NewDefaultDocumentLoader(httpClient))
	for documentURL, document := range embeddedJSONLDContextsLDP {
		loader.AddDocument(documentURL, cloneJSONValueLDP(document))
	}
	return loader
}

func didWebDocumentURLForLDP(did string) (string, error) {
	normalized := strings.TrimSpace(did)
	if !strings.HasPrefix(normalized, "did:web:") {
		return "", fmt.Errorf("did %q is not did:web", did)
	}
	identifier := strings.TrimPrefix(normalized, "did:web:")
	if identifier == "" {
		return "", fmt.Errorf("did:web identifier is empty")
	}
	segments := strings.Split(identifier, ":")
	host, err := url.PathUnescape(strings.TrimSpace(segments[0]))
	if err != nil {
		return "", err
	}
	if host == "" {
		return "", fmt.Errorf("did:web host is empty")
	}
	if len(segments) == 1 {
		return "https://" + host + "/.well-known/did.json", nil
	}
	pathSegments := make([]string, 0, len(segments)-1)
	for _, rawSegment := range segments[1:] {
		segment, err := url.PathUnescape(strings.TrimSpace(rawSegment))
		if err != nil {
			return "", err
		}
		if segment == "" {
			continue
		}
		pathSegments = append(pathSegments, segment)
	}
	if len(pathSegments) == 0 {
		return "https://" + host + "/.well-known/did.json", nil
	}
	return "https://" + host + "/" + strings.Join(pathSegments, "/") + "/did.json", nil
}

func decodeDIDJWK(did string) (intcrypto.JWK, error) {
	normalized := strings.TrimSpace(did)
	if idx := strings.Index(normalized, "#"); idx >= 0 {
		normalized = normalized[:idx]
	}
	if !strings.HasPrefix(normalized, "did:jwk:") {
		return intcrypto.JWK{}, fmt.Errorf("unsupported did:jwk value %q", did)
	}
	encoded := strings.TrimPrefix(normalized, "did:jwk:")
	rawJWK, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return intcrypto.JWK{}, fmt.Errorf("decode did:jwk: %w", err)
	}
	var jwk intcrypto.JWK
	if err := json.Unmarshal(rawJWK, &jwk); err != nil {
		return intcrypto.JWK{}, fmt.Errorf("unmarshal did:jwk public key: %w", err)
	}
	jwk.D = ""
	return jwk, nil
}

func jwkFromPublicKeyLDP(publicKey interface{}, kid string) (*intcrypto.JWK, error) {
	switch typed := publicKey.(type) {
	case *ecdsa.PublicKey:
		jwk := intcrypto.JWKFromECPublicKey(typed, kid)
		return &jwk, nil
	case ed25519.PublicKey:
		jwk := intcrypto.JWKFromEd25519PublicKey(typed, kid)
		return &jwk, nil
	case *rsa.PublicKey:
		jwk := intcrypto.JWKFromRSAPublicKey(typed, kid)
		return &jwk, nil
	default:
		return nil, fmt.Errorf("unsupported verification key type %T", publicKey)
	}
}

func curveForJWK(jwk intcrypto.JWK) string {
	switch strings.TrimSpace(jwk.Kty) {
	case "OKP":
		if strings.TrimSpace(jwk.Crv) == "Ed25519" {
			return "Ed25519"
		}
	case "EC":
		return strings.TrimSpace(jwk.Crv)
	}
	return ""
}

func curveFromPublicKey(publicKey interface{}, fallbackKTY string) string {
	switch typed := publicKey.(type) {
	case ed25519.PublicKey:
		return "Ed25519"
	case *ecdsa.PublicKey:
		curve := typed.Curve
		if curve != nil && curve.Params() != nil {
			switch curve.Params().BitSize {
			case 256:
				return "P-256"
			case 384:
				return "P-384"
			}
		}
	}
	switch strings.TrimSpace(fallbackKTY) {
	case "OKP":
		return "Ed25519"
	case "EC":
		return "P-256"
	default:
		return ""
	}
}

func mergeJSONLDContexts(existing interface{}, extras ...string) interface{} {
	contexts := make([]interface{}, 0, 4)
	seen := make(map[string]struct{})
	var appendContext func(value interface{})
	appendContext = func(value interface{}) {
		switch typed := value.(type) {
		case nil:
			return
		case string:
			key := strings.TrimSpace(typed)
			if key == "" {
				return
			}
			if _, ok := seen[key]; ok {
				return
			}
			seen[key] = struct{}{}
			contexts = append(contexts, key)
		case []interface{}:
			for _, item := range typed {
				appendContext(item)
			}
		default:
			raw, err := json.Marshal(typed)
			if err != nil {
				return
			}
			key := string(raw)
			if _, ok := seen[key]; ok {
				return
			}
			seen[key] = struct{}{}
			contexts = append(contexts, typed)
		}
	}

	appendContext(existing)
	for _, extra := range extras {
		appendContext(extra)
	}
	return contexts
}

func multibaseBase58EncodeLDP(raw []byte) string {
	return "z" + base58btcEncode(raw)
}

func multibaseBase58DecodeLDP(encoded string) ([]byte, error) {
	normalized := strings.TrimSpace(encoded)
	if !strings.HasPrefix(normalized, "z") {
		return nil, fmt.Errorf("proofValue must be base58-btc multibase")
	}
	return base58btcDecode(strings.TrimPrefix(normalized, "z"))
}

func cloneJSONMapLDP(source map[string]interface{}) map[string]interface{} {
	if len(source) == 0 {
		return map[string]interface{}{}
	}
	cloned := make(map[string]interface{}, len(source))
	for key, value := range source {
		cloned[key] = cloneJSONValueLDP(value)
	}
	return cloned
}

func cloneJSONValueLDP(value interface{}) interface{} {
	if value == nil {
		return nil
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return value
	}
	var cloned interface{}
	if err := json.Unmarshal(raw, &cloned); err != nil {
		return value
	}
	return cloned
}

func asString(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return typed
	case fmt.Stringer:
		return typed.String()
	default:
		return ""
	}
}

func mustUnmarshalJSONLDP(raw string) interface{} {
	var document interface{}
	if err := json.Unmarshal([]byte(raw), &document); err != nil {
		panic(err)
	}
	return document
}
