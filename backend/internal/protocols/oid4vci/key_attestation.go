package oid4vci

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	"github.com/golang-jwt/jwt/v5"
)

// typKeyAttestationJWT is the required typ header value for an OID4VCI 1.0
// Appendix D.1 Key Attestation JWT ("MUST be key-attestation+jwt").
const typKeyAttestationJWT = "key-attestation+jwt"

// keyAttestation is what the Credential Issuer read from a Key Attestation JWT
// (OID4VCI 1.0 Appendix D.1) carried in a jwt proof's key_attestation JOSE
// header (Appendix F.1).
type keyAttestation struct {
	AttestedKeys       []crypto.JWK
	KeyStorage         []string
	UserAuthentication []string
	Nonce              string
	ExpiresAt          time.Time
	// Trusted reports that the x5c chain ends at a configured trust anchor and
	// the signature verifies with the leaf certificate's key. Untrusted says
	// why it is not.
	Trusted   bool
	Untrusted string
}

// initKeyAttestationTrust loads the CA trust anchor used to validate the x5c
// chain on incoming Key Attestation JWTs. Unset by default:
// OID4VCI_KEY_ATTESTATION_TRUST_ANCHOR_PEM opts the issuer into requiring/
// accepting key attestations.
func (p *Plugin) initKeyAttestationTrust() error {
	pool, err := loadTrustAnchorPool("OID4VCI_KEY_ATTESTATION_TRUST_ANCHOR_PEM")
	if err != nil {
		return err
	}
	p.keyAttestationTrustAnchors = pool
	return nil
}

// validateKeyAttestationJWT reads the Key Attestation JWT of a jwt proof's
// key_attestation JOSE header and checks its form (OID4VCI 1.0 Appendix D.1):
// typ, an asymmetric alg, iat, exp, a non-empty attested_keys, and a nonce.
// exp "MUST be present if the attestation is used with the JWT proof type".
// Appendix F.1: "If the Credential Issuer provided a c_nonce, the nonce claim
// in the key attestation MUST be set to a server-provided c_nonce"; this
// Credential Issuer has a Nonce Endpoint, so the claim is required here and
// the caller checks its value against the c_nonce values it issued.
//
// Trust is separate from form. An attestation whose x5c chain ends at a
// configured trust anchor must carry a signature that verifies, and is then
// Trusted. One this Credential Issuer cannot place under a trust anchor comes
// back with Trusted false and the reason: a Credential Configuration with
// key_attestations_required refuses it, and one without treats the keys it
// names as unattested.
func (p *Plugin) validateKeyAttestationJWT(compact string) (*keyAttestation, error) {
	decoded, err := crypto.DecodeTokenWithoutValidation(compact)
	if err != nil {
		return nil, fmt.Errorf("decode failed: %w", err)
	}
	if typ, _ := decoded.Header["typ"].(string); typ != typKeyAttestationJWT {
		return nil, fmt.Errorf("typ header must be %q", typKeyAttestationJWT)
	}
	alg, _ := decoded.Header["alg"].(string)
	if alg == "" || strings.EqualFold(alg, "none") || strings.HasPrefix(strings.ToUpper(alg), "HS") {
		return nil, fmt.Errorf("alg header must name an asymmetric digital signature algorithm")
	}

	attestation := &keyAttestation{}
	claims := jwt.MapClaims(decoded.Payload)
	x5cRaw, hasX5C := decoded.Header["x5c"]
	switch {
	case p.keyAttestationTrustAnchors == nil:
		attestation.Untrusted = "issuer does not trust any key attestation issuer (OID4VCI_KEY_ATTESTATION_TRUST_ANCHOR_PEM is not configured)"
	case !hasX5C:
		attestation.Untrusted = "x5c header is required to establish the key storage component's trust chain"
	default:
		chain, err := crypto.ParseX5CCertificateChain(x5cRaw)
		if err != nil {
			return nil, err
		}
		leaf, err := validateChainAgainstRoots(chain, p.keyAttestationTrustAnchors, time.Now().UTC())
		if err != nil {
			attestation.Untrusted = fmt.Sprintf("key attestation trust chain: %v", err)
			break
		}
		parsed, err := jwt.Parse(compact, func(token *jwt.Token) (interface{}, error) {
			if err := crypto.RejectCriticalHeader(token.Header); err != nil {
				return nil, err
			}
			return leaf.PublicKey, nil
		})
		if err != nil {
			return nil, fmt.Errorf("signature validation failed: %w", err)
		}
		verified, ok := parsed.Claims.(jwt.MapClaims)
		if !parsed.Valid || !ok {
			return nil, fmt.Errorf("signature validation failed")
		}
		claims = verified
		attestation.Trusted = true
	}

	if _, err := numericDateToInt64(claims["iat"]); err != nil {
		return nil, fmt.Errorf("iat claim is required")
	}
	expRaw, exists := claims["exp"]
	if !exists {
		return nil, fmt.Errorf("exp claim is required when the key attestation is used with the jwt proof type (OpenID4VCI 1.0 Appendix D.1)")
	}
	expUnix, err := numericDateToInt64(expRaw)
	if err != nil {
		return nil, fmt.Errorf("exp claim is invalid")
	}
	if time.Now().UTC().Unix() >= expUnix {
		return nil, fmt.Errorf("key attestation is expired")
	}
	attestation.ExpiresAt = time.Unix(expUnix, 0).UTC()
	attestedKeysRaw, ok := claims["attested_keys"].([]interface{})
	if !ok || len(attestedKeysRaw) == 0 {
		return nil, fmt.Errorf("attested_keys claim is required and must be non-empty")
	}
	attestation.AttestedKeys = make([]crypto.JWK, 0, len(attestedKeysRaw))
	for idx, raw := range attestedKeysRaw {
		jwkValue, err := parsePublicJWK(raw, "jwk")
		if err != nil {
			return nil, fmt.Errorf("attested_keys[%d]: %w", idx, err)
		}
		attestation.AttestedKeys = append(attestation.AttestedKeys, jwkValue)
	}
	attestation.Nonce, _ = claims["nonce"].(string)
	if attestation.Nonce == "" {
		return nil, fmt.Errorf("nonce claim is required: the Credential Issuer provides a c_nonce (OpenID4VCI 1.0 Appendix F.1)")
	}
	attestation.KeyStorage = stringSliceClaim(claims["key_storage"])
	attestation.UserAuthentication = stringSliceClaim(claims["user_authentication"])
	return attestation, nil
}

func stringSliceClaim(raw interface{}) []string {
	values, ok := raw.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if s, ok := value.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// keyAttestationNamesProofKey applies OID4VCI 1.0 Appendix D.1 to a key
// attestation carried by a jwt proof: "If used with the jwt proof type, the
// Credential Issuer MUST validate that the JWT used as a proof is signed by a
// key contained in the attestation in the JOSE Header."
func keyAttestationNamesProofKey(attestation *keyAttestation, proofKey crypto.JWK) error {
	proofThumbprint := proofKey.Thumbprint()
	for _, attestedKey := range attestation.AttestedKeys {
		if proofThumbprint != "" && attestedKey.Thumbprint() == proofThumbprint {
			return nil
		}
	}
	return fmt.Errorf("proof key is not among the key attestation's attested_keys")
}

// keyAttestationSatisfiesRequirement checks a key attestation against a
// Credential Configuration's key_attestations_required (OID4VCI 1.0 Section
// 12.2.4, Appendix D.2; registry.go): its issuer is one this Credential Issuer
// trusts, and it asserts a required key_storage and user_authentication level
// where the configuration names any.
func keyAttestationSatisfiesRequirement(attestation *keyAttestation, requiredKeyStorage []string, requiredUserAuth []string) error {
	if !attestation.Trusted {
		return fmt.Errorf("%s", attestation.Untrusted)
	}
	if len(requiredKeyStorage) > 0 && !anyStringMatches(attestation.KeyStorage, requiredKeyStorage) {
		return fmt.Errorf("key attestation key_storage does not satisfy the required level")
	}
	if len(requiredUserAuth) > 0 && !anyStringMatches(attestation.UserAuthentication, requiredUserAuth) {
		return fmt.Errorf("key attestation user_authentication does not satisfy the required level")
	}
	return nil
}

// attestedKeysToBind returns the attested keys of a trusted key attestation
// that a Credential can be bound to beside the proof key: the same kind of key
// as the proof key, and one whose use and key_ops, where it states them, allow
// a signature to be verified with it (RFC 7517 Sections 4.2 and 4.3), which is
// what parseProofJWK asks of a proof key. OID4VCI 1.0 Appendix F.1: "The
// Credential Issuer SHOULD issue a Credential for each cryptographic public
// key specified in the attested_keys claim within the key_attestation
// parameter."
//
// When the proof named its key with a DID URL, the Credential is bound to a
// DID (Appendix F.1, kid), so each attested key is returned named the same
// way: by the DID URL of the key in the proof's DID method. A key that has no
// DID in that method is left out.
func attestedKeysToBind(attestation *keyAttestation, proofKey crypto.JWK) []crypto.JWK {
	if attestation == nil || !attestation.Trusted {
		return nil
	}
	didMethod := didMethodPrefix(proofKey.Kid)
	keys := make([]crypto.JWK, 0, len(attestation.AttestedKeys))
	for _, attestedKey := range attestation.AttestedKeys {
		if attestedKey.Kty != proofKey.Kty || attestedKey.Crv != proofKey.Crv {
			continue
		}
		if use := strings.TrimSpace(attestedKey.Use); use != "" && use != "sig" {
			continue
		}
		if len(attestedKey.KeyOps) > 0 && !stringSliceContains(attestedKey.KeyOps, "verify") {
			continue
		}
		if didMethod != "" {
			didURL, err := didURLOfKey(didMethod, attestedKey)
			if err != nil {
				continue
			}
			attestedKey.Kid = didURL
		}
		keys = append(keys, attestedKey)
	}
	return keys
}

// didURLOfKey returns the DID URL that names key in a did:jwk or did:key DID,
// the two methods whose DID is derived from the key itself.
func didURLOfKey(didMethod string, key crypto.JWK) (string, error) {
	var (
		did string
		err error
	)
	switch didMethod {
	case "did:jwk":
		did, err = vc.DIDJWKFromJSON(crypto.JWK{Kty: key.Kty, Crv: key.Crv, X: key.X, Y: key.Y, N: key.N, E: key.E})
	case "did:key":
		switch key.Kty {
		case "EC":
			var publicKey *ecdsa.PublicKey
			if publicKey, err = crypto.ParseECPublicKeyFromJWK(key); err == nil {
				did, err = vc.DIDKeyFromECPublicKey(publicKey)
			}
		case "OKP":
			var publicKey ed25519.PublicKey
			if publicKey, err = crypto.ParseEd25519PublicKeyFromJWK(key); err == nil {
				did, err = vc.DIDKeyFromEd25519PublicKey(publicKey)
			}
		case "RSA":
			var publicKey *rsa.PublicKey
			if publicKey, err = crypto.ParseRSAPublicKeyFromJWK(key); err == nil {
				did, err = vc.DIDKeyFromRSAPublicKey(publicKey)
			}
		default:
			err = fmt.Errorf("key type %q has no did:key form", key.Kty)
		}
	default:
		err = fmt.Errorf("a key has no derived DID in method %q", didMethod)
	}
	if err != nil {
		return "", err
	}
	return vc.DefaultVerificationMethodID(did), nil
}

func anyStringMatches(have []string, want []string) bool {
	for _, wantValue := range want {
		for _, haveValue := range have {
			if strings.EqualFold(wantValue, haveValue) {
				return true
			}
		}
	}
	return false
}
