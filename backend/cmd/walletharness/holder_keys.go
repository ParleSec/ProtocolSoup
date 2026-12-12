package main

// holder_keys.go holds the keys the wallet signs for its Credentials with: its
// own key set, the mso_mdoc device key, and the proof keys of a batch
// Credential Request.
//
// OpenID4VCI 1.0 Section 8.2 defines proofs as an "Object providing one or more
// proof of possessions of the cryptographic key material to which the issued
// Credential instances will be bound to", and Section 8.3 says "Each key
// provided by the Wallet is used to bind to, at most, one Credential." A
// Credential can only be presented by the key it is bound to, so a wallet that
// sends more than one proof keeps every key it sent one for.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	intcose "github.com/ParleSec/ProtocolSoup/internal/cose"
	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/mdoc"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
)

// walletHolderKey is a private key the wallet holds, with the public JWK and
// the JWK Thumbprint (RFC 7638) a Credential names it by.
type walletHolderKey struct {
	Algorithm  string
	PrivateKey crypto.Signer
	PublicJWK  intcrypto.JWK
	Thumbprint string
	// AttestedUntil is the exp of the Key Attestation the wallet sent for a
	// batch proof key (attestedKeyExpiry); zero when it sent none.
	AttestedUntil time.Time
}

// walletAttestedKeyLifetime is how long the wallet goes on using a key after
// it sends a Key Attestation that names it. OpenID4VCI 1.0 Appendix D.1 defines
// exp of a key attestation as the "time at which the key attestation and the
// key(s) it is attesting expire" and says it "MUST be present if the
// attestation is used with the JWT proof type". The wallet states that time
// and keeps to it: it makes no proof and no presentation with a key after the
// exp of the latest Key Attestation it sent for the key.
const walletAttestedKeyLifetime = 24 * time.Hour

// rememberAttestedKeyExpiry records the exp of a Key Attestation the wallet
// built for keys. A batch proof key carries it; for the wallet's own key and
// the mso_mdoc device key, which a request with one proof uses, the wallet
// session keeps it by JWK Thumbprint.
func rememberAttestedKeyExpiry(wallet *walletMaterial, keys []*walletHolderKey, expiresAt time.Time) {
	for _, key := range keys {
		key.AttestedUntil = expiresAt
	}
	if wallet == nil || len(keys) != 1 {
		return
	}
	if wallet.AttestedKeyExpiry == nil {
		wallet.AttestedKeyExpiry = make(map[string]time.Time)
	}
	wallet.AttestedKeyExpiry[keys[0].Thumbprint] = expiresAt
}

// attestedKeyExpiry returns when a key the wallet holds expires, if the wallet
// sent a Key Attestation for it.
func attestedKeyExpiry(wallet *walletMaterial, key *walletHolderKey) (time.Time, bool) {
	if key == nil {
		return time.Time{}, false
	}
	if !key.AttestedUntil.IsZero() {
		return key.AttestedUntil, true
	}
	if wallet == nil {
		return time.Time{}, false
	}
	expiresAt, attested := wallet.AttestedKeyExpiry[key.Thumbprint]
	return expiresAt, attested
}

// refuseExpiredKey returns an error for a key whose Key Attestation said it
// had expired by now.
func refuseExpiredKey(wallet *walletMaterial, key *walletHolderKey, now time.Time) error {
	expiresAt, attested := attestedKeyExpiry(wallet, key)
	if !attested || now.Before(expiresAt) {
		return nil
	}
	return fmt.Errorf(
		"the key with JWK Thumbprint %s expired at %s, the exp of the Key Attestation the wallet sent for it (OpenID4VCI 1.0 Appendix D.1), so the wallet no longer signs with it; a Credential bound to it has to be reissued",
		key.Thumbprint, expiresAt.UTC().Format(time.RFC3339),
	)
}

// newBatchProofKey generates the key of one more proof in a batch Credential
// Request. Its kid is its own JWK Thumbprint.
func newBatchProofKey(algorithm string) (*walletHolderKey, error) {
	key := &walletHolderKey{Algorithm: strings.TrimSpace(algorithm)}
	switch key.Algorithm {
	case "", "ES256":
		privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate batch proof key: %w", err)
		}
		key.Algorithm = "ES256"
		key.PrivateKey = privateKey
		key.PublicJWK = intcrypto.JWKFromECPublicKey(&privateKey.PublicKey, "")
	case "RS256":
		privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("generate batch RSA proof key: %w", err)
		}
		key.PrivateKey = privateKey
		key.PublicJWK = intcrypto.JWKFromRSAPublicKey(&privateKey.PublicKey, "")
	case "EdDSA":
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate batch Ed25519 proof key: %w", err)
		}
		key.PrivateKey = privateKey
		key.PublicJWK = intcrypto.JWKFromEd25519PublicKey(publicKey, "")
	default:
		return nil, fmt.Errorf("unsupported batch proof algorithm %q", algorithm)
	}
	key.Thumbprint = strings.TrimSpace(key.PublicJWK.Thumbprint())
	if key.Thumbprint == "" {
		return nil, fmt.Errorf("batch proof key has no jwk thumbprint")
	}
	key.PublicJWK.Kid = key.Thumbprint
	return key, nil
}

// walletOwnHolderKey returns the wallet's own key for a signing algorithm.
func walletOwnHolderKey(wallet *walletMaterial, algorithm string) (*walletHolderKey, error) {
	if wallet == nil || wallet.KeySet == nil {
		return nil, fmt.Errorf("wallet key material is unavailable")
	}
	var (
		privateKey crypto.Signer
		kid        string
	)
	switch algorithm {
	case "ES256":
		if key := wallet.KeySet.ECPrivateKey(); key != nil {
			privateKey = key
		}
		kid = wallet.KeySet.ECKeyID()
	case "RS256":
		if key := wallet.KeySet.RSAPrivateKey(); key != nil {
			privateKey = key
		}
		kid = wallet.KeySet.RSAKeyID()
	case "EdDSA":
		if key := wallet.KeySet.Ed25519PrivateKey(); len(key) > 0 {
			privateKey = key
		}
		kid = wallet.KeySet.Ed25519KeyID()
	default:
		return nil, fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}
	if privateKey == nil {
		return nil, fmt.Errorf("wallet has no %s key", algorithm)
	}
	publicJWK, found := wallet.KeySet.GetJWKByID(kid)
	if !found {
		return nil, fmt.Errorf("wallet public jwk is unavailable for algorithm %s", algorithm)
	}
	thumbprint := strings.TrimSpace(publicJWK.Thumbprint())
	if thumbprint == "" {
		return nil, fmt.Errorf("wallet jwk thumbprint is unavailable")
	}
	return &walletHolderKey{Algorithm: algorithm, PrivateKey: privateKey, PublicJWK: publicJWK, Thumbprint: thumbprint}, nil
}

// walletActiveHolderKey returns the wallet's own key for its current signing
// algorithm.
func walletActiveHolderKey(wallet *walletMaterial) (*walletHolderKey, error) {
	if wallet == nil || wallet.KeySet == nil {
		return nil, fmt.Errorf("wallet key material is unavailable")
	}
	return walletOwnHolderKey(wallet, wallet.SigningAlgorithm)
}

// deviceHolderKey returns the persistent mso_mdoc device key as a holder key.
func (s *walletHarnessServer) deviceHolderKey() (*walletHolderKey, bool) {
	if s == nil || s.deviceKey == nil {
		return nil, false
	}
	publicJWK := intcrypto.JWKFromECPublicKey(&s.deviceKey.PublicKey, s.deviceKeyID)
	thumbprint := strings.TrimSpace(publicJWK.Thumbprint())
	if thumbprint == "" {
		return nil, false
	}
	return &walletHolderKey{Algorithm: "ES256", PrivateKey: s.deviceKey, PublicJWK: publicJWK, Thumbprint: thumbprint}, true
}

// holderKey returns the private key the wallet holds for a JWK Thumbprint: one
// of its own keys, the mso_mdoc device key, or a batch proof key it kept.
func (s *walletHarnessServer) holderKey(wallet *walletMaterial, thumbprint string) (*walletHolderKey, bool) {
	thumbprint = strings.TrimSpace(thumbprint)
	if thumbprint == "" {
		return nil, false
	}
	for _, algorithm := range []string{"ES256", "RS256", "EdDSA"} {
		if key, err := walletOwnHolderKey(wallet, algorithm); err == nil && key.Thumbprint == thumbprint {
			return key, true
		}
	}
	if key, ok := s.deviceHolderKey(); ok && key.Thumbprint == thumbprint {
		return key, true
	}
	if wallet != nil {
		if key, ok := wallet.ProofKeys[thumbprint]; ok && key != nil {
			return key, true
		}
	}
	return nil, false
}

// holderKeyForDID returns the key the wallet holds for a holder DID: the key a
// did:jwk or did:key contains, or the wallet's active key for the wallet's own
// DID of another method.
func (s *walletHarnessServer) holderKeyForDID(wallet *walletMaterial, did string) (*walletHolderKey, bool) {
	did = strings.TrimSpace(did)
	if wallet == nil || did == "" {
		return nil, false
	}
	if thumbprint := didKeyThumbprint(did); thumbprint != "" {
		return s.holderKey(wallet, thumbprint)
	}
	if did == strings.TrimSpace(wallet.Subject) {
		key, err := walletActiveHolderKey(wallet)
		return key, err == nil
	}
	return nil, false
}

// didKeyThumbprint returns the JWK Thumbprint of the key a did:jwk or did:key
// contains, or "" for any other identifier.
func didKeyThumbprint(did string) string {
	did = strings.TrimSpace(did)
	if !strings.HasPrefix(did, "did:jwk:") && !strings.HasPrefix(did, "did:key:") {
		return ""
	}
	didKey, err := vc.RetrieveVerificationMethodJWK(vc.DefaultVerificationMethodID(did), "authentication", nil)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(didKey.Thumbprint())
}

// credentialHolderKeyThumbprint returns the JWK Thumbprint of the key a
// Credential is bound to: deviceKeyInfo.deviceKey of an mso_mdoc, cnf of an
// SD-JWT VC or JWT, or the did:jwk or did:key in credentialSubject.id of a W3C
// credential. It is "" when the Credential names no key in one of those ways.
func credentialHolderKeyThumbprint(credential string, credentialFormat string) string {
	credential = strings.TrimSpace(credential)
	if credential == "" {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(credentialFormat), credentialFormatMsoMdoc) {
		issuerSigned, err := decodeMdocIssuerSignedB64(credential)
		if err != nil {
			return ""
		}
		msoBytes, _, err := mdoc.ParseIssuerAuth(issuerSigned.IssuerAuth)
		if err != nil {
			return ""
		}
		mso, err := mdoc.DecodeMSOBytes(msoBytes)
		if err != nil {
			return ""
		}
		return mdocDeviceKeyThumbprint(&mso)
	}
	if thumbprint := holderKeyThumbprintFromCredential(credential); thumbprint != "" {
		return thumbprint
	}
	parsed, err := vc.DefaultCredentialFormatRegistry().ParseAnyCredential(credential)
	if err != nil || parsed == nil {
		return ""
	}
	return didKeyThumbprint(parsed.Subject)
}

// mdocDeviceKeyThumbprint returns the JWK Thumbprint of an MSO's
// deviceKeyInfo.deviceKey.
func mdocDeviceKeyThumbprint(mso *mdoc.MobileSecurityObject) string {
	if mso == nil {
		return ""
	}
	deviceKey, err := intcose.COSEKeyToECPublicKey(mso.DeviceKeyInfo.DeviceKey)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(intcrypto.JWKFromECPublicKey(deviceKey, "").Thumbprint())
}

// presentationHolderKey returns the key the wallet presents a stored
// Credential with: the key the Credential is bound to. A Credential that names
// no key is signed for with the wallet's active key.
func (s *walletHarnessServer) presentationHolderKey(wallet *walletMaterial, record walletCredentialMaterial, credential string) (*walletHolderKey, error) {
	thumbprint := strings.TrimSpace(record.HolderKeyThumbprint)
	if thumbprint == "" {
		thumbprint = credentialHolderKeyThumbprint(credential, record.Format)
	}
	if thumbprint == "" {
		key, err := walletActiveHolderKey(wallet)
		if err != nil {
			return nil, err
		}
		return key, refuseExpiredKey(wallet, key, time.Now())
	}
	if key, ok := s.holderKey(wallet, thumbprint); ok {
		return key, refuseExpiredKey(wallet, key, time.Now())
	}
	return nil, fmt.Errorf("the Credential is bound to a key with JWK Thumbprint %s, which this wallet holds no private key for, so the wallet cannot present it as its holder", thumbprint)
}

// signHolderJWT signs a JWT with a holder key.
func signHolderJWT(key *walletHolderKey, claims jwt.MapClaims, headerOverrides map[string]interface{}) (string, error) {
	if key == nil || key.PrivateKey == nil {
		return "", fmt.Errorf("holder private key is required")
	}
	var signingMethod jwt.SigningMethod
	switch key.Algorithm {
	case "ES256":
		signingMethod = jwt.SigningMethodES256
	case "EdDSA":
		signingMethod = jwt.SigningMethodEdDSA
	case "RS256":
		signingMethod = jwt.SigningMethodRS256
	default:
		return "", fmt.Errorf("unsupported signing algorithm %q", key.Algorithm)
	}
	token := jwt.NewWithClaims(signingMethod, claims)
	// OID4VCI proof JWTs identify their verification key with an embedded JWK.
	// OID4VCI 1.0 permits exactly one of kid, jwk, or x5c in that header, so do
	// not add the key's kid when the caller selected jwk.
	//
	// SD-JWT key-binding JWTs (typ=kb+jwt) likewise omit kid: SD-JWT §4.3
	// only allows alg+typ in the binding JWT header.
	typOverride := strings.TrimSpace(asString(headerOverrides["typ"]))
	if _, embedsJWK := headerOverrides["jwk"]; !embedsJWK && !strings.EqualFold(typOverride, "kb+jwt") {
		token.Header["kid"] = key.PublicJWK.Kid
	}
	for name, value := range headerOverrides {
		token.Header[name] = value
	}
	return token.SignedString(key.PrivateKey)
}

// signHolderBytes signs a Data Integrity proof input with a holder key.
func signHolderBytes(key *walletHolderKey, payload []byte) ([]byte, error) {
	if key == nil || key.PrivateKey == nil {
		return nil, fmt.Errorf("holder private key is required")
	}
	switch privateKey := key.PrivateKey.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(privateKey, payload), nil
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256(payload)
		rValue, sValue, err := ecdsa.Sign(rand.Reader, privateKey, digest[:])
		if err != nil {
			return nil, err
		}
		componentSize := 32
		signature := make([]byte, componentSize*2)
		rBytes := rValue.Bytes()
		sBytes := sValue.Bytes()
		copy(signature[componentSize-len(rBytes):componentSize], rBytes)
		copy(signature[len(signature)-len(sBytes):], sBytes)
		return signature, nil
	default:
		return nil, fmt.Errorf("wallet signing algorithm %q does not support Data Integrity proof generation", key.Algorithm)
	}
}

// createBatchProofJWT builds the jwt proof of one more key of a batch
// Credential Request (OpenID4VCI 1.0 Appendix F.1).
func createBatchProofJWT(key *walletHolderKey, cNonce string, audience string, bindingMethods []string) (string, error) {
	if key == nil {
		return "", fmt.Errorf("holder private key is required")
	}
	if strings.TrimSpace(cNonce) == "" {
		return "", fmt.Errorf("c_nonce is required for proof")
	}
	keyHeader, keyReference, err := proofKeyReference(bindingMethods, key.PublicJWK, "")
	if err != nil {
		return "", err
	}
	return signHolderJWT(key, jwt.MapClaims{
		"aud":   strings.TrimSpace(audience),
		"nonce": strings.TrimSpace(cNonce),
		"iat":   time.Now().UTC().Unix(),
		"jti":   randomValue(20),
	}, map[string]interface{}{
		"typ":     "openid4vci-proof+jwt",
		keyHeader: keyReference,
	})
}

// holderKeyThumbprints lists the JWK Thumbprints of keys in order.
func holderKeyThumbprints(keys []*walletHolderKey) []string {
	thumbprints := make([]string, 0, len(keys))
	for _, key := range keys {
		thumbprints = append(thumbprints, key.Thumbprint)
	}
	return thumbprints
}
