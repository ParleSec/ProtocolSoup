package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/dpop"
	"github.com/golang-jwt/jwt/v5"
)

const (
	headerOAuthClientAttestation          = "OAuth-Client-Attestation"
	headerOAuthClientAttestationPoP       = "OAuth-Client-Attestation-PoP"
	headerOAuthClientAttestationChallenge = "OAuth-Client-Attestation-Challenge"

	typOAuthClientAttestationJWT    = "oauth-client-attestation+jwt"
	typOAuthClientAttestationPoPJWT = "oauth-client-attestation-pop+jwt"
	typKeyAttestationJWT            = "key-attestation+jwt"
)

type attestationJWKMaterial struct {
	PrivateKey *ecdsa.PrivateKey
	X5C        []string
}

type haipIssuanceSession struct {
	dpopPrivateKey    *ecdsa.PrivateKey
	dpopPublicJWK     intcrypto.JWK
	clientInstanceKey *ecdsa.PrivateKey
}

func loadHAIPAttestationConfig() (clientAttestation *attestationJWKMaterial, keyAttestation *attestationJWKMaterial, attestedClientID string, err error) {
	clientAttestation, err = loadAttestationJWKMaterialFromEnv("WALLET_CLIENT_ATTESTATION_ATTESTER_JWK_JSON")
	if err != nil {
		return nil, nil, "", fmt.Errorf("load client attestation attester jwk: %w", err)
	}
	keyAttestation, err = loadAttestationJWKMaterialFromEnv("WALLET_CLIENT_ATTESTATION_KEY_ATTESTATION_JWK_JSON")
	if err != nil {
		return nil, nil, "", fmt.Errorf("load key attestation attester jwk: %w", err)
	}
	if clientAttestation == nil || keyAttestation == nil {
		return clientAttestation, keyAttestation, "", nil
	}
	attestedClientID = strings.TrimSpace(os.Getenv("WALLET_OID4VCI_ATTESTED_CLIENT_ID"))
	if attestedClientID == "" {
		attestedClientID = "protocolsoup-wallet"
	}
	return clientAttestation, keyAttestation, attestedClientID, nil
}

func loadAttestationJWKMaterialFromEnv(envName string) (*attestationJWKMaterial, error) {
	raw := strings.TrimSpace(os.Getenv(envName))
	if raw == "" {
		return nil, nil
	}
	jwk, x5c, err := parseAttestationJWKInput(raw)
	if err != nil {
		return nil, err
	}
	privateKey, err := ecPrivateKeyFromJWK(jwk)
	if err != nil {
		return nil, fmt.Errorf("parse %s private key: %w", envName, err)
	}
	if len(x5c) == 0 {
		return nil, fmt.Errorf("%s must include an x5c certificate chain", envName)
	}
	if err := validateAttestationX5C(x5c, &privateKey.PublicKey); err != nil {
		return nil, fmt.Errorf("%s x5c: %w", envName, err)
	}
	return &attestationJWKMaterial{
		PrivateKey: privateKey,
		X5C:        x5c,
	}, nil
}

// validateAttestationX5C checks the certificate chain the wallet will put in
// the x5c header of its Client Attestations and Key Attestations against
// HAIP 1.0 Sections 4.4.1 and 4.5.1: "The public key used to validate the
// signature on the key attestation MUST be included in the x5c JOSE header",
// "The X.509 certificate of the trust anchor MUST NOT be included in the x5c
// JOSE header", and "The X.509 certificate signing the key attestation MUST
// NOT be self-signed." The first certificate must therefore carry the
// signing key, every certificate must be signed by the next one, and none
// may be self-signed, which is what a trust anchor in the chain would be.
func validateAttestationX5C(x5c []string, signingKey *ecdsa.PublicKey) error {
	certificates := make([]*x509.Certificate, 0, len(x5c))
	for i, encoded := range x5c {
		der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			return fmt.Errorf("entry %d is not base64 DER: %w", i, err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		if certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) == nil {
			return fmt.Errorf("entry %d (%s) is self-signed; HAIP 1.0 excludes the trust anchor from x5c and forbids a self-signed signing certificate", i, certificate.Subject.String())
		}
		certificates = append(certificates, certificate)
	}
	leafKey, ok := certificates[0].PublicKey.(*ecdsa.PublicKey)
	if !ok || !leafKey.Equal(signingKey) {
		return fmt.Errorf("the first certificate does not carry the attestation signing key")
	}
	for i := 0; i+1 < len(certificates); i++ {
		if err := certificates[i].CheckSignatureFrom(certificates[i+1]); err != nil {
			return fmt.Errorf("entry %d is not signed by entry %d: %w", i, i+1, err)
		}
	}
	return nil
}

func parseAttestationJWKInput(raw string) (intcrypto.JWK, []string, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &envelope); err != nil {
		return intcrypto.JWK{}, nil, fmt.Errorf("decode attestation jwk json: %w", err)
	}
	if keysRaw, ok := envelope["keys"]; ok {
		var rawKeys []json.RawMessage
		if err := json.Unmarshal(keysRaw, &rawKeys); err != nil {
			return intcrypto.JWK{}, nil, fmt.Errorf("decode attestation jwks keys: %w", err)
		}
		if len(rawKeys) == 0 {
			return intcrypto.JWK{}, nil, fmt.Errorf("attestation jwks is empty")
		}
		var jwk intcrypto.JWK
		if err := json.Unmarshal(rawKeys[0], &jwk); err != nil {
			return intcrypto.JWK{}, nil, fmt.Errorf("decode attestation jwk: %w", err)
		}
		var firstKeyMap map[string]json.RawMessage
		if err := json.Unmarshal(rawKeys[0], &firstKeyMap); err != nil {
			return intcrypto.JWK{}, nil, err
		}
		return jwk, extractX5CFromRawMap(firstKeyMap), nil
	}
	var jwk intcrypto.JWK
	if err := json.Unmarshal([]byte(raw), &jwk); err != nil {
		return intcrypto.JWK{}, nil, fmt.Errorf("decode attestation jwk: %w", err)
	}
	return jwk, extractX5CFromRawMap(envelope), nil
}

func extractX5CFromRawMap(raw map[string]json.RawMessage) []string {
	x5cRaw, ok := raw["x5c"]
	if !ok {
		return nil
	}
	var encoded []string
	if err := json.Unmarshal(x5cRaw, &encoded); err != nil {
		return nil
	}
	return encoded
}

func ecPrivateKeyFromJWK(jwk intcrypto.JWK) (*ecdsa.PrivateKey, error) {
	pub, err := intcrypto.ParseECPublicKeyFromJWK(jwk)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(jwk.D) == "" {
		return nil, fmt.Errorf("EC JWK is missing the private d parameter")
	}
	dBytes, err := base64.RawURLEncoding.DecodeString(jwk.D)
	if err != nil {
		return nil, fmt.Errorf("decode EC private d: %w", err)
	}
	if crv := strings.TrimSpace(jwk.Crv); crv != "" && !strings.EqualFold(crv, "P-256") {
		return nil, fmt.Errorf("unsupported EC curve %q", crv)
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), dBytes)
	if err != nil {
		return nil, fmt.Errorf("parse EC private d: %w", err)
	}
	if !priv.PublicKey.Equal(pub) {
		return nil, fmt.Errorf("EC private d does not match the JWK public coordinates")
	}
	return priv, nil
}

func (s *walletHarnessServer) haipIssuanceEnabled() bool {
	return s != nil && s.haipClientAttestation != nil && s.haipKeyAttestation != nil
}

func (s *walletHarnessServer) oid4vciIssuerAudience() string {
	return strings.TrimRight(strings.TrimSpace(s.issuerBaseURL), "/") + "/oid4vci"
}

func isHAIPCredentialConfigurationID(configurationID string) bool {
	normalized := strings.TrimSpace(configurationID)
	if normalized == "" {
		return false
	}
	if strings.Contains(normalized, "HAIP") {
		return true
	}
	switch normalized {
	case "UniversityDegreeCredentialSDJWTHAIP", "MobileDrivingLicenceMsoMdocHAIP":
		return true
	default:
		return false
	}
}

func (s *walletHarnessServer) newHAIPIssuanceSession() (*haipIssuanceSession, error) {
	dpopPrivateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate dpop key: %w", err)
	}
	clientInstanceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate client instance key: %w", err)
	}
	return &haipIssuanceSession{
		dpopPrivateKey:    dpopPrivateKey,
		dpopPublicJWK:     intcrypto.JWKFromECPublicKey(&dpopPrivateKey.PublicKey, "wallet-dpop-key"),
		clientInstanceKey: clientInstanceKey,
	}, nil
}

func buildClientAttestationJWT(
	attesterKey *ecdsa.PrivateKey,
	x5c []string,
	clientID string,
	cnfJWK intcrypto.JWK,
	exp time.Time,
) (string, error) {
	if attesterKey == nil {
		return "", fmt.Errorf("attester private key is required")
	}
	claims := jwt.MapClaims{
		"iss": clientAttestationIssuer(),
		"sub": strings.TrimSpace(clientID),
		"exp": exp.Unix(),
		"cnf": map[string]interface{}{"jwk": cnfJWK},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = typOAuthClientAttestationJWT
	token.Header["x5c"] = append([]string(nil), x5c...)
	return token.SignedString(attesterKey)
}

func buildClientAttestationPoPJWT(instanceKey *ecdsa.PrivateKey, clientID string, audience string, jti string, iat time.Time, challenge string) (string, error) {
	if instanceKey == nil {
		return "", fmt.Errorf("client instance private key is required")
	}
	normalizedClientID := strings.TrimSpace(clientID)
	if normalizedClientID == "" {
		return "", fmt.Errorf("client_id is required for client attestation PoP iss")
	}
	// OAuth 2.0 Attestation-Based Client Authentication draft-07 §5.2
	// requires PoP iss = client_id. Later drafts remove iss; including it
	// remains compatible with receivers that ignore unknown claims
	// (including ProtocolSoup's draft-09+ issuer validator).
	claims := jwt.MapClaims{
		"iss": normalizedClientID,
		"aud": strings.TrimSpace(audience),
		"jti": strings.TrimSpace(jti),
		"iat": iat.Unix(),
	}
	// OAuth 2.0 Attestation-Based Client Authentication §5 / §6.1:
	// when the AS provides a challenge (challenge_endpoint or header), the
	// Client Attestation PoP JWT MUST include it as the challenge claim.
	if normalizedChallenge := strings.TrimSpace(challenge); normalizedChallenge != "" {
		claims["challenge"] = normalizedChallenge
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = typOAuthClientAttestationPoPJWT
	return token.SignedString(instanceKey)
}

// buildKeyAttestationJWT builds an OID4VCI 1.0 Appendix D.1 key attestation
// for attestedKeys. exp "MUST be present if the attestation is used with the
// JWT proof type", which is the only way the wallet uses one; the caller
// records it against the keys (rememberAttestedKeyExpiry). It carries no
// key_storage or user_authentication: each Appendix D.2 value asserts an
// ISO/IEC 18045 attack-potential resistance, and the hosted wallet's software
// keys have none it can back (see refuseUnbackedKeyAttestationLevels).
func buildKeyAttestationJWT(
	attesterKey *ecdsa.PrivateKey,
	x5c []string,
	attestedKeys []intcrypto.JWK,
	nonce string,
	issuedAt time.Time,
	expiresAt time.Time,
) (string, error) {
	if attesterKey == nil {
		return "", fmt.Errorf("key attestation private key is required")
	}
	claims := jwt.MapClaims{
		"iat":           issuedAt.UTC().Unix(),
		"exp":           expiresAt.UTC().Unix(),
		"attested_keys": attestedKeys,
	}
	if strings.TrimSpace(nonce) != "" {
		claims["nonce"] = strings.TrimSpace(nonce)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = typKeyAttestationJWT
	token.Header["x5c"] = append([]string(nil), x5c...)
	return token.SignedString(attesterKey)
}

// createCredentialProofJWTWithKeyAttestation builds a jwt proof for the HAIP
// path. OID4VCI 1.0 Appendix F.1: iss "MUST be the client_id of the Client
// making the Credential request" and is omitted when there is none (anonymous
// Pre-Authorized Code access). The proof names no holder subject: the Issuer
// takes that from the access token. keyHeader and keyReference are the JOSE
// header the proof names its key with and its value, from proofKeyReference.
func createCredentialProofJWTWithKeyAttestation(
	holderKey *ecdsa.PrivateKey,
	keyHeader string,
	keyReference interface{},
	nonce string,
	clientID string,
	audience string,
	keyAttestationJWT string,
) (string, error) {
	if holderKey == nil {
		return "", fmt.Errorf("holder private key is required")
	}
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"aud":   strings.TrimSpace(audience),
		"nonce": strings.TrimSpace(nonce),
		"iat":   now.Unix(),
		"exp":   now.Add(3 * time.Minute).Unix(),
		"jti":   "proof-" + randomValue(16),
	}
	if trimmedClientID := strings.TrimSpace(clientID); trimmedClientID != "" {
		claims["iss"] = trimmedClientID
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = "openid4vci-proof+jwt"
	token.Header[keyHeader] = keyReference
	token.Header["key_attestation"] = strings.TrimSpace(keyAttestationJWT)
	return token.SignedString(holderKey)
}

func (session *haipIssuanceSession) buildDPoPProof(method string, targetURL string, extraClaims jwt.MapClaims) (string, error) {
	if session == nil || session.dpopPrivateKey == nil {
		return "", fmt.Errorf("haip issuance session is unavailable")
	}
	claims := jwt.MapClaims{
		"jti": randomValue(20),
		"htm": strings.ToUpper(strings.TrimSpace(method)),
		"htu": strings.TrimSpace(targetURL),
		"iat": time.Now().UTC().Unix(),
	}
	for key, value := range extraClaims {
		claims[key] = value
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = dpop.ProofTyp
	token.Header["jwk"] = map[string]interface{}{
		"kty": session.dpopPublicJWK.Kty,
		"crv": session.dpopPublicJWK.Crv,
		"x":   session.dpopPublicJWK.X,
		"y":   session.dpopPublicJWK.Y,
	}
	return token.SignedString(session.dpopPrivateKey)
}

func computeAccessTokenHash(accessToken string) string {
	hash := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func authorizationHeaderForAccessToken(tokenType string, accessToken string) string {
	normalizedType := strings.TrimSpace(tokenType)
	if normalizedType == "" {
		normalizedType = "Bearer"
	}
	if strings.EqualFold(normalizedType, dpop.HeaderName) {
		return dpop.HeaderName + " " + strings.TrimSpace(accessToken)
	}
	return normalizedType + " " + strings.TrimSpace(accessToken)
}

func isDPoPBoundTokenType(tokenType string) bool {
	return strings.EqualFold(strings.TrimSpace(tokenType), dpop.HeaderName)
}

type haipTokenExchangeInput struct {
	TokenEndpoint         string
	Form                  url.Values
	LookingGlassSessionID string
	Session               *haipIssuanceSession
	PopAudience           string
	ChallengeEndpoint     string
}

func (s *walletHarnessServer) exchangeHAIPPreAuthorizedToken(
	ctx context.Context,
	input haipTokenExchangeInput,
) (map[string]interface{}, error) {
	if s == nil || !s.haipIssuanceEnabled() {
		return nil, fmt.Errorf("haip attestation material is not configured")
	}
	if input.Session == nil {
		return nil, fmt.Errorf("haip issuance session is required")
	}
	tokenEndpoint := strings.TrimSpace(input.TokenEndpoint)
	if tokenEndpoint == "" {
		return nil, fmt.Errorf("token endpoint is required")
	}

	attestationJWT, popJWT, err := s.buildClientAttestationHeaderPair(
		ctx,
		input.Session,
		input.PopAudience,
		input.ChallengeEndpoint,
		input.LookingGlassSessionID,
	)
	if err != nil {
		return nil, err
	}

	form := cloneURLValues(input.Form)
	if strings.TrimSpace(s.haipAttestedClientID) != "" {
		form.Set("client_id", strings.TrimSpace(s.haipAttestedClientID))
	}

	payload, err := s.postHAIPFormWithDPoP(
		ctx,
		tokenEndpoint,
		form,
		input.Session,
		attestationJWT,
		popJWT,
		input.PopAudience,
		input.ChallengeEndpoint,
		input.LookingGlassSessionID,
		false,
	)
	if err != nil {
		return nil, err
	}
	return payload, nil
}

func cloneURLValues(values url.Values) url.Values {
	cloned := make(url.Values, len(values))
	for key, entries := range values {
		cloned[key] = append([]string(nil), entries...)
	}
	return cloned
}

func haipProofIsMdoc(credentialConfigID string, credentialFormat string) bool {
	return strings.EqualFold(strings.TrimSpace(credentialFormat), credentialFormatMsoMdoc) ||
		strings.EqualFold(strings.TrimSpace(credentialConfigID), "MobileDrivingLicenceMsoMdocHAIP")
}

// haipProofKeys returns the keys of a HAIP Credential Request's proofs: the
// wallet's ES256 key (the device key for mso_mdoc) for a request with one
// proof, and a new key for every proof of a batch (createCredentialProofJWTs
// says why).
func (s *walletHarnessServer) haipProofKeys(
	wallet *walletMaterial,
	credentialConfigID string,
	credentialFormat string,
	proofCount int,
) ([]*walletHolderKey, error) {
	if proofCount < 1 {
		proofCount = 1
	}
	keys := make([]*walletHolderKey, 0, proofCount)
	if proofCount > 1 {
		for len(keys) < proofCount {
			batchKey, err := newBatchProofKey("ES256")
			if err != nil {
				return nil, err
			}
			keys = append(keys, batchKey)
		}
		return keys, nil
	}
	if haipProofIsMdoc(credentialConfigID, credentialFormat) {
		deviceKey, ok := s.deviceHolderKey()
		if !ok {
			return nil, fmt.Errorf("wallet device key is unavailable")
		}
		keys = append(keys, deviceKey)
	} else {
		if wallet == nil || wallet.KeySet == nil {
			return nil, fmt.Errorf("wallet key material is unavailable")
		}
		if err := selectWalletSigningAlgorithm(wallet, "ES256"); err != nil {
			return nil, err
		}
		holderKey, err := walletActiveHolderKey(wallet)
		if err != nil {
			return nil, err
		}
		keys = append(keys, holderKey)
	}
	return keys, nil
}

// createHAIPCredentialProofJWTs builds proofs.jwt for a HAIP credential
// request. HAIP 1.0 Section 4.5.1: if batch issuance is used and the issuer
// requires cryptographic holder binding, all public keys used in the Credential
// Request SHOULD be attested within a single key attestation. Each jwt proof
// still carries that same Key Attestation JWT in its key_attestation header
// (OID4VCI 1.0 Appendix F.1), and names its key the way the Credential
// Configuration's cryptographic_binding_methods_supported asks: with jwk, or
// with a kid that is a DID URL when the Credential is bound to a DID
// (proofKeyReference). The keys are returned in proof order; the caller keeps
// the ones a Credential comes back bound to.
func (s *walletHarnessServer) createHAIPCredentialProofJWTs(
	wallet *walletMaterial,
	cNonce string,
	audience string,
	credentialConfigID string,
	credentialFormat string,
	bindingMethods []string,
	proofCount int,
) (proofJWTs []string, proofKeys []*walletHolderKey, err error) {
	if !s.haipIssuanceEnabled() {
		return nil, nil, fmt.Errorf("haip attestation material is not configured")
	}
	if s.haipKeyAttestation == nil {
		return nil, nil, fmt.Errorf("key attestation private key is required")
	}
	proofKeys, err = s.haipProofKeys(wallet, credentialConfigID, credentialFormat, proofCount)
	if err != nil {
		return nil, nil, err
	}
	attestedAt := time.Now().UTC()
	attestedKeys := make([]intcrypto.JWK, 0, len(proofKeys))
	for _, proofKey := range proofKeys {
		if err := refuseExpiredKey(wallet, proofKey, attestedAt); err != nil {
			return nil, nil, err
		}
		attestedKeys = append(attestedKeys, proofKey.PublicJWK)
	}
	attestedUntil := attestedAt.Add(walletAttestedKeyLifetime)
	keyAttestationJWT, err := buildKeyAttestationJWT(
		s.haipKeyAttestation.PrivateKey,
		s.haipKeyAttestation.X5C,
		attestedKeys,
		cNonce,
		attestedAt,
		attestedUntil,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("build key attestation jwt: %w", err)
	}
	rememberAttestedKeyExpiry(wallet, proofKeys, attestedUntil)
	// Only a request with one proof is by the wallet's own key, which the
	// wallet's own DID may already name.
	ownKeyDIDURL := ""
	if len(proofKeys) == 1 && !haipProofIsMdoc(credentialConfigID, credentialFormat) {
		ownKeyDIDURL = walletOwnKeyDIDURL(wallet)
	}
	proofJWTs = make([]string, 0, len(proofKeys))
	for _, proofKey := range proofKeys {
		signingKey, isEC := proofKey.PrivateKey.(*ecdsa.PrivateKey)
		if !isEC {
			return nil, nil, fmt.Errorf("haip proof key must be an ES256 key")
		}
		keyHeader, keyReference, referenceErr := proofKeyReference(bindingMethods, proofKey.PublicJWK, ownKeyDIDURL)
		if referenceErr != nil {
			return nil, nil, referenceErr
		}
		proofJWT, proofErr := createCredentialProofJWTWithKeyAttestation(
			signingKey,
			keyHeader,
			keyReference,
			cNonce,
			s.haipAttestedClientID,
			audience,
			keyAttestationJWT,
		)
		if proofErr != nil {
			return nil, nil, proofErr
		}
		proofJWTs = append(proofJWTs, proofJWT)
	}
	return proofJWTs, proofKeys, nil
}

func (s *walletHarnessServer) requestHAIPCredential(
	ctx context.Context,
	credentialEndpoint string,
	credentialConfigurationID string,
	accessToken string,
	tokenType string,
	proofJWTs []string,
	session *haipIssuanceSession,
	lookingGlassSessionID string,
	encryption *credentialResponseEncryptionSupport,
	requestEncryption *credentialRequestEncryptionSupport,
	credentialIdentifiers []string,
) (map[string]interface{}, error) {
	// Prefer encrypted responses on the HAIP path when the issuer advertises
	// algorithms, but only when request encryption keys are also available:
	// OID4VCI §8.2 requires encrypting the request whenever
	// credential_response_encryption is included.
	requireEncryption := encryption != nil && encryption.EncryptionRequired
	if encryption != nil && len(encryption.AlgValuesSupported) > 0 && requestEncryption != nil && requestEncryption.advertised() {
		requireEncryption = true
	}
	return s.requestCredentialWithLifecycle(ctx, credentialEndpoint, credentialRequestBuildInput{
		CredentialConfigurationID: credentialConfigurationID,
		CredentialIdentifiers:     credentialIdentifiers,
		ProofJWTs:                 proofJWTs,
		Encryption:                encryption,
		RequestEncryption:         requestEncryption,
		RequireEncryption:         requireEncryption,
	}, accessToken, tokenType, session, lookingGlassSessionID)
}
