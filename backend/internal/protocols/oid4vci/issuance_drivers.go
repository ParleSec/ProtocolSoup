package oid4vci

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"sort"
	"strings"
	"time"

	intcose "github.com/ParleSec/ProtocolSoup/internal/cose"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/mdoc"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	"github.com/golang-jwt/jwt/v5"
)

const (
	// msoValidity is the MSO validity window (the credential refresh period),
	// kept well inside the document signer certificate lifetime.
	msoValidity = 180 * 24 * time.Hour
	// mdlLicenceValidity is the mDL expiry_date horizon (the licence's own
	// validity, distinct from the MSO refresh window).
	mdlLicenceValidity = 5 * 365 * 24 * time.Hour
	// jwtCredentialLifetime is the lifetime of JWT/SD-JWT credentials measured
	// from the rounded issuance instant. Day-rounding (RFC 9901 §10.1) makes
	// a short wall-clock TTL unsafe, so this is at least one quantization
	// period.
	jwtCredentialLifetime = 24 * time.Hour
	// credentialTimeRounding is the RFC 9901 Section 10.1 quantization for
	// issuance time claims (iat/nbf/exp and mdoc validityInfo). Rounding to
	// the start of the UTC day prevents same-dataset credentials issued
	// seconds apart from embedding the precise inter-issuance gap. For the
	// MSO, ISO/IEC 18013-5 clause 9.1.2.4 says the same: "the issuing
	// authority infrastructure should set these timestamps with a precision
	// that limits the linkability information." The mdoc issuer PKI backdates
	// its certificates by this much (mdoc.GenerateIssuerPKI), so a rounded
	// signed time is never before the document signer certificate's
	// notBefore.
	credentialTimeRounding = 24 * time.Hour
)

// roundCredentialIssuanceTime returns the RFC 9901 §10.1-rounded issuance
// instant for credential time claims: the start of the UTC day containing now.
func roundCredentialIssuanceTime(now time.Time) time.Time {
	return now.UTC().Truncate(credentialTimeRounding)
}

// issuedCredential is what a driver hands back for the Credential Response.
// It carries nothing for the issuer to keep: OID4VCI 1.0 Section 15.3 says
// "After Issuance, Credential Issuers SHOULD NOT store the Issuer-signed
// Credentials if they contain privacy-sensitive data."
type issuedCredential struct {
	Format       string
	Credential   interface{}
	CredentialID string
}

type credentialIssuerDriver interface {
	IssueCredential(subject string, configuration credentialConfiguration, wallet *walletIdentity, holderJWK *crypto.JWK) (*issuedCredential, error)
}

type sdJWTCredentialIssuerDriver struct {
	plugin *Plugin
}

// jwtVCCredentialIssuerDriver issues both JWT encodings of a W3C credential,
// jwt_vc_json and jwt_vc_json-ld (OID4VCI 1.0 Appendix A.1.1 and A.1.3). The
// two differ in how a Wallet processes the credential, not in how it is built.
type jwtVCCredentialIssuerDriver struct {
	plugin *Plugin
}

type ldpVCCredentialIssuerDriver struct {
	plugin *Plugin
}

type msoMdocCredentialIssuerDriver struct {
	plugin *Plugin
}

func (p *Plugin) issueCredential(subject string, configurationID string, wallet *walletIdentity, holderJWK *crypto.JWK) (*issuedCredential, error) {
	if p == nil {
		return nil, fmt.Errorf("plugin is unavailable")
	}
	configurationID = strings.TrimSpace(configurationID)
	if configurationID == "" {
		configurationID = defaultCredentialConfigurationID
	}
	configuration, ok := p.credentialConfigurations[configurationID]
	if !ok {
		return nil, fmt.Errorf("unsupported credential_configuration_id %q", configurationID)
	}
	driver, ok := p.issuerDrivers[configuration.Format]
	if !ok {
		return nil, fmt.Errorf("unsupported format %q", configuration.Format)
	}
	issued, err := driver.IssueCredential(subject, configuration, wallet, holderJWK)
	if err != nil {
		return nil, err
	}
	if issued != nil {
		issued.Format = strings.TrimSpace(configuration.Format)
	}
	return issued, nil
}

func (d *sdJWTCredentialIssuerDriver) IssueCredential(subject string, configuration credentialConfiguration, wallet *walletIdentity, holderJWK *crypto.JWK) (*issuedCredential, error) {
	if d == nil || d.plugin == nil {
		return nil, fmt.Errorf("sd-jwt credential issuer driver is unavailable")
	}
	if d.plugin.keySet == nil {
		return nil, fmt.Errorf("keyset is unavailable")
	}
	if wallet == nil {
		return nil, fmt.Errorf("wallet context is required")
	}
	now := time.Now().UTC()
	issuedAt := roundCredentialIssuanceTime(now)
	selectiveClaims := walletSelectiveClaims(wallet)
	claimNames := make([]string, 0, len(selectiveClaims))
	for claimName := range selectiveClaims {
		claimNames = append(claimNames, claimName)
	}
	sort.Strings(claimNames)
	disclosureDigests := make([]string, 0, len(claimNames))
	disclosureSegments := make([]string, 0, len(claimNames))
	for _, claimName := range claimNames {
		disclosure, err := vc.CreateSDJWTDisclosure(claimName, selectiveClaims[claimName], "")
		if err != nil {
			return nil, fmt.Errorf("create sd-jwt disclosure for %q: %w", claimName, err)
		}
		disclosureDigests = append(disclosureDigests, disclosure.Digest)
		disclosureSegments = append(disclosureSegments, disclosure.Encoded)
	}

	credentialID := d.plugin.randomValue(24)
	// SD-JWT VC draft 11 Section 3.2.2.2: "sub OPTIONAL. The identifier of the
	// Subject of the Verifiable Credential. The Issuer MAY use it to provide
	// the Subject identifier known by the Issuer. There is no requirement for
	// a binding to exist between sub and cnf claims." The identifier this
	// issuer knows the Subject by is the Mock IdP user id. The holder's key is
	// in cnf.
	claims := jwt.MapClaims{
		"_sd_alg": "sha-256",
		"_sd":     disclosureDigests,
		"iss":     nowIssuer(d.plugin.issuerID()),
		"sub":     subject,
		"iat":     issuedAt.Unix(),
		"nbf":     issuedAt.Unix(),
		"exp":     issuedAt.Add(jwtCredentialLifetime).Unix(),
		"jti":     credentialID,
		"vct":     configuration.VCT,
	}
	if configuration.ReferencesStatusList {
		statusListIndex, err := d.plugin.allocateStatusListIndex()
		if err != nil {
			return nil, err
		}
		claims["status"] = map[string]interface{}{
			"status_list": map[string]interface{}{
				"idx": statusListIndex,
				"uri": d.plugin.statusListURI(),
			},
		}
	}
	if holderJWK != nil && strings.TrimSpace(holderJWK.Kty) != "" {
		claims["cnf"] = map[string]interface{}{
			"jwk": *holderJWK,
		}
	}

	// Every SD-JWT VC is signed with the certificate-backed ES256 key, so a
	// recipient can validate the key by either Issuer Signature Mechanism of
	// SD-JWT VC draft 11 Section 3.5: the chain in x5c, leaf first and
	// without the trust anchor, or the key kid selects from JWT VC Issuer
	// Metadata (jwt_vc_issuer_metadata.go).
	issuerJWK, err := d.plugin.sdJWTVCSignerJWK()
	if err != nil {
		return nil, err
	}
	chain := d.plugin.mdocPKI.DocumentSignerChain()
	if len(chain) == 0 || chain[0] == nil {
		return nil, fmt.Errorf("certificate-backed credential signer chain is unavailable")
	}
	x5c := make([]string, 0, len(chain))
	for _, certificate := range chain {
		if certificate == nil {
			return nil, fmt.Errorf("certificate-backed credential signer chain contains an empty certificate")
		}
		x5c = append(x5c, base64.StdEncoding.EncodeToString(certificate.Raw))
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = "dc+sd-jwt"
	token.Header["kid"] = issuerJWK.Kid
	token.Header["x5c"] = x5c
	issuerSignedJWT, err := token.SignedString(d.plugin.mdocPKI.DocumentSignerKey())
	if err != nil {
		return nil, err
	}

	serialized := vc.BuildSDJWTSerialization(issuerSignedJWT, disclosureSegments, "")
	return &issuedCredential{
		Format:       configuration.Format,
		Credential:   serialized,
		CredentialID: credentialID,
	}, nil
}

// IssueCredential issues a VC Data Model 1.1 credential in the JWT encoding of
// Section 6.3.1. The credential is bound to the key the Wallet proved
// possession of: credentialSubject.id, and so sub, is the DID whose key the
// proof's kid named.
func (d *jwtVCCredentialIssuerDriver) IssueCredential(_ string, configuration credentialConfiguration, wallet *walletIdentity, holderJWK *crypto.JWK) (*issuedCredential, error) {
	if d == nil || d.plugin == nil {
		return nil, fmt.Errorf("jwt credential issuer driver is unavailable")
	}
	p := d.plugin
	if p.keySet == nil {
		return nil, fmt.Errorf("keyset is unavailable")
	}
	if wallet == nil {
		return nil, fmt.Errorf("wallet context is required")
	}
	holderDID, err := holderDIDFromProofKey(holderJWK)
	if err != nil {
		return nil, err
	}

	issuedAt := roundCredentialIssuanceTime(time.Now().UTC())
	// VC Data Model 1.1 Section 6.3.1: "iss MUST represent the issuer
	// property", "sub MUST represent the id property contained in the
	// credentialSubject", "nbf MUST represent issuanceDate" and "exp MUST
	// represent the expirationDate property". The credential carries no id, so
	// there is no jti.
	claims := jwt.MapClaims{
		"iss": nowIssuer(p.issuerID()),
		"sub": holderDID,
		"nbf": issuedAt.Unix(),
		"exp": issuedAt.Add(jwtCredentialLifetime).Unix(),
		"vc": map[string]interface{}{
			// Section 4.1: "Verifiable credentials and verifiable
			// presentations MUST include a @context property."
			"@context":          credentialContexts(configuration),
			"type":              credentialTypes(configuration),
			"credentialSubject": walletFullCredentialSubject(holderDID, wallet),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	// Section 6.3.1: "typ, if present, MUST be set to JWT."
	token.Header["typ"] = "JWT"
	// The key and its kid are read together, so a key rotation between the
	// two cannot put one key's kid on a Credential another key signed.
	signingKey, kid := p.keySet.RSASigningKey()
	token.Header["kid"] = kid
	signed, err := token.SignedString(signingKey)
	if err != nil {
		return nil, err
	}
	return &issuedCredential{
		Format:       configuration.Format,
		Credential:   signed,
		CredentialID: p.randomValue(24),
	}, nil
}

// holderDIDFromProofKey returns the DID a W3C credential is bound to: the DID
// of the DID URL the Wallet's proof named its key with. OID4VCI 1.0 Appendix
// F.1: "If the Credential is to be bound to a DID, the kid refers to a DID URL
// which identifies a particular key in the DID Document that the Credential is
// to be bound to." A W3C credential names its holder in credentialSubject.id,
// which VC Data Model 1.1 Section 4.2 requires to be a URI.
func holderDIDFromProofKey(holderJWK *crypto.JWK) (string, error) {
	if holderJWK == nil {
		return "", fmt.Errorf("a proof key is required to bind the credential to its holder")
	}
	holderDID, _, _ := strings.Cut(strings.TrimSpace(holderJWK.Kid), "#")
	if !strings.HasPrefix(holderDID, "did:") {
		return "", fmt.Errorf("the proof did not name its key with a DID URL, so there is no holder DID to bind the credential to")
	}
	return holderDID, nil
}

// IssueCredential issues a VC Data Model 1.1 credential secured with a Data
// Integrity proof. Like the JWT encodings, it is bound to the key the Wallet
// proved possession of, through credentialSubject.id.
func (d *ldpVCCredentialIssuerDriver) IssueCredential(_ string, configuration credentialConfiguration, wallet *walletIdentity, holderJWK *crypto.JWK) (*issuedCredential, error) {
	if d == nil || d.plugin == nil {
		return nil, fmt.Errorf("ldp_vc credential issuer driver is unavailable")
	}
	if d.plugin.keySet == nil {
		return nil, fmt.Errorf("keyset is unavailable")
	}
	if wallet == nil {
		return nil, fmt.Errorf("wallet context is required")
	}

	holderDID, err := holderDIDFromProofKey(holderJWK)
	if err != nil {
		return nil, err
	}

	issuedAt := roundCredentialIssuanceTime(time.Now().UTC())
	// The key that signs the proof and the did:jwk that names it are taken
	// from one read of the key set, so a key rotation during issuance cannot
	// leave the proof signed by a key the issuer DID does not name.
	signingKey, kid := d.plugin.keySet.ECSigningKey()
	if signingKey == nil {
		return nil, fmt.Errorf("issuer ec key is unavailable")
	}
	issuerJWK := crypto.JWKFromECPublicKey(&signingKey.PublicKey, kid)
	issuerDID, err := vc.DIDJWKFromJSON(issuerJWK)
	if err != nil {
		return nil, fmt.Errorf("derive issuer did:jwk: %w", err)
	}
	expiry := issuedAt.Add(jwtCredentialLifetime)
	credential := map[string]interface{}{
		"@context": credentialContexts(configuration),
		"type":     credentialTypes(configuration),
		"issuer": map[string]interface{}{
			"id":   issuerDID,
			"name": "ProtocolSoup Issuer",
		},
		"issuanceDate":      issuedAt.Format(time.RFC3339),
		"expirationDate":    expiry.Format(time.RFC3339),
		"credentialSubject": walletFullCredentialSubject(holderDID, wallet),
	}
	securedCredential, err := vc.SecureDataIntegrityDocument(
		credential,
		map[string]interface{}{
			"created":            issuedAt.Format(time.RFC3339),
			"proofPurpose":       "assertionMethod",
			"verificationMethod": vc.DefaultVerificationMethodID(issuerDID),
		},
		issuerJWK,
		func(data []byte) ([]byte, error) {
			digest := sha256.Sum256(data)
			rValue, sValue, signErr := ecdsa.Sign(rand.Reader, signingKey, digest[:])
			if signErr != nil {
				return nil, signErr
			}
			componentSize := 32
			signature := make([]byte, componentSize*2)
			rBytes := rValue.Bytes()
			sBytes := sValue.Bytes()
			copy(signature[componentSize-len(rBytes):componentSize], rBytes)
			copy(signature[len(signature)-len(sBytes):], sBytes)
			return signature, nil
		},
	)
	if err != nil {
		return nil, err
	}
	return &issuedCredential{
		Format:       configuration.Format,
		Credential:   securedCredential,
		CredentialID: d.plugin.randomValue(24),
	}, nil
}

// IssueCredential issues an ISO/IEC 18013-5 mDL in the OID4VCI mso_mdoc format.
// It binds the holder device key from the proof into the MSO, builds the
// issuer-signed namespaces and value digests (internal/mdoc), signs
// IssuerAuth (COSE_Sign1) with the document-signer key attaching the DS
// x5chain, and returns the credential as base64url-encoded CBOR of IssuerSigned
// (OID4VCI 1.0 Appendix A.2 mso_mdoc; the credential value is the base64url of
// the ISO 18013-5 IssuerSigned structure).
func (d *msoMdocCredentialIssuerDriver) IssueCredential(subject string, configuration credentialConfiguration, wallet *walletIdentity, holderJWK *crypto.JWK) (*issuedCredential, error) {
	if d == nil || d.plugin == nil {
		return nil, fmt.Errorf("mso_mdoc credential issuer driver is unavailable")
	}
	if d.plugin.mdocPKI == nil {
		return nil, fmt.Errorf("mso_mdoc issuer pki is unavailable")
	}
	if wallet == nil {
		return nil, fmt.Errorf("wallet context is required")
	}

	// The device key is the holder's, supplied in the proof, never generated at
	// the issuer (ISO/IEC 18013-5 clause 9.1.2 deviceKeyInfo.deviceKey). mdoc
	// device keys are EC2/P-256 COSE keys.
	if holderJWK == nil || strings.TrimSpace(holderJWK.Kty) == "" {
		return nil, fmt.Errorf("mso_mdoc issuance requires a device key bound in the proof")
	}
	if !strings.EqualFold(strings.TrimSpace(holderJWK.Kty), "EC") {
		return nil, fmt.Errorf("mso_mdoc device key must be EC (P-256), got kty %q", holderJWK.Kty)
	}
	if crv := strings.TrimSpace(holderJWK.Crv); crv != "" && crv != "P-256" {
		return nil, fmt.Errorf("mso_mdoc device key must use curve P-256, got %q", crv)
	}
	devicePub, err := crypto.ParseECPublicKeyFromJWK(*holderJWK)
	if err != nil {
		return nil, fmt.Errorf("parse device key from proof: %w", err)
	}
	deviceKey, err := intcose.ECPublicKeyToCOSEKey(devicePub)
	if err != nil {
		return nil, fmt.Errorf("convert device key to COSE_Key: %w", err)
	}

	docType := strings.TrimSpace(configuration.Doctype)
	if docType == "" {
		docType = mdoc.DocTypeMDL
	}

	now := time.Now().UTC()
	issuedAt := roundCredentialIssuanceTime(now)
	credentialID := d.plugin.randomValue(24)

	items, err := buildMDLIssuerSignedItems(issuedAt, wallet, d.plugin.mdocPKI)
	if err != nil {
		return nil, fmt.Errorf("build mDL data elements: %w", err)
	}
	nameSpaces, err := mdoc.BuildIssuerNameSpaces(map[mdoc.NameSpace][]mdoc.IssuerSignedItem{
		mdoc.NameSpaceMDL: items,
	})
	if err != nil {
		return nil, fmt.Errorf("build issuer namespaces: %w", err)
	}
	valueDigests, err := mdoc.BuildValueDigests(nameSpaces, mdoc.DigestAlgorithmSHA256)
	if err != nil {
		return nil, fmt.Errorf("build value digests: %w", err)
	}

	validity := mdoc.ValidityInfo{
		Signed:     issuedAt,
		ValidFrom:  issuedAt,
		ValidUntil: issuedAt.Add(msoValidity),
	}
	mso := mdoc.BuildMSO(valueDigests, deviceKey, docType, validity)
	msoBytes, err := mdoc.EncodeMSOBytes(mso)
	if err != nil {
		return nil, fmt.Errorf("encode MSO: %w", err)
	}
	issuerAuth, err := mdoc.BuildIssuerAuth(msoBytes, d.plugin.mdocPKI.DocumentSignerKey(), d.plugin.mdocPKI.DocumentSignerChain())
	if err != nil {
		return nil, fmt.Errorf("sign IssuerAuth: %w", err)
	}

	issuerSigned := mdoc.IssuerSigned{NameSpaces: nameSpaces, IssuerAuth: issuerAuth}
	encoded, err := mdoc.EncodeIssuerSigned(issuerSigned)
	if err != nil {
		return nil, fmt.Errorf("encode IssuerSigned: %w", err)
	}
	credential := base64.RawURLEncoding.EncodeToString(encoded)

	return &issuedCredential{
		Format:       configuration.Format,
		Credential:   credential,
		CredentialID: credentialID,
	}, nil
}

// buildMDLIssuerSignedItems assembles the org.iso.18013.5.1 data elements from
// the issuer's identity record and current issuance context. It never invents
// identity attributes from unrelated fields.
func buildMDLIssuerSignedItems(now time.Time, wallet *walletIdentity, pki *mdoc.IssuerPKI) ([]mdoc.IssuerSignedItem, error) {
	if wallet == nil {
		return nil, fmt.Errorf("wallet identity is required")
	}
	country := pki.Country()
	if country == "" {
		country = "US"
	}
	authority := pki.Organization()
	if authority == "" {
		authority = "ProtocolSoup"
	}

	birthDate, err := time.Parse("2006-01-02", strings.TrimSpace(wallet.Birthdate))
	if err != nil {
		return nil, fmt.Errorf("identity record has no valid birthdate: %w", err)
	}
	documentNumber := strings.TrimSpace(wallet.Claims["mdl_document_number"])
	if documentNumber == "" {
		return nil, fmt.Errorf("identity record is missing mdl_document_number")
	}
	privilegeCodes := splitNonEmptyCSV(wallet.Claims["mdl_driving_privilege_codes"])
	if len(privilegeCodes) == 0 {
		return nil, fmt.Errorf("identity record is missing mdl_driving_privilege_codes")
	}
	licenceExpiry := now.Add(mdlLicenceValidity)
	age := now.Year() - birthDate.Year()
	birthdayThisYear := time.Date(now.Year(), birthDate.Month(), birthDate.Day(), 0, 0, 0, 0, time.UTC)
	if now.Before(birthdayThisYear) {
		age--
	}
	ageOver21 := age >= 21
	portrait, err := generatedMDLPortrait(wallet)
	if err != nil {
		return nil, err
	}

	drivingPrivileges := make([]map[string]interface{}, 0, len(privilegeCodes))
	for _, privilegeCode := range privilegeCodes {
		drivingPrivileges = append(drivingPrivileges, map[string]interface{}{
			"vehicle_category_code": "B",
			"issue_date":            intcose.FullDate(now),
			"expiry_date":           intcose.FullDate(licenceExpiry),
		})
		drivingPrivileges[len(drivingPrivileges)-1]["vehicle_category_code"] = privilegeCode
	}

	elements := []struct {
		id    string
		value any
	}{
		{"family_name", strings.TrimSpace(wallet.FamilyName)},
		{"given_name", strings.TrimSpace(wallet.GivenName)},
		{"birth_date", intcose.FullDate(birthDate)},
		{"issue_date", intcose.FullDate(now)},
		{"expiry_date", intcose.FullDate(licenceExpiry)},
		{"issuing_country", country},
		{"issuing_authority", authority},
		{"document_number", documentNumber},
		{"portrait", portrait},
		{"un_distinguishing_sign", unDistinguishingSign(country)},
		{"driving_privileges", drivingPrivileges},
		{"age_over_21", ageOver21},
	}

	items := make([]mdoc.IssuerSignedItem, 0, len(elements))
	for index, element := range elements {
		item, err := mdoc.NewIssuerSignedItem(mdoc.DigestID(index), element.id, element.value)
		if err != nil {
			return nil, fmt.Errorf("create item %q: %w", element.id, err)
		}
		items = append(items, item)
	}
	return items, nil
}

// generatedMDLPortrait creates a valid JPEG avatar from the identity record.
// It is intentionally stylized so the demo identity cannot be mistaken for a
// photograph of a real person, while still carrying real image bytes through
// the ISO/IEC 18013-5 issuance and verification paths.
func generatedMDLPortrait(wallet *walletIdentity) ([]byte, error) {
	const (
		width  = 96
		height = 128
	)
	seed := sha256.Sum256([]byte(strings.TrimSpace(wallet.GivenName) + "\x00" + strings.TrimSpace(wallet.FamilyName)))
	background := color.RGBA{R: 210 + seed[0]%30, G: 220 + seed[1]%25, B: 225 + seed[2]%25, A: 255}
	hair := color.RGBA{R: 35 + seed[3]%70, G: 25 + seed[4]%55, B: 20 + seed[5]%45, A: 255}
	skin := color.RGBA{R: 190 + seed[6]%50, G: 135 + seed[7]%55, B: 100 + seed[8]%45, A: 255}
	shirt := color.RGBA{R: 35 + seed[9]%120, G: 55 + seed[10]%120, B: 85 + seed[11]%120, A: 255}

	portrait := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			pixel := background
			if dx, dy := x-width/2, y-54; dx*dx*4+dy*dy*3 <= 38*38*3 {
				pixel = skin
			}
			if dx, dy := x-width/2, y-38; dy < 0 && dx*dx+dy*dy <= 34*34 {
				pixel = hair
			}
			if y >= 96 && (x-48)*(x-48) <= (y-90)*(y-90) {
				pixel = shirt
			}
			if y >= 52 && y <= 57 && (x == 35 || x == 36 || x == 59 || x == 60) {
				pixel = color.RGBA{R: 30, G: 30, B: 30, A: 255}
			}
			portrait.SetRGBA(x, y, pixel)
		}
	}
	var encoded bytes.Buffer
	if err := jpeg.Encode(&encoded, portrait, &jpeg.Options{Quality: 90}); err != nil {
		return nil, fmt.Errorf("encode identity-derived mDL portrait: %w", err)
	}
	return encoded.Bytes(), nil
}

func splitNonEmptyCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		if value := strings.TrimSpace(part); value != "" {
			values = append(values, value)
		}
	}
	return values
}

// unDistinguishingSign maps an ISO 3166-1 country code to its UN distinguishing
// sign where known (ISO/IEC 18013-5 references the UN vehicle sign), falling
// back to the country code.
func unDistinguishingSign(country string) string {
	switch strings.ToUpper(country) {
	case "US":
		return "USA"
	case "AU":
		return "AUS"
	case "DE":
		return "D"
	case "GB":
		return "UK"
	case "NL":
		return "NL"
	case "FR":
		return "F"
	default:
		return strings.ToUpper(country)
	}
}

func walletSelectiveClaims(wallet *walletIdentity) map[string]interface{} {
	claims := map[string]interface{}{
		"family_name": wallet.FamilyName,
		"given_name":  wallet.GivenName,
	}
	if wallet.Department != "" {
		claims["department"] = wallet.Department
	}
	if wallet.Degree != "" {
		claims["degree"] = wallet.Degree
	}
	if wallet.GraduationYear > 0 {
		claims["graduation_year"] = wallet.GraduationYear
	}
	return claims
}

func walletFullCredentialSubject(subject string, wallet *walletIdentity) map[string]interface{} {
	credentialSubject := map[string]interface{}{
		"id": subject,
	}
	for claimName, claimValue := range walletSelectiveClaims(wallet) {
		credentialSubject[claimName] = claimValue
	}
	return credentialSubject
}

func credentialTypes(configuration credentialConfiguration) []string {
	if len(configuration.CredentialTypes) == 0 {
		return []string{"VerifiableCredential", "UniversityDegreeCredential"}
	}
	return append([]string{}, configuration.CredentialTypes...)
}

func credentialContexts(configuration credentialConfiguration) []string {
	if len(configuration.Contexts) == 0 {
		return []string{"https://www.w3.org/2018/credentials/v1", vc.UniversityDegreeContextV1}
	}
	return append([]string{}, configuration.Contexts...)
}
