package mdoc

import (
	"crypto/rand"
	"crypto/x509"
	"reflect"
	"testing"
	"time"

	intcose "github.com/ParleSec/ProtocolSoup/internal/cose"
)

func testPKIParams() PKIParams {
	return DefaultPKIParams("https://issuer.test/oid4vci")
}

// TestIACAProfileConformsToAnnexB checks the IACA root against ISO/IEC 18013-5
// Table B.1: self-signed, keyCertSign+cRLSign only, CA with pathLen 0, a CRL
// distribution point, issuerAltName, and a validity inside the 20-year maximum.
func TestIACAProfileConformsToAnnexB(t *testing.T) {
	pki, err := GenerateIssuerPKI(testPKIParams())
	if err != nil {
		t.Fatalf("GenerateIssuerPKI: %v", err)
	}
	iaca := pki.IACACertificate()

	if !iaca.IsCA {
		t.Error("IACA must be a CA (Table B.1 Basic Constraints CA=TRUE)")
	}
	if iaca.MaxPathLen != 0 || !iaca.MaxPathLenZero {
		t.Errorf("IACA pathLenConstraint must be 0, got MaxPathLen=%d MaxPathLenZero=%v", iaca.MaxPathLen, iaca.MaxPathLenZero)
	}
	wantKU := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	if iaca.KeyUsage != wantKU {
		t.Errorf("IACA keyUsage = %b, want %b (keyCertSign|cRLSign)", iaca.KeyUsage, wantKU)
	}
	if len(iaca.CRLDistributionPoints) == 0 {
		t.Error("IACA must carry a CRL distribution point (Table B.1)")
	}
	if !hasExtension(iaca, "2.5.29.18") {
		t.Error("IACA must carry issuerAltName (Table B.1)")
	}
	if len(iaca.Subject.Country) == 0 || len(iaca.Subject.Organization) == 0 {
		t.Error("IACA subject must include countryName and organizationName (Table B.1)")
	}
	// Self-signed: subject == issuer and it verifies its own signature.
	if !reflect.DeepEqual(iaca.RawSubject, iaca.RawIssuer) {
		t.Error("IACA subject must equal issuer (self-signed root)")
	}
	if err := iaca.CheckSignatureFrom(iaca); err != nil {
		t.Errorf("IACA must be self-signed: %v", err)
	}
	span := iaca.NotAfter.Sub(iaca.NotBefore)
	if span > iacaMaxValidity {
		t.Errorf("IACA validity %s exceeds the Table B.1 20-year maximum", span)
	}
}

// TestDSProfileConformsToAnnexB checks the document signer against ISO/IEC
// 18013-5 Table B.3: digitalSignature only, the mDL DS EKU OID, CA=FALSE,
// authorityKeyId bound to the IACA, validity inside the 457-day maximum, and a
// valid path to the IACA root.
func TestDSProfileConformsToAnnexB(t *testing.T) {
	pki, err := GenerateIssuerPKI(testPKIParams())
	if err != nil {
		t.Fatalf("GenerateIssuerPKI: %v", err)
	}
	ds := pki.DocumentSignerCertificate()
	iaca := pki.IACACertificate()

	if ds.IsCA {
		t.Error("DS must not be a CA (Table B.3 Basic Constraints CA=FALSE)")
	}
	if ds.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("DS keyUsage = %b, want digitalSignature only", ds.KeyUsage)
	}
	if !hasExtKeyUsageOID(ds, OIDExtKeyUsageMDLDS) {
		t.Errorf("DS must carry the mDL DS extended key usage %s (Table B.3)", OIDExtKeyUsageMDLDS)
	}
	if len(ds.CRLDistributionPoints) == 0 {
		t.Error("DS must carry a CRL distribution point (Table B.3)")
	}
	if !hasExtension(ds, "2.5.29.18") {
		t.Error("DS must carry issuerAltName (Table B.3)")
	}
	if len(ds.URIs) != 1 || ds.URIs[0].String() != "https://issuer.test/oid4vci" {
		t.Errorf("DS subjectAltName URIs = %v, want the Credential Issuer Identifier", ds.URIs)
	}
	if string(ds.AuthorityKeyId) != string(iaca.SubjectKeyId) {
		t.Error("DS authorityKeyId must match the IACA subjectKeyId (Table B.3)")
	}
	span := ds.NotAfter.Sub(ds.NotBefore)
	if span > dsMaxValidity {
		t.Errorf("DS validity %s exceeds the Table B.3 457-day maximum", span)
	}
	if ds.NotAfter.After(iaca.NotAfter) {
		t.Error("DS must not outlive the IACA root")
	}
	// The DS must chain to the IACA root.
	roots := pki.TrustAnchors()
	if _, err := ds.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Errorf("DS must validate against the IACA root: %v", err)
	}
}

// TestCertificateValidityPeriodsMatchParams checks that the backdate is part
// of each certificate's validity period, which stays at the configured length
// (and so inside the Annex B maximums PKIParams enforces), and that the DS is
// never valid before the IACA.
func TestCertificateValidityPeriodsMatchParams(t *testing.T) {
	params := testPKIParams()
	pki, err := GenerateIssuerPKI(params)
	if err != nil {
		t.Fatalf("GenerateIssuerPKI: %v", err)
	}
	ds := pki.DocumentSignerCertificate()
	iaca := pki.IACACertificate()

	if iaca.NotBefore.After(ds.NotBefore) {
		t.Errorf("IACA notBefore %s is after the DS notBefore %s", iaca.NotBefore, ds.NotBefore)
	}
	if span := ds.NotAfter.Sub(ds.NotBefore); span != params.DSValidity {
		t.Errorf("DS validity period = %s, want %s", span, params.DSValidity)
	}
	if span := iaca.NotAfter.Sub(iaca.NotBefore); span != params.IACAValidity {
		t.Errorf("IACA validity period = %s, want %s", span, params.IACAValidity)
	}
}

// TestDocumentSignerChainExcludesRoot confirms the x5chain carries only the DS
// leaf, not the IACA root (the root is the verifier's configured trust anchor).
func TestDocumentSignerChainExcludesRoot(t *testing.T) {
	pki, err := GenerateIssuerPKI(testPKIParams())
	if err != nil {
		t.Fatalf("GenerateIssuerPKI: %v", err)
	}
	chain := pki.DocumentSignerChain()
	if len(chain) != 1 {
		t.Fatalf("expected x5chain length 1 (DS leaf only), got %d", len(chain))
	}
	if !reflect.DeepEqual(chain[0].Raw, pki.DocumentSignerCertificate().Raw) {
		t.Error("x5chain[0] must be the DS leaf certificate")
	}
}

// TestPKIParamsRejectOverlongValidity ensures the profile caps are enforced.
func TestPKIParamsRejectOverlongValidity(t *testing.T) {
	params := testPKIParams()
	params.DSValidity = 500 * 24 * time.Hour // > 457 days
	if _, err := GenerateIssuerPKI(params); err == nil {
		t.Fatal("expected error for DS validity beyond the Annex B maximum")
	}

	params = testPKIParams()
	params.IACAValidity = 21 * 365 * 24 * time.Hour // > 20 years
	if _, err := GenerateIssuerPKI(params); err == nil {
		t.Fatal("expected error for IACA validity beyond the Annex B maximum")
	}
}

// TestLoadOrCreateIssuerPKIPersists confirms the PKI is stable across reloads:
// the same IACA, DS certificate, and DS key are returned (no regeneration).
func TestLoadOrCreateIssuerPKIPersists(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateIssuerPKI(dir, testPKIParams())
	if err != nil {
		t.Fatalf("first LoadOrCreateIssuerPKI: %v", err)
	}
	second, err := LoadOrCreateIssuerPKI(dir, testPKIParams())
	if err != nil {
		t.Fatalf("second LoadOrCreateIssuerPKI: %v", err)
	}
	if !reflect.DeepEqual(first.IACACertificate().Raw, second.IACACertificate().Raw) {
		t.Error("IACA certificate must be stable across reloads")
	}
	if !reflect.DeepEqual(first.DocumentSignerCertificate().Raw, second.DocumentSignerCertificate().Raw) {
		t.Error("DS certificate must be stable across reloads")
	}
	firstDSKey, err := first.DocumentSignerKey().Bytes()
	if err != nil {
		t.Fatalf("encode first DS private key: %v", err)
	}
	secondDSKey, err := second.DocumentSignerKey().Bytes()
	if err != nil {
		t.Fatalf("encode second DS private key: %v", err)
	}
	if !reflect.DeepEqual(firstDSKey, secondDSKey) {
		t.Error("DS private key must be stable across reloads")
	}
}

// TestLoadIssuerPKIReissuesADocumentSignerThatNamesAnotherIssuer covers a store
// whose document signer certificate names no Credential Issuer, and one whose
// issuer URL has changed. The certificate is replaced and persisted. The trust
// anchor and the signing key stay.
func TestLoadIssuerPKIReissuesADocumentSignerThatNamesAnotherIssuer(t *testing.T) {
	dir := t.TempDir()
	stored, err := GenerateIssuerPKI(testPKIParams())
	if err != nil {
		t.Fatalf("GenerateIssuerPKI: %v", err)
	}
	template := *stored.dsCert
	template.URIs = nil
	template.ExtraExtensions = nil
	for _, extension := range stored.dsCert.Extensions {
		if extension.Id.Equal(oidIssuerAltName) {
			template.ExtraExtensions = append(template.ExtraExtensions, extension)
		}
	}
	unnamed, err := x509.CreateCertificate(rand.Reader, &template, stored.iacaCert, &stored.dsKey.PublicKey, stored.iacaKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	if stored.dsCert, err = x509.ParseCertificate(unnamed); err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if err := stored.persist(dir); err != nil {
		t.Fatalf("persist: %v", err)
	}

	for _, issuer := range []string{"https://issuer.test/oid4vci", "https://moved.test/oid4vci"} {
		loaded, err := LoadOrCreateIssuerPKI(dir, DefaultPKIParams(issuer))
		if err != nil {
			t.Fatalf("LoadOrCreateIssuerPKI(%s): %v", issuer, err)
		}
		ds := loaded.DocumentSignerCertificate()
		if len(ds.URIs) != 1 || ds.URIs[0].String() != issuer {
			t.Fatalf("DS subjectAltName URIs = %v, want %s", ds.URIs, issuer)
		}
		if !loaded.IACACertificate().Equal(stored.iacaCert) || !loaded.DocumentSignerKey().Equal(stored.dsKey) {
			t.Fatal("the trust anchor and the signing key must not change")
		}
		if err := validateDocumentSignerCertificate(ds); err != nil {
			t.Fatalf("reissued certificate: %v", err)
		}
		if _, err := ds.Verify(x509.VerifyOptions{Roots: stored.TrustAnchors(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			t.Fatalf("reissued certificate must chain to the stored IACA: %v", err)
		}
		again, err := LoadOrCreateIssuerPKI(dir, DefaultPKIParams(issuer))
		if err != nil {
			t.Fatalf("LoadOrCreateIssuerPKI again: %v", err)
		}
		if !again.DocumentSignerCertificate().Equal(ds) {
			t.Fatal("the reissued certificate must be persisted")
		}
	}
}

// TestIssuerSignedRoundTripVerifiesAgainstTrustAnchor exercises the full
// issuance shape: build IssuerSigned signed by the DS key, encode to the wire,
// decode, and verify against the IACA trust anchor.
func TestIssuerSignedRoundTripVerifiesAgainstTrustAnchor(t *testing.T) {
	pki, err := GenerateIssuerPKI(testPKIParams())
	if err != nil {
		t.Fatalf("GenerateIssuerPKI: %v", err)
	}
	now := time.Now().Truncate(time.Second).UTC()

	item, err := NewIssuerSignedItem(0, "family_name", "Citizen")
	if err != nil {
		t.Fatalf("NewIssuerSignedItem: %v", err)
	}
	dateItem, err := NewIssuerSignedItem(1, "birth_date", intcose.FullDate(now.AddDate(-30, 0, 0)))
	if err != nil {
		t.Fatalf("NewIssuerSignedItem date: %v", err)
	}
	ns, err := BuildIssuerNameSpaces(map[NameSpace][]IssuerSignedItem{NameSpaceMDL: {item, dateItem}})
	if err != nil {
		t.Fatalf("BuildIssuerNameSpaces: %v", err)
	}
	vd, err := BuildValueDigests(ns, DigestAlgorithmSHA256)
	if err != nil {
		t.Fatalf("BuildValueDigests: %v", err)
	}

	devKeyCOSE, err := intcose.ECPublicKeyToCOSEKey(&pki.DocumentSignerKey().PublicKey)
	if err != nil {
		t.Fatalf("device COSE key: %v", err)
	}
	mso := BuildMSO(vd, devKeyCOSE, DocTypeMDL, ValidityInfo{Signed: now, ValidFrom: now, ValidUntil: now.Add(48 * time.Hour)})
	msoBytes, err := EncodeMSOBytes(mso)
	if err != nil {
		t.Fatalf("EncodeMSOBytes: %v", err)
	}
	issuerAuth, err := BuildIssuerAuth(msoBytes, pki.DocumentSignerKey(), pki.DocumentSignerChain())
	if err != nil {
		t.Fatalf("BuildIssuerAuth: %v", err)
	}

	issuerSigned := IssuerSigned{NameSpaces: ns, IssuerAuth: issuerAuth}
	encoded, err := EncodeIssuerSigned(issuerSigned)
	if err != nil {
		t.Fatalf("EncodeIssuerSigned: %v", err)
	}

	decoded, err := DecodeIssuerSigned(encoded)
	if err != nil {
		t.Fatalf("DecodeIssuerSigned: %v", err)
	}
	if _, err := VerifyIssuerSigned(decoded, pki.TrustAnchors(), now.Add(time.Hour)); err != nil {
		t.Fatalf("VerifyIssuerSigned against IACA trust anchor: %v", err)
	}

	// An unrelated trust anchor must be rejected (the DS chains only to its IACA).
	other, err := GenerateIssuerPKI(testPKIParams())
	if err != nil {
		t.Fatalf("second GenerateIssuerPKI: %v", err)
	}
	if _, err := VerifyIssuerSigned(decoded, other.TrustAnchors(), now.Add(time.Hour)); err == nil {
		t.Fatal("expected verification failure against an unrelated IACA root")
	}
}

func hasExtension(cert *x509.Certificate, oid string) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.String() == oid {
			return true
		}
	}
	return false
}

func hasExtKeyUsageOID(cert *x509.Certificate, oid []int) bool {
	for _, got := range cert.UnknownExtKeyUsage {
		if got.Equal(oid) {
			return true
		}
	}
	return false
}

// TestRevocationListConformsToRFC5280 checks the IACA CRL against the RFC 5280
// Section 5 profile: signed by the IACA, nextUpdate present (5.1.2.5), no
// revoked certificates list when nothing is revoked (5.1.2.6), the authority
// key identifier by the key identifier method (5.2.1), and a non-critical CRL
// number that differs between CRLs with different thisUpdate values (5.2.3).
func TestRevocationListConformsToRFC5280(t *testing.T) {
	pki, err := GenerateIssuerPKI(testPKIParams())
	if err != nil {
		t.Fatalf("GenerateIssuerPKI: %v", err)
	}
	issuedAt := time.Now()
	der, err := pki.RevocationList(issuedAt)
	if err != nil {
		t.Fatalf("RevocationList: %v", err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("ParseRevocationList: %v", err)
	}
	iaca := pki.IACACertificate()
	if err := crl.CheckSignatureFrom(iaca); err != nil {
		t.Errorf("CRL is not signed by the IACA: %v", err)
	}
	if crl.NextUpdate.IsZero() || !crl.NextUpdate.After(crl.ThisUpdate) {
		t.Errorf("nextUpdate %s must follow thisUpdate %s", crl.NextUpdate, crl.ThisUpdate)
	}
	if len(crl.RevokedCertificateEntries) != 0 {
		t.Errorf("CRL lists %d revoked certificates, want none", len(crl.RevokedCertificateEntries))
	}
	if !reflect.DeepEqual(crl.AuthorityKeyId, iaca.SubjectKeyId) {
		t.Errorf("authorityKeyIdentifier = %x, want the IACA subjectKeyIdentifier %x", crl.AuthorityKeyId, iaca.SubjectKeyId)
	}
	crlNumberOID := []int{2, 5, 29, 20}
	found := false
	for _, extension := range crl.Extensions {
		if extension.Id.Equal(crlNumberOID) {
			found = true
			if extension.Critical {
				t.Error("CRL number extension must be non-critical")
			}
		}
	}
	if !found || crl.Number == nil {
		t.Fatal("CRL number extension is missing")
	}

	laterDER, err := pki.RevocationList(issuedAt.Add(time.Second))
	if err != nil {
		t.Fatalf("RevocationList (later): %v", err)
	}
	later, err := x509.ParseRevocationList(laterDER)
	if err != nil {
		t.Fatalf("ParseRevocationList (later): %v", err)
	}
	if later.Number.Cmp(crl.Number) <= 0 {
		t.Errorf("later CRL number %s must exceed %s", later.Number, crl.Number)
	}
}
