package mdoc

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
	ds := testDocumentSigner(t, pki).Certificate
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
	ds := testDocumentSigner(t, pki).Certificate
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
	chain := testDocumentSigner(t, pki).Chain()
	if len(chain) != 1 {
		t.Fatalf("expected x5chain length 1 (DS leaf only), got %d", len(chain))
	}
	if !reflect.DeepEqual(chain[0].Raw, testDocumentSigner(t, pki).Certificate.Raw) {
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
	if !reflect.DeepEqual(testDocumentSigner(t, first).Certificate.Raw, testDocumentSigner(t, second).Certificate.Raw) {
		t.Error("DS certificate must be stable across reloads")
	}
	firstDSKey, err := testDocumentSigner(t, first).Key.Bytes()
	if err != nil {
		t.Fatalf("encode first DS private key: %v", err)
	}
	secondDSKey, err := testDocumentSigner(t, second).Key.Bytes()
	if err != nil {
		t.Fatalf("encode second DS private key: %v", err)
	}
	if !reflect.DeepEqual(firstDSKey, secondDSKey) {
		t.Error("DS private key must be stable across reloads")
	}
}

// TestLoadIssuerPKIReissuesADocumentSignerThatNamesAnotherIssuer covers a store
// whose document signer certificates name no Credential Issuer, and one whose
// issuer URL has changed. The certificate of the signer in use and of the next
// signer is replaced and persisted. The trust anchor, the signing keys and the
// validity periods stay, so each signer is replaced when it was going to be.
func TestLoadIssuerPKIReissuesADocumentSignerThatNamesAnotherIssuer(t *testing.T) {
	dir := t.TempDir()
	stored, first, _ := newRotatingPKI(t)
	// Inside the lead time the store holds the next signer as well.
	at := first.Certificate.NotAfter.Add(-testSignedValidity - time.Hour)
	if published := mustPublished(t, stored, at); len(published) != 2 {
		t.Fatalf("%d certificates are published inside the lead time, want the current one and the next", len(published))
	}
	root := stored.roots[0]
	for _, signer := range []*DocumentSigner{&stored.signer, stored.next} {
		template := *signer.Certificate
		template.URIs = nil
		template.ExtraExtensions = nil
		for _, extension := range signer.Certificate.Extensions {
			if extension.Id.Equal(oidIssuerAltName) {
				template.ExtraExtensions = append(template.ExtraExtensions, extension)
			}
		}
		unnamed, err := x509.CreateCertificate(rand.Reader, &template, root.cert, &signer.Key.PublicKey, root.key)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		if signer.Certificate, err = x509.ParseCertificate(unnamed); err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}
	}
	before := []DocumentSigner{stored.signer, *stored.next}
	if err := stored.persist(dir); err != nil {
		t.Fatalf("persist: %v", err)
	}

	for _, issuer := range []string{"https://issuer.test/oid4vci", "https://moved.test/oid4vci"} {
		params := DefaultPKIParams(issuer)
		params.DSSignedValidity = testSignedValidity
		loaded, err := LoadOrCreateIssuerPKI(dir, params)
		if err != nil {
			t.Fatalf("LoadOrCreateIssuerPKI(%s): %v", issuer, err)
		}
		signer, err := loaded.DocumentSigner(at)
		if err != nil {
			t.Fatalf("DocumentSigner: %v", err)
		}
		if !signer.Key.Equal(before[0].Key) || !loaded.IACACertificate().Equal(root.cert) {
			t.Fatal("the trust anchor and the signing key must not change")
		}
		published := mustPublished(t, loaded, at)
		if len(published) != len(before) {
			t.Fatalf("%d certificates are published, want %d", len(published), len(before))
		}
		for i, cert := range published {
			if len(cert.URIs) != 1 || cert.URIs[0].String() != issuer {
				t.Fatalf("DS %d subjectAltName URIs = %v, want %s", i, cert.URIs, issuer)
			}
			if !before[i].Key.PublicKey.Equal(cert.PublicKey) {
				t.Fatalf("DS %d was reissued for another key", i)
			}
			if !cert.NotBefore.Equal(before[i].Certificate.NotBefore) || !cert.NotAfter.Equal(before[i].Certificate.NotAfter) {
				t.Fatalf("DS %d validity period changed: %s to %s, was %s to %s", i, cert.NotBefore, cert.NotAfter, before[i].Certificate.NotBefore, before[i].Certificate.NotAfter)
			}
			if err := validateDocumentSignerCertificate(cert); err != nil {
				t.Fatalf("reissued certificate %d: %v", i, err)
			}
			if _, err := cert.Verify(x509.VerifyOptions{Roots: stored.TrustAnchors(), CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
				t.Fatalf("reissued certificate %d must chain to the stored IACA: %v", i, err)
			}
		}
		again, err := LoadOrCreateIssuerPKI(dir, params)
		if err != nil {
			t.Fatalf("LoadOrCreateIssuerPKI again: %v", err)
		}
		republished := mustPublished(t, again, at)
		if len(republished) != len(published) || !republished[0].Equal(published[0]) || !republished[1].Equal(published[1]) {
			t.Fatal("the reissued certificates must be persisted")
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

	devKeyCOSE, err := intcose.ECPublicKeyToCOSEKey(&testDocumentSigner(t, pki).Key.PublicKey)
	if err != nil {
		t.Fatalf("device COSE key: %v", err)
	}
	mso := BuildMSO(vd, devKeyCOSE, DocTypeMDL, ValidityInfo{Signed: now, ValidFrom: now, ValidUntil: now.Add(48 * time.Hour)})
	msoBytes, err := EncodeMSOBytes(mso)
	if err != nil {
		t.Fatalf("EncodeMSOBytes: %v", err)
	}
	issuerAuth, err := BuildIssuerAuth(msoBytes, testDocumentSigner(t, pki).Key, testDocumentSigner(t, pki).Chain())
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
	distributionPoint := pki.IACACertificate().CRLDistributionPoints[0]
	der, found, err := pki.RevocationList(issuedAt, distributionPoint)
	if err != nil || !found {
		t.Fatalf("RevocationList: found=%v err=%v", found, err)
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
	found = false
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

	laterDER, _, err := pki.RevocationList(issuedAt.Add(time.Second), distributionPoint)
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

// testDocumentSigner returns the issuer PKI's current document signer.
func testDocumentSigner(t testing.TB, pki *IssuerPKI) DocumentSigner {
	t.Helper()
	signer, err := pki.DocumentSigner(time.Now())
	if err != nil {
		t.Fatalf("document signer: %v", err)
	}
	return signer
}

const (
	day                = 24 * time.Hour
	testSignedValidity = 180 * day
)

func rotatingPKIParams() PKIParams {
	params := testPKIParams()
	params.DSSignedValidity = testSignedValidity
	return params
}

func newRotatingPKI(t *testing.T) (*IssuerPKI, DocumentSigner, time.Time) {
	t.Helper()
	pki, err := GenerateIssuerPKI(rotatingPKIParams())
	if err != nil {
		t.Fatalf("GenerateIssuerPKI: %v", err)
	}
	now := time.Now().UTC()
	signer, err := pki.DocumentSigner(now)
	if err != nil {
		t.Fatalf("DocumentSigner: %v", err)
	}
	return pki, signer, now
}

func mustPublished(t *testing.T, pki *IssuerPKI, at time.Time) []*x509.Certificate {
	t.Helper()
	published, err := pki.PublishedDocumentSignerCertificates(at)
	if err != nil {
		t.Fatalf("PublishedDocumentSignerCertificates: %v", err)
	}
	return published
}

// TestDocumentSignerIsReplacedBeforeItsCertificateCannotCoverWhatItSigns
// checks the replacement rule: the same signer is returned while something
// signed now and valid for DSSignedValidity ends within the certificate's
// validity period, and a new key and certificate from the first instant it
// would not. A reader validates the certificate at the time it verifies
// (VerifyIssuerSigned), so an MSO must not outlive it.
func TestDocumentSignerIsReplacedBeforeItsCertificateCannotCoverWhatItSigns(t *testing.T) {
	pki, first, _ := newRotatingPKI(t)

	lastCovered := first.Certificate.NotAfter.Add(-testSignedValidity)
	same, err := pki.DocumentSigner(lastCovered)
	if err != nil {
		t.Fatalf("DocumentSigner at the last covered instant: %v", err)
	}
	if !same.Certificate.Equal(first.Certificate) {
		t.Fatal("the document signer was replaced while its certificate still covered what it signs")
	}

	due := lastCovered.Add(time.Second)
	second, err := pki.DocumentSigner(due)
	if err != nil {
		t.Fatalf("DocumentSigner once due: %v", err)
	}
	if second.Certificate.Equal(first.Certificate) {
		t.Fatal("the document signer was not replaced once its certificate could not cover what it signs")
	}
	if second.Key.Equal(first.Key) {
		t.Error("the replacement must have a new key")
	}
	if !second.Key.PublicKey.Equal(second.Certificate.PublicKey) {
		t.Error("the returned key does not match the returned certificate")
	}
	if got := second.Certificate.NotAfter.Sub(second.Certificate.NotBefore); got > dsMaxValidity {
		t.Errorf("replacement validity %s exceeds the Table B.3 maximum", got)
	}
	if _, err := second.Certificate.Verify(x509.VerifyOptions{
		Roots:       pki.TrustAnchors(),
		CurrentTime: due,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Errorf("replacement does not chain to the IACA root: %v", err)
	}
	if end := due.Add(testSignedValidity); end.After(second.Certificate.NotAfter) {
		t.Errorf("replacement expires %s, before %s when what it signs now ends", second.Certificate.NotAfter, end)
	}
}

// TestNextDocumentSignerIsPublishedBeforeItSigns checks the order a relying
// party that caches the issuer's key set depends on: the next signer's
// certificate is published DSLeadTime before anything is signed with it, the
// replaced one stays published until it expires, and no longer.
func TestNextDocumentSignerIsPublishedBeforeItSigns(t *testing.T) {
	pki, first, _ := newRotatingPKI(t)
	lead := rotatingPKIParams().DSLeadTime
	due := first.Certificate.NotAfter.Add(-testSignedValidity + time.Second)

	if published := mustPublished(t, pki, due.Add(-lead-time.Hour)); len(published) != 1 || !published[0].Equal(first.Certificate) {
		t.Fatalf("before the lead time %d certificates are published, want the current one only", len(published))
	}

	published := mustPublished(t, pki, due.Add(-lead))
	if len(published) != 2 || !published[0].Equal(first.Certificate) {
		t.Fatalf("at the start of the lead time %d certificates are published, want the current one then the next", len(published))
	}
	next := published[1]
	if signer, err := pki.DocumentSigner(due.Add(-time.Second)); err != nil || !signer.Certificate.Equal(first.Certificate) {
		t.Fatalf("the next signer signed before the current one was due (err %v)", err)
	}

	signer, err := pki.DocumentSigner(due)
	if err != nil {
		t.Fatalf("DocumentSigner once due: %v", err)
	}
	if !signer.Certificate.Equal(next) {
		t.Fatal("the signer that took over is not the one that was published ahead")
	}
	published = mustPublished(t, pki, due)
	if len(published) != 2 || !published[0].Equal(next) || !published[1].Equal(first.Certificate) {
		t.Fatalf("after the change %d certificates are published, want the new one then the replaced one", len(published))
	}
	if published := mustPublished(t, pki, first.Certificate.NotAfter); len(published) != 2 {
		t.Errorf("the replaced certificate left the published set before it expired (%d published)", len(published))
	}
	if published := mustPublished(t, pki, first.Certificate.NotAfter.Add(time.Second)); len(published) != 1 || !published[0].Equal(next) {
		t.Errorf("an expired certificate is still published (%d published)", len(published))
	}
}

// TestDocumentSignerAfterAnIdleLeadTime covers a service that was not asked
// for anything from before the lead time until after the signer was due, or
// that starts with a stored certificate already expired: the first signer it
// hands out is a new one, not an error and not the expired one.
func TestDocumentSignerAfterAnIdleLeadTime(t *testing.T) {
	dir := t.TempDir()
	created, err := LoadOrCreateIssuerPKI(dir, rotatingPKIParams())
	if err != nil {
		t.Fatalf("LoadOrCreateIssuerPKI: %v", err)
	}
	stored := testDocumentSigner(t, created)

	reloaded, err := LoadOrCreateIssuerPKI(dir, rotatingPKIParams())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	afterExpiry := stored.Certificate.NotAfter.Add(day)
	signer, err := reloaded.DocumentSigner(afterExpiry)
	if err != nil {
		t.Fatalf("DocumentSigner after the stored certificate expired: %v", err)
	}
	if signer.Certificate.Equal(stored.Certificate) {
		t.Fatal("an expired stored document signer was handed out")
	}
	if published := mustPublished(t, reloaded, afterExpiry); len(published) != 1 {
		t.Errorf("an expired certificate is still published (%d published)", len(published))
	}
}

// TestReplacedDocumentSignerIsPersisted confirms a reload returns the signer
// in use, the next signer and the replaced certificate, with the IACA root
// unchanged, and that the store holds no private key for a replaced signer.
func TestReplacedDocumentSignerIsPersisted(t *testing.T) {
	dir := t.TempDir()
	params := rotatingPKIParams()
	pki, err := LoadOrCreateIssuerPKI(dir, params)
	if err != nil {
		t.Fatalf("LoadOrCreateIssuerPKI: %v", err)
	}
	first := testDocumentSigner(t, pki)
	due := first.Certificate.NotAfter.Add(-testSignedValidity + time.Second)
	second, err := pki.DocumentSigner(due)
	if err != nil {
		t.Fatalf("DocumentSigner once due: %v", err)
	}
	// Far enough on that the second signer's successor has been generated.
	later := second.Certificate.NotAfter.Add(-testSignedValidity - params.DSLeadTime + time.Hour)
	before := mustPublished(t, pki, later)
	if len(before) != 2 {
		t.Fatalf("%d certificates published, want the signer in use and the next one", len(before))
	}

	reloaded, err := LoadOrCreateIssuerPKI(dir, params)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !reloaded.IACACertificate().Equal(pki.IACACertificate()) {
		t.Error("the IACA root changed across a document signer replacement")
	}
	current, err := reloaded.DocumentSigner(later)
	if err != nil {
		t.Fatalf("DocumentSigner after reload: %v", err)
	}
	if !current.Certificate.Equal(second.Certificate) || !current.Key.Equal(second.Key) {
		t.Error("the reloaded PKI does not sign with the replacement")
	}
	after := mustPublished(t, reloaded, later)
	if len(after) != len(before) || !after[1].Equal(before[1]) {
		t.Error("the next signer generated before the reload was not kept")
	}

	stored, err := os.ReadFile(filepath.Join(dir, pkiStoreFile))
	if err != nil {
		t.Fatal(err)
	}
	if got := storedPrivateKeys(t, stored); got != 3 {
		t.Errorf("the store holds %d private keys, want 3 (IACA root, signer in use, next signer)", got)
	}
}

// storedPrivateKeys counts the PEM private keys held anywhere in a PKI store,
// whatever member they are under.
func storedPrivateKeys(t *testing.T, store []byte) int {
	t.Helper()
	var document any
	if err := json.Unmarshal(store, &document); err != nil {
		t.Fatalf("PKI store is not JSON: %v", err)
	}
	count := 0
	var walk func(value any)
	walk = func(value any) {
		switch value := value.(type) {
		case string:
			rest := []byte(value)
			for {
				var block *pem.Block
				if block, rest = pem.Decode(rest); block == nil {
					return
				}
				if strings.HasSuffix(block.Type, "PRIVATE KEY") {
					count++
				}
			}
		case []any:
			for _, member := range value {
				walk(member)
			}
		case map[string]any:
			for _, member := range value {
				walk(member)
			}
		}
	}
	walk(document)
	return count
}

// TestDocumentSignerKeepsSigningWhenTheStoreCannotBeWritten checks that a
// store that cannot be written does not stop issuance: the replacement signs,
// the failure is reported once, and the store is written when it can be again.
func TestDocumentSignerKeepsSigningWhenTheStoreCannotBeWritten(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "pki")
	pki, err := LoadOrCreateIssuerPKI(dir, rotatingPKIParams())
	if err != nil {
		t.Fatalf("LoadOrCreateIssuerPKI: %v", err)
	}
	var reports []string
	pki.SetLogf(func(format string, _ ...any) {
		if strings.Contains(format, "could not be written") {
			reports = append(reports, format)
		}
	})
	first := testDocumentSigner(t, pki)

	// Put the store out of reach: its directory becomes a plain file.
	moved := filepath.Join(parent, "moved")
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	due := first.Certificate.NotAfter.Add(-testSignedValidity + time.Second)
	second, err := pki.DocumentSigner(due)
	if err != nil {
		t.Fatalf("signing stopped because the store could not be written: %v", err)
	}
	if second.Certificate.Equal(first.Certificate) {
		t.Fatal("the signer was not replaced while the store could not be written")
	}
	if again, err := pki.DocumentSigner(due.Add(time.Minute)); err != nil || !again.Certificate.Equal(second.Certificate) {
		t.Fatalf("the replacement was not kept between calls (err %v)", err)
	}
	if len(reports) != 1 {
		t.Errorf("the failed write was reported %d times, want once", len(reports))
	}

	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(moved, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.DocumentSigner(due.Add(2 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadOrCreateIssuerPKI(dir, rotatingPKIParams())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if current, err := reloaded.DocumentSigner(due.Add(3 * time.Minute)); err != nil || !current.Certificate.Equal(second.Certificate) {
		t.Errorf("the store was not written once it could be again (err %v)", err)
	}
}

// TestIACARootIsReplacedWithALinkCertificate checks an IACA re-key against
// ISO/IEC 18013-5 clause B.1.3 and Table B.2: the replacement root and its
// link certificate exist IACALeadTime before the old root's usage period
// ends, both roots are trust anchors from then on, and a relying party that
// trusts only the old root reaches a certificate the new root issued through
// the link certificate.
func TestIACARootIsReplacedWithALinkCertificate(t *testing.T) {
	pki, _, _ := newRotatingPKI(t)
	params := rotatingPKIParams()
	oldRoot := pki.IACACertificate()
	usageEnd := oldRoot.NotBefore.Add(params.IACAUsagePeriod)
	leadStart := usageEnd.Add(-params.IACALeadTime)

	if _, err := pki.DocumentSigner(leadStart.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if roots, links := pki.IACACertificates(), pki.IACALinkCertificates(); len(roots) != 1 || len(links) != 0 {
		t.Fatalf("before the lead time there are %d roots and %d link certificates, want 1 and 0", len(roots), len(links))
	}

	duringLead, err := pki.DocumentSigner(leadStart)
	if err != nil {
		t.Fatal(err)
	}
	roots, links := pki.IACACertificates(), pki.IACALinkCertificates()
	if len(roots) != 2 || len(links) != 1 {
		t.Fatalf("at the start of the lead time there are %d roots and %d link certificates, want 2 and 1", len(roots), len(links))
	}
	newRoot, link := roots[1], links[0]
	if !roots[0].Equal(oldRoot) {
		t.Fatal("the old root is no longer a trust anchor")
	}
	if err := duringLead.Certificate.CheckSignatureFrom(oldRoot); err != nil {
		t.Errorf("a certificate chained to the new root during its lead time: %v", err)
	}

	// Table B.2.
	if !bytes.Equal(link.RawIssuer, oldRoot.RawSubject) {
		t.Error("link certificate issuer is not the old root's subject")
	}
	if !bytes.Equal(link.RawSubject, newRoot.RawIssuer) {
		t.Error("link certificate subject is not the new root's issuer")
	}
	if !bytes.Equal(link.RawSubjectPublicKeyInfo, newRoot.RawSubjectPublicKeyInfo) {
		t.Error("link certificate subject public key info is not the new root's")
	}
	if err := link.CheckSignatureFrom(oldRoot); err != nil {
		t.Errorf("link certificate is not signed by the old root: %v", err)
	}
	if link.NotAfter.After(oldRoot.NotAfter) {
		t.Errorf("link certificate notAfter %s is after the old root's %s", link.NotAfter, oldRoot.NotAfter)
	}
	if !bytes.Equal(link.AuthorityKeyId, oldRoot.SubjectKeyId) {
		t.Error("link certificate authority key identifier is not the old root's subject key identifier")
	}
	if !bytes.Equal(link.SubjectKeyId, newRoot.SubjectKeyId) {
		t.Error("link certificate subject key identifier is not the new root's")
	}
	if link.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Errorf("link certificate key usage = %v, want keyCertSign and cRLSign only", link.KeyUsage)
	}
	if !link.IsCA || !link.BasicConstraintsValid || link.MaxPathLen != 0 || !link.MaxPathLenZero {
		t.Error("link certificate basic constraints must be CA with pathLenConstraint 0")
	}
	if len(link.CRLDistributionPoints) != 1 {
		t.Error("link certificate must carry a CRL distribution point")
	}
	foundIAN := false
	for _, ext := range link.Extensions {
		if ext.Id.Equal(oidIssuerAltName) {
			foundIAN = !ext.Critical
		}
	}
	if !foundIAN {
		t.Error("link certificate must carry a non-critical issuerAltName")
	}

	// After the usage period ends, new certificates chain to the new root.
	afterSwitch := usageEnd.Add(params.DSValidity)
	signer, err := pki.DocumentSigner(afterSwitch)
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Certificate.CheckSignatureFrom(newRoot); err != nil {
		t.Fatalf("a certificate issued after the old root's usage period does not chain to the new root: %v", err)
	}
	// A relying party that trusts only the old root does not accept that
	// certificate, validates the link certificate against the old root, finds
	// in it the new root's name and key, and so accepts the new root. The link
	// certificate is self-issued (same issuer and subject name), which RFC
	// 5280 Section 4.2.1.9 leaves out of the old root's pathLenConstraint of
	// 0; it is used here to authenticate the new root, not as an intermediate.
	oldOnly := x509.NewCertPool()
	oldOnly.AddCert(oldRoot)
	options := x509.VerifyOptions{Roots: oldOnly, CurrentTime: afterSwitch, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	if _, err := signer.Certificate.Verify(options); err == nil {
		t.Fatal("a certificate under the new root verified against the old root alone")
	}
	if _, err := link.Verify(options); err != nil {
		t.Fatalf("the link certificate does not validate against the old root: %v", err)
	}
	if !bytes.Equal(link.RawSubject, newRoot.RawSubject) || !bytes.Equal(link.RawSubjectPublicKeyInfo, newRoot.RawSubjectPublicKeyInfo) {
		t.Fatal("the link certificate does not certify the new root's name and key")
	}
	options.Roots.AddCert(newRoot)
	if _, err := signer.Certificate.Verify(options); err != nil {
		t.Errorf("the certificate does not verify once the new root is accepted: %v", err)
	}

	// Each root has its own CRL, signed by that root.
	if oldRoot.CRLDistributionPoints[0] == newRoot.CRLDistributionPoints[0] {
		t.Fatal("two roots share a CRL distribution point")
	}
	for _, root := range []*x509.Certificate{oldRoot, newRoot} {
		der, found, err := pki.RevocationList(afterSwitch, root.CRLDistributionPoints[0])
		if err != nil || !found {
			t.Fatalf("RevocationList: found=%v err=%v", found, err)
		}
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := crl.CheckSignatureFrom(root); err != nil {
			t.Errorf("the CRL at a root's distribution point is not signed by that root: %v", err)
		}
	}
	if _, found, _ := pki.RevocationList(afterSwitch, oldRoot.CRLDistributionPoints[0]+"x"); found {
		t.Error("a CRL was produced for a distribution point no root names")
	}

	// An expired root stops being a trust anchor.
	if _, err := pki.DocumentSigner(oldRoot.NotAfter.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, root := range pki.IACACertificates() {
		if root.Equal(oldRoot) {
			t.Error("an expired root is still listed as a trust anchor")
		}
	}
}

// TestNoGapAcrossYearsOfReplacement walks the PKI forward a day at a time
// through more than two IACA re-keys and asserts, every day, what zero
// downtime means for a relying party:
//   - a signer is returned;
//   - its certificate is valid now and still valid when what it signs ends;
//   - its certificate was already published a day earlier, so a cached key
//     set has it;
//   - the root it chains to was already a trust anchor IACALeadTime earlier,
//     so a relying party had that long to pick it up.
func TestNoGapAcrossYearsOfReplacement(t *testing.T) {
	dir := t.TempDir()
	params := rotatingPKIParams()
	pki, err := LoadOrCreateIssuerPKI(dir, params)
	if err != nil {
		t.Fatalf("LoadOrCreateIssuerPKI: %v", err)
	}
	start := time.Now().UTC()
	leadDays := int(params.IACALeadTime / day)

	var publishedYesterday []*x509.Certificate
	var rootsByDay [][]*x509.Certificate
	rootsSeen := map[string]bool{}
	signersSeen := map[string]bool{}
	contains := func(certs []*x509.Certificate, want *x509.Certificate) bool {
		for _, cert := range certs {
			if cert.Equal(want) {
				return true
			}
		}
		return false
	}

	for d := 0; d < 12*365; d++ {
		now := start.Add(time.Duration(d) * day)
		if d%400 == 399 {
			// A restart: everything in use has to come back from the store.
			if pki, err = LoadOrCreateIssuerPKI(dir, params); err != nil {
				t.Fatalf("day %d: reload: %v", d, err)
			}
		}
		signer, err := pki.DocumentSigner(now)
		if err != nil {
			t.Fatalf("day %d: no signer: %v", d, err)
		}
		if now.Before(signer.Certificate.NotBefore) || now.Add(testSignedValidity).After(signer.Certificate.NotAfter) {
			t.Fatalf("day %d: the signer's certificate (%s to %s) does not cover what is signed now", d, signer.Certificate.NotBefore, signer.Certificate.NotAfter)
		}
		if _, err := signer.Certificate.Verify(x509.VerifyOptions{
			Roots:       pki.TrustAnchors(),
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err != nil {
			t.Fatalf("day %d: the signer does not chain to a current trust anchor: %v", d, err)
		}
		if d > 0 && !contains(publishedYesterday, signer.Certificate) {
			t.Fatalf("day %d: the signer's certificate was not published the day before", d)
		}
		root := pki.IACACertificate()
		if d >= leadDays && rootsSeen[string(root.Raw)] && len(rootsSeen) > 1 && !contains(rootsByDay[d-leadDays+1], root) && !contains(rootsByDay[0], root) {
			t.Fatalf("day %d: the signer chains to a root that was not a trust anchor a lead time earlier", d)
		}
		for _, current := range pki.IACACertificates() {
			rootsSeen[string(current.Raw)] = true
		}
		rootsByDay = append(rootsByDay, pki.IACACertificates())
		signersSeen[string(signer.Certificate.Raw)] = true
		publishedYesterday = mustPublished(t, pki, now)
	}
	if len(rootsSeen) < 3 {
		t.Errorf("%d IACA roots over twelve years, want at least 3", len(rootsSeen))
	}
	if len(signersSeen) < 20 {
		t.Errorf("%d document signers over twelve years, want at least 20", len(signersSeen))
	}
}

// TestStoreFromBeforeReplacementKeepsItsTrustAnchor loads a store in the
// shape written before roots and signers were replaced, one root and one
// signer in four members, and checks that the deployment keeps its trust
// anchor and signer and that the store is then written in the current shape.
func TestStoreFromBeforeReplacementKeepsItsTrustAnchor(t *testing.T) {
	source, err := GenerateIssuerPKI(testPKIParams())
	if err != nil {
		t.Fatalf("GenerateIssuerPKI: %v", err)
	}
	signer := testDocumentSigner(t, source)
	rootKeyPEM, err := encodeECPrivatePEM(source.roots[0].key)
	if err != nil {
		t.Fatal(err)
	}
	signerKeyPEM, err := encodeECPrivatePEM(signer.Key)
	if err != nil {
		t.Fatal(err)
	}
	earlier, err := json.Marshal(map[string]any{
		"iaca_cert_pem": certPEM(source.IACACertificate()),
		"iaca_key_pem":  rootKeyPEM,
		"ds_cert_pem":   certPEM(signer.Certificate),
		"ds_key_pem":    signerKeyPEM,
		"created_at":    time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, pkiStoreFile), earlier, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadOrCreateIssuerPKI(dir, testPKIParams())
	if err != nil {
		t.Fatalf("LoadOrCreateIssuerPKI: %v", err)
	}
	current := testDocumentSigner(t, loaded)
	if !loaded.IACACertificate().Equal(source.IACACertificate()) {
		t.Error("the trust anchor changed")
	}
	if !current.Certificate.Equal(signer.Certificate) || !current.Key.Equal(signer.Key) {
		t.Error("the document signer changed")
	}
	rewritten, err := os.ReadFile(filepath.Join(dir, pkiStoreFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rewritten), `"iaca_roots"`) || strings.Contains(string(rewritten), `"iaca_cert_pem"`) {
		t.Error("the store was not rewritten in the current shape")
	}
	anchors, err := os.ReadFile(filepath.Join(dir, iacaRootFile))
	if err != nil || !bytes.Equal(anchors, loaded.IACARootPEM()) {
		t.Errorf("the trust anchor file does not hold the current roots (err %v)", err)
	}
}

// TestSubjectKeyIdentifierIsTheAnnexBDerivation checks the key identifier
// against ISO/IEC 18013-5 Tables B.1 and B.3: "SHA-1 hash of the subject
// public key BIT STRING value (excluding tag, length, and number of unused
// bits)." For a P-256 key that value is the uncompressed point.
func TestSubjectKeyIdentifierIsTheAnnexBDerivation(t *testing.T) {
	pki, err := GenerateIssuerPKI(testPKIParams())
	if err != nil {
		t.Fatalf("GenerateIssuerPKI: %v", err)
	}
	signer := testDocumentSigner(t, pki)
	for name, cert := range map[string]*x509.Certificate{"IACA root": pki.IACACertificate(), "document signer": signer.Certificate} {
		point, err := signerPublicKeyBytes(cert)
		if err != nil {
			t.Fatal(err)
		}
		want := sha1.Sum(point)
		if !bytes.Equal(cert.SubjectKeyId, want[:]) {
			t.Errorf("%s subject key identifier is not the SHA-1 of its public key BIT STRING", name)
		}
	}
	if !bytes.Equal(signer.Certificate.AuthorityKeyId, pki.IACACertificate().SubjectKeyId) {
		t.Error("document signer authority key identifier is not the IACA root's subject key identifier")
	}
}

func signerPublicKeyBytes(cert *x509.Certificate) ([]byte, error) {
	key, err := cert.PublicKey.(interface {
		ECDH() (*ecdh.PublicKey, error)
	}).ECDH()
	if err != nil {
		return nil, err
	}
	return key.Bytes(), nil
}

// TestPKIParamsRejectPeriodsThatLeaveAGap checks the validation that keeps
// the PKI from ever lacking a signer: an IACA validity too short to cover its
// usage period and the last certificate issued in it is refused, as are a
// signed validity that leaves no time to sign and a lead time as long as the
// usage period.
func TestPKIParamsRejectPeriodsThatLeaveAGap(t *testing.T) {
	for name, change := range map[string]func(*PKIParams){
		"signed validity as long as the certificate": func(p *PKIParams) { p.DSSignedValidity = p.DSValidity - certificateBackdate },
		"negative signed validity":                   func(p *PKIParams) { p.DSSignedValidity = -time.Second },
		"negative DS lead time":                      func(p *PKIParams) { p.DSLeadTime = -time.Second },
		"no usage period":                            func(p *PKIParams) { p.IACAUsagePeriod = 0 },
		"lead time as long as the usage period":      func(p *PKIParams) { p.IACALeadTime = p.IACAUsagePeriod },
		"root too short for its usage period":        func(p *PKIParams) { p.IACAUsagePeriod = p.IACAValidity },
	} {
		params := rotatingPKIParams()
		change(&params)
		if _, err := GenerateIssuerPKI(params); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
