package mdoc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- key identifier derivation mandated by ISO/IEC 18013-5 Annex B, not a security use
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ISO/IEC 18013-5 Annex B certificate-profile object identifiers and validity
// caps. These are not generic PKIX values: a conforming mdoc verifier rejects a
// document-signer certificate that is missing the mDL DS extended key usage or
// that exceeds the profile validity, even when the certificate is otherwise a
// valid X.509 path.
var (
	// OIDExtKeyUsageMDLDS is the extended key usage reserved for the mDL
	// document signer (ISO/IEC 18013-5 clause B.1.1.3, Table B.3): 1.0.18013.5.1.2.
	OIDExtKeyUsageMDLDS = asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 2}

	// oidIssuerAltName is the X.509 issuerAltName extension (RFC 5280 Section
	// 4.2.1.7), mandatory in the IACA and DS profiles (Tables B.1 and B.3).
	oidIssuerAltName = asn1.ObjectIdentifier{2, 5, 29, 18}
)

const (
	// iacaMaxValidity is the IACA root certificate validity cap. ISO/IEC
	// 18013-5 Table B.1, Not after: "Maximum of 20 years after "Not before"
	// date." Twenty years hold at least four leap days.
	iacaMaxValidity = (20*365 + 4) * 24 * time.Hour

	// dsMaxValidity is the mDL document signer certificate validity cap.
	// ISO/IEC 18013-5 Table B.3, Not after: "Maximum of 457 days after "Not
	// before" date".
	dsMaxValidity = 457 * 24 * time.Hour

	// pkiStoreFile is the on-disk name for the persisted issuer PKI bundle.
	pkiStoreFile = "mdoc_issuer_pki.json"

	// iacaRootFile holds every current IACA root certificate, written so a
	// verifier can be configured to trust them without parsing the full
	// bundle. It gains a certificate when a root is replaced.
	iacaRootFile = "iaca_root.pem"

	// CRLDistributionPrefix is the path, below the issuer identifier, under
	// which each IACA root's CRL is served. A root and the certificates it
	// issues name its CRL in cRLDistributionPoints.
	CRLDistributionPrefix = "/crl/"

	// crlValidity is the interval between a CRL's thisUpdate and nextUpdate.
	crlValidity = 7 * 24 * time.Hour

	// certificateBackdate is how far before generation the IACA and document
	// signer certificates' notBefore is set. ISO/IEC 18013-5 clause 9.3.1
	// step 5 has the reader verify that "the 'signed' date is within the
	// validity period of the certificate in the MSO header", and the issuer
	// rounds signed down by up to a day (clause 9.1.2.4), so the certificates
	// have to be valid a day before the first MSO is signed. An issuer that
	// rounds by more than this needs a longer backdate.
	certificateBackdate = 24 * time.Hour
)

// PKIParams configures generation of the issuer PKI. The country and
// organisation flow into the certificate subjects, which ISO/IEC 18013-5
// Tables B.1 and B.3 require (countryName and organizationName are mandatory).
type PKIParams struct {
	// Country is the ISO 3166-1 alpha-2 code of the issuing country, upper
	// case (Table B.1 / B.3, countryName).
	Country string
	// Organization is the issuing authority organisation name (mandatory).
	Organization string
	// IACACommonName is the IACA root subject common name.
	IACACommonName string
	// DSCommonName is the document signer subject common name. It must differ
	// from the IACA common name.
	DSCommonName string
	// IACAValidity is the IACA root lifetime (at most 20 years, Table B.1).
	IACAValidity time.Duration
	// DSValidity is the document signer lifetime (at most 457 days, Table B.3).
	DSValidity time.Duration
	// DSSignedValidity is the longest validity period of anything the document
	// signer key signs. The document signer is replaced once its certificate
	// has less than this left, so nothing it signs is still valid after the
	// certificate expires. Zero replaces it only once it has expired.
	DSSignedValidity time.Duration
	// DSLeadTime is how long before a document signer comes into use its
	// certificate is generated and published (PublishedDocumentSignerCertificates),
	// so a relying party that caches the issuer's key set has the key before
	// anything is signed with it.
	DSLeadTime time.Duration
	// IACAUsagePeriod is how long after its notBefore an IACA root issues
	// document signer certificates. ISO/IEC 18013-5 clause B.1.2 names it:
	// "usage period: time during which end entity certificates will be
	// issued", and says of the private key usage period "The recommended
	// period is between 3 to 5 years."
	IACAUsagePeriod time.Duration
	// IACALeadTime is how long before the end of a root's usage period its
	// replacement is generated and published, with a link certificate. Clause
	// B.1.2: "lead times: time required to create and disseminate the IACA
	// root certificate before its usage period."
	IACALeadTime time.Duration
	// CRLDistributionBase is the HTTP URI prefix of the CRL distribution
	// points, mandatory in every profile (Tables B.1 to B.3,
	// CRLDistributionPoints). Each root's CRL is served below it.
	CRLDistributionBase string
	// IssuerAltNameURI is the issuer contact URI carried in issuerAltName,
	// mandatory in both profiles (Table B.1 / B.3, IssuerAltName).
	IssuerAltNameURI string
	// CredentialIssuer is the Credential Issuer Identifier the document signer
	// signs for. The certificate names it as a subjectAltName URI, which binds
	// the iss of an SD-JWT VC signed with the same key to the certificate.
	CredentialIssuer string
}

// DefaultPKIParams returns sensible Annex B-conformant defaults derived from the
// issuer identifier. Validity periods are set comfortably inside the profile
// caps. Country and organisation are demo defaults the caller may override.
func DefaultPKIParams(issuerID string) PKIParams {
	base := strings.TrimRight(strings.TrimSpace(issuerID), "/")
	if base == "" {
		base = "https://issuer.protocolsoup.example"
	}
	return PKIParams{
		Country:             "US",
		Organization:        "ProtocolSoup",
		IACACommonName:      "ProtocolSoup mDL IACA Root",
		DSCommonName:        "ProtocolSoup mDL Document Signer",
		IACAValidity:        10 * 365 * 24 * time.Hour,
		DSValidity:          365 * 24 * time.Hour,
		DSLeadTime:          24 * time.Hour,
		IACAUsagePeriod:     5 * 365 * 24 * time.Hour,
		IACALeadTime:        180 * 24 * time.Hour,
		CRLDistributionBase: base + CRLDistributionPrefix,
		IssuerAltNameURI:    base,
		CredentialIssuer:    base,
	}
}

func (p PKIParams) validate() error {
	country := strings.TrimSpace(p.Country)
	if len(country) != 2 {
		return fmt.Errorf("mdoc: PKI country must be an ISO 3166-1 alpha-2 code, got %q", p.Country)
	}
	if strings.TrimSpace(p.Organization) == "" {
		return errors.New("mdoc: PKI organization is required (Table B.1 / B.3 organizationName)")
	}
	if strings.TrimSpace(p.IACACommonName) == "" || strings.TrimSpace(p.DSCommonName) == "" {
		return errors.New("mdoc: PKI common names are required")
	}
	if strings.EqualFold(strings.TrimSpace(p.IACACommonName), strings.TrimSpace(p.DSCommonName)) {
		return errors.New("mdoc: DS common name must differ from the IACA common name")
	}
	if p.IACAValidity <= 0 || p.IACAValidity > iacaMaxValidity {
		return fmt.Errorf("mdoc: IACA validity %s exceeds the 20-year maximum of Table B.1", p.IACAValidity)
	}
	if p.DSValidity <= 0 || p.DSValidity > dsMaxValidity {
		return fmt.Errorf("mdoc: DS validity %s exceeds the 457-day maximum of Table B.3", p.DSValidity)
	}
	if p.DSValidity > p.IACAValidity {
		return errors.New("mdoc: DS validity must not exceed IACA validity")
	}
	if p.DSSignedValidity < 0 || p.DSLeadTime < 0 || p.DSSignedValidity+p.DSLeadTime >= p.DSValidity-certificateBackdate {
		return fmt.Errorf("mdoc: DS signed validity %s plus lead time %s must be shorter than the DS validity %s less the %s backdate, or no certificate could be signed with", p.DSSignedValidity, p.DSLeadTime, p.DSValidity, certificateBackdate)
	}
	if p.IACAUsagePeriod <= 0 || p.IACALeadTime < 0 || p.IACALeadTime >= p.IACAUsagePeriod {
		return fmt.Errorf("mdoc: IACA usage period %s must be positive and longer than the lead time %s", p.IACAUsagePeriod, p.IACALeadTime)
	}
	// Clause B.1.2: the validity period is "the sum of" the longest validity
	// of the end entity certificates, the usage period and the lead times. The
	// lead time here is spent inside the previous root's usage period, so the
	// root has to cover its own usage period and the last certificate issued
	// in it.
	if p.IACAValidity < certificateBackdate+p.IACAUsagePeriod+p.DSValidity {
		return fmt.Errorf("mdoc: IACA validity %s does not cover its usage period %s and a DS certificate issued at the end of it (%s)", p.IACAValidity, p.IACAUsagePeriod, p.DSValidity)
	}
	if strings.TrimSpace(p.CRLDistributionBase) == "" {
		return errors.New("mdoc: CRL distribution point is required (Table B.1 / B.3)")
	}
	if strings.TrimSpace(p.IssuerAltNameURI) == "" {
		return errors.New("mdoc: issuerAltName URI is required (Table B.1 / B.3)")
	}
	if _, err := p.credentialIssuerURI(); err != nil {
		return err
	}
	return nil
}

func (p PKIParams) credentialIssuerURI() (*url.URL, error) {
	parsed, err := url.Parse(p.CredentialIssuer)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" {
		return nil, fmt.Errorf("mdoc: the document signer must name an absolute Credential Issuer URL, got %q", p.CredentialIssuer)
	}
	return parsed, nil
}

// iacaRoot is one IACA root. key is kept for as long as the certificate is
// valid, because the root signs its CRL for as long as any certificate it
// issued can be. link is the link certificate the previous root issued for
// this one, nil for a root that replaced none.
type iacaRoot struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	link *x509.Certificate
}

// IssuerPKI holds the persistent IACA roots and the document signers chained
// to them. Both are replaced over time without a gap: a replacement is
// generated and published a lead time before it comes into use, and what it
// replaces stays published until it expires.
type IssuerPKI struct {
	params    PKIParams
	dir       string
	createdAt time.Time
	logf      func(format string, args ...any)

	// mu guards everything below.
	mu sync.Mutex
	// roots holds the unexpired IACA roots, oldest first.
	roots []*iacaRoot
	// signer signs now. next is generated a lead time before it takes over.
	// retired holds the certificates of replaced signers that have not expired.
	signer  DocumentSigner
	next    *DocumentSigner
	retired []*x509.Certificate
	// unsaved is set while the store on disk is behind this state.
	unsaved      bool
	lastStoreErr string
}

// DocumentSigner is a document signer private key with its certificate. The
// key signs IssuerAuth (COSE_Sign1) and the issuer's certificate-backed JWTs.
type DocumentSigner struct {
	Key         *ecdsa.PrivateKey
	Certificate *x509.Certificate
}

// Chain returns the x5chain to embed beside a signature: the document signer
// certificate leaf-first, excluding the IACA root (ISO/IEC 18013-5 clause
// 9.1.2.4 / RFC 9360 Section 2 -- the trust anchor is configured at the
// verifier, not carried in the chain).
func (s DocumentSigner) Chain() []*x509.Certificate {
	return []*x509.Certificate{s.Certificate}
}

// SetLogf sets where the PKI reports what it does on its own: generating and
// bringing into use a document signer or an IACA root, and a failed write of
// the store.
func (p *IssuerPKI) SetLogf(logf func(format string, args ...any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logf = logf
}

func (p *IssuerPKI) log(format string, args ...any) {
	if p.logf != nil {
		p.logf(format, args...)
	}
}

// DocumentSigner returns the key and certificate to sign with at now. A reader
// validates the certificate at the time it verifies, so a signature is only
// useful while its certificate is valid: once the certificate has less than
// DSSignedValidity left, the next signer takes over. ISO/IEC 18013-5 does not
// say when an issuing authority replaces its document signer; the OpenID
// Foundation conformance suite's issuer follows the same rule, giving its
// certificate a validity period that covers every MSO signed under it.
//
// The key and certificate are returned together so a caller never pairs one
// signer's key with another's certificate. A replaced private key is
// discarded; its certificate stays published until it expires.
//
// A failed write of the store does not fail the call: the signer is valid
// without it, the failure is reported through SetLogf, and the write is tried
// again on the next call.
func (p *IssuerPKI) DocumentSigner(now time.Time) (DocumentSigner, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.advance(now.UTC()); err != nil {
		return DocumentSigner{}, err
	}
	return p.signer, nil
}

// PublishedDocumentSignerCertificates returns the certificates whose keys an
// issuer that publishes its signing keys lists at now: the signer in use
// first, then the next signer once it has been generated, then each replaced
// signer whose certificate has not expired, newest first. Credentials signed
// under a replaced signer can still be valid, and the next signer is listed
// before it signs anything so that a cached copy of the list already has it.
func (p *IssuerPKI) PublishedDocumentSignerCertificates(now time.Time) ([]*x509.Certificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.advance(now.UTC()); err != nil {
		return nil, err
	}
	published := []*x509.Certificate{p.signer.Certificate}
	if p.next != nil {
		published = append(published, p.next.Certificate)
	}
	return append(published, p.retired...), nil
}

// advance brings the PKI to now: it drops what has expired, generates and
// publishes a replacement IACA root and the next document signer once their
// lead times begin, moves to the next signer once the current one's
// certificate can no longer cover what it signs, and writes the store when
// any of that changed it. The caller holds mu.
func (p *IssuerPKI) advance(now time.Time) error {
	if err := p.advanceRoots(now); err != nil {
		return err
	}
	if err := p.advanceSigner(now); err != nil {
		return err
	}
	p.save()
	return nil
}

// usageEnd is when root stops issuing document signer certificates.
func (p *IssuerPKI) usageEnd(root *iacaRoot) time.Time {
	return root.cert.NotBefore.Add(p.params.IACAUsagePeriod)
}

// advanceRoots drops expired roots and, once the newest root is within
// IACALeadTime of the end of its usage period, generates its replacement and
// the link certificate from one to the other (clause B.1.3: "The IA should
// generate and distribute an IACA link certificate when doing an IACA
// re-key."). The replacement is a trust anchor from then on and issues
// document signer certificates once the usage period ends (issuingRoot).
func (p *IssuerPKI) advanceRoots(now time.Time) error {
	live := p.roots[:0:0]
	for _, root := range p.roots {
		if !now.After(root.cert.NotAfter) {
			live = append(live, root)
		}
	}
	if len(live) != len(p.roots) {
		p.roots, p.unsaved = live, true
	}

	var previous *iacaRoot
	if len(p.roots) > 0 {
		previous = p.roots[len(p.roots)-1]
		if now.Before(p.usageEnd(previous).Add(-p.params.IACALeadTime)) {
			return nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("mdoc: generate IACA key: %w", err)
	}
	cert, err := buildIACACertificate(p.params, key, now)
	if err != nil {
		return err
	}
	root := &iacaRoot{cert: cert, key: key}
	if previous == nil && p.signer.Certificate != nil {
		p.log("mdoc: every IACA root had expired; generated a new root (notAfter %s) that no link certificate leads to", cert.NotAfter.UTC().Format(time.RFC3339))
	} else if previous != nil {
		root.link, err = buildIACALinkCertificate(p.params, previous, cert, now)
		if err != nil {
			return err
		}
		p.log("mdoc: generated the next IACA root (notAfter %s) and its link certificate; it issues document signer certificates from %s",
			cert.NotAfter.UTC().Format(time.RFC3339), p.usageEnd(previous).UTC().Format(time.RFC3339))
	}
	p.roots, p.unsaved = append(p.roots, root), true
	return nil
}

// issuingRoot is the root that issues a document signer certificate at now:
// the newest root whose predecessor's usage period has ended, so a replacement
// root is published for its lead time before any certificate chains to it.
func (p *IssuerPKI) issuingRoot(now time.Time) *iacaRoot {
	for i := len(p.roots) - 1; i > 0; i-- {
		if !now.Before(p.usageEnd(p.roots[i-1])) {
			return p.roots[i]
		}
	}
	return p.roots[0]
}

// documentSignerDue reports whether something signed at now and valid for
// DSSignedValidity would outlive cert.
func (p *IssuerPKI) documentSignerDue(cert *x509.Certificate, now time.Time) bool {
	return now.Add(p.params.DSSignedValidity).After(cert.NotAfter)
}

// advanceSigner generates the next document signer DSLeadTime before the
// current one is due for replacement, and moves to it once it is due.
func (p *IssuerPKI) advanceSigner(now time.Time) error {
	if kept := unexpired(p.retired, now); len(kept) != len(p.retired) {
		p.retired, p.unsaved = kept, true
	}
	due := p.signer.Certificate == nil || p.documentSignerDue(p.signer.Certificate, now)
	if p.next != nil && p.documentSignerDue(p.next.Certificate, now) {
		// The service was not asked for a signer for so long that the next one
		// aged out before it was used.
		p.next, p.unsaved = nil, true
	}
	if p.next == nil && (due || p.documentSignerDue(p.signer.Certificate, now.Add(p.params.DSLeadTime))) {
		next, err := p.newDocumentSigner(now)
		if err != nil {
			return err
		}
		p.next, p.unsaved = &next, true
		if !due {
			p.log("mdoc: generated the next document signer certificate (notAfter %s); it signs from %s",
				next.Certificate.NotAfter.UTC().Format(time.RFC3339),
				p.signer.Certificate.NotAfter.Add(-p.params.DSSignedValidity).UTC().Format(time.RFC3339))
		}
	}
	if !due {
		return nil
	}
	if replaced := p.signer.Certificate; replaced != nil {
		p.retired = unexpired(append([]*x509.Certificate{replaced}, p.retired...), now)
		p.log("mdoc: document signer certificate replaced (previous notAfter %s, new notAfter %s)",
			replaced.NotAfter.UTC().Format(time.RFC3339), p.next.Certificate.NotAfter.UTC().Format(time.RFC3339))
	}
	p.signer, p.next, p.unsaved = *p.next, nil, true
	return nil
}

// newDocumentSigner generates a key and has the issuing root certify it.
func (p *IssuerPKI) newDocumentSigner(now time.Time) (DocumentSigner, error) {
	root := p.issuingRoot(now)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return DocumentSigner{}, fmt.Errorf("mdoc: generate DS key: %w", err)
	}
	cert, err := buildDocumentSignerCertificate(p.params, root.cert, root.key, &key.PublicKey, now)
	if err != nil {
		return DocumentSigner{}, err
	}
	if p.documentSignerDue(cert, now) {
		return DocumentSigner{}, fmt.Errorf("mdoc: the IACA root expires %s, too soon to issue a document signer certificate that outlasts what it signs (%s)", root.cert.NotAfter.UTC().Format(time.RFC3339), p.params.DSSignedValidity)
	}
	return DocumentSigner{Key: key, Certificate: cert}, nil
}

// save writes the store when it is behind. A failure leaves unsaved set, so
// the next call tries again, and is reported once per distinct error.
func (p *IssuerPKI) save() {
	if !p.unsaved || p.dir == "" {
		p.unsaved = false
		return
	}
	if err := p.persist(p.dir); err != nil {
		if msg := err.Error(); msg != p.lastStoreErr {
			p.lastStoreErr = msg
			p.log("mdoc: the issuer PKI store at %q could not be written and is behind what the issuer signs with; a restart before it is written loses the newest keys: %v", p.dir, err)
		}
		return
	}
	p.unsaved, p.lastStoreErr = false, ""
}

func unexpired(certs []*x509.Certificate, now time.Time) []*x509.Certificate {
	kept := make([]*x509.Certificate, 0, len(certs))
	for _, cert := range certs {
		if !now.After(cert.NotAfter) {
			kept = append(kept, cert)
		}
	}
	return kept
}

// IACACertificate returns the IACA root the current document signer
// certificate chains to.
func (p *IssuerPKI) IACACertificate() *x509.Certificate {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.signerRoot().cert
}

func (p *IssuerPKI) signerRoot() *iacaRoot {
	for _, root := range p.roots {
		if p.signer.Certificate != nil && p.signer.Certificate.CheckSignatureFrom(root.cert) == nil {
			return root
		}
	}
	return p.roots[len(p.roots)-1]
}

// IACACertificates returns every current IACA root, oldest first. All of them
// are trust anchors: a replacement from the moment it is generated, a replaced
// root until it expires.
func (p *IssuerPKI) IACACertificates() []*x509.Certificate {
	p.mu.Lock()
	defer p.mu.Unlock()
	certs := make([]*x509.Certificate, 0, len(p.roots))
	for _, root := range p.roots {
		certs = append(certs, root.cert)
	}
	return certs
}

// IACALinkCertificates returns the link certificate of each current root that
// replaced another, oldest first. Each is signed by the replaced root, so a
// relying party that trusts the replaced root can establish trust in the new
// one (clause B.1.3: "The link certificate establishes a trust path from the
// old IACA root certificate to the new one.").
func (p *IssuerPKI) IACALinkCertificates() []*x509.Certificate {
	p.mu.Lock()
	defer p.mu.Unlock()
	var links []*x509.Certificate
	for _, root := range p.roots {
		if root.link != nil {
			links = append(links, root.link)
		}
	}
	return links
}

// TrustAnchors returns a certificate pool containing every current IACA root,
// suitable for VerifyIssuerSigned.
func (p *IssuerPKI) TrustAnchors() *x509.CertPool {
	pool := x509.NewCertPool()
	for _, cert := range p.IACACertificates() {
		pool.AddCert(cert)
	}
	return pool
}

// Country returns the issuing country code from the IACA subject.
func (p *IssuerPKI) Country() string {
	if country := p.IACACertificate().Subject.Country; len(country) > 0 {
		return country[0]
	}
	return ""
}

// Organization returns the issuing organisation from the IACA subject.
func (p *IssuerPKI) Organization() string {
	if organization := p.IACACertificate().Subject.Organization; len(organization) > 0 {
		return organization[0]
	}
	return ""
}

// IACARootPEM returns every current IACA root certificate as PEM, the value a
// verifier loads as its configured mdoc trust anchors.
func (p *IssuerPKI) IACARootPEM() []byte {
	return certsPEM(p.IACACertificates())
}

// IACALinkPEM returns the current IACA link certificates as PEM.
func (p *IssuerPKI) IACALinkPEM() []byte {
	return certsPEM(p.IACALinkCertificates())
}

func certsPEM(certs []*x509.Certificate) []byte {
	var out []byte
	for _, cert := range certs {
		out = append(out, certPEM(cert)...)
	}
	return out
}

// RevocationList returns the current DER-encoded CRL of the IACA root whose
// certificate names distributionPoint in cRLDistributionPoints, issued and
// signed by that root, for the certificates it has issued. The second result
// is false when no current root names it. RFC 5280 Section 4.2.1.13:
// "When the HTTP or FTP URI scheme is used, the URI MUST point to a single DER
// encoded CRL as specified in [RFC2585]." No root has revoked a certificate,
// so the list is empty, and RFC 5280 Section 5.1.2.6 applies: "When there are
// no revoked certificates, the revoked certificates list MUST be absent."
//
// The CRL is version 2 with nextUpdate, the authority key identifier and a CRL
// number (RFC 5280 Sections 5.1.2.1, 5.1.2.5, 5.2.1 and 5.2.3). The CRL number
// is thisUpdate in Unix seconds, which meets Section 5.2.3 without stored
// state: it rises with time across restarts, and "if the this update field
// (Section 5.1.2.4) in the two CRLs are not identical, the CRL numbers MUST be
// different."
func (p *IssuerPKI) RevocationList(now time.Time, distributionPoint string) ([]byte, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, root := range p.roots {
		if len(root.cert.CRLDistributionPoints) != 1 || root.cert.CRLDistributionPoints[0] != distributionPoint {
			continue
		}
		thisUpdate := now.UTC().Truncate(time.Second)
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			SignatureAlgorithm: x509.ECDSAWithSHA256,
			Number:             big.NewInt(thisUpdate.Unix()),
			ThisUpdate:         thisUpdate,
			NextUpdate:         thisUpdate.Add(crlValidity),
		}, root.cert, root.key)
		if err != nil {
			return nil, true, fmt.Errorf("mdoc: create IACA CRL: %w", err)
		}
		return der, true, nil
	}
	return nil, false, nil
}

// GenerateIssuerPKI builds a fresh IACA root and a document signer chained to
// it, both conforming to the ISO/IEC 18013-5 Annex B certificate profile.
func GenerateIssuerPKI(params PKIParams) (*IssuerPKI, error) {
	if err := params.validate(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	pki := &IssuerPKI{params: params, createdAt: now}
	if err := pki.advance(now); err != nil {
		return nil, err
	}
	return pki, nil
}

// LoadOrCreateIssuerPKI returns the issuer PKI persisted under dir. On first run
// it generates and writes the IACA and DS material; on subsequent runs it loads
// the same keys and certificates so the trust anchors remain stable across
// restarts (verifier trust depends on this). Document signers and roots
// generated later are written to the same store. An empty dir yields an
// ephemeral in-memory PKI (development and tests only).
//
// The certificate of a loaded document signer is issued again when it does not
// name params.CredentialIssuer: a store that predates that name, or a
// deployment whose issuer URL changed (nameCredentialIssuer). Neither a trust
// anchor nor a signing key changes, so credentials already issued stay valid
// and no verifier or wallet has to be configured again.
func LoadOrCreateIssuerPKI(dir string, params PKIParams) (*IssuerPKI, error) {
	if err := params.validate(); err != nil {
		return nil, err
	}
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return GenerateIssuerPKI(params)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mdoc: create PKI store dir %q: %w", dir, err)
	}
	path := filepath.Join(dir, pkiStoreFile)
	if _, statErr := os.Stat(path); statErr == nil {
		pki, loadErr := loadIssuerPKI(path)
		if loadErr != nil {
			return nil, fmt.Errorf("mdoc: load PKI from %q: %w", path, loadErr)
		}
		pki.params, pki.dir = params, dir
		if err := pki.nameCredentialIssuer(); err != nil {
			return nil, fmt.Errorf("mdoc: reissue document signer from %q: %w", path, err)
		}
		return pki, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("mdoc: stat PKI store %q: %w", path, statErr)
	}

	now := time.Now().UTC()
	pki := &IssuerPKI{params: params, createdAt: now}
	if err := pki.advanceRoots(now); err != nil {
		return nil, err
	}
	if err := pki.advanceSigner(now); err != nil {
		return nil, err
	}
	// The first write has to succeed: a PKI that exists only in memory would
	// be replaced, trust anchor included, on the next start.
	if err := pki.persist(dir); err != nil {
		return nil, fmt.Errorf("mdoc: persist new PKI to %q: %w", dir, err)
	}
	pki.dir, pki.unsaved = dir, false
	return pki, nil
}

// nameCredentialIssuer issues again the certificate of the document signer in
// use, and of the next one, when it does not name params.CredentialIssuer, and
// nothing else, as its subjectAltName URI. The root that issued the certificate
// issues the new one for the same key and the same validity period, so the
// signer is still replaced when it was going to be and the published keys do
// not change. The certificate of a replaced signer is left as it is: nothing
// more is signed under it. The store is written by the next call that advances
// the PKI.
func (p *IssuerPKI) nameCredentialIssuer() error {
	signers := []*DocumentSigner{&p.signer}
	if p.next != nil {
		signers = append(signers, p.next)
	}
	for _, signer := range signers {
		cert := signer.Certificate
		if len(cert.URIs) == 1 && cert.URIs[0].String() == p.params.CredentialIssuer {
			continue
		}
		root := p.issuerOf(cert)
		if root == nil {
			return fmt.Errorf("no IACA root in the store issued the document signer certificate with serial %s", cert.SerialNumber)
		}
		reissued, err := issueDocumentSignerCertificate(p.params, root.cert, root.key, &signer.Key.PublicKey, cert.NotBefore, cert.NotAfter)
		if err != nil {
			return err
		}
		signer.Certificate, p.unsaved = reissued, true
	}
	return nil
}

// issuerOf returns the root that issued cert, or nil when none did.
func (p *IssuerPKI) issuerOf(cert *x509.Certificate) *iacaRoot {
	for _, root := range p.roots {
		if cert.CheckSignatureFrom(root.cert) == nil {
			return root
		}
	}
	return nil
}

// buildIACACertificate builds the self-signed IACA root per ISO/IEC 18013-5
// Table B.1 (clause B.1.1.2.1).
func buildIACACertificate(params PKIParams, key *ecdsa.PrivateKey, now time.Time) (*x509.Certificate, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	skid, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	ianExt, err := issuerAltNameExtension(params.IssuerAltNameURI)
	if err != nil {
		return nil, err
	}

	// The validity period is measured from the backdated notBefore, so it
	// equals params.IACAValidity and stays inside the Table B.1 maximum.
	notBefore := now.Add(-certificateBackdate)

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Country:      []string{strings.ToUpper(strings.TrimSpace(params.Country))},
			Organization: []string{params.Organization},
			CommonName:   params.IACACommonName,
		},
		NotBefore: notBefore,
		NotAfter:  notBefore.Add(params.IACAValidity),
		// Table B.1 Key Usage (critical): keyCertSign and cRLSign only.
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true, // pathLenConstraint = 0
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		SubjectKeyId:          skid,
		// Each root has its own CRL, so its distribution point is its own.
		CRLDistributionPoints: []string{params.CRLDistributionBase + "mdl-iaca-" + hex.EncodeToString(skid) + ".crl"},
		ExtraExtensions:       []pkix.Extension{ianExt},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("mdoc: create IACA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("mdoc: parse IACA certificate: %w", err)
	}
	return cert, nil
}

// buildDocumentSignerCertificate builds the mDL document signer leaf signed by
// the IACA per ISO/IEC 18013-5 Table B.3 (clause B.1.1.3), valid from now.
func buildDocumentSignerCertificate(params PKIParams, iaca *x509.Certificate, iacaKey *ecdsa.PrivateKey, dsPub *ecdsa.PublicKey, now time.Time) (*x509.Certificate, error) {
	// The validity period is measured from the backdated notBefore, so it
	// equals params.DSValidity and stays inside the Table B.3 maximum. The
	// IACA is backdated by the same amount, so the DS is never valid before it.
	notBefore := now.Add(-certificateBackdate)
	notAfter := notBefore.Add(params.DSValidity)
	if notAfter.After(iaca.NotAfter) {
		notAfter = iaca.NotAfter // DS must not outlive the IACA (Table B.3 note).
	}
	return issueDocumentSignerCertificate(params, iaca, iacaKey, dsPub, notBefore, notAfter)
}

// issueDocumentSignerCertificate has the IACA certify dsPub as an mDL document
// signer for the given validity period, per ISO/IEC 18013-5 Table B.3.
func issueDocumentSignerCertificate(params PKIParams, iaca *x509.Certificate, iacaKey *ecdsa.PrivateKey, dsPub *ecdsa.PublicKey, notBefore, notAfter time.Time) (*x509.Certificate, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	skid, err := subjectKeyID(dsPub)
	if err != nil {
		return nil, err
	}
	ianExt, err := issuerAltNameExtension(params.IssuerAltNameURI)
	if err != nil {
		return nil, err
	}
	credentialIssuer, err := params.credentialIssuerURI()
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Country:      []string{strings.ToUpper(strings.TrimSpace(params.Country))},
			Organization: []string{params.Organization},
			CommonName:   params.DSCommonName,
		},
		NotBefore: notBefore,
		NotAfter:  notAfter,
		// Table B.3 Key Usage (critical): digitalSignature only.
		KeyUsage: x509.KeyUsageDigitalSignature,
		// Table B.3 Extended key usage (mandatory): mDL document signer OID.
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{OIDExtKeyUsageMDLDS},
		BasicConstraintsValid: true,
		IsCA:                  false, // Table B.3 Basic Constraints: CA = FALSE.
		URIs:                  []*url.URL{credentialIssuer},
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		SubjectKeyId:          skid,
		AuthorityKeyId:        iaca.SubjectKeyId,
		// A certificate is listed on the CRL of the root that issued it.
		CRLDistributionPoints: iaca.CRLDistributionPoints,
		ExtraExtensions:       []pkix.Extension{ianExt},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, iaca, dsPub, iacaKey)
	if err != nil {
		return nil, fmt.Errorf("mdoc: create DS certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("mdoc: parse DS certificate: %w", err)
	}
	return cert, nil
}

// buildIACALinkCertificate builds the link certificate the old root issues for
// the new root's key, per ISO/IEC 18013-5 Table B.2 (clause B.1.3).
func buildIACALinkCertificate(params PKIParams, old *iacaRoot, newRoot *x509.Certificate, now time.Time) (*x509.Certificate, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ianExt, err := issuerAltNameExtension(params.IssuerAltNameURI)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		// Table B.2 Subject: "Same exact binary value as Issuer in the new IACA
		// root certificate." CreateCertificate takes the issuer from the old
		// root's subject, as Table B.2 Issuer requires.
		RawSubject: newRoot.RawIssuer,
		NotBefore:  now.Add(-certificateBackdate),
		// Table B.2 Not after: "Date shall not be after the "Not After" date of
		// the old IACA root certificate."
		NotAfter: old.cert.NotAfter,
		// Table B.2 Key usage (critical): keyCertSign and cRLSign only.
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true, // pathLenConstraint = 0
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		// Table B.2 Subject key identifier: of the new root's key, so it equals
		// the new root's own. Authority key identifier: "Same value as the
		// subject key identifier of the old IACA root certificate".
		SubjectKeyId:          newRoot.SubjectKeyId,
		AuthorityKeyId:        old.cert.SubjectKeyId,
		CRLDistributionPoints: old.cert.CRLDistributionPoints,
		ExtraExtensions:       []pkix.Extension{ianExt},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, old.cert, newRoot.PublicKey, old.key)
	if err != nil {
		return nil, fmt.Errorf("mdoc: create IACA link certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("mdoc: parse IACA link certificate: %w", err)
	}
	return cert, nil
}

// randomSerial returns a 128-bit positive serial. ISO/IEC 18013-5 Table B.1 /
// B.3 require a non-sequential positive non-zero integer with at least 63 bits
// of CSPRNG output and at most 20 octets.
func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("mdoc: generate certificate serial: %w", err)
	}
	return n.Add(n, big.NewInt(1)), nil
}

// subjectKeyID computes the key identifier ISO/IEC 18013-5 Tables B.1, B.2 and
// B.3 specify for the subject key identifier: "SHA-1 hash of the subject
// public key BIT STRING value (excluding tag, length, and number of unused
// bits)." It identifies the key; nothing relies on it for integrity. A DS
// certificate's authorityKeyIdentifier and a link certificate's are copied
// from the issuing root's certificate, so chain matching stays consistent with
// a root generated before this derivation was used.
func subjectKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("mdoc: marshal public key for SKI: %w", err)
	}
	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil, fmt.Errorf("mdoc: parse subjectPublicKeyInfo for SKI: %w", err)
	}
	sum := sha1.Sum(spki.SubjectPublicKey.Bytes) // #nosec G401 -- identifier derivation mandated by ISO/IEC 18013-5 Annex B
	return sum[:], nil
}

// issuerAltNameExtension builds the non-critical issuerAltName extension (RFC
// 5280 Section 4.2.1.7) carrying a single uniformResourceIdentifier GeneralName,
// as required by ISO/IEC 18013-5 Tables B.1 and B.3.
func issuerAltNameExtension(uri string) (pkix.Extension, error) {
	// GeneralName CHOICE uniformResourceIdentifier [6] IA5String.
	uriName := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(uri)}
	value, err := asn1.Marshal([]asn1.RawValue{uriName}) // GeneralNames ::= SEQUENCE OF GeneralName
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("mdoc: encode issuerAltName: %w", err)
	}
	return pkix.Extension{Id: oidIssuerAltName, Critical: false, Value: value}, nil
}

// persistedIssuerPKI is the JSON serialisation of the issuer PKI. Private keys
// are PEM-encoded SEC1 (EC PRIVATE KEY); certificates are PEM CERTIFICATE.
// Replaced document signers are stored as certificates only.
type persistedIssuerPKI struct {
	Roots             []persistedRoot  `json:"iaca_roots,omitempty"`
	Signer            *persistedSigner `json:"document_signer,omitempty"`
	NextSigner        *persistedSigner `json:"next_document_signer,omitempty"`
	RetiredDSCertPEMs []string         `json:"retired_ds_cert_pems,omitempty"`
	CreatedAt         time.Time        `json:"created_at"`

	// The four members below are how a store written before roots and
	// signers were replaced holds its one root and one signer. They are read
	// so that an existing deployment keeps its trust anchor, and are not
	// written.
	IACACertPEM string `json:"iaca_cert_pem,omitempty"`
	IACAKeyPEM  string `json:"iaca_key_pem,omitempty"`
	DSCertPEM   string `json:"ds_cert_pem,omitempty"`
	DSKeyPEM    string `json:"ds_key_pem,omitempty"`
}

type persistedRoot struct {
	CertPEM     string `json:"cert_pem"`
	KeyPEM      string `json:"key_pem"`
	LinkCertPEM string `json:"link_cert_pem,omitempty"`
}

type persistedSigner struct {
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

func certPEM(cert *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

func encodeSigner(signer DocumentSigner) (*persistedSigner, error) {
	keyPEM, err := encodeECPrivatePEM(signer.Key)
	if err != nil {
		return nil, err
	}
	return &persistedSigner{CertPEM: certPEM(signer.Certificate), KeyPEM: keyPEM}, nil
}

func decodeSigner(persisted persistedSigner) (DocumentSigner, error) {
	cert, err := parseCertPEM(persisted.CertPEM)
	if err != nil {
		return DocumentSigner{}, fmt.Errorf("cert: %w", err)
	}
	key, err := parseECPrivatePEM(persisted.KeyPEM)
	if err != nil {
		return DocumentSigner{}, fmt.Errorf("key: %w", err)
	}
	return DocumentSigner{Key: key, Certificate: cert}, nil
}

// persist writes the bundle and the trust anchor file. The caller holds mu, or
// is the only holder of p.
func (p *IssuerPKI) persist(dir string) error {
	persisted := persistedIssuerPKI{CreatedAt: p.createdAt}
	var anchors []byte
	for _, root := range p.roots {
		keyPEM, err := encodeECPrivatePEM(root.key)
		if err != nil {
			return err
		}
		stored := persistedRoot{CertPEM: certPEM(root.cert), KeyPEM: keyPEM}
		if root.link != nil {
			stored.LinkCertPEM = certPEM(root.link)
		}
		persisted.Roots = append(persisted.Roots, stored)
		anchors = append(anchors, stored.CertPEM...)
	}
	var err error
	if persisted.Signer, err = encodeSigner(p.signer); err != nil {
		return err
	}
	if p.next != nil {
		if persisted.NextSigner, err = encodeSigner(*p.next); err != nil {
			return err
		}
	}
	for _, cert := range p.retired {
		persisted.RetiredDSCertPEMs = append(persisted.RetiredDSCertPEMs, certPEM(cert))
	}
	data, err := json.MarshalIndent(persisted, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, pkiStoreFile), data); err != nil {
		return err
	}
	// The verifier reads its trust anchors from this file, so it is part of
	// the store: a root missing from it is a root the verifier does not trust.
	return writeFileAtomic(filepath.Join(dir, iacaRootFile), anchors)
}

func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadIssuerPKI(path string) (*IssuerPKI, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var persisted persistedIssuerPKI
	if err := json.Unmarshal(raw, &persisted); err != nil {
		return nil, fmt.Errorf("invalid PKI store JSON: %w", err)
	}
	pki := &IssuerPKI{createdAt: persisted.CreatedAt}
	if pki.createdAt.IsZero() {
		pki.createdAt = time.Now().UTC()
	}
	if len(persisted.Roots) == 0 && persisted.IACACertPEM != "" {
		persisted.Roots = []persistedRoot{{CertPEM: persisted.IACACertPEM, KeyPEM: persisted.IACAKeyPEM}}
		persisted.Signer = &persistedSigner{CertPEM: persisted.DSCertPEM, KeyPEM: persisted.DSKeyPEM}
		pki.unsaved = true
	}
	if len(persisted.Roots) == 0 || persisted.Signer == nil {
		return nil, errors.New("the PKI store holds no IACA root or no document signer")
	}
	for i, stored := range persisted.Roots {
		root := &iacaRoot{}
		if root.cert, err = parseCertPEM(stored.CertPEM); err != nil {
			return nil, fmt.Errorf("iaca root %d cert: %w", i, err)
		}
		if root.key, err = parseECPrivatePEM(stored.KeyPEM); err != nil {
			return nil, fmt.Errorf("iaca root %d key: %w", i, err)
		}
		if stored.LinkCertPEM != "" {
			if root.link, err = parseCertPEM(stored.LinkCertPEM); err != nil {
				return nil, fmt.Errorf("iaca root %d link cert: %w", i, err)
			}
		}
		pki.roots = append(pki.roots, root)
	}
	if pki.signer, err = decodeSigner(*persisted.Signer); err != nil {
		return nil, fmt.Errorf("document signer %w", err)
	}
	if persisted.NextSigner != nil {
		next, err := decodeSigner(*persisted.NextSigner)
		if err != nil {
			return nil, fmt.Errorf("next document signer %w", err)
		}
		pki.next = &next
	}
	for i, encoded := range persisted.RetiredDSCertPEMs {
		cert, err := parseCertPEM(encoded)
		if err != nil {
			return nil, fmt.Errorf("retired ds cert %d: %w", i, err)
		}
		pki.retired = append(pki.retired, cert)
	}
	return pki, nil
}

func encodeECPrivatePEM(key *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", fmt.Errorf("mdoc: marshal EC private key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
}

func parseECPrivatePEM(encoded string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(encoded))
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse EC private key: %w", err)
	}
	return key, nil
}

func parseCertPEM(encoded string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(encoded))
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return cert, nil
}

// TrustAnchorsFromPEM builds a certificate pool from one or more PEM-encoded
// certificates. A verifier uses this to load a configured IACA root as its mdoc
// trust anchor.
func TrustAnchorsFromPEM(pemBytes []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("mdoc: no certificates found in trust anchor PEM")
	}
	return pool, nil
}

// TrustAnchorCertificatesFromPEM parses one or more PEM-encoded certificates
// into their X.509 form. A verifier uses this alongside TrustAnchorsFromPEM to
// retain the parsed IACA root(s), so it can read each root's
// SubjectKeyIdentifier for the OID4VP DCQL Authority Key Identifier Trusted
// Authorities Query (HAIP 1.0 Section 5). The DS certificate's
// AuthorityKeyIdentifier equals the IACA root's SubjectKeyIdentifier
// (RFC 5280 Section 4.2.1.1), so the root SKI is the AKI value to advertise.
func TrustAnchorCertificatesFromPEM(pemBytes []byte) ([]*x509.Certificate, error) {
	certs := make([]*x509.Certificate, 0, 1)
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("mdoc: parse trust anchor certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("mdoc: no certificates found in trust anchor PEM")
	}
	return certs, nil
}
