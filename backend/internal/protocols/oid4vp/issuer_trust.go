package oid4vp

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/outbound"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	"github.com/golang-jwt/jwt/v5"
)

// initSDJWTIssuerTrustAnchors loads the CA roots the verifier chains the x5c
// of a presented SD-JWT VC to. HAIP 1.0 Section 6.1.1: "This specification
// mandates the support for X.509 certificate-based key resolution to validate
// the issuer signature of an SD-JWT VC. This MUST be supported by all
// entities (Issuer, Wallet, Verifier)."
//
// Two sources are additive: the roots the operator configured for other
// issuers (OID4VP_SD_JWT_TRUST_ANCHOR_PEM or its _FILE form), and the root the
// issuer of this deployment persisted (localIssuerRootPaths). When neither
// yields a certificate the pool stays nil and every SD-JWT VC is refused: the
// verifier has no issuer it trusts.
func (p *Plugin) initSDJWTIssuerTrustAnchors(dataDir string) error {
	pool := x509.NewCertPool()
	configured := false

	pemBytes := []byte(strings.TrimSpace(os.Getenv("OID4VP_SD_JWT_TRUST_ANCHOR_PEM")))
	if len(pemBytes) == 0 {
		if path := strings.TrimSpace(os.Getenv("OID4VP_SD_JWT_TRUST_ANCHOR_PEM_FILE")); path != "" {
			loaded, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read OID4VP_SD_JWT_TRUST_ANCHOR_PEM_FILE: %w", err)
			}
			pemBytes = loaded
		}
	}
	if len(pemBytes) > 0 {
		if !pool.AppendCertsFromPEM(pemBytes) {
			return fmt.Errorf("OID4VP SD-JWT trust anchor PEM contains no certificates")
		}
		configured = true
	}

	for _, path := range localIssuerRootPaths(dataDir) {
		localRoot, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if !pool.AppendCertsFromPEM(localRoot) {
			return fmt.Errorf("issuer root %q contains no certificates", path)
		}
		configured = true
	}

	if configured {
		p.sdJWTIssuerTrustAnchors = pool
	}
	return nil
}

// issuerRootWatch remembers the state of the root file the issuer of this
// deployment writes (localIssuerRootPaths). The issuer adds a certificate to
// that file when it generates a replacement root, a lead time before any
// credential chains to it, and the verifier has to trust that root by then
// without being restarted.
type issuerRootWatch struct {
	mu      sync.Mutex
	enabled bool
	dataDir string
	stamp   string
}

// watch records the file's current state as the one already loaded.
func (w *issuerRootWatch) watch(dataDir string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.enabled, w.dataDir, w.stamp = true, dataDir, localIssuerRootStamp(dataDir)
}

// localIssuerRootStamp identifies the content of the issuer's root file by
// size and modification time. The issuer replaces the file by rename, so it is
// never read half written.
func localIssuerRootStamp(dataDir string) string {
	var stamp strings.Builder
	for _, path := range localIssuerRootPaths(dataDir) {
		if info, err := os.Stat(path); err == nil {
			fmt.Fprintf(&stamp, "%s|%d|%d;", path, info.Size(), info.ModTime().UnixNano())
		}
	}
	return stamp.String()
}

// issuerTrustAnchors is the verifier's issuer trust configuration at one
// moment: the IACA root pool for mso_mdoc, the same roots parsed, and the
// root pool for SD-JWT VC x5c chains.
type issuerTrustAnchors struct {
	mdoc      *x509.CertPool
	mdocCerts []*x509.Certificate
	sdJWT     *x509.CertPool
}

// issuerTrust returns the trust anchors to verify with now. When the issuer's
// root file has changed since it was last read, both sets are loaded again
// first. A file that cannot be loaded leaves the anchors as they were, and the
// load is tried again on the next call.
func (p *Plugin) issuerTrust() issuerTrustAnchors {
	p.issuerRoots.mu.Lock()
	defer p.issuerRoots.mu.Unlock()
	if p.issuerRoots.enabled {
		if stamp := localIssuerRootStamp(p.issuerRoots.dataDir); stamp != p.issuerRoots.stamp {
			mdocErr := p.initMdocTrustAnchors(p.issuerRoots.dataDir)
			sdJWTErr := p.initSDJWTIssuerTrustAnchors(p.issuerRoots.dataDir)
			if err := errors.Join(mdocErr, sdJWTErr); err != nil {
				log.Printf("OID4VP: issuer trust anchors could not be reloaded: %v", err)
			} else {
				p.issuerRoots.stamp = stamp
				log.Printf("OID4VP: issuer trust anchors reloaded (%d IACA roots)", len(p.mdocTrustAnchorCerts))
			}
		}
	}
	return issuerTrustAnchors{mdoc: p.mdocTrustAnchors, mdocCerts: p.mdocTrustAnchorCerts, sdJWT: p.sdJWTIssuerTrustAnchors}
}

// trustedIssuerKeys determines the key or keys the verifier accepts for the
// issuer of a presented credential, and who that issuer is. The answer comes
// from the verifier's own trust configuration and the credential itself.
// Nothing is looked up in a record of what an issuer issued: OID4VCI 1.0
// Section 15.3 says "After Issuance, Credential Issuers SHOULD NOT store the
// Issuer-signed Credentials if they contain privacy-sensitive data", so there
// is no such record.
//
//   - dc+sd-jwt: the X.509 Certificates mechanism of SD-JWT VC draft 11
//     Section 3.5. "If a recipient cannot validate that the public
//     verification key corresponds the Issuer of the Issuer-signed JWT using
//     a permitted Issuer Signature Mechanism, the SD-JWT VC MUST be rejected."
//   - jwt_vc_json and ldp_vc: the one issuer this verifier trusts for those
//     formats, by the keys it publishes (trustedW3CIssuerKeys).
//
// An mso_mdoc is presented as a DeviceResponse and verified against the IACA
// roots in verifyMdocPresentation; it has no place in this path.
func (p *Plugin) trustedIssuerKeys(credentialFormat string, rawCredential string, parsedCredential *vc.ParsedCredential) (keys []crypto.JWK, issuer string, err error) {
	switch credentialFormat {
	case credentialFormatDCSdJWT:
		issuerKey, issuer, err := p.sdJWTIssuer(rawCredential)
		if err != nil {
			if _, isPolicyErr := asVerifierPolicyError(err); isPolicyErr {
				return nil, "", err
			}
			return nil, "", newVerifierPolicyError("credential_signature_invalid", "SD-JWT VC issuer key validation failed", err)
		}
		return []crypto.JWK{issuerKey}, issuer, nil
	case credentialFormatJWTVCJSON, credentialFormatLDPVC:
		issuerKeys, err := p.trustedW3CIssuerKeys(parsedCredential)
		if err != nil {
			return nil, "", newVerifierPolicyError("credential_issuer_untrusted", "presented credential issuer is not an issuer this verifier trusts", err)
		}
		return issuerKeys, strings.TrimSpace(parsedCredential.Issuer), nil
	default:
		return nil, "", newVerifierPolicyError("credential_format_mismatch", fmt.Sprintf("presented credential format %q is not accepted in a Verifiable Presentation", credentialFormat), nil)
	}
}

// trustedW3CIssuerKeys returns the verification keys for a jwt_vc_json,
// jwt_vc_json-ld or ldp_vc credential. The verifier trusts one issuer for
// these formats: the Credential Issuer of this deployment, by the public keys
// in the key set that issuer signs with and publishes at its jwks_uri: the
// current keys, and each retired key until its retention period ends
// (crypto.RetiredKeyRetention), which is no sooner than a credential signed
// with it expires. A JWT-secured credential names that issuer in iss.
// A Data Integrity credential names it by the did:jwk of one of those keys.
// A credential from any other issuer is refused; a signature that verifies
// under a key the credential brings with it says nothing about who signed it.
func (p *Plugin) trustedW3CIssuerKeys(parsedCredential *vc.ParsedCredential) ([]crypto.JWK, error) {
	if p.keySet == nil {
		return nil, fmt.Errorf("no trusted issuer key set is configured")
	}
	if parsedCredential == nil {
		return nil, fmt.Errorf("presented credential was not parsed")
	}
	issuer := strings.TrimSpace(parsedCredential.Issuer)
	if issuer == "" {
		return nil, fmt.Errorf("credential names no issuer")
	}
	trustedKeys := p.keySet.PublicJWKS().Keys
	if strings.HasPrefix(issuer, "did:jwk:") {
		for _, trustedKey := range trustedKeys {
			trustedDID, err := vc.DIDJWKFromJSON(trustedKey)
			if err != nil {
				continue
			}
			if trustedDID == issuer {
				return []crypto.JWK{trustedKey}, nil
			}
		}
		return nil, fmt.Errorf("issuer %q is not a key of the trusted issuer %q", issuer, p.trustedW3CIssuerID)
	}
	if issuer != p.trustedW3CIssuerID {
		return nil, fmt.Errorf("issuer %q is not the trusted issuer %q", issuer, p.trustedW3CIssuerID)
	}
	return trustedKeys, nil
}

func (p *Plugin) validateSDJWTCredentialStatus(raw interface{}, issuerKeys []crypto.JWK) error {
	status, ok := raw.(map[string]interface{})
	if !ok {
		return fmt.Errorf("status claim must be an object")
	}
	reference, ok := status["status_list"].(map[string]interface{})
	if !ok {
		return fmt.Errorf("status.status_list is required")
	}
	indexNumber, ok := reference["idx"].(float64)
	if !ok || indexNumber < 0 || indexNumber != float64(int(indexNumber)) {
		return fmt.Errorf("status list idx must be a non-negative integer")
	}
	statusURI, _ := reference["uri"].(string)
	issuerPublicKeys, err := publicKeysFromIssuerJWKs(issuerKeys)
	if err != nil {
		return err
	}
	rawToken, err := p.fetchStatusListToken(statusURI)
	if err != nil {
		return err
	}
	decoded, err := crypto.DecodeTokenWithoutValidation(strings.TrimSpace(string(rawToken)))
	if err != nil {
		return fmt.Errorf("decode status list token: %w", err)
	}
	if decoded.Header["typ"] != "statuslist+jwt" {
		return fmt.Errorf("status list token typ must be statuslist+jwt")
	}
	verifyKey := issuerPublicKeys[0]
	if _, hasX5C := decoded.Header["x5c"]; hasX5C {
		chain, err := crypto.ParseX5CCertificateChain(decoded.Header["x5c"])
		if err != nil {
			return fmt.Errorf("status list x5c: %w", err)
		}
		for _, certificate := range chain {
			if certificate.IsCA && certificate.CheckSignatureFrom(certificate) == nil {
				return fmt.Errorf("status list x5c must exclude the trust anchor")
			}
		}
		// Token Status List §11.3: when the Referenced Token issuer is the
		// Status Issuer, the Status List Token may use the same key (same x5c)
		// already verified on the credential. Do not require a separately
		// configured SD-JWT trust-anchor PEM for that same-issuer case.
		if !issuerKeyMatches(issuerPublicKeys, chain[0].PublicKey) {
			return fmt.Errorf("status list signer does not match the credential issuer key")
		}
		verifyKey = chain[0].PublicKey
	}
	parsed, err := jwt.Parse(strings.TrimSpace(string(rawToken)), func(token *jwt.Token) (interface{}, error) {
		if err := crypto.RejectCriticalHeader(token.Header); err != nil {
			return nil, err
		}
		return verifyKey, nil
	})
	if err != nil || !parsed.Valid {
		return fmt.Errorf("status list signature is invalid: %w", err)
	}
	if decoded.Payload["sub"] != statusURI {
		return fmt.Errorf("status list token sub does not match its URI")
	}
	list, ok := decoded.Payload["status_list"].(map[string]interface{})
	if !ok {
		return fmt.Errorf("status_list claim is required")
	}
	bitsNumber, ok := list["bits"].(float64)
	if !ok || bitsNumber < 1 || bitsNumber > 8 || bitsNumber != float64(int(bitsNumber)) {
		return fmt.Errorf("status list bits is invalid")
	}
	encoded, _ := list["lst"].(string)
	compressed, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("decode status list: %w", err)
	}
	reader, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return fmt.Errorf("decompress status list: %w", err)
	}
	defer reader.Close()
	uncompressed, err := io.ReadAll(io.LimitReader(reader, 2*1024*1024))
	if err != nil {
		return fmt.Errorf("read decompressed status list: %w", err)
	}
	bits := int(bitsNumber)
	index := int(indexNumber)
	bitOffset := index * bits
	if bitOffset+bits > len(uncompressed)*8 {
		return fmt.Errorf("status list idx is out of range")
	}
	value := 0
	for bit := 0; bit < bits; bit++ {
		absolute := bitOffset + bit
		value |= int((uncompressed[absolute/8]>>uint(absolute%8))&1) << bit
	}
	if value != 0 {
		return fmt.Errorf("credential status is not valid (value %d)", value)
	}
	return nil
}

func publicKeysFromIssuerJWKs(keys []crypto.JWK) ([]interface{}, error) {
	var publicKeys []interface{}
	for idx := range keys {
		publicKey, err := keys[idx].ToPublicKey()
		if err != nil {
			continue
		}
		publicKeys = append(publicKeys, publicKey)
	}
	if len(publicKeys) == 0 {
		return nil, fmt.Errorf("credential issuer key is required to validate status list")
	}
	return publicKeys, nil
}

func issuerKeyMatches(keys []interface{}, candidate interface{}) bool {
	for _, key := range keys {
		if publicKeysEqual(key, candidate) {
			return true
		}
	}
	return false
}

func publicKeysEqual(left, right interface{}) bool {
	switch typed := left.(type) {
	case *ecdsa.PublicKey:
		other, ok := right.(*ecdsa.PublicKey)
		return ok && typed.Equal(other)
	case *rsa.PublicKey:
		other, ok := right.(*rsa.PublicKey)
		return ok && typed.Equal(other)
	default:
		return false
	}
}

func (p *Plugin) fetchStatusListToken(statusURI string) ([]byte, error) {
	fetchURL, own, err := p.statusListFetchURL(statusURI)
	if err != nil {
		return nil, err
	}
	client := externalHTTPSClient("status list")
	if own {
		client = ownStatusListHTTPClient(p)
	}
	request, err := http.NewRequest(http.MethodGet, fetchURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build status list request: %w", err)
	}
	request.Header.Set("Accept", "application/statuslist+jwt")
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetch status list: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status list returned HTTP %d", response.StatusCode)
	}
	rawToken, err := io.ReadAll(io.LimitReader(response.Body, 2*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read status list: %w", err)
	}
	return rawToken, nil
}

func (p *Plugin) statusListFetchURL(statusURI string) (string, bool, error) {
	if p.isOwnStatusListURI(statusURI) {
		parsed, err := url.Parse(strings.TrimSpace(statusURI))
		if err != nil {
			return "", true, fmt.Errorf("status list URI must be an absolute URL")
		}
		if origin := strings.TrimRight(strings.TrimSpace(os.Getenv("BACKEND_ORIGIN")), "/"); origin != "" {
			return origin + parsed.EscapedPath(), true, nil
		}
		return strings.TrimSpace(statusURI), true, nil
	}
	if err := validateExternalHTTPSURL("status list", statusURI); err != nil {
		return "", false, err
	}
	return strings.TrimSpace(statusURI), false, nil
}

func (p *Plugin) isOwnStatusListURI(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return false
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return false
	}
	if _, ok := parseStatusListPath(parsed.EscapedPath()); !ok {
		return false
	}
	base, err := url.Parse(strings.TrimSpace(p.baseURL))
	if err != nil || base.Hostname() == "" {
		return false
	}
	return strings.EqualFold(parsed.Hostname(), base.Hostname())
}

func parseStatusListPath(path string) (string, bool) {
	const prefix = "/oid4vci/status-lists/"
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	listID := strings.Trim(path[len(prefix):], "/")
	if listID == "" || strings.Contains(listID, "/") {
		return "", false
	}
	for _, r := range listID {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-' {
			return "", false
		}
	}
	return listID, true
}

func ownStatusListHTTPClient(plugin *Plugin) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("status list redirected too many times")
			}
			if plugin == nil || !plugin.isOwnStatusListURI(request.URL.String()) {
				return fmt.Errorf("status list redirect is not this issuer's status list")
			}
			return nil
		},
	}
}

// externalFetchTimeout bounds one fetch of a URL that arrives in a credential
// or presentation, and the lookup of its host before the fetch.
const externalFetchTimeout = 5 * time.Second

// validateExternalHTTPSURL refuses a URL this verifier did not choose itself
// unless it is https and its host resolves only to public addresses, by the
// rule of package outbound. resource names what the URL is for in the error
// text.
func validateExternalHTTPSURL(resource string, raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return fmt.Errorf("%s URI must be an absolute HTTPS URL without userinfo", resource)
	}
	ctx, cancel := context.WithTimeout(context.Background(), externalFetchTimeout)
	defer cancel()
	if err := (outbound.Guard{}).RejectBlockedHost(ctx, parsed.Hostname()); err != nil {
		return fmt.Errorf("%s URI %w", resource, err)
	}
	return nil
}

// externalHTTPSClient returns the client for a URL that arrives in a
// credential or presentation: a status list URI, or the document a holder's
// verification method leads to. It connects only to public addresses, checked
// on each connection it makes so a second DNS answer cannot redirect the
// request, and validates every redirect the same way.
func externalHTTPSClient(resource string) *http.Client {
	guard := outbound.Guard{Dial: (&net.Dialer{Timeout: externalFetchTimeout}).DialContext}
	return &http.Client{
		Timeout:   externalFetchTimeout,
		Transport: &http.Transport{DialContext: guard.DialContext},
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("%s redirected too many times", resource)
			}
			return validateExternalHTTPSURL(resource, request.URL.String())
		},
	}
}

// sdJWTIssuer determines and validates the key an SD-JWT VC is verified with,
// and the Issuer it belongs to, by the X.509 Certificates mechanism of SD-JWT
// VC draft 11 Section 3.5: "the recipient uses the public key from the
// end-entity certificate of the certificates from the x5c header parameter and
// validates the X.509 certificate chain accordingly." HAIP 1.0 Section 6.1.1:
// "The X.509 certificate of the trust anchor MUST NOT be included in the x5c
// JOSE header of the SD-JWT VC."
//
// The Issuer is iss when the end-entity certificate names it, and the subject
// of that certificate otherwise. A certificate that names another Issuer is
// refused (vc.CertificateIssuer).
func (p *Plugin) sdJWTIssuer(rawCredential string) (crypto.JWK, string, error) {
	trustAnchors := p.issuerTrust().sdJWT
	if trustAnchors == nil {
		return crypto.JWK{}, "", fmt.Errorf("no SD-JWT VC issuer trust anchor is configured")
	}
	envelope, err := vc.ParseSDJWTEnvelope(rawCredential)
	if err != nil {
		return crypto.JWK{}, "", fmt.Errorf("parse SD-JWT: %w", err)
	}
	decoded, err := crypto.DecodeTokenWithoutValidation(envelope.IssuerSignedJWT)
	if err != nil {
		return crypto.JWK{}, "", fmt.Errorf("decode issuer JWT: %w", err)
	}
	chain, err := crypto.ParseX5CCertificateChain(decoded.Header["x5c"])
	if err != nil {
		return crypto.JWK{}, "", fmt.Errorf("issuer x5c: %w", err)
	}
	if len(chain) == 0 {
		return crypto.JWK{}, "", fmt.Errorf("issuer x5c is empty")
	}
	for _, certificate := range chain {
		if certificate.IsCA && certificate.CheckSignatureFrom(certificate) == nil {
			return crypto.JWK{}, "", fmt.Errorf("issuer x5c must exclude the trust anchor")
		}
	}
	leaf, err := crypto.ValidateCertificateChainAgainstRoots(chain, trustAnchors, time.Now().UTC())
	if err != nil {
		return crypto.JWK{}, "", fmt.Errorf("issuer x5c chain is untrusted: %w", err)
	}
	iss, _ := decoded.Payload["iss"].(string)
	issuer, _, err := vc.CertificateIssuer(iss, leaf)
	if err != nil {
		return crypto.JWK{}, "", newVerifierPolicyError("credential_issuer_untrusted", "the issuer certificate of the SD-JWT VC does not name its iss", err)
	}
	switch publicKey := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return crypto.JWKFromECPublicKey(publicKey, ""), issuer, nil
	case *rsa.PublicKey:
		return crypto.JWKFromRSAPublicKey(publicKey, ""), issuer, nil
	default:
		return crypto.JWK{}, "", fmt.Errorf("issuer certificate key type %T is unsupported", leaf.PublicKey)
	}
}
