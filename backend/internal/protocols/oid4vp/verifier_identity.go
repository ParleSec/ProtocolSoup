package oid4vp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/golang-jwt/jwt/v5"
)

const (
	verifierAttestationClientIDEnv   = "OID4VP_VERIFIER_ATTESTATION_CLIENT_ID"
	verifierAttestationIssuerEnv     = "OID4VP_VERIFIER_ATTESTATION_ISSUER"
	x509SANDNSClientIDEnv            = "OID4VP_X509_SANDNS_CLIENT_ID"
	x509SANDNSCertificateChainPEMEnv = "OID4VP_X509_SANDNS_CERT_CHAIN_PEM"
	x509SANDNSPrivateKeyPEMEnv       = "OID4VP_X509_SANDNS_PRIVATE_KEY_PEM"

	// x509SignerChainFile / x509SignerKeyFile are the persisted auto-generated
	// request-signing chain and key (relative to {DataDir}/oid4vp), kept so the
	// x509_hash Client Identifier stays stable across restarts.
	x509SignerChainFile = "x509_request_signer_chain.pem"
	x509SignerKeyFile   = "x509_request_signer_key.pem"
	// x509SignerValidity is the lifetime of an auto-generated request-signing
	// chain. It is long because x509_hash is the default Client Identifier
	// Prefix: a chain that expired under a running verifier would stop every
	// default request, and a new leaf is a new Client Identifier.
	x509SignerValidity = 365 * 24 * time.Hour

	// verifierAttestationChainFile / verifierAttestationKeyFile are the
	// persisted certificate chain and key of the Verifier Attestation issuer
	// (relative to {DataDir}/oid4vp), kept so the CA a wallet trusts for that
	// issuer stays the same across restarts.
	verifierAttestationChainFile = "verifier_attestation_issuer_chain.pem"
	verifierAttestationKeyFile   = "verifier_attestation_issuer_key.pem"

	// verifierAttestationCAPath is where the verifier publishes the trust
	// anchor of its Verifier Attestation issuer, relative to the plugin mount.
	verifierAttestationCAPath = "/verifier-attestation-ca.cer"

	// requestSignerCAPath is where the verifier publishes the trust anchor of
	// its request-signing chain, relative to the plugin mount.
	requestSignerCAPath = "/request-signer-ca.cer"
)

// verifierAttestationIssuer issues this verifier's Verifier Attestation JWTs.
// certificates is its chain, leaf first: the leaf names the host of issuer and
// certifies the key that signs each attestation.
type verifierAttestationIssuer struct {
	issuer        string
	clientID      string
	certificates  []*x509.Certificate
	privateKey    interface{}
	signingMethod jwt.SigningMethod
}

type x509RequestSigner struct {
	clientID     string
	certificates []*x509.Certificate
	privateKey   interface{}
}

func (p *Plugin) configureVerifierIdentities() error {
	p.supportedClientIDPrefixes = DefaultClientIDPrefixSet()
	if p.keySet == nil {
		p.verifierAttestation = nil
		p.x509SANDNSSigner = nil
		return nil
	}

	attestationIssuer, err := newVerifierAttestationIssuer(p.baseURL, p.dataDir)
	if err != nil {
		return err
	}
	p.verifierAttestation = attestationIssuer
	p.supportedClientIDPrefixes[ClientIDPrefixVerifierAttestation] = struct{}{}

	x509Signer, err := newX509RequestSigner(p.baseURL, p.dataDir)
	if err != nil {
		return err
	}
	p.x509SANDNSSigner = x509Signer
	if x509Signer != nil {
		if x509Signer.clientID != "" {
			p.supportedClientIDPrefixes[ClientIDPrefixX509SANDNS] = struct{}{}
		}
		// The same provisioned leaf certificate + chain serves the HAIP-mandated
		// x509_hash Client Identifier Prefix (HAIP 1.0 Section 5; OID4VP 1.0
		// Section 5.9.3). x509_hash differs from x509_san_dns only in the
		// client_id value (the base64url SHA-256 of the DER leaf, not a DNS name)
		// and in how the wallet matches it; the signing (x5c chain) is identical.
		p.supportedClientIDPrefixes[ClientIDPrefixX509Hash] = struct{}{}
	}
	return nil
}

// x509HashClientID computes the x509_hash Client Identifier for the signer's
// leaf certificate: "x509_hash:" + base64url(SHA-256(DER(leaf))) (OID4VP 1.0
// Section 5.9.3).
func (s *x509RequestSigner) x509HashClientID() (string, error) {
	if s == nil || len(s.certificates) == 0 || s.certificates[0] == nil {
		return "", fmt.Errorf("x509_hash signer has no leaf certificate")
	}
	digest := sha256.Sum256(s.certificates[0].Raw)
	return string(ClientIDPrefixX509Hash) + ":" + base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

// newVerifierAttestationIssuer gives the issuer a key and a certificate chain
// for it. OpenID4VP 1.0 Section 12 leaves how a Wallet obtains the key open:
// "How the trust is established between Wallet and Issuer and how the public
// key is obtained for validating the attestation's signature is out of scope
// of this specification." Each attestation carries the chain in its x5c header
// (RFC 7515 Section 4.1.6), and a Wallet validates it against the CA it has
// been given for this issuer (handleVerifierAttestationCA), so the issuer
// publishes no key set and a Wallet makes no request to it.
func newVerifierAttestationIssuer(baseURL, dataDir string) (*verifierAttestationIssuer, error) {
	issuer := strings.TrimSpace(os.Getenv(verifierAttestationIssuerEnv))
	if issuer == "" {
		issuer = strings.TrimRight(strings.TrimSpace(baseURL), "/") + "/oid4vp/verifier-attestation"
	}
	parsedIssuer, err := url.Parse(issuer)
	if err != nil || !parsedIssuer.IsAbs() || strings.TrimSpace(parsedIssuer.Host) == "" {
		return nil, fmt.Errorf("verifier attestation issuer %q must be an absolute URL", issuer)
	}
	hostname := strings.ToLower(parsedIssuer.Hostname())
	certificates, privateKey, source, err := provisionCertificateChain(
		dataDir, verifierAttestationChainFile, verifierAttestationKeyFile, "ProtocolSoup Verifier Attestation CA", hostname,
	)
	if err != nil {
		return nil, fmt.Errorf("verifier attestation issuer certificate chain: %w", err)
	}
	signingMethod, err := signingMethodForPrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("resolve verifier attestation signing method: %w", err)
	}
	log.Printf("[oid4vp] verifier_attestation: %s issuer certificate chain (leaf SAN: %s, CA: %s, expires: %s)",
		source, hostname, certificates[len(certificates)-1].Subject.CommonName, certificates[0].NotAfter.Format(time.RFC3339))
	clientID, err := normalizeConfiguredClientID(
		ClientIDPrefixVerifierAttestation,
		os.Getenv(verifierAttestationClientIDEnv),
		baseURL,
	)
	if err != nil {
		return nil, err
	}
	return &verifierAttestationIssuer{
		issuer:        strings.TrimRight(parsedIssuer.String(), "/"),
		clientID:      clientID,
		certificates:  certificates,
		privateKey:    privateKey,
		signingMethod: signingMethod,
	}, nil
}

func newX509RequestSigner(baseURL, dataDir string) (*x509RequestSigner, error) {
	rawCertificateChain := strings.TrimSpace(os.Getenv(x509SANDNSCertificateChainPEMEnv))
	rawPrivateKey := strings.TrimSpace(os.Getenv(x509SANDNSPrivateKeyPEMEnv))

	if rawCertificateChain == "" && rawPrivateKey == "" {
		return newEphemeralX509RequestSigner(baseURL, dataDir)
	}
	if rawCertificateChain == "" || rawPrivateKey == "" {
		return nil, fmt.Errorf("x509_san_dns signing requires both %s and %s", x509SANDNSCertificateChainPEMEnv, x509SANDNSPrivateKeyPEMEnv)
	}

	clientID, err := normalizeConfiguredClientID(ClientIDPrefixX509SANDNS, os.Getenv(x509SANDNSClientIDEnv), baseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(clientID) == "" {
		return nil, fmt.Errorf("x509_san_dns signing requires %s or a DNS base URL host", x509SANDNSClientIDEnv)
	}

	certificates, err := parsePEMCertificateChain(rawCertificateChain)
	if err != nil {
		return nil, fmt.Errorf("parse x509_san_dns certificate chain: %w", err)
	}
	privateKey, err := parsePEMPrivateKey(rawPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("parse x509_san_dns private key: %w", err)
	}
	clientDNSName := stripClientIDPrefixValue(clientID, ClientIDPrefixX509SANDNS)
	if !isDNSNameHost(clientDNSName) {
		return nil, fmt.Errorf("x509_san_dns client_id %q must be a DNS name", clientID)
	}
	if err := certificates[0].VerifyHostname(clientDNSName); err != nil {
		return nil, fmt.Errorf("x509_san_dns certificate SAN does not match client_id %q: %w", clientID, err)
	}
	if err := verifyPrivateKeyMatchesCertificate(certificates[0], privateKey); err != nil {
		return nil, fmt.Errorf("x509_san_dns private key does not match leaf certificate: %w", err)
	}
	log.Printf("[oid4vp] x509_san_dns: using provisioned certificate chain (leaf SAN: %s)", clientDNSName)
	return &x509RequestSigner{
		clientID:     clientID,
		certificates: certificates,
		privateKey:   privateKey,
	}, nil
}

func newEphemeralX509RequestSigner(baseURL, dataDir string) (*x509RequestSigner, error) {
	hostname := verifierIdentityHostname(baseURL)
	if hostname == "" {
		return nil, nil
	}
	// The x509_san_dns Client Identifier "MUST be a DNS name" (OID4VP 1.0
	// Section 5.9.3). A verifier whose base URL holds an IP address has none,
	// so its certificate serves x509_hash only.
	clientID := ""
	if isDNSNameHost(hostname) {
		clientID = string(ClientIDPrefixX509SANDNS) + ":" + hostname
	}

	// A persisted chain keeps the x509_hash Client Identifier (the SHA-256 of
	// the leaf) the same across restarts; a new one changes it.
	certificates, leafKey, source, err := provisionCertificateChain(
		dataDir, x509SignerChainFile, x509SignerKeyFile, "ProtocolSoup Ephemeral CA", hostname,
	)
	if err != nil {
		return nil, fmt.Errorf("x509_san_dns certificate chain: %w", err)
	}
	log.Printf("[oid4vp] x509_san_dns: %s certificate chain (leaf SAN: %s, CA: %s, expires: %s)",
		source, hostname, certificates[len(certificates)-1].Subject.CommonName, certificates[0].NotAfter.Format(time.RFC3339))
	return &x509RequestSigner{clientID: clientID, certificates: certificates, privateKey: leafKey}, nil
}

// provisionCertificateChain returns a CA certificate and a leaf certificate
// for hostname under it, leaf first, with the leaf's private key. With no
// persistence root the chain is new in every process. With a data dir it is
// kept under {dataDir}/oid4vp, so the CA a wallet trusts stays the same across
// restarts. source says which of the three happened, for the startup log.
func provisionCertificateChain(dataDir, chainFile, keyFile, caCommonName, hostname string) ([]*x509.Certificate, interface{}, string, error) {
	if strings.TrimSpace(dataDir) == "" {
		certificates, leafKey, err := generateCertificateChain(caCommonName, hostname, x509SignerValidity)
		if err != nil {
			return nil, nil, "", fmt.Errorf("generate: %w", err)
		}
		return certificates, leafKey, "generated ephemeral", nil
	}

	dir := filepath.Join(dataDir, "oid4vp")
	if certificates, privateKey, ok := loadPersistedCertificateChain(dir, chainFile, keyFile, hostname); ok {
		return certificates, privateKey, "loaded persisted", nil
	}
	certificates, leafKey, err := generateCertificateChain(caCommonName, hostname, x509SignerValidity)
	if err != nil {
		return nil, nil, "", fmt.Errorf("generate: %w", err)
	}
	if err := persistCertificateChain(dir, chainFile, keyFile, certificates, leafKey); err != nil {
		return nil, nil, "", fmt.Errorf("persist: %w", err)
	}
	return certificates, leafKey, "generated and persisted", nil
}

// loadPersistedCertificateChain reloads a previously persisted chain and key,
// returning ok=false (so the caller regenerates) if either file is absent,
// fails to parse, no longer matches the hostname or key, or is within a day of
// expiry.
func loadPersistedCertificateChain(dir, chainFile, keyFile, hostname string) ([]*x509.Certificate, interface{}, bool) {
	chainPEM, err := os.ReadFile(filepath.Join(dir, chainFile))
	if err != nil {
		return nil, nil, false
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, keyFile))
	if err != nil {
		return nil, nil, false
	}
	certificates, err := parsePEMCertificateChain(string(chainPEM))
	if err != nil || len(certificates) == 0 {
		return nil, nil, false
	}
	privateKey, err := parsePEMPrivateKey(string(keyPEM))
	if err != nil {
		return nil, nil, false
	}
	if err := certificates[0].VerifyHostname(hostname); err != nil {
		return nil, nil, false
	}
	if err := verifyPrivateKeyMatchesCertificate(certificates[0], privateKey); err != nil {
		return nil, nil, false
	}
	if time.Now().UTC().After(certificates[0].NotAfter.Add(-24 * time.Hour)) {
		return nil, nil, false
	}
	return certificates, privateKey, true
}

// persistCertificateChain writes the chain (leaf first) and the EC private key
// under the data dir with 0600 permissions; the private key never leaves the
// verifier.
func persistCertificateChain(dir, chainFile, keyFile string, certificates []*x509.Certificate, leafKey *ecdsa.PrivateKey) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var chainBuf bytes.Buffer
	for _, certificate := range certificates {
		if err := pem.Encode(&chainBuf, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, chainFile), chainBuf.Bytes(), 0o600); err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return os.WriteFile(filepath.Join(dir, keyFile), keyPEM, 0o600)
}

func generateCertificateChain(caCommonName, hostname string, validity time.Duration) ([]*x509.Certificate, *ecdsa.PrivateKey, error) {
	now := time.Now().UTC()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: caCommonName, Organization: []string{"ProtocolSoup"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create CA certificate: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: hostname, Organization: []string{"ProtocolSoup"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(hostname); ip != nil {
		leafTemplate.IPAddresses = []net.IP{ip}
	} else {
		leafTemplate.DNSNames = []string{hostname}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create leaf certificate: %w", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse leaf certificate: %w", err)
	}

	return []*x509.Certificate{leafCert, caCert}, leafKey, nil
}

func (p *Plugin) defaultClientIDForPrefix(prefix ClientIDPrefix, responseURI string) string {
	switch prefix {
	case ClientIDPrefixRedirectURI:
		if uri := strings.TrimSpace(responseURI); uri != "" {
			return string(ClientIDPrefixRedirectURI) + ":" + uri
		}
	case ClientIDPrefixVerifierAttestation:
		if p.verifierAttestation != nil {
			return p.verifierAttestation.clientID
		}
	case ClientIDPrefixX509SANDNS:
		if p.x509SANDNSSigner != nil {
			return p.x509SANDNSSigner.clientID
		}
	case ClientIDPrefixX509Hash:
		if p.x509SANDNSSigner != nil {
			if clientID, err := p.x509SANDNSSigner.x509HashClientID(); err == nil {
				return clientID
			}
		}
	}
	return ""
}

func (p *Plugin) validateVerifierIdentityRequest(prefix ClientIDPrefix, clientID string, responseURI string) error {
	switch prefix {
	case ClientIDPrefixRedirectURI:
		// OID4VP Section 5.9.3: for redirect_uri prefix the client_id value
		// after the prefix MUST equal the response_uri.
		clientValue := stripClientIDPrefixValue(clientID, ClientIDPrefixRedirectURI)
		normalizedResponseURI := strings.TrimSpace(responseURI)
		if clientValue == "" {
			return fmt.Errorf("redirect_uri client_id %q is missing the URI value after the prefix", clientID)
		}
		if normalizedResponseURI == "" {
			return fmt.Errorf("response_uri is required for redirect_uri Client Identifier Prefix")
		}
		if clientValue != normalizedResponseURI {
			return fmt.Errorf("response_uri %q must match redirect_uri client_id value %q", normalizedResponseURI, clientValue)
		}
	case ClientIDPrefixVerifierAttestation:
		if p.verifierAttestation == nil {
			return fmt.Errorf("verifier_attestation is not configured")
		}
		if !strings.EqualFold(strings.TrimSpace(clientID), strings.TrimSpace(p.verifierAttestation.clientID)) {
			return fmt.Errorf("client_id %q does not match configured verifier_attestation profile %q", clientID, p.verifierAttestation.clientID)
		}
	case ClientIDPrefixX509SANDNS:
		if p.x509SANDNSSigner == nil {
			return fmt.Errorf("x509_san_dns is not configured")
		}
		if !strings.EqualFold(strings.TrimSpace(clientID), strings.TrimSpace(p.x509SANDNSSigner.clientID)) {
			return fmt.Errorf("client_id %q does not match configured x509_san_dns profile %q", clientID, p.x509SANDNSSigner.clientID)
		}
		parsedResponseURI, err := url.Parse(strings.TrimSpace(responseURI))
		if err != nil || !parsedResponseURI.IsAbs() {
			return fmt.Errorf("response_uri must be an absolute URL for x509_san_dns")
		}
		clientDNSName := stripClientIDPrefixValue(clientID, ClientIDPrefixX509SANDNS)
		if !strings.EqualFold(strings.TrimSpace(parsedResponseURI.Hostname()), clientDNSName) {
			return fmt.Errorf("response_uri host %q must match x509_san_dns client_id %q", parsedResponseURI.Hostname(), clientDNSName)
		}
	case ClientIDPrefixX509Hash:
		if p.x509SANDNSSigner == nil {
			return fmt.Errorf("x509_hash is not configured")
		}
		expected, err := p.x509SANDNSSigner.x509HashClientID()
		if err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(clientID), strings.TrimSpace(expected)) {
			return fmt.Errorf("client_id %q does not match the leaf certificate x509_hash %q", clientID, expected)
		}
		// x509_hash binds the Verifier by certificate hash rather than by DNS
		// name (OID4VP 1.0 Section 5.9.3), so no response_uri host match is
		// required. This is the HAIP-mandated prefix and is commonly paired with
		// the DC API path (no response_uri at all).
	}
	return nil
}

func (p *Plugin) signAuthorizationRequestObject(
	clientIDPrefix ClientIDPrefix,
	clientID string,
	requestClaims jwt.MapClaims,
	responseURI string,
) (string, error) {
	switch clientIDPrefix {
	case ClientIDPrefixVerifierAttestation:
		if p.verifierAttestation == nil {
			return "", fmt.Errorf("verifier_attestation is not configured")
		}
		// The key that signs the Request Object, its kid and the cnf key of
		// the Verifier Attestation JWT come from one read of the key set, so
		// a key rotation while the request is built cannot leave the Request
		// Object signed by a key the attestation does not confirm.
		signingKey, kid := p.keySet.ECSigningKey()
		attestationJWT, err := p.createVerifierAttestationJWT(clientID, responseURI, intcrypto.JWKFromECPublicKey(&signingKey.PublicKey, kid))
		if err != nil {
			return "", err
		}
		requestObject := jwt.NewWithClaims(jwt.SigningMethodES256, requestClaims)
		requestObject.Header["typ"] = "oauth-authz-req+jwt"
		requestObject.Header["kid"] = kid
		requestObject.Header["jwt"] = attestationJWT
		if err := ValidateRequestObjectType(fmt.Sprint(requestObject.Header["typ"])); err != nil {
			return "", err
		}
		return requestObject.SignedString(signingKey)
	case ClientIDPrefixX509SANDNS, ClientIDPrefixX509Hash:
		if p.x509SANDNSSigner == nil {
			return "", fmt.Errorf("%s is not configured", clientIDPrefix)
		}
		method, err := signingMethodForPrivateKey(p.x509SANDNSSigner.privateKey)
		if err != nil {
			return "", err
		}
		requestObject := jwt.NewWithClaims(method, requestClaims)
		requestObject.Header["typ"] = "oauth-authz-req+jwt"
		requestObject.Header["x5c"] = p.x509SANDNSSigner.x5cHeader()
		if err := ValidateRequestObjectType(fmt.Sprint(requestObject.Header["typ"])); err != nil {
			return "", err
		}
		return requestObject.SignedString(p.x509SANDNSSigner.privateKey)
	default:
		// redirect_uri requests are not signed (OID4VP 1.0 Section 5.9.3), and
		// the verifier holds no signing key for any other prefix.
		return "", fmt.Errorf("requests under Client Identifier Prefix %q are not signed by this verifier", clientIDPrefix)
	}
}

// createVerifierAttestationJWT issues the Verifier Attestation JWT for a
// Request Object. cnfJWK is the public key of the key that signs that Request
// Object. The x5c header carries the issuer's chain without its trust anchor,
// leaf first (RFC 7515 Section 4.1.6: "The certificate containing the public
// key corresponding to the key used to digitally sign the JWS MUST be the
// first certificate.").
func (p *Plugin) createVerifierAttestationJWT(clientID string, responseURI string, cnfJWK intcrypto.JWK) (string, error) {
	if p.verifierAttestation == nil {
		return "", fmt.Errorf("verifier_attestation is not configured")
	}
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"iss":           p.verifierAttestation.issuer,
		"sub":           stripClientIDPrefixValue(clientID, ClientIDPrefixVerifierAttestation),
		"cnf":           map[string]interface{}{"jwk": cnfJWK},
		"redirect_uris": []string{strings.TrimSpace(responseURI)},
		"iat":           now.Unix(),
		"exp":           now.Add(requestObjectTTL).Unix(),
		"jti":           p.randomValue(24),
	}
	token := jwt.NewWithClaims(p.verifierAttestation.signingMethod, claims)
	token.Header["typ"] = "verifier-attestation+jwt"
	token.Header["x5c"] = x5cHeaderOf(p.verifierAttestation.certificates)
	return token.SignedString(p.verifierAttestation.privateKey)
}

// handleVerifierAttestationCA serves the trust anchor of the Verifier
// Attestation issuer's chain, so that a wallet can be configured to trust the
// attestations this verifier presents under the verifier_attestation Client
// Identifier Prefix. OpenID4VP 1.0 Section 5.9.3: "The Wallet MUST validate
// the signature on the Verifier attestation JWT. The iss claim value of the
// Verifier Attestation JWT MUST identify a party the Wallet trusts for issuing
// Verifier Attestation JWTs." The attestation does not carry the anchor.
//
// No specification defines this endpoint. Section 12: "The way this trust is
// established is out of scope of this specification." The response follows
// RFC 2585 Section 3: "Each ".cer" file contains exactly one certificate,
// encoded in DER format.", with the media type application/pkix-cert that
// Section 4.1 registers.
func (p *Plugin) handleVerifierAttestationCA(w http.ResponseWriter, _ *http.Request) {
	if p.verifierAttestation == nil {
		writeOID4VPError(w, http.StatusNotFound, "not_found", "this verifier has no Verifier Attestation issuer")
		return
	}
	anchor := trustAnchorOf(p.verifierAttestation.certificates)
	if anchor == nil {
		writeOID4VPError(w, http.StatusNotFound, "not_found", "this verifier holds no trust anchor certificate for its Verifier Attestation issuer")
		return
	}
	w.Header().Set("Content-Type", "application/pkix-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="verifier-attestation-ca.cer"`)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(anchor.Raw)
}

func normalizeConfiguredClientID(prefix ClientIDPrefix, raw string, baseURL string) (string, error) {
	normalized := strings.TrimSpace(raw)
	if normalized == "" {
		normalized = defaultOriginalClientID(prefix, baseURL)
	}
	if normalized == "" {
		return "", nil
	}
	if !strings.Contains(normalized, ":") {
		return string(prefix) + ":" + normalized, nil
	}
	parsedPrefix, err := ParseClientIDPrefix(normalized)
	if err != nil {
		return "", err
	}
	if parsedPrefix != prefix {
		return "", fmt.Errorf("client_id %q does not match required prefix %q", normalized, prefix)
	}
	return normalized, nil
}

func defaultOriginalClientID(prefix ClientIDPrefix, baseURL string) string {
	host := verifierIdentityHostname(baseURL)
	switch prefix {
	case ClientIDPrefixVerifierAttestation:
		if host != "" {
			return host
		}
		return "protocolsoup-verifier"
	case ClientIDPrefixX509SANDNS:
		if isDNSNameHost(host) {
			return host
		}
	}
	return ""
}

func verifierIdentityHostname(baseURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(parsed.Hostname()))
}

func parsePEMCertificateChain(raw string) ([]*x509.Certificate, error) {
	pemBytes := []byte(normalizePEMValue(raw))
	certificates := make([]*x509.Certificate, 0, 2)
	for {
		block, rest := pem.Decode(pemBytes)
		if block == nil {
			break
		}
		pemBytes = rest
		if !strings.Contains(block.Type, "CERTIFICATE") {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certificates = append(certificates, certificate)
	}
	if len(certificates) == 0 {
		return nil, fmt.Errorf("certificate chain PEM did not contain any certificates")
	}
	return certificates, nil
}

func parsePEMPrivateKey(raw string) (interface{}, error) {
	block, _ := pem.Decode([]byte(normalizePEMValue(raw)))
	if block == nil {
		return nil, fmt.Errorf("private key PEM is invalid")
	}
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return parsed, nil
	}
	if parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return parsed, nil
	}
	if parsed, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return parsed, nil
	}
	return nil, fmt.Errorf("unsupported private key format")
}

func verifyPrivateKeyMatchesCertificate(certificate *x509.Certificate, privateKey interface{}) error {
	switch typed := privateKey.(type) {
	case *rsa.PrivateKey:
		publicKey, ok := certificate.PublicKey.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("certificate public key is not RSA")
		}
		if publicKey.E != typed.E || publicKey.N.Cmp(typed.N) != 0 {
			return fmt.Errorf("rsa public key mismatch")
		}
	case *ecdsa.PrivateKey:
		publicKey, ok := certificate.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("certificate public key is not EC")
		}
		if !publicKey.Equal(&typed.PublicKey) {
			return fmt.Errorf("ecdsa public key mismatch")
		}
	case ed25519.PrivateKey:
		publicKey, ok := certificate.PublicKey.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("certificate public key is not Ed25519")
		}
		signerPublicKey, _ := typed.Public().(ed25519.PublicKey)
		if !bytes.Equal(publicKey, signerPublicKey) {
			return fmt.Errorf("ed25519 public key mismatch")
		}
	default:
		return fmt.Errorf("unsupported private key type %T", privateKey)
	}
	return nil
}

func signingMethodForPrivateKey(privateKey interface{}) (jwt.SigningMethod, error) {
	switch typed := privateKey.(type) {
	case *rsa.PrivateKey:
		return jwt.SigningMethodRS256, nil
	case *ecdsa.PrivateKey:
		switch typed.Curve {
		case elliptic.P256():
			return jwt.SigningMethodES256, nil
		case elliptic.P384():
			return jwt.SigningMethodES384, nil
		case elliptic.P521():
			return jwt.SigningMethodES512, nil
		default:
			return nil, fmt.Errorf("unsupported ecdsa curve")
		}
	case ed25519.PrivateKey:
		return jwt.SigningMethodEdDSA, nil
	default:
		return nil, fmt.Errorf("unsupported private key type %T", privateKey)
	}
}

func (p *Plugin) describeX509Chain() map[string]interface{} {
	if p.x509SANDNSSigner == nil || len(p.x509SANDNSSigner.certificates) == 0 {
		return nil
	}
	certs := p.x509SANDNSSigner.certificates
	leaf := certs[0]

	method, _ := signingMethodForPrivateKey(p.x509SANDNSSigner.privateKey)
	sigAlg := "unknown"
	if method != nil {
		sigAlg = method.Alg()
	}

	chain := map[string]interface{}{
		"chain_depth":       len(certs),
		"signing_algorithm": sigAlg,
		"leaf": map[string]interface{}{
			"subject":              leaf.Subject.CommonName,
			"issuer":               leaf.Issuer.CommonName,
			"dns_names":            leaf.DNSNames,
			"serial":               leaf.SerialNumber.String(),
			"not_before":           leaf.NotBefore.Format(time.RFC3339),
			"not_after":            leaf.NotAfter.Format(time.RFC3339),
			"public_key_algorithm": leaf.PublicKeyAlgorithm.String(),
		},
	}
	if len(certs) > 1 {
		root := certs[len(certs)-1]
		chain["root"] = map[string]interface{}{
			"subject":     root.Subject.CommonName,
			"issuer":      root.Issuer.CommonName,
			"self_signed": root.CheckSignatureFrom(root) == nil,
			"not_after":   root.NotAfter.Format(time.RFC3339),
		}
	}
	if p.x509SANDNSSigner.trustAnchor() != nil {
		chain["trust_anchor_uri"] = strings.TrimRight(p.baseURL, "/") + "/oid4vp" + requestSignerCAPath
	}
	return chain
}

// trustAnchor returns the certificate a wallet has to hold to validate the
// signer's chain: the self-signed CA certificate that ends it. A chain given
// through OID4VP_X509_SANDNS_CERT_CHAIN_PEM may end below its root, and then
// the verifier does not hold the trust anchor and this returns nil.
func (s *x509RequestSigner) trustAnchor() *x509.Certificate {
	if s == nil {
		return nil
	}
	return trustAnchorOf(s.certificates)
}

// trustAnchorOf returns the self-signed CA certificate that ends a chain, or
// nil when the chain ends below its root.
func trustAnchorOf(certificates []*x509.Certificate) *x509.Certificate {
	if len(certificates) == 0 {
		return nil
	}
	last := certificates[len(certificates)-1]
	if last == nil || !last.IsCA || last.CheckSignatureFrom(last) != nil {
		return nil
	}
	return last
}

func (s *x509RequestSigner) x5cHeader() []string {
	return x5cHeaderOf(s.certificates)
}

// x5cHeaderOf encodes a chain for the x5c header of a JWS it signs.
func x5cHeaderOf(certificates []*x509.Certificate) []string {
	anchor := trustAnchorOf(certificates)
	values := make([]string, 0, len(certificates))
	for _, certificate := range certificates {
		// RFC 7515 Section 4.1.6 carries the certificate chain used to sign the
		// JWS. HAIP 1.0 Section 5: "The X.509 certificate of the trust anchor
		// MUST NOT be included in the x5c JOSE header of the signed request."
		// A wallet obtains it apart from the JWS (handleRequestSignerCA,
		// handleVerifierAttestationCA).
		if certificate == nil || certificate == anchor {
			continue
		}
		values = append(values, base64.StdEncoding.EncodeToString(certificate.Raw))
	}
	return values
}

// handleRequestSignerCA serves the trust anchor of the chain the verifier signs
// x509_hash and x509_san_dns requests with, so that a wallet which is not
// deployed beside this verifier can be configured to trust it. A wallet "MUST
// validate the signature and the trust chain of the X.509 leaf certificate"
// (OpenID4VP 1.0 Section 5.9.3), and the request does not carry the anchor.
//
// No specification defines this endpoint. HAIP 1.0 Section 3.4: "the methods
// for establishing trust or obtaining root certificates are out of the scope
// of this specification." The response follows RFC 2585 Section 3: "Each
// ".cer" file contains exactly one certificate, encoded in DER format.", with
// the media type application/pkix-cert that Section 4.1 registers.
func (p *Plugin) handleRequestSignerCA(w http.ResponseWriter, _ *http.Request) {
	anchor := p.x509SANDNSSigner.trustAnchor()
	if anchor == nil {
		writeOID4VPError(w, http.StatusNotFound, "not_found", "this verifier holds no trust anchor certificate for its request-signing chain")
		return
	}
	w.Header().Set("Content-Type", "application/pkix-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="request-signer-ca.cer"`)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(anchor.Raw)
}

func normalizePEMValue(raw string) string {
	return strings.ReplaceAll(strings.TrimSpace(raw), `\n`, "\n")
}

func stripClientIDPrefixValue(clientID string, prefix ClientIDPrefix) string {
	lead := string(prefix) + ":"
	trimmed := strings.TrimSpace(clientID)
	if strings.HasPrefix(trimmed, lead) {
		return strings.TrimSpace(strings.TrimPrefix(trimmed, lead))
	}
	return trimmed
}

func isDNSNameHost(host string) bool {
	normalized := strings.TrimSpace(host)
	if normalized == "" {
		return false
	}
	if net.ParseIP(normalized) != nil {
		return false
	}
	return !strings.ContainsAny(normalized, "/:@")
}
