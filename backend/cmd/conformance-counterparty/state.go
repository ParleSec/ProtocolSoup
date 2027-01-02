package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/url"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// counterparty holds the keys every scenario signs or decrypts with and the
// little state an exchange needs between requests. Keys are generated at
// startup: artefacts record the exchanges they took part in, and no
// scenario depends on a key surviving a restart.
type counterparty struct {
	baseURL string
	host    string

	signingKey *ecdsa.PrivateKey
	signingJWK jose.JSONWebKey
	// encryptionKey is the Credential Request encryption key CW-072
	// advertises in credential_request_encryption.jwks.
	encryptionKey *ecdsa.PrivateKey
	encryptionJWK jose.JSONWebKey
	// attestationKey signs the Verifier Attestation JWTs the counterparty
	// issues itself, under a certificate attestationCA issues. No wallet
	// holds that CA as a trust anchor.
	attestationKey   *ecdsa.PrivateKey
	attestationCA    *x509.Certificate
	attestationCAKey *ecdsa.PrivateKey
	// credentialKey signs the SD-JWT VC CW-H021 issues. credentialCertificate
	// names the scenario's Credential Issuer, under a CA no wallet holds as a
	// trust anchor.
	credentialKey         *ecdsa.PrivateKey
	credentialCertificate []byte

	mu sync.Mutex
	// grants maps a pre-authorized code or an access token to the scenario
	// that issued it and when it stops being valid.
	grants map[string]grant
	// states maps an Authorization Request state to its scenario.
	states map[string]grant
}

type grant struct {
	scenario string
	expires  time.Time
}

const (
	preAuthorizedCodeLifetime = 15 * time.Minute
	accessTokenLifetime       = 5 * time.Minute
)

func newCounterparty(cfg config) (*counterparty, error) {
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate signing key: %w", err)
	}
	encryptionKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate encryption key: %w", err)
	}
	attestationKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate attestation key: %w", err)
	}
	attestationCA, attestationCAKey, err := newCA("ProtocolSoup Conformance Counterparty Verifier Attestation CA")
	if err != nil {
		return nil, err
	}
	credentialKey, credentialCertificate, err := newCredentialSigner(cfg.baseURL + "/scenarios/cw-h021")
	if err != nil {
		return nil, err
	}
	return &counterparty{
		baseURL:          cfg.baseURL,
		host:             hostOf(cfg.baseURL),
		signingKey:       signingKey,
		signingJWK:       jose.JSONWebKey{Key: &signingKey.PublicKey, KeyID: "request-signing", Algorithm: "ES256", Use: "sig"},
		encryptionKey:    encryptionKey,
		encryptionJWK:    jose.JSONWebKey{Key: &encryptionKey.PublicKey, KeyID: "credential-request-encryption", Algorithm: "ECDH-ES", Use: "enc"},
		attestationKey:   attestationKey,
		attestationCA:    attestationCA,
		attestationCAKey: attestationCAKey,

		credentialKey:         credentialKey,
		credentialCertificate: credentialCertificate,

		grants: make(map[string]grant),
		states: make(map[string]grant),
	}, nil
}

// newCredentialSigner makes a credential signing key and its certificate, which
// names credentialIssuer in its subjectAltName. The CA that issues the
// certificate is made here and its key is not kept.
func newCredentialSigner(credentialIssuer string) (*ecdsa.PrivateKey, []byte, error) {
	name, err := url.Parse(credentialIssuer)
	if err != nil {
		return nil, nil, fmt.Errorf("parse credential issuer: %w", err)
	}
	ca, caKey, err := newCA("ProtocolSoup Conformance Counterparty Credential Issuer CA")
	if err != nil {
		return nil, nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate credential signing key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, fmt.Errorf("generate credential certificate serial number: %w", err)
	}
	certificate, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ProtocolSoup Conformance Counterparty Credential Issuer"},
		URIs:                  []*url.URL{name},
		NotBefore:             ca.NotBefore,
		NotAfter:              ca.NotAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create credential certificate: %w", err)
	}
	return key, certificate, nil
}

// newCA makes a self-signed CA.
func newCA(commonName string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA serial number: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.AddDate(1, 0, 0),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create CA certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	return certificate, key, nil
}

// issue records a fresh single-use value for scenario.
func (c *counterparty) issue(scenario string, lifetime time.Duration) string {
	value := randomToken()
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	pruneLocked(c.grants, now)
	c.grants[value] = grant{scenario: scenario, expires: now.Add(lifetime)}
	return value
}

// redeem consumes value if scenario issued it and it has not expired.
func (c *counterparty) redeem(scenario, value string) bool {
	return consume(&c.mu, c.grants, scenario, value)
}

// holds reports, without consuming it, whether value is a live grant of
// scenario.
func (c *counterparty) holds(scenario, value string) bool {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	pruneLocked(c.grants, now)
	held, ok := c.grants[value]
	return ok && held.scenario == scenario
}

func (c *counterparty) rememberState(scenario, state string) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	pruneLocked(c.states, now)
	c.states[state] = grant{scenario: scenario, expires: now.Add(requestObjectLifetime)}
}

func (c *counterparty) consumeState(scenario, state string) bool {
	return consume(&c.mu, c.states, scenario, state)
}

func consume(mu *sync.Mutex, values map[string]grant, scenario, value string) bool {
	now := time.Now()
	mu.Lock()
	defer mu.Unlock()
	pruneLocked(values, now)
	held, ok := values[value]
	if !ok || held.scenario != scenario {
		return false
	}
	delete(values, value)
	return true
}

func pruneLocked(values map[string]grant, now time.Time) {
	for value, held := range values {
		if now.After(held.expires) {
			delete(values, value)
		}
	}
}
