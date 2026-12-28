package crypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"sync"
	"time"
)

// KeySet manages RSA, EC, and Ed25519 keys for the showcase.
type KeySet struct {
	rsaKey       *rsa.PrivateKey
	ecKey        *ecdsa.PrivateKey
	ed25519Key   ed25519.PrivateKey
	rsaKeyID     string
	ecKeyID      string
	ed25519KeyID string
	createdAt    time.Time
	// retired holds the public JWKs of previous key generations, each with the
	// time Rotate replaced it, so that what a key signed before a rotation
	// stays verifiable. A retired key is kept for RetiredKeyRetention and then
	// dropped, from here and from the store.
	retired []retiredKey
	// storePath is the directory backing this key set. Empty means ephemeral
	// (in-memory only), which is acceptable for development but never for the
	// certified deployment.
	storePath string
	mu        sync.RWMutex
}

// retiredKey is the public JWK of a key Rotate replaced and the time of that
// rotation. The key store holds it as the JWK's own members plus retired_at;
// only the JWK is ever published.
type retiredKey struct {
	JWK
	RetiredAt time.Time `json:"retired_at"`
}

// RetiredKey describes a retired key that is still in the JWK Set.
type RetiredKey struct {
	Kid            string    `json:"kid"`
	Kty            string    `json:"kty"`
	RetiredAt      time.Time `json:"retired_at"`
	PublishedUntil time.Time `json:"published_until"`
}

// signedLifetimes maps each kind of artefact a KeySet key signs to the longest
// time such an artefact stays valid after it is signed.
var (
	signedLifetimesMu sync.RWMutex
	signedLifetimes   = map[string]time.Duration{}
)

// DeclareSignedLifetime records that a KeySet key signs the named artefact and
// that the artefact stays valid for at most lifetime after it is signed. A
// package that signs with a KeySet key declares each artefact in an init
// function, from the constant it computes the artefact's expiry with. The
// declarations are then complete before any key set is loaded, and the
// retention period cannot drift from the lifetimes in use.
func DeclareSignedLifetime(artefact string, lifetime time.Duration) {
	signedLifetimesMu.Lock()
	defer signedLifetimesMu.Unlock()
	if lifetime > signedLifetimes[artefact] {
		signedLifetimes[artefact] = lifetime
	}
}

// RetiredKeyRetention is how long a retired key stays in the JWK Set, and the
// artefact that sets the period: the longest declared lifetime of anything a
// KeySet key signs. An artefact signed the moment before a rotation is valid
// for at most that long, so once the period has passed since the rotation
// nothing the retired key signed can still be valid. That is the reading this
// package gives the "reasonable period of time" of OpenID Connect Core 1.0
// Section 10.1.1: "The JWK Set document at the jwks_uri SHOULD retain recently
// decommissioned signing keys for a reasonable period of time to facilitate a
// smooth transition."
func RetiredKeyRetention() (period time.Duration, artefact string) {
	signedLifetimesMu.RLock()
	defer signedLifetimesMu.RUnlock()
	for name, lifetime := range signedLifetimes {
		if lifetime > period || (lifetime == period && name < artefact) {
			period, artefact = lifetime, name
		}
	}
	return period, artefact
}

// publishedUntil is the moment the retired key leaves the JWK Set.
func (k retiredKey) publishedUntil() time.Time {
	period, _ := RetiredKeyRetention()
	return k.RetiredAt.Add(period)
}

// NewKeySet generates a new key set with RSA, EC, and Ed25519 keys.
func NewKeySet() (*KeySet, error) {
	// Generate RSA key (2048 bits for demo purposes)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("failed to generate RSA key: %w", err)
	}

	// Generate EC key (P-256)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate EC key: %w", err)
	}

	// Generate Ed25519 key
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate Ed25519 key: %w", err)
	}

	// Generate key IDs
	rsaKeyID := generateKeyID("rsa")
	ecKeyID := generateKeyID("ec")
	ed25519KeyID := generateKeyID("okp")

	return &KeySet{
		rsaKey:       rsaKey,
		ecKey:        ecKey,
		ed25519Key:   ed25519Key,
		rsaKeyID:     rsaKeyID,
		ecKeyID:      ecKeyID,
		ed25519KeyID: ed25519KeyID,
		createdAt:    time.Now(),
	}, nil
}

// generateKeyID creates a unique key identifier
func generateKeyID(prefix string) string {
	b := make([]byte, 8)
	rand.Read(b)
	return fmt.Sprintf("%s-%x", prefix, b)
}

// RSAPrivateKey returns the RSA private key
func (ks *KeySet) RSAPrivateKey() *rsa.PrivateKey {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.rsaKey
}

// RSASigningKey returns the current RSA private key with its key ID. The two
// are read together, so a rotation cannot pair one generation's key with
// another's kid.
func (ks *KeySet) RSASigningKey() (*rsa.PrivateKey, string) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.rsaKey, ks.rsaKeyID
}

// RSAPublicKey returns the RSA public key
func (ks *KeySet) RSAPublicKey() *rsa.PublicKey {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return &ks.rsaKey.PublicKey
}

// RSAKeyID returns the RSA key ID
func (ks *KeySet) RSAKeyID() string {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.rsaKeyID
}

// ECPrivateKey returns the EC private key
func (ks *KeySet) ECPrivateKey() *ecdsa.PrivateKey {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.ecKey
}

// ECSigningKey returns the current EC private key with its key ID, read
// together like RSASigningKey.
func (ks *KeySet) ECSigningKey() (*ecdsa.PrivateKey, string) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.ecKey, ks.ecKeyID
}

// ECPublicKey returns the EC public key
func (ks *KeySet) ECPublicKey() *ecdsa.PublicKey {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return &ks.ecKey.PublicKey
}

// ECKeyID returns the EC key ID
func (ks *KeySet) ECKeyID() string {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.ecKeyID
}

// Ed25519PrivateKey returns the Ed25519 private key.
func (ks *KeySet) Ed25519PrivateKey() ed25519.PrivateKey {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.ed25519Key
}

// Ed25519PublicKey returns the Ed25519 public key.
func (ks *KeySet) Ed25519PublicKey() ed25519.PublicKey {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	publicKey, _ := ks.ed25519Key.Public().(ed25519.PublicKey)
	return publicKey
}

// Ed25519KeyID returns the Ed25519 key ID.
func (ks *KeySet) Ed25519KeyID() string {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.ed25519KeyID
}

// JWK represents a JSON Web Key
type JWK struct {
	Kty    string   `json:"kty"`               // Key Type
	Use    string   `json:"use,omitempty"`     // Public Key Use
	Kid    string   `json:"kid,omitempty"`     // Key ID
	Alg    string   `json:"alg,omitempty"`     // Algorithm
	KeyOps []string `json:"key_ops,omitempty"` // Permitted operations

	// RSA specific
	N   string          `json:"n,omitempty"`   // Modulus
	E   string          `json:"e,omitempty"`   // Exponent
	P   string          `json:"p,omitempty"`   // First prime factor
	Q   string          `json:"q,omitempty"`   // Second prime factor
	DP  string          `json:"dp,omitempty"`  // First factor CRT exponent
	DQ  string          `json:"dq,omitempty"`  // Second factor CRT exponent
	QI  string          `json:"qi,omitempty"`  // First CRT coefficient
	Oth json.RawMessage `json:"oth,omitempty"` // Additional prime information

	// EC / OKP specific
	Crv string `json:"crv,omitempty"` // Curve
	X   string `json:"x,omitempty"`   // Public key value / X coordinate
	Y   string `json:"y,omitempty"`   // Y Coordinate for EC keys
	D   string `json:"d,omitempty"`   // Private key value for private JWKs

	// Symmetric specific
	K string `json:"k,omitempty"` // Symmetric key value
}

// JWKS represents a JSON Web Key Set
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// PublicJWKS returns the public keys in JWKS format: the current keys, then
// each retired key whose retention period has not ended, so a verifier holding
// something signed before a rotation can still resolve its kid (OpenID Connect
// Core 1.0 Section 10.1.1).
func (ks *KeySet) PublicJWKS() JWKS {
	ks.dropExpiredRetiredKeys(time.Now())

	ks.mu.RLock()
	defer ks.mu.RUnlock()

	keys := []JWK{
		ks.rsaPublicJWK(),
		ks.ecPublicJWK(),
		ks.ed25519PublicJWK(),
	}
	for _, retired := range ks.retired {
		keys = append(keys, retired.JWK)
	}
	return JWKS{Keys: keys}
}

// RetiredKeys lists the retired keys that are still in the JWK Set, with the
// time each was retired and the time it leaves.
func (ks *KeySet) RetiredKeys() []RetiredKey {
	ks.dropExpiredRetiredKeys(time.Now())

	ks.mu.RLock()
	defer ks.mu.RUnlock()

	keys := make([]RetiredKey, 0, len(ks.retired))
	for _, retired := range ks.retired {
		keys = append(keys, RetiredKey{Kid: retired.Kid, Kty: retired.Kty, RetiredAt: retired.RetiredAt, PublishedUntil: retired.publishedUntil()})
	}
	return keys
}

// dropExpiredRetiredKeys removes every retired key whose retention period has
// ended by now, from memory and from the store. Every read of the retired keys
// calls it first, so a key leaves the JWK Set when its period ends, without a
// restart or another rotation.
func (ks *KeySet) dropExpiredRetiredKeys(now time.Time) {
	ks.mu.RLock()
	due := false
	for _, retired := range ks.retired {
		if !now.Before(retired.publishedUntil()) {
			due = true
			break
		}
	}
	ks.mu.RUnlock()
	if !due {
		return
	}

	ks.mu.Lock()
	defer ks.mu.Unlock()
	if !ks.dropExpiredRetiredKeysLocked(now) {
		return
	}
	// The keys are gone from memory whether or not the write succeeds. After
	// a failed write they remain in the file, where the next load or rotation
	// applies the same rule and drops them, so they are not published again.
	if err := ks.persistLocked(); err != nil {
		log.Printf("crypto: retired keys left the JWK Set but could not be removed from the key store: %v", err)
	}
}

// dropExpiredRetiredKeysLocked removes the retired keys whose retention period
// has ended by now and reports whether it removed any. The caller MUST hold
// ks.mu for writing and persist the key set afterwards.
func (ks *KeySet) dropExpiredRetiredKeysLocked(now time.Time) bool {
	kept := make([]retiredKey, 0, len(ks.retired))
	for _, retired := range ks.retired {
		if now.Before(retired.publishedUntil()) {
			kept = append(kept, retired)
		}
	}
	dropped := len(kept) != len(ks.retired)
	ks.retired = kept
	return dropped
}

// rsaPublicJWK creates a JWK from the RSA public key
func (ks *KeySet) rsaPublicJWK() JWK {
	pub := &ks.rsaKey.PublicKey
	return JWK{
		Kty: "RSA",
		Use: "sig",
		Kid: ks.rsaKeyID,
		Alg: "RS256",
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

// ecPublicJWK creates a JWK from the EC public key
func (ks *KeySet) ecPublicJWK() JWK {
	return JWKFromECPublicKey(&ks.ecKey.PublicKey, ks.ecKeyID)
}

// ed25519PublicJWK creates a JWK from the Ed25519 public key. Like its RSA and
// EC siblings it reads the key field directly and never takes the lock, so it
// is safe to call while either the read or write lock is already held.
func (ks *KeySet) ed25519PublicJWK() JWK {
	pub, _ := ks.ed25519Key.Public().(ed25519.PublicKey)
	return JWK{
		Kty: "OKP",
		Use: "sig",
		Kid: ks.ed25519KeyID,
		Alg: "EdDSA",
		Crv: "Ed25519",
		X:   base64.RawURLEncoding.EncodeToString(pub),
	}
}

// GetJWKByID returns the public JWK with the given key ID: a current key, or a
// retired key whose retention period has not ended.
func (ks *KeySet) GetJWKByID(kid string) (JWK, bool) {
	ks.dropExpiredRetiredKeys(time.Now())

	ks.mu.RLock()
	defer ks.mu.RUnlock()

	switch kid {
	case ks.rsaKeyID:
		return ks.rsaPublicJWK(), true
	case ks.ecKeyID:
		return ks.ecPublicJWK(), true
	case ks.ed25519KeyID:
		return ks.ed25519PublicJWK(), true
	}
	for _, retired := range ks.retired {
		if retired.Kid == kid {
			return retired.JWK, true
		}
	}
	return JWK{}, false
}

// VerificationKey returns the public key that verifies a JWS this key set
// signed: the key of its JWK Set that the "kid" Header Parameter names,
// whether that is a current key or a retired key whose retention period has
// not ended. RFC 7515 Section 4.1.4: "When used with a JWK, the "kid" value is
// used to match a JWK "kid" parameter value." OpenID Connect Core 1.0 Section
// 10.1.1 has the signer include "the kid of the signing key in the JOSE Header
// of each message to indicate to the verifier which key is to be used to
// validate the signature", so a JWS signed before a rotation verifies for as
// long as its key is in the JWK Set.
//
// The JWK Set always holds more than one key, and Section 10.1 says of the
// signer: "If there are multiple keys in the referenced JWK Set document, a
// kid value MUST be provided in the JOSE Header." Everything this key set
// signs therefore carries a kid. A JWS with none, or with one that names no
// key of the set, has no key to be verified with. RFC 7515 Section 6:
// "Validation of the signature or MAC fails when the algorithm used requires a
// key (which is true of all algorithms except for "none") and the key used
// cannot be determined."
//
// Each JWK of the set declares the one algorithm it signs with, and the key is
// returned only for a JWS whose "alg" is that algorithm. RFC 7515 Appendix D:
// "If the application uses the JWK "alg" (algorithm), "use" (public key use),
// or "key_ops" (key operations) parameters, keys with inappropriate values of
// those parameters would be excluded."
//
// The errors do not repeat the kid or the alg: both are read before the
// signature is checked, so they are whatever the sender chose to write.
func (ks *KeySet) VerificationKey(header map[string]interface{}) (interface{}, error) {
	kid, _ := header["kid"].(string)
	if kid == "" {
		return nil, errors.New("the JWS has no \"kid\" Header Parameter to say which key of the JWK Set signed it")
	}
	jwk, known := ks.GetJWKByID(kid)
	if !known {
		return nil, errors.New("the \"kid\" Header Parameter names no key in the JWK Set")
	}
	if alg, _ := header["alg"].(string); alg == "" || alg != jwk.Alg {
		return nil, fmt.Errorf("the key the \"kid\" Header Parameter names signs with %s, which is not the \"alg\" of the JWS", jwk.Alg)
	}
	return jwk.ToPublicKey()
}

// Rotate generates new keys. The outgoing public keys join the retired set
// with the time of the rotation, and stay in the JWK Set for
// RetiredKeyRetention (OpenID Connect Core 1.0 Section 10.1.1). Retired keys
// whose period has ended are dropped. When the key set is backed by a store,
// the new state is persisted before return so a restart does not lose
// continuity.
func (ks *KeySet) Rotate() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	// Generate new RSA key
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("failed to generate RSA key: %w", err)
	}

	// Generate new EC key
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("failed to generate EC key: %w", err)
	}

	// Generate new Ed25519 key
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("failed to generate Ed25519 key: %w", err)
	}

	// Retire the outgoing public keys before replacing them.
	now := time.Now()
	for _, outgoing := range []JWK{ks.rsaPublicJWK(), ks.ecPublicJWK(), ks.ed25519PublicJWK()} {
		ks.retired = append(ks.retired, retiredKey{JWK: outgoing, RetiredAt: now})
	}
	ks.dropExpiredRetiredKeysLocked(now)

	ks.rsaKey = rsaKey
	ks.ecKey = ecKey
	ks.ed25519Key = ed25519Key
	ks.rsaKeyID = generateKeyID("rsa")
	ks.ecKeyID = generateKeyID("ec")
	ks.ed25519KeyID = generateKeyID("okp")
	ks.createdAt = now

	if ks.storePath != "" {
		if err := ks.persistLocked(); err != nil {
			return fmt.Errorf("failed to persist rotated key set: %w", err)
		}
	}

	return nil
}

// CreatedAt returns when the keys were created
func (ks *KeySet) CreatedAt() time.Time {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.createdAt
}

// Thumbprint calculates the JWK thumbprint (RFC 7638)
func (jwk JWK) Thumbprint() string {
	var canonical map[string]string

	switch jwk.Kty {
	case "RSA":
		canonical = map[string]string{
			"e":   jwk.E,
			"kty": jwk.Kty,
			"n":   jwk.N,
		}
	case "EC":
		canonical = map[string]string{
			"crv": jwk.Crv,
			"kty": jwk.Kty,
			"x":   jwk.X,
			"y":   jwk.Y,
		}
	case "OKP":
		canonical = map[string]string{
			"crv": jwk.Crv,
			"kty": jwk.Kty,
			"x":   jwk.X,
		}
	default:
		return ""
	}

	data, _ := json.Marshal(canonical)
	hash := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

// ThumbprintBytes returns the raw 32-byte RFC 7638 JWK SHA-256 thumbprint (the
// digest itself, not base64url-encoded). The OID4VP 1.0 OpenID4VPHandoverInfo
// embeds this raw byte string as the jwkThumbprint element (Appendix B.2.6.1),
// so callers building the mdoc handover need the bytes rather than the text form
// returned by Thumbprint.
func (jwk JWK) ThumbprintBytes() ([]byte, error) {
	var canonical map[string]string
	switch jwk.Kty {
	case "RSA":
		canonical = map[string]string{"e": jwk.E, "kty": jwk.Kty, "n": jwk.N}
	case "EC":
		canonical = map[string]string{"crv": jwk.Crv, "kty": jwk.Kty, "x": jwk.X, "y": jwk.Y}
	case "OKP":
		canonical = map[string]string{"crv": jwk.Crv, "kty": jwk.Kty, "x": jwk.X}
	default:
		return nil, fmt.Errorf("crypto: unsupported kty %q for JWK thumbprint", jwk.Kty)
	}
	// json.Marshal of a map emits keys in lexicographic order, which is the
	// RFC 7638 required member ordering with no insignificant whitespace.
	data, err := json.Marshal(canonical)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal JWK thumbprint input: %w", err)
	}
	hash := sha256.Sum256(data)
	return hash[:], nil
}
