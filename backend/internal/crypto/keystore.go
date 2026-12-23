package crypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// keyStoreFile is the on-disk name for the persisted key set.
const keyStoreFile = "keyset.json"

// deviceKeyFilePerm is the restrictive mode for the persisted wallet device key.
const deviceKeyFilePerm = 0o600

// LoadOrCreateDeviceKey returns the holder device key (EC P-256) persisted at
// path, generating and writing it on first use and loading the same key on
// subsequent runs. The device key is the credential-binding key whose public
// half is carried in the OID4VCI proof at issuance and bound into the MSO
// deviceKeyInfo.deviceKey (ISO/IEC 18013-5 clause 9.1.2); it MUST be persistent,
// because regenerating it silently invalidates the device binding of every
// stored credential. An empty path returns an ephemeral key (development only).
func LoadOrCreateDeviceKey(path string) (*ecdsa.PrivateKey, error) {
	if strings.TrimSpace(path) == "" {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}

	if raw, err := os.ReadFile(path); err == nil {
		key, parseErr := parseECPrivatePEM(string(raw))
		if parseErr != nil {
			return nil, fmt.Errorf("failed to load device key from %q: %w", path, parseErr)
		}
		if key.Curve != elliptic.P256() {
			return nil, fmt.Errorf("device key at %q is not an EC P-256 key", path)
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("failed to read device key %q: %w", path, err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate device key: %w", err)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("failed to create device key dir %q: %w", dir, err)
		}
	}
	pemString, err := encodeECPrivatePEM(key)
	if err != nil {
		return nil, fmt.Errorf("failed to encode device key: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(pemString), deviceKeyFilePerm); err != nil {
		return nil, fmt.Errorf("failed to write device key: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, fmt.Errorf("failed to persist device key %q: %w", path, err)
	}
	return key, nil
}

// persistedKeySet is the JSON serialisation of a KeySet's private material,
// key IDs, and retired public keys with the time each was retired. Private
// keys are PEM encoded.
type persistedKeySet struct {
	RSAPrivPEM     string       `json:"rsa_private_pem"`
	ECPrivPEM      string       `json:"ec_private_pem"`
	Ed25519PrivPEM string       `json:"ed25519_private_pem"`
	RSAKeyID       string       `json:"rsa_kid"`
	ECKeyID        string       `json:"ec_kid"`
	Ed25519KeyID   string       `json:"ed25519_kid"`
	CreatedAt      time.Time    `json:"created_at"`
	Retired        []retiredKey `json:"retired_public_keys,omitempty"`
}

// LoadOrCreateKeySet returns a key set persisted under dir. On first run it
// generates a fresh key set and writes it; on subsequent runs it loads the same
// keys so key IDs and signatures remain stable across restarts, and drops the
// retired keys whose retention period ended while the store was closed. An
// empty dir returns an ephemeral in-memory key set (development only); a
// certified deployment MUST pass a durable directory so issued tokens stay
// verifiable.
func LoadOrCreateKeySet(dir string) (*KeySet, error) {
	if dir == "" {
		return NewKeySet()
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create key store dir %q: %w", dir, err)
	}

	path := filepath.Join(dir, keyStoreFile)
	if _, err := os.Stat(path); err == nil {
		ks, loadErr := loadKeySet(path)
		if loadErr != nil {
			return nil, fmt.Errorf("failed to load key set from %q: %w", path, loadErr)
		}
		ks.storePath = dir

		ks.mu.Lock()
		defer ks.mu.Unlock()
		if ks.dropExpiredRetiredKeysLocked(time.Now()) {
			if err := ks.persistLocked(); err != nil {
				return nil, fmt.Errorf("failed to remove expired retired keys from key store %q: %w", path, err)
			}
		}
		return ks, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("failed to stat key store %q: %w", path, err)
	}

	ks, err := NewKeySet()
	if err != nil {
		return nil, err
	}
	ks.storePath = dir

	ks.mu.Lock()
	defer ks.mu.Unlock()
	if err := ks.persistLocked(); err != nil {
		return nil, fmt.Errorf("failed to persist new key set to %q: %w", dir, err)
	}
	return ks, nil
}

func loadKeySet(path string) (*KeySet, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var persisted persistedKeySet
	if err := json.Unmarshal(raw, &persisted); err != nil {
		return nil, fmt.Errorf("invalid key store JSON: %w", err)
	}

	rsaKey, err := parseRSAPrivatePEM(persisted.RSAPrivPEM)
	if err != nil {
		return nil, fmt.Errorf("rsa key: %w", err)
	}
	ecKey, err := parseECPrivatePEM(persisted.ECPrivPEM)
	if err != nil {
		return nil, fmt.Errorf("ec key: %w", err)
	}
	edKey, err := parseEd25519PrivatePEM(persisted.Ed25519PrivPEM)
	if err != nil {
		return nil, fmt.Errorf("ed25519 key: %w", err)
	}

	if persisted.RSAKeyID == "" || persisted.ECKeyID == "" || persisted.Ed25519KeyID == "" {
		return nil, errors.New("key store missing one or more key IDs")
	}

	createdAt := persisted.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}

	// A store written before retirement times were recorded holds retired
	// keys with no retired_at. created_at is the time of the last rotation,
	// which retired the newest of them; the others were retired before that.
	// So created_at is the latest any of them can have been retired, and each
	// is kept as if retired then.
	for i := range persisted.Retired {
		if persisted.Retired[i].RetiredAt.IsZero() {
			persisted.Retired[i].RetiredAt = createdAt
		}
	}

	return &KeySet{
		rsaKey:       rsaKey,
		ecKey:        ecKey,
		ed25519Key:   edKey,
		rsaKeyID:     persisted.RSAKeyID,
		ecKeyID:      persisted.ECKeyID,
		ed25519KeyID: persisted.Ed25519KeyID,
		createdAt:    createdAt,
		retired:      persisted.Retired,
	}, nil
}

// persistLocked writes the current key set to its backing store atomically. The
// caller MUST hold ks.mu.
func (ks *KeySet) persistLocked() error {
	if ks.storePath == "" {
		return nil
	}

	rsaPEM, err := encodeRSAPrivatePEM(ks.rsaKey)
	if err != nil {
		return err
	}
	ecPEM, err := encodeECPrivatePEM(ks.ecKey)
	if err != nil {
		return err
	}
	edPEM, err := encodeEd25519PrivatePEM(ks.ed25519Key)
	if err != nil {
		return err
	}

	persisted := persistedKeySet{
		RSAPrivPEM:     rsaPEM,
		ECPrivPEM:      ecPEM,
		Ed25519PrivPEM: edPEM,
		RSAKeyID:       ks.rsaKeyID,
		ECKeyID:        ks.ecKeyID,
		Ed25519KeyID:   ks.ed25519KeyID,
		CreatedAt:      ks.createdAt,
		Retired:        ks.retired,
	}

	data, err := json.MarshalIndent(persisted, "", "  ")
	if err != nil {
		return err
	}

	path := filepath.Join(ks.storePath, keyStoreFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func encodeRSAPrivatePEM(key *rsa.PrivateKey) (string, error) {
	der := x509.MarshalPKCS1PrivateKey(key)
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}
	return string(pem.EncodeToMemory(block)), nil
}

func parseRSAPrivatePEM(s string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func encodeECPrivatePEM(key *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", err
	}
	block := &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}
	return string(pem.EncodeToMemory(block)), nil
}

func parseECPrivatePEM(s string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

func encodeEd25519PrivatePEM(key ed25519.PrivateKey) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	return string(pem.EncodeToMemory(block)), nil
}

func parseEd25519PrivatePEM(s string) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("expected ed25519 private key, got %T", parsed)
	}
	return key, nil
}
