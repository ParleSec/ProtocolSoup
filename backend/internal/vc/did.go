package vc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
)

const base58btcAlphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// multikeyECCurves lists the ECDSA curves a Multikey expresses and the
// two-byte prefix of each. Controlled Identifiers v1.0 Section 2.2.2: "The
// Multikey encoding of a P-256 public key MUST start with the two-byte prefix
// 0x8024 (the varint expression of 0x1200) followed by the 33-byte compressed
// public key data." and "The encoding of a P-384 public key MUST start with
// the two-byte prefix 0x8124 (the varint expression of 0x1201) followed by
// the 49-byte compressed public key data."
var multikeyECCurves = []struct {
	name   string
	curve  elliptic.Curve
	prefix [2]byte
}{
	{name: "P-256", curve: elliptic.P256(), prefix: [2]byte{0x80, 0x24}},
	{name: "P-384", curve: elliptic.P384(), prefix: [2]byte{0x81, 0x24}},
}

// DIDKeyFromECPublicKey derives a did:key identifier from a P-256 or P-384
// ECDSA public key: the Multikey prefix of the curve, the compressed point,
// and multibase base58btc encoding (z prefix).
func DIDKeyFromECPublicKey(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil {
		return "", fmt.Errorf("EC public key is required")
	}
	for _, multikey := range multikeyECCurves {
		if pub.Curve != multikey.curve {
			continue
		}
		coordinateSize := (multikey.curve.Params().BitSize + 7) / 8
		uncompressed, err := pub.Bytes()
		if err != nil {
			return "", fmt.Errorf("encode %s public key: %w", multikey.name, err)
		}
		if len(uncompressed) != 1+2*coordinateSize || uncompressed[0] != 0x04 {
			return "", fmt.Errorf("unexpected %s public key encoding length %d", multikey.name, len(uncompressed))
		}
		payload := make([]byte, 0, 3+coordinateSize)
		payload = append(payload, multikey.prefix[0], multikey.prefix[1])
		payload = append(payload, 0x02|(uncompressed[len(uncompressed)-1]&1))
		payload = append(payload, uncompressed[1:1+coordinateSize]...)
		return "did:key:z" + base58btcEncode(payload), nil
	}
	return "", fmt.Errorf("only the P-256 and P-384 curves are supported for did:key derivation")
}

// DIDKeyFromRSAPublicKey derives a did:key identifier from an RSA public key.
// Uses multicodec 0x1205 (RSA public key) with PKCS#1 DER encoding.
func DIDKeyFromRSAPublicKey(pub *rsa.PublicKey) (string, error) {
	if pub == nil {
		return "", fmt.Errorf("RSA public key is required")
	}
	derBytes := x509.MarshalPKCS1PublicKey(pub)
	// Multicodec 0x1205 as unsigned varint: [0x85, 0x24]
	payload := make([]byte, 0, 2+len(derBytes))
	payload = append(payload, 0x85, 0x24)
	payload = append(payload, derBytes...)
	return "did:key:z" + base58btcEncode(payload), nil
}

// DIDKeyFromEd25519PublicKey derives a did:key identifier from an Ed25519 public key.
// Uses multicodec 0xed (ed25519-pub) with unsigned varint [0xed, 0x01]
// and multibase base58btc encoding (z prefix).
func DIDKeyFromEd25519PublicKey(pub ed25519.PublicKey) (string, error) {
	if len(pub) == 0 {
		return "", fmt.Errorf("Ed25519 public key is required")
	}
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("Ed25519 public key must be %d bytes, got %d", ed25519.PublicKeySize, len(pub))
	}
	payload := make([]byte, 0, 2+len(pub))
	payload = append(payload, 0xed, 0x01)
	payload = append(payload, pub...)
	return "did:key:z" + base58btcEncode(payload), nil
}

// DIDJWKFromJSON derives a did:jwk identifier by base64url-encoding a JWK.
func DIDJWKFromJSON(jwk interface{}) (string, error) {
	raw, err := json.Marshal(jwk)
	if err != nil {
		return "", fmt.Errorf("marshal JWK for did:jwk: %w", err)
	}
	return "did:jwk:" + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeMultibaseMulticodecKey decodes a multibase+multicodec public key to a Go crypto key.
// Returns the Go public key and a key type hint ("EC", "RSA", or "OKP").
// Supports base58btc (z prefix) with P-256 (0x1200), P-384 (0x1201), RSA (0x1205), and Ed25519 (0xed) multicodec prefixes.
func DecodeMultibaseMulticodecKey(encoded string) (interface{}, string, error) {
	if len(encoded) < 2 {
		return nil, "", fmt.Errorf("multibase value too short")
	}
	if encoded[0] != 'z' {
		return nil, "", fmt.Errorf("unsupported multibase prefix %q, only base58btc (z) is supported", string(encoded[0]))
	}
	raw, err := base58btcDecode(encoded[1:])
	if err != nil {
		return nil, "", fmt.Errorf("base58btc decode: %w", err)
	}
	if len(raw) < 3 {
		return nil, "", fmt.Errorf("multicodec payload too short")
	}
	// P-256 or P-384 compressed public key: the curve's prefix + the point.
	for _, multikey := range multikeyECCurves {
		if raw[0] != multikey.prefix[0] || raw[1] != multikey.prefix[1] {
			continue
		}
		coordinateSize := (multikey.curve.Params().BitSize + 7) / 8
		keyBytes := raw[2:]
		if len(keyBytes) != 1+coordinateSize {
			return nil, "", fmt.Errorf("%s compressed key must be %d bytes, got %d", multikey.name, 1+coordinateSize, len(keyBytes))
		}
		x, y := elliptic.UnmarshalCompressed(multikey.curve, keyBytes)
		if x == nil {
			return nil, "", fmt.Errorf("invalid %s compressed point", multikey.name)
		}
		uncompressed := make([]byte, 1+2*coordinateSize)
		uncompressed[0] = 0x04
		x.FillBytes(uncompressed[1 : 1+coordinateSize])
		y.FillBytes(uncompressed[1+coordinateSize:])
		pub, err := ecdsa.ParseUncompressedPublicKey(multikey.curve, uncompressed)
		if err != nil {
			return nil, "", fmt.Errorf("parse %s public key: %w", multikey.name, err)
		}
		return pub, "EC", nil
	}
	// RSA PKCS#1 public key: varint [0x85, 0x24] + DER bytes
	if raw[0] == 0x85 && raw[1] == 0x24 {
		pub, err := x509.ParsePKCS1PublicKey(raw[2:])
		if err != nil {
			return nil, "", fmt.Errorf("parse RSA PKCS1 public key: %w", err)
		}
		return pub, "RSA", nil
	}
	// Ed25519 public key: varint [0xed, 0x01] + 32 bytes
	if raw[0] == 0xed && raw[1] == 0x01 {
		keyBytes := raw[2:]
		if len(keyBytes) != ed25519.PublicKeySize {
			return nil, "", fmt.Errorf("Ed25519 public key must be %d bytes, got %d", ed25519.PublicKeySize, len(keyBytes))
		}
		return ed25519.PublicKey(append([]byte(nil), keyBytes...)), "OKP", nil
	}
	return nil, "", fmt.Errorf("unsupported multicodec prefix 0x%02x 0x%02x", raw[0], raw[1])
}

func base58btcDecode(input string) ([]byte, error) {
	if len(input) == 0 {
		return nil, nil
	}
	result := new(big.Int)
	base := big.NewInt(58)
	for _, c := range input {
		idx := -1
		for i, a := range base58btcAlphabet {
			if a == c {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, fmt.Errorf("invalid base58 character: %c", c)
		}
		result.Mul(result, base)
		result.Add(result, big.NewInt(int64(idx)))
	}
	leadingZeros := 0
	for _, c := range input {
		if c != '1' {
			break
		}
		leadingZeros++
	}
	decoded := result.Bytes()
	output := make([]byte, leadingZeros+len(decoded))
	copy(output[leadingZeros:], decoded)
	return output, nil
}

func base58btcEncode(input []byte) string {
	if len(input) == 0 {
		return ""
	}
	leadingZeros := 0
	for _, b := range input {
		if b != 0 {
			break
		}
		leadingZeros++
	}
	x := new(big.Int).SetBytes(input)
	base := big.NewInt(58)
	mod := new(big.Int)
	var result []byte
	for x.Sign() > 0 {
		x.DivMod(x, base, mod)
		result = append(result, base58btcAlphabet[mod.Int64()])
	}
	for i := 0; i < leadingZeros; i++ {
		result = append(result, base58btcAlphabet[0])
	}
	for i, j := 0, len(result)-1; i < j; i, j = i+1, j-1 {
		result[i], result[j] = result[j], result[i]
	}
	return string(result)
}
