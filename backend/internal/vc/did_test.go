package vc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
)

func TestDIDKeyFromEd25519PublicKeyRoundTrip(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	did, err := DIDKeyFromEd25519PublicKey(publicKey)
	if err != nil {
		t.Fatalf("DIDKeyFromEd25519PublicKey: %v", err)
	}
	if !strings.HasPrefix(did, "did:key:z") {
		t.Fatalf("unexpected did:key value %q", did)
	}

	decodedKey, keyType, err := DecodeMultibaseMulticodecKey(strings.TrimPrefix(did, "did:key:"))
	if err != nil {
		t.Fatalf("DecodeMultibaseMulticodecKey: %v", err)
	}
	if keyType != "OKP" {
		t.Fatalf("unexpected key type %q", keyType)
	}

	decodedPublicKey, ok := decodedKey.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("decoded key has type %T, want ed25519.PublicKey", decodedKey)
	}
	if !bytes.Equal(decodedPublicKey, publicKey) {
		t.Fatalf("decoded Ed25519 public key mismatch")
	}
}

// TestDecodeMultikeyP384VerifiesW3CTestVector decodes the P-384 Multikey of
// the W3C ecdsa-rdfc-2019 test vectors (w3c/vc-di-ecdsa, TestVectors:
// p384KeyPair.json, and combinedHashECDSAP384.txt and sigHexECDSAP384.txt
// under ecdsa-rdfc-2019-p384) and checks the published signature over the
// published hash data under it. Controlled Identifiers v1.0 Section 2.2.2:
// "The encoding of a P-384 public key MUST start with the two-byte prefix
// 0x8124 (the varint expression of 0x1201) followed by the 49-byte compressed
// public key data."
func TestDecodeMultikeyP384VerifiesW3CTestVector(t *testing.T) {
	const (
		publicKeyMultibase = "z82LkuBieyGShVBhvtE2zoiD6Kma4tJGFtkAhxR5pfkp5QPw4LutoYWhvQCnGjdVn14kujQ"
		combinedHashHex    = "e32805a26492eac777aa7a138f6d8da3c74e0c7be7b296dcaccf97420c3b92eaad7be6449ca565e165031567f5c7cbc18bf6e01df72c5b62f91b685231915ac4b8c58ea95f002c6b8f6bfafa1b251df476b56b8e01518e317dab099d3ecbff96"
		signatureHex       = "177ac088806c2506d49f0bfec16056a6a80ace62cd029888ad561aba22a59d192d77d9b1fc28df80dea5ee6c8bceb16f1b8bff6bd6ff2d8f8778bdde48bafa7b6cc1f914c0168b5c04499882f632deea9cb7d977e888bb0e1ee9fb20ff03b025"
	)
	publicKey, keyType, err := DecodeMultibaseMulticodecKey(publicKeyMultibase)
	if err != nil {
		t.Fatalf("DecodeMultibaseMulticodecKey: %v", err)
	}
	ecKey, ok := publicKey.(*ecdsa.PublicKey)
	if !ok || keyType != "EC" || ecKey.Curve != elliptic.P384() {
		t.Fatalf("decoded a %T of type %q, want a P-384 *ecdsa.PublicKey", publicKey, keyType)
	}
	hashData, err := hex.DecodeString(combinedHashHex)
	if err != nil {
		t.Fatalf("decode hash data: %v", err)
	}
	signature, err := hex.DecodeString(signatureHex)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	suite := ldpProofSuite{RequiredKeyType: "EC"}
	if err := verifyDataIntegritySignature(suite, hashData, signature, publicKey); err != nil {
		t.Fatalf("the W3C signature does not verify under the decoded key: %v", err)
	}
	hashData[0] ^= 0x01
	if err := verifyDataIntegritySignature(suite, hashData, signature, publicKey); err == nil {
		t.Fatalf("the W3C signature verified over altered hash data")
	}

	resolved, err := retrieveVerificationMethod("did:key:"+publicKeyMultibase+"#"+publicKeyMultibase, "assertionMethod", nil)
	if err != nil {
		t.Fatalf("retrieveVerificationMethod(P-384 did:key): %v", err)
	}
	if resolved.Curve != "P-384" || resolved.PublicJWK == nil || resolved.PublicJWK.Crv != "P-384" {
		t.Fatalf("retrieved curve %q, want P-384", resolved.Curve)
	}
}

// TestDIDKeyP384SecuresAndVerifiesCredential derives a did:key from a P-384
// key, secures a credential whose issuer and verification method are that
// DID, and verifies it under the key retrieved from the DID.
func TestDIDKeyP384SecuresAndVerifiesCredential(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	did, err := DIDKeyFromECPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatalf("DIDKeyFromECPublicKey(P-384): %v", err)
	}
	multibaseKey := strings.TrimPrefix(did, "did:key:")
	if !strings.HasPrefix(multibaseKey, "z82") {
		t.Fatalf("P-384 did:key %q does not start with z82", did)
	}
	decoded, _, err := DecodeMultibaseMulticodecKey(multibaseKey)
	if err != nil {
		t.Fatalf("DecodeMultibaseMulticodecKey: %v", err)
	}
	if decodedKey, ok := decoded.(*ecdsa.PublicKey); !ok || !decodedKey.Equal(&privateKey.PublicKey) {
		t.Fatalf("decoded P-384 key differs from the encoded key")
	}

	credential, err := SecureDataIntegrityDocument(
		map[string]interface{}{
			"@context":          []string{vcContextV1, UniversityDegreeContextV1},
			"type":              []string{"VerifiableCredential", "UniversityDegreeCredential"},
			"issuer":            did,
			"issuanceDate":      time.Now().UTC().Format(time.RFC3339),
			"credentialSubject": map[string]interface{}{"degree": "BSc"},
		},
		map[string]interface{}{
			"created":            time.Now().UTC().Format(time.RFC3339),
			"proofPurpose":       "assertionMethod",
			"verificationMethod": did + "#" + multibaseKey,
		},
		intcrypto.JWKFromECPublicKey(&privateKey.PublicKey, "issuer-p384"),
		func(data []byte) ([]byte, error) {
			digest := sha512.Sum384(data)
			r, s, err := ecdsa.Sign(rand.Reader, privateKey, digest[:])
			if err != nil {
				return nil, err
			}
			signature := make([]byte, 96)
			r.FillBytes(signature[:48])
			s.FillBytes(signature[48:])
			return signature, nil
		},
	)
	if err != nil {
		t.Fatalf("SecureDataIntegrityDocument: %v", err)
	}
	issuerKeys, err := RetrieveDataIntegrityIssuerKeys(credential, nil)
	if err != nil {
		t.Fatalf("RetrieveDataIntegrityIssuerKeys: %v", err)
	}
	if err := VerifyDataIntegrityDocument(credential, issuerKeys); err != nil {
		t.Fatalf("VerifyDataIntegrityDocument: %v", err)
	}
}

// TestDecodeMultikeyRefusesMalformedECKeys covers a P-256 or P-384 prefix
// followed by key data of the wrong length or by bytes that are not a point
// on the curve.
func TestDecodeMultikeyRefusesMalformedECKeys(t *testing.T) {
	cases := map[string][]byte{
		"P-384 prefix with 33 bytes":         append([]byte{0x81, 0x24, 0x02}, make([]byte, 32)...),
		"P-256 prefix with 49 bytes":         append([]byte{0x80, 0x24, 0x02}, make([]byte, 48)...),
		"P-384 bytes that are not a point":   append([]byte{0x81, 0x24, 0x05}, make([]byte, 48)...),
		"P-256 bytes that are not a point":   append([]byte{0x80, 0x24, 0x05}, make([]byte, 32)...),
		"P-521 prefix, which is unsupported": append([]byte{0x82, 0x24, 0x02}, make([]byte, 66)...),
	}
	for name, payload := range cases {
		if _, _, err := DecodeMultibaseMulticodecKey("z" + base58btcEncode(payload)); err == nil {
			t.Fatalf("%s: expected an error", name)
		}
	}
}
