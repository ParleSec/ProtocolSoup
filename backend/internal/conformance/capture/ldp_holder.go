package capture

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
)

// The conformance client's holder of an ldp_vc credential: a VC Data Model
// 1.1 credential secured with a Data Integrity proof, bound to the DID of the
// client's own key and presented in a verifiable presentation that carries a
// Data Integrity proof of its own (OID4VP 1.0 Appendix B.1.3.2).

// LDPVCConfiguration is the issuer's ldp_vc Credential Configuration.
const LDPVCConfiguration = "UniversityDegreeCredentialLDP"

// LDPVCQuery is a DCQL Credential Query for one ldp_vc university degree
// credential.
func LDPVCQuery() map[string]any {
	return map[string]any{
		"id":     DCQLCredentialID,
		"format": "ldp_vc",
		"meta":   map[string]any{"type_values": [][]string{{UniversityDegreeExpandedType}}},
	}
}

// LDPVCHolder is the conformance client's DID-bound ldp_vc credential.
type LDPVCHolder struct {
	Key *HolderKey
	// DID is the did:jwk of Key, which the credential names in
	// credentialSubject.id.
	DID string
	// Credential is the secured credential as the Credential Response
	// carried it, serialized as JSON.
	Credential string
}

// IssueLDPVCHolder obtains an ldp_vc credential from the issuer through the
// Pre-Authorized Code Flow, with a jwt proof whose kid is the DID URL of the
// conformance client's own key (OID4VCI 1.0 Appendix F.1). It is preparation,
// so every request goes through Setup.
func IssueLDPVCHolder(ctx context.Context, env *Env) (*LDPVCHolder, error) {
	issuer, err := DiscoverIssuer(ctx, env)
	if err != nil {
		return nil, err
	}
	grant, err := PreAuthorizedGrant(ctx, env, issuer, GrantOptions{OfferOptions: OfferOptions{ConfigurationID: LDPVCConfiguration}})
	if err != nil {
		return nil, err
	}
	key, err := NewHolderKey()
	if err != nil {
		return nil, err
	}
	nonce, err := FreshNonce(ctx, env, issuer)
	if err != nil {
		return nil, err
	}
	proof, err := key.DIDProof(issuer.ID, nonce)
	if err != nil {
		return nil, err
	}
	req, err := BearerJSON(issuer.Credential, grant.AccessToken, grant.CredentialRequest(proof))
	if err != nil {
		return nil, err
	}
	issued, err := SetupJSON(ctx, env, req, http.StatusOK, "credential request")
	if err != nil {
		return nil, err
	}
	// OID4VCI 1.0 Appendix A.1.2.4: "The value of the credential claim in the
	// Credential Response MUST be a JSON object."
	entries, _ := issued["credentials"].([]any)
	if len(entries) != 1 {
		return nil, fmt.Errorf("credential response carries %d credentials, want 1", len(entries))
	}
	entry, _ := entries[0].(map[string]any)
	credential, isObject := entry["credential"].(map[string]any)
	if !isObject {
		return nil, fmt.Errorf("credential response carries an ldp_vc credential that is not a JSON object")
	}
	did, err := key.DID()
	if err != nil {
		return nil, err
	}
	subject, _ := credential["credentialSubject"].(map[string]any)
	if subjectID, _ := subject["id"].(string); subjectID != did {
		return nil, fmt.Errorf("issued credential names %q as its subject, not the DID the proof named its key with", subjectID)
	}
	serialized, err := json.Marshal(credential)
	if err != nil {
		return nil, err
	}
	return &LDPVCHolder{Key: key, DID: did, Credential: string(serialized)}, nil
}

// Present builds the verifiable presentation of the credential, with a Data
// Integrity proof made by the key of the holder DID. OID4VP 1.0 Appendix
// B.1.3.2.5 has challenge carry the request's nonce and domain the Client
// Identifier.
func (h *LDPVCHolder) Present(audience, nonce string) (map[string]any, error) {
	publicJWK, err := h.Key.PublicJWK()
	if err != nil {
		return nil, err
	}
	return h.PresentAs(h.DID, h.DID+"#0", publicJWK, audience, nonce)
}

// PresentAs builds the verifiable presentation with holder as its holder and
// a Data Integrity proof that names verificationMethod. The proof is made by
// the holder key, which publicJWK describes, whatever the two identifiers
// say, so a scenario can name a verification method the verifier is to
// refuse.
func (h *LDPVCHolder) PresentAs(holder, verificationMethod string, publicJWK map[string]any, audience, nonce string) (map[string]any, error) {
	encoded, err := json.Marshal(publicJWK)
	if err != nil {
		return nil, err
	}
	var holderJWK crypto.JWK
	if err := json.Unmarshal(encoded, &holderJWK); err != nil {
		return nil, err
	}
	format, ok := vc.DefaultCredentialFormatRegistry().Lookup("ldp_vc")
	if !ok {
		return nil, fmt.Errorf("no ldp_vc format handler is registered")
	}
	built, err := format.BuildPresentation(vc.PresentationBuildInput{
		Credential:               h.Credential,
		Holder:                   holder,
		HolderPublicJWK:          holderJWK,
		HolderVerificationMethod: verificationMethod,
		Audience:                 audience,
		Nonce:                    nonce,
		ProofSigner:              h.Key.signDataIntegrityHash,
	})
	if err != nil {
		return nil, err
	}
	var presentation map[string]any
	if err := json.Unmarshal([]byte(built.VPToken), &presentation); err != nil {
		return nil, err
	}
	return presentation, nil
}

// CounterpartyDocumentURL is the https URL of the controlled identifier
// document the counterparty serves for scenario and the holder key: the
// document publishes the key the URL carries, as the base64url encoding of
// its public JWK, under the verification method #key-1.
func (h *LDPVCHolder) CounterpartyDocumentURL(counterpartyURL, scenario string) (string, error) {
	publicJWK, err := h.Key.PublicJWK()
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(publicJWK)
	if err != nil {
		return "", err
	}
	return counterpartyURL + "/scenarios/" + scenario + "/keys/" + base64.RawURLEncoding.EncodeToString(encoded), nil
}

// signDataIntegrityHash signs the hash data of an ecdsa-rdfc-2019 proof with
// ECDSA over SHA-256 and returns r and s as two 32-byte integers, the
// signature encoding of the P-256 cryptosuite.
func (k *HolderKey) signDataIntegrityHash(hashData []byte) ([]byte, error) {
	digest := sha256.Sum256(hashData)
	r, s, err := ecdsa.Sign(rand.Reader, k.PrivateKey, digest[:])
	if err != nil {
		return nil, err
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signature, nil
}

// DIDJWK is the did:jwk of publicJWK: the method-specific identifier is the
// base64url encoding of the JWK (did:jwk Method Specification).
func DIDJWK(publicJWK map[string]any) (string, error) {
	encoded, err := json.Marshal(publicJWK)
	if err != nil {
		return "", err
	}
	return "did:jwk:" + base64.RawURLEncoding.EncodeToString(encoded), nil
}

// LDPVPToken wraps one ldp_vc presentation, a JSON object, in the DCQL-keyed
// vp_token object of OID4VP 1.0 Section 8.1.
func LDPVPToken(presentation map[string]any) (string, error) {
	vpToken, err := json.Marshal(map[string][]map[string]any{DCQLCredentialID: {presentation}})
	if err != nil {
		return "", err
	}
	return string(vpToken), nil
}
