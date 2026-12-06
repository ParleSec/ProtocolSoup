package capture

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// The conformance client's holder of a jwt_vc_json credential: a VC Data
// Model 1.1 credential in the JWT encoding, bound to the DID of the client's
// own key and presented as a Verifiable Presentation in the same encoding.

// JWTVCConfiguration is the issuer's jwt_vc_json Credential Configuration.
const JWTVCConfiguration = "UniversityDegreeCredentialJWT"

// UniversityDegreeExpandedType is the fully expanded type of the university
// degree credential, which type_values is matched against (OID4VP 1.0
// Appendix B.1.1).
const UniversityDegreeExpandedType = "https://protocolsoup.com/oid4vci/contexts/university-degree/v1#UniversityDegreeCredential"

// JWTVCQuery is a DCQL Credential Query for one jwt_vc_json university degree
// credential.
func JWTVCQuery() map[string]any {
	return map[string]any{
		"id":     DCQLCredentialID,
		"format": "jwt_vc_json",
		"meta":   map[string]any{"type_values": [][]string{{UniversityDegreeExpandedType}}},
	}
}

// JWTVCHolder is the conformance client's DID-bound jwt_vc_json credential.
type JWTVCHolder struct {
	Key *HolderKey
	// DID is the did:jwk of Key, which the credential names in
	// credentialSubject.id and sub.
	DID        string
	Credential string
}

// IssueJWTVCHolder obtains a jwt_vc_json credential from the issuer through
// the Pre-Authorized Code Flow, with a jwt proof whose kid is the DID URL of
// the conformance client's own key (OID4VCI 1.0 Appendix F.1). It is
// preparation, so every request goes through Setup.
func IssueJWTVCHolder(ctx context.Context, env *Env) (*JWTVCHolder, error) {
	issuer, err := DiscoverIssuer(ctx, env)
	if err != nil {
		return nil, err
	}
	grant, err := PreAuthorizedGrant(ctx, env, issuer, GrantOptions{OfferOptions: OfferOptions{ConfigurationID: JWTVCConfiguration}})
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
	credentials, err := IssuedCredentials(issued)
	if err != nil {
		return nil, err
	}
	if len(credentials) != 1 {
		return nil, fmt.Errorf("credential response carries %d credentials, want 1", len(credentials))
	}
	did, err := key.DID()
	if err != nil {
		return nil, err
	}
	subject, err := JWTClaim(credentials[0], "sub")
	if err != nil {
		return nil, err
	}
	if subject != did {
		return nil, fmt.Errorf("issued credential names %q as its subject, not the DID the proof named its key with", subject)
	}
	return &JWTVCHolder{Key: key, DID: did, Credential: credentials[0]}, nil
}

// Present builds the Verifiable Presentation of the credential in the JWT
// encoding of VC Data Model 1.1 Section 6.3.1, signed by the key of the
// holder DID, and wraps it in the DCQL-keyed vp_token object of OID4VP 1.0
// Section 8.1. OID4VP 1.0 Appendix B.1.3.1.5 has nonce carry the request's
// nonce and aud the Client Identifier.
func (h *JWTVCHolder) Present(audience, nonce string) (string, error) {
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss":   h.DID,
		"aud":   audience,
		"nonce": nonce,
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
		"vp": map[string]any{
			"@context":             []string{"https://www.w3.org/2018/credentials/v1"},
			"type":                 []string{"VerifiablePresentation"},
			"verifiableCredential": []string{h.Credential},
		},
	})
	token.Header["typ"] = "JWT"
	token.Header["kid"] = h.DID + "#0"
	signed, err := token.SignedString(h.Key.PrivateKey)
	if err != nil {
		return "", err
	}
	return VPToken(signed)
}
