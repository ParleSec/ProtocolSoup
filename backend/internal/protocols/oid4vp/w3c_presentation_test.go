package oid4vp

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	"github.com/golang-jwt/jwt/v5"
)

// otherHolder returns a key set that is not the wallet's, its P-256 public
// key, and the did:jwk of that key.
func otherHolder(t *testing.T) (*crypto.KeySet, crypto.JWK, string) {
	t.Helper()
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("new key set: %v", err)
	}
	publicJWK, found := keySet.GetJWKByID(keySet.ECKeyID())
	if !found {
		t.Fatalf("ec jwk is unavailable")
	}
	return keySet, publicJWK, holderDIDOfKey(t, publicJWK)
}

// assertPolicyDecision asserts an allowed decision when wantCode is empty,
// and otherwise a denial whose only reason code is wantCode: a presentation
// built to break one rule is refused for that rule and no other.
func assertPolicyDecision(t *testing.T, resultPayload map[string]interface{}, wantCode string) {
	t.Helper()
	policyObj := extractVPPolicy(t, resultPayload)
	allowed, _ := policyObj["allowed"].(bool)
	reasonCodes, _ := policyObj["reason_codes"].([]interface{})
	if wantCode == "" {
		if !allowed {
			t.Fatalf("expected the presentation to be accepted, it was refused with %v: %v", reasonCodes, policyObj["reasons"])
		}
		return
	}
	if allowed {
		t.Fatalf("expected the presentation to be refused with %s, it was accepted", wantCode)
	}
	if len(reasonCodes) != 1 || asVPString(reasonCodes[0]) != wantCode {
		t.Fatalf("reason codes = %v (%v), want only %s", reasonCodes, policyObj["reasons"], wantCode)
	}
}

// TestJWTPresentationIsVerifiedUnderItsHolderDID presents an issued
// jwt_vc_json credential in a JWT verifiable presentation. VC Data Model 1.1
// Section 6.3.1: "iss MUST represent the issuer property of a verifiable
// credential or the holder property of a verifiable presentation" and "typ,
// if present, MUST be set to JWT." The verifier retrieves the signing key
// from the holder DID in iss, and accepts the credential only from the DID
// its issuer named in credentialSubject.id. OID4VP 1.0 Appendix B.1.3.1.5
// binds the presentation to the request by nonce and aud.
func TestJWTPresentationIsVerifiedUnderItsHolderDID(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWalletWithSelection(t, env.Server.URL, "alice", "UniversityDegreeCredentialJWT", "jwt_vc_json")
	otherKeySet, otherJWK, otherDID := otherHolder(t)

	testCases := []struct {
		name      string
		signer    *crypto.KeySet
		customize func(header map[string]interface{}, claims jwt.MapClaims)
		wantCode  string
	}{
		{
			name: "signed by the holder DID's key",
		},
		{
			name: "typ omitted",
			customize: func(header map[string]interface{}, _ jwt.MapClaims) {
				delete(header, "typ")
			},
		},
		{
			name:     "signed by a key that is not the holder DID's",
			signer:   otherKeySet,
			wantCode: "vp_token_signature_invalid",
		},
		{
			// The signing key travels in the header. The verifier takes the
			// key from the holder DID and never from the presentation.
			name:   "signed by another key sent in the jwk header",
			signer: otherKeySet,
			customize: func(header map[string]interface{}, _ jwt.MapClaims) {
				header["jwk"] = otherJWK
			},
			wantCode: "vp_token_signature_invalid",
		},
		{
			// The presentation is validly signed by the DID it names, which
			// is not the DID the credential was issued to.
			name:   "holder is not the credential subject",
			signer: otherKeySet,
			customize: func(header map[string]interface{}, claims jwt.MapClaims) {
				claims["iss"] = otherDID
				header["kid"] = vc.DefaultVerificationMethodID(otherDID)
			},
			wantCode: "credential_subject_mismatch",
		},
		{
			name:   "kid is a verification method of another DID",
			signer: otherKeySet,
			customize: func(header map[string]interface{}, _ jwt.MapClaims) {
				header["kid"] = vc.DefaultVerificationMethodID(otherDID)
			},
			wantCode: "holder_binding_mismatch",
		},
		{
			name: "typ is not JWT",
			customize: func(header map[string]interface{}, _ jwt.MapClaims) {
				header["typ"] = "vp+jwt"
			},
			wantCode: "vp_token_type_invalid",
		},
		{
			name: "nonce is not the request nonce",
			customize: func(_ map[string]interface{}, claims jwt.MapClaims) {
				claims["nonce"] = "nonce-of-another-request"
			},
			wantCode: "nonce_mismatch",
		},
		{
			name: "aud is not the Client Identifier",
			customize: func(_ map[string]interface{}, claims jwt.MapClaims) {
				claims["aud"] = "https://another-verifier.example"
			},
			wantCode: "audience_mismatch",
		},
		{
			name: "vp claim carries no credential",
			customize: func(_ map[string]interface{}, claims jwt.MapClaims) {
				claims["vp"].(map[string]interface{})["verifiableCredential"] = []string{}
			},
			wantCode: "credential_missing",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			createPayload := createW3CVPRequest(t, env.Server.URL, "direct_post", "jwt_vc_json")
			presentation := buildJWTPresentation(t, createPayload, wallet, testCase.signer, testCase.customize)
			resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, keyedVPToken(t, "credential_requirement", presentation))
			assertPolicyDecision(t, resultPayload, testCase.wantCode)
		})
	}
}

// TestW3CVPTokenIsKeyedByCredentialQueryID posts a valid JWT verifiable
// presentation in vp_token shapes OID4VP 1.0 Section 8.1 does not define. The
// vp_token is "a JSON-encoded object containing entries where the key is the
// id value used for a Credential Query in the DCQL query and the value is an
// array of one or more Presentations that match the respective Credential
// Query. When multiple is omitted, or set to false, the array MUST contain
// only one Presentation."
func TestW3CVPTokenIsKeyedByCredentialQueryID(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWalletWithSelection(t, env.Server.URL, "alice", "UniversityDegreeCredentialJWT", "jwt_vc_json")

	testCases := []struct {
		name     string
		vpToken  func(t *testing.T, presentation string) string
		wantCode string
	}{
		{
			name: "one Presentation under the Credential Query id",
			vpToken: func(t *testing.T, presentation string) string {
				return keyedVPToken(t, "credential_requirement", presentation)
			},
		},
		{
			name: "bare Presentation with no Credential Query id",
			vpToken: func(_ *testing.T, presentation string) string {
				return presentation
			},
			wantCode: "vp_token_invalid",
		},
		{
			name: "key that is not a Credential Query id of the request",
			vpToken: func(t *testing.T, presentation string) string {
				return keyedVPToken(t, "not_in_the_request", presentation)
			},
			wantCode: "vp_token_invalid",
		},
		{
			name: "two Presentations for a query that does not set multiple",
			vpToken: func(t *testing.T, presentation string) string {
				return keyedVPToken(t, "credential_requirement", presentation, presentation)
			},
			wantCode: "vp_token_invalid",
		},
		{
			name: "empty Presentation array",
			vpToken: func(t *testing.T, _ string) string {
				return keyedVPToken(t, "credential_requirement")
			},
			wantCode: "vp_token_invalid",
		},
		{
			name: "Presentation that is not in an array",
			vpToken: func(t *testing.T, presentation string) string {
				encoded, err := json.Marshal(map[string]string{"credential_requirement": presentation})
				if err != nil {
					t.Fatalf("encode vp_token: %v", err)
				}
				return string(encoded)
			},
			wantCode: "vp_token_invalid",
		},
		{
			// Appendix B.1.3.1 makes a jwt_vc_json Presentation a JWT string.
			name: "object where the format defines a JWT string",
			vpToken: func(t *testing.T, presentation string) string {
				return keyedVPToken(t, "credential_requirement", map[string]string{"jwt": presentation})
			},
			wantCode: "vp_token_invalid",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			createPayload := createW3CVPRequest(t, env.Server.URL, "direct_post", "jwt_vc_json")
			presentation := buildJWTPresentation(t, createPayload, wallet, nil, nil)
			resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, testCase.vpToken(t, presentation))
			assertPolicyDecision(t, resultPayload, testCase.wantCode)
		})
	}
}

// TestW3CVPTokenAcceptsSeveralPresentationsWhenMultipleIsSet is the other
// half of the Section 8.1 rule: a Credential Query that sets multiple may be
// answered with more than one Presentation, and each one is verified.
func TestW3CVPTokenAcceptsSeveralPresentationsWhenMultipleIsSet(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWalletWithSelection(t, env.Server.URL, "alice", "UniversityDegreeCredentialJWT", "jwt_vc_json")
	otherKeySet, _, _ := otherHolder(t)
	multipleQuery := func() map[string]interface{} {
		query := w3cDegreeQuery("credential_requirement", "jwt_vc_json")
		query["multiple"] = true
		return map[string]interface{}{"credentials": []map[string]interface{}{query}}
	}

	createPayload := createVPRequestWithDCQL(t, env.Server.URL, "direct_post", multipleQuery())
	first := buildJWTPresentation(t, createPayload, wallet, nil, nil)
	second := buildJWTPresentation(t, createPayload, wallet, nil, nil)
	resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, keyedVPToken(t, "credential_requirement", first, second))
	assertPolicyDecision(t, resultPayload, "")

	// The second Presentation is verified too, not carried by the first.
	createPayload = createVPRequestWithDCQL(t, env.Server.URL, "direct_post", multipleQuery())
	first = buildJWTPresentation(t, createPayload, wallet, nil, nil)
	second = buildJWTPresentation(t, createPayload, wallet, otherKeySet, nil)
	resultPayload = postVPTokenForResult(t, env.Server.URL, createPayload, keyedVPToken(t, "credential_requirement", first, second))
	assertPolicyDecision(t, resultPayload, "vp_token_signature_invalid")
}

// TestW3CPresentationIsMatchedOnFullyExpandedTypes checks the type_values
// rule of OID4VP 1.0 Appendix B.1.1 against an issued credential: "Each of
// the top-level arrays specifies one alternative to match the fully expanded
// type values of the Verifiable Credential against. Each inner array
// specifies a set of fully expanded types that MUST be present in the fully
// expanded types in the type property of the Verifiable Credential,
// regardless of order or the presence of additional types."
func TestW3CPresentationIsMatchedOnFullyExpandedTypes(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWalletWithSelection(t, env.Server.URL, "alice", "UniversityDegreeCredentialJWT", "jwt_vc_json")
	const otherExpandedType = "https://protocolsoup.com/oid4vci/contexts/university-degree/v1#AlumniCredential"

	testCases := []struct {
		name       string
		typeValues [][]string
		wantCode   string
	}{
		{
			name:       "inner array in another order",
			typeValues: [][]string{{testExpandedUniversityDegreeType, testExpandedVerifiableCredentialType}},
		},
		{
			name:       "credential has types beyond the inner array",
			typeValues: [][]string{{testExpandedUniversityDegreeType}},
		},
		{
			name: "one of two alternatives is present",
			typeValues: [][]string{
				{testExpandedVerifiableCredentialType, otherExpandedType},
				{testExpandedVerifiableCredentialType, testExpandedUniversityDegreeType},
			},
		},
		{
			name:       "a type of the only alternative is absent",
			typeValues: [][]string{{testExpandedVerifiableCredentialType, otherExpandedType}},
			wantCode:   "dcql_meta_mismatch",
		},
		{
			// type_values holds fully expanded types. The compact name the
			// credential carries in its type property is not one.
			name:       "compact type name in place of an expanded type",
			typeValues: [][]string{{"UniversityDegreeCredential"}},
			wantCode:   "dcql_meta_mismatch",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			query := w3cDegreeQuery("credential_requirement", "jwt_vc_json")
			query["meta"] = map[string]interface{}{"type_values": testCase.typeValues}
			createPayload := createVPRequestWithDCQL(t, env.Server.URL, "direct_post", map[string]interface{}{
				"credentials": []map[string]interface{}{query},
			})
			resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, createVPToken(t, createPayload, wallet, ""))
			assertPolicyDecision(t, resultPayload, testCase.wantCode)
			if testCase.wantCode == "" {
				return
			}
			reasons, _ := extractVPPolicy(t, resultPayload)["reasons"].([]interface{})
			if !containsVPReason(reasons, "credential type does not satisfy dcql type_values") {
				t.Fatalf("reasons = %v, want the type_values refusal", reasons)
			}
		})
	}
}

// TestW3CPresentationIsMatchedOnlyAgainstTheQueryItIsKeyedUnder requests two
// alternatives in a credential set and presents the degree credential under
// each id in turn. The Presentation counts only for the Credential Query
// whose id it is keyed under (OID4VP 1.0 Section 8.1: "Presentations that
// match the respective Credential Query"), so keyed under the query it does
// not satisfy it satisfies no option of the set, although the other query
// would accept it.
func TestW3CPresentationIsMatchedOnlyAgainstTheQueryItIsKeyedUnder(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWalletWithSelection(t, env.Server.URL, "alice", "UniversityDegreeCredentialJWT", "jwt_vc_json")
	dcqlQuery := func() map[string]interface{} {
		alumni := w3cDegreeQuery("alumni", "jwt_vc_json")
		alumni["meta"] = map[string]interface{}{
			"type_values": [][]string{{"https://protocolsoup.com/oid4vci/contexts/university-degree/v1#AlumniCredential"}},
		}
		return map[string]interface{}{
			"credentials": []map[string]interface{}{w3cDegreeQuery("degree", "jwt_vc_json"), alumni},
			"credential_sets": []map[string]interface{}{
				{"options": [][]string{{"degree"}, {"alumni"}}, "required": true},
			},
		}
	}

	createPayload := createVPRequestWithDCQL(t, env.Server.URL, "direct_post", dcqlQuery())
	presentation := buildJWTPresentation(t, createPayload, wallet, nil, nil)
	resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, keyedVPToken(t, "degree", presentation))
	assertPolicyDecision(t, resultPayload, "")

	createPayload = createVPRequestWithDCQL(t, env.Server.URL, "direct_post", dcqlQuery())
	presentation = buildJWTPresentation(t, createPayload, wallet, nil, nil)
	resultPayload = postVPTokenForResult(t, env.Server.URL, createPayload, keyedVPToken(t, "alumni", presentation))
	assertPolicyDecision(t, resultPayload, "dcql_credential_set_unsatisfied")
}

// TestLDPPresentationProofIsBoundToTheRequest presents an issued ldp_vc
// credential in a verifiable presentation with a Data Integrity proof. OID4VP
// 1.0 Appendix B.1.3.2.5: "the challenge claim MUST be the value of nonce
// from the Authorization Request" and "the domain claim MUST be the value of
// the Client Identifier, except for requests over the DC API where it MUST be
// the Origin prefixed with origin:".
func TestLDPPresentationProofIsBoundToTheRequest(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWalletWithSelection(t, env.Server.URL, "alice", "UniversityDegreeCredentialLDP", "ldp_vc")
	holderDID := walletHolderDID(t, wallet)
	otherKeySet, _, otherDID := otherHolder(t)

	testCases := []struct {
		name         string
		requestValue string
		replacement  string
		holderKeySet *crypto.KeySet
		holderDID    string
		wantCode     string
	}{
		{
			name:         "challenge and domain of the request",
			holderKeySet: wallet.KeySet,
			holderDID:    holderDID,
		},
		{
			name:         "domain is not the Client Identifier",
			requestValue: "client_id",
			replacement:  "https://another-verifier.example",
			holderKeySet: wallet.KeySet,
			holderDID:    holderDID,
			wantCode:     "audience_mismatch",
		},
		{
			name:         "challenge is not the request nonce",
			requestValue: "nonce",
			replacement:  "nonce-of-another-request",
			holderKeySet: wallet.KeySet,
			holderDID:    holderDID,
			wantCode:     "nonce_mismatch",
		},
		{
			// The proof verifies under the DID that made it, which is not
			// the DID the credential was issued to.
			name:         "holder is not the credential subject",
			holderKeySet: otherKeySet,
			holderDID:    otherDID,
			wantCode:     "credential_subject_mismatch",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			createPayload := createW3CVPRequest(t, env.Server.URL, "direct_post", "ldp_vc")
			presented := createPayload
			if testCase.requestValue != "" {
				presented = withRequestValue(createPayload, testCase.requestValue, testCase.replacement)
			}
			presentation := createRawLDPPresentation(
				t,
				presented,
				testCase.holderKeySet,
				testCase.holderDID,
				vc.DefaultVerificationMethodID(testCase.holderDID),
				wallet.CredentialJWT,
			)
			resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, keyedVPToken(t, "credential_requirement", json.RawMessage(presentation)))
			assertPolicyDecision(t, resultPayload, testCase.wantCode)
		})
	}

	// Appendix B.1.3.2 makes an ldp_vc Presentation a JSON object, so the
	// same presentation sent as a JSON string is refused.
	t.Run("string where the format defines an object", func(t *testing.T) {
		createPayload := createW3CVPRequest(t, env.Server.URL, "direct_post", "ldp_vc")
		presentation := createRawLDPPresentation(t, createPayload, wallet.KeySet, holderDID, vc.DefaultVerificationMethodID(holderDID), wallet.CredentialJWT)
		resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, keyedVPToken(t, "credential_requirement", presentation))
		assertPolicyDecision(t, resultPayload, "vp_token_invalid")
	})
}

// TestCreateAuthorizationRequestValidatesW3CCredentialQueries checks the
// Credential Queries a request may carry for W3C credentials. OID4VP 1.0
// Appendix B defines the Credential Format Identifiers jwt_vc_json and ldp_vc
// and no jwt_vc_json-ld, and Appendix B.1.1 makes type_values "REQUIRED. A
// non-empty array of string arrays." This Verifier verifies Verifiable
// Presentations, so it refuses a W3C query that waives holder binding.
func TestCreateAuthorizationRequestValidatesW3CCredentialQueries(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	expandedTypes := []string{testExpandedVerifiableCredentialType, testExpandedUniversityDegreeType}
	testCases := []struct {
		name       string
		query      map[string]interface{}
		wantStatus int
	}{
		{
			name:       "jwt_vc_json with type_values",
			query:      w3cDegreeQuery("degree", "jwt_vc_json"),
			wantStatus: http.StatusCreated,
		},
		{
			name:       "ldp_vc with type_values",
			query:      w3cDegreeQuery("degree", "ldp_vc"),
			wantStatus: http.StatusCreated,
		},
		{
			name:       "jwt_vc_json-ld",
			query:      w3cDegreeQuery("degree", "jwt_vc_json-ld"),
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "no meta",
			query:      map[string]interface{}{"id": "degree", "format": "jwt_vc_json"},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "meta without type_values",
			query: map[string]interface{}{
				"id":     "degree",
				"format": "ldp_vc",
				"meta":   map[string]interface{}{},
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "type_values is an empty array",
			query: map[string]interface{}{
				"id":     "degree",
				"format": "jwt_vc_json",
				"meta":   map[string]interface{}{"type_values": [][]string{}},
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "type_values is a flat array of strings",
			query: map[string]interface{}{
				"id":     "degree",
				"format": "jwt_vc_json",
				"meta":   map[string]interface{}{"type_values": expandedTypes},
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "type_values holds an empty inner array",
			query: map[string]interface{}{
				"id":     "degree",
				"format": "ldp_vc",
				"meta":   map[string]interface{}{"type_values": [][]string{expandedTypes, {}}},
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "type_values holds an empty type",
			query: map[string]interface{}{
				"id":     "degree",
				"format": "jwt_vc_json",
				"meta":   map[string]interface{}{"type_values": [][]string{{testExpandedVerifiableCredentialType, ""}}},
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "require_cryptographic_holder_binding is false",
			query: map[string]interface{}{
				"id":                                   "degree",
				"format":                               "jwt_vc_json",
				"require_cryptographic_holder_binding": false,
				"meta":                                 map[string]interface{}{"type_values": [][]string{expandedTypes}},
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "require_cryptographic_holder_binding is true",
			query: map[string]interface{}{
				"id":                                   "degree",
				"format":                               "ldp_vc",
				"require_cryptographic_holder_binding": true,
				"meta":                                 map[string]interface{}{"type_values": [][]string{expandedTypes}},
			},
			wantStatus: http.StatusCreated,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			createResp := postVPJSON(t, env.Server.URL+"/oid4vp/request/create", map[string]interface{}{
				"response_mode": "direct_post",
				"response_uri":  env.Server.URL + "/oid4vp/response",
				"dcql_query": map[string]interface{}{
					"credentials": []map[string]interface{}{testCase.query},
				},
			})
			assertVPStatus(t, createResp, testCase.wantStatus)
			payload := decodeVPJSONMap(t, createResp)
			if testCase.wantStatus == http.StatusCreated {
				if asVPString(payload["request_id"]) == "" {
					t.Fatalf("expected request_id")
				}
				return
			}
			if got := asVPString(payload["error"]); got != "invalid_request" {
				t.Fatalf("error = %q, want invalid_request", got)
			}
		})
	}
}

// TestW3CPresentationMustUseAnAlgorithmTheVerifierListed sends a request whose
// vp_formats_supported lists one alg for jwt_vc_json and one proof type for
// ldp_vc, neither of them what the Presentation uses. OID4VP 1.0 Appendix
// B.1.3.1.3: "If present, the alg JOSE header (as defined in [RFC7515]) of the
// presented Verifiable Credential or Verifiable Presentation MUST match one of
// the array values." Appendix B.1.3.2.3 says the same of the proof type and
// proof_type_values.
func TestW3CPresentationMustUseAnAlgorithmTheVerifierListed(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	testCases := []struct {
		name            string
		configurationID string
		format          string
		vpFormats       map[string]interface{}
		wantCode        string
	}{
		{
			name:            "jwt_vc_json with the alg values the Verifier sends by default",
			configurationID: "UniversityDegreeCredentialJWT",
			format:          "jwt_vc_json",
		},
		{
			name:            "jwt_vc_json when alg_values lists another algorithm",
			configurationID: "UniversityDegreeCredentialJWT",
			format:          "jwt_vc_json",
			vpFormats:       map[string]interface{}{"jwt_vc_json": map[string]interface{}{"alg_values": []string{"ES384"}}},
			wantCode:        "vp_format_unsupported",
		},
		{
			name:            "ldp_vc when proof_type_values lists another proof type",
			configurationID: "UniversityDegreeCredentialLDP",
			format:          "ldp_vc",
			vpFormats:       map[string]interface{}{"ldp_vc": map[string]interface{}{"proof_type_values": []string{"Ed25519Signature2020"}}},
			wantCode:        "vp_format_unsupported",
		},
		{
			name:            "ldp_vc when cryptosuite_values lists another cryptosuite",
			configurationID: "UniversityDegreeCredentialLDP",
			format:          "ldp_vc",
			vpFormats:       map[string]interface{}{"ldp_vc": map[string]interface{}{"cryptosuite_values": []string{"bbs-2023"}}},
			wantCode:        "vp_format_unsupported",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			wallet := issueCredentialForWalletWithSelection(t, env.Server.URL, "alice", testCase.configurationID, testCase.format)
			createRequest := map[string]interface{}{
				"response_mode": "direct_post",
				"response_uri":  env.Server.URL + "/oid4vp/response",
				"dcql_query": map[string]interface{}{
					"credentials": []map[string]interface{}{w3cDegreeQuery("credential_requirement", testCase.format)},
				},
			}
			if testCase.vpFormats != nil {
				createRequest["client_metadata"] = map[string]interface{}{"vp_formats_supported": testCase.vpFormats}
			}
			createPayload := createVPRequestPayload(t, env.Server.URL, createRequest)
			resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, createVPToken(t, createPayload, wallet, ""))
			assertPolicyDecision(t, resultPayload, testCase.wantCode)
		})
	}
}
