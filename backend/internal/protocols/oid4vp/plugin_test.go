package oid4vp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/crypto/keystoretest"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oid4vci"
	"github.com/ParleSec/ProtocolSoup/internal/vc"
	"github.com/go-chi/chi/v5"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

type combinedServer struct {
	Server   *httptest.Server
	KeySet   *crypto.KeySet
	vpPlugin *Plugin
}

type combinedServerOptions struct {
	DataDir string
	KeySet  *crypto.KeySet
}

type walletFixture struct {
	// Subject is the Mock IdP user id the credential was issued about, which
	// an SD-JWT VC carries as sub.
	Subject       string
	KeySet        *crypto.KeySet
	CredentialJWT string
	// Format is the Credential Format Identifier the credential was issued in.
	Format string
	// ProofAlgorithm is the algorithm of the key the wallet proved possession
	// of at issuance, which is the key the credential is bound to.
	ProofAlgorithm string
}

const testIssuerAudience = "http://localhost:8080/oid4vci"
const testCredentialVCT = "https://protocolsoup.com/credentials/university_degree"

func TestParseClientIDPrefixUsesFinalPrefixFallback(t *testing.T) {
	testCases := []struct {
		name     string
		clientID string
		want     ClientIDPrefix
		wantErr  bool
	}{
		{name: "bare identifier", clientID: "example-client", want: ClientIDPrefixPreRegistered},
		{name: "URL-shaped identifier", clientID: "https://verifier.example/callback", want: ClientIDPrefixPreRegistered},
		{name: "supported prefix", clientID: "redirect_uri:https://verifier.example/callback", want: ClientIDPrefixRedirectURI},
		{name: "known but disabled prefix", clientID: "x509_hash:thumbprint", want: ClientIDPrefixX509Hash},
		{name: "unsupported prefix", clientID: "origin:https://verifier.example", want: ClientIDPrefixPreRegistered},
		{name: "malformed empty prefix", clientID: ":example-client", want: ClientIDPrefixPreRegistered},
		{name: "malformed spaced prefix", clientID: "redirect_uri :https://verifier.example", want: ClientIDPrefixPreRegistered},
		{name: "known prefix with empty value", clientID: "redirect_uri:", want: ClientIDPrefixRedirectURI},
		{name: "empty identifier", clientID: " ", want: ClientIDPrefixUnknown, wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := ParseClientIDPrefix(testCase.clientID)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("ParseClientIDPrefix(%q) error = %v, wantErr %v", testCase.clientID, err, testCase.wantErr)
			}
			if got != testCase.want {
				t.Fatalf("ParseClientIDPrefix(%q) = %q, want %q", testCase.clientID, got, testCase.want)
			}
		})
	}
}

func TestAuthorizationNonceContainsFull256Bits(t *testing.T) {
	nonce, err := randomAuthorizationNonce()
	if err != nil {
		t.Fatalf("randomAuthorizationNonce: %v", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil {
		t.Fatalf("decode nonce: %v", err)
	}
	if len(raw) != 32 {
		t.Fatalf("nonce entropy bytes = %d, want 32", len(raw))
	}
}

func TestValidateSupportedClientIDPrefixUsesConfiguredAllowlist(t *testing.T) {
	supported := DefaultClientIDPrefixSet()
	if err := ValidateSupportedClientIDPrefix("redirect_uri:https://verifier.example/callback", supported); err != nil {
		t.Fatalf("expected redirect_uri prefix to be allowed: %v", err)
	}
	if err := ValidateSupportedClientIDPrefix("x509_hash:thumbprint", supported); err == nil {
		t.Fatal("expected known but disabled x509_hash prefix to be rejected")
	}
	if err := ValidateSupportedClientIDPrefix("https://verifier.example/callback", supported); err == nil {
		t.Fatal("expected URL-shaped pre-registered identifier to be rejected")
	}

	supported[ClientIDPrefixPreRegistered] = struct{}{}
	if err := ValidateSupportedClientIDPrefix("custom:https://verifier.example", supported); err != nil {
		t.Fatalf("expected unknown prefix fallback to follow pre-registered allowlist: %v", err)
	}
}

func TestDefaultClientIDPrefixSetContainsOnlyOperationalUnprovisionedPrefixes(t *testing.T) {
	supported := DefaultClientIDPrefixSet()
	if len(supported) != 1 {
		t.Fatalf("default client_id prefix count = %d, want 1: %#v", len(supported), supported)
	}
	if _, ok := supported[ClientIDPrefixRedirectURI]; !ok {
		t.Fatal("redirect_uri must be enabled by default")
	}
	for _, prefix := range []ClientIDPrefix{
		ClientIDPrefixPreRegistered,
		ClientIDPrefixDecentralizedIdentifier,
		ClientIDPrefixOpenIDFederation,
		ClientIDPrefixX509SANDNS,
		ClientIDPrefixX509Hash,
		ClientIDPrefixVerifierAttestation,
	} {
		if _, ok := supported[prefix]; ok {
			t.Fatalf("%s must not be enabled by default", prefix)
		}
	}
}

func TestConfigureVerifierIdentitiesConditionallyEnablesProvisionedPrefixes(t *testing.T) {
	for _, envName := range []string{
		verifierAttestationClientIDEnv,
		verifierAttestationIssuerEnv,
		x509SANDNSClientIDEnv,
		x509SANDNSCertificateChainPEMEnv,
		x509SANDNSPrivateKeyPEMEnv,
	} {
		t.Setenv(envName, "")
	}

	withoutProvisioning := NewPlugin()
	if err := withoutProvisioning.configureVerifierIdentities(); err != nil {
		t.Fatalf("configure verifier identities without keyset: %v", err)
	}
	if len(withoutProvisioning.supportedClientIDPrefixes) != 1 {
		t.Fatalf("unprovisioned prefixes = %#v, want redirect_uri only", withoutProvisioning.supportedClientIDPrefixes)
	}

	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("create verifier keyset: %v", err)
	}
	withProvisioning := NewPlugin()
	withProvisioning.baseURL = "https://verifier.example"
	withProvisioning.dataDir = t.TempDir()
	withProvisioning.keySet = keySet
	if err := withProvisioning.configureVerifierIdentities(); err != nil {
		t.Fatalf("configure provisioned verifier identities: %v", err)
	}
	for _, prefix := range []ClientIDPrefix{
		ClientIDPrefixRedirectURI,
		ClientIDPrefixVerifierAttestation,
		ClientIDPrefixX509SANDNS,
		ClientIDPrefixX509Hash,
	} {
		if _, ok := withProvisioning.supportedClientIDPrefixes[prefix]; !ok {
			t.Fatalf("%s must be enabled when its signing material is provisioned", prefix)
		}
	}
	for _, prefix := range []ClientIDPrefix{
		ClientIDPrefixPreRegistered,
		ClientIDPrefixDecentralizedIdentifier,
		ClientIDPrefixOpenIDFederation,
	} {
		if _, ok := withProvisioning.supportedClientIDPrefixes[prefix]; ok {
			t.Fatalf("%s must remain disabled without registration or trust support", prefix)
		}
	}
}

func TestDirectPostFlowEndToEnd(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "")

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	assertPolicyAllowed(t, resultPayload)
}

func TestDirectPostJWTFlowEndToEnd(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequest(t, env.Server.URL, "direct_post.jwt")
	postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "")

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	assertPolicyAllowed(t, resultPayload)
}

// TestDirectPostJWTFlowAcceptsRawJSONLDPresentation presents an ldp_vc whose
// issuer is the did:jwk of a key in the key set of the issuer this verifier
// trusts. Nothing about the credential is recorded anywhere beforehand.
func TestDirectPostJWTFlowAcceptsRawJSONLDPresentation(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	resultPayload := presentRawJSONLDCredential(t, env, env.KeySet, env.KeySet)
	assertPolicyAllowed(t, resultPayload)
}

// TestDirectPostJWTFlowRefusesRawJSONLDFromUntrustedIssuer presents the same
// credential signed by another issuer. Its did:jwk carries its own key, so
// the Data Integrity proof verifies; the verifier refuses it because that
// issuer is not one it trusts.
func TestDirectPostJWTFlowRefusesRawJSONLDFromUntrustedIssuer(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	otherIssuerKeySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("new issuer key set: %v", err)
	}
	resultPayload := presentRawJSONLDCredential(t, env, otherIssuerKeySet, otherIssuerKeySet)
	assertPolicyDeniedWithCode(t, resultPayload, "credential_issuer_untrusted")
}

// TestDirectPostJWTFlowRefusesRawJSONLDSignedByAnotherKey presents a
// credential that names the trusted issuer but is signed by another key,
// which the proof names as its verificationMethod. That method is not
// controlled by the issuer (VC Data Integrity 1.0 Section 2.6), so its key
// does not count and the proof fails under the issuer's own key.
func TestDirectPostJWTFlowRefusesRawJSONLDSignedByAnotherKey(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	signerKeySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("new signer key set: %v", err)
	}
	resultPayload := presentRawJSONLDCredential(t, env, env.KeySet, signerKeySet)
	assertPolicyDeniedWithCode(t, resultPayload, "credential_signature_invalid")
}

// TestDirectPostJWTFlowRefusesRawJSONLDAlteredAfterSigning changes a claim of
// a credential after its issuer signed it. VC Data Integrity 1.0 Section
// 2.4.3 requires an error when JSON-LD processing drops data, so every claim
// is covered by the proof and the change breaks it.
func TestDirectPostJWTFlowRefusesRawJSONLDAlteredAfterSigning(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	resultPayload := presentRawJSONLDCredentialWith(t, env, env.KeySet, env.KeySet, func(credential map[string]interface{}) {
		credential["credentialSubject"].(map[string]interface{})["degree"] = "PhD"
	}, "")
	assertPolicyDeniedWithCode(t, resultPayload, "credential_signature_invalid")
}

// TestDirectPostJWTFlowRetrievesNoHolderMethodFromLocalAddress presents a
// holder proof whose verification method is an https URL on a loopback
// address. VC Data Integrity 1.0 Section 5.14 cautions implementers "to use
// defensive measures" for any resource fetched from the network: the verifier
// refuses the presentation and sends the address no request.
func TestDirectPostJWTFlowRetrievesNoHolderMethodFromLocalAddress(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	var requests atomic.Int64
	local := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("internal-only response body"))
	}))
	defer local.Close()

	resultPayload := presentRawJSONLDCredentialWith(t, env, env.KeySet, env.KeySet, nil, local.URL+"/holder#key-1")
	assertPolicyDeniedWithCode(t, resultPayload, "vp_token_signature_invalid")
	if received := requests.Load(); received != 0 {
		t.Fatalf("expected no request to the local address, it received %d", received)
	}
	serialized, err := json.Marshal(resultPayload)
	if err != nil {
		t.Fatalf("marshal verification result: %v", err)
	}
	if strings.Contains(string(serialized), "internal-only") {
		t.Fatalf("a response body from the local address reached the verification result")
	}
}

// presentRawJSONLDCredential presents an ldp_vc whose issuer is the did:jwk of
// issuerKeySet and whose proof is made by, and names, the did:jwk of
// signerKeySet.
func presentRawJSONLDCredential(t *testing.T, env *combinedServer, issuerKeySet *crypto.KeySet, signerKeySet *crypto.KeySet) map[string]interface{} {
	t.Helper()
	return presentRawJSONLDCredentialWith(t, env, issuerKeySet, signerKeySet, nil, "")
}

// presentRawJSONLDCredentialWith also applies alter to the credential after it
// is signed, and names holderVerificationMethod in the holder's proof in
// place of the holder's own did:jwk method.
func presentRawJSONLDCredentialWith(
	t *testing.T,
	env *combinedServer,
	issuerKeySet *crypto.KeySet,
	signerKeySet *crypto.KeySet,
	alter func(credential map[string]interface{}),
	holderVerificationMethod string,
) map[string]interface{} {
	t.Helper()
	holderKeySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("new holder key set: %v", err)
	}
	holderJWK, found := holderKeySet.GetJWKByID(holderKeySet.ECKeyID())
	if !found {
		t.Fatalf("holder ec jwk is unavailable")
	}
	holderDID, err := vc.DIDJWKFromJSON(holderJWK)
	if err != nil {
		t.Fatalf("derive holder did:jwk: %v", err)
	}

	issuerJWK, found := issuerKeySet.GetJWKByID(issuerKeySet.ECKeyID())
	if !found {
		t.Fatalf("issuer ec jwk is unavailable")
	}
	issuerDID, err := vc.DIDJWKFromJSON(issuerJWK)
	if err != nil {
		t.Fatalf("derive issuer did:jwk: %v", err)
	}

	signerJWK, found := signerKeySet.GetJWKByID(signerKeySet.ECKeyID())
	if !found {
		t.Fatalf("signer ec jwk is unavailable")
	}
	signerDID, err := vc.DIDJWKFromJSON(signerJWK)
	if err != nil {
		t.Fatalf("derive signer did:jwk: %v", err)
	}

	rawCredential := createRawLDPCredential(t, signerKeySet, signerJWK, issuerDID, vc.DefaultVerificationMethodID(signerDID), holderDID)
	if alter != nil {
		var credential map[string]interface{}
		if err := json.Unmarshal([]byte(rawCredential), &credential); err != nil {
			t.Fatalf("parse raw ldp credential: %v", err)
		}
		alter(credential)
		altered, err := json.Marshal(credential)
		if err != nil {
			t.Fatalf("marshal altered ldp credential: %v", err)
		}
		rawCredential = string(altered)
	}
	if holderVerificationMethod == "" {
		holderVerificationMethod = vc.DefaultVerificationMethodID(holderDID)
	}

	createPayload := createW3CVPRequest(t, env.Server.URL, "direct_post.jwt", "ldp_vc")
	presentation := createRawLDPPresentation(t, createPayload, holderKeySet, holderDID, holderVerificationMethod, rawCredential)
	vpToken := keyedVPToken(t, "credential_requirement", json.RawMessage(presentation))
	form := url.Values{}
	form.Set("response", encryptDirectPostJWTResponse(t, createPayload, vpToken))

	formResp, err := http.PostForm(env.Server.URL+"/oid4vp/response", form)
	if err != nil {
		t.Fatalf("post raw json-ld wallet response failed: %v", err)
	}
	assertVPStatus(t, formResp, http.StatusOK)

	return fetchVerificationResult(t, env.Server.URL, createPayload)
}

func assertPolicyDeniedWithCode(t *testing.T, resultPayload map[string]interface{}, code string) {
	t.Helper()
	policyObj := extractVPPolicy(t, resultPayload)
	if allowed, ok := policyObj["allowed"].(bool); !ok || allowed {
		t.Fatalf("expected denied policy decision")
	}
	reasonCodes, _ := policyObj["reason_codes"].([]interface{})
	if !containsVPReasonCode(reasonCodes, code) {
		t.Fatalf("expected %s reason code, got %v", code, reasonCodes)
	}
}

func TestCreateAuthorizationRequestRejectsDCQLAndScopeTogether(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createResp := postVPJSON(t, env.Server.URL+"/oid4vp/request/create", map[string]interface{}{
		"response_mode": "direct_post",
		"response_uri":  env.Server.URL + "/oid4vp/response",
		"scope":         "com.protocolsoup.university_degree_sd_jwt_presentation",
		"dcql_query": map[string]interface{}{
			"credentials": []map[string]interface{}{
				{
					"id": "credential_query",
				},
			},
		},
	})
	assertVPStatus(t, createResp, http.StatusBadRequest)
	errorPayload := decodeVPJSONMap(t, createResp)
	if asVPString(errorPayload["error"]) != "invalid_request" {
		t.Fatalf("expected invalid_request error")
	}
}

// TestScopeValueIsAnAliasForADCQLQuery covers OID4VP 1.0 Section 5.5: "Such a
// scope parameter value MUST be an alias for a well-defined DCQL query." The
// verifier sends only scope values it defines a query for, sends the scope
// and no dcql_query, and checks the response against the query the scope
// stands for: the vp_token is keyed by that query's Credential Query id.
func TestScopeValueIsAnAliasForADCQLQuery(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	const scope = "com.protocolsoup.university_degree_sd_jwt_presentation"
	const aliasedQueryID = "university_degree_sd_jwt"
	createWithScope := func(t *testing.T, value string) *http.Response {
		t.Helper()
		return postVPJSON(t, env.Server.URL+"/oid4vp/request/create", map[string]interface{}{
			"response_mode": "direct_post",
			"response_uri":  env.Server.URL + "/oid4vp/response",
			"scope":         value,
		})
	}

	for _, undefined := range []string{"openid", scope + " openid", "com.protocolsoup.university_degree"} {
		resp := createWithScope(t, undefined)
		assertVPStatus(t, resp, http.StatusBadRequest)
		if got := asVPString(decodeVPJSONMap(t, resp)["error"]); got != "invalid_scope" {
			t.Fatalf("scope %q: error = %q, want invalid_scope", undefined, got)
		}
	}

	t.Run("Looking Glass shows the DCQL query the scope stands for", func(t *testing.T) {
		engine := lookingglass.NewEngine()
		env.vpPlugin.lookingGlass = engine
		defer func() { env.vpPlugin.lookingGlass = nil }()
		session, _, err := engine.CreateSession("oid4vp", "oid4vp-direct-post")
		if err != nil {
			t.Fatalf("create Looking Glass session: %v", err)
		}
		resp := postVPJSONWithHeaders(t, env.Server.URL+"/oid4vp/request/create", map[string]interface{}{
			"response_mode": "direct_post",
			"response_uri":  env.Server.URL + "/oid4vp/response",
			"scope":         scope,
		}, map[string]string{"X-Looking-Glass-Session": session.ID})
		assertVPStatus(t, resp, http.StatusCreated)
		_ = resp.Body.Close()

		recorded, _ := engine.GetSession(session.ID)
		var created *lookingglass.Event
		for index := range recorded.Events {
			if recorded.Events[index].Title == "OID4VP Authorization Request Created" {
				created = &recorded.Events[index]
			}
		}
		if created == nil {
			t.Fatalf("no request-created event among %d events", len(recorded.Events))
		}
		encoded, err := json.Marshal(created.Data["scope_dcql_query"])
		if err != nil {
			t.Fatalf("encode scope_dcql_query: %v", err)
		}
		requirements := vc.ParseDCQLCredentialRequirements(string(encoded))
		if len(requirements) != 1 || requirements[0].ID != aliasedQueryID {
			t.Fatalf("scope_dcql_query = %s, want the Credential Query %s", encoded, aliasedQueryID)
		}
		referenced := false
		for _, annotation := range created.Annotations {
			if annotation.Reference == "OpenID4VP 1.0 Section 5.5" {
				referenced = true
			}
		}
		if !referenced {
			t.Fatalf("request-created event carries no OpenID4VP 1.0 Section 5.5 annotation: %+v", created.Annotations)
		}
	})

	t.Run("request carries the scope and no dcql_query", func(t *testing.T) {
		resp := createWithScope(t, scope)
		assertVPStatus(t, resp, http.StatusCreated)
		claims := requestParameters(t, decodeVPJSONMap(t, resp))
		if got := asVPString(claims["scope"]); got != scope {
			t.Fatalf("request scope = %q, want %q", got, scope)
		}
		if _, present := claims["dcql_query"]; present {
			t.Fatalf("a scope request must not also carry dcql_query (OID4VP 1.0 Section 5.1)")
		}
	})

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	testCases := []struct {
		name     string
		vpToken  func(t *testing.T, presentation string) string
		wantCode string
	}{
		{
			name: "keyed by the Credential Query id of the aliased query",
			vpToken: func(t *testing.T, presentation string) string {
				return keyedVPToken(t, aliasedQueryID, presentation)
			},
		},
		{
			name: "Presentation with no Credential Query id",
			vpToken: func(_ *testing.T, presentation string) string {
				return presentation
			},
			wantCode: "vp_token_invalid",
		},
		{
			name: "key that is not an id of the aliased query",
			vpToken: func(t *testing.T, presentation string) string {
				return keyedVPToken(t, "university_degree", presentation)
			},
			wantCode: "vp_token_invalid",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			createPayload := createVPRequestPayload(t, env.Server.URL, map[string]interface{}{
				"response_mode": "direct_post",
				"response_uri":  env.Server.URL + "/oid4vp/response",
				"scope":         scope,
			})
			presentation := buildRawSDJWTKBVPToken(t, createPayload, wallet, time.Now().UTC())
			resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, testCase.vpToken(t, presentation))
			assertPolicyDecision(t, resultPayload, testCase.wantCode)
		})
	}

	t.Run("a credential of another type does not answer the aliased query", func(t *testing.T) {
		createPayload := createVPRequestPayload(t, env.Server.URL, map[string]interface{}{
			"response_mode": "direct_post",
			"response_uri":  env.Server.URL + "/oid4vp/response",
			"scope":         "com.protocolsoup.university_degree_jwt_vc_json_presentation",
		})
		presentation := buildRawSDJWTKBVPToken(t, createPayload, wallet, time.Now().UTC())
		resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, keyedVPToken(t, "university_degree_jwt_vc_json", presentation))
		policyObj := extractVPPolicy(t, resultPayload)
		if allowed, _ := policyObj["allowed"].(bool); allowed {
			t.Fatalf("an SD-JWT VC must not satisfy a scope that stands for a jwt_vc_json query")
		}
	})
}

func TestCreateAuthorizationRequestRejectsUnsupportedResponseMode(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createResp := postVPJSON(t, env.Server.URL+"/oid4vp/request/create", map[string]interface{}{
		"response_mode": "fragment",
		"dcql_query": map[string]interface{}{
			"credentials": []map[string]interface{}{{"id": "credential_query"}},
		},
	})
	assertVPStatus(t, createResp, http.StatusBadRequest)
	errorPayload := decodeVPJSONMap(t, createResp)
	if asVPString(errorPayload["error"]) != "invalid_request" {
		t.Fatalf("expected invalid_request error")
	}
}

// TestCreateAuthorizationRequestRefusesDecentralizedIdentifier covers the
// decentralized_identifier Client Identifier Prefix of OpenID4VP 1.0 Section
// 5.9.3: "The request MUST be signed with a private key associated with the
// DID." This verifier holds no DID key, so it creates no request under that
// prefix, whether the prefix is selected or carried in client_id.
func TestCreateAuthorizationRequestRefusesDecentralizedIdentifier(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	testCases := []struct {
		name string
		body map[string]interface{}
		want string
	}{
		{
			name: "selected by client_id_prefix",
			body: map[string]interface{}{"client_id_prefix": "decentralized_identifier"},
			want: "is not configured for this verifier",
		},
		{
			name: "carried in client_id",
			body: map[string]interface{}{"client_id": "decentralized_identifier:did:web:verifier.example"},
			want: "this profile does not support Client Identifier Prefix",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			testCase.body["response_mode"] = "direct_post"
			testCase.body["response_uri"] = env.Server.URL + "/oid4vp/response"
			createResp := postVPJSON(t, env.Server.URL+"/oid4vp/request/create", testCase.body)
			assertVPStatus(t, createResp, http.StatusBadRequest)
			errorPayload := decodeVPJSONMap(t, createResp)
			if got := asVPString(errorPayload["error"]); got != "invalid_client" {
				t.Fatalf("error = %q, want invalid_client", got)
			}
			if got := asVPString(errorPayload["error_description"]); !strings.Contains(got, testCase.want) {
				t.Fatalf("error_description = %q, want it to contain %q", got, testCase.want)
			}
		})
	}
}

func TestCreateAuthorizationRequestBuildsVerifierAttestationRequestObject(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createPayload := createVPRequestPayload(t, env.Server.URL, map[string]interface{}{
		"client_id_prefix": "verifier_attestation",
		"response_mode":    "direct_post",
		"response_uri":     env.Server.URL + "/oid4vp/response",
	})
	if _, ok := createPayload["client_id_scheme"]; ok {
		t.Fatal("create response must not expose obsolete client_id_scheme")
	}

	requestJWT := asVPString(createPayload["request"])
	decodedRequest, err := crypto.DecodeTokenWithoutValidation(requestJWT)
	if err != nil {
		t.Fatalf("DecodeTokenWithoutValidation(request): %v", err)
	}
	if _, ok := decodedRequest.Payload["client_id_scheme"]; ok {
		t.Fatal("request object must not contain obsolete client_id_scheme claim")
	}
	attestationJWT := asVPString(decodedRequest.Header["jwt"])
	if attestationJWT == "" {
		t.Fatalf("expected verifier attestation jwt in request JOSE header")
	}

	decodedAttestation, err := crypto.DecodeTokenWithoutValidation(attestationJWT)
	if err != nil {
		t.Fatalf("DecodeTokenWithoutValidation(attestation): %v", err)
	}
	if asVPString(decodedAttestation.Header["typ"]) != "verifier-attestation+jwt" {
		t.Fatalf("unexpected verifier attestation typ %q", asVPString(decodedAttestation.Header["typ"]))
	}
	expectedIssuer := env.Server.URL + "/oid4vp/verifier-attestation"
	if asVPString(decodedAttestation.Payload["iss"]) != expectedIssuer {
		t.Fatalf("unexpected verifier attestation issuer %q", asVPString(decodedAttestation.Payload["iss"]))
	}
	expectedClientSubject := stripClientIDPrefixValue(asVPString(createPayload["client_id"]), ClientIDPrefixVerifierAttestation)
	if asVPString(decodedAttestation.Payload["sub"]) != expectedClientSubject {
		t.Fatalf("unexpected verifier attestation sub %q", asVPString(decodedAttestation.Payload["sub"]))
	}
	redirectURIs, ok := decodedAttestation.Payload["redirect_uris"].([]interface{})
	if !ok || len(redirectURIs) != 1 || asVPString(redirectURIs[0]) != env.Server.URL+"/oid4vp/response" {
		t.Fatalf("unexpected redirect_uris claim %v", decodedAttestation.Payload["redirect_uris"])
	}
	// OpenID4VP 1.0 Section 12: "exp: REQUIRED."
	if exp, ok := decodedAttestation.Payload["exp"].(float64); !ok || !time.Unix(int64(exp), 0).After(time.Now()) {
		t.Fatalf("verifier attestation exp = %v, want a time that has not passed", decodedAttestation.Payload["exp"])
	}
	// OpenID4VP 1.0 Section 5.9.3: "All Verifier metadata other than the
	// public key MUST be obtained from the client_metadata parameter."
	if clientMetadata, ok := decodedRequest.Payload["client_metadata"].(map[string]interface{}); !ok || clientMetadata["vp_formats_supported"] == nil {
		t.Fatalf("request object client_metadata = %v, want the verifier's metadata", decodedRequest.Payload["client_metadata"])
	}

	if _, ok := decodedAttestation.Header["kid"]; ok {
		t.Fatal("the attestation names its key by x5c, not by kid")
	}

	// The chain in x5c validates to the CA the verifier publishes for its
	// Verifier Attestation issuer, its leaf names the issuer's host, and the
	// leaf's key signed the attestation.
	anchor := fetchVerifierAttestationCA(t, env.Server.URL)
	chain, err := crypto.ParseX5CCertificateChain(decodedAttestation.Header["x5c"])
	if err != nil {
		t.Fatalf("ParseX5CCertificateChain(attestation): %v", err)
	}
	for _, certificate := range chain {
		if certificate.Equal(anchor) {
			t.Fatal("x5c must not carry the trust anchor")
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(anchor)
	leaf, err := crypto.ValidateCertificateChainAgainstRoots(chain, roots, time.Now())
	if err != nil {
		t.Fatalf("validate the attestation chain against the published CA: %v", err)
	}
	issuerURL, err := url.Parse(expectedIssuer)
	if err != nil {
		t.Fatalf("parse issuer: %v", err)
	}
	if err := leaf.VerifyHostname(issuerURL.Hostname()); err != nil {
		t.Fatalf("the leaf certificate does not name the issuer's host: %v", err)
	}
	if verified, err := crypto.VerifySignatureWithKey(attestationJWT, leaf.PublicKey); err != nil || !verified {
		t.Fatalf("VerifySignatureWithKey(attestation): verified=%v err=%v", verified, err)
	}

	// The CA of the request-signing chain is another CA: a certificate under
	// it does not make a Verifier Attestation.
	requestSignerRoots := x509.NewCertPool()
	requestSignerRoots.AddCert(env.vpPlugin.x509SANDNSSigner.trustAnchor())
	if _, err := crypto.ValidateCertificateChainAgainstRoots(chain, requestSignerRoots, time.Now()); err == nil {
		t.Fatal("the attestation chain must not validate to the request-signing CA")
	}

	// The issuer publishes no metadata and no key set: a Wallet makes no
	// request to it.
	for _, path := range []string{
		"/oid4vp/verifier-attestation/jwks",
		"/oid4vp/verifier-attestation/.well-known/openid-configuration",
		"/oid4vp/verifier-attestation/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/oid4vp/verifier-attestation",
	} {
		resp, err := http.Get(env.Server.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, resp.StatusCode)
		}
	}

	cnf, ok := decodedAttestation.Payload["cnf"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected cnf claim")
	}
	requestSignerJWK := jwkFromVPValue(t, cnf["jwk"])
	requestSignerPublicKey, err := requestSignerJWK.ToPublicKey()
	if err != nil {
		t.Fatalf("ToPublicKey(request signer jwk): %v", err)
	}
	if verified, err := crypto.VerifySignatureWithKey(requestJWT, requestSignerPublicKey); err != nil || !verified {
		t.Fatalf("VerifySignatureWithKey(request): verified=%v err=%v", verified, err)
	}
}

// fetchVerifierAttestationCA reads the trust anchor the verifier publishes
// for its Verifier Attestation issuer.
func fetchVerifierAttestationCA(t *testing.T, baseURL string) *x509.Certificate {
	t.Helper()
	resp, err := http.Get(baseURL + "/oid4vp/verifier-attestation-ca.cer")
	if err != nil {
		t.Fatalf("fetch verifier attestation CA: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET verifier-attestation-ca.cer = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/pkix-cert" {
		t.Fatalf("Content-Type = %q, want application/pkix-cert", got)
	}
	der, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read verifier attestation CA: %v", err)
	}
	anchor, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("the response is not one DER certificate: %v", err)
	}
	if !anchor.IsCA || anchor.CheckSignatureFrom(anchor) != nil {
		t.Fatal("the published certificate is not a self-signed CA")
	}
	return anchor
}

// A wallet is given the issuer's CA once. With a data dir the verifier keeps
// the chain, so the CA is the same after a restart; an issuer on another host
// gets a chain whose leaf names that host.
func TestVerifierAttestationIssuerKeepsItsChainAcrossRestarts(t *testing.T) {
	t.Setenv(verifierAttestationIssuerEnv, "")
	dataDir := t.TempDir()

	first, err := newVerifierAttestationIssuer("https://verifier.example", dataDir)
	if err != nil {
		t.Fatalf("newVerifierAttestationIssuer: %v", err)
	}
	if err := first.certificates[0].VerifyHostname("verifier.example"); err != nil {
		t.Fatalf("leaf certificate does not name the issuer's host: %v", err)
	}
	if err := verifyPrivateKeyMatchesCertificate(first.certificates[0], first.privateKey); err != nil {
		t.Fatalf("issuer key does not match its leaf certificate: %v", err)
	}
	again, err := newVerifierAttestationIssuer("https://verifier.example", dataDir)
	if err != nil {
		t.Fatalf("newVerifierAttestationIssuer after a restart: %v", err)
	}
	if !trustAnchorOf(again.certificates).Equal(trustAnchorOf(first.certificates)) {
		t.Fatal("the issuer's CA changed across a restart")
	}
	if !again.certificates[0].Equal(first.certificates[0]) {
		t.Fatal("the issuer's leaf certificate changed across a restart")
	}

	t.Setenv(verifierAttestationIssuerEnv, "https://attester.example/issuer")
	moved, err := newVerifierAttestationIssuer("https://verifier.example", dataDir)
	if err != nil {
		t.Fatalf("newVerifierAttestationIssuer for another issuer: %v", err)
	}
	if moved.issuer != "https://attester.example/issuer" {
		t.Fatalf("issuer = %q", moved.issuer)
	}
	if err := moved.certificates[0].VerifyHostname("attester.example"); err != nil {
		t.Fatalf("leaf certificate does not name the configured issuer's host: %v", err)
	}
}

func TestCreateAuthorizationRequestBuildsX509SANDNSRequestObject(t *testing.T) {
	verifierKey, certificateChain := createECDSACertificateChain(t, []string{"verifier.example"}, "Verifier Certificate")
	t.Setenv(x509SANDNSClientIDEnv, "x509_san_dns:verifier.example")
	t.Setenv(x509SANDNSCertificateChainPEMEnv, encodeCertificateChainPEM(certificateChain))
	t.Setenv(x509SANDNSPrivateKeyPEMEnv, encodeECDSAPrivateKeyPEM(t, verifierKey))

	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createPayload := createVPRequestPayload(t, env.Server.URL, map[string]interface{}{
		"client_id_prefix": "x509_san_dns",
		"response_mode":    "direct_post",
		"response_uri":     "https://verifier.example/oid4vp/response",
	})
	if asVPString(createPayload["client_id"]) != "x509_san_dns:verifier.example" {
		t.Fatalf("unexpected x509_san_dns client_id %q", asVPString(createPayload["client_id"]))
	}

	requestJWT := asVPString(createPayload["request"])
	decodedRequest, err := crypto.DecodeTokenWithoutValidation(requestJWT)
	if err != nil {
		t.Fatalf("DecodeTokenWithoutValidation(request): %v", err)
	}
	if _, ok := decodedRequest.Header["x5c"].([]interface{}); !ok {
		t.Fatalf("expected x5c header, got %T", decodedRequest.Header["x5c"])
	}
	certificates, err := crypto.ParseX5CCertificateChain(decodedRequest.Header["x5c"])
	if err != nil {
		t.Fatalf("ParseX5CCertificateChain: %v", err)
	}
	if len(certificates) != 1 {
		t.Fatalf("x5c must omit the trust anchor, got %d certificates", len(certificates))
	}
	roots := x509.NewCertPool()
	rootCertificate, err := x509.ParseCertificate(certificateChain[len(certificateChain)-1])
	if err != nil {
		t.Fatalf("ParseCertificate(root): %v", err)
	}
	roots.AddCert(rootCertificate)
	leaf, err := crypto.ValidateCertificateChainAgainstRoots(certificates, roots, time.Now().UTC())
	if err != nil {
		t.Fatalf("ValidateCertificateChain: %v", err)
	}
	if err := leaf.VerifyHostname("verifier.example"); err != nil {
		t.Fatalf("VerifyHostname(verifier.example): %v", err)
	}
	if verified, err := crypto.VerifySignatureWithKey(requestJWT, verifierKey.Public()); err != nil || !verified {
		t.Fatalf("VerifySignatureWithKey(request): verified=%v err=%v", verified, err)
	}
}

func TestGenerateX509RequestSignerChain(t *testing.T) {
	certificates, leafKey, err := generateCertificateChain("ProtocolSoup Ephemeral CA", "verifier.example", x509SignerValidity)
	if err != nil {
		t.Fatalf("generateCertificateChain: %v", err)
	}
	if len(certificates) != 2 {
		t.Fatalf("expected 2-cert chain (leaf + CA), got %d", len(certificates))
	}

	leaf := certificates[0]
	if leaf.Subject.CommonName != "verifier.example" {
		t.Fatalf("expected leaf CN=verifier.example, got %q", leaf.Subject.CommonName)
	}
	if err := leaf.VerifyHostname("verifier.example"); err != nil {
		t.Fatalf("VerifyHostname(verifier.example): %v", err)
	}
	if leaf.IsCA {
		t.Fatalf("leaf certificate must not be a CA")
	}

	caCert := certificates[1]
	if caCert.Subject.CommonName != "ProtocolSoup Ephemeral CA" {
		t.Fatalf("expected CA CN=ProtocolSoup Ephemeral CA, got %q", caCert.Subject.CommonName)
	}
	if !caCert.IsCA {
		t.Fatalf("root certificate must be a CA")
	}
	if caCert.CheckSignatureFrom(caCert) != nil {
		t.Fatalf("expected self-signed CA certificate")
	}

	roots := x509.NewCertPool()
	roots.AddCert(certificates[len(certificates)-1])
	validatedLeaf, err := crypto.ValidateCertificateChainAgainstRoots(certificates, roots, time.Now().UTC())
	if err != nil {
		t.Fatalf("ValidateCertificateChain: %v", err)
	}
	if validatedLeaf.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatalf("validated leaf serial mismatch")
	}

	if err := verifyPrivateKeyMatchesCertificate(leaf, leafKey); err != nil {
		t.Fatalf("private key does not match leaf: %v", err)
	}
}

// TestPersistedX509SignerStableAcrossRestart proves that, with a persistence
// root, the auto-generated x509_hash request signer is reloaded on the next
// construction so the x509_hash Client Identifier (HAIP 1.0 Section 5; OID4VP
// 1.0 Section 5.9.3) stays stable across restarts, while a different data dir
// yields a different leaf. The wallet trusts the request signature by the leaf
// hash, so a churning client_id would break trust mid-certification.
func TestPersistedX509SignerStableAcrossRestart(t *testing.T) {
	dir := t.TempDir()

	first, err := newEphemeralX509RequestSigner("https://verifier.example", dir)
	if err != nil {
		t.Fatalf("first signer: %v", err)
	}
	if first == nil {
		t.Fatal("expected a signer for a DNS-name host")
		return
	}
	id1, err := first.x509HashClientID()
	if err != nil {
		t.Fatalf("x509HashClientID: %v", err)
	}

	second, err := newEphemeralX509RequestSigner("https://verifier.example", dir)
	if err != nil {
		t.Fatalf("second signer: %v", err)
	}
	id2, err := second.x509HashClientID()
	if err != nil {
		t.Fatalf("x509HashClientID: %v", err)
	}
	if id1 != id2 {
		t.Fatalf("x509_hash client_id must be stable across restarts: %q vs %q", id1, id2)
	}

	other, err := newEphemeralX509RequestSigner("https://verifier.example", t.TempDir())
	if err != nil {
		t.Fatalf("third signer: %v", err)
	}
	if id3, _ := other.x509HashClientID(); id3 == id1 {
		t.Fatal("a different data dir must produce a different leaf and client_id")
	}
}

func TestCreateAuthorizationRequestBuildsX509SANDNSEphemeralChain(t *testing.T) {
	certificates, leafKey, err := generateCertificateChain("ProtocolSoup Ephemeral CA", "verifier.example", x509SignerValidity)
	if err != nil {
		t.Fatalf("generateCertificateChain: %v", err)
	}
	t.Setenv(x509SANDNSClientIDEnv, "x509_san_dns:verifier.example")
	t.Setenv(x509SANDNSCertificateChainPEMEnv, encodeCertificateChainPEM(marshalCertificateChainDER(certificates)))
	t.Setenv(x509SANDNSPrivateKeyPEMEnv, encodeECDSAPrivateKeyPEM(t, leafKey))

	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createPayload := createVPRequestPayload(t, env.Server.URL, map[string]interface{}{
		"client_id_prefix": "x509_san_dns",
		"response_mode":    "direct_post",
		"response_uri":     "https://verifier.example/oid4vp/response",
	})
	clientID := asVPString(createPayload["client_id"])
	if clientID != "x509_san_dns:verifier.example" {
		t.Fatalf("unexpected x509_san_dns client_id %q", clientID)
	}

	requestJWT := asVPString(createPayload["request"])
	decodedRequest, err := crypto.DecodeTokenWithoutValidation(requestJWT)
	if err != nil {
		t.Fatalf("DecodeTokenWithoutValidation(request): %v", err)
	}
	rawX5C, ok := decodedRequest.Header["x5c"].([]interface{})
	if !ok || len(rawX5C) != 1 {
		t.Fatalf("expected x5c header with leaf only, got %v", decodedRequest.Header["x5c"])
	}

	parsedCerts, err := crypto.ParseX5CCertificateChain(decodedRequest.Header["x5c"])
	if err != nil {
		t.Fatalf("ParseX5CCertificateChain: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificates[len(certificates)-1])
	leaf, err := crypto.ValidateCertificateChainAgainstRoots(parsedCerts, roots, time.Now().UTC())
	if err != nil {
		t.Fatalf("ValidateCertificateChain: %v", err)
	}
	if err := leaf.VerifyHostname("verifier.example"); err != nil {
		t.Fatalf("VerifyHostname(verifier.example): %v", err)
	}

	if _, ok := decodedRequest.Payload["client_id_scheme"]; ok {
		t.Fatal("request object must not contain obsolete client_id_scheme claim")
	}
}

func marshalCertificateChainDER(certs []*x509.Certificate) [][]byte {
	chain := make([][]byte, len(certs))
	for i, c := range certs {
		chain[i] = c.Raw
	}
	return chain
}

func TestDirectPostPolicyDenialForNonceMismatch(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "invalid-nonce")

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	resultObj := resultPayload["result"].(map[string]interface{})
	policyObj := resultObj["policy"].(map[string]interface{})
	if allowed, ok := policyObj["allowed"].(bool); !ok || allowed {
		t.Fatalf("expected denied policy decision")
	}
	reasons, _ := policyObj["reasons"].([]interface{})
	if !containsVPReason(reasons, "kb-jwt nonce mismatch") {
		t.Fatalf("expected kb-jwt nonce mismatch reason, got %v", reasons)
	}
}

func TestDirectPostPolicyDenialForNonceFromDifferentRequest(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	requestA := createVPRequest(t, env.Server.URL, "direct_post")
	requestB := createVPRequest(t, env.Server.URL, "direct_post")
	postWalletResponse(t, env.Server.URL, env.KeySet, requestA, wallet, asVPString(requestB["nonce"]))

	resultPayload := fetchVerificationResult(t, env.Server.URL, requestA)
	policyObj := extractVPPolicy(t, resultPayload)
	if allowed, ok := policyObj["allowed"].(bool); !ok || allowed {
		t.Fatalf("expected denied policy decision")
	}
	reasonCodes, _ := policyObj["reason_codes"].([]interface{})
	if !containsVPReasonCode(reasonCodes, "nonce_mismatch") {
		t.Fatalf("expected nonce_mismatch reason code, got %v", reasonCodes)
	}
}

// TestDirectPostPolicyDenialForExpiredVPToken presents a jwt_vc_json
// Presentation whose exp has passed. An SD-JWT presentation carries no exp of
// its own: its Key Binding JWT is judged by iat
// (TestDirectPostPolicyDeniesStaleKBJWTIat).
func TestDirectPostPolicyDenialForExpiredVPToken(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWalletWithSelection(t, env.Server.URL, "alice", "UniversityDegreeCredentialJWT", "jwt_vc_json")
	createPayload := createW3CVPRequest(t, env.Server.URL, "direct_post", "jwt_vc_json")
	expired := buildJWTPresentation(t, createPayload, wallet, nil, func(_ map[string]interface{}, claims jwt.MapClaims) {
		claims["iat"] = time.Now().UTC().Add(-2 * time.Minute).Unix()
		claims["exp"] = time.Now().UTC().Add(-1 * time.Minute).Unix()
	})

	resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, keyedVPToken(t, "credential_requirement", expired))
	assertPolicyDeniedWithCode(t, resultPayload, "vp_token_expired")
}

func TestWalletResponseRejectsReplayAfterCompletion(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "")

	replayToken := createVPToken(t, createPayload, wallet, "")
	replayResp, err := http.PostForm(env.Server.URL+"/oid4vp/response", url.Values{
		"state":    {asVPString(createPayload["state"])},
		"vp_token": {replayToken},
	})
	if err != nil {
		t.Fatalf("post replay wallet response failed: %v", err)
	}
	assertVPStatus(t, replayResp, http.StatusBadRequest)
	replayPayload := decodeVPJSONMap(t, replayResp)
	if asVPString(replayPayload["error"]) != "invalid_request" {
		t.Fatalf("expected invalid_request, got %v", replayPayload["error"])
	}
	if !strings.Contains(strings.ToLower(asVPString(replayPayload["error_description"])), "already completed") {
		t.Fatalf("expected replay error_description to mention completion, got %v", replayPayload["error_description"])
	}
}

func TestDirectPostPolicyAllowsSelectiveDisclosureSubsetForMatchingDCQL(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	degreeOnlyCredential := filterCredentialDisclosures(t, wallet.CredentialJWT, []string{"degree"})
	createPayload := createVPRequestWithDCQL(t, env.Server.URL, "direct_post", map[string]interface{}{
		"credentials": []map[string]interface{}{
			{
				"id":     "degree_only",
				"format": "dc+sd-jwt",
				"meta": map[string]interface{}{
					"vct_values": []string{testCredentialVCT},
				},
				"claims": []map[string]interface{}{
					{
						"path": []string{"degree"},
					},
				},
			},
		},
	})

	wallet.CredentialJWT = degreeOnlyCredential
	postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "")

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	assertPolicyAllowed(t, resultPayload)

	resultObj := extractVPResult(t, resultPayload)
	credentialEvidence, ok := resultObj["credential_evidence"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected credential evidence in verification result")
	}
	disclosedClaims, _ := credentialEvidence["disclosed_claims"].(map[string]interface{})
	if _, exists := disclosedClaims["degree"]; !exists {
		t.Fatalf("expected degree in disclosed_claims, got %v", disclosedClaims)
	}
	if _, exists := disclosedClaims["graduation_year"]; exists {
		t.Fatalf("expected graduation_year to remain undisclosed, got %v", disclosedClaims)
	}
}

func TestDirectPostPolicyDeniesMissingRequiredDisclosureClaim(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	wallet.CredentialJWT = filterCredentialDisclosures(t, wallet.CredentialJWT, []string{"degree"})
	postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "")

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	policyObj := extractVPPolicy(t, resultPayload)
	if allowed, ok := policyObj["allowed"].(bool); !ok || allowed {
		t.Fatalf("expected denied policy decision")
	}
	reasonCodes, _ := policyObj["reason_codes"].([]interface{})
	if !containsVPReasonCode(reasonCodes, "missing_required_claim") {
		t.Fatalf("expected missing_required_claim reason code, got %v", reasonCodes)
	}
}

// TestDirectPostPolicyDeniesDCQLFormatMismatch presents an SD-JWT VC under a
// jwt_vc_json Credential Query. A Presentation is verified in the format of
// the query it is keyed under (OID4VP 1.0 Section 8.6), and an SD-JWT is not
// the JWT a jwt_vc_json Presentation is (Appendix B.1.3.1).
func TestDirectPostPolicyDeniesDCQLFormatMismatch(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequestWithDCQL(t, env.Server.URL, "direct_post", map[string]interface{}{
		"credentials": []map[string]interface{}{w3cDegreeQuery("university_degree_jwt", "jwt_vc_json")},
	})
	postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "")

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	policyObj := extractVPPolicy(t, resultPayload)
	if allowed, ok := policyObj["allowed"].(bool); !ok || allowed {
		t.Fatalf("expected denied policy decision")
	}
	reasonCodes, _ := policyObj["reason_codes"].([]interface{})
	if len(reasonCodes) != 1 || !containsVPReasonCode(reasonCodes, "vp_token_invalid") {
		t.Fatalf("expected only the vp_token_invalid reason code, got %v", reasonCodes)
	}
}

// credentialSetsDCQLQuery builds a DCQL query with two Credential Queries --
// "degree_sd_jwt" (satisfiable by the wallet fixture's actual dc+sd-jwt
// credential) and "unused_ldp_vc" (an ldp_vc requirement the single-credential
// wallet fixture never presents) -- plus the given top-level credential_sets
// array (OID4VP 1.0 Section 6.2), for exercising the verifier-side
// vc.EvaluateCredentialSets wiring end to end.
func credentialSetsDCQLQuery(credentialSets []map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"credentials": []map[string]interface{}{
			{
				"id":     "degree_sd_jwt",
				"format": "dc+sd-jwt",
				"meta": map[string]interface{}{
					"vct_values": []string{testCredentialVCT},
				},
				"claims": []map[string]interface{}{
					{"path": []string{"degree"}},
				},
			},
			{
				"id":     "unused_ldp_vc",
				"format": "ldp_vc",
				"meta": map[string]interface{}{
					"type_values": [][]string{{testExpandedVerifiableCredentialType, testExpandedUniversityDegreeType}},
				},
			},
		},
		"credential_sets": credentialSets,
	}
}

// TestDirectPostPolicyAllowsCredentialSetSatisfiedByOneAlternative proves a
// required credential_sets entry succeeds when the presented credential
// satisfies at least one of its options, even though it does not satisfy
// every entry in `credentials` (the pre-credential_sets behaviour) -- the
// wallet's real dc+sd-jwt credential only ever matches "degree_sd_jwt", never
// "unused_ldp_vc".
func TestDirectPostPolicyAllowsCredentialSetSatisfiedByOneAlternative(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequestWithDCQL(t, env.Server.URL, "direct_post", credentialSetsDCQLQuery([]map[string]interface{}{
		{"options": [][]string{{"unused_ldp_vc"}, {"degree_sd_jwt"}}, "required": true},
	}))
	postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "")

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	assertPolicyAllowed(t, resultPayload)
}

// TestDirectPostPolicyDeniesUnsatisfiedRequiredCredentialSet proves a
// required credential_sets entry whose only option references a Credential
// Query the wallet never satisfies is denied with the new
// dcql_credential_set_unsatisfied reason code, even though a different,
// independently-satisfied credential_sets entry exists for the credential
// that was actually presented.
func TestDirectPostPolicyDeniesUnsatisfiedRequiredCredentialSet(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequestWithDCQL(t, env.Server.URL, "direct_post", credentialSetsDCQLQuery([]map[string]interface{}{
		{"options": [][]string{{"degree_sd_jwt"}}, "required": true},
		{"options": [][]string{{"unused_ldp_vc"}}, "required": true},
	}))
	postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "")

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	policyObj := extractVPPolicy(t, resultPayload)
	if allowed, ok := policyObj["allowed"].(bool); !ok || allowed {
		t.Fatalf("expected denied policy decision, got %v", policyObj)
	}
	reasonCodes, _ := policyObj["reason_codes"].([]interface{})
	if !containsVPReasonCode(reasonCodes, "dcql_credential_set_unsatisfied") {
		t.Fatalf("expected dcql_credential_set_unsatisfied reason code, got %v", reasonCodes)
	}
}

// TestDirectPostPolicyAllowsUnsatisfiedOptionalCredentialSet proves a
// credential_sets entry marked required:false does not block the overall
// query from succeeding even when none of its options are satisfiable.
func TestDirectPostPolicyAllowsUnsatisfiedOptionalCredentialSet(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequestWithDCQL(t, env.Server.URL, "direct_post", credentialSetsDCQLQuery([]map[string]interface{}{
		{"options": [][]string{{"degree_sd_jwt"}}, "required": true},
		{"options": [][]string{{"unused_ldp_vc"}}, "required": false},
	}))
	postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "")

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	assertPolicyAllowed(t, resultPayload)
}

// TestDirectPostPolicyAllowsDCQLAcrossSupportedFormats issues a credential in
// each format OID4VP 1.0 Appendix B defines a Presentation for, presents it
// over direct_post and over direct_post.jwt, and checks what the verifier
// established about it.
func TestDirectPostPolicyAllowsDCQLAcrossSupportedFormats(t *testing.T) {
	testCases := []struct {
		name                      string
		credentialConfigurationID string
		format                    string
		query                     map[string]interface{}
	}{
		{
			name:                      "dc-sd-jwt",
			credentialConfigurationID: "UniversityDegreeCredential",
			format:                    "dc+sd-jwt",
			query: map[string]interface{}{
				"id":     "credential_requirement",
				"format": "dc+sd-jwt",
				"meta": map[string]interface{}{
					"vct_values": []string{testCredentialVCT},
				},
				"claims": []map[string]interface{}{
					{"path": []string{"degree"}},
				},
			},
		},
		{
			name:                      "jwt-vc-json",
			credentialConfigurationID: "UniversityDegreeCredentialJWT",
			format:                    "jwt_vc_json",
			query:                     w3cDegreeQuery("credential_requirement", "jwt_vc_json"),
		},
		{
			name:                      "ldp-vc",
			credentialConfigurationID: "UniversityDegreeCredentialLDP",
			format:                    "ldp_vc",
			query:                     w3cDegreeQuery("credential_requirement", "ldp_vc"),
		},
	}

	for _, testCase := range testCases {
		for _, responseMode := range []string{"direct_post", "direct_post.jwt"} {
			testCase, responseMode := testCase, responseMode
			t.Run(testCase.name+"/"+responseMode, func(t *testing.T) {
				env := newCombinedVCServer(t)
				defer env.Server.Close()

				wallet := issueCredentialForWalletWithSelection(
					t,
					env.Server.URL,
					"alice",
					testCase.credentialConfigurationID,
					testCase.format,
				)
				createPayload := createVPRequestWithDCQL(t, env.Server.URL, responseMode, map[string]interface{}{
					"credentials": []map[string]interface{}{testCase.query},
				})
				postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "")

				resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
				assertPolicyAllowed(t, resultPayload)

				evidence, ok := extractVPResult(t, resultPayload)["credential_evidence"].(map[string]interface{})
				if !ok {
					t.Fatalf("expected credential evidence in verification result")
				}
				if got := asVPString(evidence["format"]); got != testCase.format {
					t.Fatalf("evidence format = %q, want %q", got, testCase.format)
				}
				if testCase.format == "dc+sd-jwt" {
					return
				}
				// A W3C credential is verified as held by the DID that signed
				// the presentation, and matched on its fully expanded types.
				if got, want := asVPString(evidence["subject"]), walletHolderDID(t, wallet); got != want {
					t.Fatalf("evidence subject = %q, want the holder DID %q", got, want)
				}
				// The expanded types are a set, compared without regard to order.
				expandedTypes, _ := evidence["expanded_types"].([]interface{})
				if len(expandedTypes) != 2 ||
					!containsVPReason(expandedTypes, testExpandedVerifiableCredentialType) ||
					!containsVPReason(expandedTypes, testExpandedUniversityDegreeType) {
					t.Fatalf("evidence expanded_types = %v", expandedTypes)
				}
			})
		}
	}
}

// TestDirectPostPolicyDeniesSDJWTWithoutIssuerCertificateChain presents an
// SD-JWT VC that carries no x5c. SD-JWT VC draft 11 Section 3.5: "If a
// recipient cannot validate that the public verification key corresponds the
// Issuer of the Issuer-signed JWT using a permitted Issuer Signature
// Mechanism, the SD-JWT VC MUST be rejected."
func TestDirectPostPolicyDeniesSDJWTWithoutIssuerCertificateChain(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	wallet.CredentialJWT = createSDJWTWithoutX5C(t, wallet)
	postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "")

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	assertPolicyDeniedWithCode(t, resultPayload, "credential_signature_invalid")
}

// TestDirectPostPolicyBindsSDJWTIssuerToItsCertificate presents an SD-JWT VC
// that names the deployment's own issuer in iss, signed under a certificate
// authority the verifier also trusts. The result reports iss as the Issuer only
// when the certificate names it, refuses a certificate that names someone else,
// and reports the certificate subject when the certificate names nobody.
func TestDirectPostPolicyBindsSDJWTIssuerToItsCertificate(t *testing.T) {
	const iss = "https://issuer.example/oid4vci"
	for _, tc := range []struct {
		name       string
		dnsNames   []string
		wantIssuer string
	}{
		{name: "names iss", dnsNames: []string{"issuer.example"}, wantIssuer: iss},
		{name: "names another issuer", dnsNames: []string{"other.example"}},
		{name: "names nobody", wantIssuer: "CN=Shared CA Issuer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leafKey, chainDER := createECDSACertificateChain(t, tc.dnsNames, "Shared CA Issuer")
			t.Setenv("OID4VP_SD_JWT_TRUST_ANCHOR_PEM", encodeCertificateChainPEM(chainDER[1:]))
			env := newCombinedVCServer(t)
			defer env.Server.Close()

			wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
			issuerJWT, disclosures, _ := strings.Cut(wallet.CredentialJWT, "~")
			decoded, err := crypto.DecodeTokenWithoutValidation(issuerJWT)
			if err != nil {
				t.Fatalf("decode issued credential: %v", err)
			}
			claims := jwt.MapClaims(decoded.Payload)
			claims["iss"] = iss
			delete(claims, "status")
			token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
			token.Header["typ"] = "dc+sd-jwt"
			token.Header["x5c"] = []string{base64.StdEncoding.EncodeToString(chainDER[0])}
			signed, err := token.SignedString(leafKey)
			if err != nil {
				t.Fatalf("sign credential: %v", err)
			}
			wallet.CredentialJWT = signed + "~" + disclosures

			createPayload := createVPRequest(t, env.Server.URL, "direct_post")
			postWalletResponse(t, env.Server.URL, env.KeySet, createPayload, wallet, "")
			resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
			if tc.wantIssuer == "" {
				assertPolicyDeniedWithCode(t, resultPayload, "credential_issuer_untrusted")
			} else {
				assertPolicyAllowed(t, resultPayload)
			}
			result, _ := resultPayload["result"].(map[string]interface{})
			evidence, _ := result["credential_evidence"].(map[string]interface{})
			if got, _ := evidence["issuer"].(string); got != tc.wantIssuer {
				t.Fatalf("reported issuer = %q, want %q", got, tc.wantIssuer)
			}
			fullClaims, _ := evidence["full_claims"].(map[string]interface{})
			if fullClaims["iss"] != iss {
				t.Fatalf("the iss claim must stay visible as presented, got %v", fullClaims["iss"])
			}
		})
	}
}

func TestDirectPostFlowSurvivesVerifierRestartWithPersistentState(t *testing.T) {
	dataDir := t.TempDir()
	env1 := newCombinedVCServerWithOptions(t, combinedServerOptions{
		DataDir: dataDir,
	})
	wallet := issueCredentialForWallet(t, env1.Server.URL, "alice")
	createPayload := createVPRequest(t, env1.Server.URL, "direct_post")
	env1.Server.Close()

	env2 := newCombinedVCServerWithOptions(t, combinedServerOptions{
		DataDir: dataDir,
	})
	defer env2.Server.Close()

	postWalletResponse(t, env2.Server.URL, env2.KeySet, createPayload, wallet, "")
	resultPayload := fetchVerificationResult(t, env2.Server.URL, createPayload)
	assertPolicyAllowed(t, resultPayload)
}

// TestRequestSessionFilesStayInsideTheSessionDirectory covers the two ways a
// session file could reach outside the session directory: a session id that
// is a path, and a file in the directory that is a symbolic link to a file
// elsewhere. Neither is read or written.
func TestRequestSessionFilesStayInsideTheSessionDirectory(t *testing.T) {
	base := t.TempDir()
	sessionDir := filepath.Join(base, "sessions")
	outsideDir := filepath.Join(base, "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("create outside directory: %v", err)
	}
	newPlugin := func() *Plugin {
		return &Plugin{requests: map[string]*requestSession{}, requestsByState: map[string]string{}}
	}

	verifier := newPlugin()
	if err := verifier.loadRequestSessions(sessionDir); err != nil {
		t.Fatalf("loadRequestSessions: %v", err)
	}
	for _, id := range []string{"../outside/escaped", "..", "nested/session", filepath.Join(outsideDir, "absolute")} {
		if err := verifier.persistRequestSessionLocked(&requestSession{ID: id}); err == nil {
			t.Fatalf("a session with id %q was persisted", id)
		}
	}
	if entries, err := os.ReadDir(outsideDir); err != nil || len(entries) != 0 {
		t.Fatalf("expected nothing written outside the session directory, found %v (err %v)", entries, err)
	}
	session := &requestSession{ID: "session-1", ExpiresAt: time.Now().UTC().Add(time.Minute)}
	if err := verifier.persistRequestSessionLocked(session); err != nil {
		t.Fatalf("persistRequestSessionLocked: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sessionDir, "session-1.json")); err != nil {
		t.Fatalf("expected the session file inside the session directory: %v", err)
	}

	linked, err := json.Marshal(&requestSession{ID: "linked", ExpiresAt: time.Now().UTC().Add(time.Minute)})
	if err != nil {
		t.Fatalf("marshal session: %v", err)
	}
	target := filepath.Join(outsideDir, "linked.json")
	if err := os.WriteFile(target, linked, 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(sessionDir, "linked.json")); err != nil {
		t.Skipf("symbolic links are unavailable here: %v", err)
	}
	restarted := newPlugin()
	if err := restarted.loadRequestSessions(sessionDir); err == nil {
		t.Fatalf("a session file that links outside the session directory was read")
	}
	if _, loaded := restarted.requests["linked"]; loaded {
		t.Fatalf("a session was loaded through a link that leaves the session directory")
	}
}

// TestVerifierPersistsEachRequestSessionInItsOwnFile covers the durable
// session store: a request touches only its own session file, whatever the
// number of live sessions, and an evicted session takes its file with it.
func TestVerifierPersistsEachRequestSessionInItsOwnFile(t *testing.T) {
	dataDir := t.TempDir()
	env := newCombinedVCServerWithOptions(t, combinedServerOptions{DataDir: dataDir})
	defer env.Server.Close()

	sessionFile := func(createPayload map[string]interface{}) string {
		return filepath.Join(dataDir, "vc", "oid4vp_request_sessions", asVPString(createPayload["request_id"])+".json")
	}
	first := createVPRequest(t, env.Server.URL, "direct_post")
	firstBefore, err := os.ReadFile(sessionFile(first))
	if err != nil {
		t.Fatalf("read first session file: %v", err)
	}
	firstInfoBefore, err := os.Stat(sessionFile(first))
	if err != nil {
		t.Fatalf("stat first session file: %v", err)
	}

	second := createVPRequest(t, env.Server.URL, "direct_post")
	if _, err := os.Stat(sessionFile(second)); err != nil {
		t.Fatalf("stat second session file: %v", err)
	}
	firstAfter, err := os.ReadFile(sessionFile(first))
	if err != nil {
		t.Fatalf("re-read first session file: %v", err)
	}
	firstInfoAfter, err := os.Stat(sessionFile(first))
	if err != nil {
		t.Fatalf("re-stat first session file: %v", err)
	}
	if !bytes.Equal(firstBefore, firstAfter) || !firstInfoBefore.ModTime().Equal(firstInfoAfter.ModTime()) {
		t.Fatalf("creating a second request rewrote the first session file")
	}
	if _, err := os.Stat(filepath.Join(dataDir, "vc", "oid4vp_request_sessions.json")); !os.IsNotExist(err) {
		t.Fatalf("a single file holding every session was written: %v", err)
	}

	env.vpPlugin.mu.Lock()
	env.vpPlugin.requests[asVPString(first["request_id"])].ExpiresAt = time.Now().UTC().Add(-time.Hour)
	env.vpPlugin.mu.Unlock()
	env.vpPlugin.evictExpiredSessions()
	if _, err := os.Stat(sessionFile(first)); !os.IsNotExist(err) {
		t.Fatalf("evicted session file is still present: %v", err)
	}
	if _, err := os.Stat(sessionFile(second)); err != nil {
		t.Fatalf("live session file was removed: %v", err)
	}
}

func TestDirectPostJWTRejectsInvalidEncryptedResponse(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createPayload := createVPRequest(t, env.Server.URL, "direct_post.jwt")
	formResp, err := http.PostForm(env.Server.URL+"/oid4vp/response", url.Values{
		"state":    {asVPString(createPayload["state"])},
		"response": {"invalid-jwe-response"},
	})
	if err != nil {
		t.Fatalf("post wallet response failed: %v", err)
	}
	assertVPStatus(t, formResp, http.StatusBadRequest)
	errorPayload := decodeVPJSONMap(t, formResp)
	if asVPString(errorPayload["error"]) != "invalid_request" {
		t.Fatalf("expected invalid_request error")
	}
}

func TestWalletResponseRejectsUnknownState(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	formResp, err := http.PostForm(env.Server.URL+"/oid4vp/response", url.Values{
		"state":    {"unknown-state"},
		"vp_token": {"placeholder-token"},
	})
	if err != nil {
		t.Fatalf("post wallet response failed: %v", err)
	}
	assertVPStatus(t, formResp, http.StatusBadRequest)
	errorPayload := decodeVPJSONMap(t, formResp)
	if asVPString(errorPayload["error"]) != "invalid_request" {
		t.Fatalf("expected invalid_request error")
	}
}

func TestRedirectWalletResponseRequiresExactStateEvenWithRequestID(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	formResp, err := http.PostForm(env.Server.URL+"/oid4vp/response", url.Values{
		"request_id": {asVPString(createPayload["request_id"])},
		"vp_token":   {"placeholder-token"},
	})
	if err != nil {
		t.Fatalf("post wallet response failed: %v", err)
	}
	assertVPStatus(t, formResp, http.StatusBadRequest)
	errorPayload := decodeVPJSONMap(t, formResp)
	if asVPString(errorPayload["error"]) != "invalid_request" {
		t.Fatalf("expected invalid_request error")
	}
}

func TestExternalInteropConformance(t *testing.T) {
	if strings.TrimSpace(os.Getenv("RUN_EXTERNAL_INTEROP_CONFORMANCE")) != "1" {
		t.Skip("set RUN_EXTERNAL_INTEROP_CONFORMANCE=1 to execute external interop conformance")
	}

	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("CONFORMANCE_BASE_URL")), "/")
	walletSubmitURL := strings.TrimSpace(os.Getenv("CONFORMANCE_EXTERNAL_WALLET_SUBMIT_URL"))
	if baseURL == "" || walletSubmitURL == "" {
		t.Skip("external interop requires CONFORMANCE_BASE_URL and CONFORMANCE_EXTERNAL_WALLET_SUBMIT_URL")
	}

	runExternalWalletFlow(t, baseURL, walletSubmitURL, "direct_post")
	runExternalWalletFlow(t, baseURL, walletSubmitURL, "direct_post.jwt")
}

func createVPRequest(t *testing.T, serverURL string, responseMode string) map[string]interface{} {
	t.Helper()
	// SD-JWT VC regression coverage: select the university-degree SD-JWT VC query
	// explicitly. The verifier's implicit default DCQL targets the
	// mDL mso_mdoc, so these SD-JWT tests state their format explicitly (the
	// behaviour an SD-JWT verifier always had under the old implicit default).
	return createVPRequestWithDCQL(t, serverURL, responseMode, map[string]interface{}{
		"credentials": []map[string]interface{}{
			{
				"id":     "university_degree",
				"format": "dc+sd-jwt",
				"meta": map[string]interface{}{
					"vct_values": []string{"https://protocolsoup.com/credentials/university_degree"},
				},
				"claims": []map[string]interface{}{
					{"path": []string{"degree"}},
					{"path": []string{"graduation_year"}},
				},
			},
		},
	})
}

func createVPRequestWithDCQL(
	t *testing.T,
	serverURL string,
	responseMode string,
	dcqlQuery map[string]interface{},
) map[string]interface{} {
	t.Helper()
	return createVPRequestPayload(t, serverURL, map[string]interface{}{
		"response_mode": responseMode,
		"response_uri":  serverURL + "/oid4vp/response",
		"dcql_query":    dcqlQuery,
	})
}

// requestParameters returns the parameters of the Authorization Request a
// creation response describes: the claims of its Request Object when the
// request is signed, or its authorization_request_parameters when it is not,
// with the object parameters decoded from their JSON-serialized strings
// (OID4VP 1.0 Section 5.1).
func requestParameters(t *testing.T, createPayload map[string]interface{}) map[string]interface{} {
	t.Helper()
	if requestJWT, signed := createPayload["request"].(string); signed {
		decoded, err := crypto.DecodeTokenWithoutValidation(requestJWT)
		if err != nil {
			t.Fatalf("decode request object: %v", err)
		}
		return decoded.Payload
	}
	raw, ok := createPayload["authorization_request_parameters"].(map[string]interface{})
	if !ok {
		t.Fatalf("creation response carries neither a request object nor authorization_request_parameters: %v", createPayload)
	}
	parameters := make(map[string]interface{}, len(raw))
	for name, value := range raw {
		text, ok := value.(string)
		if !ok {
			t.Fatalf("authorization request parameter %s is %T, want a string", name, value)
		}
		if name != "dcql_query" && name != "client_metadata" {
			parameters[name] = text
			continue
		}
		var object map[string]interface{}
		if err := json.Unmarshal([]byte(text), &object); err != nil {
			t.Fatalf("authorization request parameter %s is not a JSON-serialized object: %v", name, err)
		}
		parameters[name] = object
	}
	return parameters
}

// authorizationRequestURI returns the request a creation response describes as
// the URI a wallet is handed: the unsigned parameters in the query of the
// openid4vp: scheme.
func authorizationRequestURI(t *testing.T, createPayload map[string]interface{}) string {
	t.Helper()
	raw, ok := createPayload["authorization_request_parameters"].(map[string]interface{})
	if !ok {
		t.Fatalf("creation response carries no authorization_request_parameters: %v", createPayload)
	}
	query := url.Values{}
	for name, value := range raw {
		query.Set(name, asVPString(value))
	}
	return (&url.URL{Scheme: "openid4vp", Host: "authorize", RawQuery: query.Encode()}).String()
}

// createSignedVPRequest creates a request under the verifier's default Client
// Identifier Prefix, x509_hash: a signed Request Object served at a
// request_uri.
func createSignedVPRequest(t *testing.T, serverURL string, requestURIMethod string) map[string]interface{} {
	t.Helper()
	payload := map[string]interface{}{
		"response_mode": "direct_post",
		"response_uri":  serverURL + "/oid4vp/response",
		"dcql_query": map[string]interface{}{
			"credentials": []map[string]interface{}{{
				"id":     "degree",
				"format": "dc+sd-jwt",
				"meta": map[string]interface{}{
					"vct_values": []string{"https://protocolsoup.com/credentials/university_degree"},
				},
			}},
		},
	}
	if requestURIMethod != "" {
		payload["request_uri_method"] = requestURIMethod
	}
	return createVPRequestPayload(t, serverURL, payload)
}

func createVPRequestPayload(t *testing.T, serverURL string, payload map[string]interface{}) map[string]interface{} {
	t.Helper()
	createResp := postVPJSON(t, serverURL+"/oid4vp/request/create", payload)
	assertVPStatus(t, createResp, http.StatusCreated)
	createPayload := decodeVPJSONMap(t, createResp)
	if asVPString(createPayload["request_id"]) == "" {
		t.Fatalf("expected request_id")
	}
	return createPayload
}

func issueCredentialForWallet(t *testing.T, serverURL string, walletUserID string) *walletFixture {
	return issueCredentialForWalletWithSelection(t, serverURL, walletUserID, "UniversityDegreeCredential", "")
}

func issueCredentialForWalletWithSelection(
	t *testing.T,
	serverURL string,
	walletUserID string,
	credentialConfigurationID string,
	credentialFormat string,
) *walletFixture {
	t.Helper()

	credentialConfigurationID = strings.TrimSpace(credentialConfigurationID)
	if credentialConfigurationID == "" {
		credentialConfigurationID = "UniversityDegreeCredential"
	}
	credentialFormat = strings.TrimSpace(credentialFormat)
	if credentialFormat == "" {
		credentialFormat = "dc+sd-jwt"
	}

	offerRequestPayload := map[string]interface{}{
		"wallet_user_id": walletUserID,
	}
	if credentialConfigurationID != "" {
		offerRequestPayload["credential_configuration_ids"] = []string{credentialConfigurationID}
	}
	offerResp := postVPJSON(t, serverURL+"/oid4vci/offers/pre-authorized", offerRequestPayload)
	assertVPStatus(t, offerResp, http.StatusCreated)
	offerPayload := decodeVPJSONMap(t, offerResp)
	subject, _ := offerPayload["wallet_user_id"].(string)
	if subject == "" {
		t.Fatalf("offer response missing wallet_user_id")
	}

	tokenResp, err := http.PostForm(serverURL+"/oid4vci/token", url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {asVPString(offerPayload["pre_authorized_code"])},
	})
	if err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	assertVPStatus(t, tokenResp, http.StatusOK)
	tokenPayload := decodeVPJSONMap(t, tokenResp)
	accessToken := asVPString(tokenPayload["access_token"])

	walletKeySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("new wallet key set: %v", err)
	}
	// The W3C credentials are presented with a proof made by the key they
	// are bound to, so they are issued to the wallet's P-256 key. The SD-JWT
	// VC tests sign their Key Binding JWT with the wallet's RSA key.
	proofAlgorithm := "RS256"
	if credentialFormat != "dc+sd-jwt" {
		proofAlgorithm = "ES256"
	}
	proofJWT := createProofJWT(t, walletKeySet, subject, fetchVPNonce(t, serverURL, accessToken), testIssuerAudience, proofAlgorithm)
	if vc.IsW3CCredentialFormat(credentialFormat) {
		// The W3C configurations bind the credential to a DID, so the proof
		// names the wallet key with a DID URL in kid (OID4VCI 1.0 Appendix
		// F.1) in place of the jwk header.
		proofJWT = createDIDProofJWT(t, walletKeySet, fetchVPNonce(t, serverURL, accessToken), testIssuerAudience)
	}

	credentialResp := postVPJSONWithHeaders(
		t,
		serverURL+"/oid4vci/credential",
		map[string]interface{}{
			"credential_configuration_id": credentialConfigurationID,
			"proofs": map[string]interface{}{
				"jwt": []string{proofJWT},
			},
		},
		map[string]string{
			"Authorization": "Bearer " + accessToken,
		},
	)
	assertVPStatus(t, credentialResp, http.StatusOK)
	credentialPayload := decodeVPJSONMap(t, credentialResp)
	credentialJWT := firstVPCredential(credentialPayload)
	if credentialJWT == "" {
		t.Fatalf("credential response missing credential")
	}

	return &walletFixture{
		Subject:        subject,
		KeySet:         walletKeySet,
		CredentialJWT:  credentialJWT,
		Format:         credentialFormat,
		ProofAlgorithm: proofAlgorithm,
	}
}

// runExternalWalletFlow hands a request of this verifier to a wallet running
// elsewhere and reads the verifier's decision on what that wallet presented.
// The wallet presents a Credential it obtained itself and holds the key of.
func runExternalWalletFlow(
	t *testing.T,
	baseURL string,
	externalWalletSubmitURL string,
	responseMode string,
) {
	t.Helper()

	createPayload := createVPRequest(t, baseURL, responseMode)
	requestID := asVPString(createPayload["request_id"])
	if requestID == "" {
		t.Fatalf("request response missing request_id")
	}

	submitResp := postVPJSON(t, externalWalletSubmitURL, map[string]interface{}{
		"request_id":    requestID,
		"openid4vp_uri": authorizationRequestURI(t, createPayload),
	})
	if submitResp.StatusCode < http.StatusOK || submitResp.StatusCode >= http.StatusMultipleChoices {
		payload := decodeVPJSONMap(t, submitResp)
		t.Fatalf("external wallet submit expected 2xx, got %d with payload %v", submitResp.StatusCode, payload)
	}
	_ = submitResp.Body.Close()

	resultPayload := fetchVerificationResultWithTimeout(t, baseURL, createPayload, 45*time.Second)
	assertPolicyAllowed(t, resultPayload)
}

// createDIDProofJWT builds an ES256 jwt proof whose kid is the DID URL of the
// wallet's P-256 key in its did:jwk.
func createDIDProofJWT(t *testing.T, keySet *crypto.KeySet, nonce string, audience string) string {
	t.Helper()
	publicJWK, found := keySet.GetJWKByID(keySet.ECKeyID())
	if !found {
		t.Fatalf("wallet ec jwk is unavailable")
	}
	did := holderDIDOfKey(t, publicJWK)
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"aud":   audience,
		"nonce": nonce,
		"iat":   time.Now().UTC().Unix(),
	})
	token.Header["typ"] = "openid4vci-proof+jwt"
	token.Header["kid"] = vc.DefaultVerificationMethodID(did)
	signed, err := token.SignedString(keySet.ECPrivateKey())
	if err != nil {
		t.Fatalf("sign proof jwt: %v", err)
	}
	return signed
}

func createProofJWT(t *testing.T, keySet *crypto.KeySet, subject string, nonce string, audience string, algorithm string) string {
	t.Helper()
	keyID := keySet.RSAKeyID()
	var method jwt.SigningMethod = jwt.SigningMethodRS256
	var signingKey interface{} = keySet.RSAPrivateKey()
	switch algorithm {
	case "ES256":
		keyID = keySet.ECKeyID()
		method = jwt.SigningMethodES256
		signingKey = keySet.ECPrivateKey()
	case "EdDSA":
		keyID = keySet.Ed25519KeyID()
		method = jwt.SigningMethodEdDSA
		signingKey = keySet.Ed25519PrivateKey()
	}
	pubJWK, found := keySet.GetJWKByID(keyID)
	if !found {
		t.Fatalf("wallet rsa jwk is unavailable")
	}
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"aud":   audience,
		"nonce": nonce,
		"iat":   now.Unix(),
		"jti":   "proof-" + subject,
	}
	token := jwt.NewWithClaims(method, claims)
	token.Header["typ"] = "openid4vci-proof+jwt"
	token.Header["jwk"] = pubJWK
	signed, err := token.SignedString(signingKey)
	if err != nil {
		t.Fatalf("sign proof jwt: %v", err)
	}
	return signed
}

func postWalletResponse(
	t *testing.T,
	serverURL string,
	verifierKeySet *crypto.KeySet,
	createPayload map[string]interface{},
	wallet *walletFixture,
	nonceOverride string,
) {
	t.Helper()
	vpToken := createVPToken(t, createPayload, wallet, nonceOverride)
	state := asVPString(createPayload["state"])
	responseMode := asVPString(createPayload["response_mode"])
	_ = verifierKeySet

	form := url.Values{}
	if responseMode == "direct_post.jwt" {
		// OID4VP 1.0 Section 8.3.1: the HTTP form contains only `response`.
		form.Set("response", encryptDirectPostJWTResponse(t, createPayload, vpToken))
	} else {
		form.Set("state", state)
		form.Set("vp_token", vpToken)
	}
	formResp, err := http.PostForm(serverURL+"/oid4vp/response", form)
	if err != nil {
		t.Fatalf("post wallet response failed: %v", err)
	}
	assertVPStatus(t, formResp, http.StatusOK)
	body, err := io.ReadAll(formResp.Body)
	if err != nil {
		t.Fatalf("read direct_post acknowledgement: %v", err)
	}
	_ = formResp.Body.Close()
	if strings.TrimSpace(string(body)) != "{}" {
		t.Fatalf("direct_post acknowledgement body = %q, want {}", string(body))
	}
}

// The fully expanded types of the university degree credential, "after
// applying the @context to the Verifiable Credential" (OID4VP 1.0 Appendix
// B.1.1).
const (
	testExpandedVerifiableCredentialType = "https://www.w3.org/2018/credentials#VerifiableCredential"
	testExpandedUniversityDegreeType     = "https://protocolsoup.com/oid4vci/contexts/university-degree/v1#UniversityDegreeCredential"
)

// w3cDegreeQuery is a Credential Query for the university degree in a W3C
// format: type_values is an array of string arrays of fully expanded types,
// and the claims path matches on the root of the Verifiable Credential
// (OID4VP 1.0 Appendix B.1.1, B.1.2).
func w3cDegreeQuery(id string, format string) map[string]interface{} {
	return map[string]interface{}{
		"id":     id,
		"format": format,
		"meta": map[string]interface{}{
			"type_values": [][]string{{testExpandedVerifiableCredentialType, testExpandedUniversityDegreeType}},
		},
		"claims": []map[string]interface{}{
			{"path": []string{"credentialSubject", "degree"}},
		},
	}
}

func createW3CVPRequest(t *testing.T, serverURL string, responseMode string, format string) map[string]interface{} {
	t.Helper()
	return createVPRequestWithDCQL(t, serverURL, responseMode, map[string]interface{}{
		"credentials": []map[string]interface{}{w3cDegreeQuery("credential_requirement", format)},
	})
}

// withRequestValue returns a copy of a create response with one value
// replaced, for presentations built against a deliberately wrong nonce or
// audience.
func withRequestValue(createPayload map[string]interface{}, name string, value interface{}) map[string]interface{} {
	replaced := make(map[string]interface{}, len(createPayload))
	for key, existing := range createPayload {
		replaced[key] = existing
	}
	replaced[name] = value
	return replaced
}

// credentialQueryID returns the id of the Credential Query in the request
// that a credential of the given format answers: the first query of that
// format, else the first query that names no format, else the first query.
func credentialQueryID(t *testing.T, createPayload map[string]interface{}, format string) string {
	t.Helper()
	query, _ := requestParameters(t, createPayload)["dcql_query"].(map[string]interface{})
	credentials, _ := query["credentials"].([]interface{})
	firstID, formatlessID := "", ""
	for _, rawCredential := range credentials {
		credential, _ := rawCredential.(map[string]interface{})
		id, _ := credential["id"].(string)
		queryFormat, _ := credential["format"].(string)
		if queryFormat == format {
			return id
		}
		if firstID == "" {
			firstID = id
		}
		if formatlessID == "" && queryFormat == "" {
			formatlessID = id
		}
	}
	if formatlessID != "" {
		return formatlessID
	}
	if firstID == "" {
		t.Fatalf("request object carries no Credential Query")
	}
	return firstID
}

// keyedVPToken builds a vp_token as OID4VP 1.0 Section 8.1 defines it: a JSON
// object whose key is a Credential Query id and whose value is an array of
// Presentations, each "a string or object, depending on the format".
func keyedVPToken(t *testing.T, queryID string, presentations ...interface{}) string {
	t.Helper()
	encoded, err := json.Marshal(map[string][]interface{}{queryID: presentations})
	if err != nil {
		t.Fatalf("encode vp_token: %v", err)
	}
	return string(encoded)
}

// walletProofKey returns the key the wallet fixture proved possession of at
// issuance, which is the key its credential is bound to.
func walletProofKey(t *testing.T, wallet *walletFixture) (crypto.JWK, jwt.SigningMethod, interface{}) {
	t.Helper()
	keyID := wallet.KeySet.RSAKeyID()
	var method jwt.SigningMethod = jwt.SigningMethodRS256
	var signingKey interface{} = wallet.KeySet.RSAPrivateKey()
	if wallet.ProofAlgorithm == "ES256" {
		keyID = wallet.KeySet.ECKeyID()
		method = jwt.SigningMethodES256
		signingKey = wallet.KeySet.ECPrivateKey()
	}
	publicJWK, found := wallet.KeySet.GetJWKByID(keyID)
	if !found {
		t.Fatalf("wallet proof jwk is unavailable")
	}
	return publicJWK, method, signingKey
}

// holderDIDOfKey returns the DID these tests' wallets name a key in, and so
// the DID the issuer binds a W3C credential to: the did:jwk of the public
// members of the key.
func holderDIDOfKey(t *testing.T, publicJWK crypto.JWK) string {
	t.Helper()
	members := map[string]interface{}{"kty": publicJWK.Kty}
	switch publicJWK.Kty {
	case "EC":
		members["crv"], members["x"], members["y"] = publicJWK.Crv, publicJWK.X, publicJWK.Y
	case "RSA":
		members["n"], members["e"] = publicJWK.N, publicJWK.E
	default:
		t.Fatalf("proof key type %q has no did:jwk in these tests", publicJWK.Kty)
	}
	did, err := vc.DIDJWKFromJSON(members)
	if err != nil {
		t.Fatalf("derive holder did:jwk: %v", err)
	}
	return did
}

func walletHolderDID(t *testing.T, wallet *walletFixture) string {
	t.Helper()
	publicJWK, _, _ := walletProofKey(t, wallet)
	return holderDIDOfKey(t, publicJWK)
}

// buildJWTPresentation builds a jwt_vc_json Presentation: a VC Data Model 1.1
// verifiable presentation in the JWT encoding (Section 6.3.1), whose iss is
// the holder DID and whose kid is a verification method of that DID. customize
// edits the header and claims before signing; signer, when set, signs with its
// P-256 key in place of the key the credential is bound to.
func buildJWTPresentation(
	t *testing.T,
	createPayload map[string]interface{},
	wallet *walletFixture,
	signer *crypto.KeySet,
	customize func(header map[string]interface{}, claims jwt.MapClaims),
) string {
	t.Helper()
	holderDID := walletHolderDID(t, wallet)
	_, method, signingKey := walletProofKey(t, wallet)
	if signer != nil {
		method = jwt.SigningMethodES256
		signingKey = signer.ECPrivateKey()
	}
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"iss":   holderDID,
		"aud":   asVPString(createPayload["client_id"]),
		"nonce": asVPString(createPayload["nonce"]),
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
		"vp": map[string]interface{}{
			"@context":             []string{"https://www.w3.org/2018/credentials/v1"},
			"type":                 []string{"VerifiablePresentation"},
			"verifiableCredential": []string{wallet.CredentialJWT},
		},
	}
	header := map[string]interface{}{
		"typ": "JWT",
		"kid": vc.DefaultVerificationMethodID(holderDID),
	}
	if customize != nil {
		customize(header, claims)
	}
	token := jwt.NewWithClaims(method, claims)
	for name, value := range header {
		token.Header[name] = value
	}
	signed, err := token.SignedString(signingKey)
	if err != nil {
		t.Fatalf("sign jwt presentation: %v", err)
	}
	return signed
}

// createVPToken builds the vp_token a wallet returns for its credential: a
// JSON object keyed by the id of the Credential Query it answers (OID4VP 1.0
// Section 8.1), holding the Presentation in the credential's own format. A
// dc+sd-jwt is presented as an SD-JWT with a Key Binding JWT, a jwt_vc_json
// as a JWT verifiable presentation, and an ldp_vc as a verifiable
// presentation object with a Data Integrity proof.
func createVPToken(t *testing.T, createPayload map[string]interface{}, wallet *walletFixture, nonceOverride string) string {
	t.Helper()
	request := createPayload
	if strings.TrimSpace(nonceOverride) != "" {
		request = withRequestValue(createPayload, "nonce", strings.TrimSpace(nonceOverride))
	}
	queryID := credentialQueryID(t, createPayload, wallet.Format)
	switch wallet.Format {
	case "jwt_vc_json":
		return keyedVPToken(t, queryID, buildJWTPresentation(t, request, wallet, nil, nil))
	case "ldp_vc":
		holderDID := walletHolderDID(t, wallet)
		presentation := createRawLDPPresentation(t, request, wallet.KeySet, holderDID, vc.DefaultVerificationMethodID(holderDID), wallet.CredentialJWT)
		return keyedVPToken(t, queryID, json.RawMessage(presentation))
	case "dc+sd-jwt":
		return keyedVPToken(t, queryID, buildRawSDJWTKBVPToken(t, request, wallet, time.Now().UTC()))
	default:
		t.Fatalf("credential format %q has no Presentation in OID4VP 1.0 Appendix B", wallet.Format)
		return ""
	}
}

// buildRawSDJWTKBVPToken builds the SD-JWT+KB compact serialization
// ("issuer-signed-jwt~disclosure~...~kb-jwt") of the wallet's issued
// credential, with a Key Binding JWT issued at kbIssuedAt. Tests that check
// the KB-JWT rules of verifySDJWTPresentation (aud, nonce, iat, sd_hash)
// post it as it is.
func buildRawSDJWTKBVPToken(t *testing.T, createPayload map[string]interface{}, wallet *walletFixture, kbIssuedAt time.Time) string {
	t.Helper()
	envelope, err := vc.ParseSDJWTEnvelope(wallet.CredentialJWT)
	if err != nil {
		t.Fatalf("parse sd-jwt envelope: %v", err)
	}
	return buildRawSDJWTKBVPTokenFromParts(
		t,
		createPayload,
		wallet,
		kbIssuedAt,
		envelope.IssuerSignedJWT,
		envelope.Disclosures,
		nil,
	)
}

func buildRawSDJWTKBVPTokenFromParts(
	t *testing.T,
	createPayload map[string]interface{},
	wallet *walletFixture,
	kbIssuedAt time.Time,
	issuerSignedJWT string,
	disclosures []string,
	extraKBHeader map[string]interface{},
) string {
	t.Helper()
	sdJWTWithoutKB := vc.BuildSDJWTSerialization(issuerSignedJWT, disclosures, "")
	if !strings.HasSuffix(sdJWTWithoutKB, "~") {
		sdJWTWithoutKB += "~"
	}
	sdHashRaw := sha256.Sum256([]byte(sdJWTWithoutKB))

	kbClaims := jwt.MapClaims{
		"aud":     asVPString(createPayload["client_id"]),
		"nonce":   asVPString(createPayload["nonce"]),
		"iat":     kbIssuedAt.Unix(),
		"sd_hash": base64.RawURLEncoding.EncodeToString(sdHashRaw[:]),
	}
	kbToken := jwt.NewWithClaims(jwt.SigningMethodRS256, kbClaims)
	kbToken.Header["typ"] = "kb+jwt"
	kbToken.Header["kid"] = wallet.KeySet.RSAKeyID()
	for name, value := range extraKBHeader {
		kbToken.Header[name] = value
	}
	signedKB, err := kbToken.SignedString(wallet.KeySet.RSAPrivateKey())
	if err != nil {
		t.Fatalf("sign kb-jwt: %v", err)
	}
	return vc.BuildSDJWTSerialization(issuerSignedJWT, disclosures, signedKB)
}

// postVPTokenForResult posts a vp_token to the response endpoint over
// direct_post and returns the verification result the verifier stored.
func postVPTokenForResult(t *testing.T, serverURL string, createPayload map[string]interface{}, vpToken string) map[string]interface{} {
	t.Helper()
	formResp, err := http.PostForm(serverURL+"/oid4vp/response", url.Values{
		"state":    {asVPString(createPayload["state"])},
		"vp_token": {vpToken},
	})
	if err != nil {
		t.Fatalf("post wallet response failed: %v", err)
	}
	assertVPStatus(t, formResp, http.StatusOK)
	_ = formResp.Body.Close()
	return fetchVerificationResult(t, serverURL, createPayload)
}

// postRawSDJWTKBResponse posts an SD-JWT+KB as the Presentation for the
// request's dc+sd-jwt Credential Query, keyed by that query's id (OID4VP 1.0
// Section 8.1).
func postRawSDJWTKBResponse(t *testing.T, serverURL string, createPayload map[string]interface{}, sdJWTKB string) {
	t.Helper()
	formResp, err := http.PostForm(serverURL+"/oid4vp/response", url.Values{
		"state":    {asVPString(createPayload["state"])},
		"vp_token": {keyedVPToken(t, credentialQueryID(t, createPayload, "dc+sd-jwt"), sdJWTKB)},
	})
	if err != nil {
		t.Fatalf("post raw sd-jwt+kb wallet response failed: %v", err)
	}
	assertVPStatus(t, formResp, http.StatusOK)
}

// TestDirectPostPolicyAllowsFreshKBJWTIat proves an SD-JWT+KB presentation
// with a KB-JWT iat inside the freshness window is accepted.
func TestDirectPostPolicyAllowsFreshKBJWTIat(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	vpToken := buildRawSDJWTKBVPToken(t, createPayload, wallet, time.Now().UTC())
	postRawSDJWTKBResponse(t, env.Server.URL, createPayload, vpToken)

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	assertPolicyAllowed(t, resultPayload)
}

// TestDirectPostPolicyRejectsKBJWTCriticalHeader proves an otherwise valid
// KB-JWT that carries the "crit" Header Parameter is refused: RFC 7515 Section
// 4.1.11 makes a JWS invalid when a listed extension is not understood and
// supported, and the verifier supports none.
func TestDirectPostPolicyRejectsKBJWTCriticalHeader(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	envelope, err := vc.ParseSDJWTEnvelope(wallet.CredentialJWT)
	if err != nil {
		t.Fatal(err)
	}
	vpToken := buildRawSDJWTKBVPTokenFromParts(
		t,
		createPayload,
		wallet,
		time.Now().UTC(),
		envelope.IssuerSignedJWT,
		envelope.Disclosures,
		map[string]interface{}{
			"crit":                       []string{"urn:example:not-understood"},
			"urn:example:not-understood": true,
		},
	)
	postRawSDJWTKBResponse(t, env.Server.URL, createPayload, vpToken)

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	policyObj := extractVPPolicy(t, resultPayload)
	if allowed, ok := policyObj["allowed"].(bool); !ok || allowed {
		t.Fatal("expected a KB-JWT with a crit Header Parameter to be rejected")
	}
	reasonCodes, _ := policyObj["reason_codes"].([]interface{})
	if !containsVPReasonCode(reasonCodes, "kb_jwt_invalid") {
		t.Fatalf("expected kb_jwt_invalid reason code, got %v", reasonCodes)
	}
	reasons, _ := policyObj["reasons"].([]interface{})
	namesCrit := false
	for _, reason := range reasons {
		if strings.Contains(asVPString(reason), "RFC 7515 Section 4.1.11") {
			namesCrit = true
		}
	}
	if !namesCrit {
		t.Fatalf("expected the refusal to cite RFC 7515 Section 4.1.11, got %v", reasons)
	}
}

func TestDirectPostPolicyRejectsUncommittedSDJWTDisclosure(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	envelope, err := vc.ParseSDJWTEnvelope(wallet.CredentialJWT)
	if err != nil {
		t.Fatal(err)
	}
	uncommitted, err := vc.CreateSDJWTDisclosure("uncommitted", "attacker", "test-salt")
	if err != nil {
		t.Fatal(err)
	}
	disclosures := append(append([]string(nil), envelope.Disclosures...), uncommitted.Encoded)
	vpToken := buildRawSDJWTKBVPTokenFromParts(
		t,
		createPayload,
		wallet,
		time.Now().UTC(),
		envelope.IssuerSignedJWT,
		disclosures,
		nil,
	)
	postRawSDJWTKBResponse(t, env.Server.URL, createPayload, vpToken)

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	policyObj := extractVPPolicy(t, resultPayload)
	if allowed, ok := policyObj["allowed"].(bool); !ok || allowed {
		t.Fatal("expected uncommitted disclosure to be rejected")
	}
	reasonCodes, _ := policyObj["reason_codes"].([]interface{})
	if !containsVPReasonCode(reasonCodes, "disclosure_invalid") {
		t.Fatalf("expected disclosure_invalid reason code, got %v", reasonCodes)
	}
	// The credential is parsed as the dc+sd-jwt it was presented as, so its
	// refusal carries the SD-JWT error, not another format's.
	reasons, _ := policyObj["reasons"].([]interface{})
	namesSDJWTParse := false
	for _, reason := range reasons {
		text := asVPString(reason)
		if strings.Contains(text, "mdoc") {
			t.Fatalf("an SD-JWT presentation must not be refused with an mdoc error, got %v", reasons)
		}
		if strings.Contains(text, "presented dc+sd-jwt credential parse failed") {
			namesSDJWTParse = true
		}
	}
	if !namesSDJWTParse {
		t.Fatalf("expected the dc+sd-jwt parse failure, got %v", reasons)
	}
}

// TestDirectPostPolicyDeniesStaleKBJWTIat proves a KB-JWT whose iat is further
// in the past than kbJWTFreshnessSkew is rejected (SD-JWT RFC 9901 Section 7.3
// step 5.e).
func TestDirectPostPolicyDeniesStaleKBJWTIat(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	staleIat := time.Now().UTC().Add(-(kbJWTFreshnessSkew + time.Minute))
	vpToken := buildRawSDJWTKBVPToken(t, createPayload, wallet, staleIat)
	postRawSDJWTKBResponse(t, env.Server.URL, createPayload, vpToken)

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	policyObj := extractVPPolicy(t, resultPayload)
	if allowed, ok := policyObj["allowed"].(bool); !ok || allowed {
		t.Fatalf("expected denied policy decision for stale kb-jwt iat")
	}
	reasonCodes, _ := policyObj["reason_codes"].([]interface{})
	if !containsVPReasonCode(reasonCodes, "kb_jwt_invalid") {
		t.Fatalf("expected kb_jwt_invalid reason code, got %v", reasonCodes)
	}
}

// TestDirectPostPolicyDeniesFutureKBJWTIat proves a KB-JWT whose iat is
// further in the future than kbJWTFreshnessSkew is rejected symmetrically
// (clocks can run fast as well as slow).
func TestDirectPostPolicyDeniesFutureKBJWTIat(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	futureIat := time.Now().UTC().Add(kbJWTFreshnessSkew + time.Minute)
	vpToken := buildRawSDJWTKBVPToken(t, createPayload, wallet, futureIat)
	postRawSDJWTKBResponse(t, env.Server.URL, createPayload, vpToken)

	resultPayload := fetchVerificationResult(t, env.Server.URL, createPayload)
	policyObj := extractVPPolicy(t, resultPayload)
	if allowed, ok := policyObj["allowed"].(bool); !ok || allowed {
		t.Fatalf("expected denied policy decision for future kb-jwt iat")
	}
	reasonCodes, _ := policyObj["reason_codes"].([]interface{})
	if !containsVPReasonCode(reasonCodes, "kb_jwt_invalid") {
		t.Fatalf("expected kb_jwt_invalid reason code, got %v", reasonCodes)
	}
}

// TestKBJWTIatWithinFreshnessWindowBoundary exercises kbJWTIatWithinFreshnessWindow
// directly against fixed instants so the exact edges of the window (SD-JWT RFC
// 9901 §7.3 step 5.e) are asserted deterministically, without the wall-clock
// drift an HTTP round trip would introduce at an exact boundary.
func TestKBJWTIatWithinFreshnessWindowBoundary(t *testing.T) {
	now := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		issuedAt time.Time
		want     bool
	}{
		{"exactly at past boundary", now.Add(-kbJWTFreshnessSkew), true},
		{"exactly at future boundary", now.Add(kbJWTFreshnessSkew), true},
		{"one second past the boundary", now.Add(-kbJWTFreshnessSkew - time.Second), false},
		{"one second beyond the future boundary", now.Add(kbJWTFreshnessSkew + time.Second), false},
		{"iat equals now", now, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := kbJWTIatWithinFreshnessWindow(tc.issuedAt, now); got != tc.want {
				t.Fatalf("kbJWTIatWithinFreshnessWindow(%v, %v) = %v, want %v", tc.issuedAt, now, got, tc.want)
			}
		})
	}
}

func TestDirectPostJWTProvisionsECDHESForSDJWT(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createPayload := createVPRequest(t, env.Server.URL, "direct_post.jwt")
	requestID := asVPString(createPayload["request_id"])
	env.vpPlugin.mu.RLock()
	session := env.vpPlugin.requests[requestID]
	env.vpPlugin.mu.RUnlock()
	if session == nil || session.ResponseEncryptionJWK == nil {
		t.Fatal("non-HAIP direct_post.jwt must provision an ECDH-ES response-encryption key")
	}
	encValues, _ := createPayload["encrypted_response_enc_values_supported"].([]interface{})
	if len(encValues) == 0 {
		t.Fatal("expected encrypted_response_enc_values_supported on create response")
	}
}

func encryptDirectPostJWTResponse(t *testing.T, createPayload map[string]interface{}, vpToken string) string {
	t.Helper()
	clientMetadata, ok := requestParameters(t, createPayload)["client_metadata"].(map[string]interface{})
	if !ok {
		t.Fatal("request is missing client_metadata")
	}
	jwks, ok := clientMetadata["jwks"].(map[string]interface{})
	if !ok {
		t.Fatal("client_metadata missing jwks")
	}
	keys, ok := jwks["keys"].([]interface{})
	if !ok || len(keys) == 0 {
		t.Fatal("client_metadata.jwks missing response-encryption key")
	}
	encoded, err := json.Marshal(keys[0])
	if err != nil {
		t.Fatalf("marshal response-encryption jwk: %v", err)
	}
	var jwk crypto.JWK
	if err := json.Unmarshal(encoded, &jwk); err != nil {
		t.Fatalf("parse response-encryption jwk: %v", err)
	}
	encrypted, err := encryptECDHESResponse(jwk, vpToken, asVPString(createPayload["state"]), jose.A128GCM)
	if err != nil {
		t.Fatalf("encrypt direct_post.jwt response: %v", err)
	}
	return encrypted
}

func createRawLDPCredential(
	t *testing.T,
	signerKeySet *crypto.KeySet,
	signerJWK crypto.JWK,
	issuerDID string,
	verificationMethod string,
	holderDID string,
) string {
	t.Helper()
	credential, err := vc.SecureDataIntegrityDocument(
		map[string]interface{}{
			"@context":       []string{"https://www.w3.org/2018/credentials/v1", vc.UniversityDegreeContextV1},
			"id":             "urn:uuid:raw-ldp-vc",
			"type":           []string{"VerifiableCredential", "UniversityDegreeCredential"},
			"issuer":         issuerDID,
			"issuanceDate":   time.Now().UTC().Format(time.RFC3339),
			"expirationDate": time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339),
			"credentialSubject": map[string]interface{}{
				"id":         holderDID,
				"degree":     "BSc",
				"given_name": "Alice",
			},
		},
		map[string]interface{}{
			"created":            time.Now().UTC().Format(time.RFC3339),
			"proofPurpose":       "assertionMethod",
			"verificationMethod": verificationMethod,
		},
		signerJWK,
		func(data []byte) ([]byte, error) {
			return signECDSAProofBytes(signerKeySet.ECPrivateKey(), data)
		},
	)
	if err != nil {
		t.Fatalf("secure raw ldp credential: %v", err)
	}
	serialized, err := json.Marshal(credential)
	if err != nil {
		t.Fatalf("marshal raw ldp credential: %v", err)
	}
	return string(serialized)
}

// createRawLDPPresentation builds an ldp_vc Presentation: a verifiable
// presentation object whose Data Integrity proof carries the request nonce as
// challenge and the Client Identifier as domain (OID4VP 1.0 Appendix
// B.1.3.2.5). It returns the object as JSON text.
func createRawLDPPresentation(
	t *testing.T,
	createPayload map[string]interface{},
	holderKeySet *crypto.KeySet,
	holderDID string,
	holderVerificationMethod string,
	rawCredential string,
) string {
	t.Helper()
	holderJWK, found := holderKeySet.GetJWKByID(holderKeySet.ECKeyID())
	if !found {
		t.Fatalf("holder ec jwk is unavailable")
	}
	format, ok := vc.DefaultCredentialFormatRegistry().Lookup("ldp_vc")
	if !ok {
		t.Fatalf("ldp_vc format handler is unavailable")
	}
	result, err := format.BuildPresentation(vc.PresentationBuildInput{
		Credential:               rawCredential,
		Holder:                   holderDID,
		HolderPublicJWK:          holderJWK,
		HolderVerificationMethod: holderVerificationMethod,
		Audience:                 asVPString(createPayload["client_id"]),
		Nonce:                    asVPString(createPayload["nonce"]),
		ProofSigner: func(data []byte) ([]byte, error) {
			return signECDSAProofBytes(holderKeySet.ECPrivateKey(), data)
		},
	})
	if err != nil {
		t.Fatalf("build raw ldp presentation: %v", err)
	}
	return result.VPToken
}

func signECDSAProofBytes(privateKey interface{}, data []byte) ([]byte, error) {
	key, ok := privateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("expected *ecdsa.PrivateKey, got %T", privateKey)
	}
	digest := sha256.Sum256(data)
	rValue, sValue, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	componentSize := 32
	signature := make([]byte, componentSize*2)
	rBytes := rValue.Bytes()
	sBytes := sValue.Bytes()
	copy(signature[componentSize-len(rBytes):componentSize], rBytes)
	copy(signature[len(signature)-len(sBytes):], sBytes)
	return signature, nil
}

func filterCredentialDisclosures(t *testing.T, credentialJWT string, requestedClaims []string) string {
	t.Helper()
	envelope, err := vc.ParseSDJWTEnvelope(credentialJWT)
	if err != nil {
		t.Fatalf("parse sd-jwt envelope: %v", err)
	}
	if len(envelope.Disclosures) == 0 {
		t.Fatalf("expected sd-jwt disclosures in issued credential")
	}
	allow := make(map[string]struct{}, len(requestedClaims))
	for _, claim := range requestedClaims {
		normalized := strings.TrimSpace(claim)
		if normalized == "" {
			continue
		}
		allow[normalized] = struct{}{}
	}
	selected := make([]string, 0, len(envelope.Disclosures))
	for _, encodedDisclosure := range envelope.Disclosures {
		disclosure, err := vc.DecodeSDJWTDisclosure(encodedDisclosure)
		if err != nil {
			t.Fatalf("decode disclosure: %v", err)
		}
		if len(allow) == 0 {
			selected = append(selected, disclosure.Encoded)
			continue
		}
		if _, ok := allow[strings.TrimSpace(disclosure.ClaimName)]; ok {
			selected = append(selected, disclosure.Encoded)
		}
	}
	return vc.BuildSDJWTSerialization(envelope.IssuerSignedJWT, selected, envelope.KeyBindingJWT)
}

func createSDJWTWithoutX5C(t *testing.T, wallet *walletFixture) string {
	t.Helper()
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"iss": "https://example.org/other-issuer",
		"sub": wallet.Subject,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
		"jti": "other-" + wallet.Subject,
		"vct": "https://protocolsoup.com/credentials/other",
		"vc": map[string]interface{}{
			"credentialSubject": map[string]interface{}{
				"id":     wallet.Subject,
				"degree": "Other Credential",
			},
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["typ"] = "dc+sd-jwt"
	token.Header["kid"] = wallet.KeySet.RSAKeyID()
	signed, err := token.SignedString(wallet.KeySet.RSAPrivateKey())
	if err != nil {
		t.Fatalf("sign credential: %v", err)
	}
	return vc.BuildSDJWTSerialization(signed, nil, "")
}

// postVerificationResult asks the verifier for the result of the request
// createPayload describes, as the session that created it: with the
// transaction_id the verifier returned to that session, and with
// responseCode when it is not empty.
func postVerificationResult(t *testing.T, serverURL string, createPayload map[string]interface{}, responseCode string) *http.Response {
	t.Helper()
	body := map[string]interface{}{"transaction_id": asVPString(createPayload["transaction_id"])}
	if responseCode != "" {
		body["response_code"] = responseCode
	}
	return postVPJSON(t, serverURL+"/oid4vp/result", body)
}

func fetchVerificationResult(t *testing.T, serverURL string, createPayload map[string]interface{}) map[string]interface{} {
	t.Helper()
	resultResp := postVerificationResult(t, serverURL, createPayload, "")
	assertVPStatus(t, resultResp, http.StatusOK)
	resultPayload := decodeVPJSONMap(t, resultResp)
	if asVPString(resultPayload["status"]) != "completed" {
		t.Fatalf("expected completed status, got %v", resultPayload["status"])
	}
	return resultPayload
}

func fetchVerificationResultWithTimeout(t *testing.T, baseURL string, createPayload map[string]interface{}, timeout time.Duration) map[string]interface{} {
	t.Helper()
	deadline := time.Now().Add(timeout)

	for {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for completed verification result for request %s", asVPString(createPayload["request_id"]))
		}

		resultResp := postVerificationResult(t, baseURL, createPayload, "")
		assertVPStatus(t, resultResp, http.StatusOK)
		resultPayload := decodeVPJSONMap(t, resultResp)
		if asVPString(resultPayload["status"]) == "completed" {
			return resultPayload
		}
		time.Sleep(1 * time.Second)
	}
}

func assertPolicyAllowed(t *testing.T, resultPayload map[string]interface{}) {
	t.Helper()
	policyObj := extractVPPolicy(t, resultPayload)
	if allowed, ok := policyObj["allowed"].(bool); !ok || !allowed {
		t.Fatalf("expected allowed policy decision")
	}
}

func extractVPResult(t *testing.T, resultPayload map[string]interface{}) map[string]interface{} {
	t.Helper()
	resultObj, ok := resultPayload["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected result object")
	}
	return resultObj
}

func extractVPPolicy(t *testing.T, resultPayload map[string]interface{}) map[string]interface{} {
	t.Helper()
	resultObj := extractVPResult(t, resultPayload)
	policyObj, ok := resultObj["policy"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected policy object")
	}
	return policyObj
}

func newCombinedVCServer(t *testing.T) *combinedServer {
	t.Helper()
	return newCombinedVCServerWithOptions(t, combinedServerOptions{})
}

func newCombinedVCServerWithOptions(t *testing.T, options combinedServerOptions) *combinedServer {
	t.Helper()
	// The issuer persists its root certificate and the verifier reads its
	// issuer trust anchor from the same place, as a deployed issuer and
	// verifier do: under the data directory when the test names one, else
	// under SHOWCASE_MDOC_PKI_PATH. Without either the verifier trusts no
	// certificate authority and refuses every certificate-backed credential.
	if strings.TrimSpace(options.DataDir) == "" {
		t.Setenv("SHOWCASE_MDOC_PKI_PATH", t.TempDir())
	}

	keySet := options.KeySet
	if keySet == nil {
		var err error
		keySet, err = crypto.NewKeySet()
		if err != nil {
			t.Fatalf("new key set: %v", err)
		}
	}
	idp := mockidp.NewMockIdP(keySet)

	vciPlugin := oid4vci.NewPlugin()
	if err := vciPlugin.Initialize(context.Background(), plugin.PluginConfig{
		BaseURL: "http://localhost:8080",
		DataDir: strings.TrimSpace(options.DataDir),
		KeySet:  keySet,
		MockIdP: idp,
	}); err != nil {
		t.Fatalf("initialize oid4vci plugin: %v", err)
	}

	vpPlugin := NewPlugin()
	if err := vpPlugin.Initialize(context.Background(), plugin.PluginConfig{
		BaseURL: "http://localhost:8080",
		DataDir: strings.TrimSpace(options.DataDir),
		KeySet:  keySet,
		MockIdP: idp,
	}); err != nil {
		t.Fatalf("initialize oid4vp plugin: %v", err)
	}

	router := chi.NewRouter()
	router.Route("/oid4vci", func(r chi.Router) {
		vciPlugin.RegisterRoutes(r)
	})
	router.Route("/oid4vp", func(r chi.Router) {
		vpPlugin.RegisterRoutes(r)
	})
	server := httptest.NewServer(router)
	vpPlugin.baseURL = server.URL
	if err := vpPlugin.configureVerifierIdentities(); err != nil {
		t.Fatalf("reconfigure oid4vp verifier identities: %v", err)
	}
	return &combinedServer{
		Server:   server,
		KeySet:   keySet,
		vpPlugin: vpPlugin,
	}
}

func postVPJSON(t *testing.T, endpoint string, payload map[string]interface{}) *http.Response {
	t.Helper()
	return postVPJSONWithHeaders(t, endpoint, payload, nil)
}

func postVPJSONWithHeaders(t *testing.T, endpoint string, payload map[string]interface{}, headers map[string]string) *http.Response {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("execute request: %v", err)
	}
	return resp
}

func fetchVPNonce(t *testing.T, serverURL string, accessToken string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, serverURL+"/oid4vci/nonce", nil)
	if err != nil {
		t.Fatalf("build nonce request: %v", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("nonce request failed: %v", err)
	}
	assertVPStatus(t, resp, http.StatusOK)
	payload := decodeVPJSONMap(t, resp)
	cNonce := asVPString(payload["c_nonce"])
	if cNonce == "" {
		t.Fatal("nonce response missing c_nonce")
	}
	return cNonce
}

func firstVPCredential(payload map[string]interface{}) string {
	credentials, ok := payload["credentials"].([]interface{})
	if !ok || len(credentials) == 0 {
		return ""
	}
	credential, ok := credentials[0].(map[string]interface{})
	if !ok {
		return ""
	}
	return asVPString(credential["credential"])
}

func assertVPStatus(t *testing.T, resp *http.Response, status int) {
	t.Helper()
	if resp.StatusCode != status {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("expected status %d, got %d: %s", status, resp.StatusCode, strings.TrimSpace(string(body)))
	}
}

func decodeVPJSONMap(t *testing.T, resp *http.Response) map[string]interface{} {
	t.Helper()
	defer resp.Body.Close()
	var payload map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	return payload
}

// verifierIdentifier is an identifier as the verifier makes it: one path
// segment of URL-safe characters.
var verifierIdentifier = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// verifierRouteURL returns the URL of route with identifier as its last
// segment on the verifier at serverURL. An identifier that is not one segment
// of URL-safe characters fails the test, so no request is built from it.
func verifierRouteURL(t *testing.T, serverURL, route, identifier string) string {
	t.Helper()
	if !verifierIdentifier.MatchString(identifier) {
		t.Fatalf("identifier %q is not one path segment of URL-safe characters", identifier)
	}
	server, err := url.Parse(serverURL)
	if err != nil {
		t.Fatalf("parse verifier URL: %v", err)
	}
	return server.JoinPath(route, identifier).String()
}

func asVPString(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return typed
	case map[string]interface{}, []interface{}:
		serialized, err := json.Marshal(typed)
		if err != nil {
			return ""
		}
		return string(serialized)
	default:
		return fmt.Sprint(value)
	}
}

func containsVPReason(reasons []interface{}, expected string) bool {
	for _, reason := range reasons {
		if strings.EqualFold(strings.TrimSpace(asVPString(reason)), expected) {
			return true
		}
	}
	return false
}

func containsVPReasonCode(codes []interface{}, expected string) bool {
	for _, code := range codes {
		if strings.EqualFold(strings.TrimSpace(asVPString(code)), expected) {
			return true
		}
	}
	return false
}

func jwkFromVPValue(t *testing.T, raw interface{}) crypto.JWK {
	t.Helper()
	serialized, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal jwk value: %v", err)
	}
	var jwk crypto.JWK
	if err := json.Unmarshal(serialized, &jwk); err != nil {
		t.Fatalf("unmarshal jwk value: %v", err)
	}
	return jwk
}

// --- OID4VP spec compliance tests ---

func TestExpiredRequestObjectServedReturnsError(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createPayload := createSignedVPRequest(t, env.Server.URL, "")
	requestID := asVPString(createPayload["request_id"])

	// Manually expire the session
	env.vpPlugin.mu.Lock()
	if session, ok := env.vpPlugin.requests[requestID]; ok {
		session.ExpiresAt = time.Now().UTC().Add(-1 * time.Minute)
	}
	env.vpPlugin.mu.Unlock()

	getResp, err := http.Get(verifierRouteURL(t, env.Server.URL, "/oid4vp/request", requestID))
	if err != nil {
		t.Fatalf("GET request object failed: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for expired request, got %d", getResp.StatusCode)
	}

	postResp, err := http.Post(verifierRouteURL(t, env.Server.URL, "/oid4vp/request", requestID), "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatalf("POST request object failed: %v", err)
	}
	defer postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for unsupported request_uri_method=post, got %d", postResp.StatusCode)
	}
}

func TestAuthorizationRequestGETReturnsCompactJWTBody(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createPayload := createSignedVPRequest(t, env.Server.URL, "")
	requestID := asVPString(createPayload["request_id"])
	resp, err := http.Get(verifierRouteURL(t, env.Server.URL, "/oid4vp/request", requestID))
	if err != nil {
		t.Fatalf("GET request object failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/oauth-authz-req+jwt" {
		t.Fatalf("unexpected Content-Type %q", got)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read request object: %v", err)
	}
	if got, want := strings.TrimSpace(string(body)), asVPString(createPayload["request"]); got != want {
		t.Fatalf("GET body does not equal compact request JWT")
	}
}

func TestAuthorizationRequestPOSTBindsWalletNonceAndIsSafelyRepeatable(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createPayload := createSignedVPRequest(t, env.Server.URL, "post")
	requestID := asVPString(createPayload["request_id"])
	endpoint := verifierRouteURL(t, env.Server.URL, "/oid4vp/request", requestID)

	getResp, err := http.Get(endpoint)
	if err != nil {
		t.Fatalf("GET request object: %v", err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", getResp.StatusCode)
	}

	fetch := func(walletNonce string) (int, string) {
		t.Helper()
		resp, err := http.PostForm(endpoint, url.Values{"wallet_nonce": {walletNonce}})
		if err != nil {
			t.Fatalf("POST request object: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read request object: %v", err)
		}
		return resp.StatusCode, string(body)
	}
	status, first := fetch("wallet-nonce-123")
	if status != http.StatusOK {
		t.Fatalf("POST status = %d, want 200: %s", status, first)
	}
	decoded, err := crypto.DecodeTokenWithoutValidation(first)
	if err != nil {
		t.Fatalf("decode request object: %v", err)
	}
	if decoded.Payload["wallet_nonce"] != "wallet-nonce-123" {
		t.Fatalf("wallet_nonce = %v", decoded.Payload["wallet_nonce"])
	}
	status, repeated := fetch("wallet-nonce-123")
	if status != http.StatusOK || repeated != first {
		t.Fatalf("repeated fetch was not stable: status=%d", status)
	}
	status, _ = fetch("different-wallet-nonce")
	if status != http.StatusBadRequest {
		t.Fatalf("different nonce status = %d, want 400", status)
	}
}

// TestAuthorizationRequestPOSTWithoutWalletNonce covers OID4VP 1.0 Section
// 5.10, where wallet_nonce is OPTIONAL: a POST without it is served the request
// object as signed at creation, binds nothing, and leaves a later wallet free
// to bind its own nonce.
func TestAuthorizationRequestPOSTWithoutWalletNonce(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createPayload := createSignedVPRequest(t, env.Server.URL, "post")
	endpoint := env.Server.URL + "/oid4vp/request/" + asVPString(createPayload["request_id"])

	fetch := func(form url.Values) (int, string) {
		t.Helper()
		resp, err := http.PostForm(endpoint, form)
		if err != nil {
			t.Fatalf("POST request object: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read request object: %v", err)
		}
		if resp.StatusCode == http.StatusOK && resp.Header.Get("Content-Type") != "application/oauth-authz-req+jwt" {
			t.Fatalf("Content-Type = %q", resp.Header.Get("Content-Type"))
		}
		return resp.StatusCode, string(body)
	}

	status, unbound := fetch(url.Values{})
	if status != http.StatusOK {
		t.Fatalf("POST without wallet_nonce status = %d, want 200: %s", status, unbound)
	}
	decoded, err := crypto.DecodeTokenWithoutValidation(unbound)
	if err != nil {
		t.Fatalf("decode request object: %v", err)
	}
	if _, present := decoded.Payload["wallet_nonce"]; present {
		t.Fatalf("request object served without a wallet_nonce must not carry one, got %v", decoded.Payload["wallet_nonce"])
	}
	if status, again := fetch(url.Values{}); status != http.StatusOK || again != unbound {
		t.Fatalf("repeated POST without wallet_nonce was not stable: status=%d", status)
	}

	status, bound := fetch(url.Values{"wallet_nonce": {"wallet-nonce-456"}})
	if status != http.StatusOK {
		t.Fatalf("POST with wallet_nonce after an unbound retrieval status = %d, want 200: %s", status, bound)
	}
	decodedBound, err := crypto.DecodeTokenWithoutValidation(bound)
	if err != nil {
		t.Fatalf("decode bound request object: %v", err)
	}
	if decodedBound.Payload["wallet_nonce"] != "wallet-nonce-456" {
		t.Fatalf("wallet_nonce = %v, want wallet-nonce-456", decodedBound.Payload["wallet_nonce"])
	}

	if status, _ := fetch(url.Values{}); status != http.StatusBadRequest {
		t.Fatalf("POST without wallet_nonce after binding status = %d, want 400", status)
	}
}

func TestRequestObjectTypHeaderValidatedByVerifier(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	requestID := asVPString(createPayload["request_id"])

	// Tamper the stored request JWT to have a wrong typ header
	env.vpPlugin.mu.Lock()
	if session, ok := env.vpPlugin.requests[requestID]; ok {
		badClaims := jwt.MapClaims{"iss": "test", "exp": time.Now().Add(5 * time.Minute).Unix()}
		badToken := jwt.NewWithClaims(jwt.SigningMethodRS256, badClaims)
		badToken.Header["typ"] = "invalid-typ"
		badJWT, _ := badToken.SignedString(env.KeySet.RSAPrivateKey())
		session.RequestJWT = badJWT
	}
	env.vpPlugin.mu.Unlock()

	resp, err := http.Get(verifierRouteURL(t, env.Server.URL, "/oid4vp/request", requestID))
	if err != nil {
		t.Fatalf("GET request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid typ, got %d", resp.StatusCode)
	}
}

func TestRedirectURIPrefixResponseURIMustMatchClientID(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	resp := postVPJSON(t, env.Server.URL+"/oid4vp/request/create", map[string]interface{}{
		"client_id":     "redirect_uri:" + env.Server.URL + "/oid4vp/response",
		"response_mode": "direct_post",
		"response_uri":  "https://evil.example/response",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched response_uri, got %d", resp.StatusCode)
	}
	payload := decodeVPJSONMap(t, resp)
	if asVPString(payload["error"]) != "invalid_client" {
		t.Fatalf("expected invalid_client error, got %q", asVPString(payload["error"]))
	}
}

// TestDefaultClientIdentifierPrefixIsX509Hash covers the request the verifier
// creates when it is asked for no Client Identifier Prefix. HAIP 1.0 Section 5:
// "For signed requests, the Verifier MUST use, and the Wallet MUST accept the
// Client Identifier Prefix x509_hash as defined in Section 5.9.3 of
// [OIDF.OID4VP]." The default holds in every response mode, with and without
// the HAIP profile.
func TestDefaultClientIdentifierPrefixIsX509Hash(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	for _, responseMode := range []string{"direct_post", "direct_post.jwt", "dc_api.jwt"} {
		t.Run(responseMode, func(t *testing.T) {
			created := createVPRequestPayload(t, env.Server.URL, map[string]interface{}{"response_mode": responseMode})
			if _, present := created["authorization_request_parameters"]; present {
				t.Fatal("the default request is signed, so the creation response must not carry authorization_request_parameters")
			}
			requestJWT := asVPString(created["request"])
			decoded, err := crypto.DecodeTokenWithoutValidation(requestJWT)
			if err != nil {
				t.Fatalf("decode request object: %v", err)
			}
			certificates, err := crypto.ParseX5CCertificateChain(decoded.Header["x5c"])
			if err != nil {
				t.Fatalf("parse x5c: %v", err)
			}
			digest := sha256.Sum256(certificates[0].Raw)
			want := "x509_hash:" + base64.RawURLEncoding.EncodeToString(digest[:])
			if got := asVPString(created["client_id"]); got != want || asVPString(decoded.Payload["client_id"]) != want {
				t.Fatalf("client_id = %q (request object %v), want the leaf certificate hash %q", got, decoded.Payload["client_id"], want)
			}
			for _, certificate := range certificates {
				if certificate.IsCA {
					t.Fatal("x5c carries the trust anchor certificate")
				}
			}
			if verified, err := crypto.VerifySignatureWithKey(requestJWT, certificates[0].PublicKey); err != nil || !verified {
				t.Fatalf("request object signature with the leaf key: verified=%t err=%v", verified, err)
			}
		})
	}
}

// TestRequestSignerForAnIPAddressHost covers a verifier whose base URL holds
// an IP address. OID4VP 1.0 Section 5.9.3 says the x509_san_dns Client
// Identifier "MUST be a DNS name", so that prefix is not offered; x509_hash
// names the certificate by its hash and stays available.
// TestRequestSignerCAIsPublished covers the verifier's own trust anchor
// distribution: the certificate it serves is the one that anchors the x5c
// chain of a default request, and the request does not carry it.
func TestRequestSignerCAIsPublished(t *testing.T) {
	for _, envName := range []string{x509SANDNSClientIDEnv, x509SANDNSCertificateChainPEMEnv, x509SANDNSPrivateKeyPEMEnv} {
		t.Setenv(envName, "")
	}
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	response, err := http.Get(env.Server.URL + "/oid4vp/request-signer-ca.cer")
	if err != nil {
		t.Fatalf("GET request-signer-ca.cer: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read request-signer-ca.cer: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.StatusCode, body)
	}
	if contentType := response.Header.Get("Content-Type"); contentType != "application/pkix-cert" {
		t.Fatalf("Content-Type = %q, want application/pkix-cert", contentType)
	}
	// x509.ParseCertificate refuses trailing data, so this also asserts that
	// the body is exactly one DER certificate (RFC 2585 Section 3).
	anchor, err := x509.ParseCertificate(body)
	if err != nil {
		t.Fatalf("the body is not one DER certificate: %v", err)
	}
	if !anchor.IsCA || anchor.CheckSignatureFrom(anchor) != nil {
		t.Fatal("the published certificate must be a self-signed CA certificate")
	}

	createPayload := createVPRequestPayload(t, env.Server.URL, map[string]interface{}{
		"response_mode": "direct_post",
	})
	if clientID := asVPString(createPayload["client_id"]); !strings.HasPrefix(clientID, "x509_hash:") {
		t.Fatalf("client_id = %q, want the default x509_hash Client Identifier", clientID)
	}
	decodedRequest, err := crypto.DecodeTokenWithoutValidation(asVPString(createPayload["request"]))
	if err != nil {
		t.Fatalf("DecodeTokenWithoutValidation(request): %v", err)
	}
	chain, err := crypto.ParseX5CCertificateChain(decodedRequest.Header["x5c"])
	if err != nil {
		t.Fatalf("ParseX5CCertificateChain: %v", err)
	}
	for _, certificate := range chain {
		if certificate.Equal(anchor) {
			t.Fatal("x5c must not carry the trust anchor")
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(anchor)
	if _, err := crypto.ValidateCertificateChainAgainstRoots(chain, roots, time.Now().UTC()); err != nil {
		t.Fatalf("the x5c chain does not validate to the published certificate: %v", err)
	}
}

// TestRequestSignerCAIsAbsentWithoutATrustAnchor covers a configured chain
// that ends below its root: the verifier has no trust anchor to publish, and
// says so instead of serving a certificate that anchors nothing.
func TestRequestSignerCAIsAbsentWithoutATrustAnchor(t *testing.T) {
	verifierKey, certificateChain := createECDSACertificateChain(t, []string{"verifier.example"}, "Verifier Certificate")
	t.Setenv(x509SANDNSClientIDEnv, "x509_san_dns:verifier.example")
	t.Setenv(x509SANDNSCertificateChainPEMEnv, encodeCertificateChainPEM(certificateChain[:1]))
	t.Setenv(x509SANDNSPrivateKeyPEMEnv, encodeECDSAPrivateKeyPEM(t, verifierKey))

	env := newCombinedVCServer(t)
	defer env.Server.Close()

	response, err := http.Get(env.Server.URL + "/oid4vp/request-signer-ca.cer")
	if err != nil {
		t.Fatalf("GET request-signer-ca.cer: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", response.StatusCode)
	}
	var errorBody map[string]string
	if err := json.NewDecoder(response.Body).Decode(&errorBody); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if errorBody["error"] != "not_found" {
		t.Fatalf("error = %q, want not_found", errorBody["error"])
	}

	createPayload := createVPRequestPayload(t, env.Server.URL, map[string]interface{}{
		"client_id_prefix": "x509_san_dns",
		"response_mode":    "direct_post",
		"response_uri":     "https://verifier.example/oid4vp/response",
	})
	decodedRequest, err := crypto.DecodeTokenWithoutValidation(asVPString(createPayload["request"]))
	if err != nil {
		t.Fatalf("DecodeTokenWithoutValidation(request): %v", err)
	}
	chain, err := crypto.ParseX5CCertificateChain(decodedRequest.Header["x5c"])
	if err != nil {
		t.Fatalf("ParseX5CCertificateChain: %v", err)
	}
	if len(chain) != 1 {
		t.Fatalf("x5c holds %d certificates, want the leaf", len(chain))
	}
}

// TestX509ChainEventDataNamesTheTrustAnchor covers what the request-created
// Looking Glass event says about the signer's chain: where the trust anchor
// that x5c leaves out is published.
func TestX509ChainEventDataNamesTheTrustAnchor(t *testing.T) {
	for _, envName := range []string{x509SANDNSClientIDEnv, x509SANDNSCertificateChainPEMEnv, x509SANDNSPrivateKeyPEMEnv} {
		t.Setenv(envName, "")
	}
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("new key set: %v", err)
	}
	p := NewPlugin()
	p.baseURL = "https://verifier.example"
	p.keySet = keySet
	p.dataDir = t.TempDir()
	if err := p.configureVerifierIdentities(); err != nil {
		t.Fatalf("configureVerifierIdentities: %v", err)
	}
	want := "https://verifier.example/oid4vp/request-signer-ca.cer"
	if got := p.describeX509Chain()["trust_anchor_uri"]; got != want {
		t.Fatalf("trust_anchor_uri = %v, want %q", got, want)
	}
}

func TestRequestSignerForAnIPAddressHost(t *testing.T) {
	for _, envName := range []string{x509SANDNSClientIDEnv, x509SANDNSCertificateChainPEMEnv, x509SANDNSPrivateKeyPEMEnv} {
		t.Setenv(envName, "")
	}
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("new key set: %v", err)
	}
	p := NewPlugin()
	p.baseURL = "http://192.0.2.10:8080"
	p.keySet = keySet
	p.dataDir = t.TempDir()
	if err := p.configureVerifierIdentities(); err != nil {
		t.Fatalf("configureVerifierIdentities: %v", err)
	}
	if _, ok := p.supportedClientIDPrefixes[ClientIDPrefixX509SANDNS]; ok {
		t.Fatal("x509_san_dns must not be offered for an IP address host")
	}
	if _, ok := p.supportedClientIDPrefixes[ClientIDPrefixX509Hash]; !ok {
		t.Fatal("x509_hash must be available for an IP address host")
	}
	clientID := p.defaultClientIDForPrefix(ClientIDPrefixX509Hash, "")
	if !strings.HasPrefix(clientID, "x509_hash:") {
		t.Fatalf("client_id = %q, want an x509_hash Client Identifier", clientID)
	}
	if err := p.configureVerifierIdentities(); err != nil {
		t.Fatalf("configureVerifierIdentities after a restart: %v", err)
	}
	if again := p.defaultClientIDForPrefix(ClientIDPrefixX509Hash, ""); again != clientID {
		t.Fatalf("client_id after a restart = %q, want %q", again, clientID)
	}
}

// TestRedirectURIPrefixRequestIsNotSigned covers OID4VP 1.0 Section 5.9.3:
// "Requests using the redirect_uri Client Identifier Prefix cannot be signed
// because there is no method for the Wallet to obtain a trusted key for
// verification." The verifier answers request creation with the Authorization
// Request parameters and creates no Request Object and no request_uri.
func TestRedirectURIPrefixRequestIsNotSigned(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	for _, responseMode := range []string{"direct_post", "direct_post.jwt"} {
		t.Run(responseMode, func(t *testing.T) {
			engine := lookingglass.NewEngine()
			env.vpPlugin.lookingGlass = engine
			defer func() { env.vpPlugin.lookingGlass = nil }()
			session, _, err := engine.CreateSession("oid4vp", "oid4vp-direct-post")
			if err != nil {
				t.Fatalf("create Looking Glass session: %v", err)
			}
			resp := postVPJSONWithHeaders(t, env.Server.URL+"/oid4vp/request/create", map[string]interface{}{
				"client_id_prefix": "redirect_uri",
				"response_mode":    responseMode,
				"response_uri":     env.Server.URL + "/oid4vp/response",
			}, map[string]string{"X-Looking-Glass-Session": session.ID})
			assertVPStatus(t, resp, http.StatusCreated)
			created := decodeVPJSONMap(t, resp)

			for _, member := range []string{"request", "request_uri", "request_uri_method"} {
				if _, present := created[member]; present {
					t.Fatalf("a redirect_uri request is not signed, so the creation response must not carry %s", member)
				}
			}
			clientID := asVPString(created["client_id"])
			if want := "redirect_uri:" + env.Server.URL + "/oid4vp/response"; clientID != want {
				t.Fatalf("client_id = %q, want %q", clientID, want)
			}
			raw, ok := created["authorization_request_parameters"].(map[string]interface{})
			if !ok {
				t.Fatalf("creation response carries no authorization_request_parameters: %v", created)
			}
			// Section 5.1: "parameters containing objects are transferred as
			// JSON-serialized strings", so every parameter value is a string.
			for name, value := range raw {
				if _, isString := value.(string); !isString {
					t.Fatalf("parameter %s is %T, want a string", name, value)
				}
			}
			want := map[string]string{
				"response_type": "vp_token",
				"client_id":     clientID,
				"response_mode": responseMode,
				"response_uri":  env.Server.URL + "/oid4vp/response",
				"nonce":         asVPString(created["nonce"]),
				"state":         asVPString(created["state"]),
			}
			for name, value := range want {
				if value == "" || asVPString(raw[name]) != value {
					t.Fatalf("parameter %s = %q, want %q", name, asVPString(raw[name]), value)
				}
			}
			// Request Object claims and request_uri_method have no place in an
			// unsigned request. Section 5.1: "request_uri_method parameter
			// MUST NOT be present if a request_uri parameter is not present."
			for _, name := range []string{"iss", "aud", "iat", "exp", "jti", "request", "request_uri", "request_uri_method", "redirect_uri"} {
				if _, present := raw[name]; present {
					t.Fatalf("an unsigned redirect_uri request must not carry %s", name)
				}
			}
			parameters := requestParameters(t, created)
			query, _ := parameters["dcql_query"].(map[string]interface{})
			if credentials, _ := query["credentials"].([]interface{}); len(credentials) == 0 {
				t.Fatalf("dcql_query carries no Credential Query: %v", parameters["dcql_query"])
			}
			// Section 5.9.3: "All Verifier metadata parameters MUST be passed
			// using the client_metadata parameter defined in Section 5.1."
			clientMetadata, _ := parameters["client_metadata"].(map[string]interface{})
			if _, present := clientMetadata["vp_formats_supported"]; !present {
				t.Fatalf("client_metadata carries no vp_formats_supported: %v", clientMetadata)
			}
			_, hasEncryptionKey := clientMetadata["jwks"]
			if wantKey := responseMode == "direct_post.jwt"; hasEncryptionKey != wantKey {
				t.Fatalf("client_metadata jwks present = %t, want %t for %s", hasEncryptionKey, wantKey, responseMode)
			}

			// No Request Object exists, so nothing is served for the request.
			endpoint := env.Server.URL + "/oid4vp/request/" + asVPString(created["request_id"])
			getResp, err := http.Get(endpoint)
			if err != nil {
				t.Fatalf("GET %s: %v", endpoint, err)
			}
			_ = getResp.Body.Close()
			postResp, err := http.PostForm(endpoint, url.Values{})
			if err != nil {
				t.Fatalf("POST %s: %v", endpoint, err)
			}
			_ = postResp.Body.Close()
			if getResp.StatusCode != http.StatusNotFound || postResp.StatusCode != http.StatusNotFound {
				t.Fatalf("request object retrieval answered GET %d and POST %d, want 404 for both", getResp.StatusCode, postResp.StatusCode)
			}

			recorded, _ := engine.GetSession(session.ID)
			var event *lookingglass.Event
			for index := range recorded.Events {
				if recorded.Events[index].Title == "OID4VP Authorization Request Created" {
					event = &recorded.Events[index]
				}
			}
			if event == nil {
				t.Fatalf("no request-created event among %d events", len(recorded.Events))
			}
			if signed, _ := event.Data["request_signed"].(bool); signed {
				t.Fatal("request-created event reports a redirect_uri request as signed")
			}
			if _, shown := event.Data["authorization_request_parameters"]; !shown {
				t.Fatal("request-created event does not show the Authorization Request parameters")
			}
			for _, reference := range []string{"OpenID4VP 1.0 Section 5.9.3", "OpenID4VP 1.0 Section 5.1"} {
				referenced := false
				for _, annotation := range event.Annotations {
					if annotation.Reference == reference {
						referenced = true
					}
				}
				if !referenced {
					t.Fatalf("request-created event carries no %s annotation: %+v", reference, event.Annotations)
				}
			}
		})
	}
}

// TestRedirectURIPrefixRefusesRequestURIMethod covers OID4VP 1.0 Section 5.1:
// "request_uri_method parameter MUST NOT be present if a request_uri parameter
// is not present." A redirect_uri request has no request_uri, so the verifier
// refuses to create one with a request_uri_method.
func TestRedirectURIPrefixRefusesRequestURIMethod(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	for _, method := range []string{"get", "post"} {
		resp := postVPJSON(t, env.Server.URL+"/oid4vp/request/create", map[string]interface{}{
			"client_id_prefix":   "redirect_uri",
			"response_mode":      "direct_post",
			"response_uri":       env.Server.URL + "/oid4vp/response",
			"request_uri_method": method,
		})
		assertVPStatus(t, resp, http.StatusBadRequest)
		refusal := decodeVPJSONMap(t, resp)
		if got := asVPString(refusal["error"]); got != "invalid_request" {
			t.Fatalf("request_uri_method=%s: error = %q, want invalid_request", method, got)
		}
		if got := asVPString(refusal["error_description"]); !strings.Contains(got, "request_uri_method must not be present") {
			t.Fatalf("request_uri_method=%s: error_description = %q", method, got)
		}
	}

	signed := createSignedVPRequest(t, env.Server.URL, "post")
	requestURI, _ := signed["request_uri"].(string)
	if got, _ := signed["request_uri_method"].(string); got != "post" || requestURI == "" {
		t.Fatalf("a signed request keeps request_uri and request_uri_method, got %q and %q", requestURI, got)
	}
}

func TestAuthorizationRequestCarriesClientMetadataWithVPFormats(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	for name, createPayload := range map[string]map[string]interface{}{
		"unsigned redirect_uri request": createVPRequest(t, env.Server.URL, "direct_post"),
		"signed request object":         createSignedVPRequest(t, env.Server.URL, ""),
	} {
		t.Run(name, func(t *testing.T) {
			assertClientMetadataVPFormats(t, requestParameters(t, createPayload))
		})
	}
}

func assertClientMetadataVPFormats(t *testing.T, parameters map[string]interface{}) {
	t.Helper()
	clientMetadata, ok := parameters["client_metadata"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected client_metadata in the request")
	}
	vpFormats, ok := clientMetadata["vp_formats_supported"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected vp_formats_supported in client_metadata")
	}
	for _, format := range []string{"dc+sd-jwt", "jwt_vc_json", "ldp_vc"} {
		if _, ok := vpFormats[format]; !ok {
			t.Fatalf("expected %q in vp_formats_supported", format)
		}
	}
	// OID4VP 1.0 Appendix B defines each format's metadata parameters; the
	// draft *_supported names are not among them.
	for format, field := range map[string]string{"jwt_vc_json": "alg_values", "ldp_vc": "proof_type_values"} {
		entry, ok := vpFormats[format].(map[string]interface{})
		if !ok {
			t.Fatalf("expected %q metadata object", format)
		}
		if values, ok := entry[field].([]interface{}); !ok || len(values) == 0 {
			t.Fatalf("%s.%s must be a non-empty array, got %v", format, field, entry[field])
		}
		for name := range entry {
			if name != field {
				t.Fatalf("%s carries %q, which OID4VP 1.0 Appendix B does not define", format, name)
			}
		}
	}
	// OID4VP 1.0 Appendix B defines jwt_vc_json and ldp_vc for W3C credentials
	// and no jwt_vc_json-ld Credential Format Identifier.
	if entry, present := vpFormats["jwt_vc_json-ld"]; present {
		t.Fatalf("vp_formats_supported lists jwt_vc_json-ld, which OID4VP 1.0 Appendix B does not define: %v", entry)
	}
	// Appendix B.1.3.2.3: "If present, the proof type parameter ... MUST match
	// one of the array values", so the list names every proof type the
	// verifier accepts.
	ldpMetadata, _ := vpFormats["ldp_vc"].(map[string]interface{})
	proofTypes, _ := ldpMetadata["proof_type_values"].([]interface{})
	if len(proofTypes) != 2 || proofTypes[0] != "DataIntegrityProof" || proofTypes[1] != "Ed25519Signature2020" {
		t.Fatalf("ldp_vc proof_type_values = %v, want DataIntegrityProof and Ed25519Signature2020", proofTypes)
	}
	mdocMetadata, ok := vpFormats["mso_mdoc"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected mso_mdoc metadata")
	}
	for _, field := range []string{"issuerauth_alg_values", "deviceauth_alg_values"} {
		values, ok := mdocMetadata[field].([]interface{})
		if !ok || len(values) != 1 || values[0] != float64(-7) {
			t.Fatalf("%s must contain numeric COSE ES256 identifier -7, got %v", field, mdocMetadata[field])
		}
	}
}

func TestSessionExpiryPruningEvictsOldSessions(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	createPayload := createVPRequest(t, env.Server.URL, "direct_post")
	requestID := asVPString(createPayload["request_id"])

	env.vpPlugin.mu.Lock()
	if session, ok := env.vpPlugin.requests[requestID]; ok {
		session.ExpiresAt = time.Now().UTC().Add(-30 * time.Minute)
	}
	env.vpPlugin.mu.Unlock()

	env.vpPlugin.evictExpiredSessions()

	env.vpPlugin.mu.RLock()
	_, exists := env.vpPlugin.requests[requestID]
	env.vpPlugin.mu.RUnlock()
	if exists {
		t.Fatalf("expected expired session to be evicted")
	}
}

func TestSDJWTIssuerRequiresTrustedLeafOnlyX5C(t *testing.T) {
	leafKey, chainDER := createECDSACertificateChain(t, []string{"issuer.example"}, "External VC Issuer")
	root, err := x509.ParseCertificate(chainDER[1])
	if err != nil {
		t.Fatalf("ParseCertificate(root): %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	verifier := &Plugin{sdJWTIssuerTrustAnchors: roots}

	build := func(x5c [][]byte) string {
		t.Helper()
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": "https://issuer.example",
			"sub": "wallet-subject",
			"iat": time.Now().Unix(),
			"exp": time.Now().Add(time.Hour).Unix(),
			"vct": "urn:example:credential",
		})
		encoded := make([]string, 0, len(x5c))
		for _, certificate := range x5c {
			encoded = append(encoded, base64.StdEncoding.EncodeToString(certificate))
		}
		token.Header["typ"] = "dc+sd-jwt"
		token.Header["x5c"] = encoded
		signed, err := token.SignedString(leafKey)
		if err != nil {
			t.Fatalf("SignedString: %v", err)
		}
		return signed + "~"
	}

	issuerJWK, issuer, err := verifier.sdJWTIssuer(build(chainDER[:1]))
	if err != nil {
		t.Fatalf("sdJWTIssuer: %v", err)
	}
	if issuer != "https://issuer.example" {
		t.Fatalf("issuer = %q, want the iss the certificate names", issuer)
	}
	publicKey, err := issuerJWK.ToPublicKey()
	if err != nil {
		t.Fatalf("ToPublicKey: %v", err)
	}
	valid, err := crypto.VerifySignatureWithKey(strings.TrimSuffix(build(chainDER[:1]), "~"), publicKey)
	if err != nil || !valid {
		t.Fatalf("issuer key did not verify credential: valid=%v err=%v", valid, err)
	}
	if _, _, err := verifier.sdJWTIssuer(build(chainDER)); err == nil ||
		!strings.Contains(err.Error(), "exclude the trust anchor") {
		t.Fatalf("root-inclusive x5c error = %v", err)
	}

	// The same credential under a root this verifier was not given.
	_, otherChainDER := createECDSACertificateChain(t, []string{"other.example"}, "Another CA")
	otherRoot, err := x509.ParseCertificate(otherChainDER[1])
	if err != nil {
		t.Fatalf("ParseCertificate(other root): %v", err)
	}
	otherRoots := x509.NewCertPool()
	otherRoots.AddCert(otherRoot)
	if _, _, err := (&Plugin{sdJWTIssuerTrustAnchors: otherRoots}).sdJWTIssuer(build(chainDER[:1])); err == nil ||
		!strings.Contains(err.Error(), "issuer x5c chain is untrusted") {
		t.Fatalf("unconfigured root error = %v", err)
	}

	// A verifier with no trust anchor accepts no SD-JWT VC issuer.
	if _, _, err := (&Plugin{}).sdJWTIssuer(build(chainDER[:1])); err == nil ||
		!strings.Contains(err.Error(), "no SD-JWT VC issuer trust anchor is configured") {
		t.Fatalf("missing trust anchor error = %v", err)
	}
}

// TestTrustedW3CIssuerKeysHoldARetiredKeyForItsRetentionPeriod covers a
// credential the trusted issuer signed before it rotated its keys. The key set
// holds a retired key for the longest lifetime of anything it signs, which is
// no shorter than the credential's own validity, so the credential verifies
// for as long as it can be valid. Once the period has ended the key is not a
// key of the trusted issuer any more, across a reload of the key store.
func TestTrustedW3CIssuerKeysHoldARetiredKeyForItsRetentionPeriod(t *testing.T) {
	const issuer = "https://issuer.example/oid4vci"
	retention, _ := crypto.RetiredKeyRetention()
	if retention <= 0 {
		t.Fatal("no lifetime is declared for anything the key set signs")
	}

	dir := t.TempDir()
	keySet, err := crypto.LoadOrCreateKeySet(dir)
	if err != nil {
		t.Fatalf("load key set: %v", err)
	}
	signingJWK, found := keySet.GetJWKByID(keySet.ECKeyID())
	if !found {
		t.Fatal("issuer ec jwk is unavailable")
	}
	signingDID, err := vc.DIDJWKFromJSON(signingJWK)
	if err != nil {
		t.Fatalf("derive did:jwk: %v", err)
	}
	if err := keySet.Rotate(); err != nil {
		t.Fatalf("rotate: %v", err)
	}

	// reload loads the key store as a restart finds it when the rotation was
	// ago ago.
	reload := func(ago time.Duration) *Plugin {
		t.Helper()
		return &Plugin{keySet: keystoretest.ReloadWithKeysRetired(t, dir, ago), trustedW3CIssuerID: issuer}
	}
	trusts := func(verifier *Plugin) (byDID, byIssuer bool) {
		t.Helper()
		keys, err := verifier.trustedW3CIssuerKeys(&vc.ParsedCredential{Issuer: signingDID})
		byDID = err == nil && len(keys) == 1 && keys[0].Kid == signingJWK.Kid
		keys, err = verifier.trustedW3CIssuerKeys(&vc.ParsedCredential{Issuer: issuer})
		if err != nil {
			t.Fatalf("trusted issuer: %v", err)
		}
		for _, key := range keys {
			byIssuer = byIssuer || key.Kid == signingJWK.Kid
		}
		return byDID, byIssuer
	}

	if byDID, byIssuer := trusts(&Plugin{keySet: keySet, trustedW3CIssuerID: issuer}); !byDID || !byIssuer {
		t.Fatalf("after the rotation: retired key trusted by did:jwk = %v, by issuer = %v, want both", byDID, byIssuer)
	}
	if byDID, byIssuer := trusts(reload(retention - time.Minute)); !byDID || !byIssuer {
		t.Fatalf("a minute before the period ends: retired key trusted by did:jwk = %v, by issuer = %v, want both", byDID, byIssuer)
	}
	if byDID, byIssuer := trusts(reload(retention + time.Second)); byDID || byIssuer {
		t.Fatalf("after the period: retired key trusted by did:jwk = %v, by issuer = %v, want neither", byDID, byIssuer)
	}
}

// TestTrustedW3CIssuerKeys covers the one issuer the verifier trusts for
// jwt_vc_json, jwt_vc_json-ld and ldp_vc: the Credential Issuer of this
// deployment, by the keys it publishes.
func TestTrustedW3CIssuerKeys(t *testing.T) {
	keySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("new key set: %v", err)
	}
	verifier := &Plugin{keySet: keySet, trustedW3CIssuerID: "https://issuer.example/oid4vci"}

	keys, err := verifier.trustedW3CIssuerKeys(&vc.ParsedCredential{Issuer: "https://issuer.example/oid4vci"})
	if err != nil {
		t.Fatalf("trusted issuer: %v", err)
	}
	if len(keys) != len(keySet.PublicJWKS().Keys) {
		t.Fatalf("trusted issuer keys = %d, want the published key set (%d)", len(keys), len(keySet.PublicJWKS().Keys))
	}

	if _, err := verifier.trustedW3CIssuerKeys(&vc.ParsedCredential{Issuer: "https://other.example/oid4vci"}); err == nil {
		t.Fatal("a credential from another issuer was given verification keys")
	}
	if _, err := verifier.trustedW3CIssuerKeys(&vc.ParsedCredential{}); err == nil {
		t.Fatal("a credential that names no issuer was given verification keys")
	}

	trustedJWK, found := keySet.GetJWKByID(keySet.ECKeyID())
	if !found {
		t.Fatal("issuer ec jwk is unavailable")
	}
	trustedDID, err := vc.DIDJWKFromJSON(trustedJWK)
	if err != nil {
		t.Fatalf("derive did:jwk: %v", err)
	}
	keys, err = verifier.trustedW3CIssuerKeys(&vc.ParsedCredential{Issuer: trustedDID})
	if err != nil || len(keys) != 1 || keys[0].Kid != trustedJWK.Kid {
		t.Fatalf("did:jwk of a trusted key: keys=%v err=%v", keys, err)
	}

	otherKeySet, err := crypto.NewKeySet()
	if err != nil {
		t.Fatalf("new key set: %v", err)
	}
	otherJWK, _ := otherKeySet.GetJWKByID(otherKeySet.ECKeyID())
	otherDID, err := vc.DIDJWKFromJSON(otherJWK)
	if err != nil {
		t.Fatalf("derive did:jwk: %v", err)
	}
	if _, err := verifier.trustedW3CIssuerKeys(&vc.ParsedCredential{Issuer: otherDID}); err == nil {
		t.Fatal("a did:jwk outside the trusted key set was given verification keys")
	}

	// An mso_mdoc is never accepted through the Verifiable Presentation path.
	_, _, err = verifier.trustedIssuerKeys(credentialFormatMsoMdoc, "", &vc.ParsedCredential{})
	if policyErr, ok := asVerifierPolicyError(err); !ok || policyErr.Code != "credential_format_mismatch" {
		t.Fatalf("mso_mdoc in a Verifiable Presentation: %v", err)
	}
}

func createECDSACertificateChain(t *testing.T, dnsNames []string, commonName string) (*ecdsa.PrivateKey, [][]byte) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	now := time.Now().UTC()
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName + " Root CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caCertificateDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate(ca): %v", err)
	}
	caCertificate, err := x509.ParseCertificate(caCertificateDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate(ca): %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: commonName},
		DNSNames:              dnsNames,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafCertificateDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCertificate, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate(leaf): %v", err)
	}
	return leafKey, [][]byte{leafCertificateDER, caCertificateDER}
}

func encodeCertificateChainPEM(chain [][]byte) string {
	var builder strings.Builder
	for _, certificateDER := range chain {
		_ = pem.Encode(&builder, &pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	}
	return builder.String()
}

func encodeECDSAPrivateKeyPEM(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	privateKeyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("x509.MarshalECPrivateKey: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateKeyDER}))
}

// TestSDJWTVPTokenIsKeyedByCredentialQueryID posts a valid SD-JWT with its Key
// Binding JWT in the vp_token shape OID4VP 1.0 Section 8.1 defines, and in each
// shape it rules out: "a JSON-encoded object containing entries where the key
// is the id value used for a Credential Query in the DCQL query and the value
// is an array of one or more Presentations [...] When multiple is omitted, or
// set to false, the array MUST contain only one Presentation."
func TestSDJWTVPTokenIsKeyedByCredentialQueryID(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	wallet := issueCredentialForWallet(t, env.Server.URL, "alice")

	testCases := []struct {
		name     string
		vpToken  func(t *testing.T, presentation string) string
		wantCode string
	}{
		{
			name: "one Presentation under the Credential Query id",
			vpToken: func(t *testing.T, presentation string) string {
				return keyedVPToken(t, "university_degree", presentation)
			},
		},
		{
			name: "bare SD-JWT with no Credential Query id",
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
				return keyedVPToken(t, "university_degree", presentation, presentation)
			},
			wantCode: "vp_token_invalid",
		},
		{
			name: "empty Presentation array",
			vpToken: func(t *testing.T, _ string) string {
				return keyedVPToken(t, "university_degree")
			},
			wantCode: "vp_token_invalid",
		},
		{
			name: "Presentation that is not in an array",
			vpToken: func(t *testing.T, presentation string) string {
				encoded, err := json.Marshal(map[string]string{"university_degree": presentation})
				if err != nil {
					t.Fatalf("encode vp_token: %v", err)
				}
				return string(encoded)
			},
			wantCode: "vp_token_invalid",
		},
		{
			name: "a second entry under an id the request did not use",
			vpToken: func(t *testing.T, presentation string) string {
				encoded, err := json.Marshal(map[string][]string{
					"university_degree":  {presentation},
					"not_in_the_request": {"unverified"},
				})
				if err != nil {
					t.Fatalf("encode vp_token: %v", err)
				}
				return string(encoded)
			},
			wantCode: "vp_token_invalid",
		},
		{
			// Appendix B.3.6 makes a dc+sd-jwt Presentation an SD-JWT string.
			name: "object where the format defines a string",
			vpToken: func(t *testing.T, presentation string) string {
				return keyedVPToken(t, "university_degree", map[string]string{"sd_jwt": presentation})
			},
			wantCode: "vp_token_invalid",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			createPayload := createVPRequest(t, env.Server.URL, "direct_post")
			presentation := buildRawSDJWTKBVPToken(t, createPayload, wallet, time.Now().UTC())
			resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, testCase.vpToken(t, presentation))
			assertPolicyDecision(t, resultPayload, testCase.wantCode)
		})
	}
}

// TestVPTokenWithPresentationsInTwoFormatsVerifiesEach requests an SD-JWT VC
// and a jwt_vc_json credential in one DCQL query. OID4VP 1.0 Section 8.6 has
// the Verifier "Check the individual Presentations according to the specific
// Credential Format requested", so both are verified: the response is accepted
// when both are sound and refused when the second one is not.
func TestVPTokenWithPresentationsInTwoFormatsVerifiesEach(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	sdJWTWallet := issueCredentialForWallet(t, env.Server.URL, "alice")
	jwtWallet := issueCredentialForWalletWithSelection(t, env.Server.URL, "alice", "UniversityDegreeCredentialJWT", "jwt_vc_json")
	dcqlQuery := map[string]interface{}{
		"credentials": []map[string]interface{}{
			{
				"id":     "degree_sd_jwt",
				"format": "dc+sd-jwt",
				"meta":   map[string]interface{}{"vct_values": []string{testCredentialVCT}},
				"claims": []map[string]interface{}{{"path": []string{"degree"}}},
			},
			w3cDegreeQuery("degree_jwt", "jwt_vc_json"),
		},
	}
	twoFormatToken := func(t *testing.T, createPayload map[string]interface{}, jwtPresentation string) string {
		t.Helper()
		encoded, err := json.Marshal(map[string][]string{
			"degree_sd_jwt": {buildRawSDJWTKBVPToken(t, createPayload, sdJWTWallet, time.Now().UTC())},
			"degree_jwt":    {jwtPresentation},
		})
		if err != nil {
			t.Fatalf("encode vp_token: %v", err)
		}
		return string(encoded)
	}

	t.Run("both Presentations are sound", func(t *testing.T) {
		createPayload := createVPRequestWithDCQL(t, env.Server.URL, "direct_post", dcqlQuery)
		vpToken := twoFormatToken(t, createPayload, buildJWTPresentation(t, createPayload, jwtWallet, nil, nil))
		resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, vpToken)
		assertPolicyDecision(t, resultPayload, "")
		resultObj, _ := resultPayload["result"].(map[string]interface{})
		evidenceSet, _ := resultObj["credential_evidence_set"].([]interface{})
		formats := map[string]bool{}
		for _, rawEvidence := range evidenceSet {
			evidence, _ := rawEvidence.(map[string]interface{})
			formats[asVPString(evidence["format"])] = true
		}
		if len(evidenceSet) != 2 || !formats["dc+sd-jwt"] || !formats["jwt_vc_json"] {
			t.Fatalf("credential evidence formats = %v, want one dc+sd-jwt and one jwt_vc_json", formats)
		}
	})

	t.Run("the jwt_vc_json Presentation is bound to another nonce", func(t *testing.T) {
		createPayload := createVPRequestWithDCQL(t, env.Server.URL, "direct_post", dcqlQuery)
		jwtPresentation := buildJWTPresentation(t, createPayload, jwtWallet, nil, func(_ map[string]interface{}, claims jwt.MapClaims) {
			claims["nonce"] = "nonce-of-another-request"
		})
		resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, twoFormatToken(t, createPayload, jwtPresentation))
		assertPolicyDecision(t, resultPayload, "nonce_mismatch")
	})

	t.Run("the jwt_vc_json Presentation is missing", func(t *testing.T) {
		createPayload := createVPRequestWithDCQL(t, env.Server.URL, "direct_post", dcqlQuery)
		vpToken := keyedVPToken(t, "degree_sd_jwt", buildRawSDJWTKBVPToken(t, createPayload, sdJWTWallet, time.Now().UTC()))
		resultPayload := postVPTokenForResult(t, env.Server.URL, createPayload, vpToken)
		policyObj := extractVPPolicy(t, resultPayload)
		if allowed, _ := policyObj["allowed"].(bool); allowed {
			t.Fatal("a response that answers one of two required Credential Queries must be refused")
		}
	})
}

// TestCreateAuthorizationRequestValidatesCredentialQueries checks the members
// OID4VP 1.0 Section 6 and 6.1 require of a DCQL query: credentials is
// "REQUIRED. A non-empty array of Credential Queries", and each entry has id
// ("a non-empty string consisting of alphanumeric, underscore (_), or hyphen
// (-) characters", present once), format and meta, each REQUIRED.
func TestCreateAuthorizationRequestValidatesCredentialQueries(t *testing.T) {
	env := newCombinedVCServer(t)
	defer env.Server.Close()

	sdJWTQuery := func(id string) map[string]interface{} {
		return map[string]interface{}{
			"id":     id,
			"format": "dc+sd-jwt",
			"meta":   map[string]interface{}{"vct_values": []string{testCredentialVCT}},
		}
	}
	without := func(query map[string]interface{}, member string) map[string]interface{} {
		delete(query, member)
		return query
	}
	with := func(query map[string]interface{}, member string, value interface{}) map[string]interface{} {
		query[member] = value
		return query
	}
	testCases := []struct {
		name        string
		credentials []interface{}
		wantStatus  int
	}{
		{"dc+sd-jwt query", []interface{}{sdJWTQuery("degree")}, http.StatusCreated},
		{"empty meta", []interface{}{with(sdJWTQuery("degree"), "meta", map[string]interface{}{})}, http.StatusCreated},
		{"mso_mdoc query", []interface{}{map[string]interface{}{
			"id":     "mdl-1",
			"format": "mso_mdoc",
			"meta":   map[string]interface{}{"doctype_value": "org.iso.18013.5.1.mDL"},
		}}, http.StatusCreated},
		{"no Credential Query", []interface{}{}, http.StatusBadRequest},
		{"Credential Query that is not an object", []interface{}{"degree"}, http.StatusBadRequest},
		{"no id", []interface{}{without(sdJWTQuery("degree"), "id")}, http.StatusBadRequest},
		{"empty id", []interface{}{sdJWTQuery("")}, http.StatusBadRequest},
		{"id with a character outside the allowed set", []interface{}{sdJWTQuery("degree.1")}, http.StatusBadRequest},
		{"the same id twice", []interface{}{sdJWTQuery("degree"), sdJWTQuery("degree")}, http.StatusBadRequest},
		{"no format", []interface{}{without(sdJWTQuery("degree"), "format")}, http.StatusBadRequest},
		{"format this Verifier does not verify", []interface{}{with(sdJWTQuery("degree"), "format", "vc+sd-jwt")}, http.StatusBadRequest},
		{"no meta", []interface{}{without(sdJWTQuery("degree"), "meta")}, http.StatusBadRequest},
		{"meta that is not an object", []interface{}{with(sdJWTQuery("degree"), "meta", "none")}, http.StatusBadRequest},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			createResp := postVPJSON(t, env.Server.URL+"/oid4vp/request/create", map[string]interface{}{
				"response_mode": "direct_post",
				"response_uri":  env.Server.URL + "/oid4vp/response",
				"dcql_query":    map[string]interface{}{"credentials": testCase.credentials},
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
