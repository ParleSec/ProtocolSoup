package oid4vci

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/dpop"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
)

// attestedWallet is a client the test issuer accepts at its PAR endpoint. Its
// requests carry a DPoP proof, which the issuer requires for HAIP Credentials.
type attestedWallet struct {
	env         *oid4vciTestEnvironment
	instanceKey *ecdsa.PrivateKey
	dpopKey     dpopOID4VCITestKey
	attestation string
}

func newAttestedWallet(t *testing.T) *attestedWallet {
	t.Helper()
	caKey, caCert, caDER := generateTestCA(t, "Client Attestation Test CA")
	t.Setenv("OID4VCI_CLIENT_ATTESTATION_TRUST_ANCHOR_PEM", pemEncodeCert(caDER))
	env := newTestEnvironment(t)
	t.Cleanup(env.Server.Close)
	env.Plugin.baseURL = env.Server.URL
	attesterKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	instanceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := issueLeafCertificate(t, caKey, caCert, attesterKey, "Attester Leaf")
	return &attestedWallet{env: env, instanceKey: instanceKey, dpopKey: newDPoPOID4VCITestKey(t), attestation: buildClientAttestationJWT(t, attesterKey, leaf, caDER,
		scopeTestClientID, crypto.JWKFromECPublicKey(&instanceKey.PublicKey, "instance-key"), time.Now().Add(5*time.Minute))}
}

func (w *attestedWallet) post(t *testing.T, path string, form url.Values) (int, map[string]interface{}) {
	t.Helper()
	form.Set("client_id", scopeTestClientID)
	form.Set("redirect_uri", scopeTestRedirectURI)
	response := postFormWithHeaders(t, w.env.Server.URL+path, form, map[string]string{
		headerClientAttestation:    w.attestation,
		headerClientAttestationPoP: buildClientAttestationPoPJWT(t, w.instanceKey, w.env.Plugin.issuerID(), rand.Text(), time.Now()),
		dpop.HeaderName:            w.dpopKey.proof(t, http.MethodPost, w.env.Server.URL+path, nil),
	})
	return response.StatusCode, decodeJSONMap(t, response)
}

// push sends a pushed authorization request with a scope and, when detailIDs
// names any, an authorization_details for them.
func (w *attestedWallet) push(t *testing.T, scope, issuerState string, detailIDs ...string) (int, map[string]interface{}) {
	t.Helper()
	form := url.Values{
		"response_type": {"code"}, "scope": {scope}, "issuer_state": {issuerState},
		"code_challenge": {strings.Repeat("A", 43)}, "code_challenge_method": {"S256"},
	}
	if len(detailIDs) > 0 {
		details := make([]map[string]interface{}, 0, len(detailIDs))
		for _, id := range detailIDs {
			details = append(details, map[string]interface{}{
				"type": "openid_credential", "credential_configuration_id": id, "locations": []string{w.env.Plugin.issuerID()},
			})
		}
		encoded, err := json.Marshal(details)
		if err != nil {
			t.Fatal(err)
		}
		form.Set("authorization_details", string(encoded))
	}
	return w.post(t, "/oid4vci/par", form)
}

func responseDetailIDs(t *testing.T, body map[string]interface{}) []string {
	t.Helper()
	details, _ := body["authorization_details"].([]interface{})
	ids := make([]string, 0, len(details))
	for _, raw := range details {
		detail := raw.(map[string]interface{})
		if identifiers, _ := detail["credential_identifiers"].([]interface{}); len(identifiers) == 0 {
			t.Errorf("authorization_details entry %v has no credential_identifiers", detail)
		}
		ids = append(ids, asString(t, detail["credential_configuration_id"]))
	}
	slices.Sort(ids)
	return ids
}

// TestScopeAndAuthorizationDetailsAreInterpretedIndividually covers OpenID4VCI
// 1.0 Section 5.1.2: "If a scope value related to Credential issuance and the
// authorization_details request parameter containing objects of type
// openid_credential are both present in a single request, the Credential Issuer
// MUST interpret these individually. However, if both request the same
// Credential type, then the Credential Issuer MUST follow the request as given
// by the authorization details object."
func TestScopeAndAuthorizationDetailsAreInterpretedIndividually(t *testing.T) {
	const (
		degree     = "UniversityDegreeCredentialSDJWT"
		degreeHAIP = "UniversityDegreeCredentialSDJWTHAIP"
		mdl        = "MobileDrivingLicenceMsoMdoc"
		mdlHAIP    = "MobileDrivingLicenceMsoMdocHAIP"
	)
	for name, test := range map[string]struct {
		scope     string
		details   []string
		want      []string
		wantScope string
	}{
		"different Credential types":              {"vc:university_degree_haip", []string{mdl}, []string{mdl, degreeHAIP}, "vc:mdl vc:university_degree_haip"},
		"a scope value two configurations share":  {"vc:mdl", []string{degree}, []string{mdl, mdlHAIP, degree}, "vc:mdl vc:university_degree"},
		"the same Credential type":                {"vc:mdl", []string{mdl}, []string{mdl}, "vc:mdl"},
		"one scope value of the same type of two": {"vc:mdl vc:university_degree_haip", []string{mdl}, []string{mdl, degreeHAIP}, "vc:mdl vc:university_degree_haip"},
		"a scope unrelated to issuance":           {"openid not-registered", []string{degree}, []string{degree}, "vc:university_degree"},
	} {
		t.Run(name, func(t *testing.T) {
			wallet := newAttestedWallet(t)
			idp := wallet.env.IDP
			status, pushed := wallet.push(t, test.scope, "", test.details...)
			if status != http.StatusCreated {
				t.Fatalf("PAR: %d %v", status, pushed)
			}
			stored, err := idp.GetPushedAuthorizationRequest(asString(t, pushed["request_uri"]), scopeTestClientID)
			if err != nil {
				t.Fatal(err)
			}
			if authorized := slices.Sorted(slices.Values(stored.CredentialConfigurationIDs)); !slices.Equal(authorized, test.want) || !stored.AuthorizationDetailsUsed {
				t.Fatalf("the pushed request authorizes %v (authorization_details used: %t), want %v", authorized, stored.AuthorizationDetailsUsed, test.want)
			}

			// A Credential Request must use a credential_identifier once the
			// Token Response has authorization_details (Section 8.2), so it
			// names every authorized configuration.
			code, err := idp.CreateAuthorizationCode(scopeTestClientID, "alice", scopeTestRedirectURI, stored.Scope, "", "", "", "", "", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := idp.BindCredentialAuthorizationDetails(code.Code, stored.CredentialConfigurationIDs); err != nil {
				t.Fatal(err)
			}
			status, body := wallet.post(t, "/oid4vci/token", url.Values{"grant_type": {"authorization_code"}, "code": {code.Code}})
			if status != http.StatusOK {
				t.Fatalf("token request: %d %v", status, body)
			}
			if got := responseDetailIDs(t, body); !slices.Equal(got, test.want) || body["scope"] != test.wantScope {
				t.Errorf("Token Response authorizes %v with scope %q, want %v with %q", got, body["scope"], test.want, test.wantScope)
			}
		})
	}
}

// TestIssuerStateBindsScopeBesideAuthorizationDetails: an issuer_state limits
// what a scope requests to the configurations its offer names, whether or not
// authorization_details is present.
func TestIssuerStateBindsScopeBesideAuthorizationDetails(t *testing.T) {
	const degree, mdlHAIP = "UniversityDegreeCredentialSDJWT", "MobileDrivingLicenceMsoMdocHAIP"
	wallet := newAttestedWallet(t)
	offer := func(t *testing.T, ids ...string) (string, string) {
		t.Helper()
		session, _, err := wallet.env.LookingGlass.CreateSession("oid4vci", "oid4vci-issuer-initiated")
		if err != nil {
			t.Fatal(err)
		}
		response := postJSONWithHeaders(t, wallet.env.Server.URL+"/oid4vci/offers/authorization-code",
			map[string]interface{}{"credential_configuration_ids": ids}, map[string]string{"X-Looking-Glass-Session": session.ID})
		assertStatus(t, response, http.StatusCreated)
		return asString(t, decodeJSONMap(t, response)["issuer_state"]), session.ID
	}

	t.Run("offered by scope", func(t *testing.T) {
		issuerState, sessionID := offer(t, degree, mdlHAIP)
		status, pushed := wallet.push(t, "vc:mdl", issuerState, degree)
		if status != http.StatusCreated {
			t.Fatalf("PAR: %d %v", status, pushed)
		}
		stored, err := wallet.env.IDP.GetPushedAuthorizationRequest(asString(t, pushed["request_uri"]), scopeTestClientID)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{degree, mdlHAIP}; !slices.Equal(stored.CredentialConfigurationIDs, want) {
			t.Errorf("authorized %v, want %v", stored.CredentialConfigurationIDs, want)
		}
		session, _ := wallet.env.LookingGlass.GetSession(sessionID)
		index := slices.IndexFunc(session.Events, func(event lookingglass.Event) bool {
			return event.Title == "Issuer-Initiated Authorization Request Received"
		})
		if index < 0 {
			t.Fatal("no event for the pushed authorization request")
		}
		event := session.Events[index]
		if !reflect.DeepEqual(event.Data["authorized_by_authorization_details"], []string{degree}) ||
			!reflect.DeepEqual(event.Data["authorized_by_scope"], []string{mdlHAIP}) ||
			!slices.ContainsFunc(event.Annotations, func(a lookingglass.Annotation) bool { return a.Reference == "OpenID4VCI 1.0 Section 5.1.2" }) {
			t.Errorf("event %+v, want what each parameter authorized and Section 5.1.2", event)
		}
	})
	t.Run("not offered", func(t *testing.T) {
		issuerState, _ := offer(t, degree)
		if status, body := wallet.push(t, "vc:mdl", issuerState, degree); status != http.StatusBadRequest || body["error"] != "invalid_request" {
			t.Errorf("a scope outside the offer: %d %v, want 400 invalid_request", status, body)
		}
	})
}
