package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	intcrypto "github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/internal/mockidp"
	"github.com/ParleSec/ProtocolSoup/internal/plugin"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oid4vci"
	"github.com/ParleSec/ProtocolSoup/internal/protocols/oid4vp"
	"github.com/go-chi/chi/v5"
)

type lookingGlassVCIProfile struct {
	ID     string
	Format string
	HAIP   bool
}

var lookingGlassVCIProfiles = []lookingGlassVCIProfile{
	{ID: "MobileDrivingLicenceMsoMdoc", Format: "mso_mdoc"},
	{ID: "UniversityDegreeCredential", Format: "dc+sd-jwt"},
	{ID: "MobileDrivingLicenceMsoMdocHAIP", Format: "mso_mdoc", HAIP: true},
	{ID: "UniversityDegreeCredentialSDJWTHAIP", Format: "dc+sd-jwt", HAIP: true},
}

type lookingGlassMatrixEnv struct {
	baseURL    string
	walletURL  string
	httpClient *http.Client
	wallet     *walletHarnessServer
}

func TestLookingGlassOID4VCIAndOID4VPPermutations(t *testing.T) {
	env := startLookingGlassMatrixEnv(t)

	for _, profile := range lookingGlassVCIProfiles {
		profile := profile
		t.Run("issuer-initiated/"+profile.ID, func(t *testing.T) {
			status, payload := env.postJSON(t, env.baseURL+"/oid4vci/offers/authorization-code", map[string]interface{}{
				"credential_configuration_ids": []string{profile.ID},
			})
			if status != http.StatusCreated {
				t.Fatalf("authorization-code offer status %d: %v", status, payload)
			}
			if strings.TrimSpace(asString(payload["issuer_state"])) == "" {
				t.Fatal("expected issuer_state")
			}
			if strings.TrimSpace(asString(payload["status_uri"])) == "" {
				t.Fatal("expected status_uri for Looking Glass Check Result")
			}
		})
	}

	issued := map[string]string{}
	for _, profile := range lookingGlassVCIProfiles {
		for _, flow := range []string{"pre-authorized", "pre-authorized-tx-code", "deferred"} {
			profile, flow := profile, flow
			t.Run(flow+"/"+profile.ID, func(t *testing.T) {
				credentialJWT := env.importLookingGlassOffer(t, profile, flow)
				if credentialJWT != "" && flow == "pre-authorized" {
					issued[profile.ID] = credentialJWT
				}
			})
		}
	}

	if issued["MobileDrivingLicenceMsoMdoc"] == "" {
		t.Fatal("expected issued mDL credential for VP permutations")
	}
	if issued["UniversityDegreeCredential"] == "" {
		t.Fatal("expected issued SD-JWT credential for VP permutations")
	}

	mdlDCQL := map[string]interface{}{
		"credentials": []map[string]interface{}{
			{
				"id":     "mdl",
				"format": "mso_mdoc",
				"meta":   map[string]interface{}{"doctype_value": "org.iso.18013.5.1.mDL"},
				"claims": []map[string]interface{}{
					{"path": []string{"org.iso.18013.5.1", "family_name"}},
					{"path": []string{"org.iso.18013.5.1", "document_number"}},
				},
			},
		},
	}
	sdjwtDCQL := map[string]interface{}{
		"credentials": []map[string]interface{}{
			{
				"id":     "university_degree",
				"format": "dc+sd-jwt",
				"meta":   map[string]interface{}{"vct_values": []string{"https://protocolsoup.com/credentials/university_degree"}},
				"claims": []map[string]interface{}{{"path": []string{"degree"}}, {"path": []string{"graduation_year"}}},
			},
		},
	}

	type vpCredential struct {
		name     string
		format   string
		configID string
		dcql     map[string]interface{}
		scope    string
	}
	// A Credential is bound to a key of the wallet session that imported it,
	// so the Looking Glass wallet session obtains its own.
	credentials := []vpCredential{
		{name: "mdl", format: "mso_mdoc", configID: "MobileDrivingLicenceMsoMdoc", dcql: mdlDCQL, scope: "com.protocolsoup.mobile_driving_licence_presentation"},
		{name: "sdjwt", format: "dc+sd-jwt", configID: "UniversityDegreeCredential", dcql: sdjwtDCQL, scope: "com.protocolsoup.university_degree_sd_jwt_presentation"},
	}
	prefixes := []string{"redirect_uri", "verifier_attestation", "x509_san_dns", "x509_hash"}
	modes := []string{"direct_post", "direct_post.jwt"}
	methods := []string{"get", "post"}
	walletModes := []string{"one-click", "stepwise"}

	for _, cred := range credentials {
		for _, prefix := range prefixes {
			for _, mode := range modes {
				for _, method := range methods {
					for _, walletMode := range walletModes {
						cred, prefix, mode, method, walletMode := cred, prefix, mode, method, walletMode
						// A redirect_uri request is not signed and has no
						// request_uri, so there is no request_uri_method to
						// pick (OID4VP 1.0 Sections 5.1 and 5.9.3).
						if prefix == "redirect_uri" && method == "post" {
							continue
						}
						name := cred.name + "/" + prefix + "/" + mode + "/" + method + "/" + walletMode
						t.Run("vp-submit/dcql/"+name, func(t *testing.T) {
							env.submitLookingGlassVP(t, lookingGlassVPSubmit{
								prefix:   prefix,
								mode:     mode,
								method:   method,
								dcql:     cred.dcql,
								format:   cred.format,
								configID: cred.configID,
								stepwise: walletMode == "stepwise",
							})
						})
					}
				}
			}
		}
	}

	scopePrefixes := []string{"redirect_uri", "verifier_attestation", "x509_san_dns"}
	for _, cred := range credentials {
		for _, prefix := range scopePrefixes {
			for _, mode := range modes {
				cred, prefix, mode := cred, prefix, mode
				name := cred.name + "/" + prefix + "/" + mode + "/get/one-click"
				t.Run("vp-submit/scope/"+name, func(t *testing.T) {
					env.submitLookingGlassVP(t, lookingGlassVPSubmit{
						prefix:   prefix,
						mode:     mode,
						method:   "get",
						scope:    cred.scope,
						format:   cred.format,
						configID: cred.configID,
					})
				})
			}
		}
	}
}

// TestRedirectURIRequestThroughTheWalletAPI runs the request OID4VP 1.0 Section
// 5.9.3 defines for the redirect_uri Client Identifier Prefix against the
// verifier and the wallet: the verifier sends it unsigned, the wallet resolves
// it from its parameters, and a Request Object under the same Client
// Identifier is refused with invalid_request_object (RFC 9101 Section 6.2).
func TestRedirectURIRequestThroughTheWalletAPI(t *testing.T) {
	env := startLookingGlassMatrixEnv(t)

	status, created := env.postJSON(t, env.baseURL+"/oid4vp/request/create", map[string]interface{}{
		"client_id_prefix": "redirect_uri",
		"response_mode":    "direct_post",
		"response_uri":     env.baseURL + "/oid4vp/response",
		"dcql_query": map[string]interface{}{
			"credentials": []map[string]interface{}{{
				"id":     "university_degree",
				"format": "dc+sd-jwt",
				"meta":   map[string]interface{}{"vct_values": []string{"https://protocolsoup.com/credentials/university_degree"}},
			}},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("VP create status %d: %v", status, created)
	}
	parameters, _ := created["authorization_request_parameters"].(map[string]interface{})
	if len(parameters) == 0 || created["request"] != nil || created["request_uri"] != nil {
		t.Fatalf("the verifier did not answer with an unsigned request: %v", created)
	}
	query := url.Values{}
	claims := map[string]interface{}{"jti": asString(created["request_id"])}
	for name, value := range parameters {
		query.Set(name, asString(value))
		claims[name] = value
		if name == "dcql_query" || name == "client_metadata" {
			var object map[string]interface{}
			if err := json.Unmarshal([]byte(asString(value)), &object); err != nil {
				t.Fatalf("%s is not a JSON-serialized object: %v", name, err)
			}
			claims[name] = object
		}
	}
	requestURI := (&url.URL{Scheme: "openid4vp", Host: "authorize", RawQuery: query.Encode()}).String()

	status, resolved := env.postJSON(t, env.walletURL+"/api/resolve", map[string]interface{}{"openid4vp_uri": requestURI})
	if status != http.StatusOK {
		t.Fatalf("wallet resolve status %d: %v", status, resolved)
	}
	if asString(resolved["request"]) != "" || asString(resolved["openid4vp_uri"]) != requestURI {
		t.Fatalf("resolve must return the unsigned request as the URI it arrived in, got request %q openid4vp_uri %q", asString(resolved["request"]), asString(resolved["openid4vp_uri"]))
	}
	for _, name := range []string{"client_id", "nonce", "state", "response_uri", "response_mode"} {
		if asString(resolved[name]) != asString(parameters[name]) || asString(resolved[name]) == "" {
			t.Fatalf("resolved %s = %q, want %q", name, asString(resolved[name]), asString(parameters[name]))
		}
	}
	trust, _ := resolved["trust"].(map[string]interface{})
	if trust["client_id_prefix"] != "redirect_uri" || trust["request_object_verification"] != nil {
		t.Fatalf("trust = %v, want the redirect_uri prefix with no request object to verify", trust)
	}
	payload, _ := resolved["request_payload"].(map[string]interface{})
	if _, decoded := payload["dcql_query"].(map[string]interface{}); !decoded {
		t.Fatalf("request_payload dcql_query = %T, want the decoded object", payload["dcql_query"])
	}
	var sawEvent bool
	events, _ := resolved["_looking_glass_events"].([]interface{})
	for _, raw := range events {
		if event, _ := raw.(map[string]interface{}); event["title"] == "Unsigned Authorization Request Received" {
			sawEvent = true
		}
	}
	if !sawEvent {
		t.Fatalf("resolve reported no Unsigned Authorization Request Received event: %v", events)
	}

	// The same request as a Request Object, signed with a key generated here.
	// Nothing gives the wallet a way to trust it under this prefix.
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate request signing key: %v", err)
	}
	requestJWT := signECDSAJWT(t, signingKey, claims, map[string]interface{}{"typ": "oauth-authz-req+jwt"})
	status, shown := env.postJSON(t, env.walletURL+"/api/resolve", map[string]interface{}{"request": requestJWT})
	if status != http.StatusOK {
		t.Fatalf("wallet resolve of the signed request status %d: %v", status, shown)
	}
	shownTrust, _ := shown["trust"].(map[string]interface{})
	verification, _ := shownTrust["request_object_verification"].(map[string]interface{})
	if verification["verified"] != false || !strings.Contains(asString(verification["error"]), "cannot be signed") {
		t.Fatalf("request_object_verification = %v, want a failed verification that says why", verification)
	}
	for _, path := range []string{"/api/preview", "/api/present"} {
		status, refused := env.postJSON(t, env.walletURL+path, map[string]interface{}{"request": requestJWT})
		if status != http.StatusBadRequest || refused["error"] != "invalid_request_object" {
			t.Fatalf("%s answered %d %v, want 400 invalid_request_object", path, status, refused)
		}
	}
}

// TestWalletAuthorizationErrorReachesTheVerifierResult runs the wallet's
// Authorization Error Response against the verifier. OID4VP 1.0 Section 8.5
// gives access_denied to an End-User who "did not give consent to share the
// requested Credentials with the Verifier" and to a Wallet that "did not
// have the requested Credentials to satisfy the Authorization Request". The
// wallet posts it to the Response URI in the request's Response Mode (Section
// 5.6), the verifier answers as it answers a presentation, and the session
// that created the request reads the error where it would read a result.
func TestWalletAuthorizationErrorReachesTheVerifierResult(t *testing.T) {
	env := startLookingGlassMatrixEnv(t)
	degreeQuery := func(vct string) map[string]interface{} {
		return map[string]interface{}{
			"credentials": []map[string]interface{}{{
				"id":     "university_degree",
				"format": "dc+sd-jwt",
				"meta":   map[string]interface{}{"vct_values": []string{vct}},
			}},
		}
	}
	const degreeVCT = "https://protocolsoup.com/credentials/university_degree"
	mdlQuery := map[string]interface{}{
		"credentials": []map[string]interface{}{{
			"id":     "mdl",
			"format": "mso_mdoc",
			"meta":   map[string]interface{}{"doctype_value": "org.iso.18013.5.1.mDL"},
		}},
	}

	declines := []struct {
		name      string
		create    map[string]interface{}
		encrypted bool
	}{
		{
			name:   "redirect_uri/direct_post",
			create: map[string]interface{}{"client_id_prefix": "redirect_uri", "response_mode": "direct_post", "dcql_query": degreeQuery(degreeVCT)},
		},
		{
			name:   "x509_san_dns/direct_post",
			create: map[string]interface{}{"client_id_prefix": "x509_san_dns", "response_mode": "direct_post", "dcql_query": degreeQuery(degreeVCT)},
		},
		{
			name:      "verifier_attestation/direct_post.jwt",
			create:    map[string]interface{}{"client_id_prefix": "verifier_attestation", "response_mode": "direct_post.jwt", "dcql_query": degreeQuery(degreeVCT)},
			encrypted: true,
		},
		{
			// HAIP 1.0 Section 5.1: the Response Endpoint answers with a
			// redirect_uri, and the error is released with its Response Code.
			name:      "haip/x509_hash/direct_post.jwt",
			create:    map[string]interface{}{"client_id_prefix": "x509_hash", "response_mode": "direct_post.jwt", "profile": "haip", "dcql_query": mdlQuery},
			encrypted: true,
		},
	}
	for _, decline := range declines {
		t.Run("decline/"+decline.name, func(t *testing.T) {
			created, request := env.createPresentationRequest(t, decline.create)
			request["looking_glass_session_id"] = "lg-decline"
			status, declined := env.postJSON(t, env.walletURL+"/api/decline", request)
			if status != http.StatusOK {
				t.Fatalf("wallet decline status %d: %v", status, declined)
			}
			report, _ := declined["authorization_error_response"].(map[string]interface{})
			if report["sent"] != true || report["error"] != "access_denied" || report["encrypted"] != decline.encrypted || report["state"] != created["state"] {
				t.Fatalf("authorization_error_response = %v", report)
			}
			env.requireAuthorizationErrorReleased(t, created, declined)
		})
	}

	t.Run("no matching credential", func(t *testing.T) {
		created, request := env.createPresentationRequest(t, map[string]interface{}{
			"client_id_prefix": "x509_san_dns",
			"response_mode":    "direct_post",
			"dcql_query":       degreeQuery("https://protocolsoup.com/credentials/not_issued"),
		})
		request["credential_format"] = "dc+sd-jwt"
		request["credential_configuration_id"] = "UniversityDegreeCredential"
		status, refused := env.postJSON(t, env.walletURL+"/api/present", request)
		if status != http.StatusBadRequest || refused["error"] != "access_denied" {
			t.Fatalf("wallet present answered %d %v, want 400 access_denied", status, refused)
		}
		matches, _ := refused["credential_matches"].(map[string]interface{})
		if matches["matched"] != false {
			t.Fatalf("credential_matches = %v", matches)
		}
		// OID4VP 1.0 Section 15.1: the wallet returns an error once the
		// End-User has it do so. Until then the Verifier has no answer.
		held, _ := refused["authorization_error_response"].(map[string]interface{})
		if held["sent"] != false || held["awaiting_end_user"] != true || held["error"] != "access_denied" {
			t.Fatalf("authorization_error_response = %v", held)
		}
		if _, described := held["error_description"]; described {
			t.Fatalf("the Verifier must not be told why the wallet does not present: %v", held)
		}
		status, pending := env.postJSON(t, env.baseURL+"/oid4vp/result", map[string]interface{}{"transaction_id": asString(created["transaction_id"])})
		if status != http.StatusOK || pending["status"] != "pending" {
			t.Fatalf("result before the End-User declined: %d %v", status, pending)
		}

		status, declined := env.postJSON(t, env.walletURL+"/api/decline", request)
		if status != http.StatusOK {
			t.Fatalf("wallet decline status %d: %v", status, declined)
		}
		report, _ := declined["authorization_error_response"].(map[string]interface{})
		if report["sent"] != true || report["error"] != "access_denied" {
			t.Fatalf("authorization_error_response = %v", report)
		}
		if _, described := report["error_description"]; described {
			t.Fatalf("the Verifier must not be told why the wallet does not present: %v", report)
		}
		env.requireAuthorizationErrorReleased(t, created, declined)
	})
}

// createPresentationRequest creates a presentation request at the verifier
// and returns its answer with the members a wallet API call names the request
// by: the Request Object, or the openid4vp: URI of a request that is not
// signed.
func (env *lookingGlassMatrixEnv) createPresentationRequest(t *testing.T, body map[string]interface{}) (map[string]interface{}, map[string]interface{}) {
	t.Helper()
	body["response_uri"] = env.baseURL + "/oid4vp/response"
	status, created := env.postJSON(t, env.baseURL+"/oid4vp/request/create", body)
	if status != http.StatusCreated {
		t.Fatalf("VP create status %d: %v", status, created)
	}
	request := map[string]interface{}{"request_id": asString(created["request_id"])}
	if parameters, unsigned := created["authorization_request_parameters"].(map[string]interface{}); unsigned {
		query := url.Values{}
		for name, value := range parameters {
			query.Set(name, asString(value))
		}
		request["openid4vp_uri"] = (&url.URL{Scheme: "openid4vp", Host: "authorize", RawQuery: query.Encode()}).String()
	} else {
		request["request"] = asString(created["request"])
		request["request_uri"] = asString(created["request_uri"])
	}
	return created, request
}

// requireAuthorizationErrorReleased checks that the verifier releases the
// wallet's Authorization Error Response to the session that created the
// request: with the transaction_id and, when the Response Endpoint answered
// the wallet with a redirect_uri, the Response Code the wallet's redirect
// carries (OID4VP 1.0 Section 14.2).
func (env *lookingGlassMatrixEnv) requireAuthorizationErrorReleased(t *testing.T, created, answered map[string]interface{}) {
	t.Helper()
	body := map[string]interface{}{"transaction_id": asString(created["transaction_id"])}
	report, _ := answered["authorization_error_response"].(map[string]interface{})
	if report["upstream_status"] != float64(http.StatusOK) {
		t.Fatalf("the Response Endpoint answered the error with %v: %v", report["upstream_status"], report["upstream_body"])
	}
	upstream, _ := report["upstream_body"].(map[string]interface{})
	redirectURI := strings.TrimSpace(asString(upstream["redirect_uri"]))
	if haip := asString(created["profile"]) == "haip"; haip != (redirectURI != "") {
		t.Fatalf("profile %q request was answered with redirect_uri %q", asString(created["profile"]), redirectURI)
	}
	if redirectURI != "" {
		location := followWalletRedirect(t, env.walletURL, answered)
		if location != redirectURI {
			t.Fatalf("wallet redirected the user agent to %q, want the redirect_uri %q", location, redirectURI)
		}
		parsed, err := url.Parse(location)
		if err != nil {
			t.Fatalf("redirect_uri %q: %v", location, err)
		}
		fragment, err := url.ParseQuery(parsed.Fragment)
		if err != nil || fragment.Get("response_code") == "" {
			t.Fatalf("redirect_uri %q carries no response_code in its fragment (%v)", location, err)
		}
		body["response_code"] = fragment.Get("response_code")
	}
	status, released := env.postJSON(t, env.baseURL+"/oid4vp/result", body)
	if status != http.StatusOK || released["status"] != "authorization_error" || released["result"] != nil {
		t.Fatalf("result status %d: %v", status, released)
	}
	authorizationError, _ := released["authorization_error"].(map[string]interface{})
	if authorizationError["error"] != "access_denied" || len(authorizationError) != 1 {
		t.Fatalf("authorization_error = %v, want only error=access_denied", authorizationError)
	}
}

// TestSubmitDoesNotTakeACredentialFromTheRequest proves the wallet presents
// only Credentials it obtained itself. A wallet without attestation material
// holds the educational mDL; a request that names the HAIP configuration and
// carries that Credential in a credential_jwt member is not answered with it:
// the member is not part of the request, and the wallet reports that it cannot
// obtain the HAIP configuration (HAIP 1.0 Sections 4.4.1 and 4.5.1).
func TestSubmitDoesNotTakeACredentialFromTheRequest(t *testing.T) {
	env := startLookingGlassMatrixEnv(t)
	const lookingGlassSessionID = "lg-vp-mso_mdoc"
	status, issuedStep := env.postJSON(t, env.walletURL+"/submit", map[string]interface{}{
		"mode":                        "stepwise",
		"step":                        "issue_credential",
		"credential_format":           "mso_mdoc",
		"credential_configuration_id": "MobileDrivingLicenceMsoMdoc",
		"looking_glass_session_id":    lookingGlassSessionID,
	})
	if status != http.StatusOK {
		t.Fatalf("wallet stepwise issue_credential status %d: %v", status, issuedStep)
	}
	lookingGlassWallet, err := env.wallet.getOrCreateWallet("lg:"+lookingGlassSessionID, env.walletURL)
	if err != nil {
		t.Fatalf("getOrCreateWallet: %v", err)
	}
	heldCredential := strings.TrimSpace(lookingGlassWallet.CredentialJWT)
	heldCredentialID := strings.TrimSpace(lookingGlassWallet.CredentialID)
	if heldCredential == "" || heldCredentialID == "" {
		t.Fatal("expected issued educational mDL")
	}
	heldCount := len(lookingGlassWallet.Credentials)

	status, created := env.postJSON(t, env.baseURL+"/oid4vp/request/create", map[string]interface{}{
		"response_mode":    "direct_post.jwt",
		"response_uri":     env.baseURL + "/oid4vp/response",
		"client_id_prefix": "x509_hash",
		"profile":          "haip",
		"dcql_query": map[string]interface{}{
			"credentials": []map[string]interface{}{
				{
					"id":     "mdl",
					"format": "mso_mdoc",
					"meta":   map[string]interface{}{"doctype_value": "org.iso.18013.5.1.mDL"},
					"claims": []map[string]interface{}{
						{"path": []string{"org.iso.18013.5.1", "family_name"}},
						{"path": []string{"org.iso.18013.5.1", "document_number"}},
					},
				},
			},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("VP create status %d: %v", status, created)
	}
	requestID := strings.TrimSpace(asString(created["request_id"]))

	status, submitted := env.postJSON(t, env.walletURL+"/submit", map[string]interface{}{
		"mode":                        "one_click",
		"request_id":                  requestID,
		"request":                     strings.TrimSpace(asString(created["request"])),
		"request_uri":                 strings.TrimSpace(asString(created["request_uri"])),
		"response_mode":               asString(created["response_mode"]),
		"credential_format":           "mso_mdoc",
		"credential_configuration_id": "MobileDrivingLicenceMsoMdocHAIP",
		"credential_jwt":              heldCredential,
		"looking_glass_session_id":    lookingGlassSessionID,
	})
	if status == http.StatusOK {
		t.Fatalf("wallet presented a Credential for a configuration it cannot obtain: %v", submitted)
	}
	if description := asString(submitted["error_description"]); !strings.Contains(description, "requires haip attestation material") {
		t.Fatalf("wallet submit status %d, want the HAIP attestation refusal, got %v", status, submitted)
	}
	if _, held := lookingGlassWallet.Credentials[heldCredentialID]; !held || len(lookingGlassWallet.Credentials) != heldCount {
		t.Fatalf("the refused request changed what the wallet holds: %d Credentials, was %d", len(lookingGlassWallet.Credentials), heldCount)
	}
}

func (env *lookingGlassMatrixEnv) importLookingGlassOffer(t *testing.T, profile lookingGlassVCIProfile, flow string) string {
	t.Helper()
	endpoint := env.baseURL + "/oid4vci/offers/pre-authorized"
	if flow == "deferred" {
		endpoint = env.baseURL + "/oid4vci/offers/pre-authorized/deferred"
	}
	status, offer := env.postJSON(t, endpoint, map[string]interface{}{
		"tx_code_required":             flow == "pre-authorized-tx-code",
		"credential_configuration_ids": []string{profile.ID},
	})
	if status != http.StatusCreated {
		t.Fatalf("offer create status %d: %v", status, offer)
	}
	offerInput := strings.TrimSpace(asString(offer["credential_offer_uri"]))
	if rawOffer, ok := offer["credential_offer"]; ok && rawOffer != nil {
		encoded, err := json.Marshal(rawOffer)
		if err != nil {
			t.Fatalf("marshal credential_offer: %v", err)
		}
		offerInput = string(encoded)
	}
	if offerInput == "" {
		t.Fatal("offer response missing credential_offer and credential_offer_uri")
	}
	importBody := map[string]interface{}{
		"offer":                       offerInput,
		"credential_format":           profile.Format,
		"credential_configuration_id": profile.ID,
		"looking_glass_session_id":    "lg-" + profile.ID + "-" + flow,
	}
	if txCode := strings.TrimSpace(asString(offer["tx_code_oob_value"])); txCode != "" {
		importBody["tx_code"] = txCode
	}
	status, imported := env.postJSON(t, env.walletURL+"/api/import", importBody)
	if profile.HAIP {
		if status == http.StatusOK {
			t.Fatal("HAIP Looking Glass import succeeded without attestation material")
		}
		description := strings.ToLower(asString(imported["error_description"]) + " " + asString(imported["error"]))
		if !strings.Contains(description, "haip") && !strings.Contains(description, "attestation") {
			t.Fatalf("HAIP import status %d, want attestation error, got %v", status, imported)
		}
		return ""
	}
	if status != http.StatusOK {
		t.Fatalf("wallet import status %d: %v", status, imported)
	}
	credentialJWT := strings.TrimSpace(asString(imported["credential_jwt"]))
	if credentialJWT == "" {
		t.Fatalf("wallet import missing credential_jwt: %v", imported)
	}
	return credentialJWT
}

type lookingGlassVPSubmit struct {
	prefix   string
	mode     string
	method   string
	dcql     map[string]interface{}
	scope    string
	format   string
	configID string
	stepwise bool
}

func (env *lookingGlassMatrixEnv) submitLookingGlassVP(t *testing.T, tc lookingGlassVPSubmit) {
	t.Helper()
	effectiveMode := tc.mode
	if tc.prefix == "x509_hash" {
		effectiveMode = "direct_post.jwt"
	}
	createBody := map[string]interface{}{
		"response_mode":    effectiveMode,
		"response_uri":     env.baseURL + "/oid4vp/response",
		"client_id_prefix": tc.prefix,
	}
	if tc.prefix == "x509_hash" {
		createBody["profile"] = "haip"
		createBody["dcql_query"] = tc.dcql
		if createBody["dcql_query"] == nil {
			createBody["dcql_query"] = map[string]interface{}{
				"credentials": []map[string]interface{}{
					{
						"id":     "mdl",
						"format": "mso_mdoc",
						"meta":   map[string]interface{}{"doctype_value": "org.iso.18013.5.1.mDL"},
					},
				},
			}
		}
	} else if strings.TrimSpace(tc.scope) != "" {
		createBody["scope"] = tc.scope
	} else {
		createBody["dcql_query"] = tc.dcql
	}
	if tc.method == "post" {
		createBody["request_uri_method"] = "post"
	}
	status, created := env.postJSON(t, env.baseURL+"/oid4vp/request/create", createBody)
	if status != http.StatusCreated {
		t.Fatalf("VP create status %d: %v", status, created)
	}
	requestID := strings.TrimSpace(asString(created["request_id"]))
	if requestID == "" {
		t.Fatalf("VP create missing request_id: %v", created)
	}

	baseSubmit := map[string]interface{}{
		"request_id":                  requestID,
		"response_mode":               asString(created["response_mode"]),
		"credential_format":           tc.format,
		"credential_configuration_id": tc.configID,
		"looking_glass_session_id":    "lg-vp-" + tc.format,
	}
	// A redirect_uri request is not signed: the verifier returns its
	// Authorization Request parameters and the wallet is handed them as an
	// openid4vp: URI. Every other prefix hands over a signed Request Object.
	requestJWT := strings.TrimSpace(asString(created["request"]))
	parameters, unsigned := created["authorization_request_parameters"].(map[string]interface{})
	switch {
	case tc.prefix == "redirect_uri" && unsigned && requestJWT == "":
		query := url.Values{}
		for name, value := range parameters {
			query.Set(name, asString(value))
		}
		baseSubmit["openid4vp_uri"] = (&url.URL{Scheme: "openid4vp", Host: "authorize", RawQuery: query.Encode()}).String()
	case tc.prefix != "redirect_uri" && !unsigned && requestJWT != "":
		baseSubmit["request"] = requestJWT
		baseSubmit["request_uri"] = strings.TrimSpace(asString(created["request_uri"]))
	default:
		t.Fatalf("VP create under %s returned the wrong request form: %v", tc.prefix, created)
	}
	if tc.stepwise {
		for _, step := range []string{"bootstrap", "issue_credential", "build_presentation", "submit_response"} {
			body := map[string]interface{}{}
			for key, value := range baseSubmit {
				body[key] = value
			}
			body["mode"] = "stepwise"
			body["step"] = step
			status, submitted := env.postJSON(t, env.walletURL+"/submit", body)
			if status != http.StatusOK {
				t.Fatalf("wallet stepwise %s status %d: %v", step, status, submitted)
			}
			if step == "build_presentation" {
				if vpToken := strings.TrimSpace(asString(submitted["vp_token"])); vpToken != "" {
					baseSubmit["vp_token"] = vpToken
				}
			}
			if step == "submit_response" {
				requireAuthorizationResponseHop(t, submitted)
				requirePresentedInstanceDiscarded(t, submitted)
				env.requirePresentationAllowed(t, created, submitted)
			}
		}
		return
	}
	body := map[string]interface{}{}
	for key, value := range baseSubmit {
		body[key] = value
	}
	body["mode"] = "one_click"
	status, submitted := env.postJSON(t, env.walletURL+"/submit", body)
	if status != http.StatusOK {
		t.Fatalf("wallet submit status %d: %v", status, submitted)
	}
	requireAuthorizationResponseHop(t, submitted)
	requirePresentedInstanceDiscarded(t, submitted)
	env.requirePresentationAllowed(t, created, submitted)
}

// requirePresentedInstanceDiscarded checks that the wallet reports having
// discarded the batch instance it presented (OpenID4VP 1.0 Section 15.5).
func requirePresentedInstanceDiscarded(t *testing.T, submitted map[string]interface{}) {
	t.Helper()
	instance, _ := submitted["credential_instance"].(map[string]interface{})
	if instance["single_use"] != true || instance["discarded"] != true || instance["credential_id"] != submitted["credential_id"] {
		t.Fatalf("wallet response does not report the presented instance as discarded: %v", instance)
	}
	var sawEvent bool
	events, _ := submitted["_looking_glass_events"].([]interface{})
	for _, raw := range events {
		if event, _ := raw.(map[string]interface{}); event["title"] == "Credential Instance Discarded" {
			sawEvent = true
		}
	}
	if !sawEvent {
		t.Fatalf("wallet response has no Credential Instance Discarded event: %v", events)
	}
}

// requirePresentationAllowed checks the verifier's own decision on the
// response the wallet posted: an Authorization Response that reached the
// verifier and was denied is not a working flow. It reads the result as the
// session that created the request does: with the transaction_id that
// session was given and, when the Response Endpoint answered the wallet with
// a redirect_uri, the Response Code in its fragment (OID4VP 1.0 Section 14.2).
// The Response Code is taken from where the wallet redirects the user agent:
// the Location of the 303 its redirect route answers (Section 8.2).
func (env *lookingGlassMatrixEnv) requirePresentationAllowed(t *testing.T, created, submitted map[string]interface{}) {
	t.Helper()
	body := map[string]interface{}{"transaction_id": asString(created["transaction_id"])}
	upstream, _ := submitted["upstream_body"].(map[string]interface{})
	redirectURI := strings.TrimSpace(asString(upstream["redirect_uri"]))
	if haip := asString(created["profile"]) == "haip"; haip != (redirectURI != "") {
		t.Fatalf("profile %q request was answered with redirect_uri %q", asString(created["profile"]), redirectURI)
	}
	if redirectURI != "" {
		status, withheld := env.postJSON(t, env.baseURL+"/oid4vp/result", body)
		if status != http.StatusOK || withheld["status"] != "awaiting_redirect" || withheld["result"] != nil {
			t.Fatalf("result before the wallet's redirect is followed: %d %v", status, withheld)
		}
		location := followWalletRedirect(t, env.walletURL, submitted)
		if location != redirectURI {
			t.Fatalf("wallet redirected the user agent to %q, want the redirect_uri %q", location, redirectURI)
		}
		parsed, err := url.Parse(location)
		if err != nil {
			t.Fatalf("redirect_uri %q: %v", location, err)
		}
		fragment, err := url.ParseQuery(parsed.Fragment)
		if err != nil || fragment.Get("response_code") == "" {
			t.Fatalf("redirect_uri %q carries no response_code in its fragment (%v)", location, err)
		}
		body["response_code"] = fragment.Get("response_code")
	}
	status, decoded := env.postJSON(t, env.baseURL+"/oid4vp/result", body)
	if status != http.StatusOK || decoded["status"] != "completed" {
		t.Fatalf("result status %d: %v", status, decoded)
	}
	result, _ := decoded["result"].(map[string]interface{})
	policy, _ := result["policy"].(map[string]interface{})
	if policy["allowed"] != true {
		t.Fatalf("verifier denied the presentation: %v %v", policy["reason_codes"], policy["reasons"])
	}
}

// verifierRedirectRoute is the whole of a wallet_redirect_path: the wallet's
// redirect route and one handle of the characters randomValue returns.
var verifierRedirectRoute = regexp.MustCompile(`^` + regexp.QuoteMeta(verifierRedirectPath) + `([A-Za-z0-9_-]+)$`)

// walletRedirectRouteURL returns the URL of the redirect route redirectPath
// names on the wallet at walletURL. A value that is not the route with one
// handle fails the test, so no request is built from it.
func walletRedirectRouteURL(t *testing.T, walletURL, redirectPath string) string {
	t.Helper()
	route := verifierRedirectRoute.FindStringSubmatch(redirectPath)
	if route == nil {
		t.Fatalf("wallet_redirect_path = %q, want %s and one handle", redirectPath, verifierRedirectPath)
	}
	wallet, err := url.Parse(walletURL)
	if err != nil {
		t.Fatalf("parse wallet URL: %v", err)
	}
	return wallet.JoinPath(verifierRedirectPath, route[1]).String()
}

// followWalletRedirect requests the redirect route in a wallet answer as the
// user agent does, without following the redirect it answers, and returns the
// Location the wallet sends the user agent to.
func followWalletRedirect(t *testing.T, walletURL string, answer map[string]interface{}) string {
	t.Helper()
	if reason := asString(answer["redirect_uri_not_followed"]); reason != "" {
		t.Fatalf("wallet did not follow the redirect_uri: %s", reason)
	}
	userAgent := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := userAgent.Get(walletRedirectRouteURL(t, walletURL, asString(answer["wallet_redirect_path"])))
	if err != nil {
		t.Fatalf("request wallet redirect route: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("wallet redirect route answered %d, want 303", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

// requireAuthorizationResponseHop checks that the wallet returned its own
// record of the Authorization Response it POSTed to the verifier.
func requireAuthorizationResponseHop(t *testing.T, submitted map[string]interface{}) {
	t.Helper()
	hops, _ := submitted["_protocol_exchanges"].([]interface{})
	for _, raw := range hops {
		hop, _ := raw.(map[string]interface{})
		status, _ := hop["response_status"].(float64)
		if hop["step"] == "Authorization Response" && hop["actor"] == "wallet→verifier" &&
			hop["method"] == http.MethodPost && int(status) == http.StatusOK {
			return
		}
	}
	t.Fatalf("wallet response has no recorded Authorization Response hop: %v", hops)
}

func (env *lookingGlassMatrixEnv) postJSON(t *testing.T, endpoint string, payload map[string]interface{}) (int, map[string]interface{}) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := env.httpClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", endpoint, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	decoded := map[string]interface{}{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &decoded)
	}
	if len(decoded) == 0 && len(raw) > 0 {
		decoded["raw"] = string(raw)
	}
	return resp.StatusCode, decoded
}

func startLookingGlassMatrixEnv(t *testing.T) *lookingGlassMatrixEnv {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	baseURL := fmt.Sprintf("http://localhost:%d", port)
	dataDir := t.TempDir()

	keySet, err := intcrypto.NewKeySet()
	if err != nil {
		t.Fatalf("NewKeySet: %v", err)
	}
	idp := mockidp.NewMockIdP(keySet)
	lg := lookingglass.NewEngine()
	vciPlugin := oid4vci.NewPlugin()
	if err := vciPlugin.Initialize(context.Background(), plugin.PluginConfig{
		BaseURL:      baseURL,
		DataDir:      dataDir,
		KeySet:       keySet,
		MockIdP:      idp,
		LookingGlass: lg,
	}); err != nil {
		t.Fatalf("initialize oid4vci: %v", err)
	}
	vpPlugin := oid4vp.NewPlugin()
	if err := vpPlugin.Initialize(context.Background(), plugin.PluginConfig{
		BaseURL:      baseURL,
		DataDir:      dataDir,
		KeySet:       keySet,
		MockIdP:      idp,
		LookingGlass: lg,
	}); err != nil {
		t.Fatalf("initialize oid4vp: %v", err)
	}

	vciRouter := chi.NewRouter()
	vciPlugin.RegisterRoutes(vciRouter)
	vpRouter := chi.NewRouter()
	vpPlugin.RegisterRoutes(vpRouter)
	root := chi.NewRouter()
	root.Mount("/oid4vci", vciRouter)
	root.Mount("/oid4vp", vpRouter)
	vciPlugin.RegisterOriginRoutes(root)
	root.Get("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, keySet.PublicJWKS())
	})
	root.Get("/api/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, keySet.PublicJWKS())
	})

	vcServer := &http.Server{Handler: root, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		_ = vcServer.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = vcServer.Close()
		_ = vciPlugin.Shutdown(context.Background())
		_ = vpPlugin.Shutdown(context.Background())
	})

	iacaPEM, err := os.ReadFile(filepath.Join(dataDir, "mdoc", "iaca_root.pem"))
	if err != nil {
		t.Fatalf("read IACA: %v", err)
	}
	mdocRoots, err := explicitRootsFromPEM("iaca_root.pem", string(iacaPEM))
	if err != nil {
		t.Fatalf("parse IACA: %v", err)
	}
	chainPEM, err := os.ReadFile(filepath.Join(dataDir, "oid4vp", "x509_request_signer_chain.pem"))
	if err != nil {
		t.Fatalf("read verifier chain: %v", err)
	}
	verifierRoots, err := explicitRootsFromPEM("x509_request_signer_chain.pem", lastPEMCertificate(string(chainPEM)))
	if err != nil {
		t.Fatalf("parse verifier CA: %v", err)
	}
	attestationChainPEM, err := os.ReadFile(filepath.Join(dataDir, "oid4vp", "verifier_attestation_issuer_chain.pem"))
	if err != nil {
		t.Fatalf("read verifier attestation issuer chain: %v", err)
	}
	attestationRoots, err := explicitRootsFromPEM("verifier_attestation_issuer_chain.pem", lastPEMCertificate(string(attestationChainPEM)))
	if err != nil {
		t.Fatalf("parse verifier attestation CA: %v", err)
	}
	deviceKey, err := intcrypto.LoadOrCreateDeviceKey("")
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	parsedBase, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse base URL: %v", err)
	}

	wallet := &walletHarnessServer{
		httpClient:                        &http.Client{Timeout: 45 * time.Second},
		jwksFetcher:                       intcrypto.NewJWKSFetcher(5 * time.Minute),
		targetBaseURL:                     baseURL,
		targetHost:                        parsedBase.Host,
		targetResponseURI:                 baseURL + "/oid4vp/response",
		issuerBaseURL:                     baseURL,
		allowExternal:                     false,
		walletSessionTTL:                  10 * time.Minute,
		strictIsolation:                   false,
		deviceKey:                         deviceKey,
		deviceKeyID:                       intcrypto.JWKFromECPublicKey(&deviceKey.PublicKey, "").Thumbprint(),
		verifierX509Roots:                 verifierRoots,
		mdocIssuerRoots:                   mdocRoots,
		trustedVerifierAttestationIssuers: map[string]struct{}{baseURL + "/oid4vp/verifier-attestation": {}},
		verifierAttestationRoots:          attestationRoots,
		wallets:                           make(map[string]*walletMaterial),
		oid4vciAuthStates:                 make(map[string]*pendingOID4VCIAuthState),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/import", wallet.handleAPIImport)
	mux.HandleFunc("/api/resolve", wallet.handleAPIResolve)
	mux.HandleFunc("/api/preview", wallet.handleAPIPreview)
	mux.HandleFunc("/api/present", wallet.handleAPIPresent)
	mux.HandleFunc("/api/decline", wallet.handleAPIDecline)
	mux.HandleFunc("/submit", wallet.handleSubmit)
	mux.HandleFunc(verifierRedirectPath+"{handle}", wallet.handleVerifierRedirect)
	walletServer := httptest.NewServer(mux)
	t.Cleanup(walletServer.Close)

	return &lookingGlassMatrixEnv{
		baseURL:    baseURL,
		walletURL:  walletServer.URL,
		httpClient: &http.Client{Timeout: 45 * time.Second},
		wallet:     wallet,
	}
}

func lastPEMCertificate(raw string) string {
	var last string
	var buf []string
	for _, line := range strings.Split(raw, "\n") {
		buf = append(buf, line)
		if strings.Contains(line, "END CERTIFICATE") {
			last = strings.Join(buf, "\n") + "\n"
			buf = nil
		}
	}
	return last
}
