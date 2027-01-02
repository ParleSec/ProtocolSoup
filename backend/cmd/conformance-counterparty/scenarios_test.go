package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

func get(t *testing.T, target string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, body
}

func postForm(t *testing.T, target string, form url.Values, header http.Header) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for key, values := range header {
		req.Header[key] = values
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, body
}

func decodeJSON(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var decoded map[string]interface{}
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return decoded
}

// verifyRequestObject checks a request object against the key the
// scenario's DID Document publishes, as a wallet resolving did:web would.
func verifyRequestObject(t *testing.T, serverURL, scenario, compact string) (jwt.MapClaims, error) {
	t.Helper()
	_, body := get(t, serverURL+"/scenarios/"+scenario+"/did.json")
	var document struct {
		VerificationMethod []struct {
			ID           string          `json:"id"`
			PublicKeyJwk json.RawMessage `json:"publicKeyJwk"`
		} `json:"verificationMethod"`
	}
	if err := json.Unmarshal(body, &document); err != nil || len(document.VerificationMethod) != 1 {
		t.Fatalf("did.json for %s: %v %s", scenario, err, body)
	}
	var key jose.JSONWebKey
	if err := key.UnmarshalJSON(document.VerificationMethod[0].PublicKeyJwk); err != nil {
		t.Fatalf("publicKeyJwk: %v", err)
	}
	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(compact, claims, func(token *jwt.Token) (interface{}, error) {
		if token.Header["typ"] != "oauth-authz-req+jwt" || token.Header["kid"] != document.VerificationMethod[0].ID {
			t.Fatalf("%s header = %v", scenario, token.Header)
		}
		return key.Key, nil
	}, jwt.WithValidMethods([]string{"ES256"}))
	if err != nil {
		return claims, err
	}
	return token.Claims.(jwt.MapClaims), nil
}

func TestRequestObjectsBreakOneRuleEach(t *testing.T) {
	server := newTestServer(t)

	for scenario, check := range map[string]func(jwt.MapClaims) bool{
		"vp-001": func(c jwt.MapClaims) bool {
			return strings.HasPrefix(c["client_id"].(string), "entity_id:") && c["client_id_scheme"] == "pre-registered"
		},
		"vp-002": func(c jwt.MapClaims) bool { return strings.HasPrefix(c["client_id"].(string), "unregistered_prefix:") },
		"vp-003": func(c jwt.MapClaims) bool {
			return c["x_protocolsoup_extension"] != nil && strings.HasPrefix(c["client_id"].(string), "decentralized_identifier:did:web:")
		},
		"vp-020": func(c jwt.MapClaims) bool {
			return c["client_id"] == "redirect_uri:"+c["response_uri"].(string) && c["iss"] == c["client_id"]
		},
		// VP-031's request is valid; its Response Endpoint's answer is not.
		"vp-031": func(c jwt.MapClaims) bool {
			return strings.HasSuffix(c["response_uri"].(string), "/scenarios/vp-031/response") && strings.HasPrefix(c["client_id"].(string), "decentralized_identifier:did:web:")
		},
		"vp-011": func(c jwt.MapClaims) bool {
			entries, _ := c["transaction_data"].([]interface{})
			if len(entries) != 1 {
				return false
			}
			decoded, err := base64.RawURLEncoding.DecodeString(entries[0].(string))
			return err == nil && strings.Contains(string(decoded), "/scenarios/vp-011/transaction-type")
		},
		"vp-036": func(c jwt.MapClaims) bool {
			redirectURI, _ := c["redirect_uri"].(string)
			return redirectURI != "" && c["response_mode"] == "direct_post" && strings.HasSuffix(c["response_uri"].(string), "/scenarios/vp-036/response")
		},
		"vp-037": func(c jwt.MapClaims) bool {
			metadata, _ := c["client_metadata"].(map[string]interface{})
			_, hasKeys := metadata["jwks"]
			return c["response_mode"] == "direct_post.jwt" && metadata != nil && !hasKeys
		},
	} {
		resp, body := get(t, server.URL+"/scenarios/"+scenario+"/request")
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/oauth-authz-req+jwt" {
			t.Fatalf("%s: %d %s", scenario, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		claims, err := verifyRequestObject(t, server.URL, scenario, string(body))
		if err != nil {
			t.Fatalf("%s: request object does not verify: %v", scenario, err)
		}
		if !check(claims) {
			t.Fatalf("%s: claims do not break the scenario's rule: %v", scenario, claims)
		}
	}

	resp, body := postForm(t, server.URL+"/scenarios/vp-012/request", url.Values{"wallet_nonce": {"the-wallets-nonce"}}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("vp-012: %d %s", resp.StatusCode, body)
	}
	claims, err := verifyRequestObject(t, server.URL, "vp-012", string(body))
	if err != nil || claims["wallet_nonce"] == "the-wallets-nonce" || claims["wallet_nonce"] == nil {
		t.Fatalf("vp-012 must answer with a different wallet_nonce: %v %v", claims["wallet_nonce"], err)
	}

	resp, body = get(t, server.URL+"/scenarios/vp-004/request")
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") || decodeJSON(t, body)["request"] == nil {
		t.Fatalf("vp-004 must wrap the request object in JSON: %s %s", resp.Header.Get("Content-Type"), body)
	}

	_, body = get(t, server.URL+"/scenarios/cw-h017/request")
	if _, err := verifyRequestObject(t, server.URL, "cw-h017", string(body)); err == nil {
		t.Fatal("cw-h017's request object must not verify")
	}
}

// testAttestation is a Verifier Attestation JWT as an issuer other than the
// counterparty makes it for its own Verifier, whose key the counterparty does
// not hold.
type testAttestation struct {
	compact     string
	verifierKey *ecdsa.PrivateKey
}

const (
	testAttestationIssuer      = "https://issuer.example/oid4vp/verifier-attestation"
	testAttestationSubject     = "verifier.example"
	testAttestationRedirectURI = "https://verifier.example/oid4vp/response"
)

func issueTestAttestation(t *testing.T, typ string, change func(jwt.MapClaims)) testAttestation {
	t.Helper()
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}
	verifierKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate verifier key: %v", err)
	}
	now := time.Now()
	claims := jwt.MapClaims{
		"iss":           testAttestationIssuer,
		"sub":           testAttestationSubject,
		"cnf":           map[string]interface{}{"jwk": jose.JSONWebKey{Key: &verifierKey.PublicKey, KeyID: "verifier-key"}},
		"redirect_uris": []string{testAttestationRedirectURI},
		"iat":           now.Unix(),
		"exp":           now.Add(5 * time.Minute).Unix(),
	}
	change(claims)
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = typ
	compact, err := token.SignedString(issuerKey)
	if err != nil {
		t.Fatalf("sign test attestation: %v", err)
	}
	return testAttestation{compact: compact, verifierKey: verifierKey}
}

// servedAttestedRequest is a Request Object a verifier_attestation scenario
// served, with the JWT in its jwt JOSE header decoded.
type servedAttestedRequest struct {
	compact           string
	header            map[string]interface{}
	claims            jwt.MapClaims
	attestation       string
	attestationHeader map[string]interface{}
	attestationClaims jwt.MapClaims
}

func fetchAttestedRequest(t *testing.T, serverURL, scenario, attestation string) servedAttestedRequest {
	t.Helper()
	target := serverURL + "/scenarios/" + scenario + "/request"
	if attestation != "" {
		target += "?attestation=" + url.QueryEscape(attestation)
	}
	resp, body := get(t, target)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/oauth-authz-req+jwt" {
		t.Fatalf("%s: %d %s %s", scenario, resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	served := servedAttestedRequest{compact: string(body), claims: jwt.MapClaims{}, attestationClaims: jwt.MapClaims{}}
	token, _, err := jwt.NewParser().ParseUnverified(served.compact, served.claims)
	if err != nil {
		t.Fatalf("%s: request object: %v", scenario, err)
	}
	served.header = token.Header
	if served.header["typ"] != "oauth-authz-req+jwt" {
		t.Fatalf("%s: request object typ = %v", scenario, served.header["typ"])
	}
	served.attestation, _ = served.header["jwt"].(string)
	if served.attestation != "" {
		attested, _, err := jwt.NewParser().ParseUnverified(served.attestation, served.attestationClaims)
		if err != nil {
			t.Fatalf("%s: jwt JOSE header: %v", scenario, err)
		}
		served.attestationHeader = attested.Header
	}
	return served
}

// counterpartyRequestKey is the public key of the key the counterparty signs
// every Request Object with, as a DID Document of its publishes it.
func counterpartyRequestKey(t *testing.T, serverURL string) *ecdsa.PublicKey {
	t.Helper()
	_, body := get(t, serverURL+"/scenarios/vp-001/did.json")
	var document struct {
		VerificationMethod []struct {
			PublicKeyJwk json.RawMessage `json:"publicKeyJwk"`
		} `json:"verificationMethod"`
	}
	if err := json.Unmarshal(body, &document); err != nil || len(document.VerificationMethod) != 1 {
		t.Fatalf("did.json: %v %s", err, body)
	}
	var key jose.JSONWebKey
	if err := key.UnmarshalJSON(document.VerificationMethod[0].PublicKeyJwk); err != nil {
		t.Fatalf("publicKeyJwk: %v", err)
	}
	public, ok := key.Key.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("publicKeyJwk is a %T", key.Key)
	}
	return public
}

// signedBy reports whether key validates the ES256 signature of compact. It
// reads no claim, so an expired JWT can still be checked.
func signedBy(compact string, key *ecdsa.PublicKey) bool {
	_, err := jwt.NewParser(jwt.WithValidMethods([]string{"ES256"}), jwt.WithoutClaimsValidation()).
		Parse(compact, func(*jwt.Token) (interface{}, error) { return key, nil })
	return err == nil
}

// requireOwnAttestation checks an attestation the counterparty issued itself:
// its cnf key is the key that signed the Request Object, and its one x5c
// certificate names host, validates its signature and was issued by the
// counterparty's own CA.
func requireOwnAttestation(t *testing.T, scenario string, served servedAttestedRequest, requestKey *ecdsa.PublicKey, host string) {
	t.Helper()
	confirmation, _ := served.attestationClaims["cnf"].(map[string]interface{})
	encoded, err := json.Marshal(confirmation["jwk"])
	if err != nil {
		t.Fatalf("%s: cnf.jwk: %v", scenario, err)
	}
	var confirmed jose.JSONWebKey
	if err := confirmed.UnmarshalJSON(encoded); err != nil {
		t.Fatalf("%s: cnf.jwk: %v", scenario, err)
	}
	if public, ok := confirmed.Key.(*ecdsa.PublicKey); !ok || !public.Equal(requestKey) {
		t.Fatalf("%s: cnf.jwk is not the key that signs the counterparty's Request Objects", scenario)
	}
	chain, _ := served.attestationHeader["x5c"].([]interface{})
	if len(chain) != 1 {
		t.Fatalf("%s: x5c = %v, want one certificate", scenario, served.attestationHeader["x5c"])
	}
	der, err := base64.StdEncoding.DecodeString(chain[0].(string))
	if err != nil {
		t.Fatalf("%s: x5c: %v", scenario, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("%s: x5c: %v", scenario, err)
	}
	if err := leaf.VerifyHostname(host); err != nil {
		t.Fatalf("%s: the x5c certificate does not name %s: %v", scenario, host, err)
	}
	if leaf.IsCA || !strings.Contains(leaf.Issuer.CommonName, "Conformance Counterparty") {
		t.Fatalf("%s: the x5c certificate was issued by %q", scenario, leaf.Issuer.CommonName)
	}
	leafKey, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !signedBy(served.attestation, leafKey) {
		t.Fatalf("%s: the x5c certificate does not validate the attestation's signature", scenario)
	}
}

// Each verifier_attestation scenario that starts from an attestation another
// issuer made breaks one rule of OpenID4VP 1.0 Section 5.9.3 or Section 12
// and leaves the rest of the request as that issuer's Verifier would send it.
func TestAttestedRequestsBreakOneRuleEach(t *testing.T) {
	server := newTestServer(t)
	requestKey := counterpartyRequestKey(t, server.URL)
	issued := issueTestAttestation(t, "verifier-attestation+jwt", func(jwt.MapClaims) {})
	attestedClientID := "verifier_attestation:" + testAttestationSubject

	// replayed is true when the scenario carries the issued attestation
	// itself, and false when the counterparty signed one that copies it.
	for scenario, expect := range map[string]struct {
		replayed bool
		check    func(servedAttestedRequest) bool
	}{
		"vp-021": {replayed: true, check: func(r servedAttestedRequest) bool {
			return r.claims["client_id"] == "verifier_attestation:counterparty.test" && r.claims["response_uri"] == testAttestationRedirectURI
		}},
		"vp-022": {replayed: true, check: func(r servedAttestedRequest) bool {
			return r.claims["client_id"] == attestedClientID && r.claims["response_uri"] == testAttestationRedirectURI &&
				!signedBy(r.compact, &issued.verifierKey.PublicKey)
		}},
		"vp-024": {replayed: true, check: func(r servedAttestedRequest) bool {
			return r.claims["client_id"] == attestedClientID && r.claims["response_uri"] == "http://counterparty.test/scenarios/vp-024/response"
		}},
		"vp-023-other-ca": {check: func(r servedAttestedRequest) bool {
			exp, _ := r.attestationClaims["exp"].(float64)
			_, hasNotBefore := r.attestationClaims["nbf"]
			return r.attestationHeader["typ"] == "verifier-attestation+jwt" && time.Unix(int64(exp), 0).After(time.Now()) && !hasNotBefore
		}},
		"vp-026": {check: func(r servedAttestedRequest) bool {
			exp, _ := r.attestationClaims["exp"].(float64)
			return r.attestationHeader["typ"] == "verifier-attestation+jwt" && exp > 0 && time.Unix(int64(exp), 0).Before(time.Now().Add(-30*time.Minute))
		}},
		"vp-027": {check: func(r servedAttestedRequest) bool {
			exp, _ := r.attestationClaims["exp"].(float64)
			return r.attestationHeader["typ"] == "JWT" && time.Unix(int64(exp), 0).After(time.Now())
		}},
		"vp-028": {check: func(r servedAttestedRequest) bool {
			nbf, _ := r.attestationClaims["nbf"].(float64)
			return r.attestationHeader["typ"] == "verifier-attestation+jwt" && time.Unix(int64(nbf), 0).After(time.Now().Add(30*time.Minute))
		}},
	} {
		served := fetchAttestedRequest(t, server.URL, scenario, issued.compact)
		if !signedBy(served.compact, requestKey) {
			t.Fatalf("%s: the Request Object is not signed with the counterparty's key", scenario)
		}
		if expect.replayed {
			if served.attestation != issued.compact {
				t.Fatalf("%s: the jwt JOSE header is not the attestation the scenario was handed", scenario)
			}
		} else {
			if served.attestation == "" || served.attestation == issued.compact {
				t.Fatalf("%s: the jwt JOSE header must hold an attestation the counterparty signed", scenario)
			}
			if served.claims["client_id"] != attestedClientID || served.claims["response_uri"] != testAttestationRedirectURI {
				t.Fatalf("%s: the request is not the attested Verifier's: %v", scenario, served.claims)
			}
			redirectURIs, _ := served.attestationClaims["redirect_uris"].([]interface{})
			if served.attestationClaims["iss"] != testAttestationIssuer || served.attestationClaims["sub"] != testAttestationSubject ||
				len(redirectURIs) != 1 || redirectURIs[0] != testAttestationRedirectURI {
				t.Fatalf("%s: the attestation does not copy iss, sub and redirect_uris: %v", scenario, served.attestationClaims)
			}
			requireOwnAttestation(t, scenario, served, requestKey, "issuer.example")
		}
		if !expect.check(served) {
			t.Fatalf("%s: the request does not break the scenario's rule: %v %v %v", scenario, served.claims, served.attestationHeader, served.attestationClaims)
		}
	}

	served := fetchAttestedRequest(t, server.URL, "vp-022-no-jwt-header", issued.compact)
	if _, present := served.header["jwt"]; present || served.claims["client_id"] != attestedClientID || !signedBy(served.compact, requestKey) {
		t.Fatalf("vp-022-no-jwt-header must serve the attested Verifier's request with no jwt JOSE header: %v %v", served.header, served.claims)
	}
}

// The VP-023 request is valid throughout and needs no attestation handed to
// it: only its issuer is one no wallet trusts.
func TestVP023RequestIsValidExceptForItsIssuer(t *testing.T) {
	server := newTestServer(t)
	requestKey := counterpartyRequestKey(t, server.URL)
	served := fetchAttestedRequest(t, server.URL, "vp-023", "")
	if !signedBy(served.compact, requestKey) {
		t.Fatal("the Request Object is not signed with the counterparty's key")
	}
	if served.attestationHeader["typ"] != "verifier-attestation+jwt" {
		t.Fatalf("attestation typ = %v", served.attestationHeader["typ"])
	}
	if served.attestationClaims["iss"] != "http://counterparty.test/scenarios/vp-023/verifier-attestation" {
		t.Fatalf("attestation iss = %v", served.attestationClaims["iss"])
	}
	if served.claims["client_id"] != "verifier_attestation:counterparty.test" || served.attestationClaims["sub"] != "counterparty.test" {
		t.Fatalf("client_id %v does not name the attestation sub %v", served.claims["client_id"], served.attestationClaims["sub"])
	}
	redirectURIs, _ := served.attestationClaims["redirect_uris"].([]interface{})
	if len(redirectURIs) != 1 || redirectURIs[0] != served.claims["response_uri"] {
		t.Fatalf("redirect_uris %v does not list response_uri %v", redirectURIs, served.claims["response_uri"])
	}
	if exp, _ := served.attestationClaims["exp"].(float64); !time.Unix(int64(exp), 0).After(time.Now()) {
		t.Fatalf("attestation exp = %v", served.attestationClaims["exp"])
	}
	requireOwnAttestation(t, "vp-023", served, requestKey, "counterparty.test")
}

// A scenario that replays or copies an attestation refuses to serve a request
// without one it can use.
func TestAttestedRequestNeedsAVerifierAttestationJWT(t *testing.T) {
	server := newTestServer(t)
	for name, attestation := range map[string]string{
		"no attestation":     "",
		"not a JWT":          "not-a-jwt",
		"typ of a plain JWT": issueTestAttestation(t, "JWT", func(jwt.MapClaims) {}).compact,
		"no redirect_uris":   issueTestAttestation(t, "verifier-attestation+jwt", func(claims jwt.MapClaims) { delete(claims, "redirect_uris") }).compact,
		"no sub":             issueTestAttestation(t, "verifier-attestation+jwt", func(claims jwt.MapClaims) { delete(claims, "sub") }).compact,
		"longer than the limit": issueTestAttestation(t, "verifier-attestation+jwt", func(claims jwt.MapClaims) {
			claims["padding"] = strings.Repeat("a", maxAttestationLength)
		}).compact,
	} {
		target := server.URL + "/scenarios/vp-022/request"
		if attestation != "" {
			target += "?attestation=" + url.QueryEscape(attestation)
		}
		resp, body := get(t, target)
		if resp.StatusCode != http.StatusBadRequest || decodeJSON(t, body)["error"] != "invalid_request" {
			t.Fatalf("%s: %d %s", name, resp.StatusCode, body)
		}
	}
}

// The VP-031 Response Endpoint answers a served state with a redirect_uri
// that is a relative reference, where OpenID4VP 1.0 Section 8.2 defines an
// absolute URI, and carries a value that differs from one answer to the next.
func TestVP031ResponseReturnsARelativeRedirectURI(t *testing.T) {
	server := newTestServer(t)
	var returned []string
	for range 2 {
		_, body := get(t, server.URL+"/scenarios/vp-031/request")
		claims, err := verifyRequestObject(t, server.URL, "vp-031", string(body))
		if err != nil {
			t.Fatalf("vp-031 request: %v", err)
		}
		resp, body := postForm(t, server.URL+"/scenarios/vp-031/response", url.Values{"state": {claims["state"].(string)}, "vp_token": {"x"}}, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("served state: %d %s", resp.StatusCode, body)
		}
		redirectURI, _ := decodeJSON(t, body)["redirect_uri"].(string)
		parsed, err := url.Parse(redirectURI)
		if err != nil || redirectURI == "" || parsed.IsAbs() || parsed.Host != "" {
			t.Fatalf("redirect_uri = %q (%v), want a relative reference", redirectURI, err)
		}
		if !strings.HasPrefix(parsed.Fragment, "response_code=") || len(parsed.Fragment) < len("response_code=")+16 {
			t.Fatalf("redirect_uri fragment = %q, want a response_code value", parsed.Fragment)
		}
		returned = append(returned, redirectURI)
	}
	if returned[0] == returned[1] {
		t.Fatalf("two answers carry the same redirect_uri %q", returned[0])
	}
	if resp, body := postForm(t, server.URL+"/scenarios/vp-031/response", url.Values{"state": {"unknown"}, "vp_token": {"x"}}, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown state: %d %s", resp.StatusCode, body)
	}
}

// The scenarios the wallet answers with an Authorization Error Response
// (OpenID4VP 1.0 Section 8.5) receive it at /response: a served state with an
// error parameter is answered 200 with a JSON object, once.
func TestErrorResponseRoutesAcceptOnlyAServedStateWithAnError(t *testing.T) {
	server := newTestServer(t)
	for _, scenario := range []string{"vp-011", "vp-036", "vp-037"} {
		responseURI := server.URL + "/scenarios/" + scenario + "/response"
		served := func() string {
			_, body := get(t, server.URL+"/scenarios/"+scenario+"/request")
			claims, err := verifyRequestObject(t, server.URL, scenario, string(body))
			if err != nil {
				t.Fatalf("%s request: %v", scenario, err)
			}
			if route := "/scenarios/" + scenario + "/response"; !strings.HasSuffix(claims["response_uri"].(string), route) {
				t.Fatalf("%s response_uri = %v, want the route %s", scenario, claims["response_uri"], route)
			}
			return claims["state"].(string)
		}

		state := served()
		if resp, body := postForm(t, responseURI, url.Values{"state": {"unknown"}, "error": {"invalid_request"}}, nil); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s unknown state: %d %s", scenario, resp.StatusCode, body)
		}
		resp, body := postForm(t, responseURI, url.Values{"state": {state}, "error": {"invalid_request"}}, nil)
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
			t.Fatalf("%s served state: %d %s %s", scenario, resp.StatusCode, resp.Header.Get("Content-Type"), body)
		}
		if answer := decodeJSON(t, body); len(answer) != 0 {
			t.Fatalf("%s answer = %v, want an empty JSON object", scenario, answer)
		}
		if resp, _ := postForm(t, responseURI, url.Values{"state": {state}, "error": {"invalid_request"}}, nil); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: a state must be answered once", scenario)
		}
		if resp, body := postForm(t, responseURI, url.Values{"state": {served()}}, nil); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s response without error: %d %s", scenario, resp.StatusCode, body)
		}
	}
}

func TestVP003ResponseAcceptsOnlyAServedState(t *testing.T) {
	server := newTestServer(t)
	_, body := get(t, server.URL+"/scenarios/vp-003/request")
	claims, err := verifyRequestObject(t, server.URL, "vp-003", string(body))
	if err != nil {
		t.Fatalf("vp-003 request: %v", err)
	}
	state := claims["state"].(string)
	if resp, body := postForm(t, server.URL+"/scenarios/vp-003/response", url.Values{"state": {"unknown"}, "vp_token": {"x"}}, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown state: %d %s", resp.StatusCode, body)
	}
	if resp, body := postForm(t, server.URL+"/scenarios/vp-003/response", url.Values{"state": {state}, "vp_token": {"x"}}, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("served state: %d %s", resp.StatusCode, body)
	}
	if resp, _ := postForm(t, server.URL+"/scenarios/vp-003/response", url.Values{"state": {state}, "vp_token": {"x"}}, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatal("a state must be answered once")
	}
}

func TestIssuerMetadataBreaksOneRuleEach(t *testing.T) {
	server := newTestServer(t)
	metadata := func(scenario string) map[string]interface{} {
		resp, body := get(t, server.URL+"/.well-known/openid-credential-issuer/scenarios/"+scenario)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s metadata: %d", scenario, resp.StatusCode)
		}
		return decodeJSON(t, body)
	}
	base := "http://counterparty.test/scenarios/"
	if got := metadata("ci-010")["credential_issuer"]; got != base+"ci-010" {
		t.Fatalf("ci-010 credential_issuer = %v", got)
	}
	if got := metadata("cw-024")["credential_issuer"]; got != base+"cw-024/" {
		t.Fatalf("cw-024 credential_issuer = %v, want a trailing slash", got)
	}
	if got := metadata("cw-010")["authorization_servers"]; len(got.([]interface{})) != 1 {
		t.Fatalf("cw-010 authorization_servers = %v", got)
	}
	configuration := metadata("cw-101")["credential_configurations_supported"].(map[string]interface{})[counterpartyConfigurationID].(map[string]interface{})
	required := configuration["proof_types_supported"].(map[string]interface{})["jwt"].(map[string]interface{})["key_attestations_required"].(map[string]interface{})
	if required["key_storage"] == nil || required["user_authentication"] == nil {
		t.Fatalf("cw-101 key_attestations_required = %v", required)
	}

	resp, body := get(t, server.URL+"/.well-known/oauth-authorization-server/scenarios/cw-h003")
	as := decodeJSON(t, body)
	if resp.StatusCode != http.StatusOK || as["require_pushed_authorization_requests"] != true ||
		len(as["code_challenge_methods_supported"].([]interface{})) != 1 || as["code_challenge_methods_supported"].([]interface{})[0] != "plain" {
		t.Fatalf("cw-h003 authorization server metadata = %v", as)
	}
	resp, body = get(t, server.URL+"/.well-known/oauth-authorization-server/scenarios/cw-h004")
	as = decodeJSON(t, body)
	algs, _ := as["dpop_signing_alg_values_supported"].([]interface{})
	methods, _ := as["token_endpoint_auth_methods_supported"].([]interface{})
	if resp.StatusCode != http.StatusOK || as["token_endpoint"] != base+"cw-h004/token" ||
		len(algs) != 1 || algs[0] != "ES256" || len(methods) != 1 || methods[0] != "attest_jwt_client_auth" {
		t.Fatalf("cw-h004 authorization server metadata must advertise DPoP and attest_jwt_client_auth: %v", as)
	}

	if got := metadata("asm-016")["authorization_servers"].([]interface{}); len(got) != 1 || got[0] != base+"asm-016/" {
		t.Fatalf("asm-016 authorization_servers = %v, want one identifier with a trailing slash", got)
	}
	for scenario, wantIssuer := range map[string]string{"asm-016": base + "asm-016/", "asm-017": base + "asm-017/", "iss-014": base + "iss-014"} {
		if _, listed := metadata(scenario)["authorization_servers"]; listed != (scenario == "asm-016") {
			t.Fatalf("%s lists authorization_servers: %t", scenario, listed)
		}
		resp, body = get(t, server.URL+"/.well-known/oauth-authorization-server/scenarios/"+scenario)
		as = decodeJSON(t, body)
		methods, _ := as["code_challenge_methods_supported"].([]interface{})
		if resp.StatusCode != http.StatusOK || as["issuer"] != wantIssuer || as["authorization_endpoint"] != base+scenario+"/authorize" ||
			len(methods) != 1 || methods[0] != "S256" {
			t.Fatalf("%s authorization server metadata = %v", scenario, as)
		}
		for _, absent := range []string{"authorization_response_iss_parameter_supported", "pushed_authorization_request_endpoint"} {
			if _, present := as[absent]; present {
				t.Fatalf("%s authorization server metadata carries %s", scenario, absent)
			}
		}
		// The location RFC 8414 Section 3.1 gives has no terminating slash.
		if resp, _ := get(t, server.URL+"/.well-known/oauth-authorization-server/scenarios/"+scenario+"/"); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s metadata with a terminating slash: %d, want 404", scenario, resp.StatusCode)
		}
		if resp, _ := get(t, server.URL+"/scenarios/"+scenario+"/authorize"); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s authorization endpoint: %d, want 400", scenario, resp.StatusCode)
		}
	}

	offer := func(scenario string) map[string]interface{} {
		_, body := get(t, server.URL+"/scenarios/"+scenario+"/credential-offer")
		return decodeJSON(t, body)["grants"].(map[string]interface{})["urn:ietf:params:oauth:grant-type:pre-authorized_code"].(map[string]interface{})
	}
	if txCode, ok := offer("cw-006")["tx_code"].(map[string]interface{}); !ok || len(txCode) != 0 {
		t.Fatalf("cw-006 offer must carry an empty tx_code object: %v", txCode)
	}
	if hint := offer("cw-010")["authorization_server"]; hint != base+"cw-010/as-unlisted" {
		t.Fatalf("cw-010 offer authorization_server = %v", hint)
	}
}

// redeemOffer runs a scenario's offer and token request, returning the
// access token.
func redeemOffer(t *testing.T, serverURL, scenario string) string {
	t.Helper()
	_, body := get(t, serverURL+"/scenarios/"+scenario+"/credential-offer")
	code := decodeJSON(t, body)["grants"].(map[string]interface{})["urn:ietf:params:oauth:grant-type:pre-authorized_code"].(map[string]interface{})["pre-authorized_code"].(string)
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:pre-authorized_code"}, "pre-authorized_code": {code}}
	resp, body := postForm(t, serverURL+"/scenarios/"+scenario+"/token", form, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s token: %d %s", scenario, resp.StatusCode, body)
	}
	if resp, _ := postForm(t, serverURL+"/scenarios/"+scenario+"/token", form, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("%s: a pre-authorized code must redeem once", scenario)
	}
	return decodeJSON(t, body)["access_token"].(string)
}

// TestCWH004ChallengesWithoutADPoPNonceHeader sends the DPoP-bound Token
// Request a wallet would and checks the answer is RFC 9449 Section 8's
// use_dpop_nonce error with no DPoP-Nonce header, that the code stays live
// for the retry no wallet can make, and that a request without a DPoP proof
// is refused rather than challenged.
func TestCWH004ChallengesWithoutADPoPNonceHeader(t *testing.T) {
	server := newTestServer(t)
	_, body := get(t, server.URL+"/scenarios/cw-h004/credential-offer")
	offer := decodeJSON(t, body)
	if offer["credential_issuer"] != "http://counterparty.test/scenarios/cw-h004" {
		t.Fatalf("cw-h004 offer credential_issuer = %v", offer["credential_issuer"])
	}
	code := offer["grants"].(map[string]interface{})["urn:ietf:params:oauth:grant-type:pre-authorized_code"].(map[string]interface{})["pre-authorized_code"].(string)
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:pre-authorized_code"}, "pre-authorized_code": {code}}
	tokenURL := server.URL + "/scenarios/cw-h004/token"
	dpop := http.Header{"DPoP": {"eyJ0eXAiOiJkcG9wK2p3dCJ9.e30.unverified"}}

	resp, body := postForm(t, tokenURL, form, nil)
	if resp.StatusCode != http.StatusBadRequest || decodeJSON(t, body)["error"] != "invalid_request" {
		t.Fatalf("a Token Request without a DPoP proof must be refused, not challenged: %d %s", resp.StatusCode, body)
	}
	unknown := url.Values{"grant_type": form["grant_type"], "pre-authorized_code": {"unknown"}}
	if resp, body := postForm(t, tokenURL, unknown, dpop); resp.StatusCode != http.StatusBadRequest || decodeJSON(t, body)["error"] != "invalid_grant" {
		t.Fatalf("an unknown code must be refused: %d %s", resp.StatusCode, body)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		resp, body := postForm(t, tokenURL, form, dpop)
		if resp.StatusCode != http.StatusBadRequest || decodeJSON(t, body)["error"] != "use_dpop_nonce" {
			t.Fatalf("attempt %d: %d %s, want 400 use_dpop_nonce", attempt, resp.StatusCode, body)
		}
		if _, present := resp.Header["Dpop-Nonce"]; present {
			t.Fatalf("attempt %d: the challenge must carry no DPoP-Nonce header, got %q", attempt, resp.Header.Get("DPoP-Nonce"))
		}
		if resp.Header.Get("X-Conformance-Counterparty") != notice {
			t.Fatalf("attempt %d: missing the counterparty notice header", attempt)
		}
	}
}

// TestCWH021IssuesACredentialUnderAnUntrustedCA checks the Credential is one a
// wallet can refuse for its trust anchor alone: it verifies with its x5c leaf,
// which names the iss, and x5c holds no self-signed certificate.
func TestCWH021IssuesACredentialUnderAnUntrustedCA(t *testing.T) {
	server := newTestServer(t)
	accessToken := redeemOffer(t, server.URL, "cw-h021")
	if resp, _ := postForm(t, server.URL+"/scenarios/cw-h021/credential", nil, http.Header{"Authorization": {"Bearer wrong"}}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an unknown access token must be refused, got %d", resp.StatusCode)
	}
	resp, body := postForm(t, server.URL+"/scenarios/cw-h021/credential", nil, http.Header{"Authorization": {"Bearer " + accessToken}})
	credentials, _ := decodeJSON(t, body)["credentials"].([]interface{})
	if resp.StatusCode != http.StatusOK || len(credentials) != 1 {
		t.Fatalf("cw-h021 credential response: %d %s", resp.StatusCode, body)
	}
	serialized, _ := credentials[0].(map[string]interface{})["credential"].(string)
	var leaf *x509.Certificate
	token, err := jwt.Parse(strings.TrimSuffix(serialized, "~"), func(token *jwt.Token) (interface{}, error) {
		x5c, _ := token.Header["x5c"].([]interface{})
		if token.Header["typ"] != "dc+sd-jwt" || len(x5c) != 1 {
			return nil, fmt.Errorf("header = %v", token.Header)
		}
		der, err := base64.StdEncoding.DecodeString(x5c[0].(string))
		if err != nil {
			return nil, err
		}
		leaf, err = x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		return leaf.PublicKey, nil
	}, jwt.WithValidMethods([]string{"ES256"}))
	if err != nil {
		t.Fatalf("the credential must verify with its x5c leaf: %v", err)
	}
	issuer := token.Claims.(jwt.MapClaims)["iss"]
	if issuer != "http://counterparty.test/scenarios/cw-h021" || len(leaf.URIs) != 1 || leaf.URIs[0].String() != issuer {
		t.Fatalf("iss = %v and the certificate names %v, want the scenario's Credential Issuer in both", issuer, leaf.URIs)
	}
	if leaf.IsCA || leaf.CheckSignatureFrom(leaf) == nil {
		t.Fatal("x5c must leave the trust anchor out")
	}
}

func TestCI010CredentialEndpointAnswersAnEmptyCredentialsArray(t *testing.T) {
	server := newTestServer(t)
	accessToken := redeemOffer(t, server.URL, "ci-010")
	if resp, _ := postForm(t, server.URL+"/scenarios/ci-010/credential", nil, http.Header{"Authorization": {"Bearer wrong"}}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an unknown access token must be refused, got %d", resp.StatusCode)
	}
	resp, body := postForm(t, server.URL+"/scenarios/ci-010/credential", nil, http.Header{"Authorization": {"Bearer " + accessToken}})
	credentials, ok := decodeJSON(t, body)["credentials"].([]interface{})
	if resp.StatusCode != http.StatusOK || !ok || len(credentials) != 0 {
		t.Fatalf("ci-010 credential response: %d %s", resp.StatusCode, body)
	}
}

// TestCW072EncryptsTheResponseWithAnUnnegotiatedAlgorithm sends the
// encrypted Credential Request a wallet would and checks the response is a
// JWE under ECDH-ES+A256KW to the wallet's key, not the negotiated ECDH-ES.
// encryptedCredentialRequest redeems scenario's offer and sends the encrypted
// Credential Request a wallet would, asking for an encrypted response to a
// fresh P-256 key, which it returns with the response.
func encryptedCredentialRequest(t *testing.T, serverURL, scenario string) (*ecdsa.PrivateKey, *http.Response, []byte) {
	t.Helper()
	accessToken := redeemOffer(t, serverURL, scenario)

	_, body := get(t, serverURL+"/.well-known/openid-credential-issuer/scenarios/"+scenario)
	var metadata struct {
		RequestEncryption struct {
			JWKS jose.JSONWebKeySet `json:"jwks"`
		} `json:"credential_request_encryption"`
	}
	if err := json.Unmarshal(body, &metadata); err != nil || len(metadata.RequestEncryption.JWKS.Keys) != 1 {
		t.Fatalf("%s credential_request_encryption: %v %s", scenario, err, body)
	}
	walletKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	walletJWK := jose.JSONWebKey{Key: &walletKey.PublicKey, Algorithm: "ECDH-ES", Use: "enc", KeyID: "wallet-response"}
	plaintext, _ := json.Marshal(map[string]interface{}{
		"credential_configuration_id":    counterpartyConfigurationID,
		"credential_response_encryption": map[string]interface{}{"jwk": walletJWK, "enc": "A256GCM"},
	})
	issuerKey := metadata.RequestEncryption.JWKS.Keys[0]
	encrypter, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.ECDH_ES, Key: issuerKey.Key, KeyID: issuerKey.KeyID}, nil)
	if err != nil {
		t.Fatalf("NewEncrypter: %v", err)
	}
	object, _ := encrypter.Encrypt(plaintext)
	compact, _ := object.CompactSerialize()

	req, _ := http.NewRequest(http.MethodPost, serverURL+"/scenarios/"+scenario+"/credential", strings.NewReader(compact))
	req.Header.Set("Content-Type", "application/jwt")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST credential: %v", err)
	}
	defer resp.Body.Close()
	responseBody, _ := io.ReadAll(resp.Body)
	return walletKey, resp, responseBody
}

// TestCW072PlaintextAnswersAnEncryptedRequestInTheClear checks the second
// cw-072 case: the encrypted Credential Request that asked for an encrypted
// response is answered as plaintext application/json, deferring issuance.
func TestCW072PlaintextAnswersAnEncryptedRequestInTheClear(t *testing.T) {
	server := newTestServer(t)
	_, resp, responseBody := encryptedCredentialRequest(t, server.URL, "cw-072-plaintext")
	if resp.StatusCode != http.StatusAccepted || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("cw-072-plaintext credential response: %d %s %s", resp.StatusCode, resp.Header.Get("Content-Type"), responseBody)
	}
	response := decodeJSON(t, responseBody)
	if response["transaction_id"] == "" || response["credentials"] != nil || !strings.Contains(fmt.Sprint(response["conformance_counterparty"]), "plaintext") {
		t.Fatalf("cw-072-plaintext response must defer issuance in the clear and say so: %s", responseBody)
	}
}

func TestCW072EncryptsTheResponseWithAnUnnegotiatedAlgorithm(t *testing.T) {
	server := newTestServer(t)
	walletKey, resp, responseBody := encryptedCredentialRequest(t, server.URL, "cw-072")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/jwt" {
		t.Fatalf("cw-072 credential response: %d %s %s", resp.StatusCode, resp.Header.Get("Content-Type"), responseBody)
	}
	if _, err := jose.ParseEncrypted(string(responseBody), []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A256GCM}); err == nil {
		t.Fatal("a wallet that negotiated ECDH-ES must not be able to parse the response as ECDH-ES")
	}
	response, err := jose.ParseEncrypted(string(responseBody), []jose.KeyAlgorithm{jose.ECDH_ES_A256KW}, []jose.ContentEncryption{jose.A256GCM})
	if err != nil {
		t.Fatalf("parse as ECDH-ES+A256KW: %v", err)
	}
	if decrypted, err := response.Decrypt(walletKey); err != nil || !strings.Contains(string(decrypted), "carries no Credential") {
		t.Fatalf("decrypt with the wallet key: %v %s", err, decrypted)
	}
}
