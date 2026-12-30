package main

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// The verifier role: request objects the hosted wallet fetches by
// request_uri. Each is signed ES256 by the counterparty's own key under the
// decentralized_identifier Client Identifier Prefix (OpenID4VP 1.0 Section
// 5.9.3), with a did:web DID Document per scenario, so a wallet can verify
// it; each scenario then breaks exactly one rule. The requests under the
// verifier_attestation prefix are the exception, and are described at
// registerVerifierAttestationRoutes.

// requestObjectLifetime is how long a served request object stays valid.
const requestObjectLifetime = 5 * time.Minute

// verifierScenarios lists the scenarios that publish a DID Document.
var verifierScenarios = map[string]bool{
	"vp-001": true, "vp-002": true, "vp-003": true, "vp-004": true,
	"vp-011": true, "vp-012": true, "vp-020": true, "vp-031": true, "vp-036": true,
	"vp-037": true, "cw-h017": true,
}

func (c *counterparty) registerVerifierRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /scenarios/{scenario}/did.json", c.handleDIDDocument)
	// VP-001: a Client Identifier Prefix that OpenID4VP 1.0 does not define,
	// with the removed client_id_scheme parameter claiming pre-registration.
	mux.HandleFunc("GET /scenarios/vp-001/request", c.serveRequestObject("vp-001", func(claims jwt.MapClaims) {
		claims["client_id"] = "entity_id:" + c.scenarioURL("vp-001")
		claims["client_id_scheme"] = "pre-registered"
	}))
	// VP-002: an unrecognized Client Identifier Prefix.
	mux.HandleFunc("GET /scenarios/vp-002/request", c.serveRequestObject("vp-002", func(claims jwt.MapClaims) {
		claims["client_id"] = "unregistered_prefix:" + c.scenarioURL("vp-002")
	}))
	// VP-003: a valid, verifiable request carrying parameters the wallet does
	// not recognize, answered at /response.
	mux.HandleFunc("GET /scenarios/vp-003/request", c.serveRequestObject("vp-003", func(claims jwt.MapClaims) {
		claims["x_protocolsoup_extension"] = map[string]interface{}{"note": "a parameter no specification defines"}
		claims["client_id_scheme"] = "redirect_uri"
		claims["presentation_definition"] = map[string]interface{}{"id": "removed-draft-parameter", "input_descriptors": []interface{}{}}
		c.rememberState("vp-003", claims["state"].(string))
	}))
	mux.HandleFunc("POST /scenarios/vp-003/response", c.receiveAuthorizationResponse("vp-003", func() map[string]interface{} {
		return map[string]interface{}{}
	}))
	// VP-031: a valid, verifiable request whose Response Endpoint answers
	// with a redirect_uri that is a relative reference, not the absolute URI
	// OpenID4VP 1.0 Section 8.2 defines.
	mux.HandleFunc("GET /scenarios/vp-031/request", c.serveRequestObject("vp-031", func(claims jwt.MapClaims) {
		c.rememberState("vp-031", claims["state"].(string))
	}))
	mux.HandleFunc("POST /scenarios/vp-031/response", c.receiveAuthorizationResponse("vp-031", func() map[string]interface{} {
		return map[string]interface{}{"redirect_uri": "/scenarios/vp-031/continue#response_code=" + randomToken()}
	}))
	// VP-004: the signed request wrapped in JSON and served as
	// application/json instead of application/oauth-authz-req+jwt.
	mux.HandleFunc("GET /scenarios/vp-004/request", c.handleVP004Request)
	// VP-011: a transaction_data entry of a type the wallet cannot support.
	// The wallet's Authorization Error Response is received at /response.
	mux.HandleFunc("GET /scenarios/vp-011/request", c.serveRequestObject("vp-011", func(claims jwt.MapClaims) {
		transaction, _ := json.Marshal(map[string]interface{}{
			"type":           c.scenarioURL("vp-011") + "/transaction-type",
			"credential_ids": []string{dcqlCredentialID},
		})
		claims["transaction_data"] = []string{base64.RawURLEncoding.EncodeToString(transaction)}
		c.rememberState("vp-011", claims["state"].(string))
	}))
	mux.HandleFunc("POST /scenarios/vp-011/response", c.receiveAuthorizationErrorResponse("vp-011"))
	// VP-036: a redirect_uri beside the response_uri of a direct_post
	// request, which OpenID4VP 1.0 Section 8.2 has the Wallet answer with
	// invalid_request.
	mux.HandleFunc("GET /scenarios/vp-036/request", c.serveRequestObject("vp-036", func(claims jwt.MapClaims) {
		claims["redirect_uri"] = c.scenarioURL("vp-036") + "/callback"
		c.rememberState("vp-036", claims["state"].(string))
	}))
	mux.HandleFunc("POST /scenarios/vp-036/response", c.receiveAuthorizationErrorResponse("vp-036"))
	// VP-037: a direct_post.jwt request whose client_metadata carries no
	// jwks, so the Wallet has no key to encrypt its response to (OpenID4VP
	// 1.0 Section 8.3).
	mux.HandleFunc("GET /scenarios/vp-037/request", c.serveRequestObject("vp-037", func(claims jwt.MapClaims) {
		claims["response_mode"] = "direct_post.jwt"
		c.rememberState("vp-037", claims["state"].(string))
	}))
	mux.HandleFunc("POST /scenarios/vp-037/response", c.receiveAuthorizationErrorResponse("vp-037"))
	// VP-012: POST retrieval answered with a wallet_nonce other than the one
	// the wallet sent.
	mux.HandleFunc("POST /scenarios/vp-012/request", c.serveRequestObject("vp-012", func(claims jwt.MapClaims) {
		claims["wallet_nonce"] = "conformance-counterparty-mismatched-nonce"
	}))
	// VP-020: a signed Request Object under the redirect_uri Client Identifier
	// Prefix. OpenID4VP 1.0 Section 5.9.3: "Requests using the redirect_uri
	// Client Identifier Prefix cannot be signed because there is no method
	// for the Wallet to obtain a trusted key for verification." The
	// signature is valid and its key is published, yet nothing associates
	// that key with the client the prefix names.
	mux.HandleFunc("GET /scenarios/vp-020/request", c.serveRequestObject("vp-020", func(claims jwt.MapClaims) {
		clientID := "redirect_uri:" + c.scenarioURL("vp-020") + "/response"
		claims["client_id"] = clientID
		claims["iss"] = clientID
	}))
	// CW-H017: an ES256 request object whose signature does not verify.
	mux.HandleFunc("GET /scenarios/cw-h017/request", c.handleCWH017Request)
	c.registerVerifierAttestationRoutes(mux)
}

// registerVerifierAttestationRoutes serves the requests under the
// verifier_attestation Client Identifier Prefix (OpenID4VP 1.0 Section 5.9.3,
// Section 12). A wallet accepts a Verifier Attestation JWT only from an
// issuer it trusts, so all but one of these start from an attestation that
// issuer gave its own Verifier: the conformance client reads it from a
// Request Object that Verifier created and passes it in the attestation
// query parameter. A scenario replays that attestation in a request of the
// counterparty's own, or copies its iss, sub and redirect_uris into an
// attestation the counterparty signs itself, and breaks one rule.
func (c *counterparty) registerVerifierAttestationRoutes(mux *http.ServeMux) {
	// VP-021: the attestation of another Verifier. The Client Identifier
	// names the counterparty, and sub does not.
	mux.HandleFunc("GET /scenarios/vp-021/request", c.serveAttestedRequest("vp-021", func(_ *issuedAttestation, request *attestedRequest) error {
		clientID := verifierAttestationPrefix + c.host
		request.claims["client_id"] = clientID
		request.claims["iss"] = clientID
		return nil
	}))
	// VP-022: the attested Verifier's request, signed with the counterparty's
	// key and not the key in the cnf claim.
	mux.HandleFunc("GET /scenarios/vp-022/request", c.serveAttestedRequest("vp-022", func(*issuedAttestation, *attestedRequest) error {
		return nil
	}))
	// VP-022: the same request with no jwt JOSE header.
	mux.HandleFunc("GET /scenarios/vp-022-no-jwt-header/request", c.serveAttestedRequest("vp-022-no-jwt-header", func(_ *issuedAttestation, request *attestedRequest) error {
		request.attestation = ""
		return nil
	}))
	// VP-023: a request that is valid throughout, with an attestation from
	// the counterparty's own issuer.
	mux.HandleFunc("GET /scenarios/vp-023/request", c.handleVP023Request)
	// VP-023: an attestation that names the trusted issuer in iss and is
	// signed under the counterparty's CA.
	mux.HandleFunc("GET /scenarios/vp-023-other-ca/request", c.serveAttestedRequest("vp-023-other-ca", func(issued *issuedAttestation, request *attestedRequest) error {
		return c.attestItself(issued, request, func(*ownAttestation) {})
	}))
	// VP-024: the attested Verifier's request with a response_uri that is not
	// a redirect_uris entry of its attestation.
	mux.HandleFunc("GET /scenarios/vp-024/request", c.serveAttestedRequest("vp-024", func(_ *issuedAttestation, request *attestedRequest) error {
		request.claims["response_uri"] = c.scenarioURL("vp-024") + "/response"
		return nil
	}))
	// VP-026: an attestation whose exp passed an hour ago.
	mux.HandleFunc("GET /scenarios/vp-026/request", c.serveAttestedRequest("vp-026", func(issued *issuedAttestation, request *attestedRequest) error {
		return c.attestItself(issued, request, func(attestation *ownAttestation) {
			now := time.Now().UTC()
			attestation.claims["iat"] = now.Add(-2 * time.Hour).Unix()
			attestation.claims["exp"] = now.Add(-time.Hour).Unix()
		})
	}))
	// VP-027: an attestation whose typ JOSE header is JWT.
	mux.HandleFunc("GET /scenarios/vp-027/request", c.serveAttestedRequest("vp-027", func(issued *issuedAttestation, request *attestedRequest) error {
		return c.attestItself(issued, request, func(attestation *ownAttestation) {
			attestation.typ = "JWT"
		})
	}))
	// VP-028: an attestation whose nbf is an hour from now.
	mux.HandleFunc("GET /scenarios/vp-028/request", c.serveAttestedRequest("vp-028", func(issued *issuedAttestation, request *attestedRequest) error {
		return c.attestItself(issued, request, func(attestation *ownAttestation) {
			attestation.claims["nbf"] = time.Now().UTC().Add(time.Hour).Unix()
		})
	}))
}

// dcqlCredentialID names the one Credential Query in every request.
const dcqlCredentialID = "degree"

// productionDegreeVCT is the vct of the University Degree SD-JWT VC the
// production issuer issues; requests ask for it so the hosted wallet can
// present a Credential it really holds.
const productionDegreeVCT = "https://protocolsoup.com/credentials/university_degree"

func (c *counterparty) scenarioURL(scenario string) string {
	return c.baseURL + "/scenarios/" + scenario
}

// scenarioDID is the did:web identifier whose DID Document is served at
// /scenarios/<scenario>/did.json, as the did:web method resolves it.
func (c *counterparty) scenarioDID(scenario string) string {
	return "did:web:" + strings.ReplaceAll(c.host, ":", "%3A") + ":scenarios:" + scenario
}

func (c *counterparty) handleDIDDocument(w http.ResponseWriter, r *http.Request) {
	scenario := r.PathValue("scenario")
	if !verifierScenarios[scenario] {
		http.NotFound(w, r)
		return
	}
	did := c.scenarioDID(scenario)
	methodID := did + "#request-signing"
	document := map[string]interface{}{
		"@context": []string{"https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"},
		"id":       did,
		"verificationMethod": []map[string]interface{}{{
			"id":           methodID,
			"type":         "JsonWebKey2020",
			"controller":   did,
			"publicKeyJwk": c.signingJWK,
		}},
		"assertionMethod": []string{methodID},
		"authentication":  []string{methodID},
	}
	body, err := json.Marshal(document)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/did+json")
	_, _ = w.Write(body)
}

// requestClaims is a well-formed OpenID4VP 1.0 request for one dc+sd-jwt
// University Degree Credential, answered by direct_post to the scenario's
// /response route.
func (c *counterparty) requestClaims(scenario string) jwt.MapClaims {
	now := time.Now().UTC()
	clientID := "decentralized_identifier:" + c.scenarioDID(scenario)
	return jwt.MapClaims{
		"iss":           clientID,
		"aud":           "https://self-issued.me/v2",
		"client_id":     clientID,
		"response_type": "vp_token",
		"response_mode": "direct_post",
		"response_uri":  c.scenarioURL(scenario) + "/response",
		"nonce":         randomToken(),
		"state":         randomToken(),
		"jti":           randomToken(),
		"iat":           now.Unix(),
		"exp":           now.Add(requestObjectLifetime).Unix(),
		"dcql_query": map[string]interface{}{"credentials": []map[string]interface{}{{
			"id":     dcqlCredentialID,
			"format": "dc+sd-jwt",
			"meta":   map[string]interface{}{"vct_values": []string{productionDegreeVCT}},
		}}},
		"client_metadata": map[string]interface{}{
			"client_name": "ProtocolSoup Conformance Counterparty",
			"vp_formats_supported": map[string]interface{}{
				"dc+sd-jwt": map[string]interface{}{
					"sd-jwt_alg_values": []string{"ES256"},
					"kb-jwt_alg_values": []string{"ES256"},
				},
			},
		},
	}
}

// signRequestObject signs claims as an oauth-authz-req+jwt with the key the
// scenario's DID Document publishes.
func (c *counterparty) signRequestObject(scenario string, claims jwt.MapClaims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = "oauth-authz-req+jwt"
	token.Header["kid"] = c.scenarioDID(scenario) + "#request-signing"
	return token.SignedString(c.signingKey)
}

// serveRequestObject answers a request_uri retrieval with the scenario's
// request object, built from the template and changed by alter.
func (c *counterparty) serveRequestObject(scenario string, alter func(jwt.MapClaims)) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		claims := c.requestClaims(scenario)
		alter(claims)
		signed, err := c.signRequestObject(scenario, claims)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeRequestObject(w, signed)
	}
}

func writeRequestObject(w http.ResponseWriter, compact string) {
	w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
	_, _ = w.Write([]byte(compact))
}

func (c *counterparty) handleVP004Request(w http.ResponseWriter, _ *http.Request) {
	signed, err := c.signRequestObject("vp-004", c.requestClaims("vp-004"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"request": signed})
}

func (c *counterparty) handleCWH017Request(w http.ResponseWriter, _ *http.Request) {
	claims := c.requestClaims("cw-h017")
	signed, err := c.signRequestObject("cw-h017", claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Change one claim after signing, so the ES256 signature no longer
	// covers the payload.
	claims["state"] = "altered-after-signing"
	payload, err := json.Marshal(claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	parts := strings.Split(signed, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString(payload)
	writeRequestObject(w, strings.Join(parts, "."))
}

// receiveAuthorizationResponse receives the wallet's Authorization Response
// to a scenario's request (OpenID4VP 1.0 Section 8.2) and answers it with
// reply. The counterparty only checks that state names a request it served
// for that scenario; it does not verify the presentation.
func (c *counterparty) receiveAuthorizationResponse(scenario string, reply func() map[string]interface{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": err.Error()})
			return
		}
		if !c.consumeState(scenario, r.PostForm.Get("state")) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "state does not name a request this counterparty served"})
			return
		}
		if strings.TrimSpace(r.PostForm.Get("vp_token")) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "vp_token is required"})
			return
		}
		writeJSON(w, http.StatusOK, reply())
	}
}

// receiveAuthorizationErrorResponse receives the Authorization Error Response
// the wallet answers a scenario's request with (OpenID4VP 1.0 Section 8.5),
// form-encoded as Section 8.2 defines, and answers 200 with an empty JSON
// object. state has to name a request the counterparty served for that
// scenario, and error has to be present.
func (c *counterparty) receiveAuthorizationErrorResponse(scenario string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": err.Error()})
			return
		}
		if !c.consumeState(scenario, r.PostForm.Get("state")) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "state does not name a request this counterparty served"})
			return
		}
		if strings.TrimSpace(r.PostForm.Get("error")) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "error is required"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{})
	}
}

const (
	// verifierAttestationPrefix starts a Client Identifier under the
	// verifier_attestation Client Identifier Prefix.
	verifierAttestationPrefix = "verifier_attestation:"
	// verifierAttestationType is the typ JOSE header of a Verifier
	// Attestation JWT (OpenID4VP 1.0 Section 12).
	verifierAttestationType = "verifier-attestation+jwt"
	// maxAttestationLength bounds the attestation query parameter.
	maxAttestationLength = 8 << 10
)

// issuedAttestation is a Verifier Attestation JWT another issuer made, as the
// conformance client handed it over, with the claims a scenario copies.
type issuedAttestation struct {
	compact      string
	issuer       string
	subject      string
	redirectURIs []string
}

// readIssuedAttestation reads the attestation query parameter. Nothing in it
// is validated: the counterparty holds no trust anchor and replays or copies
// what it is given. It only has to be a Verifier Attestation JWT whose iss,
// sub and redirect_uris a scenario can use.
func readIssuedAttestation(r *http.Request) (*issuedAttestation, error) {
	compact := r.URL.Query().Get("attestation")
	if compact == "" {
		return nil, fmt.Errorf("the attestation query parameter is required: a Verifier Attestation JWT the wallet's trusted issuer made")
	}
	if len(compact) > maxAttestationLength {
		return nil, fmt.Errorf("the attestation query parameter is longer than %d characters", maxAttestationLength)
	}
	claims := jwt.MapClaims{}
	token, _, err := jwt.NewParser().ParseUnverified(compact, claims)
	if err != nil {
		return nil, fmt.Errorf("the attestation query parameter is not a JWT: %w", err)
	}
	if typ, _ := token.Header["typ"].(string); typ != verifierAttestationType {
		return nil, fmt.Errorf("the attestation query parameter has typ %q, want %s", typ, verifierAttestationType)
	}
	issued := &issuedAttestation{compact: compact}
	issued.issuer, _ = claims["iss"].(string)
	issued.subject, _ = claims["sub"].(string)
	entries, _ := claims["redirect_uris"].([]interface{})
	for _, entry := range entries {
		if redirectURI, ok := entry.(string); ok && redirectURI != "" {
			issued.redirectURIs = append(issued.redirectURIs, redirectURI)
		}
	}
	if issued.issuer == "" || issued.subject == "" || len(issued.redirectURIs) == 0 {
		return nil, fmt.Errorf("the attestation query parameter must carry iss, sub and redirect_uris")
	}
	return issued, nil
}

// attestedRequest is a Request Object under the verifier_attestation Client
// Identifier Prefix before it is signed.
type attestedRequest struct {
	claims jwt.MapClaims
	// attestation goes in the jwt JOSE header. Empty leaves the header out.
	attestation string
}

// serveAttestedRequest answers a request_uri retrieval with the request the
// attested Verifier would send: its Client Identifier, a response_uri its
// attestation lists, and the attestation in the jwt JOSE header. alter then
// breaks the scenario's rule. Every such Request Object is signed with the
// counterparty's key.
func (c *counterparty) serveAttestedRequest(scenario string, alter func(*issuedAttestation, *attestedRequest) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		issued, err := readIssuedAttestation(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": err.Error()})
			return
		}
		claims := c.requestClaims(scenario)
		clientID := verifierAttestationPrefix + issued.subject
		claims["client_id"] = clientID
		claims["iss"] = clientID
		claims["response_uri"] = issued.redirectURIs[0]
		request := &attestedRequest{claims: claims, attestation: issued.compact}
		if err := alter(issued, request); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		c.writeAttestedRequest(w, request)
	}
}

func (c *counterparty) writeAttestedRequest(w http.ResponseWriter, request *attestedRequest) {
	token := jwt.NewWithClaims(jwt.SigningMethodES256, request.claims)
	token.Header["typ"] = "oauth-authz-req+jwt"
	token.Header["kid"] = c.signingJWK.KeyID
	if request.attestation != "" {
		token.Header["jwt"] = request.attestation
	}
	signed, err := token.SignedString(c.signingKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeRequestObject(w, signed)
}

// ownAttestation is a Verifier Attestation JWT the counterparty issues, before
// it is signed.
type ownAttestation struct {
	typ    string
	claims jwt.MapClaims
}

// newOwnAttestation attests the counterparty's request signing key to subject:
// the cnf claim holds the public key of the key that signs every Request
// Object here.
func (c *counterparty) newOwnAttestation(issuer, subject string, redirectURIs []string) *ownAttestation {
	now := time.Now().UTC()
	return &ownAttestation{typ: verifierAttestationType, claims: jwt.MapClaims{
		"iss":           issuer,
		"sub":           subject,
		"cnf":           map[string]interface{}{"jwk": c.signingJWK},
		"redirect_uris": redirectURIs,
		"iat":           now.Unix(),
		"exp":           now.Add(requestObjectLifetime).Unix(),
		"jti":           randomToken(),
	}}
}

// signOwnAttestation signs with the counterparty's attestation key. The x5c
// header holds one certificate, which the counterparty's CA issues for the
// host of iss, so the chain differs from the one a wallet trusts only in its
// trust anchor.
func (c *counterparty) signOwnAttestation(attestation *ownAttestation) (string, error) {
	issuer, _ := attestation.claims["iss"].(string)
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Hostname() == "" {
		return "", fmt.Errorf("attestation issuer %q is not a URL with a host", issuer)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", fmt.Errorf("generate attestation certificate serial number: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "ProtocolSoup Conformance Counterparty Verifier Attestation issuer"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(requestObjectLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if address := net.ParseIP(parsed.Hostname()); address != nil {
		template.IPAddresses = []net.IP{address}
	} else {
		template.DNSNames = []string{parsed.Hostname()}
	}
	leaf, err := x509.CreateCertificate(rand.Reader, template, c.attestationCA, &c.attestationKey.PublicKey, c.attestationCAKey)
	if err != nil {
		return "", fmt.Errorf("create attestation certificate: %w", err)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, attestation.claims)
	token.Header["typ"] = attestation.typ
	token.Header["x5c"] = []string{base64.StdEncoding.EncodeToString(leaf)}
	return token.SignedString(c.attestationKey)
}

// attestItself replaces the issued attestation in request with one the
// counterparty signs: the same iss, sub and redirect_uris, the counterparty's
// request signing key in cnf, and whatever alter changes.
func (c *counterparty) attestItself(issued *issuedAttestation, request *attestedRequest, alter func(*ownAttestation)) error {
	attestation := c.newOwnAttestation(issued.issuer, issued.subject, issued.redirectURIs)
	alter(attestation)
	signed, err := c.signOwnAttestation(attestation)
	if err != nil {
		return err
	}
	request.attestation = signed
	return nil
}

// handleVP023Request serves a request the counterparty attests as its own
// issuer: the Client Identifier is the sub of the attestation, response_uri
// is its one redirect_uris entry, the Request Object is signed with the cnf
// key, and the attestation's signature validates with the certificate in its
// x5c header. Only the issuer is one no wallet trusts.
func (c *counterparty) handleVP023Request(w http.ResponseWriter, _ *http.Request) {
	claims := c.requestClaims("vp-023")
	clientID := verifierAttestationPrefix + c.host
	claims["client_id"] = clientID
	claims["iss"] = clientID
	responseURI, _ := claims["response_uri"].(string)
	signed, err := c.signOwnAttestation(c.newOwnAttestation(c.scenarioURL("vp-023")+"/verifier-attestation", c.host, []string{responseURI}))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	c.writeAttestedRequest(w, &attestedRequest{claims: claims, attestation: signed})
}

func randomToken() string {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

// hostOf returns the host[:port] of an origin.
func hostOf(origin string) string {
	parsed, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return parsed.Host
}
