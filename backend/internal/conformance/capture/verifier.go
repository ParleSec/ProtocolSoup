package capture

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
)

// The conformance client's side of an OID4VP verifier exchange: it has the
// verifier create a request, reads the request object as a wallet does, and
// answers it. Shared by every scenario package that presents to the
// verifier.

// RequestObjectLifetime is how long a Wallet may answer a request the
// verifier created.
const RequestObjectLifetime = 5 * time.Minute

// ResultLifetime is how long the verifier answers for a request's result, and
// so how long the transaction_id and Response Code a run holds stay usable.
const ResultLifetime = 3 * RequestObjectLifetime

// DCQLCredentialID names the single Credential Query in every request the
// conformance client creates.
const DCQLCredentialID = "degree"

// SDJWTQuery is a DCQL Credential Query for one dc+sd-jwt credential of vct.
func SDJWTQuery(vct string) map[string]any {
	return map[string]any{
		"id":     DCQLCredentialID,
		"format": "dc+sd-jwt",
		"meta":   map[string]any{"vct_values": []string{vct}},
	}
}

// RequestOptions selects the verifier's request profile and the one
// Credential Query it asks for.
type RequestOptions struct {
	HAIP         bool
	ResponseMode string
	Credential   map[string]any
	// Scope, when set, asks with this scope parameter in place of a
	// dcql_query holding Credential (OID4VP 1.0 Section 5.5).
	Scope string
	// RequestURIMethod, when set, is the request_uri_method the verifier
	// puts beside the request_uri (OID4VP 1.0 Section 5.10).
	RequestURIMethod string
	// ClientIDPrefix, when set, is the Client Identifier Prefix the verifier
	// creates the request under (OID4VP 1.0 Section 5.9.3). Empty leaves the
	// choice to the verifier, whose default is x509_hash.
	ClientIDPrefix string
}

// requestBody is the verifier's request-creation body for opts.
func requestBody(opts RequestOptions) map[string]any {
	body := map[string]any{"response_mode": opts.ResponseMode}
	if opts.ClientIDPrefix != "" {
		body["client_id_prefix"] = opts.ClientIDPrefix
	}
	if opts.Scope != "" {
		body["scope"] = opts.Scope
	} else {
		body["dcql_query"] = map[string]any{"credentials": []map[string]any{opts.Credential}}
	}
	if opts.HAIP {
		body["profile"] = "haip"
	}
	if opts.RequestURIMethod != "" {
		body["request_uri_method"] = opts.RequestURIMethod
	}
	return body
}

// CreateRequest has the verifier create a signed Authorization Request and
// returns its request_id and request_uri. It is preparation; the
// wallet-facing exchange is the request_uri retrieval.
func CreateRequest(ctx context.Context, env *Env, opts RequestOptions) (requestID, requestURI string, err error) {
	req, err := NewJSON(env.BaseURL+"/oid4vp/request/create", requestBody(opts))
	if err != nil {
		return "", "", err
	}
	created, err := SetupJSON(ctx, env, req, http.StatusCreated, "request creation")
	if err != nil {
		return "", "", err
	}
	requestID, _ = created["request_id"].(string)
	requestURI, _ = created["request_uri"].(string)
	if requestID == "" || requestURI == "" {
		return "", "", fmt.Errorf("request creation returned no request_id or request_uri")
	}
	env.noteTransaction(created)
	env.NoteExpiry(ResultLifetime)
	return requestID, requestURI, nil
}

// UnsignedRequest is an Authorization Request under the redirect_uri Client
// Identifier Prefix as the verifier returned it. It is not signed, so its
// Authorization Request parameters are the request (OID4VP 1.0 Section
// 5.9.3); a parameter that holds an object is a JSON-serialized string
// (Section 5.1).
type UnsignedRequest struct {
	RequestID  string
	Parameters map[string]string
}

// URI is the request as the openid4vp: URI a wallet is handed, with extra
// parameters added to it.
func (r *UnsignedRequest) URI(extra map[string]string) string {
	query := url.Values{}
	for name, value := range r.Parameters {
		query.Set(name, value)
	}
	for name, value := range extra {
		query.Set(name, value)
	}
	return (&url.URL{Scheme: "openid4vp", Host: "authorize", RawQuery: query.Encode()}).String()
}

// Object reads a parameter that holds a JSON-serialized object.
func (r *UnsignedRequest) Object(name string) (map[string]any, error) {
	var object map[string]any
	if err := json.Unmarshal([]byte(r.Parameters[name]), &object); err != nil {
		return nil, fmt.Errorf("authorization request parameter %s is not a JSON-serialized object: %w", name, err)
	}
	return object, nil
}

// RequestUnsignedRequest asks the verifier for an Authorization Request under
// the redirect_uri Client Identifier Prefix and returns its answer. The
// answer is recorded when record is set: the verifier hands an unsigned
// request to nobody over HTTP, so its answer here is the one place the
// request appears before a wallet is handed it.
func RequestUnsignedRequest(ctx context.Context, env *Env, opts RequestOptions, record bool) (*Response, error) {
	opts.ClientIDPrefix = "redirect_uri"
	req, err := NewJSON(env.BaseURL+"/oid4vp/request/create", requestBody(opts))
	if err != nil {
		return nil, err
	}
	send := env.Setup
	if record {
		send = env.Do
	}
	resp, err := send(ctx, req)
	if err != nil {
		return nil, err
	}
	if created, err := resp.JSON(); err == nil {
		env.noteTransaction(created)
	}
	env.NoteExpiry(ResultLifetime)
	return resp, nil
}

// ReadUnsignedRequest reads the verifier's answer as an unsigned request. It
// fails when the answer carries a Request Object, a request_uri, or a
// request_uri_method, which a request that is not signed does not have.
func ReadUnsignedRequest(resp *Response) (*UnsignedRequest, error) {
	if resp.Status != http.StatusCreated {
		return nil, fmt.Errorf("request creation answered %d %s", resp.Status, Truncate(resp.Body))
	}
	created, err := resp.JSON()
	if err != nil {
		return nil, err
	}
	for _, member := range []string{"request", "request_uri", "request_uri_method"} {
		if _, present := created[member]; present {
			return nil, fmt.Errorf("the verifier answered a redirect_uri request with a %s member", member)
		}
	}
	request := &UnsignedRequest{Parameters: map[string]string{}}
	request.RequestID, _ = created["request_id"].(string)
	parameters, _ := created["authorization_request_parameters"].(map[string]any)
	for name, value := range parameters {
		text, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("authorization request parameter %s is not a string", name)
		}
		request.Parameters[name] = text
	}
	if request.RequestID == "" || len(request.Parameters) == 0 {
		return nil, fmt.Errorf("request creation returned no request_id or authorization_request_parameters")
	}
	for _, name := range []string{"request_uri", "request_uri_method", "request"} {
		if _, present := request.Parameters[name]; present {
			return nil, fmt.Errorf("the unsigned request carries a %s parameter", name)
		}
	}
	return request, nil
}

// SetupJSON sends a preparation request and decodes its JSON body, failing
// unless the status is want.
func SetupJSON(ctx context.Context, env *Env, req *http.Request, want int, what string) (map[string]any, error) {
	resp, err := env.Setup(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp.Status != want {
		return nil, fmt.Errorf("%s answered %d %s", what, resp.Status, Truncate(resp.Body))
	}
	return resp.JSON()
}

// RequestObject is a request object as the wallet received it.
type RequestObject struct {
	Compact string
	Header  map[string]any
	Claims  map[string]any
}

// Claim reads a string claim of the request object.
func (r *RequestObject) Claim(name string) string {
	value, _ := r.Claims[name].(string)
	return value
}

// VerifySignature validates the request object's signature with jwk, a JSON
// Web Key as a decoded JSON object.
func (r *RequestObject) VerifySignature(jwk any) error {
	encoded, err := json.Marshal(jwk)
	if err != nil {
		return err
	}
	var key jose.JSONWebKey
	if err := key.UnmarshalJSON(encoded); err != nil {
		return fmt.Errorf("parse JSON Web Key: %w", err)
	}
	signed, err := jose.ParseSigned(r.Compact, exampleSignatureAlgorithms)
	if err != nil {
		return fmt.Errorf("parse request object: %w", err)
	}
	if _, err := signed.Verify(key.Key); err != nil {
		return fmt.Errorf("request object signature: %w", err)
	}
	return nil
}

// FetchRequestObject retrieves the signed request object from request_uri
// (OID4VP 1.0 Section 5.10.1) as a wallet does, recording the exchange.
func FetchRequestObject(ctx context.Context, env *Env, requestURI string) (*RequestObject, error) {
	req, err := http.NewRequest(http.MethodGet, requestURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/oauth-authz-req+jwt")
	resp, err := env.Do(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, fmt.Errorf("request_uri answered %d %s", resp.Status, Truncate(resp.Body))
	}
	compact := strings.TrimSpace(string(resp.Body))
	header, claims, err := JWTParts(compact)
	if err != nil {
		return nil, fmt.Errorf("request_uri: %w", err)
	}
	return &RequestObject{Compact: compact, Header: header, Claims: claims}, nil
}

// EncryptResponse encrypts the Authorization Response parameters to the
// verifier's client_metadata.jwks key with ECDH-ES (OID4VP 1.0 Section 8.3),
// copying the key's kid into the JWE protected header.
func EncryptResponse(object *RequestObject, parameters map[string]any) (string, error) {
	metadata, _ := object.Claims["client_metadata"].(map[string]any)
	jwks, _ := metadata["jwks"].(map[string]any)
	keys, _ := jwks["keys"].([]any)
	if len(keys) != 1 {
		return "", fmt.Errorf("request object client_metadata.jwks carries %d keys, want 1", len(keys))
	}
	rawKey, err := json.Marshal(keys[0])
	if err != nil {
		return "", err
	}
	var recipientKey jose.JSONWebKey
	if err := recipientKey.UnmarshalJSON(rawKey); err != nil {
		return "", fmt.Errorf("parse client_metadata.jwks key: %w", err)
	}
	enc := "A128GCM"
	if encValues, _ := metadata["encrypted_response_enc_values_supported"].([]any); len(encValues) > 0 {
		if first, ok := encValues[0].(string); ok {
			enc = first
		}
	}
	encrypter, err := jose.NewEncrypter(jose.ContentEncryption(enc), jose.Recipient{
		Algorithm: jose.ECDH_ES,
		Key:       recipientKey.Key,
		KeyID:     recipientKey.KeyID,
	}, nil)
	if err != nil {
		return "", err
	}
	plaintext, err := json.Marshal(parameters)
	if err != nil {
		return "", err
	}
	encrypted, err := encrypter.Encrypt(plaintext)
	if err != nil {
		return "", err
	}
	return encrypted.CompactSerialize()
}

// PostResponse sends the Authorization Response to response_uri, recorded.
func PostResponse(ctx context.Context, env *Env, object *RequestObject, form url.Values) (*Response, error) {
	responseURI := object.Claim("response_uri")
	if responseURI == "" {
		return nil, fmt.Errorf("request object has no response_uri")
	}
	req, err := NewForm(responseURI, form)
	if err != nil {
		return nil, err
	}
	return env.Do(ctx, req)
}

// Policy is the verifier's decision on a completed request.
type Policy struct {
	Allowed     bool     `json:"allowed"`
	Code        string   `json:"code"`
	ReasonCodes []string `json:"reason_codes"`
	Reasons     []string `json:"reasons"`
}

// HasReason reports whether the decision carries reason code, with a reason
// message containing detail when detail is not empty.
func (p *Policy) HasReason(code, detail string) bool {
	for _, reasonCode := range p.ReasonCodes {
		if reasonCode != code {
			continue
		}
		if detail == "" {
			return true
		}
		for _, reason := range p.Reasons {
			if strings.Contains(reason, detail) {
				return true
			}
		}
	}
	return false
}

// ResponseCode reads the Response Code from the redirect_uri in the Response
// Endpoint's answer to an Authorization Response (OID4VP 1.0 Section 8.2), as
// the user agent that follows the redirect receives it: in the fragment.
func ResponseCode(resp *Response) (string, error) {
	answer, err := resp.JSON()
	if err != nil {
		return "", err
	}
	raw, _ := answer["redirect_uri"].(string)
	if raw == "" {
		return "", fmt.Errorf("the Response Endpoint returned no redirect_uri: %s", Truncate(resp.Body))
	}
	return ResponseCodeOf(raw)
}

// ResponseCodeOf reads the Response Code from the fragment of a redirect_uri.
func ResponseCodeOf(raw string) (string, error) {
	redirectURI, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("redirect_uri is not a URI: %w", err)
	}
	fragment, err := url.ParseQuery(redirectURI.Fragment)
	if err != nil {
		return "", fmt.Errorf("redirect_uri fragment: %w", err)
	}
	responseCode := fragment.Get("response_code")
	if responseCode == "" {
		return "", fmt.Errorf("the redirect_uri fragment carries no response_code")
	}
	return responseCode, nil
}

// PostResult sends the transaction_id of requestID, and responseCode when it
// is not empty, to /oid4vp/result, recorded, and returns the verifier's
// answer whatever its status.
func PostResult(ctx context.Context, env *Env, requestID, responseCode string) (*Response, error) {
	transactionID, err := env.TransactionID(requestID)
	if err != nil {
		return nil, err
	}
	return PostResultBody(ctx, env, transactionID, responseCode)
}

// PostResultBody sends transactionID and responseCode, each left out when
// empty, to /oid4vp/result, recorded.
func PostResultBody(ctx context.Context, env *Env, transactionID, responseCode string) (*Response, error) {
	body := map[string]string{}
	if transactionID != "" {
		body["transaction_id"] = transactionID
	}
	if responseCode != "" {
		body["response_code"] = responseCode
	}
	req, err := NewJSON(env.BaseURL+"/oid4vp/result", body)
	if err != nil {
		return nil, err
	}
	return env.Do(ctx, req)
}

// ResultStatus reads the status member of a 200 answer from /oid4vp/result,
// and the decision when the status is completed.
func ResultStatus(resp *Response) (string, *Policy, error) {
	if resp.Status != http.StatusOK {
		return "", nil, fmt.Errorf("result endpoint answered %d %s", resp.Status, Truncate(resp.Body))
	}
	var body struct {
		Status string `json:"status"`
		Result *struct {
			Policy Policy `json:"policy"`
		} `json:"result"`
	}
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		return "", nil, fmt.Errorf("decode result: %w", err)
	}
	if body.Result == nil {
		return body.Status, nil, nil
	}
	return body.Status, &body.Result.Policy, nil
}

// AuthorizationError is the Authorization Error Response a Wallet answered a
// request with (OID4VP 1.0 Section 8.5), as /oid4vp/result releases it.
type AuthorizationError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	ErrorURI         string `json:"error_uri"`
}

// ReleasedAuthorizationError reads the error parameters from a 200 answer of
// /oid4vp/result whose status is authorization_error.
func ReleasedAuthorizationError(resp *Response) (*AuthorizationError, error) {
	if resp.Status != http.StatusOK {
		return nil, fmt.Errorf("result endpoint answered %d %s", resp.Status, Truncate(resp.Body))
	}
	var body struct {
		Status             string              `json:"status"`
		AuthorizationError *AuthorizationError `json:"authorization_error"`
	}
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		return nil, fmt.Errorf("decode result: %w", err)
	}
	if body.Status != "authorization_error" || body.AuthorizationError == nil {
		return nil, fmt.Errorf("result endpoint answered with status %q, want authorization_error: %s", body.Status, Truncate(resp.Body))
	}
	return body.AuthorizationError, nil
}

// FetchResult reads the verifier's decision on requestID from /oid4vp/result,
// recorded, since a direct_post acknowledgement does not carry it. The
// request is one whose Response Endpoint returned no redirect_uri, so the
// transaction_id this client was given when it created the request reads it.
func FetchResult(ctx context.Context, env *Env, requestID string) (*Policy, error) {
	return FetchResultAfterRedirect(ctx, env, requestID, "")
}

// FetchResultAfterRedirect reads the verifier's decision on requestID with
// the Response Code its redirect_uri carried.
func FetchResultAfterRedirect(ctx context.Context, env *Env, requestID, responseCode string) (*Policy, error) {
	resp, err := PostResult(ctx, env, requestID, responseCode)
	if err != nil {
		return nil, err
	}
	status, policy, err := ResultStatus(resp)
	if err != nil {
		return nil, err
	}
	if status != "completed" || policy == nil {
		return nil, fmt.Errorf("result status is %q, want completed", status)
	}
	return policy, nil
}

// PresentationDecision POSTs vp_token with the request's state to the
// response_uri and reads the verifier's decision. A denial counts as the
// rejection a scenario expects only when it reports the reason code
// rejectedWith, with a reason message containing detail when detail is not
// empty.
func PresentationDecision(ctx context.Context, env *Env, object *RequestObject, requestID, vpToken, rejectedWith, detail string) (conformance.ArtefactOutcome, error) {
	state := object.Claim("state")
	if state == "" {
		return "", fmt.Errorf("request object carries no state")
	}
	resp, err := PostResponse(ctx, env, object, url.Values{"vp_token": {vpToken}, "state": {state}})
	if err != nil {
		return "", err
	}
	if resp.Status != http.StatusOK {
		return "", fmt.Errorf("response_uri answered %d %s", resp.Status, Truncate(resp.Body))
	}
	policy, err := FetchResult(ctx, env, requestID)
	if err != nil {
		return "", err
	}
	if policy.Allowed {
		return conformance.OutcomeAccepted, nil
	}
	if !policy.HasReason(rejectedWith, detail) {
		expected := rejectedWith
		if detail != "" {
			expected += " (" + detail + ")"
		}
		return "", fmt.Errorf("verifier denied the presentation without reporting %s: %s (%s)",
			expected, strings.Join(policy.ReasonCodes, ", "), strings.Join(policy.Reasons, "; "))
	}
	return conformance.OutcomeRejected, nil
}
