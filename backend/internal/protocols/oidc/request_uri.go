package oidc

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
)

const maxRequestObjectBytes = 32 * 1024

// applyRequestURI fetches and merges a Request Object passed by reference
// (OIDC Core 1.0 Section 6.2 / §15.2 Dynamic OP MTI). Parameters in the Request
// Object take precedence over duplicate OAuth query parameters.
func (p *Plugin) applyRequestURI(query url.Values) (url.Values, string, string) {
	requestURI := strings.TrimSpace(query.Get("request_uri"))
	if requestURI == "" {
		return query, "", ""
	}
	if strings.HasPrefix(requestURI, "urn:ietf:params:oauth:request_uri:") {
		return p.applyPushedAuthorizationRequest(query, requestURI)
	}
	if !p.registrationEnabled() {
		return nil, "request_uri_not_supported", "The request_uri parameter is not supported"
	}
	if strings.TrimSpace(query.Get("request")) != "" {
		return nil, "invalid_request", "request and request_uri must not be used together"
	}

	clientID := query.Get("client_id")
	client, exists := p.mockIdP.GetClient(clientID)
	if !exists {
		return nil, "invalid_client", "Unknown client"
	}

	rawJWT, err := p.fetchRequestObject(requestURI)
	if err != nil {
		return nil, "invalid_request_uri", err.Error()
	}

	claims, err := p.verifyRequestObjectJWT(rawJWT, client)
	if err != nil {
		return nil, "invalid_request_object", err.Error()
	}

	return mergeRequestObject(query, claims)
}

// mergeRequestObject applies the claims of a verified Request Object to the
// parameters passed in the OAuth 2.0 request syntax. OpenID Connect Core 1.0
// Section 6.2: "the OpenID Connect request parameter values contained in the
// referenced JWT supersede those passed using the OAuth 2.0 request syntax."
func mergeRequestObject(query url.Values, claims map[string]interface{}) (url.Values, string, string) {
	// Section 6.2: "So that the request is a valid OAuth 2.0 Authorization
	// Request, values for the response_type and client_id parameters MUST be
	// included using the OAuth 2.0 request syntax, since they are REQUIRED by
	// OAuth 2.0. The values for these parameters MUST match those in the
	// Request Object, if present."
	clientID := query.Get("client_id")
	if clientID == "" || query.Get("response_type") == "" {
		return nil, "invalid_request", "response_type and client_id must be included using the OAuth 2.0 request syntax (OpenID Connect Core 1.0 Section 6.2)"
	}
	// Section 6.2: "Even if a scope parameter is present in the referenced
	// Request Object, a scope parameter MUST always be passed using the OAuth
	// 2.0 request syntax containing the openid scope value to indicate to the
	// underlying OAuth 2.0 logic that this is an OpenID Connect request."
	if !containsScope(query.Get("scope"), "openid") {
		return nil, "invalid_request", "a scope parameter containing openid must be passed using the OAuth 2.0 request syntax (OpenID Connect Core 1.0 Section 6.2)"
	}

	merged := cloneValues(query)
	merged.Del("request_uri")
	for key, value := range claims {
		// RFC 8707 Section 2.1: in a request sent as a JWT, "a single
		// "resource" parameter value is represented as a JSON string while
		// multiple values are represented as an array of strings."
		if list, ok := value.([]interface{}); ok && key == "resource" {
			merged.Del(key)
			for _, item := range list {
				if s, ok := item.(string); ok {
					merged.Add(key, s)
				} else {
					return nil, "invalid_target", "resource in the request object must be a string or an array of strings (RFC 8707 Section 2.1)"
				}
			}
			continue
		}
		switch typed := value.(type) {
		case string:
			merged.Set(key, typed)
		case float64:
			merged.Set(key, trimFloat(typed))
		case bool:
			merged.Set(key, fmt.Sprintf("%t", typed))
		case map[string]interface{}, []interface{}:
			encoded, err := json.Marshal(typed)
			if err != nil {
				return nil, "invalid_request_object", "unable to encode request object claim " + key
			}
			merged.Set(key, string(encoded))
		default:
			// Ignore unrecognized claim shapes while preserving known strings.
		}
	}

	if canonicalizeSet(merged.Get("response_type")) != canonicalizeSet(query.Get("response_type")) {
		return nil, "invalid_request", "response_type in request object must match the OAuth request parameter"
	}
	if objectClientID := merged.Get("client_id"); objectClientID != "" && objectClientID != clientID {
		return nil, "invalid_request", "client_id in request object must match the OAuth request parameter"
	}
	return merged, "", ""
}

func (p *Plugin) applyPushedAuthorizationRequest(query url.Values, requestURI string) (url.Values, string, string) {
	if p.mockIdP == nil {
		return nil, "server_error", "authorization server state is unavailable"
	}
	if strings.TrimSpace(query.Get("request")) != "" {
		return nil, "invalid_request", "request and request_uri must not be used together"
	}
	pushed, err := p.mockIdP.GetPushedAuthorizationRequest(requestURI, query.Get("client_id"))
	if err != nil {
		return nil, "invalid_request_uri", err.Error()
	}
	merged := cloneValues(query)
	merged.Del("request_uri")
	merged.Set("client_id", pushed.ClientID)
	merged.Set("redirect_uri", pushed.RedirectURI)
	merged.Set("response_type", pushed.ResponseType)
	merged.Set("scope", pushed.Scope)
	merged.Set("state", pushed.State)
	merged.Set("nonce", pushed.Nonce)
	merged.Set("code_challenge", pushed.CodeChallenge)
	merged.Set("code_challenge_method", pushed.CodeChallengeMethod)
	if pushed.AuthorizationDetailsUsed {
		// Restore the wallet's RFC 9396 authorization_details so the shared
		// authorize endpoint validates locations and marks the code as RAR-bound.
		details := make([]map[string]interface{}, 0, len(pushed.CredentialConfigurationIDs))
		for _, configurationID := range pushed.CredentialConfigurationIDs {
			details = append(details, map[string]interface{}{
				"type":                        "openid_credential",
				"credential_configuration_id": configurationID,
				"locations":                   []string{strings.TrimRight(p.baseURL, "/") + "/oid4vci"},
			})
		}
		encodedDetails, err := json.Marshal(details)
		if err != nil {
			return nil, "server_error", "unable to restore pushed authorization details"
		}
		merged.Set("authorization_details", string(encodedDetails))
		merged.Set("_ps_authorization_details_used", "true")
	} else if len(pushed.CredentialConfigurationIDs) > 0 {
		// Scope-only OID4VCI PAR: carry authorized configuration IDs without
		// synthesizing authorization_details. OID4VCI §6.2 token-response
		// authorization_details is OPTIONAL for scope; inventing configuration
		// IDs beyond what was authorized is incorrect.
		encodedIDs, err := json.Marshal(pushed.CredentialConfigurationIDs)
		if err != nil {
			return nil, "server_error", "unable to restore pushed credential configuration ids"
		}
		merged.Set("_ps_credential_configuration_ids", string(encodedIDs))
	}
	merged.Set("_ps_par_request_uri", pushed.RequestURI)
	merged.Set("_ps_dpop_jkt", pushed.DPoPJKT)
	merged.Set("_ps_issuer_state", pushed.IssuerState)
	return merged, "", ""
}

// fetchRequestObject retrieves the Request Object a request_uri refers to.
// OpenID Connect Core 1.0 Section 6.2: "The scheme used in the request_uri
// value MUST be https, unless the target Request Object is signed in a way
// that is verifiable by the Authorization Server." The fragment, which
// Section 6.2 uses for a hash of the referenced resource, is not sent.
func (p *Plugin) fetchRequestObject(requestURI string) (string, error) {
	parsed, err := url.Parse(requestURI)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
		return "", fmt.Errorf("request_uri must be an https URL")
	}
	body, err := guardedHTTPSGet("request_uri", parsed, "", maxRequestObjectBytes, 1)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}

// Request Object alg values. OpenID Connect Core 1.0 Section 6.1: "The
// Request Object MAY be signed or unsigned (unsecured). When it is unsecured,
// this is indicated by use of the none algorithm [JWA] in the JOSE Header."
const (
	requestObjectAlgNone  = "none"
	requestObjectAlgRS256 = "RS256"
)

func (p *Plugin) verifyRequestObjectJWT(raw string, client *models.Client) (map[string]interface{}, error) {
	decoded, err := crypto.DecodeTokenWithoutValidation(raw)
	if err != nil {
		return nil, fmt.Errorf("malformed request object")
	}
	alg, _ := decoded.Header["alg"].(string)
	// OpenID Connect Dynamic Client Registration 1.0 Section 2, on
	// request_object_signing_alg: "All Request Objects from this Client MUST
	// be rejected, if not signed with this algorithm." and "The value none
	// MAY be used."
	switch alg {
	case requestObjectAlgRS256:
		if client.RequestObjectSigningAlg != "" && client.RequestObjectSigningAlg != alg {
			return nil, fmt.Errorf("request object alg does not match registered request_object_signing_alg")
		}
		// The client's keys are its registered jwks or, fetched through the
		// OAuth 2.0 plugin's guarded resolver, its jwks_uri. OpenID Connect
		// Core 1.0 Section 10.1: "If there are multiple keys in the
		// referenced JWK Set document, a kid value MUST be provided in the
		// JOSE Header."
		if p.oauth2Plugin == nil {
			return nil, fmt.Errorf("client keys are unavailable")
		}
		keyID, _ := decoded.Header["kid"].(string)
		jwk, err := p.oauth2Plugin.ResolveClientVerificationKey(client, keyID, alg)
		if err != nil {
			return nil, fmt.Errorf("no registered client key verifies the request object")
		}
		publicKey, err := jwk.ToPublicKey()
		if err != nil {
			return nil, fmt.Errorf("invalid client signing key")
		}
		valid, err := crypto.VerifySignatureWithKey(raw, publicKey)
		if err != nil || !valid {
			return nil, fmt.Errorf("request object signature invalid")
		}
	case requestObjectAlgNone:
		// An unsigned Request Object carries no proof of who wrote it, so it
		// is accepted only from a client that registered for none, never as
		// the default for a client that registered no algorithm.
		if client.RequestObjectSigningAlg != requestObjectAlgNone {
			return nil, fmt.Errorf("an unsigned request object is accepted only from a client registered with request_object_signing_alg none")
		}
		// RFC 7519 Section 6: an Unsecured JWT has "the empty string for its
		// JWS Signature value".
		if !strings.HasSuffix(raw, ".") {
			return nil, fmt.Errorf("an unsigned request object must have an empty signature")
		}
	default:
		return nil, fmt.Errorf("request object alg must be RS256 or none")
	}

	issuer := strings.TrimRight(p.mockIdP.GetIssuer(), "/")
	if aud, ok := decoded.Payload["aud"]; ok && !audienceIncludes(aud, issuer) {
		return nil, fmt.Errorf("request object aud must target the OP issuer")
	}
	if iss, ok := decoded.Payload["iss"].(string); ok && iss != "" && iss != client.ID {
		return nil, fmt.Errorf("request object iss must be the client_id")
	}
	return decoded.Payload, nil
}

func audienceIncludes(raw interface{}, expected string) bool {
	switch value := raw.(type) {
	case string:
		return value == expected
	case []interface{}:
		for _, item := range value {
			if s, ok := item.(string); ok && s == expected {
				return true
			}
		}
	case []string:
		for _, s := range value {
			if s == expected {
				return true
			}
		}
	}
	return false
}

func cloneValues(in url.Values) url.Values {
	out := make(url.Values, len(in))
	for k, vals := range in {
		out[k] = append([]string{}, vals...)
	}
	return out
}

func canonicalizeSet(responseType string) string {
	canonical, ok := canonicalizeResponseType(responseType)
	if !ok {
		return strings.Join(strings.Fields(responseType), " ")
	}
	return canonical
}

func trimFloat(v float64) string {
	if v == float64(int64(v)) {
		return fmt.Sprintf("%d", int64(v))
	}
	return fmt.Sprintf("%g", v)
}
