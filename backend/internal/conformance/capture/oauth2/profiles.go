package oauth2

import (
	"context"
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
)

// This file captures three profiles of the authorization server at /oauth2
// and the protected resource at /oauth2/resource: OAuth 2.0 Authorization
// Server Metadata (RFC 8414), the JWT Profile for OAuth 2.0 Access Tokens
// (RFC 9068) and Authorization Server Issuer Identification (RFC 9207). The
// hosted wallet's side of RFC 8414 and RFC 9207 is captured in the haipwallet
// package.

const (
	// metadataPath is where RFC 8414 Section 3 puts the metadata of the
	// issuer identifier {origin}/oauth2.
	metadataPath = "/.well-known/oauth-authorization-server/oauth2"
	resourcePath = "/oauth2/resource"

	scimClientID = "scim-client"

	notIssuedOnRequest = "This authorization server issues no such token on request, and the conformance client cannot sign one: only the authorization server holds the key. The self-test covers the refusal."
)

func issuerIdentifier(env *capture.Env) string { return env.BaseURL + "/oauth2" }

func resourceIndicator(env *capture.Env) string { return env.BaseURL + resourcePath }

// overHTTPS reports whether the app under capture is reached over https. A
// local run is not, and its issuer identifier is a loopback http URL.
func overHTTPS(env *capture.Env) bool { return strings.HasPrefix(env.BaseURL, "https://") }

// fetchDocument records a GET for a JSON document and decodes it.
func fetchDocument(ctx context.Context, env *capture.Env, target string) (*capture.Response, map[string]any, error) {
	resp, err := capture.FetchMetadata(ctx, env, target)
	if err != nil {
		return nil, nil, err
	}
	document, err := resp.JSON()
	if err != nil {
		return nil, nil, fmt.Errorf("%s is not a JSON object: %w", target, err)
	}
	return resp, document, nil
}

// metadataScenario is a passing scenario: the authorization server's
// metadata document is fetched and checked.
func metadataScenario(name, description string, check func(env *capture.Env, document map[string]any) error) *capture.Scenario {
	return scenario(name, description, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		_, document, err := fetchDocument(ctx, env, env.BaseURL+metadataPath)
		if err != nil {
			return "", err
		}
		if err := check(env, document); err != nil {
			return "", err
		}
		return accepted, nil
	})
}

// listed reads a metadata member that is an array of strings.
func listed(document map[string]any, member string) []string {
	raw, _ := document[member].([]any)
	values := make([]string, 0, len(raw))
	for _, item := range raw {
		if value, ok := item.(string); ok {
			values = append(values, value)
		}
	}
	return values
}

func lists(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// endpointMember checks that member is a URL of the authorization server.
func endpointMember(env *capture.Env, document map[string]any, member string) error {
	value, _ := document[member].(string)
	if !strings.HasPrefix(value, issuerIdentifier(env)+"/") {
		return fmt.Errorf("%s is %q, not a URL of the authorization server", member, value)
	}
	return nil
}

// signedAuthentication reports whether a list of client authentication
// methods names one that signs a JWT.
func signedAuthentication(methods []string) bool {
	return lists(methods, "private_key_jwt") || lists(methods, "client_secret_jwt")
}

// notPublishedScenario is a failing scenario: each path is a location no
// issuer identifier of this origin forms, and is answered 404.
func notPublishedScenario(name, description string, paths ...string) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		for _, path := range paths {
			req, err := http.NewRequest(http.MethodGet, env.BaseURL+path, nil)
			if err != nil {
				return "", err
			}
			req.Header.Set("Accept", "application/json")
			resp, err := env.Do(ctx, req)
			if err != nil {
				return "", err
			}
			switch resp.Status {
			case http.StatusOK:
				return accepted, nil
			case http.StatusNotFound:
			default:
				return "", fmt.Errorf("GET %s was answered %d %s", path, resp.Status, capture.Truncate(resp.Body))
			}
		}
		return rejected, nil
	})
}

// obtain sends a client_credentials request without recording it.
func obtain(ctx context.Context, env *capture.Env, clientID string, changes ...change) (credentials, map[string]any, error) {
	client, call, err := clientCredentialsGrant(clientID, changes...)(ctx, env)
	if err != nil {
		return credentials{}, nil, err
	}
	resp, err := call.send(ctx, env, false)
	if err != nil {
		return credentials{}, nil, err
	}
	result, tokens, err := tokenOutcome(resp)
	if err != nil {
		return credentials{}, nil, err
	}
	if result != accepted {
		return credentials{}, nil, fmt.Errorf("%s was issued no client_credentials token: %s", clientID, capture.Truncate(resp.Body))
	}
	return client, tokens, nil
}

// issuedToken is an access token as a token response carried it, decoded
// without verification.
type issuedToken struct {
	compact string
	header  map[string]any
	claims  map[string]any
	// scope is the scope the request asked for.
	scope string
}

func (t issuedToken) claim(name string) string {
	value, _ := t.claims[name].(string)
	return value
}

func decodeIssued(tokens map[string]any) (issuedToken, error) {
	compact, _ := tokens["access_token"].(string)
	header, claims, err := capture.JWTParts(compact)
	if err != nil {
		return issuedToken{}, fmt.Errorf("the access token is not a JWT: %w", err)
	}
	return issuedToken{compact: compact, header: header, claims: claims}, nil
}

// issuedTokenScenario is a passing scenario: prepare builds the token
// request, the request is recorded, and the access token of the response is
// decoded, checked and retired.
func issuedTokenScenario(name, description string, prepare func(ctx context.Context, env *capture.Env) (credentials, tokenCall, error), check func(env *capture.Env, token issuedToken) error) *capture.Scenario {
	return scenario(name, description, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		client, call, err := prepare(ctx, env)
		if err != nil {
			return "", err
		}
		resp, err := call.send(ctx, env, true)
		if err != nil {
			return "", err
		}
		result, tokens, err := tokenOutcome(resp)
		if err != nil || result != accepted {
			return result, err
		}
		token, err := decodeIssued(tokens)
		if err == nil {
			token.scope = call.form.Get("scope")
			err = check(env, token)
		}
		if retireErr := retire(ctx, env, client, tokens); err == nil {
			err = retireErr
		}
		if err != nil {
			return "", err
		}
		return accepted, nil
	})
}

// machineToken is a passing scenario over machine-client's client_credentials
// token for scope api:read api:write.
func machineToken(name, description string, check func(env *capture.Env, token issuedToken) error) *capture.Scenario {
	return issuedTokenScenario(name, description, clientCredentialsGrant(machineClientID, set("scope", "api:read api:write")), check)
}

const machineTokenRequest = "The conformance client requests a client_credentials token as machine-client for scope api:read api:write and decodes the access token of the token response."

// targetRefused is a failing scenario: machine-client's request for scope
// api:read is refused with errorCode once build has changed it.
func targetRefused(name, description, errorCode string, build func(ctx context.Context, env *capture.Env, form url.Values) error) *capture.Scenario {
	return tokenRefusedScenario(name, description, func(ctx context.Context, env *capture.Env) ([]refusal, func() error, error) {
		_, call, err := clientCredentialsGrant(machineClientID, set("scope", "api:read"))(ctx, env)
		if err != nil {
			return nil, nil, err
		}
		if err := build(ctx, env, call.form); err != nil {
			return nil, nil, err
		}
		return []refusal{{call: call, status: http.StatusBadRequest, errorCode: errorCode}}, nil, nil
	})
}

// presentAt sends accessToken as a Bearer token to GET path, recorded.
func presentAt(ctx context.Context, env *capture.Env, path, accessToken string) (*capture.Response, error) {
	req, err := http.NewRequest(http.MethodGet, env.BaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	if accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}
	return env.Do(ctx, req)
}

// resourceOutcome reads a protected resource's answer to a presented token:
// accepted with 200, or rejected with 401 and the invalid_token error code
// in the Bearer challenge (RFC 6750 Section 3.1).
func resourceOutcome(resp *capture.Response) (outcome, error) {
	challenge := resp.Header.Get("WWW-Authenticate")
	switch {
	case resp.Status == http.StatusOK:
		return accepted, nil
	case resp.Status == http.StatusUnauthorized && strings.HasPrefix(challenge, "Bearer") && strings.Contains(challenge, `error="invalid_token"`):
		return rejected, nil
	}
	return "", fmt.Errorf("the resource answered %d with WWW-Authenticate %q: %s", resp.Status, challenge, capture.Truncate(resp.Body))
}

// presentedScenario obtains a client_credentials token as clientID without
// recording it, presents what transform makes of it to GET path, and retires
// the token.
func presentedScenario(name, description string, expected outcome, clientID, scope, path string, transform func(compact string) (string, error)) *capture.Scenario {
	return scenario(name, description, expected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		client, tokens, err := obtain(ctx, env, clientID, set("scope", scope))
		if err != nil {
			return "", err
		}
		presented, _ := tokens["access_token"].(string)
		if transform != nil {
			presented, err = transform(presented)
		}
		var resp *capture.Response
		if err == nil {
			resp, err = presentAt(ctx, env, path, presented)
		}
		if retireErr := retire(ctx, env, client, tokens); err == nil {
			err = retireErr
		}
		if err != nil {
			return "", err
		}
		return resourceOutcome(resp)
	})
}

// validToken is the passing scenario of the resource server's checks:
// machine-client's token, as issued, is accepted at /oauth2/resource.
func validToken(description string) *capture.Scenario {
	return presentedScenario("token-as-issued",
		"The conformance client obtains a client_credentials access token as machine-client for scope api:read and presents it, as issued, to GET /oauth2/resource as a Bearer token. "+description,
		accepted, machineClientID, "api:read", resourcePath, nil)
}

// alteredSignature replaces the last four characters of the signature.
func alteredSignature(compact string) (string, error) {
	if len(compact) < 8 {
		return "", fmt.Errorf("the access token is too short to alter")
	}
	replacement := "AAAA"
	if strings.HasSuffix(compact, replacement) {
		replacement = "BBBB"
	}
	return compact[:len(compact)-4] + replacement, nil
}

// unsigned keeps the claims of a token and replaces its header with one that
// names the "none" algorithm, with an empty signature.
func unsigned(compact string) (string, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("the access token is not a compact JWS")
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt"}`))
	return header + "." + parts[1] + ".", nil
}

// signedByAnotherKey keeps the header and claims of a token and signs them
// with an RSA key generated here, which the authorization server never
// published.
func signedByAnotherKey(compact string) (string, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("the access token is not a compact JWS")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, stdcrypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// publishedKeys fetches the metadata document and the JWK Set at its
// jwks_uri, both recorded.
func publishedKeys(ctx context.Context, env *capture.Env) (issuer, jwksURI string, keys *crypto.JWKS, err error) {
	_, document, err := fetchDocument(ctx, env, env.BaseURL+metadataPath)
	if err != nil {
		return "", "", nil, err
	}
	issuer, _ = document["issuer"].(string)
	jwksURI, _ = document["jwks_uri"].(string)
	if issuer == "" || !strings.HasPrefix(jwksURI, env.BaseURL+"/") {
		return "", "", nil, fmt.Errorf("the metadata carries issuer %q and jwks_uri %q", issuer, jwksURI)
	}
	resp, err := capture.FetchMetadata(ctx, env, jwksURI)
	if err != nil {
		return "", "", nil, err
	}
	keys = &crypto.JWKS{}
	if err := json.Unmarshal(resp.Body, keys); err != nil || len(keys.Keys) == 0 {
		return "", "", nil, fmt.Errorf("%s is not a JWK Set with keys: %s", jwksURI, capture.Truncate(resp.Body))
	}
	return issuer, jwksURI, keys, nil
}

// validatesUnderPublishedKeys is a passing scenario: a token is validated
// with nothing but the issuer and the JWK Set the metadata advertises, then
// presented to the resource when present is set.
func validatesUnderPublishedKeys(name, description string, present bool) *capture.Scenario {
	return scenario(name, description, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		issuer, _, keys, err := publishedKeys(ctx, env)
		if err != nil {
			return "", err
		}
		client, call, err := clientCredentialsGrant(machineClientID, set("scope", "api:read"))(ctx, env)
		if err != nil {
			return "", err
		}
		resp, err := call.send(ctx, env, true)
		if err != nil {
			return "", err
		}
		result, tokens, err := tokenOutcome(resp)
		if err != nil || result != accepted {
			return result, err
		}
		compact, _ := tokens["access_token"].(string)
		_, err = crypto.ValidateAccessTokenWithJWKS(compact, keys, issuer, resourceIndicator(env))
		if err != nil {
			err = fmt.Errorf("the access token does not validate with the advertised issuer and JWK Set: %w", err)
		}
		result = accepted
		if err == nil && present {
			var answer *capture.Response
			if answer, err = presentAt(ctx, env, resourcePath, compact); err == nil {
				result, err = resourceOutcome(answer)
			}
		}
		if retireErr := retire(ctx, env, client, tokens); err == nil {
			err = retireErr
		}
		if err != nil {
			return "", err
		}
		return result, nil
	})
}

// refusedAuthorizationRequest sends public-app's authorization request with
// a response_type this authorization server does not understand, recorded,
// and returns the parameters of the error response.
func refusedAuthorizationRequest(ctx context.Context, env *capture.Env) (url.Values, error) {
	query, err := authorizationRequest(env, publicClientID, set("response_type", "id_token"))
	if err != nil {
		return nil, err
	}
	resp, err := authorize(ctx, env, query, true)
	if err != nil {
		return nil, err
	}
	parameters, _, err := responseParameters(env, resp)
	if err != nil {
		return nil, err
	}
	if parameters.Get("error") == "" {
		return nil, fmt.Errorf("the authorization response is not an error response: %v", parameters)
	}
	return parameters, nil
}

const refusedRequest = "The conformance client sends public-app's authorization request with response_type=id_token, which this authorization server does not understand, and reads the error response at the client's redirect_uri."

// issScenario is a failing scenario, because the response it shows is an
// error response: check inspects its parameters. With metadata set, the
// metadata document is fetched first and its issuer passed to check.
func issScenario(name, description string, metadata bool, check func(env *capture.Env, issuer string, parameters url.Values) error) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		issuer := ""
		if metadata {
			_, document, err := fetchDocument(ctx, env, env.BaseURL+metadataPath)
			if err != nil {
				return "", err
			}
			issuer, _ = document["issuer"].(string)
		}
		parameters, err := refusedAuthorizationRequest(ctx, env)
		if err != nil {
			return "", err
		}
		if err := check(env, issuer, parameters); err != nil {
			return "", err
		}
		return rejected, nil
	})
}

// oneIss returns the single iss parameter of an authorization response.
func oneIss(parameters url.Values) (string, error) {
	values := parameters["iss"]
	if len(values) != 1 || values[0] == "" {
		return "", fmt.Errorf("the authorization response carries %d iss parameters: %v", len(values), parameters)
	}
	return values[0], nil
}

func registerMetadata() {
	capture.Register("ASM-001", passingOnly(
		metadataScenario("issuer-member",
			"The conformance client fetches the authorization server's metadata. The document carries issuer, a URL with no query or fragment component, and it is the issuer identifier the metadata location was formed from.",
			func(env *capture.Env, document map[string]any) error {
				issuer, _ := document["issuer"].(string)
				parsed, err := url.Parse(issuer)
				if err != nil || issuer != issuerIdentifier(env) || parsed.RawQuery != "" || parsed.Fragment != "" || strings.ContainsAny(issuer, "?#") {
					return fmt.Errorf("issuer is %q", issuer)
				}
				if overHTTPS(env) && parsed.Scheme != "https" {
					return fmt.Errorf("issuer %q does not use the https scheme", issuer)
				}
				return nil
			}),
		noRefusal))

	capture.Register("ASM-002", passingOnly(
		metadataScenario("authorization-endpoint-member",
			"The conformance client fetches the authorization server's metadata. grant_types_supported lists authorization_code, a grant type that uses the authorization endpoint, and the document carries authorization_endpoint.",
			func(env *capture.Env, document map[string]any) error {
				if !lists(listed(document, "grant_types_supported"), "authorization_code") {
					return fmt.Errorf("grant_types_supported does not list authorization_code: %v", document["grant_types_supported"])
				}
				return endpointMember(env, document, "authorization_endpoint")
			}),
		noRefusal))

	capture.Register("ASM-003", passingOnly(
		metadataScenario("token-endpoint-member",
			"The conformance client fetches the authorization server's metadata. The server supports grant types other than the implicit grant, and the document carries token_endpoint.",
			func(env *capture.Env, document map[string]any) error {
				return endpointMember(env, document, "token_endpoint")
			}),
		noRefusal))

	capture.Register("ASM-004", passingOnly(
		scenario("jwks-uri-member",
			"The conformance client fetches the authorization server's metadata and then the JWK Set at its jwks_uri. On the deployed app the URL uses the https scheme; a local run reaches the app over loopback http, where the scheme is not checked.",
			accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
				_, jwksURI, _, err := publishedKeys(ctx, env)
				if err != nil {
					return "", err
				}
				if overHTTPS(env) && !strings.HasPrefix(jwksURI, "https://") {
					return "", fmt.Errorf("jwks_uri %q does not use the https scheme", jwksURI)
				}
				return accepted, nil
			}),
		noRefusal))

	capture.Register("ASM-005", passingOnly(
		metadataScenario("scopes-supported-member",
			"The conformance client fetches the authorization server's metadata. The document carries scopes_supported, a JSON array that lists the scope values machine-client is registered for.",
			func(_ *capture.Env, document map[string]any) error {
				scopes := listed(document, "scopes_supported")
				if !lists(scopes, "api:read") || !lists(scopes, "api:write") {
					return fmt.Errorf("scopes_supported is %v", document["scopes_supported"])
				}
				return nil
			}),
		noRefusal))

	capture.Register("ASM-006", passingOnly(
		metadataScenario("response-types-supported-member",
			"The conformance client fetches the authorization server's metadata. The document carries response_types_supported, a JSON array that lists code.",
			func(_ *capture.Env, document map[string]any) error {
				if !lists(listed(document, "response_types_supported"), "code") {
					return fmt.Errorf("response_types_supported is %v", document["response_types_supported"])
				}
				return nil
			}),
		noRefusal))

	signingAlgorithms := func(methodsMember, algorithmsMember string) func(*capture.Env, map[string]any) error {
		return func(_ *capture.Env, document map[string]any) error {
			if !signedAuthentication(listed(document, methodsMember)) {
				return fmt.Errorf("%s names no method that signs a JWT: %v", methodsMember, document[methodsMember])
			}
			if len(listed(document, algorithmsMember)) == 0 {
				return fmt.Errorf("%s is %v", algorithmsMember, document[algorithmsMember])
			}
			return nil
		}
	}
	capture.Register("ASM-007", passingOnly(
		metadataScenario("token-endpoint-signing-algorithms",
			"The conformance client fetches the authorization server's metadata. token_endpoint_auth_methods_supported lists private_key_jwt, and the document carries token_endpoint_auth_signing_alg_values_supported.",
			signingAlgorithms("token_endpoint_auth_methods_supported", "token_endpoint_auth_signing_alg_values_supported")),
		noRefusal))
	capture.Register("ASM-010", passingOnly(
		metadataScenario("revocation-endpoint-signing-algorithms",
			"The conformance client fetches the authorization server's metadata. revocation_endpoint_auth_methods_supported lists private_key_jwt, and the document carries revocation_endpoint_auth_signing_alg_values_supported.",
			signingAlgorithms("revocation_endpoint_auth_methods_supported", "revocation_endpoint_auth_signing_alg_values_supported")),
		noRefusal))

	algorithmLists := []string{"token_endpoint_auth_signing_alg_values_supported", "revocation_endpoint_auth_signing_alg_values_supported"}
	capture.Register("ASM-008", passingOnly(
		metadataScenario("rs256-is-supported",
			"The conformance client fetches the authorization server's metadata. Both lists of JWS algorithms for client authentication, at the token endpoint and at the revocation endpoint, include RS256.",
			func(_ *capture.Env, document map[string]any) error {
				for _, member := range algorithmLists {
					if !lists(listed(document, member), "RS256") {
						return fmt.Errorf("%s does not list RS256: %v", member, document[member])
					}
				}
				return nil
			}),
		noRefusal))
	capture.Register("ASM-009", passingOnly(
		metadataScenario("none-is-not-listed",
			"The conformance client fetches the authorization server's metadata. No list of JWS algorithms for client authentication in the document includes none.",
			func(_ *capture.Env, document map[string]any) error {
				for member := range document {
					if strings.HasSuffix(member, "_auth_signing_alg_values_supported") && lists(listed(document, member), "none") {
						return fmt.Errorf("%s lists none", member)
					}
				}
				for _, member := range algorithmLists {
					if len(listed(document, member)) == 0 {
						return fmt.Errorf("%s is %v", member, document[member])
					}
				}
				return nil
			}),
		noRefusal))

	capture.Register("ASM-011", passingOnly(
		metadataScenario("document-at-the-inserted-path",
			"The issuer identifier of this authorization server is the origin followed by /oauth2. The conformance client inserts /.well-known/oauth-authorization-server between the host component and that path component, and fetches the metadata document there.",
			func(env *capture.Env, document map[string]any) error {
				if document["issuer"] != issuerIdentifier(env) {
					return fmt.Errorf("the document at the location formed from %s names issuer %v", issuerIdentifier(env), document["issuer"])
				}
				return nil
			}),
		noRefusal))

	capture.Register("ASM-012", passingOnly(
		metadataScenario("json-object-with-200",
			"The conformance client fetches the authorization server's metadata. The response has status 200, the application/json content type, and a body that is a JSON object whose members are metadata values.",
			func(env *capture.Env, document map[string]any) error {
				for _, member := range []string{"issuer", "token_endpoint", "response_types_supported"} {
					if _, present := document[member]; !present {
						return fmt.Errorf("the JSON object has no %s member", member)
					}
				}
				return nil
			}),
		noRefusal))

	capture.Register("ASM-013", passingOnly(
		metadataScenario("no-claim-with-zero-elements",
			"The conformance client fetches the authorization server's metadata and reads every member. No member is an empty array, an empty object or null.",
			func(_ *capture.Env, document map[string]any) error {
				for member, value := range document {
					switch typed := value.(type) {
					case nil:
						return fmt.Errorf("%s is null", member)
					case []any:
						if len(typed) == 0 {
							return fmt.Errorf("%s is an empty array", member)
						}
					case map[string]any:
						if len(typed) == 0 {
							return fmt.Errorf("%s is an empty object", member)
						}
					}
				}
				return nil
			}),
		noRefusal))

	capture.Register("ASM-014", entry(
		metadataScenario("issuer-identical-to-the-identifier",
			"The conformance client forms the metadata location from the issuer identifier, the origin followed by /oauth2, and fetches it. The issuer value in the document is that identifier, character for character.",
			func(env *capture.Env, document map[string]any) error {
				if document["issuer"] != issuerIdentifier(env) {
					return fmt.Errorf("issuer is %v, not %s", document["issuer"], issuerIdentifier(env))
				}
				return nil
			}),
		notPublishedScenario("locations-of-an-identifier-that-is-no-issuer",
			"The origin followed by /oidc is not an issuer identifier: the OpenID Provider's issuer is the origin itself. The conformance client asks for authorization server metadata at the two locations that identifier would give, the well-known string inserted before /oidc and appended after it. Each is answered 404, so no document is returned whose issuer differs from the identifier its location was formed from.",
			"/.well-known/oauth-authorization-server/oidc", "/oidc/.well-known/oauth-authorization-server"),
	))
}

func registerAccessTokenProfile() {
	capture.Register("ATJWT-001", passingOnly(
		validatesUnderPublishedKeys("signature-verifies-under-the-published-key",
			"The conformance client fetches the authorization server's metadata and the JWK Set at its jwks_uri, then requests a client_credentials token as machine-client for scope api:read. The access token is a signed JWT: its signature verifies under a key of that JWK Set.",
			false),
		noRefusal))

	algorithmIs := func(want string) func(*capture.Env, issuedToken) error {
		return func(_ *capture.Env, token issuedToken) error {
			if token.header["alg"] != want {
				return fmt.Errorf("the access token's alg is %v", token.header["alg"])
			}
			if signature := strings.Split(token.compact, ".")[2]; signature == "" {
				return fmt.Errorf("the access token has no signature")
			}
			return nil
		}
	}
	capture.Register("ATJWT-002", passingOnly(
		machineToken("asymmetric-signature", machineTokenRequest+" Its alg header is RS256, an asymmetric algorithm.", algorithmIs("RS256")),
		noRefusal))
	capture.Register("ATJWT-003", passingOnly(
		machineToken("algorithm-is-not-none", machineTokenRequest+" Its alg header is RS256, not none, and the token carries a signature.", algorithmIs("RS256")),
		noRefusal))
	capture.Register("ATJWT-004", passingOnly(
		validatesUnderPublishedKeys("rs256-issued-and-accepted",
			"The conformance client fetches the authorization server's metadata and JWK Set, requests a client_credentials token as machine-client for scope api:read, validates it as an RS256-signed access token under that JWK Set, and presents it to GET /oauth2/resource. The authorization server signs with RS256 and the resource server accepts it.",
			true),
		noRefusal))

	typIs := func(_ *capture.Env, token issuedToken) error {
		if token.header["typ"] != "at+jwt" {
			return fmt.Errorf("the access token's typ is %v", token.header["typ"])
		}
		return nil
	}
	capture.Register("ATJWT-005", passingOnly(
		machineToken("typ-declares-an-access-token", machineTokenRequest+" Its typ header is at+jwt, the application/at+jwt media type.", typIs),
		noRefusal))
	capture.Register("ATJWT-006", passingOnly(
		machineToken("typ-without-the-application-prefix", machineTokenRequest+" Its typ header is at+jwt, with the application/ prefix omitted.", typIs),
		noRefusal))

	required := func(id, name, sentence string, check func(env *capture.Env, token issuedToken) error) {
		capture.Register(id, passingOnly(machineToken(name, machineTokenRequest+" "+sentence, check), noRefusal))
	}
	number := func(claims map[string]any, name string) (float64, bool) {
		value, ok := claims[name].(float64)
		return value, ok && value > 0
	}
	required("ATJWT-007", "iss-claim", "Its iss claim is the authorization server's issuer identifier.",
		func(env *capture.Env, token issuedToken) error {
			if token.claim("iss") != issuerIdentifier(env) {
				return fmt.Errorf("iss is %v", token.claims["iss"])
			}
			return nil
		})
	required("ATJWT-008", "exp-claim", "Its exp claim is a time after its iat claim.",
		func(_ *capture.Env, token issuedToken) error {
			exp, ok := number(token.claims, "exp")
			iat, _ := number(token.claims, "iat")
			if !ok || exp <= iat {
				return fmt.Errorf("exp is %v and iat is %v", token.claims["exp"], token.claims["iat"])
			}
			return nil
		})
	required("ATJWT-009", "aud-claim", "Its aud claim is the resource indicator of /oauth2/resource.",
		func(env *capture.Env, token issuedToken) error {
			if token.claim("aud") != resourceIndicator(env) {
				return fmt.Errorf("aud is %v", token.claims["aud"])
			}
			return nil
		})
	required("ATJWT-010", "sub-claim", "It carries a sub claim.",
		func(_ *capture.Env, token issuedToken) error {
			if token.claim("sub") == "" {
				return fmt.Errorf("sub is %v", token.claims["sub"])
			}
			return nil
		})
	required("ATJWT-011", "client-id-claim", "Its client_id claim is machine-client, the client the token was issued to.",
		func(_ *capture.Env, token issuedToken) error {
			if token.claim("client_id") != machineClientID {
				return fmt.Errorf("client_id is %v", token.claims["client_id"])
			}
			return nil
		})
	required("ATJWT-012", "iat-claim", "It carries an iat claim, the time the token was issued.",
		func(_ *capture.Env, token issuedToken) error {
			if _, ok := number(token.claims, "iat"); !ok {
				return fmt.Errorf("iat is %v", token.claims["iat"])
			}
			return nil
		})
	required("ATJWT-013", "jti-claim", "It carries a jti claim, an identifier for this token.",
		func(_ *capture.Env, token issuedToken) error {
			if token.claim("jti") == "" {
				return fmt.Errorf("jti is %v", token.claims["jti"])
			}
			return nil
		})

	capture.Register("ATJWT-014", passingOnly(
		issuedTokenScenario("sub-is-the-resource-owner",
			"The conformance client sends demo-app's authorization request, signs in as a demo user and redeems the code. The access token's client_id claim is demo-app, and its sub claim is the subject identifier of the user who signed in, not the client."+signInNote,
			codeExchange(confidentialClientID, nil),
			func(_ *capture.Env, token issuedToken) error {
				if token.claim("client_id") != confidentialClientID {
					return fmt.Errorf("client_id is %v", token.claims["client_id"])
				}
				if sub := token.claim("sub"); sub == "" || sub == confidentialClientID {
					return fmt.Errorf("sub is %v", token.claims["sub"])
				}
				return nil
			}),
		noRefusal))
	capture.Register("ATJWT-015", passingOnly(
		machineToken("sub-is-the-client", machineTokenRequest+" No resource owner takes part in this grant, and the sub claim is machine-client, the same value as client_id.",
			func(_ *capture.Env, token issuedToken) error {
				if token.claim("sub") != machineClientID || token.claim("client_id") != machineClientID {
					return fmt.Errorf("sub is %v and client_id is %v", token.claims["sub"], token.claims["client_id"])
				}
				return nil
			}),
		noRefusal))

	capture.Register("ATJWT-016", passingOnly(
		machineToken("scope-claim", machineTokenRequest+" The request carried a scope parameter, and the token carries a scope claim with the same space-separated values.",
			func(_ *capture.Env, token issuedToken) error {
				if token.claim("scope") != token.scope {
					return fmt.Errorf("the scope claim is %v; the request asked for %q", token.claims["scope"], token.scope)
				}
				return nil
			}),
		noRefusal))

	// twoResources requests one token for /oauth2/resource and one for the
	// SCIM service provider, and returns both decoded.
	twoResources := func(name, description string, check func(env *capture.Env, api, scim issuedToken) error) *capture.Scenario {
		return scenario(name, description, accepted, func(ctx context.Context, env *capture.Env) (result outcome, err error) {
			var decoded []issuedToken
			for _, request := range []struct{ clientID, scope string }{{machineClientID, "api:read"}, {scimClientID, "scim.read"}} {
				client, call, err := clientCredentialsGrant(request.clientID, set("scope", request.scope))(ctx, env)
				if err != nil {
					return "", err
				}
				resp, err := call.send(ctx, env, true)
				if err != nil {
					return "", err
				}
				got, tokens, err := tokenOutcome(resp)
				if err != nil || got != accepted {
					return got, err
				}
				token, decodeErr := decodeIssued(tokens)
				token.scope = request.scope
				if retireErr := retire(ctx, env, client, tokens); retireErr != nil {
					return "", retireErr
				}
				if decodeErr != nil {
					return "", decodeErr
				}
				decoded = append(decoded, token)
			}
			if err := check(env, decoded[0], decoded[1]); err != nil {
				return "", err
			}
			return accepted, nil
		})
	}
	const twoRequests = "The conformance client requests a client_credentials token as machine-client for scope api:read, and another as scim-client for scope scim.read."
	distinctAudiences := func(env *capture.Env, api, scim issuedToken) error {
		if api.claim("aud") != resourceIndicator(env) {
			return fmt.Errorf("the api:read token's aud is %v", api.claims["aud"])
		}
		if scim.claim("aud") == "" || scim.claim("aud") == api.claim("aud") {
			return fmt.Errorf("the scim.read token's aud is %v, and the api:read token's is %v", scim.claims["aud"], api.claims["aud"])
		}
		if api.claim("scope") != "api:read" || scim.claim("scope") != "scim.read" {
			return fmt.Errorf("the scope claims are %v and %v", api.claims["scope"], scim.claims["scope"])
		}
		return nil
	}
	capture.Register("ATJWT-017", passingOnly(
		twoResources("scope-belongs-to-the-audience", twoRequests+" Each token's scope claim holds only the scope value of the one resource its aud claim names: api:read at /oauth2/resource, scim.read at the SCIM service provider.", distinctAudiences),
		"A token whose scope has no meaning at its aud is one this authorization server does not issue. The request that would need one is refused, and the failing exchange of ATJWT-019 shows it."))

	withResource := func(env *capture.Env, values url.Values) { values.Set("resource", resourceIndicator(env)) }
	capture.Register("ATJWT-018", entry(
		issuedTokenScenario("aud-is-the-resource-parameter",
			"The conformance client requests a client_credentials token as machine-client for scope api:read, with a resource parameter that names /oauth2/resource. The access token's aud claim has the same value as the resource parameter.",
			clientCredentialsGrant(machineClientID, set("scope", "api:read"), withResource),
			func(env *capture.Env, token issuedToken) error {
				if token.claim("aud") != resourceIndicator(env) {
					return fmt.Errorf("aud is %v; the resource parameter was %s", token.claims["aud"], resourceIndicator(env))
				}
				return nil
			}),
		targetRefused("resource-this-server-issues-no-tokens-for",
			"The conformance client requests a client_credentials token as machine-client for scope api:read, with a resource parameter that names https://rs.example/api, a resource this authorization server issues no access tokens for. The request is refused with invalid_target; no token is issued for another audience.",
			"invalid_target", func(_ context.Context, _ *capture.Env, form url.Values) error {
				form.Set("resource", "https://rs.example/api")
				return nil
			}),
	))

	capture.Register("ATJWT-019", entry(
		issuedTokenScenario("one-resource-one-audience",
			"The conformance client requests a client_credentials token as machine-client for scope api:read, with a resource parameter that names /oauth2/resource, the resource that scope has meaning at. The access token names that one resource in aud and that scope in scope.",
			clientCredentialsGrant(machineClientID, set("scope", "api:read"), withResource),
			func(env *capture.Env, token issuedToken) error {
				if token.claim("aud") != resourceIndicator(env) || token.claim("scope") != "api:read" {
					return fmt.Errorf("aud is %v and scope is %v", token.claims["aud"], token.claims["scope"])
				}
				return nil
			}),
		targetRefused("scope-of-one-resource-at-another",
			"The conformance client first reads the SCIM service provider's resource indicator from the aud claim of a token it obtains as scim-client, which is not recorded. It then requests a client_credentials token as machine-client for scope api:read with that resource indicator as the resource parameter. api:read has no meaning at the SCIM service provider, so what the token would authorize is ambiguous, and the request is refused with invalid_target.",
			"invalid_target", func(ctx context.Context, env *capture.Env, form url.Values) error {
				client, tokens, err := obtain(ctx, env, scimClientID, set("scope", "scim.read"))
				if err != nil {
					return err
				}
				token, err := decodeIssued(tokens)
				if retireErr := retire(ctx, env, client, tokens); err == nil {
					err = retireErr
				}
				if err != nil {
					return err
				}
				if token.claim("aud") == "" || token.claim("aud") == resourceIndicator(env) {
					return fmt.Errorf("the scim.read token's aud is %v", token.claims["aud"])
				}
				form.Set("resource", token.claim("aud"))
				return nil
			}),
	))

	capture.Register("ATJWT-020", passingOnly(
		issuedTokenScenario("default-resource-indicator",
			"The conformance client requests a client_credentials token as machine-client for scope api:read, with no resource parameter. The access token's aud claim is the default resource indicator, /oauth2/resource.",
			clientCredentialsGrant(machineClientID, set("scope", "api:read")),
			func(env *capture.Env, token issuedToken) error {
				if token.claim("aud") != resourceIndicator(env) {
					return fmt.Errorf("aud is %v", token.claims["aud"])
				}
				return nil
			}),
		noRefusal))

	capture.Register("ATJWT-021", passingOnly(
		twoResources("scope-selects-the-default-resource", twoRequests+" Neither request carries a resource parameter. The authorization server infers the default resource indicator from the scope: /oauth2/resource for api:read, the SCIM service provider for scim.read.", distinctAudiences),
		noRefusal))

	capture.Register("ATJWT-022", capture.Entry{
		Passing: issuedTokenScenario("scope-values-of-one-resource",
			"The conformance client requests a client_credentials token as machine-client for scope api:read api:write. Both scope values refer to the same default resource indicator, /oauth2/resource, and the token is issued for it.",
			clientCredentialsGrant(machineClientID, set("scope", "api:read api:write")),
			func(env *capture.Env, token issuedToken) error {
				if token.claim("aud") != resourceIndicator(env) {
					return fmt.Errorf("aud is %v", token.claims["aud"])
				}
				return nil
			}),
		Unavailable: unavailable(conformance.KindFailing, "No seeded client is registered for the scope values of two resources, so no request in a capture can ask for both: the authorization server would refuse it for the unregistered scope value first. The self-test registers such a client and shows the invalid_scope refusal."),
	})

	capture.Register("ATJWT-023", passingOnly(
		validatesUnderPublishedKeys("keys-and-issuer-from-the-metadata",
			"The conformance client, acting as a resource server would, fetches the authorization server's metadata, reads issuer and jwks_uri from it and fetches the JWK Set. It then requests a client_credentials token as machine-client for scope api:read and validates it with those two values alone: the signature under the JWK Set, and the iss claim against issuer.",
			false),
		noRefusal))

	capture.Register("ATJWT-024", passingOnly(
		scenario("both-publication-methods-agree",
			"The OpenID Provider at the origin publishes its configuration both as OAuth 2.0 Authorization Server Metadata and through OpenID Connect discovery. The conformance client fetches /.well-known/oauth-authorization-server and /.well-known/openid-configuration and compares them: issuer and jwks_uri are the same, and so is every other member the two documents share.",
			accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
				_, metadata, err := fetchDocument(ctx, env, env.BaseURL+"/.well-known/oauth-authorization-server")
				if err != nil {
					return "", err
				}
				_, discovery, err := fetchDocument(ctx, env, env.BaseURL+"/.well-known/openid-configuration")
				if err != nil {
					return "", err
				}
				for _, member := range []string{"issuer", "jwks_uri"} {
					if value, _ := metadata[member].(string); value == "" || discovery[member] != value {
						return "", fmt.Errorf("%s is %v in one document and %v in the other", member, metadata[member], discovery[member])
					}
				}
				for member, value := range metadata {
					if other, shared := discovery[member]; shared && !reflect.DeepEqual(value, other) {
						return "", fmt.Errorf("%s is %v in one document and %v in the other", member, value, other)
					}
				}
				return accepted, nil
			}),
		noRefusal))

	capture.Register("ATJWT-025", passingOnly(
		twoResources("distinct-aud-per-resource", twoRequests+" The two tokens come from the same issuer for two resources, and their aud claims are two different identifiers.", distinctAudiences),
		noRefusal))
}

func registerAccessTokenValidation() {
	capture.Register("ATJWT-026", entry(
		validToken("Its typ header is at+jwt."),
		scenario("refresh-token-as-an-access-token",
			"The conformance client obtains tokens as demo-app and presents the refresh token to GET /oauth2/resource as a Bearer token. The refresh token is a JWT this authorization server signed, but its typ header is not at+jwt, and the resource answers 401 invalid_token. The tokens are revoked afterwards.",
			rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
				client, tokens, err := issuedTokens(ctx, env, confidentialClientID)
				if err != nil {
					return "", err
				}
				refreshToken, _ := tokens["refresh_token"].(string)
				header, _, err := capture.JWTParts(refreshToken)
				if err == nil && (header["typ"] == "at+jwt" || header["typ"] == "application/at+jwt") {
					err = fmt.Errorf("the refresh token's typ is %v", header["typ"])
				}
				var resp *capture.Response
				if err == nil {
					resp, err = presentAt(ctx, env, resourcePath, refreshToken)
				}
				if retireErr := retire(ctx, env, client, tokens); err == nil {
					err = retireErr
				}
				if err != nil {
					return "", err
				}
				return resourceOutcome(resp)
			}),
	))

	capture.Register("ATJWT-027", entry(
		validToken("Its iss claim is the issuer identifier of the authorization server at /oauth2, the one this resource expects."),
		presentedScenario("token-of-another-issuer",
			"The conformance client obtains a client_credentials access token as machine-client for scope api:read and presents it to GET /oidc/userinfo as a Bearer token. UserInfo accepts access tokens of the OpenID Provider, whose issuer identifier is the origin; this token's iss claim is the origin followed by /oauth2, and its aud names another resource. UserInfo answers 401 invalid_token. The self-test shows the iss check alone, on a token whose aud is right.",
			rejected, machineClientID, "api:read", "/oidc/userinfo", nil),
	))

	capture.Register("ATJWT-028", entry(
		validToken("Its aud claim is the resource indicator of /oauth2/resource."),
		presentedScenario("token-for-another-resource",
			"The conformance client obtains a client_credentials access token as scim-client for scope scim.read, whose aud claim names the SCIM service provider, and presents it to GET /oauth2/resource as a Bearer token. The resource is not in the token's audience and answers 401 invalid_token.",
			rejected, scimClientID, "scim.read", resourcePath, nil),
	))

	capture.Register("ATJWT-029", entry(
		validToken("Its RS256 signature verifies."),
		presentedScenario("altered-signature",
			"The conformance client obtains a client_credentials access token as machine-client for scope api:read and presents it to GET /oauth2/resource with the last four characters of its signature replaced. The signature no longer verifies and the resource answers 401 invalid_token.",
			rejected, machineClientID, "api:read", resourcePath, alteredSignature),
	))

	capture.Register("ATJWT-030", entry(
		validToken("Its alg header is RS256."),
		presentedScenario("alg-none",
			"The conformance client obtains a client_credentials access token as machine-client for scope api:read, keeps its claims, replaces its header with one whose alg is none and removes the signature. It presents the result to GET /oauth2/resource, which answers 401 invalid_token.",
			rejected, machineClientID, "api:read", resourcePath, unsigned),
	))

	capture.Register("ATJWT-031", entry(
		validatesUnderPublishedKeys("signed-by-a-published-key",
			"The conformance client fetches the authorization server's metadata and the JWK Set at its jwks_uri, requests a client_credentials token as machine-client for scope api:read, checks that its signature verifies under a key of that JWK Set, and presents it to GET /oauth2/resource. The resource accepts it.",
			true),
		presentedScenario("signed-by-a-key-the-server-never-published",
			"The conformance client obtains a client_credentials access token as machine-client for scope api:read, keeps its header and claims, and signs them again with an RSA key it generates for this run. The header still names the authorization server's key identifier. It presents the result to GET /oauth2/resource, which checks the signature with the authorization server's key and answers 401 invalid_token.",
			rejected, machineClientID, "api:read", resourcePath, signedByAnotherKey),
	))

	capture.Register("ATJWT-032", capture.Entry{
		Passing:     validToken("The time of the request is before its exp claim."),
		Unavailable: unavailable(conformance.KindFailing, "An access token of this authorization server expires an hour after it is issued, and a capture does not hold a token that long. "+notIssuedOnRequest),
	})

	capture.Register("ATJWT-033", failingOnly(errorResponse,
		scenario("challenge-and-invalid-token",
			"The conformance client sends two requests to GET /oauth2/resource. The first carries no Authorization header: the resource answers 401 with the challenge WWW-Authenticate: Bearer and no error code, as RFC 6750 Section 3.1 has it for a request with no authentication information. The second presents an access token, obtained as machine-client, with the last four characters of its signature replaced: the resource answers 401 with the invalid_token error code.",
			rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
				bare, err := presentAt(ctx, env, resourcePath, "")
				if err != nil {
					return "", err
				}
				if bare.Status == http.StatusOK {
					return accepted, nil
				}
				if challenge := bare.Header.Get("WWW-Authenticate"); bare.Status != http.StatusUnauthorized || challenge != "Bearer" || len(bare.Body) != 0 {
					return "", fmt.Errorf("the request without credentials was answered %d with WWW-Authenticate %q and body %s", bare.Status, challenge, capture.Truncate(bare.Body))
				}
				client, tokens, err := obtain(ctx, env, machineClientID, set("scope", "api:read"))
				if err != nil {
					return "", err
				}
				compact, _ := tokens["access_token"].(string)
				presented, err := alteredSignature(compact)
				var resp *capture.Response
				if err == nil {
					resp, err = presentAt(ctx, env, resourcePath, presented)
				}
				if retireErr := retire(ctx, env, client, tokens); err == nil {
					err = retireErr
				}
				if err != nil {
					return "", err
				}
				return resourceOutcome(resp)
			})))

	capture.Register("ATJWT-034", capture.Entry{
		Passing:     validToken("Its scope claim, api:read, has meaning at this resource, and the resource answers with the claims it authorized the call on."),
		Unavailable: unavailable(conformance.KindFailing, "A token this resource refuses for its scope is one whose aud names the resource and whose scope has no meaning there. "+notIssuedOnRequest),
	})
}

func registerIssuerIdentification() {
	capture.Register("ISS-001", failingOnly(signInNotCapture,
		issScenario("error-response-carries-iss", refusedRequest+" The error response carries one iss parameter beside error and state.", false,
			func(_ *capture.Env, _ string, parameters url.Values) error {
				_, err := oneIss(parameters)
				return err
			})))

	capture.Register("ISS-002", failingOnly(signInNotCapture,
		issScenario("iss-is-a-url-without-query-or-fragment", refusedRequest+" The iss parameter of the error response is a URL with no query or fragment component. On the deployed app it uses the https scheme; a local run reaches the app over loopback http, where the scheme is not checked.", false,
			func(env *capture.Env, _ string, parameters url.Values) error {
				iss, err := oneIss(parameters)
				if err != nil {
					return err
				}
				parsed, err := url.Parse(iss)
				if err != nil || !parsed.IsAbs() || parsed.RawQuery != "" || parsed.Fragment != "" || strings.ContainsAny(iss, "?#") {
					return fmt.Errorf("iss is %q", iss)
				}
				if overHTTPS(env) && parsed.Scheme != "https" {
					return fmt.Errorf("iss %q does not use the https scheme", iss)
				}
				return nil
			})))

	capture.Register("ISS-003", passingOnly(
		metadataScenario("issuer-identifier-in-the-metadata",
			"The conformance client fetches the authorization server's metadata. The document provides the issuer identifier a client compares the iss parameter with.",
			func(env *capture.Env, document map[string]any) error {
				if document["issuer"] != issuerIdentifier(env) {
					return fmt.Errorf("issuer is %v", document["issuer"])
				}
				return nil
			}),
		noRefusal))

	capture.Register("ISS-004", failingOnly(signInNotCapture,
		issScenario("iss-identical-to-the-metadata-issuer",
			"The conformance client fetches the authorization server's metadata. "+refusedRequest+" The iss parameter of the error response is identical to the issuer value of the metadata.", true,
			func(_ *capture.Env, issuer string, parameters url.Values) error {
				iss, err := oneIss(parameters)
				if err != nil {
					return err
				}
				if issuer == "" || iss != issuer {
					return fmt.Errorf("iss is %q and the metadata issuer is %q", iss, issuer)
				}
				return nil
			})))

	capture.Register("ISS-005", passingOnly(
		metadataScenario("support-announced-in-the-metadata",
			"The conformance client fetches the authorization server's metadata. authorization_response_iss_parameter_supported is the JSON value true.",
			func(_ *capture.Env, document map[string]any) error {
				if document["authorization_response_iss_parameter_supported"] != true {
					return fmt.Errorf("authorization_response_iss_parameter_supported is %v", document["authorization_response_iss_parameter_supported"])
				}
				return nil
			}),
		noRefusal))

	capture.Register("ISS-006", neither("An ID Token comes back from the authorization endpoint only in the response that answers the End-User's sign-in, in the OpenID Provider's implicit and hybrid flows. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not a protocol message."))
}
