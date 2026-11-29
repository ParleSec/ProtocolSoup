package oauth2

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
)

const signInNote = " The sign-in between the two requests is not recorded."

func entry(passing *capture.Scenario, failing ...*capture.Scenario) capture.Entry {
	return capture.Entry{Passing: passing, Failing: failing}
}

func passingOnly(passing *capture.Scenario, reason string) capture.Entry {
	return capture.Entry{Passing: passing, Unavailable: unavailable(conformance.KindFailing, reason)}
}

func failingOnly(reason string, failing ...*capture.Scenario) capture.Entry {
	return capture.Entry{Failing: failing, Unavailable: unavailable(conformance.KindPassing, reason)}
}

func neither(reason string) capture.Entry {
	return capture.Entry{Unavailable: map[conformance.ArtefactKind]string{
		conformance.KindPassing: reason,
		conformance.KindFailing: reason,
	}}
}

// conformantRequest is public-app's authorization request, answered with the
// sign-in page.
func conformantRequest(name, description string, changes ...change) *capture.Scenario {
	return signInPageScenario(name, description, publicClientID, nil, changes...)
}

// conformantExchange is an authorization request and the token request that
// redeems its code.
func conformantExchange(name, description, clientID string, authorizationChanges []change, tokenChanges ...change) *capture.Scenario {
	return tokenIssuedScenario(name, description+signInNote, codeExchange(clientID, authorizationChanges, tokenChanges...), nil)
}

// refuseCode is a failing scenario over one live code issued to clientID.
func refuseCode(name, description, clientID string, authorizationChanges []change, build func(env *capture.Env, client credentials, code string) ([]refusal, error)) *capture.Scenario {
	return tokenRefusedScenario(name, description, liveCode(clientID, authorizationChanges, build))
}

func invalidGrant(call tokenCall) refusal {
	return refusal{call: call, status: http.StatusBadRequest, errorCode: "invalid_grant"}
}

func invalidRequest(call tokenCall) refusal {
	return refusal{call: call, status: http.StatusBadRequest, errorCode: "invalid_request"}
}

// refreshCall is client's refresh_token request.
func refreshCall(env *capture.Env, client credentials, refreshToken string, changes ...change) tokenCall {
	call := tokenCall{form: url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}}
	if client.secret == "" {
		call.form.Set("client_id", client.id)
	} else {
		call.basic = &credentials{id: client.id, secret: client.secret}
	}
	for _, apply := range changes {
		apply(env, call.form)
	}
	return call
}

// refreshIssued is a passing scenario: clientID refreshes a refresh token it
// was just issued.
func refreshIssued(name, description, clientID string, authorizationChanges []change, check func(resp *capture.Response, tokens map[string]any) error, changes ...change) *capture.Scenario {
	return tokenIssuedScenario(name, description, func(ctx context.Context, env *capture.Env) (credentials, tokenCall, error) {
		client, tokens, err := issuedTokens(ctx, env, clientID, authorizationChanges...)
		if err != nil {
			return credentials{}, tokenCall{}, err
		}
		refreshToken, _ := tokens["refresh_token"].(string)
		return client, refreshCall(env, client, refreshToken, changes...), nil
	}, check)
}

// refuseRefresh is a failing scenario over a live refresh token issued to
// clientID, which is retired afterwards.
func refuseRefresh(name, description, clientID string, authorizationChanges []change, build func(ctx context.Context, env *capture.Env, client credentials, tokens map[string]any) ([]refusal, error)) *capture.Scenario {
	return tokenRefusedScenario(name, description, func(ctx context.Context, env *capture.Env) ([]refusal, func() error, error) {
		client, tokens, err := issuedTokens(ctx, env, clientID, authorizationChanges...)
		if err != nil {
			return nil, nil, err
		}
		cleanup := func() error { return retire(ctx, env, client, tokens) }
		refusals, err := build(ctx, env, client, tokens)
		if err != nil {
			_ = cleanup()
			return nil, nil, err
		}
		return refusals, cleanup, nil
	})
}

func scopeIs(want string) func(*capture.Response, map[string]any) error {
	return func(_ *capture.Response, tokens map[string]any) error {
		if tokens["scope"] != want {
			return fmt.Errorf("the token response's scope is %v, not %q", tokens["scope"], want)
		}
		return nil
	}
}

func init() {
	registerClientAuthentication()
	registerAuthorizationEndpoint()
	registerTokenEndpoint()
	registerAuthorizationCodeGrant()
	registerImplicitGrant()
	registerClientCredentialsGrant()
	registerTokenResponses()
	registerRefresh()
	registerResourceAndSecurity()
	registerPKCE()
}

func registerClientAuthentication() {
	capture.Register("OA-001", entry(
		scenario("authenticated-caller",
			"The conformance client obtains a client_credentials access token as machine-client, then calls /oauth2/introspect for it over HTTP Basic with machine-client's client password. The authorization server knows who is calling from the authentication and answers active: true.",
			accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
				return introspect(ctx, env, machineClientID, machineClientID)
			}),
		scenario("public-client-names-itself",
			"The conformance client obtains tokens as public-app, then calls /oauth2/introspect for the access token naming public-app in client_id, the only identification a public client has. The authorization server does not take that as knowing who is calling.",
			rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
				return introspect(ctx, env, publicClientID, publicClientID)
			}),
	))

	capture.Register("OA-002", entry(
		tokenIssuedScenario("credentials-in-the-body",
			"The conformance client requests a client_credentials token as machine-client with client_id and client_secret in the request body.",
			func(ctx context.Context, env *capture.Env) (credentials, tokenCall, error) {
				client, err := seededClient(ctx, env, machineClientID)
				return client, tokenCall{form: url.Values{"grant_type": {"client_credentials"}, "client_id": {client.id}, "client_secret": {client.secret}}}, err
			}, nil),
		tokenRefusedScenario("credentials-in-the-request-uri",
			"The conformance client sends two client_credentials token requests as machine-client: one with client_id and client_secret in the query component of the request URI, and one with client_id in the body and client_secret in the query component. The secret is the client's real one.",
			func(ctx context.Context, env *capture.Env) ([]refusal, func() error, error) {
				client, err := seededClient(ctx, env, machineClientID)
				if err != nil {
					return nil, nil, err
				}
				return []refusal{
					{call: tokenCall{form: url.Values{"grant_type": {"client_credentials"}}, query: url.Values{"client_id": {client.id}, "client_secret": {client.secret}}}, status: http.StatusBadRequest, errorCode: "invalid_client"},
					{call: tokenCall{form: url.Values{"grant_type": {"client_credentials"}, "client_id": {client.id}}, query: url.Values{"client_secret": {client.secret}}}, status: http.StatusBadRequest, errorCode: "invalid_client"},
				}, nil, nil
			}),
	))

	capture.Register("OA-059", entry(
		tokenIssuedScenario("form-encoded-basic-credentials",
			"The conformance client requests a client_credentials token as machine-client over HTTP Basic. Section 2.3.1 makes the Basic username and password the application/x-www-form-urlencoded encoding of the client identifier and client password. The seeded identifier needs no escaping, so to put the encoding on the wire the client escapes its hyphen anyway: the username it sends is machine%2Dclient, a valid encoding of machine-client. The token endpoint decodes it and authenticates the client.",
			func(ctx context.Context, env *capture.Env) (credentials, tokenCall, error) {
				client, err := seededClient(ctx, env, machineClientID)
				return client, tokenCall{
					form:      url.Values{"grant_type": {"client_credentials"}},
					wireBasic: &credentials{id: strings.ReplaceAll(url.QueryEscape(client.id), "-", "%2D"), secret: url.QueryEscape(client.secret)},
				}, err
			}, nil),
		tokenRefusedScenario("basic-credentials-not-form-encoded",
			"The conformance client requests a client_credentials token as machine-client over HTTP Basic with a password that is the client's real password followed by a percent sign. A percent sign that starts no escape is not valid application/x-www-form-urlencoded data, so the credentials cannot be decoded, and the token endpoint answers 401 invalid_client with a Basic challenge.",
			func(ctx context.Context, env *capture.Env) ([]refusal, func() error, error) {
				client, err := seededClient(ctx, env, machineClientID)
				if err != nil {
					return nil, nil, err
				}
				return []refusal{{
					call:   tokenCall{form: url.Values{"grant_type": {"client_credentials"}}, wireBasic: &credentials{id: client.id, secret: url.QueryEscape(client.secret) + "%"}},
					status: http.StatusUnauthorized, errorCode: "invalid_client",
				}}, nil, nil
			}),
	))
}

// introspect obtains a token as tokenClient and asks /oauth2/introspect about
// it as caller: over HTTP Basic for a confidential caller, by client_id
// alone for a public one.
func introspect(ctx context.Context, env *capture.Env, tokenClient, caller string) (outcome, error) {
	var owner credentials
	var tokens map[string]any
	var err error
	if tokenClient == machineClientID {
		var call tokenCall
		if owner, call, err = machineGrant()(ctx, env); err != nil {
			return "", err
		}
		resp, err := call.send(ctx, env, false)
		if err != nil {
			return "", err
		}
		if _, tokens, err = tokenOutcome(resp); err != nil {
			return "", err
		}
	} else if owner, tokens, err = issuedTokens(ctx, env, tokenClient); err != nil {
		return "", err
	}
	accessToken, _ := tokens["access_token"].(string)

	callerCredentials, err := seededClient(ctx, env, caller)
	if err != nil {
		return "", err
	}
	form := url.Values{"token": {accessToken}}
	if callerCredentials.secret == "" {
		form.Set("client_id", callerCredentials.id)
	}
	req, err := capture.NewForm(env.BaseURL+"/oauth2/introspect", form)
	if err != nil {
		return "", err
	}
	if callerCredentials.secret != "" {
		crypto.SetClientBasicAuth(req, callerCredentials.id, callerCredentials.secret)
	}
	resp, err := env.Do(ctx, req)
	if err != nil {
		return "", err
	}
	if err := retire(ctx, env, owner, tokens); err != nil {
		return "", err
	}
	body, err := resp.JSON()
	if err != nil {
		return "", err
	}
	switch {
	case resp.Status == http.StatusOK && body["active"] == true:
		return accepted, nil
	case (resp.Status == http.StatusBadRequest || resp.Status == http.StatusUnauthorized) && body["error"] == "invalid_client":
		return rejected, nil
	default:
		return "", fmt.Errorf("the introspection endpoint answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
}

func registerAuthorizationEndpoint() {
	const baseRequest = "The conformance client sends public-app's authorization request to GET /oauth2/authorize: response_type=code, its client_id, a registered redirect_uri, scope and state, each once."

	capture.Register("OA-003", entry(
		conformantRequest("sign-in-before-authorization",
			baseRequest+" The authorization server answers with its sign-in page and issues nothing: no code is returned before the resource owner has been identified."),
		scenario("wrong-password",
			"The conformance client sends public-app's authorization request, then submits the sign-in form with the demo user's email and a password that is not theirs. This one sign-in is recorded, because the requirement is about it. The authorization server shows the sign-in page again and redirects nowhere.",
			rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
				query, err := authorizationRequest(env, publicClientID)
				if err != nil {
					return "", err
				}
				page, err := authorize(ctx, env, query, true)
				if err != nil {
					return "", err
				}
				loginRequestID, ok := signInPage(page)
				if !ok {
					return "", fmt.Errorf("the authorization request was answered %d, not the sign-in page", page.Status)
				}
				email, _, err := capture.DemoUser(ctx, env)
				if err != nil {
					return "", err
				}
				resp, err := submitSignIn(ctx, env, loginRequestID, email, "not-the-resource-owners-password", true)
				if err != nil {
					return "", err
				}
				if resp.Status == http.StatusFound {
					return accepted, nil
				}
				if _, again := signInPage(resp); !again {
					return "", fmt.Errorf("the sign-in was answered %d %s", resp.Status, capture.Truncate(resp.Body))
				}
				return rejected, nil
			}),
	))

	capture.Register("OA-004", passingOnly(
		conformantRequest("authorization-request-over-get", baseRequest+" The authorization server serves it."),
		noRefusal))

	capture.Register("OA-005", entry(
		conformantRequest("empty-optional-parameters",
			"The conformance client sends public-app's authorization request with state, code_challenge and code_challenge_method present and empty. The authorization server treats them as omitted: the request is not refused for a code_challenge with no transformation, and the sign-in page is served.",
			set("state", ""), set("code_challenge", ""), set("code_challenge_method", "")),
		errorRedirectScenario("empty-response-type",
			"The conformance client sends public-app's authorization request with response_type present and empty. The authorization server treats it as a missing response_type.",
			publicClientID, errorRedirect{changes: []change{set("response_type", "")}, errorCode: "invalid_request"}),
		notRedirectedScenario("empty-redirect-uri",
			"The conformance client sends public-app's authorization request with redirect_uri present and empty. The authorization server treats it as a missing redirect_uri and does not redirect.",
			publicClientID, []change{set("redirect_uri", "")}),
	))

	capture.Register("OA-006", passingOnly(
		conformantRequest("unrecognized-parameters",
			"The conformance client sends public-app's authorization request with two parameters RFC 6749 does not define, one of them twice. The authorization server ignores them and serves the sign-in page.",
			set("not_a_parameter", "value"), set("another_unknown", "one", "two")),
		noRefusal))

	capture.Register("OA-007", entry(
		conformantRequest("each-parameter-once", baseRequest+" The authorization server serves the sign-in page."),
		errorRedirectScenario("repeated-scope-and-response-type",
			"The conformance client sends public-app's authorization request twice, once with scope included twice and once with response_type=code included twice. The authorization server returns invalid_request to the redirect_uri without choosing between the values.",
			publicClientID,
			errorRedirect{changes: []change{set("scope", "profile", "email")}, errorCode: "invalid_request"},
			errorRedirect{changes: []change{set("response_type", "code", "code")}, errorCode: "invalid_request"}),
		notRedirectedScenario("repeated-client-id",
			"The conformance client sends public-app's authorization request with client_id included twice. With no single client to validate the redirect_uri against, the authorization server refuses without redirecting.",
			publicClientID, []change{set("client_id", publicClientID, publicClientID)}),
	))

	capture.Register("OA-008", entry(
		conformantRequest("response-type-code", baseRequest+" The authorization server understands the response type and serves the sign-in page."),
		errorRedirectScenario("missing-or-unknown-response-type",
			"The conformance client sends public-app's authorization request without response_type, and again with response_type=id_token, which this authorization server does not understand. Each is answered with an error response in the query component of the redirect_uri, as Section 4.1.2.1 describes.",
			publicClientID,
			errorRedirect{changes: []change{remove("response_type")}, errorCode: "invalid_request"},
			errorRedirect{changes: []change{set("response_type", "id_token")}, errorCode: "unsupported_response_type"}),
	))

	registeredRedirect := func() *capture.Scenario {
		return conformantRequest("registered-redirect-uri",
			"The conformance client sends public-app's authorization request with a redirect_uri that is, character for character, one the client registered. The authorization server serves the sign-in page.")
	}
	normalizedRedirect := func() *capture.Scenario {
		return notRedirectedScenario("equivalent-but-not-identical-redirect-uri",
			"The conformance client sends public-app's authorization request three times with a redirect_uri that names the registered one under a URI normalization or extends it: the host in upper case, a trailing slash, and an added query component. Simple string comparison matches none of them, and the authorization server does not redirect.",
			publicClientID,
			[]change{setRedirectURI(func(registered string) string {
				parsed, _ := url.Parse(registered)
				return strings.Replace(registered, parsed.Host, strings.ToUpper(parsed.Host), 1)
			})},
			[]change{setRedirectURI(func(registered string) string { return registered + "/" })},
			[]change{setRedirectURI(func(registered string) string { return registered + "?next=1" })})
	}
	badRedirect := func() *capture.Scenario {
		return notRedirectedScenario("missing-or-mismatching-redirect-uri",
			"The conformance client sends public-app's authorization request without redirect_uri, and again with a redirect_uri the client never registered. The authorization server answers 400 with the error in the body, for the resource owner to read, and sends the user-agent nowhere.",
			publicClientID,
			[]change{remove("redirect_uri")},
			[]change{set("redirect_uri", "https://client.invalid/callback")})
	}
	badClient := func() *capture.Scenario {
		return notRedirectedScenario("missing-or-unknown-client-id",
			"The conformance client sends an authorization request without client_id, and again with a client_id the authorization server has no registration for, both with public-app's registered redirect_uri. The authorization server answers 400 and does not redirect.",
			publicClientID,
			[]change{remove("client_id")},
			[]change{set("client_id", "no-such-client")})
	}

	capture.Register("OA-009", entry(registeredRedirect(), badRedirect()))
	capture.Register("OA-010", entry(registeredRedirect(), normalizedRedirect()))
	capture.Register("OA-011", entry(registeredRedirect(), badRedirect()))
	capture.Register("OA-021", entry(registeredRedirect(), badRedirect(), badClient()))
	capture.Register("OA-057", entry(registeredRedirect(), badRedirect(), normalizedRedirect()))

	capture.Register("OA-056", entry(
		conformantRequest("client-with-registered-redirect-uris",
			"The conformance client sends public-app's authorization request. public-app, a public client, registered its redirection URIs, and the authorization server serves the sign-in page for one of them."),
		notRedirectedScenario("client-with-no-registered-redirect-uri",
			"The conformance client sends an authorization request naming machine-client, a client that registered no redirection URI, with the redirect_uri public-app registered. The authorization server has nothing registered to accept it against and does not redirect.",
			machineClientID, nil),
	))

	capture.Register("OA-020", neither(signInNotCapture))
	capture.Register("OA-024", failingOnly(errorResponse,
		errorRedirectScenario("state-in-the-error-response",
			"The conformance client sends public-app's authorization request with scope=api:read, which is not registered for the client, and a state that uses a space and the characters & = + % #. The authorization server returns invalid_scope to the redirect_uri with the state exactly as it was sent.",
			publicClientID, errorRedirect{changes: []change{set("scope", "api:read"), set("state", "a b&c=d+e%20#f")}, errorCode: "invalid_scope"}),
	))

	errorCharacters := func() *capture.Scenario {
		return errorRedirectScenario("error-parameters-of-refused-requests",
			"The conformance client sends public-app's authorization request four times, each with a value that carries a double quote, a backslash or a non-ASCII character where the authorization server might echo it: an unknown response_type, an unregistered scope, an unsupported code_challenge_method and an unknown resource. In each error response, error and error_description stay within %x20-21 / %x23-5B / %x5D-7E.",
			publicClientID,
			errorRedirect{changes: []change{set("response_type", "\"quoted\" \\ type")}, errorCode: "unsupported_response_type"},
			errorRedirect{changes: []change{set("scope", "\"é\"")}, errorCode: "invalid_scope"},
			errorRedirect{changes: []change{set("code_challenge", pkceChallenge), set("code_challenge_method", "\"plain\"")}, errorCode: "invalid_request"},
			errorRedirect{changes: []change{set("resource", "https://other.invalid/\"é\"")}, errorCode: "invalid_target"})
	}
	capture.Register("OA-022", failingOnly(errorResponse, errorCharacters()))
	capture.Register("OA-023", failingOnly(errorResponse, errorCharacters()))

	capture.Register("OA-058", entry(
		signInPageScenario("markup-in-received-values",
			"The conformance client sends public-app's authorization request with a state and an unrecognized parameter that carry HTML markup. The redirect_uri has been validated against the registration, and the sign-in page the authorization server answers with contains none of the markup.",
			publicClientID,
			func(_ *capture.Env, _ url.Values, page *capture.Response) error {
				if strings.Contains(string(page.Body), "conformance-markup") {
					return fmt.Errorf("the sign-in page reflects a received value")
				}
				return nil
			},
			set("state", "\"><script>conformance-markup</script>"), set("note", "<img src=x onerror=conformance-markup>")),
		notRedirectedScenario("redirect-uri-not-validated",
			"The conformance client sends public-app's authorization request with a redirect_uri that is a script URL and one that is not a URI at all. Neither is a registered value, and the authorization server sends the user-agent to neither.",
			publicClientID,
			[]change{set("redirect_uri", "javascript:alert(1)")},
			[]change{set("redirect_uri", "not a uri")}),
	))
}

func registerTokenEndpoint() {
	capture.Register("OA-012", entry(
		conformantExchange("empty-optional-parameters",
			"The conformance client redeems public-app's authorization code with scope and code_verifier present and empty in the token request. The code has no code_challenge bound to it, and the token endpoint treats both parameters as omitted.",
			publicClientID, nil, set("scope", ""), set("code_verifier", "")),
		tokenRefusedScenario("empty-grant-type",
			"The conformance client sends a token request as public-app with grant_type present and empty. The token endpoint treats it as a missing grant_type.",
			func(context.Context, *capture.Env) ([]refusal, func() error, error) {
				return []refusal{invalidRequest(tokenCall{form: url.Values{"grant_type": {""}, "client_id": {publicClientID}}})}, nil, nil
			}),
	))

	capture.Register("OA-013", passingOnly(
		conformantExchange("unrecognized-parameters",
			"The conformance client redeems public-app's authorization code with two parameters in the token request that RFC 6749 does not define for this grant, one of them twice. The token endpoint ignores them.",
			publicClientID, nil, set("not_a_parameter", "value"), set("another_unknown", "one", "two")),
		noRefusal))

	capture.Register("OA-014", entry(
		conformantExchange("each-parameter-once",
			"The conformance client redeems public-app's authorization code with grant_type, code, redirect_uri and client_id each once in the token request.",
			publicClientID, nil),
		refuseCode("repeated-grant-type-and-code",
			"The conformance client obtains an authorization code as public-app and sends the token request twice, once with grant_type included twice and once with code included twice. The code is live and both values of each pair are the same; the token endpoint refuses rather than choosing one.",
			publicClientID, nil, func(env *capture.Env, client credentials, code string) ([]refusal, error) {
				return []refusal{
					invalidRequest(codeGrant(env, client, code, set("grant_type", "authorization_code", "authorization_code"))),
					invalidRequest(codeGrant(env, client, code, set("code", code, code))),
				}, nil
			}),
	))

	capture.Register("OA-015", passingOnly(
		tokenIssuedScenario("scope-narrowed",
			"The conformance client requests a client_credentials token as machine-client with scope=api:read not-registered. The second value is not registered for the client, so the issued scope differs from the requested one, and the token response carries scope=api:read.",
			machineGrant(set("scope", "api:read not-registered")), scopeIs("api:read")),
		noRefusal))

	capture.Register("OA-016", passingOnly(
		tokenIssuedScenario("scope-omitted",
			"The conformance client requests a client_credentials token as machine-client with no scope parameter. The authorization server processes the request with its pre-defined default, the scope registered for the client, and the token response names it.",
			machineGrant(), scopeIs("api:read api:write")),
		"The requirement says what the authorization server does when scope is omitted. This server processes the request with the client's registered scope, so no request with an omitted scope is refused."))
}

func registerAuthorizationCodeGrant() {
	promptExchange := func() *capture.Scenario {
		return conformantExchange("code-redeemed-at-once",
			"The conformance client sends public-app's authorization request and redeems the authorization code at the token endpoint within seconds of receiving it.",
			publicClientID, nil)
	}
	expiredCode := func() *capture.Scenario {
		return refuseCode("code-redeemed-after-65-seconds",
			"The conformance client obtains an authorization code as public-app, waits 65 seconds, and then sends the token request for it. This authorization server's codes expire 60 seconds after they are issued.",
			publicClientID, nil, func(env *capture.Env, client credentials, code string) ([]refusal, error) {
				time.Sleep(codeExpiryWait)
				return []refusal{invalidGrant(codeGrant(env, client, code))}, nil
			})
	}
	replayedCode := func() *capture.Scenario {
		return scenario("code-used-twice",
			"The conformance client obtains an authorization code as public-app, redeems it, and sends the same token request again. The second request is denied with invalid_grant. The client then presents the access token the first request issued to GET /oauth2/resource: the replay revoked it, and the resource answers 401 invalid_token.",
			rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
				client, err := seededClient(ctx, env, publicClientID)
				if err != nil {
					return "", err
				}
				code, err := authorizationCode(ctx, env, publicClientID, false)
				if err != nil {
					return "", err
				}
				first, err := codeGrant(env, client, code).send(ctx, env, true)
				if err != nil {
					return "", err
				}
				result, tokens, err := tokenOutcome(first)
				if err != nil || result != accepted {
					return "", fmt.Errorf("the first use of the code was not accepted: %v %s", err, capture.Truncate(first.Body))
				}
				second, err := codeGrant(env, client, code).send(ctx, env, true)
				if err != nil {
					return "", err
				}
				result, body, err := tokenOutcome(second)
				if err != nil {
					return "", err
				}
				if result == accepted {
					return accepted, retire(ctx, env, client, body)
				}
				if body["error"] != "invalid_grant" {
					return "", fmt.Errorf("the replay was answered %v, not invalid_grant", body["error"])
				}
				accessToken, _ := tokens["access_token"].(string)
				resource, err := presentToken(ctx, env, accessToken)
				if err != nil {
					return "", err
				}
				if resource.Status != http.StatusUnauthorized || resource.Error() != "invalid_token" {
					env.NoteExpiry(capture.AccessTokenLifetime(tokens))
					return "", fmt.Errorf("the access token issued from the replayed code was answered %d at the resource, not revoked", resource.Status)
				}
				return rejected, nil
			})
	}

	capture.Register("OA-017", entry(promptExchange(), expiredCode()))
	capture.Register("OA-018", entry(promptExchange(), expiredCode()))
	capture.Register("OA-019", entry(promptExchange(), replayedCode()))
	capture.Register("OA-053", entry(promptExchange(), replayedCode()))

	capture.Register("OA-025", entry(
		conformantExchange("confidential-client-authenticates",
			"The conformance client sends demo-app's authorization request and redeems the code at the token endpoint, authenticating as demo-app over HTTP Basic with its client password.",
			confidentialClientID, nil),
		refuseCode("confidential-client-does-not-authenticate",
			"The conformance client obtains an authorization code as demo-app, a confidential client, and sends the token request three times: with client_id and no client authentication, with a wrong client_secret in the body, and with a wrong password over HTTP Basic. The first two are answered 400 and the third 401 with a Basic challenge.",
			confidentialClientID, nil, func(env *capture.Env, client credentials, code string) ([]refusal, error) {
				unauthenticated := codeGrant(env, credentials{id: client.id}, code)
				wrongSecret := codeGrant(env, credentials{id: client.id}, code, set("client_secret", "not-the-client-secret"))
				wrongBasic := codeGrant(env, credentials{id: client.id, secret: "not-the-client-secret"}, code)
				return []refusal{
					{call: unauthenticated, status: http.StatusBadRequest, errorCode: "invalid_client"},
					{call: wrongSecret, status: http.StatusBadRequest, errorCode: "invalid_client"},
					{call: wrongBasic, status: http.StatusUnauthorized, errorCode: "invalid_client"},
				}, nil
			}),
	))

	capture.Register("OA-026", entry(
		conformantExchange("basic-authentication-with-client-id",
			"The conformance client sends demo-app's authorization request and redeems the code with HTTP Basic client authentication and client_id in the body as well, which Section 3.2.1 allows. The token endpoint authenticates the client from the Authorization header.",
			confidentialClientID, nil, set("client_id", confidentialClientID)),
		refuseCode("public-client-includes-a-client-secret",
			"The conformance client obtains an authorization code as public-app, which was issued no client password, and sends the token request with a client_secret all the same. The token endpoint checks the client authentication it was given instead of ignoring it.",
			publicClientID, nil, func(env *capture.Env, client credentials, code string) ([]refusal, error) {
				return []refusal{{call: codeGrant(env, client, code, set("client_secret", "a-secret-nobody-issued")), status: http.StatusBadRequest, errorCode: "invalid_client"}}, nil
			}),
	))

	ownCode := func() *capture.Scenario {
		return conformantExchange("client-redeems-its-own-code",
			"The conformance client sends public-app's authorization request and redeems the code as public-app, naming itself in client_id.",
			publicClientID, nil)
	}
	anotherClientsCode := func() *capture.Scenario {
		return tokenRefusedScenario("code-issued-to-another-client",
			"The conformance client obtains an authorization code as public-app, then presents it at the token endpoint as demo-app, authenticated over HTTP Basic with demo-app's real client password. The code was not issued to the authenticated client.",
			func(ctx context.Context, env *capture.Env) ([]refusal, func() error, error) {
				other, err := seededClient(ctx, env, confidentialClientID)
				if err != nil {
					return nil, nil, err
				}
				code, err := authorizationCode(ctx, env, publicClientID, false)
				if err != nil {
					return nil, nil, err
				}
				return []refusal{invalidGrant(codeGrant(env, other, code))}, nil, nil
			})
	}
	capture.Register("OA-027", entry(ownCode(), anotherClientsCode()))
	capture.Register("OA-054", entry(
		conformantExchange("authenticated-client-redeems-its-own-code",
			"The conformance client sends demo-app's authorization request and redeems the code authenticated as demo-app over HTTP Basic.",
			confidentialClientID, nil),
		anotherClientsCode()))

	capture.Register("OA-028", entry(
		conformantExchange("issued-code",
			"The conformance client sends public-app's authorization request and redeems the code the authorization server issued for it.",
			publicClientID, nil),
		refuseCode("codes-the-server-did-not-issue",
			"The conformance client obtains an authorization code as public-app and sends three token requests with values the authorization server did not issue: a made-up string, the issued code with its last character removed, and the issued code with a character added.",
			publicClientID, nil, func(env *capture.Env, client credentials, code string) ([]refusal, error) {
				return []refusal{
					invalidGrant(codeGrant(env, client, "not-an-authorization-code")),
					invalidGrant(codeGrant(env, client, code[:len(code)-1])),
					invalidGrant(codeGrant(env, client, code+"x")),
				}, nil
			}),
	))

	sameRedirect := func() *capture.Scenario {
		return conformantExchange("identical-redirect-uri",
			"The conformance client sends public-app's authorization request with a redirect_uri and redeems the code with the identical redirect_uri in the token request.",
			publicClientID, nil)
	}
	differentRedirect := func() *capture.Scenario {
		return refuseCode("redirect-uri-absent-or-different",
			"The conformance client obtains an authorization code as public-app with a redirect_uri in the authorization request, then sends the token request without redirect_uri, and again with another redirection URI the same client registered. Neither is identical to the one the code was obtained with.",
			publicClientID, nil, func(env *capture.Env, client credentials, code string) ([]refusal, error) {
				return []refusal{
					invalidGrant(codeGrant(env, client, code, remove("redirect_uri"))),
					invalidGrant(codeGrant(env, client, code, set("redirect_uri", otherRedirectURI(env)))),
				}, nil
			})
	}
	capture.Register("OA-029", entry(sameRedirect(), differentRedirect()))
	capture.Register("OA-055", entry(sameRedirect(), differentRedirect()))
}

func registerImplicitGrant() {
	implicitRequest := func() *capture.Scenario {
		return conformantRequest("implicit-request-with-registered-redirect-uri",
			"The conformance client sends public-app's implicit grant request, response_type=token, with a redirect_uri the client registered. The authorization server serves the sign-in page; the access token it will issue goes to that URI.",
			set("response_type", "token"))
	}
	implicitNotRedirected := func() *capture.Scenario {
		return notRedirectedScenario("implicit-request-with-bad-redirect-uri-or-client",
			"The conformance client sends an implicit grant request three times: without redirect_uri, with a redirect_uri public-app never registered, and with a client_id the authorization server does not know. Each is answered 400 and the user-agent is sent nowhere.",
			publicClientID,
			[]change{set("response_type", "token"), remove("redirect_uri")},
			[]change{set("response_type", "token"), set("redirect_uri", "https://client.invalid/callback")},
			[]change{set("response_type", "token"), set("client_id", "no-such-client")})
	}
	capture.Register("OA-030", entry(implicitRequest(), implicitNotRedirected()))
	capture.Register("OA-033", entry(implicitRequest(), implicitNotRedirected()))
	capture.Register("OA-031", neither(signInNotCapture))
	capture.Register("OA-032", neither(signInNotCapture))
}

func registerClientCredentialsGrant() {
	machineToken := func(name, description string, check func(*capture.Response, map[string]any) error) *capture.Scenario {
		return tokenIssuedScenario(name, description, machineGrant(), check)
	}

	capture.Register("OA-034", entry(
		machineToken("confidential-client",
			"The conformance client requests a client_credentials token as machine-client, a confidential client, authenticating over HTTP Basic.", nil),
		tokenRefusedScenario("public-client",
			"The conformance client requests a client_credentials token as public-app, a public client, naming itself in client_id. A public client cannot be authenticated, and the token endpoint issues nothing.",
			func(context.Context, *capture.Env) ([]refusal, func() error, error) {
				return []refusal{{call: tokenCall{form: url.Values{"grant_type": {"client_credentials"}, "client_id": {publicClientID}}}, status: http.StatusBadRequest, errorCode: "invalid_client"}}, nil, nil
			}),
	))

	capture.Register("OA-035", entry(
		machineToken("client-authenticated",
			"The conformance client requests a client_credentials token as machine-client with its client password over HTTP Basic. The access token names machine-client in client_id and sub.",
			func(_ *capture.Response, tokens map[string]any) error {
				accessToken, _ := tokens["access_token"].(string)
				for _, claim := range []string{"client_id", "sub"} {
					if value, err := capture.JWTClaim(accessToken, claim); err != nil || value != machineClientID {
						return fmt.Errorf("the access token's %s is %q, not the authenticated client (%v)", claim, value, err)
					}
				}
				return nil
			}),
		tokenRefusedScenario("client-not-authenticated",
			"The conformance client sends three client_credentials token requests naming machine-client: with client_id and no client password, with a wrong client_secret in the body, and with a wrong password over HTTP Basic.",
			func(context.Context, *capture.Env) ([]refusal, func() error, error) {
				form := func(extra url.Values) url.Values {
					values := url.Values{"grant_type": {"client_credentials"}}
					for name, value := range extra {
						values[name] = value
					}
					return values
				}
				return []refusal{
					{call: tokenCall{form: form(url.Values{"client_id": {machineClientID}})}, status: http.StatusBadRequest, errorCode: "invalid_client"},
					{call: tokenCall{form: form(url.Values{"client_id": {machineClientID}, "client_secret": {"not-the-client-secret"}})}, status: http.StatusBadRequest, errorCode: "invalid_client"},
					{call: tokenCall{form: form(nil), basic: &credentials{id: machineClientID, secret: "not-the-client-secret"}}, status: http.StatusUnauthorized, errorCode: "invalid_client"},
				}, nil, nil
			}),
	))

	capture.Register("OA-036", passingOnly(
		machineToken("no-refresh-token",
			"The conformance client requests a client_credentials token as machine-client. The token response carries an access token and no refresh_token member.",
			func(_ *capture.Response, tokens map[string]any) error {
				if _, present := tokens["refresh_token"]; present {
					return fmt.Errorf("the client_credentials response includes a refresh token")
				}
				return nil
			}),
		noRefusal))
}

func registerTokenResponses() {
	const exchange = "The conformance client sends demo-app's authorization request and redeems the code authenticated over HTTP Basic."
	responseMember := func(name, description string, check func(resp *capture.Response, tokens map[string]any) error) capture.Entry {
		return passingOnly(tokenIssuedScenario(name, exchange+" "+description+signInNote, codeExchange(confidentialClientID, nil), check), noRefusal)
	}

	capture.Register("OA-037", responseMember("access-token-in-the-response",
		"The token response carries access_token.", nil))
	capture.Register("OA-038", responseMember("token-type-in-the-response",
		"The token response carries token_type with the value Bearer.",
		func(_ *capture.Response, tokens map[string]any) error {
			if tokenType, _ := tokens["token_type"].(string); !strings.EqualFold(tokenType, "bearer") {
				return fmt.Errorf("token_type is %v", tokens["token_type"])
			}
			return nil
		}))
	capture.Register("OA-039", responseMember("expires-in-in-the-response",
		"The token response carries expires_in, and it equals the difference between the exp and iat claims of the access token.",
		func(_ *capture.Response, tokens map[string]any) error {
			expiresIn, ok := tokens["expires_in"].(float64)
			accessToken, _ := tokens["access_token"].(string)
			_, claims, err := capture.JWTParts(accessToken)
			if err != nil || !ok {
				return fmt.Errorf("expires_in is %v (%v)", tokens["expires_in"], err)
			}
			exp, _ := claims["exp"].(float64)
			iat, _ := claims["iat"].(float64)
			if exp-iat != expiresIn {
				return fmt.Errorf("expires_in is %v and the access token lives %v seconds", expiresIn, exp-iat)
			}
			return nil
		}))
	capture.Register("OA-040", responseMember("no-store-on-the-token-response",
		"The token response carries Cache-Control: no-store and Pragma: no-cache.",
		func(resp *capture.Response, _ map[string]any) error {
			if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
				return fmt.Errorf("Cache-Control is %q and Pragma is %q", resp.Header.Get("Cache-Control"), resp.Header.Get("Pragma"))
			}
			return nil
		}))

	capture.Register("OA-041", failingOnly(errorResponse,
		tokenRefusedScenario("wrong-password-over-basic",
			"The conformance client requests a client_credentials token as machine-client over HTTP Basic with a password that is not the client's. The token endpoint answers 401 invalid_client with a WWW-Authenticate: Basic challenge, the scheme the client used.",
			func(context.Context, *capture.Env) ([]refusal, func() error, error) {
				return []refusal{{
					call:   tokenCall{form: url.Values{"grant_type": {"client_credentials"}}, basic: &credentials{id: machineClientID, secret: "not-the-client-secret"}},
					status: http.StatusUnauthorized, errorCode: "invalid_client",
				}}, nil, nil
			}),
	))

	tokenErrorCharacters := func() *capture.Scenario {
		return tokenRefusedScenario("error-parameters-of-refused-requests",
			"The conformance client sends four token requests, each with a value that carries a double quote, a backslash or a non-ASCII character where the token endpoint might echo it: an unknown grant_type, an unknown client_id, a made-up authorization code and, as machine-client, an unregistered scope. In each error response, error and error_description stay within %x20-21 / %x23-5B / %x5D-7E and error_uri within %x21 / %x23-5B / %x5D-7E.",
			func(ctx context.Context, env *capture.Env) ([]refusal, func() error, error) {
				machine, err := seededClient(ctx, env, machineClientID)
				if err != nil {
					return nil, nil, err
				}
				const hostile = "\"é\"\\"
				return []refusal{
					{call: tokenCall{form: url.Values{"grant_type": {hostile}, "client_id": {publicClientID}}}, status: http.StatusBadRequest, errorCode: "unsupported_grant_type"},
					{call: tokenCall{form: url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {hostile}}}, status: http.StatusBadRequest, errorCode: "invalid_client"},
					invalidGrant(codeGrant(env, credentials{id: publicClientID}, hostile)),
					{call: tokenCall{form: url.Values{"grant_type": {"client_credentials"}, "scope": {hostile}}, basic: &machine}, status: http.StatusBadRequest, errorCode: "invalid_scope"},
				}, nil, nil
			})
	}
	capture.Register("OA-042", failingOnly(errorResponse, tokenErrorCharacters()))
	capture.Register("OA-043", failingOnly(errorResponse, tokenErrorCharacters()))
	capture.Register("OA-044", failingOnly(errorResponse, tokenErrorCharacters()))
}

func registerRefresh() {
	wideScope := []change{set("scope", "profile email")}

	capture.Register("OA-045", entry(
		refreshIssued("refresh-with-a-narrower-scope",
			"The conformance client obtains tokens as demo-app for scope profile email, then refreshes with scope=email, a subset of what the resource owner granted. The new access token has that scope.",
			confidentialClientID, wideScope, scopeIs("email"), set("scope", "email")),
		refuseRefresh("refresh-with-a-wider-scope",
			"The conformance client obtains tokens as demo-app for scope profile email, then sends two refresh requests whose scope adds openid. openid is registered for the client, but the resource owner did not grant it. The refresh token is not consumed by the refusals.",
			confidentialClientID, wideScope, func(_ context.Context, env *capture.Env, client credentials, tokens map[string]any) ([]refusal, error) {
				refreshToken, _ := tokens["refresh_token"].(string)
				return []refusal{
					{call: refreshCall(env, client, refreshToken, set("scope", "profile email openid")), status: http.StatusBadRequest, errorCode: "invalid_scope"},
					{call: refreshCall(env, client, refreshToken, set("scope", "openid")), status: http.StatusBadRequest, errorCode: "invalid_scope"},
				}, nil
			}),
	))

	capture.Register("OA-046", entry(
		refreshIssued("confidential-client-authenticates",
			"The conformance client obtains tokens as demo-app, then refreshes them authenticated as demo-app over HTTP Basic.",
			confidentialClientID, nil, nil),
		refuseRefresh("confidential-client-does-not-authenticate",
			"The conformance client obtains tokens as demo-app, a confidential client, then sends the refresh request with client_id and no client authentication, and again over HTTP Basic with a wrong password.",
			confidentialClientID, nil, func(_ context.Context, env *capture.Env, client credentials, tokens map[string]any) ([]refusal, error) {
				refreshToken, _ := tokens["refresh_token"].(string)
				return []refusal{
					{call: refreshCall(env, credentials{id: client.id}, refreshToken), status: http.StatusBadRequest, errorCode: "invalid_client"},
					{call: refreshCall(env, credentials{id: client.id, secret: "not-the-client-secret"}, refreshToken), status: http.StatusUnauthorized, errorCode: "invalid_client"},
				}, nil
			}),
	))

	ownRefreshToken := func() *capture.Scenario {
		return refreshIssued("client-refreshes-its-own-token",
			"The conformance client obtains tokens as demo-app and refreshes them authenticated as demo-app, the client the refresh token was issued to.",
			confidentialClientID, nil, nil)
	}
	anotherClientsRefreshToken := func() *capture.Scenario {
		return refuseRefresh("refresh-token-issued-to-another-client",
			"The conformance client obtains tokens as public-app, then presents the refresh token as demo-app, authenticated over HTTP Basic with demo-app's real client password. The refresh token was not issued to the authenticated client, and it stays valid for the client it was issued to.",
			publicClientID, nil, func(ctx context.Context, env *capture.Env, _ credentials, tokens map[string]any) ([]refusal, error) {
				refreshToken, _ := tokens["refresh_token"].(string)
				other, err := seededClient(ctx, env, confidentialClientID)
				if err != nil {
					return nil, err
				}
				return []refusal{invalidGrant(refreshCall(env, other, refreshToken))}, nil
			})
	}
	capture.Register("OA-047", entry(ownRefreshToken(), anotherClientsRefreshToken()))
	capture.Register("OA-051", entry(ownRefreshToken(), anotherClientsRefreshToken()))
	capture.Register("OA-052", entry(ownRefreshToken(), anotherClientsRefreshToken()))

	capture.Register("OA-048", entry(
		refreshIssued("issued-refresh-token",
			"The conformance client obtains tokens as public-app and refreshes with the refresh token it was issued.",
			publicClientID, nil, nil),
		refuseRefresh("refresh-tokens-the-server-does-not-hold",
			"The conformance client obtains tokens as public-app and sends three refresh requests with values that are not a valid refresh token: a made-up string, the access token it was issued, and the issued refresh token with its last two characters replaced.",
			publicClientID, nil, func(_ context.Context, env *capture.Env, client credentials, tokens map[string]any) ([]refusal, error) {
				refreshToken, _ := tokens["refresh_token"].(string)
				accessToken, _ := tokens["access_token"].(string)
				return []refusal{
					invalidGrant(refreshCall(env, client, "not-a-refresh-token")),
					invalidGrant(refreshCall(env, client, accessToken)),
					invalidGrant(refreshCall(env, client, refreshToken[:len(refreshToken)-2]+"AA")),
				}, nil
			}),
	))

	capture.Register("OA-049", passingOnly(
		scenario("scope-kept-across-a-narrowing-refresh",
			"The conformance client obtains tokens as demo-app for scope profile email and refreshes with scope=email. The access token is narrowed; the new refresh token is not. The client refreshes again with the new refresh token and no scope parameter, and the token response's scope is profile email again.",
			accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
				client, tokens, err := issuedTokens(ctx, env, confidentialClientID, wideScope...)
				if err != nil {
					return "", err
				}
				for _, step := range []struct {
					changes []change
					scope   string
				}{{[]change{set("scope", "email")}, "email"}, {nil, "profile email"}} {
					refreshToken, _ := tokens["refresh_token"].(string)
					resp, err := refreshCall(env, client, refreshToken, step.changes...).send(ctx, env, true)
					if err != nil {
						return "", err
					}
					result, refreshed, err := tokenOutcome(resp)
					if err != nil {
						return "", err
					}
					if result != accepted {
						_ = retire(ctx, env, client, tokens)
						return rejected, nil
					}
					tokens = refreshed
					if tokens["scope"] != step.scope {
						_ = retire(ctx, env, client, tokens)
						return "", fmt.Errorf("the refresh returned scope %v, not %q", tokens["scope"], step.scope)
					}
				}
				return accepted, retire(ctx, env, client, tokens)
			}),
		noRefusal))
}

// presentToken sends accessToken to GET /oauth2/resource as a Bearer token.
func presentToken(ctx context.Context, env *capture.Env, accessToken string) (*capture.Response, error) {
	req, err := http.NewRequest(http.MethodGet, env.BaseURL+"/oauth2/resource", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	return env.Do(ctx, req)
}

func registerResourceAndSecurity() {
	// machineAccessToken obtains a client_credentials token without
	// recording it.
	machineAccessToken := func(ctx context.Context, env *capture.Env) (credentials, map[string]any, error) {
		client, call, err := machineGrant()(ctx, env)
		if err != nil {
			return credentials{}, nil, err
		}
		resp, err := call.send(ctx, env, false)
		if err != nil {
			return credentials{}, nil, err
		}
		result, tokens, err := tokenOutcome(resp)
		if err != nil || result != accepted {
			return credentials{}, nil, fmt.Errorf("no client_credentials token: %v %s", err, capture.Truncate(resp.Body))
		}
		return client, tokens, nil
	}

	capture.Register("OA-050", entry(
		scenario("valid-token-with-covering-scope",
			"The conformance client obtains a client_credentials access token as machine-client, with scope api:read api:write, and presents it to GET /oauth2/resource as a Bearer token. The token is valid, unexpired, and its scope has meaning at this resource.",
			accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
				client, tokens, err := machineAccessToken(ctx, env)
				if err != nil {
					return "", err
				}
				accessToken, _ := tokens["access_token"].(string)
				resp, err := presentToken(ctx, env, accessToken)
				if err != nil {
					return "", err
				}
				if err := retire(ctx, env, client, tokens); err != nil {
					return "", err
				}
				switch resp.Status {
				case http.StatusOK:
					return accepted, nil
				case http.StatusUnauthorized, http.StatusForbidden:
					return rejected, nil
				}
				return "", fmt.Errorf("the resource answered %d %s", resp.Status, capture.Truncate(resp.Body))
			}),
		scenario("token-that-does-not-validate",
			"The conformance client obtains a client_credentials access token as machine-client and presents it to GET /oauth2/resource with the last four characters of its signature replaced, so it no longer validates. The resource answers 401 invalid_token. An expired token and a token whose scope does not cover the resource are refused the same way, with 401 and with 403 insufficient_scope; this authorization server issues neither on request, so the self-test covers them.",
			rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
				client, tokens, err := machineAccessToken(ctx, env)
				if err != nil {
					return "", err
				}
				accessToken, _ := tokens["access_token"].(string)
				resp, err := presentToken(ctx, env, accessToken[:len(accessToken)-4]+"AAAA")
				if err != nil {
					return "", err
				}
				if err := retire(ctx, env, client, tokens); err != nil {
					return "", err
				}
				switch {
				case resp.Status == http.StatusOK:
					return accepted, nil
				case resp.Status == http.StatusUnauthorized && resp.Error() == "invalid_token":
					return rejected, nil
				}
				return "", fmt.Errorf("the resource answered %d %s", resp.Status, capture.Truncate(resp.Body))
			}),
	))
}

func registerPKCE() {
	pkce := []change{withPKCE()}
	s256Exchange := func(name, description string) *capture.Scenario {
		return conformantExchange(name, description, publicClientID, pkce, set("code_verifier", pkceVerifier))
	}
	const appendixB = "The conformance client sends public-app's authorization request with the code_challenge of RFC 7636 Appendix B and code_challenge_method=S256, and redeems the code with the Appendix B code_verifier."
	unsupportedMethod := func(name, description string, check func(query, parameters url.Values) error) *capture.Scenario {
		return errorRedirectScenario(name, description, publicClientID,
			errorRedirect{changes: []change{withPKCE(), set("code_challenge_method", "plain")}, errorCode: "invalid_request", check: check},
			errorRedirect{changes: []change{withPKCE(), remove("code_challenge_method")}, errorCode: "invalid_request", check: check})
	}
	const plainRequests = "The conformance client sends public-app's authorization request with a code_challenge twice: with code_challenge_method=plain, and with no code_challenge_method, which Section 4.3 defines as plain. This authorization server supports S256 only."

	capture.Register("PKCE-001", entry(
		s256Exchange("s256-supported", appendixB+" The token endpoint verifies it with S256."),
		unsupportedMethod("plain-not-supported", plainRequests+" Each request is refused with invalid_request at the redirect_uri.", nil),
	))

	capture.Register("PKCE-002", entry(
		s256Exchange("challenge-verified-at-the-token-endpoint", appendixB+" The token endpoint has the code_challenge it was sent with the authorization request, and verifies the code_verifier against it."),
		refuseCode("bound-code-without-a-code-verifier",
			"The conformance client obtains an authorization code as public-app with a code_challenge, then sends the token request with no code_verifier. The code_challenge is associated with the code, so the token endpoint has something to verify and nothing to verify it with.",
			publicClientID, pkce, func(env *capture.Env, client credentials, code string) ([]refusal, error) {
				return []refusal{invalidGrant(codeGrant(env, client, code))}, nil
			}),
	))

	capture.Register("PKCE-003", neither("The requirement constrains what the authorization server puts in the authorization code it sends to the client. The code reaches the client in the authorization response, which answers the End-User's sign-in, and a capture does not record the sign-in. This server keeps the code_challenge in its own store and issues a random code."))

	capture.Register("PKCE-004", entry(
		signInPageScenario("s256-transformation",
			"The conformance client sends public-app's authorization request with a code_challenge and code_challenge_method=S256, the transformation this authorization server supports. The sign-in page is served.",
			publicClientID, nil, withPKCE()),
		unsupportedMethod("unsupported-transformation", plainRequests+" Each request is answered with the authorization error response, error=invalid_request, in the query component of the redirect_uri.", nil),
	))

	capture.Register("PKCE-005", failingOnly(errorResponse,
		unsupportedMethod("error-description-names-the-transformation",
			plainRequests+" The error_description of each response says that S256 is the only supported transformation.",
			func(_, parameters url.Values) error {
				if description := parameters.Get("error_description"); !strings.Contains(description, "S256") {
					return fmt.Errorf("error_description %q does not explain which transformation is supported", description)
				}
				return nil
			}),
	))

	capture.Register("PKCE-006", entry(
		s256Exchange("verified-with-s256", appendixB+" S256 is the method bound to the code, and the token endpoint uses it."),
		refuseCode("code-verifier-equal-to-the-code-challenge",
			"The conformance client obtains an authorization code as public-app with an S256 code_challenge, then sends the token request with a code_verifier equal to the code_challenge itself. That value would satisfy the plain comparison; the method bound to the code is S256, and under it the values differ.",
			publicClientID, pkce, func(env *capture.Env, client credentials, code string) ([]refusal, error) {
				return []refusal{invalidGrant(codeGrant(env, client, code, set("code_verifier", pkceChallenge)))}, nil
			}),
	))

	capture.Register("PKCE-007", passingOnly(
		s256Exchange("processing-continues", appendixB+" The values are equal, and the token endpoint continues as RFC 6749 defines: it issues the token response."),
		"The requirement says what the token endpoint does when the values are equal. The request it refuses, where they are not, is PKCE-008."))

	capture.Register("PKCE-008", entry(
		s256Exchange("matching-code-verifier", appendixB+" The values are equal and tokens are issued."),
		refuseCode("code-verifier-that-does-not-match",
			"The conformance client obtains an authorization code as public-app with the Appendix B code_challenge, then sends the token request twice with a code_verifier that does not hash to it: another 43-character value, and the Appendix B code_verifier with its last character changed.",
			publicClientID, pkce, func(env *capture.Env, client credentials, code string) ([]refusal, error) {
				return []refusal{
					invalidGrant(codeGrant(env, client, code, set("code_verifier", strings.Repeat("a", 43)))),
					invalidGrant(codeGrant(env, client, code, set("code_verifier", pkceVerifier[:len(pkceVerifier)-1]+"x"))),
				}, nil
			}),
	))
}
