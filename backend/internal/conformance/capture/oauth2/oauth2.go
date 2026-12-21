// Package oauth2 captures the RFC 6749 and RFC 7636 requirements against the
// OAuth 2.0 authorization server at /oauth2. The conformance client acts as
// the Mock IdP's seeded clients (public-app, demo-app and machine-client) and
// as the End-User's user agent.
//
// The End-User's sign-in is never recorded: how the resource owner
// authenticates is the authorization server's own business, not an OAuth 2.0
// message. The authorization response a sign-in produces is therefore not in
// any artefact, and the requirements that only it can show say so.
package oauth2

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
)

const (
	publicClientID       = "public-app"
	confidentialClientID = "demo-app"
	machineClientID      = "machine-client"

	// codeLifetime bounds how long an authorization code a scenario leaves
	// unredeemed can stay usable. RFC 6749 Section 4.1.2: "A maximum
	// authorization code lifetime of 10 minutes is RECOMMENDED."
	codeLifetime = 10 * time.Minute
	// codeExpiryWait is how long the expired-code scenario waits before it
	// redeems a code: longer than the 60 seconds this server's codes live.
	codeExpiryWait = 65 * time.Second

	// The code_verifier and code_challenge of RFC 7636 Appendix B.
	pkceVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	pkceChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// Why a kind of exchange cannot be captured for a requirement.
const (
	noRefusal        = "The requirement says what the authorization server accepts or sends. No request a client sends is refused under it."
	errorResponse    = "The requirement constrains an error response, so every exchange that shows it is a refusal. The failing exchange is that response."
	signInNotCapture = "The response this requirement constrains is the authorization response, which answers the End-User's sign-in. A capture does not record the sign-in: how the resource owner authenticates is the authorization server's own business, not an OAuth 2.0 message."
)

type outcome = conformance.ArtefactOutcome

const (
	accepted = conformance.OutcomeAccepted
	rejected = conformance.OutcomeRejected
)

// credentials are a client identifier and its client password, empty for a
// public client.
type credentials struct {
	id, secret string
}

// seededClient reads a seeded client's password from /oauth2/demo/clients at
// run time, so the capture holds no credential.
func seededClient(ctx context.Context, env *capture.Env, id string) (credentials, error) {
	if id == publicClientID {
		return credentials{id: id}, nil
	}
	secret, _, err := capture.DemoClient(ctx, env, id)
	if err != nil {
		return credentials{}, err
	}
	if secret == "" {
		return credentials{}, fmt.Errorf("/oauth2/demo/clients lists no secret for %s", id)
	}
	return credentials{id: id, secret: secret}, nil
}

// redirectURI is the redirect_uri both code-flow clients have registered for
// the app under capture, the Looking Glass callback. The conformance client
// is the user agent and reads each redirect itself, so nothing is sent there.
func redirectURI(env *capture.Env) string {
	if env.BaseURL == capture.ProductionBaseURL {
		return env.BaseURL + "/callback"
	}
	return "http://localhost:3000/callback"
}

// otherRedirectURI is a second redirection URI registered for the same
// clients.
func otherRedirectURI(env *capture.Env) string {
	if env.BaseURL == capture.ProductionBaseURL {
		return "https://www.protocolsoup.com/callback"
	}
	return "http://localhost:5173/callback"
}

func randomValue() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// change edits the parameters of a request.
type change func(env *capture.Env, values url.Values)

func set(name string, values ...string) change {
	return func(_ *capture.Env, v url.Values) { v[name] = values }
}

func remove(name string) change {
	return func(_ *capture.Env, v url.Values) { delete(v, name) }
}

func setRedirectURI(build func(registered string) string) change {
	return func(env *capture.Env, v url.Values) { v.Set("redirect_uri", build(redirectURI(env))) }
}

func withPKCE() change {
	return func(_ *capture.Env, v url.Values) {
		v.Set("code_challenge", pkceChallenge)
		v.Set("code_challenge_method", "S256")
	}
}

// authorizationRequest is a conformant authorization request for clientID
// with changes applied.
func authorizationRequest(env *capture.Env, clientID string, changes ...change) (url.Values, error) {
	state, err := randomValue()
	if err != nil {
		return nil, err
	}
	query := url.Values{
		"response_type": {"code"},
		"client_id":     {clientID},
		"redirect_uri":  {redirectURI(env)},
		"scope":         {"profile"},
		"state":         {state},
	}
	for _, apply := range changes {
		apply(env, query)
	}
	return query, nil
}

// authorize sends an authorization request as the End-User's user agent.
func authorize(ctx context.Context, env *capture.Env, query url.Values, record bool) (*capture.Response, error) {
	req, err := http.NewRequest(http.MethodGet, env.BaseURL+"/oauth2/authorize?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/html")
	if record {
		return env.Do(ctx, req)
	}
	return env.Setup(ctx, req)
}

var loginRequestIDPattern = regexp.MustCompile(`name="login_request_id" value="([^"]+)"`)

// signInPage reports whether resp is the sign-in page, and its
// login_request_id.
func signInPage(resp *capture.Response) (string, bool) {
	if resp.Status != http.StatusOK || resp.Header.Get("Location") != "" {
		return "", false
	}
	match := loginRequestIDPattern.FindSubmatch(resp.Body)
	if match == nil {
		return "", false
	}
	return string(match[1]), true
}

// submitSignIn posts credentials to the sign-in form.
func submitSignIn(ctx context.Context, env *capture.Env, loginRequestID, email, password string, record bool) (*capture.Response, error) {
	req, err := capture.NewForm(env.BaseURL+"/oauth2/authorize", url.Values{
		"login_request_id": {loginRequestID},
		"email":            {email},
		"password":         {password},
	})
	if err != nil {
		return nil, err
	}
	if record {
		return env.Do(ctx, req)
	}
	return env.Setup(ctx, req)
}

// responseParameters are the parameters of an authorization response: the
// redirect's query component, or its fragment when it has one.
func responseParameters(env *capture.Env, resp *capture.Response) (parameters url.Values, inFragment bool, err error) {
	location := resp.Header.Get("Location")
	if resp.Status != http.StatusFound || location == "" {
		return nil, false, fmt.Errorf("the authorization endpoint answered %d, not a redirect: %s", resp.Status, capture.Truncate(resp.Body))
	}
	parsed, err := url.Parse(location)
	if err != nil {
		return nil, false, err
	}
	if !strings.HasPrefix(location, redirectURI(env)) {
		return nil, false, fmt.Errorf("the redirect went to %q, not the client's redirect_uri", location)
	}
	if parsed.Fragment != "" {
		parameters, err = url.ParseQuery(parsed.EscapedFragment())
		return parameters, true, err
	}
	return parsed.Query(), false, nil
}

// authorized runs an authorization request to the end: it opens the request,
// signs in as a demo user without recording the sign-in, and returns the
// parameters of the authorization response.
func authorized(ctx context.Context, env *capture.Env, query url.Values, record bool) (url.Values, error) {
	page, err := authorize(ctx, env, query, record)
	if err != nil {
		return nil, err
	}
	loginRequestID, ok := signInPage(page)
	if !ok {
		return nil, fmt.Errorf("the authorization request was answered %d, not the sign-in page: %s", page.Status, capture.Truncate(page.Body))
	}
	email, password, err := capture.DemoUser(ctx, env)
	if err != nil {
		return nil, err
	}
	resp, err := submitSignIn(ctx, env, loginRequestID, email, password, false)
	if err != nil {
		return nil, err
	}
	parameters, _, err := responseParameters(env, resp)
	return parameters, err
}

// authorizationCode obtains an authorization code for clientID. The code is
// noted as usable for codeLifetime in case the scenario leaves it unredeemed.
func authorizationCode(ctx context.Context, env *capture.Env, clientID string, record bool, changes ...change) (string, error) {
	query, err := authorizationRequest(env, clientID, changes...)
	if err != nil {
		return "", err
	}
	parameters, err := authorized(ctx, env, query, record)
	if err != nil {
		return "", err
	}
	code := parameters.Get("code")
	if code == "" {
		return "", fmt.Errorf("the authorization response carries no code: %v", parameters)
	}
	env.NoteExpiry(codeLifetime)
	return code, nil
}

// tokenCall is one request to the token endpoint.
type tokenCall struct {
	form url.Values
	// query is put in the request URI.
	query url.Values
	// basic authenticates with HTTP Basic when set.
	basic *credentials
	// wireBasic is an HTTP Basic username and password exactly as they go on
	// the wire, for a scenario that chooses the encoding itself.
	wireBasic *credentials
}

func (c tokenCall) send(ctx context.Context, env *capture.Env, record bool) (*capture.Response, error) {
	target := env.BaseURL + "/oauth2/token"
	if len(c.query) > 0 {
		target += "?" + c.query.Encode()
	}
	req, err := capture.NewForm(target, c.form)
	if err != nil {
		return nil, err
	}
	if c.basic != nil {
		crypto.SetClientBasicAuth(req, c.basic.id, c.basic.secret)
	}
	if c.wireBasic != nil {
		req.SetBasicAuth(c.wireBasic.id, c.wireBasic.secret)
	}
	if record {
		return env.Do(ctx, req)
	}
	return env.Setup(ctx, req)
}

// tokenOutcome reads a token endpoint response: accepted with an access
// token, or rejected with an OAuth error.
func tokenOutcome(resp *capture.Response) (outcome, map[string]any, error) {
	body, err := resp.JSON()
	if err != nil {
		return "", nil, err
	}
	accessToken, _ := body["access_token"].(string)
	errorCode, _ := body["error"].(string)
	switch {
	case resp.Status == http.StatusOK && accessToken != "":
		return accepted, body, nil
	case (resp.Status == http.StatusBadRequest || resp.Status == http.StatusUnauthorized) && errorCode != "":
		return rejected, body, nil
	default:
		return "", nil, fmt.Errorf("the token endpoint answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
}

// retire revokes the tokens of a token response without recording it, so an
// artefact never publishes a usable token. Revoking the refresh token also
// revokes the grant's access tokens (RFC 7009 Section 2.1).
func retire(ctx context.Context, env *capture.Env, client credentials, tokens map[string]any) error {
	token, _ := tokens["refresh_token"].(string)
	if token == "" {
		token, _ = tokens["access_token"].(string)
	}
	if token == "" {
		return fmt.Errorf("the token response carries no token to revoke")
	}
	form := url.Values{"token": {token}}
	if client.secret == "" {
		form.Set("client_id", client.id)
	}
	req, err := capture.NewForm(env.BaseURL+"/oauth2/revoke", form)
	if err != nil {
		return err
	}
	if client.secret != "" {
		crypto.SetClientBasicAuth(req, client.id, client.secret)
	}
	resp, err := env.Setup(ctx, req)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK {
		return fmt.Errorf("revocation answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
	return nil
}

// codeGrant is the token request that redeems code for client. A
// confidential client authenticates with HTTP Basic; a public client sends
// its client_id.
func codeGrant(env *capture.Env, client credentials, code string, changes ...change) tokenCall {
	call := tokenCall{form: url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {redirectURI(env)},
	}}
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

// issuedTokens redeems a fresh authorization code for clientID without
// recording anything and returns the client and the token response.
func issuedTokens(ctx context.Context, env *capture.Env, clientID string, changes ...change) (credentials, map[string]any, error) {
	client, err := seededClient(ctx, env, clientID)
	if err != nil {
		return credentials{}, nil, err
	}
	code, err := authorizationCode(ctx, env, clientID, false, changes...)
	if err != nil {
		return credentials{}, nil, err
	}
	resp, err := codeGrant(env, client, code).send(ctx, env, false)
	if err != nil {
		return credentials{}, nil, err
	}
	result, tokens, err := tokenOutcome(resp)
	if err != nil {
		return credentials{}, nil, err
	}
	if result != accepted {
		return credentials{}, nil, fmt.Errorf("the code exchange was refused: %s", capture.Truncate(resp.Body))
	}
	return client, tokens, nil
}

// scenario builds a conformance-client scenario.
func scenario(name, description string, expected outcome, run func(ctx context.Context, env *capture.Env) (outcome, error)) *capture.Scenario {
	return &capture.Scenario{
		Name:        name,
		Description: description,
		Actor:       conformance.ActorConformanceClient,
		Expected:    expected,
		Run:         run,
	}
}

// unavailable is the Unavailable map for one kind.
func unavailable(kind conformance.ArtefactKind, reason string) map[conformance.ArtefactKind]string {
	return map[conformance.ArtefactKind]string{kind: reason}
}

// signInPageScenario is a passing scenario: the authorization request is
// answered with the sign-in page. check, when set, inspects the page.
func signInPageScenario(name, description, clientID string, check func(env *capture.Env, query url.Values, page *capture.Response) error, changes ...change) *capture.Scenario {
	return scenario(name, description, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		query, err := authorizationRequest(env, clientID, changes...)
		if err != nil {
			return "", err
		}
		resp, err := authorize(ctx, env, query, true)
		if err != nil {
			return "", err
		}
		if _, ok := signInPage(resp); !ok {
			if resp.Status == http.StatusBadRequest || resp.Status == http.StatusFound {
				return rejected, nil
			}
			return "", fmt.Errorf("the authorization endpoint answered %d %s", resp.Status, capture.Truncate(resp.Body))
		}
		if check != nil {
			if err := check(env, query, resp); err != nil {
				return "", err
			}
		}
		return accepted, nil
	})
}

// notRedirectedScenario is a failing scenario: each request is refused with
// 400 and no redirect.
func notRedirectedScenario(name, description, clientID string, requests ...[]change) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		for _, changes := range requests {
			query, err := authorizationRequest(env, clientID, changes...)
			if err != nil {
				return "", err
			}
			resp, err := authorize(ctx, env, query, true)
			if err != nil {
				return "", err
			}
			if _, ok := signInPage(resp); ok || resp.Status == http.StatusFound {
				return accepted, nil
			}
			if resp.Status != http.StatusBadRequest || resp.Header.Get("Location") != "" || resp.Error() == "" {
				return "", fmt.Errorf("the authorization endpoint answered %d %s", resp.Status, capture.Truncate(resp.Body))
			}
		}
		return rejected, nil
	})
}

// errorRedirect is one authorization request and the error it must be
// answered with at the client's redirect_uri.
type errorRedirect struct {
	changes    []change
	errorCode  string
	inFragment bool
	// check, when set, inspects the error parameters.
	check func(query, parameters url.Values) error
}

// inErrorSet reports whether value stays inside %x20-21 / %x23-5B / %x5D-7E,
// the characters RFC 6749 allows in "error" and "error_description".
func inErrorSet(value string) bool {
	for _, c := range []byte(value) {
		if c < 0x20 || c > 0x7E || c == 0x22 || c == 0x5C {
			return false
		}
	}
	return true
}

// errorRedirectScenario is a failing scenario: each request is redirected to
// the client's redirect_uri with its error code and the exact state.
func errorRedirectScenario(name, description, clientID string, requests ...errorRedirect) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		for _, request := range requests {
			query, err := authorizationRequest(env, clientID, request.changes...)
			if err != nil {
				return "", err
			}
			resp, err := authorize(ctx, env, query, true)
			if err != nil {
				return "", err
			}
			if _, ok := signInPage(resp); ok {
				return accepted, nil
			}
			parameters, inFragment, err := responseParameters(env, resp)
			if err != nil {
				return "", err
			}
			if parameters.Get("code") != "" || parameters.Get("access_token") != "" {
				return accepted, nil
			}
			if got := parameters.Get("error"); got != request.errorCode || inFragment != request.inFragment {
				return "", fmt.Errorf("the error response is %q (in the fragment: %t); expected %q (in the fragment: %t)", got, inFragment, request.errorCode, request.inFragment)
			}
			if sent := query["state"]; len(sent) == 1 && parameters.Get("state") != sent[0] {
				return "", fmt.Errorf("the error response returned state %q, not the %q the request carried", parameters.Get("state"), sent[0])
			}
			if !inErrorSet(parameters.Get("error")) || !inErrorSet(parameters.Get("error_description")) {
				return "", fmt.Errorf("the error parameters use a character outside %%x20-21 / %%x23-5B / %%x5D-7E: %v", parameters)
			}
			if request.check != nil {
				if err := request.check(query, parameters); err != nil {
					return "", err
				}
			}
		}
		return rejected, nil
	})
}

// tokenIssuedScenario is a passing scenario: prepare builds the token
// request (and may record what leads to it), the request is recorded, and
// the tokens are checked and retired.
func tokenIssuedScenario(name, description string, prepare func(ctx context.Context, env *capture.Env) (credentials, tokenCall, error), check func(resp *capture.Response, tokens map[string]any) error) *capture.Scenario {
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
		if check != nil {
			if err := check(resp, tokens); err != nil {
				return "", err
			}
		}
		return accepted, retire(ctx, env, client, tokens)
	})
}

// refusal is one token request and the error it must be answered with.
type refusal struct {
	call      tokenCall
	status    int
	errorCode string
}

// tokenRefusedScenario is a failing scenario: prepare builds the requests,
// each is recorded and must be refused with its status and error code, and
// cleanup retires what prepare obtained.
func tokenRefusedScenario(name, description string, prepare func(ctx context.Context, env *capture.Env) ([]refusal, func() error, error)) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (result outcome, err error) {
		refusals, cleanup, err := prepare(ctx, env)
		if err != nil {
			return "", err
		}
		if cleanup != nil {
			defer func() {
				if cleanupErr := cleanup(); cleanupErr != nil && err == nil {
					result, err = "", cleanupErr
				}
			}()
		}
		for _, want := range refusals {
			resp, err := want.call.send(ctx, env, true)
			if err != nil {
				return "", err
			}
			got, body, err := tokenOutcome(resp)
			if err != nil {
				return "", err
			}
			if got == accepted {
				return accepted, nil
			}
			description, _ := body["error_description"].(string)
			errorURI, _ := body["error_uri"].(string)
			if resp.Status != want.status || body["error"] != want.errorCode {
				return "", fmt.Errorf("the token endpoint answered %d %v; expected %d %s", resp.Status, body["error"], want.status, want.errorCode)
			}
			if !inErrorSet(want.errorCode) || !inErrorSet(description) || !inErrorSet(errorURI) || strings.Contains(errorURI, " ") {
				return "", fmt.Errorf("the error parameters use a character outside the sets RFC 6749 Section 5.2 allows: %v", body)
			}
			if want.status == http.StatusUnauthorized && !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic") {
				return "", fmt.Errorf("the 401 carries WWW-Authenticate %q, not a Basic challenge", resp.Header.Get("WWW-Authenticate"))
			}
		}
		return rejected, nil
	})
}

// liveCode prepares refusals that present a live authorization code issued
// to clientID. The code is left unredeemed and expires on its own.
func liveCode(clientID string, authorizationChanges []change, build func(env *capture.Env, client credentials, code string) ([]refusal, error)) func(ctx context.Context, env *capture.Env) ([]refusal, func() error, error) {
	return func(ctx context.Context, env *capture.Env) ([]refusal, func() error, error) {
		client, err := seededClient(ctx, env, clientID)
		if err != nil {
			return nil, nil, err
		}
		code, err := authorizationCode(ctx, env, clientID, false, authorizationChanges...)
		if err != nil {
			return nil, nil, err
		}
		refusals, err := build(env, client, code)
		return refusals, nil, err
	}
}

// codeExchange prepares the recorded authorization request and the token
// request that redeems its code.
func codeExchange(clientID string, authorizationChanges []change, tokenChanges ...change) func(ctx context.Context, env *capture.Env) (credentials, tokenCall, error) {
	return func(ctx context.Context, env *capture.Env) (credentials, tokenCall, error) {
		client, err := seededClient(ctx, env, clientID)
		if err != nil {
			return credentials{}, tokenCall{}, err
		}
		code, err := authorizationCode(ctx, env, clientID, true, authorizationChanges...)
		if err != nil {
			return credentials{}, tokenCall{}, err
		}
		return client, codeGrant(env, client, code, tokenChanges...), nil
	}
}

// clientCredentialsGrant prepares a client_credentials request from a seeded
// confidential client over HTTP Basic.
func clientCredentialsGrant(clientID string, changes ...change) func(ctx context.Context, env *capture.Env) (credentials, tokenCall, error) {
	return func(ctx context.Context, env *capture.Env) (credentials, tokenCall, error) {
		client, err := seededClient(ctx, env, clientID)
		if err != nil {
			return credentials{}, tokenCall{}, err
		}
		call := tokenCall{form: url.Values{"grant_type": {"client_credentials"}}, basic: &client}
		for _, apply := range changes {
			apply(env, call.form)
		}
		return client, call, nil
	}
}

// machineGrant prepares a client_credentials request from machine-client.
func machineGrant(changes ...change) func(ctx context.Context, env *capture.Env) (credentials, tokenCall, error) {
	return clientCredentialsGrant(machineClientID, changes...)
}
