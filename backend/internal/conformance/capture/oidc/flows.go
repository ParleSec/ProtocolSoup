package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
)

// The requirement scenarios for OpenID Connect Core 1.0 and OpenID Connect
// Discovery 1.0. The conformance client acts as the Mock IdP's seeded
// clients, public-app and demo-app, and as the End-User's user agent, against
// the OpenID Provider at /oidc.
//
// The End-User's sign-in is never recorded: how the End-User authenticates
// is the OpenID Provider's own business, not an OpenID Connect message. The
// Authentication Response a sign-in produces is therefore in no artefact,
// and neither is a request that carries the End-User's session cookie. The
// requirements that only those can show say so.

const (
	confidentialClientID = "demo-app"

	authorizationPath = "/oidc/authorize"
	tokenPath         = "/oidc/token"
	userInfoPath      = "/oidc/userinfo"
	jwksPath          = "/oidc/.well-known/jwks.json"
	registrationPath  = "/oidc/register"
	revocationPath    = "/oauth2/revoke"

	// codeLifetime bounds how long an Authorization Code a scenario leaves
	// unredeemed can stay usable. RFC 6749 Section 4.1.2: "A maximum
	// authorization code lifetime of 10 minutes is RECOMMENDED."
	codeLifetime = 10 * time.Minute

	// unavailableClaim is a Claim Name this OpenID Provider has no value
	// for, the one Section 5.5 of OpenID Connect Core 1.0 uses in its example.
	unavailableClaim = "http://example.info/claims/groups"
	signInNote       = " The sign-in between the two requests is not recorded."
)

// Why a kind of exchange cannot be captured for a requirement.
const (
	noRefusal         = "The requirement says what the OpenID Provider accepts. No request a Relying Party sends is refused under it."
	providerSends     = "The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it."
	errorResponse     = "The requirement constrains a refusal, so every exchange that shows it is one. The failing exchange is that response."
	signInNotCapture  = "The response this requirement constrains is the Authentication Response, which answers the End-User's sign-in. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message."
	sessionNotCapture = "The exchange that shows this is sent with the End-User's session at the OpenID Provider, which the user agent holds as a cookie. A session lasts 24 hours and the OpenID Provider has no endpoint that ends one, so an artefact that recorded the cookie would hold a usable credential."
	registeredClient  = "The exchange needs a Client registered for it at the Dynamic Client Registration Endpoint. A successful registration returns a client_secret and a registration access token, and a capture leaves no Client behind at the deployed OpenID Provider."
	requestObjectHost = "A Request Object passed by reference is fetched from the Client's own https URL. A capture reaches only ProtocolSoup's own apps, so it has no URL to serve one from."
)

type outcome = conformance.ArtefactOutcome

const (
	accepted = conformance.OutcomeAccepted
	rejected = conformance.OutcomeRejected
)

func scenario(name, description string, expected outcome, run func(ctx context.Context, env *capture.Env) (outcome, error)) *capture.Scenario {
	return &capture.Scenario{Name: name, Description: description, Actor: conformance.ActorConformanceClient, Expected: expected, Run: run}
}

func unavailable(kind conformance.ArtefactKind, reason string) map[conformance.ArtefactKind]string {
	return map[conformance.ArtefactKind]string{kind: reason}
}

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

// credentials are a client identifier and its client secret, empty for a
// public client.
type credentials struct {
	id, secret string
}

// seededClient reads a seeded client's secret from /oauth2/demo/clients at
// run time, so the capture holds no credential.
func seededClient(ctx context.Context, env *capture.Env, id string) (credentials, error) {
	if id == clientID {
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

// change edits the parameters of an Authentication Request.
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

// claimsRequest sets the claims parameter to the JSON encoding of request.
func claimsRequest(request map[string]any) change {
	return func(_ *capture.Env, v url.Values) {
		encoded, err := json.Marshal(request)
		if err != nil {
			panic(err)
		}
		v.Set("claims", string(encoded))
	}
}

// request is an Authentication Request and the code_verifier its
// code_challenge was derived from.
type request struct {
	query    url.Values
	verifier string
}

// authenticationRequest is a conformant Authentication Request of the
// Authorization Code Flow for client, with changes applied.
func authenticationRequest(env *capture.Env, client string, changes ...change) (*request, error) {
	var state, nonce, verifier string
	var err error
	for _, value := range []*string{&state, &nonce, &verifier} {
		if *value, err = randomValue(); err != nil {
			return nil, err
		}
	}
	challenge := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {client},
		"redirect_uri":          {redirectURI(env)},
		"scope":                 {"openid"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	for _, apply := range changes {
		apply(env, query)
	}
	return &request{query: query, verifier: verifier}, nil
}

// authorize sends an Authentication Request to the Authorization Endpoint as
// the End-User's user agent, by GET in the query or by POST in the body.
func authorize(ctx context.Context, env *capture.Env, method string, query url.Values, record bool) (*capture.Response, error) {
	var req *http.Request
	var err error
	if method == http.MethodPost {
		req, err = capture.NewForm(env.BaseURL+authorizationPath, query)
	} else {
		req, err = http.NewRequest(http.MethodGet, env.BaseURL+authorizationPath+"?"+query.Encode(), nil)
	}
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

// responseParameters are the parameters of an Authentication Response: the
// redirect's query component, or its fragment when it has one. OpenID Connect
// Core 1.0 Section 16.22: "HTTP 307 redirects MUST NOT be used when
// redirecting to the Redirection URI."
func responseParameters(env *capture.Env, resp *capture.Response) (parameters url.Values, inFragment bool, err error) {
	location := resp.Header.Get("Location")
	if resp.Status != http.StatusFound || location == "" {
		return nil, false, fmt.Errorf("the Authorization Endpoint answered %d, not a 302 redirect to the redirect_uri: %s", resp.Status, capture.Truncate(resp.Body))
	}
	if !strings.HasPrefix(location, redirectURI(env)) {
		return nil, false, fmt.Errorf("the redirect went to %q, not the Client's redirect_uri", location)
	}
	parsed, err := url.Parse(location)
	if err != nil {
		return nil, false, err
	}
	if parsed.Fragment != "" {
		parameters, err = url.ParseQuery(parsed.EscapedFragment())
		return parameters, true, err
	}
	return parsed.Query(), false, nil
}

// signIn posts a demo user's credentials to the sign-in form. It is never
// recorded.
func signIn(ctx context.Context, env *capture.Env, loginRequestID string) (*capture.Response, error) {
	email, password, err := capture.DemoUser(ctx, env)
	if err != nil {
		return nil, err
	}
	req, err := capture.NewForm(env.BaseURL+authorizationPath, url.Values{
		"login_request_id": {loginRequestID},
		"email":            {email},
		"password":         {password},
	})
	if err != nil {
		return nil, err
	}
	return env.Setup(ctx, req)
}

// authorizationCode sends req, signs in as a demo user without recording the
// sign-in, and returns the code of the Authentication Response.
func authorizationCode(ctx context.Context, env *capture.Env, req *request, record bool) (string, error) {
	page, err := authorize(ctx, env, http.MethodGet, req.query, record)
	if err != nil {
		return "", err
	}
	loginRequestID, ok := signInPage(page)
	if !ok {
		return "", fmt.Errorf("the Authentication Request was answered %d, not the sign-in page: %s", page.Status, capture.Truncate(page.Body))
	}
	resp, err := signIn(ctx, env, loginRequestID)
	if err != nil {
		return "", err
	}
	parameters, _, err := responseParameters(env, resp)
	if err != nil {
		return "", err
	}
	if parameters.Get("error") != "" {
		return "", fmt.Errorf("the Authentication Response is an error: %s %s", parameters.Get("error"), parameters.Get("error_description"))
	}
	if parameters.Get("state") != req.query.Get("state") {
		return "", fmt.Errorf("the Authentication Response's state is not the value the Authentication Request sent")
	}
	code := parameters.Get("code")
	if code == "" {
		return "", fmt.Errorf("the Authentication Response carries no code")
	}
	env.NoteExpiry(codeLifetime)
	return code, nil
}

// tokenCall is one request to the Token Endpoint.
type tokenCall struct {
	form url.Values
	// basic authenticates with HTTP Basic when set.
	basic *credentials
}

func (c tokenCall) send(ctx context.Context, env *capture.Env, record bool) (*capture.Response, error) {
	req, err := capture.NewForm(env.BaseURL+tokenPath, c.form)
	if err != nil {
		return nil, err
	}
	if c.basic != nil {
		crypto.SetClientBasicAuth(req, c.basic.id, c.basic.secret)
	}
	if record {
		return env.Do(ctx, req)
	}
	return env.Setup(ctx, req)
}

// authenticated is a Token Request form sent by client: a confidential
// client authenticates with HTTP Basic, a public client names itself with
// client_id.
func authenticated(client credentials, form url.Values) tokenCall {
	if client.secret == "" {
		form.Set("client_id", client.id)
		return tokenCall{form: form}
	}
	return tokenCall{form: form, basic: &client}
}

func codeGrant(env *capture.Env, req *request, code string) url.Values {
	return url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI(env)},
		"code_verifier": {req.verifier},
	}
}

// issued is a successful Token Response and the ID Token it carries.
type issued struct {
	client   credentials
	request  *request
	response *capture.Response
	tokens   map[string]any
	idToken  string
	header   map[string]any
	claims   map[string]any
}

// readTokens reads a successful Token Response. An ID Token cannot be
// revoked; it stops being acceptable at exp, so the artefact set is published
// only after that.
func readTokens(env *capture.Env, client credentials, req *request, resp *capture.Response) (*issued, error) {
	if resp.Status != http.StatusOK {
		return nil, fmt.Errorf("the Token Endpoint answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
	tokens, err := resp.JSON()
	if err != nil {
		return nil, err
	}
	got := &issued{client: client, request: req, response: resp, tokens: tokens}
	got.idToken, _ = tokens["id_token"].(string)
	if got.idToken == "" {
		return nil, fmt.Errorf("the Token Response carries no id_token")
	}
	if got.header, got.claims, err = capture.JWTParts(got.idToken); err != nil {
		return nil, err
	}
	exp, ok := got.claims["exp"].(float64)
	if !ok {
		return nil, fmt.Errorf("the ID Token has no numeric exp")
	}
	env.NoteExpiry(time.Until(time.Unix(int64(exp), 0)))
	return got, nil
}

// codeFlow runs the Authorization Code Flow for clientName to the Token
// Response. With record set, the Authentication Request, the sign-in page
// that answers it, and the Token Request and Response are recorded.
func codeFlow(ctx context.Context, env *capture.Env, clientName string, record bool, changes ...change) (*issued, error) {
	client, err := seededClient(ctx, env, clientName)
	if err != nil {
		return nil, err
	}
	req, err := authenticationRequest(env, clientName, changes...)
	if err != nil {
		return nil, err
	}
	code, err := authorizationCode(ctx, env, req, record)
	if err != nil {
		return nil, err
	}
	resp, err := authenticated(client, codeGrant(env, req, code)).send(ctx, env, record)
	if err != nil {
		return nil, err
	}
	return readTokens(env, client, req, resp)
}

// retire revokes the tokens of a Token Response without recording it, each
// by name (RFC 7009 Section 2.1), so an artefact never publishes a usable
// token.
func retire(ctx context.Context, env *capture.Env, client credentials, tokens map[string]any) error {
	for _, member := range []string{"refresh_token", "access_token"} {
		token, _ := tokens[member].(string)
		if token == "" {
			continue
		}
		form := url.Values{"token": {token}, "token_type_hint": {member}}
		if client.secret == "" {
			form.Set("client_id", client.id)
		}
		req, err := capture.NewForm(env.BaseURL+revocationPath, form)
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
			return fmt.Errorf("revoking the %s was answered %d %s", member, resp.Status, capture.Truncate(resp.Body))
		}
	}
	return nil
}

// ---- Authorization Endpoint scenarios ----

// authorizationOutcome reads the Authorization Endpoint's answer to an
// Authentication Request: accepted with the sign-in page, or rejected with an
// error page or an error by redirect, whose parameters it returns.
func authorizationOutcome(env *capture.Env, resp *capture.Response) (result outcome, parameters url.Values, inFragment bool, err error) {
	if _, ok := signInPage(resp); ok {
		return accepted, nil, false, nil
	}
	if resp.Status == http.StatusBadRequest && resp.Header.Get("Location") == "" {
		return rejected, nil, false, nil
	}
	parameters, inFragment, err = responseParameters(env, resp)
	if err != nil {
		return "", nil, false, err
	}
	if parameters.Get("error") == "" {
		return "", nil, false, fmt.Errorf("the Authorization Endpoint redirected without an error and without a sign-in: %s", resp.Header.Get("Location"))
	}
	return rejected, parameters, inFragment, nil
}

// signInPageScenario sends public-app's Authentication Request with changes
// applied and expects the sign-in page.
func signInPageScenario(name, description, method string, prepare preparation, changes ...change) *capture.Scenario {
	return scenario(name, description, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		changes, finish, err := prepared(ctx, env, prepare, changes)
		if err != nil {
			return "", err
		}
		req, err := authenticationRequest(env, clientID, changes...)
		if err != nil {
			return "", finish(ctx, err)
		}
		resp, err := authorize(ctx, env, method, req.query, true)
		if err != nil {
			return "", finish(ctx, err)
		}
		result, _, _, err := authorizationOutcome(env, resp)
		if err := finish(ctx, err); err != nil {
			return "", err
		}
		return result, nil
	})
}

// preparation obtains what a request needs before it is sent, such as an ID
// Token to pass as id_token_hint. It returns the changes that put it in the
// request and a function that revokes what it obtained.
type preparation func(ctx context.Context, env *capture.Env) ([]change, func(context.Context) error, error)

// prepared runs prepare, when there is one, and returns the changes to apply
// and a finish function that cleans up and keeps the first error.
func prepared(ctx context.Context, env *capture.Env, prepare preparation, changes []change) ([]change, func(context.Context, error) error, error) {
	cleanup := func(context.Context) error { return nil }
	if prepare != nil {
		more, undo, err := prepare(ctx, env)
		if err != nil {
			return nil, nil, err
		}
		changes = append(append([]change{}, changes...), more...)
		cleanup = undo
	}
	return changes, func(ctx context.Context, err error) error {
		if cleanupErr := cleanup(ctx); err == nil {
			err = cleanupErr
		}
		return err
	}, nil
}

// refusal is the error an Authentication Request is expected to be answered
// with by redirect.
type refusal struct {
	errorCode string
	// fragment is set when the parameters are expected in the fragment
	// component of the Redirection URI.
	fragment bool
}

// errorRedirectScenario sends public-app's Authentication Request with
// changes applied and expects want at the Client's redirect_uri, with the
// state of the request.
func errorRedirectScenario(name, description string, want refusal, prepare preparation, changes ...change) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		changes, finish, err := prepared(ctx, env, prepare, changes)
		if err != nil {
			return "", err
		}
		req, err := authenticationRequest(env, clientID, changes...)
		if err != nil {
			return "", finish(ctx, err)
		}
		resp, err := authorize(ctx, env, http.MethodGet, req.query, true)
		if err != nil {
			return "", finish(ctx, err)
		}
		result, err := checkRefusal(env, req, resp, want)
		if err := finish(ctx, err); err != nil {
			return "", err
		}
		return result, nil
	})
}

func checkRefusal(env *capture.Env, req *request, resp *capture.Response, want refusal) (outcome, error) {
	result, parameters, inFragment, err := authorizationOutcome(env, resp)
	if err != nil || result == accepted {
		return result, err
	}
	switch {
	case parameters == nil:
		return "", fmt.Errorf("the Authorization Endpoint answered 400 with a page; the error was expected at the Client's redirect_uri")
	case parameters.Get("error") != want.errorCode:
		return "", fmt.Errorf("the error is %q (%s), want %s", parameters.Get("error"), parameters.Get("error_description"), want.errorCode)
	case inFragment != want.fragment:
		return "", fmt.Errorf("the error response is in the fragment: %t, want %t", inFragment, want.fragment)
	case parameters.Get("state") != req.query.Get("state"):
		return "", fmt.Errorf("the error response's state is %q, not the value the request sent", parameters.Get("state"))
	}
	return rejected, nil
}

// notRedirectedScenario sends public-app's Authentication Request with
// changes applied and expects an error page with no redirect.
func notRedirectedScenario(name, description string, changes ...change) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		req, err := authenticationRequest(env, clientID, changes...)
		if err != nil {
			return "", err
		}
		resp, err := authorize(ctx, env, http.MethodGet, req.query, true)
		if err != nil {
			return "", err
		}
		if _, ok := signInPage(resp); ok {
			return accepted, nil
		}
		if resp.Status != http.StatusBadRequest || resp.Header.Get("Location") != "" {
			return "", fmt.Errorf("the Authorization Endpoint answered %d with Location %q; a 400 page with no redirect was expected", resp.Status, resp.Header.Get("Location"))
		}
		return rejected, nil
	})
}

// cancelScenario opens public-app's Authentication Request and, as the
// End-User, chooses Cancel on the sign-in page. No credentials are sent, so
// both exchanges are recorded.
func cancelScenario(name, description string) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		req, err := authenticationRequest(env, clientID)
		if err != nil {
			return "", err
		}
		page, err := authorize(ctx, env, http.MethodGet, req.query, true)
		if err != nil {
			return "", err
		}
		loginRequestID, ok := signInPage(page)
		if !ok {
			return "", fmt.Errorf("the Authentication Request was answered %d, not the sign-in page: %s", page.Status, capture.Truncate(page.Body))
		}
		if !strings.Contains(string(page.Body), `name="user_action" value="cancel"`) {
			return "", fmt.Errorf("the sign-in page offers no Cancel control")
		}
		cancel, err := capture.NewForm(env.BaseURL+authorizationPath, url.Values{
			"login_request_id": {loginRequestID},
			"user_action":      {"cancel"},
		})
		if err != nil {
			return "", err
		}
		resp, err := env.Do(ctx, cancel)
		if err != nil {
			return "", err
		}
		return checkRefusal(env, req, resp, refusal{errorCode: "access_denied"})
	})
}

// otherSiteOrigin is the Origin of a page that is not the OpenID Provider's.
const otherSiteOrigin = "https://attacker.example"

// forbidsFraming checks the two header fields that keep a page out of a frame.
func forbidsFraming(page *capture.Response) error {
	if got := page.Header.Get("X-Frame-Options"); !strings.EqualFold(got, "DENY") {
		return fmt.Errorf("the sign-in page carries X-Frame-Options %q, not DENY", got)
	}
	if got := page.Header.Get("Content-Security-Policy"); !strings.Contains(got, "frame-ancestors 'none'") {
		return fmt.Errorf("the sign-in page carries Content-Security-Policy %q, without frame-ancestors 'none'", got)
	}
	return nil
}

// cancelForm is the sign-in page's form as its Cancel control posts it.
func cancelForm(env *capture.Env, loginRequestID string) (*http.Request, error) {
	return capture.NewForm(env.BaseURL+authorizationPath, url.Values{
		"login_request_id": {loginRequestID},
		"user_action":      {"cancel"},
	})
}

// leaveSignInPage cancels a login request from the sign-in page itself, so a
// scenario that only looked at the page leaves nothing to redeem. It is never
// recorded.
func leaveSignInPage(ctx context.Context, env *capture.Env, loginRequestID string) error {
	cancel, err := cancelForm(env, loginRequestID)
	if err != nil {
		return err
	}
	resp, err := env.Setup(ctx, cancel)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusFound {
		return fmt.Errorf("cancelling from the sign-in page was answered %d, not a redirect: %s", resp.Status, capture.Truncate(resp.Body))
	}
	return nil
}

// openSignInPage sends public-app's Authentication Request, which is
// recorded, and returns the sign-in page and its login_request_id.
func openSignInPage(ctx context.Context, env *capture.Env) (*capture.Response, string, error) {
	req, err := authenticationRequest(env, clientID)
	if err != nil {
		return nil, "", err
	}
	page, err := authorize(ctx, env, http.MethodGet, req.query, true)
	if err != nil {
		return nil, "", err
	}
	loginRequestID, ok := signInPage(page)
	if !ok {
		return nil, "", fmt.Errorf("the Authentication Request was answered %d, not the sign-in page: %s", page.Status, capture.Truncate(page.Body))
	}
	return page, loginRequestID, nil
}

// unframedPageScenario opens the sign-in page and checks that no other page
// may put it in a frame.
func unframedPageScenario(name, description string) *capture.Scenario {
	return scenario(name, description, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		page, loginRequestID, err := openSignInPage(ctx, env)
		if err != nil {
			return "", err
		}
		if err := forbidsFraming(page); err != nil {
			return "", err
		}
		return accepted, leaveSignInPage(ctx, env, loginRequestID)
	})
}

// crossSiteSubmissionScenario posts the sign-in page's form the way a browser
// sends a form another site posted. It posts the Cancel control, so no
// credentials are sent and both exchanges are recorded. The login request is
// still there afterwards, and is cancelled from the page itself.
func crossSiteSubmissionScenario(name, description string) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		_, loginRequestID, err := openSignInPage(ctx, env)
		if err != nil {
			return "", err
		}
		forged, err := cancelForm(env, loginRequestID)
		if err != nil {
			return "", err
		}
		forged.Header.Set("Sec-Fetch-Site", "cross-site")
		forged.Header.Set("Origin", otherSiteOrigin)
		resp, err := env.Do(ctx, forged)
		if err != nil {
			return "", err
		}
		if resp.Status != http.StatusForbidden || resp.Header.Get("Location") != "" {
			return "", fmt.Errorf("a sign-in form posted from another site was answered %d with Location %q, not 403 and no redirect: %s",
				resp.Status, resp.Header.Get("Location"), capture.Truncate(resp.Body))
		}
		return rejected, leaveSignInPage(ctx, env, loginRequestID)
	})
}

// ownIDToken obtains an ID Token for public-app and passes it, after alter,
// as id_token_hint. The access and refresh tokens issued with it are revoked
// when the scenario ends.
func ownIDToken(alter func(idToken string) (string, error)) preparation {
	return func(ctx context.Context, env *capture.Env) ([]change, func(context.Context) error, error) {
		got, err := codeFlow(ctx, env, clientID, false)
		if err != nil {
			return nil, nil, err
		}
		hint, err := alter(got.idToken)
		if err != nil {
			return nil, nil, err
		}
		return []change{set("id_token_hint", hint)}, func(ctx context.Context) error {
			return retire(ctx, env, got.client, got.tokens)
		}, nil
	}
}

func unaltered(idToken string) (string, error) { return idToken, nil }

// otherSignature replaces the first character of the JWS Signature, so the
// value is no longer a token the OpenID Provider signed.
func otherSignature(idToken string) (string, error) {
	cut := strings.LastIndex(idToken, ".")
	if cut < 0 || cut+1 >= len(idToken) {
		return "", fmt.Errorf("the ID Token has no JWS Signature")
	}
	first := byte('A')
	if idToken[cut+1] == 'A' {
		first = 'B'
	}
	return idToken[:cut+1] + string(first) + idToken[cut+2:], nil
}

// ownSubject obtains public-app's ID Token for the demo user and requests
// that sub value for the ID Token with the claims parameter.
func ownSubject(ctx context.Context, env *capture.Env) ([]change, func(context.Context) error, error) {
	got, err := codeFlow(ctx, env, clientID, false)
	if err != nil {
		return nil, nil, err
	}
	sub, _ := got.claims["sub"].(string)
	if sub == "" {
		return nil, nil, fmt.Errorf("the ID Token has no sub")
	}
	request := claimsRequest(map[string]any{"id_token": map[string]any{"sub": map[string]any{"value": sub}}})
	return []change{request}, func(ctx context.Context) error {
		return retire(ctx, env, got.client, got.tokens)
	}, nil
}

// supportedACR reads the first Authentication Context Class Reference the
// OpenID Provider's configuration lists.
func supportedACR(ctx context.Context, env *capture.Env) (string, error) {
	req, err := http.NewRequest(http.MethodGet, env.BaseURL+providerConfigurationPath, nil)
	if err != nil {
		return "", err
	}
	resp, err := env.Setup(ctx, req)
	if err != nil {
		return "", err
	}
	configuration, err := resp.JSON()
	if err != nil {
		return "", err
	}
	values, _ := configuration["acr_values_supported"].([]any)
	if len(values) == 0 {
		return "", fmt.Errorf("the OpenID Provider's configuration lists no acr_values_supported")
	}
	value, _ := values[0].(string)
	return value, nil
}

// ---- Token Endpoint scenarios ----

// tokensScenario runs the Authorization Code Flow for clientName with
// changes applied to the Authentication Request, and checks the Token
// Response. prepare may add changes that need a request of their own first.
func tokensScenario(name, description, clientName string, prepare preparation, check func(ctx context.Context, env *capture.Env, got *issued) error, changes ...change) *capture.Scenario {
	return scenario(name, description+signInNote, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		changes, finish, err := prepared(ctx, env, prepare, changes)
		if err != nil {
			return "", err
		}
		got, err := codeFlow(ctx, env, clientName, true, changes...)
		if err != nil {
			return "", finish(ctx, err)
		}
		err = check(ctx, env, got)
		if retireErr := retire(ctx, env, got.client, got.tokens); err == nil {
			err = retireErr
		}
		if err := finish(ctx, err); err != nil {
			return "", err
		}
		return accepted, nil
	})
}

// withACR adds an acr request built from the Authentication Context Class
// Reference the OpenID Provider supports.
func withACR(build func(acr string) change) preparation {
	return func(ctx context.Context, env *capture.Env) ([]change, func(context.Context) error, error) {
		acr, err := supportedACR(ctx, env)
		if err != nil {
			return nil, nil, err
		}
		return []change{build(acr)}, func(context.Context) error { return nil }, nil
	}
}

// tokenError reads a Token Endpoint refusal: accepted when tokens were
// issued after all, rejected with the status and error code expected.
func tokenError(resp *capture.Response, status int, errorCode string) (outcome, map[string]any, error) {
	body, err := resp.JSON()
	if err != nil {
		return "", nil, err
	}
	if accessToken, _ := body["access_token"].(string); resp.Status == http.StatusOK && accessToken != "" {
		return accepted, body, nil
	}
	if got, _ := body["error"].(string); resp.Status != status || got != errorCode {
		return "", nil, fmt.Errorf("the Token Endpoint answered %d %s, want %d %s", resp.Status, capture.Truncate(resp.Body), status, errorCode)
	}
	return rejected, nil, nil
}

// liveCode obtains an Authorization Code for clientName without recording
// anything.
func liveCode(ctx context.Context, env *capture.Env, clientName string) (credentials, *request, string, error) {
	client, err := seededClient(ctx, env, clientName)
	if err != nil {
		return credentials{}, nil, "", err
	}
	req, err := authenticationRequest(env, clientName)
	if err != nil {
		return credentials{}, nil, "", err
	}
	code, err := authorizationCode(ctx, env, req, false)
	return client, req, code, err
}

// refusedTokenRequest records call and expects the Token Endpoint to refuse
// it. Tokens issued against expectation are revoked.
func refusedTokenRequest(ctx context.Context, env *capture.Env, call tokenCall, revokeAs credentials, status int, errorCode string) (outcome, error) {
	resp, err := call.send(ctx, env, true)
	if err != nil {
		return "", err
	}
	result, tokens, err := tokenError(resp, status, errorCode)
	if err != nil {
		return "", err
	}
	if result == accepted {
		if err := retire(ctx, env, revokeAs, tokens); err != nil {
			return "", err
		}
	}
	return result, nil
}

// unauthenticatedClientScenario redeems demo-app's Authorization Code
// without Client Authentication.
func unauthenticatedClientScenario(name, description string) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		client, req, code, err := liveCode(ctx, env, confidentialClientID)
		if err != nil {
			return "", err
		}
		form := codeGrant(env, req, code)
		form.Set("client_id", client.id)
		return refusedTokenRequest(ctx, env, tokenCall{form: form}, client, http.StatusUnauthorized, "invalid_client")
	})
}

// otherClientScenario redeems public-app's Authorization Code as demo-app,
// which authenticates.
func otherClientScenario(name, description string) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		_, req, code, err := liveCode(ctx, env, clientID)
		if err != nil {
			return "", err
		}
		other, err := seededClient(ctx, env, confidentialClientID)
		if err != nil {
			return "", err
		}
		return refusedTokenRequest(ctx, env, authenticated(other, codeGrant(env, req, code)), other, http.StatusBadRequest, "invalid_grant")
	})
}

// codeReplayScenario redeems public-app's Authorization Code, then records a
// second Token Request for the same code.
func codeReplayScenario(name, description string) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		client, req, code, err := liveCode(ctx, env, clientID)
		if err != nil {
			return "", err
		}
		first, err := authenticated(client, codeGrant(env, req, code)).send(ctx, env, false)
		if err != nil {
			return "", err
		}
		got, err := readTokens(env, client, req, first)
		if err != nil {
			return "", err
		}
		result, err := refusedTokenRequest(ctx, env, authenticated(client, codeGrant(env, req, code)), client, http.StatusBadRequest, "invalid_grant")
		if retireErr := retire(ctx, env, client, got.tokens); err == nil {
			err = retireErr
		}
		if err != nil {
			return "", err
		}
		return result, nil
	})
}

// offlineAccess asks demo-app's Authentication Request for a Refresh Token
// that enables offline access, with the consent Section 11 requires.
var offlineAccess = []change{set("scope", "openid offline_access"), set("prompt", "consent")}

// refreshScenario runs demo-app's Authorization Code Flow with offline
// access, then records a Refresh Request and checks the ID Token it returns
// against the one issued when the End-User authenticated.
func refreshScenario(name, description string, check func(original, refreshed *issued) error) *capture.Scenario {
	return scenario(name, description+" The sign-in between the first two requests is not recorded.", accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		original, err := codeFlow(ctx, env, confidentialClientID, true, offlineAccess...)
		if err != nil {
			return "", err
		}
		refreshToken, _ := original.tokens["refresh_token"].(string)
		if refreshToken == "" {
			return "", retireAfter(ctx, env, original, fmt.Errorf("the Token Response carries no refresh_token"))
		}
		// iat counts whole seconds, so the refresh is sent once the second the
		// original ID Token was issued in has passed.
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(1100 * time.Millisecond):
		}
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
		resp, err := authenticated(original.client, form).send(ctx, env, true)
		if err != nil {
			return "", retireAfter(ctx, env, original, err)
		}
		refreshed, err := readTokens(env, original.client, original.request, resp)
		if err != nil {
			return "", retireAfter(ctx, env, original, err)
		}
		err = check(original, refreshed)
		err = retireAfter(ctx, env, refreshed, err)
		if err := retireAfter(ctx, env, original, err); err != nil {
			return "", err
		}
		return accepted, nil
	})
}

// retireAfter revokes got's tokens and returns err, or the revocation's
// error when err is nil.
func retireAfter(ctx context.Context, env *capture.Env, got *issued, err error) error {
	if retireErr := retire(ctx, env, got.client, got.tokens); err == nil {
		err = retireErr
	}
	return err
}

// otherClientRefreshScenario presents demo-app's Refresh Token as
// public-app.
func otherClientRefreshScenario(name, description string) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		original, err := codeFlow(ctx, env, confidentialClientID, false, offlineAccess...)
		if err != nil {
			return "", err
		}
		refreshToken, _ := original.tokens["refresh_token"].(string)
		if refreshToken == "" {
			return "", retireAfter(ctx, env, original, fmt.Errorf("the Token Response carries no refresh_token"))
		}
		other := credentials{id: clientID}
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
		result, err := refusedTokenRequest(ctx, env, authenticated(other, form), other, http.StatusBadRequest, "invalid_grant")
		if err := retireAfter(ctx, env, original, err); err != nil {
			return "", err
		}
		return result, nil
	})
}

// ---- UserInfo Endpoint scenarios ----

// userInfoScenario obtains an Access Token for public-app with scope,
// records a UserInfo Request that presents it, and checks the UserInfo
// Response. The Access Token is revoked before the scenario returns. With
// origin set, the request is the cross-origin one a browser-based Client
// sends.
func userInfoScenario(name, description, method, scope string, origin bool, check func(env *capture.Env, resp *capture.Response, got *issued) error) *capture.Scenario {
	return scenario(name, description, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		got, err := codeFlow(ctx, env, clientID, false, set("scope", scope))
		if err != nil {
			return "", err
		}
		accessToken, _ := got.tokens["access_token"].(string)
		req, err := http.NewRequest(method, env.BaseURL+userInfoPath, nil)
		if err != nil {
			return "", retireAfter(ctx, env, got, err)
		}
		req.Header.Set("Authorization", "Bearer "+accessToken)
		req.Header.Set("Accept", "application/json")
		if origin {
			req.Header.Set("Origin", clientOrigin(env))
		}
		resp, err := env.Do(ctx, req)
		if err == nil && resp.Status != http.StatusOK {
			err = fmt.Errorf("the UserInfo Endpoint answered %d %s", resp.Status, capture.Truncate(resp.Body))
		}
		if err == nil {
			err = check(env, resp, got)
		}
		if err := retireAfter(ctx, env, got, err); err != nil {
			return "", err
		}
		return accepted, nil
	})
}

// userInfoClaims decodes a UserInfo Response that is a JSON object.
func userInfoClaims(resp *capture.Response) (map[string]any, error) {
	if mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		return nil, fmt.Errorf("the UserInfo Response has content type %q, not application/json", resp.Header.Get("Content-Type"))
	}
	return resp.JSON()
}

// noAccessTokenScenario sends a UserInfo Request with no Access Token.
func noAccessTokenScenario(name, description string) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		req, err := http.NewRequest(http.MethodGet, env.BaseURL+userInfoPath, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := env.Do(ctx, req)
		if err != nil {
			return "", err
		}
		if resp.Status == http.StatusOK {
			return accepted, nil
		}
		challenge := resp.Header.Get("WWW-Authenticate")
		if resp.Status != http.StatusUnauthorized || !strings.HasPrefix(challenge, "Bearer") {
			return "", fmt.Errorf("the UserInfo Endpoint answered %d with WWW-Authenticate %q, want 401 with a Bearer challenge", resp.Status, challenge)
		}
		return rejected, nil
	})
}

// ---- Discovery and CORS scenarios ----

// clientOrigin is the origin of the browser-based Client whose redirect_uri
// is registered: an origin the deployment allows.
func clientOrigin(env *capture.Env) string {
	return strings.TrimSuffix(redirectURI(env), "/callback")
}

// configurationScenario records a request for the OpenID Provider's
// configuration, as a Relying Party sends it, and checks the document.
func configurationScenario(name, description string, check func(env *capture.Env, resp *capture.Response, configuration map[string]any) error) *capture.Scenario {
	return scenario(name, description, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		resp, err := capture.FetchMetadata(ctx, env, env.BaseURL+providerConfigurationPath)
		if err != nil {
			return "", err
		}
		configuration, err := resp.JSON()
		if err != nil {
			return "", err
		}
		if err := check(env, resp, configuration); err != nil {
			return "", err
		}
		return accepted, nil
	})
}

// member returns a check that a configuration member satisfies test.
func member(name string, test func(env *capture.Env, value any) error) func(*capture.Env, *capture.Response, map[string]any) error {
	return func(env *capture.Env, _ *capture.Response, configuration map[string]any) error {
		value, present := configuration[name]
		if !present {
			return fmt.Errorf("the configuration has no %s", name)
		}
		if err := test(env, value); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	}
}

// endpointURL checks a metadata value is a URL on the app under capture. The
// deployed app's Issuer uses the https scheme, so its endpoints do too.
func endpointURL(env *capture.Env, value any) error {
	text, _ := value.(string)
	if !strings.HasPrefix(text, env.BaseURL+"/") {
		return fmt.Errorf("%q is not a URL at %s", text, env.BaseURL)
	}
	return nil
}

// listing returns a test that a metadata value is a JSON array of strings
// that contains every value in want.
func listing(want ...string) func(*capture.Env, any) error {
	return func(_ *capture.Env, value any) error {
		values, ok := value.([]any)
		if !ok || len(values) == 0 {
			return fmt.Errorf("%v is not a JSON array with elements", value)
		}
		present := map[string]bool{}
		for _, raw := range values {
			text, ok := raw.(string)
			if !ok {
				return fmt.Errorf("%v is not a string", raw)
			}
			present[text] = true
		}
		for _, needed := range want {
			if !present[needed] {
				return fmt.Errorf("%v does not include %s", values, needed)
			}
		}
		return nil
	}
}

// refusedRequestScenario records one request to path and expects status.
func refusedRequestScenario(name, description, method, path string, status int) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		req, err := http.NewRequest(method, env.BaseURL+path, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := env.Do(ctx, req)
		if err != nil {
			return "", err
		}
		if resp.Status == http.StatusOK {
			return accepted, nil
		}
		if resp.Status != status {
			return "", fmt.Errorf("%s %s was answered %d, want %d", method, path, resp.Status, status)
		}
		return rejected, nil
	})
}

// crossOriginScenario records the request a browser-based Client at an
// allowed origin sends to path, and expects the response to name that origin
// in Access-Control-Allow-Origin.
func crossOriginScenario(name, description, path string) *capture.Scenario {
	return scenario(name, description, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		req, err := http.NewRequest(http.MethodGet, env.BaseURL+path, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Origin", clientOrigin(env))
		resp, err := env.Do(ctx, req)
		if err != nil {
			return "", err
		}
		if resp.Status != http.StatusOK {
			return "", fmt.Errorf("%s was answered %d %s", path, resp.Status, capture.Truncate(resp.Body))
		}
		if err := allowsOrigin(env, resp); err != nil {
			return "", err
		}
		return accepted, nil
	})
}

func allowsOrigin(env *capture.Env, resp *capture.Response) error {
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != clientOrigin(env) {
		return fmt.Errorf("Access-Control-Allow-Origin is %q, want %s", got, clientOrigin(env))
	}
	return nil
}

// noCORSAtAuthorizationScenario records public-app's Authentication Request
// with an Origin header, and expects the sign-in page with no CORS response
// header.
func noCORSAtAuthorizationScenario(name, description string) *capture.Scenario {
	return scenario(name, description, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		authentication, err := authenticationRequest(env, clientID)
		if err != nil {
			return "", err
		}
		req, err := http.NewRequest(http.MethodGet, env.BaseURL+authorizationPath+"?"+authentication.query.Encode(), nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Origin", clientOrigin(env))
		resp, err := env.Do(ctx, req)
		if err != nil {
			return "", err
		}
		if _, ok := signInPage(resp); !ok {
			return "", fmt.Errorf("the Authentication Request was answered %d, not the sign-in page: %s", resp.Status, capture.Truncate(resp.Body))
		}
		for name := range resp.Header {
			if strings.HasPrefix(http.CanonicalHeaderKey(name), "Access-Control-") {
				return "", fmt.Errorf("the Authorization Endpoint's response carries %s", name)
			}
		}
		return accepted, nil
	})
}

// publishedKey records a request for the JWK Set and verifies the ID Token's
// signature with the key its kid names.
func publishedKey(ctx context.Context, env *capture.Env, got *issued) error {
	req, err := http.NewRequest(http.MethodGet, env.BaseURL+jwksPath, nil)
	if err != nil {
		return err
	}
	resp, err := env.Do(ctx, req)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK {
		return fmt.Errorf("jwks_uri answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
	var set crypto.JWKS
	if err := json.Unmarshal(resp.Body, &set); err != nil {
		return fmt.Errorf("decode the JWK Set: %w", err)
	}
	kid, _ := got.header["kid"].(string)
	if kid == "" && len(set.Keys) > 1 {
		return fmt.Errorf("the ID Token has no kid and the JWK Set holds %d keys", len(set.Keys))
	}
	for i := range set.Keys {
		if set.Keys[i].Kid != kid {
			continue
		}
		public, err := set.Keys[i].ToPublicKey()
		if err != nil {
			return err
		}
		valid, err := crypto.VerifySignatureWithKey(got.idToken, public)
		if err != nil {
			return err
		}
		if !valid {
			return fmt.Errorf("the ID Token's signature does not verify with the published key %s", kid)
		}
		return nil
	}
	return fmt.Errorf("the JWK Set has no key with the ID Token's kid %q", kid)
}

// registrationRefusedScenario records a Client Registration Request and
// expects invalid_client_metadata. Nothing is registered.
func registrationRefusedScenario(name, description string, metadata map[string]any) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		req, err := capture.NewJSON(env.BaseURL+registrationPath, metadata)
		if err != nil {
			return "", err
		}
		resp, err := env.Do(ctx, req)
		if err != nil {
			return "", err
		}
		if resp.Status == http.StatusCreated {
			return "", fmt.Errorf("the registration was accepted with %d; the Client it created expires with the registration lifetime", resp.Status)
		}
		if resp.Status != http.StatusBadRequest || resp.Error() != "invalid_client_metadata" {
			return "", fmt.Errorf("the Registration Endpoint answered %d %s, want 400 invalid_client_metadata", resp.Status, capture.Truncate(resp.Body))
		}
		return rejected, nil
	})
}
