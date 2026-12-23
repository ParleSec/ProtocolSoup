package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"mime"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/golang-jwt/jwt/v5"
)

// The requirement scenarios for OpenID Connect Dynamic Client Registration
// 1.0. The conformance client registers Clients at the Client Registration
// Endpoint, /oidc/register, and reads them at their Client Configuration
// Endpoints.
//
// A successful registration issues a Registration Access Token and, to a
// confidential Client, a client_secret, and an artefact shows both in full.
// Every scenario therefore deletes the Clients it registered, with a Client
// Delete Request at the Client Configuration Endpoint (RFC 7592 Section 2.3),
// before it returns. No artefact then holds a usable credential, and a
// capture leaves no Client behind at the OpenID Provider. The delete is never
// recorded.

const (
	// registrationLifetime is how long a registered Client lasts when it is
	// not deleted: the default of OIDC_DYNAMIC_REGISTRATION_TTL.
	registrationLifetime = 2 * time.Hour

	// assertionLifetime is the lifetime of a client assertion a scenario
	// signs.
	assertionLifetime = time.Minute

	// clientRedirectURI is the Redirection URI of a Client that is only
	// registered and shown the sign-in page. Nothing is sent to it.
	clientRedirectURI = "https://client.example.org/callback"
	clientJWKSURI     = "https://client.example.org/jwks.json"

	registrationLead = "The conformance client sends a Client Registration Request to the Client Registration Endpoint"
	registersFirst   = "The conformance client registers a Client, which is not recorded, and "
	asUserAgent      = "to the Authorization Endpoint, as the End-User's user agent"
	answers201       = " The Client Registration Endpoint answers 201 Created"
	notRedirected    = " The OpenID Provider answers 400 with an error page and sends nothing to that URI."
	deletedNote      = " The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded."
	bothDeletedNote  = " Both Clients are deleted afterwards at their Client Configuration Endpoints, which is not recorded."
	flowDeletedNote  = " The Client is deleted afterwards at its Client Configuration Endpoint, which invalidates the tokens and is not recorded."

	// Reasons that apply to the registration requirements.
	shownToEndUser     = "The requirement says what the OpenID Provider shows the End-User. No request a Relying Party sends is refused under it."
	readChangesNothing = "The requirement says what a Client Read Request leaves unchanged. No request a Relying Party sends is refused under it."
	sectorDocumentHost = "A sector identifier file is fetched from the https URL the Client names when it registers. A capture reaches only ProtocolSoup's own apps, so it has no URL to serve one from."
)

// metadata builds the body of a Client Registration Request.
type metadata func(env *capture.Env) (any, error)

func fixed(values map[string]any) metadata {
	return func(*capture.Env) (any, error) { return values, nil }
}

// with is a registration of one https Redirection URI with more Client
// Metadata.
func with(more ...map[string]any) metadata {
	values := map[string]any{"redirect_uris": []string{clientRedirectURI}}
	for _, extra := range more {
		for name, value := range extra {
			values[name] = value
		}
	}
	return fixed(values)
}

var (
	publicClient    = map[string]any{"token_endpoint_auth_method": "none"}
	secretClient    = map[string]any{"token_endpoint_auth_method": "client_secret_basic"}
	assertionClient = map[string]any{"token_endpoint_auth_method": "private_key_jwt"}
)

// implicitWeb is the registration of a web Client that uses the Implicit
// Flow.
func implicitWeb(redirectURIs ...string) metadata {
	return fixed(map[string]any{
		"application_type": "web",
		"response_types":   []string{"id_token"},
		"grant_types":      []string{"implicit"},
		"redirect_uris":    redirectURIs,
	})
}

// native is the registration of a native Client, which is a public client.
func native(redirectURIs ...string) metadata {
	return fixed(map[string]any{
		"application_type":           "native",
		"token_endpoint_auth_method": "none",
		"redirect_uris":              redirectURIs,
	})
}

// keyed is a registration whose jwks is built from an RSA key generated for
// the scenario.
func keyed(jwks func(key *rsa.PrivateKey) crypto.JWKS, more ...map[string]any) metadata {
	return func(env *capture.Env) (any, error) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		return with(append([]map[string]any{{"jwks": jwks(key)}}, more...)...)(env)
	}
}

const captureKeyID = "capture-rsa"

func publicKeyOnly(key *rsa.PrivateKey) crypto.JWKS {
	return crypto.JWKS{Keys: []crypto.JWK{crypto.JWKFromRSAPublicKey(&key.PublicKey, captureKeyID)}}
}

// withPrivateExponent is the JWK Set a Client must not register: its key
// carries d. The key is used nowhere else.
func withPrivateExponent(key *rsa.PrivateKey) crypto.JWKS {
	jwk := crypto.JWKFromRSAPublicKey(&key.PublicKey, captureKeyID)
	jwk.D = base64.RawURLEncoding.EncodeToString(key.D.Bytes())
	return crypto.JWKS{Keys: []crypto.JWK{jwk}}
}

// client is a Client a scenario registered.
type client struct {
	response *capture.Response
	// metadata is the Client Registration Response.
	metadata                            map[string]any
	id, secret, token, configurationURI string
}

// registrationRequest builds a Client Registration Request.
func registrationRequest(env *capture.Env, body any) (*http.Request, error) {
	return capture.NewJSON(env.BaseURL+registrationPath, body)
}

// sendRegistration sends a Client Registration Request. The Client
// Registration Endpoint admits fewer requests a minute from one source than
// the other routes do, and counts the ones it refuses, so each registration
// waits for two more of the run's request slots first.
func sendRegistration(ctx context.Context, env *capture.Env, req *http.Request, record bool) (*capture.Response, error) {
	if err := env.Pace(ctx, 2); err != nil {
		return nil, err
	}
	if record {
		return env.Do(ctx, req)
	}
	return env.Setup(ctx, req)
}

func register(ctx context.Context, env *capture.Env, source metadata, record bool) (*capture.Response, error) {
	body, err := source(env)
	if err != nil {
		return nil, err
	}
	req, err := registrationRequest(env, body)
	if err != nil {
		return nil, err
	}
	return sendRegistration(ctx, env, req, record)
}

// readClient reads a successful Client Registration Response. From here the
// scenario owns the Client and deletes it. A Client it cannot delete lasts
// for the registration lifetime, so the artefact set is withheld that long.
func readClient(env *capture.Env, resp *capture.Response) (*client, error) {
	if resp.Status != http.StatusCreated {
		return nil, fmt.Errorf("the Client Registration Endpoint answered %d %s, want 201", resp.Status, capture.Truncate(resp.Body))
	}
	env.NoteExpiry(registrationLifetime)
	body, err := resp.JSON()
	if err != nil {
		return nil, err
	}
	registered := &client{response: resp, metadata: body}
	registered.id, _ = body["client_id"].(string)
	registered.secret, _ = body["client_secret"].(string)
	registered.token, _ = body["registration_access_token"].(string)
	registered.configurationURI, _ = body["registration_client_uri"].(string)
	if registered.id == "" || registered.token == "" {
		return nil, fmt.Errorf("the Client Registration Response carries no client_id or no registration_access_token")
	}
	if want := env.BaseURL + registrationPath + "/" + registered.id; registered.configurationURI != want {
		return nil, fmt.Errorf("registration_client_uri is %q, want %s", registered.configurationURI, want)
	}
	return registered, nil
}

// configurationRequest builds a request to a Client Configuration Endpoint.
// An empty token sends no Authorization header.
func configurationRequest(method, target, token string, body any) (*http.Request, error) {
	var req *http.Request
	var err error
	if body == nil {
		req, err = http.NewRequest(method, target, nil)
	} else {
		if req, err = capture.NewJSON(target, body); err == nil {
			req.Method = method
		}
	}
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

// remove deletes the Client with a Client Delete Request, which also
// invalidates the codes and tokens issued to it (RFC 7592 Section 2.3). It is
// never recorded. Once every Client a run registered is gone, nothing it
// recorded about them is usable, so the expiry readClient noted stands only
// when a delete fails.
func (c *client) remove(ctx context.Context, env *capture.Env) error {
	req, err := configurationRequest(http.MethodDelete, c.configurationURI, c.token, nil)
	if err != nil {
		return err
	}
	resp, err := env.Setup(ctx, req)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusNoContent {
		return fmt.Errorf("deleting the Client was answered %d %s, want 204", resp.Status, capture.Truncate(resp.Body))
	}
	return nil
}

// read sends a recorded Client Read Request with token.
func (c *client) read(ctx context.Context, env *capture.Env, token string) (*capture.Response, error) {
	req, err := configurationRequest(http.MethodGet, c.configurationURI, token, nil)
	if err != nil {
		return nil, err
	}
	return env.Do(ctx, req)
}

// readRegistration is a Client Read Request the endpoint is expected to
// answer 200 with a JSON object.
func (c *client) readRegistration(ctx context.Context, env *capture.Env) (*capture.Response, map[string]any, error) {
	resp, err := c.read(ctx, env, c.token)
	if err != nil {
		return nil, nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, nil, fmt.Errorf("the Client Read Request was answered %d %s, want 200", resp.Status, capture.Truncate(resp.Body))
	}
	body, err := resp.JSON()
	return resp, body, err
}

// withClient registers a Client, hands it to use, and deletes it. With record
// set, the registration is part of the artefact.
func withClient(ctx context.Context, env *capture.Env, source metadata, record bool, use func(c *client) (outcome, error)) (outcome, error) {
	resp, err := register(ctx, env, source, record)
	if err != nil {
		return "", err
	}
	registered, err := readClient(env, resp)
	if err != nil {
		return "", err
	}
	result, err := use(registered)
	if removeErr := registered.remove(ctx, env); err == nil {
		err = removeErr
	}
	if err != nil {
		return "", err
	}
	return result, nil
}

// clientScenario is a scenario about one registered Client.
func clientScenario(name, description string, expected outcome, source metadata, record bool, use func(ctx context.Context, env *capture.Env, c *client) (outcome, error)) *capture.Scenario {
	return scenario(name, description+deletedNote, expected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		return withClient(ctx, env, source, record, func(c *client) (outcome, error) { return use(ctx, env, c) })
	})
}

// ---- Checks of a Client Registration Response ----

type registrationCheck func(env *capture.Env, c *client) error

// jsonValue is value as a JSON decoder returns it, for comparison with a
// member of a response.
func jsonValue(value any) (any, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var decoded any
	err = json.Unmarshal(encoded, &decoded)
	return decoded, err
}

// returns checks that the response states member with the value want.
func returns(member string, want any) registrationCheck {
	return func(_ *capture.Env, c *client) error {
		decoded, err := jsonValue(want)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(c.metadata[member], decoded) {
			return fmt.Errorf("the Client Registration Response has %s %v, want %v", member, c.metadata[member], decoded)
		}
		return nil
	}
}

// has checks that the response carries every member.
func has(members ...string) registrationCheck {
	return func(_ *capture.Env, c *client) error {
		for _, member := range members {
			if _, present := c.metadata[member]; !present {
				return fmt.Errorf("the Client Registration Response has no %s", member)
			}
		}
		return nil
	}
}

// lacks checks that the response carries none of the members.
func lacks(members ...string) registrationCheck {
	return func(_ *capture.Env, c *client) error {
		for _, member := range members {
			if _, present := c.metadata[member]; present {
				return fmt.Errorf("the Client Registration Response carries %s", member)
			}
		}
		return nil
	}
}

// lists checks that the array member holds every value.
func lists(member string, values ...string) registrationCheck {
	return func(_ *capture.Env, c *client) error {
		listed, _ := c.metadata[member].([]any)
		for _, want := range values {
			found := false
			for _, got := range listed {
				found = found || got == want
			}
			if !found {
				return fmt.Errorf("the Client Registration Response has %s %v, without %s", member, c.metadata[member], want)
			}
		}
		return nil
	}
}

// jsonDocument checks that resp says its body is application/json.
func jsonDocument(resp *capture.Response) error {
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return fmt.Errorf("the response has Content-Type %q, not application/json", resp.Header.Get("Content-Type"))
	}
	return nil
}

// secretWithExpiry checks that a client_secret came with a numeric
// client_secret_expires_at: 0, or a time that has not passed.
func secretWithExpiry(_ *capture.Env, c *client) error {
	if c.secret == "" {
		return fmt.Errorf("the Client Registration Response carries no client_secret")
	}
	expiresAt, numeric := c.metadata["client_secret_expires_at"].(float64)
	if !numeric {
		return fmt.Errorf("client_secret_expires_at is %v, not a number", c.metadata["client_secret_expires_at"])
	}
	if expiresAt != 0 && !time.Unix(int64(expiresAt), 0).After(time.Now()) {
		return fmt.Errorf("client_secret_expires_at %v is neither 0 nor a time to come", expiresAt)
	}
	return nil
}

// ---- Client Registration Endpoint scenarios ----

// registers records a Client Registration Request and expects 201 Created.
func registers(name, sends, shows string, source metadata, checks ...registrationCheck) *capture.Scenario {
	return clientScenario(name, registrationLead+sends+answers201+shows, accepted, source, true,
		func(_ context.Context, env *capture.Env, c *client) (outcome, error) {
			for _, check := range checks {
				if err := check(env, c); err != nil {
					return "", err
				}
			}
			return accepted, nil
		})
}

// refuses records a Client Registration Request and expects 400 with
// errorCode and nothing registered.
func refuses(name, sends, errorCode string, source metadata) *capture.Scenario {
	return registrationRefusedScenario(name, registrationLead+sends+" The Client Registration Endpoint answers 400 "+errorCode+" and registers nothing.", errorCode, source)
}

// registrationRefusedScenario records a Client Registration Request and
// expects a 400 Client Registration Error Response with errorCode. A Client
// registered against expectation is deleted.
func registrationRefusedScenario(name, description, errorCode string, source metadata) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		resp, err := register(ctx, env, source, true)
		if err != nil {
			return "", err
		}
		if resp.Status == http.StatusCreated {
			registered, err := readClient(env, resp)
			if err != nil {
				return "", err
			}
			return accepted, registered.remove(ctx, env)
		}
		if resp.Status != http.StatusBadRequest || resp.Error() != errorCode {
			return "", fmt.Errorf("the Client Registration Endpoint answered %d %s, want 400 %s", resp.Status, capture.Truncate(resp.Body), errorCode)
		}
		body, err := resp.JSON()
		if err != nil {
			return "", err
		}
		for _, member := range []string{"client_id", "client_secret", "registration_access_token"} {
			if _, present := body[member]; present {
				return "", fmt.Errorf("the Client Registration Error Response carries %s", member)
			}
		}
		return rejected, nil
	})
}

// twice records the same Client Registration Request two times and expects
// two Clients whose member values differ.
func twice(name, description, member string, source metadata) *capture.Scenario {
	return scenario(name, description+bothDeletedNote, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		return withClient(ctx, env, source, true, func(first *client) (outcome, error) {
			return withClient(ctx, env, source, true, func(second *client) (outcome, error) {
				one, _ := first.metadata[member].(string)
				two, _ := second.metadata[member].(string)
				if one == "" || two == "" {
					return "", fmt.Errorf("a Client Registration Response carries no %s", member)
				}
				if one == two {
					return "", fmt.Errorf("two registrations were issued the same %s", member)
				}
				return accepted, nil
			})
		})
	})
}

// browserRegistrationScenario records the preflight request and the Client
// Registration Request of a browser-based Client at an allowed origin.
func browserRegistrationScenario(name, description string) *capture.Scenario {
	return scenario(name, description+deletedNote, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		if err := preflight(ctx, env, env.BaseURL+registrationPath, http.MethodPost, "content-type"); err != nil {
			return "", err
		}
		body, err := with(publicClient)(env)
		if err != nil {
			return "", err
		}
		req, err := registrationRequest(env, body)
		if err != nil {
			return "", err
		}
		req.Header.Set("Origin", clientOrigin(env))
		resp, err := sendRegistration(ctx, env, req, true)
		if err != nil {
			return "", err
		}
		registered, err := readClient(env, resp)
		if err != nil {
			return "", err
		}
		err = allowsOrigin(env, resp)
		if removeErr := registered.remove(ctx, env); err == nil {
			err = removeErr
		}
		if err != nil {
			return "", err
		}
		return accepted, nil
	})
}

// preflight records the CORS preflight request a browser sends from the
// Client's origin before method with header, and checks that the answer
// allows the origin, the method and the header.
func preflight(ctx context.Context, env *capture.Env, target, method, header string) error {
	req, err := http.NewRequest(http.MethodOptions, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Origin", clientOrigin(env))
	req.Header.Set("Access-Control-Request-Method", method)
	req.Header.Set("Access-Control-Request-Headers", header)
	resp, err := env.Do(ctx, req)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK && resp.Status != http.StatusNoContent {
		return fmt.Errorf("the preflight request was answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
	if err := allowsOrigin(env, resp); err != nil {
		return err
	}
	if got := resp.Header.Get("Access-Control-Allow-Methods"); !strings.Contains(strings.ToUpper(got), method) {
		return fmt.Errorf("Access-Control-Allow-Methods is %q, without %s", got, method)
	}
	if got := resp.Header.Get("Access-Control-Allow-Headers"); !strings.Contains(strings.ToLower(got), header) {
		return fmt.Errorf("Access-Control-Allow-Headers is %q, without %s", got, header)
	}
	return nil
}

// ---- Authorization Endpoint scenarios for a registered Client ----

// clientAuthenticationRequest records c's Authentication Request with
// redirectURI and reads the answer: accepted with the sign-in page, which is
// then left, or rejected with an error page and no redirect.
func clientAuthenticationRequest(ctx context.Context, env *capture.Env, c *client, redirectURI string) (*capture.Response, outcome, error) {
	req, err := authenticationRequest(env, c.id, set("redirect_uri", redirectURI))
	if err != nil {
		return nil, "", err
	}
	resp, err := authorize(ctx, env, http.MethodGet, req.query, true)
	if err != nil {
		return nil, "", err
	}
	if loginRequestID, ok := signInPage(resp); ok {
		return resp, accepted, leaveSignInPage(ctx, env, loginRequestID)
	}
	if resp.Status == http.StatusBadRequest && resp.Header.Get("Location") == "" {
		return resp, rejected, nil
	}
	return nil, "", fmt.Errorf("the Authorization Endpoint answered %d, neither the sign-in page nor an error page: %s", resp.Status, capture.Truncate(resp.Body))
}

// requestsAs records a registration and the registered Client's
// Authentication Request with the redirect_uri requested.
func requestsAs(name, description string, expected outcome, source metadata, requested string, check func(c *client, page *capture.Response) error) *capture.Scenario {
	return clientScenario(name, description, expected, source, true,
		func(ctx context.Context, env *capture.Env, c *client) (outcome, error) {
			page, result, err := clientAuthenticationRequest(ctx, env, c, requested)
			if err != nil {
				return "", err
			}
			if check != nil && result == accepted {
				if err := check(c, page); err != nil {
					return "", err
				}
			}
			return result, nil
		})
}

// shown registers a Client with member set to value and expects its sign-in
// page to contain markup.
func shown(name, member, value, how, markup string) *capture.Scenario {
	return requestsAs(name,
		"The conformance client registers a Client with the "+member+" "+value+", then sends that Client's Authentication Request "+asUserAgent+
			". The OpenID Provider answers with its sign-in page, which "+how+".",
		accepted, with(publicClient, map[string]any{member: value}), clientRedirectURI,
		func(_ *client, page *capture.Response) error {
			if !strings.Contains(string(page.Body), markup) {
				return fmt.Errorf("the sign-in page does not contain %s", markup)
			}
			return nil
		})
}

func link(target, label string) string {
	return `<a href="` + target + `" target="_blank" rel="noopener noreferrer">` + label + `</a>`
}

// ---- Token Endpoint scenarios for a registered Client ----

// assertionKeys are the keys of a Client registered for private_key_jwt,
// generated for one scenario.
type assertionKeys struct {
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
}

const captureECKeyID = "capture-ec"

func newAssertionKeys() (*assertionKeys, error) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &assertionKeys{rsa: rsaKey, ec: ecKey}, nil
}

// registration is a Client that authenticates with private_key_jwt, signs its
// assertions with RS256, and registers both public keys.
func (k *assertionKeys) registration(env *capture.Env) (any, error) {
	return map[string]any{
		"redirect_uris":                   []string{redirectURI(env)},
		"token_endpoint_auth_method":      "private_key_jwt",
		"token_endpoint_auth_signing_alg": "RS256",
		"jwks": crypto.JWKS{Keys: []crypto.JWK{
			crypto.JWKFromRSAPublicKey(&k.rsa.PublicKey, captureKeyID),
			crypto.JWKFromECPublicKey(&k.ec.PublicKey, captureECKeyID),
		}},
	}, nil
}

// clientAssertion signs a private_key_jwt assertion for c (OpenID Connect
// Core 1.0 Section 9). The Client is deleted before the scenario returns, and
// the assertion expires within a minute.
func clientAssertion(env *capture.Env, c *client, method jwt.SigningMethod, key any, keyID string) (string, error) {
	jti, err := randomValue()
	if err != nil {
		return "", err
	}
	now := time.Now()
	token := jwt.NewWithClaims(method, jwt.MapClaims{
		"iss": c.id,
		"sub": c.id,
		"aud": env.BaseURL + tokenPath,
		"jti": jti,
		"iat": now.Unix(),
		"exp": now.Add(assertionLifetime).Unix(),
	})
	token.Header["kid"] = keyID
	env.NoteExpiry(assertionLifetime)
	return token.SignedString(key)
}

// assertionScenario registers a Client for private_key_jwt with RS256,
// obtains an Authorization Code for it without recording that, and records
// the Token Request, whose client assertion sign builds.
func assertionScenario(name, description string, expected outcome, sign func(env *capture.Env, c *client, keys *assertionKeys) (string, error)) *capture.Scenario {
	return scenario(name, description+flowDeletedNote, expected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		keys, err := newAssertionKeys()
		if err != nil {
			return "", err
		}
		return withClient(ctx, env, keys.registration, true, func(c *client) (outcome, error) {
			req, err := authenticationRequest(env, c.id)
			if err != nil {
				return "", err
			}
			code, err := authorizationCode(ctx, env, req, false)
			if err != nil {
				return "", err
			}
			assertion, err := sign(env, c, keys)
			if err != nil {
				return "", err
			}
			form := codeGrant(env, req, code)
			form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
			form.Set("client_assertion", assertion)
			resp, err := tokenCall{form: form}.send(ctx, env, true)
			if err != nil {
				return "", err
			}
			if expected == accepted {
				if _, err := readTokens(env, c.credentials(), req, resp); err != nil {
					return "", err
				}
				return accepted, nil
			}
			result, _, err := tokenError(resp, http.StatusUnauthorized, "invalid_client")
			return result, err
		})
	})
}

func (c *client) credentials() credentials {
	return credentials{id: c.id, secret: c.secret}
}

// authTimeScenario registers a public Client with require_auth_time true and
// records its Authorization Code Flow.
func authTimeScenario(name, description string) *capture.Scenario {
	source := func(env *capture.Env) (any, error) {
		return map[string]any{
			"redirect_uris":              []string{redirectURI(env)},
			"token_endpoint_auth_method": "none",
			"require_auth_time":          true,
		}, nil
	}
	return scenario(name, description+signInNote+flowDeletedNote, accepted, func(ctx context.Context, env *capture.Env) (outcome, error) {
		return withClient(ctx, env, source, true, func(c *client) (outcome, error) {
			req, err := authenticationRequest(env, c.id)
			if err != nil {
				return "", err
			}
			code, err := authorizationCode(ctx, env, req, true)
			if err != nil {
				return "", err
			}
			resp, err := authenticated(c.credentials(), codeGrant(env, req, code)).send(ctx, env, true)
			if err != nil {
				return "", err
			}
			got, err := readTokens(env, c.credentials(), req, resp)
			if err != nil {
				return "", err
			}
			if _, numeric := got.claims["auth_time"].(float64); !numeric {
				return "", fmt.Errorf("the ID Token's auth_time is %v, not a number", got.claims["auth_time"])
			}
			return accepted, nil
		})
	})
}

// ---- Client Configuration Endpoint scenarios ----

// reads registers a Client and hands it to use, which records its requests
// to the Client Configuration Endpoint.
func reads(name, description string, source metadata, record bool, use func(ctx context.Context, env *capture.Env, c *client) error) *capture.Scenario {
	return clientScenario(name, description, accepted, source, record,
		func(ctx context.Context, env *capture.Env, c *client) (outcome, error) {
			if err := use(ctx, env, c); err != nil {
				return "", err
			}
			return accepted, nil
		})
}

// bearerChallenge reads a Client Configuration Endpoint's answer to a request
// it should refuse: accepted when it answered 200 after all, rejected with
// 401 and a Bearer challenge that carries errorCode, or no error code when
// errorCode is empty. Any other status, 404 among them, is an error.
func bearerChallenge(resp *capture.Response, errorCode string) (outcome, error) {
	if resp.Status == http.StatusOK {
		return accepted, nil
	}
	if resp.Status != http.StatusUnauthorized {
		return "", fmt.Errorf("the Client Configuration Endpoint answered %d %s, want 401", resp.Status, capture.Truncate(resp.Body))
	}
	challenge := resp.Header.Get("WWW-Authenticate")
	if !strings.HasPrefix(challenge, "Bearer ") {
		return "", fmt.Errorf("WWW-Authenticate is %q, not a Bearer challenge", challenge)
	}
	if errorCode == "" {
		if strings.Contains(challenge, "error") {
			return "", fmt.Errorf("WWW-Authenticate is %q; a request with no credentials is challenged without an error code", challenge)
		}
		return rejected, nil
	}
	if !strings.Contains(challenge, `error="`+errorCode+`"`) {
		return "", fmt.Errorf("WWW-Authenticate is %q, without error=%q", challenge, errorCode)
	}
	return rejected, nil
}

// refusedRead registers a Client without recording it and records a Client
// Read Request to its Client Configuration Endpoint with the token that
// credential returns, which the endpoint is expected to refuse.
func refusedRead(name, description, errorCode string, credential func() (string, error)) *capture.Scenario {
	return clientScenario(name, description, rejected, with(publicClient), false,
		func(ctx context.Context, env *capture.Env, c *client) (outcome, error) {
			token, err := credential()
			if err != nil {
				return "", err
			}
			resp, err := c.read(ctx, env, token)
			if err != nil {
				return "", err
			}
			return bearerChallenge(resp, errorCode)
		})
}

func noToken() (string, error) { return "", nil }

// unknownClientScenario records a Client Read Request for a client_id that
// was never issued.
func unknownClientScenario(name, description string) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		id, err := randomValue()
		if err != nil {
			return "", err
		}
		token, err := randomValue()
		if err != nil {
			return "", err
		}
		req, err := configurationRequest(http.MethodGet, env.BaseURL+registrationPath+"/"+id, token, nil)
		if err != nil {
			return "", err
		}
		resp, err := env.Do(ctx, req)
		if err != nil {
			return "", err
		}
		return bearerChallenge(resp, "invalid_token")
	})
}

// deletedClientScenario registers and deletes a Client, neither recorded,
// and records a Client Read Request with the token the Client held.
func deletedClientScenario(name, description string) *capture.Scenario {
	return scenario(name, description, rejected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		resp, err := register(ctx, env, with(publicClient), false)
		if err != nil {
			return "", err
		}
		deleted, err := readClient(env, resp)
		if err != nil {
			return "", err
		}
		if err := deleted.remove(ctx, env); err != nil {
			return "", err
		}
		answer, err := deleted.read(ctx, env, deleted.token)
		if err != nil {
			return "", err
		}
		return bearerChallenge(answer, "invalid_token")
	})
}

// otherClientReadScenario registers two Clients without recording it and
// records a Client Read Request with the first Client's Registration Access
// Token, to its own Client Configuration Endpoint or to the second Client's.
func otherClientReadScenario(name, description string, expected outcome, own bool) *capture.Scenario {
	return scenario(name, description+bothDeletedNote, expected, func(ctx context.Context, env *capture.Env) (outcome, error) {
		return withClient(ctx, env, with(publicClient), false, func(first *client) (outcome, error) {
			return withClient(ctx, env, with(publicClient), false, func(second *client) (outcome, error) {
				target := second
				if own {
					target = first
				}
				resp, err := target.read(ctx, env, first.token)
				if err != nil {
					return "", err
				}
				result, err := bearerChallenge(resp, "invalid_token")
				if err != nil || result == rejected {
					return result, err
				}
				body, err := resp.JSON()
				if err != nil {
					return "", err
				}
				if body["client_id"] != target.id {
					return "", fmt.Errorf("the read returned the registration of %v, not of the Client at that endpoint", body["client_id"])
				}
				return accepted, nil
			})
		})
	})
}

// sameMembers checks that every member of the Client Registration Response
// other than the Registration Access Token is in the read response with the
// same value.
func sameMembers(registered, read map[string]any) error {
	for member, want := range registered {
		if member == "registration_access_token" {
			continue
		}
		if got, present := read[member]; !present || !reflect.DeepEqual(got, want) {
			return fmt.Errorf("the read response has %s %v, and the Client Registration Response has %v", member, got, want)
		}
	}
	return nil
}

// failedUpdateScenario registers a public Client without recording it,
// records a Client Update Request with one invalid value, and records the
// Client Read Request that shows the registration unchanged.
func failedUpdateScenario(name, description string) *capture.Scenario {
	return clientScenario(name, description, rejected, with(publicClient), false,
		func(ctx context.Context, env *capture.Env, c *client) (outcome, error) {
			update, err := configurationRequest(http.MethodPut, c.configurationURI, c.token, map[string]any{
				"client_id":                    c.id,
				"redirect_uris":                []string{"https://client.example.org/moved"},
				"token_endpoint_auth_method":   "none",
				"id_token_signed_response_alg": "HS256",
			})
			if err != nil {
				return "", err
			}
			resp, err := env.Do(ctx, update)
			if err != nil {
				return "", err
			}
			if resp.Status == http.StatusOK {
				return accepted, nil
			}
			if resp.Status != http.StatusBadRequest || resp.Error() != "invalid_client_metadata" {
				return "", fmt.Errorf("the Client Update Request was answered %d %s, want 400 invalid_client_metadata", resp.Status, capture.Truncate(resp.Body))
			}
			_, read, err := c.readRegistration(ctx, env)
			if err != nil {
				return "", err
			}
			if err := sameMembers(c.metadata, read); err != nil {
				return "", fmt.Errorf("after the refused update, %w", err)
			}
			return rejected, nil
		})
}

// How each OpenID Connect Dynamic Client Registration 1.0 requirement is
// demonstrated.
func init() {
	const (
		composed   = "https://client.example.org/caf\u00e9"
		decomposed = "https://client.example.org/cafe\u0301"
		clientName = " Caf\u00e9 \u6771\u4eac Client "
		logoURI    = "https://client.example.org/logo.png"
		homeURI    = "https://client.example.org/"
		policyURI  = "https://client.example.org/privacy"
		termsURI   = "https://client.example.org/terms"
	)
	registersThen := "The conformance client registers a Client with the redirect_uris value "
	requestWith := ", then sends that Client's Authentication Request " + asUserAgent + ", with "

	// Section 2: Client Metadata.
	capture.Register("OIDR-001", entry(
		registers("registration-with-redirect-uris", " with redirect_uris holding one https URL.", " and returns the redirect_uris as sent.",
			with(), returns("redirect_uris", []string{clientRedirectURI})),
		refuses("registration-without-redirect-uris", " with a client_name and no redirect_uris.", "invalid_redirect_uri",
			fixed(map[string]any{"client_name": "Example Client"}))))
	capture.Register("OIDR-002", entry(
		requestsAs("redirect-uri-is-the-registered-value",
			registersThen+clientRedirectURI+requestWith+"the same string as redirect_uri."+pageAnswer,
			accepted, with(publicClient), clientRedirectURI, nil),
		requestsAs("redirect-uri-with-a-trailing-slash",
			registersThen+clientRedirectURI+requestWith+"the redirect_uri "+clientRedirectURI+"/, the registered value with a slash added."+notRedirected,
			rejected, with(publicClient), clientRedirectURI+"/", nil)))
	capture.Register("OIDR-003", entry(
		registers("hybrid-response-type-with-both-grant-types", " with response_types code id_token and grant_types authorization_code and implicit.", " and returns both grant types.",
			with(map[string]any{"response_types": []string{"code id_token"}, "grant_types": []string{"authorization_code", "implicit"}}),
			lists("grant_types", "authorization_code", "implicit")),
		refuses("hybrid-response-type-without-implicit", " with response_types code id_token and grant_types authorization_code alone.", "invalid_client_metadata",
			with(map[string]any{"response_types": []string{"code id_token"}, "grant_types": []string{"authorization_code"}}))))
	capture.Register("OIDR-004", entry(
		registers("implicit-web-client-with-https-redirect-uri", " for a web Client that uses the Implicit Flow, with response_types id_token, grant_types implicit and an https redirect_uris value.", " and returns the redirect_uris as sent.",
			implicitWeb(clientRedirectURI), returns("redirect_uris", []string{clientRedirectURI})),
		refuses("implicit-web-client-with-http-redirect-uri", " for a web Client that uses the Implicit Flow, with the redirect_uris value http://client.example.org/callback.", "invalid_redirect_uri",
			implicitWeb("http://client.example.org/callback")),
		refuses("implicit-web-client-on-localhost", " for a web Client that uses the Implicit Flow, with the redirect_uris value https://localhost/callback.", "invalid_redirect_uri",
			implicitWeb("https://localhost/callback"))))
	nativeRedirectURIs := []string{"com.example.app:/oauth2redirect", "http://127.0.0.1:49152/callback", "http://[::1]:49152/callback", "http://localhost:49152/callback"}
	capture.Register("OIDR-005", entry(
		registers("native-client-with-private-use-scheme-and-loopback", " for a native Client, with the redirect_uris values "+strings.Join(nativeRedirectURIs[:3], ", ")+" and "+nativeRedirectURIs[3]+".", " and returns the four values as sent.",
			native(nativeRedirectURIs...), returns("redirect_uris", nativeRedirectURIs)),
		refuses("native-client-with-https-redirect-uri", " for a native Client, with the redirect_uris value https://app.example.com/callback.", "invalid_redirect_uri",
			native("https://app.example.com/callback")),
		refuses("native-client-scheme-without-a-period", " for a native Client, with the redirect_uris value myapp:/callback, a custom URI scheme with no period in it.", "invalid_redirect_uri",
			native("myapp:/callback")),
		refuses("native-client-with-javascript-scheme", " for a native Client, with the redirect_uris value javascript:void(0), a scheme a user agent runs as script.", "invalid_redirect_uri",
			native("javascript:void(0)"))))
	capture.Register("OIDR-006", entry(
		registers("every-redirect-uri-conforms", " for a web Client that uses the Implicit Flow, with two https redirect_uris values.", " and returns both values.",
			implicitWeb(clientRedirectURI, "https://client.example.org/callback2"), returns("redirect_uris", []string{clientRedirectURI, "https://client.example.org/callback2"})),
		refuses("one-redirect-uri-does-not-conform", " for a web Client that uses the Implicit Flow, with two redirect_uris values: an https URL, then http://client.example.org/other.", "invalid_redirect_uri",
			implicitWeb(clientRedirectURI, "http://client.example.org/other"))))
	capture.Register("OIDR-007", passingOnly(shown("sign-in-page-shows-the-logo", "logo_uri", logoURI,
		"shows that image in an img element", `<img src="`+logoURI+`" alt="Client logo"/>`), shownToEndUser))
	capture.Register("OIDR-008", passingOnly(shown("sign-in-page-links-to-the-client-home-page", "client_uri", homeURI,
		"links to that URL as Client Home", link(homeURI, "Client Home")), shownToEndUser))
	capture.Register("OIDR-009", passingOnly(shown("sign-in-page-links-to-the-policy", "policy_uri", policyURI,
		"links to that URL as Privacy Policy", link(policyURI, "Privacy Policy")), shownToEndUser))
	capture.Register("OIDR-010", passingOnly(shown("sign-in-page-links-to-the-terms-of-service", "tos_uri", termsURI,
		"links to that URL as Terms of Service", link(termsURI, "Terms of Service")), shownToEndUser))
	capture.Register("OIDR-011", entry(
		registers("jwks-uri-with-https", " for private_key_jwt with the jwks_uri "+clientJWKSURI+".", " and returns the jwks_uri.",
			with(assertionClient, map[string]any{"jwks_uri": clientJWKSURI}), returns("jwks_uri", clientJWKSURI)),
		refuses("jwks-uri-with-http", " for private_key_jwt with the jwks_uri http://client.example.org/jwks.json.", "invalid_client_metadata",
			with(assertionClient, map[string]any{"jwks_uri": "http://client.example.org/jwks.json"}))))
	capture.Register("OIDR-012", entry(
		registers("jwk-set-with-a-public-key", " for private_key_jwt with a jwks that holds one RSA public key, generated for this exchange.", " and returns the jwks.",
			keyed(publicKeyOnly, assertionClient), has("jwks")),
		refuses("jwk-set-with-a-private-key", " for private_key_jwt with a jwks whose RSA key carries the private exponent d. The key is generated for this exchange and used nowhere else.", "invalid_client_metadata",
			keyed(withPrivateExponent, assertionClient))))
	capture.Register("OIDR-013", entry(
		registers("jwks-without-jwks-uri", " for private_key_jwt with a jwks and no jwks_uri.", " and returns the jwks.",
			keyed(publicKeyOnly, assertionClient), has("jwks"), lacks("jwks_uri")),
		refuses("jwks-with-jwks-uri", " for private_key_jwt with both a jwks and a jwks_uri.", "invalid_client_metadata",
			keyed(publicKeyOnly, assertionClient, map[string]any{"jwks_uri": clientJWKSURI}))))
	capture.Register("OIDR-014", neither(sectorDocumentHost))
	capture.Register("OIDR-015", entry(
		registers("id-token-alg-defaults-to-rs256", " with no id_token_signed_response_alg.", ", and the response states id_token_signed_response_alg RS256.",
			with(), returns("id_token_signed_response_alg", "RS256")),
		refuses("id-token-alg-none-for-the-implicit-flow", " with response_types id_token, grant_types implicit and id_token_signed_response_alg none.", "invalid_client_metadata",
			with(map[string]any{"response_types": []string{"id_token"}, "grant_types": []string{"implicit"}, "id_token_signed_response_alg": "none"}))))
	capture.Register("OIDR-016", neither(requestObjectHost))
	capture.Register("OIDR-017", passingOnly(
		registers("request-object-signing-alg-rs256", " with request_object_signing_alg RS256 and a jwks that holds one RSA public key, generated for this exchange.", " and returns request_object_signing_alg RS256.",
			keyed(publicKeyOnly, publicClient, map[string]any{"request_object_signing_alg": "RS256"}), returns("request_object_signing_alg", "RS256")),
		noRefusal))
	assertionLead := "The conformance client registers a Client for private_key_jwt with token_endpoint_auth_signing_alg RS256 and a jwks that holds an RSA key and an EC key, both generated for this exchange. " +
		"It obtains an Authorization Code for the Client as the End-User's user agent, which is not recorded, and redeems it at the Token Endpoint with a client assertion signed "
	capture.Register("OIDR-018", entry(
		assertionScenario("client-assertion-signed-with-the-registered-alg", assertionLead+"RS256 with the RSA key. The Token Endpoint answers 200 with the tokens.", accepted,
			func(env *capture.Env, c *client, keys *assertionKeys) (string, error) {
				return clientAssertion(env, c, jwt.SigningMethodRS256, keys.rsa, captureKeyID)
			}),
		assertionScenario("client-assertion-signed-with-another-alg", assertionLead+"ES256 with the registered EC key. The Token Endpoint answers 401 invalid_client and issues nothing.", rejected,
			func(env *capture.Env, c *client, keys *assertionKeys) (string, error) {
				return clientAssertion(env, c, jwt.SigningMethodES256, keys.ec, captureECKeyID)
			})))
	capture.Register("OIDR-019", entry(
		registers("client-assertion-alg-rs256", " for private_key_jwt with token_endpoint_auth_signing_alg RS256.", " and returns token_endpoint_auth_signing_alg RS256.",
			keyed(publicKeyOnly, assertionClient, map[string]any{"token_endpoint_auth_signing_alg": "RS256"}), returns("token_endpoint_auth_signing_alg", "RS256")),
		refuses("client-assertion-alg-none", " for private_key_jwt with token_endpoint_auth_signing_alg none.", "invalid_client_metadata",
			keyed(publicKeyOnly, assertionClient, map[string]any{"token_endpoint_auth_signing_alg": "none"}))))
	capture.Register("OIDR-020", neither(sessionNotCapture))
	capture.Register("OIDR-021", passingOnly(authTimeScenario("id-token-carries-auth-time",
		"The conformance client registers a public Client with require_auth_time true, sends its Authentication Request "+asUserAgent+
			", with no max_age, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The ID Token in the Token Response carries a numeric auth_time."),
		providerSends))

	// Section 2.1: Metadata Languages and Scripts.
	capture.Register("OIDR-022", passingOnly(requestsAs("client-name-shown-as-sent",
		"The conformance client registers a Client whose client_name has a leading and a trailing space and letters of two scripts, then sends that Client's Authentication Request "+asUserAgent+
			". The Client Registration Response returns the name as sent, and the sign-in page shows the same characters.",
		accepted, with(publicClient, map[string]any{"client_name": clientName}), clientRedirectURI,
		func(c *client, page *capture.Response) error {
			if c.metadata["client_name"] != clientName {
				return fmt.Errorf("the Client Registration Response has client_name %q, want %q", c.metadata["client_name"], clientName)
			}
			if shown := "<strong>" + html.EscapeString(clientName) + "</strong>"; !strings.Contains(string(page.Body), shown) {
				return fmt.Errorf("the sign-in page does not contain %s", shown)
			}
			return nil
		}), shownToEndUser))

	// Section 3: Client Registration Endpoint.
	capture.Register("OIDR-023", passingOnly(browserRegistrationScenario("registration-from-a-browser-based-client",
		"The conformance client sends the two requests a browser sends for a Client at an allowed origin that registers itself: the preflight request for a POST with a Content-Type header, then the Client Registration Request with the Origin header. "+
			"Both responses name the origin in Access-Control-Allow-Origin, the preflight response allows POST and the Content-Type header, and the registration is answered 201 Created."),
		noRefusal))
	capture.Register("OIDR-024", passingOnly(
		registers("registration-without-an-access-token", " with no Authorization header.", " and registers the Client.", with()),
		noRefusal))
	defaults := []string{"response_types", "grant_types", "application_type", "token_endpoint_auth_method", "subject_type", "id_token_signed_response_alg"}
	capture.Register("OIDR-025", passingOnly(
		registers("registration-response-states-the-defaults", " with redirect_uris and nothing else.",
			", and the response states the values the OpenID Provider registered for the members the request left out: "+strings.Join(defaults[:5], ", ")+" and "+defaults[5]+".",
			with(), has(defaults...)),
		providerSends))
	capture.Register("OIDR-026", passingOnly(
		registers("registration-with-fields-not-understood", " with redirect_uris and two members this OpenID Provider does not understand, ps_field_not_understood and ps_object_not_understood.",
			", and the response carries neither member.",
			with(map[string]any{"ps_field_not_understood": "value", "ps_object_not_understood": map[string]any{"nested": true}}),
			lacks("ps_field_not_understood", "ps_object_not_understood")),
		noRefusal))
	capture.Register("OIDR-027", passingOnly(
		registers("registration-response", " with redirect_uris and a client_name.",
			" with the Content-Type application/json, and client_id and the Client Metadata are top-level members of the body.",
			with(map[string]any{"client_name": "Example Client"}),
			func(_ *capture.Env, c *client) error { return jsonDocument(c.response) },
			has("client_id", "redirect_uris", "client_name")),
		providerSends))
	capture.Register("OIDR-028", passingOnly(twice("two-registrations-two-client-ids",
		"The conformance client sends the same Client Registration Request twice. Each is answered 201 Created, and the two responses carry different client_id values.",
		"client_id", with(publicClient)), providerSends))
	capture.Register("OIDR-029", passingOnly(twice("two-registrations-two-client-secrets",
		"The conformance client sends the same Client Registration Request twice, for a Client that authenticates with client_secret_basic. Each is answered 201 Created, and the two responses carry different client_secret values.",
		"client_secret", with(secretClient)), providerSends))
	capture.Register("OIDR-030", passingOnly(
		registers("configuration-endpoint-with-its-token", " with redirect_uris.",
			", and the response carries both registration_client_uri and registration_access_token. The URL is the Client Registration Endpoint's URL with the client_id as a path segment, under the Issuer.",
			with(publicClient)),
		providerSends))
	capture.Register("OIDR-031", passingOnly(
		registers("client-secret-with-its-expiry", " for a Client that authenticates with client_secret_basic.",
			", and the response carries a client_secret and a numeric client_secret_expires_at.",
			with(secretClient), secretWithExpiry),
		providerSends))

	// Section 4: Client Configuration Endpoint.
	capture.Register("OIDR-032", passingOnly(reads("configuration-endpoint-from-a-browser-based-client",
		registersFirst+"sends the two requests a browser sends for a Client at an allowed origin that reads its registration: the preflight request for a GET with an Authorization header, then the Client Read Request with the Registration Access Token and the Origin header. "+
			"Both responses name the origin in Access-Control-Allow-Origin, the preflight response allows GET and the Authorization header, and the read is answered 200.",
		with(publicClient), false,
		func(ctx context.Context, env *capture.Env, c *client) error {
			if err := preflight(ctx, env, c.configurationURI, http.MethodGet, "authorization"); err != nil {
				return err
			}
			req, err := configurationRequest(http.MethodGet, c.configurationURI, c.token, nil)
			if err != nil {
				return err
			}
			req.Header.Set("Origin", clientOrigin(env))
			resp, err := env.Do(ctx, req)
			if err != nil {
				return err
			}
			if resp.Status != http.StatusOK {
				return fmt.Errorf("the Client Read Request was answered %d %s, want 200", resp.Status, capture.Truncate(resp.Body))
			}
			return allowsOrigin(env, resp)
		}), noRefusal))
	capture.Register("OIDR-033", passingOnly(reads("configuration-endpoint-url-used-as-given",
		registrationLead+", then sends a GET with the Registration Access Token to the registration_client_uri of the response, exactly as it was given. The URL is absolute, and the read is answered 200 with the registration of the same client_id.",
		with(publicClient), true,
		func(ctx context.Context, env *capture.Env, c *client) error {
			_, read, err := c.readRegistration(ctx, env)
			if err != nil {
				return err
			}
			if read["client_id"] != c.id {
				return fmt.Errorf("the read returned the registration of %v, not of %s", read["client_id"], c.id)
			}
			return nil
		}), providerSends))
	twoClients := "The conformance client registers two Clients, which is not recorded, and sends a Client Read Request to the "
	capture.Register("OIDR-034", entry(
		otherClientReadScenario("registration-access-token-at-its-own-client",
			twoClients+"first Client's Client Configuration Endpoint with the first Client's Registration Access Token. The read is answered 200 with that Client's registration.", accepted, true),
		otherClientReadScenario("registration-access-token-at-another-client",
			twoClients+"second Client's Client Configuration Endpoint with the first Client's Registration Access Token. The endpoint answers 401 with a Bearer challenge that carries invalid_token.", rejected, false)))
	capture.Register("OIDR-035", passingOnly(reads("client-read-twice",
		registersFirst+"sends the same Client Read Request twice. Both are answered 200, and the two bodies are the same.",
		with(secretClient), false,
		func(ctx context.Context, env *capture.Env, c *client) error {
			first, _, err := c.readRegistration(ctx, env)
			if err != nil {
				return err
			}
			second, _, err := c.readRegistration(ctx, env)
			if err != nil {
				return err
			}
			if string(first.Body) != string(second.Body) {
				return fmt.Errorf("two reads of the same registration returned different bodies")
			}
			return nil
		}), noRefusal))
	capture.Register("OIDR-036", passingOnly(reads("client-read-returns-the-registered-metadata",
		registrationLead+" with a client_name, a default_max_age and require_auth_time, then reads the registration at the Client Configuration Endpoint. "+
			"Every member of the Client Registration Response other than registration_access_token is in the read response with the same value, the client_id and the members the OpenID Provider filled in included.",
		with(secretClient, map[string]any{"client_name": "Example Client", "default_max_age": 3600, "require_auth_time": true}), true,
		func(ctx context.Context, env *capture.Env, c *client) error {
			_, read, err := c.readRegistration(ctx, env)
			if err != nil {
				return err
			}
			return sameMembers(c.metadata, read)
		}), providerSends))
	capture.Register("OIDR-037", passingOnly(reads("client-read-leaves-the-secret-unchanged",
		registrationLead+" for a Client that authenticates with client_secret_basic, then sends a Client Read Request twice with the Registration Access Token it was issued. Both reads are answered 200, and both return the client_secret the registration issued.",
		with(secretClient), true,
		func(ctx context.Context, env *capture.Env, c *client) error {
			for range 2 {
				_, read, err := c.readRegistration(ctx, env)
				if err != nil {
					return err
				}
				if read["client_secret"] != c.secret {
					return fmt.Errorf("a read returned another client_secret than the registration issued")
				}
			}
			return nil
		}), readChangesNothing))
	capture.Register("OIDR-038", passingOnly(reads("client-read-response",
		registersFirst+"sends a Client Read Request. The response is 200 OK with the Content-Type application/json, and client_id and the Client Metadata are top-level members of the body.",
		with(publicClient, map[string]any{"client_name": "Example Client"}), false,
		func(ctx context.Context, env *capture.Env, c *client) error {
			resp, read, err := c.readRegistration(ctx, env)
			if err != nil {
				return err
			}
			if err := jsonDocument(resp); err != nil {
				return err
			}
			for _, member := range []string{"client_id", "redirect_uris", "client_name"} {
				if _, present := read[member]; !present {
					return fmt.Errorf("the read response has no %s", member)
				}
			}
			return nil
		}), providerSends))
	neverIssued := "sends a Client Read Request with a Bearer token the OpenID Provider never issued. "
	capture.Register("OIDR-039", failingOnly(errorResponse,
		refusedRead("read-with-a-token-that-was-never-issued",
			registersFirst+neverIssued+`The endpoint answers 401 with a WWW-Authenticate: Bearer challenge that carries error="invalid_token".`, "invalid_token", randomValue),
		refusedRead("read-with-no-token",
			registersFirst+"sends a Client Read Request with no Authorization header. The endpoint answers 401 with a WWW-Authenticate: Bearer challenge that names a realm and carries no error code, as RFC 6750 Section 3.1 has it for a request with no authentication information.", "", noToken)))
	neverRegistered := "The conformance client sends a Client Read Request for a client_id the OpenID Provider never issued, with a Bearer token it never issued. "
	capture.Register("OIDR-040", failingOnly(errorResponse,
		refusedRead("read-with-an-invalid-token",
			registersFirst+neverIssued+"The endpoint answers 401 Unauthorized.", "invalid_token", randomValue),
		unknownClientScenario("read-of-a-client-that-does-not-exist", neverRegistered+"The endpoint answers 401 Unauthorized.")))
	capture.Register("OIDR-041", failingOnly(errorResponse,
		deletedClientScenario("read-of-a-deleted-client",
			"The conformance client registers a Client and deletes it, neither of which is recorded, then sends a Client Read Request to the deleted Client's Client Configuration Endpoint with the Registration Access Token it held. The endpoint answers 401 Unauthorized, not 404 Not Found."),
		unknownClientScenario("read-of-a-client-id-never-issued", neverRegistered+"The endpoint answers 401 Unauthorized, not 404 Not Found.")))

	// Section 5: "sector_identifier_uri" Validation.
	pairwise := func(sectorIdentifierURI string) metadata {
		return with(map[string]any{"subject_type": "pairwise", "sector_identifier_uri": sectorIdentifierURI})
	}
	capture.Register("OIDR-042", failingOnly(sectorDocumentHost,
		refuses("sector-identifier-uri-with-http", " with subject_type pairwise and the sector_identifier_uri http://client.example.org/sector.json.", "invalid_client_metadata",
			pairwise("http://client.example.org/sector.json"))))
	capture.Register("OIDR-043", neither(sectorDocumentHost))
	capture.Register("OIDR-044", failingOnly(sectorDocumentHost,
		refuses("sector-identifier-file-not-retrieved", " with subject_type pairwise and the sector_identifier_uri https://127.0.0.1/sector.json. The OpenID Provider opens no connection to a loopback address, so it cannot retrieve the file.", "invalid_client_metadata",
			pairwise("https://127.0.0.1/sector.json"))))

	// Section 6: String Operations.
	accented := "The conformance client registers a Client whose redirect_uris value ends in the letter \u00e9 as the single code point U+00E9" + requestWith
	capture.Register("OIDR-045", entry(
		requestsAs("redirect-uri-with-the-registered-code-points",
			accented+"a redirect_uri of the same code points."+pageAnswer,
			accepted, fixed(map[string]any{"redirect_uris": []string{composed}, "token_endpoint_auth_method": "none"}), composed, nil),
		requestsAs("redirect-uri-in-decomposed-form",
			accented+"a redirect_uri that ends in U+0065 followed by the combining accent U+0301, which Unicode Normalization would make equal to the registered value."+notRedirected,
			rejected, fixed(map[string]any{"redirect_uris": []string{composed}, "token_endpoint_auth_method": "none"}), decomposed, nil)))
	capture.Register("OIDR-046", entry(
		requestsAs("redirect-uri-registered-with-json-escapes",
			"The conformance client registers a Client with a request whose JSON writes the last letter of the redirect_uris value as the escape \\u00e9 and each slash as \\/"+requestWith+
				"a redirect_uri that has the code point U+00E9 and plain slashes. The Client Registration Response returns the value without the escapes."+pageAnswer,
			accepted,
			func(*capture.Env) (any, error) {
				return json.RawMessage(`{"redirect_uris":["https:\/\/client.example.org\/caf\u00e9"],"token_endpoint_auth_method":"none"}`), nil
			},
			composed,
			func(c *client, _ *capture.Response) error {
				return returns("redirect_uris", []string{composed})(nil, c)
			}),
		requestsAs("redirect-uri-in-another-case",
			registersThen+clientRedirectURI+requestWith+"the redirect_uri https://client.example.org/Callback, which differs from it in the case of one letter."+notRedirected,
			rejected, with(publicClient), "https://client.example.org/Callback", nil)))

	// Section 7: Validation.
	capture.Register("OIDR-047", failingOnly(errorResponse,
		refuses("registration-with-one-invalid-value", " with a valid redirect_uris value, a client_name and the id_token_signed_response_alg HS256, which this OpenID Provider does not sign ID Tokens with.", "invalid_client_metadata",
			with(map[string]any{"client_name": "Example Client", "id_token_signed_response_alg": "HS256"})),
		failedUpdateScenario("update-with-one-invalid-value",
			registersFirst+"sends a Client Update Request to its Client Configuration Endpoint with a new redirect_uris value and the id_token_signed_response_alg HS256. The endpoint answers 400 invalid_client_metadata. "+
				"The Client Read Request that follows returns the registration as it was, with the redirect_uris value first registered.")))

	// Section 9.1: Impersonation.
	capture.Register("OIDR-048", entry(
		registers("logo-and-policy-on-the-redirect-uri-host", " with a logo_uri and a policy_uri on client.example.org, the host of its redirect_uris value.", " and returns both.",
			with(map[string]any{"logo_uri": logoURI, "policy_uri": policyURI}), returns("logo_uri", logoURI), returns("policy_uri", policyURI)),
		refuses("logo-on-another-host", " with redirect_uris on client.example.org and the logo_uri https://brand.example.com/logo.png.", "invalid_client_metadata",
			with(map[string]any{"logo_uri": "https://brand.example.com/logo.png"}))))
}
