package scim

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
)

type outcome = conformance.ArtefactOutcome

const (
	accepted = conformance.OutcomeAccepted
	rejected = conformance.OutcomeRejected
)

// The schema URIs of RFC 7643 Sections 4.2 and 4.3 and of the messages of
// RFC 7644 Section 8.2.
const (
	groupSchema      = "urn:ietf:params:scim:schemas:core:2.0:Group"
	enterpriseSchema = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	configSchema     = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	listSchema       = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	searchSchema     = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"
	patchSchema      = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	bulkSchema       = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"
	errorSchema      = "urn:ietf:params:scim:api:messages:2.0:Error"
)

// The scopes the service provider asks of an access token: scim.read to
// retrieve, scim.write to create, modify or delete.
const (
	readScope  = "scim.read"
	writeScope = "scim.write"
	bothScopes = readScope + " " + writeScope
)

// What the scenarios have in common.
const (
	actsAsClient = "The conformance client acts as a provisioning client with an access token for the seeded SCIM client."
	// What a scenario leaves out of the record.
	tokenNote  = " The token request is not recorded. The access token is revoked afterwards."
	deleteNote = " The token request and the requests that delete what the client created are not recorded. The access token is revoked afterwards."
	setupNote  = " The token request and the requests that create and delete the resources the client works on are not recorded. The access token is revoked afterwards."
)

// Why a kind of exchange cannot be captured for a requirement.
const (
	providerReturns = "The requirement says what the service provider returns. No request a client sends is refused under it."
	noRefusal       = "The requirement says what the service provider accepts or does. No request a client sends is refused under it."
	errorResponse   = "The requirement constrains the response to a request the service provider refuses, so every exchange that shows it is a refusal. The failing exchange is that response."
)

// outboundClient is the reason for an exchange in which ProtocolSoup is the
// SCIM client.
func outboundClient(shows string) string {
	return "The requirement binds the client. ProtocolSoup sends SCIM requests only when a visitor has it provision a User, or synchronize its Users, to a service provider the visitor names, and a capture reaches only ProtocolSoup's own apps. The self-test " + shows
}

func entry(passing *capture.Scenario, failing ...*capture.Scenario) capture.Entry {
	return capture.Entry{Passing: passing, Failing: failing}
}

func passingOnly(passing *capture.Scenario, reason string) capture.Entry {
	return capture.Entry{Passing: passing, Unavailable: map[conformance.ArtefactKind]string{conformance.KindFailing: reason}}
}

func failingOnly(reason string, failing ...*capture.Scenario) capture.Entry {
	return capture.Entry{Failing: failing, Unavailable: map[conformance.ArtefactKind]string{conformance.KindPassing: reason}}
}

func neither(reason string) capture.Entry {
	return capture.Entry{Unavailable: map[conformance.ArtefactKind]string{
		conformance.KindPassing: reason,
		conformance.KindFailing: reason,
	}}
}

// seededClient is what /oauth2/demo/clients says of the seeded SCIM client.
type seededClient struct{ secret, tokenEndpoint string }

// seeded holds the seeded SCIM client of each app a run has asked, by base
// URL. The registration does not change while an app runs, so a run reads
// it once.
var seeded sync.Map

func seededSCIMClient(ctx context.Context, env *capture.Env) (seededClient, error) {
	if known, ok := seeded.Load(env.BaseURL); ok {
		return known.(seededClient), nil
	}
	secret, tokenEndpoint, err := capture.DemoClient(ctx, env, scimClientID)
	if err != nil {
		return seededClient{}, err
	}
	found := seededClient{secret: secret, tokenEndpoint: tokenEndpoint}
	seeded.Store(env.BaseURL, found)
	return found, nil
}

// client is the conformance client acting as a provisioning client: an
// access token for the seeded SCIM client and the resources it has created.
// Every User it creates has a userName under conformance.capture.<tag>, and
// every query it sends is filtered to those, so a response never carries a
// resource another visitor of the deployed app created.
type client struct {
	ctx  context.Context
	env  *capture.Env
	root string

	secret, token string
	lifetime      time.Duration
	tag           string
	made          []string
}

// open obtains an access token with the scopes named, in a request that is
// never recorded. The caller closes the client.
func open(ctx context.Context, env *capture.Env, scope string) (*client, error) {
	registration, err := seededSCIMClient(ctx, env)
	if err != nil {
		return nil, err
	}
	tokenRequest, err := capture.NewForm(registration.tokenEndpoint, url.Values{"grant_type": {"client_credentials"}, "scope": {scope}})
	if err != nil {
		return nil, err
	}
	crypto.SetClientBasicAuth(tokenRequest, scimClientID, registration.secret)
	tokenResponse, err := env.Setup(ctx, tokenRequest)
	if err != nil {
		return nil, err
	}
	tokens, err := tokenResponse.JSON()
	if err != nil {
		return nil, err
	}
	accessToken, _ := tokens["access_token"].(string)
	if tokenResponse.Status != http.StatusOK || accessToken == "" {
		return nil, fmt.Errorf("the token endpoint answered %d %s", tokenResponse.Status, capture.Truncate(tokenResponse.Body))
	}
	tag, err := randomHex(4)
	if err != nil {
		return nil, err
	}
	return &client{
		ctx: ctx, env: env, root: env.BaseURL + "/scim/v2",
		secret: registration.secret, token: accessToken, lifetime: capture.AccessTokenLifetime(tokens), tag: tag,
	}, nil
}

// close deletes what the client created, last first, and revokes its access
// token. The token is in the recorded requests: one that cannot be revoked
// must expire before the artefact is published.
func (c *client) close() {
	for i := len(c.made) - 1; i >= 0; i-- {
		_, _ = c.prepare(http.MethodDelete, c.made[i], nil)
	}
	if err := capture.RevokeAccessToken(c.ctx, c.env, scimClientID, c.secret, c.token); err != nil {
		c.env.NoteExpiry(c.lifetime)
	}
}

// request builds a request for a target under the Base URI, or for a URI the
// service provider issued. A string body is sent as it is written, so a
// scenario can order and spell the members itself; any other body is encoded
// as JSON. A run never follows a URI to another host.
func (c *client) request(method, target string, body any) (*http.Request, error) {
	if !strings.HasPrefix(target, "http") {
		target = c.root + target
	}
	if !strings.HasPrefix(target, c.env.BaseURL+"/") {
		return nil, fmt.Errorf("%q is not on %s", target, c.env.BaseURL)
	}
	var req *http.Request
	var err error
	switch value := body.(type) {
	case nil:
		req, err = http.NewRequest(method, target, nil)
	case string:
		req, err = http.NewRequest(method, target, strings.NewReader(value))
	default:
		if req, err = capture.NewJSON(target, body); err == nil {
			req.Method = method
		}
	}
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", scimMediaType)
	}
	req.Header.Set("Accept", scimMediaType)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	return req, nil
}

// do sends a request and records the exchange.
func (c *client) do(method, target string, body any) (*capture.Response, error) {
	return c.send(method, target, body, nil, true)
}

// prepare sends a request without recording it.
func (c *client) prepare(method, target string, body any) (*capture.Response, error) {
	return c.send(method, target, body, nil, false)
}

// send sends a request with the headers named set last, an empty value
// removing the header. A resource the response says was created is deleted
// when the client closes, whatever the scenario expected.
func (c *client) send(method, target string, body any, headers map[string]string, record bool) (*capture.Response, error) {
	req, err := c.request(method, target, body)
	if err != nil {
		return nil, err
	}
	for name, value := range headers {
		if value == "" {
			req.Header.Del(name)
		} else {
			req.Header.Set(name, value)
		}
	}
	var resp *capture.Response
	if record {
		resp, err = c.env.Do(c.ctx, req)
	} else {
		resp, err = c.env.Setup(c.ctx, req)
	}
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost && resp.Status == http.StatusCreated {
		c.remember(resp.Header.Get("Location"))
	}
	return resp, nil
}

// remember has close delete the resource at location.
func (c *client) remember(location string) {
	if strings.HasPrefix(location, c.root+"/") {
		c.made = append(c.made, location)
	}
}

// userName is a userName of this client's own: its names say what it is,
// and its address is under example.com (RFC 2606).
func (c *client) userName(part string) string {
	return "conformance.capture." + c.tag + part + "@example.com"
}

// mine is a filter expression that matches the Users this client created.
func (c *client) mine() string {
	return `userName sw "conformance.capture.` + c.tag + `"`
}

// groupName is the displayName of a Group of this client's own.
func (c *client) groupName() string {
	return "Conformance Capture " + c.tag
}

// user is a User of this client's own with the members named added.
func (c *client) user(members map[string]any) map[string]any {
	body := map[string]any{"schemas": []string{userSchema}, "userName": c.userName("")}
	for name, value := range members {
		body[name] = value
	}
	return body
}

// group is a Group of this client's own with the members named added.
func (c *client) group(members map[string]any) map[string]any {
	body := map[string]any{"schemas": []string{groupSchema}, "displayName": c.groupName()}
	for name, value := range members {
		body[name] = value
	}
	return body
}

// resource is a resource as the service provider returned it.
type resource struct {
	id, location string
	body         map[string]any
	response     *capture.Response
}

// create sends a POST to a resource type endpoint and requires the 201 that
// carries the resource.
func (c *client) create(endpoint string, body any, record bool) (*resource, error) {
	resp, err := c.send(http.MethodPost, endpoint, body, nil, record)
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusCreated {
		return nil, fmt.Errorf("the POST to %s was answered %d %s", endpoint, resp.Status, capture.Truncate(resp.Body))
	}
	return c.returned(resp)
}

// returned reads the resource of a response and requires that its location
// is on the service provider.
func (c *client) returned(resp *capture.Response) (*resource, error) {
	body, err := resp.JSON()
	if err != nil {
		return nil, err
	}
	r := &resource{body: body, response: resp}
	r.id, _ = body["id"].(string)
	r.location = text(body, "meta", "location")
	if r.id == "" || !strings.HasPrefix(r.location, c.root+"/") {
		return nil, fmt.Errorf("the resource has id %q and meta.location %q", r.id, r.location)
	}
	return r, nil
}

// retrieve sends a GET and requires the 200 that carries the resource.
func (c *client) retrieve(target string, record bool) (*resource, error) {
	resp, err := c.send(http.MethodGet, target, nil, nil, record)
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, fmt.Errorf("the GET of %s was answered %d %s", target, resp.Status, capture.Truncate(resp.Body))
	}
	return c.returned(resp)
}

// patch sends a PATCH request with the operations named, written as the JSON
// array of the "Operations" attribute.
func (c *client) patch(target, operations string, record bool) (*capture.Response, error) {
	return c.send(http.MethodPatch, target, `{"schemas":["`+patchSchema+`"],"Operations":`+operations+`}`, nil, record)
}

// listing is a query response (RFC 7644 Section 3.4.2).
type listing struct {
	body      map[string]any
	total     int
	resources []map[string]any
}

// listed reads a query response and requires that it is a ListResponse.
func listed(resp *capture.Response) (*listing, error) {
	body, err := resp.JSON()
	if err != nil {
		return nil, err
	}
	schemas, _ := body["schemas"].([]any)
	total, isNumber := body["totalResults"].(float64)
	if resp.Status != http.StatusOK || len(schemas) != 1 || schemas[0] != listSchema || !isNumber {
		return nil, fmt.Errorf("the query was answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
	l := &listing{body: body, total: int(total)}
	resources, _ := body["Resources"].([]any)
	for _, raw := range resources {
		if resource, ok := raw.(map[string]any); ok {
			l.resources = append(l.resources, resource)
		}
	}
	return l, nil
}

// query sends a GET with a filter to a resource type endpoint, or to the
// Base URI when endpoint is "/", with more query parameters in extra.
func (c *client) query(endpoint, filter, extra string, record bool) (*listing, error) {
	resp, err := c.send(http.MethodGet, endpoint+"?filter="+url.QueryEscape(filter)+extra, nil, nil, record)
	if err != nil {
		return nil, err
	}
	return listed(resp)
}

// names returns the value of one attribute of each resource of a listing.
func (l *listing) names(attribute string) []string {
	names := make([]string, 0, len(l.resources))
	for _, resource := range l.resources {
		name, _ := resource[attribute].(string)
		names = append(names, name)
	}
	return names
}

// bulk sends a bulk request with the operations named and returns the
// operations of the response. A resource an operation created is deleted
// when the client closes.
func (c *client) bulk(operations []map[string]any, record bool) (*capture.Response, []map[string]any, error) {
	resp, err := c.send(http.MethodPost, "/Bulk", map[string]any{"schemas": []string{bulkSchema}, "Operations": operations}, nil, record)
	if err != nil {
		return nil, nil, err
	}
	var document struct {
		Operations []map[string]any `json:"Operations"`
	}
	if resp.Status == http.StatusOK {
		if err := json.Unmarshal(resp.Body, &document); err != nil {
			return nil, nil, fmt.Errorf("the bulk response is not a JSON object: %s", capture.Truncate(resp.Body))
		}
	}
	for _, operation := range document.Operations {
		if operation["method"] == http.MethodPost && operation["status"] == "201" {
			location, _ := operation["location"].(string)
			c.remember(location)
		}
	}
	return resp, document.Operations, nil
}

// text returns the string at a path of nested JSON objects, "" when there is
// none.
func text(object map[string]any, path ...string) string {
	for i, name := range path {
		if i == len(path)-1 {
			value, _ := object[name].(string)
			return value
		}
		object, _ = object[name].(map[string]any)
	}
	return ""
}

// values returns the objects of a multi-valued attribute.
func values(object map[string]any, name string) []map[string]any {
	raw, _ := object[name].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, value := range raw {
		if element, ok := value.(map[string]any); ok {
			out = append(out, element)
		}
	}
	return out
}

// want returns an error that names what the exchange should have shown.
func want(ok bool, format string, args ...any) error {
	if ok {
		return nil
	}
	return fmt.Errorf(format, args...)
}

// refusal requires that a response is the SCIM error named: the status
// code, the same status in the body (RFC 7644 Section 3.12) and, when
// scimType is not empty, that error code.
func refusal(resp *capture.Response, status int, scimType string) (outcome, error) {
	body, err := resp.JSON()
	if err != nil {
		return "", err
	}
	if resp.Status != status || body["status"] != strconv.Itoa(status) || (scimType != "" && body["scimType"] != scimType) {
		return "", fmt.Errorf("the request was answered %d %s, want %d %s", resp.Status, capture.Truncate(resp.Body), status, scimType)
	}
	return rejected, nil
}

// asClient is a scenario the conformance client runs as a provisioning
// client whose access token grants the scopes named.
func asClient(name, description string, expected outcome, scope string, run func(c *client) (outcome, error)) *capture.Scenario {
	return &capture.Scenario{
		Name:        name,
		Description: description,
		Actor:       conformance.ActorConformanceClient,
		Expected:    expected,
		Run: func(ctx context.Context, env *capture.Env) (outcome, error) {
			c, err := open(ctx, env, scope)
			if err != nil {
				return "", err
			}
			defer c.close()
			return run(c)
		},
	}
}

// shows is a passing scenario: run returns nil when the exchange shows what
// the requirement says.
func shows(name, what, note string, run func(c *client) error) *capture.Scenario {
	return asClient(name, actsAsClient+" "+what+note, accepted, bothScopes, func(c *client) (outcome, error) {
		if err := run(c); err != nil {
			return "", err
		}
		return accepted, nil
	})
}

// refuses is a failing scenario: run returns the response that must be the
// SCIM error named.
func refuses(name, what, note string, status int, scimType string, run func(c *client) (*capture.Response, error)) *capture.Scenario {
	return asClient(name, actsAsClient+" "+what+note, rejected, bothScopes, func(c *client) (outcome, error) {
		resp, err := run(c)
		if err != nil {
			return "", err
		}
		return refusal(resp, status, scimType)
	})
}

// created is a passing scenario whose one recorded exchange creates a User
// with the members named; check inspects the User the service provider
// returned.
func created(name, what string, members map[string]any, check func(c *client, user *resource) error) *capture.Scenario {
	return shows(name, "It creates a User with POST. "+what, deleteNote, func(c *client) error {
		user, err := c.create("/Users", c.user(members), true)
		if err != nil {
			return err
		}
		return check(c, user)
	})
}

// notCreated is a failing scenario whose one recorded exchange is a POST the
// service provider refuses. body is the request body, written as JSON; the
// text USERNAME in it stands for a userName of the client's own.
func notCreated(name, what, endpoint, body string, status int, scimType string) *capture.Scenario {
	return refuses(name, what, tokenNote, status, scimType, func(c *client) (*capture.Response, error) {
		return c.do(http.MethodPost, endpoint, strings.ReplaceAll(body, "USERNAME", c.userName("")))
	})
}

// onUser is a passing scenario about a User the client created beforehand,
// in a request that is not recorded, with the members named.
func onUser(name, what string, members map[string]any, run func(c *client, user *resource) error) *capture.Scenario {
	return shows(name, what, setupNote, func(c *client) error {
		user, err := c.create("/Users", c.user(members), false)
		if err != nil {
			return err
		}
		return run(c, user)
	})
}

// userRefuses is a failing scenario about a User the client created
// beforehand, in a request that is not recorded.
func userRefuses(name, what string, members map[string]any, status int, scimType string, run func(c *client, user *resource) (*capture.Response, error)) *capture.Scenario {
	return refuses(name, what, setupNote, status, scimType, func(c *client) (*capture.Response, error) {
		user, err := c.create("/Users", c.user(members), false)
		if err != nil {
			return nil, err
		}
		return run(c, user)
	})
}

// patched is a passing scenario: the client sends a PATCH with the
// operations named to a User it created beforehand, and check inspects the
// User of the 200 response.
func patched(name, what string, members map[string]any, operations string, check func(user map[string]any) error) *capture.Scenario {
	return onUser(name, what, members, func(c *client, user *resource) error {
		resp, err := c.patch(user.location, operations, true)
		if err != nil {
			return err
		}
		if resp.Status != http.StatusOK {
			return fmt.Errorf("the PATCH was answered %d %s", resp.Status, capture.Truncate(resp.Body))
		}
		body, err := resp.JSON()
		if err != nil {
			return err
		}
		return check(body)
	})
}

// patchRefused is a failing scenario: the PATCH with the operations named is
// refused with the SCIM error named.
func patchRefused(name, what string, members map[string]any, operations string, status int, scimType string) *capture.Scenario {
	return userRefuses(name, what, members, status, scimType, func(c *client, user *resource) (*capture.Response, error) {
		return c.patch(user.location, operations, true)
	})
}

// discovered is a passing scenario whose one recorded exchange is a GET of a
// discovery endpoint; check inspects the response.
func discovered(name, what, path string, check func(c *client, body map[string]any) error) *capture.Scenario {
	return shows(name, "It sends a GET to "+path+". "+what, tokenNote, func(c *client) error {
		resp, err := c.do(http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		body, err := resp.JSON()
		if err != nil {
			return err
		}
		if resp.Status != http.StatusOK {
			return fmt.Errorf("%s was answered %d %s", path, resp.Status, capture.Truncate(resp.Body))
		}
		return check(c, body)
	})
}

// queried is a passing scenario: the client creates the Users named
// beforehand, each with a userName of its own formed from the key, and
// records one query; check inspects the response.
func queried(name, what string, users map[string]map[string]any, target func(c *client) string, check func(c *client, l *listing) error) *capture.Scenario {
	return shows(name, what, setupNote, func(c *client) error {
		if err := c.createUsers(users); err != nil {
			return err
		}
		resp, err := c.do(http.MethodGet, target(c), nil)
		if err != nil {
			return err
		}
		l, err := listed(resp)
		if err != nil {
			return err
		}
		return check(c, l)
	})
}

// queryRefused is a failing scenario whose one recorded exchange is a query
// the service provider refuses.
func queryRefused(name, what string, target func(c *client) string, status int, scimType string) *capture.Scenario {
	return refuses(name, what, tokenNote, status, scimType, func(c *client) (*capture.Response, error) {
		return c.do(http.MethodGet, target(c), nil)
	})
}

// createUsers creates a User for each key, in requests that are not
// recorded. The key is the part of the userName that tells the Users of one
// client apart.
func (c *client) createUsers(users map[string]map[string]any) error {
	for part, members := range users {
		body := c.user(members)
		body["userName"] = c.userName(part)
		if _, err := c.create("/Users", body, false); err != nil {
			return err
		}
	}
	return nil
}

// users is a query of the client's own Users with a filter added and more
// query parameters in extra.
func users(filter, extra string) func(c *client) string {
	return func(c *client) string {
		expression := c.mine()
		if filter != "" {
			expression += " and " + filter
		}
		return "/Users?filter=" + url.QueryEscape(expression) + extra
	}
}

// madeUpPassword is the value the capture sends where a request carries a
// password. It is drawn when the capture starts, so it is no credential of
// any system, and the service provider does not keep it.
var madeUpPassword = rand.Text()

// certificate returns a certificate made for the capture, DER encoded and
// then base64 encoded as RFC 7643 Section 4.1.2 asks of an x509Certificates
// value. It is self-signed, names no party and is valid for an hour.
func certificate() (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "ProtocolSoup conformance capture"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// decodeBase64 and encodeBase64 are the base64 of RFC 4648 Section 4.
func decodeBase64(encoded string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(encoded)
}

func encodeBase64(raw []byte) string {
	return base64.StdEncoding.EncodeToString(raw)
}

// withScope obtains a second access token, for the same seeded client, that
// grants the scopes named. The two clients share their names, so one can
// work on what the other created. The caller closes it.
func (c *client) withScope(scope string) (*client, error) {
	other, err := open(c.ctx, c.env, scope)
	if err != nil {
		return nil, err
	}
	other.tag = c.tag
	return other, nil
}

// withoutToken is a scenario in which the conformance client holds no
// access token.
func withoutToken(name, description string, expected outcome, run func(c *client) (outcome, error)) *capture.Scenario {
	return &capture.Scenario{
		Name:        name,
		Description: description,
		Actor:       conformance.ActorConformanceClient,
		Expected:    expected,
		Run: func(ctx context.Context, env *capture.Env) (outcome, error) {
			return run(&client{ctx: ctx, env: env, root: env.BaseURL + "/scim/v2"})
		},
	}
}
