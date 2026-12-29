package scim

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

func init() {
	registerAuthorization()
	registerCreation()
	registerQueries()
	registerModification()
	registerBulk()
	registerProtocolDetails()
	registerDiscoveryEndpoints()
}

// Why a kind of exchange cannot be captured for a requirement of RFC 7644.
const (
	challengeOnly = "The header is sent with the 401 that challenges a request, so every exchange that shows it is a refusal. The failing exchange is that response."
	comparison    = "The requirement says how the service provider compares two values. The exchange that shows it is the refusal of a userName it finds equal to one in use."
)

// scoped is a scenario whose recorded requests carry an access token that
// grants only the scope named. The owner's token grants both scopes; it
// creates and deletes what the scenario works on, in requests that are not
// recorded.
func scoped(name, description string, expected outcome, scope string, run func(owner, limited *client) (outcome, error)) *capture.Scenario {
	return asClient(name, description, expected, bothScopes, func(owner *client) (outcome, error) {
		limited, err := owner.withScope(scope)
		if err != nil {
			return "", err
		}
		defer func() {
			// What the limited client created is the owner's to delete.
			owner.made = append(owner.made, limited.made...)
			limited.made = nil
			limited.close()
		}()
		return run(owner, limited)
	})
}

const (
	readOnlyClient  = "The conformance client acts as a provisioning client. Its access token for the seeded SCIM client grants scim.read and not scim.write."
	writeOnlyClient = "The conformance client acts as a provisioning client. Its access token for the seeded SCIM client grants scim.write and not scim.read."
	scopedNote      = " The token requests, and the requests that create and delete the User with a second token, are not recorded. Both access tokens are revoked afterwards."
)

// forbidden requires the 403 that says the token lacks the scope named.
func forbidden(resp *capture.Response, scope string) (outcome, error) {
	challenge := resp.Header.Get("WWW-Authenticate")
	if resp.Status != http.StatusForbidden || !strings.Contains(challenge, `error="insufficient_scope"`) || !strings.Contains(challenge, `scope="`+scope+`"`) {
		return "", fmt.Errorf("the request was answered %d with WWW-Authenticate %q: %s", resp.Status, challenge, capture.Truncate(resp.Body))
	}
	return rejected, nil
}

// limitedTo is a failing scenario: the limited client sends one request
// about a User the owner created, and the service provider answers 403.
func limitedTo(name, holder, what, scope, needs string, send func(limited *client, user *resource) (*capture.Response, error)) *capture.Scenario {
	return scoped(name, holder+" "+what+scopedNote, rejected, scope, func(owner, limited *client) (outcome, error) {
		user, err := owner.create("/Users", owner.user(nil), false)
		if err != nil {
			return "", err
		}
		resp, err := send(limited, user)
		if err != nil {
			return "", err
		}
		return forbidden(resp, needs)
	})
}

// allowedTo is a passing scenario: the limited client sends one request
// about a User the owner created, and the service provider answers with the
// status named.
func allowedTo(name, holder, what, scope string, status int, send func(limited *client, user *resource) (*capture.Response, error)) *capture.Scenario {
	return scoped(name, holder+" "+what+scopedNote, accepted, scope, func(owner, limited *client) (outcome, error) {
		user, err := owner.create("/Users", owner.user(nil), false)
		if err != nil {
			return "", err
		}
		resp, err := send(limited, user)
		if err != nil {
			return "", err
		}
		if resp.Status != status {
			return "", fmt.Errorf("the request was answered %d %s", resp.Status, capture.Truncate(resp.Body))
		}
		return accepted, nil
	})
}

// registerAuthorization registers RFC 7644 Sections 2 and 7: authentication
// and authorization.
func registerAuthorization() {
	capture.Register("SCIMP-001", failingOnly(challengeOnly,
		withoutToken("request-without-credentials",
			"The conformance client sends a GET to /scim/v2/Users with no Authorization header. The service provider answers 401, and the WWW-Authenticate header of the response names the Bearer scheme.",
			rejected, func(c *client) (outcome, error) {
				resp, err := c.do(http.MethodGet, "/Users", nil)
				if err != nil {
					return "", err
				}
				if resp.Status != http.StatusUnauthorized || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Bearer ") {
					return "", fmt.Errorf("the request was answered %d with WWW-Authenticate %q", resp.Status, resp.Header.Get("WWW-Authenticate"))
				}
				return rejected, nil
			})))

	retrieveUser := func(limited *client, user *resource) (*capture.Response, error) {
		return limited.do(http.MethodGet, user.location, nil)
	}
	capture.Register("SCIMP-002", entry(
		created("client-allowed-to-create", `Its token grants scim.read and scim.write, the scopes the seeded client is registered for. The service provider answers 201.`, nil,
			func(*client, *resource) error { return nil }),
		scoped("create-without-the-write-scope", readOnlyClient+" It sends a POST to /Users. The service provider answers 403, and the WWW-Authenticate header names the scope the request needs."+
			" The token request is not recorded. The access token is revoked afterwards.", rejected, readScope,
			func(_, limited *client) (outcome, error) {
				resp, err := limited.do(http.MethodPost, "/Users", limited.user(nil))
				if err != nil {
					return "", err
				}
				return forbidden(resp, writeScope)
			})))

	capture.Register("SCIMP-003", entry(
		allowedTo("retrieval-with-the-read-scope", readOnlyClient, "It retrieves a User with GET, an action its token allows on the resource. The service provider answers 200.", readScope, http.StatusOK, retrieveUser),
		limitedTo("deletion-with-the-read-scope", readOnlyClient, "It sends a DELETE for a User, an action its token does not allow on the resource. The service provider answers 403.", readScope, writeScope,
			func(limited *client, user *resource) (*capture.Response, error) {
				return limited.do(http.MethodDelete, user.location, nil)
			})))

	capture.Register("SCIMP-004", entry(
		allowedTo("write-scope-replaces", writeOnlyClient, "It replaces a User with PUT, which needs scim.write. The service provider answers 200.", writeScope, http.StatusOK,
			func(limited *client, user *resource) (*capture.Response, error) {
				return limited.do(http.MethodPut, user.location, limited.user(map[string]any{"displayName": "Conformance Capture"}))
			}),
		limitedTo("write-scope-does-not-retrieve", writeOnlyClient, "It sends a GET for a User, which needs scim.read. The service provider answers 403, and the WWW-Authenticate header names scim.read.", writeScope, readScope, retrieveUser)))

	capture.Register("SCIMP-115", neither(outboundClient("requires that a target URI with a userinfo component is refused before any request is sent to it.")))

	capture.Register("SCIMP-116", passingOnly(
		shows("token-with-an-expiry", `It retrieves a User it created. The access token in the Authorization header is a JWT whose exp claim gives the time its lifetime ends, which the service provider checked before it answered 200.`, setupNote,
			func(c *client) error {
				user, err := c.create("/Users", c.user(nil), false)
				if err != nil {
					return err
				}
				if _, err := c.retrieve(user.location, true); err != nil {
					return err
				}
				_, claims, err := capture.JWTParts(c.token)
				if err != nil {
					return err
				}
				expiry, _ := claims["exp"].(float64)
				return want(time.Unix(int64(expiry), 0).After(time.Now()), "the access token's exp is %v", claims["exp"])
			}),
		"A token past its lifetime cannot be had for a capture without waiting the lifetime out. The self-test presents an access token whose exp has passed and requires the 401 with the error invalid_token."))

	capture.Register("SCIMP-118", entry(
		allowedTo("retrieval-with-read-access", readOnlyClient, "It retrieves a User with GET. The service provider answers 200.", readScope, http.StatusOK, retrieveUser),
		limitedTo("client-not-given-write-access", readOnlyClient, "It sends a PATCH that would change a User. The service provider answers 403.", readScope, writeScope,
			func(limited *client, user *resource) (*capture.Response, error) {
				return limited.patch(user.location, `[{"op":"replace","path":"title","value":"Changed"}]`, true)
			})))
}

// unknownUser is the URI of a User that does not exist.
func (c *client) unknownUser() string {
	return "/Users/conformance-capture-" + c.tag
}

// notFound is a failing scenario whose one recorded exchange is a GET of a
// User that does not exist; check inspects the 404 response.
func notFound(name, what string, check func(resp *capture.Response, body map[string]any) error) *capture.Scenario {
	return refuses(name, "It sends a GET for a User that does not exist. "+what, tokenNote, http.StatusNotFound, "", func(c *client) (*capture.Response, error) {
		resp, err := c.do(http.MethodGet, c.unknownUser(), nil)
		if err != nil {
			return nil, err
		}
		body, err := resp.JSON()
		if err != nil {
			return nil, err
		}
		return resp, check(resp, body)
	})
}

// duplicateUser is a failing scenario: the client sends a POST with the
// userName of a User it created beforehand, as spell writes it, and the
// service provider answers 409 with the scimType uniqueness.
func duplicateUser(name, what string, spell func(userName string) string) *capture.Scenario {
	return userRefuses(name, what, nil, http.StatusConflict, "uniqueness", func(c *client, _ *resource) (*capture.Response, error) {
		return c.do(http.MethodPost, "/Users", map[string]any{"schemas": []string{userSchema}, "userName": spell(c.userName(""))})
	})
}

// registerCreation registers RFC 7644 Sections 3.1 to 3.3: messages and
// resource creation.
func registerCreation() {
	capture.Register("SCIMP-006", passingOnly(
		created("response-shows-the-provider-state", `The body carries an id the client chose and an email with an upper-case domain. The User the service provider returns is the resource as it holds it: an id it issued, the domain in lower case, and a meta.`,
			map[string]any{"id": "chosen-by-the-client", "emails": []map[string]any{{"value": "Conformance.Capture@EXAMPLE.COM", "type": "work"}}},
			func(_ *client, user *resource) error {
				return want(user.id != "chosen-by-the-client" && oneValue(user.body, "emails") == "Conformance.Capture@example.com", "the User is %s", capture.Truncate(user.response.Body))
			}),
		providerReturns))

	capture.Register("SCIMP-007", failingOnly(errorResponse,
		notFound("status-in-code-and-body", `The service provider answers with the status code 404, and the "status" of the error in the body is "404" too.`,
			func(*capture.Response, map[string]any) error { return nil })))

	capture.Register("SCIMP-008", passingOnly(
		created("read-only-attributes-ignored", `The body carries an id, a meta.created and a groups value, all readOnly. The service provider answers 201, and the User it returns has an id and a creation time of its own and no groups.`,
			map[string]any{"id": "chosen-by-the-client", "meta": map[string]any{"created": "2001-01-01T00:00:00Z"}, "groups": []map[string]any{{"value": "chosen-by-the-client"}}},
			func(_ *client, user *resource) error {
				_, hasGroups := user.body["groups"]
				return want(user.id != "chosen-by-the-client" && text(user.body, "meta", "created") != "2001-01-01T00:00:00Z" && !hasGroups, "the User is %s", capture.Truncate(user.response.Body))
			}),
		noRefusal))

	capture.Register("SCIMP-009", passingOnly(
		created("created-with-201", `The service provider answers with the status code 201 (Created).`, nil,
			func(_ *client, user *resource) error {
				return want(user.response.Status == http.StatusCreated, "the status is %d", user.response.Status)
			}),
		providerReturns))

	capture.Register("SCIMP-010", passingOnly(
		created("created-resource-in-the-body", `The body of the 201 response is the User as the service provider holds it, with the userName the client sent.`, nil,
			func(c *client, user *resource) error {
				return want(user.body["userName"] == c.userName("") && hasSchemas(user.body, userSchema), "the User is %s", capture.Truncate(user.response.Body))
			}),
		providerReturns))

	capture.Register("SCIMP-011", passingOnly(
		created("location-header-and-meta-location", `The Location header of the 201 response and the meta.location of the User in its body are the same URI.`, nil,
			func(_ *client, user *resource) error {
				header := user.response.Header.Get("Location")
				return want(header != "" && header == user.location, "Location = %q, meta.location = %q", header, user.location)
			}),
		providerReturns))

	capture.Register("SCIMP-012", failingOnly(errorResponse,
		duplicateUser("conflicting-create", `It sends a POST to /Users with the userName of a User it created beforehand. The service provider answers 409 with the scimType uniqueness.`,
			func(userName string) string { return userName })))

	capture.Register("SCIMP-013", passingOnly(
		shows("resource-type-from-the-endpoint", `It creates a User with a POST to /Users and a Group with a POST to /Groups. The meta.resourceType of the first is User and of the second Group.`, deleteNote,
			func(c *client) error {
				user, err := c.create("/Users", c.user(nil), true)
				if err != nil {
					return err
				}
				group, err := c.create("/Groups", c.group(nil), true)
				if err != nil {
					return err
				}
				return want(text(user.body, "meta", "resourceType") == "User" && text(group.body, "meta", "resourceType") == "Group",
					"meta.resourceType = %q and %q", text(user.body, "meta", "resourceType"), text(group.body, "meta", "resourceType"))
			}),
		providerReturns))
}

// oneUser is the one User a query scenario creates beforehand.
var oneUser = map[string]map[string]any{"": nil}

// twoUsers are two Users, ".a" and ".b", with the titles named.
func twoUsers(a, b string) map[string]map[string]any {
	return map[string]map[string]any{".a": {"title": a}, ".b": {"title": b}}
}

// total requires the totalResults of a listing.
func total(n int) func(*client, *listing) error {
	return func(_ *client, l *listing) error {
		return want(l.total == n, "totalResults = %d, want %d: %v", l.total, n, l.body)
	}
}

// search is a passing scenario: the client creates a User beforehand and
// records a POST query; check inspects the response.
func search(name, what, endpoint string, check func(c *client, l *listing) error) *capture.Scenario {
	return onUser(name, what, nil, func(c *client, _ *resource) error {
		resp, err := c.do(http.MethodPost, endpoint, map[string]any{"schemas": []string{searchSchema}, "filter": c.mine()})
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

// searchRefused is a failing scenario whose one recorded exchange is a POST
// query the service provider refuses. body is the request body, written as
// JSON.
func searchRefused(name, what, body, scimType string) *capture.Scenario {
	return refuses(name, what, tokenNote, http.StatusBadRequest, scimType, func(c *client) (*capture.Response, error) {
		return c.do(http.MethodPost, "/Users/.search", body)
	})
}

// registerQueries registers RFC 7644 Section 3.4: retrieval and queries.
func registerQueries() {
	capture.Register("SCIMP-014", passingOnly(
		queried("unrecognized-parameters-ignored", `It queries for the User it created, with two query parameters the service provider does not define, cursor and apiVersion. The service provider answers 200 with the User.`,
			oneUser, users("", "&cursor=abc&apiVersion=3"), total(1)),
		noRefusal))

	capture.Register("SCIMP-015", passingOnly(
		queried("list-response-uri", `It queries for the User it created. The "schemas" of the response holds the ListResponse URI and nothing else.`, oneUser, users("", ""), total(1)),
		providerReturns))

	capture.Register("SCIMP-016", passingOnly(
		queried("total-results", `It queries for the Users it created, two of them, and asks for one a page. The response carries totalResults, which counts both.`, twoUsers("alpha", "bravo"), users("", "&count=1"), total(2)),
		providerReturns))

	capture.Register("SCIMP-017", passingOnly(
		queried("resources-of-the-response", `It queries for the User it created. totalResults is 1, and the response carries Resources with that User.`, oneUser, users("", ""),
			func(c *client, l *listing) error {
				return want(l.total == 1 && len(l.resources) == 1 && l.resources[0]["userName"] == c.userName(""), "the response is %v", l.body)
			}),
		providerReturns))

	capture.Register("SCIMP-018", passingOnly(
		queried("page-position", `It queries for the Users it created, two of them, and asks for the second with startIndex=2 and count=1. The response is a part of the results, and it carries startIndex 2 and itemsPerPage 1.`,
			twoUsers("alpha", "bravo"), users("", "&startIndex=2&count=1"),
			func(_ *client, l *listing) error {
				return want(l.total == 2 && len(l.resources) == 1 && l.body["startIndex"] == float64(2) && l.body["itemsPerPage"] == float64(1), "the response is %v", l.body)
			}),
		providerReturns))

	capture.Register("SCIMP-019", passingOnly(
		shows("no-matches", `It queries for a userName no User has. The service provider answers 200 with totalResults 0.`, tokenNote,
			func(c *client) error {
				l, err := c.query("/Users", `userName eq "`+c.userName(".nobody")+`"`, "", true)
				if err != nil {
					return err
				}
				return want(l.total == 0 && len(l.resources) == 0, "the response is %v", l.body)
			}),
		providerReturns))

	// both creates a User and a Group, neither recorded.
	both := func(c *client) error {
		if _, err := c.create("/Users", c.user(nil), false); err != nil {
			return err
		}
		_, err := c.create("/Groups", c.group(nil), false)
		return err
	}
	capture.Register("SCIMP-020", passingOnly(
		shows("query-at-the-base-uri", `It created a User and a Group. It sends a query to the Base URI whose filter names the User's userName or the Group's displayName. The response holds both resources.`, setupNote,
			func(c *client) error {
				if err := both(c); err != nil {
					return err
				}
				l, err := c.query("/", `userName eq "`+c.userName("")+`" or displayName eq "`+c.groupName()+`"`, "", true)
				if err != nil {
					return err
				}
				return want(l.total == 2 && len(l.resources) == 2, "the response is %v", l.body)
			}),
		providerReturns))

	capture.Register("SCIMP-021", passingOnly(
		shows("attribute-of-another-resource-type", `It created a Group. It sends two queries to the Base URI for the Group's displayName: one adds "and not (userName pr)" and returns the Group, the other adds "and userName pr" and returns nothing. userName is no attribute of a Group, so it has no value there.`, setupNote,
			func(c *client) error {
				if _, err := c.create("/Groups", c.group(nil), false); err != nil {
					return err
				}
				without, err := c.query("/", `displayName eq "`+c.groupName()+`" and not (userName pr)`, "", true)
				if err != nil {
					return err
				}
				with, err := c.query("/", `displayName eq "`+c.groupName()+`" and userName pr`, "", true)
				if err != nil {
					return err
				}
				return want(without.total == 1 && with.total == 0, "the queries returned %d and %d, want 1 and 0", without.total, with.total)
			}),
		noRefusal))

	capture.Register("SCIMP-022", passingOnly(
		queried("only-matching-resources", `It created two Users, one with the title alpha and one with the title bravo. It queries for the title bravo, and the response holds that User only.`,
			twoUsers("alpha", "bravo"), users(`title eq "bravo"`, ""),
			func(c *client, l *listing) error {
				return want(l.total == 1 && len(l.resources) == 1 && l.resources[0]["userName"] == c.userName(".b"), "the response is %v", l.body)
			}),
		providerReturns))

	capture.Register("SCIMP-023", entry(
		queried("one-expression", `It queries with a filter of one expression, an attribute name, an operator and a value: the userName of the User it created. The service provider answers 200 with the User.`, oneUser,
			func(c *client) string { return "/Users?filter=" + url.QueryEscape(`userName eq "`+c.userName("")+`"`) }, total(1)),
		queryRefused("expression-without-an-operator", `It sends a query whose filter is an attribute name and nothing else. The service provider answers 400 with the scimType invalidFilter.`,
			func(*client) string { return "/Users?filter=userName" }, http.StatusBadRequest, "invalidFilter")))

	capture.Register("SCIMP-024", failingOnly(errorResponse,
		queryRefused("greater-than-on-a-boolean", `It sends a query whose filter applies "gt" to active, a Boolean attribute. The service provider answers 400 with the scimType invalidFilter.`,
			func(*client) string { return "/Users?filter=" + url.QueryEscape(`active gt true`) }, http.StatusBadRequest, "invalidFilter"),
		queryRefused("greater-than-on-a-binary-in-brackets", `It sends a query whose filter applies "gt" to the value of x509Certificates, a Binary attribute, inside square brackets. No User it can see has a certificate. The service provider answers 400 with the scimType invalidFilter all the same.`,
			func(*client) string { return "/Users?filter=" + url.QueryEscape(`x509Certificates[value gt "a"]`) }, http.StatusBadRequest, "invalidFilter")))

	workAndHome := map[string]map[string]any{"": {"emails": []map[string]any{
		{"value": "work.capture@example.com", "type": "work"},
		{"value": "home.capture@example.com", "type": "home"},
	}}}
	capture.Register("SCIMP-025", passingOnly(
		shows("conditions-on-one-value", `It created a User with a work email and a home email. It queries for an email that has the type work and the home address, and the query returns nothing: no one value has both. It then queries for the type work and the work address, and the query returns the User.`, setupNote,
			func(c *client) error {
				if err := c.createUsers(workAndHome); err != nil {
					return err
				}
				crossed, err := c.query("/Users", c.mine()+` and emails[type eq "work" and value eq "home.capture@example.com"]`, "", true)
				if err != nil {
					return err
				}
				same, err := c.query("/Users", c.mine()+` and emails[type eq "work" and value eq "work.capture@example.com"]`, "", true)
				if err != nil {
					return err
				}
				return want(crossed.total == 0 && same.total == 1, "the queries returned %d and %d, want 0 and 1", crossed.total, same.total)
			}),
		noRefusal))

	capture.Register("SCIMP-026", entry(
		queried("sub-attributes-in-brackets", `It queries for the User it created with a filter whose square brackets hold an expression on type, a sub-attribute of emails. The service provider answers 200 with the User.`,
			workAndHome, users(`emails[type eq "home"]`, ""), total(1)),
		queryRefused("brackets-on-a-simple-attribute", `It sends a query whose filter puts square brackets after userName, which has no sub-attributes. The service provider answers 400 with the scimType invalidFilter.`,
			func(*client) string { return "/Users?filter=" + url.QueryEscape(`userName[value eq "a"]`) }, http.StatusBadRequest, "invalidFilter"),
		queryRefused("attribute-that-is-no-sub-attribute", `It sends a query whose filter has, in the square brackets after emails, an expression on shoeSize, which is no sub-attribute of emails. The service provider answers 400 with the scimType invalidFilter.`,
			func(*client) string { return "/Users?filter=" + url.QueryEscape(`emails[shoeSize eq "9"]`) }, http.StatusBadRequest, "invalidFilter")))

	capture.Register("SCIMP-027", entry(
		queried("filter-of-the-grammar", `It queries for the User it created with a filter that uses the grammar's grouping, its logical operators and "not": (title pr or userName pr) and not (active eq false). The service provider answers 200 with the User.`,
			oneUser, users(`(title pr or userName pr) and not (active eq false)`, ""), total(1)),
		queryRefused("unbalanced-bracket", `It sends a query whose filter opens a round bracket and does not close it. The service provider answers 400 with the scimType invalidFilter.`,
			func(*client) string { return "/Users?filter=" + url.QueryEscape(`(userName eq "a"`) }, http.StatusBadRequest, "invalidFilter"),
		queryRefused("no-space-before-the-value", `It sends a query whose filter has no space between the operator and the value: userName eq"a". The grammar puts a space there. The service provider answers 400 with the scimType invalidFilter.`,
			func(*client) string { return "/Users?filter=" + url.QueryEscape(`userName eq"a"`) }, http.StatusBadRequest, "invalidFilter")))

	capture.Register("SCIMP-028", passingOnly(
		queried("and-before-or", `It created a User with no title. Its filter is the User's userName, or another userName and "title pr". With "and" taken before "or" the first alternative alone matches, and the service provider returns the User.`, oneUser,
			func(c *client) string {
				return "/Users?filter=" + url.QueryEscape(`userName eq "`+c.userName("")+`" or userName eq "`+c.userName(".nobody")+`" and title pr`)
			}, total(1)),
		noRefusal))

	named := map[string]map[string]any{"": {"name": map[string]any{"givenName": "Conformance", "familyName": "Capture"}}}
	capture.Register("SCIMP-029", entry(
		queried("sub-attribute-of-a-complex-attribute", `It queries for the User it created by name.familyName, a sub-attribute of the complex attribute name. The service provider answers 200 with the User.`,
			named, users(`name.familyName eq "Capture"`, ""), total(1)),
		queryRefused("complex-attribute-compared", `It sends a query whose filter compares the complex attribute name with a string and names no sub-attribute. The service provider answers 400 with the scimType invalidFilter.`,
			func(*client) string { return "/Users?filter=" + url.QueryEscape(`name eq "Capture"`) }, http.StatusBadRequest, "invalidFilter")))

	capture.Register("SCIMP-030", failingOnly(errorResponse,
		refuses("unrecognized-operator", `It sends a query whose filter uses "regex", which is no filter operator. The service provider answers 400 with the scimType invalidFilter and a detail that says what it did not accept.`, tokenNote,
			http.StatusBadRequest, "invalidFilter", func(c *client) (*capture.Response, error) {
				resp, err := c.do(http.MethodGet, "/Users?filter="+url.QueryEscape(`userName regex "a.*"`), nil)
				if err != nil {
					return nil, err
				}
				body, err := resp.JSON()
				if err != nil {
					return nil, err
				}
				return resp, want(text(body, "detail") != "", "the error has no detail: %s", capture.Truncate(resp.Body))
			})))

	capture.Register("SCIMP-031", passingOnly(caseSensitivity("comparison-follows-case-exact"), noRefusal))

	order := func(parts ...string) func(*client, *listing) error {
		return func(c *client, l *listing) error {
			names := l.names("userName")
			ok := len(names) == len(parts)
			for i := range parts {
				ok = ok && names[i] == c.userName(parts[i])
			}
			return want(ok, "the Users came back as %v", names)
		}
	}
	capture.Register("SCIMP-032", passingOnly(
		queried("sorted-by-an-attribute", `It created two Users, the first with the title bravo and the second with the title alpha. It queries for them with sortBy=title, and the response lists the second User before the first.`,
			twoUsers("bravo", "alpha"), users("", "&sortBy=title"), order(".b", ".a")),
		providerReturns))

	capture.Register("SCIMP-033", passingOnly(
		queried("ascending-by-default", `It created two Users. It queries for them with sortBy=userName and no sortOrder, and the response lists them in ascending order of userName.`,
			twoUsers("bravo", "alpha"), users("", "&sortBy=userName"), order(".a", ".b")),
		providerReturns))

	capture.Register("SCIMP-034", passingOnly(
		queried("case-insensitive-sort", `It created two Users with the titles alpha and Bravo. title is case insensitive, and a query with sortBy=title lists alpha before Bravo, where an order by code point would put the upper-case B first.`,
			twoUsers("alpha", "Bravo"), users("", "&sortBy=title"), order(".a", ".b")),
		providerReturns))

	capture.Register("SCIMP-035", passingOnly(
		queried("start-index-below-one", `It queries for the User it created with startIndex=0. The service provider reads the value as 1: the response carries startIndex 1 and the User.`, oneUser, users("", "&startIndex=0"),
			func(_ *client, l *listing) error {
				return want(l.total == 1 && len(l.resources) == 1 && l.body["startIndex"] == float64(1), "the response is %v", l.body)
			}),
		noRefusal))

	capture.Register("SCIMP-036", passingOnly(
		queried("negative-count", `It queries for the User it created with count=-1. The service provider reads the value as 0: the response carries totalResults 1 and no resource.`, oneUser, users("", "&count=-1"),
			func(_ *client, l *listing) error {
				return want(l.total == 1 && len(l.resources) == 0, "the response is %v", l.body)
			}),
		noRefusal))

	capture.Register("SCIMP-037", passingOnly(
		queried("no-more-than-count", `It created two Users and queries for them with count=1. The response holds one resource, with totalResults 2.`, twoUsers("alpha", "bravo"), users("", "&count=1"),
			func(_ *client, l *listing) error {
				return want(l.total == 2 && len(l.resources) == 1, "the response is %v", l.body)
			}),
		noRefusal))

	// partial records a GET of the User with a query string and returns the
	// representation.
	partial := func(c *client, user *resource, query string) (map[string]any, error) {
		resp, err := c.do(http.MethodGet, user.location+query, nil)
		if err != nil {
			return nil, err
		}
		if resp.Status != http.StatusOK {
			return nil, fmt.Errorf("the GET with %s was answered %d %s", query, resp.Status, capture.Truncate(resp.Body))
		}
		return resp.JSON()
	}
	withName := map[string]any{"name": map[string]any{"givenName": "Conformance", "familyName": "Capture"}, "displayName": "Conformance Capture"}
	has := func(body map[string]any, name string) bool { _, ok := body[name]; return ok }

	capture.Register("SCIMP-038", passingOnly(
		onUser("both-parameters-supported", `It retrieves a User it created twice: with attributes=displayName, and the representation has displayName and no name; then with excludedAttributes=displayName, and the representation has name and no displayName.`, withName,
			func(c *client, user *resource) error {
				only, err := partial(c, user, "?attributes=displayName")
				if err != nil {
					return err
				}
				without, err := partial(c, user, "?excludedAttributes=displayName")
				if err != nil {
					return err
				}
				return want(has(only, "displayName") && !has(only, "name") && has(without, "name") && !has(without, "displayName"), "the representations are %v and %v", only, without)
			}),
		noRefusal))

	capture.Register("SCIMP-039", passingOnly(
		onUser("always-returned-attribute-not-excluded", `It retrieves a User it created with excludedAttributes=id,displayName. id is always returned: the representation still has the id, and it has no displayName.`, withName,
			func(c *client, user *resource) error {
				body, err := partial(c, user, "?excludedAttributes=id,displayName")
				if err != nil {
					return err
				}
				return want(body["id"] == user.id && !has(body, "displayName"), "the representation is %v", body)
			}),
		noRefusal))

	capture.Register("SCIMP-040", passingOnly(
		search("post-to-search", `It sends a POST to /Users/.search whose body is a query for the User it created. The service provider treats the POST as a query: it answers 200 with a ListResponse that holds the User, and creates nothing.`, "/Users/.search", total(1)),
		noRefusal))

	capture.Register("SCIMP-041", entry(
		search("search-request-uri", `It sends a POST to /.search at the Base URI whose body names the SearchRequest URI in "schemas" and asks for the User it created. The service provider answers 200 with the User.`, "/.search", total(1)),
		searchRefused("search-with-another-schema", `It sends a POST to /Users/.search whose "schemas" names the core User schema. The service provider answers 400.`,
			`{"schemas":["`+userSchema+`"],"filter":"userName pr"}`, "")))

	capture.Register("SCIMP-042", entry(
		search("search-with-a-valid-filter", `It sends a POST to /Users/.search whose filter is a valid filter expression for the User it created. The service provider answers 200 with the User.`, "/Users/.search", total(1)),
		searchRefused("search-with-an-invalid-filter", `It sends a POST to /Users/.search whose filter uses "regex", which is no filter operator. The service provider answers 400 with the scimType invalidFilter.`,
			`{"schemas":["`+searchSchema+`"],"filter":"userName regex 1"}`, "invalidFilter")))

	capture.Register("SCIMP-099", passingOnly(
		onUser("attributes-asked-for", `It retrieves a User it created with attributes=name.givenName. The representation has the id, which is always returned, and name.givenName, and it has neither name.familyName nor displayName.`, withName,
			func(c *client, user *resource) error {
				body, err := partial(c, user, "?attributes=name.givenName")
				if err != nil {
					return err
				}
				return want(body["id"] == user.id && text(body, "name", "givenName") == "Conformance" && text(body, "name", "familyName") == "" && !has(body, "displayName"), "the representation is %v", body)
			}),
		providerReturns))

	capture.Register("SCIMP-100", passingOnly(
		onUser("minimum-set-with-excluded-attributes", `It retrieves a User it created with excludedAttributes=name. The representation has the id and the rest of the default attributes, and it has no name.`, withName,
			func(c *client, user *resource) error {
				body, err := partial(c, user, "?excludedAttributes=name")
				if err != nil {
					return err
				}
				return want(body["id"] == user.id && has(body, "displayName") && has(body, "userName") && !has(body, "name"), "the representation is %v", body)
			}),
		providerReturns))
}

// staleMatch is a failing scenario: the client changes a User it created,
// and then sends a PUT with an If-Match header that carries the version the
// User had before the change.
func staleMatch(name, what string) *capture.Scenario {
	return refuses(name, what, setupNote, http.StatusPreconditionFailed, "", func(c *client) (*capture.Response, error) {
		user, err := c.create("/Users", c.user(nil), false)
		if err != nil {
			return nil, err
		}
		changed, err := c.patch(user.location, `[{"op":"replace","path":"title","value":"Changed"}]`, false)
		if err != nil {
			return nil, err
		}
		if changed.Status != http.StatusOK {
			return nil, fmt.Errorf("the PATCH that changes the User was answered %d %s", changed.Status, capture.Truncate(changed.Body))
		}
		return c.send(http.MethodPut, user.location, c.user(map[string]any{"displayName": "Conformance Capture"}), map[string]string{"If-Match": text(user.body, "meta", "version")}, true)
	})
}

// addTwice is a passing scenario: the client adds to a Group a member the
// Group already has, and the Group's meta is as it was.
func addTwice(name, what, unchanged string) *capture.Scenario {
	return shows(name, what, setupNote, func(c *client) error {
		user, group, err := c.groupOfUser()
		if err != nil {
			return err
		}
		resp, err := c.patch(group.location, `[{"op":"add","path":"members","value":[{"value":"`+user.id+`"}]}]`, true)
		if err != nil {
			return err
		}
		body, err := resp.JSON()
		if err != nil {
			return err
		}
		return want(resp.Status == http.StatusOK && len(values(body, "members")) == 1 && text(body, "meta", unchanged) == text(group.body, "meta", unchanged),
			"the PATCH was answered %d %s; meta.%s was %q", resp.Status, capture.Truncate(resp.Body), unchanged, text(group.body, "meta", unchanged))
	})
}

// registerModification registers RFC 7644 Sections 3.5 and 3.6: PUT, PATCH
// and DELETE.
func registerModification() {
	capture.Register("SCIMP-043", passingOnly(
		onUser("replaced-with-put", `It replaces a User it created with PUT. The service provider answers 200 with the User as replaced.`, nil,
			func(c *client, user *resource) error {
				resp, err := c.do(http.MethodPut, user.location, c.user(map[string]any{"displayName": "Conformance Capture"}))
				if err != nil {
					return err
				}
				body, err := resp.JSON()
				if err != nil {
					return err
				}
				return want(resp.Status == http.StatusOK && body["displayName"] == "Conformance Capture", "the PUT was answered %d %s", resp.Status, capture.Truncate(resp.Body))
			}),
		noRefusal))

	capture.Register("SCIMP-044", passingOnly(
		patched("modified-with-patch", `It sends a PATCH to a User it created that replaces the title. The service provider answers 200 with the User and its new title.`, nil,
			`[{"op":"replace","path":"title","value":"Engineer"}]`,
			func(user map[string]any) error { return want(user["title"] == "Engineer", "title = %v", user["title"]) }),
		noRefusal))

	capture.Register("SCIMP-045", failingOnly(
		"The requirement says what PUT is not used for. The exchange that shows it is the PUT of a resource that does not exist, which the service provider refuses.",
		refuses("put-of-an-unknown-user", `It sends a PUT, with a complete User, to the URI of a User that does not exist. The service provider answers 404 and creates nothing.`, tokenNote,
			http.StatusNotFound, "", func(c *client) (*capture.Response, error) {
				return c.do(http.MethodPut, c.unknownUser(), c.user(nil))
			})))

	capture.Register("SCIMP-046", passingOnly(
		onUser("put-replaces-values", `It created a User with the title Before and a nickName. It sends a PUT whose body gives the title After and no nickName. The User the service provider returns has the title After and no nickName.`,
			map[string]any{"title": "Before", "nickName": "Capture"},
			func(c *client, user *resource) error {
				resp, err := c.do(http.MethodPut, user.location, c.user(map[string]any{"title": "After"}))
				if err != nil {
					return err
				}
				body, err := resp.JSON()
				if err != nil {
					return err
				}
				_, hasNickName := body["nickName"]
				return want(resp.Status == http.StatusOK && body["title"] == "After" && !hasNickName, "the PUT was answered %d %s", resp.Status, capture.Truncate(resp.Body))
			}),
		noRefusal))

	capture.Register("SCIMP-047", passingOnly(replacedWithReadOnly("put-ignores-read-only-values"), noRefusal))

	replaceTitle := func(name, what string) *capture.Scenario {
		return patched(name, what, nil, `[{"op":"replace","path":"title","value":"Engineer"}]`,
			func(user map[string]any) error { return want(user["title"] == "Engineer", "title = %v", user["title"]) })
	}
	// malformed is a failing scenario: the PATCH body, written as JSON, is
	// refused with 400.
	malformed := func(name, what, body, scimType string) *capture.Scenario {
		return userRefuses(name, what, nil, http.StatusBadRequest, scimType, func(c *client, user *resource) (*capture.Response, error) {
			return c.do(http.MethodPatch, user.location, body)
		})
	}
	capture.Register("SCIMP-048", entry(
		replaceTitle("patch-with-the-patchop-uri", `It sends a PATCH to a User it created whose body names the PatchOp URI in "schemas". The service provider answers 200.`),
		malformed("patch-without-schemas", `It sends a PATCH to a User it created whose body has Operations and no "schemas" attribute. The service provider answers 400.`,
			`{"Operations":[{"op":"replace","path":"title","value":"Engineer"}]}`, "")))

	capture.Register("SCIMP-049", entry(
		replaceTitle("patch-with-one-operation", `It sends a PATCH to a User it created whose Operations array holds one operation. The service provider answers 200.`),
		malformed("patch-with-no-operations", `It sends a PATCH to a User it created whose Operations array is empty. The service provider answers 400.`,
			`{"schemas":["`+patchSchema+`"],"Operations":[]}`, "")))

	capture.Register("SCIMP-050", entry(
		replaceTitle("operation-with-a-defined-op", `It sends a PATCH to a User it created whose one operation has the op "replace". The service provider answers 200.`),
		malformed("operation-with-an-undefined-op", `It sends a PATCH to a User it created whose operation has the op "move". The service provider answers 400 with the scimType invalidSyntax.`,
			`{"schemas":["`+patchSchema+`"],"Operations":[{"op":"move","path":"title","value":"Engineer"}]}`, "invalidSyntax"),
		malformed("operation-with-two-op-members", `It sends a PATCH to a User it created whose operation has two op members, "add" and "replace". The service provider answers 400 with the scimType invalidSyntax.`,
			`{"schemas":["`+patchSchema+`"],"Operations":[{"op":"add","op":"replace","path":"title","value":"Engineer"}]}`, "invalidSyntax")))

	titled := map[string]any{"title": "Engineer"}
	removeTitle := func(name, what string) *capture.Scenario {
		return patched(name, what, titled, `[{"op":"remove","path":"title"}]`,
			func(user map[string]any) error {
				_, has := user["title"]
				return want(!has, "title = %v", user["title"])
			})
	}
	capture.Register("SCIMP-051", entry(
		removeTitle("remove-with-a-path", `It sends a PATCH to a User it created with a "remove" operation whose path is title. The service provider answers 200 with a User that has no title.`),
		patchRefused("remove-without-a-path", `It sends a PATCH to a User it created with a "remove" operation that has no path. The service provider answers 400 with the scimType noTarget.`,
			titled, `[{"op":"remove"}]`, http.StatusBadRequest, "noTarget")))

	capture.Register("SCIMP-052", failingOnly(errorResponse,
		patchRefused("operation-against-mutability", `It sends a PATCH to a User it created that replaces the id, a readOnly attribute. The service provider answers 400 with the scimType mutability.`,
			nil, `[{"op":"replace","path":"id","value":"chosen-by-the-client"}]`, http.StatusBadRequest, "mutability"),
		patchRefused("operation-against-the-schema", `It sends a PATCH to a User it created that replaces active, a Boolean attribute, with a string. The service provider answers 400 with the scimType invalidValue.`,
			nil, `[{"op":"replace","path":"active","value":"yes"}]`, http.StatusBadRequest, "invalidValue")))

	capture.Register("SCIMP-053", entry(
		patched("operations-on-the-modified-schemas", `It sends a PATCH to a User that has no extension. The first operation adds the department of the enterprise User extension by its full name, and the second replaces it. The User the service provider returns lists the extension in "schemas" and has the second value.`, nil,
			`[{"op":"add","path":"`+enterpriseSchema+`:department","value":"Operations"},{"op":"replace","path":"`+enterpriseSchema+`:department","value":"Platform"}]`,
			func(user map[string]any) error {
				return want(hasSchemas(user, userSchema, enterpriseSchema) && text(user, enterpriseSchema, "department") == "Platform", "the User is %v", user)
			}),
		refuses("path-outside-the-resource-schemas", `It sends a PATCH to a Group it created whose path is title, an attribute of the User schema and of none the Group names in "schemas". The service provider answers 400 with the scimType invalidPath.`, setupNote,
			http.StatusBadRequest, "invalidPath", func(c *client) (*capture.Response, error) {
				group, err := c.create("/Groups", c.group(nil), false)
				if err != nil {
					return nil, err
				}
				return c.patch(group.location, `[{"op":"replace","path":"title","value":"Engineer"}]`, true)
			})))

	emails := func(first, second map[string]any) map[string]any {
		return map[string]any{"emails": []map[string]any{first, second}}
	}
	workHome := emails(map[string]any{"value": "work.capture@example.com", "type": "work", "primary": true}, map[string]any{"value": "home.capture@example.com", "type": "home"})
	capture.Register("SCIMP-054", passingOnly(
		patched("one-primary-after-a-patch", `It created a User whose work email is primary. It sends a PATCH that sets primary to true on the home email. In the User the service provider returns, the home email is primary and the work email is not.`, workHome,
			`[{"op":"replace","path":"emails[type eq \"home\"].primary","value":true}]`,
			func(user map[string]any) error {
				for _, email := range values(user, "emails") {
					if (email["type"] == "home") != (email["primary"] == true) {
						return fmt.Errorf("emails = %v", user["emails"])
					}
				}
				return want(len(values(user, "emails")) == 2, "emails = %v", user["emails"])
			}),
		noRefusal))

	capture.Register("SCIMP-055", entry(
		patched("every-operation-applied", `It sends a PATCH with two operations to a User it created: one replaces the title, the other the nickName. The service provider answers 200 with a User that has both changes.`, nil,
			`[{"op":"replace","path":"title","value":"Engineer"},{"op":"replace","path":"nickName","value":"Capture"}]`,
			func(user map[string]any) error {
				return want(user["title"] == "Engineer" && user["nickName"] == "Capture", "the User is %v", user)
			}),
		asClient("no-operation-applied", actsAsClient+` It sends a PATCH with two operations to a User it created: the first replaces the title, and the second replaces the value of an email of a type the User does not have. The service provider answers 400 for the second operation. The client then retrieves the User, and the title is as it was: the first operation was not kept.`+setupNote,
			rejected, bothScopes, func(c *client) (outcome, error) {
				user, err := c.create("/Users", c.user(map[string]any{"title": "Before"}), false)
				if err != nil {
					return "", err
				}
				resp, err := c.patch(user.location, `[{"op":"replace","path":"title","value":"After"},{"op":"replace","path":"emails[type eq \"pager\"].value","value":"pager.capture@example.com"}]`, true)
				if err != nil {
					return "", err
				}
				result, err := refusal(resp, http.StatusBadRequest, "noTarget")
				if err != nil {
					return "", err
				}
				after, err := c.retrieve(user.location, true)
				if err != nil {
					return "", err
				}
				if after.body["title"] != "Before" || text(after.body, "meta", "version") != text(user.body, "meta", "version") {
					return "", fmt.Errorf("after the refused PATCH the User is %s", capture.Truncate(after.response.Body))
				}
				return result, nil
			})))

	capture.Register("SCIMP-056", failingOnly(errorResponse,
		patchRefused("failed-patch", `It sends a PATCH to a User it created whose path names no attribute of the User. The service provider answers 400 with a SCIM error whose scimType is invalidPath.`,
			nil, `[{"op":"replace","path":"noSuchAttribute","value":"x"}]`, http.StatusBadRequest, "invalidPath")))

	capture.Register("SCIMP-057", passingOnly(
		onUser("patch-returns-the-resource", `It sends a PATCH to a User it created. The service provider answers 200, and the body is the entire User: its id, its userName, its meta and the title the PATCH set.`, nil,
			func(c *client, user *resource) error {
				resp, err := c.patch(user.location, `[{"op":"replace","path":"title","value":"Engineer"}]`, true)
				if err != nil {
					return err
				}
				if resp.Status != http.StatusOK {
					return fmt.Errorf("the PATCH was answered %d %s", resp.Status, capture.Truncate(resp.Body))
				}
				returned, err := c.returned(resp)
				if err != nil {
					return err
				}
				return want(returned.id == user.id && returned.body["userName"] == c.userName("") && returned.body["title"] == "Engineer", "the PATCH returned %s", capture.Truncate(resp.Body))
			}),
		providerReturns))

	capture.Register("SCIMP-058", passingOnly(
		onUser("patch-with-attributes", `It sends a PATCH to a User it created with the query parameter attributes=title. The service provider answers 200 with a representation that has the title and no userName.`, nil,
			func(c *client, user *resource) error {
				resp, err := c.patch(user.location+"?attributes=title", `[{"op":"replace","path":"title","value":"Engineer"}]`, true)
				if err != nil {
					return err
				}
				body, err := resp.JSON()
				if err != nil {
					return err
				}
				_, hasUserName := body["userName"]
				return want(resp.Status == http.StatusOK && body["title"] == "Engineer" && !hasUserName, "the PATCH was answered %d %s", resp.Status, capture.Truncate(resp.Body))
			}),
		providerReturns))

	capture.Register("SCIMP-059", entry(
		patched("add-with-a-value", `It sends a PATCH to a User it created with an "add" operation whose value is a title. The service provider answers 200 with a User that has the title.`, nil,
			`[{"op":"add","path":"title","value":"Engineer"}]`,
			func(user map[string]any) error { return want(user["title"] == "Engineer", "title = %v", user["title"]) }),
		patchRefused("add-without-a-value", `It sends a PATCH to a User it created with an "add" operation that has a path and no value. The service provider answers 400 with the scimType invalidValue.`,
			nil, `[{"op":"add","path":"title"}]`, http.StatusBadRequest, "invalidValue")))

	capture.Register("SCIMP-060", entry(
		patched("sub-attributes-for-a-complex-attribute", `It sends a PATCH to a User it created with an "add" operation whose path is name and whose value is a JSON object of sub-attributes. The service provider answers 200 with a User that has them.`, nil,
			`[{"op":"add","path":"name","value":{"givenName":"Conformance","familyName":"Capture"}}]`,
			func(user map[string]any) error {
				return want(text(user, "name", "givenName") == "Conformance" && text(user, "name", "familyName") == "Capture", "name = %v", user["name"])
			}),
		patchRefused("string-for-a-complex-attribute", `It sends a PATCH to a User it created with an "add" operation whose path is name and whose value is a string. The service provider answers 400 with the scimType invalidValue.`,
			nil, `[{"op":"add","path":"name","value":"Conformance Capture"}]`, http.StatusBadRequest, "invalidValue")))

	capture.Register("SCIMP-061", passingOnly(
		addTwice("value-already-there", `It created a Group with a User as its member. It sends a PATCH that adds the same member. The service provider answers 200 with the Group, which has the member once and the version it had.`, "version"),
		noRefusal))

	capture.Register("SCIMP-062", passingOnly(
		addTwice("modify-timestamp-kept", `It created a Group with a User as its member. It sends a PATCH that adds the same member. The meta.lastModified of the Group the service provider returns is the value it had before the PATCH.`, "lastModified"),
		noRefusal))

	capture.Register("SCIMP-063", passingOnly(
		removeTitle("single-valued-attribute-removed", `It sends a PATCH to a User it created that removes the title, a single-valued attribute. The User the service provider returns has no title.`),
		noRefusal))

	capture.Register("SCIMP-064", passingOnly(
		patched("multi-valued-attribute-removed", `It created a User with two emails. It sends a PATCH that removes emails, with no filter. The User the service provider returns has no emails attribute.`, workHome,
			`[{"op":"remove","path":"emails"}]`,
			func(user map[string]any) error {
				_, has := user["emails"]
				return want(!has, "emails = %v", user["emails"])
			}),
		noRefusal))

	capture.Register("SCIMP-065", passingOnly(
		shows("values-matched-by-value-removed", `It created a Group with a User as its only member. It sends a PATCH that removes the member whose value is the User's id. No value remains, and the Group the service provider returns has no members attribute.`, setupNote,
			func(c *client) error {
				user, group, err := c.groupOfUser()
				if err != nil {
					return err
				}
				resp, err := c.patch(group.location, `[{"op":"remove","path":"members[value eq \"`+user.id+`\"]"}]`, true)
				if err != nil {
					return err
				}
				body, err := resp.JSON()
				if err != nil {
					return err
				}
				_, has := body["members"]
				return want(resp.Status == http.StatusOK && !has, "the PATCH was answered %d %s", resp.Status, capture.Truncate(resp.Body))
			}),
		noRefusal))

	capture.Register("SCIMP-066", passingOnly(
		patched("records-matched-by-a-sub-attribute-removed", `It created a User with a work email and a home email. It sends a PATCH that removes the emails whose type is work. The User the service provider returns has the home email only.`, workHome,
			`[{"op":"remove","path":"emails[type eq \"work\"]"}]`,
			func(user map[string]any) error {
				return want(oneValue(user, "emails") == "home.capture@example.com", "emails = %v", user["emails"])
			}),
		noRefusal))

	capture.Register("SCIMP-067", failingOnly(errorResponse,
		patchRefused("required-attribute-removed", `It sends a PATCH to a User it created that removes userName, a required attribute. The service provider answers 400 with the scimType mutability.`,
			nil, `[{"op":"remove","path":"userName"}]`, http.StatusBadRequest, "mutability")))

	capture.Register("SCIMP-068", entry(
		patched("replace-without-a-path", `It sends a PATCH to a User it created with a "replace" operation that has no path. Its value is a JSON object that lists displayName and nickName, and the User the service provider returns has both.`, nil,
			`[{"op":"replace","value":{"displayName":"Conformance Capture","nickName":"Capture"}}]`,
			func(user map[string]any) error {
				return want(user["displayName"] == "Conformance Capture" && user["nickName"] == "Capture", "the User is %v", user)
			}),
		patchRefused("replace-without-a-path-or-attributes", `It sends a PATCH to a User it created with a "replace" operation that has no path and a string as its value. The service provider answers 400 with the scimType invalidValue.`,
			nil, `[{"op":"replace","value":"Conformance Capture"}]`, http.StatusBadRequest, "invalidValue")))

	capture.Register("SCIMP-069", passingOnly(
		patched("replace-of-an-unassigned-attribute", `It created a User with no title. It sends a PATCH that replaces the title. The service provider treats the operation as an "add": the User it returns has the title.`, nil,
			`[{"op":"replace","path":"title","value":"Engineer"}]`,
			func(user map[string]any) error { return want(user["title"] == "Engineer", "title = %v", user["title"]) }),
		noRefusal))

	capture.Register("SCIMP-070", entry(
		patched("other-sub-attributes-kept", `It created a User with a givenName and a familyName. It sends a PATCH that replaces name with a value that gives a givenName only. The User the service provider returns has the new givenName and the familyName it had.`,
			map[string]any{"name": map[string]any{"givenName": "Conformance", "familyName": "Capture"}},
			`[{"op":"replace","path":"name","value":{"givenName":"Changed"}}]`,
			func(user map[string]any) error {
				return want(text(user, "name", "givenName") == "Changed" && text(user, "name", "familyName") == "Capture", "name = %v", user["name"])
			}),
		patchRefused("complex-attribute-replaced-with-a-string", `It sends a PATCH to a User it created that replaces name, a complex attribute, with a string and no set of sub-attributes. The service provider answers 400 with the scimType invalidValue.`,
			nil, `[{"op":"replace","path":"name","value":"Conformance Capture"}]`, http.StatusBadRequest, "invalidValue")))

	capture.Register("SCIMP-071", passingOnly(
		patched("every-matching-value-replaced", `It created a User with two work emails. It sends a PATCH that replaces the display of the emails whose type is work. Both emails of the User the service provider returns have the new display.`,
			emails(map[string]any{"value": "first.capture@example.com", "type": "work"}, map[string]any{"value": "second.capture@example.com", "type": "work"}),
			`[{"op":"replace","path":"emails[type eq \"work\"].display","value":"Work"}]`,
			func(user map[string]any) error {
				for _, email := range values(user, "emails") {
					if email["display"] != "Work" {
						return fmt.Errorf("emails = %v", user["emails"])
					}
				}
				return want(len(values(user, "emails")) == 2, "emails = %v", user["emails"])
			}),
		noRefusal))

	capture.Register("SCIMP-072", failingOnly(errorResponse,
		patchRefused("filter-that-matches-no-value", `It created a User with a work email and a home email. It sends a PATCH that replaces the value of the emails whose type is pager. No value matches, and the service provider answers 400 with the scimType noTarget.`,
			workHome, `[{"op":"replace","path":"emails[type eq \"pager\"].value","value":"pager.capture@example.com"}]`, http.StatusBadRequest, "noTarget")))

	// deleted creates a User, not recorded, and records its DELETE.
	deleted := func(c *client) (*resource, error) {
		user, err := c.create("/Users", c.user(nil), false)
		if err != nil {
			return nil, err
		}
		resp, err := c.do(http.MethodDelete, user.location, nil)
		if err != nil {
			return nil, err
		}
		if resp.Status != http.StatusNoContent || len(resp.Body) != 0 {
			return nil, fmt.Errorf("the DELETE was answered %d %s", resp.Status, capture.Truncate(resp.Body))
		}
		return user, nil
	}
	const createNote = " The token request and the request that creates the User are not recorded. The access token is revoked afterwards."
	capture.Register("SCIMP-073", failingOnly(
		"The requirement gives the answer to a request for a resource that was deleted, so every exchange that shows it is a refusal. The failing exchange is that response.",
		refuses("request-for-a-deleted-user", `It deletes a User it created, and then sends a GET to the User's URI. The service provider answers 404.`, createNote,
			http.StatusNotFound, "", func(c *client) (*capture.Response, error) {
				user, err := deleted(c)
				if err != nil {
					return nil, err
				}
				return c.do(http.MethodGet, user.location, nil)
			})))

	capture.Register("SCIMP-074", passingOnly(
		shows("deleted-user-not-in-results", `It deletes a User it created, and then queries for the User's userName. The service provider answers 200 with totalResults 0.`, createNote,
			func(c *client) error {
				if _, err := deleted(c); err != nil {
					return err
				}
				l, err := c.query("/Users", `userName eq "`+c.userName("")+`"`, "", true)
				if err != nil {
					return err
				}
				return want(l.total == 0, "the query returned %v", l.body)
			}),
		noRefusal))

	capture.Register("SCIMP-075", passingOnly(
		shows("user-name-of-a-deleted-user", `It deletes a User it created, and then creates a User with the same userName. The service provider answers 201: the deleted User is no conflict.`,
			" The token request, the request that creates the first User and the request that deletes the second are not recorded. The access token is revoked afterwards.",
			func(c *client) error {
				if _, err := deleted(c); err != nil {
					return err
				}
				_, err := c.create("/Users", c.user(nil), true)
				return err
			}),
		noRefusal))

	capture.Register("SCIMP-076", passingOnly(
		shows("deleted-with-204", `It sends a DELETE for a User it created. The service provider answers 204 (No Content) with no body.`, createNote,
			func(c *client) error {
				_, err := deleted(c)
				return err
			}),
		providerReturns))
}

// operationOf returns one operation of a bulk response and its "response".
func operationOf(operations []map[string]any, index int) (operation, response map[string]any) {
	if index >= len(operations) {
		return nil, nil
	}
	response, _ = operations[index]["response"].(map[string]any)
	return operations[index], response
}

// bulkUser is a bulk operation that creates a User of the client's own.
func (c *client) bulkUser(bulkID, part string, members map[string]any) map[string]any {
	data := c.user(members)
	data["userName"] = c.userName(part)
	return map[string]any{"method": http.MethodPost, "path": "/Users", "bulkId": bulkID, "data": data}
}

// bulked is a passing scenario whose first recorded exchange is a bulk
// request the service provider answers with 200; check inspects the
// operations of the response.
func bulked(name, what string, operations func(c *client) []map[string]any, check func(c *client, results []map[string]any) error) *capture.Scenario {
	return shows(name, what, deleteNote, func(c *client) error {
		resp, results, err := c.bulk(operations(c), true)
		if err != nil {
			return err
		}
		if resp.Status != http.StatusOK {
			return fmt.Errorf("the bulk request was answered %d %s", resp.Status, capture.Truncate(resp.Body))
		}
		return check(c, results)
	})
}

// oneBulkUser is the operations of a bulk request that creates one User.
func oneBulkUser(c *client) []map[string]any {
	return []map[string]any{c.bulkUser("capture", "", nil)}
}

// bulkCreates is a passing scenario: a bulk request with one complete POST
// operation is answered with 200 and the operation with 201.
func bulkCreates(name, what string) *capture.Scenario {
	return bulked(name, what, oneBulkUser, func(_ *client, results []map[string]any) error {
		operation, _ := operationOf(results, 0)
		return want(len(results) == 1 && operation["status"] == "201", "the operations are %v", results)
	})
}

// operationRefused is a failing scenario: the bulk request is answered with
// 200, and its one operation with the status and scimType named.
func operationRefused(name, what, operation, status, scimType string) *capture.Scenario {
	return asClient(name, actsAsClient+" "+what+tokenNote, rejected, bothScopes, func(c *client) (outcome, error) {
		body := `{"schemas":["` + bulkSchema + `"],"Operations":[` + strings.ReplaceAll(operation, "USERNAME", c.userName("")) + `]}`
		resp, err := c.do(http.MethodPost, "/Bulk", body)
		if err != nil {
			return "", err
		}
		document, err := resp.JSON()
		if err != nil {
			return "", err
		}
		results := values(document, "Operations")
		result, response := operationOf(results, 0)
		if result["status"] == "201" {
			location, _ := result["location"].(string)
			c.remember(location)
		}
		if resp.Status != http.StatusOK || len(results) != 1 || result["status"] != status || (scimType != "" && response["scimType"] != scimType) {
			return "", fmt.Errorf("the bulk request was answered %d %s", resp.Status, capture.Truncate(resp.Body))
		}
		return rejected, nil
	})
}

// duplicateInBulk is the operations of a bulk request that creates a User
// and then tries to create a User with the same userName.
func duplicateInBulk(c *client) []map[string]any {
	return []map[string]any{c.bulkUser("first", "", nil), c.bulkUser("second", "", nil)}
}

// tooManyOperations is a failing scenario: a bulk request with one
// operation more than the service provider's maxOperations.
func tooManyOperations(name, what string, check func(body map[string]any, limit int) error) *capture.Scenario {
	return refuses(name, what, " The token request and the request that reads the limit from /ServiceProviderConfig are not recorded. The access token is revoked afterwards.",
		http.StatusRequestEntityTooLarge, "", func(c *client) (*capture.Response, error) {
			config, err := c.prepare(http.MethodGet, "/ServiceProviderConfig", nil)
			if err != nil {
				return nil, err
			}
			document, err := config.JSON()
			if err != nil {
				return nil, err
			}
			bulk, _ := document["bulk"].(map[string]any)
			limit, _ := bulk["maxOperations"].(float64)
			if limit < 1 || limit > 10000 {
				return nil, fmt.Errorf("bulk.maxOperations is %v", bulk["maxOperations"])
			}
			// Each operation names a User that does not exist, so a service
			// provider that performed them would change nothing.
			operations := make([]map[string]any, int(limit)+1)
			for i := range operations {
				operations[i] = map[string]any{"method": http.MethodDelete, "path": c.unknownUser()}
			}
			resp, _, err := c.bulk(operations, true)
			if err != nil {
				return nil, err
			}
			body, err := resp.JSON()
			if err != nil {
				return nil, err
			}
			return resp, check(body, int(limit))
		})
}

// registerBulk registers RFC 7644 Section 3.7: bulk operations.
func registerBulk() {
	capture.Register("SCIMP-077", entry(
		bulkCreates("bulk-with-operations", `It sends a bulk request whose Operations holds one operation, which creates a User. The service provider answers 200, and the operation has the status 201.`),
		refuses("bulk-without-operations", `It sends a bulk request that names the BulkRequest URI and has no Operations. The service provider answers 400.`, tokenNote,
			http.StatusBadRequest, "", func(c *client) (*capture.Response, error) {
				return c.do(http.MethodPost, "/Bulk", `{"schemas":["`+bulkSchema+`"]}`)
			})))

	capture.Register("SCIMP-078", entry(
		bulkCreates("operation-with-a-method", `It sends a bulk request whose operation has the method POST. The service provider answers 200, and the operation has the status 201.`),
		operationRefused("operation-without-a-method", `It sends a bulk request whose operation has a path and no method. The service provider answers 200 for the bulk request and reports the operation with the status 400 and the scimType invalidSyntax.`,
			`{"path":"/Users/conformance-capture-none"}`, "400", "invalidSyntax")))

	capture.Register("SCIMP-079", entry(
		bulkCreates("post-operation-with-a-bulk-id", `It sends a bulk request whose POST operation carries a bulkId. The service provider answers 200, and the operation has the status 201.`),
		operationRefused("post-operation-without-a-bulk-id", `It sends a bulk request whose POST operation carries a User and no bulkId. The service provider answers 200 for the bulk request and reports the operation with the status 400.`,
			`{"method":"POST","path":"/Users","data":{"schemas":["`+userSchema+`"],"userName":"USERNAME"}}`, "400", ""),
		asClient("bulk-id-used-twice", actsAsClient+` It sends a bulk request with two POST operations that carry the same bulkId. The service provider answers 200 for the bulk request, performs the first operation and reports the second with the status 400 and the scimType invalidValue.`+deleteNote,
			rejected, bothScopes, func(c *client) (outcome, error) {
				resp, results, err := c.bulk([]map[string]any{c.bulkUser("twice", ".first", nil), c.bulkUser("twice", ".second", nil)}, true)
				if err != nil {
					return "", err
				}
				first, _ := operationOf(results, 0)
				second, response := operationOf(results, 1)
				if resp.Status != http.StatusOK || len(results) != 2 || first["status"] != "201" || second["status"] != "400" || response["scimType"] != "invalidValue" {
					return "", fmt.Errorf("the bulk request was answered %d %s", resp.Status, capture.Truncate(resp.Body))
				}
				return rejected, nil
			})))

	capture.Register("SCIMP-080", entry(
		bulkCreates("operation-with-a-path", `It sends a bulk request whose POST operation has the path /Users, a resource type endpoint. The service provider answers 200, and the operation has the status 201.`),
		operationRefused("operation-without-a-path", `It sends a bulk request whose operation has the method DELETE and no path. The service provider answers 200 for the bulk request and reports the operation with the status 400 and the scimType invalidSyntax.`,
			`{"method":"DELETE"}`, "400", "invalidSyntax")))

	capture.Register("SCIMP-081", entry(
		bulkCreates("post-operation-with-data", `It sends a bulk request whose POST operation carries the User in data. The service provider answers 200, and the operation has the status 201.`),
		operationRefused("post-operation-without-data", `It sends a bulk request whose POST operation has a bulkId and no data. The service provider answers 200 for the bulk request and reports the operation with the status 400 and the scimType invalidValue.`,
			`{"method":"POST","path":"/Users","bulkId":"capture"}`, "400", "invalidValue")))

	capture.Register("SCIMP-082", passingOnly(
		bulked("operation-result-with-a-location", `It sends a bulk request that creates a User. The operation of the response carries the location of the User, a URI under /Users.`, oneBulkUser,
			func(c *client, results []map[string]any) error {
				operation, _ := operationOf(results, 0)
				location, _ := operation["location"].(string)
				return want(strings.HasPrefix(location, c.root+"/Users/"), "the operation is %v", operation)
			}),
		providerReturns))

	// conflict is a failing scenario: the second operation of the bulk
	// request fails with 409, and check inspects it.
	conflict := func(name, what string, check func(operation, response map[string]any) error) *capture.Scenario {
		return asClient(name, actsAsClient+" "+what+deleteNote, rejected, bothScopes, func(c *client) (outcome, error) {
			resp, results, err := c.bulk(duplicateInBulk(c), true)
			if err != nil {
				return "", err
			}
			operation, response := operationOf(results, 1)
			if resp.Status != http.StatusOK || len(results) != 2 || operation["status"] != "409" {
				return "", fmt.Errorf("the bulk request was answered %d %s", resp.Status, capture.Truncate(resp.Body))
			}
			if err := check(operation, response); err != nil {
				return "", err
			}
			return rejected, nil
		})
	}
	capture.Register("SCIMP-083", failingOnly(errorResponse,
		conflict("failed-operation-with-its-response", `It sends a bulk request with two operations that create a User with the same userName. The second has the status 409, and it carries a response, the body a single request would have been answered with.`,
			func(operation, response map[string]any) error {
				return want(response != nil, "the operation is %v", operation)
			})))

	capture.Register("SCIMP-084", failingOnly(errorResponse,
		conflict("failed-operation-with-a-scim-error", `It sends a bulk request with two operations that create a User with the same userName. The response of the second is a SCIM error: it names the Error URI, the status "409" and the scimType uniqueness.`,
			func(operation, response map[string]any) error {
				return want(hasSchemas(response, errorSchema) && response["status"] == "409" && response["scimType"] == "uniqueness", "the operation is %v", operation)
			})))

	capture.Register("SCIMP-085", entry(
		bulkCreates("bulk-answered-with-200", `It sends a bulk request the service provider processes. The service provider answers with the status code 200.`),
		refuses("bulk-with-another-schema", `It sends a POST to /Bulk whose "schemas" names the core User schema, so the service provider does not process it as a bulk job. The service provider answers 400.`, tokenNote,
			http.StatusBadRequest, "", func(c *client) (*capture.Response, error) {
				return c.do(http.MethodPost, "/Bulk", `{"schemas":["`+userSchema+`"],"Operations":[{"method":"DELETE","path":"`+c.unknownUser()+`"}]}`)
			})))

	// aroundAFailure is the operations of a bulk request whose second
	// operation fails: it replaces a User that does not exist.
	aroundAFailure := func(c *client) []map[string]any {
		return []map[string]any{
			c.bulkUser("first", ".first", nil),
			{"method": http.MethodPut, "path": c.unknownUser(), "data": c.user(nil)},
			c.bulkUser("third", ".third", nil),
		}
	}
	statuses := func(results []map[string]any) []string {
		out := make([]string, 0, len(results))
		for _, result := range results {
			status, _ := result["status"].(string)
			out = append(out, status)
		}
		return out
	}
	capture.Register("SCIMP-086", passingOnly(
		bulked("bulk-continues-after-a-failure", `It sends a bulk request with three operations. The second replaces a User that does not exist and fails with 404. The service provider performs the third all the same: the first and the third have the status 201.`, aroundAFailure,
			func(_ *client, results []map[string]any) error {
				return want(strings.Join(statuses(results), " ") == "201 404 201", "the statuses are %v", statuses(results))
			}),
		noRefusal))

	capture.Register("SCIMP-087", passingOnly(
		bulked("bulk-id-returned", `It sends a bulk request that creates a User under the bulkId "capture". The operation of the response carries the same bulkId, with the location of the User.`, oneBulkUser,
			func(_ *client, results []map[string]any) error {
				operation, _ := operationOf(results, 0)
				return want(operation["bulkId"] == "capture" && operation["status"] == "201", "the operation is %v", operation)
			}),
		providerReturns))

	// member returns the value of the one member of the Group at location,
	// in a GET that is recorded.
	member := func(c *client, location string) (string, error) {
		group, err := c.retrieve(location, true)
		if err != nil {
			return "", err
		}
		return oneValue(group.body, "members"), nil
	}
	// idOf returns the id at the end of the location of an operation.
	idOf := func(operation map[string]any) (id, location string) {
		location, _ = operation["location"].(string)
		return location[strings.LastIndex(location, "/")+1:], location
	}
	groupOf := func(c *client) map[string]any {
		return map[string]any{"method": http.MethodPost, "path": "/Groups", "bulkId": "group", "data": c.group(map[string]any{"members": []map[string]any{{"value": "bulkId:user"}}})}
	}
	capture.Register("SCIMP-088", passingOnly(
		bulked("reference-to-a-later-operation", `It sends a bulk request whose first operation creates a Group with the member "bulkId:user" and whose second creates that User. The service provider performs the second first, so both have the status 201. The client then retrieves the Group, and its member is the User.`,
			func(c *client) []map[string]any { return []map[string]any{groupOf(c), c.bulkUser("user", "", nil)} },
			func(c *client, results []map[string]any) error {
				if strings.Join(statuses(results), " ") != "201 201" {
					return fmt.Errorf("the statuses are %v", statuses(results))
				}
				_, groupLocation := idOf(results[0])
				userID, _ := idOf(results[1])
				value, err := member(c, groupLocation)
				if err != nil {
					return err
				}
				return want(value == userID, "the Group's member is %q, want the User %q", value, userID)
			}),
		noRefusal))

	manager := func(bulkID string) map[string]any {
		return map[string]any{"schemas": []string{userSchema, enterpriseSchema}, enterpriseSchema: map[string]any{"manager": map[string]any{"value": "bulkId:" + bulkID}}}
	}
	capture.Register("SCIMP-089", entry(
		bulked("circle-of-references-resolved", `It sends a bulk request that creates three Users. Each names the next as its manager by bulkId, and the last names the first, so no operation can be performed before another. The service provider resolves the circle: every operation has the status 201.`,
			func(c *client) []map[string]any {
				return []map[string]any{c.bulkUser("a", ".a", manager("b")), c.bulkUser("b", ".b", manager("c")), c.bulkUser("c", ".c", manager("a"))}
			},
			func(_ *client, results []map[string]any) error {
				return want(strings.Join(statuses(results), " ") == "201 201 201", "the statuses are %v", statuses(results))
			}),
		asClient("circle-that-cannot-be-resolved", actsAsClient+` It sends a bulk request that creates two Groups, each with the other as its member by bulkId. This service provider keeps Users alone as members of a Group, so neither Group can be the member of the other and it cannot resolve the circle. It answers 200 for the bulk request, reports 409 for the operation it attempted and creates neither Group.`+tokenNote,
			rejected, bothScopes, func(c *client) (outcome, error) {
				group := func(bulkID, other string) map[string]any {
					return map[string]any{"method": http.MethodPost, "path": "/Groups", "bulkId": bulkID,
						"data": map[string]any{"schemas": []string{groupSchema}, "displayName": c.groupName() + " " + bulkID, "members": []map[string]any{{"value": "bulkId:" + other}}}}
				}
				resp, results, err := c.bulk([]map[string]any{group("a", "b"), group("b", "a")}, true)
				if err != nil {
					return "", err
				}
				conflicts := 0
				for _, status := range statuses(results) {
					if status == "201" {
						return "", fmt.Errorf("a Group of the circle was created: %s", capture.Truncate(resp.Body))
					}
					if status == "409" {
						conflicts++
					}
				}
				if resp.Status != http.StatusOK || len(results) != 2 || conflicts == 0 {
					return "", fmt.Errorf("the bulk request was answered %d %s", resp.Status, capture.Truncate(resp.Body))
				}
				return rejected, nil
			})))

	capture.Register("SCIMP-090", passingOnly(
		bulked("bulk-id-replaced-with-the-id", `It sends a bulk request that creates a User under the bulkId "user" and then a Group with the member "bulkId:user". Both operations have the status 201. The client then retrieves the Group, and the value of its member is the id the service provider issued for the User.`,
			func(c *client) []map[string]any { return []map[string]any{c.bulkUser("user", "", nil), groupOf(c)} },
			func(c *client, results []map[string]any) error {
				if strings.Join(statuses(results), " ") != "201 201" {
					return fmt.Errorf("the statuses are %v", statuses(results))
				}
				userID, _ := idOf(results[0])
				_, groupLocation := idOf(results[1])
				value, err := member(c, groupLocation)
				if err != nil {
					return err
				}
				return want(value == userID, "the Group's member is %q, want the User %q", value, userID)
			}),
		noRefusal))

	capture.Register("SCIMP-091", passingOnly(
		bulked("bulk-id-in-an-extension", `It sends a bulk request that creates two Users. The second names the first as its manager, in the enterprise User extension, by bulkId. Both operations have the status 201. The client then retrieves the second User, and the value of its manager is the id of the first.`,
			func(c *client) []map[string]any {
				return []map[string]any{c.bulkUser("lead", ".lead", nil), c.bulkUser("report", ".report", manager("lead"))}
			},
			func(c *client, results []map[string]any) error {
				if strings.Join(statuses(results), " ") != "201 201" {
					return fmt.Errorf("the statuses are %v", statuses(results))
				}
				leadID, _ := idOf(results[0])
				_, reportLocation := idOf(results[1])
				report, err := c.retrieve(reportLocation, true)
				if err != nil {
					return err
				}
				extension, _ := report.body[enterpriseSchema].(map[string]any)
				return want(text(extension, "manager", "value") == leadID, "the manager is %v, want %q", extension["manager"], leadID)
			}),
		noRefusal))

	capture.Register("SCIMP-092", passingOnly(
		bulked("every-operation-reported", `It sends a bulk request with three operations, one of which fails. The response reports all three, each with its status.`, aroundAFailure,
			func(_ *client, results []map[string]any) error {
				return want(len(results) == 3 && strings.Join(statuses(results), " ") == "201 404 201", "the operations are %v", results)
			}),
		providerReturns))

	capture.Register("SCIMP-093", passingOnly(
		bulked("locations-of-the-operations", `It sends a bulk request with three operations: one creates a User, one tries to create a User with the same userName and fails with 409, and one replaces a User that does not exist and fails with 404. The first and the third carry a location. The failed POST carries none.`,
			func(c *client) []map[string]any {
				return append(duplicateInBulk(c), map[string]any{"method": http.MethodPut, "path": c.unknownUser(), "data": c.user(nil)})
			},
			func(_ *client, results []map[string]any) error {
				if strings.Join(statuses(results), " ") != "201 409 404" {
					return fmt.Errorf("the statuses are %v", statuses(results))
				}
				_, failedPostHasOne := results[1]["location"]
				return want(text(results[0], "location") != "" && !failedPostHasOne && text(results[2], "location") != "", "the operations are %v", results)
			}),
		providerReturns))

	capture.Register("SCIMP-094", passingOnly(
		configured("bulk-limits-defined", `The bulk attribute of the response gives the largest number of operations and the largest payload size of one bulk request.`,
			func(config map[string]any) error {
				bulk, _ := config["bulk"].(map[string]any)
				return want(positive(bulk["maxOperations"]) && positive(bulk["maxPayloadSize"]), "bulk = %v", config["bulk"])
			}),
		providerReturns))

	capture.Register("SCIMP-095", failingOnly(errorResponse,
		tooManyOperations("more-operations-than-the-limit", `It sends a bulk request with one operation more than the maxOperations the service provider publishes. Each operation is a DELETE of a User that does not exist. The service provider answers 413 and performs none.`,
			func(map[string]any, int) error { return nil })))

	capture.Register("SCIMP-096", failingOnly(errorResponse,
		tooManyOperations("limit-named-in-the-error", `It sends a bulk request with one operation more than the maxOperations the service provider publishes. Each operation is a DELETE of a User that does not exist. The detail of the 413 error names maxOperations and its value.`,
			func(body map[string]any, limit int) error {
				detail := text(body, "detail")
				return want(strings.Contains(detail, "maxOperations") && strings.Contains(detail, fmt.Sprint(limit)), "the detail is %q", detail)
			})))
}

// registerProtocolDetails registers RFC 7644 Sections 3.8 to 3.14: data
// formats, errors, versioning and ETags.
func registerProtocolDetails() {
	capture.Register("SCIMP-097", passingOnly(
		created("utf-8-accepted-and-returned", `The body is JSON in UTF-8, and its displayName holds letters outside ASCII. The service provider answers 201 and returns the displayName as it was sent.`,
			map[string]any{"displayName": "Zoë Ångström 佐藤"},
			func(_ *client, user *resource) error {
				return want(user.body["displayName"] == "Zoë Ångström 佐藤", "displayName = %v", user.body["displayName"])
			}),
		noRefusal))

	capture.Register("SCIMP-098", passingOnly(
		onUser("accept-header", `It retrieves a User it created twice. The first GET carries "Accept: application/scim+json", and the response is labelled application/scim+json. The second carries "Accept: application/json", and the same JSON document is labelled application/json.`, nil,
			func(c *client, user *resource) error {
				for _, accept := range []string{scimMediaType, "application/json"} {
					resp, err := c.send(http.MethodGet, user.location, nil, map[string]string{"Accept": accept}, true)
					if err != nil {
						return err
					}
					if got := resp.Header.Get("Content-Type"); resp.Status != http.StatusOK || !strings.HasPrefix(got, accept) {
						return fmt.Errorf("the GET with Accept: %s was answered %d with Content-Type %q", accept, resp.Status, got)
					}
				}
				return nil
			}),
		noRefusal))

	capture.Register("SCIMP-101", failingOnly(errorResponse,
		refuses("me-alias-not-implemented", `It sends a GET to /Me, the alias for the resource of the authenticated subject, which this service provider does not support. The service provider answers 501.`, tokenNote,
			http.StatusNotImplemented, "", func(c *client) (*capture.Response, error) {
				return c.do(http.MethodGet, "/Me", nil)
			})))

	capture.Register("SCIMP-102", failingOnly(errorResponse,
		notFound("error-in-a-json-body", `The body of the 404 response is a JSON object that names the Error URI in "schemas" and carries a status and a detail.`,
			func(resp *capture.Response, body map[string]any) error {
				return want(hasSchemas(body, errorSchema) && text(body, "detail") != "" && strings.HasPrefix(resp.Header.Get("Content-Type"), scimMediaType), "the error is %s", capture.Truncate(resp.Body))
			})))

	capture.Register("SCIMP-103", failingOnly(errorResponse,
		notFound("status-as-a-json-string", `The "status" of the error in the body is the JSON string "404", not a number.`,
			func(resp *capture.Response, body map[string]any) error {
				_, isString := body["status"].(string)
				return want(isString, "the error is %s", capture.Truncate(resp.Body))
			})))

	capture.Register("SCIMP-104", failingOnly(errorResponse,
		staleMatch("precondition-failed", `It changes a User it created, and then sends a PUT with an If-Match header that carries the version the User had before. The resource has changed on the server, and the service provider answers 412.`),
		notFound("not-found", `The specified resource does not exist, and the service provider answers 404.`,
			func(*capture.Response, map[string]any) error { return nil })))

	capture.Register("SCIMP-105", entry(
		onUser("version-two-in-the-path", `It retrieves a User it created at its URI, whose path carries the version segment v2 before the resource endpoint. The service provider answers 200.`, nil,
			func(c *client, user *resource) error {
				if !strings.Contains(user.location, "/scim/v2/Users/") {
					return fmt.Errorf("the User's URI is %q", user.location)
				}
				_, err := c.retrieve(user.location, true)
				return err
			}),
		userRefuses("another-version-in-the-path", `It sends a GET for a User it created with the version segment v1 in the path. The service provider serves version 2 only, and it answers 400 with the scimType invalidVers.`,
			nil, http.StatusBadRequest, "invalidVers", func(c *client, user *resource) (*capture.Response, error) {
				return c.do(http.MethodGet, c.env.BaseURL+"/scim/v1/Users/"+user.id, nil)
			})))

	capture.Register("SCIMP-106", passingOnly(
		onUser("no-version-in-the-path", `It sends a GET for a User it created with no version segment in the path. The service provider performs the request with version 2 and answers 200 with the User, whose meta.location carries the v2 segment.`, nil,
			func(c *client, user *resource) error {
				retrieved, err := c.retrieve(c.env.BaseURL+"/scim/Users/"+user.id, true)
				if err != nil {
					return err
				}
				return want(retrieved.id == user.id && retrieved.location == user.location, "the User is %s", capture.Truncate(retrieved.response.Body))
			}),
		noRefusal))

	capture.Register("SCIMP-107", entry(
		onUser("etag-header-and-meta-version", `It retrieves a User it created. The ETag header of the response and the meta.version of the User are the same entity-tag.`, nil,
			func(c *client, user *resource) error {
				retrieved, err := c.retrieve(user.location, true)
				if err != nil {
					return err
				}
				tag := retrieved.response.Header.Get("ETag")
				return want(tag != "" && tag == text(retrieved.body, "meta", "version"), "ETag = %q, meta.version = %q", tag, text(retrieved.body, "meta", "version"))
			}),
		staleMatch("if-match-with-an-old-version", `It changes a User it created, and then sends a PUT with an If-Match header that carries the entity-tag the User had before. The service provider answers 412 and does not overwrite the change.`)))

	capture.Register("SCIMP-113", failingOnly(comparison,
		duplicateUser("user-name-in-another-width", `It sends a POST to /Users with the userName of a User it created beforehand, with its first letter written as a fullwidth character. Prepared by the PRECIS rules the two are the same, and the service provider answers 409 with the scimType uniqueness.`,
			func(userName string) string { return "ｃ" + strings.TrimPrefix(userName, "c") })))

	capture.Register("SCIMP-114", passingOnly(
		queried("strings-prepared-before-comparison", `It queries for the User it created by its userName written in upper case. The service provider prepares both strings before it compares them, and the query returns the User.`, oneUser,
			func(c *client) string {
				return "/Users?filter=" + url.QueryEscape(`userName eq "`+strings.ToUpper(c.userName(""))+`"`)
			}, total(1)),
		noRefusal))

	// The value stands for a password in the capture. It is no credential of
	// any system.
	const madeUpPassword = "made-up-for-the-conformance-capture"
	capture.Register("SCIMP-117", entry(
		shows("sensitive-filter-in-a-post-query", `It sends a POST to /Users/.search whose filter names the password attribute, with a value made up for the capture. The filter is in the body, not in a URI, and the service provider answers 200.`, tokenNote,
			func(c *client) error {
				resp, err := c.do(http.MethodPost, "/Users/.search", map[string]any{"schemas": []string{searchSchema}, "filter": c.mine() + ` and password eq "` + madeUpPassword + `"`})
				if err != nil {
					return err
				}
				_, err = listed(resp)
				return err
			}),
		queryRefused("sensitive-filter-in-a-uri", `It sends a GET to /Users whose filter names the password attribute, with a value made up for the capture. The service provider answers 403 with the scimType sensitive.`,
			func(*client) string { return "/Users?filter=" + url.QueryEscape(`password eq "`+madeUpPassword+`"`) }, http.StatusForbidden, "sensitive")))
}

// registerDiscoveryEndpoints registers RFC 7644 Sections 3.1 and 4 as they
// bind the discovery endpoints.
func registerDiscoveryEndpoints() {
	messageSchema := "/Schemas/" + listSchema
	capture.Register("SCIMP-005", entry(
		discovered("no-message-schema-listed", `No schema in the list has an id under urn:ietf:params:scim:api:, the prefix of the message schemas.`, "/Schemas",
			func(_ *client, body map[string]any) error {
				for id := range byAttribute(body, "id") {
					if strings.HasPrefix(id, "urn:ietf:params:scim:api:") {
						return fmt.Errorf("/Schemas lists the message schema %s", id)
					}
				}
				return want(len(values(body, "Resources")) > 0, "the list is empty")
			}),
		refuses("message-schema-asked-for", `It sends a GET to /Schemas for the ListResponse message schema, by its URI. The service provider answers 404.`, tokenNote,
			http.StatusNotFound, "", func(c *client) (*capture.Response, error) {
				return c.do(http.MethodGet, messageSchema, nil)
			})))

	capture.Register("SCIMP-108", passingOnly(
		configured("configuration-schema", `The "schemas" of the response holds the ServiceProviderConfig URI.`,
			func(config map[string]any) error {
				return want(hasSchemas(config, configSchema), "schemas = %v", config["schemas"])
			}),
		providerReturns))

	// wholeList requires a ListResponse that holds n resources.
	wholeList := func(body map[string]any, n int) error {
		return want(hasSchemas(body, listSchema) && body["totalResults"] == float64(n) && len(values(body, "Resources")) == n, "the response is %v with %d resources", body["schemas"], len(values(body, "Resources")))
	}
	capture.Register("SCIMP-109", passingOnly(
		discovered("schemas-in-a-list-response", `The response is a ListResponse that holds the three schemas the service provider supports: User, Group and the enterprise User extension.`, "/Schemas",
			func(_ *client, body map[string]any) error {
				listed := byAttribute(body, "id")
				if listed[userSchema] == nil || listed[groupSchema] == nil || listed[enterpriseSchema] == nil {
					return fmt.Errorf("the list holds %d schemas and not the three", len(listed))
				}
				return wholeList(body, 3)
			}),
		providerReturns))

	capture.Register("SCIMP-110", passingOnly(
		discovered("resource-types-in-a-list-response", `The response is a ListResponse that holds the two resource types, User and Group.`, "/ResourceTypes",
			func(_ *client, body map[string]any) error { return wholeList(body, 2) }),
		providerReturns))

	capture.Register("SCIMP-111", passingOnly(
		discovered("pagination-and-sorting-ignored", `The request asks for one schema a page from the second on, sorted by name in descending order. The service provider ignores those parameters and returns the whole list of three.`,
			"/Schemas?startIndex=2&count=1&sortBy=name&sortOrder=descending",
			func(_ *client, body map[string]any) error { return wholeList(body, 3) }),
		noRefusal))

	capture.Register("SCIMP-112", failingOnly(errorResponse,
		refuses("filter-on-a-discovery-endpoint", `It sends a GET to /Schemas with a filter. The service provider answers 403, so the client cannot take the list for the result of the filter.`, tokenNote,
			http.StatusForbidden, "", func(c *client) (*capture.Response, error) {
				return c.do(http.MethodGet, "/Schemas?filter="+url.QueryEscape(`name eq "User"`), nil)
			})))
}
