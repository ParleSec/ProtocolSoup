package scim

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ParleSec/ProtocolSoup/internal/crypto"
	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
)

// request sends one SCIM request with a token that grants both scopes.
func (s *authTestServer) request(t *testing.T, method, path string, headers map[string]string, body string) *httptest.ResponseRecorder {
	t.Helper()
	token := s.accessToken(t, func(token *crypto.AccessToken) { token.Scope = ScopeRead + " " + ScopeWrite })
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		request.Header.Set("Content-Type", ContentTypeSCIM)
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	s.router.ServeHTTP(recorder, request)
	return recorder
}

// createUser creates a User and returns the response and its decoded body.
func (s *authTestServer) createUser(t *testing.T, body string) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()
	recorder := s.request(t, http.MethodPost, "/scim/v2/Users", nil, body)
	var resource map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resource); err != nil {
		t.Fatalf("response is not JSON: %v: %s", err, recorder.Body.String())
	}
	return recorder, resource
}

const testUser = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"Resource.Test@example.com","externalId":"ext-1","name":{"givenName":"Resource","familyName":"Test"}}`

// RFC 7644 Section 3.3: "an HTTP response SHALL be returned with HTTP status
// code 201 (Created)" and "The URI of the created resource SHALL include, in
// the HTTP "Location" header and the HTTP body, a JSON representation
// [RFC7159] with the attribute "meta.location"." RFC 7643 Section 3.1 ties
// meta.location to Content-Location and meta.version to ETag.
func TestCreatedUserIsDescribedByItsHeaders(t *testing.T) {
	server := newAuthTestServer(t)
	recorder, user := server.createUser(t, testUser)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", recorder.Code, recorder.Body.String())
	}
	meta, _ := user["meta"].(map[string]interface{})
	id, _ := user["id"].(string)
	location, _ := meta["location"].(string)
	if id == "" || location != testResource+"/Users/"+id {
		t.Fatalf("id = %q, meta.location = %q", id, location)
	}
	for _, name := range []string{"Location", "Content-Location"} {
		if got := recorder.Header().Get(name); got != location {
			t.Errorf("%s = %q, want meta.location %q", name, got, location)
		}
	}
	if got := recorder.Header().Get("ETag"); got == "" || got != meta["version"] {
		t.Errorf("ETag = %q, meta.version = %v", got, meta["version"])
	}
	if !strings.HasPrefix(recorder.Header().Get("ETag"), `W/"`) {
		t.Errorf("ETag %q is not marked weak", recorder.Header().Get("ETag"))
	}
	// "If this resource has never been modified since its initial creation,
	// the value MUST be the same as the value of "created"."
	if meta["created"] == nil || meta["created"] != meta["lastModified"] {
		t.Errorf("created = %v, lastModified = %v", meta["created"], meta["lastModified"])
	}
	if meta["resourceType"] != "User" {
		t.Errorf("meta.resourceType = %v", meta["resourceType"])
	}

	// RFC 7644 Section 3.4.1: the resource is retrievable at its location,
	// and the representation is the one the creation returned.
	fetched := server.request(t, http.MethodGet, strings.TrimPrefix(location, testOrigin), nil, "")
	if fetched.Code != http.StatusOK || fetched.Header().Get("Content-Location") != location {
		t.Fatalf("GET meta.location = %d, Content-Location %q", fetched.Code, fetched.Header().Get("Content-Location"))
	}
	if fetched.Body.String() != recorder.Body.String() {
		t.Errorf("retrieved representation differs from the created one:\n%s\n%s", fetched.Body.String(), recorder.Body.String())
	}
}

// RFC 7644 Section 3.3: "In the request body, attributes whose mutability is
// "readOnly" (see Sections 2.2 and 7 of [RFC7643]) SHALL be ignored." RFC 7643
// Section 3.1: "id" is "always issued by the service provider and MUST NOT be
// specified by the client".
func TestClientCannotSetReadOnlyAttributes(t *testing.T) {
	server := newAuthTestServer(t)
	recorder, user := server.createUser(t, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"readonly.test@example.com",
		"id":"client-chosen-id","password":"`+rand.Text()+`",
		"meta":{"resourceType":"Group","created":"1999-01-01T00:00:00Z","location":"https://elsewhere.example/x","version":"W/\"client\""},
		"groups":[{"value":"g1","display":"Admins"}]}`)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", recorder.Code, recorder.Body.String())
	}
	meta, _ := user["meta"].(map[string]interface{})
	if user["id"] == "client-chosen-id" || user["id"] == "" {
		t.Errorf("id = %v, want one the service provider issued", user["id"])
	}
	if meta["resourceType"] != "User" || meta["version"] != `W/"1"` || !strings.HasPrefix(meta["location"].(string), testResource) {
		t.Errorf("meta = %v, want the service provider's values", meta)
	}
	if created, _ := meta["created"].(string); created == "" || strings.HasPrefix(created, "1999") || meta["lastModified"] != meta["created"] {
		t.Errorf("meta.created = %v, meta.lastModified = %v, want the time of creation", meta["created"], meta["lastModified"])
	}
	if _, present := user["groups"]; present {
		t.Errorf("groups = %v, want none: the client cannot assert membership on the User", user["groups"])
	}
	// RFC 7643 Section 7: "password" has "returned" of "never".
	if strings.Contains(recorder.Body.String(), "password") {
		t.Errorf("the response carries the password attribute: %s", recorder.Body.String())
	}
}

// RFC 7643 Section 4.1.1: userName "MUST be unique across the service
// provider's entire set of Users. This attribute is REQUIRED and is case
// insensitive." RFC 7644 Section 3.3 gives 409 with scimType "uniqueness".
func TestUserNameIsUniqueWithoutRegardToCase(t *testing.T) {
	server := newAuthTestServer(t)
	if recorder, _ := server.createUser(t, testUser); recorder.Code != http.StatusCreated {
		t.Fatalf("first create = %d", recorder.Code)
	}
	recorder, body := server.createUser(t, strings.Replace(testUser, "Resource.Test@example.com", "resource.test@EXAMPLE.com", 1))
	if recorder.Code != http.StatusConflict || body["scimType"] != "uniqueness" || body["status"] != "409" {
		t.Errorf("a userName that differs in case only = %d %v, want 409 uniqueness", recorder.Code, body)
	}

	// The PRECIS rules of RFC 7644 Section 5 map a fullwidth character to its
	// ordinary form, so this is the same name again.
	recorder, body = server.createUser(t, strings.Replace(testUser, "Resource.Test@example.com", "ｒｅｓｏｕｒｃｅ.test@example.com", 1))
	if recorder.Code != http.StatusConflict || body["scimType"] != "uniqueness" {
		t.Errorf("a userName that differs in width only = %d %v, want 409 uniqueness", recorder.Code, body)
	}

	// A name the PRECIS UsernameCaseMapped profile refuses cannot be compared.
	recorder, body = server.createUser(t, strings.Replace(testUser, "Resource.Test@example.com", "resource test", 1))
	if recorder.Code != http.StatusBadRequest || body["scimType"] != "invalidValue" {
		t.Errorf("a userName with a space = %d %v, want 400 invalidValue", recorder.Code, body)
	}
}

// RFC 7643 Section 3 on "schemas": REQUIRED, only the resource type's schema
// and schema extensions, no duplicates.
func TestSchemasAttributeIsChecked(t *testing.T) {
	server := newAuthTestServer(t)
	cases := map[string]struct{ body, scimType string }{
		"no schemas":                                     {`{"userName":"s1@example.com"}`, "invalidValue"},
		"an empty schemas array":                         {`{"schemas":[],"userName":"s0@example.com"}`, "invalidValue"},
		"another resource type's schema":                 {`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"userName":"s2@example.com"}`, "invalidSyntax"},
		"a repeated value":                               {`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"s3@example.com"}`, "invalidSyntax"},
		"the extension without the core":                 {`{"schemas":["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"userName":"s4@example.com"}`, "invalidSyntax"},
		"extension attributes the schemas does not name": {`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"s5@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Security"}}`, "invalidSyntax"},
		"no userName":                                    {`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]}`, "invalidValue"},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			recorder, body := server.createUser(t, testCase.body)
			if recorder.Code != http.StatusBadRequest || body["scimType"] != testCase.scimType || body["status"] != "400" {
				t.Errorf("status = %d, body = %v; want 400 %s", recorder.Code, body, testCase.scimType)
			}
		})
	}

	recorder, user := server.createUser(t, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"userName":"s6@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Security"}}`)
	if recorder.Code != http.StatusCreated || len(user["schemas"].([]interface{})) != 2 {
		t.Errorf("a User with the enterprise extension = %d %v", recorder.Code, user["schemas"])
	}

	// The same for a Group.
	for name, testCase := range map[string]struct{ body, scimType string }{
		"a Group with no schemas":             {`{"displayName":"No Schemas"}`, "invalidValue"},
		"a Group with an empty schemas array": {`{"schemas":[],"displayName":"Empty Schemas"}`, "invalidValue"},
		"a Group with the User schema":        {`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"displayName":"User Schema"}`, "invalidSyntax"},
	} {
		recorder := server.request(t, http.MethodPost, "/scim/v2/Groups", nil, testCase.body)
		if body := scimErrorBody(t, recorder); recorder.Code != http.StatusBadRequest || body["scimType"] != testCase.scimType || body["status"] != "400" {
			t.Errorf("%s = %d %v, want 400 %s", name, recorder.Code, body, testCase.scimType)
		}
	}
}

// RFC 7644 Section 3.14: "If the resource has not changed, the service
// provider simply returns an empty body with a 304 (Not Modified) response
// code."
func TestConditionalRetrieval(t *testing.T) {
	server := newAuthTestServer(t)
	created, user := server.createUser(t, testUser)
	path := "/scim/v2/Users/" + user["id"].(string)
	etag := created.Header().Get("ETag")

	for name, header := range map[string]string{"the current entity-tag": etag, "its opaque value, strong": strings.TrimPrefix(etag, "W/"), "a list that holds it": `W/"0", ` + etag} {
		recorder := server.request(t, http.MethodGet, path, map[string]string{"If-None-Match": header}, "")
		if recorder.Code != http.StatusNotModified || recorder.Body.Len() != 0 || recorder.Header().Get("ETag") != etag {
			t.Errorf("If-None-Match with %s = %d, %d body bytes, ETag %q; want 304 and no body", name, recorder.Code, recorder.Body.Len(), recorder.Header().Get("ETag"))
		}
	}
	if recorder := server.request(t, http.MethodGet, path, map[string]string{"If-None-Match": `W/"0"`}, ""); recorder.Code != http.StatusOK {
		t.Errorf("If-None-Match with another entity-tag = %d, want 200", recorder.Code)
	}
}

// RFC 7644 Section 3.8: 'Service providers MUST support the "Accept" header
// "Accept: application/scim+json" and SHOULD support the header "Accept:
// application/json"'. 'The format defaults to "application/scim+json" if no
// format is specified.'
func TestResponseMediaTypeFollowsAccept(t *testing.T) {
	server := newAuthTestServer(t)
	for accept, want := range map[string]string{
		"":                                ContentTypeSCIM,
		"application/scim+json":           ContentTypeSCIM,
		"*/*":                             ContentTypeSCIM,
		"application/json":                "application/json",
		"application/json; charset=utf-8": "application/json",
		"application/json, application/scim+json":             ContentTypeSCIM,
		"application/json, */*":                               ContentTypeSCIM,
		"application/json, application/scim+json;q=0.9":       "application/json",
		"application/scim+json;q=0.2, application/json;q=0.8": "application/json",
		"application/json;q=0.2, application/scim+json;q=0.8": ContentTypeSCIM,
		"application/scim+json;q=0, application/json":         "application/json",
		"application/json;q=0":                                ContentTypeSCIM,
		"*/*;q=0.1, application/json":                         "application/json",
		"application/json;q=0.5, application/*":               ContentTypeSCIM,
	} {
		headers := map[string]string{}
		if accept != "" {
			headers["Accept"] = accept
		}
		recorder := server.request(t, http.MethodGet, "/scim/v2/Users", headers, "")
		if got := recorder.Header().Get("Content-Type"); recorder.Code != http.StatusOK || got != want {
			t.Errorf("Accept %q: status %d, Content-Type %q, want %q", accept, recorder.Code, got, want)
		}
	}
	// An error response is labelled the same way.
	recorder := server.request(t, http.MethodGet, "/scim/v2/Users/unknown", map[string]string{"Accept": "application/json"}, "")
	if recorder.Code != http.StatusNotFound || recorder.Header().Get("Content-Type") != "application/json" {
		t.Errorf("404 with Accept: application/json has Content-Type %q", recorder.Header().Get("Content-Type"))
	}
}

// meta.created is "The "DateTime" that the resource was added to the service
// provider" (RFC 7643 Section 3.1): replacing the resource does not move it.
func TestReplacingAUserKeepsItsIdentityAndCreationTime(t *testing.T) {
	server := newAuthTestServer(t)
	_, user := server.createUser(t, testUser)
	id := user["id"].(string)
	created := user["meta"].(map[string]interface{})["created"]

	replaced := server.request(t, http.MethodPut, "/scim/v2/Users/"+id, nil,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"another-id","userName":"resource.test@example.com","displayName":"Replaced","groups":[{"value":"g1"}]}`)
	if replaced.Code != http.StatusOK {
		t.Fatalf("PUT = %d: %s", replaced.Code, replaced.Body.String())
	}
	var body map[string]interface{}
	if err := json.Unmarshal(replaced.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	meta := body["meta"].(map[string]interface{})
	if body["id"] != id || meta["created"] != created || meta["version"] != `W/"2"` {
		t.Errorf("after PUT: id %v, created %v (was %v), version %v", body["id"], meta["created"], created, meta["version"])
	}
	if _, present := body["groups"]; present {
		t.Errorf("PUT set groups: %v", body["groups"])
	}
	if replaced.Header().Get("Content-Location") != meta["location"] || replaced.Header().Get("ETag") != meta["version"] {
		t.Errorf("PUT headers: Content-Location %q, ETag %q", replaced.Header().Get("Content-Location"), replaced.Header().Get("ETag"))
	}

	// RFC 7644 Section 3.5.1: 'If an attribute is "required", clients MUST
	// specify the attribute in the PUT request.'
	missing := server.request(t, http.MethodPut, "/scim/v2/Users/"+id, nil, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"displayName":"No userName"}`)
	if missing.Code != http.StatusBadRequest {
		t.Errorf("PUT without userName = %d, want 400", missing.Code)
	}
}

func TestServiceProviderConfigDoesNotClaimPasswordChange(t *testing.T) {
	if GetServiceProviderConfig(testOrigin).ChangePassword.Supported {
		t.Error("changePassword.supported is true, and the password attribute is dropped on input")
	}
}

// RFC 7643 Section 4.1.2 on emails: "Service providers SHOULD canonicalize the
// value according to [RFC5321], e.g., "bjensen@example.com" instead of
// "bjensen@EXAMPLE.COM"."
func TestEmailDomainIsCanonicalized(t *testing.T) {
	server := newAuthTestServer(t)
	recorder, user := server.createUser(t, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"email.test@example.com","emails":[{"value":"BJensen@EXAMPLE.COM","type":"work"}]}`)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", recorder.Code, recorder.Body.String())
	}
	email := user["emails"].([]interface{})[0].(map[string]interface{})
	if email["value"] != "BJensen@example.com" {
		t.Errorf("email value = %v, want the domain in lower case and the local part as sent", email["value"])
	}
}

// RFC 7644 Section 3.5.1: "Because SCIM resource identifiers are assigned by
// the service provider, HTTP PUT MUST NOT be used to create new resources."
func TestPutDoesNotCreate(t *testing.T) {
	server := newAuthTestServer(t)
	for _, target := range [][2]string{
		{"/scim/v2/Users/2819c223-7f76-453a-919d-413861904646", userBody("put.creates@example.com", "")},
		{"/scim/v2/Groups/e9e30dba-f08f-4109-8486-d5c6a331660a", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Put Creates"}`},
	} {
		recorder := server.request(t, http.MethodPut, target[0], nil, target[1])
		if body := scimErrorBody(t, recorder); recorder.Code != http.StatusNotFound || body["status"] != "404" {
			t.Errorf("PUT %s = %d %v, want 404", target[0], recorder.Code, body)
		}
		if recorder := server.request(t, http.MethodGet, target[0], nil, ""); recorder.Code != http.StatusNotFound {
			t.Errorf("GET %s after the PUT = %d, want 404", target[0], recorder.Code)
		}
	}
}

// RFC 7644 Section 3.6: a deleted resource answers 404 to every operation, is
// left out of query results and of conflict calculation, and the DELETE is
// answered 204.
func TestDeletedResourceIsGone(t *testing.T) {
	server := newAuthTestServer(t)
	body := userBody("deleted.user@example.com", `,"displayName":"Deleted User"`)
	_, user := server.createUser(t, body)
	location := "/scim/v2/Users/" + user["id"].(string)

	// "In response to a successful DELETE, the server SHALL return a
	// successful HTTP status code 204 (No Content)."
	if recorder := server.request(t, http.MethodDelete, location, nil, ""); recorder.Code != http.StatusNoContent || recorder.Body.Len() != 0 {
		t.Fatalf("DELETE = %d %q, want 204 and no body", recorder.Code, recorder.Body.String())
	}
	// "MUST return a 404 (Not Found) error code for all operations associated
	// with the previously deleted resource."
	for method, requestBody := range map[string]string{
		http.MethodGet:    "",
		http.MethodPut:    body,
		http.MethodPatch:  `{"schemas":["` + patchURN + `"],"Operations":[{"op":"replace","path":"title","value":"Ghost"}]}`,
		http.MethodDelete: "",
	} {
		recorder := server.request(t, method, location, nil, requestBody)
		if errorBody := scimErrorBody(t, recorder); recorder.Code != http.StatusNotFound || errorBody["status"] != "404" {
			t.Errorf("%s after DELETE = %d %v, want 404", method, recorder.Code, errorBody)
		}
	}
	// "Service providers MUST omit the resource from future query results."
	for _, query := range []string{"/scim/v2/Users?filter=", "/scim/v2/?filter="} {
		recorder := server.request(t, http.MethodGet, query+url.QueryEscape(`userName eq "deleted.user@example.com"`), nil, "")
		if names, list := listed(t, recorder); len(names) != 0 || list["totalResults"] != float64(0) {
			t.Errorf("%s still returns the deleted User: %v", query, names)
		}
	}
	// "the service provider SHOULD NOT consider the deleted resource in
	// conflict calculation."
	again, recreated := server.createUser(t, body)
	if again.Code != http.StatusCreated || recreated["id"] == user["id"] {
		t.Errorf("creating a User with the deleted User's userName = %d, id %v (deleted id %v)", again.Code, recreated["id"], user["id"])
	}
}

// RFC 7644 Section 3.8: "Servers MUST accept requests and be able to return
// JSON-structured responses using UTF-8 encoding [RFC3629]. UTF-8 SHALL be
// the default encoding format."
func TestUTF8IsAcceptedAndReturned(t *testing.T) {
	server := newAuthTestServer(t)
	const displayName = "Zoë Åström 山田 Ωmega 🚲"
	created, user := server.createUser(t, userBody("utf8.user@example.com", `,"displayName":"`+displayName+`","name":{"familyName":"Åström","givenName":"Zoë"}`))
	if created.Code != http.StatusCreated || user["displayName"] != displayName || !utf8.Valid(created.Body.Bytes()) {
		t.Fatalf("POST = %d, displayName %q", created.Code, user["displayName"])
	}
	// No charset parameter is sent, and the body is UTF-8 nonetheless.
	if got := created.Header().Get("Content-Type"); got != ContentTypeSCIM {
		t.Errorf("Content-Type = %q, want %q", got, ContentTypeSCIM)
	}
	recorder := server.request(t, http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`name.familyName eq "åström"`), nil, "")
	if names, _ := listed(t, recorder); !reflect.DeepEqual(names, []string{"utf8.user@example.com"}) {
		t.Errorf("a filter with a non-ASCII value matched %v", names)
	}
	// An escaped form of the same text is the same value.
	escaped, second := server.createUser(t, userBody("utf8.escaped@example.com", `,"displayName":"Zo\u00eb"`))
	if escaped.Code != http.StatusCreated || second["displayName"] != "Zoë" {
		t.Errorf("escaped UTF-8 = %d, displayName %q", escaped.Code, second["displayName"])
	}
}

// RFC 7644 Section 3.13: "When specified, service providers MUST perform the
// operation using the desired version or reject the request. When omitted,
// service providers SHOULD perform the operation using the most recent SCIM
// protocol version supported by the service provider."
func TestProtocolVersionInThePath(t *testing.T) {
	server := newAuthTestServer(t)
	for _, path := range []string{"/scim/v1/Users", "/scim/v3/ServiceProviderConfig", "/scim/v1", "/scim/v2.1/Users"} {
		recorder := server.request(t, http.MethodGet, path, nil, "")
		if body := scimErrorBody(t, recorder); recorder.Code != http.StatusBadRequest || body["scimType"] != "invalidVers" || body["status"] != "400" {
			t.Errorf("GET %s = %d %v, want 400 invalidVers", path, recorder.Code, body)
		}
	}
	// With no version segment, the request is performed as v2: the same
	// endpoints, the same checks, and URIs that carry v2.
	created := server.request(t, http.MethodPost, "/scim/Users", nil, userBody("no.version@example.com", ""))
	var user map[string]interface{}
	_ = json.Unmarshal(created.Body.Bytes(), &user)
	location := created.Header().Get("Location")
	if created.Code != http.StatusCreated || !strings.HasPrefix(location, testResource+"/Users/") {
		t.Fatalf("POST /scim/Users = %d, Location %q", created.Code, location)
	}
	if recorder := server.request(t, http.MethodGet, "/scim/Users/"+user["id"].(string), nil, ""); recorder.Code != http.StatusOK {
		t.Errorf("GET of the User with no version segment = %d", recorder.Code)
	}
	if recorder := server.do(http.MethodGet, "/scim/ServiceProviderConfig", "", ""); recorder.Code != http.StatusOK {
		t.Errorf("GET /scim/ServiceProviderConfig = %d", recorder.Code)
	}
	if recorder := server.do(http.MethodGet, "/scim/Users", "", ""); recorder.Code != http.StatusUnauthorized {
		t.Errorf("GET /scim/Users without credentials = %d, want 401", recorder.Code)
	}
	if recorder := server.request(t, http.MethodGet, "/scim/NoSuchEndpoint", nil, ""); recorder.Code != http.StatusNotFound || scimErrorBody(t, recorder)["status"] != "404" {
		t.Errorf("GET /scim/NoSuchEndpoint = %d", recorder.Code)
	}
}

// RFC 7643 Section 3.1, id: "Each representation of the resource MUST include
// a non-empty "id" value. This identifier MUST be unique across the SCIM
// service provider's entire set of resources. It MUST be a stable,
// non-reassignable identifier", and 'The string "bulkId" is a reserved
// keyword and MUST NOT be used within any unique identifier value.'
func TestResourceIdentifiers(t *testing.T) {
	f := newQueryFixture(t)
	recorder := f.request(t, http.MethodGet, "/scim/v2/?count=200", nil, "")
	var list struct{ Resources []map[string]interface{} }
	if err := json.Unmarshal(recorder.Body.Bytes(), &list); err != nil || len(list.Resources) < 4 {
		t.Fatalf("root query = %d %s", recorder.Code, recorder.Body.String())
	}
	seen := map[string]bool{}
	for _, resource := range list.Resources {
		id, _ := resource["id"].(string)
		if id == "" || seen[id] || strings.Contains(strings.ToLower(id), "bulkid") {
			t.Errorf("id %q is empty, repeated among Users and Groups, or holds the reserved word", id)
		}
		seen[id] = true
	}
	// The id stays through a replacement and a PATCH, and each
	// representation carries it, whatever attributes the client asks for.
	user := "/scim/v2/Users/" + f.charlie
	replaced := f.request(t, http.MethodPut, user, nil, userBody("q.charlie@example.com", `,"displayName":"Charlie Two"`))
	patched := f.patch(t, user, `[{"op":"replace","path":"title","value":"Kept"}]`, nil)
	selected := f.request(t, http.MethodGet, user+"?attributes=title", nil, "")
	for name, response := range map[string]*httptest.ResponseRecorder{"PUT": replaced, "PATCH": patched, "GET with attributes": selected} {
		var resource map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &resource); err != nil || resource["id"] != f.charlie {
			t.Errorf("%s: id = %v, want %s", name, resource["id"], f.charlie)
		}
	}
}

// RFC 7643 Section 2.5: "Unassigned attributes, the null value, or an empty
// array (in the case of a multi-valued attribute) SHALL be considered to be
// equivalent in "state"."
func TestNullAndEmptyArrayAreUnassigned(t *testing.T) {
	server := newAuthTestServer(t)
	created, user := server.createUser(t, userBody("unassigned.user@example.com", `,"nickName":null,"emails":[],"title":"Engineer","phoneNumbers":[{"value":"tel:+1-201-555-0123"}]`))
	if created.Code != http.StatusCreated {
		t.Fatalf("POST = %d %s", created.Code, created.Body.String())
	}
	for _, name := range []string{"nickName", "emails"} {
		if value, present := user[name]; present {
			t.Errorf("%s = %#v in the response, want it unassigned", name, value)
		}
	}
	matches := func(expression string) bool {
		recorder := server.request(t, http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`userName eq "unassigned.user@example.com" and `+expression), nil, "")
		names, _ := listed(t, recorder)
		return len(names) == 1
	}
	if matches("nickName pr") || matches("emails pr") || !matches("title pr") {
		t.Errorf("nickName pr = %v, emails pr = %v, title pr = %v", matches("nickName pr"), matches("emails pr"), matches("title pr"))
	}
	// A replacement that sends null or an empty array clears the value.
	location := "/scim/v2/Users/" + user["id"].(string)
	replaced := server.request(t, http.MethodPut, location, nil, userBody("unassigned.user@example.com", `,"title":null,"phoneNumbers":[]`))
	var after map[string]interface{}
	_ = json.Unmarshal(replaced.Body.Bytes(), &after)
	if replaced.Code != http.StatusOK || after["title"] != nil || after["phoneNumbers"] != nil || matches("title pr") || matches("phoneNumbers pr") {
		t.Errorf("PUT with null and [] = %d, title %v, phoneNumbers %v", replaced.Code, after["title"], after["phoneNumbers"])
	}
}

// RFC 7643 Section 3, schemas: "Value order is not specified and MUST NOT
// impact behavior." Section 2.3.8: "Servers and clients MUST NOT require or
// expect attributes to be in any specific order". Section 2.1: "Attribute
// names are case insensitive".
func TestOrderAndCaseOfNamesDoNotMatter(t *testing.T) {
	server := newAuthTestServer(t)
	extension := `"` + enterpriseURN + `":{"department":"Tour Operations","employeeNumber":"701984"}`
	first, one := server.createUser(t, `{"schemas":["`+userURN+`","`+enterpriseURN+`"],"userName":"order.one@example.com","name":{"givenName":"Barbara","familyName":"Jensen"},`+extension+`}`)
	second, two := server.createUser(t, `{`+extension+`,"NAME":{"FamilyName":"Jensen","givenname":"Barbara"},"UserName":"order.two@example.com","Schemas":["`+enterpriseURN+`","`+userURN+`"]}`)
	if first.Code != http.StatusCreated || second.Code != http.StatusCreated {
		t.Fatalf("POST = %d and %d: %s", first.Code, second.Code, second.Body.String())
	}
	if two["userName"] != "order.two@example.com" || !reflect.DeepEqual(one["name"], two["name"]) || !reflect.DeepEqual(one[enterpriseURN], two[enterpriseURN]) {
		t.Errorf("the same User in another order and case:\n%v\n%v", one, two)
	}
	want := map[string]bool{userURN: true, enterpriseURN: true}
	for _, user := range []map[string]interface{}{one, two} {
		schemas, _ := user["schemas"].([]interface{})
		if len(schemas) != 2 || !want[schemas[0].(string)] || !want[schemas[1].(string)] || schemas[0] == schemas[1] {
			t.Errorf("schemas = %v", user["schemas"])
		}
	}
}

// RFC 7643 Section 3.1, meta: created "MUST be a DateTime", and Section
// 2.3.5 has a DateTime "encoded as a valid xsd:dateTime" that "MUST include
// both a date and a time".
func TestMetaTimestampsAreDateTimes(t *testing.T) {
	server := newAuthTestServer(t)
	_, user := server.createUser(t, userBody("meta.times@example.com", ""))
	location := "/scim/v2/Users/" + user["id"].(string)
	replaced := server.request(t, http.MethodPut, location, nil, userBody("meta.times@example.com", `,"title":"Later"`))
	var after map[string]interface{}
	_ = json.Unmarshal(replaced.Body.Bytes(), &after)
	dateTime := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)
	times := map[string]time.Time{}
	for name, resource := range map[string]map[string]interface{}{"created": user, "replaced": after} {
		meta, _ := resource["meta"].(map[string]interface{})
		for _, attribute := range []string{"created", "lastModified"} {
			value, _ := meta[attribute].(string)
			parsed, err := time.Parse(time.RFC3339Nano, value)
			if err != nil || !dateTime.MatchString(value) {
				t.Errorf("%s: meta.%s = %q is not an xsd:dateTime with a date and a time (%v)", name, attribute, value, err)
			}
			times[name+"."+attribute] = parsed
		}
	}
	if !times["created.created"].Equal(times["created.lastModified"]) || !times["replaced.created"].Equal(times["created.created"]) || times["replaced.lastModified"].Before(times["created.created"]) {
		t.Errorf("timestamps: %v", times)
	}
}

// RFC 7643 Section 4.2: displayName is "A human-readable name for the Group.
// REQUIRED."
func TestGroupNeedsADisplayName(t *testing.T) {
	server := newAuthTestServer(t)
	for name, body := range map[string]string{
		"no displayName":    `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"]}`,
		"empty displayName": `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":""}`,
		"null displayName":  `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":null}`,
	} {
		recorder := server.request(t, http.MethodPost, "/scim/v2/Groups", nil, body)
		refusedAs(t, "a Group with "+name, recorder, scimErrorBody(t, recorder), "invalidValue")
	}
	recorder := server.request(t, http.MethodPost, "/scim/v2/Groups", nil, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Tour Guides"}`)
	var group map[string]interface{}
	_ = json.Unmarshal(recorder.Body.Bytes(), &group)
	if recorder.Code != http.StatusCreated || group["displayName"] != "Tour Guides" || group["meta"].(map[string]interface{})["resourceType"] != "Group" {
		t.Errorf("a Group with a displayName = %d %s", recorder.Code, recorder.Body.String())
	}
}

// RFC 7643 Section 4.1.2, groups: 'the "value" sub-attribute MUST be the
// "id", and the "$ref" sub-attribute must be the URI of the corresponding
// "Group" resources to which the user belongs. Since this attribute has a
// mutability of "readOnly", group membership changes MUST be applied via the
// "Group" Resource'.
func TestUserGroupsNameTheGroupAndChangeThroughIt(t *testing.T) {
	f := newQueryFixture(t)
	user := "/scim/v2/Users/" + f.alpha
	groups, _ := f.get(t, user)["groups"].([]interface{})
	if len(groups) != 1 {
		t.Fatalf("groups = %v, want the one Group alpha is a member of", groups)
	}
	membership := groups[0].(map[string]interface{})
	if membership["value"] != f.group || membership["$ref"] != testResource+"/Groups/"+f.group || membership["display"] != "Query Group" {
		t.Errorf("groups value = %v", membership)
	}
	if got := f.get(t, "/scim/v2/Groups/"+f.group)["id"]; got != membership["value"] {
		t.Errorf("the Group's id = %v, groups.value = %v", got, membership["value"])
	}
	// A change through the User is not applied: a PATCH is refused, and a
	// replacement leaves the membership as the Group has it.
	recorder := f.patch(t, user, `[{"op":"remove","path":"groups"}]`, nil)
	refusedAs(t, "PATCH of groups", recorder, scimErrorBody(t, recorder), "mutability")
	f.request(t, http.MethodPut, user, nil, userBody("q.alpha@example.com", `,"groups":[]`))
	if groups, _ := f.get(t, user)["groups"].([]interface{}); len(groups) != 1 {
		t.Errorf("groups after a PUT that sent none = %v", groups)
	}
	// Through the Group it is.
	if recorder := f.patch(t, "/scim/v2/Groups/"+f.group, `[{"op":"remove","path":"members[value eq \"`+f.alpha+`\"]"}]`, nil); recorder.Code != http.StatusOK {
		t.Fatalf("removing the member = %d", recorder.Code)
	}
	if groups, present := f.get(t, user)["groups"]; present {
		t.Errorf("groups after the Group dropped the member = %v", groups)
	}
}

// RFC 7643 Section 4.1.1, userName: "Each User MUST include a non-empty
// userName value."
func TestUserNameIsNotEmpty(t *testing.T) {
	f := newQueryFixture(t)
	user := "/scim/v2/Users/" + f.charlie
	for name, testCase := range map[string]struct {
		recorder *httptest.ResponseRecorder
		scimType string
	}{
		"POST with an empty userName": {f.request(t, http.MethodPost, "/scim/v2/Users", nil, userBody("", "")), "invalidValue"},
		"POST with a null userName":   {f.request(t, http.MethodPost, "/scim/v2/Users", nil, `{"schemas":["`+userURN+`"],"userName":null}`), "invalidValue"},
		"PUT with an empty userName":  {f.request(t, http.MethodPut, user, nil, userBody("", `,"displayName":"Charlie"`)), "invalidValue"},
		"PATCH to an empty userName":  {f.patch(t, user, `[{"op":"replace","path":"userName","value":""}]`, nil), "invalidValue"},
		// RFC 7644 Section 3.5.2.2: a required attribute that is removed
		// gives 'a "scimType" error code of "mutability"'.
		"PATCH that removes userName": {f.patch(t, user, `[{"op":"remove","path":"userName"}]`, nil), "mutability"},
	} {
		if body := scimErrorBody(t, testCase.recorder); testCase.recorder.Code != http.StatusBadRequest || body["status"] != "400" || body["scimType"] != testCase.scimType {
			t.Errorf("%s = %d %v, want 400 %s", name, testCase.recorder.Code, body, testCase.scimType)
		}
	}
	if got := f.get(t, user)["userName"]; got != "q.charlie@example.com" {
		t.Errorf("userName = %v after the refused changes", got)
	}
}

// RFC 7643 Section 4.1.1, password: "The cleartext value or the hashed value
// of a password SHALL NOT be returnable by a service provider", and Section
// 9.2: "password values MUST NOT be stored in cleartext form." This service
// provider drops the value: it is in no response and in no file of the store.
func TestPasswordIsNeverReturnedOrStored(t *testing.T) {
	server := newAuthTestServer(t)
	// A value drawn for the test; it is no credential of any system.
	password := rand.Text()
	created, user := server.createUser(t, userBody("secret.holder@example.com", `,"password":"`+password+`"`))
	if created.Code != http.StatusCreated {
		t.Fatalf("POST = %d %s", created.Code, created.Body.String())
	}
	location := "/scim/v2/Users/" + user["id"].(string)
	search, _ := json.Marshal(map[string]interface{}{"schemas": []string{searchURN}, "filter": `userName eq "secret.holder@example.com"`, "attributes": []string{"password", "userName"}})
	for name, recorder := range map[string]*httptest.ResponseRecorder{
		"POST":                         created,
		"GET":                          server.request(t, http.MethodGet, location, nil, ""),
		"GET with attributes=password": server.request(t, http.MethodGet, location+"?attributes=password", nil, ""),
		"a query":                      server.request(t, http.MethodGet, "/scim/v2/Users?attributes=password&filter="+url.QueryEscape(`userName eq "secret.holder@example.com"`), nil, ""),
		"a POST query":                 server.request(t, http.MethodPost, "/scim/v2/Users/.search", nil, string(search)),
		"PUT":                          server.request(t, http.MethodPut, location, nil, userBody("secret.holder@example.com", `,"password":"`+password+`","title":"Kept"`)),
		"PATCH": server.request(t, http.MethodPatch, location, nil,
			`{"schemas":["`+patchURN+`"],"Operations":[{"op":"replace","path":"password","value":"`+password+`"},{"op":"replace","path":"title","value":"Still kept"}]}`),
	} {
		if recorder.Code >= 300 || strings.Contains(recorder.Body.String(), `"password"`) || strings.Contains(recorder.Body.String(), password) {
			t.Errorf("%s = %d and its body names the password: %s", name, recorder.Code, recorder.Body.String())
		}
	}
	files, err := os.ReadDir(os.Getenv("SCIM_DATA_DIR"))
	if err != nil || len(files) == 0 {
		t.Fatalf("the store's directory: %v, %d files", err, len(files))
	}
	for _, file := range files {
		content, err := os.ReadFile(filepath.Join(os.Getenv("SCIM_DATA_DIR"), file.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", file.Name(), err)
		}
		if bytes.Contains(content, []byte(password)) {
			t.Errorf("%s holds the password in cleartext", file.Name())
		}
	}
}

// The same rule for a readOnly sub-attribute of an attribute a client may
// write. RFC 7644 Section 3.3: "In the request body, attributes whose
// mutability is "readOnly" (see Sections 2.2 and 7 of [RFC7643]) SHALL be
// ignored." Section 3.5.1 on PUT: "Any values provided SHALL be ignored." RFC
// 7643 Section 4.3 on manager.displayName: 'This attribute is OPTIONAL, and
// mutability is "readOnly".'
func TestReadOnlySubAttributesAreIgnored(t *testing.T) {
	server := newAuthTestServer(t)
	_, lead := server.createUser(t, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"readonly.lead@example.com","displayName":"Lead Of The Team"}`)
	leadID, _ := lead["id"].(string)
	decode := func(recorder *httptest.ResponseRecorder, want int) map[string]interface{} {
		t.Helper()
		var body map[string]interface{}
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || recorder.Code != want {
			t.Fatalf("status = %d, want %d: %s", recorder.Code, want, recorder.Body.String())
		}
		return body
	}

	report := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","` + enterpriseURN + `"],"userName":"readonly.report@example.com",
		"` + enterpriseURN + `":{"manager":{"value":"` + leadID + `","displayName":"Chosen By The Client"}}}`
	managerOf := func(user map[string]interface{}) interface{} {
		extension, _ := user[enterpriseURN].(map[string]interface{})
		manager, _ := extension["manager"].(map[string]interface{})
		return manager["displayName"]
	}
	created := decode(server.request(t, http.MethodPost, "/scim/v2/Users", nil, report), http.StatusCreated)
	path := "/scim/v2/Users/" + created["id"].(string)
	replaced := decode(server.request(t, http.MethodPut, path, nil, report), http.StatusOK)
	patchOp := func(operation string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + operation + `]}`
	}
	patched := decode(server.request(t, http.MethodPatch, path, nil, patchOp(`{"op":"replace","path":"`+enterpriseURN+`:manager","value":{"value":"`+leadID+`","displayName":"Chosen By The Client"}}`)), http.StatusOK)
	read := decode(server.request(t, http.MethodGet, path, nil, ""), http.StatusOK)
	for name, user := range map[string]map[string]interface{}{"POST": created, "PUT": replaced, "PATCH": patched, "GET": read} {
		if managerOf(user) != "Lead Of The Team" {
			t.Errorf("%s: manager.displayName = %v, want the manager's own displayName", name, managerOf(user))
		}
	}

	group := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Read Only Members","members":[{"value":"` + leadID + `","display":"Chosen By The Client"}]}`
	displayOf := func(group map[string]interface{}) interface{} {
		members, _ := group["members"].([]interface{})
		if len(members) != 1 {
			return nil
		}
		return members[0].(map[string]interface{})["display"]
	}
	createdGroup := decode(server.request(t, http.MethodPost, "/scim/v2/Groups", nil, group), http.StatusCreated)
	path = "/scim/v2/Groups/" + createdGroup["id"].(string)
	replacedGroup := decode(server.request(t, http.MethodPut, path, nil, group), http.StatusOK)
	patchedGroup := decode(server.request(t, http.MethodPatch, path, nil, patchOp(`{"op":"replace","path":"members","value":[{"value":"`+leadID+`","display":"Chosen By The Client"}]}`)), http.StatusOK)
	readGroup := decode(server.request(t, http.MethodGet, path, nil, ""), http.StatusOK)
	for name, group := range map[string]map[string]interface{}{"POST": createdGroup, "PUT": replacedGroup, "PATCH": patchedGroup, "GET": readGroup} {
		if displayOf(group) != "Lead Of The Team" {
			t.Errorf("%s: members.display = %v, want the member's own displayName", name, displayOf(group))
		}
	}
}

// RFC 7644 Section 3.5.1: for readWrite attributes, "Any values provided
// SHALL replace the existing attribute values.", and for readOnly attributes,
// "Any values provided SHALL be ignored."
func TestReplaceTakesTheNewValuesAndIgnoresMeta(t *testing.T) {
	server := newAuthTestServer(t)
	_, created := server.createUser(t, userBody("replace.values@example.com", `,"displayName":"Before","title":"Engineer","emails":[{"value":"before@example.com","type":"work"}]`))
	path := "/scim/v2/Users/" + created["id"].(string)
	recorder := server.request(t, http.MethodPut, path, nil, userBody("replace.values@example.com",
		`,"displayName":"After","emails":[{"value":"after@example.com","type":"home"}],"meta":{"created":"1999-01-01T00:00:00Z","lastModified":"1999-01-01T00:00:00Z","version":"W/\"client\"","resourceType":"Group"}`))
	var replaced map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &replaced); err != nil || recorder.Code != http.StatusOK {
		t.Fatalf("PUT = %d %s", recorder.Code, recorder.Body.String())
	}
	emails, _ := replaced["emails"].([]interface{})
	if replaced["displayName"] != "After" || replaced["title"] != nil || len(emails) != 1 || emails[0].(map[string]interface{})["value"] != "after@example.com" {
		t.Errorf("the replaced User = %v, want the new displayName and emails and no title", replaced)
	}
	before, after := created["meta"].(map[string]interface{}), replaced["meta"].(map[string]interface{})
	if after["created"] != before["created"] || after["resourceType"] != "User" || after["version"] != `W/"2"` || strings.HasPrefix(after["lastModified"].(string), "1999") {
		t.Errorf("meta = %v after a PUT that sent its own, was %v", after, before)
	}
}

// Every answer of a SCIM endpoint is recorded once in the Looking Glass
// session the request names, under the section that governs the request.
func TestEveryAnswerIsRecordedInLookingGlass(t *testing.T) {
	server := newAuthTestServer(t)
	engine := lookingglass.NewEngine()
	t.Cleanup(engine.Stop)
	server.plugin.lookingGlass = engine
	session, _, err := engine.CreateSession("scim", "test")
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	_, user := server.createUser(t, testUser)
	id, _ := user["id"].(string)
	version, _ := user["meta"].(map[string]interface{})["version"].(string)
	userPath := "/scim/v2/Users/" + id

	for _, test := range []struct {
		method, path, body string
		headers            map[string]string
		status             int
		title, reference   string
	}{
		{method: http.MethodGet, path: "/scim/v2/ServiceProviderConfig", status: 200, title: "SCIM Service Provider Configuration Returned", reference: "RFC 7644 Section 4"},
		{method: http.MethodGet, path: "/scim/v2/ResourceTypes", status: 200, title: "SCIM Resource Types Returned", reference: "RFC 7644 Section 4"},
		{method: http.MethodGet, path: "/scim/v2/ResourceTypes/User", status: 200, title: "SCIM Resource Type Returned", reference: "RFC 7644 Section 4"},
		{method: http.MethodGet, path: "/scim/v2/ResourceTypes/Device", status: 404, title: "SCIM Request Refused", reference: "RFC 7644 Section 4"},
		{method: http.MethodGet, path: "/scim/v2/Schemas", status: 200, title: "SCIM Schemas Returned", reference: "RFC 7644 Section 4"},
		{method: http.MethodGet, path: "/scim/v2/Schemas?filter=" + url.QueryEscape(`name eq "User"`), status: 403, title: "SCIM Request Refused", reference: "RFC 7644 Section 4"},
		{method: http.MethodGet, path: "/scim/v2/Schemas/" + SchemaURNUser, status: 200, title: "SCIM Schema Returned", reference: "RFC 7644 Section 4"},
		{method: http.MethodGet, path: "/scim/v2/Schemas/urn:example:unknown", status: 404, title: "SCIM Request Refused", reference: "RFC 7644 Section 4"},
		{method: http.MethodGet, path: "/scim/v2/Me", status: 501, title: "SCIM Request Refused", reference: "RFC 7644 Section 3.11"},
		{method: http.MethodGet, path: "/scim/v2/Devices", status: 404, title: "SCIM Request Refused", reference: "RFC 7644 Section 3.12"},
		{method: http.MethodDelete, path: "/scim/v2/Schemas", status: 405, title: "SCIM Request Refused", reference: "RFC 7644 Section 3.12"},
		{method: http.MethodGet, path: userPath, status: 200, title: "SCIM User Retrieved", reference: "RFC 7644 Section 3.4.1"},
		{method: http.MethodGet, path: userPath, headers: map[string]string{"If-None-Match": version}, status: 304, title: "SCIM Resource Not Modified", reference: "RFC 7644 Section 3.14"},
		{method: http.MethodGet, path: "/scim/v2/Users/unknown", status: 404, title: "SCIM Request Refused", reference: "RFC 7644 Section 3.4.1"},
		{method: http.MethodGet, path: userPath + "?attributes=userName&excludedAttributes=name", status: 400, title: "SCIM Request Refused", reference: "RFC 7644 Section 3.9"},
		{method: http.MethodDelete, path: userPath, headers: map[string]string{"If-Match": `W/"99"`}, status: 412, title: "SCIM Request Refused", reference: "RFC 7644 Section 3.14"},
		{method: http.MethodPost, path: "/scim/v2/Users", body: `{"schemas":["` + SchemaURNUser + `"]}`, status: 400, title: "SCIM Request Refused", reference: "RFC 7644 Section 3.3"},
		{method: http.MethodPut, path: "/scim/v2/Groups/unknown", body: `{"schemas":["` + SchemaURNGroup + `"],"displayName":"Readers"}`, status: 404, title: "SCIM Request Refused", reference: "RFC 7644 Section 3.5.1"},
		{method: http.MethodDelete, path: "/scim/v2/Groups/unknown", status: 404, title: "SCIM Request Refused", reference: "RFC 7644 Section 3.6"},
		{method: http.MethodPost, path: "/scim/v2/Bulk", body: `{"schemas":["` + SchemaURNBulkRequest + `"],"Operations":[]}`, status: 400, title: "SCIM Request Refused", reference: "RFC 7644 Section 3.7"},
	} {
		before := len(session.Events)
		headers := map[string]string{"X-Looking-Glass-Session": session.ID}
		for name, value := range test.headers {
			headers[name] = value
		}
		recorder := server.request(t, test.method, test.path, headers, test.body)
		if recorder.Code != test.status {
			t.Errorf("%s %s = %d, want %d: %s", test.method, test.path, recorder.Code, test.status, recorder.Body.String())
			continue
		}
		var recorded []lookingglass.Event
		for _, event := range session.Events[before:] {
			if event.Type != lookingglass.EventTypeTokenValidated {
				recorded = append(recorded, event)
			}
		}
		if len(recorded) != 1 {
			t.Errorf("%s %s recorded %d events, want 1: %+v", test.method, test.path, len(recorded), recorded)
			continue
		}
		event := recorded[0]
		if event.Title != test.title || len(event.Annotations) != 1 || event.Annotations[0].Reference != test.reference {
			t.Errorf("%s %s recorded %q with %+v, want %q under %s", test.method, test.path, event.Title, event.Annotations, test.title, test.reference)
		}
		// A refusal carries what the client was sent.
		if test.status >= 400 {
			var sent map[string]interface{}
			if err := json.Unmarshal(recorder.Body.Bytes(), &sent); err != nil {
				t.Fatalf("%s %s: error body is not JSON: %v", test.method, test.path, err)
			}
			if event.Type != lookingglass.EventTypeSecurityWarning || event.Data["status"] != test.status || event.Data["detail"] != sent["detail"] {
				t.Errorf("%s %s recorded %s %+v, the client was sent %+v", test.method, test.path, event.Type, event.Data, sent)
			}
		}
	}
}

// RFC 7644 Table 9, invalidSyntax: "The request body message structure was
// invalid or did not conform to the request schema." The detail names the
// attribute and the JSON type it was given.
func TestAMistypedValueIsNamedInTheError(t *testing.T) {
	server := newAuthTestServer(t)
	_, user := server.createUser(t, testUser)
	id, _ := user["id"].(string)
	for _, test := range []struct{ method, path, body, scimType, detail string }{
		{http.MethodPost, "/scim/v2/Users", userBody("mistyped.one@example.com", `,"displayName":5`), ErrorTypeInvalidSyntax, `Invalid JSON: "displayName" does not take a JSON number`},
		{http.MethodPost, "/scim/v2/Users", userBody("mistyped.two@example.com", `,"name":{"givenName":["A"]}`), ErrorTypeInvalidSyntax, `Invalid JSON: "name.givenName" does not take a JSON array`},
		{http.MethodPut, "/scim/v2/Users/" + id, userBody("mistyped.three@example.com", `,"emails":"a@example.com"`), ErrorTypeInvalidSyntax, `Invalid JSON: "emails" does not take a JSON string`},
		{http.MethodPost, "/scim/v2/Users", `["` + SchemaURNUser + `"]`, ErrorTypeInvalidSyntax, `Invalid JSON: the message is a JSON array`},
		{http.MethodPost, "/scim/v2/Groups", `{"schemas":["` + SchemaURNGroup + `"],"displayName":"Readers","members":{"value":"1"}}`, ErrorTypeInvalidSyntax, `Invalid JSON: "members" does not take a JSON object`},
		{http.MethodPost, "/scim/v2/.search", `{"schemas":["` + SchemaURNSearchRequest + `"],"count":"ten"}`, ErrorTypeInvalidSyntax, `Invalid JSON: "count" does not take a JSON string`},
		{http.MethodPost, "/scim/v2/Bulk", `{"schemas":["` + SchemaURNBulkRequest + `"],"Operations":{}}`, ErrorTypeInvalidSyntax, `Invalid JSON: "Operations" does not take a JSON object`},
	} {
		recorder := server.request(t, test.method, test.path, nil, test.body)
		var sent map[string]interface{}
		if err := json.Unmarshal(recorder.Body.Bytes(), &sent); err != nil {
			t.Fatalf("%s %s: error body is not JSON: %v", test.method, test.path, err)
		}
		if recorder.Code != http.StatusBadRequest || sent["scimType"] != test.scimType || sent["detail"] != test.detail {
			t.Errorf("%s %s %s = %d %v %q, want 400 %s %q", test.method, test.path, test.body, recorder.Code, sent["scimType"], sent["detail"], test.scimType, test.detail)
		}
	}
}
