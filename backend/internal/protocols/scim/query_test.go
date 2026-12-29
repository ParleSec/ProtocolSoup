package scim

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const (
	enterpriseURN = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	searchURN     = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"
)

// queryFixture is three Users and a Group to query. The demo users the store
// seeds are there too, so every filter below also names the fixture.
type queryFixture struct {
	*authTestServer
	alpha, bravo, charlie string // ids
	group                 string
}

func newQueryFixture(t *testing.T) *queryFixture {
	t.Helper()
	f := &queryFixture{authTestServer: newAuthTestServer(t)}
	create := func(body string) string {
		recorder, resource := f.createUser(t, body)
		if recorder.Code != http.StatusCreated {
			t.Fatalf("create: %d %s", recorder.Code, recorder.Body.String())
		}
		return resource["id"].(string)
	}
	f.alpha = create(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","` + enterpriseURN + `"],"userName":"q.alpha@example.com",
		"name":{"givenName":"Zed","familyName":"Alpha"},"displayName":"Alpha","title":"Engineer","active":true,
		"emails":[{"value":"alpha@work.example.com","type":"work","primary":true},{"value":"alpha@home.example.com","type":"home"}],
		"` + enterpriseURN + `":{"department":"Security","employeeNumber":"701"}}`)
	f.bravo = create(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"Q.Bravo@example.com",
		"name":{"givenName":"amy","familyName":"Bravo"},"displayName":"bravo","active":false,
		"emails":[{"value":"bravo@work.example.com","type":"work"}]}`)
	f.charlie = create(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"q.charlie@example.com","displayName":"Charlie"}`)
	recorder := f.request(t, http.MethodPost, "/scim/v2/Groups", nil,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Query Group","members":[{"value":"`+f.alpha+`"}]}`)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("create group: %d %s", recorder.Code, recorder.Body.String())
	}
	var group map[string]interface{}
	_ = json.Unmarshal(recorder.Body.Bytes(), &group)
	f.group = group["id"].(string)
	return f
}

// listed decodes a list response into the userName or displayName of each
// resource, in the order returned.
func listed(t *testing.T, recorder *httptest.ResponseRecorder) ([]string, map[string]interface{}) {
	t.Helper()
	var list map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &list); err != nil {
		t.Fatalf("not JSON: %s", recorder.Body.String())
	}
	names := []string{}
	resources, _ := list["Resources"].([]interface{})
	for _, raw := range resources {
		resource := raw.(map[string]interface{})
		if name, ok := resource["userName"].(string); ok {
			names = append(names, name)
		} else {
			names = append(names, resource["displayName"].(string))
		}
	}
	return names, list
}

func (f *queryFixture) filter(t *testing.T, expression, extra string) *httptest.ResponseRecorder {
	t.Helper()
	return f.request(t, http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(expression)+extra, nil, "")
}

const mine = `userName sw "q." and `

// RFC 7644 Section 3.4.2.2, Tables 3 to 5 and the rules that follow them.
func TestFilterOperators(t *testing.T) {
	f := newQueryFixture(t)
	alpha, bravo, charlie := "q.alpha@example.com", "Q.Bravo@example.com", "q.charlie@example.com"
	cases := []struct {
		name, filter string
		want         []string
	}{
		// "When comparing attributes of type String, the case sensitivity for
		// String type attributes SHALL be determined by the attribute's
		// "caseExact" characteristic".
		{"eq is case insensitive for userName", `userName eq "Q.ALPHA@EXAMPLE.COM"`, []string{alpha}},
		// RFC 7644 Section 5: userName is compared with the PRECIS rules, which
		// map fullwidth characters to their ordinary form.
		{"eq on userName uses PRECIS", `userName eq "ｑ.ａｌｐｈａ@example.com"`, []string{alpha}},
		{"eq is case exact for id", `id eq "` + strings.ToUpper(f.alpha) + `"`, nil},
		{"eq on id", `id eq "` + f.alpha + `"`, []string{alpha}},
		// "Attribute names and attribute operators used in filters are case
		// insensitive."
		{"attribute name in another case", `USERNAME eq "q.alpha@example.com"`, []string{alpha}},
		{"operator in another case", `userName Eq "q.alpha@example.com"`, []string{alpha}},
		{"ne", mine + `userName ne "q.alpha@example.com"`, []string{bravo, charlie}},
		{"co", `userName co "q.char"`, []string{charlie}},
		{"sw", `userName sw "q."`, []string{alpha, bravo, charlie}},
		{"ew", mine + `userName ew "bravo@example.com"`, []string{bravo}},
		{"pr", mine + `title pr`, []string{alpha}},
		{"pr on a sub-attribute", mine + `name.givenName pr`, []string{alpha, bravo}},
		{"pr on a complex attribute", mine + `name pr`, []string{alpha, bravo}},
		{"sub-attribute", `name.familyName eq "alpha"`, []string{alpha}},
		{"boolean", mine + `active eq false`, []string{bravo}},
		// "if any of the values of the specified attribute match the specified
		// criterion".
		{"multi-valued sub-attribute", `emails.value co "@home.example"`, []string{alpha}},
		{"multi-valued attribute by its value", `emails co "bravo@work"`, []string{bravo}},
		{"multi-valued type", mine + `emails.type eq "home"`, []string{alpha}},
		// "expressions MUST be applied to the same value of a parent
		// attribute".
		{"value filter on one value", `emails[type eq "work" and value co "alpha@"]`, []string{alpha}},
		{"value filter across two values", `emails[type eq "home" and value co "alpha@work"]`, nil},
		// "not" takes precedence over "and", which takes precedence over "or".
		{"and binds tighter than or", `userName eq "q.alpha@example.com" or userName eq "q.charlie@example.com" and displayName eq "Charlie"`, []string{alpha, charlie}},
		{"grouping", `(userName eq "q.alpha@example.com" or userName eq "q.charlie@example.com") and displayName eq "Charlie"`, []string{charlie}},
		{"not", mine + `not (displayName eq "charlie")`, []string{alpha, bravo}},
		{"schema URI on a core attribute", `urn:ietf:params:scim:schemas:core:2.0:User:userName eq "q.alpha@example.com"`, []string{alpha}},
		{"schema URI and a sub-attribute", `urn:ietf:params:scim:schemas:core:2.0:User:name.familyName eq "Bravo"`, []string{bravo}},
		{"extension attribute", mine + enterpriseURN + `:department eq "security"`, []string{alpha}},
		{"extension attribute without its URI", mine + `employeeNumber eq "701"`, []string{alpha}},
		{"meta.resourceType", mine + `meta.resourceType eq "User"`, []string{alpha, bravo, charlie}},
		// "for DateTime types, it is a chronological comparison."
		{"dateTime gt", mine + `meta.lastModified gt "2020-01-01T00:00:00Z"`, []string{alpha, bravo, charlie}},
		{"dateTime gt with an offset", mine + `meta.lastModified gt "2020-01-01T10:00:00+10:00"`, []string{alpha, bravo, charlie}},
		{"dateTime lt", mine + `meta.lastModified lt "2020-01-01T00:00:00Z"`, nil},
		// "For string attribute types, this is a lexicographical comparison".
		{"string gt", mine + `userName gt "q.b"`, []string{bravo, charlie}},
		{"string le", mine + `displayName le "alpha"`, []string{alpha}},
		// An undefined attribute has no value: "a presence or equality filter
		// for an undefined attribute evaluates to false".
		{"undefined attribute eq", `shoeSize eq "9"`, nil},
		{"undefined attribute pr", `shoeSize pr`, nil},
		{"null for no value", mine + `title eq null`, []string{bravo, charlie}},
		{"derived groups attribute", `groups.display eq "query group"`, []string{alpha}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			recorder := f.filter(t, testCase.filter, "")
			if recorder.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", recorder.Code, recorder.Body.String())
			}
			got, list := listed(t, recorder)
			sort.Strings(got)
			want := append([]string{}, testCase.want...)
			sort.Strings(want)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("matched %v, want %v", got, want)
			}
			// "A query that does not return any matches SHALL return success
			// (HTTP status code 200) with "totalResults" set to a value of 0."
			if list["totalResults"] != float64(len(want)) {
				t.Errorf("totalResults = %v, want %d", list["totalResults"], len(want))
			}
			if schemas, _ := list["schemas"].([]interface{}); len(schemas) != 1 || schemas[0] != SchemaURNListResponse {
				t.Errorf("schemas = %v", list["schemas"])
			}
		})
	}
}

// "Providers MUST decline to filter results if the specified filter operation
// is not recognized and return an HTTP 400 error with a "scimType" error of
// "invalidFilter"". Table 3: for gt, ge, lt and le, "Boolean and Binary
// attributes SHALL cause a failed response (HTTP status code 400) with
// "scimType" of "invalidFilter"."
func TestInvalidFiltersAreRefused(t *testing.T) {
	f := newQueryFixture(t)
	for name, filter := range map[string]string{
		"an unknown operator":                  `userName regex "a.*"`,
		"gt on a boolean":                      `active gt true`,
		"gt on a binary":                       `x509Certificates gt "a"`,
		"ge on a binary in a value filter":     `x509Certificates[value ge "a"]`,
		"a boolean compared in a value filter": `emails[primary eq "true"]`,
		// "The expression within square brackets ("[" and "]") MUST be a
		// valid filter expression based upon sub-attributes of the parent
		// attribute."
		"no sub-attribute in a value filter": `emails[shoeSize eq "9"]`,
		"a path in a value filter":           `emails[name.givenName eq "Zed"]`,
		// "SCIM filters MUST conform to the following ABNF [RFC5234] rules":
		// attrExp = attrPath SP compareOp SP compValue.
		"no space before the value":            `userName eq"q.alpha@example.com"`,
		"no space after the value":             `userName eq "q.alpha@example.com"and active eq true`,
		"no space before and":                  `(title pr)and (userName pr)`,
		"no space after or":                    `(title pr) or(userName pr)`,
		"no space after a square bracket":      `emails[type eq "work"]and active eq true`,
		"a space inside a bracket":             `( title pr)`,
		"a space before a closing bracket":     `emails[type eq "work" ]`,
		"a space before a square bracket":      `emails [type eq "work"]`,
		"two spaces":                           `userName  pr`,
		"a sub-attribute after a value filter": `emails[type eq "work"].value pr`,
		"a space at the end":                   `userName pr `,
		"a tab between the parts":              "userName\teq \"q.alpha@example.com\"",
		"a line break in the filter":           "userName eq \"q.alpha@example.com\"\nand active eq true",
		"le on a boolean":                      `active le false`,
		"a string that is not closed":          `userName eq "abc`,
		"an empty filter":                      ``,
		"no value":                             `userName eq`,
		"no operator":                          `userName`,
		"an unbalanced bracket":                `(userName eq "a"`,
		"not without brackets":                 `not userName eq "a"`,
		"a value that is not JSON":             `userName eq abc`,
		"a boolean compared with a string":     `active eq "true"`,
		"a string compared with a number":      `userName eq 5`,
		"a dateTime that is not one":           `meta.created gt "yesterday"`,
		"a complex attribute compared":         `name eq "Alpha"`,
		"a value filter on a simple attribute": `userName[value eq "a"]`,
		"an attribute name that is not one":    `user name eq "a"`,
	} {
		t.Run(name, func(t *testing.T) {
			recorder := f.filter(t, filter, "")
			body := scimErrorBody(t, recorder)
			detail, _ := body["detail"].(string)
			if recorder.Code != http.StatusBadRequest || body["scimType"] != "invalidFilter" || body["status"] != "400" || detail == "" {
				t.Errorf("status = %d, body = %v; want 400 invalidFilter with a detail", recorder.Code, body)
			}
		})
	}

	// The answer does not depend on the resources held: a query over no
	// Group is refused as it is over many.
	server := newAuthTestServer(t)
	var held struct {
		Resources []struct {
			ID string `json:"id"`
		} `json:"Resources"`
	}
	if err := json.Unmarshal(server.request(t, http.MethodGet, "/scim/v2/Groups", nil, "").Body.Bytes(), &held); err != nil {
		t.Fatal(err)
	}
	for _, group := range held.Resources {
		server.request(t, http.MethodDelete, "/scim/v2/Groups/"+group.ID, nil, "")
	}
	if names, _ := listed(t, server.request(t, http.MethodGet, "/scim/v2/Groups", nil, "")); len(names) != 0 {
		t.Fatalf("Groups are still held: %v", names)
	}
	recorder := server.request(t, http.MethodGet, "/scim/v2/Groups?filter="+url.QueryEscape(`displayName eq 5`), nil, "")
	if body := scimErrorBody(t, recorder); recorder.Code != http.StatusBadRequest || body["scimType"] != "invalidFilter" {
		t.Errorf("a string compared with a number, no Group held = %d %v, want 400 invalidFilter", recorder.Code, body)
	}
}

// RFC 7644 Section 3.4.2.3.
func TestSorting(t *testing.T) {
	f := newQueryFixture(t)
	alpha, bravo, charlie := "q.alpha@example.com", "Q.Bravo@example.com", "q.charlie@example.com"
	cases := []struct {
		name, parameters string
		want             []string
	}{
		// 'If a value for "sortBy" is provided and no "sortOrder" is
		// specified, "sortOrder" SHALL default to ascending.' userName is case
		// insensitive, so "Q.Bravo" sorts between the other two.
		{"ascending by default", "&sortBy=userName", []string{alpha, bravo, charlie}},
		{"descending", "&sortBy=userName&sortOrder=descending", []string{charlie, bravo, alpha}},
		{"case insensitive", "&sortBy=displayName", []string{alpha, bravo, charlie}},
		// "they are ordered last if ascending and first if descending."
		{"no data last when ascending", "&sortBy=name.givenName", []string{bravo, alpha, charlie}},
		{"no data first when descending", "&sortBy=name.givenName&sortOrder=descending", []string{charlie, alpha, bravo}},
		// "resources are sorted by the value of the primary attribute (see
		// Section 2.4 of [RFC7643]), if any, or else the first value in the
		// list, if any."
		{"multi-valued by its primary value", "&sortBy=emails", []string{alpha, bravo, charlie}},
		{"dateTime", "&sortBy=meta.created&sortOrder=descending", []string{charlie, bravo, alpha}},
		{"an attribute no resource has", "&sortBy=nickName", []string{alpha, bravo, charlie}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			recorder := f.filter(t, `userName sw "q."`, testCase.parameters)
			got, _ := listed(t, recorder)
			if recorder.Code != http.StatusOK || !reflect.DeepEqual(got, testCase.want) {
				t.Errorf("status %d, order %v, want %v", recorder.Code, got, testCase.want)
			}
		})
	}
	// 'Allowed values are "ascending" and "descending".'
	if recorder := f.filter(t, `userName sw "q."`, "&sortBy=userName&sortOrder=sideways"); recorder.Code != http.StatusBadRequest {
		t.Errorf("sortOrder=sideways = %d, want 400", recorder.Code)
	}
}

// RFC 7644 Section 3.4.2.4, Table 6.
func TestPagination(t *testing.T) {
	f := newQueryFixture(t)
	base := `userName sw "q."`
	cases := []struct {
		name, parameters    string
		want                []string
		startIndex, perPage float64
	}{
		{"a page", "&sortBy=userName&startIndex=2&count=1", []string{"Q.Bravo@example.com"}, 2, 1},
		// startIndex: "A value less than 1 SHALL be interpreted as 1."
		{"startIndex 0", "&sortBy=userName&startIndex=0&count=1", []string{"q.alpha@example.com"}, 1, 1},
		{"startIndex negative", "&sortBy=userName&startIndex=-5&count=1", []string{"q.alpha@example.com"}, 1, 1},
		// count: 'A value of "0" indicates that no resource results are to be
		// returned except for "totalResults".'
		{"count 0", "&count=0", []string{}, 1, 0},
		// 'A negative value SHALL be interpreted as "0".'
		{"count negative", "&count=-3", []string{}, 1, 0},
		{"startIndex past the end", "&startIndex=50", []string{}, 50, 0},
		// "SHOULD ignore any query parameters they do not recognize".
		{"an unknown parameter", "&sortBy=userName&count=1&frobnicate=1", []string{"q.alpha@example.com"}, 1, 1},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			recorder := f.filter(t, base, testCase.parameters)
			got, list := listed(t, recorder)
			if recorder.Code != http.StatusOK || !reflect.DeepEqual(got, testCase.want) {
				t.Fatalf("status %d, resources %v, want %v", recorder.Code, got, testCase.want)
			}
			if list["totalResults"] != float64(3) || list["startIndex"] != testCase.startIndex || list["itemsPerPage"] != testCase.perPage {
				t.Errorf("totalResults %v startIndex %v itemsPerPage %v", list["totalResults"], list["startIndex"], list["itemsPerPage"])
			}
			if _, present := list["Resources"]; !present {
				t.Error("Resources is absent")
			}
		})
	}
	if recorder := f.filter(t, base, "&count=abc"); recorder.Code != http.StatusBadRequest {
		t.Errorf("count=abc = %d, want 400", recorder.Code)
	}
}

// RFC 7644 Section 3.9: the two parameters "MUST be supported by SCIM service
// providers" (Section 3.4.2.5).
func TestAttributesToReturn(t *testing.T) {
	f := newQueryFixture(t)
	keysOf := func(recorder *httptest.ResponseRecorder) (map[string]interface{}, []string) {
		var resource map[string]interface{}
		if err := json.Unmarshal(recorder.Body.Bytes(), &resource); err != nil {
			t.Fatalf("not JSON: %s", recorder.Body.String())
		}
		if resources, isList := resource["Resources"].([]interface{}); isList {
			resource = resources[0].(map[string]interface{})
		}
		keys := []string{}
		for key := range resource {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		return resource, keys
	}
	user := "/scim/v2/Users/" + f.alpha

	// attributes: "the minimum set of resource attributes and any attributes
	// or sub-attributes explicitly requested". The minimum set is what is
	// returned "always": id, and the schemas of the representation.
	_, keys := keysOf(f.request(t, http.MethodGet, user+"?attributes=userName", nil, ""))
	if !reflect.DeepEqual(keys, []string{"id", "schemas", "userName"}) {
		t.Errorf("attributes=userName returned %v", keys)
	}
	resource, keys := keysOf(f.request(t, http.MethodGet, user+"?attributes=name.givenName,emails.value,"+enterpriseURN+":department", nil, ""))
	if !reflect.DeepEqual(keys, []string{"emails", "id", "name", "schemas", enterpriseURN}) ||
		!reflect.DeepEqual(resource["name"], map[string]interface{}{"givenName": "Zed"}) ||
		!reflect.DeepEqual(resource[enterpriseURN], map[string]interface{}{"department": "Security"}) ||
		!reflect.DeepEqual(resource["emails"].([]interface{})[0], map[string]interface{}{"value": "alpha@work.example.com"}) {
		t.Errorf("sub-attribute selection returned %v", resource)
	}
	// excludedAttributes "SHALL have no effect on attributes whose schema
	// "returned" setting is "always"".
	resource, _ = keysOf(f.request(t, http.MethodGet, user+"?excludedAttributes=emails,id,meta,name.familyName", nil, ""))
	if _, present := resource["emails"]; present || resource["id"] == nil || resource["meta"] != nil || resource["userName"] == nil ||
		!reflect.DeepEqual(resource["name"], map[string]interface{}{"givenName": "Zed"}) {
		t.Errorf("excludedAttributes returned %v", resource)
	}
	// A list, a POST query, and the responses of POST, PUT and PATCH take them
	// too.
	_, keys = keysOf(f.filter(t, `userName eq "q.alpha@example.com"`, "&attributes=displayName"))
	if !reflect.DeepEqual(keys, []string{"displayName", "id", "schemas"}) {
		t.Errorf("list attributes=displayName returned %v", keys)
	}
	_, keys = keysOf(f.request(t, http.MethodPost, "/scim/v2/Users/.search", nil,
		`{"schemas":["`+searchURN+`"],"filter":"userName eq \"q.alpha@example.com\"","attributes":["title"]}`))
	if !reflect.DeepEqual(keys, []string{"id", "schemas", "title"}) {
		t.Errorf("search attributes returned %v", keys)
	}
	_, keys = keysOf(f.request(t, http.MethodPatch, user+"?attributes=title", nil,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Lead"}]}`))
	if !reflect.DeepEqual(keys, []string{"id", "schemas", "title"}) {
		t.Errorf("PATCH attributes=title returned %v", keys)
	}
	// "either of the mutually exclusive URL query parameters".
	if recorder := f.request(t, http.MethodGet, user+"?attributes=userName&excludedAttributes=emails", nil, ""); recorder.Code != http.StatusBadRequest {
		t.Errorf("both parameters = %d, want 400", recorder.Code)
	}
}

// RFC 7644 Section 3.4.3, and Section 3.4.2.1 for the Base URI.
func TestQueryEndpoints(t *testing.T) {
	f := newQueryFixture(t)
	search := func(path, body string) ([]string, int) {
		recorder := f.request(t, http.MethodPost, path, nil, body)
		if recorder.Code != http.StatusOK {
			return nil, recorder.Code
		}
		names, _ := listed(t, recorder)
		sort.Strings(names)
		return names, recorder.Code
	}
	request := `{"schemas":["` + searchURN + `"],"filter":"displayName sw \"Query\" or userName sw \"q.char\""}`

	// "A query against a server root indicates that all resources within the
	// server SHALL be included, subject to filtering."
	for _, path := range []string{"/scim/v2/.search"} {
		if names, status := search(path, request); !reflect.DeepEqual(names, []string{"Query Group", "q.charlie@example.com"}) {
			t.Errorf("POST %s = %d %v, want the Group and the User", path, status, names)
		}
	}
	recorder := f.request(t, http.MethodGet, "/scim/v2/?filter="+url.QueryEscape(`meta.resourceType eq "Group" and displayName eq "query group"`), nil, "")
	if names, _ := listed(t, recorder); recorder.Code != http.StatusOK || !reflect.DeepEqual(names, []string{"Query Group"}) {
		t.Errorf("GET of the Base URI = %d %v", recorder.Code, names)
	}
	if names, status := search("/scim/v2/Users/.search", request); !reflect.DeepEqual(names, []string{"q.charlie@example.com"}) {
		t.Errorf("POST /Users/.search = %d %v", status, names)
	}
	if names, status := search("/scim/v2/Groups/.search", request); !reflect.DeepEqual(names, []string{"Query Group"}) {
		t.Errorf("POST /Groups/.search = %d %v", status, names)
	}
	if names, _ := listed(t, f.request(t, http.MethodGet, "/scim/v2/Groups?filter="+url.QueryEscape(`members.value eq "`+f.alpha+`"`), nil, "")); !reflect.DeepEqual(names, []string{"Query Group"}) {
		t.Errorf("Groups by member = %v", names)
	}

	// "Query requests MUST be identified using the following URI".
	for name, body := range map[string]string{
		"no schemas":     `{"filter":"userName pr"}`,
		"another schema": `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"filter":"userName pr"}`,
		"a bad filter":   `{"schemas":["` + searchURN + `"],"filter":"userName regex 1"}`,
	} {
		if _, status := search("/scim/v2/.search", body); status != http.StatusBadRequest {
			t.Errorf("search with %s = %d, want 400", name, status)
		}
	}
	// The refusals name their error: Table 9 has "invalidSyntax" for a body
	// that "did not conform to the request schema" and "invalidFilter" for a
	// filter that is not valid.
	for body, scimType := range map[string]string{
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"filter":"userName pr"}`: "invalidSyntax",
		`{"schemas":["` + searchURN + `"],"filter":"userName regex 1"}`:                     "invalidFilter",
	} {
		for _, path := range []string{"/scim/v2/.search", "/scim/v2/Users/.search", "/scim/v2/Groups/.search"} {
			recorder := f.request(t, http.MethodPost, path, nil, body)
			if got := scimErrorBody(t, recorder); recorder.Code != http.StatusBadRequest || got["scimType"] != scimType || got["status"] != "400" {
				t.Errorf("POST %s with %s = %d %v, want 400 %s", path, body, recorder.Code, got, scimType)
			}
		}
	}
}

// RFC 7644 Section 3.12: errors are returned "in the body of the response in
// a JSON format"; Section 3.11 gives 501 for an unsupported "/Me".
func TestUnknownEndpointsAnswerWithSCIMErrors(t *testing.T) {
	f := newQueryFixture(t)
	for path, want := range map[string]int{"/scim/v2/Widgets": http.StatusNotFound, "/scim/v2/Me": http.StatusNotImplemented} {
		recorder := f.request(t, http.MethodGet, path, nil, "")
		body := scimErrorBody(t, recorder)
		schemas, _ := body["schemas"].([]interface{})
		detail, _ := body["detail"].(string)
		if recorder.Code != want || body["status"] != strconv.Itoa(want) || len(schemas) != 1 || schemas[0] != SchemaURNError || detail == "" {
			t.Errorf("GET %s = %d %v, want %d in an Error message with a detail", path, recorder.Code, body, want)
		}
	}
	recorder := f.request(t, http.MethodPost, "/scim/v2/Users/"+f.alpha, nil, `{}`)
	if body := scimErrorBody(t, recorder); recorder.Code != http.StatusMethodNotAllowed || body["status"] != "405" {
		t.Errorf("POST to a resource = %d %v, want a 405 SCIM error", recorder.Code, body)
	}
}

// RFC 7644 Section 7.5.2: "Servers that receive HTTP GET requests using
// filters that contain sensitive or confidential personal information SHOULD
// respond with HTTP status code 403 to indicate that the operation is
// forbidden. A "scimType" error code of "sensitive" may be returned to
// indicate that the request must be submitted using POST."
func TestFilterThatNamesThePasswordIsNotTakenInAURI(t *testing.T) {
	f := newQueryFixture(t)
	// The value compared is drawn for the test and is no credential.
	filters := []string{
		`password eq "` + rand.Text() + `"`,
		`PASSWORD pr`,
		`userName eq "q.alpha@example.com" and not (password co "x")`,
		`urn:ietf:params:scim:schemas:core:2.0:User:password sw "t1"`,
	}
	for _, filter := range filters {
		for _, endpoint := range []string{"/scim/v2/Users", "/scim/v2/"} {
			recorder := f.request(t, http.MethodGet, endpoint+"?filter="+url.QueryEscape(filter), nil, "")
			body := scimErrorBody(t, recorder)
			if recorder.Code != http.StatusForbidden || body["scimType"] != "sensitive" || body["status"] != "403" {
				t.Errorf("GET %s with %s = %d %v, want 403 sensitive", endpoint, filter, recorder.Code, body)
			}
		}
		// The same query sent with POST is answered. The password is never
		// stored, so no filter on it matches.
		search, _ := json.Marshal(map[string]interface{}{"schemas": []string{searchURN}, "filter": filter})
		recorder := f.request(t, http.MethodPost, "/scim/v2/Users/.search", nil, string(search))
		if recorder.Code != http.StatusOK {
			t.Errorf("POST /.search with %s = %d %s, want 200", filter, recorder.Code, recorder.Body.String())
		}
	}
	// A filter on another attribute is taken in a URI.
	if names, _ := listed(t, f.filter(t, `userName eq "q.alpha@example.com"`, "")); len(names) != 1 {
		t.Errorf("a filter on userName matched %v", names)
	}
}

// RFC 7644 Section 3.4.2: service providers "SHOULD ignore any query
// parameters they do not recognize instead of rejecting the query for
// versioning compatibility reasons."
func TestUnrecognizedQueryParametersAreIgnored(t *testing.T) {
	f := newQueryFixture(t)
	want, _ := listed(t, f.filter(t, mine+`userName pr`, ""))
	for _, extra := range []string{"&cursor=abc", "&apiVersion=3&trace=on", "&Filter=nothing"} {
		recorder := f.filter(t, mine+`userName pr`, extra)
		if names, _ := listed(t, recorder); recorder.Code != http.StatusOK || len(want) != 3 || !reflect.DeepEqual(names, want) {
			t.Errorf("query with %q = %d %v, want 200 %v", extra, recorder.Code, names, want)
		}
	}
	if recorder := f.request(t, http.MethodGet, "/scim/v2/Users/"+f.alpha+"?expand=groups", nil, ""); recorder.Code != http.StatusOK {
		t.Errorf("retrieval with an unrecognized parameter = %d", recorder.Code)
	}
}

// RFC 7644 Section 7.8: "When comparing Unicode strings such as those in
// query filters or testing for uniqueness of usernames and passwords, strings
// MUST be appropriately prepared before comparison." The stored displayName
// has the composed character U+00EB; the filters spell it as "e" and the
// combining diaeresis U+0308.
func TestStringsArePreparedBeforeComparison(t *testing.T) {
	f := newQueryFixture(t)
	recorder, _ := f.createUser(t, `{"schemas":["`+userURN+`"],"userName":"q.zoe@example.com","displayName":"Zo\u00eb Delta","externalId":"Zo\u00eb-7"}`)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", recorder.Code, recorder.Body.String())
	}
	for name, testCase := range map[string]struct {
		filter string
		want   int
	}{
		"the decomposed form":                             {"displayName eq \"Zoe\u0308 Delta\"", 1},
		"the decomposed form in another case":             {"displayName eq \"ZOE\u0308 DELTA\"", 1},
		"the start of the decomposed form":                {"displayName sw \"zoe\u0308\"", 1},
		"case exact, the decomposed form":                 {"externalId eq \"Zoe\u0308-7\"", 1},
		"case exact, the decomposed form in another case": {"externalId eq \"ZOE\u0308-7\"", 0},
		"another character":                               {"displayName eq \"Zoe Delta\"", 0},
	} {
		if names, _ := listed(t, f.filter(t, testCase.filter, "")); len(names) != testCase.want {
			t.Errorf("%s: %s matched %v, want %d", name, testCase.filter, names, testCase.want)
		}
	}
}

// RFC 7644 Section 3.4.2.4, count: "When specified, the service provider MUST
// NOT return more results than specified, although it MAY return fewer
// results." The most a page holds is the filter.maxResults that
// ServiceProviderConfig publishes.
func TestPageHoldsNoMoreThanMaxResults(t *testing.T) {
	server := newAuthTestServer(t)
	for i := 0; i < maxResults+5; i++ {
		if recorder, _ := server.createUser(t, userBody("page."+strconv.Itoa(i)+"@example.com", "")); recorder.Code != http.StatusCreated {
			t.Fatalf("create %d = %d %s", i, recorder.Code, recorder.Body.String())
		}
	}
	filter := "/scim/v2/Users?filter=" + url.QueryEscape(`userName sw "page."`)
	for name, parameters := range map[string]string{"a count above the limit": "&count=500", "no count": ""} {
		names, list := listed(t, server.request(t, http.MethodGet, filter+parameters, nil, ""))
		if len(names) != maxResults || list["itemsPerPage"] != float64(maxResults) || list["totalResults"] != float64(maxResults+5) {
			t.Errorf("%s: %d resources, itemsPerPage %v, totalResults %v; want %d, %d and %d", name, len(names), list["itemsPerPage"], list["totalResults"], maxResults, maxResults, maxResults+5)
		}
	}
	// The rest is on the next page.
	if names, list := listed(t, server.request(t, http.MethodGet, filter+"&startIndex="+strconv.Itoa(maxResults+1), nil, "")); len(names) != 5 || list["startIndex"] != float64(maxResults+1) {
		t.Errorf("the second page holds %d resources from startIndex %v, want 5 from %d", len(names), list["startIndex"], maxResults+1)
	}
	config := discovered(t, server, "/scim/v2/ServiceProviderConfig")
	if published, _ := config["filter"].(map[string]interface{}); published["maxResults"] != float64(maxResults) {
		t.Errorf("filter.maxResults = %v, want %d", published["maxResults"], maxResults)
	}
}

// RFC 7644 Section 3.4.2.3 has sorting follow the attribute's type, and for a
// String its "caseExact" characteristic. externalId is case exact, so "B"
// sorts before "a"; displayName is not, so "a" sorts before "B".
func TestSortingFollowsCaseExact(t *testing.T) {
	server := newAuthTestServer(t)
	for _, value := range []string{"b", "B", "a"} {
		name := "lower"
		if value == "B" {
			name = "upper"
		}
		body := userBody("sort."+name+"."+strings.ToLower(value)+"@example.com", `,"externalId":"`+value+`","displayName":"`+value+` `+name+`"`)
		if recorder, _ := server.createUser(t, body); recorder.Code != http.StatusCreated {
			t.Fatalf("create = %d %s", recorder.Code, recorder.Body.String())
		}
	}
	order := func(sortBy string) []string {
		names, _ := listed(t, server.request(t, http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`userName sw "sort."`)+"&sortBy="+sortBy, nil, ""))
		return names
	}
	if got, want := order("externalId"), []string{"sort.upper.b@example.com", "sort.lower.a@example.com", "sort.lower.b@example.com"}; !reflect.DeepEqual(got, want) {
		t.Errorf("by externalId = %v, want %v", got, want)
	}
	if got, want := order("displayName"), []string{"sort.lower.a@example.com", "sort.lower.b@example.com", "sort.upper.b@example.com"}; !reflect.DeepEqual(got, want) {
		t.Errorf("by displayName = %v, want %v", got, want)
	}
}

// RFC 7644 Section 3.9 names the requests the parameters apply to, the
// responses to POST, PUT and PATCH among them, and Section 3.5.2: "The server
// MUST return a 200 OK if the "attributes" parameter is specified in the
// request."
func TestAttributesApplyToCreateReplaceAndPatch(t *testing.T) {
	f := newQueryFixture(t)
	user := `{"schemas":["` + userURN + `"],"userName":"q.delta@example.com","displayName":"Delta","title":"Engineer","nickName":"Dee"}`
	keys := func(recorder *httptest.ResponseRecorder, status int) []string {
		t.Helper()
		var body map[string]interface{}
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || recorder.Code != status {
			t.Fatalf("status = %d, want %d: %s", recorder.Code, status, recorder.Body.String())
		}
		names := make([]string, 0, len(body))
		for name := range body {
			names = append(names, name)
		}
		sort.Strings(names)
		return names
	}
	created := f.request(t, http.MethodPost, "/scim/v2/Users?attributes=displayName", nil, user)
	if got, want := keys(created, http.StatusCreated), []string{"displayName", "id", "schemas"}; !reflect.DeepEqual(got, want) {
		t.Errorf("POST with attributes=displayName returns %v, want %v", got, want)
	}
	path := strings.TrimPrefix(created.Header().Get("Location"), testOrigin)
	if got, want := keys(f.request(t, http.MethodPut, path+"?attributes=title", nil, user), http.StatusOK), []string{"id", "schemas", "title"}; !reflect.DeepEqual(got, want) {
		t.Errorf("PUT with attributes=title returns %v, want %v", got, want)
	}
	if got, want := keys(f.patch(t, path+"?attributes=nickName", `[{"op":"replace","path":"title","value":"Lead"}]`, nil), http.StatusOK), []string{"id", "nickName", "schemas"}; !reflect.DeepEqual(got, want) {
		t.Errorf("PATCH with attributes=nickName returns %v, want %v", got, want)
	}
	if got := keys(f.request(t, http.MethodPut, path+"?excludedAttributes=title,nickName", nil, user), http.StatusOK); strings.Contains(strings.Join(got, ","), "title") || strings.Contains(strings.Join(got, ","), "nickName") {
		t.Errorf("PUT with excludedAttributes=title,nickName returns %v", got)
	}
}
