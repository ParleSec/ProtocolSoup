package scim

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

const patchURN = "urn:ietf:params:scim:api:messages:2.0:PatchOp"

// patch sends a PATCH with the given operations, as JSON.
func (f *queryFixture) patch(t *testing.T, path, operations string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	return f.request(t, http.MethodPatch, path, headers, `{"schemas":["`+patchURN+`"],"Operations":`+operations+`}`)
}

func (f *queryFixture) get(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	recorder := f.request(t, http.MethodGet, path, nil, "")
	var resource map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resource); err != nil || recorder.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, recorder.Code, recorder.Body.String())
	}
	return resource
}

// RFC 7644 Section 3.5.2 on the request itself.
func TestPatchRequestMustBeWellFormed(t *testing.T) {
	f := newQueryFixture(t)
	user := "/scim/v2/Users/" + f.alpha
	cases := map[string]struct{ body, scimType string }{
		// 'The body of each request MUST contain the "schemas" attribute with
		// the URI value of "urn:ietf:params:scim:api:messages:2.0:PatchOp".'
		"no schemas":     {`{"Operations":[{"op":"replace","path":"title","value":"X"}]}`, "invalidValue"},
		"another schema": {`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"Operations":[{"op":"replace","path":"title","value":"X"}]}`, "invalidSyntax"},
		// '"Operations", whose value is an array of one or more PATCH
		// operations.'
		"no Operations": {`{"schemas":["` + patchURN + `"]}`, "invalidSyntax"},
		"no operation":  {`{"schemas":["` + patchURN + `"],"Operations":[]}`, "invalidSyntax"},
		// 'Each PATCH operation object MUST have exactly one "op" member,
		// whose value indicates the operation to perform and MAY be one of
		// "add", "remove", or "replace".'
		"an unknown op":                  {`{"schemas":["` + patchURN + `"],"Operations":[{"op":"move","path":"title","value":"X"}]}`, "invalidSyntax"},
		"no op member":                   {`{"schemas":["` + patchURN + `"],"Operations":[{"path":"title","value":"X"}]}`, "invalidSyntax"},
		"two op members":                 {`{"schemas":["` + patchURN + `"],"Operations":[{"op":"add","op":"replace","path":"title","value":"X"}]}`, "invalidSyntax"},
		"an operation that is no object": {`{"schemas":["` + patchURN + `"],"Operations":["replace"]}`, "invalidSyntax"},
		// 'If "path" is unspecified, the operation fails with HTTP status code
		// 400 and a "scimType" error code of "noTarget".'
		"remove, no path": {`{"schemas":["` + patchURN + `"],"Operations":[{"op":"remove"}]}`, "noTarget"},
		// 'The operation MUST contain a "value" member'.
		"add, no value":                       {`{"schemas":["` + patchURN + `"],"Operations":[{"op":"add","path":"title"}]}`, "invalidValue"},
		"a broken path":                       {`{"schemas":["` + patchURN + `"],"Operations":[{"op":"replace","path":"emails[type eq","value":"X"}]}`, "invalidPath"},
		"an unknown attribute":                {`{"schemas":["` + patchURN + `"],"Operations":[{"op":"replace","path":"shoeSize","value":"9"}]}`, "invalidPath"},
		"a value of the wrong type":           {`{"schemas":["` + patchURN + `"],"Operations":[{"op":"replace","path":"active","value":"yes"}]}`, "invalidValue"},
		"an unknown sub-attribute in a value": {`{"schemas":["` + patchURN + `"],"Operations":[{"op":"add","path":"emails","value":[{"address":"a@example.com"}]}]}`, "invalidValue"},
		// "If the target location specifies a complex attribute, a set of
		// sub-attributes SHALL be specified in the "value" parameter."
		"a complex attribute given a string":         {`{"schemas":["` + patchURN + `"],"Operations":[{"op":"add","path":"name","value":"Zed Alpha"}]}`, "invalidValue"},
		"a complex attribute replaced with a string": {`{"schemas":["` + patchURN + `"],"Operations":[{"op":"replace","path":"name","value":"Zed Alpha"}]}`, "invalidValue"},
		// With no path, 'the "value" attribute SHALL contain a list of one or
		// more attributes that are to be replaced.'
		"replace, no path, a string":      {`{"schemas":["` + patchURN + `"],"Operations":[{"op":"replace","value":"Principal"}]}`, "invalidValue"},
		"replace, no path, no attributes": {`{"schemas":["` + patchURN + `"],"Operations":[{"op":"replace","value":{}}]}`, "invalidValue"},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			recorder := f.request(t, http.MethodPatch, user, nil, testCase.body)
			body := scimErrorBody(t, recorder)
			schemas, _ := body["schemas"].([]interface{})
			if recorder.Code != http.StatusBadRequest || body["scimType"] != testCase.scimType || body["status"] != "400" || len(schemas) != 1 || schemas[0] != SchemaURNError {
				t.Errorf("status = %d, body = %v; want 400 %s in an Error message", recorder.Code, body, testCase.scimType)
			}
		})
	}
	if got := f.get(t, user); got["title"] != "Engineer" || got["meta"].(map[string]interface{})["version"] != `W/"1"` {
		t.Errorf("a refused request changed the User: title = %v, meta = %v", got["title"], got["meta"])
	}
}

// RFC 7644 Sections 3.5.2.1 to 3.5.2.3.
func TestPatchOperations(t *testing.T) {
	f := newQueryFixture(t)
	user := "/scim/v2/Users/" + f.alpha
	apply := func(operations string) map[string]interface{} {
		t.Helper()
		recorder := f.patch(t, user, operations, nil)
		// 'On successful completion, the server either MUST return a 200 OK
		// response code and the entire resource within the response body,
		// subject to the "attributes" query parameter (see Section 3.9), or
		// MAY return HTTP status code 204 (No Content)'.
		if recorder.Code != http.StatusOK {
			t.Fatalf("PATCH %s = %d %s", operations, recorder.Code, recorder.Body.String())
		}
		var resource map[string]interface{}
		_ = json.Unmarshal(recorder.Body.Bytes(), &resource)
		return resource
	}
	emails := func(resource map[string]interface{}) [][2]interface{} {
		var out [][2]interface{}
		for _, raw := range resource["emails"].([]interface{}) {
			email := raw.(map[string]interface{})
			out = append(out, [2]interface{}{email["value"], email["primary"] == true})
		}
		return out
	}

	// "If the target location specifies a single-valued attribute, the
	// existing value is replaced."
	if got := apply(`[{"op":"add","path":"title","value":"Principal"}]`); got["title"] != "Principal" {
		t.Errorf("title = %v", got["title"])
	}
	// "If the target location specifies a complex attribute, a set of
	// sub-attributes SHALL be specified in the "value" parameter"; the others
	// stay.
	got := apply(`[{"op":"add","path":"name.middleName","value":"Q"}]`)
	if want := map[string]interface{}{"givenName": "Zed", "familyName": "Alpha", "middleName": "Q"}; !reflect.DeepEqual(got["name"], want) {
		t.Errorf("after adding a sub-attribute, name = %v", got["name"])
	}
	// replace: "Sub-attributes that are not specified in the "value"
	// parameter are left unchanged."
	got = apply(`[{"op":"replace","path":"name","value":{"givenName":"Zoe"}}]`)
	if want := map[string]interface{}{"givenName": "Zoe", "familyName": "Alpha", "middleName": "Q"}; !reflect.DeepEqual(got["name"], want) {
		t.Errorf("after replacing a complex attribute, name = %v", got["name"])
	}
	// "If the target location specifies a multi-valued attribute, a new value
	// is added to the attribute."
	got = apply(`[{"op":"add","path":"emails","value":[{"value":"alpha@other.example.com","type":"other"}]}]`)
	if len(emails(got)) != 3 {
		t.Errorf("after adding a value, emails = %v", emails(got))
	}
	// 'a PATCH operation that sets a value's "primary" sub-attribute to "true"
	// SHALL cause the server to automatically set "primary" to "false" for any
	// other values in the array.'
	got = apply(`[{"op":"replace","path":"emails[type eq \"home\"].primary","value":true}]`)
	if want := [][2]interface{}{{"alpha@work.example.com", false}, {"alpha@home.example.com", true}, {"alpha@other.example.com", false}}; !reflect.DeepEqual(emails(got), want) {
		t.Errorf("after moving primary, emails = %v", emails(got))
	}
	// "all matching record values SHALL be replaced."
	got = apply(`[{"op":"replace","path":"emails[type eq \"other\"]","value":{"value":"alpha@third.example.com","type":"other"}}]`)
	if emails(got)[2][0] != "alpha@third.example.com" {
		t.Errorf("after replacing a selected value, emails = %v", emails(got))
	}
	// "the values matched by the filter are removed."
	got = apply(`[{"op":"remove","path":"emails[type eq \"other\"]"}]`)
	if len(emails(got)) != 2 {
		t.Errorf("after removing a selected value, emails = %v", emails(got))
	}
	// With no path, "the target location is assumed to be the resource
	// itself".
	got = apply(`[{"op":"replace","value":{"displayName":"Alpha Two","nickName":"Al"}}]`)
	if got["displayName"] != "Alpha Two" || got["nickName"] != "Al" {
		t.Errorf("after a replace with no path: %v %v", got["displayName"], got["nickName"])
	}
	// Section 3.10: an attribute may carry its schema URI.
	if got = apply(`[{"op":"replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:title","value":"Via URI"}]`); got["title"] != "Via URI" {
		t.Errorf("title = %v", got["title"])
	}
	// "the attribute and its associated value is removed".
	if got = apply(`[{"op":"remove","path":"title"}]`); got["title"] != nil {
		t.Errorf("title = %v after remove", got["title"])
	}
	// "If no other values remain after removal of the selected values, the
	// multi-valued attribute SHALL be considered unassigned."
	if got = apply(`[{"op":"remove","path":"emails[value co \"@\"]"}]`); got["emails"] != nil {
		t.Errorf("emails = %v after every value was removed", got["emails"])
	}

	// 'Clients MAY implicitly modify the "schemas" attribute by adding (or
	// replacing) an attribute with its fully qualified name, including schema
	// URN.'
	charlie := "/scim/v2/Users/" + f.charlie
	recorder := f.patch(t, charlie, `[{"op":"add","path":"`+enterpriseURN+`:department","value":"Ops"}]`, nil)
	var extended map[string]interface{}
	_ = json.Unmarshal(recorder.Body.Bytes(), &extended)
	if want := []interface{}{"urn:ietf:params:scim:schemas:core:2.0:User", enterpriseURN}; recorder.Code != http.StatusOK ||
		!reflect.DeepEqual(extended["schemas"], want) || !reflect.DeepEqual(extended[enterpriseURN], map[string]interface{}{"department": "Ops"}) {
		t.Errorf("adding an extension attribute = %d, schemas %v, extension %v", recorder.Code, extended["schemas"], extended[enterpriseURN])
	}
}

// 'An operation that is not compatible with an attribute's mutability or
// schema SHALL return the appropriate HTTP response status code and a JSON
// detail error response'; removing a required attribute gives "mutability".
func TestPatchRespectsMutability(t *testing.T) {
	f := newQueryFixture(t)
	user := "/scim/v2/Users/" + f.alpha
	group := "/scim/v2/Groups/" + f.group
	for name, target := range map[string][2]string{
		"remove a required attribute":     {user, `[{"op":"remove","path":"userName"}]`},
		"remove a readOnly attribute":     {user, `[{"op":"remove","path":"groups"}]`},
		"remove id":                       {user, `[{"op":"remove","path":"id"}]`},
		"replace id":                      {user, `[{"op":"replace","path":"id","value":"x"}]`},
		"replace a sub-attribute of meta": {user, `[{"op":"replace","path":"meta.created","value":"1999-01-01T00:00:00Z"}]`},
		"add groups to a User":            {user, `[{"op":"add","path":"groups","value":[{"value":"g"}]}]`},
		"id in a value with no path":      {user, `[{"op":"replace","value":{"id":"x"}}]`},
		"remove a Group's displayName":    {group, `[{"op":"remove","path":"displayName"}]`},
		"change the value of a member":    {group, `[{"op":"replace","path":"members[value eq \"` + f.alpha + `\"].value","value":"` + f.bravo + `"}]`},
	} {
		t.Run(name, func(t *testing.T) {
			recorder := f.patch(t, target[0], target[1], nil)
			if body := scimErrorBody(t, recorder); recorder.Code != http.StatusBadRequest || body["scimType"] != "mutability" {
				t.Errorf("status = %d, body = %v; want 400 mutability", recorder.Code, body)
			}
		})
	}
}

// "A PATCH request, regardless of the number of operations, SHALL be treated
// as atomic. If a single operation encounters an error condition, the
// original SCIM resource MUST be restored".
func TestPatchIsAtomic(t *testing.T) {
	f := newQueryFixture(t)
	user := "/scim/v2/Users/" + f.alpha
	before := f.get(t, user)
	recorder := f.patch(t, user, `[{"op":"replace","path":"displayName","value":"CHANGED"},{"op":"replace","path":"emails[type eq \"pager\"].value","value":"x@example.com"}]`, nil)
	// 'no record match was made, the service provider SHALL indicate failure
	// by returning HTTP status code 400 and a "scimType" error code of
	// "noTarget".'
	if body := scimErrorBody(t, recorder); recorder.Code != http.StatusBadRequest || body["scimType"] != "noTarget" {
		t.Fatalf("status = %d, body = %v; want 400 noTarget", recorder.Code, body)
	}
	if after := f.get(t, user); !reflect.DeepEqual(before, after) {
		t.Errorf("a failed PATCH changed the resource:\n%v\n%v", before, after)
	}
}

// "If the target location already contains the value specified, no changes
// SHOULD be made to the resource, and a success response SHOULD be returned.
// Unless other operations change the resource, this operation SHALL NOT
// change the modify timestamp of the resource."
func TestPatchThatChangesNothingLeavesTheVersion(t *testing.T) {
	f := newQueryFixture(t)
	user := "/scim/v2/Users/" + f.alpha
	before := f.get(t, user)
	for _, operations := range []string{
		`[{"op":"add","path":"title","value":"Engineer"}]`,
		`[{"op":"add","path":"emails","value":[{"value":"alpha@work.example.com","type":"work"}]}]`,
	} {
		if recorder := f.patch(t, user, operations, nil); recorder.Code != http.StatusOK {
			t.Fatalf("PATCH %s = %d %s", operations, recorder.Code, recorder.Body.String())
		}
	}
	after := f.get(t, user)
	if !reflect.DeepEqual(before["meta"], after["meta"]) {
		t.Errorf("meta changed: %v -> %v", before["meta"], after["meta"])
	}
}

// RFC 7644 Section 3.14 and Table 8: 412 when the If-Match entity-tag is not
// the current one, for PUT, PATCH and DELETE.
func TestIfMatchGuardsChanges(t *testing.T) {
	f := newQueryFixture(t)
	user := "/scim/v2/Users/" + f.charlie
	current := f.get(t, user)["meta"].(map[string]interface{})["version"].(string)
	replace := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"q.charlie@example.com","displayName":"Charlie"}`
	stale := map[string]string{"If-Match": `W/"999"`}

	for name, recorder := range map[string]*httptest.ResponseRecorder{
		"PATCH":                                  f.patch(t, user, `[{"op":"replace","path":"title","value":"Stale"}]`, stale),
		"PUT":                                    f.request(t, http.MethodPut, user, stale, replace),
		"DELETE":                                 f.request(t, http.MethodDelete, user, stale, ""),
		"PUT with an entity-tag that is not one": f.request(t, http.MethodPut, user, map[string]string{"If-Match": "garbage"}, replace),
	} {
		body := scimErrorBody(t, recorder)
		if recorder.Code != http.StatusPreconditionFailed || body["status"] != "412" {
			t.Errorf("%s with a stale If-Match = %d %v, want 412", name, recorder.Code, body)
		}
		// Table 9 defines no scimType for it.
		if _, present := body["scimType"]; present {
			t.Errorf("%s: scimType = %v on a 412", name, body["scimType"])
		}
	}
	if got := f.get(t, user); got["title"] != nil {
		t.Errorf("a refused change was applied: title = %v", got["title"])
	}
	if recorder := f.patch(t, user, `[{"op":"replace","path":"title","value":"Fresh"}]`, map[string]string{"If-Match": current}); recorder.Code != http.StatusOK {
		t.Errorf("PATCH with the current entity-tag = %d", recorder.Code)
	}
	if recorder := f.request(t, http.MethodDelete, user, map[string]string{"If-Match": "*"}, ""); recorder.Code != http.StatusNoContent {
		t.Errorf("DELETE with If-Match: * = %d", recorder.Code)
	}
	// "Service providers MAY choose not to permanently delete the resource but
	// MUST return a 404 (Not Found) error code for all operations associated
	// with the previously deleted resource."
	if recorder := f.request(t, http.MethodGet, user, nil, ""); recorder.Code != http.StatusNotFound {
		t.Errorf("GET after DELETE = %d", recorder.Code)
	}
}

// A PATCH that makes the resource invalid is refused like a POST would be.
func TestPatchKeepsUserNameUnique(t *testing.T) {
	f := newQueryFixture(t)
	recorder := f.patch(t, "/scim/v2/Users/"+f.charlie, `[{"op":"replace","path":"userName","value":"Q.ALPHA@example.com"}]`, nil)
	if body := scimErrorBody(t, recorder); recorder.Code != http.StatusConflict || body["scimType"] != "uniqueness" {
		t.Errorf("status = %d, body = %v; want 409 uniqueness", recorder.Code, body)
	}
}

// RFC 7643 Section 4.2: members of a Group, changed through the Group.
func TestGroupMembership(t *testing.T) {
	f := newQueryFixture(t)
	group := "/scim/v2/Groups/" + f.group
	members := func() []string {
		var ids []string
		raw, _ := f.get(t, group)["members"].([]interface{})
		for _, member := range raw {
			object := member.(map[string]interface{})
			ids = append(ids, object["value"].(string))
			if object["$ref"] != testResource+"/Users/"+object["value"].(string) || object["type"] != "User" {
				t.Errorf("member = %v", object)
			}
		}
		return ids
	}

	if recorder := f.patch(t, group, `[{"op":"add","path":"members","value":[{"value":"`+f.charlie+`"}]}]`, nil); recorder.Code != http.StatusOK || len(members()) != 2 {
		t.Fatalf("add a member = %d, members %v", recorder.Code, members())
	}
	// Adding a member that is there changes nothing.
	version := f.get(t, group)["meta"].(map[string]interface{})["version"]
	if recorder := f.patch(t, group, `[{"op":"add","path":"members","value":[{"value":"`+f.charlie+`"}]}]`, nil); recorder.Code != http.StatusOK ||
		len(members()) != 2 || f.get(t, group)["meta"].(map[string]interface{})["version"] != version {
		t.Errorf("adding the same member again = %d, members %v", recorder.Code, members())
	}
	// The User shows the Group it belongs to, as a direct membership.
	groups, _ := f.get(t, "/scim/v2/Users/"+f.charlie)["groups"].([]interface{})
	if len(groups) != 1 || groups[0].(map[string]interface{})["value"] != f.group || groups[0].(map[string]interface{})["type"] != "direct" {
		t.Errorf("the member's groups = %v", groups)
	}
	if recorder := f.patch(t, group, `[{"op":"remove","path":"members[value eq \"`+f.charlie+`\"]"}]`, nil); recorder.Code != http.StatusOK || !reflect.DeepEqual(members(), []string{f.alpha}) {
		t.Errorf("remove a member = %d, members %v", recorder.Code, members())
	}
	for name, operations := range map[string]string{
		"a member that is no User":        `[{"op":"add","path":"members","value":[{"value":"no-such-user"}]}]`,
		"a member of an unsupported type": `[{"op":"add","path":"members","value":[{"value":"` + f.group + `","type":"Group"}]}]`,
	} {
		if recorder := f.patch(t, group, operations, nil); recorder.Code != http.StatusBadRequest {
			t.Errorf("adding %s = %d, want 400", name, recorder.Code)
		}
	}
	created := f.request(t, http.MethodPost, "/scim/v2/Groups", nil, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Ghosts","members":[{"value":"no-such-user"}]}`)
	if created.Code != http.StatusBadRequest {
		t.Errorf("creating a Group with a member that is no User = %d, want 400", created.Code)
	}
	// displayName is REQUIRED (RFC 7643 Section 4.2).
	if recorder := f.request(t, http.MethodPut, group, nil, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"]}`); recorder.Code != http.StatusBadRequest {
		t.Errorf("PUT without displayName = %d, want 400", recorder.Code)
	}
}

// RFC 7644 Section 3.5.2.2, the four targets of a remove operation.
func TestPatchRemove(t *testing.T) {
	f := newQueryFixture(t)
	user := "/scim/v2/Users/" + f.alpha
	remove := func(path string) map[string]interface{} {
		t.Helper()
		recorder := f.patch(t, user, `[{"op":"remove","path":"`+strings.ReplaceAll(path, `"`, `\"`)+`"}]`, nil)
		if recorder.Code != http.StatusOK {
			t.Fatalf("remove %s = %d %s", path, recorder.Code, recorder.Body.String())
		}
		var resource map[string]interface{}
		_ = json.Unmarshal(recorder.Body.Bytes(), &resource)
		return resource
	}
	present := func(expression string) bool {
		names, _ := listed(t, f.filter(t, `userName eq "q.alpha@example.com" and `+expression, ""))
		return len(names) == 1
	}

	// "If the target location is a single-value attribute, the attribute and
	// its associated value is removed, and the attribute SHALL be considered
	// unassigned."
	if got := remove("title"); got["title"] != nil || present("title pr") {
		t.Errorf("title = %v after remove, title pr = %v", got["title"], present("title pr"))
	}
	// "If the target location is a complex multi-valued attribute and a
	// complex filter is specified based on the attribute's sub-attributes,
	// the matching records are removed."
	got := remove(`emails[type eq "home"]`)
	if emails, _ := got["emails"].([]interface{}); len(emails) != 1 || emails[0].(map[string]interface{})["type"] != "work" {
		t.Errorf("emails = %v after the home value was removed", got["emails"])
	}
	// 'a complex filter is specified comparing a "value"': "If no other
	// values remain after removal of the selected values, the multi-valued
	// attribute SHALL be considered unassigned."
	if got = remove(`emails[value eq "alpha@work.example.com"]`); got["emails"] != nil || present("emails pr") {
		t.Errorf("emails = %v after its last value was removed, emails pr = %v", got["emails"], present("emails pr"))
	}
	// "If the target location is a multi-valued attribute and no filter is
	// specified, the attribute and all values are removed, and the attribute
	// SHALL be considered unassigned."
	if recorder := f.patch(t, user, `[{"op":"add","path":"phoneNumbers","value":[{"value":"tel:+1-201-555-0123","type":"work"},{"value":"tel:+1-201-555-0124","type":"mobile"}]}]`, nil); recorder.Code != http.StatusOK {
		t.Fatalf("add phoneNumbers = %d %s", recorder.Code, recorder.Body.String())
	}
	if got = remove("phoneNumbers"); got["phoneNumbers"] != nil || present("phoneNumbers pr") {
		t.Errorf("phoneNumbers = %v after remove, phoneNumbers pr = %v", got["phoneNumbers"], present("phoneNumbers pr"))
	}

	// Section 3.5.2.2, on removing a member by its value: "If the user was
	// not a member of this group, no changes should be made to the resource,
	// and a success response should be returned."
	group := "/scim/v2/Groups/" + f.group
	before := f.get(t, group)
	recorder := f.patch(t, group, `[{"op":"remove","path":"members[value eq \"`+f.bravo+`\"]"}]`, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("remove of a User that is no member = %d %s", recorder.Code, recorder.Body.String())
	}
	if after := f.get(t, group); !reflect.DeepEqual(before, after) {
		t.Errorf("the Group changed:\n%v\n%v", before, after)
	}
}

// RFC 7644 Section 3.5.2.3 on a replace operation whose target has no value,
// and on one whose filter selects several values.
func TestPatchReplace(t *testing.T) {
	f := newQueryFixture(t)
	// "If the target location path specifies an attribute that does not
	// exist, the service provider SHALL treat the operation as an "add"."
	charlie := "/scim/v2/Users/" + f.charlie
	if recorder := f.patch(t, charlie, `[{"op":"replace","path":"nickName","value":"Chaz"},{"op":"replace","path":"name.givenName","value":"Charlie"}]`, nil); recorder.Code != http.StatusOK {
		t.Fatalf("replace of unassigned attributes = %d %s", recorder.Code, recorder.Body.String())
	}
	if got := f.get(t, charlie); got["nickName"] != "Chaz" || !reflect.DeepEqual(got["name"], map[string]interface{}{"givenName": "Charlie"}) {
		t.Errorf("nickName = %v, name = %v", got["nickName"], got["name"])
	}

	// 'a value selection ("valuePath") filter is specified that matches one
	// or more values of the multi-valued attribute, then all matching record
	// values SHALL be replaced.'
	alpha := "/scim/v2/Users/" + f.alpha
	recorder := f.patch(t, alpha, `[{"op":"add","path":"emails","value":[{"value":"alpha@second.example.com","type":"work"}]},
		{"op":"replace","path":"emails[type eq \"work\"].display","value":"Work"}]`, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("replace with a value filter = %d %s", recorder.Code, recorder.Body.String())
	}
	displays := map[string]interface{}{}
	for _, raw := range f.get(t, alpha)["emails"].([]interface{}) {
		email := raw.(map[string]interface{})
		displays[email["value"].(string)] = email["display"]
	}
	if want := map[string]interface{}{"alpha@work.example.com": "Work", "alpha@second.example.com": "Work", "alpha@home.example.com": nil}; !reflect.DeepEqual(displays, want) {
		t.Errorf("display by address = %v, want both work values replaced and the home value left", displays)
	}

	// With no sub-attribute in the path, the matching record itself is
	// replaced by the value.
	bravo := "/scim/v2/Users/" + f.bravo
	recorder = f.patch(t, bravo, `[{"op":"replace","path":"emails[type eq \"work\"]","value":{"value":"bravo@new.example.com","type":"work","display":"New"}}]`, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("replace of a matching record = %d %s", recorder.Code, recorder.Body.String())
	}
	if got, want := f.get(t, bravo)["emails"], []interface{}{map[string]interface{}{"value": "bravo@new.example.com", "type": "work", "display": "New"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("emails = %v, want the record replaced: %v", got, want)
	}

	// A sub-attribute of a multi-valued attribute that has no value: the
	// target does not exist, so the replace is an add, and for an add "If
	// the target location does not exist, the attribute and value are added."
	if recorder := f.patch(t, charlie, `[{"op":"replace","path":"ims.type","value":"xmpp"}]`, nil); recorder.Code != http.StatusOK {
		t.Fatalf("replace of a sub-attribute of an unassigned attribute = %d %s", recorder.Code, recorder.Body.String())
	}
	if got, want := f.get(t, charlie)["ims"], []interface{}{map[string]interface{}{"type": "xmpp"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("ims = %v, want %v", got, want)
	}
}

// RFC 7644 Section 3.5.2: 'For all operations, the value of the "schemas"
// attribute on the SCIM service provider's representation of the resource
// SHALL be assumed by default. If one of the PATCH operations modifies the
// "schemas" attribute, subsequent operations SHALL assume the modified state
// of the "schemas" attribute.'
func TestPatchAssumesTheResourcesSchemas(t *testing.T) {
	f := newQueryFixture(t)
	charlie := "/scim/v2/Users/" + f.charlie
	var list struct {
		Resources []map[string]interface{} `json:"Resources"`
	}
	recorder := f.request(t, http.MethodGet, "/scim/v2/Groups?filter="+url.QueryEscape(`displayName eq "Query Group"`), nil, "")
	if err := json.Unmarshal(recorder.Body.Bytes(), &list); err != nil || len(list.Resources) != 1 {
		t.Fatalf("group query: %v %s", err, recorder.Body.String())
	}
	group := "/scim/v2/Groups/" + list.Resources[0]["id"].(string)

	// The same path names an attribute of a User and none of a Group: the
	// schemas of the resource decide.
	if recorder := f.patch(t, charlie, `[{"op":"replace","path":"title","value":"Engineer"}]`, nil); recorder.Code != http.StatusOK {
		t.Errorf("title on a User = %d %s", recorder.Code, recorder.Body.String())
	}
	recorder = f.patch(t, group, `[{"op":"replace","path":"title","value":"Engineer"}]`, nil)
	if body := scimErrorBody(t, recorder); recorder.Code != http.StatusBadRequest || body["scimType"] != "invalidPath" {
		t.Errorf("title on a Group = %d %v, want 400 invalidPath", recorder.Code, body)
	}

	// The first operation adds the extension to "schemas"; the second works
	// on that state and the response lists the extension.
	recorder = f.patch(t, charlie, `[{"op":"add","path":"`+enterpriseURN+`:department","value":"Ops"},`+
		`{"op":"replace","path":"`+enterpriseURN+`:department","value":"Platform"},`+
		`{"op":"add","path":"`+enterpriseURN+`:costCenter","value":"4130"}]`, nil)
	var user map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &user); err != nil || recorder.Code != http.StatusOK {
		t.Fatalf("PATCH = %d %s", recorder.Code, recorder.Body.String())
	}
	if schemas := user["schemas"].([]interface{}); len(schemas) != 2 || schemas[0] != userURN || schemas[1] != enterpriseURN {
		t.Errorf("schemas = %v", schemas)
	}
	if extension, _ := user[enterpriseURN].(map[string]interface{}); extension["department"] != "Platform" || extension["costCenter"] != "4130" {
		t.Errorf("extension = %v", user[enterpriseURN])
	}

	// A name without its schema URI is resolved against the schemas the
	// resource names, and Bravo's do not name the extension.
	bravo := "/scim/v2/Users/" + f.bravo
	recorder = f.patch(t, bravo, `[{"op":"add","path":"department","value":"Ops"}]`, nil)
	if body := scimErrorBody(t, recorder); recorder.Code != http.StatusBadRequest || body["scimType"] != "invalidPath" {
		t.Errorf("an extension attribute by its short name, the extension not in schemas = %d %v, want 400 invalidPath", recorder.Code, body)
	}
	// An operation that modifies "schemas" changes what the next assumes.
	recorder = f.patch(t, bravo, `[{"op":"add","path":"schemas","value":["`+enterpriseURN+`"]},{"op":"add","path":"department","value":"Ops"}]`, nil)
	user = nil
	if err := json.Unmarshal(recorder.Body.Bytes(), &user); err != nil || recorder.Code != http.StatusOK {
		t.Fatalf("schemas modified, then the short name = %d %s", recorder.Code, recorder.Body.String())
	}
	if extension, _ := user[enterpriseURN].(map[string]interface{}); !reflect.DeepEqual(user["schemas"], []interface{}{userURN, enterpriseURN}) || extension["department"] != "Ops" {
		t.Errorf("schemas = %v, extension = %v", user["schemas"], user[enterpriseURN])
	}
	// "schemas" names every schema whose attributes the resource carries, and
	// only schemas of the resource type (RFC 7643 Section 3).
	for name, value := range map[string]string{"leaves out the extension in use": userURN, "names a schema of no resource type here": userURN + `","urn:example:params:scim:schemas:extension:other:2.0:User`,
		"repeats a URI": userURN + `","` + enterpriseURN + `","` + enterpriseURN} {
		recorder = f.patch(t, bravo, `[{"op":"replace","path":"schemas","value":["`+value+`"]}]`, nil)
		if body := scimErrorBody(t, recorder); recorder.Code != http.StatusBadRequest || body["scimType"] != "invalidValue" {
			t.Errorf("schemas that %s = %d %v, want 400 invalidValue", name, recorder.Code, body)
		}
	}
	recorder = f.patch(t, bravo, `[{"op":"remove","path":"`+enterpriseURN+`:department"},{"op":"replace","path":"schemas","value":["`+userURN+`"]}]`, nil)
	user = nil
	if err := json.Unmarshal(recorder.Body.Bytes(), &user); err != nil || recorder.Code != http.StatusOK {
		t.Fatalf("the extension removed from the resource and from schemas = %d %s", recorder.Code, recorder.Body.String())
	}
	if _, carried := user[enterpriseURN]; carried || !reflect.DeepEqual(user["schemas"], []interface{}{userURN}) {
		t.Errorf("schemas = %v, extension = %v, want the core schema alone", user["schemas"], user[enterpriseURN])
	}
}

// RFC 7644 Sections 3.5.2.1 and 3.5.2.3: "If the target location specifies a
// complex attribute, a set of sub-attributes SHALL be specified in the
// "value" parameter", and for a replace it "replaces any existing values or
// adds where an attribute did not previously exist. Sub-attributes that are
// not specified in the "value" parameter are left unchanged."
func TestPatchOfAComplexAttributeTakesSubAttributes(t *testing.T) {
	f := newQueryFixture(t)
	user := "/scim/v2/Users/" + f.alpha
	if recorder := f.patch(t, user, `[{"op":"add","path":"name","value":{"middleName":"Quincy"}}]`, nil); recorder.Code != http.StatusOK {
		t.Fatalf("add = %d %s", recorder.Code, recorder.Body.String())
	}
	if got, want := f.get(t, user)["name"], map[string]interface{}{"givenName": "Zed", "familyName": "Alpha", "middleName": "Quincy"}; !reflect.DeepEqual(got, want) {
		t.Errorf("name after the add = %v, want %v", got, want)
	}
	if recorder := f.patch(t, user, `[{"op":"replace","path":"name","value":{"givenName":"Zoe","honorificPrefix":"Dr."}}]`, nil); recorder.Code != http.StatusOK {
		t.Fatalf("replace = %d %s", recorder.Code, recorder.Body.String())
	}
	if got, want := f.get(t, user)["name"], map[string]interface{}{"givenName": "Zoe", "familyName": "Alpha", "middleName": "Quincy", "honorificPrefix": "Dr."}; !reflect.DeepEqual(got, want) {
		t.Errorf("name after the replace = %v, want %v", got, want)
	}
}
