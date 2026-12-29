package scim

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

const bulkURN = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"

// bulk sends a bulk request and decodes the response.
func (f *queryFixture) bulk(t *testing.T, body string) (int, []map[string]interface{}, map[string]interface{}) {
	t.Helper()
	recorder := f.request(t, http.MethodPost, "/scim/v2/Bulk", nil, body)
	var response map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("not JSON: %s", recorder.Body.String())
	}
	var operations []map[string]interface{}
	raw, _ := response["Operations"].([]interface{})
	for _, operation := range raw {
		operations = append(operations, operation.(map[string]interface{}))
	}
	return recorder.Code, operations, response
}

// RFC 7644 Section 3.7.2: "The service provider MUST replace the string
// "bulkId:qwerty" with the permanent resource id once created." The Group
// comes first here, so the reference is resolved out of order.
func TestBulkResolvesBulkIdReferences(t *testing.T) {
	f := newQueryFixture(t)
	status, operations, response := f.bulk(t, `{"schemas":["`+bulkURN+`"],"Operations":[
		{"method":"POST","path":"/Groups","bulkId":"g1","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Bulk Group","members":[{"type":"User","value":"bulkId:u1"}]}},
		{"method":"POST","path":"/Users","bulkId":"u1","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bulk.one@example.com"}},
		{"method":"PATCH","path":"/Users/bulkId:u1","data":{"schemas":["`+patchURN+`"],"Operations":[{"op":"add","path":"title","value":"From bulk"}]}}
	]}`)
	// "If a bulk job is processed successfully, HTTP response code 200 OK
	// MUST be returned".
	if status != http.StatusOK || len(operations) != 3 {
		t.Fatalf("status = %d, operations = %v", status, operations)
	}
	if schemas, _ := response["schemas"].([]interface{}); len(schemas) != 1 || schemas[0] != SchemaURNBulkResponse {
		t.Errorf("schemas = %v", response["schemas"])
	}
	group, user, patch := operations[0], operations[1], operations[2]
	// "The service provider MUST return the same "bulkId" together with the
	// newly created resource", and location is "REQUIRED in a response".
	if group["bulkId"] != "g1" || user["bulkId"] != "u1" || group["status"] != "201" || user["status"] != "201" || patch["status"] != "200" {
		t.Fatalf("operations = %v", operations)
	}
	userLocation, _ := user["location"].(string)
	userID := userLocation[strings.LastIndex(userLocation, "/")+1:]
	if !strings.HasPrefix(userLocation, testResource+"/Users/") || patch["location"] != userLocation || user["version"] != `W/"1"` || patch["version"] != `W/"2"` {
		t.Errorf("user %v, patch %v", user, patch)
	}
	members, _ := f.get(t, strings.TrimPrefix(group["location"].(string), testOrigin))["members"].([]interface{})
	if len(members) != 1 || members[0].(map[string]interface{})["value"] != userID {
		t.Errorf("the Group's members = %v, want the User the request created (%s)", members, userID)
	}
	if got := f.get(t, "/scim/v2/Users/"+userID); got["title"] != "From bulk" {
		t.Errorf("title = %v", got["title"])
	}
}

// "The service provider MUST continue performing as many changes as possible
// and disregard partial failures." status: "When indicating an error, the
// "response" attribute MUST contain the detail error response as per Section
// 3.12."
func TestBulkReportsEachFailure(t *testing.T) {
	f := newQueryFixture(t)
	status, operations, _ := f.bulk(t, `{"schemas":["`+bulkURN+`"],"Operations":[
		{"method":"POST","path":"/Users","bulkId":"dup","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"Q.ALPHA@example.com"}},
		{"method":"DELETE","path":"/Users/no-such-id"},
		{"method":"POST","path":"/Users","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bulk.nobulkid@example.com"}},
		{"method":"GET","path":"/Users"},
		{"method":"POST","path":"/Bulk","bulkId":"nested","data":{}},
		{"method":"PUT","path":"/Users/`+f.charlie+`","version":"W/\"999\"","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"q.charlie@example.com"}},
		{"method":"POST","path":"/Groups","bulkId":"g","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Refers nowhere","members":[{"value":"bulkId:missing"}]}},
		{"method":"PATCH","path":"/Users/`+f.alpha+`","data":{"schemas":["`+patchURN+`"],"Operations":[{"op":"replace","path":"nickName","value":"bulk"}]}},
		{"method":"DELETE","path":"/Devices/1"}
	]}`)
	if status != http.StatusOK || len(operations) != 9 {
		t.Fatalf("status = %d, %d operations: %v", status, len(operations), operations)
	}
	want := []struct {
		status, scimType string
		location         bool
	}{
		{"409", "uniqueness", false},    // a POST that failed has no location
		{"404", "", true},               // location is "REQUIRED in a response, except in the event of a POST failure"
		{"400", "invalidValue", false},  // bulkId is "REQUIRED when "method" is "POST""
		{"400", "invalidSyntax", true},  // method is POST, PUT, PATCH or DELETE; it is no POST, so location is given
		{"400", "invalidSyntax", false}, // path names a resource endpoint
		{"412", "", true},               // version is sent as If-Match
		{"400", "invalidValue", false},  // a bulkId no operation defines
		{"200", "", true},
		{"400", "invalidSyntax", true}, // no POST, so location is given although the path names no resource
	}
	for i, expected := range want {
		operation := operations[i]
		response, _ := operation["response"].(map[string]interface{})
		_, hasLocation := operation["location"]
		if operation["status"] != expected.status || hasLocation != expected.location {
			t.Errorf("operation %d = %v, want status %s, location %v", i, operation, expected.status, expected.location)
		}
		if failed := !strings.HasPrefix(expected.status, "2"); failed {
			scimType, _ := response["scimType"].(string)
			schemas, _ := response["schemas"].([]interface{})
			if response["status"] != expected.status || scimType != expected.scimType || response["detail"] == nil || len(schemas) != 1 || schemas[0] != SchemaURNError {
				t.Errorf("operation %d error response = %v, want the Error schema, status %s, scimType %q", i, response, expected.status, expected.scimType)
			}
		}
	}
	if got := f.get(t, "/scim/v2/Users/"+f.alpha); got["nickName"] != "bulk" {
		t.Errorf("the operation after the failures was not performed: nickName = %v", got["nickName"])
	}
}

// failOnErrors: "An integer specifying the number of errors that the service
// provider will accept before the operation is terminated and an error
// response is returned."
func TestBulkStopsAtFailOnErrors(t *testing.T) {
	f := newQueryFixture(t)
	status, operations, _ := f.bulk(t, `{"schemas":["`+bulkURN+`"],"failOnErrors":2,"Operations":[
		{"method":"DELETE","path":"/Users/x1"},{"method":"DELETE","path":"/Users/x2"},{"method":"DELETE","path":"/Users/`+f.charlie+`"}]}`)
	if status != http.StatusOK || len(operations) != 2 {
		t.Fatalf("status = %d, %d operations processed, want 2", status, len(operations))
	}
	if recorder := f.request(t, http.MethodGet, "/scim/v2/Users/"+f.charlie, nil, ""); recorder.Code != http.StatusOK {
		t.Errorf("an operation after the limit was performed: GET = %d", recorder.Code)
	}
}

// "If either limit is exceeded, the service provider MUST return HTTP
// response code 413 (Payload Too Large). The returned response MUST specify
// the limit exceeded in the body of the error response."
func TestBulkLimits(t *testing.T) {
	f := newQueryFixture(t)
	operations := strings.TrimSuffix(strings.Repeat(`{"method":"DELETE","path":"/Users/x"},`, bulkMaxOperations+1), ",")
	for name, testCase := range map[string]struct{ body, limit string }{
		"too many operations": {`{"schemas":["` + bulkURN + `"],"Operations":[` + operations + `]}`, "maxOperations (1000)"},
		"too large a payload": {`{"schemas":["` + bulkURN + `"],"Operations":[{"method":"POST","path":"/Users","bulkId":"b","data":{"title":"` + strings.Repeat("x", bulkMaxPayloadSize) + `"}}]}`, "maxPayloadSize (1048576)"},
	} {
		recorder := f.request(t, http.MethodPost, "/scim/v2/Bulk", nil, testCase.body)
		body := scimErrorBody(t, recorder)
		detail, _ := body["detail"].(string)
		if recorder.Code != http.StatusRequestEntityTooLarge || body["status"] != "413" || !strings.Contains(detail, testCase.limit) {
			t.Errorf("%s = %d %v, want 413 naming %s", name, recorder.Code, body, testCase.limit)
		}
	}
	for name, body := range map[string]string{
		"no schemas":    `{"Operations":[{"method":"DELETE","path":"/Users/x"}]}`,
		"no Operations": `{"schemas":["` + bulkURN + `"]}`,
	} {
		if recorder := f.request(t, http.MethodPost, "/scim/v2/Bulk", nil, body); recorder.Code != http.StatusBadRequest {
			t.Errorf("a bulk request with %s = %d, want 400", name, recorder.Code)
		}
	}
}

// RFC 7644 Section 3.7.1: "The service provider MUST try to resolve circular
// cross-references between resources in a single bulk job but MAY stop after
// a failed attempt and instead return HTTP status code 409 (Conflict)."
func TestBulkResolvesCircularReferences(t *testing.T) {
	f := newQueryFixture(t)
	user := func(bulkID, manager string) string {
		return `{"method":"POST","path":"/Users","bulkId":"` + bulkID + `","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","` + enterpriseURN + `"],
			"userName":"bulk.` + bulkID + `@example.com","` + enterpriseURN + `":{"manager":{"value":"bulkId:` + manager + `"}}}}`
	}
	status, operations, _ := f.bulk(t, `{"schemas":["`+bulkURN+`"],"Operations":[`+user("ring1", "ring2")+`,`+user("ring2", "ring3")+`,`+user("ring3", "ring1")+`]}`)
	if status != http.StatusOK || len(operations) != 3 {
		t.Fatalf("status = %d, operations = %v", status, operations)
	}
	ids := map[string]string{}
	for i, operation := range operations {
		location, _ := operation["location"].(string)
		if operation["status"] != "201" || operation["bulkId"] != "ring"+strconv.Itoa(i+1) || !strings.HasPrefix(location, testResource+"/Users/") {
			t.Fatalf("operation %d = %v, want 201 with its bulkId and location", i, operation)
		}
		ids[operation["bulkId"].(string)] = location[strings.LastIndex(location, "/")+1:]
	}
	for bulkID, manager := range map[string]string{"ring1": "ring2", "ring2": "ring3", "ring3": "ring1"} {
		extension, _ := f.get(t, "/scim/v2/Users/"+ids[bulkID])[enterpriseURN].(map[string]interface{})
		if got, _ := extension["manager"].(map[string]interface{}); got["value"] != ids[manager] {
			t.Errorf("%s: manager = %v, want the id of %s (%s)", bulkID, extension["manager"], manager, ids[manager])
		}
	}

	// A circle that cannot be closed: this service provider takes Users
	// alone as members, so neither Group can hold the other. The attempt
	// fails, the answer is 409, and nothing the attempt created is left.
	group := func(bulkID, member string) string {
		return `{"method":"POST","path":"/Groups","bulkId":"` + bulkID + `","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],
			"displayName":"Circle ` + bulkID + `","members":[{"type":"Group","value":"bulkId:` + member + `"}]}}`
	}
	status, operations, _ = f.bulk(t, `{"schemas":["`+bulkURN+`"],"Operations":[`+group("ga", "gb")+`,`+group("gb", "ga")+`]}`)
	if status != http.StatusOK || len(operations) != 2 {
		t.Fatalf("status = %d, operations = %v", status, operations)
	}
	if first, _ := operations[0]["response"].(map[string]interface{}); operations[0]["status"] != "409" || first["status"] != "409" || operations[0]["location"] != nil {
		t.Errorf("the operation that opened the circle = %v, want 409", operations[0])
	}
	if operations[1]["status"] != "400" {
		t.Errorf("the operation that refers to a Group as a member = %v, want 400", operations[1])
	}
	recorder := f.request(t, http.MethodGet, "/scim/v2/Groups?filter="+url.QueryEscape(`displayName sw "Circle "`), nil, "")
	if names, _ := listed(t, recorder); len(names) != 0 {
		t.Errorf("Groups left by the failed attempt: %v", names)
	}
}

// RFC 7644 Section 3.7.2: "Extensions that include references to other
// resources MUST be handled in the same way by the service provider."
func TestBulkResolvesReferencesInExtensions(t *testing.T) {
	f := newQueryFixture(t)
	status, operations, _ := f.bulk(t, `{"schemas":["`+bulkURN+`"],"Operations":[
		{"method":"POST","path":"/Users","bulkId":"report","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","`+enterpriseURN+`"],
			"userName":"bulk.report@example.com","`+enterpriseURN+`":{"employeeNumber":"11250","manager":{"value":"bulkId:lead"}}}},
		{"method":"POST","path":"/Users","bulkId":"lead","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bulk.lead@example.com"}}
	]}`)
	if status != http.StatusOK || len(operations) != 2 || operations[0]["status"] != "201" || operations[1]["status"] != "201" {
		t.Fatalf("status = %d, operations = %v", status, operations)
	}
	id := func(operation map[string]interface{}) string {
		location := operation["location"].(string)
		return location[strings.LastIndex(location, "/")+1:]
	}
	extension, _ := f.get(t, "/scim/v2/Users/"+id(operations[0]))[enterpriseURN].(map[string]interface{})
	if manager, _ := extension["manager"].(map[string]interface{}); manager["value"] != id(operations[1]) || extension["employeeNumber"] != "11250" {
		t.Errorf("the extension = %v, want manager.value %s", extension, id(operations[1]))
	}
}

// RFC 7644 Section 3.7 on the members of an operation: method is REQUIRED,
// path is "REQUIRED in a request", and data is 'REQUIRED in a request when
// "method" is "POST", "PUT", or "PATCH"'.
func TestBulkOperationNeedsItsMembers(t *testing.T) {
	f := newQueryFixture(t)
	status, operations, _ := f.bulk(t, `{"schemas":["`+bulkURN+`"],"Operations":[
		{"path":"/Users/`+f.bravo+`"},
		{"method":"DELETE"},
		{"method":"PATCH","path":"/Users/`+f.bravo+`"},
		{"method":"PUT","path":"/Users/`+f.bravo+`"},
		{"method":"POST","path":"/Users","bulkId":"nodata"}
	]}`)
	if status != http.StatusOK || len(operations) != 5 {
		t.Fatalf("status = %d, operations = %v", status, operations)
	}
	for i, scimType := range []string{"invalidSyntax", "invalidSyntax", "invalidValue", "invalidValue", "invalidValue"} {
		response, _ := operations[i]["response"].(map[string]interface{})
		if operations[i]["status"] != "400" || response["scimType"] != scimType {
			t.Errorf("operation %d = %v, want 400 %s", i, operations[i], scimType)
		}
	}
	if recorder := f.request(t, http.MethodGet, "/scim/v2/Users/"+f.bravo, nil, ""); recorder.Code != http.StatusOK {
		t.Errorf("an operation without its members was performed: GET = %d", recorder.Code)
	}
}

// RFC 7644 Section 3.7: "When doing so, the service provider MUST ensure that
// the client's intent is preserved and the same stateful result is achieved
// as for non-optimized processing." The User is created before the operation
// that refers to it, and that operation still comes before the one after it:
// the member is added and then removed.
func TestBulkKeepsTheOrderOfOperations(t *testing.T) {
	f := newQueryFixture(t)
	status, operations, _ := f.bulk(t, `{"schemas":["`+bulkURN+`"],"Operations":[
		{"method":"POST","path":"/Groups","bulkId":"g","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Ordered"}},
		{"method":"PATCH","path":"/Groups/bulkId:g","data":{"schemas":["`+patchURN+`"],"Operations":[{"op":"add","path":"members","value":[{"value":"bulkId:u"}]}]}},
		{"method":"PATCH","path":"/Groups/bulkId:g","data":{"schemas":["`+patchURN+`"],"Operations":[{"op":"remove","path":"members"}]}},
		{"method":"POST","path":"/Users","bulkId":"u","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bulk.ordered@example.com"}}
	]}`)
	if status != http.StatusOK || len(operations) != 4 {
		t.Fatalf("status = %d, operations = %v", status, operations)
	}
	for i, want := range []string{"201", "200", "200", "201"} {
		if operations[i]["status"] != want {
			t.Fatalf("operation %d = %v, want %s", i, operations[i], want)
		}
	}
	// The versions show the order: the add made version 2 of the Group and
	// the remove version 3.
	if operations[1]["version"] != `W/"2"` || operations[2]["version"] != `W/"3"` {
		t.Errorf("the add = %v and the remove = %v, want versions 2 and 3", operations[1]["version"], operations[2]["version"])
	}
	group := f.get(t, strings.TrimPrefix(operations[0]["location"].(string), testOrigin))
	if members, _ := group["members"].([]interface{}); len(members) != 0 {
		t.Errorf("members = %v: the remove came before the add it follows", members)
	}
}

// A circle of references is resolved at the turn of the first operation that
// waits on it, so the operations after that one still follow it: the member
// is added and then removed.
func TestBulkKeepsTheOrderAcrossACircle(t *testing.T) {
	f := newQueryFixture(t)
	ring := func(bulkID, manager string) string {
		return `{"method":"POST","path":"/Users","bulkId":"` + bulkID + `","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","` + enterpriseURN + `"],
			"userName":"bulk.` + bulkID + `@example.com","` + enterpriseURN + `":{"manager":{"value":"bulkId:` + manager + `"}}}}`
	}
	status, operations, _ := f.bulk(t, `{"schemas":["`+bulkURN+`"],"Operations":[
		{"method":"POST","path":"/Groups","bulkId":"g","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Ordered across a circle"}},
		{"method":"PATCH","path":"/Groups/bulkId:g","data":{"schemas":["`+patchURN+`"],"Operations":[{"op":"add","path":"members","value":[{"value":"bulkId:ring1"}]}]}},
		{"method":"PATCH","path":"/Groups/bulkId:g","data":{"schemas":["`+patchURN+`"],"Operations":[{"op":"remove","path":"members"}]}},
		`+ring("ring1", "ring2")+`,`+ring("ring2", "ring1")+`
	]}`)
	if status != http.StatusOK || len(operations) != 5 {
		t.Fatalf("status = %d, operations = %v", status, operations)
	}
	for i, want := range []string{"201", "200", "200", "201", "201"} {
		if operations[i]["status"] != want {
			t.Fatalf("operation %d = %v, want %s", i, operations[i], want)
		}
	}
	if operations[1]["version"] != `W/"2"` || operations[2]["version"] != `W/"3"` {
		t.Errorf("the add = %v and the remove = %v, want versions 2 and 3", operations[1]["version"], operations[2]["version"])
	}
	group := f.get(t, strings.TrimPrefix(operations[0]["location"].(string), testOrigin))
	if members, _ := group["members"].([]interface{}); len(members) != 0 {
		t.Errorf("members = %v: the remove came before the add it follows", members)
	}
	// Each User of the circle names the other as its manager.
	id := func(i int) string {
		location := operations[i]["location"].(string)
		return location[strings.LastIndex(location, "/")+1:]
	}
	for i, manager := range map[int]int{3: 4, 4: 3} {
		user := f.get(t, "/scim/v2/Users/"+id(i))
		extension, _ := user[enterpriseURN].(map[string]interface{})
		if got, _ := extension["manager"].(map[string]interface{}); got["value"] != id(manager) {
			t.Errorf("operation %d: manager = %v, want %s", i, extension["manager"], id(manager))
		}
	}
}

// RFC 7644 Section 3.7: bulkId is "The transient identifier of a newly
// created resource, unique within a bulk request and created by the client."
func TestBulkIdIsUniqueWithinARequest(t *testing.T) {
	f := newQueryFixture(t)
	user := func(userName string) string {
		return `{"method":"POST","path":"/Users","bulkId":"twice","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + userName + `"}}`
	}
	status, operations, _ := f.bulk(t, `{"schemas":["`+bulkURN+`"],"Operations":[`+user("bulk.first@example.com")+`,`+user("bulk.second@example.com")+`,
		{"method":"POST","path":"/Groups","bulkId":"g","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Refers to twice","members":[{"value":"bulkId:twice"}]}}
	]}`)
	if status != http.StatusOK || len(operations) != 3 {
		t.Fatalf("status = %d, operations = %v", status, operations)
	}
	response, _ := operations[1]["response"].(map[string]interface{})
	if operations[0]["status"] != "201" || operations[1]["status"] != "400" || response["scimType"] != "invalidValue" || operations[1]["location"] != nil || operations[2]["status"] != "201" {
		t.Fatalf("operations = %v, want 201, 400 invalidValue, 201", operations)
	}
	recorder := f.request(t, http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`userName sw "bulk."`), nil, "")
	if names, _ := listed(t, recorder); len(names) != 1 || names[0] != "bulk.first@example.com" {
		t.Errorf("Users created = %v, want the first alone", names)
	}
	first := operations[0]["location"].(string)
	members, _ := f.get(t, strings.TrimPrefix(operations[2]["location"].(string), testOrigin))["members"].([]interface{})
	if len(members) != 1 || members[0].(map[string]interface{})["value"] != first[strings.LastIndex(first, "/")+1:] {
		t.Errorf("members = %v, want the User the first operation created", members)
	}
}

// RFC 7644 Section 3.7 on path: 'If "method" is "POST", the value must
// specify a resource type endpoint, e.g., /Users or /Groups, whereas all
// other "method" values must specify the path to a specific resource'.
func TestBulkPathFitsItsMethod(t *testing.T) {
	f := newQueryFixture(t)
	user := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bulk.path@example.com"}`
	status, operations, _ := f.bulk(t, `{"schemas":["`+bulkURN+`"],"Operations":[
		{"method":"POST","path":"/Users/`+f.bravo+`","bulkId":"p","data":`+user+`},
		{"method":"PUT","path":"/Users","data":`+user+`},
		{"method":"PATCH","path":"/Groups","data":{"schemas":["`+patchURN+`"],"Operations":[{"op":"replace","path":"displayName","value":"Changed"}]}},
		{"method":"DELETE","path":"/Users"},
		{"method":"DELETE","path":"/ServiceProviderConfig"}
	]}`)
	if status != http.StatusOK || len(operations) != 5 {
		t.Fatalf("status = %d, operations = %v", status, operations)
	}
	for i, operation := range operations {
		response, _ := operation["response"].(map[string]interface{})
		if operation["status"] != "400" || response["scimType"] != "invalidSyntax" {
			t.Errorf("operation %d = %v, want 400 invalidSyntax", i, operation)
		}
	}
	if names, _ := listed(t, f.filter(t, `userName sw "q." or userName sw "bulk."`, "")); len(names) != 3 {
		t.Errorf("Users after the refused operations = %v, want the three of the fixture", names)
	}
	if got := f.get(t, "/scim/v2/Groups/"+f.group); got["displayName"] != "Query Group" {
		t.Errorf("the Group's displayName = %v", got["displayName"])
	}
}
