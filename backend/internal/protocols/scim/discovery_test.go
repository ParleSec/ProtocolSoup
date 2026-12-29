package scim

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// discovered decodes the response to a GET of a discovery endpoint.
func discovered(t *testing.T, server *authTestServer, path string) map[string]interface{} {
	t.Helper()
	recorder := server.request(t, http.MethodGet, path, nil, "")
	var body map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || recorder.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s (%v)", path, recorder.Code, recorder.Body.String(), err)
	}
	return body
}

// resourcesOf returns the Resources of a ListResponse, and requires the
// message form of RFC 7644 Section 3.4.2.
func resourcesOf(t *testing.T, list map[string]interface{}) []map[string]interface{} {
	t.Helper()
	schemas, _ := list["schemas"].([]interface{})
	if len(schemas) != 1 || schemas[0] != SchemaURNListResponse {
		t.Fatalf("schemas = %v, want the ListResponse URI alone", list["schemas"])
	}
	var out []map[string]interface{}
	raw, _ := list["Resources"].([]interface{})
	for _, resource := range raw {
		out = append(out, resource.(map[string]interface{}))
	}
	if total, _ := list["totalResults"].(float64); int(total) != len(out) {
		t.Fatalf("totalResults = %v with %d Resources", list["totalResults"], len(out))
	}
	return out
}

// RFC 7644 Section 4: "This endpoint SHALL return responses with a JSON
// object using a "schemas" attribute of
// "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"." RFC 7643
// Section 5 makes patch, bulk, filter, changePassword, sort, etag and
// authenticationSchemes REQUIRED, with the sub-attributes checked here.
func TestServiceProviderConfigAttributes(t *testing.T) {
	server := newAuthTestServer(t)
	config := discovered(t, server, "/scim/v2/ServiceProviderConfig")
	if schemas, _ := config["schemas"].([]interface{}); len(schemas) != 1 || schemas[0] != "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig" {
		t.Errorf("schemas = %v", config["schemas"])
	}
	for _, name := range []string{"patch", "bulk", "filter", "changePassword", "sort", "etag"} {
		option, _ := config[name].(map[string]interface{})
		if _, isBoolean := option["supported"].(bool); !isBoolean {
			t.Errorf("%s.supported = %#v, want a Boolean", name, option["supported"])
		}
	}
	integer := func(option, name string, want int) {
		value, isNumber := config[option].(map[string]interface{})[name].(float64)
		if !isNumber || value != float64(want) {
			t.Errorf("%s.%s = %#v, want the integer %d", option, name, config[option].(map[string]interface{})[name], want)
		}
	}
	// The limits published are the limits enforced (RFC 7644 Section 3.7.4).
	integer("bulk", "maxOperations", bulkMaxOperations)
	integer("bulk", "maxPayloadSize", bulkMaxPayloadSize)
	integer("filter", "maxResults", maxResults)

	schemes, _ := config["authenticationSchemes"].([]interface{})
	if len(schemes) == 0 {
		t.Fatalf("authenticationSchemes = %#v, want at least one", config["authenticationSchemes"])
	}
	for _, raw := range schemes {
		scheme := raw.(map[string]interface{})
		for _, name := range []string{"type", "name", "description"} {
			if value, _ := scheme[name].(string); value == "" {
				t.Errorf("authenticationSchemes %s = %#v, want a value", name, scheme[name])
			}
		}
	}
}

// RFC 7643 Section 6: a ResourceType has a name, an endpoint and a schema
// that "MUST be equal to the "id" attribute of the associated "Schema"
// resource", and each of its schemaExtensions names a schema the same way and
// says whether it is required.
func TestResourceTypesNameTheirSchemas(t *testing.T) {
	server := newAuthTestServer(t)
	schemaIDs := map[string]bool{}
	for _, schema := range resourcesOf(t, discovered(t, server, "/scim/v2/Schemas")) {
		schemaIDs[schema["id"].(string)] = true
	}
	resourceTypes := resourcesOf(t, discovered(t, server, "/scim/v2/ResourceTypes"))
	if len(resourceTypes) != 2 {
		t.Fatalf("%d resource types, want User and Group", len(resourceTypes))
	}
	for _, resourceType := range resourceTypes {
		name, _ := resourceType["name"].(string)
		endpoint, _ := resourceType["endpoint"].(string)
		schema, _ := resourceType["schema"].(string)
		if description, _ := resourceType["description"].(string); description == "" {
			t.Errorf("resource type %v has no description", resourceType["name"])
		}
		if name == "" || endpoint != "/"+name+"s" || !schemaIDs[schema] {
			t.Errorf("resource type %v: endpoint %q, schema %q (known schemas %v)", resourceType["name"], endpoint, schema, schemaIDs)
		}
		if schemas, _ := resourceType["schemas"].([]interface{}); len(schemas) != 1 || schemas[0] != "urn:ietf:params:scim:schemas:core:2.0:ResourceType" {
			t.Errorf("%s schemas = %v", name, resourceType["schemas"])
		}
		extensions, _ := resourceType["schemaExtensions"].([]interface{})
		for _, raw := range extensions {
			extension := raw.(map[string]interface{})
			if _, isBoolean := extension["required"].(bool); !isBoolean || !schemaIDs[extension["schema"].(string)] {
				t.Errorf("%s schemaExtensions value = %v", name, extension)
			}
		}
		// The endpoint is one this service provider serves.
		if recorder := server.request(t, http.MethodGet, "/scim/v2"+endpoint+"?count=0", nil, ""); recorder.Code != http.StatusOK {
			t.Errorf("GET %s = %d", endpoint, recorder.Code)
		}
		// A request for one ResourceType returns the single JSON object.
		single := discovered(t, server, "/scim/v2/ResourceTypes/"+name)
		if single["name"] != name || single["Resources"] != nil {
			t.Errorf("GET /ResourceTypes/%s = %v", name, single)
		}
	}
	// meta.resourceType of a resource is the name of its resource type.
	_, user := server.createUser(t, userBody("resource.type@example.com", ""))
	if got := user["meta"].(map[string]interface{})["resourceType"]; got != "User" {
		t.Errorf("meta.resourceType = %v", got)
	}
}

// RFC 7644 Section 4: 'An HTTP GET to the endpoint "/Schemas" SHALL return
// all supported schemas in ListResponse format'. RFC 7643 Section 7 gives the
// attributes of a Schema and of each attribute definition.
func TestSchemasAreListedAndDescribeTheirAttributes(t *testing.T) {
	server := newAuthTestServer(t)
	schemas := resourcesOf(t, discovered(t, server, "/scim/v2/Schemas"))
	listed := map[string]bool{}
	types := map[string]bool{"string": true, "boolean": true, "decimal": true, "integer": true, "dateTime": true, "binary": true, "reference": true, "complex": true}
	var check func(schema string, attribute map[string]interface{}, sub bool)
	check = func(schema string, attribute map[string]interface{}, sub bool) {
		name, _ := attribute["name"].(string)
		kind, _ := attribute["type"].(string)
		description, _ := attribute["description"].(string)
		if name == "" || !types[kind] || description == "" {
			t.Errorf("%s: attribute %q has type %q and description %q", schema, name, kind, description)
		}
		for _, characteristic := range []string{"multiValued", "required", "caseExact"} {
			if _, isBoolean := attribute[characteristic].(bool); !isBoolean {
				t.Errorf("%s %s: %s = %#v, want a Boolean", schema, name, characteristic, attribute[characteristic])
			}
		}
		for characteristic, values := range map[string]string{"mutability": "readOnly readWrite immutable writeOnly", "returned": "always never default request", "uniqueness": "none server global"} {
			value, _ := attribute[characteristic].(string)
			if value == "" || !strings.Contains(" "+values+" ", " "+value+" ") {
				t.Errorf("%s %s: %s = %#v", schema, name, characteristic, attribute[characteristic])
			}
		}
		subAttributes, _ := attribute["subAttributes"].([]interface{})
		switch {
		case kind == "complex" && sub:
			// RFC 7643 Section 2.3.8: "A complex attribute MUST NOT contain
			// sub-attributes that have sub-attributes (i.e., that are
			// complex)."
			t.Errorf("%s: sub-attribute %s is complex", schema, name)
		case kind == "complex" && len(subAttributes) == 0:
			// 'When an attribute is of type "complex", there SHOULD be a
			// corresponding schema attribute "subAttributes" defined'.
			t.Errorf("%s: complex attribute %s lists no subAttributes", schema, name)
		case kind != "complex" && len(subAttributes) > 0:
			// RFC 7643 Section 1.2: "A simple attribute MUST NOT contain
			// sub-attributes."
			t.Errorf("%s: simple attribute %s has subAttributes", schema, name)
		}
		for _, raw := range subAttributes {
			check(schema, raw.(map[string]interface{}), true)
		}
	}
	for _, schema := range schemas {
		id, _ := schema["id"].(string)
		listed[id] = true
		name, _ := schema["name"].(string)
		description, _ := schema["description"].(string)
		if !strings.HasPrefix(id, "urn:ietf:params:scim:schemas:") || name == "" || description == "" {
			t.Errorf("schema id %q, name %q, description %q", id, name, description)
		}
		attributes, _ := schema["attributes"].([]interface{})
		if len(attributes) == 0 {
			t.Errorf("%s lists no attributes", id)
		}
		for _, raw := range attributes {
			check(id, raw.(map[string]interface{}), false)
		}
		// "Individual schema definitions can be returned by appending the
		// schema URI to the /Schemas endpoint."
		single := discovered(t, server, "/scim/v2/Schemas/"+url.PathEscape(id))
		if single["id"] != id || single["Resources"] != nil {
			t.Errorf("GET /Schemas/%s = %v", id, single["id"])
		}
	}
	for _, id := range []string{SchemaURNUser, SchemaURNGroup, SchemaURNEnterpriseUser} {
		if !listed[id] {
			t.Errorf("/Schemas does not list %s", id)
		}
	}
}

// attributeOf finds an attribute definition, or a sub-attribute named after a
// dot, in the Schema resource a GET returns.
func attributeOf(t *testing.T, server *authTestServer, schema, path string) map[string]interface{} {
	t.Helper()
	name, sub, _ := strings.Cut(path, ".")
	find := func(list interface{}, want string) map[string]interface{} {
		attributes, _ := list.([]interface{})
		for _, raw := range attributes {
			if attribute := raw.(map[string]interface{}); attribute["name"] == want {
				return attribute
			}
		}
		t.Fatalf("%s defines no %s", schema, path)
		return nil
	}
	attribute := find(discovered(t, server, "/scim/v2/Schemas/"+url.PathEscape(schema))["attributes"], name)
	if sub != "" {
		attribute = find(attribute["subAttributes"], sub)
	}
	return attribute
}

// The characteristics the Schema resources publish are the ones the service
// provider applies (RFC 7643 Section 7).
func TestPublishedCharacteristicsAreTheOnesApplied(t *testing.T) {
	server := newAuthTestServer(t)
	for path, want := range map[string]map[string]interface{}{
		"userName":     {"required": true, "caseExact": false, "uniqueness": "server", "mutability": "readWrite"},
		"password":     {"mutability": "writeOnly", "returned": "never"},
		"groups":       {"mutability": "readOnly", "multiValued": true},
		"emails.value": {"caseExact": false},
	} {
		attribute := attributeOf(t, server, SchemaURNUser, path)
		for characteristic, value := range want {
			if attribute[characteristic] != value {
				t.Errorf("User %s: %s = %v, want %v", path, characteristic, attribute[characteristic], value)
			}
		}
	}
	if got := attributeOf(t, server, SchemaURNGroup, "displayName")["required"]; got != true {
		t.Errorf("Group displayName: required = %v, want true", got)
	}
	if got := attributeOf(t, server, SchemaURNGroup, "members.value")["mutability"]; got != "immutable" {
		t.Errorf("Group members.value: mutability = %v, want immutable", got)
	}
	// A User's groups refer to Groups only, and a manager is named by an "id",
	// which is case exact (RFC 7643 Sections 4.1.2, 4.3 and 3.1).
	if got := attributeOf(t, server, SchemaURNUser, "groups.$ref")["referenceTypes"]; !reflect.DeepEqual(got, []interface{}{"Group"}) {
		t.Errorf("User groups.$ref: referenceTypes = %v, want Group", got)
	}
	if got := attributeOf(t, server, SchemaURNEnterpriseUser, "manager.value")["caseExact"]; got != true {
		t.Errorf("manager.value: caseExact = %v, want true", got)
	}
}

// RFC 7644 Section 3.1: "SCIM message schemas using the above prefix URN
// SHALL NOT be discoverable using the "/Schemas" endpoint."
func TestMessageSchemasAreNotDiscoverable(t *testing.T) {
	server := newAuthTestServer(t)
	for _, schema := range resourcesOf(t, discovered(t, server, "/scim/v2/Schemas")) {
		if id, _ := schema["id"].(string); strings.HasPrefix(id, "urn:ietf:params:scim:api:") {
			t.Errorf("/Schemas lists the message schema %s", id)
		}
	}
	for _, message := range []string{SchemaURNListResponse, SchemaURNPatchOp, SchemaURNBulkRequest, SchemaURNError, searchURN} {
		recorder := server.request(t, http.MethodGet, "/scim/v2/Schemas/"+url.PathEscape(message), nil, "")
		if body := scimErrorBody(t, recorder); recorder.Code != http.StatusNotFound || body["status"] != "404" {
			t.Errorf("GET /Schemas/%s = %d %v, want 404", message, recorder.Code, body)
		}
	}
}

// RFC 7644 Section 4: "Query parameters described in Section 3.4.2, such as
// filtering, sorting, and pagination, SHALL be ignored."
func TestDiscoveryIgnoresSortingAndPagination(t *testing.T) {
	server := newAuthTestServer(t)
	for _, endpoint := range []string{"/scim/v2/Schemas", "/scim/v2/ResourceTypes"} {
		names := func(query string) []string {
			var out []string
			for _, resource := range resourcesOf(t, discovered(t, server, endpoint+query)) {
				out = append(out, resource["name"].(string))
			}
			return out
		}
		plain, with := names(""), names("?startIndex=2&count=1&sortBy=name&sortOrder=descending&attributes=name")
		if strings.Join(plain, ",") != strings.Join(with, ",") || len(plain) < 2 {
			t.Errorf("%s: %v without query parameters, %v with them", endpoint, plain, with)
		}
	}
}

// RFC 7643 Section 3.1 on meta.location: "This value MUST be the same as the
// "Content-Location" HTTP response header". The discovery resources carry
// meta.location too.
func TestDiscoveryResourcesNameTheirLocation(t *testing.T) {
	server := newAuthTestServer(t)
	for _, path := range []string{
		"/scim/v2/ServiceProviderConfig",
		"/scim/v2/ResourceTypes/User",
		"/scim/v2/ResourceTypes/Group",
		"/scim/v2/Schemas/" + SchemaURNUser,
		"/scim/v2/Schemas/" + SchemaURNGroup,
		"/scim/v2/Schemas/" + SchemaURNEnterpriseUser,
	} {
		recorder := server.request(t, http.MethodGet, path, nil, "")
		var body struct {
			Meta struct {
				Location string `json:"location"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || recorder.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, recorder.Code, recorder.Body.String())
		}
		if got := recorder.Header().Get("Content-Location"); got == "" || got != body.Meta.Location || got != testOrigin+path {
			t.Errorf("GET %s: Content-Location = %q, meta.location = %q, want both %q", path, got, body.Meta.Location, testOrigin+path)
		}
	}
}

// RFC 7643 Section 5 has each of these say whether the operation is
// supported: what ServiceProviderConfig publishes is what the service
// provider does.
func TestServiceProviderConfigNamesWhatIsSupported(t *testing.T) {
	server := newAuthTestServer(t)
	config := discovered(t, server, "/scim/v2/ServiceProviderConfig")
	for name, want := range map[string]bool{"patch": true, "bulk": true, "filter": true, "sort": true, "etag": true, "changePassword": false} {
		if option, _ := config[name].(map[string]interface{}); option["supported"] != want {
			t.Errorf("%s.supported = %v, want %v", name, option["supported"], want)
		}
	}
}

// RFC 7643 Section 6: a resource type has a name and an endpoint, and one
// names one resource type. The extension of the User resource type is not
// required, so a User without it is created.
func TestResourceTypeNamesAndEndpointsAreUnique(t *testing.T) {
	server := newAuthTestServer(t)
	names, endpoints := map[interface{}]bool{}, map[interface{}]bool{}
	for _, resourceType := range resourcesOf(t, discovered(t, server, "/scim/v2/ResourceTypes")) {
		name, _ := resourceType["name"].(string)
		endpoint, _ := resourceType["endpoint"].(string)
		if name == "" || endpoint == "" || names[name] || endpoints[endpoint] {
			t.Errorf("resource type %v: its name and endpoint must be given and belong to it alone", resourceType)
		}
		names[name], endpoints[endpoint] = true, true
		extensions, _ := resourceType["schemaExtensions"].([]interface{})
		for _, extension := range extensions {
			if extension.(map[string]interface{})["required"] != false {
				t.Errorf("%s: schema extension %v is published as required", name, extension)
			}
		}
	}
	recorder, user := server.createUser(t, userBody("no.extension@example.com", ""))
	if schemas, _ := user["schemas"].([]interface{}); recorder.Code != http.StatusCreated || len(schemas) != 1 || schemas[0] != userURN {
		t.Errorf("a User without the extension = %d, schemas %v", recorder.Code, user["schemas"])
	}
}
