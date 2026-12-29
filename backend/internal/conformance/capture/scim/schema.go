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
	registerResources()
	registerUserAndGroup()
	registerDiscoverySchemas()
	registerCharacteristics()
}

// hasSchemas reports whether the "schemas" attribute of a resource holds
// exactly the URIs named, in any order.
func hasSchemas(body map[string]any, uris ...string) bool {
	schemas, _ := body["schemas"].([]any)
	if len(schemas) != len(uris) {
		return false
	}
	for _, uri := range uris {
		found := false
		for _, schema := range schemas {
			found = found || schema == uri
		}
		if !found {
			return false
		}
	}
	return true
}

// dateTime reports whether value is an xsd:dateTime with a date, a time and
// a time zone, which is how the service provider writes one.
func dateTime(value string) bool {
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && strings.Contains(value, "T")
}

// oneValue returns the "value" of the only element of a multi-valued
// attribute, "" when there is not exactly one.
func oneValue(body map[string]any, attribute string) string {
	elements := values(body, attribute)
	if len(elements) != 1 {
		return ""
	}
	value, _ := elements[0]["value"].(string)
	return value
}

// withCertificate is a passing scenario whose one recorded exchange creates
// a User with one x509Certificates value.
func withCertificate(name string) *capture.Scenario {
	return shows(name, `It creates a User with POST whose x509Certificates value is one DER-encoded certificate, made for the capture, in base64. The service provider answers 201 and returns the value as it was sent.`,
		deleteNote, func(c *client) error {
			encoded, err := certificate()
			if err != nil {
				return err
			}
			user, err := c.create("/Users", c.user(map[string]any{"x509Certificates": []map[string]any{{"value": encoded}}}), true)
			if err != nil {
				return err
			}
			return want(oneValue(user.body, "x509Certificates") == encoded, "x509Certificates = %v", user.body["x509Certificates"])
		})
}

// groupOfUser creates a User and a Group that has the User as its member,
// neither recorded, and returns both.
func (c *client) groupOfUser() (user, group *resource, err error) {
	if user, err = c.create("/Users", c.user(nil), false); err != nil {
		return nil, nil, err
	}
	group, err = c.create("/Groups", c.group(map[string]any{"members": []map[string]any{{"value": user.id}}}), false)
	return user, group, err
}

// registerResources registers RFC 7643 Sections 2 and 3: attribute types,
// multi-valued attributes and the common attributes.
func registerResources() {
	capture.Register("SCIMS-001", entry(
		created("user-names-its-schema", `The body's "schemas" attribute names the core User schema. The service provider answers 201, and the User it returns carries a "schemas" attribute that names the same schema.`, nil,
			func(_ *client, user *resource) error {
				return want(hasSchemas(user.body, userSchema), "schemas = %v", user.body["schemas"])
			}),
		notCreated("user-without-schemas", `It sends a POST to /Users with a body that has a userName and no "schemas" attribute. The service provider answers 400 with the scimType invalidValue.`,
			"/Users", `{"userName":"USERNAME"}`, http.StatusBadRequest, "invalidValue")))

	capture.Register("SCIMS-002", passingOnly(
		created("timestamps-are-date-times", `The meta.created and meta.lastModified of the User the service provider returns each carry a date, a time and a time zone.`, nil,
			func(_ *client, user *resource) error {
				created, modified := text(user.body, "meta", "created"), text(user.body, "meta", "lastModified")
				return want(dateTime(created) && dateTime(modified), "meta.created = %q, meta.lastModified = %q", created, modified)
			}),
		providerReturns))

	capture.Register("SCIMS-003", entry(
		withCertificate("binary-value-in-base64"),
		notCreated("binary-value-not-base64", `It sends a POST to /Users whose x509Certificates value is text that is not base64. The service provider answers 400 with the scimType invalidValue.`,
			"/Users", `{"schemas":["`+userSchema+`"],"userName":"USERNAME","x509Certificates":[{"value":"this is not base64"}]}`, http.StatusBadRequest, "invalidValue")))

	capture.Register("SCIMS-004", entry(
		created("reference-is-a-uri", `The body's profileUrl is an absolute URI and its photo value a relative one. The service provider answers 201 and returns both.`,
			map[string]any{"profileUrl": "https://example.com/profiles/conformance-capture", "photos": []map[string]any{{"value": "photos/conformance-capture.png", "type": "photo"}}},
			func(_ *client, user *resource) error {
				return want(user.body["profileUrl"] == "https://example.com/profiles/conformance-capture" && oneValue(user.body, "photos") == "photos/conformance-capture.png",
					"profileUrl = %v, photos = %v", user.body["profileUrl"], user.body["photos"])
			}),
		notCreated("reference-with-a-space", `It sends a POST to /Users whose profileUrl holds a space, which no URI does. The service provider answers 400 with the scimType invalidValue.`,
			"/Users", `{"schemas":["`+userSchema+`"],"userName":"USERNAME","profileUrl":"https://example.com/profile of a capture"}`, http.StatusBadRequest, "invalidValue")))

	capture.Register("SCIMS-005", passingOnly(
		shows("reference-leads-to-its-target", `It retrieves a Group that has a User as its member, and then sends a GET to the $ref of that member. The service provider answers 200 with the User.`, setupNote,
			func(c *client) error {
				user, group, err := c.groupOfUser()
				if err != nil {
					return err
				}
				retrieved, err := c.retrieve(group.location, true)
				if err != nil {
					return err
				}
				members := values(retrieved.body, "members")
				if len(members) != 1 {
					return fmt.Errorf("members = %v", retrieved.body["members"])
				}
				reference, _ := members[0]["$ref"].(string)
				target, err := c.retrieve(reference, true)
				if err != nil {
					return err
				}
				return want(target.id == user.id, "the $ref %q led to the resource %q, not to the User %q", reference, target.id, user.id)
			}),
		providerReturns))

	capture.Register("SCIMS-006", passingOnly(
		shows("attributes-in-any-order", `It creates a User with POST. The body puts "schemas" last, and the sub-attributes of name before the attributes around them. The service provider answers 201 with the User.`, deleteNote,
			func(c *client) error {
				user, err := c.create("/Users", `{"name":{"givenName":"Conformance","familyName":"Capture"},"active":true,"userName":"`+c.userName("")+`","schemas":["`+userSchema+`"]}`, true)
				if err != nil {
					return err
				}
				return want(text(user.body, "name", "familyName") == "Capture" && user.body["userName"] == c.userName(""), "the User is %s", capture.Truncate(user.response.Body))
			}),
		noRefusal))

	capture.Register("SCIMS-007", passingOnly(
		discovered("no-complex-sub-attributes", `No sub-attribute of a complex attribute in the schemas the service provider lists is itself complex.`, "/Schemas",
			func(_ *client, body map[string]any) error {
				for _, schema := range values(body, "Resources") {
					for _, attribute := range values(schema, "attributes") {
						for _, sub := range values(attribute, "subAttributes") {
							if sub["type"] == "complex" || sub["subAttributes"] != nil {
								return fmt.Errorf("%v: %v.%v is complex", schema["id"], attribute["name"], sub["name"])
							}
						}
					}
				}
				return want(len(values(body, "Resources")) > 0, "the list is empty")
			}),
		providerReturns))

	twoEmails := func(first, second any) []map[string]any {
		return []map[string]any{
			{"value": "work.capture@example.com", "type": "work", "primary": first},
			{"value": "home.capture@example.com", "type": "home", "primary": second},
		}
	}
	capture.Register("SCIMS-008", entry(
		created("one-primary-email", `The body has two emails, and one is primary. The service provider answers 201.`,
			map[string]any{"emails": twoEmails(true, false)},
			func(_ *client, user *resource) error {
				return want(len(values(user.body, "emails")) == 2, "emails = %v", user.body["emails"])
			}),
		notCreated("two-primary-emails", `It sends a POST to /Users with two emails that are both primary. The service provider answers 400 with the scimType invalidValue.`,
			"/Users", `{"schemas":["`+userSchema+`"],"userName":"USERNAME","emails":[{"value":"work.capture@example.com","type":"work","primary":true},{"value":"home.capture@example.com","type":"home","primary":true}]}`,
			http.StatusBadRequest, "invalidValue")))

	capture.Register("SCIMS-009", passingOnly(
		queried("unspecified-primary-is-false", `It queries the Users it created for one whose email has primary equal to false. The User was created with an email that names no primary, and the query returns it.`,
			map[string]map[string]any{"": {"emails": []map[string]any{{"value": "work.capture@example.com", "type": "work"}}}},
			users(`emails[primary eq false]`, ""),
			func(_ *client, l *listing) error { return want(l.total == 1, "totalResults = %d, want 1", l.total) }),
		noRefusal))

	capture.Register("SCIMS-010", passingOnly(
		created("values-are-canonicalized", `The body has an email with an upper-case domain and a phone number written with spaces. The User the service provider returns has the domain in lower case and the number as a "tel" URI.`,
			map[string]any{
				"emails":       []map[string]any{{"value": "Conformance.Capture@EXAMPLE.COM", "type": "work"}},
				"phoneNumbers": []map[string]any{{"value": "+1 201 555 0123", "type": "work"}},
			},
			func(_ *client, user *resource) error {
				return want(oneValue(user.body, "emails") == "Conformance.Capture@example.com" && oneValue(user.body, "phoneNumbers") == "tel:+1-201-555-0123",
					"emails = %v, phoneNumbers = %v", user.body["emails"], user.body["phoneNumbers"])
			}),
		noRefusal))

	capture.Register("SCIMS-011", passingOnly(
		created("repeated-value-returned-once", `The body lists the same work email twice. The User the service provider returns has it once.`,
			map[string]any{"emails": []map[string]any{
				{"value": "work.capture@example.com", "type": "work"},
				{"value": "work.capture@example.com", "type": "work"},
			}},
			func(_ *client, user *resource) error {
				return want(oneValue(user.body, "emails") == "work.capture@example.com", "emails = %v", user.body["emails"])
			}),
		noRefusal))

	capture.Register("SCIMS-012", passingOnly(
		shows("null-and-empty-array-are-unassigned", `It creates a User with POST whose title is null and whose emails is an empty array. The service provider answers 201, and the User it returns has neither attribute, as if they had not been sent.`, deleteNote,
			func(c *client) error {
				user, err := c.create("/Users", `{"schemas":["`+userSchema+`"],"userName":"`+c.userName("")+`","title":null,"emails":[]}`, true)
				if err != nil {
					return err
				}
				_, hasTitle := user.body["title"]
				_, hasEmails := user.body["emails"]
				return want(!hasTitle && !hasEmails, "the User is %s", capture.Truncate(user.response.Body))
			}),
		noRefusal))

	capture.Register("SCIMS-013", entry(
		created("resource-carries-schemas", `The User the service provider returns carries the "schemas" attribute, an array of URIs.`, nil,
			func(_ *client, user *resource) error {
				return want(hasSchemas(user.body, userSchema), "schemas = %v", user.body["schemas"])
			}),
		notCreated("group-without-schemas", `It sends a POST to /Groups with a body that has a displayName and no "schemas" attribute. The service provider answers 400 with the scimType invalidValue.`,
			"/Groups", `{"displayName":"Conformance Capture"}`, http.StatusBadRequest, "invalidValue")))

	capture.Register("SCIMS-014", entry(
		created("schemas-is-not-empty", `The "schemas" array of the User the service provider returns holds one URI.`, nil,
			func(_ *client, user *resource) error {
				return want(hasSchemas(user.body, userSchema), "schemas = %v", user.body["schemas"])
			}),
		notCreated("empty-schemas-array", `It sends a POST to /Users whose "schemas" attribute is an empty array. The service provider answers 400 with the scimType invalidValue.`,
			"/Users", `{"schemas":[],"userName":"USERNAME"}`, http.StatusBadRequest, "invalidValue")))

	enterprise := map[string]any{"schemas": []string{userSchema, enterpriseSchema}, enterpriseSchema: map[string]any{"department": "Conformance"}}
	capture.Register("SCIMS-015", entry(
		created("schemas-of-the-resource-type", `The body's "schemas" names the core User schema and the enterprise User extension, which are the schema and the schema extension of the User resource type. The service provider answers 201.`, enterprise,
			func(_ *client, user *resource) error {
				return want(hasSchemas(user.body, userSchema, enterpriseSchema), "schemas = %v", user.body["schemas"])
			}),
		notCreated("another-resource-types-schema", `It sends a POST to /Users whose "schemas" names the Group schema. The service provider answers 400 with the scimType invalidSyntax.`,
			"/Users", `{"schemas":["`+groupSchema+`"],"userName":"USERNAME"}`, http.StatusBadRequest, "invalidSyntax")))

	capture.Register("SCIMS-016", entry(
		created("no-repeated-schema-uri", `The "schemas" array of the User the service provider returns names each of its two schemas once.`, enterprise,
			func(_ *client, user *resource) error {
				return want(hasSchemas(user.body, userSchema, enterpriseSchema), "schemas = %v", user.body["schemas"])
			}),
		notCreated("repeated-schema-uri", `It sends a POST to /Users whose "schemas" names the core User schema twice. The service provider answers 400 with the scimType invalidSyntax.`,
			"/Users", `{"schemas":["`+userSchema+`","`+userSchema+`"],"userName":"USERNAME"}`, http.StatusBadRequest, "invalidSyntax")))

	capture.Register("SCIMS-017", passingOnly(
		shows("schemas-in-either-order", `It creates a User with POST whose "schemas" names the enterprise User extension before the core User schema. The service provider answers 201 with the User and its extension.`, deleteNote,
			func(c *client) error {
				user, err := c.create("/Users", `{"schemas":["`+enterpriseSchema+`","`+userSchema+`"],"userName":"`+c.userName("")+`","`+enterpriseSchema+`":{"department":"Conformance"}}`, true)
				if err != nil {
					return err
				}
				return want(hasSchemas(user.body, userSchema, enterpriseSchema) && text(user.body, enterpriseSchema, "department") == "Conformance", "the User is %s", capture.Truncate(user.response.Body))
			}),
		noRefusal))

	capture.Register("SCIMS-018", passingOnly(
		created("id-and-meta-assigned", `The body has no id and no meta. The User the service provider returns has an id, and a meta with resourceType, created, lastModified, location and version.`, nil,
			func(_ *client, user *resource) error {
				for _, name := range []string{"resourceType", "created", "lastModified", "location", "version"} {
					if text(user.body, "meta", name) == "" {
						return fmt.Errorf("meta.%s is not assigned: %v", name, user.body["meta"])
					}
				}
				return nil
			}),
		providerReturns))

	capture.Register("SCIMS-019", passingOnly(
		onUser("id-in-a-partial-representation", `It retrieves a User it created and asks for the userName only, with the "attributes" query parameter. The representation the service provider returns still carries the id.`, nil,
			func(c *client, user *resource) error {
				resp, err := c.do(http.MethodGet, user.location+"?attributes=userName", nil)
				if err != nil {
					return err
				}
				body, err := resp.JSON()
				if err != nil {
					return err
				}
				_, hasMeta := body["meta"]
				return want(resp.Status == http.StatusOK && body["id"] == user.id && !hasMeta, "the response is %d %s", resp.Status, capture.Truncate(resp.Body))
			}),
		providerReturns))

	capture.Register("SCIMS-020", passingOnly(
		shows("ids-differ-across-resource-types", `It creates a User and then a Group with POST. The service provider gives each an id, and the two differ.`, deleteNote,
			func(c *client) error {
				user, err := c.create("/Users", c.user(nil), true)
				if err != nil {
					return err
				}
				group, err := c.create("/Groups", c.group(nil), true)
				if err != nil {
					return err
				}
				return want(user.id != group.id, "the User and the Group share the id %q", user.id)
			}),
		providerReturns))

	capture.Register("SCIMS-021", passingOnly(
		onUser("id-survives-replacement", `It replaces a User it created with PUT, and then retrieves it. Both responses carry the id the service provider issued when the User was created.`, nil,
			func(c *client, user *resource) error {
				replaced, err := c.do(http.MethodPut, user.location, c.user(map[string]any{"displayName": "Conformance Capture"}))
				if err != nil {
					return err
				}
				body, err := replaced.JSON()
				if err != nil {
					return err
				}
				retrieved, err := c.retrieve(user.location, true)
				if err != nil {
					return err
				}
				return want(replaced.Status == http.StatusOK && body["id"] == user.id && retrieved.id == user.id, "the id after the PUT is %v, after the GET %q, issued as %q", body["id"], retrieved.id, user.id)
			}),
		providerReturns))

	capture.Register("SCIMS-022", passingOnly(
		created("client-chosen-id-is-ignored", `The body carries an id the client chose. The service provider answers 201 and issues an id of its own.`,
			map[string]any{"id": "chosen-by-the-client"},
			func(_ *client, user *resource) error {
				return want(user.id != "chosen-by-the-client", "the service provider kept the client's id")
			}),
		"As a service provider, ProtocolSoup ignores an id a client sends and refuses no request for it. "+outboundClient("shows that the User ProtocolSoup sends to another service provider carries no id.")))

	capture.Register("SCIMS-023", passingOnly(
		created("id-without-the-reserved-word", `The id the service provider issues does not contain the string "bulkId".`, nil,
			func(_ *client, user *resource) error {
				return want(!strings.Contains(strings.ToLower(user.id), "bulkid"), "the id is %q", user.id)
			}),
		providerReturns))

	capture.Register("SCIMS-024", passingOnly(
		created("no-external-id-from-the-provider", `The body has no externalId. The User the service provider returns has none either.`, nil,
			func(_ *client, user *resource) error {
				_, has := user.body["externalId"]
				return want(!has, "externalId = %v", user.body["externalId"])
			}),
		providerReturns))

	capture.Register("SCIMS-025", passingOnly(
		shows("same-external-id-twice", `It creates two Users with POST that carry the same externalId. The service provider answers 201 to both: the client that sets the value is the one that keeps it unique.`, deleteNote,
			func(c *client) error {
				externalID := "capture-" + c.tag
				for _, part := range []string{".first", ".second"} {
					body := c.user(map[string]any{"externalId": externalID})
					body["userName"] = c.userName(part)
					user, err := c.create("/Users", body, true)
					if err != nil {
						return err
					}
					if user.body["externalId"] != externalID {
						return fmt.Errorf("externalId = %v, want %q", user.body["externalId"], externalID)
					}
				}
				return nil
			}),
		noRefusal))

	capture.Register("SCIMS-026", passingOnly(
		created("client-meta-is-ignored", `The body carries a meta with a resourceType, a created time and a version the client chose. The service provider answers 201, and the meta of the User it returns holds its own values.`,
			map[string]any{"meta": map[string]any{"resourceType": "Group", "created": "2001-01-01T00:00:00Z", "version": `W/"chosen-by-the-client"`}},
			func(_ *client, user *resource) error {
				return want(text(user.body, "meta", "resourceType") == "User" && text(user.body, "meta", "created") != "2001-01-01T00:00:00Z" && text(user.body, "meta", "version") != `W/"chosen-by-the-client"`,
					"meta = %v", user.body["meta"])
			}),
		"The requirement says what the service provider does with a meta in the body of a POST or a PUT: it ignores it and refuses no request. A PATCH operation that names meta is refused under another requirement, RFC 7644 Section 3.5.2."))

	capture.Register("SCIMS-027", passingOnly(
		created("created-is-a-date-time", `The meta.created of the User the service provider returns is a DateTime.`, nil,
			func(_ *client, user *resource) error {
				return want(dateTime(text(user.body, "meta", "created")), "meta.created = %q", text(user.body, "meta", "created"))
			}),
		providerReturns))

	capture.Register("SCIMS-028", passingOnly(
		created("last-modified-equals-created", `The User has not been modified since it was created, and its meta.lastModified is the same value as its meta.created.`, nil,
			func(_ *client, user *resource) error {
				created, modified := text(user.body, "meta", "created"), text(user.body, "meta", "lastModified")
				return want(created != "" && created == modified, "meta.created = %q, meta.lastModified = %q", created, modified)
			}),
		providerReturns))

	capture.Register("SCIMS-029", passingOnly(
		onUser("location-equals-content-location", `It retrieves a User it created. The meta.location of the User is the value of the Content-Location header of the response.`, nil,
			func(c *client, user *resource) error {
				retrieved, err := c.retrieve(user.location, true)
				if err != nil {
					return err
				}
				header := retrieved.response.Header.Get("Content-Location")
				return want(header != "" && header == retrieved.location, "Content-Location = %q, meta.location = %q", header, retrieved.location)
			}),
		providerReturns))

	capture.Register("SCIMS-030", passingOnly(
		created("weak-version", `The meta.version of the User the service provider returns begins with W/, and the ETag header of the response is the same weak entity-tag.`, nil,
			func(_ *client, user *resource) error {
				version := text(user.body, "meta", "version")
				return want(strings.HasPrefix(version, `W/"`) && user.response.Header.Get("ETag") == version, "meta.version = %q, ETag = %q", version, user.response.Header.Get("ETag"))
			}),
		providerReturns))

	capture.Register("SCIMS-031", entry(
		created("base-schema-with-its-extension", `The body's "schemas" names the core User schema, the base schema of the resource, with the enterprise User extension. The service provider answers 201.`, enterprise,
			func(_ *client, user *resource) error {
				return want(hasSchemas(user.body, userSchema, enterpriseSchema), "schemas = %v", user.body["schemas"])
			}),
		notCreated("extension-without-the-base-schema", `It sends a POST to /Users whose "schemas" names the enterprise User extension and not the core User schema. The service provider answers 400 with the scimType invalidSyntax.`,
			"/Users", `{"schemas":["`+enterpriseSchema+`"],"userName":"USERNAME","`+enterpriseSchema+`":{"department":"Conformance"}}`, http.StatusBadRequest, "invalidSyntax")))

	capture.Register("SCIMS-032", entry(
		created("extension-attributes-in-their-container", `The body carries the department of the enterprise User extension in a JSON object named by the extension's schema URI. The User the service provider returns carries it the same way.`, enterprise,
			func(_ *client, user *resource) error {
				_, atTopLevel := user.body["department"]
				return want(text(user.body, enterpriseSchema, "department") == "Conformance" && !atTopLevel, "the User is %s", capture.Truncate(user.response.Body))
			}),
		notCreated("extension-container-schemas-does-not-name", `It sends a POST to /Users that carries the enterprise User extension's container while "schemas" names the core User schema only. The service provider answers 400 with the scimType invalidSyntax.`,
			"/Users", `{"schemas":["`+userSchema+`"],"userName":"USERNAME","`+enterpriseSchema+`":{"department":"Conformance"}}`, http.StatusBadRequest, "invalidSyntax")))
}

// registerUserAndGroup registers RFC 7643 Section 4: the User and Group
// schemas.
func registerUserAndGroup() {
	capture.Register("SCIMS-033", entry(
		created("user-with-a-user-name", `The body has a userName. The service provider answers 201 and returns it.`, nil,
			func(c *client, user *resource) error {
				return want(user.body["userName"] == c.userName(""), "userName = %v", user.body["userName"])
			}),
		notCreated("empty-user-name", `It sends a POST to /Users whose userName is an empty string. The service provider answers 400 with the scimType invalidValue.`,
			"/Users", `{"schemas":["`+userSchema+`"],"userName":""}`, http.StatusBadRequest, "invalidValue")))

	duplicate := func(name, what string, spell func(userName string) string) *capture.Scenario {
		return userRefuses(name, what, nil, http.StatusConflict, "uniqueness", func(c *client, _ *resource) (*capture.Response, error) {
			return c.do(http.MethodPost, "/Users", map[string]any{"schemas": []string{userSchema}, "userName": spell(c.userName(""))})
		})
	}
	sameName := func(userName string) string { return userName }
	capture.Register("SCIMS-034", entry(
		shows("two-user-names", `It creates two Users with POST whose userName values differ. The service provider answers 201 to both.`, deleteNote,
			func(c *client) error {
				for _, part := range []string{".first", ".second"} {
					body := c.user(nil)
					body["userName"] = c.userName(part)
					if _, err := c.create("/Users", body, true); err != nil {
						return err
					}
				}
				return nil
			}),
		duplicate("user-name-in-use", `It sends a POST to /Users with the userName of a User it created beforehand. The service provider answers 409 with the scimType uniqueness.`, sameName)))

	capture.Register("SCIMS-035", entry(
		queried("user-name-without-regard-to-case", `It queries for the User it created by its userName written in upper case. The query returns the User.`,
			map[string]map[string]any{"": nil},
			func(c *client) string {
				return "/Users?filter=" + url.QueryEscape(`userName eq "`+strings.ToUpper(c.userName(""))+`"`)
			},
			func(c *client, l *listing) error {
				return want(l.total == 1 && len(l.resources) == 1 && l.resources[0]["userName"] == c.userName(""), "the query returned %v", l.body)
			}),
		notCreated("user-without-a-user-name", `It sends a POST to /Users with no userName. The service provider answers 400 with the scimType invalidValue.`,
			"/Users", `{"schemas":["`+userSchema+`"],"displayName":"Conformance Capture"}`, http.StatusBadRequest, "invalidValue"),
		duplicate("user-name-in-another-case", `It sends a POST to /Users with the userName of a User it created beforehand, written in upper case. The service provider answers 409 with the scimType uniqueness.`, strings.ToUpper)))

	// The value stands for a password in the capture. It is no credential of
	// any system, and the service provider does not keep it.
	const madeUpPassword = "made-up-for-the-conformance-capture"
	withoutPassword := func(body []byte) error {
		return want(!strings.Contains(string(body), `"password"`) && !strings.Contains(string(body), madeUpPassword), "the response names the password: %s", capture.Truncate(body))
	}
	capture.Register("SCIMS-036", passingOnly(
		created("password-not-in-the-response", `The body carries a password, a value made up for the capture. The service provider answers 201, and the User it returns has no password attribute.`,
			map[string]any{"password": madeUpPassword},
			func(_ *client, user *resource) error { return withoutPassword(user.response.Body) }),
		providerReturns))

	capture.Register("SCIMS-037", passingOnly(
		onUser("password-not-returned-on-request", `It retrieves a User it created with a password, a value made up for the capture, and asks for the password by name with the "attributes" query parameter. The service provider answers 200 with a representation that has no password attribute.`,
			map[string]any{"password": madeUpPassword},
			func(c *client, user *resource) error {
				resp, err := c.do(http.MethodGet, user.location+"?attributes=password", nil)
				if err != nil {
					return err
				}
				if resp.Status != http.StatusOK {
					return fmt.Errorf("the GET was answered %d %s", resp.Status, capture.Truncate(resp.Body))
				}
				return withoutPassword(resp.Body)
			}),
		providerReturns))

	capture.Register("SCIMS-038", passingOnly(
		created("email-domain-in-lower-case", `The body has an email whose domain is in upper case. The User the service provider returns has the domain in lower case and the local part as it was sent.`,
			map[string]any{"emails": []map[string]any{{"value": "Conformance.Capture@EXAMPLE.COM", "type": "work"}}},
			func(_ *client, user *resource) error {
				return want(oneValue(user.body, "emails") == "Conformance.Capture@example.com", "emails = %v", user.body["emails"])
			}),
		noRefusal))

	capture.Register("SCIMS-039", passingOnly(
		created("phone-number-as-a-tel-uri", `The body has a phone number in international form, written with spaces. The User the service provider returns has it as a "tel" URI.`,
			map[string]any{"phoneNumbers": []map[string]any{{"value": "+1 201 555 0123", "type": "work"}}},
			func(_ *client, user *resource) error {
				return want(oneValue(user.body, "phoneNumbers") == "tel:+1-201-555-0123", "phoneNumbers = %v", user.body["phoneNumbers"])
			}),
		noRefusal))

	capture.Register("SCIMS-040", passingOnly(
		created("im-address-in-lower-case", `The body has an XMPP address written with a leading space and upper-case letters. The User the service provider returns has it with no white space and in lower case.`,
			map[string]any{"ims": []map[string]any{{"value": " Conformance.Capture@Example.COM", "type": "xmpp"}}},
			func(_ *client, user *resource) error {
				return want(oneValue(user.body, "ims") == "conformance.capture@example.com", "ims = %v", user.body["ims"])
			}),
		noRefusal))

	capture.Register("SCIMS-041", entry(
		created("country-as-an-alpha-2-code", `The body has an address whose country is the ISO 3166-1 alpha-2 code SE. The service provider answers 201 and returns it.`,
			map[string]any{"addresses": []map[string]any{{"type": "work", "locality": "Lund", "country": "SE"}}},
			func(_ *client, user *resource) error {
				addresses := values(user.body, "addresses")
				return want(len(addresses) == 1 && addresses[0]["country"] == "SE", "addresses = %v", user.body["addresses"])
			}),
		notCreated("country-as-a-name", `It sends a POST to /Users with an address whose country is the name Sweden. The service provider answers 400 with the scimType invalidValue.`,
			"/Users", `{"schemas":["`+userSchema+`"],"userName":"USERNAME","addresses":[{"type":"work","locality":"Lund","country":"Sweden"}]}`, http.StatusBadRequest, "invalidValue")))

	capture.Register("SCIMS-042", passingOnly(
		shows("groups-value-is-the-group-id", `It retrieves a User that it made a member of a Group. The one value of the User's groups attribute has the Group's id as its value and the Group's URI as its $ref.`, setupNote,
			func(c *client) error {
				user, group, err := c.groupOfUser()
				if err != nil {
					return err
				}
				retrieved, err := c.retrieve(user.location, true)
				if err != nil {
					return err
				}
				groups := values(retrieved.body, "groups")
				return want(len(groups) == 1 && groups[0]["value"] == group.id && groups[0]["$ref"] == group.location, "groups = %v, want the Group %s at %s", retrieved.body["groups"], group.id, group.location)
			}),
		providerReturns))

	capture.Register("SCIMS-043", entry(
		shows("membership-through-the-group", `It adds a User to a Group with a PATCH of the Group, and then retrieves the User. The User's groups attribute names the Group.`, setupNote,
			func(c *client) error {
				user, err := c.create("/Users", c.user(nil), false)
				if err != nil {
					return err
				}
				group, err := c.create("/Groups", c.group(nil), false)
				if err != nil {
					return err
				}
				resp, err := c.patch(group.location, `[{"op":"add","path":"members","value":[{"value":"`+user.id+`"}]}]`, true)
				if err != nil {
					return err
				}
				if resp.Status != http.StatusOK {
					return fmt.Errorf("the PATCH of the Group was answered %d %s", resp.Status, capture.Truncate(resp.Body))
				}
				retrieved, err := c.retrieve(user.location, true)
				if err != nil {
					return err
				}
				groups := values(retrieved.body, "groups")
				return want(len(groups) == 1 && groups[0]["value"] == group.id, "groups = %v", retrieved.body["groups"])
			}),
		refuses("membership-through-the-user", `It sends a PATCH to a User it created that adds a value to the User's groups attribute, naming a Group it created. The service provider answers 400 with the scimType mutability.`, setupNote,
			http.StatusBadRequest, "mutability", func(c *client) (*capture.Response, error) {
				user, err := c.create("/Users", c.user(nil), false)
				if err != nil {
					return nil, err
				}
				group, err := c.create("/Groups", c.group(nil), false)
				if err != nil {
					return nil, err
				}
				return c.patch(user.location, `[{"op":"add","path":"groups","value":[{"value":"`+group.id+`"}]}]`, true)
			})))

	capture.Register("SCIMS-044", entry(
		withCertificate("certificate-in-base64"),
		notCreated("certificate-not-base64", `It sends a POST to /Users whose x509Certificates value is the PEM label of a certificate, which is not base64. The service provider answers 400 with the scimType invalidValue.`,
			"/Users", `{"schemas":["`+userSchema+`"],"userName":"USERNAME","x509Certificates":[{"value":"-----BEGIN CERTIFICATE-----"}]}`, http.StatusBadRequest, "invalidValue")))

	capture.Register("SCIMS-045", entry(
		withCertificate("one-certificate-in-a-value"),
		refuses("two-certificates-in-a-value", `It sends a POST to /Users whose x509Certificates value is the base64 of two DER-encoded certificates, one after the other. The service provider answers 400 with the scimType invalidValue.`, tokenNote,
			http.StatusBadRequest, "invalidValue", func(c *client) (*capture.Response, error) {
				encoded, err := certificate()
				if err != nil {
					return nil, err
				}
				// Two whole base64 values of the same DER, each a multiple
				// of three octets short of padding or not, do not join as
				// text, so the DER octets are joined before encoding.
				der, err := decodeBase64(encoded)
				if err != nil {
					return nil, err
				}
				return c.do(http.MethodPost, "/Users", c.user(map[string]any{"x509Certificates": []map[string]any{{"value": encodeBase64(append(append([]byte{}, der...), der...))}}}))
			})))

	capture.Register("SCIMS-046", entry(
		shows("group-with-a-display-name", `It creates a Group with POST whose body has a displayName. The service provider answers 201 and returns it.`, deleteNote,
			func(c *client) error {
				group, err := c.create("/Groups", c.group(nil), true)
				if err != nil {
					return err
				}
				return want(group.body["displayName"] == c.groupName(), "displayName = %v", group.body["displayName"])
			}),
		notCreated("group-without-a-display-name", `It sends a POST to /Groups with no displayName. The service provider answers 400 with the scimType invalidValue.`,
			"/Groups", `{"schemas":["`+groupSchema+`"]}`, http.StatusBadRequest, "invalidValue")))
}

// supported returns the Boolean "supported" of a complex attribute of the
// service provider configuration, and whether it is one.
func supported(config map[string]any, attribute string) (value, ok bool) {
	options, _ := config[attribute].(map[string]any)
	value, ok = options["supported"].(bool)
	return value, ok
}

// configured is a passing scenario about one attribute of the service
// provider configuration.
func configured(name, what string, check func(config map[string]any) error) *capture.Scenario {
	return discovered(name, what, "/ServiceProviderConfig", func(_ *client, config map[string]any) error { return check(config) })
}

// option is a passing scenario: the attribute named is a complex attribute
// with a Boolean "supported".
func option(name, attribute, what string) *capture.Scenario {
	return configured(name, what, func(config map[string]any) error {
		_, ok := supported(config, attribute)
		return want(ok, "%s = %v", attribute, config[attribute])
	})
}

// positive reports whether value is a JSON number above zero.
func positive(value any) bool {
	number, ok := value.(float64)
	return ok && number > 0
}

// byAttribute returns the resources of a listing by one string attribute.
func byAttribute(body map[string]any, attribute string) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, resource := range values(body, "Resources") {
		if key, _ := resource[attribute].(string); key != "" {
			out[key] = resource
		}
	}
	return out
}

// resourceTypes is a passing scenario about the resource types the service
// provider lists; check inspects each.
func resourceTypes(name, what string, check func(resourceType map[string]any) error) *capture.Scenario {
	return discovered(name, what, "/ResourceTypes", func(_ *client, body map[string]any) error {
		types := byAttribute(body, "name")
		if types["User"] == nil || types["Group"] == nil {
			return fmt.Errorf("the list does not hold the User and Group resource types: %v", body["Resources"])
		}
		for _, resourceType := range types {
			if err := check(resourceType); err != nil {
				return err
			}
		}
		return nil
	})
}

// schemas is a passing scenario about the schemas the service provider
// lists; check inspects each.
func schemas(name, what string, check func(schema map[string]any) error) *capture.Scenario {
	return discovered(name, what, "/Schemas", func(_ *client, body map[string]any) error {
		listed := byAttribute(body, "id")
		for _, id := range []string{userSchema, groupSchema, enterpriseSchema} {
			if listed[id] == nil {
				return fmt.Errorf("the list does not hold %s", id)
			}
		}
		for _, schema := range listed {
			if err := check(schema); err != nil {
				return err
			}
		}
		return nil
	})
}

// schemaOf is a passing scenario with two recorded exchanges: the list of
// resource types, then a GET of the Schema a resource type names, by the
// URI pick returns.
func schemaOf(name, what string, pick func(user map[string]any) string) *capture.Scenario {
	return shows(name, what, tokenNote, func(c *client) error {
		resp, err := c.do(http.MethodGet, "/ResourceTypes", nil)
		if err != nil {
			return err
		}
		body, err := resp.JSON()
		if err != nil {
			return err
		}
		user := byAttribute(body, "name")["User"]
		if resp.Status != http.StatusOK || user == nil {
			return fmt.Errorf("/ResourceTypes was answered %d %s", resp.Status, capture.Truncate(resp.Body))
		}
		uri := pick(user)
		schema, err := c.do(http.MethodGet, "/Schemas/"+uri, nil)
		if err != nil {
			return err
		}
		found, err := schema.JSON()
		if err != nil {
			return err
		}
		return want(schema.Status == http.StatusOK && uri != "" && found["id"] == uri, "the Schema %q was answered %d %s", uri, schema.Status, capture.Truncate(schema.Body))
	})
}

// attributeOf returns the definition of an attribute of a schema, or of a
// sub-attribute when sub is not empty.
func attributeOf(schema map[string]any, name, sub string) map[string]any {
	for _, attribute := range values(schema, "attributes") {
		if attribute["name"] != name {
			continue
		}
		if sub == "" {
			return attribute
		}
		for _, subAttribute := range values(attribute, "subAttributes") {
			if subAttribute["name"] == sub {
				return subAttribute
			}
		}
	}
	return nil
}

// userSchemaShows is a passing scenario with one recorded exchange, a GET of
// the User schema; check inspects it.
func userSchemaShows(name, what string, check func(schema map[string]any) error) *capture.Scenario {
	return discovered(name, what, "/Schemas/"+userSchema, func(_ *client, schema map[string]any) error { return check(schema) })
}

// registerDiscoverySchemas registers RFC 7643 Sections 5, 6 and 7: the
// service provider configuration, resource type and schema definitions.
func registerDiscoverySchemas() {
	capture.Register("SCIMS-047", passingOnly(
		option("patch-option", "patch", `The response has a patch attribute with a Boolean "supported".`), providerReturns))

	capture.Register("SCIMS-048", passingOnly(
		configured("bulk-options", `The response has a bulk attribute with a Boolean "supported" and the integers maxOperations and maxPayloadSize.`,
			func(config map[string]any) error {
				bulk, _ := config["bulk"].(map[string]any)
				_, ok := supported(config, "bulk")
				return want(ok && positive(bulk["maxOperations"]) && positive(bulk["maxPayloadSize"]), "bulk = %v", config["bulk"])
			}),
		providerReturns))

	capture.Register("SCIMS-049", passingOnly(
		configured("filter-options", `The response has a filter attribute with a Boolean "supported" and the integer maxResults.`,
			func(config map[string]any) error {
				filter, _ := config["filter"].(map[string]any)
				_, ok := supported(config, "filter")
				return want(ok && positive(filter["maxResults"]), "filter = %v", config["filter"])
			}),
		providerReturns))

	capture.Register("SCIMS-050", passingOnly(
		option("change-password-option", "changePassword", `The response has a changePassword attribute with a Boolean "supported".`), providerReturns))

	capture.Register("SCIMS-051", passingOnly(
		option("sort-option", "sort", `The response has a sort attribute with a Boolean "supported".`), providerReturns))

	capture.Register("SCIMS-052", passingOnly(
		option("etag-option", "etag", `The response has an etag attribute with a Boolean "supported".`), providerReturns))

	capture.Register("SCIMS-053", passingOnly(
		withoutToken("configuration-without-authentication",
			"The conformance client sends a GET to /scim/v2/ServiceProviderConfig with no Authorization header. The service provider answers 200, and the response lists its authentication schemes.",
			accepted, func(c *client) (outcome, error) {
				resp, err := c.do(http.MethodGet, "/ServiceProviderConfig", nil)
				if err != nil {
					return "", err
				}
				config, err := resp.JSON()
				if err != nil {
					return "", err
				}
				if resp.Status != http.StatusOK || len(values(config, "authenticationSchemes")) == 0 {
					return "", fmt.Errorf("the request was answered %d %s", resp.Status, capture.Truncate(resp.Body))
				}
				return accepted, nil
			}),
		providerReturns))

	capture.Register("SCIMS-054", passingOnly(
		configured("authentication-schemes", `Each value of the response's authenticationSchemes has a type, a name and a description.`,
			func(config map[string]any) error {
				schemes := values(config, "authenticationSchemes")
				for _, scheme := range schemes {
					if text(scheme, "type") == "" || text(scheme, "name") == "" || text(scheme, "description") == "" {
						return fmt.Errorf("an authentication scheme lacks a type, a name or a description: %v", scheme)
					}
				}
				return want(len(schemes) > 0, "authenticationSchemes = %v", config["authenticationSchemes"])
			}),
		providerReturns))

	capture.Register("SCIMS-055", passingOnly(
		resourceTypes("resource-type-names", `The list holds the resource types named User and Group, the names the meta.resourceType of a resource refers to.`,
			func(resourceType map[string]any) error {
				return want(text(resourceType, "name") != "", "a resource type has no name: %v", resourceType)
			}),
		providerReturns))

	capture.Register("SCIMS-056", passingOnly(
		resourceTypes("resource-type-descriptions", `Each resource type in the list has a description.`,
			func(resourceType map[string]any) error {
				return want(text(resourceType, "description") != "", "the resource type %v has no description", resourceType["name"])
			}),
		providerReturns))

	capture.Register("SCIMS-057", passingOnly(
		resourceTypes("resource-type-endpoints", `Each resource type in the list names its endpoint, relative to the Base URL: /Users for User and /Groups for Group.`,
			func(resourceType map[string]any) error {
				return want(text(resourceType, "endpoint") == "/"+text(resourceType, "name")+"s", "the resource type %v has the endpoint %v", resourceType["name"], resourceType["endpoint"])
			}),
		providerReturns))

	capture.Register("SCIMS-058", passingOnly(
		schemaOf("resource-type-schema-is-published", `It sends a GET to /ResourceTypes, and then a GET to /Schemas with the URI the User resource type gives as its schema. The service provider answers 200 with the Schema resource whose id is that URI.`,
			func(user map[string]any) string { return text(user, "schema") }),
		providerReturns))

	capture.Register("SCIMS-059", passingOnly(
		schemaOf("schema-extension-is-published", `It sends a GET to /ResourceTypes, and then a GET to /Schemas with the URI of the User resource type's schema extension. The service provider answers 200 with the Schema resource whose id is that URI.`,
			func(user map[string]any) string {
				extensions := values(user, "schemaExtensions")
				if len(extensions) != 1 {
					return ""
				}
				return text(extensions[0], "schema")
			}),
		providerReturns))

	capture.Register("SCIMS-060", passingOnly(
		shows("extension-that-is-not-required", `It sends a GET to /ResourceTypes: the User resource type's schema extension has "required" false. It then creates a User with POST that omits the extension, and the service provider answers 201.`, deleteNote,
			func(c *client) error {
				resp, err := c.do(http.MethodGet, "/ResourceTypes", nil)
				if err != nil {
					return err
				}
				body, err := resp.JSON()
				if err != nil {
					return err
				}
				extensions := values(byAttribute(body, "name")["User"], "schemaExtensions")
				if resp.Status != http.StatusOK || len(extensions) != 1 || extensions[0]["required"] != false {
					return fmt.Errorf("/ResourceTypes was answered %d %s", resp.Status, capture.Truncate(resp.Body))
				}
				user, err := c.create("/Users", c.user(nil), true)
				if err != nil {
					return err
				}
				return want(hasSchemas(user.body, userSchema), "schemas = %v", user.body["schemas"])
			}),
		noRefusal))

	capture.Register("SCIMS-061", passingOnly(
		schemas("schema-ids-are-uris", `The id of each schema in the list is its schema URI.`,
			func(schema map[string]any) error {
				return want(strings.HasPrefix(text(schema, "id"), "urn:ietf:params:scim:schemas:"), "a schema has the id %v", schema["id"])
			}),
		providerReturns))

	capture.Register("SCIMS-062", passingOnly(
		schemas("schema-names", `Each schema in the list has a name.`,
			func(schema map[string]any) error {
				return want(text(schema, "name") != "", "the schema %v has no name", schema["id"])
			}),
		providerReturns))

	capture.Register("SCIMS-063", passingOnly(
		schemas("schema-descriptions", `Each schema in the list has a description.`,
			func(schema map[string]any) error {
				return want(text(schema, "description") != "", "the schema %v has no description", schema["id"])
			}),
		providerReturns))

	capture.Register("SCIMS-064", passingOnly(
		schemas("complex-attributes-list-sub-attributes", `Each attribute of type complex in the schemas of the list has a subAttributes that lists its sub-attributes.`,
			func(schema map[string]any) error {
				for _, attribute := range values(schema, "attributes") {
					if attribute["type"] == "complex" && len(values(attribute, "subAttributes")) == 0 {
						return fmt.Errorf("%v: the complex attribute %v lists no sub-attributes", schema["id"], attribute["name"])
					}
				}
				return nil
			}),
		providerReturns))

	capture.Register("SCIMS-065", passingOnly(
		schemas("attribute-descriptions", `Each attribute and sub-attribute in the schemas of the list has a description.`,
			func(schema map[string]any) error {
				for _, attribute := range values(schema, "attributes") {
					if text(attribute, "description") == "" {
						return fmt.Errorf("%v: the attribute %v has no description", schema["id"], attribute["name"])
					}
					for _, sub := range values(attribute, "subAttributes") {
						if text(sub, "description") == "" {
							return fmt.Errorf("%v: %v.%v has no description", schema["id"], attribute["name"], sub["name"])
						}
					}
				}
				return nil
			}),
		providerReturns))
}

// registerCharacteristics registers the attribute characteristics of RFC
// 7643 Section 7 and the password rule of Section 9.2.
func registerCharacteristics() {
	capture.Register("SCIMS-066", passingOnly(caseSensitivity("filter-follows-case-exact"), noRefusal))

	capture.Register("SCIMS-067", passingOnly(
		created("case-of-a-case-exact-value-kept", `The body has an externalId in mixed case. externalId is case exact, and the User the service provider returns has the value as it was sent.`,
			map[string]any{"externalId": "Conformance-CAPTURE-MiXeD"},
			func(_ *client, user *resource) error {
				return want(user.body["externalId"] == "Conformance-CAPTURE-MiXeD", "externalId = %v", user.body["externalId"])
			}),
		noRefusal))

	capture.Register("SCIMS-068", entry(
		replacedWithReadOnly("read-only-values-not-modified"),
		patchRefused("patch-of-a-read-only-attribute", `It sends a PATCH to a User it created that replaces the id. The id is readOnly, and the service provider answers 400 with the scimType mutability.`,
			nil, `[{"op":"replace","path":"id","value":"chosen-by-the-client"}]`, http.StatusBadRequest, "mutability")))

	capture.Register("SCIMS-069", entry(
		shows("immutable-value-set-once", `It adds a User to a Group it created with a PATCH that adds a member. The value of a member is immutable and had no value before, and the service provider answers 200 with the Group and its member.`, setupNote,
			func(c *client) error {
				user, err := c.create("/Users", c.user(nil), false)
				if err != nil {
					return err
				}
				group, err := c.create("/Groups", c.group(nil), false)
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
				return want(resp.Status == http.StatusOK && oneValue(body, "members") == user.id, "the PATCH was answered %d %s", resp.Status, capture.Truncate(resp.Body))
			}),
		refuses("immutable-value-replaced", `It sends a PATCH to a Group it created that replaces the value of the Group's member with the id of another User. The value of a member is immutable, and the service provider answers 400 with the scimType mutability.`, setupNote,
			http.StatusBadRequest, "mutability", func(c *client) (*capture.Response, error) {
				user, group, err := c.groupOfUser()
				if err != nil {
					return nil, err
				}
				other := c.user(nil)
				other["userName"] = c.userName(".other")
				second, err := c.create("/Users", other, false)
				if err != nil {
					return nil, err
				}
				return c.patch(group.location, `[{"op":"replace","path":"members[value eq \"`+user.id+`\"].value","value":"`+second.id+`"}]`, true)
			})))

	capture.Register("SCIMS-070", passingOnly(
		onUser("write-only-value-not-returned", `It replaces a User it created with a PUT whose body carries a password, a value made up for the capture. password is writeOnly: the service provider answers 200 with a User that has no password attribute.`, nil,
			func(c *client, user *resource) error {
				const madeUp = "made-up-for-the-conformance-capture"
				resp, err := c.do(http.MethodPut, user.location, c.user(map[string]any{"password": madeUp}))
				if err != nil {
					return err
				}
				return want(resp.Status == http.StatusOK && !strings.Contains(string(resp.Body), `"password"`) && !strings.Contains(string(resp.Body), madeUp), "the PUT was answered %d %s", resp.Status, capture.Truncate(resp.Body))
			}),
		providerReturns))

	capture.Register("SCIMS-071", entry(
		userSchemaShows("user-name-uniqueness-is-server", `The User schema gives userName the uniqueness "server".`,
			func(schema map[string]any) error {
				userName := attributeOf(schema, "userName", "")
				return want(userName["uniqueness"] == "server", "userName = %v", userName)
			}),
		userRefuses("second-user-with-the-value", `It sends a POST to /Users with the userName of a User it created beforehand. userName has the uniqueness "server", and the service provider answers 409 with the scimType uniqueness.`,
			nil, http.StatusConflict, "uniqueness", func(c *client, _ *resource) (*capture.Response, error) {
				return c.do(http.MethodPost, "/Users", c.user(nil))
			})))

	capture.Register("SCIMS-072", neither(
		"What a service provider stores is in no message. The self-test sends a password with POST, PUT and PATCH, then reads every file of the service provider's store and requires that none holds the value."))
}

// caseSensitivity is a passing scenario with two recorded queries: one on
// externalId, which is case exact, and one on userName, which is not.
func caseSensitivity(name string) *capture.Scenario {
	return shows(name, `It created a User with an externalId in mixed case. It queries for that externalId written in lower case, and the query returns nothing: externalId is case exact. It then queries for the userName written in upper case, and the query returns the User: userName is case insensitive.`,
		setupNote, func(c *client) error {
			externalID := "Capture-" + strings.ToUpper(c.tag)
			if _, err := c.create("/Users", c.user(map[string]any{"externalId": externalID}), false); err != nil {
				return err
			}
			exact, err := c.query("/Users", c.mine()+` and externalId eq "`+strings.ToLower(externalID)+`"`, "", true)
			if err != nil {
				return err
			}
			insensitive, err := c.query("/Users", `userName eq "`+strings.ToUpper(c.userName(""))+`"`, "", true)
			if err != nil {
				return err
			}
			return want(exact.total == 0 && insensitive.total == 1, "the externalId query returned %d and the userName query %d, want 0 and 1", exact.total, insensitive.total)
		})
}

// replacedWithReadOnly is a passing scenario: a PUT whose body gives other
// values for the readOnly id and meta is answered with the values the
// service provider holds.
func replacedWithReadOnly(name string) *capture.Scenario {
	return onUser(name, `It replaces a User it created with a PUT whose body gives another id and another meta.created. Both are readOnly: the service provider answers 200, and the User it returns has the id and the creation time it had.`, nil,
		func(c *client, user *resource) error {
			resp, err := c.do(http.MethodPut, user.location, c.user(map[string]any{"id": "chosen-by-the-client", "meta": map[string]any{"created": "2001-01-01T00:00:00Z"}, "displayName": "Conformance Capture"}))
			if err != nil {
				return err
			}
			body, err := resp.JSON()
			if err != nil {
				return err
			}
			return want(resp.Status == http.StatusOK && body["id"] == user.id && text(body, "meta", "created") == text(user.body, "meta", "created") && body["displayName"] == "Conformance Capture",
				"the PUT was answered %d %s", resp.Status, capture.Truncate(resp.Body))
		})
}
