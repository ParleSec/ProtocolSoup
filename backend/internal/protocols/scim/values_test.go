package scim

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

const userURN = "urn:ietf:params:scim:schemas:core:2.0:User"

// userBody is a User to create: userName under example.com and the members
// given, a JSON fragment that starts with a comma or is empty.
func userBody(userName, members string) string {
	return `{"schemas":["` + userURN + `"],"userName":"` + userName + `"` + members + `}`
}

// refusedAs requires a 400 with the scimType given.
func refusedAs(t *testing.T, name string, recorder interface {
	Result() *http.Response
}, body map[string]interface{}, scimType string) {
	t.Helper()
	if status := recorder.Result().StatusCode; status != http.StatusBadRequest || body["scimType"] != scimType || body["status"] != "400" {
		t.Errorf("%s = %d %v, want 400 %s", name, status, body, scimType)
	}
}

// RFC 7643 Section 2.4: 'The primary attribute value "true" MUST appear no
// more than once.'
func TestPrimaryAppearsAtMostOnce(t *testing.T) {
	server := newAuthTestServer(t)
	twoPrimaries := `,"emails":[{"value":"one@example.com","type":"work","primary":true},{"value":"two@example.com","type":"home","primary":true}]`
	recorder := server.request(t, http.MethodPost, "/scim/v2/Users", nil, userBody("primary.twice@example.com", twoPrimaries))
	refusedAs(t, "POST with two primary emails", recorder, scimErrorBody(t, recorder), "invalidValue")

	recorder = server.request(t, http.MethodPost, "/scim/v2/Users", nil, userBody("primary.addresses@example.com",
		`,"addresses":[{"type":"work","locality":"Oslo","primary":true},{"type":"home","locality":"Bergen","primary":true}]`))
	refusedAs(t, "POST with two primary addresses", recorder, scimErrorBody(t, recorder), "invalidValue")

	created, user := server.createUser(t, userBody("primary.once@example.com",
		`,"emails":[{"value":"one@example.com","type":"work","primary":true},{"value":"two@example.com","type":"home"}]`))
	if created.Code != http.StatusCreated {
		t.Fatalf("POST with one primary email = %d %s", created.Code, created.Body.String())
	}
	location := "/scim/v2/Users/" + user["id"].(string)
	recorder = server.request(t, http.MethodPut, location, nil, userBody("primary.once@example.com", twoPrimaries))
	refusedAs(t, "PUT with two primary emails", recorder, scimErrorBody(t, recorder), "invalidValue")
}

// RFC 7643 Section 2.4: 'If not specified, the value of "primary" SHALL be
// assumed to be "false".'
func TestUnspecifiedPrimaryIsFalse(t *testing.T) {
	f := newQueryFixture(t)
	// alpha's home address and bravo's work address were sent without
	// primary; alpha's work address is the primary one.
	for filter, want := range map[string]string{
		`emails[type eq "home" and primary eq false]`: "q.alpha@example.com",
		`emails[type eq "work" and primary eq false]`: "Q.Bravo@example.com",
		`emails[type eq "work" and primary eq true]`:  "q.alpha@example.com",
	} {
		if got, _ := listed(t, f.filter(t, mine+filter, "")); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%s matched %v, want %s", filter, got, want)
		}
	}
}

// RFC 7643 Section 2.4: service providers "SHOULD NOT return the same (type,
// value) combination more than once per attribute".
func TestSameTypeAndValueIsReturnedOnce(t *testing.T) {
	server := newAuthTestServer(t)
	created, user := server.createUser(t, userBody("repeated.value@example.com",
		`,"emails":[{"value":"same@example.com","type":"work"},{"value":"same@example.com","type":"home"},{"value":"same@example.com","type":"work","primary":true}]`))
	if created.Code != http.StatusCreated {
		t.Fatalf("POST = %d %s", created.Code, created.Body.String())
	}
	want := []interface{}{
		map[string]interface{}{"value": "same@example.com", "type": "work", "primary": true},
		map[string]interface{}{"value": "same@example.com", "type": "home"},
	}
	if !reflect.DeepEqual(user["emails"], want) {
		t.Errorf("emails = %v, want the work value once, and the same address as a home value", user["emails"])
	}
}

// RFC 7643 Section 4.1.2: phoneNumbers "SHOULD canonicalize the value
// according to [RFC3966] format, when appropriate", and ims "SHOULD, when
// appropriate, remove all whitespace and convert the address to lowercase."
func TestPhoneNumbersAndIMsAreCanonicalized(t *testing.T) {
	server := newAuthTestServer(t)
	created, user := server.createUser(t, userBody("canonical.values@example.com",
		`,"phoneNumbers":[{"value":"+1 201 555 0123","type":"work"},{"value":"tel:+1-201-555-0199","type":"mobile"},{"value":"555 0100","type":"home"},{"value":"+44 20 7946 0000;ext=12","type":"other"}],
		  "ims":[{"value":" Babs Jensen@Example.COM","type":"xmpp"},{"value":"Babs Jensen","type":"other"}]`))
	if created.Code != http.StatusCreated {
		t.Fatalf("POST = %d %s", created.Code, created.Body.String())
	}
	values := func(attribute string) []string {
		var out []string
		raw, _ := user[attribute].([]interface{})
		for _, value := range raw {
			out = append(out, value.(map[string]interface{})["value"].(string))
		}
		return out
	}
	// A global number becomes a "tel" URI. A local number, and a value with a
	// parameter, stay as the client sent them.
	if got, want := values("phoneNumbers"), []string{"tel:+1-201-555-0123", "tel:+1-201-555-0199", "555 0100", "+44 20 7946 0000;ext=12"}; !reflect.DeepEqual(got, want) {
		t.Errorf("phoneNumbers = %q, want %q", got, want)
	}
	// An address of a service Section 4.1.2 names loses its white space and
	// its upper case. An address of another service stays as sent.
	if got, want := values("ims"), []string{"babsjensen@example.com", "Babs Jensen"}; !reflect.DeepEqual(got, want) {
		t.Errorf("ims = %q, want %q", got, want)
	}
}

// RFC 7643 Section 4.1.2, country: 'When specified, the value MUST be in ISO
// 3166-1 "alpha-2" code format'.
func TestAddressCountryIsAnAlpha2Code(t *testing.T) {
	server := newAuthTestServer(t)
	for _, country := range []string{"USA", "Sweden", "ZZ", "U"} {
		recorder := server.request(t, http.MethodPost, "/scim/v2/Users", nil,
			userBody("country."+strings.ToLower(country)+"@example.com", `,"addresses":[{"type":"work","country":"`+country+`"}]`))
		refusedAs(t, "country "+country, recorder, scimErrorBody(t, recorder), "invalidValue")
	}
	created, user := server.createUser(t, userBody("country.se@example.com", `,"addresses":[{"type":"work","country":"se"},{"type":"home","locality":"Lund"}]`))
	if created.Code != http.StatusCreated {
		t.Fatalf("POST = %d %s", created.Code, created.Body.String())
	}
	addresses, _ := user["addresses"].([]interface{})
	if len(addresses) != 2 || addresses[0].(map[string]interface{})["country"] != "SE" {
		t.Errorf("addresses = %v, want the country as SE and the address with no country kept", addresses)
	}
	// A PATCH goes through the same rule.
	location := "/scim/v2/Users/" + user["id"].(string)
	recorder := server.request(t, http.MethodPatch, location, nil,
		`{"schemas":["`+patchURN+`"],"Operations":[{"op":"replace","path":"addresses[type eq \"work\"].country","value":"Norway"}]}`)
	refusedAs(t, "PATCH of country", recorder, scimErrorBody(t, recorder), "invalidValue")
}

// testCertificate is a self-signed X.509 certificate in DER, made for the
// test.
func testCertificate(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "scim.test.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return der
}

// RFC 7643 Section 4.1.2, x509Certificates: "Each value contains exactly one
// DER-encoded X.509 certificate (see Section 4 of [RFC5280]), which MUST be
// base64 encoded per Section 4 of [RFC4648]. A single value MUST NOT contain
// multiple certificates". Section 2.3.6: "trailing padding characters MAY be
// omitted".
func TestCertificateValueIsOneBase64Certificate(t *testing.T) {
	server := newAuthTestServer(t)
	der := testCertificate(t)
	certificate := func(value string) string { return `,"x509Certificates":[{"value":"` + value + `"}]` }

	for name, value := range map[string]string{
		"not base64":         "not base64 at all!",
		"base64url":          strings.NewReplacer("+", "-", "/", "_").Replace(base64.StdEncoding.EncodeToString(append([]byte{0xfb, 0xff}, der...))),
		"no certificate":     base64.StdEncoding.EncodeToString([]byte("no certificate")),
		"two certificates":   base64.StdEncoding.EncodeToString(append(append([]byte{}, der...), der...)),
		"a PEM certificate":  "-----BEGIN CERTIFICATE-----" + base64.StdEncoding.EncodeToString(der) + "-----END CERTIFICATE-----",
		"a truncated value":  base64.StdEncoding.EncodeToString(der[:len(der)-9]),
		"an empty DER value": base64.StdEncoding.EncodeToString(nil) + "AA==",
		// Line breaks, as in the body of a PEM file, are not characters of
		// the base64 alphabet (RFC 4648 Section 3.3). They are JSON escapes
		// here, so the value the service provider reads has them.
		"base64 in lines": base64.StdEncoding.EncodeToString(der)[:64] + `\r\n` + base64.StdEncoding.EncodeToString(der)[64:],
		"a line feed":     base64.StdEncoding.EncodeToString(der)[:64] + `\n` + base64.StdEncoding.EncodeToString(der)[64:],
	} {
		recorder := server.request(t, http.MethodPost, "/scim/v2/Users", nil, userBody("certificate.refused@example.com", certificate(value)))
		refusedAs(t, name, recorder, scimErrorBody(t, recorder), "invalidValue")
	}
	for name, value := range map[string]string{
		"padded":   base64.StdEncoding.EncodeToString(der),
		"unpadded": base64.RawStdEncoding.EncodeToString(der),
	} {
		created, user := server.createUser(t, userBody("certificate."+name+"@example.com", certificate(value)))
		certificates, _ := user["x509Certificates"].([]interface{})
		if created.Code != http.StatusCreated || len(certificates) != 1 || certificates[0].(map[string]interface{})["value"] != value {
			t.Errorf("%s certificate = %d, x509Certificates %v", name, created.Code, certificates)
		}
	}
}

// RFC 7643 Section 2.3.7, the reference data type: "The value MUST be the
// absolute or relative URI of the target resource."
func TestReferenceValuesAreURIs(t *testing.T) {
	server := newAuthTestServer(t)
	for name, members := range map[string]string{
		"profileUrl with a space":   `,"profileUrl":"https://example.com/profile of babs"`,
		"photo with a broken octet": `,"photos":[{"value":"https://example.com/photo%zz.png","type":"photo"}]`,
		"manager $ref with a quote": `,"` + enterpriseURN + `":{"manager":{"value":"26118915","$ref":"../Users/26118915\"x"}}`,
	} {
		body := userBody("reference.refused@example.com", members)
		if strings.Contains(members, enterpriseURN) {
			body = strings.Replace(body, `"schemas":["`+userURN+`"]`, `"schemas":["`+userURN+`","`+enterpriseURN+`"]`, 1)
		}
		recorder := server.request(t, http.MethodPost, "/scim/v2/Users", nil, body)
		refusedAs(t, name, recorder, scimErrorBody(t, recorder), "invalidValue")
	}
	created, user := server.createUser(t, userBody("reference.accepted@example.com",
		`,"profileUrl":"https://example.com/profiles/babs","photos":[{"value":"photos/babs.png","type":"photo"},{"value":"urn:example:photo:7","type":"thumbnail"}]`))
	if created.Code != http.StatusCreated || user["profileUrl"] != "https://example.com/profiles/babs" {
		t.Errorf("absolute and relative URIs = %d %s", created.Code, created.Body.String())
	}
}

// RFC 7643 Section 3.1, externalId: "The value of the "externalId" attribute
// is always issued by the provisioning client and MUST NOT be specified by
// the service provider."
func TestServiceProviderSpecifiesNoExternalId(t *testing.T) {
	server := newAuthTestServer(t)
	// The Users the service provider creates for itself carry none.
	recorder := server.request(t, http.MethodGet, "/scim/v2/Users?count=200", nil, "")
	var list struct {
		TotalResults int
		Resources    []map[string]interface{}
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &list); err != nil || list.TotalResults == 0 {
		t.Fatalf("list = %d %s (%v)", recorder.Code, recorder.Body.String(), err)
	}
	for _, user := range list.Resources {
		if _, present := user["externalId"]; present {
			t.Errorf("seeded User %v has externalId %v", user["userName"], user["externalId"])
		}
	}
	// A User created without one gets none, and one sent is kept as sent.
	_, without := server.createUser(t, userBody("external.none@example.com", ""))
	if _, present := without["externalId"]; present {
		t.Errorf("a User created without externalId has %v", without["externalId"])
	}
	_, with := server.createUser(t, userBody("external.sent@example.com", `,"externalId":"HR-7"`))
	if with["externalId"] != "HR-7" {
		t.Errorf("externalId = %v, want the value the client sent", with["externalId"])
	}
}

// RFC 7643 Section 3.1, externalId: "The service provider MUST always
// interpret the externalId as scoped to the provisioning domain. While the
// server does not enforce uniqueness, it is assumed that the value's
// uniqueness is controlled by the client setting the value."
func TestExternalIdIsScopedToTheProvisioningDomain(t *testing.T) {
	server := newAuthTestServer(t)
	first, _ := server.createUser(t, userBody("external.first@example.com", `,"externalId":"HR-0042"`))
	second, _ := server.createUser(t, userBody("external.second@example.com", `,"externalId":"HR-0042"`))
	if first.Code != http.StatusCreated || second.Code != http.StatusCreated {
		t.Fatalf("two Users with one externalId = %d and %d, want both created", first.Code, second.Code)
	}
	// The client locates its resources by the identifier it issued.
	recorder := server.request(t, http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`externalId eq "HR-0042"`), nil, "")
	names, _ := listed(t, recorder)
	if want := []string{"external.first@example.com", "external.second@example.com"}; !reflect.DeepEqual(names, want) {
		t.Errorf("externalId filter = %v, want %v", names, want)
	}
	// It is case exact (Section 3.1), so another spelling is another value.
	recorder = server.request(t, http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`externalId eq "hr-0042"`), nil, "")
	if names, _ := listed(t, recorder); len(names) != 0 {
		t.Errorf("externalId filter in another case = %v, want no match", names)
	}
}
