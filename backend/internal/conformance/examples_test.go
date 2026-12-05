package conformance

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
)

// exampleJWS is a compact JWS over the exact header and payload bytes
// given. The signature segment is not a signature: these tests are about
// decoding, which never looks at it.
func exampleJWS(header, payload string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(header)) + "." + encode([]byte(payload)) + "." + encode([]byte("signature"))
}

const (
	exampleHeaderJSON  = `{"typ":"dpop+jwt","alg":"ES256"}`
	examplePayloadJSON = `{"zeta":1.0,"cnf":{"other":2,"jkt":"thumb"},"iat":1795319017}`
)

func exampleFixture() Example {
	field := func(path string, requirements ...string) ExampleField {
		return ExampleField{
			Path: path, Reference: "Alpha Section 5.10", URL: "https://example.test/alpha#section-5.10",
			Statement: "The member MUST be present.", Requirements: requirements,
		}
	}
	return Example{
		ID:           "sample-proof",
		Title:        "Sample proof",
		Question:     "What does a sample proof look like?",
		Summary:      "A sample proof is a JWT a client signs.",
		Citation:     ExampleCitation{Reference: "Alpha Section 5", URL: "https://example.test/alpha#section-5", Statement: "A sample proof is a signed JWT."},
		Format:       ExampleFormatJWT,
		LookingGlass: LookingGlassFlow{Protocol: "oauth2", Flow: "client_credentials", TokenMode: "dpop"},
		Fields: []ExampleField{
			field("header.typ", "AL-010"),
			field("header.alg"),
			field("payload.zeta"),
			field("payload.cnf"),
			field("payload.cnf.jkt", "AL-010", "AL-002"),
			field("payload.iat"),
		},
	}
}

func TestRegistryValidationExampleRules(t *testing.T) {
	valid := func(t *testing.T) (Registry, string) {
		registry, root := validRegistryFixture(t)
		example := exampleFixture()
		for i := range example.Fields {
			if len(example.Fields[i].Requirements) > 0 {
				example.Fields[i].Requirements = []string{"EX-001"}
			}
		}
		registry.Examples = []Example{example}
		return registry, root
	}

	registry, root := valid(t)
	registry.Examples[0].LookingGlass = LookingGlassFlow{}
	if err := Validate(registry, root); err != nil {
		t.Fatalf("an example no Looking Glass flow produces must validate: %v", err)
	}

	registry, root = valid(t)
	if err := Validate(registry, root); err != nil {
		t.Fatalf("a well-formed example must validate: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(example *Example)
		want   string
	}{
		{"id with capitals", func(e *Example) { e.ID = "Sample_Proof" }, "id must be lowercase words joined by hyphens"},
		{"no title", func(e *Example) { e.Title = "" }, "title is required"},
		{"question without question mark", func(e *Example) { e.Question = "A sample proof" }, "question must end with a question mark"},
		{"no summary", func(e *Example) { e.Summary = " " }, "summary is required"},
		{"no citation statement", func(e *Example) { e.Citation.Statement = "" }, "citation reference and statement are required"},
		{"citation url without https", func(e *Example) { e.Citation.URL = "http://example.test" }, "citation url must be an https URL"},
		{"unsupported format", func(e *Example) { e.Format = "xml" }, "format is not supported"},
		{"a protocol without a flow", func(e *Example) { e.LookingGlass.Flow = "" }, "looking_glass needs both protocol and flow, or neither"},
		{"a token mode without a flow", func(e *Example) { e.LookingGlass = LookingGlassFlow{TokenMode: "dpop"} }, "looking_glass token_mode needs a flow"},
		{"unknown token mode", func(e *Example) { e.LookingGlass.TokenMode = "mtls" }, "token_mode must be bearer or dpop"},
		{"no fields", func(e *Example) { e.Fields = nil }, "at least one field is required"},
		{"path outside the format's parts", func(e *Example) { e.Fields[0].Path = "body.typ" }, "path must be a part of the format and a member"},
		{"path without a member", func(e *Example) { e.Fields[0].Path = "header" }, "path must be a part of the format and a member"},
		{"duplicate path", func(e *Example) { e.Fields[1].Path = e.Fields[0].Path }, "duplicate path"},
		{"no statement", func(e *Example) { e.Fields[0].Statement = "" }, "reference and statement are required"},
		{"url without https", func(e *Example) { e.Fields[0].URL = "http://example.test" }, "url must be an https URL"},
		{"unknown requirement", func(e *Example) { e.Fields[0].Requirements = []string{"ZZ-404"} }, "unknown requirement ZZ-404"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			registry, root := valid(t)
			tc.mutate(&registry.Examples[0])
			err := Validate(registry, root)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want an issue containing %q", err, tc.want)
			}
		})
	}

	t.Run("duplicate id", func(t *testing.T) {
		registry, root := valid(t)
		registry.Examples = append(registry.Examples, registry.Examples[0])
		if err := Validate(registry, root); err == nil || !strings.Contains(err.Error(), "duplicate example id") {
			t.Fatalf("Validate = %v", err)
		}
	})
}

func TestDecodeExampleKeepsTheSendersBytesAndMemberOrder(t *testing.T) {
	example := exampleFixture()
	parts, err := example.DecodeExample(exampleJWS(exampleHeaderJSON, examplePayloadJSON))
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 2 || parts[0].Name != "header" || parts[1].Name != "payload" {
		t.Fatalf("parts = %+v", parts)
	}
	if parts[0].JSON != exampleHeaderJSON || parts[1].JSON != examplePayloadJSON {
		t.Fatalf("decoded parts must be the sender's bytes: %q, %q", parts[0].JSON, parts[1].JSON)
	}
	// Indenting adds only whitespace between tokens.
	if stripped := strings.NewReplacer(" ", "", "\n", "").Replace(parts[1].Indented); stripped != examplePayloadJSON {
		t.Fatalf("indented payload changed a token: %q", parts[1].Indented)
	}
	if !strings.HasPrefix(parts[1].Indented, "{\n  \"zeta\": 1.0,\n") {
		t.Fatalf("indented payload = %q", parts[1].Indented)
	}

	var got []string
	for _, member := range parts[1].Members {
		got = append(got, member.Path+"="+member.Value)
	}
	// zeta precedes cnf and iat because the sender wrote it first, 1.0 is
	// not rewritten as 1, and cnf.jkt is listed because a field annotates
	// it while cnf.other, which nothing annotates, is not.
	want := []string{
		`payload.zeta=1.0`,
		`payload.cnf={"other":2,"jkt":"thumb"}`,
		`payload.cnf.jkt="thumb"`,
		`payload.iat=1795319017`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("members =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	for _, value := range []string{"only.two", "a.b.c.d", "!!!." + "e30" + ".sig", exampleJWS(`["not","an","object"]`, `{}`)} {
		if _, err := example.DecodeExample(value); err == nil {
			t.Fatalf("DecodeExample(%q) must fail", value)
		}
	}
}

func TestCheckExampleFindsUnannotatedAndAbsentMembers(t *testing.T) {
	example := exampleFixture()
	if err := example.CheckExample(exampleJWS(exampleHeaderJSON, examplePayloadJSON)); err != nil {
		t.Fatalf("every member is annotated and every field is present: %v", err)
	}

	extra := exampleJWS(`{"typ":"dpop+jwt","alg":"ES256","kid":"k1"}`, examplePayloadJSON)
	if err := example.CheckExample(extra); err == nil || !strings.Contains(err.Error(), "no field annotates header.kid") {
		t.Fatalf("an unannotated member must be reported: %v", err)
	}

	missing := exampleJWS(exampleHeaderJSON, `{"zeta":1.0,"cnf":{"other":2},"iat":1}`)
	if err := example.CheckExample(missing); err == nil || !strings.Contains(err.Error(), "the value has no payload.cnf.jkt") {
		t.Fatalf("a field whose member is absent must be reported: %v", err)
	}
}

func TestDocumentExampleIsOnePartInTheSendersBytes(t *testing.T) {
	// A trailing newline and odd spacing are the sender's and stay.
	const body = `{"issuer":"https://as.example", "scopes_supported":["openid","profile"],"extension":{"a":1}}` + "\n"
	field := func(path string) ExampleField {
		return ExampleField{Path: path, Reference: "Test Section 1", URL: "https://example.test/spec", Statement: "s"}
	}
	example := Example{
		ID:     "sample-document",
		Format: ExampleFormatJSON,
		Fields: []ExampleField{field("document.issuer"), field("document.scopes_supported"), field("document.extension")},
	}
	parts, err := example.DecodeExample(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 1 || parts[0].Name != "document" || parts[0].JSON != body {
		t.Fatalf("parts = %+v", parts)
	}
	want := []ExampleMember{
		{Path: "document.issuer", Value: `"https://as.example"`},
		{Path: "document.scopes_supported", Value: `["openid","profile"]`},
		{Path: "document.extension", Value: `{"a":1}`},
	}
	if !reflect.DeepEqual(parts[0].Members, want) {
		t.Fatalf("members = %+v, want %+v", parts[0].Members, want)
	}
	if err := example.CheckExample(body); err != nil {
		t.Fatal(err)
	}
	example.Fields = example.Fields[:2]
	if err := example.CheckExample(body); err == nil || !strings.Contains(err.Error(), "no field annotates document.extension") {
		t.Fatalf("err = %v, want the unannotated member named", err)
	}
}

func TestSDJWTExampleKeepsEachDisclosureAsItWasSent(t *testing.T) {
	encode := base64.RawURLEncoding.EncodeToString
	// The spacing inside the first Disclosure is the sender's and stays.
	first := encode([]byte(`["c2FsdC0x", "given_name", "Alice"]`))
	second := encode([]byte(`["c2FsdC0y","graduation_year",2018]`))
	value := exampleJWS(`{"alg":"ES256","typ":"dc+sd-jwt"}`, `{"_sd":["a","b"],"vct":"https://example.test/degree"}`) + "~" + first + "~" + second + "~"
	field := func(path string) ExampleField {
		return ExampleField{Path: path, Reference: "Test Section 1", URL: "https://example.test/spec", Statement: "s"}
	}
	example := Example{
		ID:     "sample-sd-jwt",
		Format: ExampleFormatSDJWT,
		Fields: []ExampleField{
			field("header.alg"), field("header.typ"), field("payload._sd"), field("payload.vct"),
			field("disclosure.salt"), field("disclosure.name"), field("disclosure.value"),
		},
	}
	parts, err := example.DecodeExample(value)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 4 || parts[0].Name != "header" || parts[1].Name != "payload" || parts[2].Name != "disclosure" || parts[3].Name != "disclosure" {
		t.Fatalf("parts = %+v", parts)
	}
	if parts[2].JSON != `["c2FsdC0x", "given_name", "Alice"]` {
		t.Fatalf("disclosure = %q, want the sender's bytes", parts[2].JSON)
	}
	want := []ExampleMember{
		{Path: "disclosure.salt", Value: `"c2FsdC0y"`},
		{Path: "disclosure.name", Value: `"graduation_year"`},
		{Path: "disclosure.value", Value: `2018`},
	}
	if !reflect.DeepEqual(parts[3].Members, want) {
		t.Fatalf("members = %+v, want %+v", parts[3].Members, want)
	}
	// RFC 9901 Section 4.2.3: the digest is over the encoded Disclosure.
	sum := sha256.Sum256([]byte(second))
	if parts[3].Digest != encode(sum[:]) || parts[0].Digest != "" {
		t.Fatalf("digest = %q, header digest = %q", parts[3].Digest, parts[0].Digest)
	}
	if err := example.CheckExample(value); err != nil {
		t.Fatal(err)
	}

	for name, broken := range map[string]string{
		"no final tilde":                    strings.TrimSuffix(value, "~"),
		"an array element disclosure":       exampleJWS(`{"alg":"ES256"}`, `{}`) + "~" + encode([]byte(`["c2FsdA","FR"]`)) + "~",
		"a disclosure that is not an array": exampleJWS(`{"alg":"ES256"}`, `{}`) + "~" + encode([]byte(`{"a":1}`)) + "~",
	} {
		if _, err := example.DecodeExample(broken); err == nil {
			t.Errorf("%s must not decode", name)
		}
	}
}

func TestSAMLExampleListsAttributesAndChildElementsAsSent(t *testing.T) {
	const document = `<?xml version="1.0"?><p:Response xmlns:p="urn:p" xmlns:a="urn:a" ID="_r1" Version="2.0">` +
		`<a:Issuer>https://idp.example</a:Issuer>` +
		`<a:Assertion ID="_a1"><a:Issuer>https://idp.example</a:Issuer><a:Subject><a:NameID>alice</a:NameID></a:Subject>` +
		`<a:Attribute Name="x"/><a:Attribute Name="y"/></a:Assertion></p:Response>`
	field := func(path string) ExampleField {
		return ExampleField{Path: path, Reference: "Test Section 1", URL: "https://example.test/spec", Statement: "s"}
	}
	example := Example{
		ID:     "sample-saml",
		Format: ExampleFormatSAML,
		Fields: []ExampleField{
			field("response.@ID"), field("response.@Version"), field("response.Issuer"), field("response.Assertion"),
			field("response.Assertion.@ID"), field("response.Assertion.Subject.NameID"),
		},
	}
	value := base64.StdEncoding.EncodeToString([]byte(document))
	parts, err := example.DecodeExample(value)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 1 || parts[0].Name != "response" || parts[0].JSON != document {
		t.Fatalf("parts = %+v", parts)
	}
	// Namespace declarations are not members. Below the root, only what a
	// field annotates, or what leads to it, is listed.
	want := []ExampleMember{
		{Path: "response.@ID", Value: "_r1"},
		{Path: "response.@Version", Value: "2.0"},
		{Path: "response.Issuer", Value: `<a:Issuer>https://idp.example</a:Issuer>`},
		// An element that holds other elements has no value of its own.
		{Path: "response.Assertion"},
		{Path: "response.Assertion.@ID", Value: "_a1"},
		{Path: "response.Assertion.Subject"},
		{Path: "response.Assertion.Subject.NameID", Value: `<a:NameID>alice</a:NameID>`},
	}
	if !reflect.DeepEqual(parts[0].Members, want) {
		t.Fatalf("members = %+v\nwant %+v", parts[0].Members, want)
	}
	// Indenting adds only line breaks and spaces between tags.
	if strings.Join(strings.Fields(parts[0].Indented), "") != strings.Join(strings.Fields(document), "") {
		t.Fatalf("indented view changed the document:\n%s", parts[0].Indented)
	}
	if !strings.Contains(parts[0].Indented, "\n    <a:Subject>\n      <a:NameID>alice</a:NameID>\n    </a:Subject>\n") {
		t.Fatalf("indented = %s", parts[0].Indented)
	}
	// Subject is listed only because it leads to an annotated member, so the
	// check must not demand a field for it; Assertion is a root member.
	if err := example.CheckExample(value); err != nil {
		t.Fatal(err)
	}

	// A path cannot tell two children of one name apart.
	example.Fields = append(example.Fields, field("response.Assertion.Attribute"))
	if _, err := example.DecodeExample(value); err == nil || !strings.Contains(err.Error(), "more than one <Attribute>") {
		t.Fatalf("err = %v, want the ambiguous child named", err)
	}
	for name, broken := range map[string]string{
		"not base64":      "<Response/>",
		"not well-formed": base64.StdEncoding.EncodeToString([]byte("<Response><Issuer></Response>")),
	} {
		if _, err := example.DecodeExample(broken); err == nil {
			t.Errorf("%s must not decode", name)
		}
	}
}

func TestExampleWithoutAFlowOffersNoneToRun(t *testing.T) {
	registry := catalogueRegistry()
	example := exampleFixture()
	example.LookingGlass = LookingGlassFlow{}
	registry.Examples = []Example{example}
	c := NewCatalogue(registry, nil, testBuildCommit, mapExplainers{"al-010": "x"})
	_, body := serve(t, c, "/examples/sample-proof")
	if _, present := body["run_url"]; present {
		t.Fatalf("run_url = %v, want it absent", body["run_url"])
	}
}

func exampleCatalogue(report bool, captured *ArtefactSet) *Catalogue {
	registry := catalogueRegistry()
	registry.Examples = []Example{exampleFixture()}
	var r *Report
	if report {
		r = catalogueReport(registry, nil)
	}
	c := NewCatalogue(registry, r, testBuildCommit, mapExplainers{"al-010": "x"})
	if captured != nil {
		c.SetArtefacts(captured)
	}
	return c
}

func capturedExampleFixture(commit string, publishAfter time.Time) *ArtefactSet {
	jwksExchange := 1
	value := exampleJWS(exampleHeaderJSON, examplePayloadJSON)
	issued := time.Date(2026, 11, 22, 3, 43, 37, 0, time.UTC)
	return &ArtefactSet{
		SchemaVersion: ArtefactSchemaVersion,
		Commit:        commit,
		CapturedAt:    publishAfter.Add(-5 * time.Minute),
		PublishAfter:  publishAfter,
		Examples: []CapturedExample{{
			ID:          "sample-proof",
			Actor:       ActorConformanceClient,
			Description: "The conformance client presents a token.",
			Value:       value,
			Source:      ExampleSource{Exchange: 0, Message: ExampleInRequest, Location: "the DPoP header"},
			Verification: ExampleVerification{
				Method: VerifiedByJWKS, Algorithm: "RS256", KeyID: "k1", JWKSExchange: &jwksExchange,
			},
			Exchanges: []lookingglass.CapturedExchange{
				{
					ID:       "resource",
					Request:  lookingglass.CapturedMessage{Method: http.MethodGet, URL: "https://protocolsoup.test/oauth2/resource"},
					Response: lookingglass.CapturedMessage{Status: http.StatusOK},
					Timing:   lookingglass.ExchangeTiming{StartUnixMicro: issued.UnixMicro()},
				},
				{
					ID:       "jwks",
					Request:  lookingglass.CapturedMessage{Method: http.MethodGet, URL: "https://protocolsoup.test/jwks.json"},
					Response: lookingglass.CapturedMessage{Status: http.StatusOK},
				},
			},
		}},
	}
}

func TestExampleRoute(t *testing.T) {
	publishAfter := time.Date(2026, 11, 22, 4, 0, 0, 0, time.UTC)

	t.Run("definition without a capture", func(t *testing.T) {
		c := exampleCatalogue(true, nil)
		_, body := serve(t, c, "/examples/sample-proof")
		if body["status"] != string(ArtefactsNotCaptured) || body["value"] != nil || body["indexable"] != false {
			t.Fatalf("body = %+v", body)
		}
		citation := body["citation"].(map[string]any)
		if citation["reference"] != "Alpha Section 5" || citation["statement"] != "A sample proof is a signed JWT." ||
			citation["url"] != "https://example.test/alpha#section-5" {
			t.Fatalf("citation = %+v", citation)
		}
		if body["question"] != "What does a sample proof look like?" ||
			body["run_url"] != "/looking-glass?protocol=oauth2&flow=client_credentials&token_mode=dpop" {
			t.Fatalf("body = %+v", body)
		}
		fields := body["fields"].([]any)
		if len(fields) != 6 {
			t.Fatalf("fields = %d, want 6", len(fields))
		}
		first := fields[0].(map[string]any)
		link := first["requirements"].([]any)[0].(map[string]any)
		if link["id"] != "AL-010" || link["path"] != "/spec/alpha/al-010" || link["question"] != "What about ten?" {
			t.Fatalf("requirement link = %+v", link)
		}
		if _, present := link["verdict"]; present {
			t.Fatalf("a verdict belongs on the requirement page, beside the self-test statement: %+v", link)
		}
		if got := fields[1].(map[string]any)["requirements"].([]any); len(got) != 0 {
			t.Fatalf("a field without requirements must list none: %+v", got)
		}
	})

	t.Run("captured from a different build", func(t *testing.T) {
		c := exampleCatalogue(true, capturedExampleFixture("other", publishAfter))
		_, body := serve(t, c, "/examples/sample-proof")
		if body["status"] != string(ArtefactsNotCaptured) || body["commit"] != nil {
			t.Fatalf("body = %+v", body)
		}
	})

	t.Run("pending until tokens expire", func(t *testing.T) {
		c := exampleCatalogue(true, capturedExampleFixture(testBuildCommit, publishAfter))
		c.now = func() time.Time { return publishAfter.Add(-time.Second) }
		_, body := serve(t, c, "/examples/sample-proof")
		if body["status"] != string(ArtefactsPending) || body["publish_after"] != "2026-11-22T04:00:00Z" {
			t.Fatalf("body = %+v", body)
		}
		if body["value"] != nil || body["exchanges"] != nil || body["parts"] != nil {
			t.Fatal("the value and its exchanges must be withheld before publish_after")
		}
		if body["indexable"] != true {
			t.Fatal("a captured example stays indexable while it waits to publish")
		}
	})

	t.Run("a value that cannot be revoked waits for its own expiry", func(t *testing.T) {
		expires := publishAfter.Add(40 * time.Minute)
		set := capturedExampleFixture(testBuildCommit, publishAfter)
		set.Examples[0].PublishAfter = expires
		c := exampleCatalogue(true, set)

		c.now = func() time.Time { return expires.Add(-time.Second) }
		_, body := serve(t, c, "/examples/sample-proof")
		if body["status"] != string(ArtefactsPending) || body["publish_after"] != "2026-11-22T04:40:00Z" || body["value"] != nil {
			t.Fatalf("the set's publish time passed but the value has not expired: %+v", body)
		}

		c.now = func() time.Time { return expires }
		_, body = serve(t, c, "/examples/sample-proof")
		if body["status"] != string(ArtefactsPublished) || body["value"] == nil {
			t.Fatalf("body = %+v", body)
		}
	})

	t.Run("an expiry before the set's publish time does not bring it forward", func(t *testing.T) {
		set := capturedExampleFixture(testBuildCommit, publishAfter)
		set.Examples[0].PublishAfter = publishAfter.Add(-time.Hour)
		c := exampleCatalogue(true, set)
		c.now = func() time.Time { return publishAfter.Add(-time.Second) }
		_, body := serve(t, c, "/examples/sample-proof")
		if body["status"] != string(ArtefactsPending) || body["publish_after"] != "2026-11-22T04:00:00Z" {
			t.Fatalf("body = %+v", body)
		}
	})

	t.Run("published in full", func(t *testing.T) {
		c := exampleCatalogue(true, capturedExampleFixture(testBuildCommit, publishAfter))
		c.now = func() time.Time { return publishAfter }
		_, body := serve(t, c, "/examples/sample-proof")
		if body["status"] != string(ArtefactsPublished) || body["commit"] != testBuildCommit {
			t.Fatalf("body = %+v", body)
		}
		if body["value"] != exampleJWS(exampleHeaderJSON, examplePayloadJSON) {
			t.Fatalf("value = %v", body["value"])
		}
		if body["issued_at"] != "2026-11-22T03:43:37Z" {
			t.Fatalf("issued_at = %v, want the source exchange's start", body["issued_at"])
		}
		parts := body["parts"].([]any)
		if parts[1].(map[string]any)["json"] != examplePayloadJSON {
			t.Fatalf("payload = %v", parts[1])
		}
		source := body["source"].(map[string]any)
		if source["message"] != ExampleInRequest || source["location"] != "the DPoP header" {
			t.Fatalf("source = %+v", source)
		}
		verification := body["verification"].(map[string]any)
		if verification["method"] != VerifiedByJWKS || verification["key_id"] != "k1" || verification["jwks_exchange"] != float64(1) {
			t.Fatalf("verification = %+v", verification)
		}
		if len(body["exchanges"].([]any)) != 2 || body["actor"] != string(ActorConformanceClient) {
			t.Fatalf("body = %+v", body)
		}
	})

	t.Run("a source outside the exchanges is an error, not a guess", func(t *testing.T) {
		set := capturedExampleFixture(testBuildCommit, publishAfter)
		set.Examples[0].Source.Exchange = 5
		c := exampleCatalogue(true, set)
		c.now = func() time.Time { return publishAfter }
		recorder, _ := serve(t, c, "/examples/sample-proof")
		if recorder.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d", recorder.Code)
		}
	})

	t.Run("unknown example", func(t *testing.T) {
		recorder, _ := serve(t, exampleCatalogue(true, nil), "/examples/nothing")
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("status = %d", recorder.Code)
		}
	})

	t.Run("listing", func(t *testing.T) {
		c := exampleCatalogue(true, capturedExampleFixture(testBuildCommit, publishAfter))
		_, body := serve(t, c, "/examples")
		examples := body["examples"].([]any)
		if len(examples) != 1 {
			t.Fatalf("examples = %+v", examples)
		}
		entry := examples[0].(map[string]any)
		if entry["id"] != "sample-proof" || entry["indexable"] != true || entry["summary"] != "A sample proof is a JWT a client signs." {
			t.Fatalf("entry = %+v", entry)
		}
	})
}

func TestExamplesInSitemapAndOnRequirements(t *testing.T) {
	publishAfter := time.Date(2026, 11, 22, 4, 0, 0, 0, time.UTC)

	sitemap := func(c *Catalogue) []SitemapEntry {
		recorder := httptest.NewRecorder()
		c.Routes().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/sitemap", nil))
		var entries []SitemapEntry
		if err := json.Unmarshal(recorder.Body.Bytes(), &entries); err != nil {
			t.Fatal(err)
		}
		return entries
	}

	captured := sitemap(exampleCatalogue(true, capturedExampleFixture(testBuildCommit, publishAfter)))
	last := captured[len(captured)-1]
	if last.Path != "/example/sample-proof" || last.LastMod != "2026-11-22T03:55:00Z" {
		t.Fatalf("last sitemap entry = %+v, want the example at its capture time", last)
	}
	for _, entry := range sitemap(exampleCatalogue(true, nil)) {
		if strings.HasPrefix(entry.Path, "/example/") {
			t.Fatalf("an example without a captured value must not be listed: %+v", entry)
		}
	}

	c := exampleCatalogue(true, nil)
	_, body := serve(t, c, "/requirements/AL-010")
	links := body["examples"].([]any)
	if len(links) != 1 || links[0].(map[string]any)["id"] != "sample-proof" {
		t.Fatalf("AL-010 examples = %+v", links)
	}
	_, body = serve(t, c, "/requirements/AL-001")
	if links, ok := body["examples"].([]any); !ok || len(links) != 0 {
		t.Fatalf("AL-001 examples = %+v, want an empty list", body["examples"])
	}
}

// earlierBuildCommit is the build an earlier deployment's examples came from.
const earlierBuildCommit = "fedcba9876543210fedcba9876543210fedcba98"

// publishedExamplesFixture is the sample proof as an earlier deployment
// published it: captured from commit at capturedAt.
func publishedExamplesFixture(commit string, capturedAt time.Time) *PublishedExampleSet {
	example := capturedExampleFixture(commit, capturedAt.Add(5*time.Minute)).Examples[0]
	example.PublishAfter = capturedAt.Add(5 * time.Minute)
	return &PublishedExampleSet{
		SchemaVersion: ArtefactSchemaVersion,
		Source:        "https://protocolsoup.test",
		ReadAt:        capturedAt.Add(time.Hour),
		Examples:      []PublishedExample{{Commit: commit, CapturedAt: capturedAt, CapturedExample: example}},
	}
}

// A deploy must not leave an example page without a value: until the build's
// own capture publishes, the page shows the one an earlier deployment
// published, under the commit that issued it.
func TestExampleKeepsAnEarlierCaptureUntilTheBuildsOwnPublishes(t *testing.T) {
	publishAfter := time.Date(2026, 11, 22, 4, 0, 0, 0, time.UTC)
	earlierCaptured := time.Date(2026, 11, 21, 9, 0, 0, 0, time.UTC)

	earlierShown := func(t *testing.T, body map[string]any) map[string]any {
		t.Helper()
		if body["status"] != string(ArtefactsPublished) || body["commit"] != earlierBuildCommit ||
			body["captured_at"] != "2026-11-21T09:00:00Z" || body["indexable"] != true {
			t.Fatalf("body = %+v, want the earlier capture under its own commit", body)
		}
		if body["value"] != exampleJWS(exampleHeaderJSON, examplePayloadJSON) || len(body["exchanges"].([]any)) != 2 {
			t.Fatalf("the earlier capture was not returned in full: %+v", body)
		}
		build, _ := body["running_build"].(map[string]any)
		return build
	}

	t.Run("while the build's own capture waits to publish", func(t *testing.T) {
		c := exampleCatalogue(true, capturedExampleFixture(testBuildCommit, publishAfter))
		if leftOut := c.SetPublishedExamples(publishedExamplesFixture(earlierBuildCommit, earlierCaptured)); len(leftOut) != 0 {
			t.Fatalf("left out: %v", leftOut)
		}
		c.now = func() time.Time { return publishAfter.Add(-time.Second) }
		_, body := serve(t, c, "/examples/sample-proof")
		build := earlierShown(t, body)
		if build["commit"] != testBuildCommit || build["status"] != string(ArtefactsPending) ||
			build["captured_at"] != "2026-11-22T03:55:00Z" || build["publish_after"] != "2026-11-22T04:00:00Z" {
			t.Fatalf("running_build = %+v", build)
		}

		c.now = func() time.Time { return publishAfter }
		_, body = serve(t, c, "/examples/sample-proof")
		if body["status"] != string(ArtefactsPublished) || body["commit"] != testBuildCommit || body["captured_at"] != "2026-11-22T03:55:00Z" {
			t.Fatalf("body = %+v, want the build's own capture once it publishes", body)
		}
		if _, present := body["running_build"]; present {
			t.Fatalf("the build's own capture needs no running_build: %+v", body["running_build"])
		}
	})

	t.Run("while the build has no capture of its own", func(t *testing.T) {
		c := exampleCatalogue(true, nil)
		c.SetPublishedExamples(publishedExamplesFixture(earlierBuildCommit, earlierCaptured))
		_, body := serve(t, c, "/examples/sample-proof")
		build := earlierShown(t, body)
		if build["commit"] != testBuildCommit || build["status"] != string(ArtefactsNotCaptured) {
			t.Fatalf("running_build = %+v", build)
		}
		if _, present := build["publish_after"]; present {
			t.Fatalf("no capture of this build exists to publish: %+v", build)
		}
	})

	t.Run("an earlier capture of the same build is simply that build's", func(t *testing.T) {
		c := exampleCatalogue(true, nil)
		c.SetPublishedExamples(publishedExamplesFixture(testBuildCommit, earlierCaptured))
		_, body := serve(t, c, "/examples/sample-proof")
		if body["status"] != string(ArtefactsPublished) || body["commit"] != testBuildCommit {
			t.Fatalf("body = %+v", body)
		}
		if _, present := body["running_build"]; present {
			t.Fatalf("the value was captured from the running build: %+v", body["running_build"])
		}
	})

	t.Run("not before the publish time it was given", func(t *testing.T) {
		c := exampleCatalogue(true, nil)
		c.SetPublishedExamples(publishedExamplesFixture(earlierBuildCommit, earlierCaptured))
		c.now = func() time.Time { return earlierCaptured }
		_, body := serve(t, c, "/examples/sample-proof")
		if body["status"] != string(ArtefactsNotCaptured) || body["value"] != nil || body["indexable"] != false {
			t.Fatalf("body = %+v", body)
		}
	})

	t.Run("left out when the registry no longer describes it", func(t *testing.T) {
		for name, alter := range map[string]func(*PublishedExample){
			"a member the registry does not annotate": func(p *PublishedExample) {
				p.Value = exampleJWS(exampleHeaderJSON, `{"zeta":1.0,"cnf":{"jkt":"thumb"},"iat":1,"added":true}`)
			},
			"an example the registry does not define": func(p *PublishedExample) { p.ID = "retired-example" },
			"no commit":                      func(p *PublishedExample) { p.Commit = "" },
			"a source outside its exchanges": func(p *PublishedExample) { p.Source.Exchange = 5 },
		} {
			set := publishedExamplesFixture(earlierBuildCommit, earlierCaptured)
			alter(&set.Examples[0])
			c := exampleCatalogue(true, nil)
			if leftOut := c.SetPublishedExamples(set); len(leftOut) != 1 {
				t.Fatalf("%s: left out %v, want one reason", name, leftOut)
			}
			_, body := serve(t, c, "/examples/sample-proof")
			if body["status"] != string(ArtefactsNotCaptured) || body["value"] != nil {
				t.Fatalf("%s: body = %+v", name, body)
			}
		}
	})

	t.Run("listed in the sitemap at the capture time of the value shown", func(t *testing.T) {
		c := exampleCatalogue(true, capturedExampleFixture(testBuildCommit, publishAfter))
		c.SetPublishedExamples(publishedExamplesFixture(earlierBuildCommit, earlierCaptured))
		lastmod := func() string {
			entries := c.Sitemap()
			last := entries[len(entries)-1]
			if last.Path != "/example/sample-proof" {
				t.Fatalf("last sitemap entry = %+v", last)
			}
			return last.LastMod
		}
		c.now = func() time.Time { return publishAfter.Add(-time.Second) }
		if got := lastmod(); got != "2026-11-21T09:00:00Z" {
			t.Fatalf("lastmod = %s, want the earlier capture's time while it is the one shown", got)
		}
		c.now = func() time.Time { return publishAfter }
		if got := lastmod(); got != "2026-11-22T03:55:00Z" {
			t.Fatalf("lastmod = %s, want the build's own capture time once it publishes", got)
		}
	})
}
