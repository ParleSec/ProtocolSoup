package vc

import (
	"fmt"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

const (
	expandedVerifiableCredentialType = "https://www.w3.org/2018/credentials#VerifiableCredential"
	expandedUniversityDegreeType     = UniversityDegreeContextV1 + "#UniversityDegreeCredential"
)

// w3cDCQLRequirement parses one W3C Credential Query whose meta and claims
// members are given as JSON.
func w3cDCQLRequirement(t *testing.T, format string, meta string, claims string) DCQLCredentialRequirement {
	t.Helper()
	query := fmt.Sprintf(`{"credentials":[{"id":"degree","format":%q,"meta":%s,"claims":%s}]}`, format, meta, claims)
	requirements := ParseDCQLCredentialRequirements(query)
	if len(requirements) != 1 {
		t.Fatalf("parsed %d requirements from %s, want 1", len(requirements), query)
	}
	return requirements[0]
}

// w3cTestEvidence builds credential evidence for a jwt_vc_json or ldp_vc
// University Degree credential through BuildCredentialEvidence, so the
// expanded types and the claim tree are the ones the library derives.
func w3cTestEvidence(t *testing.T, format string) CredentialEvidence {
	t.Helper()
	var rawCredential string
	switch format {
	case "jwt_vc_json":
		rawCredential = signedTestJWT(t, jwt.SigningMethodHS256, []byte("jwt-secret"), "JWT", testJWTVCClaims("did:example:holder"))
	case "ldp_vc":
		rawCredential = fmt.Sprintf(
			`{"@context":[%q,%q],"type":["VerifiableCredential","UniversityDegreeCredential"],"issuer":"did:example:issuer","issuanceDate":"2024-01-01T00:00:00Z","credentialSubject":{"id":"did:example:holder","degree":"BSc Computer Science"},"proof":{"type":"DataIntegrityProof"}}`,
			vcContextV1, UniversityDegreeContextV1,
		)
	default:
		t.Fatalf("no W3C test credential for format %q", format)
	}
	evidence, err := BuildCredentialEvidence(rawCredential, LifecycleStagePresented)
	if err != nil {
		t.Fatalf("BuildCredentialEvidence(%s): %v", format, err)
	}
	if evidence.Format != format {
		t.Fatalf("evidence format = %q, want %q", evidence.Format, format)
	}
	return *evidence
}

// OID4VP 1.0 Appendix B.1.1, type_values: "REQUIRED. A non-empty array of
// string arrays." The parser keeps each inner array as one alternative.
func TestParseDCQLTypeValuesIsAnArrayOfArrays(t *testing.T) {
	requirement := w3cDCQLRequirement(t, "jwt_vc_json",
		fmt.Sprintf(`{"type_values":[[%q,%q],[%q]]}`, expandedVerifiableCredentialType, expandedUniversityDegreeType, "https://example.org/OtherCredential"),
		`[]`,
	)
	if len(requirement.TypeValues) != 2 {
		t.Fatalf("TypeValues = %#v, want two alternatives", requirement.TypeValues)
	}
	if !sameStringSet(requirement.TypeValues[0], []string{expandedVerifiableCredentialType, expandedUniversityDegreeType}) {
		t.Fatalf("first alternative = %#v", requirement.TypeValues[0])
	}
	if !sameStringSet(requirement.TypeValues[1], []string{"https://example.org/OtherCredential"}) {
		t.Fatalf("second alternative = %#v", requirement.TypeValues[1])
	}

	// An array of strings is not an array of string arrays: it yields no
	// alternative.
	flat := w3cDCQLRequirement(t, "jwt_vc_json", `{"type_values":["VerifiableCredential","UniversityDegreeCredential"]}`, `[]`)
	if len(flat.TypeValues) != 0 {
		t.Fatalf("a flat type_values array parsed as alternatives: %#v", flat.TypeValues)
	}
}

// OID4VP 1.0 Section 8.1: "When multiple is omitted, or set to false, the
// array MUST contain only one Presentation." The parser reads the Credential
// Query's multiple as false unless it is the boolean true.
func TestParseDCQLMultiple(t *testing.T) {
	cases := []struct {
		name     string
		multiple string
		want     bool
	}{
		{name: "true", multiple: `,"multiple":true`, want: true},
		{name: "false", multiple: `,"multiple":false`, want: false},
		{name: "omitted", multiple: ``, want: false},
		{name: "not a boolean", multiple: `,"multiple":"true"`, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			query := fmt.Sprintf(`{"credentials":[{"id":"degree","format":"jwt_vc_json"%s,"meta":{"type_values":[[%q]]}}]}`, tc.multiple, expandedUniversityDegreeType)
			requirements := ParseDCQLCredentialRequirements(query)
			if len(requirements) != 1 {
				t.Fatalf("parsed %d requirements, want 1", len(requirements))
			}
			if requirements[0].Multiple != tc.want {
				t.Fatalf("Multiple = %v, want %v", requirements[0].Multiple, tc.want)
			}
		})
	}
}

// OID4VP 1.0 Appendix B.1.1: "Each of the top-level arrays specifies one
// alternative to match the fully expanded type values of the Verifiable
// Credential against. Each inner array specifies a set of fully expanded types
// that MUST be present in the fully expanded types in the type property of the
// Verifiable Credential, regardless of order or the presence of additional
// types."
func TestRequirementMatchesEvidenceTypeValues(t *testing.T) {
	cases := []struct {
		name        string
		meta        string
		wantMatch   bool
		wantMessage string
	}{
		{
			name:      "every type of one alternative is present",
			meta:      fmt.Sprintf(`{"type_values":[[%q,%q]]}`, expandedVerifiableCredentialType, expandedUniversityDegreeType),
			wantMatch: true,
		},
		{
			name:      "order of the types does not matter",
			meta:      fmt.Sprintf(`{"type_values":[[%q,%q]]}`, expandedUniversityDegreeType, expandedVerifiableCredentialType),
			wantMatch: true,
		},
		{
			name:      "the credential may carry additional types",
			meta:      fmt.Sprintf(`{"type_values":[[%q]]}`, expandedUniversityDegreeType),
			wantMatch: true,
		},
		{
			name:      "any one alternative satisfies the query",
			meta:      fmt.Sprintf(`{"type_values":[[%q],[%q]]}`, "https://example.org/OtherCredential", expandedUniversityDegreeType),
			wantMatch: true,
		},
		{
			name:        "every type of an alternative must be present",
			meta:        fmt.Sprintf(`{"type_values":[[%q,%q]]}`, expandedUniversityDegreeType, "https://example.org/OtherCredential"),
			wantMessage: "does not satisfy dcql type_values",
		},
		{
			name:        "no alternative is satisfied",
			meta:        fmt.Sprintf(`{"type_values":[[%q],[%q]]}`, "https://example.org/OtherCredential", "https://example.org/ThirdCredential"),
			wantMessage: "does not satisfy dcql type_values",
		},
		{
			name:        "a type the context defines is matched by its expanded IRI, not its term",
			meta:        `{"type_values":[["UniversityDegreeCredential"]]}`,
			wantMessage: "does not satisfy dcql type_values",
		},
		{
			name:        "type_values is required",
			meta:        `{}`,
			wantMessage: "type_values is REQUIRED",
		},
		{
			name:        "an array of strings is not type_values",
			meta:        fmt.Sprintf(`{"type_values":[%q]}`, expandedUniversityDegreeType),
			wantMessage: "type_values is REQUIRED",
		},
		{
			name:        "vct_values does not stand in for type_values",
			meta:        `{"vct_values":["https://protocolsoup.com/credentials/university_degree"]}`,
			wantMessage: "does not satisfy dcql vct_values",
		},
	}
	for _, format := range []string{"jwt_vc_json", "ldp_vc"} {
		evidence := w3cTestEvidence(t, format)
		if !sameStringSet(evidence.ExpandedTypes, []string{expandedVerifiableCredentialType, expandedUniversityDegreeType}) {
			t.Fatalf("%s evidence expanded types = %v", format, evidence.ExpandedTypes)
		}
		for _, tc := range cases {
			t.Run(format+"/"+tc.name, func(t *testing.T) {
				requirement := w3cDCQLRequirement(t, format, tc.meta, `[]`)
				matched, code, message := RequirementMatchesEvidence(requirement, evidence)
				if matched != tc.wantMatch {
					t.Fatalf("matched = %v, want %v (code=%q message=%q)", matched, tc.wantMatch, code, message)
				}
				if tc.wantMatch {
					return
				}
				if code != "dcql_meta_mismatch" {
					t.Fatalf("code = %q, want dcql_meta_mismatch (message=%q)", code, message)
				}
				if !strings.Contains(message, tc.wantMessage) {
					t.Fatalf("message = %q, want it to contain %q", message, tc.wantMessage)
				}
			})
		}
	}
}

// A credential whose types cannot be expanded matches no type_values: the
// fully expanded types are what Appendix B.1.1 compares.
func TestRequirementMatchesEvidenceRefusesTypesItCannotExpand(t *testing.T) {
	requirement := w3cDCQLRequirement(t, "ldp_vc", fmt.Sprintf(`{"type_values":[[%q]]}`, expandedUniversityDegreeType), `[]`)
	evidence := CredentialEvidence{
		Format:          "ldp_vc",
		CredentialTypes: []string{"VerifiableCredential", "UniversityDegreeCredential"},
	}
	matched, code, message := RequirementMatchesEvidence(requirement, evidence)
	if matched || code != "dcql_meta_mismatch" || !strings.Contains(message, "could not be expanded") {
		t.Fatalf("matched=%v code=%q message=%q, want a refusal naming the unexpanded types", matched, code, message)
	}
}

// OID4VP 1.0 Appendix B.1.2: "When used in the context of W3C Verifiable
// Credentials, the claims_path parameter always matches on the root of
// Verifiable Credential (not the Verifiable Presentation)." For the JWT
// encoding that root is the vc claim, not the JWT payload.
func TestRequirementMatchesEvidenceClaimPathsMatchOnTheCredentialRoot(t *testing.T) {
	meta := fmt.Sprintf(`{"type_values":[[%q]]}`, expandedUniversityDegreeType)
	cases := []struct {
		name      string
		claims    string
		wantMatch bool
	}{
		{name: "path from the credential root", claims: `[{"path":["credentialSubject","degree"]}]`, wantMatch: true},
		{name: "credential subject id", claims: `[{"path":["credentialSubject","id"]}]`, wantMatch: true},
		{name: "credential subject claim named without its parent", claims: `[{"path":["degree"]}]`},
		{name: "path from the JWT payload", claims: `[{"path":["vc","credentialSubject","degree"]}]`},
		{name: "claim the credential does not carry", claims: `[{"path":["credentialSubject","graduation_year"]}]`},
	}
	for _, format := range []string{"jwt_vc_json", "ldp_vc"} {
		evidence := w3cTestEvidence(t, format)
		for _, tc := range cases {
			t.Run(format+"/"+tc.name, func(t *testing.T) {
				requirement := w3cDCQLRequirement(t, format, meta, tc.claims)
				matched, code, message := RequirementMatchesEvidence(requirement, evidence)
				if matched != tc.wantMatch {
					t.Fatalf("matched = %v, want %v (code=%q message=%q)", matched, tc.wantMatch, code, message)
				}
				if !tc.wantMatch && code != "missing_required_claim" {
					t.Fatalf("code = %q, want missing_required_claim (message=%q)", code, message)
				}
			})
		}
	}
}

// jwt_vc_json-ld is an OID4VCI Credential Format Identifier; OID4VP 1.0
// Appendix B defines none by that name, so it is not a W3C presentation
// format and a jwt_vc_json query is not answered by a credential issued as
// jwt_vc_json-ld.
func TestW3CCredentialFormatsForPresentation(t *testing.T) {
	for format, want := range map[string]bool{
		"jwt_vc_json":    true,
		"ldp_vc":         true,
		"jwt_vc_json-ld": false,
		"jwt_vc":         false,
		"dc+sd-jwt":      false,
		"mso_mdoc":       false,
		"":               false,
	} {
		if got := IsW3CCredentialFormat(format); got != want {
			t.Errorf("IsW3CCredentialFormat(%q) = %v, want %v", format, got, want)
		}
	}

	requirement := w3cDCQLRequirement(t, "jwt_vc_json", fmt.Sprintf(`{"type_values":[[%q]]}`, expandedUniversityDegreeType), `[]`)
	evidence := w3cTestEvidence(t, "jwt_vc_json")
	evidence.Format = "jwt_vc_json-ld"
	matched, code, _ := RequirementMatchesEvidence(requirement, evidence)
	if matched || code != "dcql_format_mismatch" {
		t.Fatalf("a jwt_vc_json-ld credential answered a jwt_vc_json query: matched=%v code=%q", matched, code)
	}
}

// TestPresentationScopesAreAliasesForDCQLQueries covers OID4VP 1.0 Section
// 5.5: every scope value stands for a well-defined DCQL query, and "the
// identifiers for Credentials (see Section 6.1) and claims (see Section 6.3)
// within the DCQL queries associated with scope values MUST be unique".
func TestPresentationScopesAreAliasesForDCQLQueries(t *testing.T) {
	values := PresentationScopeValues()
	if len(values) == 0 {
		t.Fatal("no scope values are defined")
	}
	credentialIDs := map[string]string{}
	for _, value := range values {
		if !strings.HasPrefix(value, "com.protocolsoup.") {
			t.Fatalf("scope value %q is not under the reversed protocolsoup.com domain", value)
		}
		query, err := DCQLQueryForScope(value)
		if err != nil {
			t.Fatalf("DCQLQueryForScope(%q): %v", value, err)
		}
		requirements := ParseDCQLCredentialRequirements(query)
		if len(requirements) != 1 {
			t.Fatalf("scope %q: %d Credential Queries, want 1", value, len(requirements))
		}
		requirement := requirements[0]
		if requirement.ID == "" || requirement.Format == "" {
			t.Fatalf("scope %q: Credential Query needs an id and a format, got %+v", value, requirement)
		}
		if other, taken := credentialIDs[requirement.ID]; taken {
			t.Fatalf("scopes %q and %q share the Credential Query id %q", other, value, requirement.ID)
		}
		credentialIDs[requirement.ID] = value
		// The only id in the query is the Credential Query's, so no claim
		// id can collide with one of another scope.
		if got := strings.Count(query, `"id":`); got != 1 {
			t.Fatalf("scope %q: query carries %d ids, want only the Credential Query id: %s", value, got, query)
		}
	}

	combined, err := DCQLQueryForScope(strings.Join(values, " ") + " " + values[0])
	if err != nil {
		t.Fatalf("all scope values together: %v", err)
	}
	if got := len(ParseDCQLCredentialRequirements(combined)); got != len(values) {
		t.Fatalf("all scope values together ask for %d credentials, want %d (a repeated value asks once)", got, len(values))
	}

	for _, undefined := range []string{"", "   ", "openid", values[0] + " openid", strings.ToUpper(values[0])} {
		if _, err := DCQLQueryForScope(undefined); err == nil {
			t.Fatalf("DCQLQueryForScope(%q) must fail: the value is not defined", undefined)
		}
	}
}
