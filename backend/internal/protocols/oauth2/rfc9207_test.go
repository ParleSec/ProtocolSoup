package oauth2

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The tests in this file cover OAuth 2.0 Authorization Server Issuer
// Identification (RFC 9207) for the authorization server at /oauth2.

// RFC 9207 Section 2: "In authorization responses to the client, including
// error responses, an authorization server supporting this specification MUST
// indicate its identity by including the iss parameter in the response." and
// "Its value MUST be a URL that uses the "https" scheme without any query or
// fragment components." Section 2.3: "The issuer identifier included in the
// server's metadata value issuer MUST be identical to the iss parameter's
// value." and "The server MUST indicate its support for the iss parameter by
// setting the metadata parameter
// authorization_response_iss_parameter_supported, defined in Section 3, to
// true."
func TestAuthorizationResponsesNameTheIssuerTheMetadataPublishes(t *testing.T) {
	server := newOAuthAssertionTestServer(t)
	registerConfidentialCodeClient(t, server)
	metadata := authorizationServerMetadata(t, server)
	issuer, _ := metadata["issuer"].(string)
	if supported, ok := metadata["authorization_response_iss_parameter_supported"].(bool); !ok || !supported {
		t.Fatalf("authorization_response_iss_parameter_supported = %#v, want true", metadata["authorization_response_iss_parameter_supported"])
	}

	responses := map[string]url.Values{}

	// The authorization response that carries a code.
	success := authorizeAs(t, server, codeRequest(rfc6749ConfidentialClient, nil))
	if success.Query().Get("code") == "" {
		t.Fatalf("no code in %s", success)
	}
	responses["code response"] = success.Query()

	// An error response the authorization endpoint returns before the
	// resource owner signs in.
	status, location, body := getAuthorize(t, server.server.URL, codeRequest(rfc6749ConfidentialClient, url.Values{"response_type": {"unknown"}}))
	if status != http.StatusFound {
		t.Fatalf("status = %d, body = %s", status, body)
	}
	refused, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	if refused.Query().Get("error") == "" {
		t.Fatalf("no error in %s", location)
	}
	responses["error response in the query"] = refused.Query()

	// An error response of the implicit grant, in the fragment.
	status, location, body = getAuthorize(t, server.server.URL, url.Values{
		"response_type": {"token"},
		"client_id":     {"public-app"},
		"redirect_uri":  {"http://localhost:3000/callback"},
		"scope":         {"a-scope-nobody-registered"},
		"state":         {"csrf-state"},
	})
	if status != http.StatusFound {
		t.Fatalf("status = %d, body = %s", status, body)
	}
	if !strings.Contains(location, "#") {
		t.Fatalf("the implicit error response is not in the fragment: %s", location)
	}
	fragment, err := url.ParseQuery(strings.SplitN(location, "#", 2)[1])
	if err != nil {
		t.Fatal(err)
	}
	if fragment.Get("error") == "" {
		t.Fatalf("no error in %s", location)
	}
	responses["error response in the fragment"] = fragment

	for name, parameters := range responses {
		values := parameters["iss"]
		if len(values) != 1 {
			t.Errorf("%s: iss appears %d times, want once: %v", name, len(values), parameters)
			continue
		}
		iss := values[0]
		if iss != issuer {
			t.Errorf("%s: iss = %q, want the metadata issuer %q", name, iss, issuer)
		}
		parsed, err := url.Parse(iss)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Scheme != "https" || parsed.RawQuery != "" || parsed.Fragment != "" || strings.ContainsAny(iss, "?#") {
			t.Errorf("%s: iss %q is not an https URL without query or fragment components", name, iss)
		}
	}
}
