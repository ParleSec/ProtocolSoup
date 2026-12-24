package oid4vci

import (
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/lookingglass"
	"github.com/ParleSec/ProtocolSoup/pkg/models"
	"github.com/golang-jwt/jwt/v5"
)

const (
	scopeTestClientID    = "oid4vci-scope-client"
	scopeTestRedirectURI = "https://wallet.example/callback"
)

// codeForConfigurations is an authorization code for a public client that
// authorizes the given Credential Configurations, by scope or, with
// authorizationDetails, by authorization_details.
func codeForConfigurations(t *testing.T, env *oid4vciTestEnvironment, scope string, authorizationDetails bool, configurationIDs ...string) string {
	t.Helper()
	env.IDP.RegisterClient(&models.Client{
		ID:           scopeTestClientID,
		Public:       true,
		RedirectURIs: []string{scopeTestRedirectURI},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
	})
	code, err := env.IDP.CreateAuthorizationCode(scopeTestClientID, "alice", scopeTestRedirectURI, scope, "", "", "", "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bind := env.IDP.BindCredentialConfigurationIDs
	if authorizationDetails {
		bind = env.IDP.BindCredentialAuthorizationDetails
	}
	if err := bind(code.Code, configurationIDs); err != nil {
		t.Fatal(err)
	}
	return code.Code
}

// tokenRequest sends a token request as the public client and returns the
// status, the response and the claims of its access token.
func tokenRequest(t *testing.T, env *oid4vciTestEnvironment, sessionID string, form url.Values) (int, map[string]interface{}, jwt.MapClaims) {
	t.Helper()
	form.Set("client_id", scopeTestClientID)
	response := postFormWithHeaders(t, env.Server.URL+"/oid4vci/token", form, map[string]string{"X-Looking-Glass-Session": sessionID})
	status := response.StatusCode
	body := decodeJSONMap(t, response)
	claims := jwt.MapClaims{}
	if accessToken, issued := body["access_token"].(string); issued {
		if _, _, err := jwt.NewParser().ParseUnverified(accessToken, claims); err != nil {
			t.Fatal(err)
		}
	}
	return status, body, claims
}

func redeemCode(t *testing.T, env *oid4vciTestEnvironment, code string) (map[string]interface{}, jwt.MapClaims) {
	t.Helper()
	status, body, claims := tokenRequest(t, env, "", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {scopeTestRedirectURI},
	})
	if status != http.StatusOK {
		t.Fatalf("redeem the code: %d %v", status, body)
	}
	return body, claims
}

// wantGranted checks that the response, the access token and the grant the
// Credential Endpoint reads all name the same scope and configurations.
func wantGranted(t *testing.T, env *oid4vciTestEnvironment, body map[string]interface{}, claims jwt.MapClaims, scope string, configurationIDs ...string) {
	t.Helper()
	if body["scope"] != scope {
		t.Errorf("Token Response scope = %v, want %q", body["scope"], scope)
	}
	if claims["scope"] != scope {
		t.Errorf("access token scope = %v, want %q", claims["scope"], scope)
	}
	var claimed []string
	for _, id := range claims["credential_configuration_ids"].([]interface{}) {
		claimed = append(claimed, id.(string))
	}
	if !slices.Equal(claimed, configurationIDs) {
		t.Errorf("credential_configuration_ids = %v, want %v", claimed, configurationIDs)
	}
	env.Plugin.mu.RLock()
	defer env.Plugin.mu.RUnlock()
	grant := env.Plugin.accessGrants[asString(t, body["access_token"])]
	if grant == nil {
		t.Fatal("no grant is stored for the access token")
	}
	if authorized := sortedSetKeys(grant.CredentialConfigurationIDs); !slices.Equal(authorized, configurationIDs) {
		t.Errorf("the grant authorizes %v, want %v", authorized, configurationIDs)
	}
}

// TestTokenScopeNamesTheAuthorizedCredentials covers RFC 6749 Section 3.3:
// "If the issued access token scope is different from the one requested by the
// client, the authorization server MUST include the "scope" response parameter
// to inform the client of the actual scope granted." The scope is the scope
// value of each Credential Configuration the token authorizes.
func TestTokenScopeNamesTheAuthorizedCredentials(t *testing.T) {
	for name, test := range map[string]struct {
		requested        string
		configurationIDs []string
		want             string
	}{
		"one credential":             {"vc:university_degree", []string{"UniversityDegreeCredential"}, "vc:university_degree"},
		"two credentials":            {"vc:university_degree vc:mdl", []string{"MobileDrivingLicenceMsoMdoc", "UniversityDegreeCredential"}, "vc:mdl vc:university_degree"},
		"an unregistered scope sent": {"vc:mdl not-registered", []string{"MobileDrivingLicenceMsoMdoc"}, "vc:mdl"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnvironment(t)
			defer env.Server.Close()
			body, claims := redeemCode(t, env, codeForConfigurations(t, env, test.requested, false, test.configurationIDs...))
			wantGranted(t, env, body, claims, test.want, test.configurationIDs...)
		})
	}
}

// TestOmittedCredentialScopeUsesTheDefault covers RFC 6749 Section 3.3: "If
// the client omits the scope parameter when requesting authorization, the
// authorization server MUST either process the request using a pre-defined
// default value or fail the request indicating an invalid scope." A
// Pre-Authorized Code and authorization_details name Credential Configurations
// and no scope; the default is the scope values of those configurations.
func TestOmittedCredentialScopeUsesTheDefault(t *testing.T) {
	t.Run("pre-authorized code", func(t *testing.T) {
		env := newTestEnvironment(t)
		defer env.Server.Close()
		offer := decodeJSONMap(t, postJSON(t, env.Server.URL+"/oid4vci/offers/pre-authorized", map[string]interface{}{
			"credential_configuration_ids": []string{"UniversityDegreeCredential"},
		}))
		status, body, claims := tokenRequest(t, env, "", url.Values{
			"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
			"pre-authorized_code": {asString(t, offer["pre_authorized_code"])},
		})
		if status != http.StatusOK {
			t.Fatalf("redeem the pre-authorized code: %d %v", status, body)
		}
		wantGranted(t, env, body, claims, "vc:university_degree", "UniversityDegreeCredential")
	})
	t.Run("authorization_details", func(t *testing.T) {
		env := newTestEnvironment(t)
		defer env.Server.Close()
		body, claims := redeemCode(t, env, codeForConfigurations(t, env, "", true, "MobileDrivingLicenceMsoMdoc"))
		wantGranted(t, env, body, claims, "vc:mdl", "MobileDrivingLicenceMsoMdoc")
	})
}

// TestTokenScopeIsPublished: every scope value an access token can carry is
// one the authorization server and protected resource metadata list, so a
// client can tell which protected resource a token is for.
func TestTokenScopeIsPublished(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()
	published := env.Plugin.ProtectedResources()[0].ScopesSupported
	for id := range env.Plugin.credentialConfigurations {
		scopes := env.Plugin.scopesOf([]string{id})
		if len(scopes) != 1 || !slices.Contains(published, scopes[0]) {
			t.Errorf("%s has scope %v; scopes_supported is %v", id, scopes, published)
		}
	}
	// Configurations that share a scope value name it once.
	if got := env.Plugin.scopesOf([]string{"MobileDrivingLicenceMsoMdoc", "MobileDrivingLicenceMsoMdocHAIP"}); !slices.Equal(got, []string{"vc:mdl"}) {
		t.Errorf("scopes of both mDL configurations = %v, want vc:mdl once", got)
	}
}

// TestCredentialRefreshCannotWidenTheScope covers RFC 6749 Section 6: "The
// requested scope MUST NOT include any scope not originally granted by the
// resource owner, and if omitted is treated as equal to the scope originally
// granted by the resource owner."
func TestCredentialRefreshCannotWidenTheScope(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()
	issued, _ := redeemCode(t, env, codeForConfigurations(t, env, "vc:university_degree", false, "UniversityDegreeCredential"))
	refreshToken := asString(t, issued["refresh_token"])

	for requested, notGranted := range map[string][]string{
		"vc:mdl":                                 {"vc:mdl"},
		"vc:university_degree vc:mdl scim.write": {"vc:mdl", "scim.write"},
		"VC:UNIVERSITY_DEGREE":                   {"VC:UNIVERSITY_DEGREE"},
		"vc:university_degree vc:university_degree_haip": {"vc:university_degree_haip"},
	} {
		session, _, err := env.LookingGlass.CreateSession("oid4vci", "refresh")
		if err != nil {
			t.Fatal(err)
		}
		status, body, _ := tokenRequest(t, env, session.ID, url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "scope": {requested},
		})
		if status != http.StatusBadRequest || body["error"] != "invalid_scope" || body["access_token"] != nil {
			t.Errorf("scope %q: %d %v, want 400 invalid_scope and no token", requested, status, body)
			continue
		}
		stored, _ := env.LookingGlass.GetSession(session.ID)
		if len(stored.Events) != 1 {
			t.Fatalf("scope %q: %d events, want the one refusal", requested, len(stored.Events))
		}
		event := stored.Events[0]
		if event.Type != lookingglass.EventTypeSecurityWarning || !reflect.DeepEqual(event.Data["not_granted"], notGranted) ||
			event.Data["granted_scope"] != "vc:university_degree" || event.Annotations[0].Reference != "RFC 6749 Section 6" {
			t.Errorf("scope %q: event %+v, want a warning that names %v and RFC 6749 Section 6", requested, event, notGranted)
		}
	}

	// The refusals neither consume the refresh token nor change the grant.
	status, body, claims := tokenRequest(t, env, "", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
	if status != http.StatusOK {
		t.Fatalf("refresh with no scope: %d %v", status, body)
	}
	wantGranted(t, env, body, claims, "vc:university_degree", "UniversityDegreeCredential")
}

// TestCredentialRefreshNarrowsTheAuthorization: a refresh for part of the
// granted scope gets a token for only those Credentials (RFC 6749 Section 7:
// the resource server MUST ensure that the token's "scope covers the requested
// resource"), and the grant keeps the scope the resource owner gave.
func TestCredentialRefreshNarrowsTheAuthorization(t *testing.T) {
	env := newTestEnvironment(t)
	defer env.Server.Close()
	granted := []string{"MobileDrivingLicenceMsoMdoc", "UniversityDegreeCredential"}
	issued, _ := redeemCode(t, env, codeForConfigurations(t, env, "", true, granted...))
	refresh := func(scope string) (map[string]interface{}, jwt.MapClaims) {
		t.Helper()
		status, body, claims := tokenRequest(t, env, "", url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {asString(t, issued["refresh_token"])}, "scope": {scope},
		})
		if status != http.StatusOK {
			t.Fatalf("refresh with scope %q: %d %v", scope, status, body)
		}
		return body, claims
	}

	body, claims := refresh("vc:mdl")
	wantGranted(t, env, body, claims, "vc:mdl", "MobileDrivingLicenceMsoMdoc")
	details := body["authorization_details"].([]interface{})
	if len(details) != 1 || details[0].(map[string]interface{})["credential_configuration_id"] != "MobileDrivingLicenceMsoMdoc" {
		t.Errorf("authorization_details = %v, want the mDL alone", details)
	}

	// The University Degree's credential_identifier is still in the grant, but
	// not in this access token.
	var degreeIdentifier string
	for _, detail := range issued["authorization_details"].([]interface{}) {
		if object := detail.(map[string]interface{}); object["credential_configuration_id"] == "UniversityDegreeCredential" {
			degreeIdentifier = object["credential_identifiers"].([]interface{})[0].(string)
		}
	}
	response := postJSONWithHeaders(t, env.Server.URL+"/oid4vci/credential",
		map[string]interface{}{"credential_identifier": degreeIdentifier},
		map[string]string{"Authorization": "Bearer " + asString(t, body["access_token"])})
	refusal := decodeJSONMap(t, response)
	if response.StatusCode != http.StatusBadRequest || refusal["error"] != "unknown_credential_identifier" {
		t.Errorf("credential request outside the scope: %d %v, want 400 unknown_credential_identifier", response.StatusCode, refusal)
	}

	body, claims = refresh("")
	wantGranted(t, env, body, claims, "vc:mdl vc:university_degree", granted...)
}
