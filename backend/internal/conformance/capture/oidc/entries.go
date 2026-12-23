package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"github.com/ParleSec/ProtocolSoup/internal/crypto"
)

// How each OpenID Connect Core 1.0 and OpenID Connect Discovery 1.0
// requirement is demonstrated.

const (
	requestLead = "The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent"
	flowLead    = requestLead + ", signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. "
	pageAnswer  = " The OpenID Provider answers with its sign-in page, so the request was accepted."
	noSession   = " The conformance client holds no session at the OpenID Provider, so this exchange does not show an End-User who is already signed in being asked again. The Go test does."

	// Reasons that apply to one group of requirements.
	decisionIsSignIn  = "On this OpenID Provider the End-User's approval is the sign-in itself, on the page that names the Client and the requested scopes. A capture does not record the sign-in."
	noExpiredIDToken  = "An ID Token is valid for an hour and the run that obtained it has ended by then, so a capture has no expired ID Token to present."
	requestURISupport = "The deployed OpenID Provider supports the request_uri parameter and says so in its configuration, so it does not send this error."
	rotationToken     = "Showing it takes a key rotation between two requests. The rotation endpoint needs the operator's token, which a capture does not hold."
	registeredKey     = "The exchange needs a Client registered with a public key at the Dynamic Client Registration Endpoint. A successful registration returns a registration access token, and a capture leaves no Client behind at the deployed OpenID Provider."

	unknownScope   = "ps_scope_not_understood"
	unsupportedACR = "urn:example:acr:hardware-key"
)

// implicit turns the Authentication Request into one of the Implicit Flow
// that asks for an ID Token only.
var implicit = []change{set("response_type", "id_token"), remove("code_challenge"), remove("code_challenge_method")}

// publicFlow is public-app's Authorization Code Flow with changes applied to
// the Authentication Request.
func publicFlow(name, shows string, check func(ctx context.Context, env *capture.Env, got *issued) error, changes ...change) *capture.Scenario {
	return tokensScenario(name, flowLead+shows, clientID, nil, check, changes...)
}

// page is public-app's Authentication Request with changes applied, answered
// with the sign-in page.
func page(name, sends string, changes ...change) *capture.Scenario {
	return signInPageScenario(name, requestLead+sends+pageAnswer, http.MethodGet, nil, changes...)
}

func conformantRequest() *capture.Scenario {
	return page("authentication-request", ", with response_type code, the client_id, a registered redirect_uri, scope openid, state, nonce and a PKCE code_challenge.")
}

// refused is public-app's Authentication Request with changes applied,
// answered with an error at the Client's redirect_uri.
func refused(name, sends, errorCode string, changes ...change) *capture.Scenario {
	return errorRedirectScenario(name, requestLead+sends+" The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries "+errorCode+" and the state of the request in the query.", refusal{errorCode: errorCode}, nil, changes...)
}

func noOpenIDScope() *capture.Scenario {
	return refused("scope-without-openid", ", with scope profile and no openid scope value.", "invalid_scope", set("scope", "profile"))
}

func promptNoneWithoutSession() *capture.Scenario {
	return refused("prompt-none-without-session", ", with prompt=none and no session at the OpenID Provider. No page is shown.", "login_required", set("prompt", "none"))
}

func implicitWithoutNonce() *capture.Scenario {
	changes := append(append([]change{}, implicit...), remove("nonce"))
	return errorRedirectScenario("implicit-without-nonce",
		requestLead+", with response_type id_token and no nonce. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries invalid_request and the state of the request in the fragment.",
		refusal{errorCode: "invalid_request", fragment: true}, nil, changes...)
}

func unknownClient() *capture.Scenario {
	return notRedirectedScenario("unknown-client",
		requestLead+", with a client_id no Client is registered under. The OpenID Provider answers 400 with an error page and no redirect.",
		set("client_id", "client-that-is-not-registered"))
}

func unregisteredRedirectURI() *capture.Scenario {
	return notRedirectedScenario("redirect-uri-not-registered",
		requestLead+", with a redirect_uri that is the registered value with a path segment added. The OpenID Provider answers 400 with an error page and sends nothing to that URI.",
		setRedirectURI(func(registered string) string { return registered + "/other" }))
}

func essentialACRNotPerformed() *capture.Scenario {
	return refused("essential-acr-not-performed",
		", with a claims parameter that requests acr for the ID Token as an Essential Claim with the value "+unsupportedACR+", an Authentication Context Class this OpenID Provider does not perform.",
		"access_denied", claimsRequest(map[string]any{"id_token": map[string]any{"acr": map[string]any{"essential": true, "value": unsupportedACR}}}))
}

// unsignedRequestObject passes the Authentication Request's own parameters
// by value, as a Request Object with the alg none.
func unsignedRequestObject(env *capture.Env, v url.Values) {
	header, _ := json.Marshal(map[string]any{"alg": "none"})
	payload, _ := json.Marshal(map[string]any{
		"iss":           v.Get("client_id"),
		"aud":           env.BaseURL,
		"response_type": v.Get("response_type"),
		"client_id":     v.Get("client_id"),
		"redirect_uri":  v.Get("redirect_uri"),
		"scope":         v.Get("scope"),
		"state":         v.Get("state"),
		"nonce":         v.Get("nonce"),
	})
	v.Set("request", base64.RawURLEncoding.EncodeToString(header)+"."+base64.RawURLEncoding.EncodeToString(payload)+".")
}

// ---- checks on a Token Response ----

func noCheck(context.Context, *capture.Env, *issued) error { return nil }

// claim returns a check on one Claim of the ID Token.
func claim(name string, test func(env *capture.Env, got *issued, value any) error) func(context.Context, *capture.Env, *issued) error {
	return func(_ context.Context, env *capture.Env, got *issued) error {
		value, present := got.claims[name]
		if !present {
			return fmt.Errorf("the ID Token has no %s Claim", name)
		}
		if err := test(env, got, value); err != nil {
			return fmt.Errorf("the ID Token's %s: %w", name, err)
		}
		return nil
	}
}

func numericDate(_ *capture.Env, _ *issued, value any) error {
	if seconds, ok := value.(float64); !ok || seconds <= 0 {
		return fmt.Errorf("%v is not a NumericDate", value)
	}
	return nil
}

func equals(want func(env *capture.Env, got *issued) string) func(*capture.Env, *issued, any) error {
	return func(env *capture.Env, got *issued, value any) error {
		if text, _ := value.(string); text == "" || text != want(env, got) {
			return fmt.Errorf("%v is not %q", value, want(env, got))
		}
		return nil
	}
}

// signedWithPublishedKey checks the JOSE Header and verifies the signature
// with the key the JWK Set publishes.
func signedWithPublishedKey(ctx context.Context, env *capture.Env, got *issued) error {
	if alg, _ := got.header["alg"].(string); alg != "RS256" {
		return fmt.Errorf("the ID Token's alg is %v, want RS256", got.header["alg"])
	}
	return publishedKey(ctx, env, got)
}

// grantedScope reads the scope member of the Token Response.
func grantedScope(got *issued) ([]string, error) {
	scope, ok := got.tokens["scope"].(string)
	if !ok {
		return nil, fmt.Errorf("the Token Response has no scope member")
	}
	return strings.Fields(scope), nil
}

func scopeWithout(value string) func(context.Context, *capture.Env, *issued) error {
	return func(_ context.Context, _ *capture.Env, got *issued) error {
		granted, err := grantedScope(got)
		if err != nil {
			return err
		}
		for _, scope := range granted {
			if scope == value {
				return fmt.Errorf("the Token Response's scope %v includes %s", granted, value)
			}
		}
		return nil
	}
}

// requestedClaims decodes the id_token member of the request's claims
// parameter.
func requestedClaims(got *issued) (map[string]any, error) {
	var request struct {
		IDToken map[string]any `json:"id_token"`
	}
	if err := json.Unmarshal([]byte(got.request.query.Get("claims")), &request); err != nil {
		return nil, fmt.Errorf("decode the claims parameter: %w", err)
	}
	return request.IDToken, nil
}

// ---- checks on a refreshed ID Token ----

func sameClaim(name string) func(original, refreshed *issued) error {
	return func(original, refreshed *issued) error {
		was, _ := json.Marshal(original.claims[name])
		is, _ := json.Marshal(refreshed.claims[name])
		if original.claims[name] == nil || string(was) != string(is) {
			return fmt.Errorf("the refreshed ID Token's %s is %s; the original's is %s", name, is, was)
		}
		return nil
	}
}

func refreshOf(name, shows string, check func(original, refreshed *issued) error) *capture.Scenario {
	return refreshScenario(name,
		"The conformance client runs demo-app's Authorization Code Flow with scope openid offline_access and prompt=consent, then sends a Refresh Request to the Token Endpoint, authenticating as demo-app. Both Token Responses are recorded, so the two ID Tokens can be compared. "+shows, check)
}

// ---- checks on the configuration ----

func anyConfiguration(*capture.Env, *capture.Response, map[string]any) error { return nil }

func issuerIsTheRequestURL(env *capture.Env, _ *capture.Response, configuration map[string]any) error {
	issuer, _ := configuration["issuer"].(string)
	parsed, err := url.Parse(issuer)
	if err != nil || issuer != env.BaseURL || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("issuer is %q, want %s with no query or fragment", issuer, env.BaseURL)
	}
	return nil
}

func configured(name, shows string, check func(*capture.Env, *capture.Response, map[string]any) error) *capture.Scenario {
	return configurationScenario(name,
		"The conformance client requests the OpenID Provider's configuration the way a Relying Party does: it appends "+providerConfigurationPath+" to the Issuer and sends a GET. "+shows, check)
}

func userInfo(name, method, scope, shows string, check func(env *capture.Env, resp *capture.Response, got *issued) error) *capture.Scenario {
	return userInfoScenario(name,
		"The conformance client obtains an Access Token for public-app with scope "+scope+" through the Authorization Code Flow, which is not recorded, and sends a UserInfo Request by "+method+" with the Access Token in the Authorization header as a Bearer token. "+shows+" The Access Token is revoked before the run ends.",
		method, scope, false, check)
}

func init() {
	// ---- Core Section 2: the ID Token ----
	capture.Register("OIDC-001", passingOnly(publicFlow("id-token-iss",
		"The ID Token in the Token Response carries iss, and its value is the Issuer the OpenID Provider's configuration is published under.",
		claim("iss", equals(func(env *capture.Env, _ *issued) string { return env.BaseURL }))), providerSends))
	capture.Register("OIDC-002", passingOnly(publicFlow("id-token-sub",
		"The ID Token in the Token Response carries sub, a string of at most 255 ASCII characters.",
		claim("sub", func(_ *capture.Env, _ *issued, value any) error {
			sub, _ := value.(string)
			if sub == "" || len(sub) > 255 {
				return fmt.Errorf("%q is not a string of 1 to 255 characters", sub)
			}
			for _, r := range sub {
				if r > 127 {
					return fmt.Errorf("%q is not ASCII", sub)
				}
			}
			return nil
		})), providerSends))
	capture.Register("OIDC-003", passingOnly(publicFlow("id-token-aud",
		"The ID Token in the Token Response carries aud, and public-app's client_id is an audience value.",
		claim("aud", func(_ *capture.Env, got *issued, value any) error {
			if !crypto.AudienceContains(value, got.client.id) {
				return fmt.Errorf("%v does not contain %s", value, got.client.id)
			}
			return nil
		})), providerSends))
	capture.Register("OIDC-004", passingOnly(publicFlow("id-token-exp",
		"The ID Token in the Token Response carries exp, a time after the response.",
		claim("exp", func(_ *capture.Env, _ *issued, value any) error {
			if seconds, ok := value.(float64); !ok || !time.Unix(int64(seconds), 0).After(time.Now()) {
				return fmt.Errorf("%v is not a time in the future", value)
			}
			return nil
		})), providerSends))
	capture.Register("OIDC-005", passingOnly(publicFlow("id-token-iat", "The ID Token in the Token Response carries iat.", claim("iat", numericDate)), providerSends))

	maxAge := func() *capture.Scenario {
		return publicFlow("max-age-returns-auth-time",
			"The Authentication Request carries max_age=3600. The ID Token in the Token Response carries auth_time.",
			claim("auth_time", numericDate), set("max_age", "3600"))
	}
	capture.Register("OIDC-006", passingOnly(maxAge(), providerSends))
	capture.Register("OIDC-007", passingOnly(publicFlow("id-token-nonce",
		"The ID Token in the Token Response carries nonce, with the value the Authentication Request sent.",
		claim("nonce", equals(func(_ *capture.Env, got *issued) string { return got.request.query.Get("nonce") }))), providerSends))

	signed := func(name string) *capture.Scenario {
		return publicFlow(name,
			"It then fetches the JWK Set at the jwks_uri. The ID Token is a JWS with the alg RS256, and its signature verifies with the published key its kid names.",
			signedWithPublishedKey)
	}
	capture.Register("OIDC-008", passingOnly(signed("id-token-signed"), providerSends))
	capture.Register("OIDC-009", passingOnly(signed("id-token-alg-is-not-none"), providerSends))
	capture.Register("OIDC-010", passingOnly(publicFlow("id-token-header-without-key-fields",
		"The JOSE Header of the ID Token in the Token Response has no x5u, x5c, jku or jwk Header Parameter.",
		func(_ context.Context, _ *capture.Env, got *issued) error {
			for _, name := range []string{"x5u", "x5c", "jku", "jwk"} {
				if _, present := got.header[name]; present {
					return fmt.Errorf("the ID Token's JOSE Header carries %s", name)
				}
			}
			return nil
		}), providerSends))

	// ---- Core Section 3.1.2: the Authorization Endpoint ----
	capture.Register("OIDC-011", passingOnly(signInPageScenario("authentication-request-by-post",
		"The conformance client sends public-app's Authentication Request to the Authorization Endpoint by POST, with the parameters form-encoded in the body."+pageAnswer,
		http.MethodPost, nil), noRefusal))
	capture.Register("OIDC-012", entry(conformantRequest(), noOpenIDScope()))
	capture.Register("OIDC-013", passingOnly(publicFlow("scope-value-not-understood",
		"The Authentication Request carries scope openid "+unknownScope+". The request is not refused, and the scope member of the Token Response does not include "+unknownScope+".",
		scopeWithout(unknownScope), set("scope", "openid "+unknownScope)), noRefusal))
	capture.Register("OIDC-014", entry(conformantRequest(), unregisteredRedirectURI()))
	capture.Register("OIDC-015", failingOnly(sessionNotCapture, promptNoneWithoutSession()))

	prompt := func(value, shows string) *capture.Scenario {
		return signInPageScenario("prompt-"+strings.ReplaceAll(value, "_", "-"), requestLead+", with prompt="+value+"."+pageAnswer+shows+noSession, http.MethodGet, nil, set("prompt", value))
	}
	promptLogin := func() *capture.Scenario { return prompt("login", "") }
	capture.Register("OIDC-016", passingOnly(promptLogin(), noRefusal))
	capture.Register("OIDC-017", passingOnly(prompt("consent", " The page names the Client and the requested scopes, and offers Cancel."), noRefusal))
	capture.Register("OIDC-018", passingOnly(prompt("select_account", " The page is where the End-User chooses the account to sign in with."), noRefusal))
	capture.Register("OIDC-019", neither(sessionNotCapture))
	capture.Register("OIDC-020", passingOnly(maxAge(), providerSends))
	capture.Register("OIDC-021", passingOnly(page("ui-locales-not-supported", ", with ui_locales fr-CA cy. The sign-in page is in English.", set("ui_locales", "fr-CA cy")), noRefusal))
	capture.Register("OIDC-022", failingOnly(sessionNotCapture, errorRedirectScenario("id-token-hint-without-session",
		"The conformance client obtains an ID Token for public-app through the Authorization Code Flow, which is not recorded, and passes it as id_token_hint in a new Authentication Request with prompt=none. "+
			"The user agent holds no session, so the End-User the ID Token identifies is not logged in. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries login_required and the state of the request.",
		refusal{errorCode: "login_required"}, ownIDToken(unaltered), set("prompt", "none"))))
	capture.Register("OIDC-023", entry(conformantRequest(),
		refused("unsupported-response-type", ", with the response_type value weird, which OAuth 2.0 and OpenID Connect do not define.", "unsupported_response_type", set("response_type", "weird")),
		unknownClient()))
	capture.Register("OIDC-024", entry(conformantRequest(),
		notRedirectedScenario("no-client-id", requestLead+", without the client_id parameter. The OpenID Provider answers 400 with an error page and no redirect.", remove("client_id")),
		implicitWithoutNonce()))
	capture.Register("OIDC-025", passingOnly(tokensScenario("requested-sub-of-the-end-user",
		"The conformance client first learns the demo user's sub from an ID Token for public-app, obtained through an Authorization Code Flow that is not recorded. "+
			"It then sends public-app's Authentication Request with a claims parameter that requests that sub value for the ID Token, signs in as the same demo user, and redeems the Authorization Code. The ID Token carries the requested sub.",
		clientID, ownSubject, func(_ context.Context, _ *capture.Env, got *issued) error {
			requested, err := requestedClaims(got)
			if err != nil {
				return err
			}
			sub, _ := requested["sub"].(map[string]any)
			if sub == nil || got.claims["sub"] != sub["value"] {
				return fmt.Errorf("the ID Token's sub is %v; the request asked for %v", got.claims["sub"], sub["value"])
			}
			return nil
		}), "The refusal this requirement calls for answers the sign-in of a different End-User. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message."))
	capture.Register("OIDC-026", neither(signInNotCapture))
	capture.Register("OIDC-027", entry(
		signInPageScenario("id-token-hint-issued-by-the-provider",
			"The conformance client obtains an ID Token for public-app through the Authorization Code Flow, which is not recorded, and passes it as id_token_hint in a new Authentication Request."+pageAnswer,
			http.MethodGet, ownIDToken(unaltered)),
		errorRedirectScenario("id-token-hint-with-another-signature",
			"The conformance client obtains an ID Token for public-app through the Authorization Code Flow, which is not recorded, replaces the first character of its JWS Signature, and passes the result as id_token_hint in a new Authentication Request. "+
				"The value is no longer a token this OpenID Provider signed. The OpenID Provider answers with a 302 redirect to the Client's redirect_uri that carries invalid_request and the state of the request.",
			refusal{errorCode: "invalid_request"}, ownIDToken(otherSignature))))
	capture.Register("OIDC-028", neither(noExpiredIDToken))
	capture.Register("OIDC-029", passingOnly(page("unrecognized-request-parameter",
		", with an added parameter named unrecognized_parameter that no specification defines.", set("unrecognized_parameter", "value")), noRefusal))
	capture.Register("OIDC-030", neither(sessionNotCapture))
	capture.Register("OIDC-031", failingOnly(sessionNotCapture, promptNoneWithoutSession()))
	capture.Register("OIDC-032", failingOnly(decisionIsSignIn, cancelScenario("end-user-cancels",
		requestLead+" and receives the sign-in page, which names the Client and the requested scopes. As the End-User it chooses Cancel, which posts the form with user_action=cancel and no credentials. "+
			"The OpenID Provider releases nothing: it answers with a 302 redirect to the Client's redirect_uri that carries access_denied and the state of the request.")))
	capture.Register("OIDC-033", neither(signInNotCapture))
	capture.Register("OIDC-034", failingOnly(errorResponse, unregisteredRedirectURI(), unknownClient()))
	capture.Register("OIDC-035", failingOnly(errorResponse, noOpenIDScope()))

	// ---- Core Section 3.1.3: the Token Endpoint ----
	confidentialFlow := func(name, shows string) *capture.Scenario {
		return tokensScenario(name,
			"The conformance client sends demo-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint, authenticating as demo-app with HTTP Basic. "+shows,
			confidentialClientID, nil, noCheck)
	}
	capture.Register("OIDC-036", entry(
		confidentialFlow("confidential-client-authenticates", "The Token Endpoint issues the tokens."),
		unauthenticatedClientScenario("confidential-client-without-authentication",
			"The conformance client obtains an Authorization Code for demo-app, a Confidential Client, without recording it, and sends the Token Request with demo-app's client_id in the body and no Client Authentication. The Token Endpoint answers 401 invalid_client.")))
	capture.Register("OIDC-037", entry(
		confidentialFlow("code-redeemed-by-its-client", "The code was issued to demo-app and demo-app redeems it."),
		otherClientScenario("code-issued-to-another-client",
			"The conformance client obtains an Authorization Code for public-app without recording it, and sends the Token Request as demo-app, which authenticates with HTTP Basic. The code was not issued to the authenticated Client, and the Token Endpoint answers 400 invalid_grant.")))
	capture.Register("OIDC-038", entry(
		publicFlow("code-redeemed-once", "The code is presented once and the Token Endpoint issues the tokens.", noCheck),
		codeReplayScenario("code-redeemed-twice",
			"The conformance client obtains an Authorization Code for public-app and redeems it, without recording either step. It then sends the same Token Request again. The Token Endpoint answers 400 invalid_grant. The tokens of the first redemption are revoked before the run ends.")))
	capture.Register("OIDC-039", passingOnly(publicFlow("token-type-bearer",
		"The Token Request carries no DPoP proof, so no other Token Type is negotiated, and the token_type of the Token Response is Bearer.",
		func(_ context.Context, _ *capture.Env, got *issued) error {
			if got.tokens["token_type"] != "Bearer" {
				return fmt.Errorf("token_type is %v, want Bearer", got.tokens["token_type"])
			}
			return nil
		}), providerSends))
	capture.Register("OIDC-040", passingOnly(publicFlow("token-response-id-token", "The Token Response carries id_token beside access_token.", noCheck), providerSends))
	capture.Register("OIDC-041", passingOnly(publicFlow("token-response-no-store",
		"The Token Response carries tokens and is sent with the header Cache-Control: no-store.",
		func(_ context.Context, _ *capture.Env, got *issued) error {
			if value := got.response.Header.Get("Cache-Control"); value != "no-store" {
				return fmt.Errorf("Cache-Control is %q, want no-store", value)
			}
			return nil
		}), providerSends))

	// ---- Core Sections 3.2 and 3.3: the Implicit and Hybrid Flows ----
	capture.Register("OIDC-042", entry(
		signInPageScenario("implicit-request-with-nonce", requestLead+", with response_type id_token and a nonce."+pageAnswer, http.MethodGet, nil, implicit...),
		implicitWithoutNonce()))
	capture.Register("OIDC-043", failingOnly(errorResponse, implicitWithoutNonce()))
	for _, id := range []string{"OIDC-044", "OIDC-045", "OIDC-046", "OIDC-047", "OIDC-048", "OIDC-049"} {
		capture.Register(id, neither(signInNotCapture))
	}

	// ---- Core Sections 5.2 and 5.3: Claims and the UserInfo Endpoint ----
	capture.Register("OIDC-050", passingOnly(page("claims-locales-not-supported", ", with claims_locales fr-CA cy. The OpenID Provider holds its Claims in one language.", set("claims_locales", "fr-CA cy")), noRefusal))
	jsonObject := func(_ *capture.Env, resp *capture.Response, _ *issued) error {
		_, err := userInfoClaims(resp)
		return err
	}
	capture.Register("OIDC-051", passingOnly(userInfo("userinfo-by-post", http.MethodPost, "openid", "The UserInfo Endpoint answers 200 with the Claims.", jsonObject), noRefusal))
	capture.Register("OIDC-052", entry(
		userInfo("userinfo-with-bearer-token", http.MethodGet, "openid", "The UserInfo Endpoint answers 200 with the Claims.", jsonObject),
		noAccessTokenScenario("userinfo-without-access-token", "The conformance client sends a UserInfo Request with no Access Token. The UserInfo Endpoint answers 401 with a WWW-Authenticate: Bearer challenge.")))
	capture.Register("OIDC-053", passingOnly(userInfoScenario("userinfo-cross-origin",
		"The conformance client obtains an Access Token for public-app through the Authorization Code Flow, which is not recorded, and sends the UserInfo Request a browser-based Client at an allowed origin sends: a GET with the Access Token as a Bearer token and an Origin header. "+
			"The response names that origin in Access-Control-Allow-Origin, so a browser lets the Client read it. The Access Token is revoked before the run ends.",
		http.MethodGet, "openid", true, func(env *capture.Env, resp *capture.Response, _ *issued) error { return allowsOrigin(env, resp) }), noRefusal))
	capture.Register("OIDC-054", passingOnly(userInfo("userinfo-json-object", http.MethodGet, "openid profile email",
		"The body of the UserInfo Response is one JSON object whose members are the Claims.", jsonObject), providerSends))
	capture.Register("OIDC-055", passingOnly(userInfo("userinfo-omits-claims-not-returned", http.MethodGet, "openid",
		"The scope asks for no profile or email Claims. The UserInfo Response leaves those Claim Names out, and no member has a null or empty string value.",
		func(_ *capture.Env, resp *capture.Response, _ *issued) error {
			claims, err := userInfoClaims(resp)
			if err != nil {
				return err
			}
			for name, value := range claims {
				if value == nil || value == "" {
					return fmt.Errorf("the UserInfo Response carries %s with a null or empty string value", name)
				}
			}
			for _, name := range []string{"name", "email"} {
				if _, present := claims[name]; present {
					return fmt.Errorf("the UserInfo Response carries %s, which scope openid does not request", name)
				}
			}
			return nil
		}), providerSends))
	capture.Register("OIDC-056", passingOnly(userInfo("userinfo-sub", http.MethodGet, "openid",
		"The UserInfo Response carries sub, with the value of the sub Claim of the ID Token issued with the Access Token.",
		func(_ *capture.Env, resp *capture.Response, got *issued) error {
			claims, err := userInfoClaims(resp)
			if err != nil {
				return err
			}
			if sub, _ := claims["sub"].(string); sub == "" || sub != got.claims["sub"] {
				return fmt.Errorf("the UserInfo Response's sub is %v; the ID Token's is %v", claims["sub"], got.claims["sub"])
			}
			return nil
		}), providerSends))
	capture.Register("OIDC-057", passingOnly(userInfo("userinfo-content-type", http.MethodGet, "openid",
		"The UserInfo Response is a JSON object and its Content-Type is application/json.", jsonObject), providerSends))
	capture.Register("OIDC-058", neither(registeredClient))
	capture.Register("OIDC-059", neither(registeredClient))

	// ---- Core Section 5.5: the claims request parameter ----
	capture.Register("OIDC-060", passingOnly(page("claims-request-with-unknown-member",
		", with a claims parameter that has an id_token member and a second top-level member, ps_member_not_understood, that no specification defines.",
		claimsRequest(map[string]any{"id_token": map[string]any{"auth_time": nil}, "ps_member_not_understood": map[string]any{"auth_time": nil}})), noRefusal))
	capture.Register("OIDC-061", entry(
		page("claims-request-null-and-object", ", with a claims parameter whose id_token member requests auth_time with null and acr with a JSON object.",
			claimsRequest(map[string]any{"id_token": map[string]any{"auth_time": nil, "acr": map[string]any{"essential": false}}})),
		refused("claims-request-member-not-an-object", ", with a claims parameter whose id_token member requests auth_time with the string yes, which is neither null nor a JSON object.", "invalid_request",
			claimsRequest(map[string]any{"id_token": map[string]any{"auth_time": "yes"}}))))
	capture.Register("OIDC-062", passingOnly(publicFlow("essential-claim-not-available",
		"The Authentication Request carries a claims parameter that requests http://example.info/claims/groups for the ID Token as an Essential Claim. The OpenID Provider holds no such Claim for any End-User. The request is not refused, and the ID Token is issued without the Claim.",
		func(_ context.Context, _ *capture.Env, got *issued) error {
			if _, present := got.claims[unavailableClaim]; present {
				return fmt.Errorf("the ID Token carries %s, which the OpenID Provider has no value for", unavailableClaim)
			}
			return nil
		}, claimsRequest(map[string]any{"id_token": map[string]any{unavailableClaim: map[string]any{"essential": true}}})), noRefusal))
	capture.Register("OIDC-063", neither(signInNotCapture))
	capture.Register("OIDC-064", passingOnly(page("claim-request-with-unknown-member",
		", with a claims parameter that requests auth_time for the ID Token with essential true and a second member, ps_member_not_understood, that no specification defines.",
		claimsRequest(map[string]any{"id_token": map[string]any{"auth_time": map[string]any{"essential": true, "ps_member_not_understood": "value"}}})), noRefusal))
	capture.Register("OIDC-065", entry(
		tokensScenario("essential-acr-returned",
			"The conformance client reads acr_values_supported from the OpenID Provider's configuration, without recording it, and sends public-app's Authentication Request with a claims parameter that requests acr for the ID Token as an Essential Claim with that value. "+
				"It signs in as a demo user and redeems the Authorization Code. The ID Token's acr is the requested value.",
			clientID, withACR(func(acr string) change {
				return claimsRequest(map[string]any{"id_token": map[string]any{"acr": map[string]any{"essential": true, "values": []string{acr}}}})
			}), func(_ context.Context, _ *capture.Env, got *issued) error {
				requested, err := requestedClaims(got)
				if err != nil {
					return err
				}
				acr, _ := requested["acr"].(map[string]any)
				values, _ := acr["values"].([]any)
				if len(values) != 1 || got.claims["acr"] != values[0] {
					return fmt.Errorf("the ID Token's acr is %v; the request asked for %v", got.claims["acr"], values)
				}
				return nil
			}),
		essentialACRNotPerformed()))
	capture.Register("OIDC-066", failingOnly(errorResponse, essentialACRNotPerformed()))
	capture.Register("OIDC-067", passingOnly(publicFlow("voluntary-acr-not-performed",
		"The Authentication Request carries a claims parameter that requests acr for the ID Token as a Voluntary Claim with the value "+unsupportedACR+", an Authentication Context Class this OpenID Provider does not perform. "+
			"The request is not refused, and the ID Token's acr is the class of the authentication that took place.",
		func(ctx context.Context, env *capture.Env, got *issued) error {
			performed, err := supportedACR(ctx, env)
			if err != nil {
				return err
			}
			if got.claims["acr"] != performed {
				return fmt.Errorf("the ID Token's acr is %v, want %s", got.claims["acr"], performed)
			}
			return nil
		}, claimsRequest(map[string]any{"id_token": map[string]any{"acr": map[string]any{"values": []string{unsupportedACR}}}})), noRefusal))

	// ---- Core Section 6: Request Objects ----
	capture.Register("OIDC-068", failingOnly(errorResponse, refused("request-object-by-value",
		", with a request parameter: a Request Object with the alg none that repeats the request's own parameters. This OpenID Provider's configuration says request_parameter_supported false.",
		"request_not_supported", unsignedRequestObject)))
	capture.Register("OIDC-069", neither(requestURISupport))
	capture.Register("OIDC-070", neither(requestObjectHost))
	capture.Register("OIDC-071", neither(requestObjectHost))

	// ---- Core Sections 8 to 10: Subject Identifiers, Client Authentication, keys ----
	capture.Register("OIDC-072", passingOnly(configured("subject-types-supported",
		"The document lists the Subject Identifier types the OpenID Provider supports in subject_types_supported.",
		member("subject_types_supported", listing("public"))), providerSends))
	capture.Register("OIDC-073", neither(registeredClient))
	capture.Register("OIDC-074", failingOnly(registeredClient, registrationRefusedScenario("pairwise-hosts-without-sector-identifier",
		"The conformance client sends a Client Registration Request with subject_type pairwise and two redirect_uris on different hosts, and no sector_identifier_uri. "+
			"The Registration Endpoint answers 400 invalid_client_metadata and registers nothing.",
		"invalid_client_metadata",
		fixed(map[string]any{
			"redirect_uris": []string{"https://one.example/callback", "https://two.example/callback"},
			"subject_type":  "pairwise",
		}))))
	capture.Register("OIDC-075", neither(registeredKey))
	capture.Register("OIDC-076", neither(registeredKey))
	capture.Register("OIDC-077", passingOnly(signed("id-token-key-in-jwk-set"), providerSends))
	capture.Register("OIDC-078", neither(rotationToken))

	// ---- Core Section 11: offline access ----
	capture.Register("OIDC-079", passingOnly(tokensScenario("offline-access-with-consent",
		"The conformance client sends demo-app's Authentication Request with scope openid offline_access and prompt=consent, as the End-User's user agent. The sign-in page lists offline_access among the requested scopes. "+
			"It signs in as a demo user, which is the End-User's consent, and redeems the Authorization Code. The Token Response carries a refresh_token and its scope includes offline_access.",
		confidentialClientID, nil, func(_ context.Context, _ *capture.Env, got *issued) error {
			granted, err := grantedScope(got)
			if err != nil {
				return err
			}
			if refreshToken, _ := got.tokens["refresh_token"].(string); refreshToken == "" {
				return fmt.Errorf("the Token Response carries no refresh_token")
			}
			for _, scope := range granted {
				if scope == "offline_access" {
					return nil
				}
			}
			return fmt.Errorf("the Token Response's scope %v does not include offline_access", granted)
		}, offlineAccess...), noRefusal))
	capture.Register("OIDC-080", passingOnly(tokensScenario("offline-access-without-consent",
		"The conformance client sends demo-app's Authentication Request with scope openid offline_access and no prompt parameter, signs in as a demo user, and redeems the Authorization Code. "+
			"The request is not refused, and the scope of the Token Response does not include offline_access.",
		confidentialClientID, nil, scopeWithout("offline_access"), set("scope", "openid offline_access")), noRefusal))
	capture.Register("OIDC-081", neither(signInNotCapture))

	// ---- Core Section 12: Refresh Tokens ----
	capture.Register("OIDC-082", entry(
		refreshOf("refresh-by-the-client-it-was-issued-to", "The Token Endpoint issues new tokens to the Client the Refresh Token was issued to.", func(_, _ *issued) error { return nil }),
		otherClientRefreshScenario("refresh-token-presented-by-another-client",
			"The conformance client obtains a Refresh Token for demo-app through the Authorization Code Flow, which is not recorded, and sends a Refresh Request for it as public-app. "+
				"The Refresh Token was not issued to that Client, and the Token Endpoint answers 400 invalid_grant. The tokens are revoked before the run ends.")))
	capture.Register("OIDC-083", passingOnly(refreshOf("refreshed-id-token-iss", "The iss of the refreshed ID Token is the iss of the original.", sameClaim("iss")), providerSends))
	capture.Register("OIDC-084", passingOnly(refreshOf("refreshed-id-token-sub", "The sub of the refreshed ID Token is the sub of the original.", sameClaim("sub")), providerSends))
	capture.Register("OIDC-085", passingOnly(refreshOf("refreshed-id-token-iat", "The iat of the refreshed ID Token is later than the original's: it is the time of the refresh.",
		func(original, refreshed *issued) error {
			was, _ := original.claims["iat"].(float64)
			is, _ := refreshed.claims["iat"].(float64)
			if is <= was || time.Since(time.Unix(int64(is), 0)) > time.Minute {
				return fmt.Errorf("the refreshed ID Token's iat is %v and the original's %v; the refresh was just now", is, was)
			}
			return nil
		}), providerSends))
	capture.Register("OIDC-086", passingOnly(refreshOf("refreshed-id-token-aud", "The aud of the refreshed ID Token is the aud of the original.", sameClaim("aud")), providerSends))
	capture.Register("OIDC-087", passingOnly(refreshOf("refreshed-id-token-auth-time", "The auth_time of the refreshed ID Token is the auth_time of the original, the time the End-User signed in.", sameClaim("auth_time")), providerSends))
	capture.Register("OIDC-088", passingOnly(refreshOf("refreshed-id-token-without-nonce", "The original ID Token carries the nonce of the Authentication Request. The refreshed ID Token has no nonce Claim.",
		func(original, refreshed *issued) error {
			if original.claims["nonce"] != original.request.query.Get("nonce") {
				return fmt.Errorf("the original ID Token's nonce is %v", original.claims["nonce"])
			}
			if nonce, present := refreshed.claims["nonce"]; present {
				return fmt.Errorf("the refreshed ID Token carries the nonce %v", nonce)
			}
			return nil
		}), providerSends))

	// ---- Core Section 15.1 and 16.22 ----
	capture.Register("OIDC-089", passingOnly(signed("id-token-signed-with-rs256"), providerSends))
	capture.Register("OIDC-090", entry(promptLogin(), promptNoneWithoutSession()))
	capture.Register("OIDC-091", passingOnly(page("display-popup", ", with display=popup. This OpenID Provider shows the same page for every display value.", set("display", "popup")), noRefusal))
	capture.Register("OIDC-092", passingOnly(page("ui-locales-and-claims-locales", ", with ui_locales fr-CA cy and claims_locales fr-CA cy.",
		set("ui_locales", "fr-CA cy"), set("claims_locales", "fr-CA cy")), noRefusal))
	capture.Register("OIDC-093", passingOnly(publicFlow("essential-auth-time",
		"The Authentication Request carries a claims parameter that requests auth_time for the ID Token as an Essential Claim. The ID Token in the Token Response carries auth_time.",
		claim("auth_time", numericDate), claimsRequest(map[string]any{"id_token": map[string]any{"auth_time": map[string]any{"essential": true}}})), providerSends))
	capture.Register("OIDC-094", neither(sessionNotCapture))
	capture.Register("OIDC-095", passingOnly(tokensScenario("acr-values-requested",
		"The conformance client reads acr_values_supported from the OpenID Provider's configuration, without recording it, and sends public-app's Authentication Request with that value in acr_values. "+
			"It signs in as a demo user and redeems the Authorization Code. The request is not refused, and the ID Token's acr is the requested value.",
		clientID, withACR(func(acr string) change { return set("acr_values", acr) }),
		func(_ context.Context, _ *capture.Env, got *issued) error {
			if acr, _ := got.claims["acr"].(string); acr == "" || acr != got.request.query.Get("acr_values") {
				return fmt.Errorf("the ID Token's acr is %v; acr_values asked for %s", got.claims["acr"], got.request.query.Get("acr_values"))
			}
			return nil
		}), noRefusal))
	capture.Register("OIDC-096", failingOnly(signInNotCapture+" The error response shows the status code of a redirect to the Redirection URI without one.", noOpenIDScope()))

	// ---- Core Sections 3.1.2.3 and 6.2: rows added after the first pass ----
	capture.Register("OIDC-097", entry(
		unframedPageScenario("sign-in-page-forbids-framing",
			requestLead+" and receives the sign-in page. The response carries X-Frame-Options: DENY and Content-Security-Policy: frame-ancestors 'none', so no other page can put the sign-in page in a frame."),
		crossSiteSubmissionScenario("sign-in-form-posted-from-another-site",
			requestLead+" and receives the sign-in page. It then posts the page's form with user_action=cancel and no credentials, marked the way a browser marks a form that another site posted: "+
				"Sec-Fetch-Site: cross-site and an Origin that is not the OpenID Provider's. The OpenID Provider answers 403 and redirects nowhere.")))
	capture.Register("OIDC-098", neither(requestObjectHost))
	capture.Register("OIDC-099", neither(requestObjectHost))

	// ---- Discovery Section 3: OpenID Provider Metadata ----
	capture.Register("OIDD-001", passingOnly(configured("configuration-issuer",
		"The document's issuer is the Issuer the request URL was built from: a URL with no query or fragment component.", issuerIsTheRequestURL), providerSends))
	for id, name := range map[string]string{
		"OIDD-002": "authorization_endpoint",
		"OIDD-003": "token_endpoint",
		"OIDD-004": "userinfo_endpoint",
		"OIDD-005": "jwks_uri",
		"OIDD-006": "registration_endpoint",
	} {
		capture.Register(id, passingOnly(configured("configuration-"+strings.ReplaceAll(name, "_", "-"),
			"The document carries "+name+", a URL at the Issuer's own origin with the Issuer's scheme.", member(name, endpointURL)), providerSends))
	}
	lists := func(id, name, shows string, want ...string) {
		capture.Register(id, passingOnly(configured("configuration-"+strings.ReplaceAll(name, "_", "-"), shows, member(name, listing(want...))), providerSends))
	}
	lists("OIDD-007", "scopes_supported", "The document lists the scope values the OpenID Provider supports in scopes_supported, openid among them.", "openid")
	lists("OIDD-008", "response_types_supported", "The document's response_types_supported includes code, id_token and id_token token.", "code", "id_token", "id_token token")
	lists("OIDD-009", "grant_types_supported", "The document's grant_types_supported includes authorization_code and implicit.", "authorization_code", "implicit")
	lists("OIDD-010", "subject_types_supported", "The document carries subject_types_supported, and public is in it.", "public")
	lists("OIDD-011", "id_token_signing_alg_values_supported", "The document's id_token_signing_alg_values_supported includes RS256.", "RS256")
	lists("OIDD-012", "request_object_signing_alg_values_supported", "The document's request_object_signing_alg_values_supported includes none and RS256.", "none", "RS256")
	capture.Register("OIDD-013", passingOnly(configured("configuration-token-endpoint-auth-signing-alg-values-supported",
		"The document's token_endpoint_auth_signing_alg_values_supported includes RS256 and does not include none.",
		member("token_endpoint_auth_signing_alg_values_supported", func(env *capture.Env, value any) error {
			if err := listing("RS256")(env, value); err != nil {
				return err
			}
			for _, alg := range value.([]any) {
				if alg == "none" {
					return fmt.Errorf("%v includes none", value)
				}
			}
			return nil
		})), providerSends))
	lists("OIDD-014", "claims_supported", "The document lists the Claim Names the OpenID Provider can supply in claims_supported, sub among them.", "sub")
	capture.Register("OIDD-015", passingOnly(crossOriginScenario("jwk-set-cross-origin",
		"The conformance client sends the request a browser-based Client at an allowed origin sends for the JWK Set: a GET of the jwks_uri with an Origin header. The response names that origin in Access-Control-Allow-Origin, so a browser lets the Client read it.",
		jwksPath), noRefusal))
	capture.Register("OIDD-016", passingOnly(noCORSAtAuthorizationScenario("authorization-endpoint-without-cors",
		requestLead+", with an Origin header added, as a cross-origin script would send it. The OpenID Provider answers with its sign-in page and no Access-Control response header, so a browser does not let a script on another origin read the response."), noRefusal))

	// ---- Discovery Section 4: obtaining the configuration ----
	capture.Register("OIDD-017", entry(
		configured("configuration-at-the-issuers-location", "The document is there, and its issuer is the Issuer the path was appended to.", issuerIsTheRequestURL),
		refusedRequestScenario("configuration-under-the-oidc-prefix",
			"The conformance client requests /oidc"+providerConfigurationPath+", the location an Issuer ending in /oidc would publish at. This OpenID Provider's Issuer has no path, and it answers 404.",
			http.MethodGet, "/oidc"+providerConfigurationPath, http.StatusNotFound)))
	capture.Register("OIDD-018", passingOnly(configured("configuration-content-type", "The response's Content-Type is application/json and its body is a JSON document.", anyConfiguration), providerSends))
	capture.Register("OIDD-019", passingOnly(crossOriginScenario("configuration-cross-origin",
		"The conformance client sends the request a browser-based Client at an allowed origin sends for the OpenID Provider's configuration: a GET with an Origin header. The response names that origin in Access-Control-Allow-Origin, so a browser lets the Client read it.",
		providerConfigurationPath), noRefusal))
	capture.Register("OIDD-020", entry(
		configured("configuration-by-get", "The OpenID Provider answers the GET with the document.", anyConfiguration),
		refusedRequestScenario("configuration-by-post",
			"The conformance client sends a POST to "+providerConfigurationPath+" of the Issuer. The OpenID Provider answers 405 and serves no document.",
			http.MethodPost, providerConfigurationPath, http.StatusMethodNotAllowed)))
	capture.Register("OIDD-021", passingOnly(configured("configuration-response", "The response is 200 OK with the Content-Type application/json, and its body is one JSON object whose members are metadata values.", anyConfiguration), providerSends))
	capture.Register("OIDD-022", passingOnly(configured("configuration-without-empty-arrays", "No member of the document is an array with zero elements.",
		func(_ *capture.Env, _ *capture.Response, configuration map[string]any) error {
			for name, value := range configuration {
				if elements, ok := value.([]any); ok && len(elements) == 0 {
					return fmt.Errorf("%s is an array with zero elements", name)
				}
			}
			return nil
		}), providerSends))
	capture.Register("OIDD-023", passingOnly(configured("configuration-issuer-is-the-request-prefix",
		"The document's issuer is identical to the URL that "+providerConfigurationPath+" was appended to.", issuerIsTheRequestURL), providerSends))
	capture.Register("OIDD-024", passingOnly(publicFlow("id-token-iss-is-the-configuration-issuer",
		"It then requests the OpenID Provider's configuration. The iss of the ID Token is identical to the issuer of the configuration.",
		func(ctx context.Context, env *capture.Env, got *issued) error {
			resp, err := capture.FetchMetadata(ctx, env, env.BaseURL+providerConfigurationPath)
			if err != nil {
				return err
			}
			configuration, err := resp.JSON()
			if err != nil {
				return err
			}
			if issuer, _ := configuration["issuer"].(string); issuer == "" || got.claims["iss"] != issuer {
				return fmt.Errorf("the ID Token's iss is %v; the configuration's issuer is %v", got.claims["iss"], configuration["issuer"])
			}
			return nil
		}), providerSends))
}
