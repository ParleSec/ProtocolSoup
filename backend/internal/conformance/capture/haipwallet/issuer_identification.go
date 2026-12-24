package haipwallet

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

// The hosted wallet as an OAuth client of RFC 8414 (Authorization Server
// Metadata) and RFC 9207 (Authorization Server Issuer Identification).
//
// Passing cases run the wallet's authorization_code issuance against the
// issuer. In the failing cases of RFC 9207 the conformance client plays the
// user agent of a mix-up: it delivers to the wallet's callback an
// authorization response the authorization server never sent. The failing
// cases of RFC 8414 point the wallet at the conformance counterparty.

const (
	stepAuthorizationServerMetadata = "Fetch Authorization Server Metadata"
	wellKnownAuthorizationServer    = "/.well-known/oauth-authorization-server"

	ownRequest = "The requirement governs a request the wallet sends itself. No message a peer sends the wallet is refused under it."
)

const pushedThenCompleted = "The conformance client has the issuer create an authorization_code offer for the " + haipConfigurationID + " configuration and asks the hosted wallet to import it. " +
	"The wallet fetches the authorization server's metadata and pushes its Authorization Request. The conformance client then signs in at the Mock IdP as the End-User and delivers the Authorization Response to the wallet's callback. " +
	"The End-User's sign-in is not recorded; the callback request and every hop the wallet made are. "

const pushedThenForged = "The conformance client has the issuer create an authorization_code offer for the " + haipConfigurationID + " configuration and asks the hosted wallet to import it. " +
	"The wallet fetches the authorization server's metadata, which announces authorization_response_iss_parameter_supported, and pushes its Authorization Request. " +
	"The conformance client, as the user agent in a mix-up, then delivers to the wallet's callback a response the authorization server never sent, carrying the state of the wallet's request. "

func init() {
	wallet := func(name, description string, expected conformance.ArtefactOutcome, run func(context.Context, *capture.Env) (conformance.ArtefactOutcome, error)) *capture.Scenario {
		return &capture.Scenario{Name: name, Description: description, Actor: conformance.ActorHostedWallet, Expected: expected, Run: run}
	}
	mixUp := func(name, description string, forge func(issuer string, response url.Values), wantText string) *capture.Scenario {
		return &capture.Scenario{
			Name: name, Description: pushedThenForged + description,
			Actor: conformance.ActorConformanceClient, Expected: conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return forgedResponse(ctx, env, forge, wantText)
			},
		}
	}
	counterparty := func(name, description string, expected conformance.ArtefactOutcome, run func(context.Context, *capture.Env) (conformance.ArtefactOutcome, error)) *capture.Scenario {
		return &capture.Scenario{Name: name, Description: description, Actor: conformance.ActorCounterparty, Expected: expected, Run: run}
	}
	unavailable := func(kind conformance.ArtefactKind, reason string) map[conformance.ArtefactKind]string {
		return map[conformance.ArtefactKind]string{kind: reason}
	}

	metadataQueried := func(name, sentence string) *capture.Scenario {
		return wallet(name,
			"The conformance client has the issuer create an authorization_code offer for the "+haipConfigurationID+" configuration and asks the hosted wallet to import it. The issuer's authorization server has the issuer identifier formed by the origin and the path /oid4vci. "+sentence,
			conformance.OutcomeAccepted, metadataUsed)
	}
	issuerMismatch := func() *capture.Scenario {
		return counterparty("counterparty-metadata-names-another-issuer",
			"The conformance client asks the hosted wallet to import from the counterparty's asm-017 issuer. The wallet forms the metadata location from the authorization server's identifier and fetches it. The document's issuer value is that identifier followed by a slash, so the two are not identical. The wallet uses nothing from the document and stops.",
			conformance.OutcomeRejected, counterpartyIssuerMismatch)
	}

	capture.RegisterWallet("ASM-015", capture.Entry{
		Passing:     metadataQueried("metadata-queried-with-get", "The wallet queries the metadata document with an HTTP GET request at the well-known location and goes on to push its Authorization Request to the endpoint the document names."),
		Unavailable: unavailable(conformance.KindFailing, ownRequest),
	})
	capture.RegisterWallet("ASM-016", capture.Entry{
		Passing: counterparty("identifier-with-a-terminating-slash",
			"The conformance client asks the hosted wallet to import from the counterparty's asm-016 issuer, whose Credential Issuer metadata lists an authorization server identifier that ends in a slash. The wallet removes that terminating slash before it inserts the well-known string, and queries the one location RFC 8414 gives. The counterparty answers only there, with a document whose issuer is the identifier as listed, and the wallet goes on to build its authorization request.",
			conformance.OutcomeAccepted, counterpartySlashedIdentifier),
		Unavailable: unavailable(conformance.KindFailing, ownRequest),
	})
	capture.RegisterWallet("ASM-017", capture.Entry{
		Passing: metadataQueried("metadata-with-the-identical-issuer", "The issuer value of the metadata document is identical to that identifier, and the wallet uses the document: it pushes its Authorization Request to the endpoint it names."),
		Failing: []*capture.Scenario{issuerMismatch()},
	})
	capture.RegisterWallet("ASM-018", capture.Entry{
		Passing: metadataQueried("issuer-equal-code-point-for-code-point", "The issuer value of the metadata document equals that identifier code point for code point, and the wallet uses the document."),
		Failing: []*capture.Scenario{issuerMismatch()},
	})
	capture.RegisterWallet("ASM-019", capture.Entry{
		Passing:     metadataQueried("issuer-compared-as-received", "The wallet compares the issuer value of the metadata document with that identifier as each was received, finds them identical and uses the document."),
		Unavailable: unavailable(conformance.KindFailing, "No issuer identifier in a capture has a character with more than one Unicode form, so no exchange shows two strings that only Unicode Normalization would make equal. The self-test compares a precomposed and a decomposed form of the same text and finds them different."),
	})

	completed := func(name, sentence string) *capture.Scenario {
		return wallet(name, pushedThenCompleted+sentence, conformance.OutcomeAccepted, issValidated)
	}
	anotherIssuer := func(name, sentence string) *capture.Scenario {
		return mixUp(name, sentence, func(issuer string, response url.Values) {
			response.Set("code", "a-code-from-another-server")
			response.Set("iss", strings.TrimSuffix(issuer, "/oid4vci")+"/oauth2")
		}, "does not match authorization server issuer")
	}

	capture.RegisterWallet("ISS-007", capture.Entry{
		Passing: completed("iss-extracted-and-compared", "The response carries iss, percent-encoded in the query. The wallet decodes it, finds it equal to the issuer identifier of the authorization server it sent the request to, and redeems the code."),
		Failing: []*capture.Scenario{anotherIssuer("iss-of-another-authorization-server", "The response carries a code and the iss of the OAuth 2.0 authorization server at /oauth2, not the server the wallet's request went to. The wallet refuses it.")},
	})
	capture.RegisterWallet("ISS-008", capture.Entry{
		Passing: completed("iss-equal-character-for-character", "The iss of the response is, character for character, the issuer identifier of the authorization server, and the wallet redeems the code."),
		Failing: []*capture.Scenario{mixUp("iss-with-a-trailing-slash", "The response carries a code and the authorization server's issuer identifier followed by a slash. A comparison that normalized the two URLs would call them equal; simple string comparison does not, and the wallet refuses the response.",
			func(issuer string, response url.Values) {
				response.Set("code", "a-code")
				response.Set("iss", issuer+"/")
			}, "does not match authorization server issuer")},
	})
	capture.RegisterWallet("ISS-009", capture.Entry{
		Passing: completed("matching-iss-proceeds", "The iss of the response matches the expected issuer identifier, and the wallet proceeds with the grant: it sends the Token Request."),
		Failing: []*capture.Scenario{anotherIssuer("mismatched-iss-stops-the-grant", "The response carries a code and the iss of another authorization server. The wallet refuses the response and sends no Token Request: the code is never presented anywhere.")},
	})
	capture.RegisterWallet("ISS-010", capture.Entry{
		Failing: []*capture.Scenario{mixUp("error-response-with-another-issuers-iss", "The response is an error response: error=access_denied with an error_description, and the iss of another authorization server. The wallet checks iss before it reads the error parameters, and reports the issuer mismatch, not the error it was handed.",
			func(issuer string, response url.Values) {
				response.Set("error", "access_denied")
				response.Set("error_description", "the End-User refused the request")
				response.Set("iss", strings.TrimSuffix(issuer, "/oid4vci")+"/oauth2")
			}, "does not match authorization server issuer")},
		Unavailable: unavailable(conformance.KindPassing, "The Mock IdP's sign-in page offers the End-User no way to refuse a request, so the authorization server sends the wallet no error response in a capture. The self-test delivers one from the expected issuer and shows the wallet reporting its error."),
	})
	capture.RegisterWallet("ISS-011", capture.Entry{
		Passing: completed("iss-equal-to-the-metadata-issuer", "The wallet compares the iss of the response with the issuer value of the metadata document it fetched before it sent the request. They are the same, and the wallet redeems the code."),
		Failing: []*capture.Scenario{anotherIssuer("iss-that-is-not-the-metadata-issuer", "The response carries a code and an iss that is not the issuer value of the metadata document the wallet fetched. The wallet refuses it.")},
	})
	withoutIss := func(name, sentence string) *capture.Scenario {
		return mixUp(name, sentence, func(_ string, response url.Values) { response.Set("code", "a-code") }, "missing iss")
	}
	capture.RegisterWallet("ISS-012", capture.Entry{
		Passing: completed("support-remembered-until-the-response", "The wallet read authorization_response_iss_parameter_supported from the metadata when it built the request and kept it with the pending request. When the response arrives it carries iss, as that server said it would, and the wallet accepts it."),
		Failing: []*capture.Scenario{withoutIss("response-judged-by-what-the-wallet-kept", "The response carries a code and no iss. The wallet kept, with its pending request, that this authorization server announces the iss parameter, so it refuses a response without one.")},
	})
	capture.RegisterWallet("ISS-013", capture.Entry{
		Passing: completed("iss-present-as-announced", "The authorization server announces the iss parameter, the response carries it, and the wallet redeems the code."),
		Failing: []*capture.Scenario{withoutIss("response-without-iss", "The response carries a code and no iss parameter, from an authorization server that announces the parameter. The wallet refuses it and sends no Token Request.")},
	})
	capture.RegisterWallet("ISS-014", capture.Entry{
		Failing: []*capture.Scenario{counterparty("counterparty-does-not-announce-iss",
			"The conformance client asks the hosted wallet to import from the counterparty's iss-014 issuer, whose authorization server metadata does not set authorization_response_iss_parameter_supported. The wallet builds its authorization request. The conformance client, as the user agent, then delivers to the wallet's callback a response that carries a code, the state of that request and an iss parameter naming the counterparty's authorization server. The wallet discards the response and sends no Token Request.",
			conformance.OutcomeRejected, counterpartyUnannouncedIss)},
		Unavailable: unavailable(conformance.KindPassing, "The only authorization server in a capture that does not announce the iss parameter is the counterparty's, which issues no authorization code, so no exchange shows the wallet completing a grant with such a server. The self-test shows the wallet accepting a response without iss from one."),
	})
}

// authorizationServerMetadataHop returns the hop that fetched the
// authorization server metadata the wallet went on to use, with the document.
func authorizationServerMetadataHop(result *capture.WalletResult) (*capture.WalletHop, map[string]any, error) {
	hop, err := completedHop(result, stepAuthorizationServerMetadata)
	if err != nil {
		return nil, nil, err
	}
	document := hopJSON(hop.ResponseBody)
	if document == nil {
		return nil, nil, fmt.Errorf("the authorization server metadata is not a JSON object: %s", capture.Truncate([]byte(hop.ResponseBody)))
	}
	return hop, document, nil
}

// metadataUsed checks RFC 8414 Sections 3.1 and 3.3 on the wallet's import
// from the issuer: one GET at the location formed from the authorization
// server's identifier, a document whose issuer is that identifier, and the
// Pushed Authorization Request that shows the wallet used it.
func metadataUsed(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	authorization, err := PushedAuthorization(ctx, env)
	if err != nil {
		return "", err
	}
	identifier := env.BaseURL + "/oid4vci"
	hop, document, err := authorizationServerMetadataHop(authorization.Import)
	if err != nil {
		return "", err
	}
	if want := env.BaseURL + wellKnownAuthorizationServer + "/oid4vci"; hop.Method != http.MethodGet || hop.URL != want {
		return "", fmt.Errorf("the wallet queried the metadata with %s %s, not GET %s", hop.Method, hop.URL, want)
	}
	if document["issuer"] != identifier {
		return "", fmt.Errorf("the metadata names issuer %v, not %s", document["issuer"], identifier)
	}
	if endpoint, _ := document["pushed_authorization_request_endpoint"].(string); endpoint == "" || authorization.PAR.URL != endpoint {
		return "", fmt.Errorf("the wallet pushed its request to %s; the metadata names %q", authorization.PAR.URL, endpoint)
	}
	return conformance.OutcomeAccepted, nil
}

// counterpartyImport asks the wallet for a wallet-initiated import from a
// counterparty issuer scenario.
func counterpartyImport(ctx context.Context, env *capture.Env, session, scenario string) (*capture.WalletResult, string, error) {
	if env.CounterpartyURL == "" {
		return nil, "", fmt.Errorf("this run has no counterparty")
	}
	issuer := env.CounterpartyURL + "/scenarios/" + scenario
	result, err := capture.CallWallet(ctx, env, capture.WalletCall{
		Path:    "/api/import",
		Session: session,
		Body: map[string]any{
			"credential_issuer":           issuer,
			"credential_configuration_id": counterpartyConfigurationID,
		},
	})
	return result, issuer, err
}

// authorizationRequested checks that a wallet-initiated import stopped at an
// authorization URL of the counterparty and returns the URL's query.
func authorizationRequested(result *capture.WalletResult, issuer string) (url.Values, error) {
	if result.Status != http.StatusOK || result.Body["authorization_required"] != true {
		return nil, fmt.Errorf("wallet /api/import answered %s: %s", capture.WalletStatusText(result.Status), walletError(result))
	}
	rawURL, _ := result.Body["authorization_url"].(string)
	parsed, err := url.Parse(rawURL)
	if err != nil || !strings.HasPrefix(rawURL, issuer+"/authorize?") {
		return nil, fmt.Errorf("the wallet's authorization_url is %q, not the counterparty's authorization endpoint", rawURL)
	}
	return parsed.Query(), nil
}

// counterpartySlashedIdentifier points the wallet at the counterparty's
// asm-016 issuer, whose authorization server identifier ends in "/".
func counterpartySlashedIdentifier(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	result, issuer, err := counterpartyImport(ctx, env, capture.NewWalletSession(), "asm-016")
	if err != nil {
		return "", err
	}
	var queried []string
	for _, hop := range hopsOf(result, stepAuthorizationServerMetadata) {
		queried = append(queried, hop.Method+" "+hop.URL)
	}
	want := http.MethodGet + " " + env.CounterpartyURL + wellKnownAuthorizationServer + "/scenarios/asm-016"
	if len(queried) != 1 || queried[0] != want {
		return "", fmt.Errorf("the wallet's metadata requests were %v, not the one request %s", queried, want)
	}
	_, document, err := authorizationServerMetadataHop(result)
	if err != nil {
		return "", err
	}
	if document["issuer"] != issuer+"/" {
		return "", fmt.Errorf("the counterparty's metadata names issuer %v, not the listed identifier %s/", document["issuer"], issuer)
	}
	if _, err := authorizationRequested(result, issuer); err != nil {
		return "", err
	}
	return conformance.OutcomeAccepted, nil
}

// counterpartyIssuerMismatch points the wallet at the counterparty's asm-017
// issuer, whose authorization server metadata names another issuer.
func counterpartyIssuerMismatch(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	result, issuer, err := counterpartyImport(ctx, env, capture.NewWalletSession(), "asm-017")
	if err != nil {
		return "", err
	}
	_, document, err := authorizationServerMetadataHop(result)
	if err != nil {
		return "", err
	}
	if document["issuer"] == issuer {
		return "", fmt.Errorf("the counterparty's metadata names the identifier itself, %s", issuer)
	}
	if result.Body["authorization_required"] == true {
		return conformance.OutcomeAccepted, nil
	}
	return refused(result, "does not match Issuer URL")
}

// callbackRefused delivers response to the wallet's callback in session and
// requires a refusal whose description contains wantText, with no request
// to a token endpoint.
func callbackRefused(ctx context.Context, env *capture.Env, session string, response url.Values, wantText string) (conformance.ArtefactOutcome, error) {
	result, err := capture.CallWallet(ctx, env, capture.WalletCall{
		Method:  http.MethodGet,
		Path:    "/api/oid4vci/callback?" + response.Encode(),
		Session: session,
	})
	if err != nil {
		return "", err
	}
	if result.Status == http.StatusOK {
		return conformance.OutcomeAccepted, nil
	}
	if result.Hop(stepToken) != nil {
		return "", fmt.Errorf("the wallet sent a Token Request for a response it refused")
	}
	if result.Status != http.StatusBadRequest || !strings.Contains(result.ErrorDescription(), wantText) {
		return "", fmt.Errorf("the wallet's callback answered %s: %s", capture.WalletStatusText(result.Status), walletError(result))
	}
	return conformance.OutcomeRejected, nil
}

// forgedResponse has the wallet push an Authorization Request to the issuer's
// authorization server, then delivers a response forge builds to the
// wallet's callback. The wallet's request is left unanswered and expires.
func forgedResponse(ctx context.Context, env *capture.Env, forge func(issuer string, response url.Values), wantText string) (conformance.ArtefactOutcome, error) {
	authorization, err := PushedAuthorization(ctx, env)
	if err != nil {
		return "", err
	}
	_, document, err := authorizationServerMetadataHop(authorization.Import)
	if err != nil {
		return "", err
	}
	issuer, _ := document["issuer"].(string)
	if issuer == "" || document["authorization_response_iss_parameter_supported"] != true {
		return "", fmt.Errorf("the authorization server metadata names issuer %q and authorization_response_iss_parameter_supported %v", issuer, document["authorization_response_iss_parameter_supported"])
	}
	form, err := hopForm(authorization.PAR)
	if err != nil {
		return "", err
	}
	state := form.Get("state")
	if state == "" {
		return "", fmt.Errorf("the Pushed Authorization Request carries no state")
	}
	response := url.Values{"state": {state}}
	forge(issuer, response)
	return callbackRefused(ctx, env, authorization.Session, response, wantText)
}

// issValidated completes the wallet's authorization_code issuance and checks
// the iss the Authorization Response carried against the metadata the wallet
// fetched, and that the wallet went on to redeem the code.
func issValidated(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	authorization, err := PushedAuthorization(ctx, env)
	if err != nil {
		return "", err
	}
	_, document, err := authorizationServerMetadataHop(authorization.Import)
	if err != nil {
		return "", err
	}
	issuer, _ := document["issuer"].(string)
	if issuer == "" || document["authorization_response_iss_parameter_supported"] != true {
		return "", fmt.Errorf("the authorization server metadata names issuer %q and authorization_response_iss_parameter_supported %v", issuer, document["authorization_response_iss_parameter_supported"])
	}
	result, response, err := authorization.Complete(ctx, env)
	if err != nil {
		return "", err
	}
	if values := response["iss"]; len(values) != 1 || values[0] != issuer {
		return "", fmt.Errorf("the Authorization Response carries iss %v, not the metadata issuer %q", values, issuer)
	}
	if _, err := completedHop(result, stepToken); err != nil {
		return "", err
	}
	return conformance.OutcomeAccepted, nil
}

// counterpartyUnannouncedIss points the wallet at the counterparty's iss-014
// issuer, whose authorization server does not announce the iss parameter,
// then delivers a response that carries one.
func counterpartyUnannouncedIss(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	session := capture.NewWalletSession()
	result, issuer, err := counterpartyImport(ctx, env, session, "iss-014")
	if err != nil {
		return "", err
	}
	_, document, err := authorizationServerMetadataHop(result)
	if err != nil {
		return "", err
	}
	if _, announced := document["authorization_response_iss_parameter_supported"]; announced || document["issuer"] != issuer {
		return "", fmt.Errorf("the counterparty's metadata names issuer %v and announces the iss parameter: %t", document["issuer"], announced)
	}
	request, err := authorizationRequested(result, issuer)
	if err != nil {
		return "", err
	}
	state := request.Get("state")
	if state == "" {
		return "", fmt.Errorf("the wallet's authorization request carries no state")
	}
	return callbackRefused(ctx, env, session, url.Values{"code": {"a-code"}, "state": {state}, "iss": {issuer}}, "does not set authorization_response_iss_parameter_supported")
}
