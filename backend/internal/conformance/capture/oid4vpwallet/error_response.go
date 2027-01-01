package oid4vpwallet

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

// Authorization Error Responses the hosted wallet sends (OpenID4VP 1.0
// Section 8.5). The wallet answers a request it will not satisfy at the
// request's response_uri, in the request's Response Mode, once its End-User
// declines the request (Section 15.1). The conformance client is that
// End-User: it calls the wallet's decline route, and these scenarios read
// what the wallet sent from the hop it recorded.

// notIssuedVCT is a vct of no Credential Configuration of the production
// issuer, so a wallet holds no Credential that satisfies a request for it.
const notIssuedVCT = "https://protocolsoup.com/credentials/not_issued"

// stepAuthorizationErrorResponse is the hop step as cmd/walletharness labels
// it.
const stepAuthorizationErrorResponse = "Authorization Error Response"

func init() {
	capture.RegisterWallet("VP-036", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "direct-post-without-redirect-uri",
			Description: "The conformance client has the production verifier create a direct_post request and asks the hosted wallet to resolve its request_uri. The Request Object names a response_uri and carries no redirect_uri, and the wallet resolves it.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         resolveDirectPostWithoutRedirectURI,
		},
		Failing: []*capture.Scenario{{
			Name:        "redirect-uri-beside-response-uri",
			Description: "The conformance client asks the hosted wallet to decline a counterparty request_uri whose valid, ES256-signed request object asks for direct_post and carries a redirect_uri beside its response_uri. The wallet refuses the request for that parameter and POSTs error=invalid_request with the request's state to the response_uri, which answers 200.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return declineCounterpartyRequest(ctx, env, "vp-036", "invalid_request", "must not include redirect_uri when the Response Mode is direct_post")
			},
		}},
	})

	capture.RegisterWallet("VP-037", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "error-response-encrypted",
			Description: "The conformance client has the production verifier create a direct_post.jwt request, whose client_metadata carries a response encryption key, and asks the hosted wallet to decline it. The wallet encrypts error=access_denied and the request's state to that key and POSTs the JWT as the response parameter. The verifier answers 200, and /oid4vp/result answers with the status authorization_error.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         declineEncrypted,
		},
		Failing: []*capture.Scenario{{
			Name:        "no-response-encryption-key",
			Description: "The conformance client asks the hosted wallet to decline a counterparty request_uri whose valid, ES256-signed request object asks for direct_post.jwt and carries no jwks in client_metadata. The wallet has no key to encrypt a response to, refuses the request for that, and POSTs error=invalid_request with the request's state to the response_uri without encryption.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return declineCounterpartyRequest(ctx, env, "vp-037", "invalid_request", "carries no response encryption key in client_metadata.jwks")
			},
		}},
	})

	capture.RegisterWallet("VP-038", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "decline-carries-error-and-state-only",
			Description: "The hosted wallet first obtains a University Degree Credential from the production issuer, which is not shown. The conformance client has the production verifier create a direct_post request for that Credential and asks the wallet to decline it. The wallet POSTs error=access_denied and the request's state to the response_uri, and nothing else: no error_description, and nothing about the Credential it holds. /oid4vp/result answers with the status authorization_error and that error.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         declineCarriesErrorAndStateOnly,
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "The sentence binds what the wallet writes into its own error response. No message a counterparty sends makes the wallet add information about the End-User to it.",
		},
	})

	capture.RegisterWallet("VP-039", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "error-returned-on-decline",
			Description: "The conformance client has the production verifier create a direct_post request for a Credential whose vct the production issuer does not issue, and asks a hosted wallet session to present to it. The wallet obtains a University Degree Credential from the production issuer, which does not satisfy the request. It answers its caller 400 access_denied, reports the error as held for the End-User, and sends the Verifier nothing: /oid4vp/result still answers pending. The conformance client then asks the wallet to decline the request. The wallet POSTs error=access_denied to the response_uri, and /oid4vp/result answers with the status authorization_error.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         errorReturnedOnDecline,
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "The sentence binds when the wallet answers a Verifier. No message a counterparty sends makes the wallet return an error before its End-User declines; the refused requests under VP-011, VP-036 and VP-037 are answered on a decline too.",
		},
	})
}

// sentAuthorizationError is an Authorization Error Response as the wallet
// posted it.
type sentAuthorizationError struct {
	hop *capture.WalletHop
	// form is the request body: the error parameters, or the response
	// parameter that holds them encrypted.
	form url.Values
	// parameters are the error parameters: the form's, or the members of
	// the payload the wallet encrypted.
	parameters map[string]string
}

// readAuthorizationError reads the Authorization Error Response hop of a
// wallet answer. OpenID4VP 1.0 Section 8.2 has the response sent with POST
// as application/x-www-form-urlencoded, and the Response Endpoint answer a
// response it processed with 200.
func readAuthorizationError(result *capture.WalletResult) (*sentAuthorizationError, error) {
	hop, err := requireHop(result, stepAuthorizationErrorResponse)
	if err != nil {
		return nil, err
	}
	if hop.Method != http.MethodPost {
		return nil, fmt.Errorf("the wallet sent its Authorization Error Response with %s, want POST", hop.Method)
	}
	if contentType := mediaType(headerValue(hop.RequestHeaders, "Content-Type")); contentType != "application/x-www-form-urlencoded" {
		return nil, fmt.Errorf("the wallet sent its Authorization Error Response as %q, want application/x-www-form-urlencoded", contentType)
	}
	if hop.ResponseStatus != http.StatusOK {
		return nil, fmt.Errorf("the Response Endpoint answered the Authorization Error Response %d %s", hop.ResponseStatus, capture.Truncate([]byte(hop.ResponseBody)))
	}
	form, err := url.ParseQuery(hopBody(hop.RequestBody, hop.RequestBodyEncoding))
	if err != nil {
		return nil, fmt.Errorf("the Authorization Error Response body is not a form: %w", err)
	}
	sent := &sentAuthorizationError{hop: hop, form: form, parameters: map[string]string{}}
	if form.Has("response") {
		if len(form) != 1 {
			return nil, fmt.Errorf("the wallet sent %d parameters beside response", len(form)-1)
		}
		if err := json.Unmarshal([]byte(hop.RequestPlaintext), &sent.parameters); err != nil {
			return nil, fmt.Errorf("the payload the wallet encrypted is not a JSON object of strings: %w", err)
		}
		return sent, nil
	}
	for name := range form {
		sent.parameters[name] = form.Get(name)
	}
	return sent, nil
}

// declineCounterpartyRequest decides a counterparty scenario whose request
// the wallet refuses and answers. The conformance client asks the wallet to
// decline the scenario's request_uri. The scenario is rejected when the
// wallet's Authorization Error Response carries errorCode and the request's
// state, in the clear, to the request's response_uri, and the wallet's own
// reason names check. A wallet that answers access_denied found nothing wrong
// with the request, which is recorded as accepted.
func declineCounterpartyRequest(ctx context.Context, env *capture.Env, scenario, errorCode, check string) (conformance.ArtefactOutcome, error) {
	requestURI, err := counterpartyRequestURI(env, scenario)
	if err != nil {
		return "", err
	}
	result, err := callWallet(ctx, env, "/api/decline", map[string]any{"request_uri": requestURI})
	if err != nil {
		return "", err
	}
	if result.Status != http.StatusOK {
		return "", fmt.Errorf("the wallet answered the decline %s %s", capture.WalletStatusText(result.Status), describe(result))
	}
	report, _ := result.Body["authorization_error_response"].(map[string]any)
	if sent, _ := report["sent"].(bool); !sent {
		return "", fmt.Errorf("the wallet sent no Authorization Error Response: %v", report["not_sent"])
	}
	request, err := requireHop(result, stepFetchRequestObject)
	if err != nil {
		return "", err
	}
	object, err := hopRequestObject(request)
	if err != nil {
		return "", err
	}
	sent, err := readAuthorizationError(result)
	if err != nil {
		return "", err
	}
	if sent.hop.URL != object.Claim("response_uri") {
		return "", fmt.Errorf("the wallet posted its Authorization Error Response to %q, the request names %q", sent.hop.URL, object.Claim("response_uri"))
	}
	if state := object.Claim("state"); sent.parameters["state"] != state || state == "" {
		return "", fmt.Errorf("the wallet sent state %q, the request carries %q", sent.parameters["state"], state)
	}
	if sent.parameters["error"] == "access_denied" {
		return conformance.OutcomeAccepted, nil
	}
	if sent.form.Has("response") {
		return "", fmt.Errorf("the wallet encrypted its Authorization Error Response to a counterparty that supplied no key")
	}
	if sent.parameters["error"] != errorCode {
		return "", fmt.Errorf("the wallet sent error %q to the Response Endpoint, want %q", sent.parameters["error"], errorCode)
	}
	if reason, _ := report["wallet_reason"].(string); !strings.Contains(reason, check) {
		return "", fmt.Errorf("the wallet refused the request for another reason than %q: %s", check, reason)
	}
	return conformance.OutcomeRejected, nil
}

// resolveDirectPostWithoutRedirectURI is VP-036's passing scenario: a
// direct_post request that names a response_uri and no redirect_uri.
func resolveDirectPostWithoutRedirectURI(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	_, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{
		ResponseMode: "direct_post",
		Credential:   capture.SDJWTQuery(capture.UniversityDegreeVCT),
	})
	if err != nil {
		return "", err
	}
	result, err := callWallet(ctx, env, "/api/resolve", map[string]any{"request_uri": requestURI})
	if err != nil || result.Status != http.StatusOK {
		return outcomeOf(result, err)
	}
	hop, err := requireHop(result, stepFetchRequestObject)
	if err != nil {
		return "", err
	}
	object, err := hopRequestObject(hop)
	if err != nil {
		return "", err
	}
	if _, present := object.Claims["redirect_uri"]; present {
		return "", fmt.Errorf("the request object carries a redirect_uri")
	}
	if object.Claim("response_mode") != "direct_post" || object.Claim("response_uri") == "" {
		return "", fmt.Errorf("the request object asks for response_mode %q at response_uri %q", object.Claim("response_mode"), object.Claim("response_uri"))
	}
	if result.Hop(stepAuthorizationErrorResponse) != nil {
		return "", fmt.Errorf("the wallet sent an Authorization Error Response for a request it resolved")
	}
	return conformance.OutcomeAccepted, nil
}

// declined is a production request the wallet declined: the request, what
// the wallet sent for it and what the verifier then released.
type declined struct {
	object   *capture.RequestObject
	sent     *sentAuthorizationError
	released *capture.AuthorizationError
}

// declineProductionRequest has the production verifier create a request in
// responseMode, has the wallet session decline it, and reads the verifier's
// result. A nil *declined with a nil error is a wallet that refused to
// decline, whose outcome the caller takes from outcomeOf.
func declineProductionRequest(ctx context.Context, env *capture.Env, session, responseMode string) (*declined, *capture.WalletResult, error) {
	requestID, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{
		ResponseMode: responseMode,
		Credential:   capture.SDJWTQuery(capture.UniversityDegreeVCT),
	})
	if err != nil {
		return nil, nil, err
	}
	return declineCreatedRequest(ctx, env, session, requestID, requestURI)
}

// declineCreatedRequest has the wallet session decline a request the
// production verifier created, and reads the verifier's result.
func declineCreatedRequest(ctx context.Context, env *capture.Env, session, requestID, requestURI string) (*declined, *capture.WalletResult, error) {
	result, err := capture.CallWallet(ctx, env, capture.WalletCall{
		Path: "/api/decline", Body: map[string]any{"request_uri": requestURI}, Session: session,
	})
	if err != nil {
		return nil, nil, err
	}
	if result.Status != http.StatusOK {
		return nil, result, nil
	}
	request, err := requireHop(result, stepFetchRequestObject)
	if err != nil {
		return nil, nil, err
	}
	object, err := hopRequestObject(request)
	if err != nil {
		return nil, nil, err
	}
	sent, err := readAuthorizationError(result)
	if err != nil {
		return nil, nil, err
	}
	if sent.hop.URL != object.Claim("response_uri") {
		return nil, nil, fmt.Errorf("the wallet posted its Authorization Error Response to %q, the request names %q", sent.hop.URL, object.Claim("response_uri"))
	}
	if state := object.Claim("state"); sent.parameters["state"] != state || state == "" {
		return nil, nil, fmt.Errorf("the wallet sent state %q, the request carries %q", sent.parameters["state"], state)
	}
	answer, err := capture.PostResult(ctx, env, requestID, "")
	if err != nil {
		return nil, nil, err
	}
	released, err := capture.ReleasedAuthorizationError(answer)
	if err != nil {
		return nil, nil, err
	}
	if released.Error != sent.parameters["error"] {
		return nil, nil, fmt.Errorf("the verifier released error %q, the wallet sent %q", released.Error, sent.parameters["error"])
	}
	return &declined{object: object, sent: sent, released: released}, result, nil
}

// declineEncrypted is VP-037's passing scenario. OpenID4VP 1.0 Section 8.3.1
// lets a Wallet that cannot encrypt send its error response in the clear; a
// wallet given a key encrypts it like any response of direct_post.jwt.
func declineEncrypted(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	outcome, result, err := declineProductionRequest(ctx, env, capture.NewWalletSession(), "direct_post.jwt")
	if err != nil || outcome == nil {
		return outcomeOf(result, err)
	}
	if !outcome.sent.form.Has("response") {
		return "", fmt.Errorf("the wallet sent its Authorization Error Response without encryption to a verifier that supplied a key")
	}
	if parts := strings.Split(outcome.sent.form.Get("response"), "."); len(parts) != 5 {
		return "", fmt.Errorf("the response parameter has %d parts, want the 5 of a compact JWE", len(parts))
	}
	if outcome.sent.parameters["error"] != "access_denied" {
		return "", fmt.Errorf("the wallet encrypted error %q, want access_denied", outcome.sent.parameters["error"])
	}
	return conformance.OutcomeAccepted, nil
}

// declineCarriesErrorAndStateOnly is VP-038's passing scenario. OpenID4VP 1.0
// Section 15.9: "Error responses SHOULD avoid including sensitive or detailed
// contextual information that could be used to infer the End-User's data."
// The wallet holds the Credential the request asks for and declines; its
// error response says so in nothing but the error code.
func declineCarriesErrorAndStateOnly(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	session, err := walletSessionWithDegree(ctx, env)
	if err != nil {
		return "", err
	}
	outcome, result, err := declineProductionRequest(ctx, env, session, "direct_post")
	if err != nil || outcome == nil {
		return outcomeOf(result, err)
	}
	if outcome.sent.form.Get("error") != "access_denied" {
		return "", fmt.Errorf("the wallet sent error %q, want access_denied", outcome.sent.form.Get("error"))
	}
	for name := range outcome.sent.form {
		if name != "error" && name != "state" {
			return "", fmt.Errorf("the Authorization Error Response carries %s beside error and state", name)
		}
	}
	if outcome.released.ErrorDescription != "" || outcome.released.ErrorURI != "" {
		return "", fmt.Errorf("the verifier released error_description %q and error_uri %q, the wallet sent neither", outcome.released.ErrorDescription, outcome.released.ErrorURI)
	}
	return conformance.OutcomeAccepted, nil
}

// errorReturnedOnDecline is VP-039's passing scenario. OpenID4VP 1.0 Section
// 15.1: "Wallets SHOULD obtain explicit, informed consent from the End-User
// before releasing any Verifiable Credential or Presentation to a Verifier,
// or returning an error." A wallet session is asked to present a Credential
// it cannot hold; it holds access_denied and the Verifier's result stays
// pending until the conformance client, as the End-User, declines the
// request.
func errorReturnedOnDecline(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	session := capture.NewWalletSession()
	requestID, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{
		ResponseMode: "direct_post",
		Credential:   capture.SDJWTQuery(notIssuedVCT),
	})
	if err != nil {
		return "", err
	}
	refused, err := capture.CallWallet(ctx, env, capture.WalletCall{
		Path: "/api/present", Session: session,
		Body: map[string]any{"request_uri": requestURI, "credential_format": "dc+sd-jwt", "credential_configuration_id": capture.IssuedConfiguration},
	})
	if err != nil {
		return "", err
	}
	if refused.Status != http.StatusBadRequest || refused.Error() != "access_denied" {
		return "", fmt.Errorf("the wallet answered the request to present %s %s, want 400 access_denied", capture.WalletStatusText(refused.Status), describe(refused))
	}
	held, _ := refused.Body["authorization_error_response"].(map[string]any)
	if sent, _ := held["sent"].(bool); sent {
		return conformance.OutcomeRejected, nil
	}
	if awaiting, _ := held["awaiting_end_user"].(bool); !awaiting || held["error"] != "access_denied" {
		return "", fmt.Errorf("the wallet reports its error as %v, want access_denied held for the End-User", held)
	}
	if refused.Hop(stepAuthorizationErrorResponse) != nil {
		return conformance.OutcomeRejected, nil
	}
	before, err := capture.PostResult(ctx, env, requestID, "")
	if err != nil {
		return "", err
	}
	if status, _, err := capture.ResultStatus(before); err != nil {
		return "", err
	} else if status != "pending" {
		return "", fmt.Errorf("the verifier's result is %q before the End-User declined, want pending", status)
	}

	outcome, result, err := declineCreatedRequest(ctx, env, session, requestID, requestURI)
	if err != nil || outcome == nil {
		return outcomeOf(result, err)
	}
	if outcome.sent.parameters["error"] != "access_denied" {
		return "", fmt.Errorf("the wallet sent error %q on the decline, want access_denied", outcome.sent.parameters["error"])
	}
	return conformance.OutcomeAccepted, nil
}
