package oid4vp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

// Authorization Error Responses at the Response Endpoint (OID4VP 1.0 Sections
// 8.2 and 8.5). The conformance client plays both sides of the Verifier's own
// interface: it creates the request, as a Verifier's frontend does, and it
// answers the request with an error, as a Wallet does.

func init() {
	capture.Register("VP-035", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "authorization-error-response-answered-with-200",
			Description: "The conformance client fetches the Request Object of a direct_post request it created and, in place of a VP Token, POSTs error=access_denied with an error_description and the request's state to the response_uri. The Response Endpoint must answer 200 with Content-Type application/json and a JSON object. The client then POSTs its transaction_id to /oid4vp/result, which must answer with the status authorization_error and the error parameters as they were sent.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run:         authorizationErrorResponseAnswered,
		},
		Failing: []*capture.Scenario{{
			Name:        "authorization-error-response-with-an-unknown-state",
			Description: "The conformance client fetches the Request Object of a direct_post request it created and POSTs error=access_denied to the response_uri with 32 random bytes of its own as the state. The verifier cannot map the response to a request, so it must answer 400 invalid_request, and /oid4vp/result must still answer pending for the request.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run:         authorizationErrorResponseWithAnUnknownState,
		}},
	})
}

// sentErrorDescription is one of the reasons OID4VP 1.0 Section 8.5 lists for
// access_denied.
const sentErrorDescription = "The End-User did not give consent to share the requested Credentials with the Verifier."

// requestToAnswerWithAnError has the verifier create a direct_post request
// and fetches its Request Object, as a Wallet does before it answers.
func requestToAnswerWithAnError(ctx context.Context, env *capture.Env) (requestID string, object *capture.RequestObject, err error) {
	requestID, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{
		ResponseMode: "direct_post",
		Credential:   capture.SDJWTQuery(env.BaseURL + "/credentials/university_degree"),
	})
	if err != nil {
		return "", nil, err
	}
	object, err = capture.FetchRequestObject(ctx, env, requestURI)
	if err != nil {
		return "", nil, err
	}
	return requestID, object, nil
}

// authorizationErrorResponseAnswered sends an Authorization Error Response
// and checks the answer against OID4VP 1.0 Section 8.2: "If the Response URI
// has successfully processed the Authorization Response or Authorization
// Error Response, it MUST respond with an HTTP status code of 200 with
// Content-Type of application/json and a JSON object in the response body."
func authorizationErrorResponseAnswered(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	requestID, object, err := requestToAnswerWithAnError(ctx, env)
	if err != nil {
		return "", err
	}
	answer, err := capture.PostResponse(ctx, env, object, url.Values{
		"error":             {"access_denied"},
		"error_description": {sentErrorDescription},
		"state":             {object.Claim("state")},
	})
	if err != nil {
		return "", err
	}
	if answer.Status == http.StatusBadRequest {
		return conformance.OutcomeRejected, nil
	}
	if answer.Status != http.StatusOK {
		return "", fmt.Errorf("response_uri answered %d %s", answer.Status, capture.Truncate(answer.Body))
	}
	if contentType, _, _ := strings.Cut(answer.Header.Get("Content-Type"), ";"); strings.TrimSpace(contentType) != "application/json" {
		return "", fmt.Errorf("the Response Endpoint answered with Content-Type %q, want application/json", answer.Header.Get("Content-Type"))
	}
	if _, err := answer.JSON(); err != nil {
		return "", fmt.Errorf("the Response Endpoint's body is not a JSON object: %w", err)
	}

	result, err := capture.PostResult(ctx, env, requestID, "")
	if err != nil {
		return "", err
	}
	if result.Status != http.StatusOK {
		return "", fmt.Errorf("result endpoint answered %d %s", result.Status, capture.Truncate(result.Body))
	}
	var released struct {
		Status             string `json:"status"`
		AuthorizationError struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		} `json:"authorization_error"`
	}
	if err := json.Unmarshal(result.Body, &released); err != nil {
		return "", fmt.Errorf("decode result: %w", err)
	}
	if released.Status != "authorization_error" {
		return "", fmt.Errorf("result endpoint answered with status %q, want authorization_error: %s", released.Status, capture.Truncate(result.Body))
	}
	if released.AuthorizationError.Error != "access_denied" || released.AuthorizationError.ErrorDescription != sentErrorDescription {
		return "", fmt.Errorf("the released error is not the one sent: %s", capture.Truncate(result.Body))
	}
	return conformance.OutcomeAccepted, nil
}

// authorizationErrorResponseWithAnUnknownState sends an Authorization Error
// Response the verifier cannot map to a request.
func authorizationErrorResponseWithAnUnknownState(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	requestID, object, err := requestToAnswerWithAnError(ctx, env)
	if err != nil {
		return "", err
	}
	unknown := make([]byte, 32)
	if _, err := rand.Read(unknown); err != nil {
		return "", err
	}
	answer, err := capture.PostResponse(ctx, env, object, url.Values{
		"error": {"access_denied"},
		"state": {base64.RawURLEncoding.EncodeToString(unknown)},
	})
	if err != nil {
		return "", err
	}
	if answer.Status == http.StatusOK {
		return conformance.OutcomeAccepted, nil
	}
	if answer.Status != http.StatusBadRequest || answer.Error() != "invalid_request" {
		return "", fmt.Errorf("response_uri answered %d %s, want 400 invalid_request", answer.Status, capture.Truncate(answer.Body))
	}

	result, err := capture.PostResult(ctx, env, requestID, "")
	if err != nil {
		return "", err
	}
	status, _, err := capture.ResultStatus(result)
	if err != nil {
		return "", err
	}
	if status != "pending" {
		return "", fmt.Errorf("the refused response concluded the request: result status %q, want pending", status)
	}
	return conformance.OutcomeRejected, nil
}
