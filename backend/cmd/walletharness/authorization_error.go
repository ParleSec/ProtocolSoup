package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// authorizationErrorReference is the section that defines the error codes of
// an Authorization Error Response.
const authorizationErrorReference = "OpenID4VP 1.0 Section 8.5"

// authorizationRequestError is a failure of an Authorization Request found
// after the wallet knows the Response URI and the Client Identifier the
// request names. OpenID4VP 1.0 Section 8.5: "The error response follows the
// rules as defined in [RFC6749]". RFC 6749 Section 4.1.2.1 has a request that
// "fails for reasons other than a missing or invalid redirection URI"
// answered to the client, so the wallet answers such a request with an
// Authorization Error Response.
//
// Code and Description are the error and error_description the Verifier is
// sent. Description names what is wrong with the request and nothing about
// the wallet's holder (Section 15.9), in the characters RFC 6749 Section
// 4.1.2.1 allows. The cause is the wallet's own account of the failure, which
// only the wallet's caller is given.
type authorizationRequestError struct {
	Code        string
	Description string
	cause       error
}

func (e *authorizationRequestError) Error() string { return e.cause.Error() }

func (e *authorizationRequestError) Unwrap() error { return e.cause }

func requestError(code, description string, cause error) *authorizationRequestError {
	return &authorizationRequestError{Code: code, Description: description, cause: cause}
}

// accessDenied is the error code of a wallet that does not present. OpenID4VP
// 1.0 Section 8.5 gives it to a Wallet that "did not have the requested
// Credentials to satisfy the Authorization Request" and to an End-User who
// "did not give consent to share the requested Credentials with the
// Verifier". The wallet sends it with no error_description in either case, so
// the response does not tell the Verifier which of the two happened (Section
// 15.9).
const accessDenied = "access_denied"

// endUserConsentReference is the section that has a Wallet ask the End-User
// before it answers a Verifier. OpenID4VP 1.0 Section 15.1: "Wallets SHOULD
// obtain explicit, informed consent from the End-User before releasing any
// Verifiable Credential or Presentation to a Verifier, or returning an
// error." The wallet returns an error only on POST /api/decline, the
// End-User's own act; every other route reports the error it holds.
const endUserConsentReference = "OpenID4VP 1.0 Section 15.1"

// authorizationErrorReport is the wallet's account, to its own caller, of the
// Authorization Error Response of a request: the one it sent, the one it
// holds until the End-User declines the request, or why there is none.
type authorizationErrorReport struct {
	Sent bool `json:"sent"`
	// AwaitingEndUser says the wallet returns this error to the Verifier
	// when the End-User declines the request.
	AwaitingEndUser  bool        `json:"awaiting_end_user,omitempty"`
	NotSent          string      `json:"not_sent,omitempty"`
	Error            string      `json:"error"`
	ErrorDescription string      `json:"error_description,omitempty"`
	WalletReason     string      `json:"wallet_reason,omitempty"`
	State            string      `json:"state,omitempty"`
	ResponseURI      string      `json:"response_uri,omitempty"`
	ResponseMode     string      `json:"response_mode,omitempty"`
	Encrypted        bool        `json:"encrypted"`
	NotEncrypted     string      `json:"not_encrypted,omitempty"`
	UpstreamStatus   int         `json:"upstream_status,omitempty"`
	UpstreamBody     interface{} `json:"upstream_body,omitempty"`
	transit          error
}

// refusePresentationRequest is the answer to a presentation request the
// wallet does not act on: the 400 body for the wallet's caller, with the
// Authorization Error Response the wallet holds for the Verifier when the
// failure is one it reports to the Verifier.
func (s *walletHarnessServer) refusePresentationRequest(
	requestContext *resolvedRequestContext,
	trust trustEvaluation,
	err error,
) map[string]interface{} {
	response := presentationRequestError(err)
	var requestErr *authorizationRequestError
	if requestContext == nil || !errors.As(err, &requestErr) {
		// The request ended before it named a Response URI and a Client
		// Identifier the wallet may answer: there is no Verifier to tell.
		code, _ := response["error"].(string)
		s.reportAuthorizationError(nil, response, &authorizationErrorReport{
			Error:        code,
			WalletReason: err.Error(),
			NotSent:      "the request did not name a Response URI and a Client Identifier the wallet may answer",
		})
		return response
	}
	s.reportAuthorizationError(nil, response, s.heldAuthorizationError(requestContext, trust, requestErr.Code, requestErr.Description, err.Error()))
	return response
}

// refuseForMissingCredential is the answer to a request to present when the
// wallet holds no Credential that satisfies the Verifier's query. The
// wallet's caller is told why; the Verifier is told access_denied when the
// End-User declines the request.
func (s *walletHarnessServer) refuseForMissingCredential(
	requestContext *resolvedRequestContext,
	trust trustEvaluation,
	matchSummary walletRequestMatchSummary,
) map[string]interface{} {
	const reason = "wallet does not have a credential that satisfies the presentation request"
	response := map[string]interface{}{
		"error":              accessDenied,
		"error_description":  reason,
		"credential_matches": matchSummary,
	}
	s.reportAuthorizationError(nil, response, s.heldAuthorizationError(requestContext, trust, accessDenied, "", reason))
	return response
}

// heldAuthorizationError describes the Authorization Error Response of a
// request without sending it. walletReason is the wallet's own account of
// why it does not present; it is never sent.
//
// The wallet answers only a request it could present to: RFC 6749 Section
// 4.1.2.1 has a request with an invalid redirection URI or client identifier
// not answered at that URI, and a Response URI is where a Request Object the
// wallet could not validate, or a Verifier the wallet is not configured to
// reach, asks to be answered.
func (s *walletHarnessServer) heldAuthorizationError(
	requestContext *resolvedRequestContext,
	trust trustEvaluation,
	code string,
	description string,
	walletReason string,
) *authorizationErrorReport {
	report := &authorizationErrorReport{Error: code, ErrorDescription: description, WalletReason: walletReason}
	if err := s.ensurePresentationRequestTrust(trust, false, false); err != nil {
		report.NotSent = "the request is not tied to a Verifier the wallet answers: " + err.Error()
		return report
	}
	report.AwaitingEndUser = true
	report.NotSent = "the End-User has not declined the request"
	report.State = requestContext.State
	report.ResponseURI = requestContext.ResponseURI
	report.ResponseMode = requestContext.ResponseMode
	return report
}

// sendAuthorizationError posts the Authorization Error Response a report
// holds to the Response URI of its request, and records what was sent and
// what the Response Endpoint answered.
//
// OpenID4VP 1.0 Section 5.6: "Both successful and error responses SHOULD be
// returned using the supplied Response Mode". Under direct_post.jwt the
// parameters are the payload of the encrypted response; Section 8.3.1: "If a
// Wallet is unable to generate an encrypted response, it MAY send an error
// response without encryption as per Section 8.2."
func (s *walletHarnessServer) sendAuthorizationError(
	ctx context.Context,
	requestContext *resolvedRequestContext,
	report *authorizationErrorReport,
	lookingGlassSessionID string,
) {
	if !report.AwaitingEndUser {
		return
	}
	report.AwaitingEndUser = false
	report.NotSent = ""

	form := url.Values{}
	form.Set("error", report.Error)
	if report.ErrorDescription != "" {
		form.Set("error_description", report.ErrorDescription)
	}
	if requestContext.State != "" {
		form.Set("state", requestContext.State)
	}
	if requestContext.ResponseMode == "direct_post.jwt" {
		encrypted, plaintext, err := encryptAuthorizationError(requestContext, form)
		if err != nil {
			report.NotEncrypted = err.Error()
		} else {
			report.Encrypted = true
			form = url.Values{"response": {encrypted}}
			ctx = withRequestPlaintext(ctx, plaintext)
		}
	}

	step := protocolStep{Step: "Authorization Error Response", RFCReference: authorizationErrorReference, Actor: "wallet→verifier"}
	status, body, err := s.postAuthorizationResponse(ctx, requestContext, form, step, lookingGlassSessionID)
	if err != nil {
		report.transit = err
		report.NotSent = err.Error()
		return
	}
	report.Sent = true
	report.UpstreamStatus = status
	report.UpstreamBody = body
}

// encryptAuthorizationError encrypts the parameters of an Authorization Error
// Response to the key the Verifier advertised for the response (OpenID4VP 1.0
// Section 8.3), and returns the JWE with the payload it holds.
func encryptAuthorizationError(requestContext *resolvedRequestContext, parameters url.Values) (string, []byte, error) {
	if requestContext.ResponseEncryptionJWK == nil {
		return "", nil, fmt.Errorf("the request carries no response encryption key in client_metadata.jwks")
	}
	payload := make(map[string]string, len(parameters))
	for name := range parameters {
		payload[name] = parameters.Get(name)
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return "", nil, fmt.Errorf("marshal Authorization Error Response payload: %w", err)
	}
	compact, err := encryptAuthorizationResponsePayload(*requestContext.ResponseEncryptionJWK, plaintext, selectMdocResponseEnc(requestContext.ResponseEncValues))
	if err != nil {
		return "", nil, err
	}
	return compact, plaintext, nil
}

// reportAuthorizationError adds the Authorization Error Response of a request
// to a wallet API response: the report as authorization_error_response and a
// Looking Glass event. A redirect_uri the Response Endpoint returned is acted
// on as after a presentation: OpenID4VP 1.0 Section 8.2 defines it for the
// response to the Authorization Response, error or not. wallet is the session
// that holds that redirect.
func (s *walletHarnessServer) reportAuthorizationError(
	wallet *walletMaterial,
	response map[string]interface{},
	report *authorizationErrorReport,
) {
	response["authorization_error_response"] = report
	title := "Authorization Error Response Sent"
	data := map[string]interface{}{
		"error":         report.Error,
		"wallet_reason": report.WalletReason,
		"rfc_reference": authorizationErrorReference,
	}
	if report.ErrorDescription != "" {
		data["error_description"] = report.ErrorDescription
	}
	switch {
	case report.Sent:
		data["state"] = report.State
		data["response_uri"] = report.ResponseURI
		data["response_mode"] = report.ResponseMode
		data["encrypted"] = report.Encrypted
		if report.NotEncrypted != "" {
			data["not_encrypted"] = report.NotEncrypted
		}
		data["upstream_status"] = report.UpstreamStatus
		data["upstream_body"] = report.UpstreamBody
	case report.AwaitingEndUser:
		title = "Authorization Error Response Held"
		data["awaiting_end_user"] = true
		data["not_sent"] = report.NotSent
		data["state"] = report.State
		data["response_uri"] = report.ResponseURI
		data["response_mode"] = report.ResponseMode
		data["rfc_reference"] = endUserConsentReference
	default:
		title = "Authorization Error Response Not Sent"
		data["not_sent"] = report.NotSent
		data["rfc_reference"] = "RFC 6749 Section 4.1.2.1"
	}
	events, _ := response["_looking_glass_events"].([]walletLifecycleEvent)
	events = append(events, newWalletEvent("authorization_error_response", title, data))
	response["_looking_glass_events"] = events
	if !report.Sent || extractVerifierRedirectURI(report.UpstreamBody) == "" {
		return
	}
	if wallet == nil {
		response["redirect_uri_not_followed"] = "the wallet has no session to hold the redirect_uri in"
		return
	}
	s.addVerifierRedirect(wallet, response, report.UpstreamBody, events)
}

// handleAPIDecline answers a presentation request the End-User declines, and
// is the one route on which the wallet returns an error to a Verifier
// (OpenID4VP 1.0 Section 15.1). The wallet resolves the request as it does to
// present it. A request it refused for a failure it reports to the Verifier
// is answered with that failure's error code. Any other request is answered
// with access_denied, which Section 8.5 names for an End-User who "did not
// give consent to share the requested Credentials with the Verifier". A
// request the wallet could not present to is declined without a response.
func (s *walletHarnessServer) handleAPIDecline(w http.ResponseWriter, r *http.Request) {
	r, respond := recordProtocolExchanges(w, r)
	if r.Method != http.MethodPost {
		respond(http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	var req apiWalletRequest
	if err := decodeJSONBody(r, &req); err != nil {
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}
	scopeKey, _, err := s.resolveAPIScopeKey(w, r)
	if err != nil {
		respond(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return
	}
	wallet, err := s.getOrCreateWallet(scopeKey, requestBaseURL(r))
	if err != nil {
		respond(http.StatusInternalServerError, map[string]string{
			"error":             "server_error",
			"error_description": err.Error(),
		})
		return
	}

	envelope, requestContext, trust, err := s.resolveWalletPresentationContext(r.Context(), req)
	report := (*authorizationErrorReport)(nil)
	var requestErr *authorizationRequestError
	switch {
	case err == nil:
		report = s.heldAuthorizationError(requestContext, trust, accessDenied, "", "the End-User declined the request")
	case requestContext != nil && errors.As(err, &requestErr):
		report = s.heldAuthorizationError(requestContext, trust, requestErr.Code, requestErr.Description, err.Error())
	default:
		respond(http.StatusBadRequest, s.refusePresentationRequest(requestContext, trust, err))
		return
	}

	declineResponse := map[string]interface{}{
		"mode":          "decline",
		"request_id":    requestContext.RequestID,
		"response_mode": requestContext.ResponseMode,
		"response_uri":  requestContext.ResponseURI,
		"wallet_scope":  wallet.ScopeKey,
		"trust":         trust,
	}
	if envelope != nil {
		declineResponse["request_uri"] = envelope.RequestURI
	}
	s.sendAuthorizationError(r.Context(), requestContext, report, strings.TrimSpace(req.LookingGlassSessionID))
	s.reportAuthorizationError(wallet, declineResponse, report)
	switch {
	case report.transit != nil:
		declineResponse["error"] = "wallet_submission_failed"
		declineResponse["error_description"] = report.transit.Error()
		respond(http.StatusBadGateway, declineResponse)
	case report.Sent:
		respond(report.UpstreamStatus, declineResponse)
	default:
		respond(http.StatusOK, declineResponse)
	}
}
