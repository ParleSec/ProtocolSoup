package oid4vp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

// The redirect_uri a Response Endpoint returns and the release of the result
// behind it (OID4VP 1.0 Sections 8.2, 14.2 and 14.3.3; HAIP 1.0 Section 5.1).
// The conformance client plays both sides of the Verifier's own interface
// here: it creates the request, as a Verifier's frontend does, and it
// answers the request, as a Wallet does. The transaction_id it reads a
// result with is the one the verifier returned when it created the request.

func init() {
	capture.Register("VP-032", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "fresh-response-code-in-each-redirect-uri",
			Description: "The conformance client presents an SD-JWT VC the issuer issued to it in encrypted direct_post.jwt responses to two HAIP requests. The Response Endpoint must answer each with a redirect_uri that is an absolute URI and carries a response_code of 128 bits or more in its fragment. The two values must differ, and neither may be or contain the request_id, state or nonce of its request.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run:         freshResponseCodeInEachRedirectURI,
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "The verifier creates the value itself when it processes an Authorization Response, and OpenID4VP defines no request that sets or repeats it, so there is nothing a wallet or client could send for the verifier to refuse.",
		},
	})

	capture.Register("VP-033", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "result-with-the-response-code",
			Description: "The conformance client presents an SD-JWT VC the issuer issued to it in an encrypted direct_post.jwt response to a HAIP request it created, and reads the Response Code from the fragment of the redirect_uri the Response Endpoint returns. It POSTs that Response Code with its transaction_id to /oid4vp/result. The verifier must release the result.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run:         resultWithTheResponseCode,
		},
		Failing: []*capture.Scenario{{
			Name:        "result-with-a-guessed-response-code",
			Description: "The conformance client presents a valid SD-JWT VC to a HAIP request it created, then POSTs its transaction_id to /oid4vp/result with 32 random bytes of its own in place of the Response Code the redirect_uri carried. The verifier must answer 403 access_denied and release no result.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run:         resultWithAGuessedResponseCode,
		}},
	})

	capture.Register("VP-034", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "result-by-transaction-id",
			Description: "The conformance client presents an SD-JWT VC the issuer issued to it in a direct_post response to a request it created, then POSTs the transaction_id the verifier returned at creation to /oid4vp/result. The transaction_id is in nothing the Wallet is sent. The verifier must release the result.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run:         resultByTransactionID,
		},
		Failing: []*capture.Scenario{{
			Name:        "result-by-request-id",
			Description: "The conformance client presents a valid SD-JWT VC in a direct_post response, then POSTs the jti of the Request Object it fetched as a Wallet, which is the verifier's request_id, to /oid4vp/result as the transaction_id. A value the Wallet holds must read no result: the verifier must answer 404 invalid_request.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run:         resultByRequestID,
		}},
	})

	capture.Register("HAIP-VP-003", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "redirect-uri-in-the-response-endpoint-answer",
			Description: "The conformance client presents an SD-JWT VC the issuer issued to it in an encrypted direct_post.jwt response to a HAIP request. The Response Endpoint must answer 200 with Content-Type application/json and a JSON object that carries redirect_uri, an absolute URI.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run:         redirectURIInTheResponseEndpointAnswer,
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "The verifier adds redirect_uri itself to its answer to every Authorization Response of a HAIP request, so there is nothing a wallet could send for the verifier to refuse.",
		},
	})

	capture.Register("HAIP-VP-004", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "redirect-back-in-the-initiating-session",
			Description: "The conformance client creates a HAIP request, presents an SD-JWT VC the issuer issued to it, and follows the redirect back in the session that created the request: it POSTs that session's transaction_id with the Response Code from the redirect_uri to /oid4vp/result. The verifier must release the presentation's result.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run:         resultWithTheResponseCode,
		},
		Failing: []*capture.Scenario{{
			Name:        "redirect-not-followed",
			Description: "The conformance client creates a HAIP request and presents a valid SD-JWT VC to it, but does not follow the redirect_uri the Response Endpoint returns: it POSTs only its transaction_id to /oid4vp/result. The verifier must answer with the status awaiting_redirect and no result.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run:         redirectNotFollowed,
		}, {
			Name:        "redirect-back-in-another-session",
			Description: "The conformance client creates two HAIP requests, as two user sessions, and presents a valid SD-JWT VC to each. It then POSTs the Response Code from the first request's redirect_uri to /oid4vp/result with the transaction_id of the second, as a redirect back that arrives in a session other than the one that started the request. The verifier must answer 403 access_denied and release no result.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run:         redirectBackInAnotherSession,
		}},
	})
}

// releaseOutcome reads what /oid4vp/result did with a request for a result:
// accepted when it released an allowed presentation, rejected when it
// released nothing.
func releaseOutcome(resp *capture.Response) (conformance.ArtefactOutcome, error) {
	switch {
	case resp.Status == http.StatusForbidden && resp.Error() == "access_denied",
		resp.Status == http.StatusNotFound && resp.Error() == "invalid_request":
		return conformance.OutcomeRejected, nil
	case resp.Status != http.StatusOK:
		return "", fmt.Errorf("result endpoint answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
	status, policy, err := capture.ResultStatus(resp)
	if err != nil {
		return "", err
	}
	switch {
	case status == "awaiting_redirect" && policy == nil:
		return conformance.OutcomeRejected, nil
	case status == "completed" && policy != nil && policy.Allowed:
		return conformance.OutcomeAccepted, nil
	case status == "completed" && policy != nil:
		return "", fmt.Errorf("the verifier released the result of a presentation it denied: %s (%s)",
			strings.Join(policy.ReasonCodes, ", "), strings.Join(policy.Reasons, "; "))
	}
	return "", fmt.Errorf("result endpoint answered with status %q: %s", status, capture.Truncate(resp.Body))
}

// presentIssuedCredentialToHAIPRequest obtains an SD-JWT VC from the issuer
// and presents it to a HAIP request the client creates.
func presentIssuedCredentialToHAIPRequest(ctx context.Context, env *capture.Env) (*haipPresentation, error) {
	h, err := capture.IssueSDJWTHolder(ctx, env)
	if err != nil {
		return nil, err
	}
	return presentToHAIPRequest(ctx, env, h)
}

// absoluteRedirectURI reads redirect_uri from the Response Endpoint's answer
// and checks it against OID4VP 1.0 Section 8.2: "The value of the redirect URI
// is an absolute URI as defined by [RFC3986] Section 4.3 and is chosen by the
// Verifier."
func absoluteRedirectURI(answer *capture.Response) (*url.URL, error) {
	if contentType, _, _ := strings.Cut(answer.Header.Get("Content-Type"), ";"); strings.TrimSpace(contentType) != "application/json" {
		return nil, fmt.Errorf("the Response Endpoint answered with Content-Type %q, want application/json", answer.Header.Get("Content-Type"))
	}
	body, err := answer.JSON()
	if err != nil {
		return nil, err
	}
	raw, _ := body["redirect_uri"].(string)
	if raw == "" {
		return nil, fmt.Errorf("the Response Endpoint returned no redirect_uri: %s", capture.Truncate(answer.Body))
	}
	redirectURI, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("redirect_uri is not a URI: %w", err)
	}
	if redirectURI.Scheme == "" || redirectURI.Host == "" {
		return nil, fmt.Errorf("redirect_uri %q is not an absolute URI", raw)
	}
	return redirectURI, nil
}

// freshResponseCodeInEachRedirectURI checks the value in two redirect URIs
// against OID4VP 1.0 Section 8.2.
func freshResponseCodeInEachRedirectURI(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	h, err := capture.IssueSDJWTHolder(ctx, env)
	if err != nil {
		return "", err
	}
	seen := map[string]bool{}
	for range 2 {
		presentation, err := presentToHAIPRequest(ctx, env, h)
		if err != nil {
			return "", err
		}
		redirectURI, err := absoluteRedirectURI(presentation.Answer)
		if err != nil {
			return "", err
		}
		responseCode, err := capture.ResponseCode(presentation.Answer)
		if err != nil {
			return "", err
		}
		// "It is RECOMMENDED to use a cryptographic random value of 128 bits
		// or more."
		decoded, err := base64.RawURLEncoding.DecodeString(responseCode)
		if err != nil {
			return "", fmt.Errorf("response_code is not base64url: %w", err)
		}
		if len(decoded) < 16 {
			return "", fmt.Errorf("response_code holds %d bits, want 128 or more", len(decoded)*8)
		}
		if seen[responseCode] {
			return "", fmt.Errorf("two Authorization Responses were answered with the same response_code")
		}
		seen[responseCode] = true
		for name, value := range map[string]string{
			"request_id": presentation.RequestID,
			"state":      presentation.Object.Claim("state"),
			"nonce":      presentation.Object.Claim("nonce"),
		} {
			if value == "" {
				return "", fmt.Errorf("the request carries no %s", name)
			}
			if strings.Contains(redirectURI.String(), value) {
				return "", fmt.Errorf("redirect_uri contains the %s of its request", name)
			}
		}
	}
	return conformance.OutcomeAccepted, nil
}

// redirectURIInTheResponseEndpointAnswer checks the Response Endpoint's
// answer to a HAIP Authorization Response against HAIP 1.0 Section 5.1.
func redirectURIInTheResponseEndpointAnswer(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	presentation, err := presentIssuedCredentialToHAIPRequest(ctx, env)
	if err != nil {
		return "", err
	}
	if _, err := absoluteRedirectURI(presentation.Answer); err != nil {
		return "", err
	}
	return conformance.OutcomeAccepted, nil
}

// resultWithTheResponseCode reads a HAIP result as the session that created
// the request does after the redirect back.
func resultWithTheResponseCode(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	presentation, err := presentIssuedCredentialToHAIPRequest(ctx, env)
	if err != nil {
		return "", err
	}
	responseCode, err := capture.ResponseCode(presentation.Answer)
	if err != nil {
		return "", err
	}
	resp, err := capture.PostResult(ctx, env, presentation.RequestID, responseCode)
	if err != nil {
		return "", err
	}
	return releaseOutcome(resp)
}

// resultWithAGuessedResponseCode asks for a HAIP result with a value the
// client made up.
func resultWithAGuessedResponseCode(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	presentation, err := presentIssuedCredentialToHAIPRequest(ctx, env)
	if err != nil {
		return "", err
	}
	guess := make([]byte, 32)
	if _, err := rand.Read(guess); err != nil {
		return "", err
	}
	resp, err := capture.PostResult(ctx, env, presentation.RequestID, base64.RawURLEncoding.EncodeToString(guess))
	if err != nil {
		return "", err
	}
	return releaseOutcome(resp)
}

// redirectNotFollowed asks for a HAIP result without the Response Code.
func redirectNotFollowed(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	presentation, err := presentIssuedCredentialToHAIPRequest(ctx, env)
	if err != nil {
		return "", err
	}
	resp, err := capture.PostResult(ctx, env, presentation.RequestID, "")
	if err != nil {
		return "", err
	}
	return releaseOutcome(resp)
}

// redirectBackInAnotherSession takes the Response Code of one request to the
// session that created another.
func redirectBackInAnotherSession(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	h, err := capture.IssueSDJWTHolder(ctx, env)
	if err != nil {
		return "", err
	}
	initiating, err := presentToHAIPRequest(ctx, env, h)
	if err != nil {
		return "", err
	}
	other, err := presentToHAIPRequest(ctx, env, h)
	if err != nil {
		return "", err
	}
	responseCode, err := capture.ResponseCode(initiating.Answer)
	if err != nil {
		return "", err
	}
	resp, err := capture.PostResult(ctx, env, other.RequestID, responseCode)
	if err != nil {
		return "", err
	}
	return releaseOutcome(resp)
}

// presentToRequest presents an SD-JWT VC the issuer issued to the client in a
// direct_post response to a request outside the HAIP profile, and returns the
// request as the Wallet received it.
func presentToRequest(ctx context.Context, env *capture.Env) (requestID string, object *capture.RequestObject, err error) {
	h, err := capture.IssueSDJWTHolder(ctx, env)
	if err != nil {
		return "", nil, err
	}
	requestID, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{ResponseMode: "direct_post", Credential: capture.SDJWTQuery(h.VCT)})
	if err != nil {
		return "", nil, err
	}
	object, err = capture.FetchRequestObject(ctx, env, requestURI)
	if err != nil {
		return "", nil, err
	}
	vpToken, err := h.Present(object.Claim("client_id"), object.Claim("nonce"))
	if err != nil {
		return "", nil, err
	}
	resp, err := capture.PostResponse(ctx, env, object, url.Values{"vp_token": {vpToken}, "state": {object.Claim("state")}})
	if err != nil {
		return "", nil, err
	}
	if resp.Status != http.StatusOK {
		return "", nil, fmt.Errorf("response_uri answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
	return requestID, object, nil
}

// resultByTransactionID reads a result with the transaction_id, after
// checking that the request the Wallet was sent does not carry it.
func resultByTransactionID(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	requestID, object, err := presentToRequest(ctx, env)
	if err != nil {
		return "", err
	}
	transactionID, err := env.TransactionID(requestID)
	if err != nil {
		return "", err
	}
	if strings.Contains(object.Compact, transactionID) {
		return "", fmt.Errorf("the Request Object carries the transaction_id")
	}
	for name, value := range object.Claims {
		if text, ok := value.(string); ok && strings.Contains(text, transactionID) {
			return "", fmt.Errorf("the Request Object claim %s carries the transaction_id", name)
		}
	}
	resp, err := capture.PostResult(ctx, env, requestID, "")
	if err != nil {
		return "", err
	}
	return releaseOutcome(resp)
}

// resultByRequestID asks for a result with the identifier the Wallet holds.
func resultByRequestID(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	requestID, object, err := presentToRequest(ctx, env)
	if err != nil {
		return "", err
	}
	if object.Claim("jti") != requestID {
		return "", fmt.Errorf("the Request Object jti is %q, want the request_id %q", object.Claim("jti"), requestID)
	}
	resp, err := capture.PostResultBody(ctx, env, object.Claim("jti"), "")
	if err != nil {
		return "", err
	}
	return releaseOutcome(resp)
}
