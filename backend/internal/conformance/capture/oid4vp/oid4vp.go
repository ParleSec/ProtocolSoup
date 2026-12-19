package oid4vp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
	"github.com/google/uuid"
)

func init() {
	capture.Register("VP-008", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "bind-and-repeat",
			Description: "The conformance client POSTs a wallet_nonce to a request_uri_method=post request_uri, then repeats the same POST. The first response must carry the nonce in the signed request object; the second must be byte-identical.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return walletNonceBinding(ctx, env, false)
			},
		},
		Failing: []*capture.Scenario{{
			Name:        "change-nonce",
			Description: "The conformance client binds one wallet_nonce, then POSTs a different wallet_nonce to the same request_uri.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return walletNonceBinding(ctx, env, true)
			},
		}},
	})
}

// walletNonceBinding exercises OID4VP 1.0 Section 5.10: "When received, the
// Verifier MUST use it as the wallet_nonce value in the signed authorization
// request object."
func walletNonceBinding(ctx context.Context, env *capture.Env, changeNonce bool) (conformance.ArtefactOutcome, error) {
	_, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{
		ResponseMode:     "direct_post",
		Credential:       capture.SDJWTQuery(env.BaseURL + "/credentials/university_degree"),
		RequestURIMethod: "post",
	})
	if err != nil {
		return "", err
	}
	first := uuid.NewString()
	fetch := func(nonce string) (*capture.Response, error) {
		req, err := capture.NewForm(requestURI, url.Values{"wallet_nonce": {nonce}})
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/oauth-authz-req+jwt")
		return env.Do(ctx, req)
	}

	bound, err := fetch(first)
	if err != nil {
		return "", err
	}
	if bound.Status != http.StatusOK {
		return conformance.OutcomeRejected, nil
	}
	claim, err := capture.JWTClaim(string(bound.Body), "wallet_nonce")
	if err != nil {
		return "", err
	}
	if claim != first {
		return "", fmt.Errorf("request object wallet_nonce is %q, want %q", claim, first)
	}

	second := first
	if changeNonce {
		second = uuid.NewString()
	}
	again, err := fetch(second)
	if err != nil {
		return "", err
	}
	switch {
	case again.Status == http.StatusOK && !changeNonce:
		if string(again.Body) != string(bound.Body) {
			return "", fmt.Errorf("repeated retrieval with the same wallet_nonce returned a different request object")
		}
		return conformance.OutcomeAccepted, nil
	case again.Status == http.StatusOK:
		return conformance.OutcomeAccepted, nil
	case again.Status == http.StatusBadRequest && again.Error() == "invalid_request":
		return conformance.OutcomeRejected, nil
	default:
		return "", fmt.Errorf("request_uri answered %d %s", again.Status, capture.Truncate(again.Body))
	}
}
