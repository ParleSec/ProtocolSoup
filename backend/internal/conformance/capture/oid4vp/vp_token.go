package oid4vp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

// VP Token, DCQL Credential Query and scope requirements (OID4VP 1.0
// Sections 5.5, 6.1 and 8.1, Appendix B.1.3.1.5).

// The scope values the verifier defines for the university degree, and the id
// of the Credential Query each is an alias for. They are written out here,
// not read from the verifier's code, because a client learns them from the
// verifier's documentation: OID4VP 1.0 Section 5.5 leaves "the mapping
// between a certain scope value and the respective DCQL query" out of scope.
const (
	degreeSDJWTScope        = "com.protocolsoup.university_degree_sd_jwt_presentation"
	degreeSDJWTScopeQueryID = "university_degree_sd_jwt"
	degreeJWTVCScope        = "com.protocolsoup.university_degree_jwt_vc_json_presentation"
	degreeJWTVCScopeQueryID = "university_degree_jwt_vc_json"
)

func init() {
	capture.Register("VP-013", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "keyed-by-credential-query-id",
			Description: "The conformance client, holding an SD-JWT VC that the issuer issued to it, fetches a direct_post request object from the request_uri and POSTs a vp_token that is a JSON object whose one key is the id of the request's Credential Query and whose value is an array holding the one Presentation.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return keyedVPToken(ctx, env, true)
			},
		},
		Failing: []*capture.Scenario{{
			Name:        "presentation-without-the-object",
			Description: "The conformance client POSTs the same kind of Presentation as the vp_token value itself, an SD-JWT with its Key Binding JWT, with no JSON object naming the Credential Query it answers.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return keyedVPToken(ctx, env, false)
			},
		}},
	})

	capture.Register("VP-014", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "nonce-and-aud-of-the-request",
			Description: "The conformance client obtains a jwt_vc_json credential bound to the did:jwk of its own key, fetches a direct_post request object for that credential, and POSTs a Verifiable Presentation in the JWT encoding whose nonce is the request's nonce and whose aud is the Client Identifier, signed by the key of the holder DID.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return jwtPresentationBinding(ctx, env, true)
			},
		},
		Failing: []*capture.Scenario{{
			Name:        "nonce-of-another-request",
			Description: "The conformance client POSTs a Verifiable Presentation of the same kind whose nonce is not the nonce of the request it answers, as a presentation replayed from another request would carry.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return jwtPresentationBinding(ctx, env, false)
			},
		}},
	})

	capture.Register("VP-015", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "credential-query-members",
			Description: "The conformance client fetches a request object from the request_uri. Each entry of dcql_query.credentials must be an object with an id of alphanumeric, underscore or hyphen characters that no other entry repeats, a format, and a meta object.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run:         credentialQueryMembers,
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "A Credential Query is written by the Verifier into its own request object, and OpenID4VP defines no wallet or client request that could make it malformed, so there is nothing for the verifier to reject.",
		},
	})

	capture.Register("VP-016", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "answered-under-the-aliased-query-id",
			Description: "The conformance client, holding an SD-JWT VC that the issuer issued to it, fetches a request object that carries the scope value " + degreeSDJWTScope + " and no dcql_query, and POSTs a vp_token whose one key is " + degreeSDJWTScopeQueryID + ", the id of the Credential Query that scope value is an alias for.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return scopeAliasedPresentation(ctx, env, degreeSDJWTScopeQueryID)
			},
		},
		Failing: []*capture.Scenario{{
			Name:        "key-outside-the-aliased-query",
			Description: "The conformance client answers the same scope request with the same kind of Presentation under the key " + capture.DCQLCredentialID + ", which is not the id of a Credential Query in the DCQL query the scope value is an alias for.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				return scopeAliasedPresentation(ctx, env, capture.DCQLCredentialID)
			},
		}},
	})

	capture.Register("VP-017", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "two-scope-values-two-ids",
			Description: "The conformance client, holding an SD-JWT VC and a jwt_vc_json credential that the issuer issued to it, fetches a request object whose scope carries two values, " + degreeSDJWTScope + " and " + degreeJWTVCScope + ", and POSTs a vp_token with one Presentation under each of the two Credential Query ids, " + degreeSDJWTScopeQueryID + " and " + degreeJWTVCScopeQueryID + ".",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeAccepted,
			Run:         twoScopeValues,
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "The identifiers in the DCQL queries that scope values stand for are fixed by the party that defines the scope values, here the Verifier, and OpenID4VP defines no wallet or client request that could make two of them collide, so there is nothing for the verifier to reject.",
		},
	})
}

// scopeRequest has the verifier create a direct_post request with scope and
// fetches its request object, which must carry that scope and no dcql_query
// (OID4VP 1.0 Section 5.1: "Either a dcql_query or a scope parameter
// representing a DCQL Query MUST be present in the Authorization Request, but
// not both").
func scopeRequest(ctx context.Context, env *capture.Env, scope string) (string, *capture.RequestObject, error) {
	requestID, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{ResponseMode: "direct_post", Scope: scope})
	if err != nil {
		return "", nil, err
	}
	object, err := capture.FetchRequestObject(ctx, env, requestURI)
	if err != nil {
		return "", nil, err
	}
	if got := object.Claim("scope"); got != scope {
		return "", nil, fmt.Errorf("request object scope is %q, want %q", got, scope)
	}
	if _, present := object.Claims["dcql_query"]; present {
		return "", nil, fmt.Errorf("request object carries a dcql_query beside its scope")
	}
	return requestID, object, nil
}

// onlyPresentation takes the one Presentation out of a vp_token a capture
// holder built, so a scenario can key it by another Credential Query id.
func onlyPresentation(vpToken string) (string, error) {
	var presentations map[string][]string
	if err := json.Unmarshal([]byte(vpToken), &presentations); err != nil {
		return "", err
	}
	if len(presentations[capture.DCQLCredentialID]) != 1 {
		return "", fmt.Errorf("the holder built %d presentations, want 1", len(presentations[capture.DCQLCredentialID]))
	}
	return presentations[capture.DCQLCredentialID][0], nil
}

// scopeAliasedPresentation answers a scope request for the SD-JWT VC degree
// with a Presentation under key (OID4VP 1.0 Section 5.5).
func scopeAliasedPresentation(ctx context.Context, env *capture.Env, key string) (conformance.ArtefactOutcome, error) {
	holder, err := capture.IssueSDJWTHolder(ctx, env)
	if err != nil {
		return "", err
	}
	requestID, object, err := scopeRequest(ctx, env, degreeSDJWTScope)
	if err != nil {
		return "", err
	}
	built, err := holder.Present(object.Claim("client_id"), object.Claim("nonce"))
	if err != nil {
		return "", err
	}
	presentation, err := onlyPresentation(built)
	if err != nil {
		return "", err
	}
	vpToken, err := json.Marshal(map[string][]string{key: {presentation}})
	if err != nil {
		return "", err
	}
	return presentationDecision(ctx, env, object, requestID, string(vpToken), "vp_token_invalid")
}

// twoScopeValues answers a request made with two scope values at once, one
// Presentation under the Credential Query id of each (OID4VP 1.0 Section 5.5).
func twoScopeValues(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	sdjwtHolder, err := capture.IssueSDJWTHolder(ctx, env)
	if err != nil {
		return "", err
	}
	jwtvcHolder, err := capture.IssueJWTVCHolder(ctx, env)
	if err != nil {
		return "", err
	}
	requestID, object, err := scopeRequest(ctx, env, degreeSDJWTScope+" "+degreeJWTVCScope)
	if err != nil {
		return "", err
	}
	clientID, nonce := object.Claim("client_id"), object.Claim("nonce")
	sdjwtBuilt, err := sdjwtHolder.Present(clientID, nonce)
	if err != nil {
		return "", err
	}
	sdjwtPresentation, err := onlyPresentation(sdjwtBuilt)
	if err != nil {
		return "", err
	}
	jwtvcBuilt, err := jwtvcHolder.Present(clientID, nonce)
	if err != nil {
		return "", err
	}
	jwtvcPresentation, err := onlyPresentation(jwtvcBuilt)
	if err != nil {
		return "", err
	}
	vpToken, err := json.Marshal(map[string][]string{
		degreeSDJWTScopeQueryID: {sdjwtPresentation},
		degreeJWTVCScopeQueryID: {jwtvcPresentation},
	})
	if err != nil {
		return "", err
	}
	return presentationDecision(ctx, env, object, requestID, string(vpToken), "vp_token_invalid")
}

// keyedVPToken presents an SD-JWT VC over direct_post with the vp_token
// either keyed by Credential Query id (OID4VP 1.0 Section 8.1) or as the bare
// Presentation string.
func keyedVPToken(ctx context.Context, env *capture.Env, keyed bool) (conformance.ArtefactOutcome, error) {
	holder, err := capture.IssueSDJWTHolder(ctx, env)
	if err != nil {
		return "", err
	}
	requestID, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{ResponseMode: "direct_post", Credential: capture.SDJWTQuery(holder.VCT)})
	if err != nil {
		return "", err
	}
	object, err := capture.FetchRequestObject(ctx, env, requestURI)
	if err != nil {
		return "", err
	}
	vpToken, err := holder.Present(object.Claim("client_id"), object.Claim("nonce"))
	if err != nil {
		return "", err
	}
	if !keyed {
		if vpToken, err = onlyPresentation(vpToken); err != nil {
			return "", err
		}
	}
	return presentationDecision(ctx, env, object, requestID, vpToken, "vp_token_invalid")
}

// jwtPresentationBinding presents a jwt_vc_json credential with the nonce of
// the request, or with another nonce (OID4VP 1.0 Appendix B.1.3.1.5).
func jwtPresentationBinding(ctx context.Context, env *capture.Env, requestNonce bool) (conformance.ArtefactOutcome, error) {
	holder, err := capture.IssueJWTVCHolder(ctx, env)
	if err != nil {
		return "", err
	}
	requestID, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{ResponseMode: "direct_post", Credential: capture.JWTVCQuery()})
	if err != nil {
		return "", err
	}
	object, err := capture.FetchRequestObject(ctx, env, requestURI)
	if err != nil {
		return "", err
	}
	nonce := object.Claim("nonce")
	if nonce == "" {
		return "", fmt.Errorf("request object carries no nonce")
	}
	if !requestNonce {
		nonce = "nonce-of-another-request"
	}
	vpToken, err := holder.Present(object.Claim("client_id"), nonce)
	if err != nil {
		return "", err
	}
	return presentationDecision(ctx, env, object, requestID, vpToken, "nonce_mismatch")
}

// presentationDecision POSTs vp_token with the request's state to the
// response_uri and reads the verifier's decision. A denial counts as this
// requirement's rejection only when it reports rejectedWith.
func presentationDecision(ctx context.Context, env *capture.Env, object *capture.RequestObject, requestID, vpToken, rejectedWith string) (conformance.ArtefactOutcome, error) {
	state := object.Claim("state")
	if state == "" {
		return "", fmt.Errorf("request object carries no state")
	}
	resp, err := capture.PostResponse(ctx, env, object, url.Values{"vp_token": {vpToken}, "state": {state}})
	if err != nil {
		return "", err
	}
	if resp.Status != http.StatusOK {
		return "", fmt.Errorf("response_uri answered %d %s", resp.Status, capture.Truncate(resp.Body))
	}
	policy, err := capture.FetchResult(ctx, env, requestID)
	if err != nil {
		return "", err
	}
	if policy.Allowed {
		return conformance.OutcomeAccepted, nil
	}
	if !policy.HasReason(rejectedWith, "") {
		return "", fmt.Errorf("verifier denied the presentation without reporting %s: %s (%s)",
			rejectedWith, strings.Join(policy.ReasonCodes, ", "), strings.Join(policy.Reasons, "; "))
	}
	return conformance.OutcomeRejected, nil
}

// credentialQueryIDPattern is the id syntax of OID4VP 1.0 Section 6.1: "a
// non-empty string consisting of alphanumeric, underscore (_), or hyphen (-)
// characters".
var credentialQueryIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// credentialQueryMembers checks the Credential Queries of a request object
// against OID4VP 1.0 Section 6.1.
func credentialQueryMembers(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	_, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{ResponseMode: "direct_post", Credential: capture.SDJWTQuery(env.BaseURL + "/credentials/university_degree")})
	if err != nil {
		return "", err
	}
	object, err := capture.FetchRequestObject(ctx, env, requestURI)
	if err != nil {
		return "", err
	}
	query, _ := object.Claims["dcql_query"].(map[string]any)
	credentials, _ := query["credentials"].([]any)
	if len(credentials) == 0 {
		return "", fmt.Errorf("request object dcql_query has no credentials array")
	}
	seen := map[string]bool{}
	for index, raw := range credentials {
		entry, ok := raw.(map[string]any)
		if !ok {
			return "", fmt.Errorf("dcql_query.credentials[%d] is not an object", index)
		}
		id, _ := entry["id"].(string)
		if !credentialQueryIDPattern.MatchString(id) {
			return "", fmt.Errorf("dcql_query.credentials[%d].id %q is not a string of alphanumeric, underscore or hyphen characters", index, id)
		}
		if seen[id] {
			return "", fmt.Errorf("dcql_query.credentials repeats the id %q", id)
		}
		seen[id] = true
		if format, _ := entry["format"].(string); format == "" {
			return "", fmt.Errorf("dcql_query.credentials[%d] has no format", index)
		}
		if _, ok := entry["meta"].(map[string]any); !ok {
			return "", fmt.Errorf("dcql_query.credentials[%d] has no meta object", index)
		}
	}
	return conformance.OutcomeAccepted, nil
}
