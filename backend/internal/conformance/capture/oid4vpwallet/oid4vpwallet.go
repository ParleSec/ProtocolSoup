// Package oid4vpwallet captures the OpenID4VP requirements the hosted wallet
// meets as the receiver of an Authorization Request: Client Identifier
// Prefix handling, unrecognised parameters, request_uri retrieval,
// transaction_data, the wallet_nonce check after POST retrieval, the unsigned
// request of the redirect_uri Client Identifier Prefix, and the HAIP floor of
// validating ES256-signed requests. The conformance client calls the wallet's
// API; the wallet's own hops join each artefact.
package oid4vpwallet

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/ParleSec/ProtocolSoup/internal/conformance"
	"github.com/ParleSec/ProtocolSoup/internal/conformance/capture"
)

// Hop steps as cmd/walletharness labels them.
const (
	stepFetchRequestObject    = "Fetch Request Object"
	stepAuthorizationResponse = "Authorization Response"
	stepResolveDIDDocument    = "Resolve Verifier DID Document"
)

// requestObjectMediaType is the media type RFC 9101 registers for a Request
// Object and OpenID4VP 1.0 Section 5.10.1 requires of a request_uri response.
const requestObjectMediaType = "application/oauth-authz-req+jwt"

func init() {
	capture.RegisterWallet("VP-001", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "prefixed-client-id",
			Description: "The conformance client has the production verifier create a HAIP request, whose client_id carries the x509_hash Client Identifier Prefix, and asks the hosted wallet to resolve its request_uri. The wallet reads the prefix from the text before the first colon and verifies the request object by that prefix's rules.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				result, object, err := resolveHAIPRequest(ctx, env)
				if err != nil || result.Status != http.StatusOK {
					return outcomeOf(result, err)
				}
				clientID := object.Claim("client_id")
				if !strings.HasPrefix(clientID, "x509_hash:") {
					return "", fmt.Errorf("the request object client_id is %q, want an x509_hash: prefix", clientID)
				}
				trust := trustOf(result)
				if trust.prefix != "x509_hash" || !trust.verified {
					return "", fmt.Errorf("the wallet classified client_id %q as %q (verified %t), want x509_hash verified", clientID, trust.prefix, trust.verified)
				}
				return conformance.OutcomeAccepted, nil
			},
		},
		Failing: []*capture.Scenario{{
			Name:        "undefined-prefix",
			Description: "The conformance client asks the hosted wallet to resolve a counterparty request_uri whose signed request object carries client_id entity_id:..., a prefix OpenID4VP 1.0 does not define, beside the removed client_id_scheme parameter claiming pre-registration. The wallet decides from the text before the colon alone and refuses.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				result, err := resolveCounterpartyRequest(ctx, env, "vp-001", nil)
				if err != nil {
					return "", err
				}
				return refusal(result, "invalid_request", `unsupported Client Identifier Prefix in "entity_id:`, stepFetchRequestObject)
			},
		}},
	})

	capture.RegisterWallet("VP-002", capture.Entry{
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindPassing: "The hosted wallet takes the refusal option Section 5.9.2 allows, so it accepts no request whose client_id carries an unrecognised Client Identifier Prefix.",
		},
		Failing: []*capture.Scenario{{
			Name:        "unrecognised-prefix",
			Description: "The conformance client asks the hosted wallet to resolve a counterparty request_uri whose signed request object carries client_id unregistered_prefix:..., a Client Identifier Prefix the wallet does not recognise. The wallet refuses the request rather than treating the identifier as pre-registered.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				result, err := resolveCounterpartyRequest(ctx, env, "vp-002", nil)
				if err != nil {
					return "", err
				}
				return refusal(result, "invalid_request", `unsupported Client Identifier Prefix in "unregistered_prefix:`, stepFetchRequestObject)
			},
		}},
	})

	capture.RegisterWallet("VP-003", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "extra-parameters-presented",
			Description: "The hosted wallet first obtains a University Degree Credential from the production issuer, which is not shown. The conformance client then asks it to present to a counterparty request_uri whose valid, ES256-signed request object also carries an unregistered x_protocolsoup_extension parameter, the removed client_id_scheme parameter naming redirect_uri, and the removed presentation_definition parameter. The wallet verifies the request by its decentralized_identifier prefix, presents the Credential dcql_query asks for, and posts an Authorization Response without a presentation_submission.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         presentWithUnrecognisedParameters,
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "A wallet that ignores unrecognised parameters has nothing to refuse; the one parameter it must not ignore, transaction_data, is shown refused under VP-011.",
		},
	})

	capture.RegisterWallet("VP-004", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "get-request-object",
			Description: "The conformance client has the production verifier create a direct_post request and asks the hosted wallet to resolve its request_uri. The wallet sends GET with Accept: application/oauth-authz-req+jwt and receives the compact signed request object itself, served with that media type.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         resolveByGET,
		},
		Failing: []*capture.Scenario{{
			Name:        "json-wrapped-request-object",
			Description: "The conformance client asks the hosted wallet to resolve a counterparty request_uri that answers GET with Content-Type: application/json and the signed request object wrapped in a JSON object. The wallet refuses the response for its media type before decoding anything.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				result, err := resolveCounterpartyRequest(ctx, env, "vp-004", nil)
				if err != nil {
					return "", err
				}
				return refusal(result, "invalid_request", `request_uri GET returned unsupported Content-Type "application/json`, stepFetchRequestObject)
			},
		}},
	})

	capture.RegisterWallet("VP-011", capture.Entry{
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindPassing: "The hosted wallet supports no transaction data type, so it refuses every request carrying transaction_data; there is no request with transaction_data it accepts.",
		},
		Failing: []*capture.Scenario{{
			Name:        "unsupported-transaction-data",
			Description: "The conformance client asks the hosted wallet to resolve a counterparty request_uri whose signed request object carries a transaction_data entry of a type no wallet implements. The wallet, which supports no transaction data type, returns invalid_transaction_data instead of ignoring the parameter.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				result, err := resolveCounterpartyRequest(ctx, env, "vp-011", nil)
				if err != nil {
					return "", err
				}
				check := `transaction data type "` + env.CounterpartyURL + `/scenarios/vp-011/transaction-type" is not supported`
				return refusal(result, "invalid_transaction_data", check, stepFetchRequestObject)
			},
		}},
	})

	capture.RegisterWallet("VP-012", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "post-wallet-nonce",
			Description: "The conformance client has the production verifier create a request_uri_method=post request and asks the hosted wallet to resolve it. The wallet POSTs a fresh wallet_nonce to the request_uri and accepts the signed request object because its wallet_nonce claim is the value it sent.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         resolveByPOST,
		},
		Failing: []*capture.Scenario{{
			Name:        "mismatched-wallet-nonce",
			Description: "The conformance client asks the hosted wallet to resolve a counterparty request_uri with request_uri_method=post. The counterparty answers the wallet's POSTed wallet_nonce with a signed request object whose wallet_nonce claim is a different value, and the wallet terminates request processing.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				result, err := resolveCounterpartyRequest(ctx, env, "vp-012", map[string]any{"request_uri_method": "post"})
				if err != nil {
					return "", err
				}
				return refusal(result, "invalid_request", "request object does not contain the wallet_nonce sent in the request_uri POST", stepFetchRequestObject)
			},
		}},
	})

	capture.RegisterWallet("VP-018", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "unsigned-request-presented",
			Description: "The hosted wallet first obtains a University Degree Credential from the production issuer, which is not shown. The conformance client then has the production verifier create a direct_post.jwt request under the redirect_uri Client Identifier Prefix. The verifier answers with the request's Authorization Request parameters, not signed, and its metadata is in client_metadata: the formats it accepts, its response encryption key and the content encryption algorithms it supports. The conformance client hands the wallet those parameters as an openid4vp: URI, and the wallet encrypts its Authorization Response to that key and posts it to the Response URI the Client Identifier names.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         presentToUnsignedRequest,
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "The sentence binds the Verifier, and an unsigned request gives this verifier nowhere else to put metadata: it carries no certificate, attestation or DID Document. A redirect_uri request sent without client_metadata would come from another party, and the wallet refuses it for what it lacks, such as the response encryption key of Section 8.3, not under this sentence.",
		},
	})

	capture.RegisterWallet("VP-019", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "no-request-uri-method",
			Description: "The conformance client has the production verifier create a request under the redirect_uri Client Identifier Prefix. The request is not signed, so the verifier's answer holds its Authorization Request parameters and no request_uri, and no request_uri_method either. The conformance client hands the hosted wallet those parameters as an openid4vp: URI and the wallet resolves the request from them.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         resolveUnsignedRequest,
		},
		Failing: []*capture.Scenario{{
			Name:        "verifier-asked-for-request-uri-method",
			Description: "The conformance client asks the production verifier for a request under the redirect_uri Client Identifier Prefix with request_uri_method=post. The request would carry request_uri_method with no request_uri, so the verifier refuses to create it.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				resp, err := capture.RequestUnsignedRequest(ctx, env, capture.RequestOptions{
					ResponseMode:     "direct_post",
					Credential:       capture.SDJWTQuery(capture.UniversityDegreeVCT),
					RequestURIMethod: "post",
				}, true)
				if err != nil {
					return "", err
				}
				switch {
				case resp.Status == http.StatusCreated:
					return conformance.OutcomeAccepted, nil
				case resp.Status == http.StatusBadRequest && resp.Error() == "invalid_request":
					return conformance.OutcomeRejected, nil
				}
				return "", fmt.Errorf("request creation answered %d %s", resp.Status, capture.Truncate(resp.Body))
			},
		}, {
			Name:        "wallet-handed-request-uri-method",
			Description: "The conformance client takes an unsigned request the production verifier created, adds request_uri_method=post to its parameters, and hands the result to the hosted wallet as an openid4vp: URI. The request carries request_uri_method and no request_uri, and the wallet refuses it.",
			Actor:       conformance.ActorConformanceClient,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				request, err := unsignedRequest(ctx, env, "direct_post", false)
				if err != nil {
					return "", err
				}
				result, err := callWallet(ctx, env, "/api/resolve", map[string]any{
					"openid4vp_uri": request.URI(map[string]string{"request_uri_method": "post"}),
				})
				if err != nil {
					return "", err
				}
				return refusalWithoutHop(result, "invalid_request", "request_uri_method is present in an authorization request that has no request_uri")
			},
		}},
	})

	capture.RegisterWallet("VP-020", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "request-object-verified",
			Description: "The conformance client has the production verifier create a request and hands the hosted wallet its request_uri with no request_uri_method. The request is under the verifier's default Client Identifier Prefix, x509_hash. The wallet retrieves the Request Object with GET, validates the x5c certificate chain, checks that the leaf certificate's hash is the one in client_id, and validates the signature with that certificate's key.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         resolveSignedRequest,
		},
		Failing: []*capture.Scenario{{
			Name:        "request-object-under-redirect-uri",
			Description: "The conformance client asks the hosted wallet to preview a presentation for a counterparty request_uri whose Request Object is signed ES256 and carries a client_id under the redirect_uri Client Identifier Prefix. The signature is valid and the counterparty publishes its key, but that prefix gives the wallet no key associated with the client, so the wallet refuses the Request Object with invalid_request_object.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				requestURI, err := counterpartyRequestURI(env, "vp-020")
				if err != nil {
					return "", err
				}
				result, err := callWallet(ctx, env, "/api/preview", map[string]any{"request_uri": requestURI})
				if err != nil {
					return "", err
				}
				if result.Status == http.StatusBadRequest {
					hop, err := requireHop(result, stepFetchRequestObject)
					if err != nil {
						return "", err
					}
					object, err := hopRequestObject(hop)
					if err != nil {
						return "", err
					}
					if clientID := object.Claim("client_id"); !strings.HasPrefix(clientID, "redirect_uri:") {
						return "", fmt.Errorf("the counterparty request object client_id is %q, want a redirect_uri: prefix", clientID)
					}
				}
				return refusal(result, "invalid_request_object", "a request using the redirect_uri Client Identifier Prefix cannot be signed", stepFetchRequestObject)
			},
		}},
	})

	capture.RegisterWallet("CW-H017", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "es256-request-verified",
			Description: "The conformance client has the production verifier create a HAIP request, signed ES256 with a P-256 key, and asks the hosted wallet to resolve its request_uri. The wallet validates the x5c chain named by the x509_hash client_id and verifies the ES256 signature with the leaf's EC key.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				result, object, err := resolveHAIPRequest(ctx, env)
				if err != nil || result.Status != http.StatusOK {
					return outcomeOf(result, err)
				}
				if alg := object.Header["alg"]; alg != "ES256" {
					return "", fmt.Errorf("the request object alg is %v, want ES256", alg)
				}
				trust := trustOf(result)
				if !trust.verified || trust.keyType != "EC" {
					return "", fmt.Errorf("the wallet reported request object verification verified=%t key_type=%q, want verified with an EC key", trust.verified, trust.keyType)
				}
				return conformance.OutcomeAccepted, nil
			},
		},
		Failing: []*capture.Scenario{{
			Name:        "broken-es256-signature",
			Description: "The conformance client asks the hosted wallet to preview a counterparty request_uri whose request object is signed ES256 under a decentralized_identifier client_id, with one claim changed after signing. The wallet resolves the did:web DID Document, checks the ES256 signature with the published P-256 key, and refuses because it does not verify.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				requestURI, err := counterpartyRequestURI(env, "cw-h017")
				if err != nil {
					return "", err
				}
				result, err := callWallet(ctx, env, "/api/preview", map[string]any{"request_uri": requestURI})
				if err != nil {
					return "", err
				}
				if result.Status == http.StatusBadRequest {
					hop, err := requireHop(result, stepFetchRequestObject)
					if err != nil {
						return "", err
					}
					if header, _, err := capture.JWTParts(hopBody(hop.ResponseBody, hop.ResponseBodyEncoding)); err != nil {
						return "", fmt.Errorf("the counterparty request object: %w", err)
					} else if header["alg"] != "ES256" {
						return "", fmt.Errorf("the counterparty request object alg is %v, want ES256", header["alg"])
					}
				}
				return refusal(result, "invalid_request_object", "request object signature verification failed", stepResolveDIDDocument)
			},
		}},
	})
}

// resolveHAIPRequest has the production verifier create a HAIP request and
// the wallet resolve it, returning the wallet's answer and the request object
// the wallet fetched. The HAIP profile signs ES256 under an x509_hash
// client_id.
func resolveHAIPRequest(ctx context.Context, env *capture.Env) (*capture.WalletResult, *capture.RequestObject, error) {
	_, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{
		HAIP:         true,
		ResponseMode: "direct_post.jwt",
		Credential:   capture.SDJWTQuery(capture.UniversityDegreeVCT),
	})
	if err != nil {
		return nil, nil, err
	}
	result, err := callWallet(ctx, env, "/api/resolve", map[string]any{"request_uri": requestURI})
	if err != nil {
		return nil, nil, err
	}
	if result.Status != http.StatusOK {
		return result, nil, nil
	}
	hop, err := requireHop(result, stepFetchRequestObject)
	if err != nil {
		return nil, nil, err
	}
	object, err := hopRequestObject(hop)
	if err != nil {
		return nil, nil, err
	}
	return result, object, nil
}

// resolveByGET is VP-004's passing scenario: the wallet retrieves a
// production request_uri with GET and receives the compact signed request
// object as application/oauth-authz-req+jwt.
func resolveByGET(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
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
	if hop.Method != http.MethodGet {
		return "", fmt.Errorf("the wallet retrieved the request_uri with %s, want GET", hop.Method)
	}
	if accept := headerValue(hop.RequestHeaders, "Accept"); accept != requestObjectMediaType {
		return "", fmt.Errorf("the wallet sent Accept %q, want %q", accept, requestObjectMediaType)
	}
	if contentType := mediaType(headerValue(hop.ResponseHeaders, "Content-Type")); contentType != requestObjectMediaType {
		return "", fmt.Errorf("the request_uri answered Content-Type %q, want %q", contentType, requestObjectMediaType)
	}
	object, err := hopRequestObject(hop)
	if err != nil {
		return "", err
	}
	if resolved, _ := result.Body["request"].(string); resolved != object.Compact {
		return "", fmt.Errorf("the wallet resolved a request object other than the one the request_uri returned")
	}
	return conformance.OutcomeAccepted, nil
}

// resolveByPOST is VP-012's passing scenario: the wallet POSTs a wallet_nonce
// to a production request_uri_method=post request_uri and accepts the request
// object because its wallet_nonce claim is the value it sent.
func resolveByPOST(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	_, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{
		ResponseMode:     "direct_post",
		Credential:       capture.SDJWTQuery(capture.UniversityDegreeVCT),
		RequestURIMethod: "post",
	})
	if err != nil {
		return "", err
	}
	result, err := callWallet(ctx, env, "/api/resolve", map[string]any{"request_uri": requestURI, "request_uri_method": "post"})
	if err != nil || result.Status != http.StatusOK {
		return outcomeOf(result, err)
	}
	hop, err := requireHop(result, stepFetchRequestObject)
	if err != nil {
		return "", err
	}
	if hop.Method != http.MethodPost {
		return "", fmt.Errorf("the wallet retrieved the request_uri with %s, want POST", hop.Method)
	}
	form, err := url.ParseQuery(hopBody(hop.RequestBody, hop.RequestBodyEncoding))
	if err != nil {
		return "", fmt.Errorf("the wallet's request_uri POST body is not a form: %w", err)
	}
	sent := form.Get("wallet_nonce")
	if sent == "" {
		return "", fmt.Errorf("the wallet's request_uri POST carries no wallet_nonce")
	}
	object, err := hopRequestObject(hop)
	if err != nil {
		return "", err
	}
	if bound := object.Claim("wallet_nonce"); bound != sent {
		return "", fmt.Errorf("the request object wallet_nonce is %q, the wallet sent %q", bound, sent)
	}
	return conformance.OutcomeAccepted, nil
}

// unsignedRequest has the production verifier create a request for the
// University Degree Credential under the redirect_uri Client Identifier
// Prefix, which it sends unsigned, and reads the verifier's answer.
func unsignedRequest(ctx context.Context, env *capture.Env, responseMode string, record bool) (*capture.UnsignedRequest, error) {
	resp, err := capture.RequestUnsignedRequest(ctx, env, capture.RequestOptions{
		ResponseMode: responseMode,
		Credential:   capture.SDJWTQuery(capture.UniversityDegreeVCT),
	}, record)
	if err != nil {
		return nil, err
	}
	request, err := capture.ReadUnsignedRequest(resp)
	if err != nil {
		return nil, err
	}
	// OID4VP 1.0 Section 5.9.3: the Client Identifier without its prefix is
	// the Response URI.
	if clientID, responseURI := request.Parameters["client_id"], request.Parameters["response_uri"]; clientID != "redirect_uri:"+responseURI || responseURI == "" {
		return nil, fmt.Errorf("the unsigned request client_id %q does not name its response_uri %q", clientID, responseURI)
	}
	return request, nil
}

// resolveUnsignedRequest is VP-019's passing scenario: the verifier's unsigned
// request has no request_uri and no request_uri_method, and the wallet
// resolves it from its Authorization Request parameters.
func resolveUnsignedRequest(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	request, err := unsignedRequest(ctx, env, "direct_post", true)
	if err != nil {
		return "", err
	}
	result, err := callWallet(ctx, env, "/api/resolve", map[string]any{"openid4vp_uri": request.URI(nil)})
	if err != nil || result.Status != http.StatusOK {
		return outcomeOf(result, err)
	}
	if source, _ := result.Body["request_uri_source"].(string); source != "authorization_request_parameters" {
		return "", fmt.Errorf("the wallet read the request from %q, want its authorization request parameters", source)
	}
	if hop := result.Hop(stepFetchRequestObject); hop != nil {
		return "", fmt.Errorf("the wallet fetched a request object for a request that has no request_uri")
	}
	for _, name := range []string{"client_id", "nonce", "state", "response_uri", "response_mode"} {
		if resolved, _ := result.Body[name].(string); resolved != request.Parameters[name] || resolved == "" {
			return "", fmt.Errorf("the wallet resolved %s %q, the verifier sent %q", name, resolved, request.Parameters[name])
		}
	}
	if trust := trustOf(result); trust.prefix != "redirect_uri" || trust.verified {
		return "", fmt.Errorf("the wallet classified the request as %q (verified %t), want redirect_uri with no request object to verify", trust.prefix, trust.verified)
	}
	return conformance.OutcomeAccepted, nil
}

// presentToUnsignedRequest is VP-018's passing scenario: everything the
// wallet needs to answer an unsigned direct_post.jwt request is in its
// client_metadata parameter, and the verifier accepts the answer.
func presentToUnsignedRequest(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	session := capture.NewWalletSession()
	offer, err := capture.CreatePreAuthorizedOffer(ctx, env, capture.OfferOptions{})
	if err != nil {
		return "", err
	}
	if offer.URI == "" {
		return "", fmt.Errorf("offer response has no credential_offer_uri")
	}
	imported, err := capture.CallWallet(ctx, env, capture.WalletCall{
		Path: "/api/import", Body: map[string]any{"offer": offer.Link()}, Session: session, Setup: true,
	})
	if err != nil {
		return "", err
	}
	if imported.Status != http.StatusOK {
		return "", fmt.Errorf("the wallet could not obtain the Credential to present: %s %s", capture.WalletStatusText(imported.Status), describe(imported))
	}

	request, err := unsignedRequest(ctx, env, "direct_post.jwt", true)
	if err != nil {
		return "", err
	}
	metadata, err := request.Object("client_metadata")
	if err != nil {
		return "", err
	}
	for _, member := range []string{"vp_formats_supported", "jwks", "encrypted_response_enc_values_supported"} {
		if _, present := metadata[member]; !present {
			return "", fmt.Errorf("the unsigned request's client_metadata carries no %s", member)
		}
	}

	result, err := capture.CallWallet(ctx, env, capture.WalletCall{
		Path: "/api/present", Body: map[string]any{"openid4vp_uri": request.URI(nil)}, Session: session,
	})
	if err != nil || result.Status != http.StatusOK {
		return outcomeOf(result, err)
	}
	response, err := requireHop(result, stepAuthorizationResponse)
	if err != nil {
		return "", err
	}
	if response.URL != request.Parameters["response_uri"] {
		return "", fmt.Errorf("the wallet posted its response to %q, the Client Identifier names %q", response.URL, request.Parameters["response_uri"])
	}
	if response.ResponseStatus != http.StatusOK {
		return "", fmt.Errorf("the verifier answered the Authorization Response %d %s", response.ResponseStatus, capture.Truncate([]byte(response.ResponseBody)))
	}
	form, err := url.ParseQuery(hopBody(response.RequestBody, response.RequestBodyEncoding))
	if err != nil {
		return "", fmt.Errorf("the Authorization Response body is not a form: %w", err)
	}
	if form.Get("response") == "" || form.Has("vp_token") {
		return "", fmt.Errorf("the Authorization Response is not the encrypted response a direct_post.jwt request asks for")
	}
	policy, err := capture.FetchResult(ctx, env, request.RequestID)
	if err != nil {
		return "", err
	}
	if !policy.Allowed {
		return "", fmt.Errorf("the verifier denied the presentation: %s (%s)", strings.Join(policy.ReasonCodes, ", "), strings.Join(policy.Reasons, "; "))
	}
	return conformance.OutcomeAccepted, nil
}

// resolveSignedRequest is VP-020's passing scenario: the wallet is handed a
// request_uri with no request_uri_method, retrieves the Request Object with
// GET, and validates its signature with a key associated with the client.
func resolveSignedRequest(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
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
	if hop.Method != http.MethodGet {
		return "", fmt.Errorf("the wallet retrieved the request_uri with %s, want GET", hop.Method)
	}
	object, err := hopRequestObject(hop)
	if err != nil {
		return "", err
	}
	if clientID := object.Claim("client_id"); !strings.HasPrefix(clientID, "x509_hash:") {
		return "", fmt.Errorf("the request object client_id is %q, want an x509_hash: prefix", clientID)
	}
	if trust := trustOf(result); trust.prefix != "x509_hash" || !trust.verified {
		return "", fmt.Errorf("the wallet classified the request as %q (verified %t), want x509_hash verified", trust.prefix, trust.verified)
	}
	return conformance.OutcomeAccepted, nil
}

// refusalWithoutHop decides a scenario in which the conformance client hands
// the wallet a request that carries no request_uri, so the wallet refuses it
// before making any request of its own. It is rejected only when the wallet
// answered 400 with errorCode and an error_description naming this row's
// check.
func refusalWithoutHop(result *capture.WalletResult, errorCode, check string) (conformance.ArtefactOutcome, error) {
	switch {
	case result.Status == http.StatusOK:
		return conformance.OutcomeAccepted, nil
	case result.Status != http.StatusBadRequest:
		return "", fmt.Errorf("the wallet answered %s %s", capture.WalletStatusText(result.Status), describe(result))
	case result.Error() != errorCode:
		return "", fmt.Errorf("the wallet refused with error %q, want %q: %s", result.Error(), errorCode, describe(result))
	case !strings.Contains(result.ErrorDescription(), check):
		return "", fmt.Errorf("the wallet refused for another reason than %q: %s", check, describe(result))
	}
	return conformance.OutcomeRejected, nil
}

// presentWithUnrecognisedParameters is VP-003's passing scenario. The
// production verifier cannot put an unrecognised top-level parameter into a
// request object, so this is the one passing exchange against the
// counterparty: a valid, verifiably signed request that also carries
// parameters the wallet does not recognise, which the wallet presents to.
func presentWithUnrecognisedParameters(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	requestURI, err := counterpartyRequestURI(env, "vp-003")
	if err != nil {
		return "", err
	}
	// The counterparty's query asks for the University Degree Credential by
	// its vct, so the wallet must hold that one. Left to choose for itself,
	// the hosted wallet fetches the HAIP configuration, whose vct differs.
	session := capture.NewWalletSession()
	offer, err := capture.CreatePreAuthorizedOffer(ctx, env, capture.OfferOptions{})
	if err != nil {
		return "", err
	}
	if offer.URI == "" {
		return "", fmt.Errorf("offer response has no credential_offer_uri")
	}
	imported, err := capture.CallWallet(ctx, env, capture.WalletCall{
		Path: "/api/import", Body: map[string]any{"offer": offer.Link()}, Session: session, Setup: true,
	})
	if err != nil {
		return "", err
	}
	if imported.Status != http.StatusOK {
		return "", fmt.Errorf("the wallet could not obtain the Credential to present: %s %s", capture.WalletStatusText(imported.Status), describe(imported))
	}
	result, err := capture.CallWallet(ctx, env, capture.WalletCall{
		Path: "/api/present", Body: map[string]any{"request_uri": requestURI, "approve_external_trust": true}, Session: session,
	})
	if err != nil || result.Status != http.StatusOK {
		return outcomeOf(result, err)
	}
	fetch, err := requireHop(result, stepFetchRequestObject)
	if err != nil {
		return "", err
	}
	object, err := hopRequestObject(fetch)
	if err != nil {
		return "", err
	}
	for _, parameter := range []string{"x_protocolsoup_extension", "client_id_scheme", "presentation_definition"} {
		if _, present := object.Claims[parameter]; !present {
			return "", fmt.Errorf("the counterparty request object carries no %s parameter", parameter)
		}
	}
	if trust := trustOf(result); trust.prefix != "decentralized_identifier" || !trust.verified {
		return "", fmt.Errorf("the wallet classified the request as %q (verified %t), want decentralized_identifier verified", trust.prefix, trust.verified)
	}
	response, err := requireHop(result, stepAuthorizationResponse)
	if err != nil {
		return "", err
	}
	if response.ResponseStatus != http.StatusOK {
		return "", fmt.Errorf("the counterparty answered the Authorization Response %d %s", response.ResponseStatus, capture.Truncate([]byte(response.ResponseBody)))
	}
	form, err := url.ParseQuery(hopBody(response.RequestBody, response.RequestBodyEncoding))
	if err != nil {
		return "", fmt.Errorf("the Authorization Response body is not a form: %w", err)
	}
	if form.Get("vp_token") == "" {
		return "", fmt.Errorf("the Authorization Response carries no vp_token")
	}
	if form.Has("presentation_submission") {
		return "", fmt.Errorf("the Authorization Response carries presentation_submission, so the wallet acted on the removed presentation_definition parameter")
	}
	return conformance.OutcomeAccepted, nil
}

// resolveCounterpartyRequest asks the wallet to resolve the counterparty's
// request_uri for scenario, with any extra request members.
func resolveCounterpartyRequest(ctx context.Context, env *capture.Env, scenario string, extra map[string]any) (*capture.WalletResult, error) {
	requestURI, err := counterpartyRequestURI(env, scenario)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"request_uri": requestURI}
	for key, value := range extra {
		body[key] = value
	}
	return callWallet(ctx, env, "/api/resolve", body)
}

// counterpartyRequestURI is the counterparty's request_uri for scenario.
func counterpartyRequestURI(env *capture.Env, scenario string) (string, error) {
	if env.CounterpartyURL == "" {
		return "", fmt.Errorf("this run has no counterparty")
	}
	return env.CounterpartyURL + "/scenarios/" + scenario + "/request", nil
}

// callWallet calls the hosted wallet's API in a fresh session, so the
// Credentials one scenario leaves behind never change another's hops.
func callWallet(ctx context.Context, env *capture.Env, path string, body map[string]any) (*capture.WalletResult, error) {
	return capture.CallWallet(ctx, env, capture.WalletCall{Path: path, Body: body, Session: capture.NewWalletSession()})
}

// refusal decides a counterparty scenario from the wallet's answer. It is
// rejected only when the wallet answered 400 with errorCode and an
// error_description naming this row's check, and recorded the hop that
// carried the counterparty's message. A 200 is the wallet accepting what it
// must refuse, recorded truthfully; any other answer is an error.
func refusal(result *capture.WalletResult, errorCode, check, step string) (conformance.ArtefactOutcome, error) {
	switch {
	case result.Status == http.StatusOK:
		return conformance.OutcomeAccepted, nil
	case result.Status != http.StatusBadRequest:
		return "", fmt.Errorf("the wallet answered %s %s", capture.WalletStatusText(result.Status), describe(result))
	case result.Error() != errorCode:
		return "", fmt.Errorf("the wallet refused with error %q, want %q: %s", result.Error(), errorCode, describe(result))
	case !strings.Contains(result.ErrorDescription(), check):
		return "", fmt.Errorf("the wallet refused for another reason than %q: %s", check, describe(result))
	}
	if _, err := requireHop(result, step); err != nil {
		return "", err
	}
	return conformance.OutcomeRejected, nil
}

// outcomeOf decides a passing scenario whose wallet call failed or did not
// answer 200: a 400 is the wallet refusing what it should accept, recorded
// truthfully; anything else is an error.
func outcomeOf(result *capture.WalletResult, err error) (conformance.ArtefactOutcome, error) {
	if err != nil {
		return "", err
	}
	if result.Status == http.StatusBadRequest {
		return conformance.OutcomeRejected, nil
	}
	return "", fmt.Errorf("the wallet answered %s %s", capture.WalletStatusText(result.Status), describe(result))
}

func describe(result *capture.WalletResult) string {
	if result.Error() == "" && result.ErrorDescription() == "" {
		return ""
	}
	return result.Error() + ": " + result.ErrorDescription()
}

// requireHop returns the wallet's recorded hop for step, or an error naming
// the missing evidence.
func requireHop(result *capture.WalletResult, step string) (*capture.WalletHop, error) {
	hop := result.Hop(step)
	if hop == nil {
		return nil, fmt.Errorf("the wallet recorded no %q hop", step)
	}
	return hop, nil
}

// hopRequestObject decodes the compact signed request object a request_uri
// hop returned.
func hopRequestObject(hop *capture.WalletHop) (*capture.RequestObject, error) {
	if hop.ResponseStatus != http.StatusOK {
		return nil, fmt.Errorf("the request_uri answered %d %s", hop.ResponseStatus, capture.Truncate([]byte(hop.ResponseBody)))
	}
	compact := strings.TrimSpace(hopBody(hop.ResponseBody, hop.ResponseBodyEncoding))
	header, claims, err := capture.JWTParts(compact)
	if err != nil {
		return nil, fmt.Errorf("the request_uri response: %w", err)
	}
	return &capture.RequestObject{Compact: compact, Header: header, Claims: claims}, nil
}

// hopBody returns a recorded hop body as text; the wallet records non-UTF-8
// bodies base64 encoded.
func hopBody(body, encoding string) string {
	if encoding != "base64" {
		return body
	}
	decoded, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return body
	}
	return string(decoded)
}

// headerValue reads a recorded header regardless of case.
func headerValue(headers map[string]string, name string) string {
	for key, value := range headers {
		if strings.EqualFold(key, name) {
			return value
		}
	}
	return ""
}

// mediaType strips the parameters from a Content-Type value.
func mediaType(contentType string) string {
	value, _, _ := strings.Cut(contentType, ";")
	return strings.ToLower(strings.TrimSpace(value))
}

// trustEvidence is what the wallet reported under "trust".
type trustEvidence struct {
	prefix   string
	verified bool
	keyType  string
}

func trustOf(result *capture.WalletResult) trustEvidence {
	trust, _ := result.Body["trust"].(map[string]any)
	verification, _ := trust["request_object_verification"].(map[string]any)
	prefix, _ := trust["client_id_prefix"].(string)
	verified, _ := verification["verified"].(bool)
	keyType, _ := verification["key_type"].(string)
	return trustEvidence{prefix: prefix, verified: verified, keyType: keyType}
}
