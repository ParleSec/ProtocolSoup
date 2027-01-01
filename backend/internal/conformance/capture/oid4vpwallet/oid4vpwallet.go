// Package oid4vpwallet captures the OpenID4VP requirements the hosted wallet
// meets as the receiver of an Authorization Request: Client Identifier
// Prefix handling, unrecognised parameters, request_uri retrieval,
// transaction_data, the wallet_nonce check after POST retrieval, the unsigned
// request of the redirect_uri Client Identifier Prefix, the Verifier
// Attestation JWT of the verifier_attestation prefix, the HAIP floor of
// validating ES256-signed requests, the redirect_uri a Response Endpoint
// returns, and the Authorization Error Responses the wallet sends. The
// conformance client calls the wallet's API; the wallet's own hops join each
// artefact.
package oid4vpwallet

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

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
			Description: "The conformance client asks the hosted wallet to decline a counterparty request_uri whose signed request object carries a transaction_data entry of a type no wallet implements. The wallet, which supports no transaction data type, does not ignore the parameter: it refuses the request for it and POSTs error=invalid_transaction_data with the request's state to the response_uri, which answers 200.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
				check := `transaction data type "` + env.CounterpartyURL + `/scenarios/vp-011/transaction-type" is not supported`
				return declineCounterpartyRequest(ctx, env, "vp-011", "invalid_transaction_data", check)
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

	capture.RegisterWallet("VP-021", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "sub-is-the-client-identifier",
			Description: "The conformance client has the production verifier create a request under the verifier_attestation Client Identifier Prefix and asks the hosted wallet to resolve its request_uri. The Request Object carries a Verifier Attestation JWT in its jwt JOSE header, and the attestation's sub claim is the request's client_id without the verifier_attestation: prefix. The wallet verifies the request.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run: attestedRequestResolved(func(request *attestedRequest) error {
				if sub := request.claim("sub"); sub == "" || verifierAttestationPrefix+sub != request.object.Claim("client_id") {
					return fmt.Errorf("the attestation sub is %q and the request client_id is %q", sub, request.object.Claim("client_id"))
				}
				return nil
			}),
		},
		Failing: []*capture.Scenario{{
			Name:        "attestation-of-another-verifier",
			Description: "The conformance client reads the Verifier Attestation JWT from a Request Object the production verifier created, hands it to the counterparty in the attestation parameter of a request_uri, and asks the hosted wallet to preview a presentation for that request_uri. The counterparty serves a Request Object that carries the attestation unchanged and a client_id naming the counterparty. The attestation's sub claim names the production verifier, not that client, and the wallet refuses the Request Object.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: attestedRequestRefused("vp-021",
				func(issued *attestedRequest) string {
					return fmt.Sprintf("verifier attestation sub %q does not match client_id", issued.claim("sub"))
				},
				func(issued *attestedRequest, served *capture.RequestObject) error {
					if err := replays(issued, served); err != nil {
						return err
					}
					if clientID := served.Claim("client_id"); !strings.HasPrefix(clientID, verifierAttestationPrefix) || clientID == issued.object.Claim("client_id") {
						return fmt.Errorf("the counterparty request object client_id is %q, want another verifier_attestation: client", clientID)
					}
					return nil
				}),
		}},
	})

	capture.RegisterWallet("VP-022", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "signed-with-the-cnf-key",
			Description: "The conformance client has the production verifier create a request under the verifier_attestation Client Identifier Prefix and asks the hosted wallet to resolve its request_uri. The Request Object has the Verifier Attestation JWT in its jwt JOSE header, and its signature validates with the JSON Web Key in the attestation's cnf claim, which the conformance client checks for itself. The wallet verifies the request with that key.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         attestedRequestResolved((*attestedRequest).signedWithConfirmedKey),
		},
		Failing: []*capture.Scenario{{
			Name:        "signed-with-another-key",
			Description: "The conformance client reads the Verifier Attestation JWT from a Request Object the production verifier created, hands it to the counterparty in the attestation parameter of a request_uri, and asks the hosted wallet to preview a presentation for that request_uri. The counterparty serves a Request Object with the production verifier's client_id and response_uri and the attestation unchanged in its jwt JOSE header, signed with the counterparty's own key. The attestation is valid, but the signature does not validate with the key in its cnf claim, and the wallet refuses the Request Object.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: attestedRequestRefused("vp-022",
				func(*attestedRequest) string { return "request object signature verification failed" },
				func(issued *attestedRequest, served *capture.RequestObject) error {
					if err := replays(issued, served); err != nil {
						return err
					}
					for _, name := range []string{"client_id", "response_uri"} {
						if served.Claim(name) != issued.object.Claim(name) {
							return fmt.Errorf("the counterparty request object %s is %q, the production verifier's is %q", name, served.Claim(name), issued.object.Claim(name))
						}
					}
					replayed := &attestedRequest{object: served, claims: issued.claims}
					if replayed.signedWithConfirmedKey() == nil {
						return fmt.Errorf("the counterparty request object validates with the cnf key, so it is not signed with another key")
					}
					return nil
				}),
		}, {
			Name:        "no-jwt-header",
			Description: "The conformance client reads the Verifier Attestation JWT from a Request Object the production verifier created, hands it to the counterparty in the attestation parameter of a request_uri, and asks the hosted wallet to preview a presentation for that request_uri. The counterparty serves a Request Object with the production verifier's client_id, under the verifier_attestation Client Identifier Prefix, and no jwt JOSE header. The wallet refuses the Request Object.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: attestedRequestRefused("vp-022-no-jwt-header",
				func(*attestedRequest) string {
					return "verifier_attestation request objects must include a jwt JOSE header"
				},
				func(issued *attestedRequest, served *capture.RequestObject) error {
					if _, present := served.Header["jwt"]; present {
						return fmt.Errorf("the counterparty request object carries a jwt JOSE header")
					}
					if served.Claim("client_id") != issued.object.Claim("client_id") {
						return fmt.Errorf("the counterparty request object client_id is %q, the production verifier's is %q", served.Claim("client_id"), issued.object.Claim("client_id"))
					}
					return nil
				}),
		}},
	})

	capture.RegisterWallet("VP-023", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "attestation-of-a-trusted-issuer",
			Description: "The conformance client has the production verifier create a request under the verifier_attestation Client Identifier Prefix and asks the hosted wallet to resolve its request_uri. The Verifier Attestation JWT in the Request Object's jwt JOSE header names the production verifier's attestation issuer in iss and carries that issuer's certificate chain in x5c, without its CA. The wallet is configured to trust that issuer and holds its CA, validates the chain and the attestation's signature, and verifies the request.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run: attestedRequestResolved(func(request *attestedRequest) error {
				if request.claim("iss") == "" {
					return fmt.Errorf("the attestation carries no iss claim")
				}
				if chain, _ := request.header["x5c"].([]any); len(chain) == 0 {
					return fmt.Errorf("the attestation carries no x5c header")
				}
				return nil
			}),
		},
		Failing: []*capture.Scenario{{
			Name:        "untrusted-issuer",
			Description: "The conformance client asks the hosted wallet to preview a presentation for a counterparty request_uri. The counterparty serves a Request Object under the verifier_attestation Client Identifier Prefix with a Verifier Attestation JWT the counterparty issued itself: its sub is the client, its cnf key signed the Request Object, and its signature validates with the certificate in its x5c header. Its iss is the counterparty's own issuer, which the wallet does not trust for issuing Verifier Attestation JWTs, and the wallet refuses the request.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run:         attestationOfUntrustedIssuerRefused,
		}, {
			Name:        "chain-to-another-ca",
			Description: "The conformance client reads the Verifier Attestation JWT from a Request Object the production verifier created, hands it to the counterparty in the attestation parameter of a request_uri, and asks the hosted wallet to preview a presentation for that request_uri. The counterparty copies the attestation's iss, sub and redirect_uris into an attestation it signs itself, with a certificate in x5c that names the issuer's host and that the counterparty's own CA issued. The wallet trusts the issuer iss names, but the chain does not validate to the CA it holds for that issuer, and the wallet refuses the request.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: attestedRequestRefused("vp-023-other-ca",
				func(*attestedRequest) string { return "verifier attestation certificate chain" },
				func(issued *attestedRequest, served *capture.RequestObject) error {
					_, err := signedByTheCounterparty(issued, served)
					return err
				}),
		}},
	})

	capture.RegisterWallet("VP-024", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "response-uri-in-redirect-uris",
			Description: "The conformance client has the production verifier create a direct_post request under the verifier_attestation Client Identifier Prefix and asks the hosted wallet to resolve its request_uri. The Verifier Attestation JWT in the Request Object's jwt JOSE header carries a redirect_uris claim, and the request's response_uri, which a direct_post request carries in place of redirect_uri, is exactly one of its entries. The wallet verifies the request.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run: attestedRequestResolved(func(request *attestedRequest) error {
				if !request.listsRedirectURI(request.object.Claim("response_uri")) {
					return fmt.Errorf("the attestation redirect_uris %v does not list the request response_uri %q", request.claims["redirect_uris"], request.object.Claim("response_uri"))
				}
				return nil
			}),
		},
		Failing: []*capture.Scenario{{
			Name:        "response-uri-not-in-redirect-uris",
			Description: "The conformance client reads the Verifier Attestation JWT from a Request Object the production verifier created, hands it to the counterparty in the attestation parameter of a request_uri, and asks the hosted wallet to preview a presentation for that request_uri. The counterparty serves a Request Object with the production verifier's client_id and the attestation unchanged in its jwt JOSE header, and a response_uri at the counterparty. The attestation is valid, but that response_uri is not an entry of its redirect_uris claim, and the wallet refuses the Request Object.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: attestedRequestRefused("vp-024",
				func(*attestedRequest) string { return "is not authorized by verifier attestation redirect_uris" },
				func(issued *attestedRequest, served *capture.RequestObject) error {
					if err := replays(issued, served); err != nil {
						return err
					}
					if responseURI := served.Claim("response_uri"); responseURI == "" || issued.listsRedirectURI(responseURI) {
						return fmt.Errorf("the counterparty request object response_uri %q is an entry of the attestation redirect_uris", responseURI)
					}
					return nil
				}),
		}},
	})

	capture.RegisterWallet("VP-025", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "metadata-from-client-metadata",
			Description: "The hosted wallet first obtains a University Degree Credential from the production issuer, which is not shown. The conformance client then has the production verifier create a direct_post.jwt request under the verifier_attestation Client Identifier Prefix and asks the wallet to present to its request_uri. The Verifier Attestation JWT gives the wallet the key that signed the Request Object and no other metadata. The formats the verifier accepts, its response encryption key and the content encryption algorithms it supports are in client_metadata, and the wallet encrypts its Authorization Response to that key, which is not the key in the attestation.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         presentToAttestedRequest,
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "The sentence says where the Wallet obtains Verifier metadata. A Verifier Attestation JWT gives the hosted wallet the key in its cnf claim and nothing the wallet reads as metadata, so there is no other source for it to use wrongly. A request sent without client_metadata would be refused for what it lacks, such as the response encryption key of Section 8.3, not under this sentence.",
		},
	})

	capture.RegisterWallet("VP-026", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "attestation-not-expired",
			Description: "The conformance client has the production verifier create a request under the verifier_attestation Client Identifier Prefix and asks the hosted wallet to resolve its request_uri. The Verifier Attestation JWT in the Request Object's jwt JOSE header carries an exp claim that has not passed. The wallet verifies the request.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run: attestedRequestResolved(func(request *attestedRequest) error {
				if exp, ok := request.time("exp"); !ok || !exp.After(time.Now()) {
					return fmt.Errorf("the attestation exp is %v, want a time that has not passed", request.claims["exp"])
				}
				return nil
			}),
		},
		Failing: []*capture.Scenario{{
			Name:        "expired-attestation",
			Description: "The conformance client reads the Verifier Attestation JWT from a Request Object the production verifier created, hands it to the counterparty in the attestation parameter of a request_uri, and asks the hosted wallet to preview a presentation for that request_uri. The counterparty copies the attestation's iss, sub and redirect_uris into an attestation it signs itself under its own CA, with an exp one hour in the past. The wallet reads exp before it validates the certificate chain, and refuses the request because the attestation has expired.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: attestedRequestRefused("vp-026",
				func(*attestedRequest) string { return "verifier attestation has expired" },
				func(issued *attestedRequest, served *capture.RequestObject) error {
					attestation, err := signedByTheCounterparty(issued, served)
					if err != nil {
						return err
					}
					if exp, ok := attestation.time("exp"); !ok || !exp.Before(time.Now()) {
						return fmt.Errorf("the counterparty attestation exp is %v, want a time that has passed", attestation.claims["exp"])
					}
					return nil
				}),
		}},
	})

	capture.RegisterWallet("VP-027", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "typ-verifier-attestation-jwt",
			Description: "The conformance client has the production verifier create a request under the verifier_attestation Client Identifier Prefix and asks the hosted wallet to resolve its request_uri. The JWT in the Request Object's jwt JOSE header has the typ JOSE header verifier-attestation+jwt. The wallet verifies the request.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run: attestedRequestResolved(func(request *attestedRequest) error {
				if typ := request.header["typ"]; typ != verifierAttestationType {
					return fmt.Errorf("the attestation typ is %v, want %s", typ, verifierAttestationType)
				}
				return nil
			}),
		},
		Failing: []*capture.Scenario{{
			Name:        "typ-jwt",
			Description: "The conformance client reads the Verifier Attestation JWT from a Request Object the production verifier created, hands it to the counterparty in the attestation parameter of a request_uri, and asks the hosted wallet to preview a presentation for that request_uri. The counterparty copies the attestation's iss, sub and redirect_uris into a JWT it signs itself under its own CA, with the typ JOSE header JWT. The wallet reads typ first and refuses the request because the JWT in the jwt JOSE header is not a Verifier Attestation JWT.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: attestedRequestRefused("vp-027",
				func(*attestedRequest) string { return "verifier attestation typ must be verifier-attestation+jwt" },
				func(issued *attestedRequest, served *capture.RequestObject) error {
					attestation, err := signedByTheCounterparty(issued, served)
					if err != nil {
						return err
					}
					if typ := attestation.header["typ"]; typ == verifierAttestationType {
						return fmt.Errorf("the counterparty attestation typ is %v, want another value", typ)
					}
					return nil
				}),
		}},
	})

	capture.RegisterWallet("VP-028", capture.Entry{
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindPassing: "The production verifier's attestation issuer sets no nbf claim, and it is the only issuer the hosted wallet trusts, so no Verifier Attestation JWT the wallet accepts carries one.",
		},
		Failing: []*capture.Scenario{{
			Name:        "attestation-not-yet-valid",
			Description: "The conformance client reads the Verifier Attestation JWT from a Request Object the production verifier created, hands it to the counterparty in the attestation parameter of a request_uri, and asks the hosted wallet to preview a presentation for that request_uri. The counterparty copies the attestation's iss, sub and redirect_uris into an attestation it signs itself under its own CA, with an nbf one hour in the future. The wallet reads nbf before it validates the certificate chain, and refuses the request because the attestation is not yet valid.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run: attestedRequestRefused("vp-028",
				func(*attestedRequest) string { return "verifier attestation is not yet valid" },
				func(issued *attestedRequest, served *capture.RequestObject) error {
					attestation, err := signedByTheCounterparty(issued, served)
					if err != nil {
						return err
					}
					if nbf, ok := attestation.time("nbf"); !ok || !nbf.After(time.Now()) {
						return fmt.Errorf("the counterparty attestation nbf is %v, want a time that has not come", attestation.claims["nbf"])
					}
					return nil
				}),
		}},
	})

	capture.RegisterWallet("VP-029", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "cnf-holds-a-jwk",
			Description: "The conformance client has the production verifier create a request under the verifier_attestation Client Identifier Prefix and asks the hosted wallet to resolve its request_uri. The cnf claim of the Verifier Attestation JWT in the Request Object's jwt JOSE header holds a JSON Web Key in its jwk member, and the Request Object's signature validates with it, which the conformance client checks for itself. The wallet verifies the request with that key.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         attestedRequestResolved((*attestedRequest).signedWithConfirmedKey),
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "The wallet reads cnf after it has validated the attestation's signature, so a failing case needs an attestation that the production verifier's issuer signed and that has no JSON Web Key in cnf. That issuer writes the Request Object's signing key to cnf in every attestation, and no other party holds its key.",
		},
	})

	capture.RegisterWallet("VP-031", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "redirect-uri-followed",
			Description: "The hosted wallet first obtains a University Degree Credential from the production issuer, which is not shown. The conformance client has the production verifier create a HAIP direct_post.jwt request and asks the wallet to present to it. The verifier answers the wallet's Authorization Response with a redirect_uri. The wallet returns that URI unchanged with wallet_redirect_path, its own redirect route, and records both in a verifier_redirect Looking Glass event. The conformance client then requests that route as a user agent would, and the wallet answers 303 See Other with the verifier's URI in Location. The verifier releases its decision to the Response Code in that URI.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         followRedirectOfHAIPResponse,
		},
		Failing: []*capture.Scenario{{
			Name:        "relative-redirect-uri",
			Description: "The hosted wallet first obtains a University Degree Credential from the production issuer, which is not shown. The conformance client then asks it to present to a counterparty request_uri whose request object is valid and ES256-signed. The counterparty's Response Endpoint accepts the Authorization Response and answers with a redirect_uri that is a relative reference, not the absolute URI Section 8.2 defines. The wallet's presentation stands; it offers no redirect route, and reports the value and the reason in redirect_uri_not_followed and a verifier_redirect Looking Glass event.",
			Actor:       conformance.ActorCounterparty,
			Expected:    conformance.OutcomeRejected,
			Run:         relativeRedirectNotFollowed,
		}},
	})

	capture.RegisterWallet("CW-H020", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "haip-redirect-followed",
			Description: "The hosted wallet first obtains a University Degree Credential from the production issuer, which is not shown. The conformance client has the production verifier create a HAIP direct_post.jwt request and asks the wallet to present to it. The verifier includes redirect_uri in its answer to the wallet's POST to the response_uri, as HAIP Section 5.1 requires of it. The conformance client requests the wallet's redirect route as a user agent would, and the wallet answers 303 See Other with that URI in Location.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run:         followRedirectOfHAIPResponse,
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "A HAIP Verifier always returns a redirect_uri and the wallet redirects to every absolute URI, so there is nothing for it to refuse under this profile. A value that is not an absolute URI is shown under VP-031.",
		},
	})

	capture.RegisterWallet("VP-030", capture.Entry{
		Passing: &capture.Scenario{
			Name:        "other-claims-ignored",
			Description: "The conformance client has the production verifier create a request under the verifier_attestation Client Identifier Prefix and asks the hosted wallet to resolve its request_uri. The Verifier Attestation JWT in the Request Object's jwt JOSE header carries a jti claim beside the claims Section 5.9.3 and Section 12 define. The wallet reads none of its other claims and verifies the request.",
			Actor:       conformance.ActorHostedWallet,
			Expected:    conformance.OutcomeAccepted,
			Run: attestedRequestResolved(func(request *attestedRequest) error {
				for name := range request.claims {
					switch name {
					case "iss", "sub", "iat", "exp", "nbf", "cnf", "redirect_uris":
					default:
						return nil
					}
				}
				return fmt.Errorf("the attestation carries only claims Section 5.9.3 and Section 12 define, so the wallet had nothing to ignore")
			}),
		},
		Unavailable: map[conformance.ArtefactKind]string{
			conformance.KindFailing: "A wallet that ignores unrecognised claims has nothing to refuse.",
		},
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

// verifierRedirect is the redirect_uri a Response Endpoint returned
// (OpenID4VP 1.0 Section 8.2) and what the wallet reported doing with it.
type verifierRedirect struct {
	// returned is the redirect_uri member of the Response Endpoint's answer.
	returned string
	// redirectURI is the URI the wallet reports it redirects to.
	redirectURI string
	// redirectPath is the wallet route that redirects the user agent to it.
	redirectPath string
	// notFollowed is the wallet's reason for offering no redirect.
	notFollowed string
}

// readVerifierRedirect reads the redirect_uri from the answer to the wallet's
// Authorization Response hop, and the wallet's account of it from the
// wallet's own answer and its verifier_redirect Looking Glass event.
func readVerifierRedirect(result *capture.WalletResult) (*verifierRedirect, error) {
	response, err := requireHop(result, stepAuthorizationResponse)
	if err != nil {
		return nil, err
	}
	if response.ResponseStatus != http.StatusOK {
		return nil, fmt.Errorf("the Response Endpoint answered the Authorization Response %d %s", response.ResponseStatus, capture.Truncate([]byte(response.ResponseBody)))
	}
	var answer struct {
		RedirectURI string `json:"redirect_uri"`
	}
	if err := json.Unmarshal([]byte(hopBody(response.ResponseBody, response.ResponseBodyEncoding)), &answer); err != nil {
		return nil, fmt.Errorf("the Response Endpoint's answer is not a JSON object: %w", err)
	}
	if answer.RedirectURI == "" {
		return nil, fmt.Errorf("the Response Endpoint's answer carries no redirect_uri")
	}
	redirect := &verifierRedirect{returned: answer.RedirectURI}
	redirect.redirectURI, _ = result.Body["redirect_uri"].(string)
	redirect.redirectPath, _ = result.Body["wallet_redirect_path"].(string)
	redirect.notFollowed, _ = result.Body["redirect_uri_not_followed"].(string)
	if (redirect.redirectPath == "") == (redirect.notFollowed == "") || (redirect.redirectPath == "") != (redirect.redirectURI == "") {
		return nil, fmt.Errorf("the wallet's answer carries redirect_uri %q, wallet_redirect_path %q and redirect_uri_not_followed %q, want a URI with its route or a reason", redirect.redirectURI, redirect.redirectPath, redirect.notFollowed)
	}
	events, _ := result.Body["_looking_glass_events"].([]any)
	for _, raw := range events {
		event, _ := raw.(map[string]any)
		if event["type"] != "verifier_redirect" {
			continue
		}
		data, _ := event["data"].(map[string]any)
		if reason, _ := data["not_followed"].(string); reason != redirect.notFollowed {
			return nil, fmt.Errorf("the wallet's verifier_redirect event gives the reason %q, its answer %q", reason, redirect.notFollowed)
		}
		if path, _ := data["wallet_redirect_path"].(string); path != redirect.redirectPath {
			return nil, fmt.Errorf("the wallet's verifier_redirect event names the route %q, its answer %q", path, redirect.redirectPath)
		}
		return redirect, nil
	}
	return nil, fmt.Errorf("the wallet recorded no verifier_redirect Looking Glass event")
}

// walletRedirectRoute is the whole of a wallet_redirect_path: the wallet's
// redirect route and one handle of URL-safe characters.
var walletRedirectRoute = regexp.MustCompile(`^/api/redirect/([A-Za-z0-9_-]+)$`)

// walletRedirectRequest builds the user agent's request for the redirect
// route the wallet returned. A wallet_redirect_path that is not that route
// with one handle is refused, so no request is built from it.
func walletRedirectRequest(env *capture.Env, redirectPath string) (*http.Request, error) {
	route := walletRedirectRoute.FindStringSubmatch(redirectPath)
	if route == nil {
		return nil, fmt.Errorf("the wallet returned wallet_redirect_path %q, want /api/redirect/ and one handle", redirectPath)
	}
	wallet, err := url.Parse(env.WalletURL)
	if err != nil {
		return nil, fmt.Errorf("parse the wallet URL: %w", err)
	}
	return http.NewRequest(http.MethodGet, wallet.JoinPath("api", "redirect", route[1]).String(), nil)
}

// followRedirectOfHAIPResponse is the passing scenario of VP-031 and CW-H020.
// Under the HAIP profile the production verifier answers the Authorization
// Response with a redirect_uri (HAIP 1.0 Section 5.1). The wallet returns
// its own redirect route, and the conformance client requests it as a user
// agent would: the wallet answers 303 with the verifier's URI in Location.
func followRedirectOfHAIPResponse(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	session, err := walletSessionWithDegree(ctx, env)
	if err != nil {
		return "", err
	}
	requestID, requestURI, err := capture.CreateRequest(ctx, env, capture.RequestOptions{
		HAIP:         true,
		ResponseMode: "direct_post.jwt",
		Credential:   capture.SDJWTQuery(capture.UniversityDegreeVCT),
	})
	if err != nil {
		return "", err
	}
	result, err := capture.CallWallet(ctx, env, capture.WalletCall{
		Path: "/api/present", Body: map[string]any{"request_uri": requestURI}, Session: session,
	})
	if err != nil || result.Status != http.StatusOK {
		return outcomeOf(result, err)
	}
	redirect, err := readVerifierRedirect(result)
	if err != nil {
		return "", err
	}
	if redirect.notFollowed != "" {
		return conformance.OutcomeRejected, nil
	}
	if redirect.redirectURI != redirect.returned {
		return "", fmt.Errorf("the wallet reports the redirect_uri %q, the Response Endpoint returned %q", redirect.redirectURI, redirect.returned)
	}
	req, err := walletRedirectRequest(env, redirect.redirectPath)
	if err != nil {
		return "", err
	}
	answer, err := env.Do(ctx, req)
	if err != nil {
		return "", err
	}
	if answer.Status != http.StatusSeeOther {
		return "", fmt.Errorf("the wallet's redirect route answered %d %s, want 303", answer.Status, capture.Truncate(answer.Body))
	}
	location := answer.Header.Get("Location")
	if location != redirect.returned {
		return "", fmt.Errorf("the wallet redirects the user agent to %q, the Response Endpoint returned %q", location, redirect.returned)
	}
	// The verifier releases its decision to the Response Code the redirected
	// user agent received (OID4VP 1.0 Section 14.2).
	responseCode, err := capture.ResponseCodeOf(location)
	if err != nil {
		return "", err
	}
	policy, err := capture.FetchResultAfterRedirect(ctx, env, requestID, responseCode)
	if err != nil {
		return "", err
	}
	if !policy.Allowed {
		return "", fmt.Errorf("the verifier denied the presentation: %s (%s)", strings.Join(policy.ReasonCodes, ", "), strings.Join(policy.Reasons, "; "))
	}
	return conformance.OutcomeAccepted, nil
}

// relativeRedirectNotFollowed is VP-031's failing scenario: the
// counterparty's Response Endpoint answers a valid presentation with a
// redirect_uri that is a relative reference, where Section 8.2 defines an
// absolute URI. The presentation itself is accepted, so the wallet answers
// 200, offers no redirect route and reports the value as not followed.
func relativeRedirectNotFollowed(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	requestURI, err := counterpartyRequestURI(env, "vp-031")
	if err != nil {
		return "", err
	}
	session, err := walletSessionWithDegree(ctx, env)
	if err != nil {
		return "", err
	}
	result, err := capture.CallWallet(ctx, env, capture.WalletCall{
		Path: "/api/present", Body: map[string]any{"request_uri": requestURI, "approve_external_trust": true}, Session: session,
	})
	if err != nil {
		return "", err
	}
	if result.Status != http.StatusOK {
		return "", fmt.Errorf("the wallet answered %s %s", capture.WalletStatusText(result.Status), describe(result))
	}
	redirect, err := readVerifierRedirect(result)
	if err != nil {
		return "", err
	}
	if parsed, err := url.Parse(redirect.returned); err != nil || parsed.IsAbs() {
		return "", fmt.Errorf("the counterparty returned redirect_uri %q, want a relative reference", redirect.returned)
	}
	if redirect.redirectPath != "" {
		return conformance.OutcomeAccepted, nil
	}
	if !strings.Contains(redirect.notFollowed, "not an absolute URI") {
		return "", fmt.Errorf("the wallet offered no redirect for another reason: %s", redirect.notFollowed)
	}
	return conformance.OutcomeRejected, nil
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
	session, err := walletSessionWithDegree(ctx, env)
	if err != nil {
		return "", err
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
	session, err := walletSessionWithDegree(ctx, env)
	if err != nil {
		return "", err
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

// walletSessionWithDegree returns a fresh wallet session that holds a
// University Degree Credential, which the wallet obtains from the production
// issuer. It is preparation, and is not recorded.
func walletSessionWithDegree(ctx context.Context, env *capture.Env) (string, error) {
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
	return session, nil
}

// Under the verifier_attestation Client Identifier Prefix (OpenID4VP 1.0
// Section 5.9.3) the Client Identifier is this prefix and the sub claim of a
// Verifier Attestation JWT, whose typ JOSE header Section 12 fixes.
const (
	verifierAttestationPrefix = "verifier_attestation:"
	verifierAttestationType   = "verifier-attestation+jwt"
)

// attestedRequest is a Request Object with the JWT in its jwt JOSE header
// decoded.
type attestedRequest struct {
	object *capture.RequestObject
	// compact is the value of the jwt JOSE header.
	compact string
	header  map[string]any
	claims  map[string]any
}

// readAttestedRequest decodes the JWT in object's jwt JOSE header. It
// validates nothing: each scenario checks what its row is about.
func readAttestedRequest(object *capture.RequestObject) (*attestedRequest, error) {
	compact, _ := object.Header["jwt"].(string)
	if compact == "" {
		return nil, fmt.Errorf("the request object carries no jwt JOSE header")
	}
	header, claims, err := capture.JWTParts(compact)
	if err != nil {
		return nil, fmt.Errorf("the jwt JOSE header: %w", err)
	}
	return &attestedRequest{object: object, compact: compact, header: header, claims: claims}, nil
}

// claim reads a string claim of the attestation.
func (r *attestedRequest) claim(name string) string {
	value, _ := r.claims[name].(string)
	return value
}

// time reads a NumericDate claim of the attestation.
func (r *attestedRequest) time(name string) (time.Time, bool) {
	seconds, ok := r.claims[name].(float64)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(int64(seconds), 0), true
}

// listsRedirectURI reports whether uri is exactly one of the attestation's
// redirect_uris entries.
func (r *attestedRequest) listsRedirectURI(uri string) bool {
	entries, _ := r.claims["redirect_uris"].([]any)
	for _, entry := range entries {
		if entry == uri && uri != "" {
			return true
		}
	}
	return false
}

// signedWithConfirmedKey reports an error unless the attestation's cnf claim
// holds a JSON Web Key and that key validates the Request Object's signature.
func (r *attestedRequest) signedWithConfirmedKey() error {
	confirmation, _ := r.claims["cnf"].(map[string]any)
	jwk, ok := confirmation["jwk"].(map[string]any)
	if !ok {
		return fmt.Errorf("the attestation cnf claim %v holds no JSON Web Key", r.claims["cnf"])
	}
	if err := r.object.VerifySignature(jwk); err != nil {
		return fmt.Errorf("the request object is not signed with the key in the attestation cnf claim: %w", err)
	}
	return nil
}

// attestedRequestOptions has the production verifier create a request under
// the verifier_attestation Client Identifier Prefix.
func attestedRequestOptions(responseMode string) capture.RequestOptions {
	return capture.RequestOptions{
		ResponseMode:   responseMode,
		Credential:     capture.SDJWTQuery(capture.UniversityDegreeVCT),
		ClientIDPrefix: "verifier_attestation",
	}
}

// servedRequestObject is the Request Object the wallet's request_uri
// retrieval returned.
func servedRequestObject(result *capture.WalletResult) (*capture.RequestObject, error) {
	hop, err := requireHop(result, stepFetchRequestObject)
	if err != nil {
		return nil, err
	}
	return hopRequestObject(hop)
}

// attestedRequestResolved is the passing scenario of a Verifier Attestation
// row: the wallet resolves a request the production verifier created under
// the verifier_attestation prefix, check finds what the row is about in the
// Request Object the wallet fetched, and the wallet reports the request
// verified.
func attestedRequestResolved(check func(*attestedRequest) error) func(context.Context, *capture.Env) (conformance.ArtefactOutcome, error) {
	return func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
		_, requestURI, err := capture.CreateRequest(ctx, env, attestedRequestOptions("direct_post"))
		if err != nil {
			return "", err
		}
		result, err := callWallet(ctx, env, "/api/resolve", map[string]any{"request_uri": requestURI})
		if err != nil || result.Status != http.StatusOK {
			return outcomeOf(result, err)
		}
		object, err := servedRequestObject(result)
		if err != nil {
			return "", err
		}
		if clientID := object.Claim("client_id"); !strings.HasPrefix(clientID, verifierAttestationPrefix) {
			return "", fmt.Errorf("the request object client_id is %q, want a verifier_attestation: prefix", clientID)
		}
		request, err := readAttestedRequest(object)
		if err != nil {
			return "", err
		}
		if err := check(request); err != nil {
			return "", err
		}
		if trust := trustOf(result); trust.prefix != "verifier_attestation" || !trust.verified {
			return "", fmt.Errorf("the wallet classified the request as %q (verified %t), want verifier_attestation verified", trust.prefix, trust.verified)
		}
		return conformance.OutcomeAccepted, nil
	}
}

// attestedRequestRefused is a failing scenario that starts from a Verifier
// Attestation JWT the wallet accepts. The conformance client has the
// production verifier create a request under the verifier_attestation prefix,
// retrieves its Request Object as a wallet does, and reads the attestation
// from the jwt JOSE header. It hands that attestation to the counterparty in
// the request_uri it asks the wallet to preview: a Verifier sends its
// attestation to every wallet that retrieves its request, so it is not a
// secret. reason names the wallet's refusal, and check confirms that the
// Request Object the counterparty served breaks the scenario's rule.
func attestedRequestRefused(scenario string, reason func(issued *attestedRequest) string, check func(issued *attestedRequest, served *capture.RequestObject) error) func(context.Context, *capture.Env) (conformance.ArtefactOutcome, error) {
	return func(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
		counterpartyURI, err := counterpartyRequestURI(env, scenario)
		if err != nil {
			return "", err
		}
		_, requestURI, err := capture.CreateRequest(ctx, env, attestedRequestOptions("direct_post"))
		if err != nil {
			return "", err
		}
		object, err := capture.FetchRequestObject(ctx, env, requestURI)
		if err != nil {
			return "", err
		}
		issued, err := readAttestedRequest(object)
		if err != nil {
			return "", fmt.Errorf("the production verifier's request object: %w", err)
		}
		result, err := callWallet(ctx, env, "/api/preview", map[string]any{
			"request_uri": counterpartyURI + "?attestation=" + url.QueryEscape(issued.compact),
		})
		if err != nil {
			return "", err
		}
		outcome, err := refusal(result, "invalid_request_object", reason(issued), stepFetchRequestObject)
		if err != nil || outcome != conformance.OutcomeRejected {
			return outcome, err
		}
		served, err := servedRequestObject(result)
		if err != nil {
			return "", err
		}
		if err := check(issued, served); err != nil {
			return "", err
		}
		return outcome, nil
	}
}

// replays reports an error unless served carries the issued attestation,
// unchanged, in its jwt JOSE header.
func replays(issued *attestedRequest, served *capture.RequestObject) error {
	if served.Header["jwt"] != issued.compact {
		return fmt.Errorf("the counterparty request object does not carry the production verifier's attestation in its jwt JOSE header")
	}
	return nil
}

// signedByTheCounterparty returns the attestation in served, which the
// counterparty signed itself. It reports an error unless that attestation
// copies the issued one's iss and sub and lists the request's response_uri,
// the request is the production verifier's, and it is signed with the key in
// the attestation's cnf claim, so what remains wrong is the scenario's rule
// and the CA that issued the attestation's certificate.
func signedByTheCounterparty(issued *attestedRequest, served *capture.RequestObject) (*attestedRequest, error) {
	attestation, err := readAttestedRequest(served)
	if err != nil {
		return nil, fmt.Errorf("the counterparty request object: %w", err)
	}
	if attestation.compact == issued.compact {
		return nil, fmt.Errorf("the counterparty request object carries the production verifier's attestation, want one the counterparty signed")
	}
	for _, name := range []string{"iss", "sub"} {
		if attestation.claim(name) != issued.claim(name) {
			return nil, fmt.Errorf("the counterparty attestation %s is %q, the production verifier's is %q", name, attestation.claim(name), issued.claim(name))
		}
	}
	for _, name := range []string{"client_id", "response_uri"} {
		if served.Claim(name) != issued.object.Claim(name) {
			return nil, fmt.Errorf("the counterparty request object %s is %q, the production verifier's is %q", name, served.Claim(name), issued.object.Claim(name))
		}
	}
	if !attestation.listsRedirectURI(served.Claim("response_uri")) {
		return nil, fmt.Errorf("the counterparty attestation redirect_uris %v does not list the request response_uri %q", attestation.claims["redirect_uris"], served.Claim("response_uri"))
	}
	if err := attestation.signedWithConfirmedKey(); err != nil {
		return nil, fmt.Errorf("the counterparty request object: %w", err)
	}
	return attestation, nil
}

// attestationOfUntrustedIssuerRefused is a VP-023 failing scenario: the
// counterparty's request is valid throughout, and its attestation comes from
// the counterparty's own issuer.
func attestationOfUntrustedIssuerRefused(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	requestURI, err := counterpartyRequestURI(env, "vp-023")
	if err != nil {
		return "", err
	}
	result, err := callWallet(ctx, env, "/api/preview", map[string]any{"request_uri": requestURI})
	if err != nil {
		return "", err
	}
	issuer := env.CounterpartyURL + "/scenarios/vp-023/verifier-attestation"
	outcome, err := refusal(result, "invalid_request_object", fmt.Sprintf("verifier attestation issuer %q is not trusted", issuer), stepFetchRequestObject)
	if err != nil || outcome != conformance.OutcomeRejected {
		return outcome, err
	}
	served, err := servedRequestObject(result)
	if err != nil {
		return "", err
	}
	request, err := readAttestedRequest(served)
	if err != nil {
		return "", fmt.Errorf("the counterparty request object: %w", err)
	}
	if sub := request.claim("sub"); sub == "" || verifierAttestationPrefix+sub != served.Claim("client_id") {
		return "", fmt.Errorf("the counterparty attestation sub is %q and the request client_id is %q", sub, served.Claim("client_id"))
	}
	if !request.listsRedirectURI(served.Claim("response_uri")) {
		return "", fmt.Errorf("the counterparty attestation redirect_uris %v does not list the request response_uri %q", request.claims["redirect_uris"], served.Claim("response_uri"))
	}
	if err := request.signedWithConfirmedKey(); err != nil {
		return "", fmt.Errorf("the counterparty request object: %w", err)
	}
	return outcome, nil
}

// presentToAttestedRequest is VP-025's passing scenario: the Verifier
// Attestation JWT gives the wallet the key that signed the request, and
// everything else it needs to answer a direct_post.jwt request is in
// client_metadata.
func presentToAttestedRequest(ctx context.Context, env *capture.Env) (conformance.ArtefactOutcome, error) {
	session, err := walletSessionWithDegree(ctx, env)
	if err != nil {
		return "", err
	}
	requestID, requestURI, err := capture.CreateRequest(ctx, env, attestedRequestOptions("direct_post.jwt"))
	if err != nil {
		return "", err
	}
	result, err := capture.CallWallet(ctx, env, capture.WalletCall{
		Path: "/api/present", Body: map[string]any{"request_uri": requestURI}, Session: session,
	})
	if err != nil || result.Status != http.StatusOK {
		return outcomeOf(result, err)
	}
	object, err := servedRequestObject(result)
	if err != nil {
		return "", err
	}
	request, err := readAttestedRequest(object)
	if err != nil {
		return "", err
	}
	if err := request.signedWithConfirmedKey(); err != nil {
		return "", err
	}
	metadata, _ := object.Claims["client_metadata"].(map[string]any)
	for _, member := range []string{"vp_formats_supported", "jwks", "encrypted_response_enc_values_supported"} {
		if _, present := metadata[member]; !present {
			return "", fmt.Errorf("the request object's client_metadata carries no %s", member)
		}
		if _, present := request.claims[member]; present {
			return "", fmt.Errorf("the attestation carries %s, which this scenario expects only in client_metadata", member)
		}
	}
	jwks, _ := metadata["jwks"].(map[string]any)
	keys, _ := jwks["keys"].([]any)
	if len(keys) != 1 {
		return "", fmt.Errorf("the request object's client_metadata.jwks carries %d keys, want 1", len(keys))
	}
	if object.VerifySignature(keys[0]) == nil {
		return "", fmt.Errorf("the response encryption key in client_metadata is the key that signed the request, so it is not metadata apart from the attested key")
	}

	response, err := requireHop(result, stepAuthorizationResponse)
	if err != nil {
		return "", err
	}
	if response.URL != object.Claim("response_uri") {
		return "", fmt.Errorf("the wallet posted its response to %q, the request names %q", response.URL, object.Claim("response_uri"))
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
	// The verifier holds the private half of the client_metadata key and no
	// other decryption key for this request, so a response it accepted was
	// encrypted to that key.
	policy, err := capture.FetchResult(ctx, env, requestID)
	if err != nil {
		return "", err
	}
	if !policy.Allowed {
		return "", fmt.Errorf("the verifier denied the presentation: %s (%s)", strings.Join(policy.ReasonCodes, ", "), strings.Join(policy.Reasons, "; "))
	}
	return conformance.OutcomeAccepted, nil
}
