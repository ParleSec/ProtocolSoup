---
id: oidr-047
name: A failed validation aborts the operation and its data is not used
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
patterns:
  - back-channel
problem_domains:
  - authentication
  - federation
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["7"]
assertion_text: >-
  If any of the validation procedures defined in this specification fail, any
  operations requiring the information that failed to correctly validate MUST
  be aborted and the information that failed to validate MUST NOT be used.
summary: A registration or update with one invalid value is refused whole. No Client is created, no credential is issued, and a stored registration is left as it was.
aliases:
  - Validation
  - invalid_client_metadata
  - Client Registration Error Response
---
## What this requires

Section 7: "If any of the validation procedures defined in this specification fail, any operations requiring the information that failed to correctly validate MUST be aborted and the information that failed to validate MUST NOT be used."

Validation comes before any effect. A request with one bad value does not register the good ones, and it does not register the Client with the bad value left out. For an update, the stored registration, the secret and the Registration Access Token all stay as they were.

## Why it exists

A half-applied registration is worse than a refused one. The Client believes one thing was registered, the server holds another, and the value that failed might be the one that mattered for security.

## What non-compliance looks like

A server drops the member that failed, registers the rest and answers 201. Or it stores a Client first and validates afterwards, leaving the record behind when validation fails.

## How ProtocolSoup tests it

`handleRegister` in `registration.go` calls every validator before `issueDynamicClient`, and `handleUpdateRegisterClient` calls them before it touches the stored Client. `TestFailedValidationRegistersNothingAndChangesNothing` posts eighteen registrations that are valid but for one failing check, and four bodies that are not a JSON object. Each is answered 400. None of the eighteen answers carries a `client_id`, a secret, a token or a `registration_client_uri`, and no Client is registered. It then sends the same eighteen as updates of a registered Client: each is refused, the stored Client is unchanged, and the Registration Access Token still works.

There are two captured failing exchanges. In `registration-with-one-invalid-value`: The conformance client sends a Client Registration Request to the Client Registration Endpoint with a valid redirect_uris value, a client_name and the id_token_signed_response_alg HS256, which this OpenID Provider does not sign ID Tokens with. The Client Registration Endpoint answers 400 invalid_client_metadata and registers nothing. In `update-with-one-invalid-value`: The conformance client registers a Client, which is not recorded, and sends a Client Update Request to its Client Configuration Endpoint with a new redirect_uris value and the id_token_signed_response_alg HS256. The endpoint answers 400 invalid_client_metadata. The Client Read Request that follows returns the registration as it was, with the redirect_uris value first registered. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no passing exchange. The requirement constrains a refusal, so every exchange that shows it is one. The failing exchange is that response.
