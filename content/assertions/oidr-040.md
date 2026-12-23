---
id: oidr-040
name: An unknown Client or an invalid token is answered 401
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
patterns:
  - bearer
  - back-channel
problem_domains:
  - federation
  - authorization
normative_level: MUST
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["4.4"]
assertion_text: >-
  If the Client does not exist on this server, the Client is invalid, or the
  Registration Access Token used is invalid, the server MUST respond with the
  HTTP 401 Unauthorized status code.
summary: The Client Configuration Endpoint answers 401 Unauthorized whether the Client is unknown, deleted, not dynamically registered, or the token is wrong.
aliases:
  - 401 Unauthorized
  - Client Read Error Response
  - Registration Access Token
---
## What this requires

Section 4.4: "If the Client does not exist on this server, the Client is invalid, or the Registration Access Token used is invalid, the server MUST respond with the HTTP 401 Unauthorized status code."

Three different failures get one status. A caller cannot tell from the answer whether the `client_id` in the URL exists, was deleted, or exists with another token.

## Why it exists

A different answer for each case would be an oracle. Someone who does not hold a token could learn which identifiers are registered, and then work on the token for one that is.

## What non-compliance looks like

A server answers 404 for an unknown `client_id`, 410 for a deleted one and 401 for a wrong token. Each status tells a guesser something.

## How ProtocolSoup tests it

`authenticateRegistrationManagement` in `registration.go` answers 401 in each case. `TestClientConfigurationEndpointAnswers401WithABearerErrorAndNever404` sends a token that was never issued, the client secret in place of the token, the token with one character changed, a `client_id` that was never issued, a deleted Client with its last token, and a seeded Client that was not dynamically registered. Each, by GET, PUT and DELETE, is answered 401.

There are two captured failing exchanges. In `read-with-an-invalid-token`: The conformance client registers a Client, which is not recorded, and sends a Client Read Request with a Bearer token the OpenID Provider never issued. The endpoint answers 401 Unauthorized. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. In `read-of-a-client-that-does-not-exist`: The conformance client sends a Client Read Request for a client_id the OpenID Provider never issued, with a Bearer token it never issued. The endpoint answers 401 Unauthorized. There is no passing exchange. The requirement constrains a refusal, so every exchange that shows it is one. The failing exchange is that response.
