---
id: oidr-041
name: The Client Configuration Endpoint never answers 404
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
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["4.4"]
assertion_text: >-
  Note that for security reasons, to inhibit brute force attacks, endpoints
  MUST NOT return the HTTP 404 Not Found status code.
summary: A request for a client_id that was never issued, or was deleted, is answered 401 like any other refused request, never 404.
aliases:
  - 404 Not Found
  - client_id enumeration
  - Client Configuration Endpoint
---
## What this requires

Section 4.4: "Note that for security reasons, to inhibit brute force attacks, endpoints MUST NOT return the HTTP 404 Not Found status code."

The natural HTTP answer for a resource that does not exist is ruled out here. The endpoint for a `client_id` nobody registered answers exactly as the endpoint of a registered Client answers a wrong token.

## Why it exists

The specification says it: "to inhibit brute force attacks". A 404 for unknown identifiers and a 401 for known ones lets anyone list the registered Clients by trying identifiers.

## What non-compliance looks like

The route for the Client Configuration Endpoint looks the Client up first and returns the framework's 404 when there is none, before any token is checked.

## How ProtocolSoup tests it

`authenticateRegistrationManagement` in `registration.go` checks for a bearer token before it looks the Client up, and answers an unknown Client 401. `TestClientConfigurationEndpointAnswers401WithABearerErrorAndNever404` fails on any 404. It sends GET, PUT and DELETE for a `client_id` that was never issued, with a valid token of another Client and with a made-up one, and for a Client that was registered and then deleted.

There are two captured failing exchanges. In `read-of-a-deleted-client`: The conformance client registers a Client and deletes it, neither of which is recorded, then sends a Client Read Request to the deleted Client's Client Configuration Endpoint with the Registration Access Token it held. The endpoint answers 401 Unauthorized, not 404 Not Found. In `read-of-a-client-id-never-issued`: The conformance client sends a Client Read Request for a client_id the OpenID Provider never issued, with a Bearer token it never issued. The endpoint answers 401 Unauthorized, not 404 Not Found. There is no passing exchange. The requirement constrains a refusal, so every exchange that shows it is one. The failing exchange is that response.
