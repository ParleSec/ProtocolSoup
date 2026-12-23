---
id: oidr-036
name: A read returns all registered metadata about the Client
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
normative_level: SHOULD
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["4.3"]
assertion_text: >-
  Upon a successful read operation, the Authorization Server SHOULD return all
  registered Metadata about this Client, including any fields provisioned by
  the Authorization Server itself.
summary: "The read response states everything registered for the Client: what it sent, the defaults the server applied, and the values the server issued."
aliases:
  - Client Read Response
  - Client Configuration Endpoint
  - registered Client Metadata
---
## What this requires

Section 4.3: "Upon a successful read operation, the Authorization Server SHOULD return all registered Metadata about this Client, including any fields provisioned by the Authorization Server itself."

The read is the Client's view of its whole record. It holds the metadata the Client registered and the fields the server provisioned, such as `client_id`, `client_secret`, `client_secret_expires_at` and `client_id_issued_at`.

The same section lets one thing be left out: "The Authorization Server need not include the registration_access_token or registration_client_uri value in this response unless they have been updated." This OpenID Provider keeps only a hash of the token, so a read returns `registration_client_uri` and no token.

## Why it exists

A Client that has lost its configuration, or wants to check it, has one place to ask. A partial answer would leave it unsure whether a missing member was never registered or just not returned.

## What non-compliance looks like

A read returns `client_id` and `redirect_uris` and nothing else, so the Client cannot see which authentication method or signing algorithms it is registered with.

## How ProtocolSoup tests it

The GET branch of `handleRegisterClient` in `registration.go` calls `buildRegistrationResponse`, the function that writes the Client Registration Response. `TestClientReadIsIdempotentAndReturnsAllRegisteredMetadata` registers a Client with twenty members set, among them a JWK Set, a pairwise subject type, three algorithms and `default_max_age`. Every member of the Client Registration Response other than the Registration Access Token is in the read response with the same value, and so are the five fields the server provisioned.

The captured passing exchange is `client-read-returns-the-registered-metadata`. The conformance client sends a Client Registration Request to the Client Registration Endpoint with a client_name, a default_max_age and require_auth_time, then reads the registration at the Client Configuration Endpoint. Every member of the Client Registration Response other than registration_access_token is in the read response with the same value, the client_id and the members the OpenID Provider filled in included. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
