---
id: oidr-019
name: RS256 is supported for client assertions and none is not used
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - federation-trust-establishment
actors:
  - identity-provider
  - relying-party
  - confidential-client
patterns:
  - signed-assertion
  - back-channel
problem_domains:
  - authentication
  - federation
normative_level: MUST NOT
normative_anchors:
  - rfc: OIDC Registration 1.0
    sections: ["2"]
assertion_text: >-
  Servers SHOULD support RS256. The value none MUST NOT be used.
summary: A Client can register RS256 as its token_endpoint_auth_signing_alg. none is refused at registration and in a client assertion.
aliases:
  - token_endpoint_auth_signing_alg
  - RS256
  - alg none
---
## What this requires

Section 2: "Servers SHOULD support RS256. The value none MUST NOT be used."

The sentences are in the definition of `token_endpoint_auth_signing_alg`. A Client should be able to register RS256 for its client assertions. `none` is not a value anyone may use: an unsigned assertion authenticates nobody.

This OpenID Provider registers RS256, ES256 and EdDSA, and refuses `none`.

## Why it exists

A client assertion with `alg` `none` is a JSON object anyone can write. Registering `none` would turn Client Authentication off for that Client.

## What non-compliance looks like

A server stores whatever `token_endpoint_auth_signing_alg` it is sent. A Client registered with `none` then authenticates at the Token Endpoint with an unsigned JWT that names it.

## How ProtocolSoup tests it

`validateRegistrationRequest` in `registration_validate.go` accepts RS256, ES256 and EdDSA for the member and returns `invalid_client_metadata` for anything else. `TestTokenEndpointAuthSigningAlgRS256RegistersAndNoneIsRefused` posts a `private_key_jwt` registration with `none` in three spellings and gets 400 with nothing registered each time. With RS256 it registers, and the value is in the response and on the stored Client. The assertion check itself refuses `alg` `none` for every Client.

The captured passing exchange is `client-assertion-alg-rs256`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for private_key_jwt with token_endpoint_auth_signing_alg RS256. The Client Registration Endpoint answers 201 Created and returns token_endpoint_auth_signing_alg RS256. The Client is deleted afterwards at its Client Configuration Endpoint, which is not recorded. The captured failing exchange is `client-assertion-alg-none`. The conformance client sends a Client Registration Request to the Client Registration Endpoint for private_key_jwt with token_endpoint_auth_signing_alg none. The Client Registration Endpoint answers 400 invalid_client_metadata and registers nothing.
