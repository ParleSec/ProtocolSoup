---
id: oidc-044
name: Implicit Flow ID Token carries the nonce Claim
protocols:
  - oidc
use_cases:
  - single-page-app-login
  - user-login-via-own-idp
actors:
  - identity-provider
  - relying-party
  - user-agent
  - public-client
patterns:
  - front-channel-redirect
  - nonce-bound
problem_domains:
  - authentication
related_concepts:
  - id-token
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.2.2.10"]
assertion_text: >-
  nonce Use of the nonce Claim is REQUIRED for this flow.
summary: An ID Token issued in the Implicit Flow carries the nonce Claim.
aliases:
  - nonce claim
  - Implicit Flow ID Token
  - nonce required
---
## What this requires

Section 3.2.2.10: "nonce Use of the nonce Claim is REQUIRED for this flow."

The request must carry `nonce` in this flow, and so the ID Token must repeat it. The Client compares the two.

## Why it exists

The ID Token arrives through the user agent with nothing else to tie it to the request. With the nonce in the signed token, the Client can check that the response answers the request its own session made.

## What non-compliance looks like

An OpenID Provider accepts the `nonce` parameter and leaves the Claim out of ID Tokens it returns in the fragment. A Client that validates the token rejects every sign-in.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. The response types `id_token`, `id_token token`, `code id_token`, `code token` and `code id_token token` return their parameters from the Authorization Endpoint in the fragment of the `redirect_uri`. The ID Token among them carries the `nonce` of the request. `TestAuthorizationEndpointIDTokenCarriesNonceAndTheHashClaims` runs the response types `id_token`, `id_token token`, `code id_token` and `code id_token token` and reads the ID Token from the fragment: `nonce` is the request's value, `at_hash` is present exactly when an Access Token is returned beside it and `c_hash` exactly when a code is, and each is the left half of the SHA-256 hash of the value, base64url-encoded.

There is no captured exchange. The response this requirement constrains is the Authentication Response, which answers the End-User's sign-in. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message.
