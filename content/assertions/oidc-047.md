---
id: oidc-047
name: c_hash present when the Hybrid Flow returns a code
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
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
    sections: ["3.3.2.11"]
assertion_text: >-
  If the ID Token is issued from the Authorization Endpoint with a code,
  which is the case for the response_type values code id_token and code
  id_token token, this is REQUIRED; otherwise, its inclusion is OPTIONAL.
summary: In the Hybrid Flow, an ID Token returned from the Authorization Endpoint beside a code carries c_hash.
aliases:
  - c_hash
  - code hash
  - Hybrid Flow
---
## What this requires

Section 3.3.2.11: "If the ID Token is issued from the Authorization Endpoint with a code, which is the case for the response_type values code id_token and code id_token token, this is REQUIRED; otherwise, its inclusion is OPTIONAL."

`c_hash` is a hash of the Authorization Code in the same response. The hash is SHA-256 for an RS256 ID Token: the left half of the hash of the value's ASCII octets, base64url-encoded.

## Why it exists

The code and the ID Token arrive together in a fragment. Section 16.11: "The c_hash in the ID Token enables Clients to prevent Authorization Code substitution." A Client that checks it knows the code it is about to redeem is the one the OpenID Provider issued with this ID Token.

## What non-compliance looks like

An OpenID Provider omits `c_hash` for `code id_token`. An attacker swaps in a code from their own sign-in, and the Client's back end ends up with tokens for the attacker's account under the victim's session.

## How ProtocolSoup tests it

The Authorization Endpoint is `/oidc/authorize`. For `code id_token` and `code id_token token` the ID Token carries the hash of the code returned with it. `TestAuthorizationEndpointIDTokenCarriesNonceAndTheHashClaims` runs the response types `id_token`, `id_token token`, `code id_token` and `code id_token token` and reads the ID Token from the fragment: `nonce` is the request's value, `at_hash` is present exactly when an Access Token is returned beside it and `c_hash` exactly when a code is, and each is the left half of the SHA-256 hash of the value, base64url-encoded. `TestIDTokenHashClaims` computes `at_hash` and `c_hash` for an ID Token and checks each is the base64url encoding of the left half of the hash, present only when its value is returned.

There is no captured exchange. The response this requirement constrains is the Authentication Response, which answers the End-User's sign-in. A capture does not record the sign-in: how the End-User authenticates is the OpenID Provider's own business, not an OpenID Connect message.
