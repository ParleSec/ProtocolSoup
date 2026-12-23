---
id: oidc-007
name: ID Token nonce is the value the Authentication Request sent
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
patterns:
  - signed-assertion
  - nonce-bound
problem_domains:
  - authentication
related_concepts:
  - id-token
  - jwt
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["2"]
assertion_text: >-
  If present in the Authentication Request, Authorization Servers MUST
  include a nonce Claim in the ID Token with the Claim Value being the
  nonce value sent in the Authentication Request.
summary: When the Authentication Request carries a nonce, the ID Token repeats the same value in its nonce Claim.
aliases:
  - nonce claim
  - ID Token nonce
  - replay protection
---
## What this requires

Section 2: "If present in the Authentication Request, Authorization Servers MUST include a nonce Claim in the ID Token with the Claim Value being the nonce value sent in the Authentication Request."

The OpenID Provider does not interpret the value. It copies it, unmodified, into every ID Token the request leads to.

## Why it exists

The nonce ties an ID Token to one browser session at the Client. Section 15.5.2 says what the Client puts in it: "The nonce parameter value needs to include per-session state and be unguessable to attackers." A token that comes back with a different nonce, or with none, was not issued for the request this session made.

## What non-compliance looks like

An OpenID Provider returns the nonce in ID Tokens from its Authorization Endpoint but not in those from its Token Endpoint, or trims the value. A Client that compares it rejects the sign-in, and one that does not compare it can be handed an ID Token an attacker obtained elsewhere.

## How ProtocolSoup tests it

The ID Token is built in `internal/crypto/jwt.go` and issued by the Token Endpoint at `/oidc/token`, and by the Authorization Endpoint for the response types that return one. The nonce of the request is stored with the Authorization Code and copied into the ID Token. `TestIDTokenCarriesTheClaimsSection2Requires` runs the Authorization Code Flow and reads the ID Token of the Token Response: `iss` is the Issuer, `sub` is a string of at most 255 ASCII characters, `aud` contains the `client_id`, `exp` and `iat` are numbers, and `nonce` is the value the request sent. `TestAuthorizationEndpointIDTokenCarriesNonceAndTheHashClaims` runs the response types `id_token`, `id_token token`, `code id_token` and `code id_token token` and reads the ID Token from the fragment: `nonce` is the request's value, `at_hash` is present exactly when an Access Token is returned beside it and `c_hash` exactly when a code is, and each is the left half of the SHA-256 hash of the value, base64url-encoded.

The captured passing exchange is `id-token-nonce`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The ID Token in the Token Response carries nonce, with the value the Authentication Request sent. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
