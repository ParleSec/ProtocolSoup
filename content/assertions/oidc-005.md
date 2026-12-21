---
id: oidc-005
name: ID Token carries iat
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
problem_domains:
  - authentication
related_concepts:
  - id-token
  - jwt
normative_level: REQUIRED
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["2"]
assertion_text: >-
  iat REQUIRED. Time at which the JWT was issued.
summary: Every ID Token carries iat, the time the OpenID Provider issued it.
aliases:
  - iat claim
  - issued at
  - ID Token issue time
---
## What this requires

Section 2: "iat REQUIRED. Time at which the JWT was issued."

`iat` is a JSON number, the count of seconds since 1970-01-01T00:00:00Z.

## Why it exists

`iat` lets a Relying Party refuse tokens that were issued too long ago, whatever `exp` says, and it bounds how long nonces have to be remembered. In a refreshed ID Token it is the one time value that moves, which is how the two tokens are told apart.

## What non-compliance looks like

An OpenID Provider leaves `iat` out, or copies it from the End-User's session. A Relying Party that limits the age of the tokens it accepts cannot apply the limit.

## How ProtocolSoup tests it

The ID Token is built in `internal/crypto/jwt.go` and issued by the Token Endpoint at `/oidc/token`, and by the Authorization Endpoint for the response types that return one. `iat` is the clock time of the response that carries the token. `TestIDTokenCarriesTheClaimsSection2Requires` runs the Authorization Code Flow and reads the ID Token of the Token Response: `iss` is the Issuer, `sub` is a string of at most 255 ASCII characters, `aud` contains the `client_id`, `exp` and `iat` are numbers, and `nonce` is the value the request sent.

The captured passing exchange is `id-token-iat`. The conformance client sends public-app's Authentication Request to the Authorization Endpoint, as the End-User's user agent, signs in as a demo user, and redeems the Authorization Code at the Token Endpoint. The ID Token in the Token Response carries iat. The sign-in between the two requests is not recorded. There is no failing exchange. The requirement says what the OpenID Provider sends. No request a Relying Party sends is refused under it.
